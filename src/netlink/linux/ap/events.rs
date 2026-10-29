use super::*;

// Hot-path nl80211 event dispatch and protocol timers.

/// 802.11 reason 7: Class 3 frame received from nonassociated STA.
const WLAN_REASON_CLASS3_FRAME_FROM_NONASSOC_STA: u16 = 7;

/// Minimum spacing between class-3 Deauthentications to one address. Every
/// Data frame from such a client produces an event; one Deauth per interval is
/// enough to make it re-check its association.
const CLASS3_DEAUTH_INTERVAL: Duration = Duration::from_secs(1);

/// Whether a received management frame may (re)define the link that a
/// station's management and EAPOL traffic is routed on.
///
/// Only Authentication and (Re)Association Requests select a link: they name
/// the affiliated BSS the client is joining. A Probe Request is a scan on
/// whatever channel the client happens to visit; letting it move the route
/// sends the next Authentication/Association Response or EAPOL message to a
/// channel a legacy client is not listening on. Once a PMF association is
/// established, only kernel-verified (Protected) frames may move it, so an
/// unprotected forgery cannot redirect the SA Query it provokes.
fn may_update_mld_station_route(frame_control: [u8; 2], established_pmf: bool) -> bool {
    if frame_control[1] & dot11::FC_PROTECTED != 0 {
        return true;
    }
    !established_pmf
        && matches!(
            frame_control[0] >> 4,
            dot11::SUBTYPE_AUTH | dot11::SUBTYPE_ASSOC_REQ | dot11::SUBTYPE_REASSOC_REQ
        )
}

fn finalize_successful_association(
    io: &mut RadioIo,
    ap: &mut crate::ap::Ap,
    topology: &RadioTopology,
    group_keys: &mut GroupKeyStore,
    vlans: &mut VlanRegistry,
    stations: &mut StationRegistry,
    tx_sta: Mac,
) -> bool {
    let core_sta = ap.station_link_for_peer(&tx_sta).unwrap_or(tx_sta);
    let association_link = topology
        .station_links
        .get(&core_sta)
        .copied()
        .unwrap_or(ap.link_id);
    if finalize_associated_station(
        io,
        ap,
        topology,
        group_keys,
        vlans,
        core_sta,
        association_link,
    ) {
        return true;
    }

    stations.held_eapol.remove(&tx_sta);
    ap.note_assoc_response_not_acked(&core_sta);
    stations.begin_retirement(core_sta);
    vlans.begin_retirement(&core_sta, Instant::now());
    false
}

impl RadioRuntime {
    pub(super) fn receive_events(&mut self) -> io::Result<()> {
        let ifindex = self.topology.ifindex;
        let mut class3_peers = Vec::new();
        // Management frames (auth/assoc) and EAPOL (control port over nl80211)
        // arrive on the event socket. Poll at 20 ms so the tick() below can fire
        // the 100-ms first EAPOL retransmit promptly on an idle loop.
        if let Some(len) = self
            .io
            .events
            .recv_into(Duration::from_millis(20), &mut self.event_buffer)
        {
            for parsed in msg::messages(&self.event_buffer[..len]) {
                if parsed.typ != self.io.family {
                    continue;
                }
                let attrs = msg::parse_attrs(parsed.genl_attrs());
                // Multiple independently-running radios subscribe to the same
                // nl80211 multicast groups. Never let a management, TX-status,
                // control-port, or radar event for another netdev reach this
                // radio's AP state machine. Events from this radio's own
                // AP_VLAN children still belong to it: mac80211 delivers a
                // control-port EAPOL from a per-STA-VIF station (group-rekey
                // m2, rejoin) with the AP_VLAN's ifindex, not the AP's.
                if msg::find_attr(&attrs, NL80211_ATTR_IFINDEX)
                    .and_then(native_u32)
                    .is_some_and(|event_ifindex| {
                        event_ifindex != ifindex && !self.vlans.ifindices.contains(&event_ifindex)
                    })
                {
                    continue;
                }
                if crate::util::netlink_debug_enabled() {
                    if let Some(c) = parsed.genl_cmd() {
                        if c == NL80211_CMD_FRAME || c == NL80211_CMD_CONTROL_PORT_FRAME {
                            let sub = msg::find_attr(&attrs, NL80211_ATTR_FRAME)
                                .and_then(|f| f.first().copied())
                                .map(|b| b & 0xfc)
                                .unwrap_or(0xff);
                            eprintln!("netlink AP: RX cmd={c} frame_subtype=0x{sub:02x}");
                        }
                    }
                }
                // 802.11 ACK status for a control-port EAPOL we sent. The event
                // carries the sent frame (Ethernet-framed: dst||src||etype||PDU),
                // so the destination MAC is its first 6 bytes; NL80211_ATTR_ACK is
                // present iff the STA acknowledged it. Feed this to the AP so its
                // retransmit is ACK-driven (resend fast until the STA got it).
                if parsed.genl_cmd() == Some(NL80211_CMD_CONTROL_PORT_FRAME_TX_STATUS) {
                    let acked = msg::find_attr(&attrs, NL80211_ATTR_ACK).is_some();
                    if let Some(fr) = msg::find_attr(&attrs, NL80211_ATTR_FRAME) {
                        if fr.len() >= 6 && acked {
                            let mut dst = [0u8; 6];
                            dst.copy_from_slice(&fr[..6]);
                            // Map an MLD or affiliated-link destination to the
                            // association-link station the core tracks.
                            let sta = self.ap.station_link_for_peer(&dst).unwrap_or(dst);
                            self.ap.note_eapol_acked(&sta);
                        }
                    }
                    if !acked || crate::util::netlink_debug_enabled() {
                        let flen = msg::find_attr(&attrs, NL80211_ATTR_FRAME)
                            .map(|f| f.len())
                            .unwrap_or(0);
                        eprintln!("netlink AP: EAPOL TX-STATUS acked={acked} frame_len={flen}");
                    }
                    continue;
                }
                // reference AP pre-adds the kernel station, sends the successful
                // (Re)Association Response, and starts WPA only from this TX-
                // status callback. Mirror that ordering: release the held m1/m3
                // only after an 802.11 ACK. If the response was not ACKed, remove
                // the station we added early so a later association starts clean.
                if parsed.genl_cmd() == Some(NL80211_CMD_FRAME_TX_STATUS) {
                    let acked = msg::find_attr(&attrs, NL80211_ATTR_ACK).is_some();
                    let Some(fr) = msg::find_attr(&attrs, NL80211_ATTR_FRAME) else {
                        continue;
                    };
                    let Some(tx) = dot11::Dot11::parse(fr) else {
                        continue;
                    };
                    if tx.subtype() == dot11::SUBTYPE_AUTH {
                        let (seq, status) = if tx.body.len() >= 6 {
                            (
                                u16::from_le_bytes([tx.body[2], tx.body[3]]),
                                u16::from_le_bytes([tx.body[4], tx.body[5]]),
                            )
                        } else {
                            (0, 0)
                        };
                        eprintln!(
                        "netlink AP: AUTH TX-STATUS dst={} seq={seq} status={status} acked={acked} link={:?}",
                        crate::util::bytes_to_mac(&tx.addr1),
                        msg::find_attr(&attrs, NL80211_ATTR_MLO_LINK_ID)
                            .and_then(|v| v.first()),
                    );
                    }
                    let is_assoc_resp = matches!(
                        tx.subtype(),
                        dot11::SUBTYPE_ASSOC_RESP | dot11::SUBTYPE_REASSOC_RESP
                    );
                    let success = is_assoc_resp
                        && tx.body.len() >= 6
                        && u16::from_le_bytes([tx.body[2], tx.body[3]]) == 0;
                    if !success || fr.len() < 24 {
                        continue;
                    }
                    let sta = tx.addr1;
                    let sc = u16::from_le_bytes([fr[22], fr[23]]);
                    if self
                        .stations
                        .pending_assoc
                        .get(&sta)
                        .map(|pending| pending.sc)
                        != Some(sc)
                    {
                        continue;
                    }
                    self.stations.pending_assoc.remove(&sta);
                    let core_sta = self.ap.station_link_for_peer(&sta).unwrap_or(sta);
                    if crate::util::netlink_debug_enabled() {
                        eprintln!(
                            "netlink AP: ASSOC-RESP TX-STATUS sta={} acked={acked} sc={sc}",
                            crate::util::bytes_to_mac(&sta)
                        );
                    }
                    if acked {
                        if !finalize_successful_association(
                            &mut self.io,
                            &mut self.ap,
                            &self.topology,
                            &mut self.group_keys,
                            &mut self.vlans,
                            &mut self.stations,
                            sta,
                        ) {
                            continue;
                        }
                        if let Some(frame) = self.stations.held_eapol.remove(&sta) {
                            self.ap.note_eapol_transmitted(&core_sta);
                            let released = crate::ap::Outgoing {
                                frames: vec![frame],
                                to_network: Vec::new(),
                            };
                            route_outputs(
                                &mut self.io,
                                &released,
                                &mut self.stations,
                                &mut self.group_keys,
                                &mut self.vlans,
                                &mut self.ap,
                                RouteEnvironment {
                                    topology: &self.topology,
                                    notifier: self.notifier.as_ref(),
                                },
                            );
                        }
                    } else if self.ap.is_associated(&core_sta) {
                        // A delayed negative status for a duplicate/stale
                        // Association Response must not tear down a station that
                        // has since proved connectivity by completing m4.
                        self.stations.held_eapol.remove(&sta);
                    } else {
                        self.stations.held_eapol.remove(&sta);
                        self.ap.note_assoc_response_not_acked(&core_sta);
                        // The cleanup worker performs PTK -> station -> VIF
                        // teardown. Keep all identifiers reserved until its
                        // generation-tagged completion is applied.
                        self.stations.begin_retirement(core_sta);
                    }
                    continue;
                }
                // DFS-offload drivers perform their own radar-triggered channel
                // switch. Keep the protocol/OCV view synchronized once it has
                // completed; a channel number alone is ambiguous across bands.
                if parsed.genl_cmd() == Some(NL80211_CMD_CH_SWITCH_NOTIFY) {
                    let Some(frequency) =
                        msg::find_attr(&attrs, NL80211_ATTR_WIPHY_FREQ).and_then(native_u32)
                    else {
                        continue;
                    };
                    let Some(channel) = msg::channel_for_freq(frequency) else {
                        eprintln!(
                            "netlink AP: ignoring channel-switch notification with invalid frequency {frequency} MHz"
                        );
                        continue;
                    };
                    let reported_link = msg::find_attr(&attrs, NL80211_ATTR_MLO_LINK_ID)
                        .and_then(|value| value.first())
                        .copied();
                    let target_link = self
                        .ap
                        .mld
                        .then_some(reported_link.unwrap_or(self.ap.link_id));
                    let width = msg::find_attr(&attrs, NL80211_ATTR_CHANNEL_WIDTH)
                        .and_then(native_u32)
                        .and_then(channel_width_mhz);
                    self.ap
                        .set_operating_channel(target_link, channel, width, frequency >= 5935);
                    if let Some(link_id) = target_link {
                        if let Some((_, link_frequency)) = self.topology.links.get_mut(&link_id) {
                            *link_frequency = frequency;
                        }
                        if link_id == self.ap.link_id {
                            self.topology.channel = channel;
                            self.topology.frequency = frequency;
                        }
                    } else {
                        self.topology.channel = channel;
                        self.topology.frequency = frequency;
                    }
                    eprintln!(
                        "netlink AP: channel switch completed link={target_link:?} channel={channel} frequency={frequency} MHz"
                    );
                    continue;
                }
                if parsed.genl_cmd() == Some(NL80211_CMD_CH_SWITCH_STARTED_NOTIFY) {
                    if crate::util::netlink_debug_enabled() {
                        eprintln!("netlink AP: driver started a channel switch");
                    }
                    continue;
                }
                // Without DFS offload, userspace owns the radar response and
                // must vacate the channel within the regulatory move time.
                if parsed.genl_cmd() == Some(NL80211_CMD_RADAR_DETECT) {
                    if radar_event(&attrs) == Some(NL80211_RADAR_DETECTED) {
                        // cfg80211 multicasts radar detection without a netdev,
                        // so the IFINDEX filter above admits radar from every
                        // radio (and from background/off-channel detection).
                        // Act only on radar covering one of this BSS's links.
                        let links = self.ap.active_mld_links();
                        let affected: Vec<&crate::ap::MldLink> = links
                            .iter()
                            .filter(|link| {
                                radar_event_covers(&attrs, self.topology.wiphy, link_span(link))
                            })
                            .collect();
                        let Some(first) = affected.first() else {
                            eprintln!(
                                "netlink AP: ignoring radar event wiphy={:?} freq={:?} MHz: not on this BSS's channels",
                                msg::find_attr(&attrs, NL80211_ATTR_WIPHY).and_then(native_u32),
                                msg::find_attr(&attrs, NL80211_ATTR_WIPHY_FREQ)
                                    .and_then(native_u32),
                            );
                            continue;
                        };
                        if self.topology.dfs_offload {
                            eprintln!(
                                "netlink AP: radar detected; driver DFS offload owns the channel move"
                            );
                            continue;
                        }
                        let fallback = fallback_channel(first.channel);
                        eprintln!(
                            "netlink AP: RADAR DETECTED on channel {} link={:?} — vacating (DFS); restart on non-DFS channel {fallback}",
                            first.channel,
                            self.ap.mld.then_some(first.link_id),
                        );
                        // STOP_AP without MLO_LINK_ID stops link 0 of an MLD,
                        // which need not be the link on the radar channel.
                        for link in &affected {
                            let seq = self.io.commands.next_seq();
                            let mut stop =
                                GenlMessage::new(self.io.family, NL80211_CMD_STOP_AP, 0, seq)
                                    .attr(Attr::u32(NL80211_ATTR_IFINDEX, ifindex));
                            if self.ap.mld {
                                stop = stop.attr(Attr::u8(NL80211_ATTR_MLO_LINK_ID, link.link_id));
                            }
                            let _ = self.io.commands.request_ack(stop);
                        }
                        return Err(io::Error::other(format!(
                            "radar detected on channel {}; vacated — restart on non-DFS channel {fallback}",
                            first.channel,
                        )));
                    }
                    continue;
                }
                if parsed.genl_cmd() == Some(NL80211_CMD_UNEXPECTED_FRAME) {
                    if let Some(peer) = msg::find_attr(&attrs, NL80211_ATTR_MAC)
                        .and_then(|mac| <Mac>::try_from(mac).ok())
                    {
                        class3_peers.push(peer);
                    }
                    continue;
                }
                let (rt, kernel_management) = match parsed.genl_cmd() {
                    Some(c) if c == NL80211_CMD_FRAME => {
                        let Some(f) = msg::find_attr(&attrs, NL80211_ATTR_FRAME) else {
                            continue;
                        };
                        if self.ap.mld && crate::util::netlink_debug_enabled() {
                            let attr_summary = attrs
                                .iter()
                                .map(|(typ, data)| format!("{typ}:{}", data.len()))
                                .collect::<Vec<_>>()
                                .join(",");
                            let mac = msg::find_attr(&attrs, NL80211_ATTR_MAC)
                                .filter(|m| m.len() == 6)
                                .map(|m| {
                                    let mut a = [0u8; 6];
                                    a.copy_from_slice(m);
                                    crate::util::bytes_to_mac(&a)
                                })
                                .unwrap_or_else(|| "-".to_string());
                            let mld = msg::find_attr(&attrs, NL80211_ATTR_MLD_ADDR)
                                .filter(|m| m.len() == 6)
                                .map(|m| {
                                    let mut a = [0u8; 6];
                                    a.copy_from_slice(m);
                                    crate::util::bytes_to_mac(&a)
                                })
                                .unwrap_or_else(|| "-".to_string());
                            let link_id = msg::find_attr(&attrs, NL80211_ATTR_MLO_LINK_ID)
                                .and_then(|v| v.first())
                                .map(|v| v.to_string())
                                .unwrap_or_else(|| "-".to_string());
                            eprintln!(
                                "netlink AP: MLD frame attrs mac={mac} mld={mld} link_id={link_id}"
                            );
                            eprintln!("netlink AP: MLD frame attr_ids={attr_summary}");
                            let head_len = f.len().min(48);
                            let mut head = String::new();
                            for b in &f[..head_len] {
                                use std::fmt::Write as _;
                                let _ = write!(&mut head, "{b:02x}");
                            }
                            eprintln!("netlink AP: MLD frame head={head}");
                        }
                        // MLD RX translation: identify the receive link and
                        // rewrite the target link-BSSID (addr1 RA + addr3 BSSID)
                        // to the canonical `bssid` so the single-address `Ap`
                        // matches it. ath12k does not consistently attach
                        // MLO_LINK_ID to pre-association management frames, so
                        // fall back to the link BSSID and event frequency instead
                        // of silently dropping a valid Authentication request.
                        let mut fbytes = f.to_vec();
                        self.ap.set_mgmt_rx_link(None);
                        if self.ap.mld {
                            if fbytes.len() < 22 {
                                continue;
                            }
                            let reported_lid = msg::find_attr(&attrs, NL80211_ATTR_MLO_LINK_ID)
                                .and_then(|v| v.first())
                                .copied();
                            let event_freq = msg::find_attr(&attrs, NL80211_ATTR_WIPHY_FREQ)
                                .and_then(|v| v.get(..4))
                                .map(|v| u32::from_ne_bytes(v.try_into().unwrap()));
                            let mut ra = [0u8; 6];
                            ra.copy_from_slice(&fbytes[4..10]);
                            let mut frame_bssid = [0u8; 6];
                            frame_bssid.copy_from_slice(&fbytes[16..22]);
                            let Some(lid) = resolve_mld_rx_link(
                                &self.topology.links,
                                reported_lid,
                                event_freq,
                                &ra,
                                &frame_bssid,
                                &self.ap.mld_mac,
                                fbytes[0] >> 4 == dot11::SUBTYPE_PROBE_REQ,
                            ) else {
                                eprintln!(
                                "netlink AP: dropped MLD mgmt subtype={} reported_link={reported_lid:?} freq={event_freq:?} ra={} bssid={} (no matching configured link)",
                                fbytes[0] >> 4,
                                crate::util::bytes_to_mac(&ra),
                                crate::util::bytes_to_mac(&frame_bssid),
                            );
                                continue;
                            };
                            if reported_lid.is_none() {
                                eprintln!(
                                "netlink AP: inferred missing MLO_LINK_ID={} for mgmt subtype={} freq={event_freq:?} ra={}",
                                lid,
                                fbytes[0] >> 4,
                                crate::util::bytes_to_mac(&ra),
                            );
                            }
                            // The state machine builds link-addressed responses
                            // (probe responses in particular) for the link the
                            // frame arrived on.
                            self.ap.set_mgmt_rx_link(Some(lid));
                            let mut client = [0u8; 6];
                            client.copy_from_slice(&fbytes[10..16]);
                            // Record the route under the shared protocol
                            // engine's canonical station identity. Do not
                            // rewrite the peer address here: `Ap` resolves MLD
                            // aliases once for every transport while retaining
                            // the original header for userspace CCMP/GCMP AAD.
                            let core_client =
                                self.ap.station_link_for_peer(&client).unwrap_or(client);
                            // The Protected bit on a kernel-delivered management
                            // event means mac80211 has already authenticated it.
                            // Never let an unprotected Auth/Assoc/Probe carrying
                            // a live PMF station's MLD or link address redirect
                            // that station's persistent TX route. Otherwise the
                            // required SA Query is sent on the attacker's link,
                            // the real station cannot answer, and the spoofed
                            // frame still becomes a deauthentication primitive.
                            let established_pmf = self.ap.is_associated(&core_client)
                                && self.ap.station_uses_pmf(&core_client);
                            if may_update_mld_station_route([fbytes[0], fbytes[1]], established_pmf)
                            {
                                let (ap, stations) = (&self.ap, &self.stations);
                                self.topology.prune_station_links(|mac| {
                                    ap.station_link_for_peer(mac).is_some()
                                        || stations.peers.contains_key(mac)
                                        || stations.pending_assoc.contains_key(mac)
                                });
                                self.topology.station_links.insert(core_client, lid);
                            }
                            fbytes[4..10].copy_from_slice(&self.bssid);
                            fbytes[16..22].copy_from_slice(&self.bssid);
                        }
                        let mut v = dot11::RADIOTAP_TX.to_vec();
                        v.extend_from_slice(&fbytes);
                        (v, true)
                    }
                    Some(c) if c == NL80211_CMD_CONTROL_PORT_FRAME => {
                        let (Some(eapol), Some(src)) = (
                            msg::find_attr(&attrs, NL80211_ATTR_FRAME),
                            msg::find_attr(&attrs, NL80211_ATTR_MAC),
                        ) else {
                            continue;
                        };
                        if src.len() != 6 {
                            continue;
                        }
                        let mut sta = [0u8; 6];
                        sta.copy_from_slice(src);
                        if self.ap.mld {
                            if let Some(link_sta) = self.ap.station_link_for_peer(&sta) {
                                sta = link_sta;
                            }
                            if let Some(&lid) = msg::find_attr(&attrs, NL80211_ATTR_MLO_LINK_ID)
                                .and_then(|v| v.first())
                                .filter(|lid| self.topology.links.contains_key(lid))
                            {
                                self.topology.station_links.insert(sta, lid);
                            }
                        }
                        if crate::util::netlink_debug_enabled() {
                            let mut s = [0u8; 6];
                            s.copy_from_slice(src);
                            eprintln!(
                                "netlink AP: CTRL_PORT eapol src={} -> sta={} link={:?}",
                                crate::util::bytes_to_mac(&s),
                                crate::util::bytes_to_mac(&sta),
                                msg::find_attr(&attrs, NL80211_ATTR_MLO_LINK_ID)
                                    .and_then(|v| v.first())
                            );
                        }
                        // Immediately before constructing M3, read the live GTK
                        // and IGTK sequence counters from this station's
                        // AP_VLAN. A dynamic VLAN
                        // has its own WPA group, so using the base BSS counter
                        // advertises the wrong replay state to the supplicant.
                        let is_m2 =
                            eapol
                                .get(4..)
                                .and_then(dot11::EapolKey::parse)
                                .is_some_and(|key| {
                                    key.is_pairwise()
                                        && key.has_key_mic()
                                        && !key.install()
                                        && !key.key_ack()
                                        && !key.secure()
                                        && !key.error()
                                        && !key.request()
                                });
                        if is_m2 && self.vlans.enabled {
                            if let Some(assignment) = self.vlans.map.get(&sta).cloned() {
                                // A legacy station on an affiliated BSS has no
                                // peer MLD address, but its AP_VLAN group keys
                                // are still scoped to the AP link. Use the same
                                // association-link selector used when the keys
                                // were installed; omitting it makes GET_KEY
                                // ambiguous and mt7996 rejects the request.
                                let key_link_id = self.ap.mld.then(|| {
                                    self.topology
                                        .station_links
                                        .get(&sta)
                                        .copied()
                                        .unwrap_or(self.ap.link_id)
                                });
                                let gtk_id = self.ap.station_gtk_key_id(&sta);
                                let gtk_sequence = match nl_get_key_sequence(
                                    &mut self.io.commands,
                                    self.io.family,
                                    assignment.ifindex,
                                    gtk_id,
                                    key_link_id,
                                ) {
                                    Ok(sequence) => Some(sequence),
                                    Err(error) => {
                                        eprintln!(
                                            "netlink AP: GET_KEY GTK={} on {} link={key_link_id:?} failed: {error}",
                                            gtk_id, assignment.ifname,
                                        );
                                        None
                                    }
                                };
                                let igtk_sequence = if self.ap.station_uses_pmf(&sta) {
                                    let igtk_id = self.ap.station_igtk_key_id(&sta) as u8;
                                    match nl_get_key_sequence(
                                        &mut self.io.commands,
                                        self.io.family,
                                        assignment.ifindex,
                                        igtk_id,
                                        key_link_id,
                                    ) {
                                        Ok(sequence) => Some(sequence),
                                        Err(error) => {
                                            eprintln!(
                                                "netlink AP: GET_KEY IGTK={} on {} link={key_link_id:?} failed: {error}",
                                                igtk_id, assignment.ifname,
                                            );
                                            None
                                        }
                                    }
                                } else {
                                    None
                                };
                                self.ap.set_station_vlan_group_sequences(
                                    &sta,
                                    gtk_sequence,
                                    igtk_sequence,
                                );
                            }
                        }
                        (reconstruct_eapol(&self.bssid, &sta, eapol), false)
                    }
                    _ => continue,
                };
                let out = if kernel_management {
                    self.ap.handle_kernel_incoming(&rt)
                } else {
                    self.ap.handle_incoming(&rt)
                };
                route_outputs(
                    &mut self.io,
                    &out,
                    &mut self.stations,
                    &mut self.group_keys,
                    &mut self.vlans,
                    &mut self.ap,
                    RouteEnvironment {
                        topology: &self.topology,
                        notifier: self.notifier.as_ref(),
                    },
                );
            }
        }
        for peer in class3_peers {
            self.reject_class3_frame(peer);
        }

        Ok(())
    }

    /// Answer a Data/PS-Poll frame from a station that mac80211 does not
    /// consider associated, as reference AP's ieee802_11_rx_from_unknown() does.
    ///
    /// The typical sender survived an AP restart or a kernel station loss and
    /// still believes it is associated. A PMF client ignores the unprotected
    /// startup broadcast Deauth; reason 7 addressed to it starts its SA Query,
    /// which cannot be answered without the old keys, so it rejoins promptly
    /// instead of sitting on a dead association until its own timeout.
    fn reject_class3_frame(&mut self, peer: Mac) {
        if peer[0] & 0x01 != 0
            || peer == [0; 6]
            || peer == self.bssid
            || peer == self.ap.mld_mac
            || self
                .topology
                .links
                .values()
                .any(|(link_mac, _)| *link_mac == peer)
        {
            return;
        }
        // Any protocol state means the client is joining (or the event raced
        // a fresh association); the join's own timers own recovery there and
        // an unsolicited Deauth would abort it. The reference AP likewise
        // ignores a station whose Association Response awaits TX status.
        if self.ap.station_link_for_peer(&peer).is_some()
            || self.stations.pending_assoc.contains_key(&peer)
        {
            return;
        }
        let now = Instant::now();
        self.class3_deauths
            .retain(|_, sent| now.duration_since(*sent) < CLASS3_DEAUTH_INTERVAL);
        if self.class3_deauths.contains_key(&peer) {
            return;
        }
        self.class3_deauths.insert(peer, now);

        // The event names no link. A legacy client listens only on the link it
        // believes it is associated with, so use its last known link and
        // otherwise address every affiliated link.
        let targets: Vec<(Mac, u32, Option<u8>)> = if !self.ap.mld {
            vec![(self.bssid, self.topology.frequency, None)]
        } else {
            let known = self
                .topology
                .station_links
                .get(&peer)
                .and_then(|link_id| self.topology.links.get_key_value(link_id));
            let mut links: Vec<(&u8, &(Mac, u32))> = match known {
                Some(link) => vec![link],
                None => self.topology.links.iter().collect(),
            };
            links.sort_unstable_by_key(|(link_id, _)| **link_id);
            links
                .into_iter()
                .map(|(link_id, (link_mac, frequency))| (*link_mac, *frequency, Some(*link_id)))
                .collect()
        };
        for &(bssid, frequency, link_id) in &targets {
            let deauth =
                dot11::build_deauth(&bssid, &peer, WLAN_REASON_CLASS3_FRAME_FROM_NONASSOC_STA);
            nl_send_mgmt(
                &mut self.io.events,
                self.io.family,
                self.topology.wdev,
                frequency,
                &deauth,
                link_id,
            );
        }
        eprintln!(
            "netlink AP: class-3 frame from nonassociated {}; sent Deauth reason {} on links {:?}",
            crate::util::bytes_to_mac(&peer),
            WLAN_REASON_CLASS3_FRAME_FROM_NONASSOC_STA,
            targets
                .iter()
                .map(|(_, _, link_id)| *link_id)
                .collect::<Vec<_>>(),
        );
    }

    pub(super) fn release_stalled_association(&mut self) {
        // A few real drivers occasionally lose the Association Response
        // TX-status event even though the response reached the client. Holding
        // m1 forever in that case makes every core retry replace the same held
        // frame, then ends in a message-1 timeout without transmitting any of
        // them. After a bounded grace, release the newest held frame. If the
        // Association Response truly was lost, the station ignores m1 and
        // retries association; it still cannot be authorized without valid
        // m2/m4 MICs.
        let now = Instant::now();
        let stalled_assoc: Vec<[u8; 6]> = self
            .stations
            .pending_assoc
            .iter()
            .filter(|(_, pending)| now.duration_since(pending.sent_at) >= ASSOC_TX_STATUS_GRACE)
            .map(|(sta, _)| *sta)
            .collect();
        for sta in stalled_assoc {
            self.stations.pending_assoc.remove(&sta);
            let core_sta = self.ap.station_link_for_peer(&sta).unwrap_or(sta);
            eprintln!(
                "netlink AP: ASSOC-RESP TX-STATUS missing for {}; finalizing association after {} ms",
                crate::util::bytes_to_mac(&sta),
                ASSOC_TX_STATUS_GRACE.as_millis(),
            );
            if !finalize_successful_association(
                &mut self.io,
                &mut self.ap,
                &self.topology,
                &mut self.group_keys,
                &mut self.vlans,
                &mut self.stations,
                sta,
            ) {
                continue;
            }
            if let Some(frame) = self.stations.held_eapol.remove(&sta) {
                self.ap.note_eapol_transmitted(&core_sta);
                let released = crate::ap::Outgoing {
                    frames: vec![frame],
                    to_network: Vec::new(),
                };
                route_outputs(
                    &mut self.io,
                    &released,
                    &mut self.stations,
                    &mut self.group_keys,
                    &mut self.vlans,
                    &mut self.ap,
                    RouteEnvironment {
                        topology: &self.topology,
                        notifier: self.notifier.as_ref(),
                    },
                );
            }
        }
    }

    pub(super) fn tick_protocol(&mut self) {
        // Handshake-reliability maintenance: retransmit pending EAPOL m1/m3
        // whose m2/m4 was lost, and deauth a station whose 4-way times out. The
        // recv() above blocks for at most 20 ms, so timer granularity stays close
        // to the reference event loop's 100-ms first EAPOL retry.
        let tick_out = self.ap.tick();
        if !tick_out.frames.is_empty() {
            route_outputs(
                &mut self.io,
                &tick_out,
                &mut self.stations,
                &mut self.group_keys,
                &mut self.vlans,
                &mut self.ap,
                RouteEnvironment {
                    topology: &self.topology,
                    notifier: self.notifier.as_ref(),
                },
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::may_update_mld_station_route;
    use crate::frames::{
        FC_PROTECTED, SUBTYPE_ACTION, SUBTYPE_ASSOC_REQ, SUBTYPE_AUTH, SUBTYPE_PROBE_REQ,
        SUBTYPE_REASSOC_REQ,
    };

    fn unprotected(subtype: u8) -> [u8; 2] {
        [subtype << 4, 0]
    }

    #[test]
    fn only_authenticated_management_can_move_an_established_pmf_route() {
        assert!(!may_update_mld_station_route(
            unprotected(SUBTYPE_AUTH),
            true
        ));
        assert!(may_update_mld_station_route(
            [SUBTYPE_ACTION << 4, FC_PROTECTED],
            true,
        ));
        assert!(may_update_mld_station_route(
            unprotected(SUBTYPE_AUTH),
            false
        ));
    }

    #[test]
    fn only_join_requests_select_an_unprotected_route() {
        // A scanning client probes partner links; that must not redirect the
        // Authentication/Association Responses and EAPOL of its actual join.
        assert!(!may_update_mld_station_route(
            unprotected(SUBTYPE_PROBE_REQ),
            false
        ));
        assert!(!may_update_mld_station_route(
            unprotected(SUBTYPE_ACTION),
            false
        ));
        for subtype in [SUBTYPE_AUTH, SUBTYPE_ASSOC_REQ, SUBTYPE_REASSOC_REQ] {
            assert!(may_update_mld_station_route(unprotected(subtype), false));
        }
    }
}
