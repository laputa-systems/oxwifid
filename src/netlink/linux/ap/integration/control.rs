use super::*;

// Runtime control socket, telemetry, and SPR event publication.

impl RadioRuntime {
    pub(in crate::netlink::linux::ap) fn service_control(&mut self) {
        // Control interface: service pending commands (sending any frames they
        // produce, e.g. an admin DEAUTH), then surface AP-STA-* events to the
        // log and to any attached clients.
        if let Some(ctrl) = self.control.as_mut() {
            let ctrl_output = {
                // Cache misses only enqueue work on the telemetry thread.
                let telemetry = std::cell::RefCell::new(&mut self.telemetry);
                let station_info = |mac: &[u8; 6]| {
                    self.vlans.assignment_for(mac).map(|assignment| {
                        let telemetry = telemetry
                            .borrow_mut()
                            .as_mut()
                            .and_then(|worker| worker.get(*mac));
                        crate::control::StationControlInfo {
                            vlan_id: assignment.vlan_id,
                            ifname: assignment.ifname.clone(),
                            telemetry,
                        }
                    })
                };
                ctrl.service(&mut self.ap, &station_info)
            };
            if !ctrl_output.frames.is_empty() {
                let out = crate::ap::Outgoing {
                    frames: ctrl_output.frames,
                    to_network: Vec::new(),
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
            for peer in ctrl_output.test_mld_peers {
                let setup = nl_reset_station(
                    &mut self.io.commands,
                    self.io.family,
                    self.topology.wdev,
                    &peer.mld,
                ) && nl_new_station(
                    &mut self.io.commands,
                    self.io.family,
                    self.topology.wdev,
                    &peer.links[0],
                    Some(&peer.mld),
                    Some(0),
                ) && nl_add_link_station(
                    &mut self.io.commands,
                    self.io.family,
                    self.topology.wdev,
                    &peer.mld,
                    1,
                    &peer.links[1],
                    1,
                    0,
                    0,
                    None,
                    None,
                    None,
                    true,
                    self.topology.capabilities.get(&1),
                    false,
                ) && nl_set_station_assoc(
                    &mut self.io.commands,
                    self.io.family,
                    self.topology.wdev,
                    &peer.links[0],
                    1,
                    0,
                    0,
                    None,
                    Some(&peer.mld),
                    Some(0),
                    None,
                    true,
                    true,
                    self.topology.capabilities.get(&0),
                    true,
                ) && nl_install_key(
                    &mut self.io.commands,
                    self.io.family,
                    KeyInstall::pairwise(
                        self.topology.ifindex,
                        &peer.mld,
                        &peer.tk,
                        WLAN_CIPHER_SUITE_CCMP,
                    ),
                );
                let total_flags =
                    associated_station_flags(0, true, true) | (1u32 << NL80211_STA_FLAG_AUTHORIZED);
                let setup = setup
                    && nl_authorize(
                        &mut self.io.commands,
                        self.io.family,
                        self.topology.wdev,
                        &peer.mld,
                        total_flags,
                    );
                if setup {
                    self.stations.record_associated(peer.links[0], peer.mld);
                    self.stations
                        .set_pairwise_key(&peer.links[0], peer.tk.to_vec());
                    self.stations.mark_authorized(&peer.links[0], total_flags);
                    self.topology.station_links.insert(peer.links[0], 0);
                    self.topology.station_links.insert(peer.links[1], 1);
                    self.topology.station_links.insert(peer.mld, 0);
                    eprintln!(
                        "netlink AP: TEST_MLD_PEER ready mld={} link0={} link1={}",
                        crate::util::bytes_to_mac(&peer.mld),
                        crate::util::bytes_to_mac(&peer.links[0]),
                        crate::util::bytes_to_mac(&peer.links[1]),
                    );
                } else {
                    eprintln!(
                        "netlink AP: TEST_MLD_PEER failed mld={}",
                        crate::util::bytes_to_mac(&peer.mld),
                    );
                }
            }
            for (link_id, frame) in ctrl_output.test_mgmt {
                let Some((_, frequency)) = self.topology.links.get(&link_id) else {
                    eprintln!("netlink AP: TEST_MGMT_TX rejected unknown link_id={link_id}");
                    continue;
                };
                let seq = self.io.commands.next_seq();
                let message = management_message(
                    self.io.family,
                    seq,
                    self.topology.wdev,
                    *frequency,
                    &frame,
                    Some(link_id),
                );
                match self.io.commands.request_ack(message) {
                    Ok(()) => eprintln!(
                        "netlink AP: TEST_MGMT_TX accepted link_id={link_id} frequency={frequency} len={}",
                        frame.len()
                    ),
                    Err(error) => eprintln!(
                        "netlink AP: TEST_MGMT_TX rejected link_id={link_id} frequency={frequency} len={} error={error}",
                        frame.len()
                    ),
                }
            }
        }
    }

    pub(in crate::netlink::linux::ap) fn publish_events(&mut self) {
        for ev in self.ap.drain_events() {
            if let crate::ap::ApEvent::Disconnected { mac, .. } = &ev {
                let core_sta = self
                    .ap
                    .station_link_for_peer(mac)
                    .or_else(|| self.vlans.core_key_for(mac))
                    .or_else(|| self.stations.owner_for_kernel_address(mac))
                    .unwrap_or(*mac);
                self.stations.begin_retirement(core_sta);
                self.vlans
                    .begin_retirement(&core_sta, Instant::now() + VLAN_EVENT_GRACE);
            }
            // reference AP adds `vlanid` (no underscore) to the connect event. SPR's
            // action script ignores that extra argv today and synchronously asks
            // `STA <mac>` for `vlan_id`, which the control responder above serves.
            let line = match &ev {
                crate::ap::ApEvent::Connected { mac } => match self.vlans.assignment_for(mac) {
                    Some(assignment) => {
                        format!("{} vlanid={}", ev.to_line(), assignment.vlan_id)
                    }
                    None => ev.to_line(),
                },
                _ => ev.to_line(),
            };
            eprintln!("{line}");
            if let Some(ctrl) = self.control.as_mut() {
                ctrl.broadcast(&line);
            }
            if let Some(notifier) = self.notifier.as_ref() {
                use crate::ap::ApEvent;
                use crate::spr::SprEvent;

                let mac = match &ev {
                    ApEvent::Connected { mac }
                    | ApEvent::Disconnected { mac, .. }
                    | ApEvent::AuthFailed { mac, .. } => mac,
                };
                let iface = self
                    .vlans
                    .assignment_for(mac)
                    .map(|assignment| assignment.ifname.clone())
                    .unwrap_or_else(|| self.vlans.base_iface.clone());
                let helper_prepared = matches!(&ev, ApEvent::Connected { .. })
                    && self
                        .vlans
                        .assignment_for(mac)
                        .is_some_and(|assignment| assignment.data_path_prepared);
                let mac = crate::util::bytes_to_mac(mac);
                let spr_event = match &ev {
                    ApEvent::Connected { .. } => Some(SprEvent::Connected { iface, mac }),
                    ApEvent::Disconnected { .. } => Some(SprEvent::Disconnected { iface, mac }),
                    ApEvent::AuthFailed { kind, .. } => SprEvent::auth_failure(iface, mac, *kind),
                };
                if let Some(event) = spr_event {
                    if helper_prepared {
                        notifier.notify_without_dhcp_helper(event);
                    } else {
                        notifier.notify(event);
                    }
                }
            }
        }
    }
}
