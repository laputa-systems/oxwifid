//! Top-level receive dispatch plus probe and open-authentication handling.

use super::*;

/// Which component verified/decrypted a protected management frame.
#[derive(Clone, Copy)]
pub(crate) enum ManagementRx {
    /// Monitor/raw-frame mode: the protocol engine verifies the MIC and PN.
    Userspace,
    /// nl80211 mode: mac80211 already verified, replay-checked, and decrypted
    /// the body while retaining the Protected bit in the 802.11 header.
    #[cfg(target_os = "linux")]
    Kernel,
}

impl Ap {
    /// Process one received frame (radiotap-prefixed) and return what to do.
    pub fn handle_incoming(&mut self, radiotap_frame: &[u8]) -> Outgoing {
        self.handle_incoming_from(radiotap_frame, ManagementRx::Userspace)
    }

    /// Process an nl80211-delivered frame.
    ///
    /// This is deliberately a separate transport boundary: treating a
    /// kernel-decrypted robust frame as raw CCMP would parse its plaintext
    /// action/reason bytes as a CCMP header and drop every PMF exchange.
    #[cfg(target_os = "linux")]
    pub(crate) fn handle_kernel_incoming(&mut self, radiotap_frame: &[u8]) -> Outgoing {
        self.handle_incoming_from(radiotap_frame, ManagementRx::Kernel)
    }

    fn handle_incoming_from(
        &mut self,
        radiotap_frame: &[u8],
        management_rx: ManagementRx,
    ) -> Outgoing {
        let mut out = Outgoing::default();
        if dot11::radiotap_bad_fcs(radiotap_frame) {
            return out;
        }
        let Some(body) = dot11::strip_radiotap(radiotap_frame) else {
            return out;
        };
        let Some(frame) = dot11::Dot11::parse(body) else {
            return out;
        };

        // Address filter (recv_pkt): only accept frames addressed to us, or
        // group-addressed frames from someone else.
        let a1 = frame.addr1;
        if a1 != self.mac {
            if is_multicast(&a1) || is_broadcast(&a1) {
                if frame.addr2 == self.mac {
                    return out;
                }
            } else {
                return out;
            }
        }

        // Resolve peer ownership once, before protocol dispatch. Keep `frame`
        // unchanged: its link addresses are authenticated CCMP/GCMP inputs in
        // userspace mode, while `sta` is the one association record that owns
        // every address of a non-AP MLD. Netlink and raw/iface therefore apply
        // exactly the same station identity rules without rewriting wire data.
        let sta = self
            .station_link_for_peer(&frame.addr2)
            .unwrap_or(frame.addr2);

        // Inactivity timer: a frame from any MLD alias refreshes its owner.
        if let Some(s) = self.stations.get_mut(&sta) {
            s.last_activity = Instant::now();
        }

        // Encrypted uplink data (to-DS + protected) goes through the decrypt +
        // replay path FIRST: a protected frame must never be treated as a
        // plaintext EAPOL by `is_eapol()` (whose LLC/SNAP match an attacker
        // could otherwise force with a crafted CCMP packet number).
        if frame.frame_type() == dot11::TYPE_DATA && frame.protected() {
            if frame.to_ds() {
                self.handle_data_uplink(&frame, sta, &mut out);
            }
            return out;
        }

        // EAPOL is only accepted unprotected here — the 4-way handshake (msg 2/4)
        // runs before the PTK is installed.
        if frame.is_eapol() {
            self.handle_eapol(&frame, sta, &mut out);
            return out;
        }

        // Management frames
        if frame.frame_type() == dot11::TYPE_MGMT {
            match frame.subtype() {
                dot11::SUBTYPE_PROBE_REQ => self.handle_probe_req(&frame, &mut out),
                dot11::SUBTYPE_AUTH => self.handle_auth_req(&frame, sta, &mut out),
                dot11::SUBTYPE_ASSOC_REQ | dot11::SUBTYPE_REASSOC_REQ => {
                    self.handle_assoc_req(&frame, sta, &mut out)
                }
                dot11::SUBTYPE_DEAUTH | dot11::SUBTYPE_DISASSOC => {
                    self.handle_robust_mgmt(&frame, sta, management_rx)
                }
                dot11::SUBTYPE_ACTION => self.handle_action(&frame, sta, management_rx, &mut out),
                _ => {}
            }
        }
        out
    }

    pub(super) fn handle_probe_req(&mut self, frame: &dot11::Dot11, out: &mut Outgoing) {
        let ssid = dot11::find_ssid(&frame.body);
        match ssid {
            Some(s) if s.is_empty() => {
                // empty SSID -> respond with our primary SSID
                self.send_probe_resp(&frame.addr2, out);
            }
            Some(s) if s == self.ssid => {
                self.send_probe_resp(&frame.addr2, out);
            }
            _ => {}
        }
    }

    pub(super) fn send_probe_resp(&mut self, dst: &[u8; 6], out: &mut Outgoing) {
        // The response must describe the link the probe request arrived on: its
        // channel/band IEs, its own MLE Link ID, and an RNR naming its
        // PARTNERS. Answering a partner link's probe with the association
        // link's content contradicts that link's beacon, and an MLO client
        // then falls back to a single-link association.
        let (link_id, link_mac, channel, width, band6) =
            match self.mgmt_rx_link.filter(|_| self.mld).and_then(|lid| {
                self.active_mld_links()
                    .into_iter()
                    .find(|link| link.link_id == lid)
            }) {
                Some(link) => (link.link_id, link.mac, link.channel, link.width, link.band6),
                None => (
                    self.link_id,
                    self.mac,
                    self.channel,
                    self.channel_width,
                    self.band6,
                ),
            };
        let sc = self.next_sc();
        let ts = self.current_timestamp();
        let mut frame = dot11::build_probe_resp(
            &link_mac,
            dst,
            &self.ssid,
            channel,
            ts,
            sc,
            &self.advertised_security_tail(),
            &self.country,
            width,
            band6,
            self.wmm,
            self.phy_mode,
            self.punct,
        );
        if self.beacon_prot {
            dot11::enable_beacon_protection_capability(&mut frame[36..]);
        }
        if self.mld {
            frame.extend_from_slice(&self.mld_rnr_for(link_id));
            let info = self.mld_link_info_for(link_id);
            frame.extend_from_slice(&self.mld_basic_element(link_id, &info));
            frame.extend_from_slice(&self.mld_tid_to_link_element());
        }
        out.tx(frame);
    }

    pub(super) fn handle_auth_req(
        &mut self,
        frame: &dot11::Dot11,
        sta: [u8; 6],
        out: &mut Outgoing,
    ) {
        if frame.addr1 != self.mac {
            return;
        }
        let Some(auth) = dot11::parse_auth(&frame.body) else {
            return;
        };
        let now = Instant::now();
        if !self.allow_auth_request(sta, now) {
            return;
        }

        // An Authentication frame is never integrity-protected — it predates the
        // keys — so anyone can forge one carrying an associated station's
        // address. If that station already holds a PMF association, this frame
        // must not be allowed to disturb it: the open-system path below zeroizes
        // its PTK and clears `associated`, and the SAE path replaces its PMK and
        // clears `sae_confirmed` (after which `handle_assoc_req` refuses every
        // future association). Either one is the deauthentication primitive PMF
        // is meant to eliminate, and the SA Query the (Re)Association path
        // already performs is worthless if the same teardown is reachable one
        // frame type over. Keep the session and challenge the peer instead.
        if self.pmf_session_protected(&sta) {
            self.sa_query_challenge(&sta, out);
            return;
        }

        // WPA3-SAE authentication (algorithm 3)
        if auth.algo == dot11::AUTH_ALG_SAE {
            if self.sae_enabled {
                self.handle_sae_auth(&sta, auth.seq, auth.status, auth.payload, out);
            }
            return;
        }

        // A SAE AP still accepts open-system Authentication, because WPA3-SAE
        // *PMKSA caching* (fast reconnect) skips a fresh SAE exchange and does
        // open-auth followed by (Re)Association carrying the cached PMKID — a
        // client that already ran SAE once (e.g. reconnecting after a link
        // glitch) uses exactly this path. Rejecting open-auth here (status 13)
        // breaks that reconnect and loops the STA in AUTHENTICATING. The
        // anti-downgrade guarantee is preserved at *association*: a SAE/OWE-only
        // AP rejects an assoc with no SAE/OWE/cached PMK (see `handle_assoc_req`),
        // so an open-auth station that has no valid PMKID never reaches a 4-way
        // and can never fall back to the bare PSK path.

        // Open-system authentication (algorithm 0) -- WPA2/PSK, or SAE PMKSA reconnect
        let retransmit = self
            .stations
            .get(&sta)
            .and_then(|entry| entry.last_auth)
            .is_some_and(|last_auth| now.duration_since(last_auth) < BACKOFF);
        if crate::util::netlink_debug_enabled() {
            let entry = self.stations.get(&sta);
            eprintln!(
                "AP: AUTH-REQ sta={} retransmit={retransmit} anonce_set={} associated={} eapol_ready={}",
                crate::util::bytes_to_mac(&sta),
                entry.is_some_and(|entry| entry.anonce.is_some()),
                entry.is_some_and(|entry| entry.associated),
                entry.is_some_and(|entry| entry.eapol_ready),
            );
        }
        if !retransmit {
            self.disconnect(&sta, 0);
            let mut entry = Station::new(sta);
            entry.last_auth = Some(now);
            self.stations.insert(sta, entry);
        }

        // recv_pkt resets the sequence counter on auth
        self.sc = -1;
        let sc = self.next_sc();
        let auth = dot11::build_auth(&self.mac, &sta, sc);
        out.tx(auth);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn protected_mld_ap() -> (Ap, [u8; 6], [u8; 6], [u8; 6]) {
        let ap_mac = [0x02, 0, 0, 0, 0x10, 1];
        let sta = [0x02, 0, 0, 0, 0x50, 1];
        let sta_mld = [0x02, 0, 0, 0, 0x50, 0];
        let partner = [0x02, 0, 0, 0, 0x50, 2];
        let mut ap = Ap::new("identity-test", "device-password", ap_mac, 1);
        ap.mld = true;
        ap.mld_mac = [0x02, 0, 0, 0, 0x10, 0];

        let mut station = Station::new(sta);
        station.associated = true;
        station.pmf = true;
        station.tk = [0x44; 16];
        station.pairwise_tk[..16].copy_from_slice(&station.tk);
        station.client_mld_mac = Some(sta_mld);
        station.client_mld_links = vec![(1, partner)];
        ap.stations.insert(sta, station);
        (ap, sta, sta_mld, partner)
    }

    fn open_auth(ap: &[u8; 6], source: &[u8; 6]) -> Vec<u8> {
        prepend_radiotap(dot11::build_auth_req(ap, source, 0))
    }

    fn assert_contested_session_is_preserved(mut ap: Ap, sta: [u8; 6], alias: [u8; 6]) {
        let before = ap.station_tk(&sta);
        let frame = open_auth(&ap.mac, &alias);
        let out = ap.handle_kernel_incoming(&frame);
        assert!(ap.is_associated(&sta));
        assert_eq!(ap.station_tk(&sta), before);
        assert_eq!(ap.station_macs(), vec![sta]);
        assert_eq!(out.frames.len(), 1);
        let action = dot11::strip_radiotap(&out.frames[0])
            .and_then(dot11::Dot11::parse)
            .expect("SA Query parses");
        assert_eq!(action.subtype(), dot11::SUBTYPE_ACTION);
    }

    #[test]
    fn kernel_dispatch_uses_the_same_mld_owner_as_userspace_dispatch() {
        let (ap, sta, sta_mld, _) = protected_mld_ap();
        assert_contested_session_is_preserved(ap, sta, sta_mld);

        let (ap, sta, _, partner) = protected_mld_ap();
        assert_contested_session_is_preserved(ap, sta, partner);
    }
}
