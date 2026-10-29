//! Association validation, station negotiation, and initial EAPOL dispatch.

use super::*;

impl Ap {
    pub(super) fn handle_assoc_req(
        &mut self,
        frame: &dot11::Dot11,
        sta: [u8; 6],
        out: &mut Outgoing,
    ) {
        if frame.addr1 != self.mac {
            return;
        }
        let reassoc = frame.subtype() == dot11::SUBTYPE_REASSOC_REQ;
        // File parsing/PBKDF2 for a requested reload runs off-thread. Do not
        // authenticate a new association against the superseded database while
        // that work is in progress.
        if self.credential_reload_pending {
            self.reject_assoc(&sta, reassoc, out);
            return;
        }
        let request_time = Instant::now();
        if !self.allow_assoc_request(sta, request_time) {
            return;
        }

        // PMF SA Query takes precedence over parsing a repeated association
        // request: the frame may be spoofed and intentionally malformed. Do not
        // let it overwrite station state or turn the required status-30 comeback
        // into a negotiation error.
        if self.pmf_session_protected(&sta) {
            let sc = self.next_sc();
            out.tx(dot11::build_assoc_resp_comeback(&self.mac, &sta, 1000, sc));
            self.sa_query_challenge(&sta, out);
            return;
        }

        let ie_off = if reassoc { 10 } else { 4 };
        let Some(assoc_ies) = frame.body.get(ie_off..) else {
            self.reject_assoc_status(&sta, reassoc, dot11::STATUS_INVALID_IE, out);
            return;
        };
        let assoc_rsn = match dot11::find_ie_strict(assoc_ies, 48) {
            Ok(Some(rsn)) => rsn,
            _ => {
                self.reject_assoc_status(&sta, reassoc, dot11::STATUS_INVALID_IE, out);
                return;
            }
        };
        let supported_pairwise = self.pairwise_ciphers();
        let selected_pairwise = match dot11::negotiate_assoc_pairwise_cipher(
            assoc_rsn,
            self.security_mode(),
            &supported_pairwise,
        ) {
            Ok(cipher) => cipher,
            Err(status) => {
                self.reject_assoc_status(&sta, reassoc, status, out);
                return;
            }
        };
        let requests_sae = dot11::rsn_has_akm(assoc_rsn, 8);
        let requests_pmf = dot11::rsn_has_mfpc(assoc_rsn);
        let transition_mode = self.security_mode() == dot11::SecurityMode::Transition;
        // On a BSS offering both PSK AKMs, the station's association RSNE says
        // which one it selected. AKM 6 (PSK-SHA256) shares WPA3's SHA-256 key
        // hierarchy but negotiates no management-frame protection, so it sets
        // `sha256` without setting `pmf`. Computed here (before the station is
        // mutably borrowed) and applied unconditionally, so a station that
        // previously selected AKM 6 and now selects AKM 2 is keyed with SHA-1
        // rather than keeping a stale hierarchy.
        let selects_psk_sha256 = match self.security_mode() {
            dot11::SecurityMode::Wpa2PskSha256 => Some(dot11::rsn_has_akm(assoc_rsn, 6)),
            dot11::SecurityMode::Transition if !requests_sae => {
                Some(dot11::rsn_has_akm(assoc_rsn, 6))
            }
            _ => None,
        };
        if requests_sae {
            let sae_h2e = self
                .stations
                .get(&sta)
                .is_some_and(|station| station.sae_h2e);
            match (sae_h2e, dot11::find_ie_consistent(assoc_ies, 0xf4)) {
                (true, Ok(Some(rsnxe))) if dot11::rsnxe_has_sae_h2e(rsnxe) => {}
                (false, Ok(_)) => {}
                _ => {
                    self.reject_assoc_status(&sta, reassoc, dot11::STATUS_INVALID_IE, out);
                    return;
                }
            }
        }
        let mld_assoc = if self.mld {
            let client_mld = dot11::parse_mld_mac(assoc_ies);
            if dot11::has_basic_multi_link_element(assoc_ies) && client_mld.is_none() {
                self.reject_assoc_status(&sta, reassoc, dot11::STATUS_INVALID_IE, out);
                return;
            }
            if let Some(client_mld) = client_mld {
                let sae_mld = self.stations.get(&sta).and_then(|s| s.client_mld_mac);
                if sae_mld.map(|prev| prev != client_mld).unwrap_or(false) {
                    self.reject_assoc(&sta, reassoc, out);
                    return;
                }
                let Some(links) = self.validate_mld_assoc_links(&sta, &client_mld, assoc_ies)
                else {
                    self.reject_assoc(&sta, reassoc, out);
                    return;
                };
                Some((client_mld, links))
            } else {
                None
            }
        } else {
            None
        };

        // Fingerprint the client from its association characteristics (for the
        // failure log), and note whether it negotiated WMM (the IE block starts
        // after the fixed fields: 4 bytes for Assoc, 10 for Reassoc).
        let ap_wmm = self.wmm;
        let client_wmm = frame.body.len() > ie_off && dot11::has_wmm_ie(&frame.body[ie_off..]);
        // The link this station associated on (borrowed before the mutable
        // station borrow below), stored so the m3 can key every held link.
        let assoc_link_for_station = self.association_link_id();
        {
            let s = self
                .stations
                .entry(sta)
                .or_insert_with(|| Station::new(sta));
            s.traits = crate::failures::client_traits(&frame.body);
            s.wmm = ap_wmm && client_wmm;
            if frame.body.len() >= 4 {
                s.capability = u16::from_le_bytes([frame.body[0], frame.body[1]]);
                s.listen_interval = u16::from_le_bytes([frame.body[2], frame.body[3]]);
            }
            // Remember the station's capability IEs (HT/VHT/HE/rates) so the
            // netlink station setup can hand them to the driver for rate control.
            s.assoc_ies = frame.body.get(ie_off..).unwrap_or(&[]).to_vec();
            s.pairwise_cipher = selected_pairwise;
            if let Some(psk_sha256) = selects_psk_sha256 {
                s.sha256 = psk_sha256;
                s.psk_sha256 = psk_sha256;
                s.owe = false;
                s.pmf = false;
            }
            // A transition BSS advertises PMF as optional. A WPA2/PSK station
            // with ieee80211w=1 selects it by setting MFPC in its Association
            // RSNE, so remember that per-station negotiation: M3 must carry the
            // IGTK and the kernel station must be marked MFP. Legacy WPA2
            // stations omit MFPC and remain non-PMF on the same BSS.
            if transition_mode {
                s.pmf = requests_pmf;
            }
            // Every station on an AP MLD has an association link, including a
            // legacy non-MLD WPA2 client. Its PTK uses that link's BSSID rather
            // than the AP MLD address or the canonical link-0 address.
            s.assoc_link_id = self.mld.then_some(assoc_link_for_station);
            if let Some((client_mld, links)) = mld_assoc.as_ref() {
                s.client_mld_mac = Some(*client_mld);
                s.client_mld_links = links.clone();
            }
        }
        if crate::util::netlink_debug_enabled() {
            let ies = frame.body.get(ie_off..).unwrap_or(&[]);
            let ml = dot11::parse_mld_mac(ies);
            let rsn_hex: String = dot11::find_ie(ies, 48)
                .map(|r| r.iter().map(|b| format!("{b:02x}")).collect())
                .unwrap_or_default();
            eprintln!(
                "AP: DBG-ASSOC sta={} has_ml_element={} client_mld={:?} rsn={}",
                crate::util::bytes_to_mac(&sta),
                ml.is_some(),
                ml.map(|m| crate::util::bytes_to_mac(&m)),
                rsn_hex
            );
        }
        if let Some((client_mld, links)) = mld_assoc {
            eprintln!(
                "AP: MLD association sta={} mld={} requested_links={}",
                crate::util::bytes_to_mac(&sta),
                crate::util::bytes_to_mac(&client_mld),
                links
                    .iter()
                    .map(|(link_id, mac)| format!("{}:{}", link_id, crate::util::bytes_to_mac(mac)))
                    .collect::<Vec<_>>()
                    .join(",")
            );
        }

        // A station that began SAE must have a *verified* confirm before it may
        // associate — otherwise the mutual authentication is incomplete and we'd
        // derive a PTK from an unconfirmed PMK. (The anti-downgrade check that a
        // WPA3-only AP doesn't fall back to the PSK 4-way lives in `handle_eapol`,
        // so PMKSA fast-reconnect — which skips SAE with a cached PMK — still works.)
        if let Some(s) = self.stations.get(&sta) {
            if s.sae.is_some() && !s.sae_confirmed {
                eprintln!(
                    "AP: association from {} deferred because SAE confirm is not complete",
                    crate::util::bytes_to_mac(&sta),
                );
                return;
            }
        }

        let now = request_time;
        {
            let entry = self
                .stations
                .entry(sta)
                .or_insert_with(|| Station::new(sta));
            if let Some(t) = entry.last_assoc {
                if now.duration_since(t) < BACKOFF {
                    return;
                }
            }
            entry.last_assoc = Some(now);
        }

        // PMKSA caching: if the (re)assoc request carries a PMKID we have cached,
        // skip a fresh SAE exchange and run the 4-way with the cached PMK.
        let requested_pmkids = dot11::parse_rsn_pmkids(assoc_rsn).unwrap_or_default();
        let requested_pmksa = !requested_pmkids.is_empty();
        let pmksa_identity = self
            .stations
            .get(&sta)
            .and_then(|s| s.client_mld_mac)
            .unwrap_or(sta);
        self.expire_pmksa();
        for pmkid in requested_pmkids {
            if let Some(entry) = self.pmksa_cache.get(&(pmkid, pmksa_identity)) {
                let pmk = entry.pmk;
                let sha256 = entry.sha256;
                if let Some(s) = self.stations.get_mut(&sta) {
                    s.set_pmk(Some(pmk));
                    s.sha256 = sha256;
                    // Only SAE/OWE exchanges are cached, and both mandate PMF.
                    s.pmf = sha256;
                }
                break;
            }
        }

        // Match reference AP/802.11 PMKSA fallback: an SAE station that open-auths
        // with a PMKID the AP no longer knows must receive status 53. A generic
        // failure leaves Apple clients retrying that stale PMKID indefinitely;
        // INVALID_PMKID tells them to discard it and perform full SAE again.
        // A PMK already established by a fresh SAE exchange remains valid even
        // if that association happens to include an unknown PMKID.
        if requests_sae
            && requested_pmksa
            && self
                .stations
                .get(&sta)
                .map(|s| s.pmk.is_none())
                .unwrap_or(true)
        {
            // Status 53 explicitly tells the peer to discard the stale PMKSA
            // and immediately retry with a full SAE exchange. Do not let this
            // rejected request's association backoff suppress the fresh
            // post-SAE Association Request; fast clients can complete SAE well
            // inside BACKOFF and would otherwise lose their first valid retry.
            if let Some(station) = self.stations.get_mut(&sta) {
                station.last_assoc = None;
            }
            let sc = self.next_sc();
            out.tx(dot11::build_assoc_resp_reject(
                &self.mac,
                &sta,
                dot11::STATUS_INVALID_PMKID,
                if reassoc {
                    dot11::SUBTYPE_REASSOC_RESP
                } else {
                    dot11::SUBTYPE_ASSOC_RESP
                },
                sc,
            ));
            return;
        }

        // OWE: if the (re)assoc request carries a DH Parameter element, run the
        // Diffie-Hellman exchange and key the 4-way with the resulting PMK.
        let mut owe_dh_resp: Option<Vec<u8>> = None;
        if self.owe && frame.body.len() > 4 {
            if let Some((group, sta_pub)) = dot11::parse_dh_param(&frame.body[4..]) {
                if group != 19 {
                    self.reject_assoc_status(
                        &sta,
                        reassoc,
                        dot11::STATUS_FINITE_CYCLIC_GROUP_NOT_SUPPORTED,
                        out,
                    );
                    return;
                }
                let (ap_priv, ap_pub) = sae::owe_keypair();
                if let Some((pmk, _pmkid)) =
                    sae::owe_derive(&ap_priv, &sta_pub, &sta_pub, &ap_pub, group)
                {
                    if let Some(s) = self.stations.get_mut(&sta) {
                        s.set_pmk(Some(pmk));
                        s.sha256 = true;
                        s.owe = true; // OWE uses the HMAC-SHA256 EAPOL MIC
                        s.psk_sha256 = false;
                        s.pmf = true; // OWE negotiates mandatory PMF
                    }
                    owe_dh_resp = Some(dot11::build_dh_param_element(group, &ap_pub));
                }
            }
        }

        let resp_subtype = if reassoc {
            0x03
        } else {
            dot11::SUBTYPE_ASSOC_RESP
        };

        // Anti-downgrade: a WPA3-SAE-only or OWE-only AP must not associate a
        // station that has no SAE/OWE/cached PMK — otherwise it would fall back
        // to the bare PSK 4-way (`self.pmk`), defeating WPA3/OWE and exposing the
        // password to offline attack. SAE sets `pmk` at auth; OWE sets it from the
        // DH element above (so an OWE assoc that *omits* the DH Parameter element
        // leaves `pmk` unset and is rejected here, never falling back to the PSK
        // 4-way); PMKSA fast-reconnect sets it from the cache. A station that did
        // none of those is denied with status 1. Transition/WPA2 modes intentionally
        // still allow the PSK path.
        if matches!(
            self.security_mode(),
            dot11::SecurityMode::Wpa3Sae | dot11::SecurityMode::Owe
        ) && self
            .stations
            .get(&sta)
            .map(|s| s.pmk.is_none())
            .unwrap_or(true)
        {
            let sc = self.next_sc();
            out.tx(dot11::build_assoc_resp_reject(
                &self.mac,
                &sta,
                dot11::STATUS_UNSPECIFIED_FAILURE,
                resp_subtype,
                sc,
            ));
            return;
        }

        let aid = self.next_aid();
        let sc = self.next_sc();
        // Build the response in the association link's context (its channel, band, and width)
        let (resp_mac, resp_channel, resp_width, resp_band6) = match self.association_link() {
            Some(link) => (link.mac, link.channel, link.width, link.band6),
            None => (self.mac, self.channel, self.channel_width, self.band6),
        };
        let mut assoc = dot11::build_assoc_resp(
            &resp_mac,
            &sta,
            &self.ssid,
            resp_channel,
            aid,
            sc,
            resp_subtype,
            &self.country,
            resp_width,
            resp_band6,
            self.wmm,
            self.phy_mode,
            self.punct,
        );
        if self.beacon_prot {
            // Association Response fixed fields are Capability, Status and AID.
            dot11::enable_beacon_protection_capability(&mut assoc[30..]);
        }
        // Advertise a BSS Max Idle Period (~300 s) so the STA sends keep-alives.
        assoc.extend_from_slice(&dot11::bss_max_idle_element(300));
        // 802.11be MLD: echo our Basic Multi-Link element to an MLD station so it
        // completes the MLD (re)association.
        if self.mld
            && self
                .stations
                .get(&sta)
                .map(|s| s.client_mld_mac.is_some())
                .unwrap_or(false)
        {
            let requested = self
                .stations
                .get(&sta)
                .map(|s| s.client_mld_links.as_slice())
                .unwrap_or(&[]);
            let info = self.mld_assoc_link_info_for(requested);
            // The MLE must claim the link the client associated on as its own
            // Link ID; the Per-STA Profiles then describe the partner links.
            assoc.extend_from_slice(&self.mld_basic_element(self.association_link_id(), &info));
            assoc.extend_from_slice(&self.mld_tid_to_link_element());
        }
        if let Some(dh) = owe_dh_resp {
            assoc.extend_from_slice(&dh); // OWE DH Parameter element
        }

        // If the 4-way has already advanced to Message 3 (we verified this STA's
        // m2 and are awaiting m4), a repeated Association Request must NOT regress
        // the handshake back to m1: rebuilding m1 here would replace the cached m3
        // and derive a fresh PTK, so the STA — which already has the PTK from m3 —
        // could never finish. Re-send the Assoc Response and let the pending m3
        // keep retransmitting. (Seen with iPhones, which re-associate aggressively
        // via PMKSA between m2 and m3.)
        let awaiting_m4 = self
            .stations
            .get(&sta)
            .map(|s| s.awaiting_m4 && s.pending_eapol.is_some())
            .unwrap_or(false);
        if awaiting_m4 {
            out.tx(assoc);
            if let Some(m3) = self
                .stations
                .get(&sta)
                .and_then(|s| s.pending_eapol.clone())
            {
                if let Some(s) = self.stations.get_mut(&sta) {
                    s.eapol_tx = Instant::now();
                    s.eapol_retries = 0;
                    s.eapol_acked = false;
                }
                self.arm_eapol_timer(&sta);
                out.frames.push(m3); // already radiotap-prefixed
            }
            return;
        }

        let existing_station = self
            .stations
            .get(&sta)
            .filter(|s| s.eapol_ready)
            .and_then(|s| s.anonce.map(|anonce| (anonce, s.m1_replay)));
        let (anonce, m1_replay) = match existing_station {
            Some(pending) => pending,
            None => (
                self.test_anonce.unwrap_or_else(random_bytes::<32>),
                self.next_eapol_replay(),
            ),
        };
        {
            let entry = self.stations.get_mut(&sta).unwrap();
            entry.anonce = Some(anonce);
            entry.eapol_ready = true;
            entry.eapol_replay = m1_replay;
            entry.m1_replay = m1_replay;
            entry.ptk_candidates.clear();
        }
        let station_mic = self
            .stations
            .get(&sta)
            .map(|s| s.key_mic())
            .unwrap_or(dot11::KeyMic::HmacSha1);
        let m1_sc = self.next_sc();
        let mld_station = self.mld
            && self
                .stations
                .get(&sta)
                .and_then(|s| s.client_mld_mac)
                .is_some();
        let m1 = if mld_station {
            dot11::build_eapol_m1_mld(
                &self.mac,
                &sta,
                &anonce,
                m1_replay,
                m1_sc,
                station_mic,
                &self.mld_mac,
            )
        } else {
            dot11::build_eapol_m1_for_key_length(
                &self.mac,
                &sta,
                &anonce,
                m1_replay,
                m1_sc,
                station_mic,
                selected_pairwise.key_len() as u16,
            )
        };

        // Cache m1 (radiotap-prefixed) so it can be retransmitted if m2 is lost.
        if let Some(entry) = self.stations.get_mut(&sta) {
            entry.pending_eapol = Some(prepend_radiotap(m1.clone()));
            entry.eapol_tx = Instant::now();
            entry.eapol_retries = 0;
            entry.eapol_acked = false;
        }
        self.arm_eapol_timer(&sta);

        if crate::util::netlink_debug_enabled() {
            eprintln!(
                "AP: TX m1 anonce={} sc={m1_sc}",
                anonce
                    .iter()
                    .map(|x| format!("{x:02x}"))
                    .collect::<String>()
            );
        }
        out.tx(assoc);
        out.tx(m1);
    }
}
