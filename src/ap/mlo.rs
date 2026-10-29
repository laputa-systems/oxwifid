//! Multi-Link Operation advertisement, association, and address translation.

use super::*;

impl Ap {
    pub(super) fn mld_link_info_for(&self, link_id: u8) -> Vec<u8> {
        let mut info = Vec::new();
        if !self.mld {
            return info;
        }
        for link in self.active_mld_links() {
            if link.link_id == link_id {
                continue;
            }
            let mut inner = dot11::ap_mld_profile_inner(
                &self.ssid,
                link.channel,
                &self.country,
                link.width,
                link.band6,
                self.wmm,
                self.phy_mode,
                self.security_mode(),
                self.punct,
            );
            if let Some(caps) = self.mld_link_phy_capabilities.get(&link.link_id) {
                // Capability Information occupies the first two bytes.
                dot11::apply_phy_capabilities(&mut inner, 2, caps);
            }
            info.extend_from_slice(&dot11::per_sta_profile(link.link_id, &link.mac, &inner));
        }
        info
    }

    /// Build the Link Info field for an MLO (Re)Association Response. Only
    /// partner links requested by this station are included, and each profile
    /// uses the association-response fixed fields (Capability + Status Code)
    /// rather than the beacon/probe-response shape.
    pub(super) fn mld_assoc_link_info_for(&self, requested: &[(u8, [u8; 6])]) -> Vec<u8> {
        let mut info = Vec::new();
        if !self.mld {
            return info;
        }
        // The reporting link (the one the response is sent on): its element set
        // is what a reported partner profile inherits from. Diffing against it
        // yields the Non-Inheritance list so a cross-band partner does not
        // inherit the reporting link's band-specific elements.
        let reporting_ids = self.association_link().map(|link| {
            dot11::element_id_sets(&dot11::resp_ies(
                &self.ssid,
                link.channel,
                &self.country,
                link.width,
                link.band6,
                self.wmm,
                self.phy_mode,
                &[],
                self.punct,
            ))
        });
        for link in self.active_mld_links() {
            if !requested
                .iter()
                .any(|(requested_link_id, _)| *requested_link_id == link.link_id)
            {
                continue;
            }
            let mut inner = dot11::ap_mld_assoc_profile_inner(
                &self.ssid,
                link.channel,
                &self.country,
                link.width,
                link.band6,
                self.wmm,
                self.phy_mode,
                self.punct,
            );
            if let Some(caps) = self.mld_link_phy_capabilities.get(&link.link_id) {
                // Capability Information + Status Code occupy the first four
                // bytes of an association-response Per-STA Profile.
                dot11::apply_phy_capabilities(&mut inner, 4, caps);
            }
            // Append a Non-Inheritance element for elements the reporting link
            // has but this partner does not (e.g. 5 GHz VHT reported to a 2.4
            // GHz partner), so the client does not inherit them onto this link.
            if let Some((rep_base, rep_ext)) = &reporting_ids {
                let partner = dot11::resp_ies(
                    &self.ssid,
                    link.channel,
                    &self.country,
                    link.width,
                    link.band6,
                    self.wmm,
                    self.phy_mode,
                    &[],
                    self.punct,
                );
                let (p_base, p_ext) = dot11::element_id_sets(&partner);
                inner.extend_from_slice(&dot11::non_inheritance_element(
                    (rep_base, rep_ext),
                    (&p_base, &p_ext),
                ));
            }
            info.extend_from_slice(&dot11::per_sta_profile_assoc(
                link.link_id,
                &link.mac,
                &inner,
                self.bss_change_count,
            ));
        }
        info
    }

    pub(super) fn mld_max_simultaneous_links_minus_one(&self) -> u8 {
        self.active_mld_links().len().saturating_sub(1).min(0x0f) as u8
    }

    /// Apply the AP-mode MLD capabilities reported by the kernel. This mirrors
    /// reference AP: AP transition/padding delays are zeroed, the active-link count
    /// replaces the hardware maximum, unsupported TID-to-link negotiation is
    /// cleared, and link reconfiguration support is advertised.
    pub fn set_mld_driver_capabilities(&mut self, eml: u16, mld: u16) {
        const EMLSR_DELAY_MASKS: u16 = 0x000e | 0x0070;
        self.mld_eml_capability = eml & !EMLSR_DELAY_MASKS;
        self.mld_driver_capability = Some(mld);
    }

    /// Set the driver's capability payloads for one affiliated link.
    pub fn set_mld_link_phy_capabilities(
        &mut self,
        link_id: u8,
        capabilities: dot11::PhyCapabilities,
    ) {
        self.mld_link_phy_capabilities.insert(link_id, capabilities);
    }

    pub(super) fn advertised_mld_capability(&self) -> u16 {
        const MAX_SIMULTANEOUS_LINKS_MASK: u16 = 0x000f;
        const TID_TO_LINK_NEGOTIATION_MASK: u16 = 0x0060;
        const LINK_RECONFIGURATION_SUPPORT: u16 = 0x2000;
        let active = u16::from(self.mld_max_simultaneous_links_minus_one());
        match self.mld_driver_capability {
            Some(driver) => {
                let maximum = driver & MAX_SIMULTANEOUS_LINKS_MASK;
                (driver & !(MAX_SIMULTANEOUS_LINKS_MASK | TID_TO_LINK_NEGOTIATION_MASK))
                    | active.min(maximum)
                    | LINK_RECONFIGURATION_SUPPORT
            }
            None => active,
        }
    }

    pub(super) fn mld_basic_element(&self, link_id: u8, link_info: &[u8]) -> Vec<u8> {
        dot11::multi_link_ap_basic_capabilities(
            &self.mld_mac,
            link_id,
            self.bss_change_count,
            self.mld_eml_capability,
            self.advertised_mld_capability(),
            link_info,
        )
    }

    pub(super) fn mld_tid_to_link_element(&self) -> Vec<u8> {
        self.mld_default_link_mask
            .map(dot11::tid_to_link_mapping_same_set)
            .unwrap_or_default()
    }

    pub(super) fn mld_link_disabled(&self, link_id: u8) -> bool {
        self.mld_default_link_mask
            .is_some_and(|mask| mask & (1u16 << link_id) == 0)
    }

    /// Advertise every other affiliated link using the MLD form of the Reduced
    /// Neighbor Report. reference AP emits this independently of its generic `rnr`
    /// option: it is how a client on (for example) the 5 GHz association link
    /// learns the real 6 GHz BSSID, channel, width-derived operating class and
    /// Link ID before it can include that partner in its association MLE.
    pub(super) fn mld_rnr_for(&self, reporting_link_id: u8) -> Vec<u8> {
        if !self.mld {
            return Vec::new();
        }
        let mut reports = Vec::new();
        for link in self.active_mld_links() {
            if link.link_id == reporting_link_id {
                continue;
            }
            reports.extend_from_slice(&dot11::mld_reduced_neighbor_report_with_disabled(
                &link.mac,
                &self.ssid,
                dot11::operating_class(link.channel, link.width, link.band6),
                link.channel,
                0,
                link.link_id,
                self.bss_change_count,
                self.mld_link_disabled(link.link_id),
            ));
        }
        reports
    }

    pub(super) fn is_valid_peer_mac(mac: &[u8; 6]) -> bool {
        mac.iter().any(|b| *b != 0) && (mac[0] & 0x01 == 0)
    }

    pub(super) fn reject_assoc(&mut self, sta: &[u8; 6], reassoc: bool, out: &mut Outgoing) {
        self.reject_assoc_status(sta, reassoc, dot11::STATUS_UNSPECIFIED_FAILURE, out);
    }

    pub(super) fn reject_assoc_status(
        &mut self,
        sta: &[u8; 6],
        reassoc: bool,
        status: u16,
        out: &mut Outgoing,
    ) {
        let sub = if reassoc {
            0x03
        } else {
            dot11::SUBTYPE_ASSOC_RESP
        };
        let sc = self.next_sc();
        out.tx(dot11::build_assoc_resp_reject(
            &self.mac, sta, status, sub, sc,
        ));
    }

    pub(super) fn peer_mac_in_use_by_other_station(&self, sta: &[u8; 6], mac: &[u8; 6]) -> bool {
        self.stations.iter().any(|(other, s)| {
            other != sta
                && (*other == *mac
                    || s.client_mld_mac.as_ref() == Some(mac)
                    || s.client_mld_links
                        .iter()
                        .any(|(_, link_mac)| link_mac == mac))
        })
    }

    /// Whether `mld` can identify the peer whose association-link address is
    /// `sta`. Authentication learns this identity before Association supplies
    /// the complete link set, so both stages must enforce the same ownership
    /// rule: no peer or AP address may name two protocol objects.
    pub(super) fn peer_mld_identity_available(&self, sta: &[u8; 6], mld: &[u8; 6]) -> bool {
        let is_ap_address = |mac: &[u8; 6]| {
            *mac == self.mld_mac || self.active_mld_links().iter().any(|link| link.mac == *mac)
        };
        Self::is_valid_peer_mac(sta)
            && Self::is_valid_peer_mac(mld)
            && !is_ap_address(sta)
            && !is_ap_address(mld)
            && !self.peer_mac_in_use_by_other_station(sta, mld)
    }

    /// The affiliated link a station actually associated on. A client may
    /// (re)associate on ANY of the AP's links — wpa_supplicant routinely picks
    /// the 5/6 GHz link even when link 0 is 2.4 GHz — so the association link is
    /// the one the (re)assoc frame arrived on (`mgmt_rx_link`, set by the
    /// netlink RX path), not the fixed `self.link_id`. Falls back to `link_id`
    /// outside an MLD frame context (e.g. the raw/stdio transports).
    pub(super) fn association_link_id(&self) -> u8 {
        self.mgmt_rx_link.unwrap_or(self.link_id)
    }

    /// The affiliated link a station associated on, as an [`MldLink`] carrying
    /// that link's channel/band/width/address. The (re)association
    /// response must be built entirely in the association link's BSS context —
    /// its operating channel and HT/VHT/HE/EHT operation elements — not the
    /// fixed anchor link's, or a client that associated on the 5/6 GHz link
    /// rejects a response describing the 2.4 GHz anchor. `None` when not an MLD.
    pub(super) fn association_link(&self) -> Option<MldLink> {
        if !self.mld {
            return None;
        }
        let want = self.association_link_id();
        self.active_mld_links()
            .into_iter()
            .find(|link| link.link_id == want)
    }

    pub(super) fn validate_mld_assoc_links(
        &self,
        sta: &[u8; 6],
        client_mld: &[u8; 6],
        assoc_ies: &[u8],
    ) -> Option<Vec<(u8, [u8; 6])>> {
        let active_links = self.active_mld_links();
        // The link the client associated on is carried by the main frame body,
        // never as a Per-STA Profile — exclude that link, not the fixed one.
        let assoc_link = self.association_link_id();
        let configured: HashSet<u8> = active_links.iter().map(|l| l.link_id).collect();
        let mut ap_addrs: HashSet<[u8; 6]> = active_links.iter().map(|l| l.mac).collect();
        ap_addrs.insert(self.mld_mac);

        if !self.peer_mld_identity_available(sta, client_mld) {
            return None;
        }

        let mut seen_link_ids = HashSet::new();
        let mut seen_macs = HashSet::new();
        let mut peer_addrs = HashSet::new();
        peer_addrs.insert(*sta);
        peer_addrs.insert(*client_mld);

        let mut links = Vec::new();
        for (link_id, link_mac) in dot11::parse_mld_link_macs_checked(assoc_ies)? {
            if !configured.contains(&link_id)
                || link_id == assoc_link
                || !Self::is_valid_peer_mac(&link_mac)
                || ap_addrs.contains(&link_mac)
                || peer_addrs.contains(&link_mac)
                || !seen_link_ids.insert(link_id)
                || !seen_macs.insert(link_mac)
                || self.peer_mac_in_use_by_other_station(sta, &link_mac)
            {
                return None;
            }
            links.push((link_id, link_mac));
        }
        Some(links)
    }

    pub(super) fn mld_data_rx_sec_addrs(
        &self,
        sta: &[u8; 6],
        frame: &dot11::Dot11,
    ) -> Option<([u8; 6], [u8; 6], [u8; 6])> {
        if !self.mld {
            return None;
        }
        let sta_mld = self.stations.get(sta).and_then(|s| s.client_mld_mac)?;
        let sec_a3 = if frame.addr3 == self.mac || frame.addr3 == self.mld_mac {
            self.mld_mac
        } else {
            frame.addr3
        };
        Some((self.mld_mac, sta_mld, sec_a3))
    }

    pub(super) fn mld_data_tx_sec_addrs(
        &self,
        sta: &[u8; 6],
        src: &[u8; 6],
    ) -> Option<([u8; 6], [u8; 6], [u8; 6])> {
        if !self.mld {
            return None;
        }
        let sta_mld = self.stations.get(sta).and_then(|s| s.client_mld_mac)?;
        let sec_a3 = if *src == self.mac || *src == self.mld_mac {
            self.mld_mac
        } else {
            *src
        };
        Some((sta_mld, self.mld_mac, sec_a3))
    }

    pub(super) fn mld_mgmt_rx_sec_addrs(
        &self,
        sta: &[u8; 6],
    ) -> Option<([u8; 6], [u8; 6], [u8; 6])> {
        if !self.mld {
            return None;
        }
        let sta_mld = self.stations.get(sta).and_then(|s| s.client_mld_mac)?;
        Some((self.mld_mac, sta_mld, self.mld_mac))
    }

    pub(super) fn mld_mgmt_tx_sec_addrs(
        &self,
        sta: &[u8; 6],
    ) -> Option<([u8; 6], [u8; 6], [u8; 6])> {
        if !self.mld {
            return None;
        }
        let sta_mld = self.stations.get(sta).and_then(|s| s.client_mld_mac)?;
        Some((sta_mld, self.mld_mac, self.mld_mac))
    }
}
