//! Read-only session/key accessors and protected-frame verification helpers.

use super::*;

impl Client {
    /// SSID selected for this station session.
    pub fn ssid(&self) -> &[u8] {
        &self.ssid
    }

    pub fn bssid(&self) -> Option<[u8; 6]> {
        self.bssid
    }

    /// Station MLD identity, when this is an MLO session.
    pub fn mld_mac(&self) -> Option<[u8; 6]> {
        self.mld_mac
    }

    /// Configured partner-link address. `None` on a one-link MLD session.
    pub fn link1_mac(&self) -> Option<[u8; 6]> {
        self.link1_mac
    }

    /// Selected AP MLD identity, when this is an MLO session.
    pub fn ap_mld_mac(&self) -> Option<[u8; 6]> {
        self.ap_mld_mac
    }

    /// Pairwise temporal key currently installed by the supplicant state
    /// machine. Managed transports synchronize this into the driver before M4.
    pub fn pairwise_key(&self) -> Option<(&[u8], dot11::DataCipher)> {
        self.ptk_installed.then_some((
            &self.pairwise_tk[..self.pairwise_cipher.key_len()],
            self.pairwise_cipher,
        ))
    }

    /// Installed EAPOL integrity/encryption keys for a completed four-way
    /// handshake. This is read-only inspection state; production transports
    /// do not otherwise export it.
    pub fn handshake_keys(&self) -> Option<(&[u8; 16], &[u8; 16])> {
        self.ptk_installed.then_some((&self.kck, &self.kek))
    }

    /// GTK and key index currently installed by the supplicant state machine.
    pub fn group_key(&self) -> Option<(u8, &[u8; 16])> {
        self.gtk_set.then_some((self.gtk_key_id, &self.gtk))
    }

    /// The IGTK installed via PMF (EAPOL message 3), if any.
    pub fn igtk(&self) -> Option<[u8; 16]> {
        self.igtk
    }

    /// The currently installed GTK (test/inspection helper).
    pub fn gtk(&self) -> [u8; 16] {
        self.gtk
    }

    /// The BIGTK installed via Beacon Protection (EAPOL message 3), if any.
    pub fn bigtk(&self) -> Option<[u8; 16]> {
        self.bigtk
    }

    /// Verify a beacon's BIP Management MIC Element against the installed BIGTK
    /// (Beacon Protection). Returns true if protected and valid.
    pub fn verify_beacon(&self, radiotap_frame: &[u8]) -> bool {
        let Some(bigtk) = self.bigtk else {
            return false;
        };
        let Some(body) = dot11::strip_radiotap(radiotap_frame) else {
            return false;
        };
        let Some(frame) = dot11::Dot11::parse(body) else {
            return false;
        };
        dot11::bip_verify(
            &bigtk,
            frame.fc0,
            frame.fc1,
            &frame.addr1,
            &frame.addr2,
            &frame.addr3,
            &frame.body,
        )
    }

    /// Verify a received BIP-protected group-addressed management frame against
    /// the installed IGTK.
    pub fn verify_group_mgmt(&self, radiotap_frame: &[u8]) -> bool {
        let Some(igtk) = self.igtk else { return false };
        let Some(body) = dot11::strip_radiotap(radiotap_frame) else {
            return false;
        };
        let Some(frame) = dot11::Dot11::parse(body) else {
            return false;
        };
        dot11::bip_verify(
            &igtk,
            frame.fc0,
            frame.fc1,
            &frame.addr1,
            &frame.addr2,
            &frame.addr3,
            &frame.body,
        )
    }
}
