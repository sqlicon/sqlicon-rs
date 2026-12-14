//! Informix Server capabilities negotiated during handshake.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ServerCapabilities {
    pub cap_1: i32,
    pub cap_2: i32,
    pub cap_3: i32,
    pub has_pam: bool,
    pub has_bigint: bool,
    pub has_savepoints: bool,
    pub extended_describe: bool,
    pub large_tuple_mode: bool,
    pub long_row_id: bool,
    pub float_to_dec: bool,
    pub read_only: bool,
    pub remove_64k_limit: bool,
    pub narrow_tuple: bool,
    pub named_parameters: bool,
}

impl ServerCapabilities {
    pub fn parse_protocols(protocols: &[u8]) -> Self {
        let mut caps = Self {
            narrow_tuple: protocols.get(3).is_none_or(|&b| (b & 0x04) == 0),
            ..Self::default()
        };
        if let Some(&b) = protocols.get(5) {
            caps.has_pam = (b & 0x08) != 0;
        }
        if let Some(&b) = protocols.get(6) {
            caps.named_parameters = (b & 0x08) != 0;
        }
        if let Some(&b) = protocols.get(7) {
            caps.remove_64k_limit = (b & 0x02) != 0;
            caps.extended_describe = (b & 0x01) != 0;
        }
        if let Some(&b) = protocols.get(8) {
            caps.large_tuple_mode = (b & 0x04) != 0;
            caps.long_row_id = (b & 0x02) != 0;
        }
        caps
    }
}
