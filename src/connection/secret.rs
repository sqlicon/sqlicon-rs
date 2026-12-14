//! Wiping of outbound packet buffers that carry a password.

use bytes::BytesMut;
use zeroize::Zeroize;

/// An outbound packet that contains a secret (password) and is wiped when dropped.
///
/// Dropping covers every exit path: a successful send, an early `?` return, and the
/// cancellation of the future that owns the packet.
pub(crate) struct SecretPacket(BytesMut);

impl SecretPacket {
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Overwrites every byte of the packet with zero, keeping its length.
    fn wipe(&mut self) {
        self.0.as_mut().zeroize();
    }
}

impl From<BytesMut> for SecretPacket {
    fn from(buf: BytesMut) -> Self {
        Self(buf)
    }
}

impl Drop for SecretPacket {
    fn drop(&mut self) {
        self.wipe();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wipe_zeroes_every_byte() {
        let mut packet = SecretPacket::from(BytesMut::from(&b"\x00\x82s3cret"[..]));
        packet.wipe();
        assert_eq!(packet.as_slice(), &[0u8; 8]);
    }
}
