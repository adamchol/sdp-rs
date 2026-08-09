//! The [`Encode`] trait: serialization of every SDP type to wire bytes.

use bytes::{BufMut, Bytes, BytesMut};

/// Serializes an SDP value into its wire representation.
///
/// Every public type in this crate implements `Encode`. Whole session
/// descriptions are usually serialized via
/// [`Session::to_wire_bytes`](crate::Session), which this trait provides.
pub trait Encode {
    /// Appends the wire form of `self` to `out`.
    fn encode(&self, out: &mut BytesMut);

    /// Encodes into a fresh buffer.
    fn to_wire_bytes(&self) -> Bytes {
        let mut out = BytesMut::with_capacity(64);
        self.encode(&mut out);
        out.freeze()
    }
}

pub(crate) fn put_u64(out: &mut BytesMut, n: u64) {
    let mut digits = [0u8; 20];
    let mut i = digits.len();
    let mut n = n;
    loop {
        i -= 1;
        digits[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.put_slice(&digits[i..]);
}

/// Implements `Display` (and thereby `ToString`) by encoding to bytes.
/// All SDP content is UTF-8 (`ByteStr` invariant), so this is exact.
macro_rules! impl_display_via_encode {
    ($($ty:ty),* $(,)?) => {
        $(impl core::fmt::Display for $ty {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                let mut out = bytes::BytesMut::with_capacity(64);
                crate::Encode::encode(self, &mut out);
                f.write_str(&String::from_utf8_lossy(&out))
            }
        })*
    };
}

pub(crate) use impl_display_via_encode;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_u64_digits() {
        for n in [0u64, 7, 10, 5060, u64::MAX] {
            let mut out = BytesMut::new();
            put_u64(&mut out, n);
            assert_eq!(out, n.to_string().as_bytes());
        }
    }
}
