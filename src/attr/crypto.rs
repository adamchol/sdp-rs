//! The `a=crypto:` attribute (RFC 4568): SDES key exchange for SRTP —
//! [`Crypto`], [`CryptoSuite`] and [`KeyInfo`].

use super::Attribute;
use crate::ByteStr;
use crate::base64;
use crate::encode::{Encode, impl_display_via_encode, put_u64};
use crate::error::{LineError, ParseError, ParseErrorKind};
use crate::scan;
use bytes::{BufMut, BytesMut};

/// An SRTP crypto suite (RFC 4568 §6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoSuite {
    /// `AES_CM_128_HMAC_SHA1_80` — mandatory to implement.
    AesCm128HmacSha1_80,
    /// `AES_CM_128_HMAC_SHA1_32`
    AesCm128HmacSha1_32,
    /// `F8_128_HMAC_SHA1_80`
    F8_128HmacSha1_80,
    /// Any other token, kept as received.
    Other(ByteStr),
}

impl CryptoSuite {
    /// Classifies a token (case-insensitively for the known values).
    pub fn from_token(token: impl Into<ByteStr>) -> CryptoSuite {
        let token = token.into();
        match () {
            _ if token.eq_ignore_ascii_case("AES_CM_128_HMAC_SHA1_80") => {
                CryptoSuite::AesCm128HmacSha1_80
            }
            _ if token.eq_ignore_ascii_case("AES_CM_128_HMAC_SHA1_32") => {
                CryptoSuite::AesCm128HmacSha1_32
            }
            _ if token.eq_ignore_ascii_case("F8_128_HMAC_SHA1_80") => {
                CryptoSuite::F8_128HmacSha1_80
            }
            _ => CryptoSuite::Other(token),
        }
    }

    /// The canonical wire spelling.
    pub fn as_str(&self) -> &str {
        match self {
            CryptoSuite::AesCm128HmacSha1_80 => "AES_CM_128_HMAC_SHA1_80",
            CryptoSuite::AesCm128HmacSha1_32 => "AES_CM_128_HMAC_SHA1_32",
            CryptoSuite::F8_128HmacSha1_80 => "F8_128_HMAC_SHA1_80",
            CryptoSuite::Other(t) => t.as_str(),
        }
    }
}

impl core::fmt::Display for CryptoSuite {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One key parameter of a [`Crypto`] attribute:
/// `method ":" material ["|" lifetime] ["|" MKI ":" length]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    /// The key method — `inline` is the only one RFC 4568 defines.
    pub method: ByteStr,
    /// The key material as received — for `inline`, base64 of the
    /// concatenated master key and salt.
    pub material: ByteStr,
    /// The master key lifetime (e.g. `2^20`), verbatim.
    pub lifetime: Option<ByteStr>,
    /// The master key identifier and its byte length.
    pub mki: Option<(u64, u32)>,
}

impl KeyInfo {
    /// Builds an `inline` key parameter from raw key and salt bytes.
    pub fn inline(key: &[u8], salt: &[u8]) -> KeyInfo {
        let mut concat = Vec::with_capacity(key.len() + salt.len());
        concat.extend_from_slice(key);
        concat.extend_from_slice(salt);
        KeyInfo {
            method: ByteStr::from_static("inline"),
            material: ByteStr::from(base64::encode(&concat)),
            lifetime: None,
            mki: None,
        }
    }

    /// Sets the lifetime.
    pub fn with_lifetime(mut self, lifetime: impl Into<ByteStr>) -> KeyInfo {
        self.lifetime = Some(lifetime.into());
        self
    }

    /// Decodes the inline material into `(key, salt)` of the given
    /// lengths. Fails if the material is not valid base64 of exactly
    /// `key_len + salt_len` bytes. Error offsets are relative to the
    /// material.
    pub fn decode_inline(
        &self,
        key_len: usize,
        salt_len: usize,
    ) -> Result<(Vec<u8>, Vec<u8>), LineError> {
        let bytes = base64::decode(&self.material)
            .ok_or(LineError::new(ParseErrorKind::ExpectedToken, 0))?;
        if bytes.len() != key_len + salt_len {
            return Err(LineError::new(ParseErrorKind::OutOfRange, 0));
        }
        let salt = bytes[key_len..].to_vec();
        let mut key = bytes;
        key.truncate(key_len);
        Ok((key, salt))
    }

    fn parse(part: &ByteStr, offset: usize) -> Result<KeyInfo, LineError> {
        let colon = memchr::memchr(b':', part.as_bytes()).ok_or(LineError::new(
            ParseErrorKind::ExpectedChar(':'),
            offset + part.len(),
        ))?;
        if colon == 0 {
            return Err(LineError::new(ParseErrorKind::ExpectedToken, offset));
        }
        let method = part.subslice(0..colon);
        let info = part.subslice(colon + 1..part.len());
        let info_off = offset + colon + 1;

        let mut sections = Vec::new();
        let mut start = 0;
        let bytes = info.as_bytes();
        for i in memchr::memchr_iter(b'|', bytes) {
            sections.push((start, info.subslice(start..i)));
            start = i + 1;
        }
        sections.push((start, info.subslice(start..info.len())));

        let (mat_off, material) = sections[0].clone();
        if material.is_empty() {
            return Err(LineError::new(
                ParseErrorKind::ExpectedToken,
                info_off + mat_off,
            ));
        }
        let mut lifetime = None;
        let mut mki = None;
        for (off, section) in &sections[1..] {
            let abs = info_off + off;
            if let Some(c) = memchr::memchr(b':', section.as_bytes()) {
                if mki.is_some() {
                    return Err(LineError::new(ParseErrorKind::TrailingCharacters, abs));
                }
                let id = scan::parse_u64_at(&section[..c], abs)?;
                let len = scan::parse_u32_at(&section[c + 1..], abs + c + 1)?;
                mki = Some((id, len));
            } else {
                if lifetime.is_some() || mki.is_some() {
                    return Err(LineError::new(ParseErrorKind::TrailingCharacters, abs));
                }
                if section.is_empty() {
                    return Err(LineError::new(ParseErrorKind::ExpectedToken, abs));
                }
                lifetime = Some(section.clone());
            }
        }
        Ok(KeyInfo {
            method,
            material,
            lifetime,
            mki,
        })
    }
}

impl Encode for KeyInfo {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.method.as_bytes());
        out.put_u8(b':');
        out.put_slice(self.material.as_bytes());
        if let Some(lifetime) = &self.lifetime {
            out.put_u8(b'|');
            out.put_slice(lifetime.as_bytes());
        }
        if let Some((id, len)) = self.mki {
            out.put_u8(b'|');
            put_u64(out, id);
            out.put_u8(b':');
            put_u64(out, u64::from(len));
        }
    }
}

/// The `a=crypto:` attribute (RFC 4568 §4): one keying offer for SRTP.
///
/// ```
/// use sdp_rs::{Crypto, CryptoSuite};
///
/// let c: Crypto =
///     "1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz|2^20|1:4"
///         .parse()
///         .unwrap();
/// assert_eq!(c.tag, 1);
/// assert_eq!(c.suite, CryptoSuite::AesCm128HmacSha1_80);
/// assert_eq!(c.keys[0].mki, Some((1, 4)));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Crypto {
    /// The tag identifying this offer within the media section.
    pub tag: u32,
    /// The crypto suite.
    pub suite: CryptoSuite,
    /// The key parameters (`;`-separated on the wire; at least one).
    pub keys: Vec<KeyInfo>,
    /// Trailing session parameters (`KDR=…`, `UNENCRYPTED_SRTCP`, …),
    /// verbatim.
    pub session_params: Vec<ByteStr>,
}

impl Crypto {
    /// Creates a crypto attribute with no keys yet.
    pub fn new(tag: u32, suite: CryptoSuite) -> Crypto {
        Crypto {
            tag,
            suite,
            keys: Vec::new(),
            session_params: Vec::new(),
        }
    }

    /// Appends a key parameter.
    pub fn with_key(mut self, key: KeyInfo) -> Crypto {
        self.keys.push(key);
        self
    }

    /// Appends a session parameter.
    pub fn with_session_param(mut self, param: impl Into<ByteStr>) -> Crypto {
        self.session_params.push(param.into());
        self
    }

    /// Converts into an `a=crypto:` [`Attribute`].
    pub fn into_attribute(self) -> Attribute {
        Attribute::new(ByteStr::from_static("crypto"), self.to_string())
    }

    pub(crate) fn parse(value: &ByteStr) -> Result<Crypto, LineError> {
        let f = scan::fields(value);
        if f.len() < 3 {
            let kind = if f.is_empty() {
                ParseErrorKind::ExpectedDigit
            } else {
                ParseErrorKind::MissingElement("crypto field")
            };
            return Err(LineError::new(kind, value.len()));
        }
        if f[0].1.len() > 9 {
            return Err(LineError::new(ParseErrorKind::OutOfRange, f[0].0));
        }
        let tag = scan::parse_u32_at(&f[0].1, f[0].0)?;
        let suite = CryptoSuite::from_token(f[1].1.clone());

        let (keys_off, keys_field) = (f[2].0, &f[2].1);
        let mut keys = Vec::new();
        let mut start = 0;
        for i in memchr::memchr_iter(b';', keys_field.as_bytes()) {
            keys.push(KeyInfo::parse(
                &keys_field.subslice(start..i),
                keys_off + start,
            )?);
            start = i + 1;
        }
        keys.push(KeyInfo::parse(
            &keys_field.subslice(start..keys_field.len()),
            keys_off + start,
        )?);

        Ok(Crypto {
            tag,
            suite,
            keys,
            session_params: f[3..].iter().map(|(_, p)| p.clone()).collect(),
        })
    }
}

impl Encode for Crypto {
    fn encode(&self, out: &mut BytesMut) {
        put_u64(out, u64::from(self.tag));
        out.put_u8(b' ');
        out.put_slice(self.suite.as_str().as_bytes());
        out.put_u8(b' ');
        for (i, key) in self.keys.iter().enumerate() {
            if i > 0 {
                out.put_u8(b';');
            }
            key.encode(out);
        }
        for param in &self.session_params {
            out.put_u8(b' ');
            out.put_slice(param.as_bytes());
        }
    }
}

impl core::str::FromStr for Crypto {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Crypto::parse(&ByteStr::from(s)).map_err(ParseError::from)
    }
}

impl_display_via_encode!(Crypto, KeyInfo);

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 4568 §9.1 example values
    const RFC_A: &str =
        "1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz|2^20|1:4";
    const RFC_B: &str = "2 F8_128_HMAC_SHA1_80 inline:MTIzNDU2Nzg5QUJDREUwMTIzNDU2Nzg5QUJjZGVm|2^20|1:4;inline:QUJjZGVmMTIzNDU2Nzg5QUJDREUwMTIzNDU2Nzg5|2^20|2:4";

    #[test]
    fn parses_rfc_examples_and_round_trips() {
        let c: Crypto = RFC_A.parse().unwrap();
        assert_eq!(c.tag, 1);
        assert_eq!(c.suite, CryptoSuite::AesCm128HmacSha1_80);
        assert_eq!(c.keys.len(), 1);
        assert_eq!(c.keys[0].method, "inline");
        assert_eq!(c.keys[0].lifetime.as_deref(), Some("2^20"));
        assert_eq!(c.keys[0].mki, Some((1, 4)));
        assert_eq!(c.to_string(), RFC_A);

        let c: Crypto = RFC_B.parse().unwrap();
        assert_eq!(c.keys.len(), 2);
        assert_eq!(c.keys[1].mki, Some((2, 4)));
        assert_eq!(c.to_string(), RFC_B);
    }

    #[test]
    fn inline_material_decodes() {
        let c: Crypto =
            "1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR|2^20|1:32"
                .parse()
                .unwrap();
        let (key, salt) = c.keys[0].decode_inline(16, 14).unwrap();
        assert_eq!((key.len(), salt.len()), (16, 14));
        // wrong expected sizes are rejected
        assert!(c.keys[0].decode_inline(16, 16).is_err());
    }

    #[test]
    fn builds_and_encodes() {
        let key: Vec<u8> = (0..16).collect();
        let salt: Vec<u8> = (16..30).collect();
        let c =
            Crypto::new(1, CryptoSuite::AesCm128HmacSha1_80).with_key(KeyInfo::inline(&key, &salt));
        let text = c.to_string();
        let parsed: Crypto = text.parse().unwrap();
        let (k, s) = parsed.keys[0].decode_inline(16, 14).unwrap();
        assert_eq!((k, s), (key, salt));
        assert_eq!(parsed.into_attribute().name, "crypto");
    }

    #[test]
    fn session_params_and_other_suite() {
        let text = "3 X-FUTURE_SUITE inline:YWJjZA== KDR=1 UNENCRYPTED_SRTCP";
        let c: Crypto = text.parse().unwrap();
        assert_eq!(c.suite, CryptoSuite::Other(ByteStr::from("X-FUTURE_SUITE")));
        assert_eq!(c.session_params.len(), 2);
        assert_eq!(c.session_params[1], "UNENCRYPTED_SRTCP");
        assert_eq!(c.to_string(), text);
    }

    #[test]
    fn rejects_damage() {
        assert!("".parse::<Crypto>().is_err());
        assert!("1".parse::<Crypto>().is_err());
        assert!("1 AES_CM_128_HMAC_SHA1_80".parse::<Crypto>().is_err());
        assert!(
            "x AES_CM_128_HMAC_SHA1_80 inline:YWJjZA=="
                .parse::<Crypto>()
                .is_err()
        );
        assert!(
            "1234567890 AES_CM_128_HMAC_SHA1_80 inline:YWJjZA=="
                .parse::<Crypto>()
                .is_err()
        );
        assert!("1 SUITE noinfo".parse::<Crypto>().is_err()); // key-param without ':'
        assert!("1 SUITE inline:".parse::<Crypto>().is_err()); // empty material
        assert!("1 SUITE inline:YWJjZA==|".parse::<Crypto>().is_err()); // empty lifetime
        assert!("1 SUITE inline:YWJjZA==|1:x".parse::<Crypto>().is_err()); // bad mki length
        // bad base64 surfaces on decode, not parse
        let c: Crypto = "1 SUITE inline:!!!".parse().unwrap();
        assert!(c.keys[0].decode_inline(1, 1).is_err());
    }
}
