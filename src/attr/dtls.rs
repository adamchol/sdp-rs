//! Certificate/transport attributes for (DTLS-)SRTP setup: [`Fingerprint`]
//! (`a=fingerprint:`, RFC 8122) and [`Setup`] (`a=setup:`, RFC 4145).

use super::Attribute;
use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode};
use crate::error::{LineError, ParseError, ParseErrorKind};
use crate::scan;
use bytes::{BufMut, BytesMut};

/// A certificate fingerprint hash function (RFC 8122 §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FingerprintAlg {
    /// `sha-1`
    Sha1,
    /// `sha-224`
    Sha224,
    /// `sha-256` — mandatory to implement, and what WebRTC uses.
    Sha256,
    /// `sha-384`
    Sha384,
    /// `sha-512`
    Sha512,
    /// `md5` (historic)
    Md5,
    /// `md2` (historic)
    Md2,
    /// Any other token, kept as received.
    Other(ByteStr),
}

impl FingerprintAlg {
    /// Classifies a token (case-insensitively for the known values).
    pub fn from_token(token: impl Into<ByteStr>) -> FingerprintAlg {
        let token = token.into();
        match () {
            _ if token.eq_ignore_ascii_case("sha-1") => FingerprintAlg::Sha1,
            _ if token.eq_ignore_ascii_case("sha-224") => FingerprintAlg::Sha224,
            _ if token.eq_ignore_ascii_case("sha-256") => FingerprintAlg::Sha256,
            _ if token.eq_ignore_ascii_case("sha-384") => FingerprintAlg::Sha384,
            _ if token.eq_ignore_ascii_case("sha-512") => FingerprintAlg::Sha512,
            _ if token.eq_ignore_ascii_case("md5") => FingerprintAlg::Md5,
            _ if token.eq_ignore_ascii_case("md2") => FingerprintAlg::Md2,
            _ => FingerprintAlg::Other(token),
        }
    }

    /// The canonical wire spelling.
    pub fn as_str(&self) -> &str {
        match self {
            FingerprintAlg::Sha1 => "sha-1",
            FingerprintAlg::Sha224 => "sha-224",
            FingerprintAlg::Sha256 => "sha-256",
            FingerprintAlg::Sha384 => "sha-384",
            FingerprintAlg::Sha512 => "sha-512",
            FingerprintAlg::Md5 => "md5",
            FingerprintAlg::Md2 => "md2",
            FingerprintAlg::Other(t) => t.as_str(),
        }
    }
}

impl core::fmt::Display for FingerprintAlg {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The `a=fingerprint:` attribute (RFC 8122 §5): a certificate fingerprint,
/// binding a DTLS certificate to the session description.
///
/// ```
/// use sdp_rs::{Fingerprint, FingerprintAlg};
///
/// let fp: Fingerprint =
///     "sha-256 6B:8B:5D:EA:59:04:20:23:29:C8:87:1C:CC:87:32:BE:DD:8C:1F:14:1A:53:97:0A:4D:EB:D6:26:08:0F:4E:B5"
///         .parse()
///         .unwrap();
/// assert_eq!(fp.algorithm, FingerprintAlg::Sha256);
/// assert_eq!(fp.bytes().unwrap().len(), 32);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    /// The hash function.
    pub algorithm: FingerprintAlg,
    /// The fingerprint as uppercase hex byte pairs separated by `:`,
    /// kept verbatim.
    pub value: ByteStr,
}

impl Fingerprint {
    /// Creates a fingerprint value.
    pub fn new(algorithm: FingerprintAlg, value: impl Into<ByteStr>) -> Fingerprint {
        Fingerprint {
            algorithm,
            value: value.into(),
        }
    }

    /// Decodes the hex byte pairs.
    pub fn bytes(&self) -> Result<Vec<u8>, LineError> {
        parse_hex_pairs(&self.value, 0)
    }

    /// Converts into an `a=fingerprint:` [`Attribute`].
    pub fn into_attribute(self) -> Attribute {
        Attribute::new(ByteStr::from_static("fingerprint"), self.to_string())
    }

    pub(crate) fn parse(value: &ByteStr) -> Result<Fingerprint, LineError> {
        let f = scan::fields(value);
        match f.len() {
            0 => Err(LineError::new(ParseErrorKind::ExpectedToken, 0)),
            1 => Err(LineError::new(
                ParseErrorKind::MissingElement("fingerprint"),
                value.len(),
            )),
            2 => {
                parse_hex_pairs(&f[1].1, f[1].0)?;
                Ok(Fingerprint {
                    algorithm: FingerprintAlg::from_token(f[0].1.clone()),
                    value: f[1].1.clone(),
                })
            }
            _ => Err(LineError::new(ParseErrorKind::TrailingCharacters, f[2].0)),
        }
    }
}

/// Parses `2UHEX *(":" 2UHEX)` (lowercase tolerated). `offset` is where `s`
/// starts within the attribute value, for error reporting.
fn parse_hex_pairs(s: &str, offset: usize) -> Result<Vec<u8>, LineError> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len().div_ceil(3));
    let mut i = 0;
    loop {
        let hi = hex_digit(b, i, offset)?;
        let lo = hex_digit(b, i + 1, offset)?;
        out.push(hi << 4 | lo);
        i += 2;
        if i == b.len() {
            return Ok(out);
        }
        if b[i] != b':' {
            return Err(LineError::new(
                ParseErrorKind::ExpectedChar(':'),
                offset + i,
            ));
        }
        i += 1;
    }
}

fn hex_digit(b: &[u8], i: usize, offset: usize) -> Result<u8, LineError> {
    match b.get(i) {
        Some(c @ b'0'..=b'9') => Ok(c - b'0'),
        Some(c @ b'A'..=b'F') => Ok(c - b'A' + 10),
        Some(c @ b'a'..=b'f') => Ok(c - b'a' + 10),
        _ => Err(LineError::new(ParseErrorKind::ExpectedDigit, offset + i)),
    }
}

impl Encode for Fingerprint {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.algorithm.as_str().as_bytes());
        out.put_u8(b' ');
        out.put_slice(self.value.as_bytes());
    }
}

impl core::str::FromStr for Fingerprint {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Fingerprint::parse(&ByteStr::from(s)).map_err(ParseError::from)
    }
}

/// The `a=setup:` attribute (RFC 4145 §4): which side initiates the
/// transport connection — for DTLS-SRTP, which side is the DTLS client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Setup {
    /// `active` — this endpoint initiates the connection.
    Active,
    /// `passive` — this endpoint accepts the connection.
    Passive,
    /// `actpass` — this endpoint can do either (offers only).
    Actpass,
    /// `holdconn` — the connection should not be established yet.
    Holdconn,
    /// Any other token, kept as received.
    Other(ByteStr),
}

impl Setup {
    /// Classifies a token (case-insensitively for the known values).
    pub fn from_token(token: impl Into<ByteStr>) -> Setup {
        let token = token.into();
        match () {
            _ if token.eq_ignore_ascii_case("active") => Setup::Active,
            _ if token.eq_ignore_ascii_case("passive") => Setup::Passive,
            _ if token.eq_ignore_ascii_case("actpass") => Setup::Actpass,
            _ if token.eq_ignore_ascii_case("holdconn") => Setup::Holdconn,
            _ => Setup::Other(token),
        }
    }

    /// The canonical wire spelling.
    pub fn as_str(&self) -> &str {
        match self {
            Setup::Active => "active",
            Setup::Passive => "passive",
            Setup::Actpass => "actpass",
            Setup::Holdconn => "holdconn",
            Setup::Other(t) => t.as_str(),
        }
    }

    /// The answerer role matching this offered role (RFC 4145 §4.1:
    /// `actpass` is answered with `active`, the recommended default).
    pub fn answered(&self) -> Setup {
        match self {
            Setup::Active => Setup::Passive,
            Setup::Passive => Setup::Active,
            Setup::Actpass => Setup::Active,
            other => other.clone(),
        }
    }

    /// Converts into an `a=setup:` [`Attribute`].
    pub fn into_attribute(self) -> Attribute {
        Attribute::new(ByteStr::from_static("setup"), self.to_string())
    }

    pub(crate) fn parse(value: &ByteStr) -> Result<Setup, LineError> {
        let f = scan::fields(value);
        match f.len() {
            0 => Err(LineError::new(ParseErrorKind::ExpectedToken, 0)),
            1 => Ok(Setup::from_token(f[0].1.clone())),
            _ => Err(LineError::new(ParseErrorKind::TrailingCharacters, f[1].0)),
        }
    }
}

impl Encode for Setup {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.as_str().as_bytes());
    }
}

impl core::str::FromStr for Setup {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Setup::parse(&ByteStr::from(s)).map_err(ParseError::from)
    }
}

impl_display_via_encode!(Fingerprint, Setup);

#[cfg(test)]
mod tests {
    use super::*;

    const FP: &str = "6B:8B:5D:EA:59:04:20:23:29:C8:87:1C:CC:87:32:BE:DD:8C:1F:14:1A:53:97:0A:4D:EB:D6:26:08:0F:4E:B5";

    #[test]
    fn fingerprint_parses_and_decodes() {
        let fp: Fingerprint = format!("sha-256 {FP}").parse().unwrap();
        assert_eq!(fp.algorithm, FingerprintAlg::Sha256);
        let bytes = fp.bytes().unwrap();
        assert_eq!(bytes.len(), 32);
        assert_eq!(bytes[0], 0x6B);
        assert_eq!(fp.to_string(), format!("sha-256 {FP}"));
    }

    #[test]
    fn fingerprint_case_and_other_alg() {
        let fp: Fingerprint = "SHA-256 ab:cd".parse().unwrap();
        assert_eq!(fp.algorithm, FingerprintAlg::Sha256);
        assert_eq!(fp.bytes().unwrap(), vec![0xAB, 0xCD]);
        let fp: Fingerprint = "blake3 AB:CD".parse().unwrap();
        assert_eq!(fp.algorithm, FingerprintAlg::Other(ByteStr::from("blake3")));
        assert_eq!(fp.to_string(), "blake3 AB:CD");
    }

    #[test]
    fn fingerprint_rejects_damage() {
        assert!("sha-256".parse::<Fingerprint>().is_err());
        assert!("sha-256 AB:C".parse::<Fingerprint>().is_err());
        assert!("sha-256 AB;CD".parse::<Fingerprint>().is_err());
        assert!("sha-256 AB:XY".parse::<Fingerprint>().is_err());
        assert!("sha-256 AB:CD extra".parse::<Fingerprint>().is_err());
        assert!("".parse::<Fingerprint>().is_err());
    }

    #[test]
    fn setup_tokens() {
        assert_eq!("actpass".parse::<Setup>().unwrap(), Setup::Actpass);
        assert_eq!("ACTIVE".parse::<Setup>().unwrap(), Setup::Active);
        assert_eq!(
            "future".parse::<Setup>().unwrap(),
            Setup::Other(ByteStr::from("future"))
        );
        assert!("".parse::<Setup>().is_err());
        assert!("active extra".parse::<Setup>().is_err());
        assert_eq!(Setup::Actpass.answered(), Setup::Active);
        assert_eq!(Setup::Active.answered(), Setup::Passive);
        assert_eq!(Setup::Passive.into_attribute().to_string(), "setup:passive");
    }
}
