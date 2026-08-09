//! The `a=group:` attribute (RFC 5888): [`Group`] and [`GroupSemantics`],
//! including the `BUNDLE` semantics of RFC 9143.

use super::Attribute;
use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode};
use crate::error::{LineError, ParseError, ParseErrorKind};
use crate::scan;
use bytes::{BufMut, BytesMut};

/// Group semantics (RFC 5888 §7 and extensions).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupSemantics {
    /// `BUNDLE` — media multiplexed on one transport (RFC 9143).
    Bundle,
    /// `LS` — lip synchronization (RFC 5888).
    Ls,
    /// `FID` — flow identification (RFC 5888).
    Fid,
    /// `SRF` — single reservation flow (RFC 3524).
    Srf,
    /// `ANAT` — alternative network address types (RFC 4091, deprecated).
    Anat,
    /// `DDP` — decoding dependency (RFC 5583).
    Ddp,
    /// `DUP` — duplication grouping (RFC 7104).
    Dup,
    /// Any other token, kept as received.
    Other(ByteStr),
}

impl GroupSemantics {
    /// Classifies a token (case-insensitively for the known values).
    pub fn from_token(token: impl Into<ByteStr>) -> GroupSemantics {
        let token = token.into();
        match () {
            _ if token.eq_ignore_ascii_case("BUNDLE") => GroupSemantics::Bundle,
            _ if token.eq_ignore_ascii_case("LS") => GroupSemantics::Ls,
            _ if token.eq_ignore_ascii_case("FID") => GroupSemantics::Fid,
            _ if token.eq_ignore_ascii_case("SRF") => GroupSemantics::Srf,
            _ if token.eq_ignore_ascii_case("ANAT") => GroupSemantics::Anat,
            _ if token.eq_ignore_ascii_case("DDP") => GroupSemantics::Ddp,
            _ if token.eq_ignore_ascii_case("DUP") => GroupSemantics::Dup,
            _ => GroupSemantics::Other(token),
        }
    }

    /// The canonical wire spelling.
    pub fn as_str(&self) -> &str {
        match self {
            GroupSemantics::Bundle => "BUNDLE",
            GroupSemantics::Ls => "LS",
            GroupSemantics::Fid => "FID",
            GroupSemantics::Srf => "SRF",
            GroupSemantics::Anat => "ANAT",
            GroupSemantics::Ddp => "DDP",
            GroupSemantics::Dup => "DUP",
            GroupSemantics::Other(t) => t.as_str(),
        }
    }
}

impl core::fmt::Display for GroupSemantics {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The `a=group:` attribute (RFC 5888 §5): a session-level grouping of media
/// sections by their `a=mid:` tags.
///
/// ```
/// use sdp_rs::{Group, GroupSemantics};
///
/// let g: Group = "BUNDLE audio video".parse().unwrap();
/// assert_eq!(g.semantics, GroupSemantics::Bundle);
/// assert!(g.contains_mid("audio"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    /// The grouping semantics.
    pub semantics: GroupSemantics,
    /// The grouped `mid` identification-tags, in wire order.
    pub mids: Vec<ByteStr>,
}

impl Group {
    /// Creates a group.
    pub fn new<I>(semantics: GroupSemantics, mids: I) -> Group
    where
        I: IntoIterator,
        I::Item: Into<ByteStr>,
    {
        Group {
            semantics,
            mids: mids.into_iter().map(Into::into).collect(),
        }
    }

    /// Whether a `mid` tag is part of this group (tags are case-sensitive).
    pub fn contains_mid(&self, mid: &str) -> bool {
        self.mids.iter().any(|m| m == mid)
    }

    /// Converts into an `a=group:` [`Attribute`].
    pub fn into_attribute(self) -> Attribute {
        Attribute::new(ByteStr::from_static("group"), self.to_string())
    }

    pub(crate) fn parse(value: &ByteStr) -> Result<Group, LineError> {
        let f = scan::fields(value);
        if f.is_empty() {
            return Err(LineError::new(ParseErrorKind::ExpectedToken, 0));
        }
        Ok(Group {
            semantics: GroupSemantics::from_token(f[0].1.clone()),
            mids: f[1..].iter().map(|(_, m)| m.clone()).collect(),
        })
    }
}

impl Encode for Group {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.semantics.as_str().as_bytes());
        for mid in &self.mids {
            out.put_u8(b' ');
            out.put_slice(mid.as_bytes());
        }
    }
}

impl core::str::FromStr for Group {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Group::parse(&ByteStr::from(s)).map_err(ParseError::from)
    }
}

impl_display_via_encode!(Group);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_round_trips() {
        let g: Group = "BUNDLE audio video".parse().unwrap();
        assert_eq!(g.semantics, GroupSemantics::Bundle);
        assert_eq!(g.mids.len(), 2);
        assert!(g.contains_mid("video") && !g.contains_mid("Video"));
        assert_eq!(g.to_string(), "BUNDLE audio video");

        let g: Group = "LS".parse().unwrap();
        assert!(g.mids.is_empty());

        let g: Group = "X-CUSTOM a b c".parse().unwrap();
        assert_eq!(
            g.semantics,
            GroupSemantics::Other(ByteStr::from("X-CUSTOM"))
        );
        assert_eq!(g.to_string(), "X-CUSTOM a b c");

        assert!("".parse::<Group>().is_err());
    }

    #[test]
    fn builds() {
        let g = Group::new(GroupSemantics::Bundle, ["0", "1"]);
        assert_eq!(g.into_attribute().to_string(), "group:BUNDLE 0 1");
    }
}
