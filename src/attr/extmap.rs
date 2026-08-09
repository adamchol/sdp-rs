//! The `a=extmap:` attribute (RFC 8285 §5): [`Extmap`], mapping RTP header
//! extension URIs to wire ids.

use super::{Attribute, Direction};
use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode, put_u64};
use crate::error::{LineError, ParseError, ParseErrorKind};
use crate::scan;
use bytes::{BufMut, BytesMut};

/// The `a=extmap:` attribute (RFC 8285 §5): one RTP header extension
/// mapping.
///
/// ```
/// use sdp_rs::{Direction, Extmap};
///
/// let e: Extmap = "1 urn:ietf:params:rtp-hdrext:ssrc-audio-level"
///     .parse()
///     .unwrap();
/// assert_eq!(e.id, 1);
/// let e: Extmap = "2/sendonly urn:example:ext attr1 attr2".parse().unwrap();
/// assert_eq!(e.direction, Some(Direction::SendOnly));
/// assert_eq!(e.attributes.unwrap(), "attr1 attr2");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extmap {
    /// The extension id used on the wire (1–14 for one-byte headers,
    /// 16–255 for two-byte headers; never 0).
    pub id: u16,
    /// The direction qualifier (`2/sendonly`), if any.
    pub direction: Option<Direction>,
    /// The extension URI.
    pub uri: ByteStr,
    /// Extension attributes after the URI, verbatim.
    pub attributes: Option<ByteStr>,
}

impl Extmap {
    /// Creates an extmap value.
    pub fn new(id: u16, uri: impl Into<ByteStr>) -> Extmap {
        Extmap {
            id,
            direction: None,
            uri: uri.into(),
            attributes: None,
        }
    }

    /// Sets the direction qualifier.
    pub fn with_direction(mut self, direction: Direction) -> Extmap {
        self.direction = Some(direction);
        self
    }

    /// Sets the extension attributes.
    pub fn with_attributes(mut self, attributes: impl Into<ByteStr>) -> Extmap {
        self.attributes = Some(attributes.into());
        self
    }

    /// Converts into an `a=extmap:` [`Attribute`].
    pub fn into_attribute(self) -> Attribute {
        Attribute::new(ByteStr::from_static("extmap"), self.to_string())
    }

    pub(crate) fn parse(value: &ByteStr) -> Result<Extmap, LineError> {
        let b = value.as_bytes();
        let mut i = 0;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        let id = scan::parse_u16_at(&value[..i], 0)?;
        if id == 0 {
            return Err(LineError::new(ParseErrorKind::OutOfRange, 0));
        }
        let direction = if i < b.len() && b[i] == b'/' {
            i += 1;
            let dir_start = i;
            while i < b.len() && b[i] != b' ' {
                i += 1;
            }
            match Direction::from_name(&value[dir_start..i]) {
                Some(d) => Some(d),
                None => {
                    return Err(LineError::new(ParseErrorKind::ExpectedToken, dir_start));
                }
            }
        } else {
            None
        };
        if i >= b.len() || b[i] != b' ' {
            return Err(LineError::new(ParseErrorKind::ExpectedChar(' '), i));
        }
        while i < b.len() && b[i] == b' ' {
            i += 1;
        }
        let uri_start = i;
        while i < b.len() && b[i] != b' ' {
            i += 1;
        }
        if i == uri_start {
            return Err(LineError::new(ParseErrorKind::MissingElement("URI"), i));
        }
        let uri = value.subslice(uri_start..i);
        while i < b.len() && b[i] == b' ' {
            i += 1;
        }
        let attributes = if i < b.len() {
            Some(value.subslice(i..b.len()))
        } else {
            None
        };
        Ok(Extmap {
            id,
            direction,
            uri,
            attributes,
        })
    }
}

impl Encode for Extmap {
    fn encode(&self, out: &mut BytesMut) {
        put_u64(out, u64::from(self.id));
        if let Some(d) = self.direction {
            out.put_u8(b'/');
            out.put_slice(d.as_str().as_bytes());
        }
        out.put_u8(b' ');
        out.put_slice(self.uri.as_bytes());
        if let Some(attrs) = &self.attributes {
            out.put_u8(b' ');
            out.put_slice(attrs.as_bytes());
        }
    }
}

impl core::str::FromStr for Extmap {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Extmap::parse(&ByteStr::from(s)).map_err(ParseError::from)
    }
}

impl_display_via_encode!(Extmap);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_forms() {
        let e: Extmap = "1 urn:ietf:params:rtp-hdrext:ssrc-audio-level"
            .parse()
            .unwrap();
        assert_eq!(e.id, 1);
        assert_eq!(e.direction, None);
        assert_eq!(e.uri, "urn:ietf:params:rtp-hdrext:ssrc-audio-level");
        assert_eq!(e.attributes, None);

        let e: Extmap = "2/recvonly urn:example:ext short".parse().unwrap();
        assert_eq!(e.direction, Some(Direction::RecvOnly));
        assert_eq!(e.attributes.as_deref(), Some("short"));
    }

    #[test]
    fn round_trips() {
        for text in [
            "1 urn:ietf:params:rtp-hdrext:ssrc-audio-level",
            "2/sendonly urn:example:ext",
            "4096 urn:example:ext a b c",
        ] {
            let e: Extmap = text.parse().unwrap();
            assert_eq!(e.to_string(), text);
        }
    }

    #[test]
    fn rejects_damage() {
        assert!("".parse::<Extmap>().is_err());
        assert!("0 urn:x".parse::<Extmap>().is_err());
        assert!("1".parse::<Extmap>().is_err());
        assert!("1/upside-down urn:x".parse::<Extmap>().is_err());
        assert!("x urn:x".parse::<Extmap>().is_err());
    }

    #[test]
    fn builds() {
        let e = Extmap::new(3, "urn:example:ext").with_direction(Direction::SendRecv);
        assert_eq!(
            e.into_attribute().to_string(),
            "extmap:3/sendrecv urn:example:ext"
        );
    }
}
