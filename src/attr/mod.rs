//! Attributes (`a=` lines): the raw [`Attribute`] value, the
//! [`Attributes`]/[`AttributesMut`] views, and the typed attribute values —
//! [`Rtpmap`], [`Fmtp`], [`Direction`], [`Ssrc`], plus the ICE
//! ([`Candidate`], [`IceOptions`]), DTLS ([`Fingerprint`], [`Setup`]),
//! grouping ([`Group`]) and RTCP ([`Rtcp`], [`RtcpFb`], [`Extmap`])
//! families in their submodules.
//!
//! Attributes are stored raw and parsed *on access* (like sip-rs's typed
//! parameters): a damaged `a=rtpmap:` never affects parsing the session, it
//! just surfaces as an `Err` from [`Attributes::rtpmaps`].

mod crypto;
mod dtls;
mod extmap;
mod group;
mod ice;
mod rtcp;

pub use crypto::{Crypto, CryptoSuite, KeyInfo};
pub use dtls::{Fingerprint, FingerprintAlg, Setup};
pub use extmap::Extmap;
pub use group::{Group, GroupSemantics};
pub use ice::{Candidate, CandidateKind, CandidateTransport, IceOptions};
pub use rtcp::{Rtcp, RtcpAddr, RtcpFb, RtcpFbKind, RtcpFbParam, RtcpFbPt};

use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode, put_u64};
use crate::error::{LineError, ParseError, ParseErrorKind};
use crate::line::{Line, LineEntry, insert_line, set_line};
use crate::scan;
use bytes::{BufMut, BytesMut};

/// One `a=` attribute: a flag (`a=sendrecv`) or a value
/// (`a=rtpmap:0 PCMU/8000`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    /// The attribute name (before the first `:`).
    pub name: ByteStr,
    /// The attribute value (after the first `:`), or `None` for flags.
    pub value: Option<ByteStr>,
}

impl Attribute {
    /// A valueless flag attribute (`a=sendrecv`).
    pub fn flag(name: impl Into<ByteStr>) -> Attribute {
        Attribute {
            name: name.into(),
            value: None,
        }
    }

    /// An `a=name:value` attribute.
    pub fn new(name: impl Into<ByteStr>, value: impl Into<ByteStr>) -> Attribute {
        Attribute {
            name: name.into(),
            value: Some(value.into()),
        }
    }

    pub(crate) fn parse(value: &ByteStr) -> Result<Attribute, LineError> {
        match memchr::memchr(b':', value.as_bytes()) {
            Some(0) => Err(LineError::new(ParseErrorKind::ExpectedToken, 0)),
            Some(colon) => Ok(Attribute {
                name: value.subslice(0..colon),
                value: Some(value.subslice(colon + 1..value.len())),
            }),
            None if value.is_empty() => Err(LineError::new(ParseErrorKind::ExpectedToken, 0)),
            None => Ok(Attribute {
                name: value.clone(),
                value: None,
            }),
        }
    }
}

impl Encode for Attribute {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.name.as_bytes());
        if let Some(v) = &self.value {
            out.put_u8(b':');
            out.put_slice(v.as_bytes());
        }
    }
}

/// The `a=rtpmap:` attribute (RFC 8866 §6.6): payload type to encoding
/// mapping.
///
/// ```
/// use sdp_rs::Rtpmap;
///
/// let rm: Rtpmap = "111 opus/48000/2".parse().unwrap();
/// assert_eq!((rm.payload, rm.clock_rate, rm.channels), (111, 48000, Some(2)));
/// assert_eq!(rm.encoding, "opus");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rtpmap {
    /// The RTP payload type number.
    pub payload: u8,
    /// The encoding name (case-insensitive on the wire).
    pub encoding: ByteStr,
    /// The clock rate in Hz.
    pub clock_rate: u32,
    /// Number of channels (audio only; absent means 1).
    pub channels: Option<u8>,
}

impl Rtpmap {
    /// Creates an rtpmap value.
    pub fn new(payload: u8, encoding: impl Into<ByteStr>, clock_rate: u32) -> Rtpmap {
        Rtpmap {
            payload,
            encoding: encoding.into(),
            clock_rate,
            channels: None,
        }
    }

    /// Sets the channel count.
    pub fn with_channels(mut self, channels: u8) -> Rtpmap {
        self.channels = Some(channels);
        self
    }

    /// Converts into an `a=rtpmap:` [`Attribute`].
    pub fn into_attribute(self) -> Attribute {
        Attribute::new(ByteStr::from_static("rtpmap"), self.to_string())
    }

    pub(crate) fn parse(value: &ByteStr) -> Result<Rtpmap, LineError> {
        let b = value.as_bytes();
        let mut i = 0;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        let payload = scan::parse_u8_at(&value[..i], 0)?;
        if i >= b.len() || b[i] != b' ' {
            return Err(LineError::new(ParseErrorKind::ExpectedChar(' '), i));
        }
        while i < b.len() && b[i] == b' ' {
            i += 1;
        }
        let enc_start = i;
        let slash = memchr::memchr(b'/', &b[i..])
            .map(|p| p + i)
            .ok_or(LineError::new(ParseErrorKind::ExpectedChar('/'), b.len()))?;
        if slash == enc_start {
            return Err(LineError::new(ParseErrorKind::ExpectedToken, enc_start));
        }
        let encoding = value.subslice(enc_start..slash);
        i = slash + 1;
        let clock_start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        let clock_rate = scan::parse_u32_at(&value[clock_start..i], clock_start)?;
        let channels = if i < b.len() && b[i] == b'/' {
            i += 1;
            let ch_start = i;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            Some(scan::parse_u8_at(&value[ch_start..i], ch_start)?)
        } else {
            None
        };
        while i < b.len() && b[i] == b' ' {
            i += 1;
        }
        if i != b.len() {
            return Err(LineError::new(ParseErrorKind::TrailingCharacters, i));
        }
        Ok(Rtpmap {
            payload,
            encoding,
            clock_rate,
            channels,
        })
    }
}

impl Encode for Rtpmap {
    fn encode(&self, out: &mut BytesMut) {
        put_u64(out, u64::from(self.payload));
        out.put_u8(b' ');
        out.put_slice(self.encoding.as_bytes());
        out.put_u8(b'/');
        put_u64(out, u64::from(self.clock_rate));
        if let Some(ch) = self.channels {
            out.put_u8(b'/');
            put_u64(out, u64::from(ch));
        }
    }
}

impl core::str::FromStr for Rtpmap {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Rtpmap::parse(&ByteStr::from(s)).map_err(ParseError::from)
    }
}

/// The `a=fmtp:` attribute (RFC 8866 §6.15): format-specific parameters,
/// kept opaque.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fmtp {
    /// The format this applies to — an RTP payload type number for RTP
    /// streams ([`payload`](Fmtp::payload) parses it), or an arbitrary
    /// format token otherwise.
    pub format: ByteStr,
    /// Everything after the format token, verbatim.
    pub params: ByteStr,
}

impl Fmtp {
    /// Creates an fmtp value.
    pub fn new(format: impl Into<ByteStr>, params: impl Into<ByteStr>) -> Fmtp {
        Fmtp {
            format: format.into(),
            params: params.into(),
        }
    }

    /// The format parsed as an RTP payload type number.
    pub fn payload(&self) -> Option<u8> {
        self.format.parse().ok()
    }

    /// Converts into an `a=fmtp:` [`Attribute`].
    pub fn into_attribute(self) -> Attribute {
        Attribute::new(ByteStr::from_static("fmtp"), self.to_string())
    }

    pub(crate) fn parse(value: &ByteStr) -> Result<Fmtp, LineError> {
        if value.is_empty() {
            return Err(LineError::new(ParseErrorKind::ExpectedToken, 0));
        }
        match memchr::memchr(b' ', value.as_bytes()) {
            Some(0) => Err(LineError::new(ParseErrorKind::ExpectedToken, 0)),
            Some(sp) => Ok(Fmtp {
                format: value.subslice(0..sp),
                params: value.subslice(sp + 1..value.len()),
            }),
            None => Ok(Fmtp {
                format: value.clone(),
                params: ByteStr::new(),
            }),
        }
    }
}

impl Encode for Fmtp {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.format.as_bytes());
        if !self.params.is_empty() {
            out.put_u8(b' ');
            out.put_slice(self.params.as_bytes());
        }
    }
}

impl core::str::FromStr for Fmtp {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Fmtp::parse(&ByteStr::from(s)).map_err(ParseError::from)
    }
}

/// A media direction (RFC 8866 §6.7, RFC 3264): `sendrecv` / `sendonly` /
/// `recvonly` / `inactive`, from the sender's point of view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Direction {
    /// `sendrecv` — the default when no direction attribute is present.
    #[default]
    SendRecv,
    /// `sendonly`
    SendOnly,
    /// `recvonly`
    RecvOnly,
    /// `inactive`
    Inactive,
}

impl Direction {
    /// The wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Direction::SendRecv => "sendrecv",
            Direction::SendOnly => "sendonly",
            Direction::RecvOnly => "recvonly",
            Direction::Inactive => "inactive",
        }
    }

    /// Classifies an attribute name (case-insensitively).
    pub fn from_name(name: &str) -> Option<Direction> {
        Some(match name {
            _ if name.eq_ignore_ascii_case("sendrecv") => Direction::SendRecv,
            _ if name.eq_ignore_ascii_case("sendonly") => Direction::SendOnly,
            _ if name.eq_ignore_ascii_case("recvonly") => Direction::RecvOnly,
            _ if name.eq_ignore_ascii_case("inactive") => Direction::Inactive,
            _ => return None,
        })
    }

    /// Whether this direction sends media.
    pub fn sends(self) -> bool {
        matches!(self, Direction::SendRecv | Direction::SendOnly)
    }

    /// Whether this direction receives media.
    pub fn recvs(self) -> bool {
        matches!(self, Direction::SendRecv | Direction::RecvOnly)
    }

    /// Builds a direction from send/receive flags.
    pub fn from_flags(send: bool, recv: bool) -> Direction {
        match (send, recv) {
            (true, true) => Direction::SendRecv,
            (true, false) => Direction::SendOnly,
            (false, true) => Direction::RecvOnly,
            (false, false) => Direction::Inactive,
        }
    }

    /// The direction as seen from the other side (`sendonly` ↔ `recvonly`).
    pub fn reversed(self) -> Direction {
        Direction::from_flags(self.recvs(), self.sends())
    }

    /// The direction both `self` and `other` allow.
    pub fn intersect(self, other: Direction) -> Direction {
        Direction::from_flags(self.sends() && other.sends(), self.recvs() && other.recvs())
    }
}

impl core::fmt::Display for Direction {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl core::str::FromStr for Direction {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Direction::from_name(s).ok_or(ParseError::new(ParseErrorKind::ExpectedToken, 0))
    }
}

/// One `a=ssrc:` attribute (RFC 5576): the SSRC id, with everything after it
/// kept raw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ssrc {
    /// The synchronization source identifier.
    pub id: u32,
    /// The rest of the value (`cname:user@host`, …), verbatim.
    pub info: Option<ByteStr>,
}

impl Ssrc {
    pub(crate) fn parse(value: &ByteStr) -> Result<Ssrc, LineError> {
        let b = value.as_bytes();
        let mut i = 0;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        let id = scan::parse_u32_at(&value[..i], 0)?;
        while i < b.len() && b[i] == b' ' {
            i += 1;
        }
        let info = if i < b.len() {
            Some(value.subslice(i..value.len()))
        } else {
            None
        };
        Ok(Ssrc { id, info })
    }
}

/// A read-only view of the `a=` attributes of a session or media section, in
/// wire order.
///
/// Typed accessors ([`rtpmaps`](Attributes::rtpmaps),
/// [`direction`](Attributes::direction), …) parse on access; a damaged
/// attribute value surfaces there as an `Err` or `None` without ever having
/// affected session parsing. Name lookup is case-insensitive for robustness.
#[derive(Debug, Clone, Copy)]
pub struct Attributes<'a> {
    pub(crate) entries: &'a [LineEntry],
}

impl<'a> Attributes<'a> {
    /// Iterates all attributes in wire order.
    pub fn iter(self) -> impl Iterator<Item = &'a Attribute> {
        self.entries.iter().filter_map(|e| match &e.line {
            Line::Attribute(a) => Some(a),
            _ => None,
        })
    }

    /// Number of attributes.
    pub fn len(self) -> usize {
        self.iter().count()
    }

    /// Whether there are no attributes.
    pub fn is_empty(self) -> bool {
        self.iter().next().is_none()
    }

    /// The first attribute with this name.
    pub fn get(self, name: &str) -> Option<&'a Attribute> {
        self.iter().find(|a| a.name.eq_ignore_ascii_case(name))
    }

    /// Every attribute with this name, in wire order.
    pub fn all(self, name: &str) -> impl Iterator<Item = &'a Attribute> {
        let name = name.to_owned();
        self.iter()
            .filter(move |a| a.name.eq_ignore_ascii_case(&name))
    }

    /// The value of the first attribute with this name that has one.
    pub fn value_of(self, name: &str) -> Option<&'a str> {
        self.iter().find_map(|a| {
            if a.name.eq_ignore_ascii_case(name) {
                a.value.as_deref()
            } else {
                None
            }
        })
    }

    /// Whether a *flag* attribute (no value) with this name is present.
    pub fn has_flag(self, name: &str) -> bool {
        self.iter()
            .any(|a| a.value.is_none() && a.name.eq_ignore_ascii_case(name))
    }

    /// Whether any attribute with this name is present.
    pub fn contains(self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// Every `a=rtpmap:` value, parsed on access.
    pub fn rtpmaps(self) -> impl Iterator<Item = Result<Rtpmap, LineError>> {
        self.all("rtpmap")
            .map(|a| Rtpmap::parse(required_value(a)?))
    }

    /// The rtpmap for a payload type, if present and well-formed.
    pub fn rtpmap(self, payload: u8) -> Option<Rtpmap> {
        self.rtpmaps().flatten().find(|rm| rm.payload == payload)
    }

    /// Every `a=fmtp:` value, parsed on access.
    pub fn fmtps(self) -> impl Iterator<Item = Result<Fmtp, LineError>> {
        self.all("fmtp").map(|a| Fmtp::parse(required_value(a)?))
    }

    /// The fmtp for a payload type, if present and well-formed.
    pub fn fmtp(self, payload: u8) -> Option<Fmtp> {
        self.fmtps()
            .flatten()
            .find(|f| f.payload() == Some(payload))
    }

    /// The explicit direction attribute, if any. Absence means `sendrecv`
    /// (at session level) or "inherit from session level" (at media level) —
    /// see [`Session::media_direction`](crate::Session::media_direction).
    pub fn direction(self) -> Option<Direction> {
        self.iter()
            .find_map(|a| match Direction::from_name(&a.name) {
                Some(d) if a.value.is_none() => Some(d),
                _ => None,
            })
    }

    /// The `a=ptime:` value in milliseconds.
    pub fn ptime(self) -> Option<u64> {
        self.value_of("ptime")?.trim().parse().ok()
    }

    /// The `a=maxptime:` value in milliseconds.
    pub fn maxptime(self) -> Option<u64> {
        self.value_of("maxptime")?.trim().parse().ok()
    }

    /// The `a=mid:` value (RFC 5888 media stream identification).
    pub fn mid(self) -> Option<&'a str> {
        self.value_of("mid")
    }

    /// Every `a=ssrc:` value, parsed on access.
    pub fn ssrcs(self) -> impl Iterator<Item = Result<Ssrc, LineError>> {
        self.all("ssrc").map(|a| Ssrc::parse(required_value(a)?))
    }

    /// Every `a=candidate:` value (RFC 8839, media-level), parsed on access.
    pub fn candidates(self) -> impl Iterator<Item = Result<Candidate, LineError>> {
        self.all("candidate")
            .map(|a| Candidate::parse(required_value(a)?))
    }

    /// The `a=ice-ufrag:` value (RFC 8839, session or media level).
    pub fn ice_ufrag(self) -> Option<&'a str> {
        self.value_of("ice-ufrag")
    }

    /// The `a=ice-pwd:` value (RFC 8839, session or media level).
    pub fn ice_pwd(self) -> Option<&'a str> {
        self.value_of("ice-pwd")
    }

    /// The `a=ice-options:` value (RFC 8839, session or media level),
    /// parsed on access.
    pub fn ice_options(self) -> Option<Result<IceOptions, LineError>> {
        self.get("ice-options")
            .map(|a| IceOptions::parse(required_value(a)?))
    }

    /// Every `a=fingerprint:` value (RFC 8122, session or media level),
    /// parsed on access.
    pub fn fingerprints(self) -> impl Iterator<Item = Result<Fingerprint, LineError>> {
        self.all("fingerprint")
            .map(|a| Fingerprint::parse(required_value(a)?))
    }

    /// The first well-formed `a=fingerprint:` value.
    pub fn fingerprint(self) -> Option<Fingerprint> {
        self.fingerprints().flatten().next()
    }

    /// The `a=setup:` value (RFC 4145, session or media level), parsed on
    /// access.
    pub fn setup(self) -> Option<Result<Setup, LineError>> {
        self.get("setup").map(|a| Setup::parse(required_value(a)?))
    }

    /// Every `a=group:` value (RFC 5888, session-level), parsed on access.
    pub fn groups(self) -> impl Iterator<Item = Result<Group, LineError>> {
        self.all("group").map(|a| Group::parse(required_value(a)?))
    }

    /// The first well-formed `BUNDLE` group (RFC 9143, session-level).
    pub fn bundle(self) -> Option<Group> {
        self.groups()
            .flatten()
            .find(|g| g.semantics == GroupSemantics::Bundle)
    }

    /// The `a=rtcp:` value (RFC 3605, media-level), parsed on access.
    pub fn rtcp(self) -> Option<Result<Rtcp, LineError>> {
        self.get("rtcp").map(|a| Rtcp::parse(required_value(a)?))
    }

    /// Whether the `a=rtcp-mux` flag (RFC 5761, media-level) is present.
    pub fn rtcp_mux(self) -> bool {
        self.has_flag("rtcp-mux")
    }

    /// Whether the `a=rtcp-mux-only` flag (RFC 8858, media-level) is
    /// present.
    pub fn rtcp_mux_only(self) -> bool {
        self.has_flag("rtcp-mux-only")
    }

    /// Every `a=rtcp-fb:` value (RFC 4585, media-level), parsed on access.
    pub fn rtcp_fbs(self) -> impl Iterator<Item = Result<RtcpFb, LineError>> {
        self.all("rtcp-fb")
            .map(|a| RtcpFb::parse(required_value(a)?))
    }

    /// The well-formed `a=rtcp-fb:` values applying to a payload type,
    /// directly or via the `*` wildcard.
    pub fn rtcp_fb(self, payload: u8) -> impl Iterator<Item = RtcpFb> {
        self.rtcp_fbs()
            .flatten()
            .filter(move |fb| fb.payload.applies_to(payload))
    }

    /// Every `a=extmap:` value (RFC 8285, session or media level), parsed
    /// on access.
    pub fn extmaps(self) -> impl Iterator<Item = Result<Extmap, LineError>> {
        self.all("extmap")
            .map(|a| Extmap::parse(required_value(a)?))
    }

    /// Every `a=crypto:` value (RFC 4568, media-level), parsed on access.
    pub fn cryptos(self) -> impl Iterator<Item = Result<Crypto, LineError>> {
        self.all("crypto")
            .map(|a| Crypto::parse(required_value(a)?))
    }

    /// The well-formed `a=crypto:` value with this tag, if any.
    pub fn crypto(self, tag: u32) -> Option<Crypto> {
        self.cryptos().flatten().find(|c| c.tag == tag)
    }
}

fn required_value(a: &Attribute) -> Result<&ByteStr, LineError> {
    a.value.as_ref().ok_or(LineError::new(
        ParseErrorKind::MissingElement("attribute value"),
        0,
    ))
}

/// A mutable view of the `a=` attributes of a session or media section.
///
/// Mutation drops the raw bytes of touched lines only; everything else keeps
/// re-encoding byte-exactly. Use
/// [`view`](AttributesMut::view) for read access while holding this.
#[derive(Debug)]
pub struct AttributesMut<'a> {
    pub(crate) entries: &'a mut Vec<LineEntry>,
}

impl AttributesMut<'_> {
    /// A read-only view of the same attributes.
    pub fn view(&self) -> Attributes<'_> {
        Attributes {
            entries: self.entries,
        }
    }

    /// Appends an attribute (after all existing attributes).
    pub fn push(&mut self, attr: Attribute) {
        insert_line(self.entries, Line::Attribute(attr));
    }

    /// Sets `name` to `value`, replacing the first attribute of that name in
    /// place or appending.
    pub fn set(&mut self, name: impl Into<ByteStr>, value: impl Into<ByteStr>) {
        let attr = Attribute::new(name, value);
        let name = attr.name.clone();
        set_line(
            self.entries,
            |l| matches!(l, Line::Attribute(a) if a.name.eq_ignore_ascii_case(&name)),
            Line::Attribute(attr),
        );
    }

    /// Sets a flag attribute (idempotent).
    pub fn set_flag(&mut self, name: impl Into<ByteStr>) {
        let name = name.into();
        if !self.view().contains(&name) {
            self.push(Attribute::flag(name));
        }
    }

    /// Removes every attribute with this name; returns how many were removed.
    pub fn remove_all(&mut self, name: &str) -> usize {
        crate::line::remove_lines(
            self.entries,
            |l| matches!(l, Line::Attribute(a) if a.name.eq_ignore_ascii_case(name)),
        )
    }
}

impl_display_via_encode!(Attribute, Rtpmap, Fmtp);

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(lines: &[&str]) -> Vec<LineEntry> {
        lines
            .iter()
            .map(|l| {
                LineEntry::new(crate::line::classify(
                    l.as_bytes()[0],
                    ByteStr::from(&l[2..]),
                ))
            })
            .collect()
    }

    #[test]
    fn parses_flag_and_valued() {
        let a = Attribute::parse(&ByteStr::from("sendonly")).unwrap();
        assert_eq!((a.name.as_str(), a.value.is_none()), ("sendonly", true));
        let a = Attribute::parse(&ByteStr::from("rtpmap:0 PCMU/8000")).unwrap();
        assert_eq!(a.value.as_ref().unwrap(), "0 PCMU/8000");
        assert_eq!(a.to_string(), "rtpmap:0 PCMU/8000");
        assert!(Attribute::parse(&ByteStr::from(":x")).is_err());
        assert!(Attribute::parse(&ByteStr::from("")).is_err());
    }

    #[test]
    fn rtpmap_round_trips() {
        for text in ["0 PCMU/8000", "111 opus/48000/2", "99 h263-1998/90000"] {
            let rm: Rtpmap = text.parse().unwrap();
            assert_eq!(rm.to_string(), text);
        }
    }

    #[test]
    fn rtpmap_rejects_damage() {
        assert!("x PCMU/8000".parse::<Rtpmap>().is_err());
        assert!("0 PCMU".parse::<Rtpmap>().is_err());
        assert!("0 /8000".parse::<Rtpmap>().is_err());
        assert!("0 PCMU/80x0".parse::<Rtpmap>().is_err());
        assert!("300 PCMU/8000".parse::<Rtpmap>().is_err());
    }

    #[test]
    fn fmtp_splits_format() {
        let f: Fmtp = "97 mode=20;bitrate=8000".parse().unwrap();
        assert_eq!(f.payload(), Some(97));
        assert_eq!(f.params, "mode=20;bitrate=8000");
        assert_eq!(f.to_string(), "97 mode=20;bitrate=8000");
        let f: Fmtp = "webrtc-datachannel max-message-size=65536".parse().unwrap();
        assert_eq!(f.payload(), None);
    }

    #[test]
    fn direction_algebra() {
        assert_eq!(Direction::SendOnly.reversed(), Direction::RecvOnly);
        assert_eq!(Direction::SendRecv.reversed(), Direction::SendRecv);
        assert_eq!(
            Direction::SendRecv.intersect(Direction::SendOnly),
            Direction::SendOnly
        );
        assert_eq!(
            Direction::RecvOnly.intersect(Direction::SendOnly),
            Direction::Inactive
        );
        assert_eq!(
            "sendrecv".parse::<Direction>().unwrap(),
            Direction::SendRecv
        );
    }

    #[test]
    fn typed_views_parse_on_access() {
        let lines = entries(&[
            "a=rtpmap:0 PCMU/8000",
            "a=rtpmap:111 opus/48000/2",
            "a=rtpmap:98 broken",
            "a=fmtp:111 minptime=10;useinbandfec=1",
            "a=ptime:20",
            "a=sendonly",
            "a=mid:audio1",
            "a=ssrc:314159 cname:host@example.com",
        ]);
        let attrs = Attributes { entries: &lines };
        assert_eq!(attrs.len(), 8);
        assert_eq!(attrs.rtpmaps().count(), 3);
        assert_eq!(attrs.rtpmaps().filter(Result::is_err).count(), 1);
        assert_eq!(attrs.rtpmap(111).unwrap().encoding, "opus");
        assert_eq!(attrs.rtpmap(98), None);
        assert_eq!(
            attrs.fmtp(111).unwrap().params,
            "minptime=10;useinbandfec=1"
        );
        assert_eq!(attrs.ptime(), Some(20));
        assert_eq!(attrs.direction(), Some(Direction::SendOnly));
        assert_eq!(attrs.mid(), Some("audio1"));
        let ssrc = attrs.ssrcs().next().unwrap().unwrap();
        assert_eq!(ssrc.id, 314159);
        assert_eq!(ssrc.info.unwrap(), "cname:host@example.com");
        assert!(attrs.has_flag("sendonly"));
        assert!(!attrs.has_flag("ptime"));
    }

    #[test]
    fn mutable_view_edits() {
        let mut lines = entries(&["a=rtpmap:0 PCMU/8000", "a=ptime:20"]);
        let mut attrs = AttributesMut {
            entries: &mut lines,
        };
        attrs.set("ptime", "30");
        attrs.set_flag("sendonly");
        attrs.set_flag("sendonly"); // idempotent
        assert_eq!(attrs.remove_all("rtpmap"), 1);
        let attrs = Attributes { entries: &lines };
        assert_eq!(attrs.ptime(), Some(30));
        assert!(attrs.has_flag("sendonly"));
        assert_eq!(attrs.len(), 2);
    }
}
