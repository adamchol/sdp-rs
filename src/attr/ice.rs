//! ICE attributes (RFC 8839): [`Candidate`] (`a=candidate:`) and
//! [`IceOptions`] (`a=ice-options:`). `a=ice-ufrag:` and `a=ice-pwd:` are
//! free-form token values, exposed as plain strings via
//! [`Attributes::ice_ufrag`](super::Attributes::ice_ufrag) and
//! [`Attributes::ice_pwd`](super::Attributes::ice_pwd).

use super::Attribute;
use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode, put_u64};
use crate::error::{LineError, ParseError, ParseErrorKind};
use crate::scan;
use bytes::{BufMut, BytesMut};

/// An ICE candidate type (RFC 8839 §5.1): the `typ` value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CandidateKind {
    /// `host` — a candidate obtained directly from a local interface.
    Host,
    /// `srflx` — server-reflexive, learned via STUN.
    Srflx,
    /// `prflx` — peer-reflexive, learned from connectivity checks.
    Prflx,
    /// `relay` — relayed through a TURN server.
    Relay,
    /// Any other token, kept as received.
    Other(ByteStr),
}

impl CandidateKind {
    /// Classifies a token (case-insensitively for the known values).
    pub fn from_token(token: impl Into<ByteStr>) -> CandidateKind {
        let token = token.into();
        match () {
            _ if token.eq_ignore_ascii_case("host") => CandidateKind::Host,
            _ if token.eq_ignore_ascii_case("srflx") => CandidateKind::Srflx,
            _ if token.eq_ignore_ascii_case("prflx") => CandidateKind::Prflx,
            _ if token.eq_ignore_ascii_case("relay") => CandidateKind::Relay,
            _ => CandidateKind::Other(token),
        }
    }

    /// The canonical wire spelling.
    pub fn as_str(&self) -> &str {
        match self {
            CandidateKind::Host => "host",
            CandidateKind::Srflx => "srflx",
            CandidateKind::Prflx => "prflx",
            CandidateKind::Relay => "relay",
            CandidateKind::Other(t) => t.as_str(),
        }
    }
}

impl core::fmt::Display for CandidateKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An ICE candidate transport (RFC 8839 §5.1). Only `UDP` is defined by the
/// RFC; `TCP` comes from RFC 6544.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CandidateTransport {
    /// `UDP`
    Udp,
    /// `TCP` (RFC 6544)
    Tcp,
    /// Any other token, kept as received.
    Other(ByteStr),
}

impl CandidateTransport {
    /// Classifies a token (case-insensitively for the known values).
    pub fn from_token(token: impl Into<ByteStr>) -> CandidateTransport {
        let token = token.into();
        match () {
            _ if token.eq_ignore_ascii_case("UDP") => CandidateTransport::Udp,
            _ if token.eq_ignore_ascii_case("TCP") => CandidateTransport::Tcp,
            _ => CandidateTransport::Other(token),
        }
    }

    /// The canonical wire spelling.
    pub fn as_str(&self) -> &str {
        match self {
            CandidateTransport::Udp => "UDP",
            CandidateTransport::Tcp => "TCP",
            CandidateTransport::Other(t) => t.as_str(),
        }
    }
}

impl core::fmt::Display for CandidateTransport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The `a=candidate:` attribute (RFC 8839 §5.1): one ICE candidate.
///
/// ```
/// use sdp_rs::{Candidate, CandidateKind, CandidateTransport};
///
/// let c: Candidate = "0 1 UDP 2122252543 198.51.100.1 54609 typ host"
///     .parse()
///     .unwrap();
/// assert_eq!(c.kind, CandidateKind::Host);
/// assert_eq!(c.transport, CandidateTransport::Udp);
/// assert_eq!((c.component, c.port), (1, 54609));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// Foundation: groups candidates obtained the same way (`1*32ice-char`).
    pub foundation: ByteStr,
    /// Component id: `1` for RTP, `2` for RTCP.
    pub component: u16,
    /// The transport protocol.
    pub transport: CandidateTransport,
    /// Candidate priority (higher is preferred).
    pub priority: u32,
    /// The candidate address — an IP literal or FQDN, kept raw.
    pub address: ByteStr,
    /// The candidate port.
    pub port: u16,
    /// The candidate type (after the literal `typ`).
    pub kind: CandidateKind,
    /// Related address (`raddr`), for reflexive/relayed candidates.
    pub raddr: Option<ByteStr>,
    /// Related port (`rport`).
    pub rport: Option<u16>,
    /// Remaining extension name/value pairs (`tcptype`, `generation`, …),
    /// in wire order.
    pub extensions: Vec<(ByteStr, ByteStr)>,
}

impl Candidate {
    /// Creates a candidate with no related address and no extensions.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        foundation: impl Into<ByteStr>,
        component: u16,
        transport: CandidateTransport,
        priority: u32,
        address: impl Into<ByteStr>,
        port: u16,
        kind: CandidateKind,
    ) -> Candidate {
        Candidate {
            foundation: foundation.into(),
            component,
            transport,
            priority,
            address: address.into(),
            port,
            kind,
            raddr: None,
            rport: None,
            extensions: Vec::new(),
        }
    }

    /// Sets the related address and port (`raddr`/`rport`).
    pub fn with_related(mut self, raddr: impl Into<ByteStr>, rport: u16) -> Candidate {
        self.raddr = Some(raddr.into());
        self.rport = Some(rport);
        self
    }

    /// Appends an extension name/value pair.
    pub fn with_extension(
        mut self,
        name: impl Into<ByteStr>,
        value: impl Into<ByteStr>,
    ) -> Candidate {
        self.extensions.push((name.into(), value.into()));
        self
    }

    /// The value of an extension pair, looked up case-insensitively.
    pub fn extension(&self, name: &str) -> Option<&ByteStr> {
        self.extensions
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }

    /// Converts into an `a=candidate:` [`Attribute`].
    pub fn into_attribute(self) -> Attribute {
        Attribute::new(ByteStr::from_static("candidate"), self.to_string())
    }

    pub(crate) fn parse(value: &ByteStr) -> Result<Candidate, LineError> {
        let f = scan::fields(value);
        if f.len() < 8 {
            return Err(LineError::new(
                ParseErrorKind::MissingElement("candidate field"),
                value.len(),
            ));
        }
        if !f[6].1.eq_ignore_ascii_case("typ") {
            return Err(LineError::new(
                ParseErrorKind::MissingElement("typ"),
                f[6].0,
            ));
        }
        let mut cand = Candidate {
            foundation: f[0].1.clone(),
            component: scan::parse_u16_at(&f[1].1, f[1].0)?,
            transport: CandidateTransport::from_token(f[2].1.clone()),
            priority: scan::parse_u32_at(&f[3].1, f[3].0)?,
            address: f[4].1.clone(),
            port: scan::parse_u16_at(&f[5].1, f[5].0)?,
            kind: CandidateKind::from_token(f[7].1.clone()),
            raddr: None,
            rport: None,
            extensions: Vec::new(),
        };
        let mut rest = f[8..].chunks_exact(2);
        for pair in &mut rest {
            let (name, val) = (&pair[0], &pair[1]);
            if cand.extensions.is_empty()
                && cand.raddr.is_none()
                && name.1.eq_ignore_ascii_case("raddr")
            {
                cand.raddr = Some(val.1.clone());
            } else if cand.extensions.is_empty()
                && cand.rport.is_none()
                && name.1.eq_ignore_ascii_case("rport")
            {
                cand.rport = Some(scan::parse_u16_at(&val.1, val.0)?);
            } else {
                cand.extensions.push((name.1.clone(), val.1.clone()));
            }
        }
        if let [(offset, _)] = rest.remainder() {
            return Err(LineError::new(
                ParseErrorKind::MissingElement("extension value"),
                *offset,
            ));
        }
        Ok(cand)
    }
}

impl Encode for Candidate {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.foundation.as_bytes());
        out.put_u8(b' ');
        put_u64(out, u64::from(self.component));
        out.put_u8(b' ');
        out.put_slice(self.transport.as_str().as_bytes());
        out.put_u8(b' ');
        put_u64(out, u64::from(self.priority));
        out.put_u8(b' ');
        out.put_slice(self.address.as_bytes());
        out.put_u8(b' ');
        put_u64(out, u64::from(self.port));
        out.put_slice(b" typ ");
        out.put_slice(self.kind.as_str().as_bytes());
        if let Some(raddr) = &self.raddr {
            out.put_slice(b" raddr ");
            out.put_slice(raddr.as_bytes());
        }
        if let Some(rport) = self.rport {
            out.put_slice(b" rport ");
            put_u64(out, u64::from(rport));
        }
        for (name, val) in &self.extensions {
            out.put_u8(b' ');
            out.put_slice(name.as_bytes());
            out.put_u8(b' ');
            out.put_slice(val.as_bytes());
        }
    }
}

impl core::str::FromStr for Candidate {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Candidate::parse(&ByteStr::from(s)).map_err(ParseError::from)
    }
}

/// The `a=ice-options:` attribute (RFC 8839 §5.6): a list of ICE option
/// tags (`trickle`, `ice2`, …).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IceOptions {
    /// The option tags, in wire order.
    pub options: Vec<ByteStr>,
}

impl IceOptions {
    /// Creates an options list.
    pub fn new<I>(options: I) -> IceOptions
    where
        I: IntoIterator,
        I::Item: Into<ByteStr>,
    {
        IceOptions {
            options: options.into_iter().map(Into::into).collect(),
        }
    }

    /// Whether a tag is present (case-insensitively).
    pub fn has(&self, tag: &str) -> bool {
        self.options.iter().any(|t| t.eq_ignore_ascii_case(tag))
    }

    /// Converts into an `a=ice-options:` [`Attribute`].
    pub fn into_attribute(self) -> Attribute {
        Attribute::new(ByteStr::from_static("ice-options"), self.to_string())
    }

    pub(crate) fn parse(value: &ByteStr) -> Result<IceOptions, LineError> {
        let f = scan::fields(value);
        if f.is_empty() {
            return Err(LineError::new(ParseErrorKind::ExpectedToken, 0));
        }
        Ok(IceOptions {
            options: f.into_iter().map(|(_, t)| t).collect(),
        })
    }
}

impl Encode for IceOptions {
    fn encode(&self, out: &mut BytesMut) {
        for (i, tag) in self.options.iter().enumerate() {
            if i > 0 {
                out.put_u8(b' ');
            }
            out.put_slice(tag.as_bytes());
        }
    }
}

impl core::str::FromStr for IceOptions {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        IceOptions::parse(&ByteStr::from(s)).map_err(ParseError::from)
    }
}

impl_display_via_encode!(Candidate, IceOptions);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_host_candidate() {
        let c: Candidate = "0 1 UDP 2122252543 198.51.100.1 54609 typ host"
            .parse()
            .unwrap();
        assert_eq!(c.foundation, "0");
        assert_eq!(c.component, 1);
        assert_eq!(c.transport, CandidateTransport::Udp);
        assert_eq!(c.priority, 2122252543);
        assert_eq!(c.address, "198.51.100.1");
        assert_eq!(c.port, 54609);
        assert_eq!(c.kind, CandidateKind::Host);
        assert_eq!((c.raddr, c.rport), (None, None));
        assert!(c.extensions.is_empty());
    }

    #[test]
    fn parses_srflx_with_related() {
        let c: Candidate =
            "1 2 UDP 1685987071 192.0.2.3 45664 typ srflx raddr 203.0.113.141 rport 8998"
                .parse()
                .unwrap();
        assert_eq!(c.kind, CandidateKind::Srflx);
        assert_eq!(c.raddr.as_deref(), Some("203.0.113.141"));
        assert_eq!(c.rport, Some(8998));
    }

    #[test]
    fn parses_tcp_extensions() {
        let c: Candidate = "2 1 tcp 1010827775 198.51.100.1 9 typ host tcptype active generation 0"
            .parse()
            .unwrap();
        assert_eq!(c.transport, CandidateTransport::Tcp);
        assert_eq!(c.extension("TCPTYPE").unwrap(), "active");
        assert_eq!(c.extension("generation").unwrap(), "0");
        assert_eq!(c.extension("nope"), None);
    }

    #[test]
    fn candidate_round_trips() {
        for text in [
            "0 1 UDP 2122252543 198.51.100.1 54609 typ host",
            "1 2 UDP 1685987071 192.0.2.3 45664 typ srflx raddr 203.0.113.141 rport 8998",
            "3 1 UDP 255 2001:db8::3 9 typ relayed-x generation 0",
        ] {
            let c: Candidate = text.parse().unwrap();
            assert_eq!(c.to_string(), text);
        }
    }

    #[test]
    fn other_kind_preserved_verbatim() {
        let c: Candidate = "0 1 UDP 1 h.example.com 9 typ Relayed".parse().unwrap();
        assert_eq!(c.kind, CandidateKind::Other(ByteStr::from("Relayed")));
        assert!(c.to_string().ends_with("typ Relayed"));
    }

    #[test]
    fn rejects_damage() {
        // missing typ keyword
        let e = "0 1 UDP 1 198.51.100.1 9 host"
            .parse::<Candidate>()
            .unwrap_err();
        assert_eq!(e.kind, ParseErrorKind::MissingElement("candidate field"));
        let e = "0 1 UDP 1 198.51.100.1 9 type host"
            .parse::<Candidate>()
            .unwrap_err();
        assert_eq!(e.kind, ParseErrorKind::MissingElement("typ"));
        // non-numeric / out-of-range fields
        assert!("0 x UDP 1 h 9 typ host".parse::<Candidate>().is_err());
        assert!("0 1 UDP 1 h 99999 typ host".parse::<Candidate>().is_err());
        // dangling extension name
        let e = "0 1 UDP 1 h 9 typ host generation"
            .parse::<Candidate>()
            .unwrap_err();
        assert_eq!(e.kind, ParseErrorKind::MissingElement("extension value"));
        // bad rport
        assert!(
            "0 1 UDP 1 h 9 typ srflx raddr a rport x"
                .parse::<Candidate>()
                .is_err()
        );
    }

    #[test]
    fn builds_and_encodes() {
        let c = Candidate::new(
            "1",
            1,
            CandidateTransport::Udp,
            2122252543,
            "198.51.100.1",
            54609,
            CandidateKind::Srflx,
        )
        .with_related("10.0.1.1", 8998)
        .with_extension("generation", "0");
        assert_eq!(
            c.to_string(),
            "1 1 UDP 2122252543 198.51.100.1 54609 typ srflx raddr 10.0.1.1 rport 8998 generation 0"
        );
        let a = c.into_attribute();
        assert_eq!(a.name, "candidate");
    }

    #[test]
    fn ice_options_parse_and_encode() {
        let o: IceOptions = "trickle ice2".parse().unwrap();
        assert!(o.has("trickle") && o.has("ICE2") && !o.has("rtp+ecn"));
        assert_eq!(o.to_string(), "trickle ice2");
        assert!("".parse::<IceOptions>().is_err());
        assert_eq!(
            IceOptions::new(["trickle"]).into_attribute().to_string(),
            "ice-options:trickle"
        );
    }
}
