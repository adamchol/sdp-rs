//! RTCP attributes: [`Rtcp`] (`a=rtcp:`, RFC 3605) and [`RtcpFb`]
//! (`a=rtcp-fb:`, RFC 4585 §4.2, with the `ccm` messages of RFC 5104).
//! The `a=rtcp-mux` (RFC 5761) and `a=rtcp-mux-only` (RFC 8858) flags have
//! no value to type — see [`Attributes::rtcp_mux`](super::Attributes::rtcp_mux).

use super::Attribute;
use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode, put_u64};
use crate::error::{LineError, ParseError, ParseErrorKind};
use crate::scan;
use crate::types::AddrType;
use bytes::{BufMut, BytesMut};

/// The `a=rtcp:` attribute (RFC 3605 §2.1): the port (and optionally
/// address) RTCP is received on, when it is not RTP port + 1.
///
/// ```
/// use sdp_rs::Rtcp;
///
/// let r: Rtcp = "53020 IN IP4 126.16.64.4".parse().unwrap();
/// assert_eq!(r.port, 53020);
/// assert_eq!(r.addr.unwrap().address, "126.16.64.4");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rtcp {
    /// The RTCP port.
    pub port: u16,
    /// The RTCP address, when it differs from the connection address.
    pub addr: Option<RtcpAddr>,
}

/// The optional address part of an [`Rtcp`] attribute:
/// `nettype SP addrtype SP connection-address`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtcpAddr {
    /// Network type, `IN` for internet.
    pub nettype: ByteStr,
    /// Address type of `address`.
    pub addrtype: AddrType,
    /// The RTCP address.
    pub address: ByteStr,
}

impl Rtcp {
    /// Creates a port-only rtcp value.
    pub fn new(port: u16) -> Rtcp {
        Rtcp { port, addr: None }
    }

    /// Sets an `IN` address, inferring the address type.
    pub fn with_address(mut self, address: impl Into<ByteStr>) -> Rtcp {
        let address = address.into();
        self.addr = Some(RtcpAddr {
            nettype: ByteStr::from_static("IN"),
            addrtype: AddrType::of_address(&address),
            address,
        });
        self
    }

    /// Converts into an `a=rtcp:` [`Attribute`].
    pub fn into_attribute(self) -> Attribute {
        Attribute::new(ByteStr::from_static("rtcp"), self.to_string())
    }

    pub(crate) fn parse(value: &ByteStr) -> Result<Rtcp, LineError> {
        let f = scan::fields(value);
        match f.len() {
            0 => Err(LineError::new(ParseErrorKind::ExpectedDigit, 0)),
            1 => Ok(Rtcp {
                port: scan::parse_u16_at(&f[0].1, f[0].0)?,
                addr: None,
            }),
            4 => Ok(Rtcp {
                port: scan::parse_u16_at(&f[0].1, f[0].0)?,
                addr: Some(RtcpAddr {
                    nettype: f[1].1.clone(),
                    addrtype: AddrType::from_token(f[2].1.clone()),
                    address: f[3].1.clone(),
                }),
            }),
            n if n < 4 => Err(LineError::new(
                ParseErrorKind::MissingElement("rtcp address"),
                value.len(),
            )),
            _ => Err(LineError::new(ParseErrorKind::TrailingCharacters, f[4].0)),
        }
    }
}

impl Encode for Rtcp {
    fn encode(&self, out: &mut BytesMut) {
        put_u64(out, u64::from(self.port));
        if let Some(addr) = &self.addr {
            out.put_u8(b' ');
            out.put_slice(addr.nettype.as_bytes());
            out.put_u8(b' ');
            out.put_slice(addr.addrtype.as_str().as_bytes());
            out.put_u8(b' ');
            out.put_slice(addr.address.as_bytes());
        }
    }
}

impl core::str::FromStr for Rtcp {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Rtcp::parse(&ByteStr::from(s)).map_err(ParseError::from)
    }
}

/// The format an [`RtcpFb`] attribute applies to: a payload type or the
/// `*` wildcard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RtcpFbPt {
    /// `*` — applies to all formats of the media section.
    All,
    /// A single format token (an RTP payload type number for RTP streams;
    /// [`payload`](RtcpFbPt::payload) parses it).
    Format(ByteStr),
}

impl RtcpFbPt {
    /// The format parsed as an RTP payload type number.
    pub fn payload(&self) -> Option<u8> {
        match self {
            RtcpFbPt::All => None,
            RtcpFbPt::Format(f) => f.parse().ok(),
        }
    }

    /// Whether this applies to the given payload type (directly or via `*`).
    pub fn applies_to(&self, payload: u8) -> bool {
        match self {
            RtcpFbPt::All => true,
            RtcpFbPt::Format(_) => self.payload() == Some(payload),
        }
    }
}

impl From<u8> for RtcpFbPt {
    fn from(payload: u8) -> RtcpFbPt {
        RtcpFbPt::Format(ByteStr::from(payload.to_string()))
    }
}

/// An RTCP feedback type (RFC 4585 §4.2; `ccm` from RFC 5104).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RtcpFbKind {
    /// `ack` — positive acknowledgements.
    Ack,
    /// `nack` — negative acknowledgements.
    Nack,
    /// `ccm` — codec control messages (RFC 5104).
    Ccm,
    /// `trr-int` with its interval in milliseconds.
    TrrInt(u32),
    /// Any other feedback id (`goog-remb`, `transport-cc`, …), kept as
    /// received.
    Other(ByteStr),
}

impl RtcpFbKind {
    /// The canonical wire spelling (`trr-int` without its value).
    pub fn as_str(&self) -> &str {
        match self {
            RtcpFbKind::Ack => "ack",
            RtcpFbKind::Nack => "nack",
            RtcpFbKind::Ccm => "ccm",
            RtcpFbKind::TrrInt(_) => "trr-int",
            RtcpFbKind::Other(t) => t.as_str(),
        }
    }
}

impl core::fmt::Display for RtcpFbKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An RTCP feedback parameter (RFC 4585 §4.2, RFC 5104 §7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RtcpFbParam {
    /// `pli` — picture loss indication (`nack pli`).
    Pli,
    /// `sli` — slice loss indication (`nack sli`).
    Sli,
    /// `rpsi` — reference picture selection indication.
    Rpsi,
    /// `fir` — full intra request (`ccm fir`, RFC 5104).
    Fir,
    /// `tmmbr` — temporary maximum media stream bit rate (`ccm tmmbr`).
    Tmmbr,
    /// `tstr` — temporal-spatial trade-off (`ccm tstr`).
    Tstr,
    /// `vbcm` — video back channel messages (`ccm vbcm`).
    Vbcm,
    /// `app` — application layer feedback.
    App,
    /// Any other token, kept as received.
    Other(ByteStr),
}

impl RtcpFbParam {
    /// Classifies a token (case-insensitively for the known values).
    pub fn from_token(token: impl Into<ByteStr>) -> RtcpFbParam {
        let token = token.into();
        match () {
            _ if token.eq_ignore_ascii_case("pli") => RtcpFbParam::Pli,
            _ if token.eq_ignore_ascii_case("sli") => RtcpFbParam::Sli,
            _ if token.eq_ignore_ascii_case("rpsi") => RtcpFbParam::Rpsi,
            _ if token.eq_ignore_ascii_case("fir") => RtcpFbParam::Fir,
            _ if token.eq_ignore_ascii_case("tmmbr") => RtcpFbParam::Tmmbr,
            _ if token.eq_ignore_ascii_case("tstr") => RtcpFbParam::Tstr,
            _ if token.eq_ignore_ascii_case("vbcm") => RtcpFbParam::Vbcm,
            _ if token.eq_ignore_ascii_case("app") => RtcpFbParam::App,
            _ => RtcpFbParam::Other(token),
        }
    }

    /// The canonical wire spelling.
    pub fn as_str(&self) -> &str {
        match self {
            RtcpFbParam::Pli => "pli",
            RtcpFbParam::Sli => "sli",
            RtcpFbParam::Rpsi => "rpsi",
            RtcpFbParam::Fir => "fir",
            RtcpFbParam::Tmmbr => "tmmbr",
            RtcpFbParam::Tstr => "tstr",
            RtcpFbParam::Vbcm => "vbcm",
            RtcpFbParam::App => "app",
            RtcpFbParam::Other(t) => t.as_str(),
        }
    }
}

impl core::fmt::Display for RtcpFbParam {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The `a=rtcp-fb:` attribute (RFC 4585 §4.2): RTCP feedback capability for
/// a format.
///
/// ```
/// use sdp_rs::{RtcpFb, RtcpFbKind, RtcpFbParam, RtcpFbPt};
///
/// let fb: RtcpFb = "96 nack pli".parse().unwrap();
/// assert_eq!(fb.payload, RtcpFbPt::from(96));
/// assert_eq!(fb.kind, RtcpFbKind::Nack);
/// assert_eq!(fb.param, Some(RtcpFbParam::Pli));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtcpFb {
    /// The format this applies to.
    pub payload: RtcpFbPt,
    /// The feedback type.
    pub kind: RtcpFbKind,
    /// The feedback parameter, if any (always `None` for
    /// [`TrrInt`](RtcpFbKind::TrrInt), whose value lives in the variant).
    pub param: Option<RtcpFbParam>,
    /// Anything after the parameter (an `app`/`token` byte-string),
    /// verbatim.
    pub tail: Option<ByteStr>,
}

impl RtcpFb {
    /// Creates a feedback value with no parameter.
    pub fn new(payload: impl Into<RtcpFbPt>, kind: RtcpFbKind) -> RtcpFb {
        RtcpFb {
            payload: payload.into(),
            kind,
            param: None,
            tail: None,
        }
    }

    /// Sets the parameter.
    pub fn with_param(mut self, param: RtcpFbParam) -> RtcpFb {
        self.param = Some(param);
        self
    }

    /// Sets the trailing byte-string.
    pub fn with_tail(mut self, tail: impl Into<ByteStr>) -> RtcpFb {
        self.tail = Some(tail.into());
        self
    }

    /// Converts into an `a=rtcp-fb:` [`Attribute`].
    pub fn into_attribute(self) -> Attribute {
        Attribute::new(ByteStr::from_static("rtcp-fb"), self.to_string())
    }

    pub(crate) fn parse(value: &ByteStr) -> Result<RtcpFb, LineError> {
        let b = value.as_bytes();
        let mut i = 0;
        let pt_end = next_space(b, i);
        if pt_end == 0 {
            return Err(LineError::new(ParseErrorKind::ExpectedToken, 0));
        }
        let payload = if &value[..pt_end] == "*" {
            RtcpFbPt::All
        } else {
            RtcpFbPt::Format(value.subslice(0..pt_end))
        };
        i = skip_spaces(b, pt_end);
        let kind_end = next_space(b, i);
        if kind_end == i {
            return Err(LineError::new(
                ParseErrorKind::MissingElement("feedback type"),
                i,
            ));
        }
        let kind_tok = value.subslice(i..kind_end);
        i = skip_spaces(b, kind_end);
        let (kind, param, tail) = if kind_tok.eq_ignore_ascii_case("trr-int") {
            let int_end = next_space(b, i);
            let interval = scan::parse_u32_at(&value[i..int_end], i)?;
            let rest = skip_spaces(b, int_end);
            if rest != b.len() {
                return Err(LineError::new(ParseErrorKind::TrailingCharacters, rest));
            }
            (RtcpFbKind::TrrInt(interval), None, None)
        } else {
            let kind = match () {
                _ if kind_tok.eq_ignore_ascii_case("ack") => RtcpFbKind::Ack,
                _ if kind_tok.eq_ignore_ascii_case("nack") => RtcpFbKind::Nack,
                _ if kind_tok.eq_ignore_ascii_case("ccm") => RtcpFbKind::Ccm,
                _ => RtcpFbKind::Other(kind_tok),
            };
            if i == b.len() {
                (kind, None, None)
            } else {
                let param_end = next_space(b, i);
                let param = RtcpFbParam::from_token(value.subslice(i..param_end));
                let rest = skip_spaces(b, param_end);
                let tail = if rest == b.len() {
                    None
                } else {
                    Some(value.subslice(rest..b.len()))
                };
                (kind, Some(param), tail)
            }
        };
        Ok(RtcpFb {
            payload,
            kind,
            param,
            tail,
        })
    }
}

fn next_space(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && b[i] != b' ' {
        i += 1;
    }
    i
}

fn skip_spaces(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && b[i] == b' ' {
        i += 1;
    }
    i
}

impl Encode for RtcpFb {
    fn encode(&self, out: &mut BytesMut) {
        match &self.payload {
            RtcpFbPt::All => out.put_u8(b'*'),
            RtcpFbPt::Format(f) => out.put_slice(f.as_bytes()),
        }
        out.put_u8(b' ');
        match &self.kind {
            RtcpFbKind::TrrInt(interval) => {
                out.put_slice(b"trr-int ");
                put_u64(out, u64::from(*interval));
            }
            kind => out.put_slice(kind.as_str().as_bytes()),
        }
        if let Some(param) = &self.param {
            out.put_u8(b' ');
            out.put_slice(param.as_str().as_bytes());
        }
        if let Some(tail) = &self.tail {
            out.put_u8(b' ');
            out.put_slice(tail.as_bytes());
        }
    }
}

impl core::str::FromStr for RtcpFb {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        RtcpFb::parse(&ByteStr::from(s)).map_err(ParseError::from)
    }
}

impl_display_via_encode!(Rtcp, RtcpFb);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtcp_port_only() {
        let r: Rtcp = "53020".parse().unwrap();
        assert_eq!((r.port, r.addr.clone()), (53020, None));
        assert_eq!(r.to_string(), "53020");
    }

    #[test]
    fn rtcp_with_address() {
        let r: Rtcp = "53020 IN IP6 2001:2345::89AB".parse().unwrap();
        let addr = r.addr.unwrap();
        assert_eq!(addr.nettype, "IN");
        assert_eq!(addr.addrtype, AddrType::Ip6);
        assert_eq!(addr.address, "2001:2345::89AB");
        assert_eq!(
            Rtcp::new(53020).with_address("126.16.64.4").to_string(),
            "53020 IN IP4 126.16.64.4"
        );
    }

    #[test]
    fn rtcp_rejects_damage() {
        assert!("".parse::<Rtcp>().is_err());
        assert!("x".parse::<Rtcp>().is_err());
        assert!("70000".parse::<Rtcp>().is_err());
        assert!("53020 IN IP4".parse::<Rtcp>().is_err());
        assert!("53020 IN IP4 1.2.3.4 extra".parse::<Rtcp>().is_err());
    }

    #[test]
    fn rtcp_fb_forms() {
        let fb: RtcpFb = "* nack".parse().unwrap();
        assert_eq!(
            (fb.payload.clone(), fb.kind.clone()),
            (RtcpFbPt::All, RtcpFbKind::Nack)
        );
        assert_eq!(fb.param, None);

        let fb: RtcpFb = "96 nack pli".parse().unwrap();
        assert!(fb.payload.applies_to(96));
        assert!(!fb.payload.applies_to(97));
        assert_eq!(fb.param, Some(RtcpFbParam::Pli));

        let fb: RtcpFb = "96 ccm fir".parse().unwrap();
        assert_eq!(
            (fb.kind.clone(), fb.param.clone()),
            (RtcpFbKind::Ccm, Some(RtcpFbParam::Fir))
        );

        let fb: RtcpFb = "96 trr-int 100".parse().unwrap();
        assert_eq!(fb.kind, RtcpFbKind::TrrInt(100));
        assert_eq!(fb.to_string(), "96 trr-int 100");

        let fb: RtcpFb = "98 ccm tmmbr smaxpr=120".parse().unwrap();
        assert_eq!(fb.param, Some(RtcpFbParam::Tmmbr));
        assert_eq!(fb.tail.as_deref(), Some("smaxpr=120"));

        let fb: RtcpFb = "111 goog-remb".parse().unwrap();
        assert_eq!(fb.kind, RtcpFbKind::Other(ByteStr::from("goog-remb")));
    }

    #[test]
    fn rtcp_fb_round_trips() {
        for text in [
            "* nack",
            "96 nack pli",
            "96 ack rpsi",
            "96 ccm fir",
            "96 trr-int 100",
            "98 ccm tmmbr smaxpr=120",
            "* app my-app extra data",
        ] {
            let fb: RtcpFb = text.parse().unwrap();
            assert_eq!(fb.to_string(), text);
        }
    }

    #[test]
    fn rtcp_fb_rejects_damage() {
        assert!("".parse::<RtcpFb>().is_err());
        assert!("96".parse::<RtcpFb>().is_err());
        assert!("96 trr-int".parse::<RtcpFb>().is_err());
        assert!("96 trr-int x".parse::<RtcpFb>().is_err());
        assert!("96 trr-int 100 extra".parse::<RtcpFb>().is_err());
    }

    #[test]
    fn rtcp_fb_builds() {
        let fb = RtcpFb::new(RtcpFbPt::All, RtcpFbKind::Nack).with_param(RtcpFbParam::Pli);
        assert_eq!(fb.into_attribute().to_string(), "rtcp-fb:* nack pli");
        let fb = RtcpFb::new(96, RtcpFbKind::Ccm).with_param(RtcpFbParam::Fir);
        assert_eq!(fb.to_string(), "96 ccm fir");
    }
}
