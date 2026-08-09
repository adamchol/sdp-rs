//! Typed values for the fixed session-level lines: [`Origin`] (`o=`),
//! [`Connection`] (`c=`), [`Bandwidth`] (`b=`), and [`TimeDesc`] (`t=`/`r=`).

use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode, put_u64};
use crate::error::{LineError, ParseError, ParseErrorKind};
use crate::scan;
use bytes::{BufMut, BytesMut};

/// An address type token (`IP4` / `IP6`), as used in `o=` and `c=` lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddrType {
    /// `IP4`
    Ip4,
    /// `IP6`
    Ip6,
    /// Any other token, kept as received.
    Other(ByteStr),
}

impl AddrType {
    /// Classifies a token (case-insensitively for the known values).
    pub fn from_token(token: impl Into<ByteStr>) -> AddrType {
        let token = token.into();
        if token.eq_ignore_ascii_case("IP4") {
            AddrType::Ip4
        } else if token.eq_ignore_ascii_case("IP6") {
            AddrType::Ip6
        } else {
            AddrType::Other(token)
        }
    }

    /// The canonical wire spelling.
    pub fn as_str(&self) -> &str {
        match self {
            AddrType::Ip4 => "IP4",
            AddrType::Ip6 => "IP6",
            AddrType::Other(t) => t.as_str(),
        }
    }

    /// Guesses the address type of a literal address: `IP6` if it contains a
    /// colon, `IP4` otherwise.
    pub fn of_address(addr: &str) -> AddrType {
        if addr.contains(':') {
            AddrType::Ip6
        } else {
            AddrType::Ip4
        }
    }
}

impl core::fmt::Display for AddrType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The `o=` line (RFC 8866 §5.2): who created the session, and the
/// `(username, sess-id, nettype, addrtype, unicast-address)` tuple that
/// identifies it. `sess-version` changes on every modification (RFC 3264).
///
/// ```
/// use sdp_rs::Origin;
///
/// let o: Origin = "jdoe 3724394400 3724394405 IN IP4 198.51.100.1".parse().unwrap();
/// assert_eq!(o.username, "jdoe");
/// assert_eq!(o.sess_version, 3724394405);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// The originating user (`-` when unknown).
    pub username: ByteStr,
    /// Globally unique session id (commonly an NTP timestamp).
    pub sess_id: u64,
    /// Version of this session description; bumped on every re-offer.
    pub sess_version: u64,
    /// Network type, `IN` for internet.
    pub net_type: ByteStr,
    /// Address type of `unicast_address`.
    pub addr_type: AddrType,
    /// Address the session was created on.
    pub unicast_address: ByteStr,
}

impl Origin {
    /// Creates an `IN` origin, inferring the address type from `address`.
    pub fn new(
        username: impl Into<ByteStr>,
        sess_id: u64,
        sess_version: u64,
        address: impl Into<ByteStr>,
    ) -> Origin {
        let unicast_address = address.into();
        Origin {
            username: username.into(),
            sess_id,
            sess_version,
            net_type: ByteStr::from_static("IN"),
            addr_type: AddrType::of_address(&unicast_address),
            unicast_address,
        }
    }

    pub(crate) fn parse(value: &ByteStr) -> Result<Origin, LineError> {
        let f = scan::fields(value);
        if f.len() != 6 {
            let kind = if f.len() < 6 {
                ParseErrorKind::MissingElement("origin field")
            } else {
                ParseErrorKind::TrailingCharacters
            };
            let offset = f.get(6).map_or(value.len(), |(o, _)| *o);
            return Err(LineError::new(kind, offset));
        }
        Ok(Origin {
            username: f[0].1.clone(),
            sess_id: scan::parse_u64_at(&f[1].1, f[1].0)?,
            sess_version: scan::parse_u64_at(&f[2].1, f[2].0)?,
            net_type: f[3].1.clone(),
            addr_type: AddrType::from_token(f[4].1.clone()),
            unicast_address: f[5].1.clone(),
        })
    }
}

impl Encode for Origin {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.username.as_bytes());
        out.put_u8(b' ');
        put_u64(out, self.sess_id);
        out.put_u8(b' ');
        put_u64(out, self.sess_version);
        out.put_u8(b' ');
        out.put_slice(self.net_type.as_bytes());
        out.put_u8(b' ');
        out.put_slice(self.addr_type.as_str().as_bytes());
        out.put_u8(b' ');
        out.put_slice(self.unicast_address.as_bytes());
    }
}

impl core::str::FromStr for Origin {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Origin::parse(&ByteStr::from(s)).map_err(ParseError::from)
    }
}

/// The `c=` line (RFC 8866 §5.7): where media should be sent.
///
/// For IP4 multicast the address may carry `/<ttl>[/<count>]`, for IP6
/// multicast `/<count>`; both land in [`ttl`](Connection::ttl) /
/// [`count`](Connection::count).
///
/// ```
/// use sdp_rs::Connection;
///
/// let c: Connection = "IN IP4 224.2.17.12/127".parse().unwrap();
/// assert_eq!(c.address, "224.2.17.12");
/// assert_eq!(c.ttl, Some(127));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
    /// Network type, `IN` for internet.
    pub net_type: ByteStr,
    /// Address type of `address`.
    pub addr_type: AddrType,
    /// Connection address (base address for multicast).
    pub address: ByteStr,
    /// Multicast TTL (IP4 multicast only).
    pub ttl: Option<u8>,
    /// Number of consecutive multicast addresses.
    pub count: Option<u32>,
}

impl Connection {
    /// Creates an `IN` connection line, inferring the address type.
    pub fn new(address: impl Into<ByteStr>) -> Connection {
        let address = address.into();
        Connection {
            net_type: ByteStr::from_static("IN"),
            addr_type: AddrType::of_address(&address),
            address,
            ttl: None,
            count: None,
        }
    }

    /// Creates an `IN IP4` connection line.
    pub fn ip4(address: impl Into<ByteStr>) -> Connection {
        Connection {
            addr_type: AddrType::Ip4,
            ..Connection::new(address)
        }
    }

    /// Creates an `IN IP6` connection line.
    pub fn ip6(address: impl Into<ByteStr>) -> Connection {
        Connection {
            addr_type: AddrType::Ip6,
            ..Connection::new(address)
        }
    }

    /// Sets the multicast TTL.
    pub fn with_ttl(mut self, ttl: u8) -> Connection {
        self.ttl = Some(ttl);
        self
    }

    pub(crate) fn parse(value: &ByteStr) -> Result<Connection, LineError> {
        let f = scan::fields(value);
        if f.len() != 3 {
            let kind = if f.len() < 3 {
                ParseErrorKind::MissingElement("connection field")
            } else {
                ParseErrorKind::TrailingCharacters
            };
            let offset = f.get(3).map_or(value.len(), |(o, _)| *o);
            return Err(LineError::new(kind, offset));
        }
        let addr_type = AddrType::from_token(f[1].1.clone());
        let (addr_off, addr_field) = (f[2].0, &f[2].1);
        let mut parts = addr_field.split('/');
        let (address, ttl, count) = match addr_type {
            // <base>[/<ttl>[/<count>]]
            AddrType::Ip4 => {
                let base = parts.next().unwrap_or("");
                let ttl = parts.next();
                let count = parts.next();
                if parts.next().is_some() {
                    return Err(LineError::new(ParseErrorKind::TrailingCharacters, addr_off));
                }
                let mut off = addr_off + base.len() + 1;
                let ttl = ttl
                    .map(|t| {
                        let r = scan::parse_u8_at(t, off);
                        off += t.len() + 1;
                        r
                    })
                    .transpose()?;
                let count = count.map(|c| scan::parse_u32_at(c, off)).transpose()?;
                (base, ttl, count)
            }
            // <base>[/<count>]
            AddrType::Ip6 => {
                let base = parts.next().unwrap_or("");
                let count = parts.next();
                if parts.next().is_some() {
                    return Err(LineError::new(ParseErrorKind::TrailingCharacters, addr_off));
                }
                let count = count
                    .map(|c| scan::parse_u32_at(c, addr_off + base.len() + 1))
                    .transpose()?;
                (base, None, count)
            }
            // unknown address types: keep the whole field as the address
            AddrType::Other(_) => (addr_field.as_str(), None, None),
        };
        let address = addr_field.subslice(0..address.len());
        Ok(Connection {
            net_type: f[0].1.clone(),
            addr_type,
            address,
            ttl,
            count,
        })
    }
}

impl Encode for Connection {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.net_type.as_bytes());
        out.put_u8(b' ');
        out.put_slice(self.addr_type.as_str().as_bytes());
        out.put_u8(b' ');
        out.put_slice(self.address.as_bytes());
        if let Some(ttl) = self.ttl {
            out.put_u8(b'/');
            put_u64(out, u64::from(ttl));
        }
        if let Some(count) = self.count {
            out.put_u8(b'/');
            put_u64(out, u64::from(count));
        }
    }
}

impl core::str::FromStr for Connection {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Connection::parse(&ByteStr::from(s)).map_err(ParseError::from)
    }
}

/// A bandwidth type token (`b=<bwtype>:<value>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BandwidthType {
    /// `CT` — conference total (kbps).
    Ct,
    /// `AS` — application specific (kbps).
    As,
    /// `TIAS` — transport independent application specific (bps, RFC 3890).
    Tias,
    /// Any other token, kept as received.
    Other(ByteStr),
}

impl BandwidthType {
    /// Classifies a token (case-insensitively for the known values).
    pub fn from_token(token: impl Into<ByteStr>) -> BandwidthType {
        let token = token.into();
        if token.eq_ignore_ascii_case("CT") {
            BandwidthType::Ct
        } else if token.eq_ignore_ascii_case("AS") {
            BandwidthType::As
        } else if token.eq_ignore_ascii_case("TIAS") {
            BandwidthType::Tias
        } else {
            BandwidthType::Other(token)
        }
    }

    /// The canonical wire spelling.
    pub fn as_str(&self) -> &str {
        match self {
            BandwidthType::Ct => "CT",
            BandwidthType::As => "AS",
            BandwidthType::Tias => "TIAS",
            BandwidthType::Other(t) => t.as_str(),
        }
    }
}

impl core::fmt::Display for BandwidthType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The `b=` line (RFC 8866 §5.8): proposed bandwidth for the session or a
/// media stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bandwidth {
    /// The bandwidth type (`CT`, `AS`, `TIAS`, …).
    pub btype: BandwidthType,
    /// The bandwidth value (units depend on `btype`).
    pub value: u64,
}

impl Bandwidth {
    /// Creates a bandwidth line.
    pub fn new(btype: BandwidthType, value: u64) -> Bandwidth {
        Bandwidth { btype, value }
    }

    pub(crate) fn parse(value: &ByteStr) -> Result<Bandwidth, LineError> {
        let colon = memchr::memchr(b':', value.as_bytes()).ok_or(LineError::new(
            ParseErrorKind::ExpectedChar(':'),
            value.len(),
        ))?;
        if colon == 0 {
            return Err(LineError::new(ParseErrorKind::ExpectedToken, 0));
        }
        let btype = BandwidthType::from_token(value.subslice(0..colon));
        let num = scan::parse_u64_at(&value[colon + 1..], colon + 1)?;
        Ok(Bandwidth { btype, value: num })
    }
}

impl Encode for Bandwidth {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.btype.as_str().as_bytes());
        out.put_u8(b':');
        put_u64(out, self.value);
    }
}

impl core::str::FromStr for Bandwidth {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Bandwidth::parse(&ByteStr::from(s)).map_err(ParseError::from)
    }
}

/// One time description: a `t=` line plus any `r=` repeat lines that follow
/// it (RFC 8866 §5.9/§5.10).
///
/// Start/stop are NTP timestamps; `0 0` means a permanent session. Repeat
/// values are kept raw — typed NTP repeat arithmetic is out of scope.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TimeDesc {
    /// Session start time (NTP seconds), `0` for unbounded.
    pub start: u64,
    /// Session stop time (NTP seconds), `0` for unbounded.
    pub stop: u64,
    /// Raw values of the `r=` lines attached to this `t=` line.
    pub repeats: Vec<ByteStr>,
}

impl TimeDesc {
    /// Creates a time description with no repeats.
    pub fn new(start: u64, stop: u64) -> TimeDesc {
        TimeDesc {
            start,
            stop,
            repeats: Vec::new(),
        }
    }
}

pub(crate) fn parse_time(value: &ByteStr) -> Result<(u64, u64), LineError> {
    let f = scan::fields(value);
    if f.len() != 2 {
        let kind = if f.len() < 2 {
            ParseErrorKind::MissingElement("stop time")
        } else {
            ParseErrorKind::TrailingCharacters
        };
        let offset = f.get(2).map_or(value.len(), |(o, _)| *o);
        return Err(LineError::new(kind, offset));
    }
    Ok((
        scan::parse_u64_at(&f[0].1, f[0].0)?,
        scan::parse_u64_at(&f[1].1, f[1].0)?,
    ))
}

impl_display_via_encode!(Origin, Connection, Bandwidth);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_origin() {
        let o: Origin = "jdoe 2890844526 2890842807 IN IP4 10.47.16.5"
            .parse()
            .unwrap();
        assert_eq!(o.username, "jdoe");
        assert_eq!(o.sess_id, 2890844526);
        assert_eq!(o.sess_version, 2890842807);
        assert_eq!(o.net_type, "IN");
        assert_eq!(o.addr_type, AddrType::Ip4);
        assert_eq!(o.unicast_address, "10.47.16.5");
        assert_eq!(
            o.to_string(),
            "jdoe 2890844526 2890842807 IN IP4 10.47.16.5"
        );
    }

    #[test]
    fn origin_rejects_bad_grammar() {
        assert!("jdoe 289 IN IP4 10.47.16.5".parse::<Origin>().is_err());
        assert!(
            "jdoe x 2890842807 IN IP4 10.47.16.5"
                .parse::<Origin>()
                .is_err()
        );
        assert!(
            "jdoe 1 2 IN IP4 10.47.16.5 extra"
                .parse::<Origin>()
                .is_err()
        );
    }

    #[test]
    fn origin_builder_infers_addr_type() {
        let o = Origin::new("-", 1, 1, "2001:db8::1");
        assert_eq!(o.addr_type, AddrType::Ip6);
        assert_eq!(o.to_string(), "- 1 1 IN IP6 2001:db8::1");
    }

    #[test]
    fn parses_unicast_connection() {
        let c: Connection = "IN IP4 192.0.2.101".parse().unwrap();
        assert_eq!(c.addr_type, AddrType::Ip4);
        assert_eq!(c.address, "192.0.2.101");
        assert_eq!((c.ttl, c.count), (None, None));
    }

    #[test]
    fn parses_multicast_connection() {
        let c: Connection = "IN IP4 224.2.1.1/127/3".parse().unwrap();
        assert_eq!(c.address, "224.2.1.1");
        assert_eq!(c.ttl, Some(127));
        assert_eq!(c.count, Some(3));
        assert_eq!(c.to_string(), "IN IP4 224.2.1.1/127/3");

        let c: Connection = "IN IP6 ff15::101/3".parse().unwrap();
        assert_eq!(c.address, "ff15::101");
        assert_eq!((c.ttl, c.count), (None, Some(3)));
    }

    #[test]
    fn connection_rejects_bad_grammar() {
        assert!("IN IP4".parse::<Connection>().is_err());
        assert!("IN IP4 224.2.1.1/x".parse::<Connection>().is_err());
        assert!("IN IP4 224.2.1.1/1/2/3".parse::<Connection>().is_err());
    }

    #[test]
    fn unknown_addr_type_keeps_address_whole() {
        let c: Connection = "ATM NSAP 47.0091.8100.0000.0060".parse().unwrap();
        assert_eq!(c.addr_type, AddrType::Other(ByteStr::from("NSAP")));
        assert_eq!(c.address, "47.0091.8100.0000.0060");
    }

    #[test]
    fn parses_bandwidth() {
        let b: Bandwidth = "CT:128".parse().unwrap();
        assert_eq!(b.btype, BandwidthType::Ct);
        assert_eq!(b.value, 128);
        let b: Bandwidth = "X-YZ:64".parse().unwrap();
        assert_eq!(b.btype, BandwidthType::Other(ByteStr::from("X-YZ")));
        assert_eq!(b.to_string(), "X-YZ:64");
        assert!("AS".parse::<Bandwidth>().is_err());
        assert!("AS:x".parse::<Bandwidth>().is_err());
    }

    #[test]
    fn parses_time() {
        assert_eq!(
            parse_time(&ByteStr::from("2873397496 2873404696")).unwrap(),
            (2873397496, 2873404696)
        );
        assert!(parse_time(&ByteStr::from("0")).is_err());
        assert!(parse_time(&ByteStr::from("0 0 0")).is_err());
    }
}
