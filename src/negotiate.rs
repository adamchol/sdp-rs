//! Offer/answer helpers (RFC 3264).
//!
//! These are pure functions implementing the *mechanical* rules of the
//! offer/answer model: one answer `m=` line per offer `m=` line in the same
//! order (§6), format intersection with the offerer's preference order
//! winning, direction reversal and intersection (§5.1/§6.1), stream
//! rejection with port 0 (§6), hold/unhold transitions (§5.1, RFC 6337) and
//! `o=` version handling (§8).
//!
//! Codec *policy* — which codecs to support, in which preference order, at
//! what port — is the caller's: describe it in [`Capabilities`] and this
//! module applies the RFC rules to it. Grouping extensions (BUNDLE, RFC
//! 5888) and ICE are likewise left to the caller; offered `a=mid:` values
//! are echoed so grouping can be layered on top.
//!
//! ```
//! use sdp_rs::Session;
//! use sdp_rs::negotiate::{answer, AnswerAddr, Capabilities, MediaCaps, PayloadSpec};
//! use sdp_rs::MediaKind;
//!
//! let offer: Session = "v=0\r\no=alice 100 100 IN IP4 198.51.100.1\r\ns=-\r\n\
//!     c=IN IP4 198.51.100.1\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0 8\r\n\
//!     a=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\n"
//!     .parse()
//!     .unwrap();
//! let caps = Capabilities::new().with_media(
//!     MediaCaps::new(MediaKind::Audio, 20000).with_payload(PayloadSpec::new(8, "PCMA", 8000)),
//! );
//! let answer = answer(&offer, &caps, &AnswerAddr::new("203.0.113.5", 4711)).unwrap();
//! assert_eq!(answer.media[0].formats(), &[sdp_rs::ByteStr::from("8")]);
//! ```

use crate::ByteStr;
use crate::attr::{Attribute, Direction, Fmtp, Rtpmap};
use crate::session::{MediaDesc, MediaKind, Session};
use crate::types::{AddrType, Connection, Origin};
use core::fmt;

/// One payload a local endpoint can send/receive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadSpec {
    /// The RTP payload type number this endpoint would use in its own
    /// offers. When answering, the *offerer's* payload number is echoed
    /// (RFC 3264 §6.1); this number only matters for matching offered
    /// static payload types that come without an `a=rtpmap:`.
    pub payload: u8,
    /// The encoding name (matched case-insensitively).
    pub encoding: ByteStr,
    /// The clock rate in Hz.
    pub clock_rate: u32,
    /// Number of channels; `None` means 1.
    pub channels: Option<u8>,
    /// Format parameters to advertise in the answer (`a=fmtp:`); when
    /// absent, the offerer's fmtp is echoed.
    pub fmtp: Option<ByteStr>,
}

impl PayloadSpec {
    /// Creates a payload spec.
    pub fn new(payload: u8, encoding: impl Into<ByteStr>, clock_rate: u32) -> PayloadSpec {
        PayloadSpec {
            payload,
            encoding: encoding.into(),
            clock_rate,
            channels: None,
            fmtp: None,
        }
    }

    /// Sets the channel count.
    pub fn with_channels(mut self, channels: u8) -> PayloadSpec {
        self.channels = Some(channels);
        self
    }

    /// Sets the format parameters to advertise.
    pub fn with_fmtp(mut self, fmtp: impl Into<ByteStr>) -> PayloadSpec {
        self.fmtp = Some(fmtp.into());
        self
    }

    fn matches_rtpmap(&self, rm: &Rtpmap) -> bool {
        self.encoding.eq_ignore_ascii_case(&rm.encoding)
            && self.clock_rate == rm.clock_rate
            && self.channels.unwrap_or(1) == rm.channels.unwrap_or(1)
    }
}

/// What a local endpoint supports for one media kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaCaps {
    /// The media kind these capabilities apply to.
    pub kind: MediaKind,
    /// The local port to put on accepted `m=` lines of this kind.
    pub port: u16,
    /// Supported payloads. The *offerer's* preference order decides the
    /// answer format order (RFC 3264 §6.1); this list only defines the set.
    pub payloads: Vec<PayloadSpec>,
    /// The preferred local direction; intersected with the reverse of the
    /// offered direction.
    pub direction: Direction,
}

impl MediaCaps {
    /// Creates capabilities for a media kind (direction `sendrecv`).
    pub fn new(kind: MediaKind, port: u16) -> MediaCaps {
        MediaCaps {
            kind,
            port,
            payloads: Vec::new(),
            direction: Direction::SendRecv,
        }
    }

    /// Adds a supported payload.
    pub fn with_payload(mut self, payload: PayloadSpec) -> MediaCaps {
        self.payloads.push(payload);
        self
    }

    /// Sets the preferred direction.
    pub fn with_direction(mut self, direction: Direction) -> MediaCaps {
        self.direction = direction;
        self
    }
}

/// What a local endpoint supports, per media kind.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Capabilities {
    /// Capabilities per media kind; the first entry matching an offered
    /// kind is used (also when the offer has several `m=` lines of that
    /// kind).
    pub media: Vec<MediaCaps>,
}

impl Capabilities {
    /// Empty capabilities (every offered stream will be rejected).
    pub fn new() -> Capabilities {
        Capabilities::default()
    }

    /// Adds capabilities for a media kind (builder style).
    pub fn with_media(mut self, caps: MediaCaps) -> Capabilities {
        self.media.push(caps);
        self
    }

    fn for_kind(&self, kind: &MediaKind) -> Option<&MediaCaps> {
        self.media.iter().find(|c| &c.kind == kind)
    }
}

/// Identity and address material for building an answer's `o=`/`c=` lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnswerAddr {
    /// The `o=` username (default `-`).
    pub username: ByteStr,
    /// The `o=` sess-id; must be unique, commonly an NTP timestamp.
    pub sess_id: u64,
    /// The `o=` sess-version (defaults to `sess_id`).
    pub sess_version: u64,
    /// The unicast address for `o=` and `c=`.
    pub address: ByteStr,
    /// The address type (inferred from `address` by [`AnswerAddr::new`]).
    pub addr_type: AddrType,
}

impl AnswerAddr {
    /// Creates answer identity material, inferring the address type.
    pub fn new(address: impl Into<ByteStr>, sess_id: u64) -> AnswerAddr {
        let address = address.into();
        AnswerAddr {
            username: ByteStr::from_static("-"),
            sess_id,
            sess_version: sess_id,
            addr_type: AddrType::of_address(&address),
            address,
        }
    }
}

/// An error produced while building an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NegotiateError {
    /// An offered media section's `m=` line failed its grammar, so no
    /// answer `m=` line can be constructed for it.
    InvalidOfferMedia {
        /// Index of the offending section in `offer.media`.
        index: usize,
    },
}

impl fmt::Display for NegotiateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NegotiateError::InvalidOfferMedia { index } => {
                write!(f, "offered media section {index} has an invalid m= line")
            }
        }
    }
}

impl std::error::Error for NegotiateError {}

/// Builds an answer to `offer` (RFC 3264 §6).
///
/// - One `m=` line per offered `m=` line, same order, same protocol.
/// - Formats are the intersection of the offer with `caps`, in the
///   *offerer's* preference order, echoing the offerer's payload numbers.
/// - Streams with an empty intersection, an unsupported media kind, or an
///   offered port of 0 are rejected: port 0, first offered format kept.
/// - The answer direction per stream is the reverse of the offered
///   (effective) direction intersected with the capability direction;
///   `sendrecv` is left implicit.
/// - `a=rtpmap:` is emitted for every accepted format (echoing the offer's
///   where present), `a=fmtp:` from the capability or else echoed from the
///   offer, and any offered `a=mid:` is echoed.
pub fn answer(
    offer: &Session,
    caps: &Capabilities,
    addr: &AnswerAddr,
) -> Result<Session, NegotiateError> {
    let origin = Origin {
        username: addr.username.clone(),
        sess_id: addr.sess_id,
        sess_version: addr.sess_version,
        net_type: ByteStr::from_static("IN"),
        addr_type: addr.addr_type.clone(),
        unicast_address: addr.address.clone(),
    };
    let mut connection = Connection::new(addr.address.clone());
    connection.addr_type = addr.addr_type.clone();
    let mut sess = Session::new(origin, "-").with_connection(connection);
    for (index, offered) in offer.media.iter().enumerate() {
        if offered.is_invalid() {
            return Err(NegotiateError::InvalidOfferMedia { index });
        }
        let effective_dir = offer.media_direction(index).unwrap_or_default();
        sess.media.push(answer_media(offered, effective_dir, caps));
    }
    Ok(sess)
}

fn answer_media(offered: &MediaDesc, offered_dir: Direction, caps: &Capabilities) -> MediaDesc {
    let reject = || {
        let format = offered
            .formats()
            .first()
            .cloned()
            .unwrap_or(ByteStr::from_static("0"));
        MediaDesc::new(offered.kind().clone(), 0, offered.proto().clone(), [format])
    };
    let Some(cm) = caps.for_kind(offered.kind()) else {
        return reject();
    };
    if offered.is_rejected() {
        return reject();
    }

    let oattrs = offered.attributes();
    // (offered format token, payload type, offered rtpmap, matching spec)
    let mut accepted: Vec<(ByteStr, u8, Option<Rtpmap>, &PayloadSpec)> = Vec::new();
    for format in offered.formats() {
        let Ok(pt) = format.parse::<u8>() else {
            continue; // non-RTP format tokens are not matchable via PayloadSpec
        };
        let offered_rtpmap = oattrs.rtpmap(pt);
        let matched = cm.payloads.iter().find(|spec| match &offered_rtpmap {
            Some(rm) => spec.matches_rtpmap(rm),
            None => {
                spec.payload == pt || static_rtpmap(pt).is_some_and(|rm| spec.matches_rtpmap(&rm))
            }
        });
        if let Some(spec) = matched {
            accepted.push((format.clone(), pt, offered_rtpmap, spec));
        }
    }
    if accepted.is_empty() {
        return reject();
    }

    let mut m = MediaDesc::new(
        offered.kind().clone(),
        cm.port,
        offered.proto().clone(),
        accepted.iter().map(|(f, ..)| f.clone()),
    );
    for (_, pt, offered_rtpmap, spec) in &accepted {
        let rtpmap = offered_rtpmap.clone().unwrap_or_else(|| Rtpmap {
            payload: *pt,
            encoding: spec.encoding.clone(),
            clock_rate: spec.clock_rate,
            channels: spec.channels,
        });
        m.attributes_mut().push(rtpmap.into_attribute());
        let fmtp = spec
            .fmtp
            .clone()
            .or_else(|| oattrs.fmtp(*pt).map(|f| f.params).filter(|p| !p.is_empty()));
        if let Some(params) = fmtp {
            m.attributes_mut()
                .push(Fmtp::new(pt.to_string(), params).into_attribute());
        }
    }
    if let Some(mid) = oattrs.mid() {
        m.attributes_mut()
            .push(Attribute::new(ByteStr::from_static("mid"), mid));
    }
    let dir = offered_dir.reversed().intersect(cm.direction);
    if dir != Direction::SendRecv {
        m.set_direction(dir);
    }
    m
}

/// The rtpmap implied by a static payload type assignment (RFC 3551 §6),
/// for matching offers that omit `a=rtpmap:` on static types.
fn static_rtpmap(pt: u8) -> Option<Rtpmap> {
    let (encoding, clock_rate, channels) = match pt {
        0 => ("PCMU", 8000, None),
        3 => ("GSM", 8000, None),
        4 => ("G723", 8000, None),
        8 => ("PCMA", 8000, None),
        9 => ("G722", 8000, None),
        10 => ("L16", 44100, Some(2)),
        11 => ("L16", 44100, None),
        18 => ("G729", 8000, None),
        26 => ("JPEG", 90000, None),
        31 => ("H261", 90000, None),
        34 => ("H263", 90000, None),
        _ => return None,
    };
    Some(Rtpmap {
        payload: pt,
        encoding: ByteStr::from_static(encoding),
        clock_rate,
        channels,
    })
}

/// Whether `new` is a modified session description rather than a retransmit
/// of `old` (RFC 3264 §8): true when the `o=` line differs (in particular
/// when `sess-version` was bumped).
pub fn is_new_offer(old: &Session, new: &Session) -> bool {
    old.origin() != new.origin()
}

/// Puts every media stream on hold (RFC 3264 §5.1, RFC 6337 §5.3):
/// `sendrecv` → `sendonly`, `recvonly` → `inactive`. The direction is set
/// explicitly at media level. Compose with [`reoffer_base`] to build the
/// hold re-offer.
pub fn hold(sdp: &mut Session) {
    shift_directions(sdp, |d| match d {
        Direction::SendRecv => Direction::SendOnly,
        Direction::RecvOnly => Direction::Inactive,
        other => other,
    });
}

/// Reverses [`hold`]: `sendonly` → `sendrecv`, `inactive` → `recvonly`.
/// (A stream that was `inactive` before the hold comes back as `recvonly`;
/// track pre-hold state yourself if you need to distinguish.)
pub fn unhold(sdp: &mut Session) {
    shift_directions(sdp, |d| match d {
        Direction::SendOnly => Direction::SendRecv,
        Direction::Inactive => Direction::RecvOnly,
        other => other,
    });
}

fn shift_directions(sdp: &mut Session, f: impl Fn(Direction) -> Direction) {
    for idx in 0..sdp.media.len() {
        let effective = sdp.media_direction(idx).unwrap_or_default();
        sdp.media[idx].set_direction(f(effective));
    }
}

/// Clones `prev_local` as the base for a re-offer, bumping
/// `origin.sess_version` (RFC 3264 §8). Mutate the copy, then send it.
pub fn reoffer_base(prev_local: &Session) -> Session {
    let mut sdp = prev_local.clone();
    sdp.origin_mut().sess_version += 1;
    sdp
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer() -> Session {
        "v=0\r\no=alice 2890844526 2890844526 IN IP4 host.atlanta.example.com\r\ns=\r\n\
         c=IN IP4 host.atlanta.example.com\r\nt=0 0\r\n\
         m=audio 49170 RTP/AVP 0 8 97\r\n\
         a=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:97 iLBC/8000\r\n"
            .parse()
            .unwrap()
    }

    fn audio_caps() -> Capabilities {
        Capabilities::new().with_media(
            MediaCaps::new(MediaKind::Audio, 20000)
                .with_payload(PayloadSpec::new(8, "PCMA", 8000))
                .with_payload(PayloadSpec::new(96, "iLBC", 8000)),
        )
    }

    #[test]
    fn intersects_in_offer_order_with_offer_numbers() {
        let ans = answer(&offer(), &audio_caps(), &AnswerAddr::new("192.0.2.9", 42)).unwrap();
        let m = &ans.media[0];
        assert_eq!(m.formats(), &[ByteStr::from("8"), ByteStr::from("97")]);
        assert_eq!(m.port(), 20000);
        assert_eq!(m.attributes().rtpmap(97).unwrap().encoding, "iLBC");
        assert_eq!(ans.origin().sess_id, 42);
        assert_eq!(ans.connection().unwrap().address, "192.0.2.9");
    }

    #[test]
    fn rejects_on_empty_intersection() {
        let caps = Capabilities::new().with_media(
            MediaCaps::new(MediaKind::Audio, 20000)
                .with_payload(PayloadSpec::new(102, "AMR-WB", 16000)),
        );
        let ans = answer(&offer(), &caps, &AnswerAddr::new("192.0.2.9", 1)).unwrap();
        assert!(ans.media[0].is_rejected());
        assert_eq!(ans.media[0].formats().len(), 1);
    }

    #[test]
    fn errors_on_invalid_offer_media() {
        let offer: Session = "v=0\r\no=a 1 1 IN IP4 h\r\ns=-\r\nt=0 0\r\nm=broken\r\n"
            .parse()
            .unwrap();
        assert_eq!(
            answer(&offer, &audio_caps(), &AnswerAddr::new("192.0.2.9", 1)),
            Err(NegotiateError::InvalidOfferMedia { index: 0 })
        );
    }

    #[test]
    fn version_bump_detection() {
        let old = offer();
        assert!(!is_new_offer(&old, &old.clone()));
        let renewed = reoffer_base(&old);
        assert_eq!(renewed.origin().sess_version, 2890844527);
        assert!(is_new_offer(&old, &renewed));
    }

    #[test]
    fn hold_unhold_round_trip() {
        let mut sdp = offer();
        hold(&mut sdp);
        assert_eq!(sdp.media_direction(0), Some(Direction::SendOnly));
        unhold(&mut sdp);
        assert_eq!(sdp.media_direction(0), Some(Direction::SendRecv));
    }
}
