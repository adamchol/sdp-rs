//! # sdp-rs
//!
//! SDP (RFC 8866/4566) session descriptions — types, parsing, serialization —
//! plus offer/answer (RFC 3264) helpers. The message-layer companion to
//! `sip-rs`, sharing its design.
//!
//! # Design
//!
//! - **Zero-copy**: sessions parse from [`bytes::Bytes`]; string fields are
//!   cheap refcounted slices of the input buffer ([`ByteStr`]). No lifetimes
//!   in the stored types — sessions move freely across tasks.
//! - **Tolerant**: one damaged or unknown line never fails a session
//!   description. Known line types that fail their grammar degrade to an
//!   invalid-but-preserved line (raw value + typed error, see
//!   [`Session::invalid_lines`]); unknown line types (`x=…`) are kept as
//!   received; a broken `m=` line degrades that one section
//!   ([`MediaDesc::is_invalid`]). Only a broken skeleton — missing/invalid
//!   `v=`, `o=` or `s=` — is fatal. Attribute values (`a=rtpmap:` etc.) are
//!   parsed *on access*, so damage there surfaces as an `Err` from the typed
//!   views instead of a parse failure.
//! - **Byte-exact round-trips**: a `Session` is backed by an ordered line
//!   list; lines you don't touch re-encode exactly as received — ordering,
//!   spacing, bare-LF terminators and all. Mutated or built lines encode
//!   canonically with CRLF.
//!
//! # Parsing
//!
//! ```
//! use bytes::Bytes;
//! use sdp_rs::{Direction, Encode, Session};
//!
//! let raw = Bytes::from_static(
//!     b"v=0\r\n\
//!       o=alice 2890844526 2890844526 IN IP4 198.51.100.1\r\n\
//!       s=-\r\n\
//!       c=IN IP4 198.51.100.1\r\n\
//!       t=0 0\r\n\
//!       m=audio 49170 RTP/AVP 0 111\r\n\
//!       a=rtpmap:0 PCMU/8000\r\n\
//!       a=rtpmap:111 opus/48000/2\r\n\
//!       a=sendonly\r\n",
//! );
//! let sdp = Session::parse(raw.clone()).unwrap();
//!
//! assert_eq!(sdp.origin().sess_id, 2890844526);
//! let audio = &sdp.media[0];
//! assert_eq!(audio.port(), 49170);
//! assert_eq!(audio.attributes().rtpmap(111).unwrap().encoding, "opus");
//! assert_eq!(sdp.media_direction(0), Some(Direction::SendOnly));
//!
//! // untouched sessions re-encode byte-for-byte
//! assert_eq!(sdp.to_wire_bytes(), raw);
//! ```
//!
//! # Building
//!
//! ```
//! use sdp_rs::{Connection, MediaDesc, MediaKind, Origin, Rtpmap, Session, TransportProto};
//!
//! let sdp = Session::new(Origin::new("alice", 2890844526, 2890844526, "198.51.100.1"), "-")
//!     .with_connection(Connection::ip4("198.51.100.1"))
//!     .with_media(
//!         MediaDesc::new(MediaKind::Audio, 49170, TransportProto::RtpAvp, ["0", "8"])
//!             .with_attribute(Rtpmap::new(0, "PCMU", 8000).into_attribute()),
//!     );
//! assert!(sdp.to_string().starts_with("v=0\r\n"));
//! ```
//!
//! # Offer/answer
//!
//! The [`negotiate`] module implements the mechanical RFC 3264 rules —
//! per-stream format intersection, direction reversal, rejection,
//! hold/unhold, `o=` version handling. Codec policy stays with the caller.
//!
//! # Scope
//!
//! This crate is the message layer only: types, parsing, serialization, and
//! the offer/answer mechanics. Attribute values are typed — including the
//! ICE ([`Candidate`], `ice-ufrag`/`ice-pwd`), DTLS ([`Fingerprint`],
//! [`Setup`]), grouping ([`Group`]/BUNDLE) and RTCP ([`Rtcp`], [`RtcpFb`],
//! `rtcp-mux`, [`Extmap`]) families — but the protocol machinery behind
//! them (transports, RTP, ICE agents, DTLS handshakes) belongs to higher
//! layers built on top of it.

#![warn(missing_docs)]
#![warn(missing_debug_implementations)]

mod attr;
mod base64;
mod bytestr;
mod encode;
mod error;
mod line;
pub mod negotiate;
mod scan;
mod session;
mod types;

pub use attr::{
    Attribute, Attributes, AttributesMut, Candidate, CandidateKind, CandidateTransport, Crypto,
    CryptoSuite, Direction, Extmap, Fingerprint, FingerprintAlg, Fmtp, Group, GroupSemantics,
    IceOptions, KeyInfo, Rtcp, RtcpAddr, RtcpFb, RtcpFbKind, RtcpFbParam, RtcpFbPt, Rtpmap, Setup,
    Ssrc,
};
pub use bytestr::ByteStr;
pub use encode::Encode;
pub use error::{LineError, ParseError, ParseErrorKind};
pub use session::{MediaDesc, MediaKind, Session, TransportProto};
pub use types::{AddrType, Bandwidth, BandwidthType, Connection, Origin, TimeDesc};
