//! The [`Session`] description and its [`MediaDesc`] sections.

use crate::attr::{Attribute, Attributes, AttributesMut, Direction};
use crate::encode::{Encode, impl_display_via_encode, put_u64};
use crate::error::{LineError, ParseError, ParseErrorKind};
use crate::line::{self, Line, LineEntry};
use crate::types::{Bandwidth, Connection, Origin, TimeDesc};
use crate::{ByteStr, scan};
use bytes::{BufMut, Bytes, BytesMut};

/// A media type token (the first field of an `m=` line).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaKind {
    /// `audio`
    Audio,
    /// `video`
    Video,
    /// `text`
    Text,
    /// `application`
    Application,
    /// `message`
    Message,
    /// Any other token, kept as received.
    Other(ByteStr),
}

impl MediaKind {
    /// Classifies a token (case-insensitively for the known values).
    pub fn from_token(token: impl Into<ByteStr>) -> MediaKind {
        let token = token.into();
        match () {
            _ if token.eq_ignore_ascii_case("audio") => MediaKind::Audio,
            _ if token.eq_ignore_ascii_case("video") => MediaKind::Video,
            _ if token.eq_ignore_ascii_case("text") => MediaKind::Text,
            _ if token.eq_ignore_ascii_case("application") => MediaKind::Application,
            _ if token.eq_ignore_ascii_case("message") => MediaKind::Message,
            _ => MediaKind::Other(token),
        }
    }

    /// The canonical wire spelling.
    pub fn as_str(&self) -> &str {
        match self {
            MediaKind::Audio => "audio",
            MediaKind::Video => "video",
            MediaKind::Text => "text",
            MediaKind::Application => "application",
            MediaKind::Message => "message",
            MediaKind::Other(t) => t.as_str(),
        }
    }
}

impl core::fmt::Display for MediaKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A transport protocol token (the third field of an `m=` line).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportProto {
    /// `RTP/AVP`
    RtpAvp,
    /// `RTP/AVPF` (RFC 4585)
    RtpAvpf,
    /// `RTP/SAVP` (RFC 3711)
    RtpSavp,
    /// `RTP/SAVPF` (RFC 5124)
    RtpSavpf,
    /// `UDP/TLS/RTP/SAVP` (RFC 5764)
    UdpTlsRtpSavp,
    /// `UDP/TLS/RTP/SAVPF` — the usual WebRTC profile
    UdpTlsRtpSavpf,
    /// `udp`
    Udp,
    /// Any other token, kept as received.
    Other(ByteStr),
}

impl TransportProto {
    /// Classifies a token (case-insensitively for the known values).
    pub fn from_token(token: impl Into<ByteStr>) -> TransportProto {
        let token = token.into();
        match () {
            _ if token.eq_ignore_ascii_case("RTP/AVP") => TransportProto::RtpAvp,
            _ if token.eq_ignore_ascii_case("RTP/AVPF") => TransportProto::RtpAvpf,
            _ if token.eq_ignore_ascii_case("RTP/SAVP") => TransportProto::RtpSavp,
            _ if token.eq_ignore_ascii_case("RTP/SAVPF") => TransportProto::RtpSavpf,
            _ if token.eq_ignore_ascii_case("UDP/TLS/RTP/SAVP") => TransportProto::UdpTlsRtpSavp,
            _ if token.eq_ignore_ascii_case("UDP/TLS/RTP/SAVPF") => TransportProto::UdpTlsRtpSavpf,
            _ if token.eq_ignore_ascii_case("udp") => TransportProto::Udp,
            _ => TransportProto::Other(token),
        }
    }

    /// The canonical wire spelling.
    pub fn as_str(&self) -> &str {
        match self {
            TransportProto::RtpAvp => "RTP/AVP",
            TransportProto::RtpAvpf => "RTP/AVPF",
            TransportProto::RtpSavp => "RTP/SAVP",
            TransportProto::RtpSavpf => "RTP/SAVPF",
            TransportProto::UdpTlsRtpSavp => "UDP/TLS/RTP/SAVP",
            TransportProto::UdpTlsRtpSavpf => "UDP/TLS/RTP/SAVPF",
            TransportProto::Udp => "udp",
            TransportProto::Other(t) => t.as_str(),
        }
    }

    /// Whether this is one of the RTP profiles.
    pub fn is_rtp(&self) -> bool {
        !matches!(self, TransportProto::Udp | TransportProto::Other(_))
    }
}

impl core::fmt::Display for TransportProto {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One media section: the `m=` line and every line that follows it up to the
/// next `m=` line.
///
/// The typed `m=` fields are accessed and mutated through methods so the
/// exact received bytes can be re-emitted while the line is untouched. If
/// the `m=` line failed its grammar the whole section degrades to an invalid
/// section ([`is_invalid`](MediaDesc::is_invalid)) that still round-trips
/// byte-exactly; the typed fields then hold neutral defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaDesc {
    /// Raw `m=` line (with terminator) while untouched.
    m_raw: Option<Bytes>,
    kind: MediaKind,
    port: u16,
    port_count: Option<u16>,
    proto: TransportProto,
    formats: Vec<ByteStr>,
    invalid: Option<LineError>,
    pub(crate) lines: Vec<LineEntry>,
}

impl MediaDesc {
    /// Creates a media section.
    ///
    /// ```
    /// use sdp_rs::{MediaDesc, MediaKind, TransportProto};
    ///
    /// let m = MediaDesc::new(MediaKind::Audio, 49170, TransportProto::RtpAvp, ["0", "8"]);
    /// assert_eq!(m.to_string(), "m=audio 49170 RTP/AVP 0 8\r\n");
    /// ```
    pub fn new<F: Into<ByteStr>>(
        kind: MediaKind,
        port: u16,
        proto: TransportProto,
        formats: impl IntoIterator<Item = F>,
    ) -> MediaDesc {
        MediaDesc {
            m_raw: None,
            kind,
            port,
            port_count: None,
            proto,
            formats: formats.into_iter().map(Into::into).collect(),
            invalid: None,
            lines: Vec::new(),
        }
    }

    pub(crate) fn from_parsed(raw: Bytes, value: &ByteStr) -> MediaDesc {
        match parse_m_value(value) {
            Ok((kind, port, port_count, proto, formats)) => MediaDesc {
                m_raw: Some(raw),
                kind,
                port,
                port_count,
                proto,
                formats,
                invalid: None,
                lines: Vec::new(),
            },
            Err(error) => MediaDesc {
                m_raw: Some(raw),
                kind: MediaKind::Other(ByteStr::new()),
                port: 0,
                port_count: None,
                proto: TransportProto::Other(ByteStr::new()),
                formats: Vec::new(),
                invalid: Some(error),
                lines: Vec::new(),
            },
        }
    }

    fn touch_m(&mut self) {
        self.m_raw = None;
        self.invalid = None;
    }

    // ---- the m= line ----

    /// The media type (`audio`, `video`, …).
    pub fn kind(&self) -> &MediaKind {
        &self.kind
    }

    /// Sets the media type.
    pub fn set_kind(&mut self, kind: MediaKind) {
        self.touch_m();
        self.kind = kind;
    }

    /// The transport port (0 = rejected/disabled stream).
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Sets the transport port.
    pub fn set_port(&mut self, port: u16) {
        self.touch_m();
        self.port = port;
    }

    /// The number of ports (`m=video 49170/2 ...`), if given.
    pub fn port_count(&self) -> Option<u16> {
        self.port_count
    }

    /// Sets the number of ports.
    pub fn set_port_count(&mut self, count: Option<u16>) {
        self.touch_m();
        self.port_count = count;
    }

    /// The transport protocol.
    pub fn proto(&self) -> &TransportProto {
        &self.proto
    }

    /// Sets the transport protocol.
    pub fn set_proto(&mut self, proto: TransportProto) {
        self.touch_m();
        self.proto = proto;
    }

    /// The format tokens (RTP payload type numbers for RTP protocols), in
    /// preference order.
    pub fn formats(&self) -> &[ByteStr] {
        &self.formats
    }

    /// Sets the format tokens.
    pub fn set_formats<F: Into<ByteStr>>(&mut self, formats: impl IntoIterator<Item = F>) {
        self.touch_m();
        self.formats = formats.into_iter().map(Into::into).collect();
    }

    /// Whether this stream is rejected/disabled (port 0, RFC 3264 §6).
    pub fn is_rejected(&self) -> bool {
        self.port == 0
    }

    /// Rejects this stream: sets the port to 0 (RFC 3264 §6). The format
    /// list is kept (at least one format token must remain on the wire).
    pub fn reject(&mut self) {
        self.set_port(0);
    }

    /// Whether the `m=` line failed its grammar. The section still
    /// round-trips byte-exactly; the typed `m=` fields hold neutral defaults.
    pub fn is_invalid(&self) -> bool {
        self.invalid.is_some()
    }

    /// Why the `m=` line failed its grammar, if it did.
    pub fn invalid_error(&self) -> Option<&LineError> {
        self.invalid.as_ref()
    }

    // ---- section lines ----

    /// The `i=` session information line, if present.
    pub fn info(&self) -> Option<&ByteStr> {
        self.lines.iter().find_map(|e| match &e.line {
            Line::Info(v) => Some(v),
            _ => None,
        })
    }

    /// Sets the `i=` line, replacing any existing one.
    pub fn set_info(&mut self, info: impl Into<ByteStr>) {
        line::set_line(
            &mut self.lines,
            |l| matches!(l, Line::Info(_)),
            Line::Info(info.into()),
        );
    }

    /// The `c=` connection lines of this section, in wire order.
    pub fn connections(&self) -> impl Iterator<Item = &Connection> {
        self.lines.iter().filter_map(|e| match &e.line {
            Line::Connection(c) => Some(c),
            _ => None,
        })
    }

    /// Adds a `c=` line to this section.
    pub fn add_connection(&mut self, connection: Connection) {
        line::insert_line(&mut self.lines, Line::Connection(connection));
    }

    /// The `b=` bandwidth lines of this section, in wire order.
    pub fn bandwidths(&self) -> impl Iterator<Item = &Bandwidth> {
        self.lines.iter().filter_map(|e| match &e.line {
            Line::Bandwidth(b) => Some(b),
            _ => None,
        })
    }

    /// Adds a `b=` line to this section.
    pub fn add_bandwidth(&mut self, bandwidth: Bandwidth) {
        line::insert_line(&mut self.lines, Line::Bandwidth(bandwidth));
    }

    /// The raw `k=` line, if present (obsolete, kept verbatim).
    pub fn key(&self) -> Option<&ByteStr> {
        self.lines.iter().find_map(|e| match &e.line {
            Line::Key(v) => Some(v),
            _ => None,
        })
    }

    /// A read-only view of this section's attributes.
    pub fn attributes(&self) -> Attributes<'_> {
        Attributes {
            entries: &self.lines,
        }
    }

    /// A mutable view of this section's attributes.
    pub fn attributes_mut(&mut self) -> AttributesMut<'_> {
        AttributesMut {
            entries: &mut self.lines,
        }
    }

    /// The *media-level* direction attribute, if present. For the effective
    /// direction (falling back to session level) use
    /// [`Session::media_direction`].
    pub fn direction(&self) -> Option<Direction> {
        self.attributes().direction()
    }

    /// Sets the direction, removing any other direction attribute.
    pub fn set_direction(&mut self, direction: Direction) {
        let mut attrs = self.attributes_mut();
        for name in ["sendrecv", "sendonly", "recvonly", "inactive"] {
            attrs.remove_all(name);
        }
        attrs.push(Attribute::flag(ByteStr::from_static(direction.as_str())));
    }

    /// Appends an attribute (builder style).
    pub fn with_attribute(mut self, attr: Attribute) -> MediaDesc {
        self.attributes_mut().push(attr);
        self
    }

    /// Sets the direction (builder style).
    pub fn with_direction(mut self, direction: Direction) -> MediaDesc {
        self.set_direction(direction);
        self
    }

    /// Every line in this section that failed its typed grammar, as
    /// `(line type, raw value, error)`.
    pub fn invalid_lines(&self) -> impl Iterator<Item = (char, &ByteStr, &LineError)> {
        invalid_in(&self.lines)
    }
}

impl Encode for MediaDesc {
    fn encode(&self, out: &mut BytesMut) {
        match &self.m_raw {
            Some(raw) => out.put_slice(raw),
            None => {
                out.put_slice(b"m=");
                out.put_slice(self.kind.as_str().as_bytes());
                out.put_u8(b' ');
                put_u64(out, u64::from(self.port));
                if let Some(count) = self.port_count {
                    out.put_u8(b'/');
                    put_u64(out, u64::from(count));
                }
                out.put_u8(b' ');
                out.put_slice(self.proto.as_str().as_bytes());
                for f in &self.formats {
                    out.put_u8(b' ');
                    out.put_slice(f.as_bytes());
                }
                out.put_slice(b"\r\n");
            }
        }
        for e in &self.lines {
            e.encode(out);
        }
    }
}

type MValue = (MediaKind, u16, Option<u16>, TransportProto, Vec<ByteStr>);

fn parse_m_value(value: &ByteStr) -> Result<MValue, LineError> {
    let f = scan::fields(value);
    if f.len() < 3 {
        return Err(LineError::new(
            ParseErrorKind::MissingElement("media field"),
            value.len(),
        ));
    }
    let kind = MediaKind::from_token(f[0].1.clone());
    let (port_off, port_field) = (f[1].0, &f[1].1);
    let (port, port_count) = match memchr::memchr(b'/', port_field.as_bytes()) {
        None => (scan::parse_u16_at(port_field, port_off)?, None),
        Some(slash) => {
            let port = scan::parse_u16_at(&port_field[..slash], port_off)?;
            let count = scan::parse_u16_at(&port_field[slash + 1..], port_off + slash + 1)?;
            (port, Some(count))
        }
    };
    let proto = TransportProto::from_token(f[2].1.clone());
    let formats = f[3..].iter().map(|(_, t)| t.clone()).collect();
    Ok((kind, port, port_count, proto, formats))
}

/// A parsed SDP session description (RFC 8866).
///
/// Internally a `Session` is an ordered list of lines plus the media
/// sections; the typed accessors are views into that list. Lines you never
/// touch — including unknown types, damaged-but-tolerated known types, and
/// lines in non-canonical order — re-encode exactly as received. Anything
/// you build or mutate encodes canonically with CRLF terminators.
///
/// Parsing only fails on a broken skeleton: a missing or non-`0` `v=` line,
/// a missing or malformed `o=` line, or a missing `s=` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    lines: Vec<LineEntry>,
    /// The media sections, in wire order.
    pub media: Vec<MediaDesc>,
}

impl Session {
    /// Parses a session description from a buffer.
    ///
    /// ```
    /// use bytes::Bytes;
    /// use sdp_rs::Session;
    ///
    /// let sdp = Session::parse(Bytes::from_static(
    ///     b"v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nt=0 0\r\n\
    ///       m=audio 49170 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n",
    /// ))
    /// .unwrap();
    /// assert_eq!(sdp.media.len(), 1);
    /// assert_eq!(sdp.media[0].attributes().rtpmap(0).unwrap().encoding, "PCMU");
    /// ```
    pub fn parse(buf: impl Into<Bytes>) -> Result<Session, ParseError> {
        let buf: Bytes = buf.into();
        let mut lines: Vec<LineEntry> = Vec::new();
        let mut media: Vec<MediaDesc> = Vec::new();
        let mut current: Option<MediaDesc> = None;

        // skeleton facts, recorded with absolute value offsets
        let mut first_v: Option<(usize, Option<u64>)> = None;
        let mut first_o: Option<(usize, Option<LineError>)> = None;
        let mut saw_name = false;

        let mut pos = 0;
        while pos < buf.len() {
            let (content_end, next) = match memchr::memchr(b'\n', &buf[pos..]) {
                Some(rel) => {
                    let nl = pos + rel;
                    let ce = if nl > pos && buf[nl - 1] == b'\r' {
                        nl - 1
                    } else {
                        nl
                    };
                    (ce, nl + 1)
                }
                None => (buf.len(), buf.len()),
            };
            let raw = buf.slice(pos..next);
            let entry = match ByteStr::slice_of(&buf, pos..content_end) {
                // Non-UTF-8 line: preserved verbatim via its raw bytes.
                Err(_) => LineEntry::parsed(raw, Line::Junk(ByteStr::new())),
                Ok(content) => {
                    let cb = content.as_bytes();
                    if cb.len() >= 2 && cb[1] == b'=' {
                        let kind = cb[0];
                        let value = content.subslice(2..content.len());
                        if kind == b'm' {
                            if let Some(m) = current.take() {
                                media.push(m);
                            }
                            current = Some(MediaDesc::from_parsed(raw, &value));
                            pos = next;
                            continue;
                        }
                        let parsed = line::classify(kind, value);
                        if current.is_none() {
                            match (&parsed, kind) {
                                (Line::Version(n), _) if first_v.is_none() => {
                                    first_v = Some((pos + 2, Some(*n)));
                                }
                                (Line::Invalid { .. }, b'v') if first_v.is_none() => {
                                    first_v = Some((pos + 2, None));
                                }
                                (Line::Origin(_), _) if first_o.is_none() => {
                                    first_o = Some((pos + 2, None));
                                }
                                (Line::Invalid { error, .. }, b'o') if first_o.is_none() => {
                                    first_o = Some((pos + 2, Some(error.clone())));
                                }
                                (Line::Name(_), _) => saw_name = true,
                                _ => {}
                            }
                        }
                        LineEntry::parsed(raw, parsed)
                    } else {
                        LineEntry::parsed(raw, Line::Junk(content))
                    }
                }
            };
            match &mut current {
                Some(m) => m.lines.push(entry),
                None => lines.push(entry),
            }
            pos = next;
        }
        if let Some(m) = current.take() {
            media.push(m);
        }

        match first_v {
            None => return Err(ParseError::new(ParseErrorKind::MissingVersion, 0)),
            Some((off, None)) => {
                return Err(ParseError::new(ParseErrorKind::UnsupportedVersion, off));
            }
            Some((off, Some(n))) if n != 0 => {
                return Err(ParseError::new(ParseErrorKind::UnsupportedVersion, off));
            }
            _ => {}
        }
        match first_o {
            None => return Err(ParseError::new(ParseErrorKind::MissingOrigin, 0)),
            Some((off, Some(e))) => {
                return Err(ParseError::new(
                    ParseErrorKind::InvalidOrigin,
                    off + e.offset,
                ));
            }
            _ => {}
        }
        if !saw_name {
            return Err(ParseError::new(ParseErrorKind::MissingName, 0));
        }
        Ok(Session { lines, media })
    }

    /// Creates a minimal session description: `v=0`, the given origin and
    /// name, and a permanent `t=0 0` time description.
    ///
    /// ```
    /// use sdp_rs::{Origin, Session};
    ///
    /// let sdp = Session::new(Origin::new("alice", 2890844526, 2890844526, "198.51.100.1"), "-");
    /// assert_eq!(
    ///     sdp.to_string(),
    ///     "v=0\r\no=alice 2890844526 2890844526 IN IP4 198.51.100.1\r\ns=-\r\nt=0 0\r\n"
    /// );
    /// ```
    pub fn new(origin: Origin, name: impl Into<ByteStr>) -> Session {
        Session {
            lines: vec![
                LineEntry::new(Line::Version(0)),
                LineEntry::new(Line::Origin(origin)),
                LineEntry::new(Line::Name(name.into())),
                LineEntry::new(Line::Time { start: 0, stop: 0 }),
            ],
            media: Vec::new(),
        }
    }

    // ---- session-level accessors ----

    /// The protocol version (`v=`), always 0 for parsed sessions.
    pub fn version(&self) -> u64 {
        self.lines
            .iter()
            .find_map(|e| match &e.line {
                Line::Version(n) => Some(*n),
                _ => None,
            })
            .unwrap_or(0)
    }

    /// The origin (`o=`).
    pub fn origin(&self) -> &Origin {
        self.lines
            .iter()
            .find_map(|e| match &e.line {
                Line::Origin(o) => Some(o),
                _ => None,
            })
            .expect("Session invariant: an o= line is always present")
    }

    /// Mutable origin; the `o=` line re-encodes canonically afterwards.
    pub fn origin_mut(&mut self) -> &mut Origin {
        match &mut line::entry_mut(&mut self.lines, |l| matches!(l, Line::Origin(_)))
            .expect("Session invariant: an o= line is always present")
            .line
        {
            Line::Origin(o) => o,
            _ => unreachable!(),
        }
    }

    /// The session name (`s=`).
    pub fn name(&self) -> &ByteStr {
        self.lines
            .iter()
            .find_map(|e| match &e.line {
                Line::Name(n) => Some(n),
                _ => None,
            })
            .expect("Session invariant: an s= line is always present")
    }

    /// Sets the session name.
    pub fn set_name(&mut self, name: impl Into<ByteStr>) {
        line::set_line(
            &mut self.lines,
            |l| matches!(l, Line::Name(_)),
            Line::Name(name.into()),
        );
    }

    /// The `i=` session information line, if present.
    pub fn info(&self) -> Option<&ByteStr> {
        self.lines.iter().find_map(|e| match &e.line {
            Line::Info(v) => Some(v),
            _ => None,
        })
    }

    /// Sets the `i=` line, replacing any existing one.
    pub fn set_info(&mut self, info: impl Into<ByteStr>) {
        line::set_line(
            &mut self.lines,
            |l| matches!(l, Line::Info(_)),
            Line::Info(info.into()),
        );
    }

    /// The `u=` URI line, if present.
    pub fn uri(&self) -> Option<&ByteStr> {
        self.lines.iter().find_map(|e| match &e.line {
            Line::Uri(v) => Some(v),
            _ => None,
        })
    }

    /// Sets the `u=` line, replacing any existing one.
    pub fn set_uri(&mut self, uri: impl Into<ByteStr>) {
        line::set_line(
            &mut self.lines,
            |l| matches!(l, Line::Uri(_)),
            Line::Uri(uri.into()),
        );
    }

    /// The `e=` email lines, in wire order.
    pub fn emails(&self) -> impl Iterator<Item = &ByteStr> {
        self.lines.iter().filter_map(|e| match &e.line {
            Line::Email(v) => Some(v),
            _ => None,
        })
    }

    /// Adds an `e=` line.
    pub fn add_email(&mut self, email: impl Into<ByteStr>) {
        line::insert_line(&mut self.lines, Line::Email(email.into()));
    }

    /// The `p=` phone lines, in wire order.
    pub fn phones(&self) -> impl Iterator<Item = &ByteStr> {
        self.lines.iter().filter_map(|e| match &e.line {
            Line::Phone(v) => Some(v),
            _ => None,
        })
    }

    /// Adds a `p=` line.
    pub fn add_phone(&mut self, phone: impl Into<ByteStr>) {
        line::insert_line(&mut self.lines, Line::Phone(phone.into()));
    }

    /// The session-level `c=` connection line, if present.
    pub fn connection(&self) -> Option<&Connection> {
        self.lines.iter().find_map(|e| match &e.line {
            Line::Connection(c) => Some(c),
            _ => None,
        })
    }

    /// Mutable session-level `c=` line; it re-encodes canonically afterwards.
    pub fn connection_mut(&mut self) -> Option<&mut Connection> {
        match &mut line::entry_mut(&mut self.lines, |l| matches!(l, Line::Connection(_)))?.line {
            Line::Connection(c) => Some(c),
            _ => unreachable!(),
        }
    }

    /// Sets the session-level `c=` line, replacing any existing one.
    pub fn set_connection(&mut self, connection: Connection) {
        line::set_line(
            &mut self.lines,
            |l| matches!(l, Line::Connection(_)),
            Line::Connection(connection),
        );
    }

    /// The session-level `b=` bandwidth lines, in wire order.
    pub fn bandwidths(&self) -> impl Iterator<Item = &Bandwidth> {
        self.lines.iter().filter_map(|e| match &e.line {
            Line::Bandwidth(b) => Some(b),
            _ => None,
        })
    }

    /// Adds a session-level `b=` line.
    pub fn add_bandwidth(&mut self, bandwidth: Bandwidth) {
        line::insert_line(&mut self.lines, Line::Bandwidth(bandwidth));
    }

    /// The time descriptions: each `t=` line with the `r=` lines that follow
    /// it. The returned values share storage with the session (cheap clones).
    pub fn times(&self) -> Vec<TimeDesc> {
        let mut out: Vec<TimeDesc> = Vec::new();
        for e in &self.lines {
            match &e.line {
                Line::Time { start, stop } => out.push(TimeDesc::new(*start, *stop)),
                Line::Repeat(r) => {
                    if let Some(last) = out.last_mut() {
                        last.repeats.push(r.clone());
                    }
                }
                _ => {}
            }
        }
        out
    }

    /// Appends a time description (`t=` plus its `r=` lines).
    pub fn push_time(&mut self, time: TimeDesc) {
        line::insert_line(
            &mut self.lines,
            Line::Time {
                start: time.start,
                stop: time.stop,
            },
        );
        for r in time.repeats {
            line::insert_line(&mut self.lines, Line::Repeat(r));
        }
    }

    /// The raw `z=` zone adjustment line, if present (kept verbatim).
    pub fn zone(&self) -> Option<&ByteStr> {
        self.lines.iter().find_map(|e| match &e.line {
            Line::Zone(v) => Some(v),
            _ => None,
        })
    }

    /// The raw session-level `k=` line, if present (obsolete, kept verbatim).
    pub fn key(&self) -> Option<&ByteStr> {
        self.lines.iter().find_map(|e| match &e.line {
            Line::Key(v) => Some(v),
            _ => None,
        })
    }

    /// A read-only view of the session-level attributes.
    pub fn attributes(&self) -> Attributes<'_> {
        Attributes {
            entries: &self.lines,
        }
    }

    /// A mutable view of the session-level attributes.
    pub fn attributes_mut(&mut self) -> AttributesMut<'_> {
        AttributesMut {
            entries: &mut self.lines,
        }
    }

    /// The *effective* direction of media section `idx` (RFC 3264 §5.1):
    /// its media-level direction attribute, falling back to the
    /// session-level one, defaulting to `sendrecv`. `None` if `idx` is out
    /// of range.
    pub fn media_direction(&self, idx: usize) -> Option<Direction> {
        let m = self.media.get(idx)?;
        Some(
            m.direction()
                .or_else(|| self.attributes().direction())
                .unwrap_or_default(),
        )
    }

    /// Every session-level line that failed its typed grammar, as
    /// `(line type, raw value, error)`.
    pub fn invalid_lines(&self) -> impl Iterator<Item = (char, &ByteStr, &LineError)> {
        invalid_in(&self.lines)
    }

    // ---- builders ----

    /// Sets the session-level `c=` line (builder style).
    pub fn with_connection(mut self, connection: Connection) -> Session {
        self.set_connection(connection);
        self
    }

    /// Appends a session-level attribute (builder style).
    pub fn with_attribute(mut self, attr: Attribute) -> Session {
        self.attributes_mut().push(attr);
        self
    }

    /// Appends a media section (builder style).
    pub fn with_media(mut self, media: MediaDesc) -> Session {
        self.media.push(media);
        self
    }
}

fn invalid_in(lines: &[LineEntry]) -> impl Iterator<Item = (char, &ByteStr, &LineError)> {
    lines.iter().filter_map(|e| match &e.line {
        Line::Invalid { kind, value, error } => Some((char::from(*kind), value, error)),
        _ => None,
    })
}

impl Encode for Session {
    fn encode(&self, out: &mut BytesMut) {
        for e in &self.lines {
            e.encode(out);
        }
        for m in &self.media {
            m.encode(out);
        }
    }
}

impl core::str::FromStr for Session {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Session::parse(Bytes::copy_from_slice(s.as_bytes()))
    }
}

impl_display_via_encode!(Session, MediaDesc);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Rtpmap;

    const BASIC: &str = "v=0\r\n\
        o=alice 2890844526 2890844526 IN IP4 198.51.100.1\r\n\
        s=-\r\n\
        c=IN IP4 198.51.100.1\r\n\
        t=0 0\r\n\
        m=audio 49170 RTP/AVP 0 8\r\n\
        a=rtpmap:0 PCMU/8000\r\n\
        a=rtpmap:8 PCMA/8000\r\n\
        a=sendonly\r\n";

    fn basic() -> Session {
        BASIC.parse().unwrap()
    }

    #[test]
    fn parses_typed_fields() {
        let s = basic();
        assert_eq!(s.version(), 0);
        assert_eq!(s.origin().username, "alice");
        assert_eq!(s.name(), "-");
        assert_eq!(s.connection().unwrap().address, "198.51.100.1");
        assert_eq!(s.times(), vec![TimeDesc::new(0, 0)]);
        let m = &s.media[0];
        assert_eq!(*m.kind(), MediaKind::Audio);
        assert_eq!(m.port(), 49170);
        assert_eq!(*m.proto(), TransportProto::RtpAvp);
        assert_eq!(m.formats(), &[ByteStr::from("0"), ByteStr::from("8")]);
        assert_eq!(m.direction(), Some(Direction::SendOnly));
        assert_eq!(s.media_direction(0), Some(Direction::SendOnly));
    }

    #[test]
    fn skeleton_errors_are_fatal() {
        let e = "o=a 1 1 IN IP4 h\r\ns=-\r\n"
            .parse::<Session>()
            .unwrap_err();
        assert_eq!(e.kind, ParseErrorKind::MissingVersion);
        let e = "v=1\r\no=a 1 1 IN IP4 h\r\ns=-\r\n"
            .parse::<Session>()
            .unwrap_err();
        assert_eq!(e.kind, ParseErrorKind::UnsupportedVersion);
        let e = "v=0\r\ns=-\r\n".parse::<Session>().unwrap_err();
        assert_eq!(e.kind, ParseErrorKind::MissingOrigin);
        let e = "v=0\r\no=broken\r\ns=-\r\n".parse::<Session>().unwrap_err();
        assert_eq!(e.kind, ParseErrorKind::InvalidOrigin);
        let e = "v=0\r\no=a 1 1 IN IP4 h\r\n"
            .parse::<Session>()
            .unwrap_err();
        assert_eq!(e.kind, ParseErrorKind::MissingName);
    }

    #[test]
    fn invalid_media_line_degrades_section() {
        let raw = "v=0\r\no=a 1 1 IN IP4 h\r\ns=-\r\nt=0 0\r\n\
            m=audio nonsense RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";
        let s: Session = raw.parse().unwrap();
        assert_eq!(s.media.len(), 1);
        assert!(s.media[0].is_invalid());
        assert_eq!(s.media[0].attributes().len(), 1);
        assert_eq!(s.to_string(), raw);
    }

    #[test]
    fn mutation_encodes_canonically_and_locally() {
        let mut s: Session = "v=0\no=a 1 1 IN IP4 h\ns=old  name\nt=0 0\n"
            .parse()
            .unwrap();
        s.set_name("new");
        // only the touched line switches to canonical CRLF encoding
        assert_eq!(s.to_string(), "v=0\no=a 1 1 IN IP4 h\ns=new\r\nt=0 0\n");
        s.origin_mut().sess_version += 1;
        assert_eq!(s.origin().sess_version, 2);
        assert!(s.to_string().contains("o=a 1 2 IN IP4 h\r\n"));
    }

    #[test]
    fn media_helpers() {
        let mut m = MediaDesc::new(MediaKind::Audio, 49170, TransportProto::RtpAvp, ["0"]);
        m.attributes_mut()
            .push(Rtpmap::new(0, "PCMU", 8000).into_attribute());
        assert!(!m.is_rejected());
        m.reject();
        assert!(m.is_rejected());
        assert_eq!(
            m.to_string(),
            "m=audio 0 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
        );
        m.set_direction(Direction::Inactive);
        m.set_direction(Direction::RecvOnly); // replaces, no duplicates
        assert_eq!(m.direction(), Some(Direction::RecvOnly));
        assert_eq!(m.attributes().len(), 2);
    }

    #[test]
    fn session_direction_fallback() {
        let s: Session = "v=0\r\no=a 1 1 IN IP4 h\r\ns=-\r\nt=0 0\r\na=recvonly\r\n\
            m=audio 4000 RTP/AVP 0\r\nm=video 4002 RTP/AVP 31\r\na=sendrecv\r\n"
            .parse()
            .unwrap();
        assert_eq!(s.media[0].direction(), None);
        assert_eq!(s.media_direction(0), Some(Direction::RecvOnly));
        assert_eq!(s.media_direction(1), Some(Direction::SendRecv));
        assert_eq!(s.media_direction(2), None);
    }

    #[test]
    fn times_group_repeats() {
        let s: Session = "v=0\r\no=a 1 1 IN IP4 h\r\ns=-\r\n\
            t=3034423619 3042462419\r\nr=604800 3600 0 90000\r\nt=0 0\r\n"
            .parse()
            .unwrap();
        let times = s.times();
        assert_eq!(times.len(), 2);
        assert_eq!(times[0].start, 3034423619);
        assert_eq!(times[0].repeats, vec![ByteStr::from("604800 3600 0 90000")]);
        assert!(times[1].repeats.is_empty());
    }

    #[test]
    fn port_count_parses() {
        let s: Session =
            "v=0\r\no=a 1 1 IN IP4 h\r\ns=-\r\nt=0 0\r\nm=video 49170/2 RTP/AVP 31\r\n"
                .parse()
                .unwrap();
        assert_eq!(s.media[0].port(), 49170);
        assert_eq!(s.media[0].port_count(), Some(2));
    }

    #[test]
    fn builder_ergonomics() {
        let sdp = Session::new(Origin::new("alice", 1, 1, "198.51.100.1"), "-")
            .with_connection(Connection::ip4("198.51.100.1"))
            .with_media(
                MediaDesc::new(MediaKind::Audio, 49170, TransportProto::RtpAvp, ["0"])
                    .with_attribute(Rtpmap::new(0, "PCMU", 8000).into_attribute()),
            );
        assert_eq!(
            sdp.to_string(),
            "v=0\r\no=alice 1 1 IN IP4 198.51.100.1\r\ns=-\r\nc=IN IP4 198.51.100.1\r\n\
             t=0 0\r\nm=audio 49170 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
        );
    }
}
