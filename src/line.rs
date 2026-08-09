//! The internal ordered line list backing [`Session`](crate::Session) and
//! [`MediaDesc`](crate::MediaDesc).
//!
//! This is the crate's key design decision, mirroring sip-rs's header list:
//! every parsed `type=value` line is kept as a [`LineEntry`] in received
//! order, holding both the exact raw bytes (including the line terminator)
//! and the typed value. Untouched entries re-encode from their raw bytes, so
//! any input — reordered, unknown line types, damaged known lines, bare-LF
//! terminators — round-trips byte-exactly. The typed accessors on `Session`
//! and `MediaDesc` are views into this list; mutation drops the raw bytes of
//! the touched entry, switching it to canonical encoding.

use crate::ByteStr;
use crate::attr::Attribute;
use crate::encode::{Encode, put_u64};
use crate::error::LineError;
use crate::types::{Bandwidth, Connection, Origin, parse_time};
use bytes::{BufMut, Bytes, BytesMut};

/// One typed SDP line (everything except `m=`, which starts a media section
/// and is stored on `MediaDesc` itself).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Line {
    /// `v=`
    Version(u64),
    /// `o=`
    Origin(Origin),
    /// `s=`
    Name(ByteStr),
    /// `i=`
    Info(ByteStr),
    /// `u=`
    Uri(ByteStr),
    /// `e=`
    Email(ByteStr),
    /// `p=`
    Phone(ByteStr),
    /// `c=`
    Connection(Connection),
    /// `b=`
    Bandwidth(Bandwidth),
    /// `t=`
    Time { start: u64, stop: u64 },
    /// `r=` — kept raw; typed repeat arithmetic is out of scope.
    Repeat(ByteStr),
    /// `z=` — kept raw.
    Zone(ByteStr),
    /// `k=` — kept raw (obsolete, RFC 8866 §5.12).
    Key(ByteStr),
    /// `a=`
    Attribute(Attribute),
    /// A line type this library has no type for (`x=...`).
    Other { kind: u8, value: ByteStr },
    /// A known line type whose value failed its grammar: kept raw with the
    /// parse error, and still round-trips.
    Invalid {
        kind: u8,
        value: ByteStr,
        error: LineError,
    },
    /// A line without a `type=` prefix (or non-UTF-8 bytes): preserved
    /// verbatim through its raw bytes.
    Junk(ByteStr),
}

/// One slot in the line list: the exact wire bytes if the line came from the
/// parser and is untouched, and the typed value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LineEntry {
    /// Exact wire form of the whole line, *including* the terminator.
    /// `Some` means "parsed and untouched" — encoding emits it verbatim.
    /// Any mutation clears it, switching to canonical encoding (CRLF).
    pub(crate) raw: Option<Bytes>,
    pub(crate) line: Line,
}

impl LineEntry {
    pub(crate) fn new(line: Line) -> LineEntry {
        LineEntry { raw: None, line }
    }

    pub(crate) fn parsed(raw: Bytes, line: Line) -> LineEntry {
        LineEntry {
            raw: Some(raw),
            line,
        }
    }
}

/// Classifies one `<kind>=<value>` line. Known kinds that fail their grammar
/// degrade to [`Line::Invalid`]; unknown kinds become [`Line::Other`].
pub(crate) fn classify(kind: u8, value: ByteStr) -> Line {
    let invalid = |value: ByteStr, error: LineError| Line::Invalid { kind, value, error };
    match kind {
        b'v' => {
            let lead = value.len() - value.trim_start().len();
            match crate::scan::parse_u64_at(value.trim(), lead) {
                Ok(n) => Line::Version(n),
                Err(e) => invalid(value, e),
            }
        }
        b'o' => match Origin::parse(&value) {
            Ok(o) => Line::Origin(o),
            Err(e) => invalid(value, e),
        },
        b's' => Line::Name(value),
        b'i' => Line::Info(value),
        b'u' => Line::Uri(value),
        b'e' => Line::Email(value),
        b'p' => Line::Phone(value),
        b'c' => match Connection::parse(&value) {
            Ok(c) => Line::Connection(c),
            Err(e) => invalid(value, e),
        },
        b'b' => match Bandwidth::parse(&value) {
            Ok(b) => Line::Bandwidth(b),
            Err(e) => invalid(value, e),
        },
        b't' => match parse_time(&value) {
            Ok((start, stop)) => Line::Time { start, stop },
            Err(e) => invalid(value, e),
        },
        b'r' => Line::Repeat(value),
        b'z' => Line::Zone(value),
        b'k' => Line::Key(value),
        b'a' => match Attribute::parse(&value) {
            Ok(a) => Line::Attribute(a),
            Err(e) => invalid(value, e),
        },
        _ => Line::Other { kind, value },
    }
}

/// The line-type byte this line encodes with, or `None` for [`Line::Junk`].
fn kind_byte(line: &Line) -> Option<u8> {
    Some(match line {
        Line::Version(_) => b'v',
        Line::Origin(_) => b'o',
        Line::Name(_) => b's',
        Line::Info(_) => b'i',
        Line::Uri(_) => b'u',
        Line::Email(_) => b'e',
        Line::Phone(_) => b'p',
        Line::Connection(_) => b'c',
        Line::Bandwidth(_) => b'b',
        Line::Time { .. } => b't',
        Line::Repeat(_) => b'r',
        Line::Zone(_) => b'z',
        Line::Key(_) => b'k',
        Line::Attribute(_) => b'a',
        Line::Other { kind, .. } | Line::Invalid { kind, .. } => *kind,
        Line::Junk(_) => return None,
    })
}

/// The RFC 8866 §5 canonical position of a line type, used to insert *built*
/// lines at a sensible spot. Parsed lines always stay where they were.
fn rank(line: &Line) -> u8 {
    match kind_byte(line) {
        Some(b'v') => 0,
        Some(b'o') => 1,
        Some(b's') => 2,
        Some(b'i') => 3,
        Some(b'u') => 4,
        Some(b'e') => 5,
        Some(b'p') => 6,
        Some(b'c') => 7,
        Some(b'b') => 8,
        Some(b't') | Some(b'r') => 9,
        Some(b'z') => 10,
        Some(b'k') => 11,
        Some(b'a') => 12,
        _ => 13,
    }
}

/// Inserts a built line after the last line whose canonical rank is not
/// greater, keeping built sessions in RFC 8866 §5 order.
pub(crate) fn insert_line(lines: &mut Vec<LineEntry>, line: Line) {
    let r = rank(&line);
    let pos = lines
        .iter()
        .rposition(|e| rank(&e.line) <= r)
        .map_or(0, |i| i + 1);
    lines.insert(pos, LineEntry::new(line));
}

/// Finds the first line matching `pred` and returns it mutably with its raw
/// bytes cleared (the caller is about to mutate it).
pub(crate) fn entry_mut(
    lines: &mut [LineEntry],
    pred: impl Fn(&Line) -> bool,
) -> Option<&mut LineEntry> {
    let i = lines.iter().position(|e| pred(&e.line))?;
    let e = &mut lines[i];
    e.raw = None;
    Some(e)
}

/// Replaces the first line matching `pred` with `line` (canonical encoding),
/// or inserts `line` at its canonical position.
pub(crate) fn set_line(lines: &mut Vec<LineEntry>, pred: impl Fn(&Line) -> bool, line: Line) {
    match lines.iter().position(|e| pred(&e.line)) {
        Some(i) => lines[i] = LineEntry::new(line),
        None => insert_line(lines, line),
    }
}

/// Removes every line matching `pred`; returns how many were removed.
pub(crate) fn remove_lines(lines: &mut Vec<LineEntry>, pred: impl Fn(&Line) -> bool) -> usize {
    let before = lines.len();
    lines.retain(|e| !pred(&e.line));
    before - lines.len()
}

fn put_line(out: &mut BytesMut, kind: u8, value: impl FnOnce(&mut BytesMut)) {
    out.put_u8(kind);
    out.put_u8(b'=');
    value(out);
    out.put_slice(b"\r\n");
}

impl Encode for Line {
    fn encode(&self, out: &mut BytesMut) {
        match self {
            Line::Version(n) => put_line(out, b'v', |o| put_u64(o, *n)),
            Line::Origin(v) => put_line(out, b'o', |o| v.encode(o)),
            Line::Name(v) => put_line(out, b's', |o| o.put_slice(v.as_bytes())),
            Line::Info(v) => put_line(out, b'i', |o| o.put_slice(v.as_bytes())),
            Line::Uri(v) => put_line(out, b'u', |o| o.put_slice(v.as_bytes())),
            Line::Email(v) => put_line(out, b'e', |o| o.put_slice(v.as_bytes())),
            Line::Phone(v) => put_line(out, b'p', |o| o.put_slice(v.as_bytes())),
            Line::Connection(v) => put_line(out, b'c', |o| v.encode(o)),
            Line::Bandwidth(v) => put_line(out, b'b', |o| v.encode(o)),
            Line::Time { start, stop } => put_line(out, b't', |o| {
                put_u64(o, *start);
                o.put_u8(b' ');
                put_u64(o, *stop);
            }),
            Line::Repeat(v) => put_line(out, b'r', |o| o.put_slice(v.as_bytes())),
            Line::Zone(v) => put_line(out, b'z', |o| o.put_slice(v.as_bytes())),
            Line::Key(v) => put_line(out, b'k', |o| o.put_slice(v.as_bytes())),
            Line::Attribute(v) => put_line(out, b'a', |o| v.encode(o)),
            Line::Other { kind, value } | Line::Invalid { kind, value, .. } => {
                put_line(out, *kind, |o| o.put_slice(value.as_bytes()))
            }
            Line::Junk(v) => {
                out.put_slice(v.as_bytes());
                out.put_slice(b"\r\n");
            }
        }
    }
}

impl Encode for LineEntry {
    fn encode(&self, out: &mut BytesMut) {
        match &self.raw {
            Some(raw) => out.put_slice(raw),
            None => self.line.encode(out),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn damaged_known_line_degrades() {
        let line = classify(b'b', ByteStr::from("CT"));
        assert!(matches!(line, Line::Invalid { kind: b'b', .. }));
        // and still encodes as received
        assert_eq!(line.to_wire_bytes().as_ref(), b"b=CT\r\n");
    }

    #[test]
    fn unknown_line_type_is_kept() {
        let line = classify(b'x', ByteStr::from("foo"));
        assert!(matches!(line, Line::Other { kind: b'x', .. }));
        assert_eq!(line.to_wire_bytes().as_ref(), b"x=foo\r\n");
    }

    #[test]
    fn insert_respects_canonical_order() {
        let mut lines = vec![
            LineEntry::new(classify(b'v', ByteStr::from("0"))),
            LineEntry::new(classify(b's', ByteStr::from("-"))),
            LineEntry::new(classify(b't', ByteStr::from("0 0"))),
            LineEntry::new(classify(b'a', ByteStr::from("sendrecv"))),
        ];
        insert_line(
            &mut lines,
            classify(b'c', ByteStr::from("IN IP4 192.0.2.1")),
        );
        let mut out = BytesMut::new();
        for e in &lines {
            e.encode(&mut out);
        }
        assert_eq!(
            &out[..],
            b"v=0\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\na=sendrecv\r\n"
        );
    }

    #[test]
    fn raw_wins_until_cleared() {
        let raw = Bytes::from_static(b"s=A  Seminar\n");
        let e = LineEntry::parsed(raw.clone(), Line::Name(ByteStr::from("A  Seminar")));
        assert_eq!(e.to_wire_bytes(), raw);
        let e = LineEntry::new(e.line);
        assert_eq!(e.to_wire_bytes().as_ref(), b"s=A  Seminar\r\n");
    }
}
