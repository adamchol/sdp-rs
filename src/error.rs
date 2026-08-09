//! Parse error types.
//!
//! Errors carry the byte offset where parsing failed. Session-level parsing
//! distinguishes *fatal* errors (a broken skeleton: missing/invalid `v=`,
//! `o=` or `s=`) from *recoverable* per-line errors, which downgrade the
//! offending line to an invalid-but-preserved representation so one damaged
//! line never poisons the session description.

use core::fmt;

/// An error produced while parsing SDP syntax.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    /// What went wrong.
    pub kind: ParseErrorKind,
    /// Byte offset into the parsed buffer (or value) where the error occurred.
    pub offset: usize,
}

impl ParseError {
    pub(crate) fn new(kind: ParseErrorKind, offset: usize) -> Self {
        ParseError { kind, offset }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at byte {}", self.kind, self.offset)
    }
}

impl std::error::Error for ParseError {}

/// The specific kind of parse failure.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseErrorKind {
    // ---- fatal, session-level (broken skeleton) ----
    /// No `v=` line was found at session level.
    MissingVersion,
    /// The `v=` value is not `0`.
    UnsupportedVersion,
    /// No `o=` line was found at session level.
    MissingOrigin,
    /// The `o=` line failed its grammar (the origin is the session identity,
    /// so this is fatal).
    InvalidOrigin,
    /// No `s=` line was found at session level.
    MissingName,

    // ---- value-level, recoverable at session level ----
    /// Expected a token.
    ExpectedToken,
    /// Expected a decimal digit.
    ExpectedDigit,
    /// A numeric field overflowed its type.
    IntegerOverflow,
    /// A numeric field exceeded its allowed range.
    OutOfRange,
    /// Expected a specific character that was not found.
    ExpectedChar(char),
    /// A required element of the line grammar is missing.
    MissingElement(&'static str),
    /// Trailing bytes were left after a complete value.
    TrailingCharacters,
}

impl ParseErrorKind {
    /// Whether this error must reject the whole session description (as
    /// opposed to downgrading a single line to an invalid-but-preserved
    /// representation).
    pub fn is_fatal(&self) -> bool {
        matches!(
            self,
            ParseErrorKind::MissingVersion
                | ParseErrorKind::UnsupportedVersion
                | ParseErrorKind::MissingOrigin
                | ParseErrorKind::InvalidOrigin
                | ParseErrorKind::MissingName
        )
    }
}

impl fmt::Display for ParseErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseErrorKind::MissingVersion => f.write_str("missing v= line"),
            ParseErrorKind::UnsupportedVersion => f.write_str("unsupported SDP version"),
            ParseErrorKind::MissingOrigin => f.write_str("missing o= line"),
            ParseErrorKind::InvalidOrigin => f.write_str("invalid o= line"),
            ParseErrorKind::MissingName => f.write_str("missing s= line"),
            ParseErrorKind::ExpectedToken => f.write_str("expected token"),
            ParseErrorKind::ExpectedDigit => f.write_str("expected digit"),
            ParseErrorKind::IntegerOverflow => f.write_str("integer overflow"),
            ParseErrorKind::OutOfRange => f.write_str("value out of range"),
            ParseErrorKind::ExpectedChar(c) => write!(f, "expected '{c}'"),
            ParseErrorKind::MissingElement(what) => write!(f, "missing {what}"),
            ParseErrorKind::TrailingCharacters => f.write_str("trailing characters after value"),
        }
    }
}

/// The error stored with an invalid-but-preserved line: why a known line
/// type's value failed its typed grammar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineError {
    /// What went wrong.
    pub kind: ParseErrorKind,
    /// Byte offset *within the line value* (after the `x=` prefix) where
    /// parsing failed.
    pub offset: usize,
}

impl LineError {
    pub(crate) fn new(kind: ParseErrorKind, offset: usize) -> Self {
        LineError { kind, offset }
    }
}

impl fmt::Display for LineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at value byte {}", self.kind, self.offset)
    }
}

impl std::error::Error for LineError {}

impl From<LineError> for ParseError {
    fn from(e: LineError) -> Self {
        ParseError {
            kind: e.kind,
            offset: e.offset,
        }
    }
}
