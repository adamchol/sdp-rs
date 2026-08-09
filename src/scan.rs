//! Small byte-scanning helpers shared by the line-value parsers.

use crate::ByteStr;
use crate::error::{LineError, ParseErrorKind};

/// Splits `value` into whitespace-separated fields, returning each field with
/// the byte offset where it starts. Runs of spaces/tabs are tolerated even
/// though RFC 8866 prescribes a single SP.
pub(crate) fn fields(value: &ByteStr) -> Vec<(usize, ByteStr)> {
    let bytes = value.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b' ' || bytes[i] == b'\t' {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && bytes[i] != b' ' && bytes[i] != b'\t' {
            i += 1;
        }
        out.push((start, value.subslice(start..i)));
    }
    out
}

/// Parses an unsigned decimal integer occupying the whole of `s`.
/// `offset` is where `s` starts within the line value, for error reporting.
pub(crate) fn parse_u64_at(s: &str, offset: usize) -> Result<u64, LineError> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return Err(LineError::new(ParseErrorKind::ExpectedDigit, offset));
    }
    let mut n: u64 = 0;
    for (i, &b) in bytes.iter().enumerate() {
        if !b.is_ascii_digit() {
            return Err(LineError::new(ParseErrorKind::ExpectedDigit, offset + i));
        }
        n = n
            .checked_mul(10)
            .and_then(|n| n.checked_add(u64::from(b - b'0')))
            .ok_or(LineError::new(ParseErrorKind::IntegerOverflow, offset))?;
    }
    Ok(n)
}

/// [`parse_u64_at`] with an upper bound; overflow reports `OutOfRange`.
fn parse_bounded_at(s: &str, offset: usize, max: u64) -> Result<u64, LineError> {
    let n = parse_u64_at(s, offset)?;
    if n > max {
        return Err(LineError::new(ParseErrorKind::OutOfRange, offset));
    }
    Ok(n)
}

pub(crate) fn parse_u32_at(s: &str, offset: usize) -> Result<u32, LineError> {
    parse_bounded_at(s, offset, u64::from(u32::MAX)).map(|n| n as u32)
}

pub(crate) fn parse_u16_at(s: &str, offset: usize) -> Result<u16, LineError> {
    parse_bounded_at(s, offset, u64::from(u16::MAX)).map(|n| n as u16)
}

pub(crate) fn parse_u8_at(s: &str, offset: usize) -> Result<u8, LineError> {
    parse_bounded_at(s, offset, u64::from(u8::MAX)).map(|n| n as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_fields_with_offsets() {
        let v = ByteStr::from("IN IP4  224.2.17.12/127");
        let f = fields(&v);
        assert_eq!(f.len(), 3);
        assert_eq!(f[0], (0, ByteStr::from("IN")));
        assert_eq!(f[1], (3, ByteStr::from("IP4")));
        assert_eq!(f[2], (8, ByteStr::from("224.2.17.12/127")));
    }

    #[test]
    fn parses_integers() {
        assert_eq!(parse_u64_at("2890844526", 0).unwrap(), 2890844526);
        assert_eq!(parse_u16_at("49170", 4).unwrap(), 49170);
        assert_eq!(
            parse_u16_at("70000", 4).unwrap_err(),
            LineError::new(ParseErrorKind::OutOfRange, 4)
        );
        assert_eq!(
            parse_u64_at("12a", 2).unwrap_err(),
            LineError::new(ParseErrorKind::ExpectedDigit, 4)
        );
        assert_eq!(
            parse_u64_at("", 7).unwrap_err(),
            LineError::new(ParseErrorKind::ExpectedDigit, 7)
        );
        assert_eq!(
            parse_u64_at("99999999999999999999999", 0).unwrap_err(),
            LineError::new(ParseErrorKind::IntegerOverflow, 0)
        );
    }
}
