//! [`ByteStr`]: a UTF-8-validated, cheaply-cloneable string slice backed by [`Bytes`].

use bytes::Bytes;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::ops::{Deref, Range};

/// An immutable UTF-8 string backed by [`Bytes`].
///
/// Values produced by the parser are zero-copy slices of the original input
/// buffer, so cloning a `ByteStr` (or any type containing one) is a reference
/// count bump, never a copy. `ByteStr` dereferences to [`str`], so the whole
/// `str` API is available on it.
///
/// ```
/// use sdp_rs::ByteStr;
///
/// let s = ByteStr::from("opus");
/// assert_eq!(s, "opus");
/// assert!(s.starts_with('o'));
/// ```
#[derive(Clone, Default)]
pub struct ByteStr(Bytes);

impl ByteStr {
    /// Creates an empty `ByteStr`.
    pub const fn new() -> Self {
        ByteStr(Bytes::new())
    }

    /// Creates a `ByteStr` from a static string without copying.
    pub const fn from_static(s: &'static str) -> Self {
        ByteStr(Bytes::from_static(s.as_bytes()))
    }

    /// Returns the string slice view.
    pub fn as_str(&self) -> &str {
        // SAFETY: the UTF-8 invariant is enforced by every constructor.
        unsafe { core::str::from_utf8_unchecked(&self.0) }
    }

    /// Returns the underlying bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Creates a zero-copy `ByteStr` from a sub-range of `buf`,
    /// validating that the range is UTF-8.
    pub(crate) fn slice_of(buf: &Bytes, range: Range<usize>) -> Result<Self, core::str::Utf8Error> {
        core::str::from_utf8(&buf[range.clone()])?;
        Ok(ByteStr(buf.slice(range)))
    }

    /// Zero-copy sub-slice. `range` must lie on char boundaries.
    pub(crate) fn subslice(&self, range: Range<usize>) -> Self {
        debug_assert!(
            self.as_str().is_char_boundary(range.start)
                && self.as_str().is_char_boundary(range.end)
        );
        ByteStr(self.0.slice(range))
    }
}

impl Deref for ByteStr {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for ByteStr {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<&str> for ByteStr {
    fn from(s: &str) -> Self {
        ByteStr(Bytes::copy_from_slice(s.as_bytes()))
    }
}

impl From<String> for ByteStr {
    fn from(s: String) -> Self {
        ByteStr(Bytes::from(s.into_bytes()))
    }
}

impl From<ByteStr> for Bytes {
    fn from(s: ByteStr) -> Bytes {
        s.0
    }
}

impl PartialEq for ByteStr {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for ByteStr {}

impl PartialEq<str> for ByteStr {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for ByteStr {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<ByteStr> for str {
    fn eq(&self, other: &ByteStr) -> bool {
        self == other.as_str()
    }
}

impl PartialEq<ByteStr> for &str {
    fn eq(&self, other: &ByteStr) -> bool {
        *self == other.as_str()
    }
}

impl Hash for ByteStr {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_str().hash(state)
    }
}

impl PartialOrd for ByteStr {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ByteStr {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl fmt::Display for ByteStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for ByteStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_copy_slice() {
        let buf = Bytes::from_static(b"m=audio 49170 RTP/AVP 0");
        let s = ByteStr::slice_of(&buf, 2..7).unwrap();
        assert_eq!(s, "audio");
        // zero-copy: same allocation
        assert_eq!(s.as_bytes().as_ptr(), buf[2..].as_ptr());
    }

    #[test]
    fn rejects_invalid_utf8() {
        let buf = Bytes::from_static(&[0x66, 0xff, 0x67]);
        assert!(ByteStr::slice_of(&buf, 0..3).is_err());
    }

    #[test]
    fn str_api_via_deref() {
        let s = ByteStr::from("PCMU");
        assert_eq!(s.to_ascii_lowercase(), "pcmu");
        assert_eq!(s.len(), 4);
    }
}
