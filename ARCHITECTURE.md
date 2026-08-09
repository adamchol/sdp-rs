# sdp-rs Architecture

`sdp-rs` is a strongly-typed, tolerant, byte-exact library for SDP (Session
Description Protocol, RFC 8866) session descriptions: parsing, serialization,
typed access to every field and attribute the library knows, and — in a
separate module — the mechanical offer/answer negotiation of RFC 3264. It is
the negotiation-layer member of a VoIP stack whose other members are `sip-rs`
(signalling messages) and `rtp-rs` (the media plane). The three share one
design language on purpose.

This document explains the design and the reasoning behind every significant
decision, grounded in the code.

The guiding goal, stated in the crate docs, is that a user should never have to
open the RFC to know what string to put in an SDP field. The types *are* the
documentation: if a value has a fixed vocabulary, it is an enum; if it has
structure, it is a struct with named fields. That goal, plus three cross-cutting
invariants — zero-copy, tolerance, and byte-exact round-tripping — accounts for
almost every choice in the library.

---

## 1. Scope

The library owns the SDP *message layer*: turning bytes into typed session
descriptions and back, and the RFC 3264 offer/answer *mechanics*. It explicitly
does not own the protocol machinery those descriptions configure — no
transports, no RTP, no ICE agent, no DTLS handshake, no codec policy. Those
consume the types this library produces; they live in higher layers
(`larynx-media`, `larynx`).

Within SDP itself, coverage is deliberately uneven and the unevenness is
principled: line types and attributes that a VoIP/WebRTC endpoint actually acts
on are fully typed; line types that are obsolete or that carry
free-form/arithmetic content (`r=` repeat times, `z=` time zones, the obsolete
`k=` key) are preserved as raw bytes rather than modeled, because typing them
would add surface without adding safety. This is documented at the point of
each decision in `line.rs`.

---

## 2. The three invariants

Everything below serves one of three properties.

### 2.1 Zero-copy

A `Session` parses from `bytes::Bytes`, and every string-shaped field is a
`ByteStr` — a UTF-8-validated newtype over `Bytes`. Parsed values are refcounted
slices of the original input buffer, never copies. Cloning a `Session` (or any
field) is a refcount bump. Because `ByteStr` owns its data via the refcount
rather than borrowing it, the stored types have *no lifetimes* — a parsed
`Session` moves freely across tasks and into collections without lifetime
plumbing. This is the same decision `sip-rs` makes, with the same type; `rtp-rs`
uses raw `Bytes` because its payloads are binary, but SDP is text, so the
UTF-8-guaranteeing newtype is the right tool.

`ByteStr` dereferences to `str`, so the entire `str` API is available on it for
free; it validates UTF-8 once at construction and then uses an unchecked
conversion internally, so the guarantee is upheld without repeated validation.
Equality and hashing are by string content, and it implements `PartialEq<str>`
and friends so comparisons against string literals read naturally.

### 2.2 Tolerance

One damaged or unknown line must never fail a whole session description. This is
the robustness principle applied throughout, and it is realized at several
levels:

- **Unknown line types** (`x=…`) are kept verbatim.
- **Known line types whose value fails its grammar** degrade to an
  invalid-but-preserved representation that holds the raw value *and* the typed
  parse error, and still round-trips. They surface through
  `Session::invalid_lines()` for a caller that wants to know.
- **A broken `m=` line** degrades that one media section (`MediaDesc::is_invalid`)
  rather than the whole session.
- **Attribute values are parsed on access, not on parse.** A malformed
  `a=rtpmap:` does not affect parsing the session at all — it surfaces as an
  `Err` from the typed accessor (`Attributes::rtpmaps()`) only when a caller
  actually asks for that attribute. This is the single most consequential
  tolerance decision (§5).

Only a broken *skeleton* is fatal: a missing or invalid `v=`, `o=`, or `s=`
line. Those three define the session's identity and version; a description
without them isn't a description. Everything else is recoverable.

### 2.3 Byte-exact round-tripping

A `Session` that is parsed and then re-serialized without modification produces
the *exact same bytes* — same line ordering, same spacing, same terminators
(including bare-LF or mixed CRLF/LF), down to a missing final terminator. This
is essential for a protocol where descriptions are carried inside signed or
hashed contexts, and where a proxy or B2BUA may need to forward a description it
doesn't fully understand without perturbing it.

The mechanism is the library's central data-structure decision, described next.

---

## 3. The ordered line list — the central design decision

A `Session` is backed by `lines: Vec<LineEntry>`, an ordered list of every
parsed line in received order. This directly mirrors `sip-rs`'s header list,
and it is what makes all three invariants co-exist.

Each `LineEntry` holds **both** representations of a line: the exact raw bytes
(including the line terminator) *and* the typed `Line` value. The `Line` enum
has a typed variant per SDP line type — `Version(u64)`, `Origin(Origin)`,
`Name(ByteStr)`, `Connection(Connection)`, `Bandwidth(Bandwidth)`,
`Time { start, stop }`, `Attribute(Attribute)`, and so on — plus three
degradation variants:

- `Other { kind, value }` for an unknown line letter,
- `Invalid { kind, value, error }` for a known letter whose value failed its
  grammar (carrying the `LineError` so the failure is inspectable), and
- `Junk` for a line with no `type=` prefix or non-UTF-8 content.

Serialization is then trivial and exact: **an untouched entry re-encodes from
its stored raw bytes; a touched or freshly-built entry encodes canonically**
(with CRLF). The typed accessors on `Session` and `MediaDesc` are *views* into
this list. A getter reads the typed side; a setter replaces the `Line` value and
**drops the raw bytes** for that one entry, which flips it to canonical
encoding. So mutating one attribute re-encodes exactly that line and leaves
every other line byte-identical — the round-trip test `mutation_only_touches_its_own_line`
asserts precisely this.

`m=` is the one line type *not* in the `Line` enum, because it does not carry a
value like the others — it *starts a media section*. It lives on `MediaDesc`
instead (§6), which keeps its own raw-bytes-vs-typed split (`m_raw`, dropped by
an internal `touch_m()` on any setter) so the same round-trip discipline
applies to media descriptions.

This one structure is why the library can be simultaneously strongly typed
(the `Line`/attribute types), tolerant (the degradation variants and
parse-on-access), and byte-exact (raw bytes retained until touched). A design
that parsed into a plain struct of typed fields would have to choose at most two
of those three.

---

## 4. Encoding

Serialization goes through the `Encode` trait — `encode(&self, &mut BytesMut)`
plus a provided `to_wire_bytes()` — identical in shape to the sibling crates.
Because SDP is UTF-8 text, an `impl_display_via_encode!` macro derives `Display`
(and thus `ToString`) from `Encode` for the public value types, so every typed
value both serializes to wire bytes and prints as a string with no extra code.
`Session` itself implements `Encode` and `FromStr`, so the top-level API is
`Session::parse(bytes)` / `session.to_wire_bytes()` and the string equivalents.

A small `put_u64` helper writes integers without allocation, shared across the
value encoders.

---

## 5. Attributes — the parse-on-access model

Attributes (`a=` lines) are where SDP's real complexity lives, and they get the
most deliberate design.

The raw attribute is `Attribute { name, value: Option<ByteStr> }` — a flag
(`a=sendrecv`, no value) or a name:value pair (`a=rtpmap:0 PCMU/8000`). These
are stored raw in the line list. On top of them sit two view types:

- `Attributes<'a>` — a `Copy` read-only view over a session's or media
  section's attribute lines.
- `AttributesMut<'a>` — a mutable view.

The critical decision: **typed attribute values are parsed lazily, on access.**
`Attributes::rtpmaps()` returns an iterator of `Result<Rtpmap, LineError>`,
parsing each `a=rtpmap:` line only when iterated. A damaged rtpmap yields an
`Err` from that iterator; it never affected the session parse. This is exactly
`sip-rs`'s approach to typed header parameters, and it is what lets the session
parse be tolerant while the accessors stay strongly typed. It also means a
caller pays the parsing cost only for the attributes it reads.

The read-side API layers general lookup (`get`, `all`, `value_of`, `has_flag`,
`contains`) under typed accessors. Name lookup is case-insensitive throughout,
for robustness against non-canonical senders.

The mutable API is small and precise: `push` (append, allows duplicates —
necessary because SRTP offers legitimately carry several `a=crypto:` lines),
`set` (replace the first same-named attribute in place, else insert), `set_flag`
(idempotent), and `remove_all`. Insertion routes through the line list's
ordering logic so an added attribute lands after `c=`/`b=` and after existing
attributes, preserving the canonical line order SDP expects.

### 5.1 The typed attribute vocabulary

Each typed attribute follows an identical, repeated pattern (which is why
adding a new one is mechanical and low-risk):

- a struct with public fields and/or an enum with an `Other(ByteStr)` escape
  variant,
- a `new(...)` constructor plus `with_*` chainable setters,
- an `into_attribute()` that converts the typed value into a raw `Attribute`
  for building,
- a crate-private `parse(&ByteStr) -> Result<Self, LineError>` using a shared
  field-scanner and byte-offset-carrying errors,
- an `Encode` impl and a `FromStr`,
- registration in `impl_display_via_encode!`, and an accessor on `Attributes`.

The typed set spans four families:

- **Media/codec:** `Rtpmap` (payload↔encoding/clock/channels), `Fmtp`
  (format parameters), `Direction` (sendrecv/sendonly/recvonly/inactive, with a
  full algebra — `reversed`, `intersect`, `from_flags` — because RFC 3264
  answer generation needs it), `Ssrc`, `ptime`/`maxptime`, `mid`.
- **ICE:** `Candidate` (with `CandidateKind` host/srflx/prflx/relay,
  `CandidateTransport`, related address/port, extension pairs), `IceOptions`,
  and `ice-ufrag`/`ice-pwd` as plain string accessors.
- **DTLS:** `Fingerprint` (with `FingerprintAlg` including a hex-decoding
  `bytes()` helper) and `Setup` (active/passive/actpass/holdconn, with an
  `answered()` role helper).
- **Grouping and RTCP:** `Group`/`GroupSemantics` (BUNDLE, LS, FID, …) with a
  `contains_mid` helper and a `bundle()` shortcut; `Rtcp`/`RtcpAddr` (RFC 3605);
  `rtcp-mux`/`rtcp-mux-only` as boolean flags; `RtcpFb` (feedback, with typed
  kind and parameter enums including RFC 5104's `ccm` messages); `Extmap`
  (RFC 8285, reusing the `Direction` enum for its direction qualifier).

Every enum in that list is `#[non_exhaustive]` with an `Other(ByteStr)` variant
that preserves an unrecognized token verbatim and re-encodes it unchanged.
Classification is case-insensitive (matching the crate's tolerance stance) but
canonical spelling is emitted on encode. This is the "never open the RFC"
promise made concrete: a caller writes `CandidateKind::Host`, not the string
`"host"`, and an unknown future candidate type still survives a round-trip.

### 5.2 `a=crypto` and the internal base64

`a=crypto` (RFC 4568, SDES key exchange for SRTP) is the one typed attribute
that needs to decode binary key material out of text. `Crypto` holds the tag,
`CryptoSuite`, a list of `KeyInfo` key parameters, and opaque session
parameters. `KeyInfo` models the `method:material[|lifetime][|MKI:length]`
grammar and offers `inline()` (build from raw key+salt bytes) and
`decode_inline(key_len, salt_len)` (split the base64 material back into key and
salt).

Rather than take a base64 dependency, the crate carries a ~60-line internal,
`pub(crate)` base64 module (standard alphabet, `=` padding, accepts unpadded
input, rejects invalid characters). This keeps the two-dependency posture
(`bytes` + `memchr`) intact — the same instinct that keeps `sip-rs` and `rtp-rs`
dependency-light. The MKI value is capped at `u64` with an overflow error rather
than modeling arbitrary-precision integers.

---

## 6. The session and media models

`Session` exposes accessors for every skeleton line — `version`, `origin`
(and `origin_mut`), `name`, `info`, `uri`, emails, phones, `connection`,
bandwidths, times, zone, key — plus `attributes()`/`attributes_mut()` and the
public `media: Vec<MediaDesc>` field. Builders (`Session::new`,
`with_connection`, `with_attribute`, `with_media`, and the setters) make
constructing an offer from scratch straightforward, since — as noted below — the
`negotiate` module has no offer builder.

`MediaDesc` models an `m=` section: `MediaKind` (audio/video/text/application/
message/`Other`), port and optional port-count, `TransportProto` (RTP/AVP,
RTP/SAVP, UDP/TLS/RTP/SAVPF, …, with `is_rtp()` and an `Other` escape), the
format list, media-level connections and bandwidths, and its own attribute
view. It has the `is_rejected`/`reject` pair (port 0 is how SDP rejects a media
stream in an answer), `is_invalid`/`invalid_error` for a section whose `m=` line
failed, and `direction`/`set_direction`.

One accessor is worth calling out: `Session::media_direction(idx)` implements
the RFC rule that a media section's direction falls back to the *session-level*
direction when the section has none. This session-to-media inheritance is the
only such fallback helper the crate provides — notably, the analogous `c=`
connection fallback (media-level overrides session-level) is **not** wrapped in
a helper; callers combine `media.connections().next().or_else(|| session.connection())`
themselves. That asymmetry is deliberate: direction fallback is needed by the
negotiation logic inside the crate, connection fallback is only needed by
consumers, so only the former earned a method.

---

## 7. Errors

The error model is the stack's standard: a struct carrying a kind and a byte
offset, `Display` and `std::error::Error` by hand, no `thiserror`.

There are two error types, reflecting the two-tier tolerance model:

- `ParseError { kind, offset }` — a session-level failure, with the offset into
  the whole buffer. Its `ParseErrorKind` is `#[non_exhaustive]` and partitioned
  into *fatal* kinds (`MissingVersion`, `UnsupportedVersion`, `MissingOrigin`,
  `InvalidOrigin`, `MissingName` — the broken-skeleton set) and *recoverable*
  kinds (`ExpectedToken`, `ExpectedDigit`, `IntegerOverflow`, `OutOfRange`,
  `ExpectedChar(char)`, `MissingElement(&'static str)`, `TrailingCharacters`),
  with an `is_fatal()` predicate. That partition is exactly the mechanism by
  which the parser decides whether to reject the session or downgrade a line.
- `LineError { kind, offset }` — the error stored on an invalid-but-preserved
  line and returned from parse-on-access, with the offset *relative to the line
  value* (after the `x=` prefix). It converts into a `ParseError` via `From`,
  so a `FromStr` on a typed value produces a whole-input error.

Offsets carrying through both types is what lets the property tests assert not
just *that* a malformed input failed but *where*, and it gives callers precise
diagnostics.

---

## 8. The `negotiate` module — RFC 3264 mechanics

Offer/answer is a `pub mod negotiate`, kept in this crate rather than pushed up
to the signalling layer, because it is pure SDP-domain computation with no SIP
and no I/O — exactly the kind of thing that belongs with the types it operates
on, and it makes the crate useful standalone.

Its core is `answer(offer, &Capabilities, &AnswerAddr) -> Result<Session, NegotiateError>`,
which implements the mechanical rules and *only* the mechanical rules:

- Per offered media section, it intersects the offered formats against the
  caller's `Capabilities` (matching on encoding name, clock rate, and channel
  count, with the RFC 3551 static-payload-type table as a fallback when the
  offer carries no `a=rtpmap:`), keeping the offerer's format order and payload
  numbers.
- It reverses and intersects direction (`offered.reversed().intersect(caps.direction)`),
  writing the result only when it differs from the default `sendrecv`.
- It rejects a section (port 0) when there is no matching capability, the offer
  rejected it, or the format intersection is empty.
- It echoes `a=mid` and `a=fmtp` appropriately and echoes the offered transport
  proto verbatim.

Supporting pieces: `Capabilities`/`MediaCaps`/`PayloadSpec` describe what the
answerer supports; `AnswerAddr` supplies the answer's origin/connection
identity; `hold`/`unhold` rewrite directions on an existing description;
`reoffer_base` clones a prior local description with a bumped `sess-version` for
a re-offer; `is_new_offer` compares origins to detect a genuinely new offer.

What `answer` deliberately does **not** do is as important as what it does. It
does not choose codecs (that policy is the caller's — it only intersects). It
does not emit `rtcp-mux`, `a=rtcp`, `ptime`, or `a=crypto`; it does not handle
telephone-event specially (DTMF is just another payload spec); it never emits a
media-level `c=`. Those are all things a media engine must *add on top of* the
mechanical answer, and the division is deliberate: `negotiate` does the parts
that are the same for everyone (the RFC 3264 algorithm), and leaves the
policy-and-adornment to the layer that has the codec registry and the SRTP keys.
There is also, by design, no offer *builder* here — building an offer is
constructing a `Session` with the value types, which the caller does directly.

`NegotiateError` is its own small enum, because a negotiation failure
(`InvalidOfferMedia`) is a different category from a parse failure.

---

## 9. Testing strategy

Testing follows the stack convention and leans hard on the round-trip and
tolerance invariants:

- **Inline unit tests** in each module verify local parsing/encoding and the
  attribute grammars, including the RFC example strings for the newer attributes
  (candidate, fingerprint, group, rtcp-fb, extmap, crypto) and their `Other`
  and malformed-input behavior.
- **`tests/roundtrip.rs`** asserts byte-exact `parse(raw).to_wire_bytes() == raw`
  over realistic descriptions — the RFC 8866 and RFC 4566 examples, a
  WebRTC-style offer exercising the whole ICE/DTLS/RTCP/crypto attribute set,
  and adversarial cases: unknown and damaged lines surviving, bare-LF and mixed
  terminators, a missing final terminator, rejected/port-0 media, reordered
  session lines, multiple media sections with session-level fallbacks, and the
  mutation-locality property.
- **`tests/negotiate.rs`** covers the RFC 3264 rules: the RFC's own example
  answer, static-payload matching without rtpmap, intersection preserving offer
  order, channel-count matching, fmtp echo/override, the direction-reversal
  matrix, session-level direction fallback, media rejection, mid echo,
  hold/unhold transitions, and sess-version bumping.
- **`tests/prop.rs`** uses proptest to generate structured sessions and assert
  they round-trip through encode→parse, that negotiation never panics, that the
  parser never panics on mutated input, and that parsed mutations still
  round-trip. The newer typed attributes add per-type encode→parse identity
  properties.

The two properties every crate in the stack shares — `parse(encode(x)) == x`
and panic-freedom on arbitrary input — are here enforced by proptest over
generated session structures, so the guarantees hold against inputs no
hand-written case would produce.

---

## 10. Dependencies, build, consistency

Runtime dependencies are `bytes` and `memchr` (the latter for fast delimiter
scanning); dev dependency `proptest`. Edition 2024. `#![warn(missing_docs)]`
and `#![warn(missing_debug_implementations)]` are on. The crate carries its own
`flake.nix` pinning the same nixpkgs commit as the rest of the stack, with the
`tests/` directory included in the build fileset so the check phase runs the
integration suites.

The name `sdp-rs` collides with an existing community crate and is provisional;
that is a packaging detail, not an architectural one.

The single sentence that captures the design: **sdp-rs keeps every parsed line
in an ordered list holding both its raw bytes and its typed value, and layers
strongly-typed, lazily-parsed accessors over that list.** From that one
structure flow the three invariants — zero-copy because the typed values slice
the raw bytes, tolerance because unknown and damaged lines keep their raw form
and typed parsing is deferred to access, and byte-exact round-tripping because
untouched lines re-emit their raw bytes and only a mutated line re-encodes.
The RFC 3264 mechanics sit beside the types as pure computation, doing the
universal part of negotiation and leaving policy to the layer above.
