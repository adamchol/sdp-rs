//! Byte-exact round-trip tests over realistic session descriptions: for
//! every input, `parse(sdp).to_wire_bytes() == sdp` as long as nothing was
//! mutated.

use bytes::Bytes;
use sdp_rs::{
    AddrType, BandwidthType, CandidateKind, Direction, Encode, FingerprintAlg, MediaKind,
    ParseErrorKind, RtcpFbKind, RtcpFbParam, Session, Setup, TransportProto,
};

fn round_trip(raw: &'static [u8]) -> Session {
    let sdp = Session::parse(Bytes::from_static(raw)).expect("session must parse");
    let encoded = sdp.to_wire_bytes();
    assert_eq!(
        String::from_utf8_lossy(&encoded),
        String::from_utf8_lossy(raw),
        "round-trip must be byte-exact"
    );
    sdp
}

#[test]
fn rfc8866_example() {
    let raw: &[u8] = b"v=0\r\n\
o=jdoe 3724394400 3724394405 IN IP4 198.51.100.1\r\n\
s=Call to John Smith\r\n\
i=SDP Offer #1\r\n\
u=http://www.jdoe.example.com/home.html\r\n\
e=Jane Doe <jane@jdoe.example.com>\r\n\
p=+1 617 555-6011\r\n\
c=IN IP4 198.51.100.1\r\n\
t=0 0\r\n\
m=audio 49170 RTP/AVP 0\r\n\
m=audio 49180 RTP/AVP 0\r\n\
m=video 51372 RTP/AVP 99\r\n\
c=IN IP6 2001:db8::2\r\n\
a=rtpmap:99 h263-1998/90000\r\n";

    let sdp = round_trip(raw);
    assert_eq!(sdp.version(), 0);
    assert_eq!(sdp.origin().username, "jdoe");
    assert_eq!(sdp.origin().sess_version, 3724394405);
    assert_eq!(sdp.name(), "Call to John Smith");
    assert_eq!(sdp.info().unwrap(), "SDP Offer #1");
    assert_eq!(sdp.uri().unwrap(), "http://www.jdoe.example.com/home.html");
    assert_eq!(sdp.emails().count(), 1);
    assert_eq!(sdp.phones().next().unwrap(), "+1 617 555-6011");
    assert_eq!(sdp.media.len(), 3);
    let video = &sdp.media[2];
    assert_eq!(*video.kind(), MediaKind::Video);
    let c = video.connections().next().unwrap();
    assert_eq!(c.addr_type, AddrType::Ip6);
    assert_eq!(c.address, "2001:db8::2");
    assert_eq!(video.attributes().rtpmap(99).unwrap().encoding, "h263-1998");
    assert_eq!(sdp.invalid_lines().count(), 0);
}

#[test]
fn rfc4566_example_with_multicast_ttl() {
    let raw: &[u8] = b"v=0\r\n\
o=jdoe 2890844526 2890842807 IN IP4 10.47.16.5\r\n\
s=SDP Seminar\r\n\
i=A Seminar on the session description protocol\r\n\
u=http://www.example.com/seminars/sdp.pdf\r\n\
e=j.doe@example.com (Jane Doe)\r\n\
c=IN IP4 224.2.17.12/127\r\n\
t=2873397496 2873404696\r\n\
a=recvonly\r\n\
m=audio 49170 RTP/AVP 0\r\n\
m=video 51372 RTP/AVP 99\r\n\
a=rtpmap:99 h263-1998/90000\r\n";

    let sdp = round_trip(raw);
    let c = sdp.connection().unwrap();
    assert_eq!(c.address, "224.2.17.12");
    assert_eq!(c.ttl, Some(127));
    let t = &sdp.times()[0];
    assert_eq!((t.start, t.stop), (2873397496, 2873404696));
    assert_eq!(sdp.attributes().direction(), Some(Direction::RecvOnly));
    // effective direction falls back to session level
    assert_eq!(sdp.media_direction(0), Some(Direction::RecvOnly));
}

#[test]
fn webrtc_style_offer() {
    let raw: &[u8] = b"v=0\r\n\
o=- 4611731400430051336 2 IN IP4 127.0.0.1\r\n\
s=-\r\n\
t=0 0\r\n\
a=group:BUNDLE audio0\r\n\
a=msid-semantic: WMS stream\r\n\
m=audio 54400 UDP/TLS/RTP/SAVPF 111 0 8\r\n\
c=IN IP4 203.0.113.55\r\n\
a=rtcp:9 IN IP4 0.0.0.0\r\n\
a=candidate:2999745851 1 udp 2122260223 192.168.1.7 54400 typ host generation 0\r\n\
a=candidate:1038537191 1 udp 1677729535 203.0.113.55 54400 typ srflx raddr 192.168.1.7 rport 54400 generation 0\r\n\
a=ice-ufrag:4ZcD\r\n\
a=ice-pwd:2/1muCWoOi3uLifh0NuRHlB3\r\n\
a=ice-options:trickle\r\n\
a=fingerprint:sha-256 D2:FA:0E:C3:22:59:5E:14:95:69:92:3D:13:B4:84:24:2C:C2:A2:C0:3E:FD:34:8E:5E:EA:6F:AF:52:CE:E6:0F\r\n\
a=setup:actpass\r\n\
a=mid:audio0\r\n\
a=sendrecv\r\n\
a=rtpmap:111 opus/48000/2\r\n\
a=fmtp:111 minptime=10;useinbandfec=1\r\n\
a=rtpmap:0 PCMU/8000\r\n\
a=rtpmap:8 PCMA/8000\r\n\
a=ptime:20\r\n\
a=rtcp-mux\r\n\
a=rtcp-fb:111 nack pli\r\n\
a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level\r\n\
a=ssrc:3735928559 cname:jSbQMSDVRGiHXbhF\r\n\
a=ssrc:3735928559 msid:stream track\r\n";

    let sdp = round_trip(raw);
    let audio = &sdp.media[0];
    assert_eq!(*audio.proto(), TransportProto::UdpTlsRtpSavpf);
    let attrs = audio.attributes();
    let opus = attrs.rtpmap(111).unwrap();
    assert_eq!(
        (opus.encoding.as_str(), opus.clock_rate, opus.channels),
        ("opus", 48000, Some(2))
    );
    assert_eq!(
        attrs.fmtp(111).unwrap().params,
        "minptime=10;useinbandfec=1"
    );
    assert_eq!(attrs.mid(), Some("audio0"));
    assert_eq!(attrs.ptime(), Some(20));
    let candidates: Vec<_> = attrs.candidates().collect::<Result<_, _>>().unwrap();
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].kind, CandidateKind::Host);
    assert_eq!(candidates[0].extension("generation").unwrap(), "0");
    assert_eq!(candidates[1].kind, CandidateKind::Srflx);
    assert_eq!(candidates[1].raddr.as_deref(), Some("192.168.1.7"));
    assert_eq!(candidates[1].rport, Some(54400));
    let ssrcs: Vec<_> = attrs.ssrcs().collect::<Result<_, _>>().unwrap();
    assert_eq!(ssrcs.len(), 2);
    assert_eq!(ssrcs[0].id, 3735928559);
    assert_eq!(attrs.ice_ufrag(), Some("4ZcD"));
    assert_eq!(attrs.ice_pwd(), Some("2/1muCWoOi3uLifh0NuRHlB3"));
    let fp = attrs.fingerprint().unwrap();
    assert_eq!(fp.algorithm, FingerprintAlg::Sha256);
    assert_eq!(fp.bytes().unwrap().len(), 32);
    assert_eq!(attrs.setup().unwrap().unwrap(), Setup::Actpass);
    assert!(attrs.ice_options().unwrap().unwrap().has("trickle"));
    assert_eq!(attrs.rtcp().unwrap().unwrap().port, 9);
    assert!(attrs.rtcp_mux());
    assert!(!attrs.rtcp_mux_only());
    let fbs: Vec<_> = attrs.rtcp_fb(111).collect();
    assert_eq!(fbs.len(), 1);
    assert_eq!(fbs[0].kind, RtcpFbKind::Nack);
    assert_eq!(fbs[0].param, Some(RtcpFbParam::Pli));
    assert!(attrs.rtcp_fb(0).next().is_none());
    let extmap = attrs.extmaps().next().unwrap().unwrap();
    assert_eq!(extmap.id, 1);
    assert_eq!(extmap.uri, "urn:ietf:params:rtp-hdrext:ssrc-audio-level");
    let bundle = sdp.attributes().bundle().unwrap();
    assert!(bundle.contains_mid("audio0"));
}

#[test]
fn unknown_and_damaged_lines_survive() {
    let raw: &[u8] = b"v=0\r\n\
o=alice 1 1 IN IP4 198.51.100.1\r\n\
s=torture\r\n\
x=unknown line type\r\n\
b=CT\r\n\
c=IN IP4 198.51.100.1\r\n\
t=0 0\r\n\
this line has no type at all\r\n\
m=audio 49170 RTP/AVP 0 96\r\n\
b=not-a-bandwidth\r\n\
a=rtpmap:96 broken-no-clock\r\n\
a=rtpmap:0 PCMU/8000\r\n";

    let sdp = round_trip(raw);
    // damaged b= lines degrade but stay: one at session level, one in media
    let session_invalid: Vec<_> = sdp.invalid_lines().collect();
    assert_eq!(session_invalid.len(), 1);
    assert_eq!(session_invalid[0].0, 'b');
    assert_eq!(session_invalid[0].1, "CT");
    assert!(session_invalid[0].2.kind == ParseErrorKind::ExpectedChar(':'));
    assert_eq!(sdp.media[0].invalid_lines().count(), 1);
    // the damaged rtpmap parses lazily: it surfaces as Err on access only
    let attrs = sdp.media[0].attributes();
    assert_eq!(attrs.rtpmaps().filter(Result::is_err).count(), 1);
    assert_eq!(attrs.rtpmap(96), None);
    assert_eq!(attrs.rtpmap(0).unwrap().encoding, "PCMU");
    // valid b= elsewhere still parses
    assert_eq!(sdp.bandwidths().count(), 0);
}

#[test]
fn bare_lf_and_mixed_terminators() {
    let raw: &[u8] = b"v=0\n\
o=alice 1 1 IN IP4 198.51.100.1\n\
s=-\r\n\
t=0 0\n\
m=audio 49170 RTP/AVP 0\n\
a=rtpmap:0 PCMU/8000\n";

    let sdp = round_trip(raw);
    assert_eq!(sdp.media[0].port(), 49170);
}

#[test]
fn missing_final_terminator() {
    let raw: &[u8] = b"v=0\r\no=a 1 1 IN IP4 h\r\ns=-\r\nt=0 0\r\na=sendonly";
    let sdp = round_trip(raw);
    assert_eq!(sdp.attributes().direction(), Some(Direction::SendOnly));
}

#[test]
fn rejected_media_and_port_zero() {
    let raw: &[u8] = b"v=0\r\n\
o=bob 2890844730 2890844730 IN IP4 host.biloxi.example.com\r\n\
s=\r\n\
c=IN IP4 host.biloxi.example.com\r\n\
t=0 0\r\n\
m=audio 20000 RTP/AVP 0\r\n\
a=rtpmap:0 PCMU/8000\r\n\
m=video 0 RTP/AVP 31\r\n";

    let sdp = round_trip(raw);
    assert!(!sdp.media[0].is_rejected());
    assert!(sdp.media[1].is_rejected());
    assert_eq!(sdp.name(), "");
}

#[test]
fn reordered_session_lines_round_trip() {
    // wildly out of canonical order, but the skeleton is present
    let raw: &[u8] = b"v=0\r\n\
t=0 0\r\n\
c=IN IP4 198.51.100.1\r\n\
o=alice 1 1 IN IP4 198.51.100.1\r\n\
a=recvonly\r\n\
b=AS:64\r\n\
s=scrambled\r\n";

    let sdp = round_trip(raw);
    assert_eq!(sdp.name(), "scrambled");
    assert_eq!(sdp.connection().unwrap().address, "198.51.100.1");
    let b = sdp.bandwidths().next().unwrap();
    assert_eq!((b.btype.clone(), b.value), (BandwidthType::As, 64));
}

#[test]
fn multiple_media_sections_with_session_fallbacks() {
    let raw: &[u8] = b"v=0\r\n\
o=carol 28908764872 28908764872 IN IP4 100.3.6.6\r\n\
s=-\r\n\
c=IN IP4 100.3.6.6\r\n\
b=CT:1000\r\n\
t=0 0\r\n\
k=prompt\r\n\
z=2882844526 -1h 2898848070 0\r\n\
m=audio 49172 RTP/AVP 0\r\n\
i=audio section\r\n\
a=rtpmap:0 PCMU/8000\r\n\
m=video 49174 RTP/AVP 31\r\n\
b=TIAS:256000\r\n\
a=rtpmap:31 H261/90000\r\n\
m=application 32416 udp wb\r\n\
a=orient:portrait\r\n";

    let sdp = round_trip(raw);
    assert_eq!(sdp.media.len(), 3);
    assert_eq!(sdp.key().unwrap(), "prompt");
    assert_eq!(sdp.zone().unwrap(), "2882844526 -1h 2898848070 0");
    assert_eq!(sdp.media[0].info().unwrap(), "audio section");
    let b = sdp.media[1].bandwidths().next().unwrap();
    assert_eq!((b.btype.clone(), b.value), (BandwidthType::Tias, 256000));
    assert_eq!(*sdp.media[2].proto(), TransportProto::Udp);
    assert_eq!(sdp.media[2].formats(), &[sdp_rs::ByteStr::from("wb")]);
    assert_eq!(
        sdp.media[2].attributes().value_of("orient"),
        Some("portrait")
    );
}

#[test]
fn mutation_only_touches_its_own_line() {
    let raw: &[u8] = b"v=0\n\
o=alice   1   1 IN IP4 198.51.100.1\n\
s=weird   spacing kept\n\
t=0 0\n\
m=audio 49170 RTP/AVP 0\n\
a=rtpmap:0  PCMU/8000\n";

    let mut sdp = Session::parse(Bytes::from_static(raw)).unwrap();
    sdp.origin_mut().sess_version = 2;
    let encoded = sdp.to_wire_bytes();
    let text = String::from_utf8_lossy(&encoded);
    // touched o= line: canonical spacing + CRLF
    assert!(text.contains("o=alice 1 2 IN IP4 198.51.100.1\r\n"));
    // untouched lines: original bytes, original terminators
    assert!(text.contains("s=weird   spacing kept\n"));
    assert!(text.contains("a=rtpmap:0  PCMU/8000\n"));
}
