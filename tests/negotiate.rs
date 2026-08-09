//! RFC 3264 offer/answer tests: the §10 example flows, format
//! intersection, the direction reversal matrix, hold/unhold, rejection, and
//! session version handling.

use sdp_rs::negotiate::{
    AnswerAddr, Capabilities, MediaCaps, PayloadSpec, answer, hold, is_new_offer, reoffer_base,
    unhold,
};
use sdp_rs::{ByteStr, Direction, MediaKind, Session, TransportProto};

/// The offer from RFC 3264 §10.1 (audio + video, static payload types).
fn rfc3264_offer() -> Session {
    "v=0\r\n\
     o=alice 2890844526 2890844526 IN IP4 host.atlanta.example.com\r\n\
     s=\r\n\
     c=IN IP4 host.atlanta.example.com\r\n\
     t=0 0\r\n\
     m=audio 49170 RTP/AVP 0 8 97\r\n\
     a=rtpmap:0 PCMU/8000\r\n\
     a=rtpmap:8 PCMA/8000\r\n\
     a=rtpmap:97 iLBC/8000\r\n\
     m=video 51372 RTP/AVP 31 32\r\n\
     a=rtpmap:31 H261/90000\r\n\
     a=rtpmap:32 MPV/90000\r\n"
        .parse()
        .unwrap()
}

fn bob_caps() -> Capabilities {
    Capabilities::new()
        .with_media(
            MediaCaps::new(MediaKind::Audio, 49174).with_payload(PayloadSpec::new(0, "PCMU", 8000)),
        )
        .with_media(
            MediaCaps::new(MediaKind::Video, 49170)
                .with_payload(PayloadSpec::new(32, "MPV", 90000)),
        )
}

fn bob_addr() -> AnswerAddr {
    AnswerAddr::new("host.biloxi.example.com", 2890844730)
}

fn fmts(strs: &[&str]) -> Vec<ByteStr> {
    strs.iter().map(|s| ByteStr::from(*s)).collect()
}

#[test]
fn rfc3264_example_answer() {
    let offer = rfc3264_offer();
    let ans = answer(&offer, &bob_caps(), &bob_addr()).unwrap();

    // one m= line per offered m= line, same order, same proto (§6)
    assert_eq!(ans.media.len(), 2);
    assert_eq!(*ans.media[0].kind(), MediaKind::Audio);
    assert_eq!(*ans.media[1].kind(), MediaKind::Video);
    assert_eq!(*ans.media[0].proto(), TransportProto::RtpAvp);

    // formats intersected, offerer's payload numbers echoed
    assert_eq!(ans.media[0].formats(), fmts(&["0"]).as_slice());
    assert_eq!(ans.media[1].formats(), fmts(&["32"]).as_slice());
    assert_eq!(ans.media[0].port(), 49174);
    assert_eq!(ans.media[1].port(), 49170);

    // rtpmaps echoed for accepted formats
    assert_eq!(
        ans.media[0].attributes().rtpmap(0).unwrap().encoding,
        "PCMU"
    );
    assert_eq!(
        ans.media[1].attributes().rtpmap(32).unwrap().encoding,
        "MPV"
    );

    // fresh origin and c= from the answerer
    assert_eq!(ans.origin().username, "-");
    assert_eq!(ans.origin().sess_id, 2890844730);
    assert_eq!(ans.connection().unwrap().address, "host.biloxi.example.com");
    // sendrecv stays implicit
    assert_eq!(ans.media[0].direction(), None);
    assert_eq!(ans.media_direction(0), Some(Direction::SendRecv));
}

#[test]
fn static_payload_types_match_without_rtpmap() {
    // offer lists bare static PTs, no a=rtpmap
    let offer: Session = "v=0\r\no=a 1 1 IN IP4 h\r\ns=-\r\nt=0 0\r\n\
        m=audio 3456 RTP/AVP 0 8 18\r\n"
        .parse()
        .unwrap();
    // capability declares PCMA under a different local PT number: still
    // matches offered PT 8 through the RFC 3551 static table
    let caps = Capabilities::new().with_media(
        MediaCaps::new(MediaKind::Audio, 20000).with_payload(PayloadSpec::new(96, "PCMA", 8000)),
    );
    let ans = answer(&offer, &caps, &bob_addr()).unwrap();
    assert_eq!(ans.media[0].formats(), fmts(&["8"]).as_slice());
    // rtpmap is emitted from the capability since the offer had none
    assert_eq!(
        ans.media[0].attributes().rtpmap(8).unwrap().encoding,
        "PCMA"
    );
}

#[test]
fn intersection_keeps_offer_preference_order() {
    let offer: Session = "v=0\r\no=a 1 1 IN IP4 h\r\ns=-\r\nt=0 0\r\n\
        m=audio 3456 RTP/AVP 97 8 0\r\n\
        a=rtpmap:97 iLBC/8000\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:0 PCMU/8000\r\n"
        .parse()
        .unwrap();
    // caps prefer PCMU first, but the offerer's order must win
    let caps = Capabilities::new().with_media(
        MediaCaps::new(MediaKind::Audio, 20000)
            .with_payload(PayloadSpec::new(0, "PCMU", 8000))
            .with_payload(PayloadSpec::new(8, "PCMA", 8000)),
    );
    let ans = answer(&offer, &caps, &bob_addr()).unwrap();
    assert_eq!(ans.media[0].formats(), fmts(&["8", "0"]).as_slice());
}

#[test]
fn channels_must_match() {
    let offer: Session = "v=0\r\no=a 1 1 IN IP4 h\r\ns=-\r\nt=0 0\r\n\
        m=audio 3456 RTP/AVP 111\r\na=rtpmap:111 opus/48000/2\r\n"
        .parse()
        .unwrap();
    let mono = Capabilities::new().with_media(
        MediaCaps::new(MediaKind::Audio, 20000).with_payload(PayloadSpec::new(96, "opus", 48000)),
    );
    let ans = answer(&offer, &mono, &bob_addr()).unwrap();
    assert!(
        ans.media[0].is_rejected(),
        "opus/48000 (mono) must not match opus/48000/2"
    );

    let stereo = Capabilities::new().with_media(
        MediaCaps::new(MediaKind::Audio, 20000)
            .with_payload(PayloadSpec::new(96, "opus", 48000).with_channels(2)),
    );
    let ans = answer(&offer, &stereo, &bob_addr()).unwrap();
    assert_eq!(ans.media[0].formats(), fmts(&["111"]).as_slice());
}

#[test]
fn fmtp_from_caps_or_echoed() {
    let offer: Session = "v=0\r\no=a 1 1 IN IP4 h\r\ns=-\r\nt=0 0\r\n\
        m=audio 3456 RTP/AVP 111 97\r\n\
        a=rtpmap:111 opus/48000/2\r\na=fmtp:111 minptime=10;useinbandfec=1\r\n\
        a=rtpmap:97 iLBC/8000\r\na=fmtp:97 mode=30\r\n"
        .parse()
        .unwrap();
    let caps = Capabilities::new().with_media(
        MediaCaps::new(MediaKind::Audio, 20000)
            .with_payload(
                PayloadSpec::new(96, "opus", 48000)
                    .with_channels(2)
                    .with_fmtp("maxaveragebitrate=24000"),
            )
            .with_payload(PayloadSpec::new(97, "iLBC", 8000)),
    );
    let ans = answer(&offer, &caps, &bob_addr()).unwrap();
    let attrs = ans.media[0].attributes();
    // capability fmtp wins for opus…
    assert_eq!(attrs.fmtp(111).unwrap().params, "maxaveragebitrate=24000");
    // …and the offer's fmtp is echoed for iLBC
    assert_eq!(attrs.fmtp(97).unwrap().params, "mode=30");
}

#[test]
fn direction_reversal_matrix() {
    let cases = [
        // (offer dir attr, caps dir, expected answer effective dir)
        ("sendrecv", Direction::SendRecv, Direction::SendRecv),
        ("sendonly", Direction::SendRecv, Direction::RecvOnly),
        ("recvonly", Direction::SendRecv, Direction::SendOnly),
        ("inactive", Direction::SendRecv, Direction::Inactive),
        ("sendrecv", Direction::SendOnly, Direction::SendOnly),
        ("sendonly", Direction::SendOnly, Direction::Inactive),
        ("recvonly", Direction::SendOnly, Direction::SendOnly),
        ("sendrecv", Direction::RecvOnly, Direction::RecvOnly),
        ("recvonly", Direction::RecvOnly, Direction::Inactive),
        ("sendonly", Direction::RecvOnly, Direction::RecvOnly),
        ("sendrecv", Direction::Inactive, Direction::Inactive),
    ];
    for (offer_dir, caps_dir, expected) in cases {
        let offer: Session = format!(
            "v=0\r\no=a 1 1 IN IP4 h\r\ns=-\r\nt=0 0\r\n\
             m=audio 3456 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na={offer_dir}\r\n"
        )
        .parse()
        .unwrap();
        let caps = Capabilities::new().with_media(
            MediaCaps::new(MediaKind::Audio, 20000)
                .with_payload(PayloadSpec::new(0, "PCMU", 8000))
                .with_direction(caps_dir),
        );
        let ans = answer(&offer, &caps, &bob_addr()).unwrap();
        assert_eq!(
            ans.media_direction(0),
            Some(expected),
            "offer {offer_dir} with caps {caps_dir} must answer {expected}"
        );
    }
}

#[test]
fn session_level_offer_direction_is_used() {
    let offer: Session = "v=0\r\no=a 1 1 IN IP4 h\r\ns=-\r\nt=0 0\r\na=sendonly\r\n\
        m=audio 3456 RTP/AVP 0\r\n"
        .parse()
        .unwrap();
    let caps = Capabilities::new().with_media(
        MediaCaps::new(MediaKind::Audio, 20000).with_payload(PayloadSpec::new(0, "PCMU", 8000)),
    );
    let ans = answer(&offer, &caps, &bob_addr()).unwrap();
    assert_eq!(ans.media_direction(0), Some(Direction::RecvOnly));
}

#[test]
fn rejects_unsupported_media_kind() {
    let offer = rfc3264_offer();
    let audio_only = Capabilities::new().with_media(
        MediaCaps::new(MediaKind::Audio, 49174).with_payload(PayloadSpec::new(0, "PCMU", 8000)),
    );
    let ans = answer(&offer, &audio_only, &bob_addr()).unwrap();
    assert_eq!(
        ans.media.len(),
        2,
        "rejected m= lines must still be present (§6)"
    );
    assert!(!ans.media[0].is_rejected());
    assert!(ans.media[1].is_rejected());
    assert_eq!(*ans.media[1].proto(), TransportProto::RtpAvp);
    // one format token kept on the rejected line
    assert_eq!(ans.media[1].formats(), fmts(&["31"]).as_slice());
}

#[test]
fn offered_port_zero_stays_rejected() {
    let offer: Session = "v=0\r\no=a 1 1 IN IP4 h\r\ns=-\r\nt=0 0\r\n\
        m=audio 0 RTP/AVP 0\r\n"
        .parse()
        .unwrap();
    let caps = Capabilities::new().with_media(
        MediaCaps::new(MediaKind::Audio, 20000).with_payload(PayloadSpec::new(0, "PCMU", 8000)),
    );
    let ans = answer(&offer, &caps, &bob_addr()).unwrap();
    assert!(ans.media[0].is_rejected());
}

#[test]
fn mid_is_echoed() {
    let offer: Session = "v=0\r\no=a 1 1 IN IP4 h\r\ns=-\r\nt=0 0\r\n\
        m=audio 3456 RTP/AVP 0\r\na=mid:audio0\r\n"
        .parse()
        .unwrap();
    let caps = Capabilities::new().with_media(
        MediaCaps::new(MediaKind::Audio, 20000).with_payload(PayloadSpec::new(0, "PCMU", 8000)),
    );
    let ans = answer(&offer, &caps, &bob_addr()).unwrap();
    assert_eq!(ans.media[0].attributes().mid(), Some("audio0"));
}

#[test]
fn hold_and_unhold_transitions() {
    let mut sdp: Session = "v=0\r\no=a 1 1 IN IP4 h\r\ns=-\r\nt=0 0\r\n\
        m=audio 3456 RTP/AVP 0\r\n\
        m=video 3458 RTP/AVP 31\r\na=recvonly\r\n\
        m=text 3460 RTP/AVP 98\r\na=inactive\r\n"
        .parse()
        .unwrap();
    hold(&mut sdp);
    assert_eq!(sdp.media_direction(0), Some(Direction::SendOnly));
    assert_eq!(sdp.media_direction(1), Some(Direction::Inactive));
    assert_eq!(sdp.media_direction(2), Some(Direction::Inactive));
    unhold(&mut sdp);
    assert_eq!(sdp.media_direction(0), Some(Direction::SendRecv));
    assert_eq!(sdp.media_direction(1), Some(Direction::RecvOnly));
    assert_eq!(sdp.media_direction(2), Some(Direction::RecvOnly));
    // no duplicated direction attributes after two rounds
    assert_eq!(sdp.media[1].attributes().len(), 1);
}

#[test]
fn sess_version_bump_and_new_offer_detection() {
    let first = rfc3264_offer();
    let retransmit = first.clone();
    assert!(!is_new_offer(&first, &retransmit));

    let mut second = reoffer_base(&first);
    assert_eq!(second.origin().sess_id, first.origin().sess_id);
    assert_eq!(
        second.origin().sess_version,
        first.origin().sess_version + 1
    );
    hold(&mut second);
    assert!(is_new_offer(&first, &second));
}
