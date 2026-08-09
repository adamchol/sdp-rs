//! Property tests: `parse(encode(x))` preserves every typed field of a
//! generated session, the parser never panics on mutated input, and whatever
//! parses re-encodes byte-exactly.

use bytes::Bytes;
use proptest::prelude::*;
use sdp_rs::negotiate::{AnswerAddr, Capabilities, MediaCaps, PayloadSpec, answer};
use sdp_rs::{
    Attribute, Bandwidth, BandwidthType, Candidate, CandidateKind, CandidateTransport, Connection,
    Direction, Encode, Extmap, Group, GroupSemantics, MediaDesc, MediaKind, Origin, RtcpFb,
    RtcpFbKind, RtcpFbParam, RtcpFbPt, Session, TransportProto,
};

fn token() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9][a-zA-Z0-9._-]{0,8}"
}

fn origin() -> impl Strategy<Value = Origin> {
    (token(), any::<u64>(), any::<u64>(), "[a-z0-9.:]{1,12}")
        .prop_map(|(user, id, version, addr)| Origin::new(user, id, version, addr))
}

fn connection() -> impl Strategy<Value = Connection> {
    prop_oneof![
        "[a-z0-9.]{1,12}".prop_map(Connection::ip4),
        "[a-f0-9:]{2,12}".prop_map(Connection::ip6),
        ("[0-9.]{1,10}", any::<u8>()).prop_map(|(a, ttl)| Connection::ip4(a).with_ttl(ttl)),
    ]
}

fn attribute() -> impl Strategy<Value = Attribute> {
    let name = "[a-zA-Z][a-zA-Z0-9-]{0,6}";
    prop_oneof![
        name.prop_map(Attribute::flag),
        (name, "[a-zA-Z0-9 ./:=-]{0,12}").prop_map(|(n, v)| Attribute::new(n, v)),
    ]
}

fn media_kind() -> impl Strategy<Value = MediaKind> {
    prop_oneof![
        Just(MediaKind::Audio),
        Just(MediaKind::Video),
        Just(MediaKind::Application),
        token().prop_map(|t| MediaKind::from_token(format!("x-{t}"))),
    ]
}

fn proto() -> impl Strategy<Value = TransportProto> {
    prop_oneof![
        Just(TransportProto::RtpAvp),
        Just(TransportProto::RtpSavpf),
        Just(TransportProto::UdpTlsRtpSavpf),
        Just(TransportProto::Udp),
        token().prop_map(|t| TransportProto::Other(format!("X/{t}").into())),
    ]
}

fn media() -> impl Strategy<Value = MediaDesc> {
    (
        media_kind(),
        any::<u16>(),
        proto(),
        proptest::collection::vec("[0-9]{1,3}|[a-z][a-z0-9-]{0,6}", 1..4),
        proptest::collection::vec(attribute(), 0..4),
        proptest::option::of(connection()),
    )
        .prop_map(|(kind, port, proto, formats, attrs, conn)| {
            let mut m = MediaDesc::new(kind, port, proto, formats);
            if let Some(c) = conn {
                m.add_connection(c);
            }
            for a in attrs {
                m = m.with_attribute(a);
            }
            m
        })
}

fn session() -> impl Strategy<Value = Session> {
    (
        origin(),
        "[ -~]{0,12}",
        proptest::option::of(connection()),
        proptest::option::of((any::<u64>(), any::<u64>())),
        proptest::collection::vec(attribute(), 0..3),
        proptest::collection::vec(media(), 0..3),
    )
        .prop_map(|(origin, name, conn, band, attrs, media)| {
            let mut s = Session::new(origin, name);
            if let Some(c) = conn {
                s.set_connection(c);
            }
            if let Some((v, _)) = band {
                s.add_bandwidth(Bandwidth::new(BandwidthType::As, v));
            }
            for a in attrs {
                s = s.with_attribute(a);
            }
            for m in media {
                s = s.with_media(m);
            }
            s
        })
}

proptest! {
    /// Everything a generated session says survives encode → parse.
    #[test]
    fn generated_sessions_round_trip(sdp in session()) {
        let wire = sdp.to_wire_bytes();
        let parsed = Session::parse(wire.clone()).expect("encoded session must parse");

        prop_assert_eq!(parsed.origin(), sdp.origin());
        prop_assert_eq!(parsed.name(), sdp.name());
        prop_assert_eq!(parsed.connection(), sdp.connection());
        prop_assert_eq!(parsed.times(), sdp.times());
        prop_assert_eq!(
            parsed.attributes().iter().collect::<Vec<_>>(),
            sdp.attributes().iter().collect::<Vec<_>>()
        );
        prop_assert_eq!(parsed.media.len(), sdp.media.len());
        for (p, m) in parsed.media.iter().zip(&sdp.media) {
            prop_assert!(!p.is_invalid());
            prop_assert_eq!(p.kind(), m.kind());
            prop_assert_eq!(p.port(), m.port());
            prop_assert_eq!(p.port_count(), m.port_count());
            prop_assert_eq!(p.proto(), m.proto());
            prop_assert_eq!(p.formats(), m.formats());
            prop_assert_eq!(
                p.attributes().iter().collect::<Vec<_>>(),
                m.attributes().iter().collect::<Vec<_>>()
            );
            prop_assert_eq!(
                p.connections().collect::<Vec<_>>(),
                m.connections().collect::<Vec<_>>()
            );
        }

        // and the parsed form re-encodes to the same bytes
        prop_assert_eq!(parsed.to_wire_bytes(), wire);
    }

    /// A parsed generated session negotiates without panicking.
    #[test]
    fn negotiation_never_panics(sdp in session(), port in any::<u16>()) {
        let caps = Capabilities::new().with_media(
            MediaCaps::new(MediaKind::Audio, port)
                .with_payload(PayloadSpec::new(0, "PCMU", 8000)),
        );
        let _ = answer(&sdp, &caps, &AnswerAddr::new("192.0.2.1", 1));
    }

    /// Mutating a valid session arbitrarily must never panic the parser —
    /// only ever return Ok or Err.
    #[test]
    fn parser_never_panics_on_mutations(
        mutations in proptest::collection::vec((0usize..400, any::<u8>()), 0..12)
    ) {
        let mut raw = b"v=0\r\n\
o=- 4611731400430051336 2 IN IP4 127.0.0.1\r\n\
s=-\r\n\
t=0 0\r\n\
a=group:BUNDLE audio0\r\n\
m=audio 54400 UDP/TLS/RTP/SAVPF 111 0 8\r\n\
c=IN IP4 203.0.113.55\r\n\
a=mid:audio0\r\n\
a=rtpmap:111 opus/48000/2\r\n\
a=fmtp:111 minptime=10;useinbandfec=1\r\n\
a=rtpmap:0 PCMU/8000\r\n\
a=ssrc:3735928559 cname:jSbQMSDVRGiHXbhF\r\n"
            .to_vec();
        for (idx, byte) in mutations {
            let i = idx % raw.len();
            raw[i] = byte;
        }
        if let Ok(sdp) = Session::parse(Bytes::from(raw)) {
            // and exercising the lazy views must not panic either
            for m in &sdp.media {
                let _ = m.attributes().rtpmaps().count();
                let _ = m.attributes().fmtps().count();
                let _ = m.attributes().ssrcs().count();
                let _ = m.direction();
            }
            let _ = sdp.times();
        }
    }

    /// Whatever parses must re-encode byte-exactly (raw preservation),
    /// however damaged the non-skeleton lines are.
    #[test]
    fn parsed_mutations_still_round_trip(
        mutations in proptest::collection::vec((0usize..300, 0x20u8..0x7f), 0..8)
    ) {
        let mut raw = b"v=0\r\n\
o=alice 2890844526 2890844526 IN IP4 host.atlanta.example.com\r\n\
s=call\r\n\
c=IN IP4 198.51.100.1\r\n\
t=0 0\r\n\
b=AS:64\r\n\
m=audio 49170 RTP/AVP 0 8\r\n\
a=rtpmap:0 PCMU/8000\r\n\
x=custom line\r\n"
            .to_vec();
        // mutate only lines below the v=/o=/s= skeleton, keeping CR/LF
        // framing intact
        let body_start = raw.windows(2).position(|w| w == b"c=").unwrap();
        for (idx, byte) in mutations {
            let i = body_start + idx % (raw.len() - body_start);
            if raw[i] != b'\r' && raw[i] != b'\n' {
                raw[i] = byte;
            }
        }
        let sdp = Session::parse(Bytes::from(raw.clone()))
            .expect("mutations below the skeleton must never be fatal");
        let reencoded = sdp.to_wire_bytes();
        prop_assert_eq!(
            reencoded.as_ref(),
            raw.as_slice(),
            "parsed session must re-encode byte-exactly"
        );
    }
}

// ---- typed attribute values: encode → parse identity ----

fn candidate() -> impl Strategy<Value = Candidate> {
    (
        "[a-zA-Z0-9+/]{1,32}",
        1u16..=256,
        prop_oneof![
            Just(CandidateTransport::Udp),
            Just(CandidateTransport::Tcp),
            "[a-z][a-z0-9-]{0,6}".prop_map(CandidateTransport::from_token),
        ],
        any::<u32>(),
        "[a-z0-9.:-]{1,16}",
        any::<u16>(),
        prop_oneof![
            Just(CandidateKind::Host),
            Just(CandidateKind::Srflx),
            Just(CandidateKind::Prflx),
            Just(CandidateKind::Relay),
        ],
        proptest::option::of(("[a-z0-9.:]{1,12}", any::<u16>())),
        // "x-" prefix keeps generated names clear of "raddr"/"rport"
        proptest::collection::vec(("x-[a-z0-9]{1,6}", "[!-~]{1,8}"), 0..3),
    )
        .prop_map(
            |(foundation, component, transport, priority, address, port, kind, related, exts)| {
                let mut c = Candidate::new(
                    foundation, component, transport, priority, address, port, kind,
                );
                if let Some((raddr, rport)) = related {
                    c = c.with_related(raddr, rport);
                }
                for (n, v) in exts {
                    c = c.with_extension(n, v);
                }
                c
            },
        )
}

fn rtcp_fb() -> impl Strategy<Value = RtcpFb> {
    (
        prop_oneof![Just(RtcpFbPt::All), any::<u8>().prop_map(RtcpFbPt::from)],
        prop_oneof![
            Just(RtcpFbKind::Ack),
            Just(RtcpFbKind::Nack),
            Just(RtcpFbKind::Ccm),
            any::<u32>().prop_map(RtcpFbKind::TrrInt),
            // "x-" prefix keeps generated ids clear of the known tokens
            "x-[a-z0-9]{1,8}".prop_map(|t| RtcpFbKind::Other(t.into())),
        ],
        proptest::option::of(prop_oneof![
            Just(RtcpFbParam::Pli),
            Just(RtcpFbParam::Fir),
            Just(RtcpFbParam::App),
            "x-[a-z0-9]{1,6}".prop_map(|t| RtcpFbParam::Other(t.into())),
        ]),
    )
        .prop_map(|(payload, kind, param)| {
            let trr = matches!(kind, RtcpFbKind::TrrInt(_));
            let mut fb = RtcpFb::new(payload, kind);
            if let Some(p) = param
                && !trr
            {
                fb = fb.with_param(p);
            }
            fb
        })
}

fn group() -> impl Strategy<Value = Group> {
    (
        prop_oneof![
            Just(GroupSemantics::Bundle),
            Just(GroupSemantics::Ls),
            Just(GroupSemantics::Fid),
            "[A-Z][A-Z-]{0,8}".prop_map(GroupSemantics::from_token),
        ],
        proptest::collection::vec("[a-zA-Z0-9]{1,8}", 0..4),
    )
        .prop_map(|(semantics, mids)| Group::new(semantics, mids))
}

fn extmap() -> impl Strategy<Value = Extmap> {
    (
        1u16..=4351,
        proptest::option::of(prop_oneof![
            Just(Direction::SendRecv),
            Just(Direction::SendOnly),
            Just(Direction::RecvOnly),
            Just(Direction::Inactive),
        ]),
        "urn:[a-z0-9:-]{1,20}",
        proptest::option::of("[!-~]{1,12}( [!-~]{1,12}){0,2}"),
    )
        .prop_map(|(id, direction, uri, attrs)| {
            let mut e = Extmap::new(id, uri);
            if let Some(d) = direction {
                e = e.with_direction(d);
            }
            if let Some(a) = attrs {
                e = e.with_attributes(a);
            }
            e
        })
}

proptest! {
    #[test]
    fn candidate_encode_parse_identity(c in candidate()) {
        let parsed: Candidate = c.to_string().parse().expect("encoded candidate must parse");
        prop_assert_eq!(parsed, c);
    }

    #[test]
    fn rtcp_fb_encode_parse_identity(fb in rtcp_fb()) {
        let parsed: RtcpFb = fb.to_string().parse().expect("encoded rtcp-fb must parse");
        prop_assert_eq!(parsed, fb);
    }

    #[test]
    fn group_encode_parse_identity(g in group()) {
        let parsed: Group = g.to_string().parse().expect("encoded group must parse");
        prop_assert_eq!(parsed, g);
    }

    #[test]
    fn extmap_encode_parse_identity(e in extmap()) {
        let parsed: Extmap = e.to_string().parse().expect("encoded extmap must parse");
        prop_assert_eq!(parsed, e);
    }
}
