use super::*;
use std::io::{Cursor, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::time::Duration;

use prost::Message;
use rc4::{KeyInit, Rc4, StreamCipher, consts::U16};

use super::transport::{
    MAX_LOGIN_REPLY, Packet, hello_packet_5256, hello_public_key_5256, read_frame,
    read_login_reply, write_frame,
};

#[test]
fn detects_a_closed_idle_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (peer, _) = listener.accept().unwrap();
    let session = Session::from_key(stream, [0; 16]);
    assert!(session.is_open());

    peer.shutdown(Shutdown::Write).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    while session.is_open() {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn route_transport_uses_game_overrides_and_inherits_directory_settings() {
    let profile_with = |extra| {
        let fields = serde_json::json!({
            "result": 200,
            "game": {
                "game_extra_config": extra,
            }
        });
        Profile::from_reply(fields.as_object().unwrap().clone(), "fixture", "server", 0).unwrap()
    };
    let directory = || {
        serde_json::from_value(serde_json::json!({
            "tun2proxy_mainlink_tls": 1,
            "tun2proxy_mainlink_quic": 0,
            "tun2proxy_mainlink_quic_obfs": 0,
            "tun2proxy_tcpchannel_tls": 0,
        }))
        .unwrap()
    };
    let profile = profile_with(serde_json::json!({
        "tls_config": {"tun2proxy_mainlink_tls": false},
        "quic_config": {"tun2proxy_mainlink_quic": -1, "tun2proxy_mainlink_quic_obfs": 1},
    }));
    let effective = profile.route_transport_config(directory()).unwrap();
    assert_eq!(effective.tun2proxy_mainlink_tls, Some(0));
    assert_eq!(effective.tun2proxy_mainlink_quic, Some(0));
    effective.require_plain_tcp().unwrap();

    let profile = profile_with(serde_json::json!({
        "tls_config": {"tun2proxy_mainlink_tls": 0},
        "random_byte_config": {
            "mainlink_first_packet_random_min_len": 4,
            "mainlink_first_packet_random_max_len": 8,
        },
    }));
    let effective = profile.route_transport_config(directory()).unwrap();
    assert_eq!(effective.mainlink_first_packet_random_min_len, Some(4));
    assert_eq!(effective.mainlink_first_packet_random_max_len, Some(8));
    assert_eq!(
        effective.require_plain_tcp().unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
}

#[test]
fn queries_two_games_on_one_restored_stream() {
    const FIRST_GAME: &str = "first-game";
    const SECOND_GAME: &str = "second-game";
    let key = [31_u8; 16];
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let stream = TcpStream::connect(address).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut receive = Rc4::<U16>::new(&key.into());
        let mut send = Rc4::<U16>::new(&key.into());
        let tcp_config = serde_json::json!({
            "result": 200,
            "config": {
                "tun2proxy_mainlink_tls": 0,
                "tun2proxy_mainlink_quic": 0,
                "tun2proxy_mainlink_quic_obfs": 0,
                "tun2proxy_tcpchannel_tls": 0,
            },
            "array": ["x".repeat(MAX_LOGIN_REPLY)],
        });
        for (context, command, body) in [
            (0, 0x10001, serde_json::json!({"result": 200})),
            (
                1,
                0x10001,
                serde_json::json!({"result": 200, "uid": "test-account", "token": "rotated", "vip": -1}),
            ),
            (2, 0x10003, tcp_config),
            (
                3,
                0x10004,
                serde_json::json!({
                    "result": 200,
                    "gid": FIRST_GAME,
                    "array": [{
                        "zid": "test-zone",
                        "name": "Test zone",
                        "array": [{"sid": "test-server", "name": "Test server"}],
                    }],
                }),
            ),
            (
                4,
                0x10005,
                serde_json::json!({
                    "result": 200,
                    "gid": FIRST_GAME,
                    "sid": "test-server",
                    "acc_token": "private-test-token",
                    "password": "fixture-node-password",
                    "optional_disable_update_hosts": ["one.example", "!two.example"],
                    "game": {
                        "name": "Test game",
                        "names": {"en": {"display": "Localized test game", "sub": ""}},
                        "p2p": 1,
                        "flags": [1016],
                        "max_udp_connections": -1,
                        "tun_dns_cheat": 11,
                        "main_traffic_rules": "x".repeat(MAX_LOGIN_REPLY),
                        "cdn_config": [{"id":"fixture-id","domain":"fixture.invalid"}],
                        "cdn_https_config_list": ["{\"mode\":\"process\"}"],
                    },
                    "zone": {"zid": "test-zone", "name": "Test zone"},
                    "server": {"sid": "test-server", "name": "Test server"},
                    "array": [
                        {"type": "proxy", "ip": "192.0.2.10"},
                        {"type": "tun2proxy", "ip": "192.0.2.11", "id": "test-route-node"},
                        {"type": "rproxy", "ip": "192.0.2.12"},
                    ],
                }),
            ),
            (
                5,
                0x10015,
                serde_json::json!({"result": 200, "code": "fixture-access-password"}),
            ),
            (
                6,
                0x10014,
                serde_json::json!({"result": 200, "list": "whitelist,198.51.100.9/32:443"}),
            ),
            (
                7,
                0x10015,
                serde_json::json!({"result": 419, "code": "ignored"}),
            ),
            (
                8,
                0x10004,
                serde_json::json!({
                    "result": 200,
                    "gid": SECOND_GAME,
                    "array": [{
                        "zid": "second-zone",
                        "array": [{"sid": "second-server"}],
                    }],
                }),
            ),
            (
                9,
                0x10005,
                serde_json::json!({
                    "result": 200,
                    "gid": FIRST_GAME,
                    "sid": "second-server",
                    "password": "mismatched-profile-password",
                    "array": [{"type": "proxy"}],
                }),
            ),
        ] {
            let bytes = read_frame(&mut stream, 2048).unwrap();
            let packet = Packet::decode(bytes.as_slice()).unwrap();
            assert_eq!((packet.command, packet.context), (command, Some(context)));
            let mut request_body = packet.body.unwrap();
            receive.apply_keystream(&mut request_body);
            let request: serde_json::Value = serde_json::from_slice(&request_body).unwrap();
            if command == 0x10001 {
                assert_eq!(request["id"], "10000000000");
                assert_eq!(request["mac"], "02-00-00-00-00-01");
                assert_eq!(request["token"], "test-session");
                assert_eq!(request["force"], false);
                assert_eq!(request["lang"], "en");
                assert!(request.get("skip").is_none());
            } else if command == 0x10004 {
                let gid = if context == 3 {
                    FIRST_GAME
                } else {
                    SECOND_GAME
                };
                assert_eq!(request, serde_json::json!({"gid": gid}));
            } else if command == 0x10003 {
                assert_eq!(
                    request,
                    serde_json::json!({
                        "dummy": "dummy", "list_timestamp": "123", "launch_flag": true,
                    })
                );
            } else if command == 0x10015 {
                assert_eq!(
                    request,
                    serde_json::json!({
                        "gid": FIRST_GAME,
                        "server_id": "test-server",
                        "acc_id": "test-route-node",
                        "acc_token": "private-test-token",
                        "pay_try": false,
                        "lairt": false,
                    })
                );
            } else if command == 0x10014 {
                assert_eq!(
                    request,
                    serde_json::json!({
                        "gid": FIRST_GAME,
                        "sid": "test-server",
                        "acc_id": "test-route-node",
                        "acc_token": "private-test-token",
                        "initiator": "home_page",
                    })
                );
            } else {
                let (gid, sid) = if context == 4 {
                    (FIRST_GAME, "test-server")
                } else {
                    (SECOND_GAME, "second-server")
                };
                assert_eq!(
                    request,
                    serde_json::json!({
                        "gid": gid,
                        "sid": sid,
                        "uid": "test-account",
                        "initiator": "home_page",
                        "time_zone": "8",
                    })
                );
            }
            let mut body = serde_json::to_vec(&body).unwrap();
            let reserve = if context == 4 {
                let mut encoder =
                    flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::none());
                encoder.write_all(&body).unwrap();
                body = encoder.finish().unwrap();
                assert!(body.len() > MAX_LOGIN_REPLY);
                Some(1)
            } else {
                None
            };
            send.apply_keystream(&mut body);
            let reply = Packet {
                command,
                context: Some(context),
                reserve,
                body: Some(body),
                ..Packet::default()
            };
            write_frame(&mut stream, &reply.encode_to_vec()).unwrap();
        }
    });
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut session = Session::from_key(stream, key);
    let device = DeviceIdentity {
        mac: "02-00-00-00-00-01".into(),
        machine: "test-machine".into(),
    };
    let mut account = AccountCredential {
        phone: "10000000000".into(),
        token: "test-session".into(),
    };
    assert_eq!(
        account
            .restore_on(&mut session, &device)
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(account.token, "test-session");
    let reply = account.restore_on(&mut session, &device).unwrap();
    assert_eq!(reply.result, 200);
    assert!(reply.renewed);
    assert_eq!(reply.membership, Some(Membership::Inactive));
    assert_eq!(account.token, "rotated");
    let mut control = GameControl {
        session: Some(session),
        id: 1,
        uid: reply.uid.unwrap(),
        login_id: account.phone.clone(),
        membership: reply.membership,
        directory_transport: None,
    };
    assert!(control.load_directory("123").unwrap());
    let zones = control.fetch_zones(FIRST_GAME).unwrap();
    assert!(zones[0].has_server("test-server"));
    assert!(!zones[0].has_server("second-server"));
    let profile = control
        .request_profile(FIRST_GAME, "test-server", "8")
        .unwrap();
    let mut grant = control.route_grant(&profile, 1, FIRST_GAME).unwrap();
    assert_eq!(grant.username, "test-account@10000000000");
    assert_eq!(grant.disable_update_hosts, "one.example_!two.example");
    assert_eq!(grant.tun_dns_mask, Some(11));
    assert!(grant.node_session.is_none());
    assert!(grant.node_login.is_none());
    assert!(grant.password.is_empty());
    grant = control.authorize_route(&profile, 1).unwrap().unwrap();
    assert_eq!(grant.node_login.as_ref().unwrap().server_id, "test-server");
    assert!(grant.node_login.as_ref().unwrap().new_udp);
    assert_eq!(
        grant.node_login.as_ref().unwrap().game_name,
        "Localized test game"
    );
    assert!(grant.node_login.as_ref().unwrap().p2p);
    assert_eq!(grant.node_login.as_ref().unwrap().max_udp_connections, -1);
    assert_eq!(grant.password, "fixture-access-password");
    assert_eq!(grant.acl_rules, "whitelist,198.51.100.9/32:443");
    grant.node_session = Some(RouteNodeSession {
        id: 42.try_into().unwrap(),
        domain_hook: true,
        udp_header_extension: 5,
        udp_over_tcp: false,
        new_udp: false,
        kcp: false,
        pure_grp: false,
        xor_key: String::new(),
    });
    let changed_node = control.route_grant(&profile, 1, FIRST_GAME).unwrap();
    assert!(changed_node.node_session.is_none());
    assert!(changed_node.node_login.is_none());
    assert!(changed_node.password.is_empty());
    assert!(changed_node.acl_rules.is_empty());
    assert!(!control.load_directory("123").unwrap());
    let error = control
        .configure_node_login(&mut grant, &profile, 1)
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(error.to_string(), REAL_NAME_REQUIRED);
    assert!(grant.node_session.is_none());
    assert!(grant.node_login.is_none());
    assert!(grant.password.is_empty());
    assert!(grant.acl_rules.is_empty());
    let summary = serde_json::to_value(profile.summary()).unwrap();
    assert_eq!(
        summary,
        serde_json::json!({
            "node_count": 3,
            "node_modes": ["proxy", "tun2proxy", "rproxy"],
            "candidate_engines": ["local_proxy", "tun2proxy"],
            "game_rules": true,
            "cdn_rules": true,
            "cdn_modes": ["process"],
            "cdn_fields": ["cdn_config", "cdn_https_config_list"],
            "domain_rules": false,
        })
    );
    let zones = control.fetch_zones(SECOND_GAME).unwrap();
    assert!(zones[0].has_server("second-server"));
    let result = control.request_profile(SECOND_GAME, "second-server", "8");
    assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::InvalidData));
    let next_profile = Profile::from_reply(
        serde_json::from_value(serde_json::json!({
            "result": 200, "gid": SECOND_GAME, "sid": "second-server",
            "array": [{"type": "tun2proxy", "ip": "192.0.2.22"}],
        }))
        .unwrap(),
        SECOND_GAME,
        "second-server",
        1,
    )
    .unwrap();
    let grant = control.route_grant(&next_profile, 0, SECOND_GAME).unwrap();
    assert!(grant.password.is_empty());
    let transport = control.route_transport_config().unwrap();
    assert_eq!(transport.tun2proxy_mainlink_tls, Some(0));
    assert_eq!(transport.tun2proxy_mainlink_quic, Some(0));
    assert_eq!(transport.tun2proxy_mainlink_quic_obfs, Some(0));
    assert_eq!(transport.tun2proxy_tcpchannel_tls, Some(0));
    server.join().unwrap();
}

#[test]
fn reconnect_authorizes_the_same_node_using_the_new_profile() {
    let old = serde_json::json!({
        "result": 200,
        "acc_token": "old-grant",
        "array": [{"type": "tun2proxy", "ip": "192.0.2.11", "id": "selected"}],
    });
    let old = Profile::from_reply(old.as_object().unwrap().clone(), "game", "server", 1).unwrap();
    let current = serde_json::json!({
        "result": 200,
        "acc_token": "new-grant",
        "game": {"name": "Game"},
        "zone": {"zid": "zone", "name": "Zone"},
        "server": {"sid": "server", "name": "Server"},
        "array": [
            {"type": "tun2proxy", "ip": "192.0.2.22", "id": "other"},
            {"type": "proxy", "ip": "192.0.2.11", "id": "selected"},
            {"type": "tun2proxy", "ip": "192.0.2.33", "id": "selected"},
        ],
    });
    let withdrawn = serde_json::json!({
        "result": 200, "acc_token": "unused-grant",
        "array": [{"type": "tun2proxy", "ip": "192.0.2.22", "id": "other"}],
    });
    let key = [65_u8; 16];
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut receive = Rc4::<U16>::new(&key.into());
        let mut send = Rc4::<U16>::new(&key.into());
        for (context, (command, response)) in [
            (0x10005, current),
            (
                0x10015,
                serde_json::json!({"result": 200, "code": "new-password"}),
            ),
            (0x10014, serde_json::json!({"result": 200})),
            (0x10005, withdrawn),
        ]
        .into_iter()
        .enumerate()
        {
            let frame = read_frame(&mut stream, 2048).unwrap();
            let packet = Packet::decode(frame.as_slice()).unwrap();
            assert_eq!(
                (packet.command, packet.context),
                (command, Some(context as i32))
            );
            let mut request = packet.body.unwrap();
            receive.apply_keystream(&mut request);
            let request: serde_json::Value = serde_json::from_slice(&request).unwrap();
            if command == 0x10005 {
                assert_eq!(request["gid"], "game");
                assert_eq!(request["sid"], "server");
                assert_eq!(request["uid"], "new-session-account");
            } else {
                assert_eq!(request["acc_id"], "selected");
                assert_eq!(request["acc_token"], "new-grant");
            }
            let mut response = serde_json::to_vec(&response).unwrap();
            send.apply_keystream(&mut response);
            let packet = Packet {
                command,
                context: Some(context as i32),
                body: Some(response),
                ..Packet::default()
            };
            write_frame(&mut stream, &packet.encode_to_vec()).unwrap();
        }
        assert_eq!(stream.read(&mut [0]).unwrap(), 0);
    });
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut control = GameControl {
        session: Some(Session::from_key(stream, key)),
        id: 2,
        uid: "new-session-account".into(),
        login_id: "10000000000".into(),
        membership: None,
        directory_transport: Some(RouteTransportConfig {
            tun2proxy_mainlink_tls: Some(0),
            tun2proxy_mainlink_quic: Some(0),
            tun2proxy_tcpchannel_tls: Some(0),
            ..RouteTransportConfig::default()
        }),
    };
    let grant = control.authorize_route(&old, 0).unwrap().unwrap();
    assert_eq!(grant.node, Ipv4Addr::new(192, 0, 2, 33));
    assert_eq!(grant.username, "new-session-account@10000000000");
    assert_eq!(grant.password, "new-password");
    assert!(control.authorize_route(&old, 0).unwrap().is_none());
    drop(control);
    server.join().unwrap();
}

#[test]
fn verifies_code_on_the_same_stream_with_the_next_context() {
    let key = [42_u8; 16];
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let stream = TcpStream::connect(address).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut receive = Rc4::<U16>::new(&key.into());
        let mut send = Rc4::<U16>::new(&key.into());
        for (context, expected_command, expected_body, response) in [
            (
                0,
                0x10002,
                serde_json::json!({"id":"10000000000","type":0}),
                serde_json::json!({"result":200}),
            ),
            (
                1,
                0x10012,
                serde_json::json!({
                    "phone_uid":"10000000000", "auth_code":"012345",
                    "mac_uid":"02-00-00-00-00-01", "machine":"test-machine", "hostname":"UUlinux"
                }),
                serde_json::json!({"result":200,"token":"synthetic-session-token"}),
            ),
        ] {
            let payload = read_frame(&mut stream, 1024).unwrap();
            let request = Packet::decode(payload.as_slice()).unwrap();
            assert_eq!(
                (request.command, request.context),
                (expected_command, Some(context))
            );
            let mut body = request.body.unwrap();
            receive.apply_keystream(&mut body);
            let decoded: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(decoded, expected_body);

            let mut encrypted = serde_json::to_vec(&response).unwrap();
            send.apply_keystream(&mut encrypted);
            let reply = Packet {
                command: expected_command,
                context: Some(context),
                body: Some(encrypted),
                ..Packet::default()
            };
            write_frame(&mut stream, &reply.encode_to_vec()).unwrap();
        }
    });
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut session = Session::from_key(stream, key);
    let sent: ServiceReply = session
        .request(0x10002, serde_json::json!({"id":"10000000000","type":0}))
        .unwrap();
    assert_eq!(sent.result, 200);

    let mut challenge = SmsChallenge {
        session,
        phone: "10000000000".to_owned(),
        device: DeviceIdentity {
            mac: "02-00-00-00-00-01".to_owned(),
            machine: "test-machine".to_owned(),
        },
    };
    let verified = challenge.verify("012345").unwrap();
    assert_eq!(verified.result, 200);
    assert_eq!(verified.token.as_deref(), Some("synthetic-session-token"));
    server.join().unwrap();
}

struct OneByte<R>(R);

impl<R: Read> Read for OneByte<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let limit = buf.len().min(1);
        self.0.read(&mut buf[..limit])
    }
}

#[test]
fn hello_packet_is_framed_without_an_account_or_request_context() {
    let modulus = [0xa7; 64];
    for suffix in [&[][..], &[99; 10][..], &[0; 59][..]] {
        let hello = hello_packet_5256(&modulus, suffix).unwrap();
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &hello.encode_to_vec()).unwrap();
        let payload = read_frame(&mut Cursor::new(bytes), 256).unwrap();
        let wire = Packet::decode(payload.as_slice()).unwrap();
        assert_eq!(
            (wire.command, wire.context, wire.version, wire.reserve),
            (1, None, Some(5256), Some(0))
        );
        let body = wire.body.unwrap();
        assert_eq!(&body[..65], &hello_public_key_5256(&modulus));
        assert_eq!(&body[65..], suffix);
    }
    for invalid in [&[0; 9][..], &[0; 60][..], &[100; 10][..]] {
        assert!(hello_packet_5256(&modulus, invalid).is_err());
    }
}

#[test]
fn matches_the_outstanding_request_before_returning_a_reply() {
    let request = Packet {
        command: 1,
        context: Some(0),
        ..Packet::default()
    };
    let decode = |wire: &[u8]| {
        let mut frame = Vec::new();
        write_frame(&mut frame, wire).unwrap();
        read_login_reply(&mut Cursor::new(frame), &request, 32)
    };
    assert_eq!(decode(&[8, 1, 16, 0]).unwrap(), request);
    for invalid in [
        &[16, 0][..],
        &[8, 2, 16, 0],
        &[8, 1],
        &[8, 1, 16, 1],
        &[0xff],
    ] {
        assert_eq!(
            decode(invalid).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}

#[test]
fn preserves_explicit_zero_and_binary_body_in_control_packet() {
    use prost::Message;
    let encoded = [0x08, 1, 0x18, 0x88, 0x29, 0x20, 0, 0x3a, 2, 0, 0xff];
    let packet = Packet::decode(encoded.as_slice()).unwrap();
    assert_eq!(packet.command, 1);
    assert_eq!(packet.version, Some(5256));
    assert_eq!(packet.reserve, Some(0));
    assert_eq!(packet.context, None);
    assert_eq!(packet.body.as_deref(), Some(&[0, 0xff][..]));
    assert_eq!(packet.encode_to_vec(), encoded);
}

#[test]
fn hello_key_matches_trimmed_public_components() {
    let modulus = std::array::from_fn(|i| 0xff - i as u8);
    let mut serialized = Vec::from(64_u32.to_le_bytes());
    serialized.extend(modulus);
    serialized.extend(3_u32.to_le_bytes());
    serialized.extend([1, 0, 1]);
    assert_eq!(
        hello_public_key_5256(&modulus),
        serialized[3..serialized.len() - 7]
    );
}

#[test]
fn writes_network_order_payload_length() {
    let payload = [0x7e; 258];
    let mut frame = Vec::new();
    write_frame(&mut frame, &payload).unwrap();
    assert_eq!(&frame[..4], &[0, 0, 1, 2]);
    assert_eq!(&frame[4..], &payload);
}

#[test]
fn reads_fragmented_consecutive_frames() {
    let mut input = OneByte(Cursor::new([0, 0, 0, 2, 9, 5, 0, 0, 0, 1, 7]));
    assert_eq!(read_frame(&mut input, 2).unwrap(), [9, 5]);
    assert_eq!(read_frame(&mut input, 2).unwrap(), [7]);
}

#[test]
fn rejects_truncation_and_oversized_lengths() {
    for bytes in [&[0, 0][..], &[0, 0, 0, 3, 1][..]] {
        assert_eq!(
            read_frame(&mut Cursor::new(bytes), 10).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
    assert_eq!(
        read_frame(&mut Cursor::new([255; 4]), 10)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
}
