mod bridge;
mod grant;
mod ingress;
mod sockets;

use super::*;
use bridge::ProcessBridge;
use grant::ProcessGrant;
use sockets::{DatagramFlow, ProcessIngress};
use std::io::{Cursor, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::time::Duration;

use prost::Message;
use rc4::{KeyInit, Rc4, StreamCipher, consts::U16};

use super::transport::{
    MAX_LOGIN_REPLY, Packet, hello_packet, hello_public_key_5256, read_frame, read_login_reply,
    write_frame,
};

#[test]
fn detects_a_closed_idle_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (peer, _) = listener.accept().unwrap();
    let session = Session::from_key(stream, [0; 16], 5263);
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
    effective.require_plain_tcp(&serde_json::json!({})).unwrap();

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
        effective
            .require_plain_tcp(&serde_json::json!({}))
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
}

#[test]
fn main_link_transport_requires_the_alternate_port_from_the_selected_node() {
    let config = RouteTransportConfig {
        tun2proxy_mainlink_tls: Some(1),
        tun2proxy_mainlink_quic: Some(1),
        tun2proxy_tcpchannel_tls: Some(0),
        ..RouteTransportConfig::default()
    };
    for node in [
        serde_json::json!({"port": 42000}),
        serde_json::json!({"port": 42000, "tls_port": 0, "quic_port": 0}),
    ] {
        config.require_plain_tcp(&node).unwrap();
    }
    for node in [
        serde_json::json!({"tls_port": 443}),
        serde_json::json!({"quic_port": 443}),
        serde_json::json!({"quic_port": "invalid"}),
    ] {
        assert_eq!(
            config.require_plain_tcp(&node).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }
}

#[test]
fn queries_two_games_on_one_restored_stream() {
    const FIRST_GAME: &str = "first-game";
    const SECOND_GAME: &str = "second-game";
    let key = [31_u8; 16];
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let stream = TcpStream::connect(address).unwrap();
    let node_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let node_port = node_listener.local_addr().unwrap().port();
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
                serde_json::json!({"result": 200, "uid": "123456", "channel": "test-channel", "token": "rotated", "vip": -1}),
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
                        {"type": "tun2proxy", "ip": "192.0.2.11", "sni_ip": "192.0.2.21", "port": 42000, "id": "test-route-node"},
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
                serde_json::json!({"result": 200, "code": "fixture-access-password"}),
            ),
            (8, 0x10014, serde_json::json!({"result": 403})),
            (
                9,
                0x10015,
                serde_json::json!({"result": 419, "code": "ignored"}),
            ),
            (
                10,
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
                11,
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
            assert_eq!(packet.version, Some(5263));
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
                        "initiator": "",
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
                        "uid": "10000000000",
                        "initiator": "",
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
            let node = if command == 0x10014 {
                let (mut node, _) = node_listener.accept().unwrap();
                node.set_read_timeout(Some(Duration::from_millis(550)))
                    .unwrap();
                // The control service holds the reply until the TCP connection exists,
                // then checks that the client still sent no node login.
                let error = node.read(&mut [0]).unwrap_err();
                assert!(matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ));
                Some(node)
            } else {
                None
            };
            write_frame(&mut stream, &reply.encode_to_vec()).unwrap();
            if let Some(mut node) = node {
                node.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                assert_eq!(node.read(&mut [0]).unwrap(), 0);
            }
        }
    });
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut session = Session::from_key(stream, key, 5263);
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
        latest_profile_id: None,
        node_channel: reply.node_channel,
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
    assert_eq!(grant.username, "test-channel@10000000000");
    assert_eq!(grant.disable_update_hosts, "one.example_!two.example");
    assert_eq!(grant.sni.default_ip, Some("192.0.2.21".parse().unwrap()));
    assert_eq!(grant.tun_dns_mask, Some(11));
    assert!(grant.node_session.is_none());
    assert!(grant.node_login.is_none());
    assert!(grant.password.is_empty());
    let prepare = |grant: &RouteGrant, _: &Profile| {
        assert!(grant.password.is_empty());
        assert!(grant.node_login.is_none());
        let mut local = grant.clone();
        local.node = Ipv4Addr::LOCALHOST;
        local.port = node_port;
        Ok((local, None))
    };
    let connect = |(local, pending): &mut (_, _)| {
        *pending = Some(PendingNodeConnection::connect(local)?);
        Ok(())
    };
    let (authorized, (_, pending)) = control
        .authorize_route_with(&profile, 1, prepare, connect)
        .unwrap()
        .unwrap();
    assert!(pending.is_some());
    drop(pending);
    grant = authorized;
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
    let acl_error = control
        .authorize_route_with(&profile, 1, prepare, connect)
        .err()
        .unwrap();
    assert_eq!(acl_error.to_string(), "路由节点 ACL 请求返回 403");
    assert!(control.connected());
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
        .configure_node_login(
            &mut grant,
            &profile,
            1,
            |_, _| -> io::Result<()> { panic!("start authorization rejected") },
            |_| Ok(()),
        )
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
            "array": [{"type": "tun2proxy", "ip": "192.0.2.22", "port": 42000, "id": "second-node"}],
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
    assert_older_profile_is_refreshed(false, NodeKind::Route);
}

#[test]
fn browsing_another_game_on_the_same_connection_refreshes_before_authorization() {
    assert_older_profile_is_refreshed(true, NodeKind::Route);
}

#[test]
#[ignore = "requires unprivileged user/network namespaces and iproute2"]
fn refreshed_process_candidate_keeps_mode_and_new_rules() {
    if let Some(parent) = std::env::var_os("UU_PROCESS_PARENT_NETNS") {
        assert_ne!(
            std::fs::read_link("/proc/self/ns/net").unwrap().as_os_str(),
            parent
        );
        let (grant, mut peer) = assert_older_profile_is_refreshed(true, NodeKind::Process).unwrap();
        drop(grant);
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
        return;
    }
    let status = Command::new("unshare")
        .args([
            "--map-current-user",
            "--net",
            "--keep-caps",
            "--",
            "sh",
            "-ec",
            r#"ip link set lo up
                  ip addr add 192.0.2.33/32 dev lo
                  exec setpriv --bounding-set=-all --inh-caps=-all --ambient-caps=-all "$@""#,
            "test",
        ])
        .arg(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "control::tests::refreshed_process_candidate_keeps_mode_and_new_rules",
        ])
        .env(
            "UU_PROCESS_PARENT_NETNS",
            std::fs::read_link("/proc/self/ns/net").unwrap(),
        )
        .status()
        .unwrap();
    assert!(status.success());
}

fn assert_older_profile_is_refreshed(
    browse_another_game: bool,
    mode: NodeKind,
) -> Option<(ProcessGrant, TcpStream)> {
    const GAME: &str = "000000000000000000000000";
    let (kind, other) = match mode {
        NodeKind::Process => ("proxy", "tun2proxy"),
        NodeKind::Route => ("tun2proxy", "proxy"),
    };
    let old = serde_json::json!({
        "result": 200,
        "acc_token": "old-grant",
        "array": [{"type": kind, "ip": "192.0.2.11", "port": 42000, "id": "selected"}],
    });
    let current = serde_json::json!({
        "result": 200,
        "acc_token": "new-grant",
        "game": {"name": "Game", "proc_name":"game.exe"},
        "zone": {"zid": "zone", "name": "Zone"},
        "server": {"sid": "server", "name": "Server"},
        "array": [
            {"type": "tproxy", "ip": "192.0.2.44", "port": 42000, "id": "selected"},
            {"type": kind, "ip": "192.0.2.22", "port": 42000, "id": "other"},
            {"type": other, "port": 42000, "ip": "192.0.2.11", "id": "selected"},
            {"type": kind, "ip": "192.0.2.33", "port": 42000, "id": "selected"},
        ],
    });
    let withdrawn = serde_json::json!({
        "result": 200, "acc_token": "unused-grant",
        "array": [
            {"type": "tproxy", "ip": "192.0.2.44", "port": 42000, "id": "selected"},
            {"type": kind, "ip": "192.0.2.22", "port": 42000, "id": "other"}
        ],
    });
    let key = [65_u8; 16];
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let previous = old.clone();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut receive = Rc4::<U16>::new(&key.into());
        let mut send = Rc4::<U16>::new(&key.into());
        let mut exchanges = Vec::new();
        if browse_another_game {
            exchanges.extend([
                (0x10005, previous, GAME),
                (
                    0x10005,
                    serde_json::json!({"result": 200, "acc_token": "other-game-grant"}),
                    "other-game",
                ),
            ]);
        }
        exchanges.extend([
            (0x10005, current, GAME),
            (
                0x10015,
                serde_json::json!({"result": 200, "code": "new-password"}),
                GAME,
            ),
            (
                0x10014,
                serde_json::json!({"result": 200, "list":"game.exe,whitelist,192.0.2.2/32:25565"}),
                GAME,
            ),
            (0x10005, withdrawn, GAME),
        ]);
        for (context, (command, response, game)) in exchanges.into_iter().enumerate() {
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
                assert_eq!(request["gid"], game);
                assert_eq!(request["sid"], "server");
                assert_eq!(request["uid"], "10000000000");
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
        session: Some(Session::from_key(stream, key, 5263)),
        latest_profile_id: None,
        node_channel: Some("new-session-channel".into()),
        login_id: "10000000000".into(),
        membership: None,
        directory_transport: Some(RouteTransportConfig {
            tun2proxy_mainlink_tls: Some(1),
            tun2proxy_mainlink_quic: Some(1),
            tun2proxy_tcpchannel_tls: Some(0),
            ..RouteTransportConfig::default()
        }),
    };
    let old = if browse_another_game {
        let first = control.profile(GAME, "server").unwrap();
        control.profile("other-game", "server").unwrap();
        first
    } else {
        Profile::from_reply(old.as_object().unwrap().clone(), GAME, "server", 0).unwrap()
    };
    let session = match mode {
        NodeKind::Route => {
            let grant = control.authorize_route(&old, 0).unwrap().unwrap();
            assert_eq!(grant.node, Ipv4Addr::new(192, 0, 2, 33));
            assert_eq!(grant.username, "new-session-channel@10000000000");
            assert_eq!(grant.password, "new-password");
            assert!(control.authorize_route(&old, 0).unwrap().is_none());
            None
        }
        NodeKind::Process => {
            let listener = TcpListener::bind("192.0.2.33:42000").unwrap();
            let node = std::thread::spawn(move || {
                let (mut peer, _) = listener.accept().unwrap();
                peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                read_frame(&mut peer, 8192).unwrap();
                let reply = route_node::make_node_frame(
                    "192.0.2.33:42000",
                    2,
                    serde_json::json!({
                        "result":0,"session_id":123,"udp_encrypt_on":1,
                        "encrypt_method":"XOR","encrypt_key":"fixture"
                    }),
                )
                .unwrap();
                write_frame(&mut peer, &reply).unwrap();
                peer
            });
            let grant = control.authorize_process(&old, 0).unwrap().unwrap();
            let mut wire = Vec::new();
            grant.write_config(&mut wire).unwrap();
            let peer = node.join().unwrap();
            let mut data = &wire[..];
            let mut len = [0; 2];
            data.read_exact(&mut len).unwrap();
            assert_eq!(u16::from_le_bytes(len), 1081);
            for expected in [
                "newbe:192.0.2.33.42000:x:new-session-channel@10000000000:new-password:123",
                "fixture",
                GAME,
                "game.exe",
                "",
                "",
                "",
                "",
                "game.exe,whitelist,192.0.2.2/32:25565",
            ] {
                data.read_exact(&mut len).unwrap();
                let (value, rest) = data.split_at(u16::from_le_bytes(len).into());
                assert_eq!(value, expected.as_bytes());
                data = rest;
            }
            assert!(data.is_empty());
            assert!(control.authorize_process(&old, 0).unwrap().is_none());
            Some((grant, peer))
        }
    };
    drop(control);
    server.join().unwrap();
    session
}

#[test]
fn process_and_auxiliary_nodes_do_not_make_a_route_available() {
    let fields = serde_json::json!({
        "result": 200,
        "game": {"proc_name": "game.exe"},
        "tun2proxy_sni_host2": "example.test",
        "array": [
            {"type": "proxy", "ip": "192.0.2.1", "id": "main", "port": 42000},
            {"type": "tproxy", "ip": "192.0.2.2", "id": "aux", "port": 42000}
        ]
    });
    let profile =
        Profile::from_reply(fields.as_object().unwrap().clone(), "game", "server", 0).unwrap();
    assert_eq!(profile.summary().node_modes, ["proxy", "tproxy"]);
    assert!(profile.selectable_nodes(true).is_empty());
    for index in 0..profile.nodes().len() {
        assert!(routing_node(&profile, index).is_err());
    }
}

#[test]
fn route_selection_requires_a_node_id_and_a_supplied_main_port() {
    let fields = serde_json::json!({
        "result": 200,
        "array": [
            {"type": "tun2proxy", "ip": "192.0.2.1", "id": "missing-port"},
            {"type": "tun2proxy", "ip": "192.0.2.2", "id": "zero-port", "port": 0},
            {"type": "tun2proxy", "ip": "192.0.2.3", "id": "out-of-range", "port": 65536},
            {"type": "tun2proxy", "ip": "192.0.2.4", "port": 42000},
            {"type": "tun2proxy", "ip": "192.0.2.5", "id": "valid", "port": 42000}
        ]
    });
    let profile =
        Profile::from_reply(fields.as_object().unwrap().clone(), "game", "server", 0).unwrap();
    for index in 0..4 {
        assert!(!profile.has_route_node(index));
    }
    assert_eq!(
        routing_node(&profile, 4).unwrap(),
        (Ipv4Addr::new(192, 0, 2, 5), 42000, 1081)
    );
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
                    "mac_uid":"02-00-00-00-00-01", "machine":"test-machine", "hostname":"uu-linux-hybrid"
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
    let mut session = Session::from_key(stream, key, 5263);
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
        let hello = hello_packet(&modulus, suffix, 5263).unwrap();
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &hello.encode_to_vec()).unwrap();
        let payload = read_frame(&mut Cursor::new(bytes), 256).unwrap();
        let wire = Packet::decode(payload.as_slice()).unwrap();
        assert_eq!(
            (wire.command, wire.context, wire.version, wire.reserve),
            (1, None, Some(5263), Some(0))
        );
        let body = wire.body.unwrap();
        assert_eq!(&body[..65], &hello_public_key_5256(&modulus));
        assert_eq!(&body[65..], suffix);
    }
    for invalid in [&[0; 9][..], &[0; 60][..], &[100; 10][..]] {
        assert!(hello_packet(&modulus, invalid, 5263).is_err());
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

#[test]
fn simultaneous_control_connections_keep_their_own_builds() {
    use openssl::{
        bn::BigNum,
        rsa::{Padding, Rsa},
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let serve = move || {
        let mut workers = Vec::new();
        for build in [5256, 5263] {
            let (mut peer, _) = listener.accept().unwrap();
            workers.push(std::thread::spawn(move || {
                peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let hello = Packet::decode(read_frame(&mut peer, 256).unwrap().as_slice()).unwrap();
                assert_eq!((hello.command, hello.version), (1, Some(build)));
                let modulus = BigNum::from_slice(&hello.body.unwrap()[1..65]).unwrap();
                let public_key =
                    Rsa::from_public_components(modulus, BigNum::from_u32(65537).unwrap()).unwrap();
                let key = [0x71; 16];
                let mut encrypted = vec![0; public_key.size() as usize];
                public_key
                    .public_encrypt(&key, &mut encrypted, Padding::PKCS1)
                    .unwrap();
                let reply = Packet {
                    command: 1,
                    body: Some(encrypted),
                    ..Packet::default()
                };
                write_frame(&mut peer, &reply.encode_to_vec()).unwrap();

                let mut send = Rc4::<U16>::new(&key.into());
                for context in 0..2 {
                    let request =
                        Packet::decode(read_frame(&mut peer, 256).unwrap().as_slice()).unwrap();
                    assert_eq!(
                        (request.command, request.context, request.version),
                        (0x10003, Some(context), Some(build))
                    );
                    let mut body = b"{\"result\":200}".to_vec();
                    send.apply_keystream(&mut body);
                    let reply = Packet {
                        body: Some(body),
                        reserve: None,
                        ..request
                    };
                    write_frame(&mut peer, &reply.encode_to_vec()).unwrap();
                }
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }
    };
    let server = std::thread::spawn(serve);
    let mut first = Session::open(TcpStream::connect(addr).unwrap(), 5256).unwrap();
    let mut second = Session::open(TcpStream::connect(addr).unwrap(), 5263).unwrap();
    for _ in 0..2 {
        for session in [&mut first, &mut second] {
            let reply: ServiceReply = session.request(0x10003, serde_json::json!({})).unwrap();
            assert_eq!(reply.result, 200);
        }
    }
    server.join().unwrap();
}

#[test]
fn process_rules_are_preserved_and_never_inferred_from_other_node_types() {
    let profile = |game: serde_json::Value| {
        let fields = serde_json::json!({
            "result": 200, "game":game,
            "array":(["proxy","socks5","tproxy","tun2proxy"].map(|kind|serde_json::json!({
                "type":kind,"id":"selected","port":42000,"ip":"192.0.2.2"
            })))
        });
        Profile::from_reply(fields.as_object().unwrap().clone(), "game", "server", 0).unwrap()
    };
    let valid = profile(serde_json::json!({
        "proc_name":"game.exe;child.exe","fuzzy_proc_name":"child",
        "publisher":"Publisher","fuzzy_publisher":"Pub", "proc_name_whitelist":"game.exe"
    }));
    assert_eq!(
        valid.process_rules().unwrap(),
        [
            "game.exe;child.exe",
            "child",
            "Publisher",
            "Pub",
            "game.exe"
        ]
    );
    assert!(node_endpoint(&valid, 0, NodeKind::Process).is_ok());
    for index in 1..4 {
        assert!(node_endpoint(&valid, index, NodeKind::Process).is_err());
    }
    for fields in [
        serde_json::json!({}),
        serde_json::json!({"proc_name":" "}),
        serde_json::json!({"proc_name":"abc\0.exe"}),
        serde_json::json!({"proc_name":"game.exe","overlap_proc_name":"shared.exe"}),
        serde_json::json!({"proc_name":"game.exe","publisher":["unknown"]}),
        serde_json::json!({"proc_name":"a".repeat(MAX_ROUTE_RULE_BYTES+1)}),
    ] {
        assert!(profile(fields).process_rules().is_err());
    }
}
