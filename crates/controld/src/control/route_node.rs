use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    os::fd::{AsRawFd, RawFd},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use prost::Message;
use serde::{Deserialize, Serialize};

use super::{
    NODE_SELECTION_INITIATOR, NodeKind, RouteGrant, RouteNodeSession,
    transport::{read_frame, write_frame},
};

const MAX_NODE_FRAME: usize = 64 * 1024;
const NODE_LOGIN_DELAY: Duration = Duration::from_millis(500);
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(60);

/// Node main-link packet from the `proxy.proto` descriptor in 5256.
#[derive(Clone, PartialEq, prost::Message)]
struct ProxyPacket {
    #[prost(int32, required, tag = "1")]
    command: i32,
    #[prost(int32, optional, tag = "2")]
    reserve: Option<i32>,
    #[prost(bytes, optional, tag = "3")]
    body: Option<Vec<u8>>,
}

#[derive(Deserialize)]
struct LoginReply {
    result: i32,
    error_code: Option<i32>,
    session_id: Option<std::num::NonZeroU32>,
    #[serde(default = "one")]
    domain_hook: u32,
    #[serde(default)]
    udp_header_extend_size: u8,
    #[cfg(test)]
    udp_encrypt_on: Option<u8>,
    #[serde(default)]
    udp_over_tcp: u32,
    #[serde(default)]
    use_new_udp_proto: i32,
    #[serde(default)]
    support_kcp: i32,
    #[serde(default)]
    support_pure_grp: i32,
    encrypt_method: Option<String>,
    encrypt_key: Option<String>,
}

#[derive(Debug)]
pub struct NodeRejection {
    pub result: i32,
    pub error_code: Option<i32>,
}

impl std::fmt::Display for NodeRejection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "加速节点拒绝授权（{}", self.result)?;
        if let Some(code) = self.error_code {
            write!(formatter, "，节点错误码 {code}")?;
        }
        write!(formatter, "）")
    }
}

impl std::error::Error for NodeRejection {}

fn one() -> u32 {
    1
}

pub struct NodeControl {
    stream: TcpStream,
    key: String,
    next_heartbeat: Instant,
    pending: Vec<u8>,
}

impl AsRawFd for NodeControl {
    fn as_raw_fd(&self) -> RawFd {
        self.stream.as_raw_fd()
    }
}

impl NodeControl {
    pub fn heartbeat_if_due(&mut self, now: Instant) -> io::Result<()> {
        if now < self.next_heartbeat {
            return Ok(());
        }
        let mut uptime = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `uptime` is writable and valid for the duration of the call.
        if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut uptime) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // 5256 serializes the low 32 bits of the boot clock as a signed JSON integer.
        let timestamp = (uptime.tv_sec as u64 * 1_000 + uptime.tv_nsec as u64 / 1_000_000) as i32;
        let packet = make_node_frame(&self.key, 4, serde_json::json!({ "timestamp": timestamp }))?;
        write_frame(&mut self.stream, &packet)?;
        self.next_heartbeat = now + HEARTBEAT_INTERVAL;
        Ok(())
    }

    /// Read available bytes after polling this socket. A control frame may span reads.
    pub fn read_updates(&mut self) -> io::Result<Vec<bool>> {
        let mut chunk = [0; 8192];
        let count = self.stream.read(&mut chunk)?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "加速节点关闭了控制连接",
            ));
        }
        self.pending.extend_from_slice(&chunk[..count]);
        let mut updates = Vec::new();
        let mut consumed = 0;
        while let Some(header) = self.pending.get(consumed..consumed + 4) {
            let size = u32::from_be_bytes(header.try_into().unwrap()) as usize;
            if size == 0 || size > MAX_NODE_FRAME {
                return Err(invalid_node_frame());
            }
            let start = consumed + 4;
            let end = start + size;
            let Some(frame) = self.pending.get(start..end) else {
                break;
            };
            let packet = ProxyPacket::decode(frame).map_err(|_| invalid_node_frame())?;
            if packet.command == 13 {
                updates.push(domain_hook_update(&self.key, packet)?);
            }
            consumed = end;
        }
        self.pending.drain(..consumed);
        Ok(updates)
    }
}

fn invalid_node_frame() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "加速节点控制报文无效")
}

fn domain_hook_update(key: &str, packet: ProxyPacket) -> io::Result<bool> {
    if packet.reserve.unwrap_or(0) != 0 {
        return Err(invalid_node_frame());
    }
    #[derive(Deserialize)]
    struct Update {
        domain_hook: Option<serde_json::Value>,
    }
    let body = crypt(key, &packet.body.ok_or_else(invalid_node_frame)?, true)?;
    let update: Update = serde_json::from_slice(&body).map_err(|_| invalid_node_frame())?;
    match update.domain_hook {
        None => Ok(true),
        Some(serde_json::Value::Bool(enabled)) => Ok(enabled),
        Some(serde_json::Value::Number(value)) => value
            .as_u64()
            .map(|flag| flag != 0)
            .ok_or_else(invalid_node_frame),
        _ => Err(invalid_node_frame()),
    }
}

pub fn connect_node_control(grant: &mut RouteGrant) -> io::Result<NodeControl> {
    PendingNodeConnection::connect(grant)?.login(grant)
}

pub struct PendingNodeConnection {
    stream: TcpStream,
    endpoint: SocketAddr,
    login_at: Instant,
}

impl PendingNodeConnection {
    pub fn connect(grant: &RouteGrant) -> io::Result<Self> {
        Self::connect_endpoint(SocketAddr::from((grant.node, grant.port)))
    }

    pub(super) fn connect_endpoint(endpoint: SocketAddr) -> io::Result<Self> {
        let timeout = Duration::from_secs(5);
        let stream = TcpStream::connect_timeout(&endpoint, timeout)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        Ok(Self {
            stream,
            endpoint,
            login_at: Instant::now() + NODE_LOGIN_DELAY,
        })
    }

    pub fn login(self, grant: &mut RouteGrant) -> io::Result<NodeControl> {
        self.login_for(grant, NodeKind::Route)
    }

    pub(super) fn login_for(
        self,
        grant: &mut RouteGrant,
        mode: NodeKind,
    ) -> io::Result<NodeControl> {
        let Self {
            mut stream,
            endpoint,
            login_at,
        } = self;
        grant.node_session = None;
        let login = grant.node_login.as_ref().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "当前节点缺少已确认的控制配置")
        })?;
        if endpoint != SocketAddr::from((grant.node, grant.port)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "节点连接与授权地址不匹配",
            ));
        }
        let key = endpoint.to_string();
        let mut random = [0; 100];
        openssl::rand::rand_bytes(&mut random).map_err(io::Error::other)?;
        let rand_data: String = random[..50 + usize::from(random[99] % 50)]
            .iter()
            .map(|&byte| byte % 100)
            // The 5256 JSON writer consumes a C string and stops at the first zero.
            .take_while(|&byte| byte != 0)
            .map(char::from)
            .collect();
        let mut request = serde_json::json!({
            "username": grant.username,
            "password": grant.password,
            "game_id": grant.game,
            "game_name": login.game_name,
            "zone_id": login.zone_id,
            "zone_name": login.zone_name,
            "server_id": login.server_id,
            "server_name": login.server_name,
            "tcp_proxy_encrypt_on": 1,
            "is_p2p_game": u8::from(login.p2p),
            "max_udp_connections": login.max_udp_connections,
            "need_udp_reconnect": 1,
            "support_acclink": 0,
            "rand_data": rand_data,
            "support_quic_extend": 1,
            "initiator": NODE_SELECTION_INITIATOR,
        });
        match mode {
            NodeKind::Route => request["udp_header_extend_size"] = 5.into(),
            #[cfg(test)]
            NodeKind::Process => request["udp_encrypt_on"] = 1.into(),
        }
        if login.new_udp {
            request["use_new_udp_proto"] = 1.into();
            request["support_kcp"] = 1.into();
            request["support_pure_grp"] = 1.into();
        }
        let frame = make_node_frame(&key, 1, request)?;
        // The 5256 connection callback waits before sending the initial login (0x870d91).
        std::thread::sleep(login_at.saturating_duration_since(Instant::now()));
        write_frame(&mut stream, &frame)?;
        let session = read_node_session(&mut stream, &key, login.udp_over_tcp, mode)?;
        grant.node_session = Some(session);
        Ok(NodeControl {
            stream,
            key,
            next_heartbeat: Instant::now() + HEARTBEAT_INTERVAL,
            pending: Vec::new(),
        })
    }
}

pub(super) fn make_node_frame(
    key: &str,
    command: i32,
    value: serde_json::Value,
) -> io::Result<Vec<u8>> {
    // 5256's node sender (0x870150) uses the styled writer at 0xae5a40.
    let fields = value.as_object().ok_or_else(invalid_node_frame)?;
    let mut body = vec![b'{'];
    for (index, (name, value)) in fields.iter().enumerate() {
        if index != 0 {
            body.push(b',');
        }
        body.extend_from_slice(b"\n   ");
        serde_json::to_writer(&mut body, name).map_err(io::Error::other)?;
        body.extend_from_slice(b" : ");
        value
            .serialize(&mut serde_json::Serializer::with_formatter(
                &mut body,
                CodePage936Json,
            ))
            .map_err(io::Error::other)?;
    }
    if !fields.is_empty() {
        body.push(b'\n');
    }
    body.extend_from_slice(b"}\n");
    let body = crypt(key, &body, false)?;
    Ok(ProxyPacket {
        command,
        reserve: None,
        body: Some(body),
    }
    .encode_to_vec())
}

struct CodePage936Json;

impl serde_json::ser::Formatter for CodePage936Json {
    fn write_string_fragment<W: Write + ?Sized>(
        &mut self,
        writer: &mut W,
        text: &str,
    ) -> io::Result<()> {
        if text.is_ascii() {
            return writer.write_all(text.as_bytes());
        }
        // 5256 converts Windows text before passing it to its byte-wise JSON writer.
        let bytes = encode_code_page_936(text)?;
        let mut fragments = bytes.split(|&byte| byte == b'\\');
        writer.write_all(fragments.next().unwrap_or_default())?;
        for fragment in fragments {
            writer.write_all(b"\\\\")?;
            writer.write_all(fragment)?;
        }
        Ok(())
    }
}

fn encode_code_page_936(text: &str) -> io::Result<Vec<u8>> {
    // SAFETY: The encoding names are valid NUL-terminated strings.
    let converter = unsafe { libc::iconv_open(c"CP936".as_ptr(), c"UTF-8".as_ptr()) };
    if converter == (-1isize) as libc::iconv_t {
        return Err(io::Error::last_os_error());
    }
    // CP936 uses at most as many bytes per scalar as UTF-8.
    let mut bytes = vec![0; text.len()];
    let mut input = text.as_ptr().cast_mut().cast();
    let mut input_left = text.len();
    let mut output = bytes.as_mut_ptr().cast::<libc::c_char>();
    let mut output_left = bytes.len();
    let result = loop {
        // SAFETY: Both pointers and sizes describe live buffers. iconv only reads the input bytes
        // and updates the pointers and lengths to describe the remaining ranges.
        if unsafe {
            libc::iconv(
                converter,
                &mut input,
                &mut input_left,
                &mut output,
                &mut output_left,
            )
        } != usize::MAX
        {
            break Ok(());
        }
        let error = io::Error::last_os_error();
        let invalid = text
            .get(text.len() - input_left..)
            .and_then(|rest| rest.chars().next());
        match invalid {
            Some(ch) if error.raw_os_error() == Some(libc::EILSEQ) && output_left > 0 => {
                // WideCharToMultiByte uses a replacement byte for unrepresentable characters.
                // SAFETY: The invalid scalar and a writable output byte remain in the buffers.
                unsafe {
                    input = input.add(ch.len_utf8());
                    output.write(b'?' as libc::c_char);
                    output = output.add(1);
                }
                input_left -= ch.len_utf8();
                output_left -= 1;
            }
            _ => break Err(error),
        }
    };
    // SAFETY: This function owns the open converter and no longer uses it.
    unsafe { libc::iconv_close(converter) };
    result?;
    bytes.truncate(bytes.len() - output_left);
    Ok(bytes)
}

fn read_node_session(
    stream: &mut impl io::Read,
    key: &str,
    udp_over_tcp: bool,
    _kind: NodeKind,
) -> io::Result<RouteNodeSession> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "加速节点授权应答无效");
    let bytes = read_frame(stream, MAX_NODE_FRAME)?;
    let reply = ProxyPacket::decode(bytes.as_slice()).map_err(|_| invalid())?;
    if reply.command != 2 || reply.reserve.unwrap_or(0) != 0 {
        return Err(invalid());
    }
    let body = crypt(key, &reply.body.ok_or_else(invalid)?, true)?;
    let reply: LoginReply = serde_json::from_slice(&body).map_err(|_| invalid())?;
    if reply.result != 0 {
        return Err(io::Error::other(NodeRejection {
            result: reply.result,
            error_code: reply.error_code,
        }));
    }
    let xor_key = if reply.encrypt_method.as_deref() == Some("XOR") {
        reply.encrypt_key.ok_or_else(invalid)?
    } else {
        String::new()
    };
    #[cfg(test)]
    if _kind == NodeKind::Process
        && (reply.udp_encrypt_on != Some(1)
            || reply.udp_header_extend_size != 0
            || reply.use_new_udp_proto != 0
            || reply.udp_over_tcp != 0
            || reply.support_kcp != 0
            || reply.support_pure_grp != 0
            || xor_key.is_empty())
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "进程节点返回了未适配的传输配置",
        ));
    }
    Ok(RouteNodeSession {
        id: reply.session_id.ok_or_else(invalid)?,
        domain_hook: reply.domain_hook != 0,
        udp_header_extension: reply.udp_header_extend_size,
        udp_over_tcp: udp_over_tcp && reply.udp_over_tcp != 0,
        new_udp: reply.use_new_udp_proto != 0,
        kcp: reply.support_kcp != 0,
        pure_grp: reply.support_pure_grp != 0,
        xor_key,
    })
}

fn crypt(endpoint: &str, input: &[u8], decrypt: bool) -> io::Result<Vec<u8>> {
    let bytes = endpoint.as_bytes();
    // 5256 derives the public bootstrap key from the base address and port.
    let digest;
    let key = if bytes.len() < 16 {
        digest = openssl::hash::hash(openssl::hash::MessageDigest::md5(), bytes)
            .map_err(io::Error::other)?;
        &digest[..]
    } else {
        &bytes[..16]
    };
    let hex: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
    let mut child = Command::new("openssl")
        .args(["enc", "-rc2-ecb", "-provider", "legacy", "-K"])
        .arg(hex)
        .args(decrypt.then_some("-d"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let written = std::thread::scope(|scope| {
        let mut input_pipe = child.stdin.take().unwrap();
        let write = scope.spawn(move || input_pipe.write_all(input));
        let output = child.wait_with_output();
        write
            .join()
            .map_err(|_| io::Error::other("节点报文交接失败"))??;
        output
    })?;
    if !written.status.success() {
        return Err(io::Error::other("节点控制报文 RC2 转换失败"));
    }
    Ok(written.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        net::{Shutdown, TcpListener},
        sync::mpsc,
    };

    #[test]
    fn node_login_frame_matches_the_5256_encoder() {
        let key = "127.0.0.1:1234";
        let body = serde_json::json!({
            "game_name": "Steam商店",
            "zone_name": "区乗\\\"🙂",
            "max_udp_connections": -1,
        });
        let frame = make_node_frame(key, 1, body.clone()).unwrap();
        let long_key_frame = make_node_frame("198.51.100.100:1234", 1, body).unwrap();
        for (packet, expected) in [
            (
                &frame,
                "92ec5c29d50b86e64ca94143c0ca523a6d78ebb570f587fa65bc46b981c3b1aa",
            ),
            (
                &long_key_frame,
                "f2dfb94d35219647e1d4fbcb7f91c69adfc4fa4a07464842f84a4ba0c4a21bf2",
            ),
        ] {
            let digest: String = openssl::sha::sha256(packet)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            assert_eq!(digest, expected);
        }
        let packet = ProxyPacket::decode(frame.as_slice()).unwrap();
        let cleartext = crypt(key, &packet.body.unwrap(), true).unwrap();
        assert_eq!(
            cleartext,
            [
                // Captured from the 5256 styled writer with these synthetic fields.
                b"{\n   \"game_name\" : \"Steam".as_slice(),
                &[0xc9, 0xcc, 0xb5, 0xea],
                b"\",\n   \"max_udp_connections\" : -1,\n   \"zone_name\" : \"",
                &[0xc7, 0xf8, 0x81],
                br#"\\\\\"?""#,
                b"\n}\n",
            ]
            .concat(),
        );
    }

    #[test]
    fn process_login_requires_supported_session_and_keeps_route_negotiation_separate() {
        for accepted in [true, false] {
            let server = TcpListener::bind("127.0.0.1:0").unwrap();
            let endpoint = server.local_addr().unwrap();
            let fixture = std::thread::spawn(move || {
                let (mut peer, _) = server.accept().unwrap();
                peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let wire = read_frame(&mut peer, 8192).unwrap();
                let packet = ProxyPacket::decode(wire.as_slice()).unwrap();
                let key = endpoint.to_string();
                let body = crypt(&key, &packet.body.unwrap(), true).unwrap();
                let request: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(request["udp_encrypt_on"], 1);
                assert!(request.get("udp_header_extend_size").is_none());
                let reply = make_node_frame(
                    &key,
                    2,
                    serde_json::json!({
                        "result":0, "session_id":123, "udp_encrypt_on":u8::from(accepted),
                        "encrypt_method":"XOR","encrypt_key":"fixture"
                    }),
                )
                .unwrap();
                write_frame(&mut peer, &reply).unwrap();
            });
            let mut grant: RouteGrant = serde_json::from_value(serde_json::json!({
                "node": "127.0.0.1", "port": endpoint.port(), "netask_port": 42001,
                "username": "fixture", "password": "fixture", "game":"fixture",
                "sni":crate::acceleration::SniConfig::default(),
                "node_login": {
                    "game_name":"Game", "zone_id":"zone", "zone_name":"Zone",
                    "server_id":"server", "server_name":"Server",
                    "max_udp_connections":-1, "udp_over_tcp":false
                },
            }))
            .unwrap();
            let pending = PendingNodeConnection::connect(&grant).unwrap();
            let result = pending.login_for(&mut grant, NodeKind::Process);
            assert_eq!(result.is_ok(), accepted);
            assert_eq!(grant.node_session.is_some(), accepted);
            fixture.join().unwrap();
        }
    }

    #[test]
    fn node_login_binds_settings_to_the_authorised_connection() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = server.local_addr().unwrap();
        let key = endpoint.to_string();
        let (server_step, client_wait) = mpsc::sync_channel(0);
        let (client_step, server_wait) = mpsc::sync_channel(0);
        let fixture = std::thread::spawn(move || {
            let (mut peer, _) = server.accept().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let wire = read_frame(&mut peer, 8192).unwrap();
            let request = ProxyPacket::decode(wire.as_slice()).unwrap();
            assert_eq!(request.command, 1);
            let body = crypt(&key, &request.body.unwrap(), true).unwrap();
            let mut body: serde_json::Map<String, serde_json::Value> =
                serde_json::from_slice(&body).unwrap();
            let random = body.remove("rand_data").unwrap();
            assert!(random.as_str().is_some_and(|bytes| {
                bytes.len() <= 99 && bytes.bytes().all(|byte| (1..100).contains(&byte))
            }));
            // Fields captured from the Windows 5256 login builder with synthetic inputs.
            assert_eq!(
                serde_json::Value::Object(body),
                serde_json::json!({
                    "game_id": "fixture-game",
                    "game_name": "Fixture Game",
                    "initiator": "",
                    "is_p2p_game": 1,
                    "max_udp_connections": -1,
                    "need_udp_reconnect": 1,
                    "password": "fixture-authorization-password",
                    "server_id": "fixture-server",
                    "server_name": "Fixture Server",
                    "support_acclink": 0,
                    "support_kcp": 1,
                    "support_pure_grp": 1,
                    "support_quic_extend": 1,
                    "tcp_proxy_encrypt_on": 1,
                    "udp_header_extend_size": 5,
                    "use_new_udp_proto": 1,
                    "username": "fixture-account@10000000000",
                    "zone_id": "fixture-zone",
                    "zone_name": "Fixture Zone",
                })
            );
            let reply = ProxyPacket {
                command: 2,
                reserve: None,
                body: Some(crypt(&key, br#"{"result":0,"session_id":4242,"udp_header_extend_size":5,"udp_over_tcp":1,"use_new_udp_proto":1,"support_kcp":0,"support_pure_grp":1}"#, false).unwrap()),
            };
            write_frame(&mut peer, &reply.encode_to_vec()).unwrap();

            let heartbeat = read_frame(&mut peer, 8192).unwrap();
            let packet = ProxyPacket::decode(heartbeat.as_slice()).unwrap();
            assert_eq!(packet.command, 4);
            let body = crypt(&key, &packet.body.unwrap(), true).unwrap();
            assert!(body.starts_with(b"{\n   \"timestamp\" : "));
            assert!(body.ends_with(b"\n}\n"));
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert!(body["timestamp"].as_i64().is_some());

            let mut updates = Vec::new();
            for (command, body) in [
                (4, body),
                (13, serde_json::json!({"domain_hook": 0})),
                (13, serde_json::json!({"domain_hook": true})),
            ] {
                let packet = make_node_frame(&key, command, body).unwrap();
                write_frame(&mut updates, &packet).unwrap();
            }
            peer.write_all(&updates[..2]).unwrap();
            server_step.send(()).unwrap();
            server_wait.recv_timeout(Duration::from_secs(3)).unwrap();
            peer.write_all(&updates[2..]).unwrap();
            peer.shutdown(Shutdown::Write).unwrap();
            let mut remaining = Vec::new();
            io::Read::read_to_end(&mut peer, &mut remaining).unwrap();
            assert!(remaining.is_empty());
        });
        let mut grant: RouteGrant = serde_json::from_value(serde_json::json!({
            "node": "127.0.0.1", "port": endpoint.port(), "netask_port": 42001,
            "username": "fixture-account@10000000000", "password": "fixture-authorization-password",
            "game": "fixture-game",
            "sni":crate::acceleration::SniConfig::default(),
            "node_login": {
                "game_name": "Fixture Game", "zone_id": "fixture-zone", "zone_name": "Fixture Zone",
                "server_id": "fixture-server", "server_name": "Fixture Server",
                "p2p": true, "max_udp_connections": -1, "udp_over_tcp": false, "new_udp": true,
            },
        }))
        .unwrap();
        let mut connection = connect_node_control(&mut grant).unwrap();
        let session = grant.node_session.unwrap();
        assert_eq!(session.id.get(), 4242);
        assert!(session.domain_hook);
        assert_eq!(session.udp_header_extension, 5);
        assert!(!session.udp_over_tcp);
        assert!(session.new_udp);
        assert!(!session.kcp);
        assert!(session.pure_grp);

        let due = connection.next_heartbeat;
        connection
            .heartbeat_if_due(due - Duration::from_secs(1))
            .unwrap();
        connection.heartbeat_if_due(due).unwrap();
        connection.heartbeat_if_due(due).unwrap();
        assert_eq!(connection.next_heartbeat, due + HEARTBEAT_INTERVAL);
        client_wait.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(connection.read_updates().unwrap().is_empty());
        client_step.send(()).unwrap();
        let mut observed = Vec::new();
        loop {
            match connection.read_updates() {
                Ok(updates) => observed.extend(updates),
                Err(error) => {
                    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
                    break;
                }
            }
        }
        assert_eq!(observed, [false, true]);
        drop(connection);
        fixture.join().unwrap();
    }
}
