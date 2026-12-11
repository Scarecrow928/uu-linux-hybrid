use std::{
    io,
    net::{IpAddr, SocketAddr, TcpStream},
    num::NonZeroU16,
    process::Command,
    time::{Duration, Instant},
};

use flate2::{Decompress, FlushDecompress, Status};
use prost::Message;
use rc4::{KeyInit, Rc4, StreamCipher, consts::U16};
use serde::Deserialize;

pub(super) const MAX_LOGIN_REPLY: usize = 64 * 1024;
const MAX_CONFIG_REPLY: usize = 0x00ff_ffff;
const MAX_DECOMPRESSED_REPLY: usize = 20 * 1024 * 1024;

#[derive(Deserialize)]
struct ServerList {
    link: Vec<Node>,
}

#[derive(Deserialize)]
struct Node {
    ip: IpAddr,
    port: NonZeroU16,
}

/// Proto2 Packet from the gacc.proto descriptor embedded in the 5256 executable.
#[derive(Clone, PartialEq, prost::Message)]
pub(super) struct Packet {
    #[prost(int32, required, tag = "1")]
    pub command: i32,
    #[prost(int32, optional, tag = "2")]
    pub context: Option<i32>,
    #[prost(int32, optional, tag = "3")]
    pub version: Option<i32>,
    #[prost(int32, optional, tag = "4")]
    pub reserve: Option<i32>,
    #[prost(int32, optional, tag = "5")]
    pub source: Option<i32>,
    #[prost(string, optional, tag = "6")]
    pub socket_id: Option<String>,
    #[prost(bytes = "vec", optional, tag = "7")]
    pub body: Option<Vec<u8>>,
}

pub fn connect() -> io::Result<TcpStream> {
    let output = Command::new("curl")
        .args([
            "--disable",
            "--silent",
            "--fail",
            "--max-time",
            "8",
            "--max-filesize",
            "65536",
            "https://in-win.uu.163.com/serverlist?reason=normal",
        ])
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other("网易控制节点列表请求失败"));
    }
    let list: ServerList = serde_json::from_slice(&output.stdout)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut error = io::Error::new(io::ErrorKind::NotFound, "网易返回的控制节点列表为空");
    for node in list.link {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "连接控制节点超时"));
        }
        let address = SocketAddr::new(node.ip, node.port.get());
        match TcpStream::connect_timeout(&address, left.min(Duration::from_secs(3))) {
            Ok(stream) => return Ok(stream),
            Err(cause) => error = cause,
        }
    }
    Err(error)
}

/// Public-key portion of a 5256 hello, before optional padding or command framing.
/// The generator serializes (n, e) with little-endian length fields; the
/// session worker removes three leading bytes and the seven-byte exponent field.
pub(super) fn hello_public_key_5256(modulus_be: &[u8; 64]) -> [u8; 65] {
    let mut key = [0; 65];
    key[1..].copy_from_slice(modulus_be);
    key
}

/// Assemble the normal 5256 pre-login hello. The caller supplies the public
/// modulus and the suffix produced for the selected connection configuration.
pub(super) fn hello_packet_5256(modulus_be: &[u8; 64], suffix: &[u8]) -> io::Result<Packet> {
    if !suffix.is_empty()
        && (!(10..=59).contains(&suffix.len()) || suffix.iter().any(|&byte| byte >= 100))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "首包填充格式与样本不符",
        ));
    }
    let mut body = hello_public_key_5256(modulus_be).to_vec();
    body.extend_from_slice(suffix);
    Ok(Packet {
        command: 1,
        reserve: Some(0),
        version: Some(5256),
        body: Some(body),
        ..Packet::default()
    })
}

/// Exchange a pre-login hello on a newly connected control stream. The caller
/// owns the returned session material and must never include it in diagnostics.
fn exchange_hello(stream: &mut TcpStream) -> io::Result<[u8; 16]> {
    use openssl::rsa::{Padding, Rsa};

    let key = Rsa::generate(512).map_err(io::Error::other)?;
    let modulus = key
        .n()
        .to_vec()
        .try_into()
        .map_err(|_| io::Error::other("会话公钥长度异常"))?;
    // The official 5256 desktop client appends 10–59 values below 100 on
    // the normal startup path observed in the isolated client capture.
    let mut padding = [0; 60];
    openssl::rand::rand_bytes(&mut padding).map_err(io::Error::other)?;
    let [length_byte, padding @ ..] = &mut padding;
    let length = 10 + usize::from(*length_byte % 50);
    for byte in &mut padding[..length] {
        *byte %= 100;
    }
    let request = hello_packet_5256(&modulus, &padding[..length])?;
    stream.set_write_timeout(Some(Duration::from_secs(6)))?;
    stream.set_read_timeout(Some(Duration::from_secs(6)))?;
    write_frame(stream, &request.encode_to_vec())?;
    let reply = read_login_reply(stream, &request, MAX_LOGIN_REPLY)?;
    let encrypted = reply
        .body
        .filter(|b| b.len() == key.size() as usize)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "握手应答正文长度异常"))?;
    let mut plaintext = [0; 64];
    let size = key
        .private_decrypt(&encrypted, &mut plaintext, Padding::PKCS1)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "握手应答解密失败"))?;
    plaintext[..size]
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "握手会话密钥长度异常"))
}

pub fn check_hello() -> io::Result<()> {
    let mut stream = connect()?;
    exchange_hello(&mut stream)?;
    Ok(())
}

pub(super) struct Session {
    stream: TcpStream,
    send: Rc4<U16>,
    receive: Rc4<U16>,
    next_context: i32,
}

impl Session {
    pub(super) fn connect() -> io::Result<Self> {
        let mut stream = connect()?;
        let key = exchange_hello(&mut stream)?;
        Ok(Self::from_key(stream, key))
    }

    pub(super) fn from_key(stream: TcpStream, key: [u8; 16]) -> Self {
        Self {
            stream,
            send: Rc4::new(&key.into()),
            receive: Rc4::new(&key.into()),
            next_context: 0,
        }
    }

    pub(super) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.stream.local_addr()
    }

    pub(super) fn is_open(&self) -> bool {
        if self.stream.set_nonblocking(true).is_err() {
            return false;
        }
        // Detect an idle connection closed by the peer without consuming a frame.
        let result = self.stream.peek(&mut [0]);
        self.stream.set_nonblocking(false).is_ok()
            && match result {
                Ok(count) => count > 0,
                Err(error) => error.kind() == io::ErrorKind::WouldBlock,
            }
    }

    pub(super) fn request<T: serde::de::DeserializeOwned>(
        &mut self,
        command: i32,
        value: serde_json::Value,
    ) -> io::Result<T> {
        let context = if command >= 0x10001 {
            let context = self.next_context;
            self.next_context = context.wrapping_add(1);
            Some(context)
        } else {
            None
        };
        let mut body = serde_json::to_vec(&value).map_err(io::Error::other)?;
        self.send.apply_keystream(&mut body);
        let request = Packet {
            command,
            context,
            reserve: Some(0),
            version: Some(5256),
            body: Some(body),
            ..Packet::default()
        };
        write_frame(&mut self.stream, &request.encode_to_vec())?;
        let max_reply = if matches!(command, 0x10003 | 0x10005 | 0x10014) {
            MAX_CONFIG_REPLY
        } else {
            MAX_LOGIN_REPLY
        };
        let reply = read_login_reply(&mut self.stream, &request, max_reply)?;
        let mut body = reply
            .body
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "控制应答缺少正文"))?;
        self.receive.apply_keystream(&mut body);
        if reply.reserve == Some(1) {
            body = inflate_reply(&body)?;
        }
        serde_json::from_slice(&body)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "控制应答格式异常"))
    }
}

fn inflate_reply(body: &[u8]) -> io::Result<Vec<u8>> {
    // 5256 decrypts first, then passes reserve=1 replies to zlib uncompress
    // (0x849c01–0x849ca4). Its output buffer at 0x9d677a is 20 MiB.
    let mut decoded = Vec::with_capacity(MAX_DECOMPRESSED_REPLY);
    let status = Decompress::new(true)
        .decompress_vec(body, &mut decoded, FlushDecompress::Finish)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "网易应答的压缩数据无效"))?;
    if status != Status::StreamEnd {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "网易应答压缩数据不完整或解压后超出接收上限",
        ));
    }
    Ok(decoded)
}

/// Write one serialized LinkSocket payload. The 5256 sender prefixes its byte
/// length at 0x848e27–0x848e49, after command serialization.
pub(super) fn write_frame(writer: &mut impl io::Write, payload: &[u8]) -> io::Result<()> {
    let length = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "控制帧超过协议长度上限"))?;
    writer.write_all(&length.to_be_bytes())?;
    writer.write_all(payload)
}

/// Read one length-prefixed LinkSocket payload, leaving subsequent frames unread.
/// The caller supplies the maximum payload size appropriate for its protocol stage.
pub(super) fn read_frame(reader: &mut impl io::Read, max_payload: usize) -> io::Result<Vec<u8>> {
    let mut prefix = [0; 4];
    reader.read_exact(&mut prefix)?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length > max_payload {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "控制帧超出接收上限",
        ));
    }
    let mut payload = vec![0; length];
    reader.read_exact(&mut payload)?;
    Ok(payload)
}

/// Read a reply on a connection with one outstanding login request.
/// A missing proto2 command decodes to zero in prost, so only positive
/// request commands are accepted before matching the reply.
pub(super) fn read_login_reply(
    reader: &mut impl io::Read,
    request: &Packet,
    max_payload: usize,
) -> io::Result<Packet> {
    if request.command <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "缺少登录请求命令",
        ));
    }
    let bytes = read_frame(reader, max_payload)?;
    let packet = Packet::decode(bytes.as_slice())
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    if packet.command != request.command || packet.context != request.context {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "应答与当前登录请求不匹配",
        ));
    }
    Ok(packet)
}
