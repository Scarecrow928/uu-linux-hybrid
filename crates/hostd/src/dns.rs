use std::{
    collections::BTreeSet,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    os::fd::AsRawFd,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};

use socket2::{Domain, Protocol, Socket, Type};

pub const ENGINE_DNS_PORT: u16 = 5300;
const HEADER: usize = 12;
// UDP discards bytes beyond the receive buffer without setting DNS's TC bit.
// EDNS clients can advertise more than 4096 bytes. Keep the whole datagram.
pub const MAX_PACKET: usize = u16::MAX as usize;

#[derive(Clone, Copy)]
pub struct Question {
    end: usize,
    kind: u16,
    class: u16,
}

impl Question {
    pub fn is_ipv4(self) -> bool {
        self.kind == 1 && self.class == 1
    }

    pub fn parse(packet: &[u8]) -> Option<Self> {
        if packet.len() < HEADER || packet[2] & 0xf8 != 0 || number(packet, 4)? != 1 {
            return None;
        }
        // Match ordinary, uncompressed questions. Other encodings can use the original resolver.
        let mut pos = HEADER;
        loop {
            let len = usize::from(*packet.get(pos)?);
            pos += 1;
            if len == 0 {
                break;
            }
            if len > 63 || pos + len - HEADER > 254 {
                return None;
            }
            pos += len;
        }
        Some(Self {
            end: pos + 4,
            kind: number(packet, pos)?,
            class: number(packet, pos + 2)?,
        })
    }

    pub fn name_is(self, packet: &[u8], labels: &[u8]) -> bool {
        packet[HEADER..self.end - 4].eq_ignore_ascii_case(labels)
    }

    pub fn hostname(self, packet: &[u8]) -> Option<String> {
        let mut name = String::new();
        let mut pos = HEADER;
        while pos < self.end - 5 {
            let size = usize::from(packet[pos]);
            if !name.is_empty() {
                name.push('.');
            }
            let label = std::str::from_utf8(&packet[pos + 1..pos + 1 + size]).ok()?;
            if label.contains('.') {
                return None;
            }
            name.push_str(label);
            pos += size + 1;
        }
        valid_host(&name).then_some(name)
    }

    pub fn candidate(self) -> bool {
        self.class == 1 && matches!(self.kind, 1 | 28 | 64 | 65)
    }

    pub fn query_a(self, packet: &[u8]) -> Vec<u8> {
        let mut message = packet[..self.end].to_vec();
        message[6..12].fill(0);
        message[self.end - 4..self.end - 2].copy_from_slice(&1u16.to_be_bytes());
        message
    }

    pub fn reply(self, packet: &[u8], addresses: &[Ipv4Addr]) -> Vec<u8> {
        let mut reply = packet[..self.end].to_vec();
        reply[2] = 0x80 | (packet[2] & 1);
        reply[3] = 0x80;
        reply[6..12].fill(0);
        if self.kind == 1 {
            reply[6..8].copy_from_slice(&(addresses.len() as u16).to_be_bytes());
            for addr in addresses {
                // Compress the owner name to the original question. Short TTLs limit stale
                // synthetic addresses after the user ends or switches sessions.
                reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 2, 0, 4]);
                reply.extend_from_slice(&addr.octets());
            }
        }
        reply
    }
}

fn number(packet: &[u8], pos: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        packet.get(pos..pos + 2)?.try_into().ok()?,
    ))
}

fn name_end(packet: &[u8], mut pos: usize) -> Option<usize> {
    let start = pos;
    loop {
        let size = usize::from(*packet.get(pos)?);
        match size {
            0 => return Some(pos + 1),
            1..=63 if pos - start < 256 => pos += size + 1,
            192..=255 if pos + 1 < packet.len() => return Some(pos + 2),
            _ => return None,
        }
    }
}

pub fn addresses(query: &[u8], reply: &[u8]) -> Option<BTreeSet<Ipv4Addr>> {
    let question = Question::parse(query)?;
    if !valid_response(query, reply)
        || reply[2] & 0xfa != 0x80
        || reply[3] & 0x0f != 0
        || number(reply, 4)? != 1
        || !reply
            .get(HEADER..question.end)?
            .eq_ignore_ascii_case(&query[HEADER..question.end])
    {
        return None;
    }
    let count = number(reply, 6)?;
    if count == 0 || count > 32 {
        return None;
    }
    let mut pos = question.end;
    let mut answers = BTreeSet::new();
    for _ in 0..count {
        let owner = pos;
        pos = name_end(reply, pos)?;
        let len = usize::from(number(reply, pos + 8)?);
        let is_v4 = number(reply, pos)? == 1 && number(reply, pos + 2)? == 1 && len == 4;
        pos += 10;
        let data = reply.get(pos..pos + len)?;
        if is_v4
            && (reply.get(owner..owner + 2)? == [0xc0, 0x0c]
                || reply
                    .get(owner..owner + question.end - HEADER - 4)?
                    .eq_ignore_ascii_case(&query[HEADER..question.end - 4]))
        {
            let bytes: [u8; 4] = data.try_into().ok()?;
            let ip = Ipv4Addr::from(bytes);
            if !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_broadcast()
                && !ip.is_link_local()
            {
                answers.insert(ip);
            }
        }
        pos += len;
    }
    (!answers.is_empty()).then_some(answers)
}

pub fn valid_host(host: &str) -> bool {
    if host.len() > 253 || !host.contains('.') || host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && label
                .as_bytes()
                .last()
                .is_some_and(u8::is_ascii_alphanumeric)
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    }) && host.as_bytes().last().is_some_and(u8::is_ascii_alphabetic)
}
pub const SYSTEM_DNS_PORT: u16 = 5536;

type AddRoutes = dyn Fn(&BTreeSet<Ipv4Addr>) -> io::Result<()> + Send + Sync;

pub struct Proxy {
    stop: Arc<AtomicBool>,
    pub port: u16,
}

impl Proxy {
    pub fn start_engine_resolver(resolvers: Vec<IpAddr>, bypass_mark: u32) -> io::Result<Self> {
        let tcp = TcpListener::bind((crate::HOST, SYSTEM_DNS_PORT))?;
        tcp.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let forward = Arc::new(Forward {
            resolvers,
            bypass_mark,
            add_routes: None,
            active: AtomicUsize::new(0),
        });
        let running = stop.clone();
        thread::spawn(move || serve_tcp(tcp, running, forward));
        Ok(Self {
            stop,
            port: SYSTEM_DNS_PORT,
        })
    }

    pub fn start(
        resolvers: Vec<IpAddr>,
        bypass_mark: u32,
        add_routes: Arc<AddRoutes>,
    ) -> io::Result<Self> {
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = udp.local_addr()?.port();
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
        let mut listeners = vec![(udp, tcp)];
        if resolvers.iter().any(IpAddr::is_ipv6) {
            listeners.push((
                UdpSocket::bind((std::net::Ipv6Addr::LOCALHOST, port))?,
                TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, port))?,
            ));
        }

        let stop = Arc::new(AtomicBool::new(false));
        let forward = Arc::new(Forward {
            resolvers,
            bypass_mark,
            add_routes: Some(add_routes),
            active: AtomicUsize::new(0),
        });
        for (udp, tcp) in listeners {
            udp.set_read_timeout(Some(Duration::from_millis(120)))?;
            tcp.set_nonblocking(true)?;
            let (udp_stop, tcp_stop) = (stop.clone(), stop.clone());
            let (udp_forward, tcp_forward) = (forward.clone(), forward.clone());
            thread::spawn(move || serve_udp(Arc::new(udp), udp_stop, udp_forward));
            thread::spawn(move || serve_tcp(tcp, tcp_stop, tcp_forward));
        }
        Ok(Self { stop, port })
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

struct Forward {
    resolvers: Vec<IpAddr>,
    bypass_mark: u32,
    add_routes: Option<Arc<AddRoutes>>,
    active: AtomicUsize,
}

impl Forward {
    fn slot(self: &Arc<Self>) -> Option<Slot> {
        let reserved = self
            .active
            .try_update(Ordering::AcqRel, Ordering::Relaxed, |count| {
                (count < 32).then_some(count + 1)
            })
            .is_ok();
        reserved.then(|| Slot(self.clone()))
    }

    fn query(&self, query: &[u8], tcp: bool) -> io::Result<Vec<u8>> {
        if let Some(add_routes) = &self.add_routes
            && let Some(question) = Question::parse(query).filter(|q| q.candidate())
            // The engine gateway ignores names that cannot be passed to dig.
            // Forward them directly instead of waiting for an engine timeout.
            && question.hostname(query).is_some()
        {
            let a = question.query_a(query);
            let engine = SocketAddr::new(crate::PEER.parse().unwrap(), ENGINE_DNS_PORT);
            let reply = query_udp(engine, &a, self.bypass_mark, Duration::from_millis(2400));
            if let Ok(ref packet) = reply
                && valid_response(&a, packet)
                && retryable(packet)
            {
                return Ok(server_failure(query));
            }
            if let Ok(reply) = reply
                && let Some(addresses) = addresses(&a, &reply)
            {
                add_routes(&addresses)?;
                return Ok(question.reply(query, &addresses.into_iter().collect::<Vec<_>>()));
            }
        }
        let mut failure = None;
        for server in &self.resolvers {
            let endpoint = SocketAddr::new(*server, 53);
            let result = if tcp && self.add_routes.is_some() {
                query_tcp(endpoint, query, self.bypass_mark)
            } else {
                let udp = query_udp(
                    endpoint,
                    query,
                    self.bypass_mark,
                    Duration::from_millis(1200),
                );
                if tcp
                    && udp
                        .as_ref()
                        .is_ok_and(|reply| reply.get(2).is_some_and(|flag| flag & 2 != 0))
                {
                    query_tcp(endpoint, query, self.bypass_mark)
                } else {
                    udp
                }
            };
            if let Ok(reply) = result
                && valid_response(query, &reply)
            {
                if retryable(&reply) {
                    failure = Some(reply);
                    continue;
                }
                return Ok(reply);
            }
        }
        failure.ok_or_else(|| io::Error::other("原系统解析器未返回有效 DNS 应答"))
    }
}

fn valid_response(query: &[u8], reply: &[u8]) -> bool {
    reply.len() >= HEADER && reply[2] & 0x80 != 0 && reply.get(..2) == query.get(..2)
}
fn retryable(reply: &[u8]) -> bool {
    matches!(reply[3] & 15, 2 | 5)
}

struct Slot(Arc<Forward>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Release);
    }
}

fn serve_udp(listener: Arc<UdpSocket>, stop: Arc<AtomicBool>, forward: Arc<Forward>) {
    let mut buffer = [0; MAX_PACKET];
    while !stop.load(Ordering::Acquire) {
        let Ok((size, peer)) = listener.recv_from(&mut buffer) else {
            continue;
        };
        let packet = buffer[..size].to_vec();
        if let Some(slot) = forward.slot() {
            let listener = listener.clone();
            thread::spawn(move || {
                let reply = slot
                    .0
                    .query(&packet, false)
                    .unwrap_or_else(|_| server_failure(&packet));
                let _ = listener.send_to(&reply, peer);
            });
        } else {
            let _ = listener.send_to(&server_failure(&packet), peer);
        }
    }
}

fn serve_tcp(listener: TcpListener, stop: Arc<AtomicBool>, forward: Arc<Forward>) {
    while !stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((mut stream, peer)) => {
                if forward.add_routes.is_none() && peer.ip().to_string() != crate::PEER {
                    continue;
                }
                if let Some(slot) = forward.slot() {
                    thread::spawn(move || {
                        let _ = tcp_connection(&mut stream, &slot.0);
                    });
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(25));
            }
            Err(_) => break,
        }
    }
}

fn tcp_connection(stream: &mut TcpStream, forward: &Forward) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    while let Ok(packet) = read_tcp_message(stream) {
        let reply = forward
            .query(&packet, true)
            .unwrap_or_else(|_| server_failure(&packet));
        write_tcp_message(stream, &reply)?;
    }
    Ok(())
}

fn read_tcp_message(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let mut length = [0; 2];
    stream.read_exact(&mut length)?;
    let length = usize::from(u16::from_be_bytes(length));
    if length == 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut data = vec![0; length];
    stream.read_exact(&mut data)?;
    Ok(data)
}

fn write_tcp_message(stream: &mut TcpStream, message: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let len = u16::try_from(message.len()).map_err(io::Error::other)?;
    stream.write_all(&len.to_be_bytes())?;
    stream.write_all(message)
}

fn server_failure(query: &[u8]) -> Vec<u8> {
    let mut reply = query[..query.len().min(HEADER)].to_vec();
    if reply.len() == HEADER {
        reply[2] = 0x80 | (query[2] & 1);
        reply[3] = 0x82;
        reply[4..].fill(0);
    }
    reply
}

fn marked_socket(
    endpoint: SocketAddr,
    kind: Type,
    protocol: Protocol,
    mark: u32,
) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(endpoint), kind, Some(protocol))?;
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&mark as *const u32).cast(),
            std::mem::size_of_val(&mark) as libc::socklen_t,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(socket)
}

fn query_udp(
    server: SocketAddr,
    query: &[u8],
    mark: u32,
    timeout: Duration,
) -> io::Result<Vec<u8>> {
    let socket = marked_socket(server, Type::DGRAM, Protocol::UDP, mark)?;
    let socket = UdpSocket::from(socket);
    socket.set_read_timeout(Some(timeout))?;
    socket.connect(server)?;
    socket.send(query)?;
    let mut reply = vec![0; MAX_PACKET];
    let size = socket.recv(&mut reply)?;
    reply.truncate(size);
    Ok(reply)
}

fn query_tcp(server: SocketAddr, query: &[u8], mark: u32) -> io::Result<Vec<u8>> {
    let socket = marked_socket(server, Type::STREAM, Protocol::TCP, mark)?;
    let timeout = Duration::from_millis(1200);
    socket.connect_timeout(&server.into(), timeout)?;
    let mut stream = TcpStream::from(socket);
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    write_tcp_message(&mut stream, query)?;
    read_tcp_message(&mut stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_only_transient_resolver_errors() {
        let q = query(1);
        let mut r = Question::parse(&q).unwrap().reply(&q, &[]);
        for code in [0, 2, 3, 5] {
            r[3] = 0x80 | code;
            assert!(valid_response(&q, &r));
            assert_eq!(retryable(&r), matches!(code, 2 | 5));
        }
        assert!(!valid_response(&q, &q));
        assert!(!valid_response(&q, &r[..4]));
    }

    fn query(kind: u8) -> Vec<u8> {
        let mut message = vec![0xca, 0xfe, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        message.extend_from_slice(b"\x04test\x07example\x00");
        message.extend_from_slice(&[0, kind, 0, 1]);
        message
    }
    #[test]
    fn a_literal_dot_inside_a_label_is_not_a_domain_separator() {
        let mut packet = query(1);
        packet[HEADER] = 12;
        packet[HEADER + 5] = b'.';
        assert!(
            Question::parse(&packet)
                .unwrap()
                .hostname(&packet)
                .is_none()
        );
    }

    #[test]
    fn accepts_only_the_engine_answer_for_the_current_question() {
        let query = query(1);
        let parsed = Question::parse(&query).unwrap();
        let ip = Ipv4Addr::new(198, 51, 100, 4);
        let reply = parsed.reply(&query, &[ip]);
        assert_eq!(addresses(&query, &reply), Some(BTreeSet::from([ip])));
        let mut foreign = reply.clone();
        foreign[13] = b'b';
        assert!(addresses(&query, &foreign).is_none());
        assert!(addresses(&query, &reply[..reply.len() - 1]).is_none());
    }

    #[test]
    fn matching_ipv6_and_service_questions_can_be_answered_without_ipv6_escape() {
        for kind in [28, 64, 65] {
            let query = query(kind);
            let parsed = Question::parse(&query).unwrap();
            assert!(parsed.candidate());
            let a = parsed.query_a(&query);
            assert_eq!(a[parsed.end - 3], 1);
            let reply = parsed.reply(&query, &[Ipv4Addr::new(198, 51, 100, 4)]);
            assert_eq!(&reply[6..8], &[0, 0]);
            assert_eq!(&reply[HEADER..], &query[HEADER..]);
        }
    }
}
