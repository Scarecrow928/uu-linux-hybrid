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
pub const MAX_PACKET: usize = 4096;

#[derive(Clone, Copy)]
pub struct Question {
    end: usize,
    kind: u16,
    class: u16,
}

impl Question {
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

    fn hostname(self, packet: &[u8]) -> Option<String> {
        let mut name = String::new();
        let mut pos = HEADER;
        while pos < self.end - 5 {
            let size = usize::from(packet[pos]);
            if !name.is_empty() {
                name.push('.');
            }
            name.push_str(std::str::from_utf8(&packet[pos + 1..pos + 1 + size]).ok()?);
            pos += size + 1;
        }
        crate::steam_probe::valid_host(&name).then_some(name)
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
    if reply.get(..2)? != query.get(..2)?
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

fn host_patterns(rules: &str, resolve_hosts: &str) -> regex::bytes::RegexSet {
    let normalized = resolve_hosts.replace(r"\.", ".");
    let resolve_domains = normalized
        .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '.' && ch != '-')
        .filter(|name| crate::steam_probe::valid_host(name))
        .map(|name| format!("(?i)^{}$", regex::escape(name)));
    let resolve_suffixes = normalized
        .split('_')
        .map(|rule| rule.trim_start_matches(['!', '+', '-']))
        .filter_map(|rule| rule.strip_prefix("*.").or_else(|| rule.strip_prefix(".*.")))
        .filter(|name| crate::steam_probe::valid_host(name))
        .map(|name| format!(r"(?i)^.+\.{}$", regex::escape(name)));
    let patterns = rules
        .split('_')
        .filter_map(|rule| rule.split_whitespace().next())
        .map(|name| name.trim_start_matches(['!', '+']))
        .map(|name| name.split_once(':').map_or(name, |(pattern, _)| pattern))
        .filter(|name| !name.is_empty() && name.len() <= 256)
        .map(|name| format!("(?i)^(?:{name})$"))
        .filter(|pattern| {
            regex::bytes::RegexBuilder::new(pattern)
                .unicode(false)
                .size_limit(256 * 1024)
                .build()
                .is_ok()
        });
    regex::bytes::RegexSetBuilder::new(patterns.chain(resolve_domains).chain(resolve_suffixes))
        .unicode(false)
        .size_limit(4 * 1024 * 1024)
        .build()
        .unwrap_or_else(|_| regex::bytes::RegexSet::empty())
}

pub fn start_engine_gateway(rules: &str, resolve_hosts: &str) -> io::Result<()> {
    let patterns = host_patterns(rules, resolve_hosts);
    let listener = Arc::new(UdpSocket::bind((crate::host_link::PEER, ENGINE_DNS_PORT))?);
    let active = Arc::new(AtomicUsize::new(0));
    thread::spawn(move || {
        let mut buffer = [0; MAX_PACKET];
        while let Ok((size, source)) = listener.recv_from(&mut buffer) {
            let packet = &buffer[..size];
            let Some(question) = Question::parse(packet) else {
                continue;
            };
            if source.ip() != IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))
                || question.kind != 1
                || question.class != 1
            {
                continue;
            }
            let Some(host) = question.hostname(packet) else {
                continue;
            };
            // The prefilter only decides whether to ask the official engine. Actual
            // redirection requires an engine-generated address for the whole QNAME.
            let eligible = patterns.is_empty() || patterns.is_match(host.as_bytes());
            if !eligible || active.load(Ordering::Relaxed) >= 24 {
                if std::env::var_os("UU_HOST_WEB_TRACE").is_some() {
                    eprintln!("DNS 查询走普通解析，已载入 {} 条选择规则。", patterns.len());
                }
                let _ = listener.send_to(&question.reply(packet, &[]), source);
                continue;
            }
            let packet = packet.to_vec();
            let listener = Arc::clone(&listener);
            let active = Arc::clone(&active);
            active.fetch_add(1, Ordering::Relaxed);
            thread::spawn(move || {
                if let Err(error) = serve_engine_query(&listener, &packet, source, question, &host)
                    && std::env::var_os("UU_HOST_WEB_TRACE").is_some()
                {
                    eprintln!("会话 DNS 接入未应答（{error}）");
                }
                active.fetch_sub(1, Ordering::Relaxed);
            });
        }
    });
    Ok(())
}

fn serve_engine_query(
    listener: &UdpSocket,
    packet: &[u8],
    source: std::net::SocketAddr,
    question: Question,
    host: &str,
) -> io::Result<()> {
    let started = std::time::Instant::now();
    let output = crate::tun::route_dns(host)?.wait_with_output()?;
    let answers = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.trim().parse::<Ipv4Addr>().ok())
        .take(32)
        .collect::<Vec<_>>();
    if std::env::var_os("UU_HOST_WEB_TRACE").is_some() {
        eprintln!(
            "会话 DNS 返回 {} 个地址，耗时 {} ms。",
            answers.len(),
            started.elapsed().as_millis()
        );
    }
    if !output.status.success() || answers.is_empty() {
        return Err(io::Error::other("引擎未返回该域名的 DNS 映射"));
    }
    listener.send_to(&question.reply(packet, &answers), source)?;

    Ok(())
}

type AddRoutes = dyn Fn(&BTreeSet<Ipv4Addr>) -> io::Result<()> + Send + Sync;

pub(crate) const SYSTEM_DNS_PORT: u16 = 5536;

pub struct Proxy {
    stop: Arc<AtomicBool>,
    pub port: u16,
}

impl Proxy {
    pub fn start_engine_resolver(resolvers: Vec<IpAddr>, bypass_mark: u32) -> io::Result<Self> {
        let tcp = TcpListener::bind((crate::host_link::HOST, SYSTEM_DNS_PORT))?;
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
        {
            let a = question.query_a(query);
            let engine = SocketAddr::new(crate::host_link::PEER.parse().unwrap(), ENGINE_DNS_PORT);
            let reply = query_udp(engine, &a, self.bypass_mark, Duration::from_millis(2400));
            if let Err(error) = &reply
                && std::env::var_os("UU_HOST_WEB_TRACE").is_some()
            {
                eprintln!("宿主机 DNS 已送往会话；本次未收到映射（{error}）。");
            }
            if let Ok(reply) = reply
                && let Some(addresses) = addresses(&a, &reply)
            {
                add_routes(&addresses)?;
                return Ok(question.reply(query, &addresses.into_iter().collect::<Vec<_>>()));
            }
        }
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
                && reply.get(..2) == query.get(..2)
            {
                return Ok(reply);
            }
        }
        Err(io::Error::other("原系统解析器未返回有效 DNS 应答"))
    }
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
                if forward.add_routes.is_none() && peer.ip().to_string() != crate::host_link::PEER {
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

    fn query(kind: u8) -> Vec<u8> {
        let mut message = vec![0xca, 0xfe, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        message.extend_from_slice(b"\x04test\x07example\x00");
        message.extend_from_slice(&[0, kind, 0, 1]);
        message
    }

    #[test]
    fn accepts_unescaped_dots_in_official_ascii_domain_patterns() {
        let rules = r"!music.nintendo.com 192.0.2.7_!cdn\.accounts\.nintendo\.com 192.0.2.8";
        let patterns = host_patterns(
            rules,
            r"https://launcher.store.epicgames.com,source_+*\.suffix\.example",
        );
        assert!(patterns.is_match(b"MUSIC.NINTENDO.COM"));
        assert!(patterns.is_match(b"cdn.accounts.nintendo.com"));
        assert!(patterns.is_match(b"launcher.store.epicgames.com"));
        assert!(patterns.is_match(b"child.suffix.example"));
        assert!(!patterns.is_match(b"store.epicgames.com"));
        assert!(!patterns.is_match(b"suffix.example"));
        assert!(!patterns.is_match(b"music.nintendo.com.example"));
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
