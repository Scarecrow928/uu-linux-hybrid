use std::{
    collections::BTreeSet,
    ffi::{CStr, CString},
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Seek, Write},
    net::{Ipv4Addr, TcpListener, UdpSocket},
    os::fd::{AsRawFd, RawFd},
    process::{Child, Command, Output, Stdio},
    sync::mpsc::{self, Receiver, TryRecvError},
    thread,
    time::{Duration, Instant},
};

use uu_linux_hybrid::control::{NodeControl, NodeRejection, RouteGrant};

use crate::{
    chromium_probe,
    steam_probe::{
        Client as SteamClient, HOST, NODE_CONTROL_ENDED, NODE_CONTROL_START_FAILED,
        NODE_CONTROL_START_REJECTED, UPLINK,
    },
    wine::Client,
};

pub(crate) struct Tun {
    pub(crate) name: String,
    packets: File,
}

impl Tun {
    pub(crate) fn create() -> io::Result<Self> {
        let packets = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")?;
        // Linux ifreq is a C union. Unused bytes are zero and the kernel writes the name.
        let mut config: libc::ifreq = unsafe { std::mem::zeroed() };
        config.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
        let result = unsafe { libc::ioctl(packets.as_raw_fd(), libc::TUNSETIFF, &mut config) };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        let name = unsafe { CStr::from_ptr(config.ifr_name.as_ptr()) }
            .to_str()
            .map_err(io::Error::other)?
            .to_owned();
        Ok(Self { name, packets })
    }

    pub(crate) fn receive(&mut self, packet: &mut [u8]) -> io::Result<usize> {
        self.packets.read(packet)
    }

    fn index(&self) -> io::Result<u32> {
        let name = CString::new(self.name.as_str())?;
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(index)
    }

    pub(crate) fn inject(&mut self, packet: &[u8]) -> io::Result<()> {
        if self.packets.write(packet)? != packet.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "TUN 未写入完整 IP 包",
            ));
        }
        Ok(())
    }
}

pub fn check() -> Result<(), Box<dyn std::error::Error>> {
    isolated("--route-tun-fixture", "8s")
}

pub fn check_bridge() -> Result<(), Box<dyn std::error::Error>> {
    isolated("--route-bridge-fixture", "44s")
}

fn isolated(fixture: &str, limit: &str) -> Result<(), Box<dyn std::error::Error>> {
    let status = isolated_command(fixture, limit)?.status()?;
    if !status.success() {
        return Err(format!("隔离 TUN 自检失败（{status}）").into());
    }
    Ok(())
}

pub enum OfflineCheck {
    Tun,
    Bridge,
}

pub fn diagnose(check: OfflineCheck) -> Result<(), String> {
    File::options()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .map_err(|error| format!("无法打开 /dev/net/tun（{error}）。"))?;
    let (fixture, limit) = match check {
        OfflineCheck::Tun => ("--route-tun-fixture", "8s"),
        OfflineCheck::Bridge => ("--route-bridge-fixture", "44s"),
    };
    let output = isolated_command(fixture, limit)
        .and_then(|mut command| command.output())
        .map_err(|error| format!("无法运行隔离网络检测（{error}）。"))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let reason = if output.status.code() == Some(124) {
        "等待网络样本收发超时"
    } else if stderr.contains("unshare:") {
        "无法创建用户或网络命名空间，请检查系统的非特权命名空间设置"
    } else if stderr.contains("Operation not permitted") || stderr.contains("PermissionDenied") {
        "命名空间内创建或配置 TUN 失败，请检查网卡设备权限"
    } else if matches!(check, OfflineCheck::Bridge) {
        "Wine 路由引擎启动、本地 HTTP 转发或停止未通过"
    } else {
        "隔离 TUN 样本收发未通过"
    };
    Err(format!("{reason}（{}）。", output.status))
}

fn isolated_command(fixture: &str, limit: &str) -> io::Result<Command> {
    let isolation = fs::read_link("/proc/self/ns/net")?;
    let mut command = Command::new("timeout");
    command
        .args([
            "-k",
            "1s",
            limit,
            "unshare",
            "--user",
            "--map-root-user",
            "--net",
            "--",
        ])
        .arg(std::env::current_exe()?)
        .arg(fixture)
        .env("UU_TUN_PARENT_NETNS", isolation);
    Ok(command)
}

pub(crate) fn require_isolation() -> Result<(), Box<dyn std::error::Error>> {
    let parent =
        std::env::var_os("UU_TUN_PARENT_NETNS").ok_or("TUN 流量自检需要独立网络命名空间")?;
    if fs::read_link("/proc/self/ns/net")?.as_os_str() == parent {
        return Err("TUN 流量自检需要独立网络命名空间".into());
    }
    Ok(())
}

pub fn echo_fixture() -> Result<(), Box<dyn std::error::Error>> {
    require_isolation()?;
    let mut tun = Tun::create()?;
    for args in [
        ["addr", "add", "192.0.2.1/24", "dev", &tun.name],
        ["link", "set", "dev", &tun.name, "up"],
    ] {
        if !Command::new("ip").args(args).status()?.success() {
            return Err("无法配置隔离 TUN 网卡".into());
        }
    }

    let app = UdpSocket::bind("192.0.2.1:0")?;
    app.connect("192.0.2.2:42000")?;
    app.set_read_timeout(Some(Duration::from_secs(2)))?;
    let payload = b"uu-linux-hybrid TUN fixture";
    app.send(payload)?;
    let mut packet = [0; 1500];
    loop {
        let size = tun.receive(&mut packet)?;
        let frame = &mut packet[..size];
        if size != 28 + payload.len()
            || frame[0] != 0x45
            || frame[9] != 17
            || frame[12..20] != [192, 0, 2, 1, 192, 0, 2, 2]
            || frame[22..24] != 42000_u16.to_be_bytes()
            || &frame[28..] != payload
        {
            continue;
        }
        // Reversing source and destination preserves the IP and UDP checksums.
        for index in 12..16 {
            frame.swap(index, index + 4);
        }
        frame.swap(20, 22);
        frame.swap(21, 23);
        tun.inject(frame)?;
        break;
    }
    let mut reply = [0; 256];
    let size = app.recv(&mut reply)?;
    if &reply[..size] != payload {
        return Err("TUN 应答数据不匹配".into());
    }
    let name = CString::new(tun.name.as_str())?;
    drop(tun);
    if unsafe { libc::if_nametoindex(name.as_ptr()) } != 0 {
        return Err("关闭描述符后 TUN 网卡仍存在".into());
    }
    println!("隔离 Linux TUN IPv4/UDP 双向收发通过，网卡已释放。");
    Ok(())
}

pub(crate) const BRIDGE_ADDRESS: &str = "172.19.84.237/24";
pub(crate) const BRIDGE_IP: &str = "172.19.84.237";
const PROBE_DNS: &str = "192.0.2.53";
const ORIGIN_IP: &str = "198.51.100.9";
const ORIGIN_PORT: u16 = 42000;
const ORIGIN_BODY: &str = "uu-linux-hybrid route bridge";

pub fn bridge_fixture() -> Result<(), Box<dyn std::error::Error>> {
    run_bridge(None, SteamClient::Curl, None, false)
}

pub(crate) fn steam_bridge(
    grant: &RouteGrant,
    client: SteamClient,
) -> Result<(), Box<dyn std::error::Error>> {
    run_bridge(Some(grant), client, None, false)
}

enum RouteCommand {
    Probe(String),
    Counters,
}

pub fn serve_route(
    grant: &RouteGrant,
    mut input: impl BufRead + Send + 'static,
    host_connected: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let (commands, receiver) = mpsc::sync_channel(1);
    thread::spawn(move || {
        while let Ok(command) = crate::steam_probe::read_command(&mut input) {
            let request = if command == "counters" {
                RouteCommand::Counters
            } else if let Some(host) = command
                .strip_prefix("probe ")
                .filter(|host| crate::steam_probe::valid_host(host))
            {
                RouteCommand::Probe(host.to_owned())
            } else {
                break;
            };
            if commands.send(request).is_err() {
                break;
            }
        }
    });
    run_bridge(
        Some(grant),
        SteamClient::Curl,
        Some(receiver),
        host_connected,
    )
}

fn run_bridge(
    grant: Option<&RouteGrant>,
    client: SteamClient,
    commands: Option<Receiver<RouteCommand>>,
    host_connected: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    require_isolation()?;
    let mut tun = Tun::create()?;
    ip(&["link", "set", "dev", "lo", "up"])?;
    ip(&["link", "set", "dev", &tun.name, "up"])?;
    let mut authorised_grant = grant.filter(|grant| grant.node_login.is_some()).cloned();
    let mut node_control = None;
    let (server, _dns_sink) = if let Some(grant) = authorised_grant.as_ref().or(grant) {
        configure_route(&tun, grant)?;
        (None, Some(UdpSocket::bind((PROBE_DNS, 53))?))
    } else {
        configure_fixture_route(&tun)?;
        let origin = TcpListener::bind((ORIGIN_IP, ORIGIN_PORT))?;
        (Some(thread::spawn(move || respond(origin))), None)
    };
    if let Some(grant) = authorised_grant.as_mut() {
        match uu_linux_hybrid::control::connect_node_control(grant) {
            Ok(control) => node_control = Some(control),
            Err(error) => {
                if commands.is_some() {
                    if let Some(rejection) = error
                        .get_ref()
                        .and_then(|cause| cause.downcast_ref::<NodeRejection>())
                    {
                        let reason = rejection.error_code.map_or_else(
                            || rejection.result.to_string(),
                            |code| format!("{} {code}", rejection.result),
                        );
                        println!("{NODE_CONTROL_START_REJECTED}{reason}");
                    } else {
                        println!("{NODE_CONTROL_START_FAILED}");
                    }
                }
                return Err(format!("节点控制授权失败（{error}）").into());
            }
        }
        eprintln!("节点控制授权已完成，已取得路由会话参数。");
    }
    let grant = authorised_grant.as_ref().or(grant);
    if host_connected {
        crate::host_link::configure_peer()?;
        crate::host_link::forward_to_tun(&tun.name)?;
        let grant = grant.expect("host mode requires a route grant");
        if !grant.resolve_hosts.is_empty() {
            crate::host_link::configure_engine_resolver()?;
        }
        crate::host_dns::start_engine_gateway(&grant.sni_hosts, &grant.resolve_hosts)?;
    }
    let bridge = UdpSocket::bind("127.0.0.1:0")?;
    let mut probe = Client::new()?.route_probe(bridge.local_addr()?.port(), tun.index()?, grant)?;
    let persistent = commands.is_some();
    let result = exchange(
        &mut tun,
        &bridge,
        &mut probe.child,
        grant.map(|grant| grant.node),
        client,
        commands,
        node_control.as_mut(),
    );
    if result.is_err() {
        let _ = probe.child.kill();
    }
    let status = probe.child.wait()?;
    drop(node_control);
    probe.log.rewind()?;
    let mut report = String::new();
    probe.log.read_to_string(&mut report)?;
    if grant.is_none() {
        print!("{report}");
    } else {
        for line in report.lines().map(str::trim_end) {
            if matches!(
                line,
                "tcp_route=direct"
                    | "tcp_route=proxy"
                    | "tcp_route=tproxy"
                    | "netask=connected"
                    | "relay_login=accepted"
                    | "relay_login=rejected"
                    | "relay_handshake=invalid"
                    | "relay_handshake=connect_error"
                    | "relay_handshake=read_error"
                    | "relay_transport=init_error"
                    | "relay_transport=sni"
                    | "dns_capture=failed"
                    | "dns_capture=ready"
                    | "dns_rule=invalid"
                    | "dns_rule=matched"
                    | "dns_resolution=destination_missing"
                    | "dns_resolution=local"
                    | "dns_resolution=remote"
                    | "dns_resolution=remote_pending"
                    | "dns_transport=received"
                    | "domain_hook=enabled"
                    | "domain_hook=disabled"
                    | "tun_adapter=received_syn"
            ) || [
                "start_result=",
                "stop_result=",
                "adapter_setup_failed=",
                "load_error=",
            ]
            .iter()
            .any(|prefix| {
                line.strip_prefix(prefix)
                    .is_some_and(|code| code.parse::<i32>().is_ok())
            }) {
                println!("{line}");
            }
        }
    }
    let (injected, page) = result?;
    if !status.success()
        || !report
            .lines()
            .any(|line| line.trim_end() == "start_result=0")
        || !report
            .lines()
            .any(|line| line.trim_end() == "stop_result=0")
        || (!persistent && injected == 0)
    {
        return Err("官方路由引擎的隔离启动、回注或停止检查未通过".into());
    }
    if let Some(server) = server {
        server.join().map_err(|_| "本地测试源站异常退出")??;
        println!(
            "本地 HTTP 请求与应答均已通过 Linux TUN 和官方路由 DLL。回注 {injected} 个 IP 包，引擎已停止。"
        );
    } else if persistent {
        println!("forwarded_packets={injected}");
    } else if let Some(page) = page {
        println!("{page}。隔离网络仅能经 UU 节点访问公网，回注 {injected} 个 IP 包，引擎已停止。");
    }
    Ok(())
}

fn exchange(
    tun: &mut Tun,
    bridge: &UdpSocket,
    child: &mut Child,
    node: Option<Ipv4Addr>,
    client: SteamClient,
    commands: Option<Receiver<RouteCommand>>,
    mut node_control: Option<&mut NodeControl>,
) -> io::Result<(usize, Option<String>)> {
    enum Stage {
        Dns(Ipv4Addr),
        Http,
        Chromium,
    }

    let mut packet = [0; 65_507];
    let mut session = None;
    let mut submitted = 0;
    let mut injected = 0;
    let mut app: Option<(Child, Stage)> = None;
    let mut outcome = None;
    let mut engine_ready = node.is_none();
    let mut announced = false;
    let mut stopping = false;
    let mut requested = commands.is_none();
    let mut host = HOST.to_owned();
    let mut probe_injected = 0;
    let mut control_failure: Option<(io::Error, Instant)> = None;
    let deadline = Instant::now() + Duration::from_secs(38);
    let mut fds = [
        poll_fd(bridge.as_raw_fd()),
        poll_fd(tun.packets.as_raw_fd()),
        poll_fd(node_control.as_deref().map_or(-1, AsRawFd::as_raw_fd)),
    ];
    let result = (|| {
        while child.try_wait()?.is_none() {
            if !stopping && !announced && Instant::now() >= deadline {
                return Err(io::Error::other("官方路由引擎联测超时"));
            }
            if control_failure
                .as_ref()
                .is_some_and(|(_, stop_at)| Instant::now() >= *stop_at)
            {
                break;
            }
            if let Some(commands) = &commands {
                if engine_ready && session.is_some() && !announced && !stopping {
                    println!("session_ready");
                    announced = true;
                }
                match commands.try_recv() {
                    Ok(RouteCommand::Counters) => println!("packets={submitted} {injected}"),
                    Ok(RouteCommand::Probe(domain)) if app.is_none() && !stopping => {
                        host = domain;
                        requested = true;
                        probe_injected = injected;
                    }
                    Ok(_) => {}
                    Err(TryRecvError::Disconnected) if !stopping => {
                        stopping = true;
                        drop(child.stdin.take());
                    }
                    Err(_) => {}
                }
            }
            if let Some((request, _)) = app.as_mut()
                && request.try_wait()?.is_some()
            {
                let (request, stage) = app.take().unwrap();
                let response = request.wait_with_output()?;
                if stopping {
                    continue;
                }
                match stage {
                    Stage::Dns(node) => match route_destination(
                        tun,
                        response,
                        node,
                        if commands.is_some() {
                            SteamClient::Chromium
                        } else {
                            client
                        },
                    )
                    .and_then(|destination| match client {
                        SteamClient::Curl => Ok((route_curl(&host, &destination)?, Stage::Http)),
                        SteamClient::Chromium => {
                            Ok((chromium_probe::start(&destination)?, Stage::Chromium))
                        }
                    }) {
                        Ok(request) => app = Some(request),
                        Err(error) => {
                            if commands.is_some() {
                                println!("probe_error {error}");
                            } else {
                                outcome = Some(Err(error));
                                drop(child.stdin.take());
                            }
                        }
                    },
                    Stage::Http => {
                        let result = check_curl(response, node.is_some());
                        if commands.is_some() {
                            match result {
                                Ok(Some(code)) if injected > probe_injected => {
                                    println!("probe_ok {code} {}", injected - probe_injected);
                                }
                                Ok(_) => println!("probe_error 未观察到本次请求的 TUN 回包"),
                                Err(error) => println!("probe_error {error}"),
                            }
                        } else {
                            outcome = Some(result.map(|code| {
                                code.map(|code| format!("Steam 社区 HTTPS {code}，证书校验通过"))
                            }));
                            drop(child.stdin.take());
                        }
                    }
                    Stage::Chromium => {
                        outcome = Some(if response.status.success() {
                            Ok(Some(
                                String::from_utf8_lossy(&response.stdout)
                                    .trim_end()
                                    .to_owned(),
                            ))
                        } else {
                            Err(io::Error::other("Chromium 联测未通过"))
                        });
                        drop(child.stdin.take());
                    }
                }
            }
            if stopping || child.stdin.is_none() {
                fds[2].fd = -1;
            }
            if stopping {
                fds[1].fd = -1;
            }
            wait_readable(&mut fds, 60)?;
            if fds[2].fd >= 0
                && let Some(control) = node_control.as_deref_mut()
                && let Some(input) = child.stdin.as_mut()
            {
                let updates = if fds[2].revents == 0 {
                    Ok(Vec::new())
                } else {
                    control.read_updates()
                };
                match updates.and_then(|updates| {
                    control.heartbeat_if_due(Instant::now())?;
                    Ok(updates)
                }) {
                    Ok(updates) => {
                        for enabled in updates {
                            input.write_all(&[b'0' + u8::from(enabled)])?;
                        }
                    }
                    Err(error) => {
                        println!("{NODE_CONTROL_ENDED}");
                        control_failure = Some((
                            io::Error::new(error.kind(), format!("节点控制连接已结束（{error}）")),
                            Instant::now() + Duration::from_secs(4),
                        ));
                        stopping = true;
                        drop(child.stdin.take());
                    }
                }
            }
            if fds[0].revents & libc::POLLIN != 0 {
                let (size, peer) = bridge.recv_from(&mut packet)?;
                let message = &packet[..size];
                match message {
                    [operation @ (b'A' | b'D'), 172, 19, 84, 237, 24] => {
                        let command = if *operation == b'A' { "replace" } else { "del" };
                        let ok = ip(&["addr", command, BRIDGE_ADDRESS, "dev", &tun.name]).is_ok();
                        bridge.send_to(&[u8::from(ok)], peer)?;
                    }
                    b"S" if session.is_none() => session = Some(peer),
                    b"R" if node.is_some() => engine_ready = true,
                    [b'F', reply @ ..] if node.is_some() => tun.inject(reply)?,
                    [first, ..]
                        if Some(peer) == session && (first >> 4 == 4 || first >> 4 == 6) =>
                    {
                        tun.inject(message)?;
                        injected += 1;
                    }
                    _ => {}
                }
            }
            if engine_ready && session.is_some() && app.is_none() && requested && !stopping {
                requested = false;
                app = Some(match node {
                    Some(node) => (route_dns(&host)?, Stage::Dns(node)),
                    None => (fixture_curl()?, Stage::Http),
                });
            }
            if !stopping && fds[1].revents & libc::POLLIN != 0 {
                let size = tun.receive(&mut packet)?;
                if let Some(peer) = session {
                    bridge.send_to(&packet[..size], peer)?;
                    submitted += 1;
                }
            }
        }
        if let Some((error, _)) = control_failure {
            return Err(error);
        }
        if stopping && announced {
            return Ok((injected, None));
        }
        let http =
            outcome.ok_or_else(|| io::Error::other("官方路由引擎在客户端联测结束前退出"))??;
        Ok((injected, http))
    })();
    if let Some((mut app, stage)) = app {
        if matches!(stage, Stage::Chromium) {
            unsafe { libc::kill(-(app.id() as i32), libc::SIGKILL) };
        }
        let _ = app.kill();
        let _ = app.wait();
    }
    result
}

fn check_curl(output: Output, steam: bool) -> io::Result<Option<u16>> {
    if steam {
        let stats = String::from_utf8_lossy(&output.stdout);
        let mut fields = stats.split_whitespace();
        let code: u16 = fields
            .next()
            .and_then(|code| code.parse().ok())
            .unwrap_or(0);
        let verified = fields.next() == Some("0");
        let size = fields
            .next()
            .and_then(|size| size.parse::<u64>().ok())
            .unwrap_or(0);
        if output.status.success() && (200..300).contains(&code) && verified && size > 0 {
            return Ok(Some(code));
        }
        return Err(io::Error::other(format!(
            "HTTPS 联测未通过（HTTP {code:03}，curl {}）",
            output.status
        )));
    }
    if !output.status.success() || output.stdout != ORIGIN_BODY.as_bytes() {
        return Err(io::Error::other(format!(
            "curl 未在官方路由引擎后读到测试源站的应答（{}）",
            output.status
        )));
    }
    Ok(None)
}

fn configure_route(tun: &Tun, grant: &RouteGrant) -> io::Result<()> {
    let relays = route_sni_relays(&grant.sni_hosts);
    let [offset, extension, update] = grant.sni_ports;
    let sni_ports: BTreeSet<u16> = [443 + offset, extension, update]
        .into_iter()
        .filter_map(|port| u16::try_from(port).ok())
        .filter(|&port| port != 0 && port != 443)
        .collect();
    let node_ports = BTreeSet::from([grant.port, grant.netask_port]);
    let mut rules = format!(
        r#"table ip uulinux_route {{
 chain output {{
  type filter hook output priority 0; policy accept;
  oifname "{UPLINK}" ip daddr {} tcp dport {{ {} }} accept
  oifname "{UPLINK}" ip daddr {} udp dport {{ {} }} accept
"#,
        grant.node,
        nft_set(&node_ports),
        grant.node,
        nft_set(&node_ports)
    );
    let mut route_ips = BTreeSet::from([grant.node]);
    if !sni_ports.is_empty() {
        route_ips.extend(relays.iter().copied());
        rules.push_str(&format!(
            "oifname \"{UPLINK}\" ip daddr {{ {} }} tcp dport {{ {} }} accept\n",
            nft_set(&route_ips),
            nft_set(&sni_ports)
        ));
    }
    rules.push_str(&format!("oifname \"{UPLINK}\" drop\n }}\n}}\n"));
    let mut firewall = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .spawn()?;
    let written = firewall.stdin.take().unwrap().write_all(rules.as_bytes());
    let status = firewall.wait()?;
    written?;
    if !status.success() {
        return Err(io::Error::other("无法安装 UU 隔离出口规则"));
    }
    for address in route_ips {
        ip(&[
            "route",
            "replace",
            &format!("{address}/32"),
            "via",
            "10.0.2.2",
            "dev",
            UPLINK,
        ])?;
    }
    ip(&["route", "del", "default", "dev", UPLINK])?;
    ip(&["addr", "add", &format!("{PROBE_DNS}/32"), "dev", "lo"])?;
    let sysctl = format!("/proc/sys/net/ipv4/conf/{}", tun.name);
    fs::write(format!("{sysctl}/accept_local"), "1")?;
    fs::write(format!("{sysctl}/rp_filter"), "0")
}

fn route_sni_relays(rules: &str) -> BTreeSet<Ipv4Addr> {
    rules
        .split('_')
        .filter_map(|rule| rule.split_once(' ').map(|(_, targets)| targets))
        .flat_map(|targets| targets.trim().split(','))
        .filter_map(|target| target.split(':').next()?.trim().parse::<Ipv4Addr>().ok())
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast())
        .collect()
}

#[cfg(test)]
#[test]
fn route_uplink_reads_relays_for_multiple_game_domain_rules() {
    let rules =
        "!first.example 192.0.2.89:1,192.0.2.90_++other.example 192.0.2.91_ignored localhost";
    let expected = BTreeSet::from([
        Ipv4Addr::new(192, 0, 2, 89),
        Ipv4Addr::new(192, 0, 2, 90),
        Ipv4Addr::new(192, 0, 2, 91),
    ]);
    assert_eq!(route_sni_relays(rules), expected);
}

fn nft_set<T: ToString>(values: &BTreeSet<T>) -> String {
    values
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) fn route_dns(host: &str) -> io::Result<Child> {
    Command::new("dig")
        .args([
            "-r",
            "-4",
            "-b",
            BRIDGE_IP,
            &format!("@{PROBE_DNS}"),
            host,
            "A",
            "+notcp",
            "+tries=1",
            "+time=4",
            "+short",
        ])
        .stdout(Stdio::piped())
        .spawn()
}

fn route_destination(
    tun: &Tun,
    response: Output,
    node: Ipv4Addr,
    client: SteamClient,
) -> io::Result<String> {
    let destination = response
        .status
        .success()
        .then(|| {
            String::from_utf8_lossy(&response.stdout)
                .lines()
                .find_map(|line| line.trim().parse::<Ipv4Addr>().ok())
        })
        .flatten()
        .filter(|ip| *ip != node && !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast())
        .ok_or_else(|| io::Error::other("官方路由引擎未返回该域名的可用 DNS 映射"))?
        .to_string();
    if client == SteamClient::Chromium {
        ip(&[
            "route",
            "replace",
            &format!("{destination}/32"),
            "dev",
            &tun.name,
            "src",
            BRIDGE_IP,
        ])?;
        return Ok(destination);
    }
    ip(&[
        "route",
        "add",
        &format!("{destination}/32"),
        "dev",
        &tun.name,
        "table",
        "100",
    ])?;
    ip(&[
        "rule",
        "add",
        "pref",
        "10",
        "from",
        BRIDGE_IP,
        "to",
        &destination,
        "lookup",
        "100",
    ])?;
    Ok(destination)
}

fn route_curl(host: &str, destination: &str) -> io::Result<Child> {
    Command::new("curl")
        .args([
            "-q",
            "--ipv4",
            "--noproxy",
            "*",
            "--interface",
            BRIDGE_IP,
            "--resolve",
            &format!("{host}:443:{destination}"),
            "--silent",
            "--show-error",
            "--fail",
            "--max-time",
            "15",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code} %{ssl_verify_result} %{size_download}",
            &format!("https://{host}/"),
        ])
        .stdout(Stdio::piped())
        .spawn()
}

fn configure_fixture_route(tun: &Tun) -> io::Result<()> {
    let host_route = format!("{ORIGIN_IP}/32");
    // Only the test curl uses the TUN route. The DLL's unbound socket reaches loopback.
    ip(&["addr", "add", &host_route, "dev", "lo"])?;
    ip(&[
        "route",
        "add",
        &host_route,
        "dev",
        &tun.name,
        "table",
        "100",
    ])?;
    ip(&["rule", "add", "pref", "20", "lookup", "local"])?;
    ip(&[
        "rule", "add", "pref", "10", "from", BRIDGE_IP, "to", ORIGIN_IP, "lookup", "100",
    ])?;
    ip(&["rule", "del", "pref", "0", "lookup", "local"])?;
    let sysctl = format!("/proc/sys/net/ipv4/conf/{}", tun.name);
    fs::write(format!("{sysctl}/accept_local"), "1")?;
    fs::write(format!("{sysctl}/rp_filter"), "0")
}

fn fixture_curl() -> io::Result<Child> {
    Command::new("curl")
        .args([
            "--noproxy",
            "*",
            "--interface",
            BRIDGE_IP,
            "--silent",
            "--show-error",
            "--fail",
            "--max-time",
            "9",
            &format!("http://{ORIGIN_IP}:{ORIGIN_PORT}/fixture"),
        ])
        .stdout(Stdio::piped())
        .spawn()
}

fn respond(origin: TcpListener) -> io::Result<()> {
    let mut fd = [poll_fd(origin.as_raw_fd())];
    wait_readable(&mut fd, 35_000)?;
    if fd[0].revents & libc::POLLIN == 0 {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let (mut stream, _) = origin.accept()?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    let mut request = BufReader::new(&mut stream).take(8192);
    let mut line = Vec::new();
    request.read_until(b'\n', &mut line)?;
    if !line.starts_with(b"GET /fixture HTTP/") {
        return Err(io::Error::other("本地源站未收到测试请求"));
    }
    loop {
        line.clear();
        if request.read_until(b'\n', &mut line)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if line == b"\r\n" {
            break;
        }
    }
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{ORIGIN_BODY}",
        ORIGIN_BODY.len()
    )
}

fn poll_fd(fd: RawFd) -> libc::pollfd {
    libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    }
}

fn wait_readable(fds: &mut [libc::pollfd], timeout_ms: i32) -> io::Result<()> {
    if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout_ms) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn ip(args: &[&str]) -> io::Result<()> {
    if !Command::new("ip").args(args).status()?.success() {
        return Err(io::Error::other(format!(
            "隔离网卡配置失败：{}",
            args.join(" ")
        )));
    }
    Ok(())
}
