use std::{
    fs,
    io::{self, BufRead, BufReader, Write},
    net::{Ipv4Addr, UdpSocket},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::ffi::OsStringExt,
    },
    path::PathBuf,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use uu_linux_hybrid_hostd::protocol::{self, Event, Frames, Request, Routing, State, Targets};

use uu_linux_hybrid_hostd::{
    HOST, HostLink, LeaseRecord, PEER, PEER_LINK, cleanup_lease, ip, lease, nft, peer_credentials,
};
const FIXTURE_ADDR: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 17);

pub(crate) fn configure_peer() -> io::Result<()> {
    ip(&["addr", "add", &format!("{PEER}/30"), "dev", PEER_LINK])?;
    ip(&["link", "set", "dev", PEER_LINK, "up"])
}

pub(crate) fn forward_to_tun(tun_name: &str) -> io::Result<()> {
    ip(&["route", "add", "default", "dev", tun_name, "table", "101"])?;
    ip(&[
        "rule", "add", "pref", "100", "iif", PEER_LINK, "lookup", "101",
    ])?;
    fs::write("/proc/sys/net/ipv4/ip_forward", "1")?;
    // Mark-based rerouting retains the game's original source IP. Return
    // established replies via the host after local delivery has had priority.
    ip(&[
        "route", "add", "default", "via", HOST, "dev", PEER_LINK, "table", "102",
    ])?;
    ip(&[
        "rule", "add", "pref", "101", "iif", tun_name, "lookup", "102",
    ])?;
    fs::write(
        format!("/proc/sys/net/ipv4/conf/{PEER_LINK}/rp_filter"),
        "0",
    )?;
    let rule = format!(
        r#"table ip uu_linux_hybrid_host_ingress {{
 chain replies {{
  type filter hook forward priority filter; policy accept;
  iifname "{tun_name}" oifname "{PEER_LINK}" ct direction reply ct status snat accept
  iifname "{tun_name}" oifname "{PEER_LINK}" drop
 }}
 chain nat_out {{
  type nat hook postrouting priority srcnat;
  iifname "{PEER_LINK}" oifname "{}" snat to {}
 }}
 chain engine_dns {{
  type nat hook output priority dstnat;
  ip daddr {HOST} tcp dport 53 dnat to {HOST}:{}
 }}
}}"#,
        tun_name,
        crate::tun::BRIDGE_IP,
        crate::host_dns::SYSTEM_DNS_PORT,
    );
    nft(&rule)
}

pub(crate) fn configure_engine_resolver() -> io::Result<()> {
    let parent = std::env::var_os("UU_HOST_PARENT_MNTNS").ok_or(io::ErrorKind::PermissionDenied)?;
    if fs::read_link("/proc/self/ns/mnt")?.as_os_str() == parent {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let path = std::env::temp_dir().join("uu-linux-hybrid-resolv-XXXXXX");
    let mut source = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(io::Error::other)?
        .into_bytes_with_nul();
    let fd = unsafe { libc::mkostemp(source.as_mut_ptr().cast(), libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut config = unsafe { fs::File::from_raw_fd(fd) };
    // The official capture filter watches UDP/53. Its own resolver uses TCP so these paths cannot loop.
    let result = write!(
        config,
        "nameserver {HOST}\noptions use-vc timeout:2 attempts:1\n"
    )
    .and_then(|()| {
        let status = unsafe {
            libc::mount(
                source.as_ptr().cast(),
                c"/etc/resolv.conf".as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        };
        if status < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    });
    unsafe { libc::unlink(source.as_ptr().cast()) };
    result
}

pub fn check() -> io::Result<()> {
    let outside = fs::read_link("/proc/self/ns/net")?;
    let status = Command::new("timeout")
        .args([
            "-k",
            "2s",
            "12s",
            "unshare",
            "--map-root-user",
            "--net",
            "--",
        ])
        .arg(std::env::current_exe()?)
        .arg("--host-link-fixture")
        .env("UU_TUN_PARENT_NETNS", outside)
        .status()?;
    if !status.success() {
        return Err(io::Error::other(format!(
            "宿主机接入链路自检未通过（{status}）"
        )));
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum FixtureExit {
    Stop,
    ControllerLost,
    StartupAborted,
    HelperKilled,
    LinkReplaced,
    WorkerKilled,
}

pub fn fixture() -> Result<(), Box<dyn std::error::Error>> {
    crate::tun::require_isolation()?;
    ip(&["link", "set", "dev", "lo", "up"])?;
    ip(&["link", "add", "direct", "type", "dummy"])?;
    ip(&["addr", "add", "192.0.2.10/24", "dev", "direct"])?;
    ip(&["link", "set", "direct", "up"])?;
    ip(&["route", "add", "default", "dev", "direct"])?;
    spawn_fixture_dns(UdpSocket::bind((FIXTURE_DNS, 53))?, false);
    spawn_fixture_dns(UdpSocket::bind((BACKUP_DNS, 53))?, false);
    for exit in [
        FixtureExit::Stop,
        FixtureExit::ControllerLost,
        FixtureExit::StartupAborted,
        FixtureExit::HelperKilled,
        FixtureExit::LinkReplaced,
        FixtureExit::WorkerKilled,
    ] {
        fixture_run(exit)?;
    }
    println!(
        "已验证默认 DNS 分流、正常停止、控制退出、启动中断、引擎退出、辅助进程强制退出和同名网卡保护。"
    );
    Ok(())
}

fn fixture_run(exit: FixtureExit) -> Result<(), Box<dyn std::error::Error>> {
    let outside = fs::read_link("/proc/self/ns/net")?;
    let mut child = Command::new("unshare")
        .args(["--net", "--mount", "--"])
        .arg(std::env::current_exe()?)
        .arg("--host-link-peer")
        .env("UU_TUN_PARENT_NETNS", outside)
        .env("UU_HOST_PARENT_MNTNS", fs::read_link("/proc/self/ns/mnt")?)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let aborted = matches!(exit, FixtureExit::StartupAborted);
    let result = fixture_exchange(&mut child, exit);
    if result.is_err() || aborted {
        let _ = child.kill();
    }
    let status = child.wait()?;
    result?;
    if !status.success() && !aborted && !matches!(exit, FixtureExit::WorkerKilled) {
        return Err("接入链路测试端异常退出".into());
    }
    Ok(())
}

const BACKUP_DNS: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3));
const FIXTURE_DNS: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));

fn fixture_exchange(child: &mut Child, exit: FixtureExit) -> io::Result<()> {
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut message = String::new();
    stdout.read_line(&mut message)?;
    if message.trim() != "peer_ready" {
        return Err(io::Error::other("接入链路测试端未就绪"));
    }
    let mut command = Command::new(std::env::current_exe()?);
    command
        .arg("--host-ingress-fixture-helper")
        .arg(child.id().to_string());
    let mut template = std::ffi::CString::new(
        std::env::temp_dir()
            .join("uu-linux-hybrid-host-fixture-XXXXXX")
            .as_os_str()
            .as_encoded_bytes(),
    )
    .map_err(io::Error::other)?
    .into_bytes_with_nul();
    if unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) }.is_null() {
        return Err(io::Error::last_os_error());
    }
    template.pop();
    let scratch = crate::components::Scratch(PathBuf::from(std::ffi::OsString::from_vec(template)));
    let state = scratch.0.join("lease");
    command.env("UU_HOST_FIXTURE_STATE", &state);
    let mut helper = HostHelper::spawn(&mut command)?;
    let record: LeaseRecord = serde_json::from_slice(&fs::read(&state)?)?;
    if matches!(exit, FixtureExit::StartupAborted) {
        drop(helper.input.take());
        helper.expect(Event::HostStopped, "启动中断后未收到回滚结果")?;
        if !helper.child.as_mut().unwrap().wait()?.success() {
            return Err(io::Error::other("启动中断后辅助进程退出失败"));
        }
        assert_dns("route.example", false, &FIXTURE_DNS.to_string())?;
        return assert_fixture_cleanup(&record);
    }
    let mut input = child.stdin.take().unwrap();
    writeln!(input, "link_ready")?;
    message.clear();
    stdout.read_line(&mut message)?;
    if message.trim() != "tun_ready" {
        return Err(io::Error::other("接入链路测试端的 TUN 未就绪"));
    }
    let ordinary_addr = FIXTURE_DNS.to_string();
    assert_dns("route.example", false, &ordinary_addr)?;
    let browser_dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    browser_dns.connect((FIXTURE_DNS, 53))?;
    browser_dns.set_read_timeout(Some(Duration::from_secs(2)))?;
    assert_udp_reuse(&browser_dns, 1, Ipv4Addr::new(127, 0, 0, 2))?;
    let steam =
        fs::read_to_string("/proc/self/cgroup")?.contains("/app.slice/app-steam-app99999999-");
    let game = UdpSocket::bind(("192.0.2.10", 0))?;
    game.set_read_timeout(Some(Duration::from_secs(2)))?;
    helper.activate(Targets {
        app: steam.then_some(99999999),
        ..Targets::default()
    })?;
    if steam {
        if helper.routing.as_ref().map(|r| r.state) != Some(State::Bound) {
            return Err(io::Error::other("测试游戏分组未绑定"));
        }
        for peer in ["198.51.100.91:42001", "203.0.113.88:42002"] {
            game.send_to(b"uu-ingress", peer)?;
            let mut data = [0; 32];
            let (size, addr) = game
                .recv_from(&mut data)
                .map_err(|_| io::Error::other("动态游戏地址未回包"))?;
            if &data[..size] != b"uu-ingress" || addr.to_string() != peer {
                return Err(io::Error::other("动态游戏回包不匹配"));
            }
        }
    }
    assert_udp_reuse(&browser_dns, 2, FIXTURE_ADDR)?;
    assert_padded_dns(&browser_dns)?;
    for (address, mapped) in [(FIXTURE_ADDR, true), (Ipv4Addr::LOCALHOST, false)] {
        if helper.request(Request::CheckMapping { address })? != (Event::Mapping { mapped }) {
            return Err(io::Error::other("宿主 DNS 目标登记结果不符"));
        }
    }
    assert_dns("workstation", false, &ordinary_addr)?;
    assert_dns("ordinary.example", false, &ordinary_addr)?;
    assert_dns("retry.example", false, &BACKUP_DNS.to_string())?;
    assert_dns("route.example", true, &FIXTURE_ADDR.to_string())?;
    assert_dns("route.example", false, &FIXTURE_ADDR.to_string())?;
    let client = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    client.connect((FIXTURE_ADDR, 42000))?;
    client.set_read_timeout(Some(Duration::from_secs(3)))?;
    client.send(b"uu-ingress")?;
    let mut reply = [0; 32];
    let size = client.recv(&mut reply)?;
    if &reply[..size] != b"uu-ingress" {
        return Err(io::Error::other("接入链路测试应答不匹配"));
    }
    if matches!(exit, FixtureExit::HelperKilled | FixtureExit::LinkReplaced) {
        let worker = helper.child.as_mut().unwrap();
        worker.kill()?;
        worker.wait()?;
        helper.stopped = true;
        // No ExecStopPost yet. A live worker and stale rule must not
        // prevent the kernel from restoring the browser's existing socket.
        assert_udp_reuse(&browser_dns, 4, Ipv4Addr::new(127, 0, 0, 2))?;
        // Recovery must clean the rules even if it cannot claim the link.
        let result = uu_linux_hybrid_hostd::recover_lease(&state);
        if result.is_ok() || !state.try_exists()? {
            return Err(io::Error::other("遗留网卡仍在时应保留租约"));
        }
        assert_dns("route.example", false, &ordinary_addr)?;
        let name = HostLink::name(record.pid);
        ip(&["link", "show", "dev", &name])?;
        if matches!(exit, FixtureExit::LinkReplaced) {
            // A replacement interface with the same name must survive ExecStopPost.
            ip(&["link", "del", "dev", &name])?;
            ip(&[
                "link",
                "add",
                "name",
                &name,
                "type",
                "veth",
                "peer",
                "name",
                "unrelated",
            ])?;
            if cleanup_lease(&state).is_ok() || !state.try_exists()? {
                return Err(io::Error::other("同名网卡不属于本次租约，应保留网卡和租约"));
            }
            ip(&["link", "del", "dev", &name])?;
        }
        cleanup_lease(&state)?;
    } else if matches!(exit, FixtureExit::WorkerKilled) {
        child.kill()?;
        child.wait()?;
        helper.expect(Event::HostStopped, "引擎进程退出后未收到回滚结果")?;
        if !helper.child.as_mut().unwrap().wait()?.success() {
            return Err(io::Error::other("引擎退出后辅助进程未正常结束"));
        }
    } else if matches!(exit, FixtureExit::ControllerLost) {
        drop(helper.input.take());
        helper.expect(Event::HostStopped, "控制管道意外关闭后未收到回滚结果")?;
        if let Some(child) = helper.child.as_mut()
            && !child.wait()?.success()
        {
            return Err(io::Error::other("控制管道意外关闭后辅助进程退出失败"));
        }
    } else {
        helper.stop()?;
    }
    assert_udp_reuse(&browser_dns, 3, Ipv4Addr::new(127, 0, 0, 2))?;
    assert_dns("route.example", false, &ordinary_addr)?;
    assert_fixture_cleanup(&record)
}

fn assert_fixture_cleanup(record: &LeaseRecord) -> io::Result<()> {
    let link = Command::new("/usr/sbin/ip")
        .args(["link", "show", "dev", &HostLink::name(record.pid)])
        .output()?;
    let rules = Command::new("/usr/sbin/ip")
        .args(["rule", "show"])
        .output()?;
    let firewall = Command::new("/usr/sbin/nft")
        .args(["list", "tables"])
        .output()?;
    if link.status.success()
        || !rules.status.success()
        || !firewall.status.success()
        || String::from_utf8_lossy(&rules.stdout).contains("16000:")
        || String::from_utf8_lossy(&firewall.stdout).contains("uu_linux_hybrid_")
    {
        return Err(io::Error::other(
            "接入测试退出后仍存在网卡、路由策略或 DNS 重定向",
        ));
    }
    Ok(())
}

fn assert_udp_reuse(socket: &UdpSocket, id: u8, address: Ipv4Addr) -> io::Result<()> {
    let mut request = vec![0, id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    request.extend_from_slice(b"\x05route\x07example\x00\x00\x01\x00\x01");
    socket.send(&request)?;
    let mut reply = [0; 512];
    let count = socket.recv(&mut reply)?;
    if count < 12 || reply[..2] != [0, id] || reply[count - 4..count] != address.octets() {
        return Err(io::Error::other(format!(
            "同一 DNS 套接字重用测试未返回预期地址 {address}"
        )));
    }
    Ok(())
}

// The direct resolver echoes EDNS padding to exercise both UDP receive paths.
fn assert_padded_dns(socket: &UdpSocket) -> io::Result<()> {
    let mut packet = vec![0, 4, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1];
    packet.extend_from_slice(b"\x03pad\x07example\x00\x00\x01\x00\x01");
    // OPT, 8192 byte payload, padding option containing 4096 zeroes.
    packet.extend_from_slice(&[0, 0, 41, 32, 0, 0, 0, 0, 0, 16, 4, 0, 12, 16, 0]);
    packet.resize(packet.len() + 4096, 0);
    socket.send(&packet)?;
    packet[2] |= 0x80;
    let mut reply = [0; 8192];
    let count = socket.recv(&mut reply)?;
    if reply[..count] != packet {
        return Err(io::Error::other(format!(
            "DNS 转发截断 EDNS 数据（预期 {} 字节，收到 {count} 字节）",
            packet.len()
        )));
    }
    Ok(())
}

fn assert_dns(host: &str, tcp: bool, expected: &str) -> io::Result<()> {
    let mut dig = Command::new("dig");
    dig.args([
        "-r",
        "@127.0.0.2",
        host,
        "A",
        "+short",
        "+tries=1",
        "+time=2",
    ]);
    if tcp {
        dig.arg("+tcp");
    }
    let answer = dig.output()?;
    if !answer.status.success() || String::from_utf8_lossy(&answer.stdout).trim() != expected {
        return Err(io::Error::other(format!(
            "接入测试 DNS 结果不符（{host}，预期 {expected}，实际 {}）",
            String::from_utf8_lossy(&answer.stdout).trim()
        )));
    }
    Ok(())
}

fn spawn_fixture_dns(listener: UdpSocket, engine: bool) {
    thread::spawn(move || {
        let mut packet = [0; 8192];
        while let Ok((size, source)) = listener.recv_from(&mut packet) {
            let query = &packet[..size];
            let Some(question) = crate::host_dns::Question::parse(query) else {
                continue;
            };
            // Like the real engine gateway, ignore unrepresentable QNAMEs.
            if engine && question.hostname(query).is_none() {
                continue;
            }
            if engine && !question.name_is(query, b"\x05route\x07example\x00") {
                let _ = listener.send_to(&question.reply(query, &[]), source);
                continue;
            }
            if question.name_is(query, b"\x03pad\x07example\x00") {
                let mut reply = query.to_vec();
                reply[2] |= 0x80;
                let _ = listener.send_to(&reply, source);
                continue;
            }
            let local = listener.local_addr().unwrap().ip();
            if local == FIXTURE_DNS && question.name_is(query, b"\x05retry\x07example\x00") {
                let mut failure = question.reply(query, &[]);
                failure[3] |= 2;
                let _ = listener.send_to(&failure, source);
                continue;
            }
            let destination = if engine {
                FIXTURE_ADDR
            } else if local == BACKUP_DNS {
                Ipv4Addr::new(127, 0, 0, 3)
            } else {
                Ipv4Addr::new(127, 0, 0, 2)
            };
            let _ = listener.send_to(&question.reply(query, &[destination]), source);
        }
    });
}

pub fn fixture_helper(pid: u32) -> Result<(), Box<dyn std::error::Error>> {
    crate::tun::require_isolation()?;
    let state = std::env::var_os("UU_HOST_FIXTURE_STATE").map(PathBuf::from);
    Ok(lease(
        pid,
        0,
        vec![FIXTURE_DNS, BACKUP_DNS],
        true,
        state.as_deref(),
        Frames::default(),
    )?)
}

pub fn fixture_peer() -> Result<(), Box<dyn std::error::Error>> {
    crate::tun::require_isolation()?;
    println!("peer_ready");
    if crate::route::read_command(&mut io::stdin().lock())? != "link_ready" {
        return Err("测试入口缺少 veth".into());
    }
    configure_peer()?;
    let mut tun = crate::tun::Tun::create()?;
    ip(&["link", "set", "dev", &tun.name, "up"])?;
    ip(&["addr", "add", crate::tun::BRIDGE_ADDRESS, "dev", &tun.name])?;
    ip(&[
        "route",
        "add",
        &format!("{FIXTURE_ADDR}/32"),
        "dev",
        &tun.name,
    ])?;
    forward_to_tun(&tun.name)?;
    fs::write(
        format!("/proc/sys/net/ipv4/conf/{}/rp_filter", tun.name),
        "0",
    )?;
    configure_engine_resolver()?;
    let lookup = Command::new("getent")
        .args(["ahostsv4", "ordinary.example"])
        .output()?;
    if !lookup.status.success()
        || !String::from_utf8_lossy(&lookup.stdout)
            .lines()
            .any(|line| line.starts_with("127.0.0.2 "))
    {
        return Err("Wine 命名空间的系统 DNS 自检未返回原解析结果".into());
    }
    spawn_fixture_dns(
        UdpSocket::bind((PEER, crate::host_dns::ENGINE_DNS_PORT))?,
        true,
    );
    println!("tun_ready");
    let mut bytes = [0; 2048];
    loop {
        let size = tun.receive(&mut bytes)?;
        let frame = &mut bytes[..size];
        if size != 38 || frame[0] != 0x45 || frame[9] != 17 || &frame[28..] != b"uu-ingress" {
            continue;
        }
        if frame[12..16] != crate::tun::BRIDGE_IP.parse::<Ipv4Addr>()?.octets()
            || ![FIXTURE_ADDR.octets(), [198, 51, 100, 91], [203, 0, 113, 88]]
                .contains(&frame[16..20].try_into().unwrap())
        {
            return Err("进入 TUN 的数据包源或目的地址不符".into());
        }
        for index in 12..16 {
            frame.swap(index, index + 4);
        }
        frame.swap(20, 22);
        frame.swap(21, 23);
        // A virtual interface can expose a partial outgoing UDP checksum.
        frame[26..28].fill(0);
        tun.inject(frame)?;
        if frame[12..16] == FIXTURE_ADDR.octets() {
            break;
        }
    }
    let mut unused = [0; 1];
    let _ = io::stdin().lock().read(&mut unused)?;
    Ok(())
}

use std::{io::Read, net::IpAddr, os::unix::fs::MetadataExt};

const CONTROL_SOCKET: &str = "/run/uu-linux-hybrid-host/control.sock";

#[derive(Clone, Copy)]
enum Peer {
    Uid(u32),
    // Podman keep-id cannot represent host root in the controller's user namespace.
    UnmappedHost { overflow: u32, gid: u32 },
}

fn initial_user_namespace(map: &str) -> bool {
    let mut fields = map.split_whitespace();
    // Viewed from a child namespace, the outside ID can itself be unmapped.
    fields.next() == Some("0")
        && matches!(fields.next(), Some("0" | "4294967295"))
        && fields.next() == Some("4294967295")
        && fields.next().is_none()
}

fn host_capabilities(status: &str) -> bool {
    const REQUIRED: u64 = (1 << 12) | (1 << 19); // NET_ADMIN | SYS_PTRACE
    status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
        .is_some_and(|caps| caps & REQUIRED == REQUIRED)
}

impl Peer {
    fn direct(gid: Option<u32>) -> io::Result<Self> {
        if let Some(gid) = gid
            && !initial_user_namespace(&fs::read_to_string("/proc/self/uid_map")?)
        {
            let overflow = fs::read_to_string("/proc/sys/kernel/overflowuid")?
                .trim()
                .parse()
                .map_err(|_| io::Error::other("无法确认未映射 UID"))?;
            return Ok(Self::UnmappedHost { overflow, gid });
        }
        Ok(Self::Uid(0))
    }

    fn owner(self) -> u32 {
        match self {
            Self::Uid(uid) => uid,
            Self::UnmappedHost { overflow, .. } => overflow,
        }
    }

    fn verify(self, stream: &std::os::unix::net::UnixStream) -> io::Result<()> {
        let cred = peer_credentials(stream.as_raw_fd())?;
        // Overflow IDs are shared by unrelated users. Require the listener's
        // mapped group and actual network privileges in the initial namespace.
        if cred.uid == self.owner()
            && match self {
                Self::Uid(_) => true,
                Self::UnmappedHost { gid, .. } => {
                    let proc = PathBuf::from(format!("/proc/{}", cred.pid));
                    cred.pid > 0
                        && cred.gid == gid
                        && initial_user_namespace(&fs::read_to_string(proc.join("uid_map"))?)
                        && host_capabilities(&fs::read_to_string(proc.join("status"))?)
                }
            }
        {
            return Ok(());
        }
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "宿主机辅助服务身份无效",
        ))
    }
}

struct Endpoint<'a> {
    path: &'a std::path::Path,
    peer: Peer,
    configured_gid: Option<u32>,
}

fn system_group() -> io::Result<u32> {
    let mut buffer = vec![0u8; 4096];
    loop {
        let mut group = std::mem::MaybeUninit::<libc::group>::uninit();
        let mut result = std::ptr::null_mut();
        let status = unsafe {
            libc::getgrnam_r(
                c"uu-linux-hybrid".as_ptr(),
                group.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            )
        };
        if status == libc::ERANGE && buffer.len() < 1024 * 1024 {
            buffer.resize(buffer.len() * 2, 0);
            continue;
        }
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status));
        }
        if result.is_null() {
            return Err(io::Error::other(
                "找不到 uu-linux-hybrid 系统组，请检查宿主服务安装。",
            ));
        }
        // getgrnam_r initialized group on success. Only the numeric GID escapes the buffer.
        return Ok(unsafe { group.assume_init().gr_gid });
    }
}

impl Endpoint<'_> {
    fn connect(&self) -> io::Result<std::os::unix::net::UnixStream> {
        // A full Unix listen queue can block before the protocol deadlines start.
        use socket2::{Domain, SockAddr, Socket, Type};
        let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
        socket.set_nonblocking(true)?;
        socket.connect(&SockAddr::unix(self.path)?).map_err(|e| {
            if e.kind() == io::ErrorKind::WouldBlock {
                io::Error::new(e.kind(), "hostd 连接队列已满，请稍后重试。")
            } else {
                e
            }
        })?;
        socket.set_nonblocking(false)?;
        Ok(socket.into())
    }

    fn validate(&self, metadata: &fs::Metadata) -> io::Result<()> {
        use std::os::unix::fs::FileTypeExt;

        let directory =
            fs::symlink_metadata(self.path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
        if !directory.is_dir()
            || directory.uid() != self.peer.owner()
            || directory.mode() & 0o022 != 0
            || !metadata.file_type().is_socket()
            || metadata.uid() != self.peer.owner()
            || metadata.mode() & 0o7777 != 0o660
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "宿主机套接字或目录的属主、类型或权限异常。",
            ));
        }
        let gid = match self.configured_gid {
            Some(gid) => gid,
            None => system_group()?,
        };
        if metadata.gid() != gid {
            return Err(self.access_error());
        }
        // Check effective credentials without activating a systemd service on every status refresh.
        let path = std::ffi::CString::new(self.path.as_os_str().as_encoded_bytes())?;
        if unsafe { libc::faccessat(libc::AT_FDCWD, path.as_ptr(), libc::W_OK, libc::AT_EACCESS) }
            != 0
        {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::PermissionDenied {
                return Err(self.access_error());
            }
            return Err(error);
        }
        Ok(())
    }

    fn access_error(&self) -> io::Error {
        let message = if self.configured_gid.is_some() {
            "无法访问 hostd 套接字。请核对 .env 中的桌面用户 UID、GID 和容器用户映射，再重建两个容器。"
        } else {
            "请检查宿主套接字是否属于 uu-linux-hybrid 组，确认已加入该组并重新登录。"
        };
        io::Error::new(io::ErrorKind::PermissionDenied, message)
    }

    fn available(&self, required: bool) -> io::Result<bool> {
        let metadata = match fs::symlink_metadata(self.path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if required {
                    let message = if self.configured_gid.is_some() {
                        "请启动 hostd 容器并检查共享套接字目录。"
                    } else {
                        "请启动 uu-linux-hybrid-hostd.socket。"
                    };
                    return Err(io::Error::new(error.kind(), message));
                }
                return Ok(false);
            }
            result => result?,
        };
        self.validate(&metadata)?;
        Ok(true)
    }
}

fn authorized_endpoint() -> io::Result<Option<Endpoint<'static>>> {
    use crate::config::Ingress;
    let settings = crate::config::get()?;
    if settings.ingress == Ingress::Disabled {
        return Ok(None);
    }
    let endpoint = Endpoint {
        path: std::path::Path::new(CONTROL_SOCKET),
        peer: Peer::direct(settings.host_gid)?,
        configured_gid: settings.host_gid,
    };
    Ok(endpoint
        .available(settings.ingress == Ingress::Required)?
        .then_some(endpoint))
}

pub fn check_authorization() -> io::Result<bool> {
    Ok(authorized_endpoint()?.is_some())
}

pub fn probe_host() -> io::Result<bool> {
    let Some(endpoint) = authorized_endpoint()? else {
        return Ok(false);
    };
    let stream = endpoint.connect()?;
    ping(stream, endpoint.peer)?;
    Ok(true)
}

fn ping(mut stream: std::os::unix::net::UnixStream, peer: Peer) -> io::Result<()> {
    peer.verify(&stream)?;
    let timeout = Some(Duration::from_secs(3));
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    protocol::send(&mut stream, &Request::Ping)?;
    if !matches!(
        Frames::default().receive(stream.as_raw_fd(), Instant::now() + Duration::from_secs(3)),
        Ok(Some(Event::Pong))
    ) {
        return Err(io::Error::other("hostd 未正确响应，请检查服务状态和版本。"));
    }
    Ok(())
}

pub struct HostHelper {
    child: Option<Child>,
    input: Option<Box<dyn Write + Send>>,
    output: fs::File,
    pending: Frames,
    stopped: bool,
    pub routing: Option<Routing>,
    pub traffic: Option<crate::metrics::GameTraffic>,
}

impl HostHelper {
    pub fn start(pid: u32) -> io::Result<Option<Self>> {
        let Some(endpoint) = authorized_endpoint()? else {
            return Ok(None);
        };
        let stream = endpoint.connect()?;
        Self::from_socket(stream, pid, None, endpoint.peer).map(Some)
    }

    fn from_socket(
        mut stream: std::os::unix::net::UnixStream,
        pid: u32,
        child: Option<Child>,
        peer: Peer,
    ) -> io::Result<Self> {
        use std::os::fd::OwnedFd;
        peer.verify(&stream)?;
        stream.set_write_timeout(Some(Duration::from_secs(3)))?;
        protocol::send(&mut stream, &Request::Open { pid })?;
        let fd: OwnedFd = stream.try_clone()?.into();
        let mut helper = Self {
            child,
            input: Some(Box::new(stream)),
            output: fs::File::from(fd),
            pending: Frames::default(),
            stopped: false,
            routing: None,
            traffic: None,
        };
        helper
            .expect(Event::LinkReady, "无法创建宿主机接入链路")
            .map_err(|_| {
                io::Error::other(
                    "无法创建宿主机接入链路，请检查 hostd 服务并同步更新控制端和 hostd。",
                )
            })?;
        Ok(helper)
    }

    fn spawn(command: &mut Command) -> io::Result<Self> {
        use std::os::fd::{FromRawFd, IntoRawFd};
        let mut worker = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let fd = worker.stdout.take().unwrap().into_raw_fd();
        let mut helper = Self {
            input: Some(Box::new(worker.stdin.take().unwrap())),
            output: unsafe { fs::File::from_raw_fd(fd) },
            pending: Frames::default(),
            child: Some(worker),
            stopped: false,
            routing: None,
            traffic: None,
        };
        helper.expect(Event::LinkReady, "无法创建测试宿主机接入链路")?;
        Ok(helper)
    }

    pub fn start_real_fixture(pid: u32, parent: &std::ffi::OsStr) -> io::Result<Self> {
        use std::{os::fd::OwnedFd, os::unix::net::UnixStream};
        if fs::read_link("/proc/self/ns/net")?.as_os_str() == parent {
            return Err(io::Error::other("真实网页测试需要独立宿主机网络命名空间"));
        }
        let (client, server) = UnixStream::pair()?;
        let input: OwnedFd = server.try_clone()?.into();
        let output: OwnedFd = server.into();
        let helper = Command::new(std::env::current_exe()?)
            .arg("--host-ingress-test")
            .env("UU_HOST_TEST_PARENT_NETNS", parent)
            .stdin(Stdio::from(input))
            .stdout(Stdio::from(output))
            .spawn()?;
        Self::from_socket(
            client,
            pid,
            Some(helper),
            Peer::Uid(unsafe { libc::geteuid() }),
        )
    }

    pub fn activate(&mut self, targets: Targets) -> io::Result<()> {
        self.send(&Request::Activate(targets))?;
        self.expect(Event::HostReady, "无法启用宿主机 DNS 分流")
    }
    fn send(&mut self, req: &Request) -> io::Result<()> {
        protocol::send(self.input.as_mut().ok_or(io::ErrorKind::BrokenPipe)?, req)
    }

    // Drain asynchronous events while waiting for a synchronous reply.
    fn event(&mut self, deadline: Instant) -> io::Result<Option<Event>> {
        while let Some(event) = self.pending.receive(self.output.as_raw_fd(), deadline)? {
            match event {
                Event::Routing(status) => {
                    self.traffic = None;
                    self.routing = Some(status);
                }
                Event::Traffic(sample) => {
                    if self
                        .routing
                        .as_ref()
                        .is_some_and(|s| s.state == State::Bound && s.revision == sample.revision)
                    {
                        self.traffic = Some(sample);
                    }
                }
                Event::HostStopped => {
                    // The worker can exit before the controller requests a stop.
                    self.stopped = true;
                    return Ok(Some(Event::HostStopped));
                }
                other => return Ok(Some(other)),
            }
        }
        Ok(None)
    }

    fn reply(event: &Event) -> bool {
        matches!(
            event,
            Event::Selection(_) | Event::Applied | Event::Mapping { .. } | Event::Rejected { .. }
        )
    }

    fn expect(&mut self, ready: Event, error: &str) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut reply = self.event(deadline)?;
        // Only one command can be outstanding when shutdown begins.
        if ready == Event::HostStopped && reply.as_ref().is_some_and(Self::reply) {
            reply = self.event(deadline)?;
        }
        if reply == Some(ready) {
            Ok(())
        } else {
            Err(io::Error::other(error.to_owned()))
        }
    }

    pub fn request(&mut self, command: Request) -> io::Result<Event> {
        self.send(&command)?;
        match self.event(Instant::now() + Duration::from_secs(4))? {
            Some(reply) if Self::reply(&reply) => Ok(reply),
            None => Err(io::Error::new(io::ErrorKind::TimedOut, "宿主操作响应超时")),
            _ => Err(io::Error::other("宿主操作响应异常")),
        }
    }
    pub fn running(&mut self) -> io::Result<bool> {
        Ok(!self.stopped && self.event(Instant::now())?.is_none())
    }
    pub fn stop(&mut self) -> io::Result<()> {
        if self.stopped {
            return Ok(());
        }
        self.stopped = true;
        if let Some(mut input) = self.input.take() {
            let _ = protocol::send(&mut input, &Request::Stop);
        }
        self.expect(Event::HostStopped, "等待宿主机网络配置回滚失败")?;
        if let Some(child) = self.child.as_mut()
            && !child.wait()?.success()
        {
            return Err(io::Error::other("宿主机辅助进程退出异常"));
        }
        Ok(())
    }
}

impl Drop for HostHelper {
    fn drop(&mut self) {
        let _ = self.stop();
        if let Some(child) = self.child.as_mut() {
            let _ = child.try_wait();
        }
    }
}

#[cfg(test)]
mod endpoint_tests {
    use super::*;
    use std::os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    };

    #[test]
    fn mapped_host_requires_initial_namespace_and_both_capabilities() {
        assert!(initial_user_namespace("  0  0  4294967295\n"));
        assert!(initial_user_namespace("0 4294967295 4294967295"));
        assert!(!initial_user_namespace(
            "0 1 1000\n1000 0 1\n1001 1001 64536"
        ));
        assert!(!initial_user_namespace("0 0 65536"));
        assert!(!initial_user_namespace(""));
        assert!(host_capabilities(
            "Name:\thostd\nCapEff:\t0000000000081000\n"
        ));
        for status in [
            "CapEff: 1000",
            "CapEff: 80000",
            "CapPrm: 81000",
            "CapEff: bad!",
        ] {
            assert!(!host_capabilities(status));
        }
    }

    #[test]
    fn matching_overflow_uid_alone_never_authorizes_a_peer() {
        let (client, mut server) = UnixStream::pair().unwrap();
        let peer = Peer::UnmappedHost {
            overflow: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() } ^ 1,
        };
        assert_eq!(
            ping(client, peer).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(server.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn full_host_queue_cannot_block_startup_or_diagnostics() {
        use socket2::{Domain, SockAddr, Socket, Type};
        let scratch = crate::components::test_scratch("busy-host");
        let path = scratch.0.join("control.sock");
        let endpoint = Endpoint {
            path: &path,
            peer: Peer::Uid(unsafe { libc::geteuid() }),
            configured_gid: None,
        };
        let listener = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        listener.bind(&SockAddr::unix(&path).unwrap()).unwrap();
        listener.listen(0).unwrap();
        let first = endpoint.connect().unwrap();
        assert!(!socket2::SockRef::from(&first).nonblocking().unwrap());
        let (tx, rx) = std::sync::mpsc::channel();
        let result = std::thread::scope(|scope| {
            scope.spawn(|| {
                let _ = tx.send(endpoint.connect());
            });
            let result = rx.recv_timeout(Duration::from_secs(1));
            drop(listener);
            result
        });
        assert_eq!(
            result.unwrap().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn container_checks_the_mapped_group_and_reports_container_instructions() {
        let scratch = crate::components::test_scratch("container-endpoint");
        let path = scratch.0.join("control.sock");
        let mut endpoint = Endpoint {
            path: &path,
            peer: Peer::Uid(unsafe { libc::geteuid() }),
            configured_gid: Some(unsafe { libc::getegid() }),
        };
        assert!(
            endpoint
                .available(true)
                .unwrap_err()
                .to_string()
                .contains("容器")
        );
        let _listener = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
        assert!(endpoint.available(true).unwrap());
        endpoint.configured_gid = Some(unsafe { libc::getegid() } ^ 1);
        let error = endpoint.available(true).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("GID"));
        endpoint.configured_gid = None;
        assert!(
            endpoint
                .access_error()
                .to_string()
                .contains("uu-linux-hybrid 组")
        );
    }

    #[test]
    fn automatic_mode_only_skips_a_missing_system_socket() {
        let scratch = crate::components::test_scratch("system-endpoint");
        let path = scratch.0.join("control.sock");
        let endpoint = Endpoint {
            path: &path,
            peer: Peer::Uid(0),
            configured_gid: None,
        };
        assert!(!endpoint.available(false).unwrap());
        assert_eq!(
            endpoint.available(true).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        fs::write(&path, b"").unwrap();
        assert_eq!(
            endpoint.available(false).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn routing_events_can_be_split_or_coalesced_across_rebinds() {
        let (client, mut server) = UnixStream::pair().unwrap();
        let mut routing = Routing {
            state: State::Bound,
            source: Some(protocol::Source::Steam),
            groups: 1,
            units: vec!["app-steam-app730-1.scope".into()],
            revision: 1,
        };
        protocol::send(&server, &Event::LinkReady).unwrap();
        protocol::send(&server, &Event::Routing(routing.clone())).unwrap();
        protocol::send(&server, &Event::HostReady).unwrap();
        let mut sample = Vec::new();
        protocol::send(
            &mut sample,
            &Event::Traffic(protocol::Traffic {
                packets: 3,
                bytes: 87,
                sampled_at_ms: 1234,
                revision: 1,
            }),
        )
        .unwrap();
        server.write_all(&sample[..10]).unwrap();
        let mut helper =
            HostHelper::from_socket(client, 1, None, Peer::Uid(unsafe { libc::geteuid() }))
                .unwrap();
        helper
            .activate(Targets {
                app: Some(730),
                ..Targets::default()
            })
            .unwrap();
        assert!(helper.running().unwrap());
        assert!(helper.traffic.is_none());
        server.write_all(&sample[10..]).unwrap();
        assert!(helper.running().unwrap());
        assert!(helper.traffic.is_some());
        routing.revision = 2;
        protocol::send(&server, &Event::Routing(routing)).unwrap();
        server.write_all(&sample).unwrap();
        assert!(helper.running().unwrap());
        assert!(helper.traffic.is_none());
        protocol::send(&server, &Event::HostStopped).unwrap();
        helper.stop().unwrap();
    }

    #[test]
    fn group_replies_share_the_stream_with_routing_events() {
        let (client, server) = UnixStream::pair().unwrap();
        protocol::send(&server, &Event::LinkReady).unwrap();
        let mut helper =
            HostHelper::from_socket(client, 1, None, Peer::Uid(unsafe { libc::geteuid() }))
                .unwrap();
        let status = Routing {
            state: State::Bound,
            source: Some(protocol::Source::Steam),
            groups: 2,
            units: vec![
                "app-steam-app730-1.scope".into(),
                "app-steam-app730-2.scope".into(),
            ],
            revision: 2,
        };
        protocol::send(&server, &Event::Routing(status.clone())).unwrap();
        let rejected = Event::Rejected {
            reason: "stale".into(),
        };
        protocol::send(&server, &rejected).unwrap();
        let bind = Request::Bind {
            revision: 1,
            group_ids: vec![1],
        };
        assert_eq!(helper.request(bind).unwrap(), rejected);
        assert_eq!(helper.routing, Some(status));
        assert!(helper.running().unwrap());
        protocol::send(&server, &Event::HostStopped).unwrap();
        helper.stop().unwrap();
    }

    #[test]
    fn rollback_ack_survives_early_delivery_or_a_late_group_reply() {
        for early in [true, false] {
            let (client, server) = UnixStream::pair().unwrap();
            protocol::send(&server, &Event::LinkReady).unwrap();
            let mut helper =
                HostHelper::from_socket(client, 1, None, Peer::Uid(unsafe { libc::geteuid() }))
                    .unwrap();
            if !early {
                protocol::send(&server, &Event::Applied).unwrap();
            }
            protocol::send(&server, &Event::HostStopped).unwrap();
            server.shutdown(std::net::Shutdown::Write).unwrap();
            if early {
                assert!(!helper.running().unwrap());
            }
            helper.stop().unwrap();
        }
    }

    #[test]
    fn diagnostic_ping_does_not_send_a_worker_pid() {
        for reply in [Event::Pong, Event::HostReady] {
            let (client, server) = UnixStream::pair().unwrap();
            let valid = reply == Event::Pong;
            let thread = thread::spawn(move || {
                assert!(matches!(
                    Frames::default()
                        .receive(server.as_raw_fd(), Instant::now() + Duration::from_secs(2)),
                    Ok(Some(Request::Ping))
                ));
                protocol::send(server, &reply).unwrap();
            });
            assert_eq!(
                ping(client, Peer::Uid(unsafe { libc::geteuid() })).is_ok(),
                valid
            );
            thread.join().unwrap();
        }
    }

    #[test]
    fn an_unexpected_socket_peer_receives_no_worker_pid() {
        let (client, mut server) = UnixStream::pair().unwrap();
        let different_user = unsafe { libc::geteuid() }.wrapping_add(1);
        let result = HostHelper::from_socket(client, 1, None, Peer::Uid(different_user));
        assert_eq!(
            result.err().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(server.read(&mut [0]).unwrap(), 0);
    }
}
