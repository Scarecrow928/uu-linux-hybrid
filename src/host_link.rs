use std::{
    fmt::Write as _,
    fs,
    io::{self, BufRead, BufReader, Write},
    net::{Ipv4Addr, UdpSocket},
    os::fd::{AsRawFd, FromRawFd},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::Duration,
};

pub const HOST: &str = "198.18.0.1";
pub const PEER: &str = "198.18.0.2";
const PEER_LINK: &str = "uuingress0";
const FIXTURE_ADDR: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 17);

// Routes installed through this link are removed by the kernel when either end is deleted.
struct HostLink {
    name: String,
}

impl HostLink {
    fn name(pid: u32) -> String {
        format!("uuin{pid:x}")
    }

    fn attach(pid: u32) -> io::Result<Self> {
        let routes = Command::new("/usr/sbin/ip")
            .args([
                "-j",
                "route",
                "show",
                "table",
                "main",
                "match",
                "198.18.0.0/30",
            ])
            .output()?;
        let routes: Vec<serde_json::Value> =
            serde_json::from_slice(&routes.stdout).map_err(io::Error::other)?;
        if routes
            .iter()
            .any(|route| route.get("dst").and_then(serde_json::Value::as_str) != Some("default"))
        {
            return Err(io::Error::other("宿主机接入的链路网段已被占用"));
        }
        let name = Self::name(pid);
        ip(&[
            "link",
            "add",
            "name",
            &name,
            "type",
            "veth",
            "peer",
            "name",
            PEER_LINK,
            "netns",
            &pid.to_string(),
        ])?;
        let link = Self { name };
        ip(&["addr", "add", &format!("{HOST}/30"), "dev", &link.name])?;
        ip(&["link", "set", "dev", &link.name, "up"])?;
        Ok(link)
    }
    fn remove(&self) -> io::Result<()> {
        Self::remove_named(&self.name)
    }

    fn remove_named(name: &str) -> io::Result<()> {
        if let Err(error) = ip(&["link", "del", "dev", name]) {
            let status = Command::new("/usr/sbin/ip")
                .args(["link", "show", "dev", name])
                .output()?;
            if status.status.success() {
                return Err(error);
            }
        }
        Ok(())
    }
}

impl Drop for HostLink {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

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
    let rule = format!(
        r#"table ip uulinux_host_ingress {{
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
    let path = std::env::temp_dir().join("uulinux-resolv-XXXXXX");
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

fn ip(args: &[&str]) -> io::Result<()> {
    let result = Command::new("/usr/sbin/ip").args(args).output()?;
    if !result.status.success() {
        let message = String::from_utf8_lossy(&result.stderr);
        return Err(io::Error::other(format!(
            "配置宿主机接入链路失败（{}）",
            message.trim()
        )));
    }
    Ok(())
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

enum FixtureExit {
    Stop,
    ControllerLost,
    StartupAborted,
    HelperKilled,
}

pub fn fixture() -> Result<(), Box<dyn std::error::Error>> {
    crate::tun::require_isolation()?;
    ip(&["link", "set", "dev", "lo", "up"])?;
    spawn_fixture_dns(UdpSocket::bind((FIXTURE_DNS, 53))?, false);
    for exit in [
        FixtureExit::Stop,
        FixtureExit::ControllerLost,
        FixtureExit::StartupAborted,
        FixtureExit::HelperKilled,
    ] {
        fixture_run(exit)?;
    }
    println!("已验证默认 DNS 分流、正常停止、控制退出、启动中断及辅助进程强制退出后的回滚。");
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
    if !status.success() && !aborted {
        return Err("接入链路测试端异常退出".into());
    }
    Ok(())
}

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
    let state = matches!(exit, FixtureExit::HelperKilled)
        .then(|| {
            use std::os::unix::fs::DirBuilderExt;
            let directory = std::env::temp_dir().join(format!("uu-host-check-{}", child.id()));
            fs::DirBuilder::new().mode(0o700).create(&directory)?;
            let path = directory.join("lease");
            command.env("UU_HOST_FIXTURE_STATE", &path);
            Ok::<_, io::Error>(path)
        })
        .transpose()?;
    let mut helper = HostHelper::spawn(&mut command)?;
    if matches!(exit, FixtureExit::StartupAborted) {
        drop(helper.input.take());
        helper.expect("host_stopped", "启动中断后未收到回滚结果")?;
        if !helper.child.as_mut().unwrap().wait()?.success() {
            return Err(io::Error::other("启动中断后辅助进程退出失败"));
        }
        helper.stopped = true;
        assert_dns("route.example", false, &FIXTURE_DNS.to_string())?;
        return assert_fixture_cleanup(child.id());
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
    helper.activate()?;
    assert_udp_reuse(&browser_dns, 2, FIXTURE_ADDR)?;
    assert_dns("ordinary.example", false, &ordinary_addr)?;
    assert_dns("route.example", true, &FIXTURE_ADDR.to_string())?;
    assert_dns("route.example", false, &FIXTURE_ADDR.to_string())?;
    let client = UdpSocket::bind((HOST, 0))?;
    client.connect((FIXTURE_ADDR, 42000))?;
    client.set_read_timeout(Some(Duration::from_secs(3)))?;
    client.send(b"uu-ingress")?;
    let mut reply = [0; 32];
    let size = client.recv(&mut reply)?;
    if &reply[..size] != b"uu-ingress" {
        return Err(io::Error::other("接入链路测试应答不匹配"));
    }
    if let Some(state) = state {
        let worker = helper.child.as_mut().unwrap();
        worker.kill()?;
        worker.wait()?;
        helper.stopped = true;
        cleanup_lease(&state)?;
        fs::remove_dir(state.parent().unwrap())?;
    } else if matches!(exit, FixtureExit::ControllerLost) {
        drop(helper.input.take());
        helper.expect("host_stopped", "控制管道意外关闭后未收到回滚结果")?;
        if let Some(child) = helper.child.as_mut()
            && !child.wait()?.success()
        {
            return Err(io::Error::other("控制管道意外关闭后辅助进程退出失败"));
        }
        helper.stopped = true;
    } else {
        helper.stop()?;
    }
    assert_udp_reuse(&browser_dns, 3, Ipv4Addr::new(127, 0, 0, 2))?;
    assert_dns("route.example", false, &ordinary_addr)?;
    assert_fixture_cleanup(child.id())
}

fn assert_fixture_cleanup(pid: u32) -> io::Result<()> {
    let link = Command::new("/usr/sbin/ip")
        .args(["link", "show", "dev", &format!("uuin{pid:x}")])
        .output()?;
    let rules = Command::new("/usr/sbin/ip")
        .args(["rule", "show"])
        .output()?;
    let firewall = Command::new("/usr/sbin/nft")
        .args(["list", "tables"])
        .output()?;
    if link.status.success()
        || String::from_utf8_lossy(&rules.stdout)
            .contains(&(1_000_000 + u64::from(pid)).to_string())
        || String::from_utf8_lossy(&firewall.stdout).contains(&format!("uulinux_dns_{pid}"))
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
        let mut packet = [0; crate::host_dns::MAX_PACKET];
        while let Ok((size, source)) = listener.recv_from(&mut packet) {
            let query = &packet[..size];
            let Some(question) = crate::host_dns::Question::parse(query) else {
                continue;
            };
            if engine && !question.name_is(query, b"\x05route\x07example\x00") {
                let _ = listener.send_to(&question.reply(query, &[]), source);
                continue;
            }
            let destination = if engine {
                FIXTURE_ADDR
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
    Ok(lease(pid, 0, vec![FIXTURE_DNS], true, state.as_deref())?)
}

pub fn fixture_peer() -> Result<(), Box<dyn std::error::Error>> {
    crate::tun::require_isolation()?;
    println!("peer_ready");
    if crate::steam_probe::read_command(&mut io::stdin().lock())? != "link_ready" {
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
            || frame[16..20] != FIXTURE_ADDR.octets()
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
        break;
    }
    let mut unused = [0; 1];
    let _ = io::stdin().lock().read(&mut unused)?;
    Ok(())
}

use std::{
    collections::BTreeSet,
    io::Read,
    net::IpAddr,
    os::unix::fs::MetadataExt,
    sync::{Arc, Mutex},
};

// Existing systemd installations use this socket path.
const CONTROL_SOCKET: &str = "/run/uulinux-host/control.sock";

fn socket_metadata() -> io::Result<fs::Metadata> {
    use std::os::unix::fs::FileTypeExt;

    let metadata = fs::symlink_metadata(CONTROL_SOCKET)?;
    let directory = fs::symlink_metadata("/run/uulinux-host")?;
    if !metadata.file_type().is_socket()
        || metadata.mode() & 0o177 != 0
        || !directory.is_dir()
        || directory.uid() != 0
        || directory.mode() & 0o022 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "宿主机授权套接字权限异常",
        ));
    }
    Ok(metadata)
}

pub fn check_authorization() -> io::Result<bool> {
    let mode = std::env::var("UU_HOST_INGRESS");
    if mode.as_deref() == Ok("0") {
        return Ok(false);
    }
    match socket_metadata() {
        Ok(metadata) if metadata.uid() == unsafe { libc::geteuid() } => Ok(true),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "宿主机辅助服务已授权给另一个 Linux 用户",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound && mode.as_deref() != Ok("1") => {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

pub fn enabled() -> bool {
    use std::os::unix::fs::FileTypeExt;
    match std::env::var("UU_HOST_INGRESS").as_deref() {
        Ok("0") => false,
        Ok("1") => true,
        _ => fs::symlink_metadata(CONTROL_SOCKET).is_ok_and(|metadata| {
            metadata.file_type().is_socket() && metadata.uid() == unsafe { libc::geteuid() }
        }),
    }
}

pub struct HostHelper {
    child: Option<Child>,
    input: Option<Box<dyn Write + Send>>,
    output: BufReader<std::fs::File>,
    stopped: bool,
}

impl HostHelper {
    pub fn start(pid: u32) -> io::Result<Self> {
        use std::os::unix::net::UnixStream;

        socket_metadata().map_err(|error| {
            io::Error::new(error.kind(), format!("需要启动宿主机辅助服务（{error}）"))
        })?;
        Self::from_socket(UnixStream::connect(CONTROL_SOCKET)?, pid, None, 0)
    }

    fn from_socket(
        mut stream: std::os::unix::net::UnixStream,
        pid: u32,
        child: Option<Child>,
        expected_uid: u32,
    ) -> io::Result<Self> {
        use std::os::fd::OwnedFd;
        if peer_uid(stream.as_raw_fd())? != expected_uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "宿主机辅助服务身份无效",
            ));
        }
        writeln!(stream, "{pid}")?;
        let fd: OwnedFd = stream.try_clone()?.into();
        let mut helper = Self {
            child,
            input: Some(Box::new(stream)),
            output: BufReader::new(std::fs::File::from(fd)),
            stopped: false,
        };
        helper.expect("link_ready", "无法创建宿主机接入链路")?;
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
            output: BufReader::new(unsafe { std::fs::File::from_raw_fd(fd) }),
            child: Some(worker),
            stopped: false,
        };
        helper.expect("link_ready", "无法创建测试宿主机接入链路")?;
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
        Self::from_socket(client, pid, Some(helper), unsafe { libc::geteuid() })
    }

    pub fn activate(&mut self) -> io::Result<()> {
        writeln!(self.input.as_mut().unwrap(), "activate")?;
        self.expect("host_ready", "无法启用宿主机 DNS 分流")
    }

    fn expect(&mut self, ready: &str, error: &str) -> io::Result<()> {
        let mut event = libc::pollfd {
            fd: self.output.get_ref().as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut event, 1, 5000) };
        if result <= 0 {
            return Err(io::Error::other(error.to_owned()));
        }
        let mut line = String::new();
        self.output.by_ref().take(64).read_line(&mut line)?;
        if line.trim_end() != ready {
            return Err(io::Error::other(error.to_owned()));
        }
        Ok(())
    }

    pub fn running(&mut self) -> io::Result<bool> {
        if let Some(child) = self.child.as_mut() {
            return Ok(child.try_wait()?.is_none());
        }
        let mut event = libc::pollfd {
            fd: self.output.get_ref().as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut event, 1, 0) };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(result == 0)
    }

    pub fn stop(&mut self) -> io::Result<()> {
        if self.stopped {
            return Ok(());
        }
        self.stopped = true;
        if let Some(mut input) = self.input.take() {
            let _ = writeln!(input, "stop");
        }
        self.expect("host_stopped", "等待宿主机网络配置回滚失败")?;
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

fn peer_uid(fd: std::os::fd::RawFd) -> io::Result<u32> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of_val(&cred) as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if result != 0 || len as usize != std::mem::size_of_val(&cred) {
        return Err(io::Error::last_os_error());
    }
    Ok(cred.uid)
}

struct PolicyRoutes {
    table: String,
    link: String,
    user: String,
    destinations: Mutex<Option<BTreeSet<Ipv4Addr>>>,
}

impl PolicyRoutes {
    fn table(pid: u32) -> String {
        (1_000_000 + u64::from(pid)).to_string()
    }

    fn start(pid: u32, link: &HostLink, uid: u32) -> io::Result<Self> {
        let table = Self::table(pid);
        let user = format!("{uid}-{uid}");
        // Pick a per-worker table and reserve an exact UID scoped rule ahead of the main table.
        ip(&[
            "rule", "add", "pref", "15999", "uidrange", &user, "lookup", &table,
        ])?;
        Ok(Self {
            table,
            link: link.name.clone(),
            user,
            destinations: Mutex::new(Some(BTreeSet::new())),
        })
    }

    fn add(&self, destinations: &BTreeSet<Ipv4Addr>) -> io::Result<()> {
        let mut installed = self.destinations.lock().unwrap();
        let installed = installed.as_mut().ok_or(io::ErrorKind::Interrupted)?;
        for destination in destinations
            .difference(installed)
            .copied()
            .collect::<Vec<_>>()
        {
            if destination.octets()[..3] == [198, 18, 0] || installed.len() >= 4096 {
                return Err(io::Error::other(
                    "合成地址落在控制链路网段或超出路由数量上限",
                ));
            }
            ip(&[
                "route",
                "add",
                &format!("{destination}/32"),
                "via",
                PEER,
                "dev",
                &self.link,
                "table",
                &self.table,
            ])?;
            installed.insert(destination);
        }
        Ok(())
    }

    fn stop(&self) -> io::Result<()> {
        self.destinations.lock().unwrap().take();
        Self::remove_rule(&self.table, &self.user)
    }

    fn remove_rule(table: &str, user: &str) -> io::Result<()> {
        let result = ip(&[
            "rule", "del", "pref", "15999", "uidrange", user, "lookup", table,
        ]);
        if result.is_err() {
            let output = Command::new("/usr/sbin/ip")
                .args(["-j", "rule", "show"])
                .output()?;
            let rules: Vec<serde_json::Value> =
                serde_json::from_slice(&output.stdout).map_err(io::Error::other)?;
            let table_number: u64 = table.parse().map_err(io::Error::other)?;
            if rules.iter().any(|rule| {
                rule["table"].as_str() == Some(table)
                    || rule["table"].as_u64() == Some(table_number)
            }) {
                return result;
            }
        }
        Ok(())
    }
}

impl Drop for PolicyRoutes {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

struct DnsRedirect {
    table: Option<String>,
}

impl DnsRedirect {
    fn table(pid: u32) -> String {
        format!("uulinux_dns_{pid}")
    }

    fn start(pid: u32, uid: u32, mark: u32, port: u16, resolvers: &[IpAddr]) -> io::Result<Self> {
        let table = Self::table(pid);
        let zone = 1000 + pid % 60_000;
        let mut config = format!(
            "table inet {table} {{\n chain zone {{\n  type filter hook output priority raw; policy accept;\n"
        );
        // Give diverted DNS flows a separate conntrack zone. On removal even a browser
        // reusing an existing UDP socket falls back to its original resolver immediately.
        for resolver in resolvers {
            let family = if resolver.is_ipv4() { "ip" } else { "ip6" };
            writeln!(&mut config, "  meta skuid {uid} meta mark != {mark} {family} daddr {resolver} udp dport 53 ct zone set {zone}").unwrap();
        }
        for address in ["127.0.0.1", "::1"] {
            let family = if address.contains(':') { "ip6" } else { "ip" };
            writeln!(
                &mut config,
                "  {family} saddr {address} udp sport {port} ct zone set {zone}"
            )
            .unwrap();
        }
        config
            .push_str(" }\n chain dns {\n  type nat hook output priority dstnat; policy accept;\n");
        for resolver in resolvers {
            let family = if resolver.is_ipv4() { "ip" } else { "ip6" };
            for protocol in ["udp", "tcp"] {
                writeln!(&mut config, "  meta skuid {uid} meta mark != {mark} {family} daddr {resolver} {protocol} dport 53 redirect to :{port}").unwrap();
            }
        }
        config.push_str(" }\n}\n");
        nft(&config)?;
        Ok(Self { table: Some(table) })
    }

    fn stop(&mut self) -> io::Result<()> {
        if let Some(table) = &self.table {
            Self::remove(table)?;
            self.table = None;
        }
        Ok(())
    }

    fn remove(table: &str) -> io::Result<()> {
        nft(&format!(
            "add table inet {table}\ndelete table inet {table}\n"
        ))
    }
}

impl Drop for DnsRedirect {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn nft(config: &str) -> io::Result<()> {
    let mut child = Command::new("/usr/sbin/nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .spawn()?;
    child.stdin.take().unwrap().write_all(config.as_bytes())?;
    if !child.wait()?.success() {
        return Err(io::Error::other("无法应用隔离或分流防火墙规则"));
    }
    Ok(())
}

pub fn helper(in_fixture: bool) -> io::Result<()> {
    if in_fixture {
        let outside =
            std::env::var_os("UU_HOST_TEST_PARENT_NETNS").ok_or(io::ErrorKind::PermissionDenied)?;
        if fs::read_link("/proc/self/ns/net")?.as_os_str() == outside {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    let uid = peer_uid(libc::STDIN_FILENO)?;
    let pid = crate::steam_probe::read_command(&mut io::stdin().lock())?
        .parse::<u32>()
        .map_err(io::Error::other)?;
    let state = if in_fixture {
        None
    } else {
        Some(service_state()?)
    };
    lease(pid, uid, system_resolvers()?, in_fixture, state.as_deref())
}

fn service_state() -> io::Result<PathBuf> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let path = std::env::var_os("RUNTIME_DIRECTORY")
        .map(PathBuf::from)
        .filter(|path| path.parent() == Some(Path::new("/run")))
        .ok_or_else(|| io::Error::other("缺少 systemd 管理的运行目录"))?;
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o077 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(path.join("lease"))
}

pub fn cleanup_service() -> io::Result<()> {
    cleanup_lease(&service_state()?)
}

fn cleanup_lease(path: &Path) -> io::Result<()> {
    let (pid, uid): (u32, u32) = match fs::read(path) {
        Ok(data) => serde_json::from_slice(&data)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let dns = DnsRedirect::remove(&DnsRedirect::table(pid));
    let routes = PolicyRoutes::remove_rule(&PolicyRoutes::table(pid), &format!("{uid}-{uid}"));
    let link = HostLink::remove_named(&HostLink::name(pid));
    dns.and(routes).and(link)?;
    fs::remove_file(path)
}

pub fn system_resolvers() -> io::Result<Vec<IpAddr>> {
    Ok(fs::read_to_string("/etc/resolv.conf")?
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next()? == "nameserver")
                .then(|| words.next()?.parse().ok())
                .flatten()
        })
        .take(3)
        .collect())
}

static HELPER_STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

extern "C" fn end_lease(_: libc::c_int) {
    HELPER_STOP.store(true, std::sync::atomic::Ordering::Relaxed);
}

fn watch_controller(input: &mut impl Read) -> io::Result<()> {
    use std::sync::atomic::Ordering;
    let mut event = libc::pollfd {
        fd: libc::STDIN_FILENO,
        events: libc::POLLIN,
        revents: 0,
    };
    while !HELPER_STOP.load(Ordering::Relaxed) {
        let result = unsafe { libc::poll(&mut event, 1, 150) };
        if result > 0 {
            let _ = input.read(&mut [0; 1])?;
            break;
        }
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
    Ok(())
}

fn lease(
    pid: u32,
    uid: u32,
    resolvers: Vec<IpAddr>,
    in_fixture: bool,
    state: Option<&Path>,
) -> io::Result<()> {
    if resolvers.is_empty() {
        return Err(io::Error::other("无法读取原系统 DNS 解析器"));
    }
    let process = std::path::PathBuf::from(format!("/proc/{pid}"));
    if (!in_fixture && unsafe { libc::geteuid() } != 0)
        || process.metadata()?.uid() != uid
        || fs::read_link(process.join("ns/net"))? == fs::read_link("/proc/self/ns/net")?
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "接入目标必须为请求用户的独立网络命名空间",
        ));
    }
    let mut handler: libc::sigaction = unsafe { std::mem::zeroed() };
    handler.sa_sigaction = end_lease as *const () as usize;
    for signal in [libc::SIGTERM, libc::SIGINT] {
        if unsafe { libc::sigaction(signal, &handler, std::ptr::null_mut()) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let link = HostLink::attach(pid)?;
    if let Some(state) = state {
        fs::write(state, serde_json::to_vec(&(pid, uid))?)?;
    }
    let mark = 0x554c_0000 | (pid & 0xffff);
    let _engine_dns = crate::host_dns::Proxy::start_engine_resolver(resolvers.clone(), mark)?;
    println!("link_ready");
    let mut input = io::stdin().lock();
    match crate::steam_probe::read_command(&mut input) {
        Ok(command) if command == "activate" => {}
        Ok(command) if command == "stop" => return close_inactive_link(&link, state),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
            return close_inactive_link(&link, state);
        }
        Err(error) => return Err(error),
        _ => return Err(io::Error::other("缺少宿主机接入启动信号")),
    }
    let routes = Arc::new(PolicyRoutes::start(pid, &link, uid)?);
    let registered = routes.clone();
    let proxy = crate::host_dns::Proxy::start(
        resolvers.clone(),
        mark,
        Arc::new(move |addresses| registered.add(addresses)),
    )?;
    let mut redirect = DnsRedirect::start(pid, uid, mark, proxy.port, &resolvers)?;
    println!("host_ready");
    // stdin belongs to the controller. An unexpected controller exit also releases the lease.
    let result = watch_controller(&mut input);
    let dns = redirect.stop();
    drop(proxy);
    let rules = routes.stop();
    let link_result = link.remove();
    let result = result.and(dns).and(rules).and(link_result);
    if result.is_ok() {
        report_stopped(state)?;
    }
    result
}

fn close_inactive_link(link: &HostLink, state: Option<&Path>) -> io::Result<()> {
    link.remove()?;
    report_stopped(state)
}

fn report_stopped(state: Option<&Path>) -> io::Result<()> {
    if let Some(state) = state {
        fs::remove_file(state)?;
    }
    // The controller may have already exited.
    let _ = writeln!(io::stdout().lock(), "host_stopped");
    Ok(())
}
