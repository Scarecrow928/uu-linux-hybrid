use uu_linux_hybrid_hostd::protocol::{Event, Request};
pub mod probe;
use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::fd::AsRawFd,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

use uu_linux_hybrid::control::{NodeRejection, PendingNodeConnection, RouteGrant, RouteNodeLogin};

use crate::{components::Component, tun};

pub const HOST: &str = "steamcommunity.com";
pub const UPLINK: &str = "uuuplink";
pub const GAME: &str = "59531699e3a8b26643f1c001";
pub(crate) const CAPTURE_FAILED: &str = "session_error dns_capture";
const CAPTURE_FAILED_REASON: &str = "Wine 实时 DNS 捕获失败，已中止加速。请在诊断页运行离线自检。";
pub(crate) const NODE_CONTROL_ENDED: &str = "session_error node_control";
pub(crate) const NODE_CONTROL_START_FAILED: &str = "node_control_start_failed";
pub(crate) const NODE_CONTROL_START_REJECTED: &str = "node_control_start_rejected ";
const NODE_CONTROL_ENDED_REASON: &str = "加速节点控制连接已断开，本次加速会话已结束。";

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Client {
    Curl,
    Chromium,
}

pub use uu_linux_hybrid_hostd::dns::valid_host;

#[derive(Clone, Copy)]
enum Mode<'a> {
    Probe(Client),
    Route,
    HostFixture(&'a [String]),
    HostFixtureRoute,
}

pub struct Namespace {
    component_build: i32,
    pub targets: uu_linux_hybrid_hostd::protocol::Targets,
    _component_lease: Option<crate::components::Lease>,
    worker: Child,
    uplink: Option<Child>,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
    host: Option<crate::host_link::HostHelper>,
    live_route: bool,
    network: Option<std::path::PathBuf>,
    pub metrics: Option<std::os::unix::net::UnixDatagram>,
    worker_failure: Option<&'static str>,
}

impl Namespace {
    pub fn prepare_route(
        grant: &RouteGrant,
        client: Option<Client>,
        component: &Component,
        capture: crate::wine::capture::Mode,
    ) -> io::Result<Self> {
        let mode = client.map_or(Mode::Route, Mode::Probe);
        let mut session = Self::prepare(grant, mode, component, Some(capture))
            .map_err(|error| io::Error::other(error.to_string()))?;
        writeln!(session.input.as_mut().unwrap(), "prepare_node")?;
        if session.event(&AtomicBool::new(false), Duration::from_secs(5))? != "node_prepared" {
            return Err(io::Error::other("节点隔离出口未返回就绪状态"));
        }
        Ok(session)
    }

    pub fn connect_node(&mut self) -> io::Result<()> {
        writeln!(self.input.as_mut().unwrap(), "connect_node")
    }

    pub fn finish_route(&mut self, grant: &RouteGrant, client: Option<Client>) -> Result<()> {
        let input = self.input.as_mut().unwrap();
        serde_json::to_writer(
            &mut *input,
            &(&grant.password, &grant.acl_rules, &grant.node_login),
        )?;
        writeln!(input)?;
        self.enable_route(client.map_or(Mode::Route, Mode::Probe), None)
    }

    fn start_mode_with_parent(
        grant: &RouteGrant,
        mode: Mode<'_>,
        fixture_parent: Option<&std::ffi::OsStr>,
        component: &Component,
    ) -> Result<Self> {
        let mut session = Self::prepare(grant, mode, component, None)?;
        session.enable_route(mode, fixture_parent)?;
        Ok(session)
    }

    fn prepare(
        grant: &RouteGrant,
        mode: Mode<'_>,
        component: &Component,
        capture: Option<crate::wine::capture::Mode>,
    ) -> Result<Self> {
        let original = fs::read_link("/proc/self/ns/net")?;
        let mut command = Command::new("unshare");
        if matches!(mode, Mode::Probe(Client::Chromium) | Mode::HostFixture(_)) {
            // Retain the real UID for the Chromium sandbox.
            command.args(["--map-current-user", "--keep-caps"]);
        } else {
            command.arg("--map-root-user");
        }
        if matches!(mode, Mode::Route | Mode::HostFixtureRoute) {
            command.arg("--mount");
            command.env("UU_HOST_PARENT_MNTNS", fs::read_link("/proc/self/ns/mnt")?);
        }
        command.args(["--net", "--"]).arg(std::env::current_exe()?);
        match mode {
            Mode::Probe(client) => {
                command.arg("--steam-route-namespace");
                if client == Client::Chromium {
                    command.arg("chromium");
                }
            }
            Mode::Route | Mode::HostFixtureRoute => {
                command.arg("--route-session-namespace");
            }
            Mode::HostFixture(targets) => {
                command.arg("--host-web-namespace").args(targets);
            }
        }
        if let Some(capture) = capture {
            crate::wine::capture::prepare_worker(&mut command, capture);
        }
        component.configure_worker(&mut command);
        let metrics = if matches!(mode, Mode::Route) {
            crate::metrics::attach(&mut command)
        } else {
            None
        };
        let mut worker = command
            .env("UU_TUN_PARENT_NETNS", original)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut session = Self {
            component_build: component.build,
            targets: Default::default(),
            _component_lease: component.lease.clone(),
            input: worker.stdin.take(),
            output: BufReader::new(worker.stdout.take().unwrap()),
            worker,
            uplink: None,
            host: None,
            live_route: !matches!(mode, Mode::HostFixture(_)),
            network: None,
            metrics,
            worker_failure: None,
        };
        let input = session.input.as_mut().unwrap();
        serde_json::to_writer(&mut *input, grant)?;
        writeln!(input)?;
        let ready = session.event(&AtomicBool::new(false), Duration::from_millis(4500))?;
        if ready != "namespace_ready" {
            return Err("加速网络命名空间未能启动".into());
        }
        let network = fs::read_link(format!("/proc/{}/ns/net", session.worker.id()))?;
        if network == fs::read_link("/proc/self/ns/net")? {
            return Err("加速工作进程没有进入独立网络命名空间".into());
        }
        session.network = Some(network);
        session.uplink = Some(
            Command::new("slirp4netns")
                .args([
                    "--configure",
                    "--disable-host-loopback",
                    "--disable-dns",
                    "--exit-fd",
                    "0",
                    "--ready-fd",
                    "1",
                ])
                .arg(session.worker.id().to_string())
                .arg(UPLINK)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?,
        );
        let ready = session.uplink.as_mut().unwrap().stdout.as_mut().unwrap();
        await_signal(ready.as_raw_fd(), "隔离出口未能启动")?;
        let mut signal = [0];
        ready.read_exact(&mut signal)?;
        if signal != *b"1" {
            return Err("隔离出口没有返回就绪状态".into());
        }
        Ok(session)
    }

    fn enable_route(
        &mut self,
        mode: Mode<'_>,
        fixture_parent: Option<&std::ffi::OsStr>,
    ) -> Result<()> {
        self.host = match mode {
            Mode::HostFixtureRoute => Some(crate::host_link::HostHelper::start_real_fixture(
                self.worker.id(),
                fixture_parent.expect("outer network identity"),
            )?),
            Mode::Route => crate::host_link::HostHelper::start(self.worker.id())?,
            _ => None,
        };
        let input = self.input.as_mut().unwrap();
        if self.host.is_some() {
            writeln!(input, "uplink_ready host")?;
        } else {
            writeln!(input, "uplink_ready")?;
        }
        Ok(())
    }

    pub fn wait_ready(&mut self, cancel: &AtomicBool) -> io::Result<()> {
        let line = self.event(cancel, Duration::from_secs(35))?;
        if line != "session_ready" {
            if line == NODE_CONTROL_START_FAILED {
                return Err(io::Error::other("未能建立加速节点控制连接。"));
            }
            if let Some(rejection) = node_rejection_event(&line) {
                return Err(io::Error::other(rejection));
            }
            for (prefix, context) in [
                ("adapter_setup_failed=", "Wine 网络适配器初始化失败"),
                ("load_error=", "Wine 路由 DLL 加载失败"),
                ("start_result=", "官方路由引擎启动失败"),
            ] {
                if let Some(code) = line
                    .strip_prefix(prefix)
                    .and_then(|code| code.parse::<i32>().ok())
                {
                    return Err(io::Error::other(format!("{context}（{code}）")));
                }
            }
            return Err(io::Error::other("Wine 路由引擎未返回就绪状态"));
        }
        if let Some(helper) = self.host.as_mut() {
            helper.activate(self.targets.clone())?;
        }
        Ok(())
    }

    pub fn component_build(&self) -> i32 {
        self.component_build
    }

    pub fn game_traffic(&self) -> Option<crate::metrics::GameTraffic> {
        self.host.as_ref()?.traffic
    }
    pub fn routing(&self) -> Option<&uu_linux_hybrid_hostd::protocol::Routing> {
        self.host.as_ref()?.routing.as_ref()
    }
    pub fn request(&mut self, request: Request) -> io::Result<Event> {
        self.host
            .as_mut()
            .ok_or_else(|| io::Error::other("宿主链路未连接"))?
            .request(request)
    }
    pub fn host_connected(&self) -> bool {
        self.host.is_some()
    }

    pub fn verify(&mut self, host: &str, cancel: &AtomicBool) -> io::Result<(u16, usize)> {
        if !valid_host(host) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "请输入有效域名",
            ));
        }
        if self.host_connected() {
            return self.verify_host(host, "", cancel);
        }
        writeln!(self.input.as_mut().unwrap(), "probe {host}")?;
        let event = self.event(cancel, Duration::from_secs(25))?;
        let (status, packets) = event
            .strip_prefix("probe_ok ")
            .and_then(|line| line.split_once(' '))
            .and_then(|(status, packets)| Some((status.parse().ok()?, packets.parse().ok()?)))
            .ok_or_else(|| {
                io::Error::other(
                    event
                        .strip_prefix("probe_error ")
                        .unwrap_or("当前会话 HTTPS 联测未通过")
                        .to_owned(),
                )
            })?;
        Ok((status, packets))
    }

    fn counters(&mut self, cancel: &AtomicBool) -> io::Result<(usize, usize)> {
        writeln!(self.input.as_mut().unwrap(), "counters")?;
        self.event(cancel, Duration::from_secs(2))?
            .strip_prefix("packets=")
            .and_then(|value| value.split_once(' '))
            .and_then(|(sent, received)| Some((sent.parse().ok()?, received.parse().ok()?)))
            .ok_or_else(|| io::Error::other("无法取得当前会话的 TUN 收发计数"))
    }

    // Route selection happens in nft output, after the initial FIB lookup.
    fn mapped(&mut self, address: std::net::Ipv4Addr) -> io::Result<bool> {
        match self.request(Request::CheckMapping { address })? {
            Event::Mapping { mapped } => Ok(mapped),
            _ => Err(io::Error::other(
                "无法确认宿主 DNS 映射，请同步更新控制端和 hostd。",
            )),
        }
    }

    fn verify_host(
        &mut self,
        host: &str,
        file: &str,
        cancel: &AtomicBool,
    ) -> io::Result<(u16, usize)> {
        let (before_sent, before_received) = self.counters(cancel)?;
        let url = format!("https://{host}/{file}");
        let mut curl = Command::new("curl")
            .args([
                "-q",
                "-4",
                "--noproxy",
                "*",
                "--silent",
                "--max-time",
                "16",
                "--max-filesize",
                "4194304",
                "--output",
                "/dev/null",
                "--write-out",
                "%{http_code} %{ssl_verify_result} %{size_download} %{remote_ip}",
                &url,
            ])
            .stdout(Stdio::piped())
            .spawn()?;
        while curl.try_wait()?.is_none() {
            if cancel.load(Ordering::Acquire) {
                terminate(&mut curl);
                return Err(io::ErrorKind::Interrupted.into());
            }
            if let Err(error) = self.check_running() {
                terminate(&mut curl);
                return Err(error);
            }
            thread::sleep(Duration::from_millis(50));
        }
        let output = curl.wait_with_output()?;
        let (after_sent, after_received) = self.counters(cancel)?;
        let sent = after_sent.saturating_sub(before_sent);
        let packets = after_received.saturating_sub(before_received);
        let report = String::from_utf8_lossy(&output.stdout);
        let mut fields = report.split_whitespace();
        let status = fields
            .next()
            .and_then(|code| code.parse::<u16>().ok())
            .unwrap_or(0);
        let verified = fields.next() == Some("0");
        let size = fields
            .next()
            .and_then(|count| count.parse::<u64>().ok())
            .unwrap_or(0);
        let address = fields
            .next()
            .and_then(|address| address.parse::<std::net::Ipv4Addr>().ok());
        let Some(address) = address else {
            return Err(io::Error::other(format!(
                "宿主机联测未建立 IPv4 HTTPS 连接（HTTP {status:03}，curl {}，TUN 发包 {sent}，回包 {packets}）",
                output.status
            )));
        };
        if !self.mapped(address)? {
            return Err(io::Error::other(
                "宿主机请求未进入当前加速路由。请检查域名规则、DNS 和已有连接。",
            ));
        }
        if !output.status.success() || !(200..300).contains(&status) || !verified || size == 0 {
            return Err(io::Error::other(format!(
                "宿主机 HTTPS 联测未通过（HTTP {status:03}，curl {}）",
                output.status
            )));
        }
        if packets == 0 {
            return Err(io::Error::other("宿主机请求期间未观察到 TUN 回包"));
        }
        Ok((status, packets))
    }

    fn event(&mut self, cancel: &AtomicBool, timeout: Duration) -> io::Result<String> {
        if let Some(reason) = self.worker_failure {
            return Err(io::Error::other(reason));
        }
        let deadline = Instant::now() + timeout;
        let mut line = Vec::new();
        loop {
            if cancel.load(Ordering::Acquire) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "等待路由引擎状态超时",
                ));
            }
            let mut poll = libc::pollfd {
                fd: self.output.get_ref().as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            if self.output.buffer().is_empty() {
                let remaining = deadline.saturating_duration_since(Instant::now());
                let wait_ms = remaining.as_millis().clamp(1, 100) as i32;
                let result = unsafe { libc::poll(&mut poll, 1, wait_ms) };
                if result < 0 {
                    let error = io::Error::last_os_error();
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(error);
                }
                if result == 0 {
                    continue;
                }
            }
            // poll guarantees available bytes, not a full line. Never block
            // waiting for a delimiter or accept a partial event at EOF.
            let bytes = self.output.fill_buf()?;
            if bytes.is_empty() {
                return Err(io::Error::other("隔离路由引擎已退出"));
            }
            let end = bytes.iter().position(|&b| b == b'\n');
            let n = end.unwrap_or(bytes.len());
            if line.len() + n > 4096 {
                return Err(io::Error::other("路由引擎状态消息过长"));
            }
            line.extend_from_slice(&bytes[..n]);
            self.output.consume(n + usize::from(end.is_some()));
            if end.is_none() {
                continue;
            }
            let line = std::str::from_utf8(&line)
                .map_err(io::Error::other)?
                .trim_end();
            let reason = match line {
                NODE_CONTROL_ENDED => NODE_CONTROL_ENDED_REASON,
                CAPTURE_FAILED => {
                    crate::wine::capture::reset();
                    CAPTURE_FAILED_REASON
                }
                _ => return Ok(line.to_owned()),
            };
            self.worker_failure = Some(reason);
            return Err(io::Error::other(reason));
        }
    }

    pub fn check_running(&mut self) -> io::Result<()> {
        let worker_running = self.worker.try_wait()?.is_none();
        if !worker_running && self.worker_failure.is_none() {
            // A worker can report a failure while the controller is idle between probes.
            let cancel = AtomicBool::new(false);
            let deadline = Instant::now() + Duration::from_millis(250);
            while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
                if self.event(&cancel, remaining).is_err() {
                    break;
                }
            }
        }
        if let Some(reason) = self.worker_failure {
            return Err(io::Error::other(reason));
        }
        if !worker_running {
            return Err(io::Error::other("隔离路由引擎意外退出"));
        }
        if let Some(helper) = self.host.as_mut()
            && !helper.running()?
        {
            return Err(io::Error::other("宿主机网络接入意外停止"));
        }
        if let Some(status) = self.uplink.as_mut().unwrap().try_wait()? {
            return Err(io::Error::other(format!(
                "隔离网络出口意外退出（{status}）"
            )));
        }
        Ok(())
    }

    pub fn stop(&mut self) -> io::Result<()> {
        let host = self.release_host().unwrap_or(Ok(()));
        drop(self.input.take());
        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            if let Some(status) = self.worker.try_wait()? {
                return if status.success() {
                    host
                } else {
                    Err(io::Error::other(format!("隔离路由引擎停止返回 {status}")))
                };
            }
            thread::sleep(Duration::from_millis(50));
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "隔离路由引擎停止超时",
        ))
    }

    pub(crate) fn release_host(&mut self) -> Option<io::Result<()>> {
        self.host.take().map(|mut helper| helper.stop())
    }
}

fn node_rejection_event(line: &str) -> Option<NodeRejection> {
    let mut fields = line
        .strip_prefix(NODE_CONTROL_START_REJECTED)?
        .split_ascii_whitespace();
    let result = fields.next()?.parse().ok()?;
    let error_code = match fields.next() {
        Some(value) => Some(value.parse().ok()?),
        None => None,
    };
    if result == 0 || fields.next().is_some() {
        return None;
    }
    Some(NodeRejection { result, error_code })
}

impl Drop for Namespace {
    fn drop(&mut self) {
        if self.input.is_some() {
            let _ = self.stop();
        }
        let clean = matches!(self.worker.try_wait(), Ok(Some(status)) if status.success());
        terminate(&mut self.worker);
        if !clean {
            if let Some(network) = self.network.as_deref() {
                reap_namespace(network);
            }
            if self.live_route {
                crate::wine::reap_abandoned_route();
            }
        }
        if let Some(uplink) = self.uplink.as_mut() {
            terminate(uplink);
        }
    }
}

fn reap_namespace(network: &std::path::Path) {
    use std::os::{
        fd::{FromRawFd, OwnedFd},
        unix::fs::MetadataExt,
    };
    let Ok(processes) = fs::read_dir("/proc") else {
        return;
    };
    let uid = unsafe { libc::geteuid() };
    for process in processes.flatten() {
        let Some(id) = process
            .file_name()
            .to_str()
            .and_then(|text| text.parse::<i32>().ok())
        else {
            continue;
        };
        if !process
            .metadata()
            .is_ok_and(|metadata| metadata.uid() == uid)
            || !fs::read_link(process.path().join("ns/net"))
                .is_ok_and(|namespace| namespace == network)
        {
            continue;
        }
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, id, 0) };
        if fd < 0 {
            continue;
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        // Recheck membership after opening the pidfd to avoid signalling a reused PID.
        if fs::read_link(process.path().join("ns/net")).is_ok_and(|namespace| namespace == network)
        {
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    owned.as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            };
        }
    }
}

fn await_signal(fd: std::os::fd::RawFd, error: &str) -> io::Result<()> {
    let mut event = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    if unsafe { libc::poll(&mut event, 1, 4500) } <= 0 {
        return Err(io::Error::other(error));
    }
    Ok(())
}

fn terminate(child: &mut Child) {
    if !matches!(child.try_wait(), Ok(Some(_))) {
        let _ = child.kill();
        let _ = child.wait();
    }
}

fn namespace_input() -> Result<(RouteGrant, BufReader<io::Stdin>, String)> {
    let mut input = BufReader::new(io::stdin());
    let grant = serde_json::from_str(&read_command(&mut input)?)?;
    println!("namespace_ready");
    let mode = read_command(&mut input)?;
    Ok((grant, input, mode))
}

pub fn in_namespace(client: Option<Client>) -> Result<()> {
    tun::require_isolation()?;
    let (mut grant, mut input, mut mode) = namespace_input()?;
    let mut pending = None;
    if mode == "prepare_node" {
        tun::configure_uplink(&grant)?;
        println!("node_prepared");
        match read_command(&mut input) {
            Ok(command) if command == "connect_node" => {}
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            _ => return Err("缺少节点建连指令".into()),
        }
        pending = Some(PendingNodeConnection::connect(&grant));
        let authorization = match read_command(&mut input) {
            Ok(line) => line,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        let (password, acl_rules, login): (String, String, RouteNodeLogin) =
            serde_json::from_str(&authorization)?;
        if password.is_empty() {
            return Err("节点登录缺少启动授权".into());
        }
        grant.password = password;
        grant.acl_rules = acl_rules;
        grant.node_login = Some(login);
        mode = read_command(&mut input)?;
    }
    if mode != "uplink_ready" && (client.is_some() || mode != "uplink_ready host") {
        return Err("缺少隔离出口".into());
    }
    match client {
        Some(client) => tun::steam_bridge(&grant, client, pending),
        None => tun::serve_route(&grant, input, mode == "uplink_ready host", pending),
    }
}

pub use uu_linux_hybrid_hostd::read_command;

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(mut worker: Child) -> Namespace {
        Namespace {
            component_build: 5263,
            targets: Default::default(),
            _component_lease: None,
            input: None,
            output: BufReader::new(worker.stdout.take().unwrap()),
            worker,
            uplink: None,
            host: None,
            live_route: false,
            network: None,
            metrics: None,
            worker_failure: None,
        }
    }

    #[test]
    fn incomplete_worker_frame_obeys_the_deadline() {
        let mut session = fixture(
            Command::new("sh")
                .args(["-c", "printf session_ready; exec sleep 1"])
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let error = session
            .event(&AtomicBool::new(false), Duration::from_millis(150))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(session.worker.try_wait().unwrap().is_none());
    }

    #[test]
    fn worker_messages_require_a_newline_and_have_a_size_limit() {
        for script in ["printf session_ready", "head -c 65536 /dev/zero; echo"] {
            let mut session = fixture(
                Command::new("sh")
                    .args(["-c", script])
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap(),
            );
            assert!(
                session
                    .event(&AtomicBool::new(false), Duration::from_secs(2))
                    .is_err()
            );
        }
    }

    #[test]
    fn unexpected_exit_is_not_a_successful_stop() {
        let mut worker = fixture(Command::new("true").stdout(Stdio::piped()).spawn().unwrap());
        worker.worker.wait().unwrap();
        assert!(
            worker
                .check_running()
                .unwrap_err()
                .to_string()
                .contains("路由引擎意外退出")
        );

        let mut session = fixture(
            Command::new("sleep")
                .arg("20")
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        session.uplink = Some(Command::new("false").spawn().unwrap());
        session.uplink.as_mut().unwrap().wait().unwrap();
        assert!(
            session
                .check_running()
                .unwrap_err()
                .to_string()
                .contains("网络出口意外退出")
        );
    }

    #[test]
    fn reports_node_authorization_rejection_before_engine_start() {
        let mut session = fixture(
            Command::new("/bin/sh")
                .args(["-c", "echo 'node_control_start_rejected 1 1'; exit 1"])
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let error = session.wait_ready(&AtomicBool::new(false)).unwrap_err();
        let rejection = error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<NodeRejection>())
            .unwrap();
        assert_eq!(rejection.result, 1);
        assert_eq!(rejection.error_code, Some(1));
    }

    #[test]
    fn preserves_session_failure_during_poll_and_after_worker_exit() {
        for (event, reason) in [
            (NODE_CONTROL_ENDED, NODE_CONTROL_ENDED_REASON),
            (CAPTURE_FAILED, CAPTURE_FAILED_REASON),
        ] {
            for read_during_probe in [false, true] {
                let worker = Command::new("/bin/sh")
                    .args([
                        "-c",
                        "printf '%s\\n' \"$@\"; exit 1",
                        "fixture",
                        "session_ready",
                        event,
                        "stop_result=0",
                    ])
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap();
                let mut session = fixture(worker);
                if read_during_probe {
                    let cancel = AtomicBool::new(false);
                    let timeout = Duration::from_secs(2);
                    assert_eq!(session.event(&cancel, timeout).unwrap(), "session_ready");
                    assert_eq!(
                        session.event(&cancel, timeout).unwrap_err().to_string(),
                        reason
                    );
                }
                assert!(!session.worker.wait().unwrap().success());
                assert_eq!(session.check_running().unwrap_err().to_string(), reason);
            }
        }
    }
}
