use std::collections::BTreeSet;
mod discovery;
pub mod dns;
mod game_routes;
mod listener;
pub use listener::listen;
pub mod protocol;
use protocol::{Event, Frames, Request, Routing, State};
use std::time::{Duration, Instant};
mod routes;
mod traffic;
use std::{
    fmt::Write as _,
    fs,
    io::{self, BufRead, Read, Write},
    net::{IpAddr, Ipv4Addr},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
};
pub const HOST: &str = "198.18.0.1";
pub const PEER: &str = "198.18.0.2";
pub const PEER_LINK: &str = "uuingress0";
pub fn read_command(input: &mut impl BufRead) -> io::Result<String> {
    let mut line = String::new();
    input.take(256 * 1024).read_line(&mut line)?;
    if !line.ends_with('\n') {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    line.truncate(line.len() - 1);
    Ok(line)
}
// Routes installed through this link are removed by the kernel when either end is deleted.
pub struct HostLink {
    name: String,
    lease: Option<u32>,
}

impl HostLink {
    pub fn name(pid: u32) -> String {
        format!("uuin{pid:x}")
    }

    fn check_subnet() -> io::Result<()> {
        // "match" finds covering routes only. Also reject host addresses
        // and narrower routes inside the link subnet before writing a lease.
        for (table, selector) in [("main", "match"), ("all", "root")] {
            let output = Command::new("/usr/sbin/ip")
                .args([
                    "-j",
                    "-4",
                    "route",
                    "show",
                    "table",
                    table,
                    selector,
                    "198.18.0.0/30",
                ])
                .output()?;
            if !output.status.success() {
                return Err(io::Error::other("无法确认宿主机接入网段是否可用"));
            }
            let routes: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout)?;
            if routes.iter().any(|route| route["dst"] != "default") {
                return Err(io::Error::other("宿主机接入的链路网段已被占用"));
            }
        }
        Ok(())
    }

    fn attach(pid: u32, id: u32, namespace: &fs::File) -> io::Result<Self> {
        let name = Self::name(pid);
        let target = format!("/proc/{}/fd/{}", std::process::id(), namespace.as_raw_fd());
        ip(&[
            "link", "add", "name", &name, "type", "veth", "peer", "name", PEER_LINK, "netns",
            &target,
        ])?;
        // PID-derived names can be reused after a crash. Tag this veth before
        // bringing it up so cleanup can distinguish it from a replacement.
        // If tagging fails, let teardown of the worker namespace remove the
        // peer. Never delete an unverified link by its name alone.
        ip(&["link", "set", "dev", &name, "alias", &Self::alias(id)])?;
        let link = Self {
            name,
            lease: Some(id),
        };
        ip(&["addr", "add", &format!("{HOST}/30"), "dev", &link.name])?;
        ip(&["link", "set", "dev", &link.name, "up"])?;
        Ok(link)
    }

    fn alias(id: u32) -> String {
        format!("uu-linux-hybrid-{id}")
    }

    fn remove(&mut self) -> io::Result<()> {
        if let Some(id) = self.lease.take() {
            Self::remove_named(&self.name, id)?;
        }
        Ok(())
    }

    fn lookup(name: &str) -> io::Result<Option<serde_json::Value>> {
        let output = Command::new("/usr/sbin/ip")
            .args(["-j", "-d", "link", "show"])
            .output()?;
        if !output.status.success() {
            return Err(io::Error::other("无法确认宿主机网卡状态"));
        }
        let links: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout)?;
        Ok(links.into_iter().find(|link| link["ifname"] == name))
    }

    fn remove_named(name: &str, id: u32) -> io::Result<()> {
        let Some(link) = Self::lookup(name)? else {
            return Ok(());
        };
        if link["linkinfo"]["info_kind"] != "veth" || link["ifalias"] != Self::alias(id) {
            return Err(io::Error::other(format!(
                "网卡 {name} 不属于当前租约，已保留"
            )));
        }
        if let Err(error) = ip(&["link", "del", "dev", name])
            && Self::lookup(name)?.is_some()
        {
            return Err(error);
        }
        Ok(())
    }
}

impl Drop for HostLink {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

pub fn ip(args: &[&str]) -> io::Result<()> {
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

pub fn peer_credentials(fd: std::os::fd::RawFd) -> io::Result<libc::ucred> {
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
    Ok(cred)
}

pub fn nft(config: &str) -> io::Result<()> {
    let mut child = Command::new("/usr/sbin/nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .spawn()?;
    let written = child.stdin.take().unwrap().write_all(config.as_bytes());
    let status = child.wait()?;
    written?;
    if !status.success() {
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
    write_timeout(5)?;
    let uid = peer_credentials(libc::STDIN_FILENO)?.uid;
    let mut frames = Frames::default();
    let pid = match frames.receive(libc::STDIN_FILENO, Instant::now() + Duration::from_secs(5))? {
        Some(Request::Ping) => return Event::Pong.report(),
        Some(Request::Open { pid }) if pid > 0 => pid,
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let state = if in_fixture {
        None
    } else {
        Some(service_state()?)
    };
    lease(
        pid,
        uid,
        system_resolvers(state.as_deref() == Some(Path::new(listener::LEASE)))?,
        in_fixture,
        state.as_deref(),
        frames,
    )
}

fn write_timeout(seconds: libc::time_t) -> io::Result<()> {
    let timeout = libc::timeval {
        tv_sec: seconds,
        tv_usec: 0,
    };
    if unsafe {
        libc::setsockopt(
            libc::STDIN_FILENO,
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            (&timeout as *const libc::timeval).cast(),
            std::mem::size_of_val(&timeout) as _,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn service_state() -> io::Result<PathBuf> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let path = std::env::var_os("RUNTIME_DIRECTORY")
        .map(PathBuf::from)
        .filter(|path| {
            path.parent() == Some(Path::new("/run")) || path == Path::new(listener::STATE)
        })
        .ok_or_else(|| io::Error::other("缺少宿主服务运行目录"))?;
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o077 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(path.join("lease"))
}

pub fn cleanup_service() -> io::Result<()> {
    let path = service_state()?;
    if path.try_exists()? {
        let _lock = network_lock()?;
        cleanup_lease(&path)?;
    }
    // Successful requests (including ping) leave no per-connection directory.
    let _ = fs::remove_file(path.with_extension("pending"));
    fs::remove_dir(path.parent().unwrap())
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseRecord {
    pub pid: u32,
    id: u32,
}

pub fn cleanup_lease(path: &Path) -> io::Result<()> {
    cleanup_with(path, HostLink::remove_named)
}

// A stale PID may now refer to an unrelated interface. Remove only the
// lease-specific rules and require the old link to be gone before proceeding.
pub fn recover_lease(path: &Path) -> io::Result<()> {
    cleanup_with(path, |name, _| {
        if HostLink::lookup(name)?.is_some() {
            return Err(io::Error::other(format!(
                "上次网络回滚未完成，请检查 {name} 和 {}",
                path.display()
            )));
        }
        Ok(())
    })
}

fn cleanup_with(
    path: &Path,
    finish_link: impl FnOnce(&str, u32) -> io::Result<()>,
) -> io::Result<()> {
    // The listener's runtime directory may be reused after a crash.
    // Never follow a substituted symlink or wait for a writer on a FIFO.
    let mut file = match fs::File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || metadata.len() > 1024
    {
        return Err(io::Error::other("宿主网络租约文件异常"));
    }
    let mut data = Vec::new();
    file.read_to_end(&mut data)?;
    let LeaseRecord { pid, id } = serde_json::from_slice(&data)?;
    let routes = routes::cleanup(id);
    let link = finish_link(&HostLink::name(pid), id);
    routes.and(link)?;
    fs::remove_file(path)
}

fn system_resolvers(container: bool) -> io::Result<Vec<IpAddr>> {
    let text = if container {
        // A bind mount would keep the old inode after a DNS change.
        listener::resolv_conf(&fs::File::open("/proc/1/root")?)?
    } else {
        fs::read_to_string("/etc/resolv.conf")?
    };
    Ok(text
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

fn install_stop_handlers() -> io::Result<()> {
    let mut handler: libc::sigaction = unsafe { std::mem::zeroed() };
    handler.sa_sigaction = end_lease as *const () as usize;
    for signal in [libc::SIGTERM, libc::SIGINT] {
        if unsafe { libc::sigaction(signal, &handler, std::ptr::null_mut()) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn watch_controller(
    worker: &OwnedFd,
    routes: &routes::Routes,
    mut game: Option<game_routes::GameRoutes>,
    mut frames: Frames,
) -> io::Result<()> {
    use std::sync::atomic::Ordering;
    let mut events = [
        libc::pollfd {
            fd: libc::STDIN_FILENO,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: worker.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: game.as_ref().map_or(-1, game_routes::GameRoutes::watch_fd),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    while !HELPER_STOP.load(Ordering::Relaxed) {
        if let Some(game) = &mut game {
            game.refresh()?;
        }
        let timeout = if frames.complete() { 0 } else { 150 };
        let result = unsafe { libc::poll(events.as_mut_ptr(), events.len() as _, timeout) };
        if events[1].revents != 0
            || events[0].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
        {
            break;
        }
        if events[0].revents & libc::POLLIN != 0 || frames.complete() {
            match frames.receive(libc::STDIN_FILENO, Instant::now()) {
                Ok(Some(Request::Stop)) => break,
                Ok(Some(Request::CheckMapping { address })) => Event::Mapping {
                    mapped: routes.mapped(address),
                }
                .report()?,
                Ok(Some(cmd)) => match &mut game {
                    Some(game) => game.command(cmd)?.report()?,
                    None => Event::Rejected {
                        reason: "当前会话不支持该操作".into(),
                    }
                    .report()?,
                },
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e),
                Ok(None) => {}
            }
        }
        if events[2].revents != 0
            && let Some(game) = &mut game
        {
            game.changed();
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

fn verified_namespace(pid: u32, uid: u32) -> io::Result<(fs::File, OwnedFd)> {
    let process = fs::File::open(format!("/proc/{pid}"))?;
    let worker_fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if worker_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let worker = unsafe { OwnedFd::from_raw_fd(worker_fd as _) };
    // openat resolves against the original proc entry even if the numeric PID is reused.
    let namespace =
        unsafe { libc::openat(process.as_raw_fd(), c"ns/net".as_ptr(), libc::O_CLOEXEC) };
    if namespace < 0 {
        return Err(io::Error::last_os_error());
    }
    let namespace = unsafe { fs::File::from_raw_fd(namespace) };
    let net = namespace.metadata()?;
    let host = fs::metadata("/proc/self/ns/net")?;
    if process.metadata()?.uid() != uid || (host.dev(), host.ino()) == (net.dev(), net.ino()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "接入目标必须为请求用户的独立网络命名空间",
        ));
    }
    Ok((namespace, worker))
}

// Containers may have a private /run. Abstract Unix addresses are scoped
// to the network namespace and disappear when the last fd is closed.
fn network_lock() -> io::Result<std::os::unix::net::UnixDatagram> {
    use std::os::{
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr, UnixDatagram},
    };
    let address = SocketAddr::from_abstract_name(b"uu-linux-hybrid-hostd.lease")?;
    UnixDatagram::bind_addr(&address).map_err(|e| {
        if e.kind() == io::ErrorKind::AddrInUse {
            io::Error::new(e.kind(), "宿主机已有网络接入会话")
        } else {
            e
        }
    })
}

// Called under the host-wide lock, before publishing a new lease. Only
// revisit root-owned systemd instance directories, never follow symlinks.
fn recover_abandoned(current: Option<&Path>) -> io::Result<()> {
    for entry in fs::read_dir("/run")? {
        let entry = entry?;
        if !entry
            .file_name()
            .as_encoded_bytes()
            .starts_with(b"uu-linux-hybrid-host-")
        {
            continue;
        }
        let meta = match entry.metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            result => result?,
        };
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o077 != 0 {
            continue;
        }
        let path = entry.path().join("lease");
        if !path.try_exists()? {
            continue;
        }
        recover_lease(&path)?;
        if current != Some(path.as_path()) {
            let _ = fs::remove_dir(entry.path());
        }
    }
    Ok(())
}

pub fn lease(
    pid: u32,
    uid: u32,
    resolvers: Vec<IpAddr>,
    in_fixture: bool,
    state: Option<&Path>,
    mut frames: Frames,
) -> io::Result<()> {
    if resolvers.is_empty() {
        return Err(io::Error::other("无法读取原系统 DNS 解析器"));
    }
    if !in_fixture && unsafe { libc::geteuid() } != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let (namespace, worker) = verified_namespace(pid, uid)?;
    // The established link subnet is shared by all sessions on the host.
    let _exclusive = if in_fixture {
        None
    } else {
        let lock = network_lock()?;
        if state == Some(Path::new(listener::LEASE)) {
            listener::recover_locked()?;
        } else {
            recover_abandoned(state)?;
        }
        Some(lock)
    };
    install_stop_handlers()?;
    HostLink::check_subnet()?;
    let id = routes::lease_id()?;
    let named = format!("/sys/class/net/{}", HostLink::name(pid));
    // sysfs can reflect a different network namespace in the isolated test.
    if !in_fixture && Path::new(&named).try_exists()? {
        return Err(io::Error::other("宿主机接入网卡名称已被占用"));
    }
    if let Some(state) = state {
        // Publish the recovery record before making any network changes.
        let candidate = state.with_extension("pending");
        let mut file = fs::File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&candidate)?;
        file.write_all(&serde_json::to_vec(&LeaseRecord { pid, id })?)?;
        fs::rename(candidate, state)?;
    }
    let mut link = HostLink::attach(pid, id, &namespace)?;
    drop(namespace);
    // DNS bypass traffic must never match the game's 0x55xxxxxx policy rule.
    let mark = 0x544c_0000 | (id & 0xffff);
    let _engine_dns = dns::Proxy::start_engine_resolver(resolvers.clone(), mark)?;
    Event::LinkReady.report()?;
    // The worker may exit while Wine is starting or the activation frame
    // is incomplete. Never let a partial request hold the network lease.
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut worker_exit = libc::pollfd {
        fd: worker.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let targets = loop {
        if HELPER_STOP.load(std::sync::atomic::Ordering::Relaxed)
            || unsafe { libc::poll(&mut worker_exit, 1, 0) } != 0
            || Instant::now() >= deadline
        {
            return close_inactive_link(&mut link, state);
        }
        match frames.receive(
            libc::STDIN_FILENO,
            Instant::now() + Duration::from_millis(150),
        ) {
            Ok(Some(Request::Activate(targets))) if targets.valid() => break targets,
            Ok(None) => continue,
            Ok(Some(Request::Stop)) => return close_inactive_link(&mut link, state),
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return close_inactive_link(&mut link, state);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
            _ => return Err(io::Error::other("缺少宿主机接入启动信号")),
        }
    };
    let enabled = targets.enabled();
    let (mut routes, proxy) = routes::Routes::start(id, &link, uid, mark, resolvers)?;
    let game = if enabled {
        match game_routes::GameRoutes::start(uid, targets, &routes, in_fixture) {
            Ok(game) => Some(game),
            Err(_) => {
                routes.apply(&routes.flush_game_rules())?;
                Event::Routing(Routing {
                    state: State::Unsupported,
                    source: None,
                    groups: 0,
                    units: Vec::new(),
                    revision: 1,
                })
                .report()?;
                None
            }
        }
    } else {
        None
    };

    // stdin belongs to the controller. An unexpected controller exit also releases the lease.
    let result = Event::HostReady
        .report()
        .and_then(|_| watch_controller(&worker, &routes, game, frames));
    drop(proxy);
    let rules = routes.stop();
    let link_result = link.remove();
    let result = result.and(rules).and(link_result);
    if result.is_ok() {
        report_stopped(state)?;
    }
    result
}

fn close_inactive_link(link: &mut HostLink, state: Option<&Path>) -> io::Result<()> {
    link.remove()?;
    report_stopped(state)
}

fn report_stopped(state: Option<&Path>) -> io::Result<()> {
    if let Some(state) = state {
        fs::remove_file(state)?;
    }
    // The controller may have already exited.
    let _ = Event::HostStopped.report();
    Ok(())
}
