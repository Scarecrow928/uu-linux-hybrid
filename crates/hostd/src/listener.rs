//! Container supervisor. Each accepted connection uses the same process as
//! systemd Accept=yes. Only one process at a time can hold the network lease.
use super::*;
use std::os::unix::{
    fs::{DirBuilderExt, FileTypeExt, PermissionsExt},
    net::{UnixListener, UnixStream},
    process::CommandExt,
};
use std::process::Child;
use std::sync::atomic::Ordering;

const DIRECTORY: &str = "/run/uu-linux-hybrid-listener";
const SOCKET: &str = "/run/uu-linux-hybrid-listener/control.sock";
pub(super) const STATE: &str = "/run/uu-linux-hybrid-listener/.state";
pub(super) const LEASE: &str = "/run/uu-linux-hybrid-listener/.state/lease";
const MAX_CONNECTIONS: usize = 8;

// pid: host exposes PID 1's root. Resolve absolute symlinks (e.g. systemd-resolved)
// inside that root too, without mounting host /etc or /run into the container.
pub(super) fn resolv_conf(root: &fs::File) -> io::Result<String> {
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_CLOEXEC | libc::O_NONBLOCK) as _;
    how.resolve = libc::RESOLVE_IN_ROOT | libc::RESOLVE_NO_MAGICLINKS;
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            c"etc/resolv.conf".as_ptr(),
            &how,
            std::mem::size_of_val(&how),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { fs::File::from_raw_fd(fd as _) };
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("宿主 DNS 配置必须是普通文件"));
    }
    io::read_to_string(file.take(65536))
}

fn prepare(path: &str, mode: u32) -> io::Result<()> {
    match fs::DirBuilder::new().mode(mode).create(path) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Ok(()) => fs::set_permissions(path, fs::Permissions::from_mode(mode))?,
        Err(e) => return Err(e),
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o7777 != mode {
        return Err(io::Error::other(format!(
            "需要 root 持有的 {mode:o} 目录 {path}"
        )));
    }
    Ok(())
}

// The directory is writable only by root. Never replace a live socket or
// remove an entry that was substituted after we started.
struct SocketFile(u64);

impl Drop for SocketFile {
    fn drop(&mut self) {
        if fs::symlink_metadata(SOCKET)
            .is_ok_and(|m| m.ino() == self.0 && m.file_type().is_socket())
        {
            let _ = fs::remove_file(SOCKET);
        }
    }
}

fn bind(gid: u32) -> io::Result<(UnixListener, SocketFile)> {
    match fs::symlink_metadata(SOCKET) {
        Ok(m) if m.file_type().is_socket() && m.uid() == 0 => {
            let probe = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
            probe.set_nonblocking(true)?;
            match probe.connect(&socket2::SockAddr::unix(SOCKET)?) {
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => fs::remove_file(SOCKET)?,
                _ => return Err(io::Error::other("宿主监听套接字仍在使用")),
            }
        }
        Ok(_) => return Err(io::Error::other("宿主监听路径已被其他文件占用")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    // Single-threaded before accepting clients. Bind with final permissions.
    let previous = unsafe { libc::umask(0o117) };
    let listener = UnixListener::bind(SOCKET);
    unsafe { libc::umask(previous) };
    let listener = listener?;
    let m = fs::symlink_metadata(SOCKET)?;
    let guard = SocketFile(m.ino());
    if m.uid() != 0 || m.gid() != gid || m.mode() & 0o7777 != 0o660 {
        return Err(io::Error::other("宿主套接字属主或权限异常"));
    }
    listener.set_nonblocking(true)?;
    Ok((listener, guard))
}

fn spawn(stream: UnixStream) -> io::Result<Child> {
    let input: OwnedFd = stream.try_clone()?.into();
    let output: OwnedFd = stream.into();
    let mut command = Command::new(std::env::current_exe()?);
    command
        .arg("serve")
        .env("RUNTIME_DIRECTORY", STATE)
        .stdin(Stdio::from(input))
        .stdout(Stdio::from(output));
    let parent = std::process::id() as libc::pid_t;
    // Only async-signal-safe operations between fork and exec. Check for
    // parent death before prctl as well, so no orphan can retain the table.
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() != parent {
                return Err(io::Error::from_raw_os_error(libc::ECHILD));
            }
            Ok(())
        });
    }
    command.spawn()
}

fn recover() -> io::Result<()> {
    let _lock = network_lock()?;
    recover_locked()
}

pub(super) fn recover_locked() -> io::Result<()> {
    cleanup_lease(Path::new(LEASE))?;
    match fs::remove_file(Path::new(LEASE).with_extension("pending")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn dirty() -> io::Result<bool> {
    let path = Path::new(LEASE);
    Ok(path.try_exists()? || path.with_extension("pending").try_exists()?)
}

fn reap(children: &mut Vec<Child>) -> io::Result<()> {
    let mut index = 0;
    while index < children.len() {
        if children[index].try_wait()?.is_some() {
            let status = children.swap_remove(index).wait()?;
            // Another client may still own the lease, e.g. after a
            // concurrent Open was denied. Never clean its active network.
            if !status.success()
                && dirty()?
                && let Err(e) = recover()
                && e.kind() != io::ErrorKind::AddrInUse
            {
                return Err(e);
            }
        } else {
            index += 1;
        }
    }
    Ok(())
}

fn accept(listener: &UnixListener, uid: u32, children: &mut Vec<Child>) -> io::Result<()> {
    let mut poll = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    while !HELPER_STOP.load(Ordering::Relaxed) {
        reap(children)?;
        match unsafe { libc::poll(&mut poll, 1, 150) } {
            -1 if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => continue,
            -1 => return Err(io::Error::last_os_error()),
            0 => continue,
            _ => {}
        }
        match listener.accept() {
            Ok((stream, _)) => {
                if children.len() < MAX_CONNECTIONS
                    && peer_credentials(stream.as_raw_fd())?.uid == uid
                {
                    children.push(spawn(stream)?);
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::Interrupted
                        | io::ErrorKind::ConnectionAborted
                ) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn shutdown(children: Vec<Child>) -> io::Result<()> {
    for child in &children {
        // Unreaped children cannot have their PIDs reused.
        unsafe { libc::kill(child.id() as _, libc::SIGTERM) };
    }
    let deadline = Instant::now() + Duration::from_secs(6);
    for mut child in children {
        while child.try_wait()?.is_none() {
            if Instant::now() >= deadline {
                child.kill()?;
                child.wait()?;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    if dirty()? {
        recover()?;
    }
    Ok(())
}

pub fn listen(uid: u32) -> io::Result<()> {
    let gid = unsafe { libc::getegid() };
    if unsafe { libc::geteuid() } != 0
        || [uid, gid]
            .into_iter()
            .any(|n| matches!(n, 0 | 65534 | u32::MAX))
    {
        return Err(io::Error::other(
            "监听模式需要 root、普通用户 UID 和非 root 的运行组",
        ));
    }
    let root = fs::symlink_metadata("/run")?;
    if !root.is_dir() || root.uid() != 0 || root.mode() & 0o022 != 0 {
        return Err(io::Error::other("宿主运行目录 /run 权限异常"));
    }
    install_stop_handlers()?;
    prepare(DIRECTORY, 0o755)?;
    let directory = fs::File::open(DIRECTORY)?;
    if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } < 0 {
        return Err(io::Error::other("宿主监听器已在运行"));
    }
    prepare(STATE, 0o700)?;
    recover()?;
    let (listener, guard) = bind(gid)?;
    let mut children = Vec::new();
    let result = accept(&listener, uid, &mut children);
    drop(guard);
    drop(listener);
    let stopped = shutdown(children);
    result.and(stopped)
}
