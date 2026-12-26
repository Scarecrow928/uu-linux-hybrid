mod abi;
pub(crate) mod capture;
pub(crate) use abi::{inspect, route_build};

use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{Arc, atomic::AtomicBool},
    thread,
    time::{Duration, Instant},
};

use serde::Serialize;
use uu_linux_hybrid::{
    acceleration::Engine,
    control::{MAX_ROUTE_RULE_BYTES, RouteGrant},
};

const MODULES: &[&str] = &["uu_fp.dll", "uu_dp.dll", "msvcp140.dll", "vcruntime140.dll"];
const COMPAT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/compat.exe"));
const TUN_ADAPTER: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/uu-linux-hybrid-wintun.dll"));
const HTTPS_LOADER: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/https.exe"));
pub(crate) const HTTPS_MODULES: &[&str] = &[
    "uu_neths_helper.exe",
    "sentry_x64.dll",
    "msvcp140.dll",
    "vcruntime140.dll",
    "vcruntime140_1.dll",
];
const HTTPS_MAPPING_SIZE: usize = 16_384;

pub struct HttpsProcess {
    child: Child,
    _lock: File,
    _cache: Option<Arc<File>>,
}

impl HttpsProcess {
    pub fn running(&mut self) -> io::Result<bool> {
        Ok(self.child.try_wait()?.is_none())
    }

    pub fn stop(mut self) -> io::Result<()> {
        self.close_input();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = self.child.try_wait()? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(io::Error::other(format!("HTTPS 引擎停止返回 {status}")))
                };
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "HTTPS 引擎停止超时",
                ));
            }
            thread::sleep(Duration::from_millis(25));
        }
    }

    fn close_input(&mut self) {
        drop(self.child.stdin.take());
    }
}

impl Drop for HttpsProcess {
    fn drop(&mut self) {
        self.close_input();
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let deadline = Instant::now() + Duration::from_secs(4);
            while Instant::now() < deadline {
                if matches!(self.child.try_wait(), Ok(Some(_))) {
                    return;
                }
                thread::sleep(Duration::from_millis(25));
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[derive(Default, Clone, Serialize)]
pub struct Probe {
    pub compatibility: Option<abi::Compatibility>,
    pub dll_loaded: bool,
    pub start_export: bool,
    pub stop_export: bool,
    pub cold_stop: bool,
    pub pcap_read: bool,
    pub capture: Option<String>,
    pub capture_failed: bool,
    pub clean_exit: bool,
    pub detail: String,
}

impl Probe {
    pub fn passed(&self) -> bool {
        self.dll_loaded
            && self.start_export
            && self.stop_export
            && self.cold_stop
            && self.pcap_read
            && !self.capture_failed
            && self.clean_exit
    }
}

#[derive(Serialize)]
pub struct StartProbe {
    pub start_result: i32,
    pub stop_result: i32,
}

impl StartProbe {
    pub fn passed(&self, engine: Engine) -> bool {
        match engine {
            Engine::LocalProxy => (1..65535).contains(&self.start_result) && self.stop_result == 0,
            Engine::Tun2Proxy => self.start_result == 30017 && self.stop_result == -1,
        }
    }
}

pub struct Client {
    root: PathBuf,
    source: PathBuf,
    _component_lease: Option<Arc<File>>,
    cache: Option<Arc<File>>,
}

pub struct RouteProcess {
    pub child: Child,
    pub log: File,
    prefix: PathBuf,
    _lock: File,
    _cache: Option<Arc<File>>,
}

impl Drop for RouteProcess {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        let _ = stop_server(&self.prefix);
    }
}

const LIVE_ROUTE_DIR: &str = "route-live";
const COMPAT_LOCK: &str = "compat.lock";

const RUNTIMES: [&str; 4] = ["", LIVE_ROUTE_DIR, "route-fixture", "https"];

// Keep the locked directory itself in place, including while removing its children.
fn lock_runtime(root: &Path, exclusive: bool) -> io::Result<File> {
    use std::os::unix::fs::MetadataExt;
    DirBuilder::new().recursive(true).mode(0o700).create(root)?;
    let info = root.symlink_metadata()?;
    if !info.is_dir() || info.uid() != unsafe { libc::geteuid() } || info.mode() & 0o022 != 0 {
        return Err(io::Error::other("Wine 缓存目录权限异常"));
    }
    let lock = File::open(root)?;
    let busy = |_| io::Error::other("Wine 环境正在使用，请稍后重试。");
    if exclusive {
        lock.try_lock().map_err(busy)?;
    } else {
        lock.try_lock_shared().map_err(busy)?;
    }
    let marker = root.join(".uu-linux-hybrid");
    if marker.is_symlink() || (marker.try_exists()? && !marker.is_file()) {
        return Err(io::Error::other("Wine 目录标记异常。"));
    }
    if !marker.try_exists()? {
        if fs::read_dir(root)?.next().is_some() {
            return Err(io::Error::other("拒绝接管非本项目的 Wine 目录。"));
        }
        File::create_new(marker)?;
    }
    for name in RUNTIMES {
        let dir = root.join(name);
        if dir.is_symlink() || dir.join("prefix").is_symlink() {
            return Err(io::Error::other("Wine 环境目录不能为符号链接。"));
        }
    }
    Ok(lock)
}

pub(crate) fn reset_cache(root: &Path) -> io::Result<()> {
    capture::reset();
    if !root.try_exists()? {
        return Ok(());
    }
    let _guard = lock_runtime(root, true)?;
    for name in RUNTIMES {
        stop_server(&root.join(name).join("prefix"))?;
    }
    for name in RUNTIMES {
        let dir = root.join(name);
        let prefix = dir.join("prefix");
        if prefix.is_dir() {
            fs::remove_dir_all(prefix)?;
        } else if prefix.try_exists()? {
            fs::remove_file(prefix)?;
        }
        for file in MODULES.iter().chain(HTTPS_MODULES).chain(
            [
                "compat.exe",
                "compat.out",
                "libuu-pcap.so",
                "fixture.pcap",
                "https.exe",
                "uu-linux-hybrid-wintun.dll",
                "tun2proxy.dll",
                "local_proxy.dll",
            ]
            .iter(),
        ) {
            match fs::remove_file(dir.join(file)) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                other => other?,
            }
        }
    }
    Ok(())
}

pub fn reap_abandoned_route() {
    let Ok(settings) = crate::config::get() else {
        return;
    };
    let root = settings.cache_dir.join("wine");
    if !root.exists() {
        return;
    }
    let Ok(_cache) = lock_runtime(&root, false) else {
        return;
    };
    let directory = root.join(LIVE_ROUTE_DIR);
    let Ok(lock) = OpenOptions::new()
        .write(true)
        .open(directory.join(COMPAT_LOCK))
    else {
        return;
    };
    if lock.try_lock().is_err() {
        return;
    }
    let _ = stop_server(&directory.join("prefix"));
}

fn stop_server(prefix: &std::path::Path) -> io::Result<()> {
    if !prefix.is_dir() {
        return Ok(());
    }
    let server = &crate::config::get()?.wineserver;
    let control = |operation| {
        Command::new("timeout")
            .arg("5s")
            .arg(server)
            .arg(operation)
            .env("WINEPREFIX", prefix)
            .env_remove("WINEARCH")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
    };
    let _ = control("-k")?;
    if !control("-w")?.success() {
        return Err(io::Error::other("未能结束 Wine 服务"));
    }
    Ok(())
}

impl Client {
    pub fn new() -> Result<Self, String> {
        let components =
            crate::components::Components::configured().map_err(|error| error.to_string())?;
        Self::from_store(&components)
    }

    pub fn from_store(components: &crate::components::Components) -> Result<Self, String> {
        let (source, lease) = components
            .probe_source()
            .map_err(|error| error.to_string())?;
        let root = crate::config::get()
            .map_err(|e| e.to_string())?
            .cache_dir
            .join("wine");
        let cache = lock_runtime(&root, false).map_err(|e| e.to_string())?;
        let mut client = Self::at(root, source)?;
        client.cache = Some(Arc::new(cache));
        client._component_lease = lease;
        Ok(client)
    }

    pub fn at(root: PathBuf, source: PathBuf) -> Result<Self, String> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&root)
            .map_err(|error| error.to_string())?;
        Ok(Self {
            root,
            source,
            _component_lease: None,
            cache: None,
        })
    }

    pub fn stop_probe_server(&self) -> io::Result<()> {
        stop_server(&self.root.join("prefix"))
    }

    pub fn probe_engine(&self, engine: Engine) -> Probe {
        if engine == Engine::Tun2Proxy {
            capture::reset();
        }
        self.load(engine).unwrap_or_else(|error| Probe {
            detail: error,
            ..Probe::default()
        })
    }

    pub fn check_start(
        &self,
        engine: Engine,
        cancelled: Option<&AtomicBool>,
    ) -> Result<StartProbe, String> {
        let (output, _) = self.run_probe(engine, Some("start_fixture"), cancelled)?;
        Self::start_result(engine, &output)
    }

    fn start_result(engine: Engine, output: &Output) -> Result<StartProbe, String> {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let result = |prefix| {
            stdout
                .lines()
                .find_map(|line| line.strip_prefix(prefix))
                .and_then(|value| value.trim_end().parse::<i32>().ok())
        };
        if String::from_utf8_lossy(&output.stderr).contains("No space left on device") {
            return Err("Wine 工作目录空间不足，请检查临时目录和缓存所在分区。".into());
        }
        match output.status.code() {
            Some(124) => return Err("隔离引擎启动检查超时。".into()),
            Some(125) => return Err("无法配置隔离回环网络或 ICMP 数据报权限。".into()),
            _ => {}
        }
        if let Some(code) = result("load_error=") {
            return Err(format!("Windows DLL 加载失败（错误码 {code}）。"));
        }
        if engine == Engine::LocalProxy {
            match result("start_result=") {
                Some(-9) => {
                    return Err("进程引擎启动返回 -9，请检查隔离网络的 ICMP 数据报权限。".into());
                }
                Some(n) if !(1..65535).contains(&n) => {
                    return Err(format!("进程引擎启动返回 {n}。"));
                }
                Some(_) if result("tcp_echo=") != Some(1) => {
                    return Err("进程引擎 TCP 回环失败。".into());
                }
                Some(_) if result("udp_echo=") != Some(1) => {
                    return Err("进程引擎 UDP 回环失败。".into());
                }
                Some(_) if result("stop_result=") != Some(0) => {
                    return Err("进程引擎停止失败。".into());
                }
                _ => {}
            }
        }
        if output.status.success()
            && let (Some(start_result), Some(stop_result)) =
                (result("start_result="), result("stop_result="))
        {
            return Ok(StartProbe {
                start_result,
                stop_result,
            });
        }
        Err(format!("隔离引擎启动检查未通过（{}）。", output.status))
    }

    pub fn start_https(
        &self,
        cdn: &serde_json::Value,
        mut startup: serde_json::Map<String, serde_json::Value>,
        server_time: i64,
    ) -> io::Result<HttpsProcess> {
        startup.insert(
            "stop_event_name".into(),
            "uu-linux-hybrid-https-stop".into(),
        );
        let payloads = [
            serde_json::to_vec(cdn)?,
            serde_json::to_vec(&startup)?,
            server_time.to_string().into_bytes(),
            b"{}".to_vec(),
        ];
        if payloads.iter().any(|data| data.len() >= HTTPS_MAPPING_SIZE) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTPS 引擎配置超出 5256 共享内存容量",
            ));
        }

        let directory = self.root.join("https");
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&directory)?;
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(directory.join("engine.lock"))?;
        lock.try_lock().map_err(io::Error::other)?;
        for module in HTTPS_MODULES {
            let image = fs::read(self.source.join("x64").join(module))?;
            fs::write(directory.join(module), image)?;
        }
        let loader = directory.join("https.exe");
        fs::write(&loader, HTTPS_LOADER)?;
        let settings = crate::config::get()?;
        let mut command = Command::new(&settings.wine);
        configure_environment(
            &mut command,
            &directory.join("prefix"),
            &settings.wineserver,
        );
        let child = command
            .arg(loader)
            .current_dir(&directory)
            .env("WINEDLLOVERRIDES", "mscoree,mshtml=")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let mut process = HttpsProcess {
            child,
            _lock: lock,
            _cache: self.cache.clone(),
        };
        let sink = process
            .child
            .stdin
            .as_mut()
            .expect("piped HTTPS engine input");
        for bytes in payloads {
            sink.write_all(&(bytes.len() as u32).to_le_bytes())?;
            sink.write_all(&bytes)?;
        }
        Ok(process)
    }

    fn run_probe(
        &self,
        engine: Engine,
        fixture: Option<&str>,
        cancelled: Option<&AtomicBool>,
    ) -> Result<(Output, abi::Compatibility), String> {
        let (_lock, loader, compatibility) = self.prepare_compat(&self.root, engine)?;
        let mut command = Command::new("timeout");
        command.args([
            "-k",
            "3s",
            "35s",
            "unshare",
            "--user",
            "--map-current-user",
            "--net",
        ]);
        if let Some(process_fixture) = fixture
            && engine == Engine::LocalProxy
        {
            // A CLI probe may have left a Wine server in a different netns.
            self.stop_probe_server().map_err(|e| e.to_string())?;
            // Set only the new netns's ping group. Drop namespace capabilities
            // before Wine runs, even when the caller is a container root.
            command.args([
                "--keep-caps",
                "--",
                "sh",
                "-ec",
                r#"
                ip link set lo up || exit 125
                if [ "$1" != start_fixture ]; then
                    ip addr add 192.0.2.2/32 dev lo || exit 125
                fi
                shift
                gid=$(id -g)
                echo "$gid $gid" > /proc/sys/net/ipv4/ping_group_range || exit 125
                exec setpriv --bounding-set=-all --inh-caps=-all --ambient-caps=-all "$@"
            "#,
                "process-fixture",
                process_fixture,
            ]);
        } else {
            command.arg("--");
        }
        let settings = crate::config::get().map_err(|error| error.to_string())?;
        command.arg(&settings.wine);
        configure_environment(
            &mut command,
            &self.root.join("prefix"),
            &settings.wineserver,
        );
        configure_compat(&mut command, &self.root, &loader, engine);
        if let Some(fixture) = fixture {
            command
                .arg(fixture)
                .env("WINEDLLOVERRIDES", "mscoree,mshtml,winedbg=");
        }
        let output = match cancelled {
            Some(cancelled) => self.run_update_probe(&mut command, cancelled),
            None => command.output(),
        };
        output
            .map(|result| (result, compatibility))
            .map_err(|error| format!("运行隔离加载器失败（{error}）"))
    }

    fn run_update_probe(
        &self,
        command: &mut Command,
        cancelled: &AtomicBool,
    ) -> io::Result<Output> {
        // The update uses a private scratch prefix. File output lets the updater wait for
        // the process group without blocking on a pipe held open by a Wine child.
        let stdout = self.root.join("probe.stdout");
        let stderr = self.root.join("probe.stderr");
        command
            .stdout(File::create(&stdout)?)
            .stderr(File::create(&stderr)?);
        let status = crate::components::run_update_command(command, cancelled)?;
        let read = |path| -> io::Result<Vec<u8>> {
            let mut bytes = Vec::new();
            File::open(path)?.take(128 * 1024).read_to_end(&mut bytes)?;
            Ok(bytes)
        };
        Ok(Output {
            status,
            stdout: read(stdout)?,
            stderr: read(stderr)?,
        })
    }

    pub fn start_route(
        &self,
        port: u16,
        ifindex: u32,
        grant: Option<&RouteGrant>,
    ) -> Result<RouteProcess, String> {
        let directory = self.root.join(if grant.is_some() {
            LIVE_ROUTE_DIR
        } else {
            "route-fixture"
        });
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&directory)
            .map_err(|error| error.to_string())?;
        let engine = Engine::Tun2Proxy;
        let (lock, loader, _) = self.prepare_compat(&directory, engine)?;
        fs::write(directory.join("uu-linux-hybrid-wintun.dll"), TUN_ADAPTER)
            .map_err(|error| error.to_string())?;
        // Wine can reconnect to an existing server across network namespaces.
        let prefix = directory.join("prefix");
        stop_server(&prefix).map_err(|error| error.to_string())?;
        let settings = crate::config::get().map_err(|error| error.to_string())?;
        let mut command = Command::new(&settings.wine);
        configure_environment(&mut command, &prefix, &settings.wineserver);
        configure_compat(&mut command, &directory, &loader, engine);
        if grant.is_some() {
            capture::configure_engine(&mut command, &directory).map_err(|e| e.to_string())?;
        }
        let log = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(directory.join("compat.out"))
            .map_err(|error| error.to_string())?;
        let mut child = command
            .arg(if grant.is_some() {
                "bridge_live"
            } else {
                "bridge_fixture"
            })
            .env("UU_TUN_PORT", port.to_string())
            .env("UU_TUN_IFINDEX", ifindex.to_string())
            .env("WINEDLLOVERRIDES", "mscoree,mshtml,winedbg=")
            .env(
                "WINEDEBUG",
                if grant.is_some() {
                    "-all".into()
                } else {
                    std::env::var_os("UU_ROUTE_WINEDEBUG").unwrap_or_else(|| "-all".into())
                },
            )
            .stdin(Stdio::piped())
            .stdout(log.try_clone().map_err(|error| error.to_string())?)
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|error| error.to_string())?;
        if let Some(grant) = grant
            && let Err(error) = write_route_grant(child.stdin.as_mut().unwrap(), grant)
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("无法向路由引擎传递节点授权：{error}"));
        }
        Ok(RouteProcess {
            child,
            log,
            prefix,
            _lock: lock,
            _cache: self.cache.clone(),
        })
    }

    fn prepare_compat(
        &self,
        directory: &Path,
        engine: Engine,
    ) -> Result<(File, PathBuf, abi::Compatibility), String> {
        let lock = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(directory.join(COMPAT_LOCK))
            .map_err(|error| format!("无法打开引擎运行锁（{error}）"))?;
        lock.try_lock()
            .map_err(|error| format!("无法锁定引擎运行目录（{error}）"))?;
        let read = |module: &str| {
            fs::read(self.source.join(module))
                .map_err(|error| format!("读取 {module} 失败（{error}）"))
        };
        let image = read(engine.dll())?;
        let compatibility = inspect(engine, &image)?;
        let write = |module: &str, data: &[u8]| {
            fs::write(directory.join(module), data)
                .map_err(|error| format!("写入 {module} 失败（{error}）"))
        };
        for &module in MODULES {
            write(module, &read(module)?)?;
        }
        write(engine.dll(), &image)?;
        let loader = directory.join("compat.exe");
        fs::write(&loader, COMPAT).map_err(|error| error.to_string())?;
        Ok((lock, loader, compatibility))
    }

    fn load(&self, engine: Engine) -> Result<Probe, String> {
        let (output, compatibility) = self.run_probe(engine, None, None)?;
        let result = String::from_utf8_lossy(&output.stdout);
        let has = |key: &str| result.lines().any(|line| line.trim_end() == key);
        let dll_loaded = has("loaded=1");
        let start_export = has("start_export=1");
        let stop_export = has("stop_export=1");
        let cold_stop = has("cold_stop=1");
        let pcap_read = has("pcap_read=1");

        let detail = if output.status.success()
            && dll_loaded
            && start_export
            && stop_export
            && cold_stop
            && pcap_read
        {
            "已验证冷态调用及官方捕获库的离线帧读取。".into()
        } else if let Some(message) = result
            .lines()
            .find_map(|line| line.strip_prefix("load_error=")?.trim().parse::<u32>().ok())
        {
            format!("Windows DLL 加载失败（错误码 {message}）。")
        } else if output.status.code() == Some(124) {
            "隔离加载超时".into()
        } else if dll_loaded {
            format!("DLL 已加载，部分离线检查未通过（{}）。", output.status)
        } else {
            let diagnostics = String::from_utf8_lossy(&output.stderr);
            if diagnostics.contains("unshare:") && diagnostics.contains("Operation not permitted") {
                "系统不允许创建隔离用户或网络命名空间。".into()
            } else {
                format!("Wine 加载器未能装载 DLL（{}）。", output.status)
            }
        };

        let mut report = Probe {
            capture: None,
            capture_failed: false,
            compatibility: Some(compatibility),
            dll_loaded,
            start_export,
            stop_export,
            cold_stop,
            pcap_read,
            clean_exit: output.status.success(),
            detail,
        };
        if engine == Engine::Tun2Proxy && report.passed() {
            let result = capture::preflight();
            report.capture_failed = result.is_err();
            let message = result
                .map(|mode| mode.description().to_owned())
                .unwrap_or_else(|e| e.to_string());
            report.detail.push_str(&message);
            report.capture = Some(message);
        }
        Ok(report)
    }
}

fn write_route_grant(output: &mut impl Write, grant: &RouteGrant) -> io::Result<()> {
    let node = grant.node.to_string();
    let fields = [node.as_str(), &grant.username, &grant.password, &grant.game];
    let mut session_id = 0;
    let mut session_options = [0; 6];
    let mut xor_key = "";
    if let Some(session) = &grant.node_session {
        session_id = session.id.get();
        session_options = [
            u8::from(session.domain_hook),
            session.udp_header_extension,
            u8::from(session.udp_over_tcp),
            u8::from(session.new_udp),
            u8::from(session.kcp),
            u8::from(session.pure_grp),
        ];
        xor_key = &session.xor_key;
    }
    let sni = &grant.sni;
    let default_ip = sni.default_ip.map(|ip| ip.to_string()).unwrap_or_default();
    let rules = [
        sni.hosts.as_str(),
        &default_ip,
        grant.resolve_hosts.as_str(),
        grant.disable_update_hosts.as_str(),
        grant.acl_rules.as_str(),
    ];
    if fields
        .iter()
        .any(|value| value.is_empty() || value.len() > 2048 || value.contains('\0'))
        || grant.port == 0
        || grant.netask_port == 0
        || xor_key.len() > 2048
        || xor_key.contains('\0')
        || grant.tun_dns_mask.is_some_and(|mask| mask > 0x0f)
        || rules
            .iter()
            .any(|field| field.len() > MAX_ROUTE_RULE_BYTES || field.contains('\0'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "路由授权字段无效",
        ));
    }
    output.write_all(&grant.port.to_le_bytes())?;
    output.write_all(&grant.netask_port.to_le_bytes())?;
    for port in [
        sni.port_offset,
        i32::from(sni.extension_port),
        i32::from(sni.update_port),
    ] {
        output.write_all(&port.to_le_bytes())?;
    }
    output.write_all(&[grant.tun_dns_mask.unwrap_or(u8::MAX)])?;
    output.write_all(&session_id.to_le_bytes())?;
    output.write_all(&session_options)?;
    for field in fields.into_iter().chain(rules) {
        output.write_all(&(field.len() as u16).to_le_bytes())?;
        output.write_all(field.as_bytes())?;
    }
    output.write_all(&(xor_key.len() as u16).to_le_bytes())?;
    output.write_all(xor_key.as_bytes())?;
    Ok(())
}

// Let the installed Wine select the prefix architecture, including pure WoW64.
pub(crate) fn configure_environment(command: &mut Command, prefix: &Path, server: &Path) {
    command
        .env_remove("WINEARCH")
        .env("WINESERVER", server)
        .env("WINEPREFIX", prefix)
        .env("WINEDEBUG", "-all")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY");
}

fn configure_compat(command: &mut Command, directory: &Path, loader: &Path, engine: Engine) {
    command
        .arg(loader)
        .arg(engine.module_name())
        .current_dir(directory)
        .env("WINEDLLOVERRIDES", "mscoree,mshtml=");
}

#[cfg(test)]
mod tests {
    use super::*;
    use uu_linux_hybrid::control::RouteNodeSession;

    #[test]
    #[ignore = "requires installed process engine, Wine and user/network namespaces"]
    fn process_rules_distinguish_direct_and_node_traffic() -> Result<(), Box<dyn std::error::Error>>
    {
        let store = crate::components::Components::configured()?;
        let (source, _lease) = store.probe_source()?;
        let scratch = crate::components::test_scratch("process-rules");
        let client = Client::at(scratch.0.clone(), source)?;
        let engine = Engine::LocalProxy;
        for fixture in ["unmatched_fixture", "rules_fixture"] {
            let result = client.run_probe(engine, Some(fixture), Some(&AtomicBool::new(false)));
            client.stop_probe_server()?;
            let (output, _) = result?;
            let report =
                Client::start_result(engine, &output).map_err(|e| format!("{fixture}: {e}"))?;
            assert!(report.passed(engine));
        }
        Ok(())
    }

    #[test]
    fn process_start_requires_the_reported_port_both_echoes_stop_and_clean_exit() {
        use std::os::unix::process::ExitStatusExt;
        let check = |text: &str, code| {
            Client::start_result(
                Engine::LocalProxy,
                &Output {
                    status: std::process::ExitStatus::from_raw(code),
                    stdout: text.as_bytes().to_vec(),
                    stderr: vec![],
                },
            )
        };
        let success = "start_result=1112\r\ntcp_echo=1\r\nudp_echo=1\r\nstop_result=0\r\n";
        assert_eq!(check(success, 0).unwrap().start_result, 1112);
        for field in [
            "start_result=1112",
            "tcp_echo=1",
            "udp_echo=1",
            "stop_result=0",
        ] {
            assert!(check(&success.replace(field, ""), 0).is_err());
        }
        for failure in ["start_result=-9", "start_result=0", "start_result=65536"] {
            assert!(check(&success.replace("start_result=1112", failure), 0).is_err());
        }
        assert!(check(success, libc::SIGKILL).is_err());
        assert!(check(success, 124 << 8).is_err());
    }

    #[test]
    fn route_grant_serializes_session_in_loader_order() {
        let mut grant: RouteGrant = serde_json::from_value(serde_json::json!({
            "node": "192.0.2.1", "port": 42000, "netask_port": 42001,
            "username": "fixture", "password": "fixture", "game": "fixture",
            "sni": uu_linux_hybrid::acceleration::SniConfig::default()
        }))
        .unwrap();
        let mut wire = Vec::new();
        write_route_grant(&mut wire, &grant).unwrap();
        assert_eq!(&wire[17..27], &[0; 10]);
        assert!(wire.ends_with(&[0, 0]));

        grant.sni.hosts = "lab.example".into();
        grant.sni.default_ip = Some("192.0.2.21".parse().unwrap());
        grant.acl_rules = "whitelist,198.51.100.9/32:443".into();
        grant.node_session = Some(RouteNodeSession {
            id: 4242.try_into().unwrap(),
            domain_hook: true,
            udp_header_extension: 5,
            udp_over_tcp: true,
            new_udp: true,
            kcp: false,
            pure_grp: true,
            xor_key: "fixture-key".into(),
        });
        wire.clear();
        write_route_grant(&mut wire, &grant).unwrap();
        assert_eq!(&wire[17..27], &[0x92, 0x10, 0, 0, 1, 5, 1, 1, 0, 1]);
        let rules = b"\x0b\x00lab.example\x0a\x00192.0.2.21\x00\x00\x00\x00";
        assert!(wire.windows(rules.len()).any(|chunk| chunk == rules));
        assert!(wire.ends_with(b"\x1d\x00whitelist,198.51.100.9/32:443\x0b\x00fixture-key"));
    }
}

#[cfg(test)]
mod runtime_tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn exclusive_reset_preserves_external_files_and_respects_leases() {
        let tmp = crate::components::test_scratch("wine-cache");
        let root = tmp.0.join("wine");
        let lease = lock_runtime(&root, false).unwrap();
        fs::write(root.join("compat.exe"), b"cache").unwrap();
        fs::write(root.join("fixture.pcap"), b"test").unwrap();
        assert!(reset_cache(&root).is_err());
        lease.unlock().unwrap();
        let sibling = tmp.0.join("user-data");
        fs::create_dir(&sibling).unwrap();
        fs::write(sibling.join("compat.exe"), b"keep").unwrap();
        symlink(&sibling, root.join(LIVE_ROUTE_DIR)).unwrap();
        assert!(reset_cache(&root).is_err());
        fs::remove_file(root.join(LIVE_ROUTE_DIR)).unwrap();
        reset_cache(&root).unwrap();
        assert!(!root.join("compat.exe").exists());
        assert!(!root.join("fixture.pcap").exists());
        assert!(sibling.join("compat.exe").exists());
        assert!(reset_cache(&sibling).is_err());
    }
}
