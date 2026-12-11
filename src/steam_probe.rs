use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::fd::AsRawFd,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

use uu_linux_hybrid::{
    acceleration::{Profile, Zone},
    control::{GameControl, NodeRejection, RouteGrant},
};

use crate::{chromium_probe, credentials::Store, tun};

pub const HOST: &str = "steamcommunity.com";
pub const UPLINK: &str = "uuuplink";
pub const GAME: &str = "59531699e3a8b26643f1c001";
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

pub fn run(client: Client) -> Result<()> {
    if client == Client::Chromium {
        for program in ["chromium", "chromedriver"] {
            if !Command::new(program).arg("--version").status()?.success() {
                return Err(format!("无法启动 {program}").into());
            }
        }
    }
    let (_control, grant) = fetch_grant(GAME)?;
    println!("已取得 Steam 智能匹配的路由节点授权。");
    println!(
        "官方路由引擎收到 {} 字节的域名规则。",
        grant.sni_hosts.len()
    );
    let [offset, ext, update] = grant.sni_ports;
    println!(
        "节点数据端口 {}，NetAsk 端口 {}，SNI 端口偏移 {offset}，扩展端口 {ext}，更新端口 {update}。",
        grant.port, grant.netask_port
    );
    with_uplink(&grant, client)
}

fn fetch_profile(game_id: &str) -> Result<(GameControl, Profile)> {
    let engine = crate::wine::Client::new()?;
    let catalog = crate::catalog::load(engine.source())?;
    let store = Store::for_user().ok_or("没有找到已保存的登录会话")?;
    let mut credential = store.load()?;
    let (mut control, renewed) = credential
        .restore()
        .map_err(|error| format!("恢复网易控制连接失败（{error}）"))?
        .map_err(|code| format!("网易没有接受已保存的会话（{code}）"))?;
    if renewed {
        store.save(&credential)?;
    }
    control
        .load_directory(catalog.list_timestamp())
        .map_err(|error| format!("同步联测目录失败（{error}）"))?;
    let zones = control
        .fetch_zones(game_id)
        .map_err(|error| format!("查询联测区服失败（{error}）"))?;
    let sid = zones
        .iter()
        .find_map(Zone::automatic_server)
        .ok_or("项目未提供智能匹配区服")?;
    let profile = control
        .profile(game_id, sid)
        .map_err(|error| format!("查询联测游戏配置失败（{error}）"))?;
    Ok((control, profile))
}

pub fn inspect_domain(game_id: &str, host: &str) -> Result<()> {
    if !valid_host(host) {
        return Err("请输入有效的域名".into());
    }
    let (control, profile) = fetch_profile(game_id)?;
    let fields = profile.matching_domain_fields(host);
    if fields.is_empty() {
        println!("官方配置里未找到 {host} 的字面匹配。");
    }
    for (field, exact) in fields {
        let kind = if exact {
            "完整主机名"
        } else {
            "字面子串"
        };
        println!("{host} 匹配 {field} 中的{kind}。");
    }
    let host = host.to_ascii_lowercase();
    for rule in profile.resolve_domain_rules() {
        let normalized = rule.replace(r"\.", ".").to_ascii_lowercase();
        let domain = normalized.trim_start_matches(['+', '-', '!']);
        if valid_host(domain)
            && (domain == host || domain.strip_suffix(&host).is_some_and(|s| s.ends_with('.')))
        {
            let prefix = &normalized[..normalized.len() - domain.len()];
            println!("resolve_domains 主机规则 {prefix}{domain}");
        } else if normalized.contains(&host) {
            println!("resolve_domains 有包含该域名的复合规则。");
        }
    }
    let summary = profile.summary();
    if let Some(mask) = profile.tun_dns_mask() {
        println!("游戏配置 tun_dns_cheat 掩码 {mask}。");
    }
    println!(
        "可用引擎 {}，CDN 配置 {}，可识别的 HTTPS helper 模式 {}",
        summary.candidate_engines.join("、"),
        summary.cdn_fields.join("、"),
        if summary.cdn_modes.is_empty() {
            "无".to_owned()
        } else {
            summary.cdn_modes.join("、")
        }
    );
    let config = profile.route_transport_config(control.route_transport_config()?)?;
    for (name, value) in [
        ("tun2proxy_mainlink_tls", config.tun2proxy_mainlink_tls),
        ("tun2proxy_mainlink_quic", config.tun2proxy_mainlink_quic),
        (
            "tun2proxy_mainlink_quic_obfs",
            config.tun2proxy_mainlink_quic_obfs,
        ),
        ("tun2proxy_tcpchannel_tls", config.tun2proxy_tcpchannel_tls),
        (
            "tun2proxy_tcpchannel_quic",
            config.tun2proxy_tcpchannel_quic,
        ),
        (
            "tun2proxy_tcpchannel_quic_obfs",
            config.tun2proxy_tcpchannel_quic_obfs,
        ),
        (
            "mainlink_first_packet_random_min_len",
            config.mainlink_first_packet_random_min_len,
        ),
        (
            "mainlink_first_packet_random_max_len",
            config.mainlink_first_packet_random_max_len,
        ),
        (
            "tcpchannel_first_packet_random_min_len",
            config.tcpchannel_first_packet_random_min_len,
        ),
        (
            "tcpchannel_first_packet_random_max_len",
            config.tcpchannel_first_packet_random_max_len,
        ),
    ] {
        let value = value.map_or_else(|| "未下发".to_owned(), |value| value.to_string());
        println!("生效传输配置 {name} = {value}");
    }
    Ok(())
}

fn fetch_grant(game_id: &str) -> Result<(GameControl, RouteGrant)> {
    let (mut control, profile) = fetch_profile(game_id)?;
    let node = profile
        .ranked_candidates()
        .into_iter()
        .find(|candidate| profile.has_route_node(candidate.index))
        .ok_or("智能匹配未提供路由节点")?;
    let grant = control
        .authorize_route(&profile, node.index)
        .map_err(|error| format!("准备节点控制连接失败（{error}）"))?
        .ok_or("联测期间节点配置已变更")?;
    println!("加速授权与路由节点 ACL 请求已获网易确认。");
    Ok((control, grant))
}

#[derive(Clone, Copy)]
enum Mode<'a> {
    Probe(Client),
    Route,
    HostFixture(&'a [String]),
    HostFixtureRoute,
}

fn host_resource(target: &str) -> Option<(&str, &str)> {
    let (host, file) = target.split_once('/').unwrap_or((target, ""));
    (valid_host(host)
        && file.len() <= 1024
        && file
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/_.-%?&=~".contains(&byte)))
    .then_some((host, file))
}

fn host_resources(targets: &[String]) -> Result<Vec<(&str, &str)>> {
    if targets.is_empty() {
        return Err("缺少联测域名".into());
    }
    targets
        .iter()
        .map(|target| host_resource(target).ok_or_else(|| "联测目标须是有效的域名和路径".into()))
        .collect()
}

pub fn check_host_ingress(game: &str, targets: &[String]) -> Result<()> {
    let resources = host_resources(targets)?;
    // The Windows client keeps the account control connection while opening the node session.
    let (_control, grant) = fetch_grant(game)?;
    if std::env::var_os("UU_HOST_WEB_TRACE").is_some() {
        let update_rules = grant
            .disable_update_hosts
            .split('_')
            .filter(|rule| !rule.is_empty())
            .count();
        eprintln!("5256 自定义更新规则 {update_rules} 条。");
        if let Some(mask) = grant.tun_dns_mask {
            eprintln!("5256 收到游戏配置 tun_dns_cheat 掩码 {mask}。");
        }
        for (host, _) in resources {
            let escaped = host.replace('.', "\\.");
            let candidates = grant
                .sni_hosts
                .split('_')
                .filter_map(|rule| rule.split_whitespace().next())
                .filter(|name| name.contains(host) || name.contains(&escaped))
                .collect::<Vec<_>>();
            let resolve_mentions =
                grant.resolve_hosts.contains(host) || grant.resolve_hosts.contains(&escaped);
            eprintln!(
                "{host} 直接 SNI 规则 {candidates:?}，resolve_domains 字面子串匹配 {resolve_mentions}。"
            );
        }
    }
    let mut simulation = Namespace::start_mode(&grant, Mode::HostFixture(targets))?;
    drop(simulation.input.take());
    io::copy(&mut simulation.output, &mut io::stdout().lock())?;
    if !simulation.worker.wait()?.success() {
        return Err("宿主机入口联测未通过".into());
    }
    Ok(())
}

pub fn host_fixture_namespace(targets: &[String]) -> Result<()> {
    tun::require_isolation()?;
    let resources = host_resources(targets)?;
    let (grant, _, mode) = namespace_input()?;
    if mode != "uplink_ready" {
        return Err("外层宿主机联测缺少隔离出口".into());
    }
    let outside = std::env::var_os("UU_TUN_PARENT_NETNS").ok_or("缺少外层网络标识")?;
    // Transmit the enclosing namespace identity to the fixture helper through its launcher.
    let unrelated = "example.org";
    let direct_before = dns_lookup(unrelated)?;
    let mut session =
        Namespace::start_mode_with_parent(&grant, Mode::HostFixtureRoute, Some(&outside))?;
    let mut browser = resources
        .iter()
        .any(|(host, _)| *host == HOST)
        .then(chromium_probe::HostBrowser::start)
        .transpose()?;
    let cancel = AtomicBool::new(false);
    let result = (|| -> Result<usize> {
        session.wait_ready(&cancel)?;
        let direct = dns_lookup(unrelated)?;
        if uses_host_link(direct)? {
            return Err("未命中的域名进入了加速路由".into());
        }
        println!("{unrelated} 通过普通出口解析，直接解析地址 {direct_before} → {direct}。");
        let mut failed = 0;
        for &(host, file) in &resources {
            if let Err(error) = check_host_target(&mut session, host, file, &cancel) {
                failed += 1;
                eprintln!("{host} 联测失败（{error}）");
            }
        }
        if let Some(browser) = browser.as_mut() {
            let (_, before_browser) = session.counters(&cancel)?;
            browser.visit()?;
            let (_, after_browser) = session.counters(&cancel)?;
            let browser_packets = after_browser.saturating_sub(before_browser);
            if browser_packets == 0 {
                return Err("Chromium 浏览期间未观察到 TUN 回包".into());
            }
            println!("浏览器在加速前已启动，默认网络配置访问期间回注 {browser_packets} 个 IP 包。");
        }
        Ok(failed)
    })();
    let rollback = session.release_host();
    let stopped = session.stop();
    if let Some(rollback) = &rollback {
        match rollback {
            Ok(()) => println!("辅助进程已确认撤销本次宿主机接入。"),
            Err(error) => eprintln!("宿主机接入回滚失败（{error}）。"),
        }
    }
    let failed = result?;
    rollback.transpose()?;
    stopped?;
    let mut report = String::new();
    session.output.read_to_string(&mut report)?;
    if std::env::var_os("UU_HOST_WEB_TRACE").is_some() {
        let stages = report
            .lines()
            .filter(|line| {
                [
                    "dns_resolution=",
                    "dns_transport=",
                    "tcp_route=",
                    "tun_adapter=",
                ]
                .iter()
                .any(|prefix| line.starts_with(prefix))
            })
            .fold(std::collections::BTreeMap::new(), |mut counts, stage| {
                *counts.entry(stage).or_insert(0u32) += 1;
                counts
            });
        for (stage, count) in stages {
            eprintln!("{stage} 次数 {count}");
        }
    }
    let injected = report
        .lines()
        .find_map(|line| line.strip_prefix("forwarded_packets="))
        .and_then(|number| number.parse::<u64>().ok())
        .unwrap_or(0);
    println!("转发期间回注 {injected} 个 IP 包。");
    for (host, _) in resources {
        if let Ok(address) = dns_lookup(host)
            && uses_host_link(address)?
        {
            return Err(format!("停止后 {host} 仍使用加速路由").into());
        }
    }
    let rules = Command::new("/usr/sbin/ip")
        .args(["rule", "show"])
        .output()?;
    let firewall = Command::new("/usr/sbin/nft")
        .args(["list", "tables"])
        .output()?;
    if !rules.status.success()
        || !firewall.status.success()
        || String::from_utf8_lossy(&rules.stdout).contains("15999:")
        || String::from_utf8_lossy(&firewall.stdout).contains("uulinux_dns_")
    {
        return Err("宿主机联测结束后发现残留的策略或 DNS 规则".into());
    }
    println!("停止后宿主机恢复普通 DNS 与路由。");
    if failed != 0 {
        return Err(format!("有 {failed} 个目标未通过宿主机联测").into());
    }
    Ok(())
}

fn check_host_target(
    session: &mut Namespace,
    host: &str,
    file: &str,
    cancel: &AtomicBool,
) -> Result<()> {
    let address = dns_lookup(host)?;
    if !uses_host_link(address)? {
        return Err(format!("默认解析的 {host} 地址未进入加速网卡（{address}）").into());
    }
    let (status, packets) = session.verify_host(host, file, cancel)?;
    println!(
        "默认 DNS 解析得到 {host} 合成地址 {address}，无代理参数的 HTTPS 请求返回 {status}，新增 {packets} 个 TUN 回包。"
    );
    Ok(())
}

fn uses_host_link(address: std::net::Ipv4Addr) -> io::Result<bool> {
    Ok(ip_route(address)?
        .split_whitespace()
        .any(|word| word.starts_with("uuin")))
}

fn dns_lookup(host: &str) -> Result<std::net::Ipv4Addr> {
    let output = Command::new("getent").args(["ahostsv4", host]).output()?;
    String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .find_map(|part| part.parse().ok())
        .ok_or_else(|| format!("默认系统解析器没有返回 {host} 的 IPv4 地址").into())
}

fn ip_route(address: std::net::Ipv4Addr) -> io::Result<String> {
    let route = Command::new("/usr/sbin/ip")
        .args(["route", "get", &address.to_string()])
        .output()?;
    if !route.status.success() {
        return Err(io::Error::other(format!("无法确认 {address} 的数据路由")));
    }
    Ok(String::from_utf8_lossy(&route.stdout).into_owned())
}

fn with_uplink(grant: &RouteGrant, client: Client) -> Result<()> {
    let mut session = Namespace::start(grant, Some(client))?;
    drop(session.input.take());
    io::copy(&mut session.output, &mut io::stdout().lock())?;
    if !session.worker.wait()?.success() {
        return Err("Steam 路由联测未通过".into());
    }
    Ok(())
}

pub struct Namespace {
    worker: Child,
    uplink: Option<Child>,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
    host: Option<crate::host_link::HostHelper>,
    live_route: bool,
    network: Option<std::path::PathBuf>,
    worker_failure: Option<&'static str>,
}

impl Namespace {
    pub fn start(grant: &RouteGrant, client: Option<Client>) -> Result<Self> {
        Self::start_mode(grant, client.map_or(Mode::Route, Mode::Probe))
    }

    fn start_mode(grant: &RouteGrant, mode: Mode<'_>) -> Result<Self> {
        Self::start_mode_with_parent(grant, mode, None)
    }

    fn start_mode_with_parent(
        grant: &RouteGrant,
        mode: Mode<'_>,
        fixture_parent: Option<&std::ffi::OsStr>,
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
        let mut worker = command
            .env("UU_TUN_PARENT_NETNS", original)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut session = Self {
            input: worker.stdin.take(),
            output: BufReader::new(worker.stdout.take().unwrap()),
            worker,
            uplink: None,
            host: None,
            live_route: !matches!(mode, Mode::HostFixture(_)),
            network: None,
            worker_failure: None,
        };
        let input = session.input.as_mut().unwrap();
        serde_json::to_writer(&mut *input, grant)?;
        writeln!(input)?;
        await_signal(
            session.output.get_ref().as_raw_fd(),
            "加速网络命名空间未能启动",
        )?;
        let mut ready = String::new();
        session.output.read_line(&mut ready)?;
        if ready.trim_end() != "namespace_ready" {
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
        session.host = match mode {
            Mode::HostFixtureRoute => Some(crate::host_link::HostHelper::start_real_fixture(
                session.worker.id(),
                fixture_parent.expect("outer network identity"),
            )?),
            Mode::Route if crate::host_link::enabled() => {
                Some(crate::host_link::HostHelper::start(session.worker.id())?)
            }
            _ => None,
        };
        if session.host.is_some() {
            writeln!(input, "uplink_ready host")?;
        } else {
            writeln!(input, "uplink_ready")?;
        }
        Ok(session)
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
            helper.activate()?;
        }
        Ok(())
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
            let running = self.running();
            if !matches!(&running, Ok(true)) {
                terminate(&mut curl);
                running?;
                return Err(io::Error::other("加速会话在宿主机检测期间退出"));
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
        let link = format!("uuin{:x}", self.worker.id());
        let routed = ip_route(address)?
            .split_whitespace()
            .any(|part| part == link);
        if !routed {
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
                let result = unsafe { libc::poll(&mut poll, 1, 100) };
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
            let mut line = String::new();
            if self.output.read_line(&mut line)? == 0 {
                return Err(io::Error::other("隔离路由引擎已退出"));
            }
            let line = line.trim_end();
            if line == NODE_CONTROL_ENDED {
                self.worker_failure = Some(NODE_CONTROL_ENDED_REASON);
                return Err(io::Error::other(NODE_CONTROL_ENDED_REASON));
            }
            return Ok(line.to_owned());
        }
    }

    pub fn running(&mut self) -> io::Result<bool> {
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
        if let Some(helper) = self.host.as_mut()
            && !helper.running()?
        {
            return Ok(false);
        }
        Ok(worker_running && self.uplink.as_mut().unwrap().try_wait()?.is_none())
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
    let (grant, input, mode) = namespace_input()?;
    if mode != "uplink_ready" && (client.is_some() || mode != "uplink_ready host") {
        return Err("缺少隔离出口".into());
    }
    match client {
        Some(client) => tun::steam_bridge(&grant, client),
        None => tun::serve_route(&grant, input, mode == "uplink_ready host"),
    }
}

pub fn read_command(input: &mut impl BufRead) -> io::Result<String> {
    let mut line = String::new();
    input.take(256 * 1024).read_line(&mut line)?;
    if !line.ends_with('\n') {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    line.truncate(line.len() - 1);
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_node_authorization_rejection_before_engine_start() {
        let mut worker = Command::new("/bin/sh")
            .args([
                "-c",
                "printf '%s\n' \"$1\"; exit 1",
                "fixture",
                "node_control_start_rejected 1 1",
            ])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut session = Namespace {
            input: None,
            output: BufReader::new(worker.stdout.take().unwrap()),
            worker,
            uplink: None,
            host: None,
            live_route: false,
            network: None,
            worker_failure: None,
        };
        let error = session.wait_ready(&AtomicBool::new(false)).unwrap_err();
        let rejection = error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<NodeRejection>())
            .unwrap();
        assert_eq!(rejection.result, 1);
        assert_eq!(rejection.error_code, Some(1));
    }

    #[test]
    fn preserves_node_disconnect_during_poll_and_after_worker_exit() {
        for read_during_probe in [false, true] {
            let mut worker = Command::new("/bin/sh")
                .args([
                    "-c",
                    "printf '%s\\n' \"$@\"; exit 1",
                    "fixture",
                    "session_ready",
                    NODE_CONTROL_ENDED,
                    "stop_result=0",
                ])
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut session = Namespace {
                input: None,
                output: BufReader::new(worker.stdout.take().unwrap()),
                worker,
                uplink: None,
                host: None,
                live_route: false,
                network: None,
                worker_failure: None,
            };
            if read_during_probe {
                let cancel = AtomicBool::new(false);
                let timeout = Duration::from_secs(2);
                assert_eq!(session.event(&cancel, timeout).unwrap(), "session_ready");
                assert_eq!(
                    session.event(&cancel, timeout).unwrap_err().to_string(),
                    NODE_CONTROL_ENDED_REASON
                );
            }
            assert!(!session.worker.wait().unwrap().success());
            assert_eq!(
                session.running().unwrap_err().to_string(),
                NODE_CONTROL_ENDED_REASON
            );
        }
    }
}
