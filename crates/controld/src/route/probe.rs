use super::*;
use crate::{chromium_probe, components::Components, credentials::Store};
use uu_linux_hybrid::{
    acceleration::{Profile, Zone},
    control::GameControl,
};
pub fn run(client: Client) -> Result<()> {
    if client == Client::Chromium {
        for program in ["chromium", "chromedriver"] {
            if !Command::new(program).arg("--version").status()?.success() {
                return Err(format!("无法启动 {program}").into());
            }
        }
    }
    let capture = crate::wine::capture::preflight()?;
    let (component, mut control, profile) = fetch_profile(GAME)?;
    let index = route_candidate(&profile)?;
    let (grant, mut session) = control
        .authorize_route_with(
            &profile,
            index,
            |grant, _| Namespace::prepare_route(grant, Some(client), &component, capture),
            Namespace::connect_node,
        )?
        .ok_or("联测期间节点配置已变更")?;
    println!("已取得 Steam 智能匹配的路由节点授权。");
    println!(
        "官方路由引擎收到 {} 字节的域名规则。",
        grant.sni.hosts.len()
    );
    let sni = &grant.sni;
    println!(
        "节点数据端口 {}，NetAsk 端口 {}，SNI 端口偏移 {}，扩展端口 {}，更新端口 {}。",
        grant.port, grant.netask_port, sni.port_offset, sni.extension_port, sni.update_port
    );
    session.finish_route(&grant, Some(client))?;
    drop(session.input.take());
    io::copy(&mut session.output, &mut io::stdout().lock())?;
    if !session.worker.wait()?.success() {
        return Err("Steam 路由联测未通过".into());
    }
    Ok(())
}

fn fetch_profile(game_id: &str) -> Result<(std::sync::Arc<Component>, GameControl, Profile)> {
    let component = Components::configured()?.require()?;
    let catalog = component.catalog.as_ref().ok_or("没有本地游戏目录")?;
    let store = Store::for_user().ok_or("没有找到已保存的登录会话")?;
    let mut credential = store.load()?;
    let (mut control, renewed) = credential
        .restore(component.build)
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
    Ok((component, control, profile))
}

pub fn inspect_domain(game_id: &str, host: &str) -> Result<()> {
    if !valid_host(host) {
        return Err("请输入有效的域名".into());
    }
    let (_, control, profile) = fetch_profile(game_id)?;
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
    println!(
        "节点登录声明新版 UDP、KCP 和 Pure GRP：{}。",
        if profile.route_new_udp_enabled(config) {
            "是"
        } else {
            "否"
        }
    );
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

fn fetch_grant(game_id: &str) -> Result<(std::sync::Arc<Component>, GameControl, RouteGrant)> {
    let (component, mut control, profile) = fetch_profile(game_id)?;
    let index = route_candidate(&profile)?;
    let grant = control
        .authorize_route(&profile, index)
        .map_err(|error| format!("准备节点控制连接失败（{error}）"))?
        .ok_or("联测期间节点配置已变更")?;
    println!("加速授权与路由节点 ACL 请求已获网易确认。");
    Ok((component, control, grant))
}

fn route_candidate(profile: &Profile) -> Result<usize> {
    profile
        .ranked_routes()
        .first()
        .map(|candidate| candidate.index)
        .ok_or_else(|| "智能匹配未提供路由节点".into())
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
    host_resources(targets)?;
    // The Windows client keeps the account control connection while opening the node session.
    let (component, _control, grant) = fetch_grant(game)?;
    let mut simulation =
        Namespace::start_mode_with_parent(&grant, Mode::HostFixture(targets), None, &component)?;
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
    let component = Components::configured()?.require()?;
    let mut session = Namespace::start_mode_with_parent(
        &grant,
        Mode::HostFixtureRoute,
        Some(&outside),
        &component,
    )?;
    let mut browser = resources
        .iter()
        .any(|(host, _)| *host == HOST)
        .then(chromium_probe::HostBrowser::start)
        .transpose()?;
    let cancel = AtomicBool::new(false);
    let result = (|| -> Result<usize> {
        session.wait_ready(&cancel)?;
        let direct = dns_lookup(unrelated)?;
        if session.mapped(direct)? {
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
    let injected = report
        .lines()
        .find_map(|line| line.strip_prefix("forwarded_packets="))
        .and_then(|number| number.parse::<u64>().ok())
        .unwrap_or(0);
    println!("转发期间回注 {injected} 个 IP 包。");
    let rules = Command::new("/usr/sbin/ip")
        .args(["rule", "show"])
        .output()?;
    let firewall = Command::new("/usr/sbin/nft")
        .args(["list", "tables"])
        .output()?;
    if !rules.status.success()
        || !firewall.status.success()
        || String::from_utf8_lossy(&rules.stdout).contains("16000:")
        || String::from_utf8_lossy(&firewall.stdout).contains("uu_linux_hybrid_")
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
    if !session.mapped(address)? {
        return Err(format!("默认解析的 {host} 地址未进入加速网卡（{address}）").into());
    }
    let (status, packets) = session.verify_host(host, file, cancel)?;
    println!(
        "默认 DNS 解析得到 {host} 合成地址 {address}，无代理参数的 HTTPS 请求返回 {status}，新增 {packets} 个 TUN 回包。"
    );
    Ok(())
}

fn dns_lookup(host: &str) -> Result<std::net::Ipv4Addr> {
    let output = Command::new("getent").args(["ahostsv4", host]).output()?;
    String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .find_map(|part| part.parse().ok())
        .ok_or_else(|| format!("默认系统解析器没有返回 {host} 的 IPv4 地址").into())
}
