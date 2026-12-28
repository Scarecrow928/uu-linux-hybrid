use std::ffi::{OsStr, OsString};

use uu_linux_hybrid::{acceleration::Engine, control};

use crate::{chromium_probe, https_fixture, route, tun, wine::Client};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

pub fn run(command: &OsStr, mut args: impl Iterator<Item = OsString>) -> Result {
    match (command.to_str(), args.next(), args.next()) {
        (Some("--healthcheck"), None, None) => {
            let cfg = crate::config::get()?;
            let mut addr = cfg.listen;
            if addr.ip().is_unspecified() {
                addr.set_ip(if addr.is_ipv4() {
                    std::net::Ipv4Addr::LOCALHOST.into()
                } else {
                    std::net::Ipv6Addr::LOCALHOST.into()
                });
            }
            let response = std::process::Command::new("curl")
                .args(["-q", "--noproxy", "*", "--max-time", "3"])
                .args(["-sS", "-o", "/dev/null", "-w", "%{http_code}"])
                .arg(format!("http://{addr}/healthz"))
                .output()?;
            // LAN mode does not expose /healthz and requires authentication.
            let expected = if cfg.lan_test { b"401" } else { b"204" };
            if !response.status.success() || response.stdout != expected {
                return Err("控制端健康检查未通过".into());
            }
            Ok(())
        }
        (Some("--preview-purge" | "--purge"), None, None) => {
            Ok(crate::purge::run(command == "--purge")?)
        }
        (Some("--install-components"), Some(directory), None) => {
            let result = crate::components::Components::configured()?
                .install_local(std::path::Path::new(&directory))?;
            println!("{}", serde_json::to_string(&result)?);
            Ok(())
        }
        (Some("--check-https-engine"), None, None) => https_fixture::run(),
        (Some("--https-engine-fixture"), Some(parent), None) => {
            https_fixture::in_namespace(&parent)
        }
        (Some("--check-engine-mode"), Some(mode), None) => check_engine(&mode),
        (Some("--check-steam-host-ingress"), None, None) => {
            route::probe::check_host_ingress(route::GAME, &[route::HOST.to_owned()])
        }
        (Some("--inspect-game-domain"), Some(game), Some(host)) => route::probe::inspect_domain(
            game.to_str().ok_or("无效的游戏 ID")?,
            host.to_str().ok_or("无效的联测域名")?,
        ),
        (Some("--check-game-host-ingress"), Some(game), Some(host)) => {
            route::probe::check_host_ingress(
                game.to_str().ok_or("无效的游戏 ID")?,
                &host_targets(std::iter::once(host).chain(args))?,
            )
        }
        (Some("--host-web-namespace"), Some(host), next) => route::probe::host_fixture_namespace(
            &host_targets(std::iter::once(host).chain(next).chain(args))?,
        ),
        (Some("--check-host-link"), None, None) => Ok(crate::host_link::check()?),
        (Some("--host-ingress-test"), None, None) => Ok(uu_linux_hybrid_hostd::helper(true)?),
        (Some("--host-ingress-fixture-helper"), Some(pid), None) => {
            crate::host_link::fixture_helper(pid.to_str().ok_or("无效的测试 PID")?.parse()?)
        }
        (Some("--host-link-fixture"), None, None) => crate::host_link::fixture(),
        (Some("--host-link-peer"), None, None) => crate::host_link::fixture_peer(),
        (Some("--check-route-tun"), None, None) => tun::check(),
        (Some("--route-tun-fixture"), None, None) => tun::echo_fixture(),
        (Some("--check-route-bridge"), None, None) => tun::check_bridge(),
        (Some("--route-bridge-fixture"), None, None) => tun::bridge_fixture(),
        (Some("--check-steam-route"), None, None) => route::probe::run(route::Client::Curl),
        (Some("--check-steam-route"), Some(client), None) if client == "chromium" => {
            route::probe::run(route::Client::Chromium)
        }
        (Some("--steam-route-namespace"), None, None) => {
            route::in_namespace(Some(route::Client::Curl))
        }
        (Some("--steam-route-namespace"), Some(client), None) if client == "chromium" => {
            route::in_namespace(Some(route::Client::Chromium))
        }
        (Some("--route-session-namespace"), None, None) => route::in_namespace(None),
        (Some("--steam-chromium-host-worker"), None, None) => chromium_probe::run(None),
        (Some("--steam-chromium-worker"), Some(address), None) => {
            chromium_probe::run(Some(address.to_str().ok_or("Steam 映射地址无效")?.parse()?))
        }
        (Some("--check-engine-start"), Some(mode), None) => {
            let engine = selected_engine(&mode)?;
            let report = Client::new()?.check_start(engine, None)?;
            println!("{} {}", engine.dll(), serde_json::to_string(&report)?);
            if !report.passed(engine) {
                return Err("离线引擎启停返回异常".into());
            }
            Ok(())
        }
        (Some("--check-login-connection"), None, None) => {
            let stream = control::connect()?;
            println!(
                "已连接网易控制节点 {}。尚未进行登录握手。",
                stream.peer_addr()?
            );
            Ok(())
        }
        (Some("--check-login-hello"), None, None) => {
            control::check_hello(
                crate::components::Components::configured()?
                    .require()?
                    .build,
            )?;
            println!("收到并解密握手应答，正文 16 字节。");
            Ok(())
        }
        (Some("--check-login-heartbeat"), None, None) => {
            control::check_heartbeat(
                crate::components::Components::configured()?
                    .require()?
                    .build,
            )?;
            println!("已在同一控制连接上验证两条会话心跳。");
            Ok(())
        }
        (Some("--check-login-guest"), None, None) => {
            let result = control::check_guest_login_session(
                crate::components::Components::configured()?
                    .require()?
                    .build,
            )?;
            println!("网易访客会话初始化结果 {result}");
            Ok(())
        }
        _ => Err(format!("未知命令或参数无效：{}", command.to_string_lossy()).into()),
    }
}

fn host_targets(args: impl Iterator<Item = OsString>) -> Result<Vec<String>> {
    args.map(|arg| arg.into_string().map_err(|_| "无效的联测域名".into()))
        .collect()
}

fn check_engine(mode: &OsStr) -> Result {
    let engine = selected_engine(mode)?;
    let report = Client::new()?.probe_engine(engine);
    println!("{} {}", engine.dll(), serde_json::to_string(&report)?);
    if !report.passed() {
        return Err("离线引擎自检失败".into());
    }
    Ok(())
}

fn selected_engine(mode: &OsStr) -> std::result::Result<Engine, Box<dyn std::error::Error>> {
    let mode = mode
        .to_str()
        .and_then(|text| text.parse().ok())
        .ok_or("请输入已选节点模式 4、5 或 8")?;
    Engine::from_5256_callback(4, 0, mode)
        .ok_or_else(|| "这个节点模式不在已核实的 5256 引擎启动分支内".into())
}
