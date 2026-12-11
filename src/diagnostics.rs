use std::{
    io, os::unix::fs::PermissionsExt, path::Path, process::Command, sync::Arc, time::Instant,
};

use axum::{
    Json, Router,
    extract::{Path as RoutePath, State},
    http::StatusCode,
    routing::{get, post},
};
use tokio::sync::{Semaphore, TryAcquireError};
use uu_linux_hybrid::acceleration::Engine;

use crate::{
    journal::{Journal, Operation, Outcome, Step},
    tun::{self, OfflineCheck},
    wine::{Probe, Shared},
};

type ApiError = (StatusCode, &'static str);

#[derive(Clone)]
struct Diagnostics {
    engine: Shared,
    journal: Journal,
    direct_check: Arc<Semaphore>,
    account_enabled: bool,
}

pub fn routes<S: Clone + Send + Sync + 'static>(
    engine: Shared,
    journal: Journal,
    account_enabled: bool,
) -> Router<S> {
    Router::new()
        .route("/api/probe", post(probe_all))
        .route("/api/probe/{engine}", post(probe_one))
        .route("/api/diagnostics", get(snapshot))
        .route("/api/diagnostics/steam-community", post(steam))
        .route("/api/diagnostics/route-bridge", post(route_bridge))
        .with_state(Diagnostics {
            engine,
            journal,
            direct_check: Arc::new(Semaphore::new(1)),
            account_enabled,
        })
}

async fn snapshot(State(state): State<Diagnostics>) -> Json<crate::journal::Snapshot> {
    Json(state.journal.snapshot())
}

async fn probe_all(State(state): State<Diagnostics>) -> Result<StatusCode, ApiError> {
    probe(state, &[Engine::Tun2Proxy, Engine::LocalProxy], true).await
}

async fn probe_one(
    State(state): State<Diagnostics>,
    RoutePath(name): RoutePath<String>,
) -> Result<StatusCode, ApiError> {
    let engines: &'static [_] = match name.as_str() {
        "tun2proxy" => &[Engine::Tun2Proxy],
        "localproxy" => &[Engine::LocalProxy],
        _ => return Err((StatusCode::NOT_FOUND, "未知网络引擎。")),
    };
    probe(state, engines, false).await
}

async fn probe(
    state: Diagnostics,
    engines: &'static [Engine],
    check_environment: bool,
) -> Result<StatusCode, ApiError> {
    tokio::task::spawn_blocking(move || {
        let op = state.journal.begin("网页", "自检", "离线自检");
        let Ok(client) = state.engine.try_lock() else {
            let reason = "网络引擎正忙，请在当前操作结束后重试。";
            op.finish(Outcome::Failed, reason);
            return Err((StatusCode::CONFLICT, reason));
        };

        let mut failed = 0;
        let mut skipped = 0;
        if check_environment {
            failed += usize::from(!environment(&op, client.source()));
            let started = Instant::now();
            let result = match tun::diagnose(OfflineCheck::Tun) {
                Ok(()) => Step::new(
                    "隔离 TUN",
                    Outcome::Passed,
                    "已通过隔离 TUN 的本地样本收发。",
                ),
                Err(err) => Step::new("隔离 TUN", Outcome::Failed, err),
            };
            failed += usize::from(result.outcome == Outcome::Failed);
            op.check("tun", started, result, vec![]);
            let started = Instant::now();
            let credential = saved_session(state.account_enabled);
            failed += usize::from(credential.outcome == Outcome::Failed);
            skipped += usize::from(credential.outcome == Outcome::Skipped);
            op.check("credential", started, credential, vec![]);
            let started = Instant::now();
            let authorization = host_authorization();
            failed += usize::from(authorization.outcome == Outcome::Failed);
            skipped += usize::from(authorization.outcome == Outcome::Skipped);
            op.check("host_authorization", started, authorization, vec![]);
        }
        for &engine in engines {
            let started = Instant::now();
            let report = client.probe_engine(engine);
            failed += usize::from(!report.passed());
            engine_check(&op, started, engine, report);
        }
        let total = engines.len() + if check_environment { 4 } else { 0 };
        op.finish(
            outcome(failed == 0),
            format!(
                "{} 项通过，{failed} 项失败，{skipped} 项跳过。",
                total - failed - skipped
            ),
        );
        Ok(StatusCode::NO_CONTENT)
    })
    .await
    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "离线自检任务异常。"))?
}

async fn route_bridge(State(state): State<Diagnostics>) -> Result<StatusCode, ApiError> {
    tokio::task::spawn_blocking(move || {
        const TITLE: &str = "隔离路由桥接";
        let op = state.journal.begin("网页", "自检", TITLE);
        let started = Instant::now();
        let Ok(_client) = state.engine.try_lock() else {
            let reason = "网络引擎正忙，请在当前操作结束后重试。";
            op.finish(Outcome::Failed, reason);
            return Err((StatusCode::CONFLICT, reason));
        };
        let result = match tun::diagnose(OfflineCheck::Bridge) {
            Ok(()) => Step::new(
                TITLE,
                Outcome::Passed,
                "本地 HTTP 请求已通过 Linux TUN 和 Wine 路由引擎往返，引擎已停止。",
            ),
            Err(reason) => Step::new(TITLE, Outcome::Failed, reason),
        };
        op.check("route_bridge", started, result.clone(), vec![]);
        op.finish(result.outcome, result.detail);
        Ok(StatusCode::NO_CONTENT)
    })
    .await
    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "路由桥接检测任务异常。"))?
}

fn saved_session(enabled: bool) -> Step {
    const NAME: &str = "本地加密会话";
    if !enabled {
        return Step::new(NAME, Outcome::Skipped, "本次启动未启用账号控制接口。");
    }
    let Some(store) = crate::credentials::Store::for_user() else {
        return Step::new(NAME, Outcome::Failed, "无法定位用户状态目录。");
    };
    match store.load().and_then(|credential| credential.validate()) {
        Ok(()) => Step::new(NAME, Outcome::Passed, "加密凭据可读取且格式有效。"),
        Err(error) if error.kind() == io::ErrorKind::NotFound && !store.exists() => {
            Step::new(NAME, Outcome::Skipped, "本机没有已保存的会话。")
        }
        Err(error) => Step::new(
            NAME,
            Outcome::Failed,
            format!("读取或解密失败（{}）。", error_detail(&error)),
        ),
    }
}

pub(crate) fn host_authorization() -> Step {
    const NAME: &str = "宿主机透明接入授权";
    match crate::host_link::check_authorization() {
        Ok(true) => Step::new(NAME, Outcome::Passed, "当前用户的授权套接字权限有效。"),
        Ok(false) => Step::new(
            NAME,
            Outcome::Skipped,
            "当前使用隔离模式。透明接入需要启用宿主机辅助服务。",
        ),
        Err(error) => Step::new(NAME, Outcome::Failed, error.to_string()),
    }
}

pub fn environment(op: &Operation, source: &Path) -> bool {
    let started = Instant::now();
    let mut steps = [
        "wine",
        "unshare",
        "timeout",
        "ip",
        "nft",
        "slirp4netns",
        "dig",
        "curl",
        "openssl",
    ]
    .map(|program| {
        Step::new(
            program,
            outcome(command_available(program)),
            "PATH 中的可执行文件",
        )
    })
    .to_vec();
    for module in [
        "local_proxy.dll",
        "tun2proxy.dll",
        "uu_fp.dll",
        "uu_dp.dll",
        "msvcp140.dll",
        "vcruntime140.dll",
        "cache.data",
    ] {
        let (status, detail) =
            match std::fs::File::open(source.join(module)).and_then(|file| file.metadata()) {
                Ok(metadata) if metadata.is_file() => (Outcome::Passed, "文件可读取".into()),
                Ok(_) => (Outcome::Failed, "需要普通文件".into()),
                Err(error) => (Outcome::Failed, error.to_string()),
            };
        steps.push(Step::new(module, status, detail));
    }
    let failed = steps
        .iter()
        .filter(|step| step.outcome == Outcome::Failed)
        .count();
    op.check(
        "environment",
        started,
        Step::new(
            "本机环境与组件",
            outcome(failed == 0),
            format!("{} 项可用，{failed} 项缺失或不可读。", steps.len() - failed),
        ),
        steps,
    );
    failed == 0
}

fn command_available(program: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|path| {
        std::env::split_paths(&path).any(|dir| {
            std::fs::metadata(dir.join(program))
                .is_ok_and(|file| file.is_file() && file.permissions().mode() & 0o111 != 0)
        })
    })
}

fn engine_check(op: &Operation, started: Instant, engine: Engine, report: Probe) {
    let status = outcome(report.passed());
    let key = match engine {
        Engine::Tun2Proxy => "tun2proxy",
        Engine::LocalProxy => "localproxy",
    };
    let steps = [
        ("DLL 加载", report.dll_loaded, true, "Windows 加载器"),
        (
            "启动导出",
            report.start_export,
            report.dll_loaded,
            match engine {
                Engine::LocalProxy => "start_local_proxy",
                Engine::Tun2Proxy => "start_tun2proxy",
            },
        ),
        (
            "停止导出",
            report.stop_export,
            report.dll_loaded,
            match engine {
                Engine::LocalProxy => "stop_local_proxy",
                Engine::Tun2Proxy => "stop_tun2proxy",
            },
        ),
        (
            "冷态停止",
            report.cold_stop,
            report.stop_export,
            "预期返回 -1",
        ),
        (
            "合成 PCAP 帧读取",
            report.pcap_read,
            report.dll_loaded,
            "比对样本帧并验证文件结束",
        ),
        (
            "加载器退出",
            report.clean_exit,
            report.dll_loaded,
            "预期退出码 0",
        ),
    ]
    .into_iter()
    .map(|(name, passed, applicable, detail)| {
        if applicable {
            Step::new(name, outcome(passed), detail)
        } else {
            Step::new(name, Outcome::Skipped, "前置检查未通过")
        }
    })
    .collect();
    op.check(
        key,
        started,
        Step::new(engine.dll(), status, report.detail),
        steps,
    );
}

fn outcome(passed: bool) -> Outcome {
    if passed {
        Outcome::Passed
    } else {
        Outcome::Failed
    }
}

async fn steam(State(state): State<Diagnostics>) -> Result<StatusCode, ApiError> {
    let permit = state
        .direct_check
        .try_acquire_owned()
        .map_err(|error| match error {
            TryAcquireError::NoPermits => (StatusCode::CONFLICT, "直连检测正在运行。"),
            TryAcquireError::Closed => (StatusCode::SERVICE_UNAVAILABLE, "直连检测当前不可用。"),
        })?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let op = state.journal.begin("网页", "自检", "Steam 社区直连");
        let started = Instant::now();
        let result = steam_direct();
        op.check("steam_direct", started, result.clone(), vec![]);
        op.finish(result.outcome, result.detail);
    })
    .await
    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "直连检测任务异常。"))?;
    Ok(StatusCode::NO_CONTENT)
}

fn steam_direct() -> Step {
    const NAME: &str = "Steam 社区直连";
    let response = Command::new("curl")
        .args([
            "--disable",
            "--silent",
            "--location",
            "--max-redirs",
            "5",
            "--max-time",
            "15",
            "--noproxy",
            "*",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code} %{time_total}",
            "https://steamcommunity.com/",
        ])
        .output();
    let result = match response {
        Ok(result) => result,
        Err(error) => {
            return Step::new(NAME, Outcome::Failed, format!("无法运行 curl（{error}）。"));
        }
    };
    let metrics = String::from_utf8_lossy(&result.stdout);
    let mut values = metrics.split_whitespace();
    let http = values
        .next()
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(0);
    let seconds = values
        .next()
        .and_then(|value| value.parse::<f64>().ok())
        .unwrap_or(0.0);
    let detail = if result.status.success() {
        format!("HTTP {http} · {seconds:.2} 秒")
    } else {
        let reason = match result.status.code() {
            Some(6) => "域名解析失败",
            Some(7) => "连接失败",
            Some(28) => "连接或响应超时",
            Some(35) => "TLS 握手失败",
            Some(47) => "重定向次数超过上限",
            Some(60) => "TLS 证书校验失败",
            _ => "请求未完成",
        };
        format!(
            "HTTP {http} · {seconds:.2} 秒 · {reason}（curl {}）",
            result.status
        )
    };
    Step::new(
        NAME,
        outcome(result.status.success() && (200..400).contains(&http)),
        detail,
    )
}

pub fn error_detail(error: &io::Error) -> String {
    let kind = match error.kind() {
        io::ErrorKind::NotFound => "资源缺失",
        io::ErrorKind::PermissionDenied => "权限不足",
        io::ErrorKind::InvalidData => "数据格式异常",
        io::ErrorKind::TimedOut => "操作超时",
        io::ErrorKind::ConnectionRefused => "连接被拒绝",
        io::ErrorKind::ConnectionReset | io::ErrorKind::UnexpectedEof => "连接意外断开",
        _ => "操作失败",
    };
    match error.raw_os_error() {
        Some(code) => format!("{kind}（系统错误码 {code}）"),
        None => kind.into(),
    }
}
