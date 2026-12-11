mod account;
mod catalog;
mod chromium_probe;
mod cli;
mod credentials;
mod diagnostics;
mod engine_run;
mod host_dns;
mod host_link;
mod https_fixture;
mod journal;
mod qr;
mod steam_probe;
mod tun;
mod web;
mod wine;

use axum::{Router, middleware};
use std::{
    sync::{Arc, Mutex},
    time::Instant,
};

use journal::{Journal, Outcome, Step};

async fn shutdown_signal() {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("register SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {},
        _ = terminate.recv() => {},
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    if let Some(command) = args.next() {
        return cli::run(&command, args);
    }

    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_writer(std::io::stderr)
        .init();
    let journal = Journal::default();
    let startup = journal.begin("服务", "启动与配置", "启动控制端");
    let lan_test = std::env::var("UU_LAN_TEST").as_deref() == Ok("1");
    let sms_test = !lan_test && std::env::var("UU_SMS_TEST").as_deref() == Ok("1");
    let address = if lan_test {
        "0.0.0.0:8787".parse::<std::net::SocketAddr>()?
    } else {
        let port = std::env::var("UU_LOCAL_PORT")
            .map(|value| value.parse::<std::num::NonZeroU16>())
            .unwrap_or_else(|_| Ok(std::num::NonZeroU16::new(8787).unwrap()))?;
        std::net::SocketAddr::from(([127, 0, 0, 1], port.get()))
    };
    let listener = match tokio::net::TcpListener::bind(address).await {
        Ok(listener) => listener,
        Err(error) => {
            startup.finish(
                Outcome::Failed,
                format!("网页监听 {address} 失败（{error}）。"),
            );
            return Err(error.into());
        }
    };
    startup.step(Step::new("网页监听", Outcome::Passed, address.to_string()));
    let client = match wine::Client::new() {
        Ok(client) => client,
        Err(error) => {
            startup.finish(Outcome::Failed, format!("初始化引擎目录失败（{error}）。"));
            return Err(error.into());
        }
    };
    startup.step(Step::new(
        "官方组件配置",
        Outcome::Passed,
        if std::env::var_os("UU_ENGINE_DIR").is_some() {
            "使用 UU_ENGINE_DIR 指定的目录"
        } else {
            "使用默认官方组件目录"
        },
    ));
    let environment_ready = diagnostics::environment(&startup, client.source());
    startup.check(
        "host_authorization",
        Instant::now(),
        diagnostics::host_authorization(),
        vec![],
    );
    let catalog_check = Instant::now();
    let official_catalog = catalog::load(client.source());
    let catalog_ready = official_catalog.is_ok();
    let catalog_result = match &official_catalog {
        Ok(catalog) => Step::new(
            "本地游戏目录",
            Outcome::Passed,
            format!("已载入 {} 款游戏。", catalog.len()),
        ),
        Err(error) => Step::new(
            "本地游戏目录",
            Outcome::Failed,
            format!(
                "无法读取或解析官方 cache.data（{}）。",
                diagnostics::error_detail(error)
            ),
        ),
    };
    startup.check("catalog", catalog_check, catalog_result, vec![]);
    let official_catalog = official_catalog.ok();
    startup.check(
        "steam_accelerated",
        Instant::now(),
        Step::new(
            "Steam 社区加速链路",
            Outcome::Skipped,
            "网页当前没有可复用的 Steam 社区会话。",
        ),
        vec![],
    );
    let engine = Arc::new(Mutex::new(client));
    let catalog = catalog::routes(official_catalog.clone());
    let run = engine_run::EngineRun::default();
    let account = if sms_test {
        account::routes(official_catalog, run.clone(), journal.clone())
    } else {
        startup.check(
            "account",
            Instant::now(),
            Step::new("登录会话", Outcome::Skipped, "本次启动未启用账号控制接口。"),
            vec![],
        );
        Router::new()
    };
    let app = web::routes()
        .merge(diagnostics::routes(engine, journal.clone(), sms_test))
        .merge(catalog)
        .merge(account)
        .merge(qr::routes(journal))
        .layer(middleware::from_fn_with_state(lan_test, web::local_only));

    if environment_ready && catalog_ready {
        startup.finish(Outcome::Passed, "控制端已就绪。");
    } else {
        startup.finish(Outcome::Failed, "网页已就绪，部分本机配置检查未通过。");
    }
    println!("uu-linux-hybrid http://{address}/");
    let shutdown_run = run.clone();
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            shutdown_run.stop_current();
        })
        .await?;
    run.stop_current();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(12);
    while run.activity().is_some() && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(75)).await;
    }
    Ok(())
}
