mod account;
mod cache;
mod catalog;
mod chromium_probe;
mod cli;
mod components;
mod config;
mod credentials;
mod diagnostics;
mod engine_run;
mod host_dns;
mod host_link;
mod https_fixture;
mod images;
mod journal;
mod metrics;
mod purge;
mod recent;
mod route;
mod tun;
mod web;
mod wine;

use axum::middleware;
use std::time::Instant;

use journal::{Journal, Outcome, Step};

async fn shutdown_signal() {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("register SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {},
        _ = terminate.recv() => {},
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    if let Some(command) = args.next() {
        return cli::run(&command, args);
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(serve());
    runtime.shutdown_timeout(std::time::Duration::from_secs(2));
    result
}

async fn serve() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_writer(std::io::stderr)
        .init();
    let journal = Journal::default();
    let startup = journal.begin("服务", "启动与配置", "启动控制端");
    let settings = config::get()?;
    credentials::prepare_container(settings)?;
    let access = web::Access::new(settings.lan_test, settings.web_password_file.as_deref())?;
    let mut components = components::Components::configured()?;
    let address = settings.listen;
    let local_access = !settings.lan_test;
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
    let environment_ready = diagnostics::environment(&startup);
    components.initialize(journal.clone());
    startup.check(
        "host_authorization",
        Instant::now(),
        diagnostics::host_authorization(),
        vec![],
    );
    let catalog = catalog::routes(components.clone(), journal.clone(), settings, local_access);
    let run = engine_run::EngineRun::default();
    let account = if local_access {
        account::routes(components.clone(), run.clone(), journal.clone())
    } else {
        startup.check(
            "account",
            Instant::now(),
            Step::new("登录会话", Outcome::Skipped, "本次启动未启用账号控制接口。"),
            vec![],
        );
        axum::Router::new()
    };
    let (shutdown_flag, shutting_down) = tokio::sync::watch::channel(false);
    let app = web::routes(web::Service {
        settings,
        run: run.clone(),
        management_auth: access.password_required(),
        journal: journal.clone(),
        shutting_down: shutting_down.clone(),
    })
    .merge(cache::routes(
        components.clone(),
        journal.clone(),
        settings,
        local_access,
        run.clone(),
    ))
    .merge(diagnostics::routes(
        components.clone(),
        journal.clone(),
        local_access,
        run.clone(),
    ))
    .merge(components::routes(
        components.clone(),
        journal.clone(),
        local_access,
        run.clone(),
    ))
    .merge(catalog)
    .merge(account)
    .layer(middleware::from_fn_with_state(access, web::local_only));

    let app = if local_access {
        app.route(
            "/healthz",
            axum::routing::get(|| async { axum::http::StatusCode::NO_CONTENT }),
        )
    } else {
        app
    };
    if environment_ready {
        startup.finish(Outcome::Passed, "控制端已就绪。");
    } else {
        startup.finish(Outcome::Failed, "网页已就绪，部分本机配置检查未通过。");
    }
    println!("uu-linux-hybrid http://{address}/");
    let shutdown_run = run.clone();
    let shutdown_components = components.clone();
    let mut shutdown_notice = shutting_down.clone();
    let server = axum::serve(listener, app).with_graceful_shutdown(async move {
        shutdown_signal().await;
        shutdown_run.shutdown();
        shutdown_components.shutdown();
        shutdown_flag.send_replace(true);
    });
    let grace = std::time::Duration::from_secs(20);
    tokio::select! {
        result = async {
            server.await?;
            components.wait_for_update().await;
            while run.activity().is_some() {
                tokio::time::sleep(std::time::Duration::from_millis(75)).await;
            }
            Ok::<(), std::io::Error>(())
        } => result?,
        _ = async {
            let _ = shutdown_notice.changed().await;
            tokio::time::sleep(grace).await;
        } => {
            tracing::warn!("等待后台任务退出超时");
            return Ok(());
        }
    }
    Ok(())
}
