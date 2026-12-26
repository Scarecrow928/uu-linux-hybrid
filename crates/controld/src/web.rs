use std::{
    convert::Infallible,
    fs::File,
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

use axum::{
    Json, Router,
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::Next,
    response::{
        Html, IntoResponse, Response, Sse,
        sse::{Event, KeepAlive},
    },
    routing::get,
};
use serde::Serialize;
use tokio::sync::watch;

use crate::journal::Journal;

#[derive(Clone)]
pub struct Access {
    lan: bool,
    password: Option<[u8; 32]>,
}

impl Access {
    pub fn new(lan: bool, path: Option<&Path>) -> io::Result<Self> {
        let password = path
            .map(|path| {
                let file = File::options()
                    .read(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(path)?;
                let meta = file.metadata()?;
                if !meta.is_file()
                    || meta.uid() != unsafe { libc::geteuid() }
                    || meta.mode() & 0o077 != 0
                {
                    return Err(io::Error::other(
                        "网页管理密码文件须由运行用户持有，且仅本人可访问",
                    ));
                }
                let mut token = String::new();
                // Allow one LF or CRLF, and read one extra byte to reject truncation.
                file.take(515).read_to_string(&mut token)?;
                let token = token
                    .strip_suffix("\r\n")
                    .or_else(|| token.strip_suffix('\n'))
                    .unwrap_or(&token);
                if !(16..=512).contains(&token.len())
                    || !token.bytes().all(|b| b.is_ascii_graphic())
                {
                    return Err(io::Error::other(
                        "网页管理密码应为 16–512 字节的无空格 ASCII 字符",
                    ));
                }
                let basic = openssl::base64::encode_block(format!("admin:{token}").as_bytes());
                Ok(openssl::sha::sha256(format!("Basic {basic}").as_bytes()))
            })
            .transpose()?;
        if password.is_none() && lan {
            return Err(io::Error::other(
                "非回环网页监听需要设置 UU_WEB_PASSWORD_FILE",
            ));
        }
        Ok(Self { lan, password })
    }

    pub fn password_required(&self) -> bool {
        self.password.is_some()
    }
}

#[derive(Clone)]
pub struct Service {
    pub run: crate::engine_run::EngineRun,
    pub settings: &'static crate::config::Config,
    pub management_auth: bool,
    pub journal: Journal,
    pub shutting_down: watch::Receiver<bool>,
}

#[derive(Serialize)]
struct ServiceStatus {
    last_failure: Option<crate::engine_run::Failure>,
    account_enabled: bool,
    host_ingress: Option<bool>,
    host_disabled: bool,
    stopping: bool,
}

pub fn routes(service: Service) -> Router {
    Router::new()
        .route(
            "/",
            get(|| async { Html(include_str!(concat!(env!("OUT_DIR"), "/web/index.html"))) }),
        )
        .route(
            "/assets/app.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript")],
                    include_str!(concat!(env!("OUT_DIR"), "/web/assets/app.js")),
                )
            }),
        )
        .route(
            "/assets/app.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css")],
                    include_str!(concat!(env!("OUT_DIR"), "/web/assets/app.css")),
                )
            }),
        )
        .route(
            "/icon.png",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "image/png")],
                    include_bytes!(concat!(env!("OUT_DIR"), "/web/icon.png")).as_slice(),
                )
            }),
        )
        .route("/api/service", get(status))
        .route("/api/settings", get(settings))
        .route("/api/events", get(events))
        .with_state(service)
}

// Explicit public fields only. Never serialize Config or the process environment.
async fn settings(State(service): State<Service>) -> Json<serde_json::Value> {
    let cfg = service.settings;
    Json(serde_json::json!({
        "listen": cfg.listen,
        "management_auth": service.management_auth,
        "credential_backend": cfg.credential_backend,
        "ingress": cfg.ingress,
        "components_dir": cfg.engine_dir.as_ref().unwrap_or(&cfg.components_dir).to_string_lossy(),
        "state_dir": cfg.state_dir.to_string_lossy(),
        "cache_dir": cfg.cache_dir.to_string_lossy(),
        "install_temp_dir": cfg.install_temp_dir.to_string_lossy(),
        "wine": cfg.wine.to_string_lossy(),
        "wineserver": cfg.wineserver.to_string_lossy(),
        "build": {
            "version": option_env!("UU_RELEASE_VERSION"),
            "commit": option_env!("UU_VERIFIED_COMMIT"),
            "timestamp": env!("UU_BUILD_TIMESTAMP").parse::<u64>().ok(),
            "target": env!("UU_BUILD_TARGET"),
        },
    }))
}

async fn status(State(service): State<Service>) -> Json<ServiceStatus> {
    Json(ServiceStatus {
        last_failure: service.run.failure(),
        account_enabled: !service.settings.lan_test,
        host_disabled: service.settings.ingress == crate::config::Ingress::Disabled,
        host_ingress: crate::host_link::check_authorization().ok(),
        stopping: *service.shutting_down.borrow(),
    })
}

async fn events(State(service): State<Service>) -> impl IntoResponse {
    let updates = service.journal.subscribe();
    let events = futures_util::stream::unfold(
        (updates, service.shutting_down, true),
        |(mut updates, mut shutdown, initial)| async move {
            if *shutdown.borrow() {
                return None;
            }
            if !initial {
                tokio::select! {
                    result = updates.changed() => result.ok()?,
                    _ = shutdown.changed() => return None,
                }
            }
            Some((
                Ok::<_, Infallible>(Event::default().event("change").data("1")),
                (updates, shutdown, false),
            ))
        },
    );
    Sse::new(events).keep_alive(KeepAlive::default())
}

pub(crate) async fn local_only(
    State(access): State<Access>,
    request: Request,
    next: Next,
) -> Response {
    let headers = request.headers();
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok());
    let origin = headers.get(header::ORIGIN);
    let local_origin = origin
        .is_none_or(|value| host.is_some_and(|host| value == format!("http://{host}").as_str()));
    let path = request.uri().path();
    // EventSource cannot set a custom header. The stream contains only invalidations.
    let api_request = path.starts_with("/api/") && path != "/api/events";
    if !host.is_some_and(|host| is_loopback_host(host) || (access.lan && is_lan_host(host)))
        || !local_origin
        || (api_request
            && headers
                .get("x-uu-linux-hybrid")
                .is_none_or(|value| value != "1"))
    {
        return (
            StatusCode::FORBIDDEN,
            "请通过本机回环地址或 SSH 转发访问 uu-linux-hybrid。",
        )
            .into_response();
    }
    if let Some(expected) = access.password
        && headers.get(header::AUTHORIZATION).is_none_or(|value| {
            !openssl::memcmp::eq(&expected, &openssl::sha::sha256(value.as_bytes()))
        })
    {
        return (
            StatusCode::UNAUTHORIZED,
            [
                (header::WWW_AUTHENTICATE, "Basic realm=\"UU Linux Hybrid\""),
                (header::CACHE_CONTROL, "no-store"),
            ],
            "需要网页管理凭据。",
        )
            .into_response();
    }

    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'"
            .parse().unwrap(),
    );
    response
}

fn is_loopback_host(host: &str) -> bool {
    host.parse::<std::net::SocketAddr>()
        .is_ok_and(|addr| addr.port() > 0 && addr.ip().is_loopback())
        || host
            .strip_prefix("localhost:")
            .is_some_and(|port| port.parse::<std::num::NonZeroU16>().is_ok())
}

fn is_lan_host(host: &str) -> bool {
    host.parse::<std::net::SocketAddrV4>()
        .is_ok_and(|addr| addr.port() > 0 && addr.ip().is_private())
}

#[test]
fn password_file_accepts_one_complete_line_only() {
    let root = crate::components::test_scratch("web-password");
    let path = root.0.join("password");
    File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    let check = |value: &str| {
        std::fs::write(&path, value).unwrap();
        Access::new(true, Some(&path)).is_ok()
    };
    let max = "x".repeat(512);
    assert!(check(&max));
    assert!(check(&format!("{max}\r\n")));
    assert!(!check(&format!("{max}\nextra")));
    assert!(!check(&format!(" {max}")));
}
