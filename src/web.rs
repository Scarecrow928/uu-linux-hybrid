use axum::{
    Router,
    extract::{Path, Request, State},
    http::{StatusCode, header},
    middleware::Next,
    response::{Html, IntoResponse, Response},
    routing::get,
};

pub fn routes() -> Router {
    Router::new()
        .route(
            "/",
            get(|| async { Html(include_str!("../web/index.html")) }),
        )
        .route(
            "/style.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css")],
                    include_str!("../web/style.css"),
                )
            }),
        )
        .route("/assets/{name}", get(script))
}

async fn script(Path(name): Path<String>) -> Result<impl IntoResponse, StatusCode> {
    let source = match name.as_str() {
        "app.js" => include_str!("../web/app.js"),
        "account.js" => include_str!("../web/account.js"),
        "catalog.js" => include_str!("../web/catalog.js"),
        "diagnostics.js" => include_str!("../web/diagnostics.js"),
        "game.js" => include_str!("../web/game.js"),
        "session.js" => include_str!("../web/session.js"),
        "ui.js" => include_str!("../web/ui.js"),
        _ => return Err(StatusCode::NOT_FOUND),
    };
    Ok(([(header::CONTENT_TYPE, "text/javascript")], source))
}

pub(crate) async fn local_only(
    State(lan_test): State<bool>,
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
    let api_request = request.uri().path().starts_with("/api/");
    if !host.is_some_and(|host| is_loopback_host(host) || (lan_test && is_lan_host(host)))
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

    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        "default-src 'self'; img-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'"
            .parse()
            .unwrap(),
    );
    response
}

fn is_loopback_host(host: &str) -> bool {
    host.split_once(':').is_some_and(|(name, port)| {
        matches!(name, "localhost" | "127.0.0.1")
            && port.bytes().all(|byte| byte.is_ascii_digit())
            && port.parse::<u16>().is_ok_and(|port| port > 0)
    })
}

fn is_lan_host(host: &str) -> bool {
    host.parse::<std::net::SocketAddrV4>()
        .is_ok_and(|addr| addr.port() == 8787 && addr.ip().is_private())
}
