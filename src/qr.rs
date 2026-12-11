use std::{
    collections::HashMap,
    io::Write,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{Extension, Json, Router, extract::State, http::StatusCode, routing::post};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::journal::{Journal, Operation, Outcome, Step};

type Error = (StatusCode, &'static str);
const TTL: Duration = Duration::from_secs(210);
const MAX_ATTEMPTS: usize = 64;
const INIT: &str = "https://win.uu.163.com/login/applet/init/";
const CHECK: &str = "https://win.uu.163.com/login/applet/check/";

#[derive(Clone, Default)]
struct Store(Arc<Mutex<HashMap<String, Attempt>>>);

struct Attempt {
    scene: Option<String>,
    created: Instant,
    operation: Option<Operation>,
    scanned: bool,
}

#[derive(Deserialize)]
struct Reply<T> {
    code: i32,
    data: Option<T>,
}

#[derive(Deserialize)]
struct OfficialQr {
    login_type: u8,
    buffer: Option<String>,
    scene: Option<String>,
}

#[derive(Deserialize)]
struct OfficialStatus {
    stage: i8,
}

#[derive(Serialize)]
struct Qr {
    attempt: String,
    image: String,
}

#[derive(Deserialize)]
struct Poll {
    attempt: String,
}

#[derive(Serialize)]
struct Progress {
    state: &'static str,
}

const UPSTREAM: Error = (
    StatusCode::BAD_GATEWAY,
    "网易扫码服务暂时不可用，请稍后重试。",
);
const LOCAL: Error = (
    StatusCode::INTERNAL_SERVER_ERROR,
    "本地扫码服务暂时不可用。",
);

pub fn routes(journal: Journal) -> Router {
    Router::new()
        .route("/api/qr/start", post(start))
        .route("/api/qr/status", post(poll))
        .layer(Extension(journal))
        .with_state(Store::default())
}

async fn request<T: DeserializeOwned + Send + 'static>(
    url: &'static str,
    parameter: &'static str,
    value: String,
) -> Result<T, Error> {
    tokio::task::spawn_blocking(move || {
        let mut child = Command::new("curl")
            .args([
                "--disable",
                "--silent",
                "--fail",
                "--max-time",
                "12",
                "--max-filesize",
                "524288",
                "--get",
                "--data-urlencode",
                parameter,
                url,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|_| LOCAL)?;
        let sent = child.stdin.take().ok_or(LOCAL)?.write_all(value.as_bytes());
        let output = child.wait_with_output().map_err(|_| UPSTREAM)?;
        if sent.is_err() || !output.status.success() {
            return Err(UPSTREAM);
        }
        let reply: Reply<T> = serde_json::from_slice(&output.stdout).map_err(|_| UPSTREAM)?;
        if reply.code != 200 {
            return Err(UPSTREAM);
        }
        reply.data.ok_or(UPSTREAM)
    })
    .await
    .map_err(|_| LOCAL)?
}

async fn start(
    State(store): State<Store>,
    axum::Extension(journal): Extension<Journal>,
) -> Result<Json<Qr>, Error> {
    let op = journal.begin("网页", "账号", "扫码登录");
    let result = start_attempt(&store).await;
    match result {
        Ok(response) => {
            {
                let mut entries = store.0.lock().map_err(|_| LOCAL)?;
                let entry = entries.get_mut(&response.0.attempt).ok_or(LOCAL)?;
                op.step(Step::new(
                    "获取二维码",
                    Outcome::Passed,
                    "网易已返回二维码，等待扫码。",
                ));
                entry.operation = Some(op);
            }
            tokio::spawn(async move {
                tokio::time::sleep(TTL).await;
                if let Ok(mut entries) = store.0.lock() {
                    expire(&mut entries);
                }
            });
            Ok(response)
        }
        Err(error) => {
            op.finish(Outcome::Failed, error.1);
            Err(error)
        }
    }
}

fn expire(entries: &mut HashMap<String, Attempt>) {
    entries.retain(|_, entry| {
        if entry.created.elapsed() < TTL {
            return true;
        }
        if let Some(op) = entry.operation.take() {
            op.finish(Outcome::Skipped, "二维码已过期。");
        }
        false
    });
}

async fn start_attempt(store: &Store) -> Result<Json<Qr>, Error> {
    let mut random = [0u8; 24];
    openssl::rand::rand_bytes(&mut random).map_err(|_| LOCAL)?;
    let attempt: String = random.iter().map(|b| format!("{b:02x}")).collect();
    {
        let mut entries = store.0.lock().map_err(|_| LOCAL)?;
        expire(&mut entries);
        if entries.len() >= MAX_ATTEMPTS {
            return Err((StatusCode::TOO_MANY_REQUESTS, "扫码请求过多，请稍后重试。"));
        }
        entries.insert(
            attempt.clone(),
            Attempt {
                scene: None,
                created: Instant::now(),
                operation: None,
                scanned: false,
            },
        );
    }

    let code = request_code().await;
    let mut entries = store.0.lock().map_err(|_| LOCAL)?;
    match code {
        Ok((image, scene)) => {
            let entry = entries.get_mut(&attempt).ok_or(LOCAL)?;
            entry.scene = Some(scene);
            entry.created = Instant::now();
            Ok(Json(Qr { attempt, image }))
        }
        Err(error) => {
            entries.remove(&attempt);
            Err(error)
        }
    }
}

async fn request_code() -> Result<(String, String), Error> {
    let result: OfficialQr = request(INIT, "is_nb@-", "0".into()).await?;
    if result.login_type != 1 {
        return Err((
            StatusCode::CONFLICT,
            "网易要求切换登录方式，本次小程序扫码不可用。",
        ));
    }
    let image = result.buffer.filter(|s| !s.is_empty()).ok_or(UPSTREAM)?;
    let scene = result.scene.filter(|s| !s.is_empty()).ok_or(UPSTREAM)?;
    Ok((image, scene))
}

async fn poll(State(store): State<Store>, Json(poll): Json<Poll>) -> Result<Json<Progress>, Error> {
    let scene = {
        let mut entries = store.0.lock().map_err(|_| LOCAL)?;
        expire(&mut entries);
        entries.get(&poll.attempt).and_then(|a| a.scene.clone())
    };
    let Some(scene) = scene else {
        return Ok(Json(Progress { state: "expired" }));
    };
    let status: OfficialStatus = match request(CHECK, "scene@-", scene).await {
        Ok(status) => status,
        Err(error) => {
            let entries = store.0.lock().map_err(|_| LOCAL)?;
            if let Some(op) = entries
                .get(&poll.attempt)
                .and_then(|entry| entry.operation.as_ref())
            {
                op.step(Step::new("查询扫码状态", Outcome::Failed, error.1));
            }
            return Err(error);
        }
    };
    let state = match status.stage {
        -1 => "expired",
        0 => "waiting",
        1 => "scanned",
        2 => "confirmed",
        _ => return Err(UPSTREAM),
    };
    let mut entries = store.0.lock().map_err(|_| LOCAL)?;
    if matches!(status.stage, -1 | 2) {
        if let Some(op) = entries
            .remove(&poll.attempt)
            .and_then(|attempt| attempt.operation)
        {
            if status.stage == 2 {
                op.finish(Outcome::Passed, "网易已确认扫码。");
            } else {
                op.finish(Outcome::Skipped, "二维码已过期。");
            }
        }
    } else if let Some(entry) = entries.get_mut(&poll.attempt)
        && status.stage == 1
        && !entry.scanned
    {
        entry.scanned = true;
        if let Some(op) = &entry.operation {
            op.step(Step::new(
                "扫描二维码",
                Outcome::Passed,
                "已扫码，等待手机确认。",
            ));
        }
    }
    Ok(Json(Progress { state }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn active_attempts_reserve_capacity_before_dispatch() {
        let store = Store::default();
        store
            .0
            .lock()
            .unwrap()
            .extend((0..MAX_ATTEMPTS).map(|index| {
                (
                    index.to_string(),
                    Attempt {
                        scene: None,
                        created: Instant::now(),
                        operation: None,
                        scanned: false,
                    },
                )
            }));
        assert!(matches!(
            start(State(store), Extension(Journal::default())).await,
            Err((StatusCode::TOO_MANY_REQUESTS, _))
        ));
    }
}
