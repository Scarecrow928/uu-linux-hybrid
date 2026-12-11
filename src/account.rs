mod games;

use std::{
    io,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use uu_linux_hybrid::control::{
    self, AccountCredential, GameControl, Membership, SmsChallenge, SmsError,
};

use crate::{
    catalog::Catalog,
    credentials::Store,
    diagnostics::error_detail,
    journal::{Journal, Operation, Outcome, Step},
};

type HttpError = (StatusCode, String);
type Shared = Arc<Mutex<LoginState>>;
const RESEND_DELAY: Duration = Duration::from_secs(60);
const CHALLENGE_LIFETIME: Duration = Duration::from_secs(300);

#[derive(Default)]
struct LoginState {
    last_send: Option<Instant>,
    pending: Option<Pending>,
    account: Option<AccountCredential>,
    control: Option<GameControl>,
    games: games::Cache,
    store: Option<Store>,
    restoring: bool,
    can_retry_restore: bool,
    persisted: bool,
    notice: Option<String>,
    membership: Option<Membership>,
}

impl LoginState {
    fn expire_challenge(&mut self) {
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.created.elapsed() >= CHALLENGE_LIFETIME)
        {
            self.pending = None;
        }
    }

    fn query_control<T>(
        &mut self,
        op: &Operation,
        request: impl Fn(&mut GameControl) -> io::Result<T>,
    ) -> Result<T, HttpError> {
        self.request_control(op, true, request)
    }

    fn request_control<T>(
        &mut self,
        op: &Operation,
        retry_queries: bool,
        mut request: impl FnMut(&mut GameControl) -> io::Result<T>,
    ) -> Result<T, HttpError> {
        let timestamp = self
            .games
            .list_timestamp()
            .ok_or_else(|| (StatusCode::SERVICE_UNAVAILABLE, "暂无官方目录快照。".into()))?
            .to_owned();
        let mut request_with_directory = |control: &mut GameControl| {
            if control.load_directory(&timestamp)? {
                op.step(Step::new(
                    "官方目录",
                    Outcome::Passed,
                    "已同步当前控制连接的目录配置。",
                ));
            }
            request(control)
        };
        let cached = self.control.take().filter(GameControl::is_usable);
        let reused = cached.is_some();
        let mut control = match cached {
            Some(control) => {
                op.step(Step::new("控制会话", Outcome::Passed, "复用已有的控制连接"));
                control
            }
            None => self.reconnect_control(op)?,
        };
        let mut result = request_with_directory(&mut control);
        if retry_queries
            && reused
            && !control.connected()
            && result.as_ref().is_err_and(retryable_disconnect)
        {
            op.step(Step::new(
                "控制会话重连",
                Outcome::Skipped,
                "已有连接在查询期间断开，恢复账号会话后重查一次。",
            ));
            control = self.reconnect_control(op)?;
            result = request_with_directory(&mut control);
        }
        if let Err(error) = &result {
            op.step(Step::new(
                "官方控制请求",
                Outcome::Failed,
                error_detail(error),
            ));
        }
        self.control = control.connected().then_some(control);
        result.map_err(control_error)
    }

    fn reconnect_control(&mut self, op: &Operation) -> Result<GameControl, HttpError> {
        let account = self
            .account
            .as_mut()
            .ok_or_else(|| (StatusCode::UNAUTHORIZED, "请先登录网易账号。".into()))?;
        let started = Instant::now();
        let (control, renewed) = match restore_account(account, op) {
            Ok(restored) => restored,
            Err(error) => {
                session_check(op, started, Outcome::Failed, &error.reason);
                return Err((StatusCode::BAD_GATEWAY, error.reason));
            }
        };
        if renewed {
            self.persisted = self
                .store
                .as_ref()
                .is_some_and(|store| store.save(account).is_ok());
            self.notice = (!self.persisted).then(|| "更新的账号会话本次未能加密保存。".into());
        }
        self.membership = control.membership();
        logged_in_check(op, started, self.persisted);
        Ok(control)
    }
}

fn retryable_disconnect(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::UnexpectedEof
    )
}

struct Pending {
    id: String,
    created: Instant,
    challenge: SmsChallenge,
}

#[derive(Deserialize)]
struct PhoneInput {
    phone: String,
}

#[derive(Deserialize)]
struct CodeInput {
    attempt: String,
    code: String,
}

#[derive(Serialize)]
struct SendResult {
    result: u16,
    attempt: Option<String>,
}

#[derive(Serialize)]
struct Status {
    authenticated: bool,
    restoring: bool,
    can_retry_restore: bool,
    persisted: bool,
    notice: Option<String>,
    account_label: Option<String>,
    membership: Option<Membership>,
}

#[derive(Serialize)]
struct VerifyResult {
    result: u16,
    authenticated: bool,
}

pub fn routes<S: Clone + Send + Sync + 'static>(
    catalog: Option<Arc<Catalog>>,
    run: crate::engine_run::EngineRun,
    journal: Journal,
) -> Router<S> {
    let store = Store::for_user();
    let has_saved_account = store.as_ref().is_some_and(Store::exists);
    let shared = Arc::new(Mutex::new(LoginState {
        store,
        games: games::Cache::new(catalog),
        ..LoginState::default()
    }));
    if has_saved_account {
        let _ = start_restore(&shared, &journal, "服务");
    } else {
        let op = journal.begin("服务", "账号", "检查保存的会话");
        session_check(
            &op,
            Instant::now(),
            Outcome::Skipped,
            "本机没有已保存的账号会话。",
        );
        op.finish(Outcome::Skipped, "本机没有已保存的账号会话。");
    }
    Router::new()
        .route("/api/sms/status", get(status))
        .route("/api/sms/send", post(send))
        .route("/api/sms/verify", post(verify))
        .route("/api/sms/restore", post(restore))
        .route("/api/sms/logout", post(logout))
        .merge(games::routes())
        .layer(Extension(journal))
        .layer(Extension(run))
        .layer(DefaultBodyLimit::max(1024))
        .with_state(shared)
}

fn lock(shared: &Shared) -> Result<MutexGuard<'_, LoginState>, HttpError> {
    use std::sync::TryLockError;
    shared.try_lock().map_err(|error| match error {
        TryLockError::WouldBlock => (
            StatusCode::CONFLICT,
            "正在处理上一项操作，请稍后再试。".into(),
        ),
        TryLockError::Poisoned(_) => (StatusCode::INTERNAL_SERVER_ERROR, "登录状态不可用。".into()),
    })
}

async fn status(State(shared): State<Shared>) -> Result<Json<Status>, HttpError> {
    let state = lock(&shared)?;
    Ok(Json(Status {
        authenticated: state.account.is_some(),
        restoring: state.restoring,
        can_retry_restore: state.can_retry_restore,
        persisted: state.persisted,
        notice: state.notice.clone(),
        membership: state.membership,
        account_label: state
            .account
            .as_ref()
            .and_then(AccountCredential::masked_phone),
    }))
}

fn session_check(op: &Operation, started: Instant, outcome: Outcome, detail: impl Into<String>) {
    op.check(
        "account",
        started,
        Step::new("登录会话", outcome, detail),
        vec![],
    );
}

fn logged_in_check(op: &Operation, started: Instant, persisted: bool) {
    let steps = if persisted {
        vec![]
    } else {
        vec![Step::new(
            "加密保存",
            Outcome::Failed,
            "请检查 systemd-creds 和用户状态目录。",
        )]
    };
    op.check(
        "account",
        started,
        Step::new("登录会话", Outcome::Passed, persistence(persisted)),
        steps,
    );
}

fn persistence(persisted: bool) -> &'static str {
    if persisted {
        "会话可用，已加密保存。"
    } else {
        "会话可用，未能加密保存。"
    }
}

struct RestoreFailure {
    reason: String,
    retryable: bool,
}

fn restore_account(
    account: &mut AccountCredential,
    op: &Operation,
) -> Result<(GameControl, bool), RestoreFailure> {
    match account.restore() {
        Ok(Ok(restored)) => {
            op.step(Step::new("官方控制会话", Outcome::Passed, "网易已接受会话"));
            Ok(restored)
        }
        Ok(Err(code)) => Err(RestoreFailure {
            retryable: false,
            reason: format!("网易未接受保存的会话（{code}）。"),
        }),
        Err(error) => Err(RestoreFailure {
            retryable: true,
            reason: format!("恢复官方控制会话失败（{}）。", error_detail(&error)),
        }),
    }
}

fn start_restore(
    shared: &Shared,
    journal: &Journal,
    source: &'static str,
) -> Result<(), HttpError> {
    let op = journal.begin(source, "账号", "恢复登录会话");
    let started = Instant::now();
    let prepare = || {
        let mut state = lock(shared)?;
        state.expire_challenge();
        if state.restoring || state.account.is_some() || state.pending.is_some() {
            return Err((StatusCode::CONFLICT, "已有登录会话或操作正在进行。".into()));
        }
        let store = state
            .store
            .clone()
            .filter(Store::exists)
            .ok_or_else(|| (StatusCode::NOT_FOUND, "没有保存的账号会话。".into()))?;
        state.restoring = true;
        state.can_retry_restore = false;
        state.notice = None;
        Ok(store)
    };
    let store = match prepare() {
        Ok(store) => store,
        Err(error) => {
            op.finish(Outcome::Failed, &error.1);
            return Err(error);
        }
    };

    session_check(&op, started, Outcome::Running, "正在读取并验证保存的会话。");
    let shared = Arc::clone(shared);
    tokio::task::spawn_blocking(move || {
        let restored = store
            .load()
            .map_err(|error| RestoreFailure {
                retryable: true,
                reason: format!("读取或解密保存的会话失败（{}）。", error_detail(&error)),
            })
            .and_then(|mut account| {
                op.step(Step::new(
                    "读取本地凭据",
                    Outcome::Passed,
                    "加密会话读取成功",
                ));
                let (control, renewed) = restore_account(&mut account, &op)?;
                Ok((account, control, renewed))
            });
        let Ok(mut state) = shared.lock() else { return };
        state.restoring = false;
        match restored {
            Ok((account, control, renewed)) => {
                state.persisted = !renewed || store.save(&account).is_ok();
                if !state.persisted {
                    state.notice = Some("会话已恢复，本次更新未能加密保存。".into());
                }
                state.account = Some(account);
                state.membership = control.membership();
                state.control = Some(control);
                logged_in_check(&op, started, state.persisted);
                op.finish(Outcome::Passed, persistence(state.persisted));
            }
            Err(RestoreFailure { reason, retryable }) => {
                if retryable {
                    state.notice = Some("暂时无法恢复登录，可稍后重试或使用短信登录。".into());
                    state.can_retry_restore = true;
                } else {
                    state.notice = Some(format!("{reason}请使用短信登录。"));
                }
                session_check(&op, started, Outcome::Failed, &reason);
                op.finish(Outcome::Failed, reason);
            }
        }
    });
    Ok(())
}

async fn restore(
    State(shared): State<Shared>,
    Extension(journal): Extension<Journal>,
) -> Result<StatusCode, HttpError> {
    start_restore(&shared, &journal, "网页")?;
    Ok(StatusCode::ACCEPTED)
}

fn control_error(error: std::io::Error) -> HttpError {
    if error.kind() == io::ErrorKind::PermissionDenied
        && error.to_string() == control::REAL_NAME_REQUIRED
    {
        return (StatusCode::FORBIDDEN, control::REAL_NAME_REQUIRED.into());
    }
    (StatusCode::BAD_GATEWAY, error.to_string())
}

async fn logout(
    State(shared): State<Shared>,
    Extension(journal): Extension<Journal>,
    Extension(run): Extension<crate::engine_run::EngineRun>,
) -> Result<StatusCode, HttpError> {
    tokio::task::spawn_blocking(move || {
        let op = journal.begin("网页", "账号", "退出登录");
        let started = Instant::now();
        let result = (|| {
            let mut state = lock(&shared)?;
            if state.restoring {
                return Err((StatusCode::CONFLICT, "正在恢复登录，请稍后再试。".into()));
            }
            if let Some(store) = &state.store {
                store.clear().map_err(|error| {
                    op.step(Step::new(
                        "清除本地凭据",
                        Outcome::Failed,
                        error_detail(&error),
                    ));
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "无法删除已保存的会话。".into(),
                    )
                })?;
            }
            run.stop_current();
            state.account = None;
            state.pending = None;
            state.control = None;
            state.membership = None;
            state.games.clear();
            state.persisted = false;
            state.can_retry_restore = false;
            state.notice = None;
            session_check(
                &op,
                started,
                Outcome::Skipped,
                "已退出登录，保存的会话已清除。",
            );
            Ok(StatusCode::NO_CONTENT)
        })();
        op.finish_http(&result, |_| (Outcome::Passed, "已退出登录。".into()));
        result
    })
    .await
    .map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "退出登录处理异常。".into(),
        )
    })?
}

async fn send(
    State(shared): State<Shared>,
    Extension(journal): Extension<Journal>,
    Json(input): Json<PhoneInput>,
) -> Result<Json<SendResult>, HttpError> {
    tokio::task::spawn_blocking(move || {
        let op = journal.begin("网页", "账号", "发送登录短信");
        let result = (|| {
            let mut state = lock(&shared)?;
            if state.account.is_some() {
                return Err((StatusCode::CONFLICT, "网易账号已登录。".into()));
            }
            if state.restoring {
                return Err((StatusCode::CONFLICT, "正在恢复登录，请稍后再试。".into()));
            }
            if state
                .last_send
                .is_some_and(|start| start.elapsed() < RESEND_DELAY)
            {
                return Err((StatusCode::TOO_MANY_REQUESTS, "请间隔 60 秒再试。".into()));
            }

            let mut nonce = [0; 24];
            openssl::rand::rand_bytes(&mut nonce).map_err(|_| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "无法建立本地登录尝试。".into(),
                )
            })?;
            let id: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
            let outcome = control::send_login_sms(input.phone.trim().to_owned());
            if !matches!(outcome, Err(SmsError::InvalidPhone)) {
                state.last_send = Some(Instant::now());
            }
            let (result, challenge) = outcome.map_err(|error| {
                let error = sms_error(error);
                op.step(Step::new("短信请求", Outcome::Failed, &error.1));
                error
            })?;
            let attempt = challenge.map(|challenge| {
                state.pending = Some(Pending {
                    id: id.clone(),
                    created: Instant::now(),
                    challenge,
                });
                id
            });
            Ok(Json(SendResult { result, attempt }))
        })();
        op.finish_http(&result, |Json(reply)| {
            if reply.attempt.is_some() {
                (
                    Outcome::Passed,
                    format!("网易已受理发码请求（结果码 {}）。", reply.result),
                )
            } else {
                (
                    Outcome::Failed,
                    format!("网易未建立短信验证会话（结果码 {}）。", reply.result),
                )
            }
        });
        result
    })
    .await
    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "发码处理异常。".into()))?
}

async fn verify(
    State(shared): State<Shared>,
    Extension(journal): Extension<Journal>,
    Json(input): Json<CodeInput>,
) -> Result<Json<VerifyResult>, HttpError> {
    let op = journal.begin("网页", "账号", "验证登录短信");
    let started = Instant::now();
    if input.code.len() != 6 || !input.code.bytes().all(|byte| byte.is_ascii_digit()) {
        op.finish(Outcome::Failed, "验证码格式无效，需要 6 位数字。");
        return Err((StatusCode::BAD_REQUEST, "请输入 6 位短信验证码。".into()));
    }
    tokio::task::spawn_blocking(move || {
        let result = (|| {
            let mut state = lock(&shared)?;
            state.expire_challenge();
            let Some(mut pending) = state.pending.take_if(|pending| pending.id == input.attempt)
            else {
                return Err((
                    StatusCode::GONE,
                    "本次短信会话已结束，请重新获取验证码。".into(),
                ));
            };
            let reply = pending.challenge.verify(&input.code).map_err(|error| {
                op.step(Step::new(
                    "短信验证应答",
                    Outcome::Failed,
                    error_detail(&error),
                ));
                (
                    StatusCode::BAD_GATEWAY,
                    "未能确认网易验证结果。本次连接已结束，可重新获取验证码。".into(),
                )
            })?;
            if reply.result == 200 {
                let token = reply
                    .token
                    .filter(|token| !token.is_empty())
                    .ok_or_else(|| {
                        let reason = "网易应答缺少账号会话，登录未建立。";
                        op.step(Step::new("建立账号会话", Outcome::Failed, reason));
                        (StatusCode::BAD_GATEWAY, reason.into())
                    })?;
                let account = pending.challenge.into_account(token);
                state.persisted = state
                    .store
                    .as_ref()
                    .is_some_and(|store| store.save(&account).is_ok());
                state.notice = (!state.persisted)
                    .then(|| "系统凭据加密未能保存会话，重启后需要重新登录。".into());
                state.can_retry_restore = false;
                state.account = Some(account);
                logged_in_check(&op, started, state.persisted);
            } else {
                state.pending = Some(pending);
            }
            Ok(Json(VerifyResult {
                result: reply.result,
                authenticated: state.account.is_some(),
            }))
        })();
        op.finish_http(&result, |Json(reply)| {
            if reply.authenticated {
                (Outcome::Passed, "网易已接受验证，账号会话已建立。".into())
            } else {
                (
                    Outcome::Failed,
                    format!("网易未接受验证（结果码 {}）。", reply.result),
                )
            }
        });
        result
    })
    .await
    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "验证码处理异常。".into()))?
}

fn sms_error(error: SmsError) -> HttpError {
    match error {
        SmsError::InvalidPhone => (
            StatusCode::BAD_REQUEST,
            "请输入 11 位中国大陆手机号。".into(),
        ),
        SmsError::Prepare(error) => (
            StatusCode::BAD_GATEWAY,
            format!(
                "网易访客会话初始化失败（{}），发码尚未发出。",
                error_detail(&error)
            ),
        ),
        SmsError::GuestRejected(result) => (
            StatusCode::BAD_GATEWAY,
            format!("网易未接受访客会话初始化（{result}），发码尚未发出。"),
        ),
        SmsError::Send(error) => (
            StatusCode::BAD_GATEWAY,
            format!(
                "未能确认网易发码结果（{}），请先检查手机是否收到短信。",
                error_detail(&error)
            ),
        ),
    }
}
