use std::{collections::VecDeque, sync::Arc, time::Instant};

use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uu_linux_hybrid::acceleration::{Candidate, Profile, ProfileSummary, Zone};

use crate::{
    catalog::Catalog,
    engine_run::{Activity, EngineRun, Stop},
    journal::{Journal, Outcome, Step},
};

use super::{HttpError, LoginState, Shared, lock};

const MAX_CACHED_GAMES: usize = 8;

#[derive(Default)]
pub(super) struct Cache {
    configs: VecDeque<GameConfig>,
    catalog: Option<Arc<Catalog>>,
}

impl Cache {
    pub(super) fn set_catalog(&mut self, catalog: Option<Arc<Catalog>>) {
        self.catalog = catalog;
        self.clear();
    }

    pub(super) fn clear(&mut self) {
        self.configs.clear();
    }

    pub(super) fn list_timestamp(&self) -> Option<&str> {
        self.catalog.as_deref().map(Catalog::list_timestamp)
    }

    fn game(&self, gid: &str) -> Option<&GameConfig> {
        self.configs.iter().find(|game| game.gid == gid)
    }

    fn replace_zones(&mut self, gid: String, zones: Vec<Zone>) {
        self.configs.retain(|game| game.gid != gid);
        if self.configs.len() == MAX_CACHED_GAMES {
            self.configs.pop_front();
        }
        self.configs.push_back(GameConfig {
            gid,
            zones,
            profile: None,
        });
    }
}

fn lock_game(shared: &Shared) -> Result<std::sync::MutexGuard<'_, LoginState>, HttpError> {
    let mut state = lock(shared)?;
    if state.account.is_none() {
        return Err((StatusCode::UNAUTHORIZED, "请先登录网易账号。".into()));
    }
    state.refresh_component()?;
    Ok(state)
}

fn require_game<'a>(state: &'a LoginState, gid: &str) -> Result<&'a str, HttpError> {
    if state.account.is_none() {
        return Err((StatusCode::UNAUTHORIZED, "请先登录网易账号。".into()));
    }
    let catalog = state
        .games
        .catalog
        .as_ref()
        .ok_or_else(|| (StatusCode::SERVICE_UNAVAILABLE, "暂无官方目录快照。".into()))?;
    catalog
        .name(gid)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "目录中没有这款游戏。".into()))
}

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route(
            "/api/games/{gid}/zones",
            get(cached_game_zones).post(game_zones),
        )
        .route("/api/games/{gid}/profile", post(game_profile))
        .route("/api/games/{gid}/nodes", get(game_nodes))
        .route("/api/games/{gid}/nodes/{index}", get(game_node))
        .route("/api/games/{gid}/start", post(start_game))
        .route("/api/acceleration", get(activity))
        .route(
            "/api/acceleration/metrics",
            get(|Extension(run): Extension<EngineRun>| async move { Json(run.metrics()) }),
        )
        .route("/api/acceleration/stop", post(stop_game))
        .route("/api/acceleration/groups", post(application_groups))
        .route("/api/diagnostics/steam-accelerated", post(verify_steam))
        .route("/api/diagnostics/route-check", post(verify_route))
}

async fn activity(Extension(run): Extension<EngineRun>) -> Json<Option<Activity>> {
    Json(run.activity())
}

#[derive(Deserialize)]
struct StopInput {
    id: u64,
}

async fn stop_game(
    Extension(run): Extension<EngineRun>,
    Extension(journal): Extension<Journal>,
    Json(input): Json<StopInput>,
) -> Result<StatusCode, HttpError> {
    let op = journal.begin("网页", "加速控制", "停止加速");
    let (outcome, message) = match run.stop(input.id) {
        Stop::Requested => (
            Outcome::Passed,
            "已请求停止，资源回收结果会写入对应的启动记录。",
        ),
        Stop::AlreadyStopping => (Outcome::Skipped, "任务正在停止。"),
        Stop::Idle => (Outcome::Skipped, "当前没有活动任务。"),
        Stop::Stale => (Outcome::Failed, "当前加速任务已变更。"),
    };
    op.step(Step::new(
        "目标任务",
        outcome,
        format!("任务 #{} · {message}", input.id),
    ));
    op.finish(outcome, message);
    if outcome == Outcome::Failed {
        Err((StatusCode::CONFLICT, message.into()))
    } else {
        Ok(StatusCode::NO_CONTENT)
    }
}

struct GameConfig {
    gid: String,
    zones: Vec<Zone>,
    profile: Option<CachedProfile>,
}

struct CachedProfile {
    sid: String,
    revision: u64,
    profile: Arc<Profile>,
    candidates: Vec<Candidate>,
}

impl CachedProfile {
    fn new(sid: String, revision: u64, profile: Profile, route_available: bool) -> Self {
        Self {
            sid,
            revision,
            candidates: profile.selectable_nodes(route_available),
            profile: Arc::new(profile),
        }
    }

    fn select_candidate(&self, index: Option<usize>) -> Option<&Candidate> {
        match index {
            Some(index) => self
                .candidates
                .iter()
                .find(|candidate| candidate.index == index),
            None => self.candidates.first(),
        }
    }
}

#[derive(Deserialize)]
struct ProfileInput {
    sid: String,
}

#[derive(Deserialize)]
struct NodeQuery {
    #[serde(default)]
    page: usize,
    sid: Option<String>,
}

#[derive(Deserialize)]
struct NodeDetailQuery {
    sid: String,
    revision: u64,
}

#[derive(Serialize)]
struct Nodes {
    sid: String,
    revision: u64,
    nodes: Vec<Candidate>,
    can_auto_select: bool,
    total: usize,
    page: usize,
    pages: usize,
}

async fn game_zones(
    State(shared): State<Shared>,
    Path(gid): Path<String>,
    Extension(journal): Extension<Journal>,
) -> Result<Json<Vec<Zone>>, HttpError> {
    tokio::task::spawn_blocking(move || {
        let op = journal.begin("网页", "游戏配置", "查询区服");
        let result = (|| {
            let mut state = lock_game(&shared)?;
            op.step(Step::new(
                "目标游戏",
                Outcome::Passed,
                require_game(&state, &gid)?,
            ));
            let zones = state.query_control(&op, |control| control.fetch_zones(&gid))?;
            state.games.replace_zones(gid, zones.clone());
            Ok(Json(zones))
        })();
        op.finish_http(&result, |Json(zones)| {
            (
                Outcome::Passed,
                format!("官方返回 {} 个区服分组，已缓存。", zones.len()),
            )
        });
        result
    })
    .await
    .map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "区服查询处理异常。".into(),
        )
    })?
}

async fn cached_game_zones(
    State(shared): State<Shared>,
    Path(gid): Path<String>,
) -> Result<Json<Option<Vec<Zone>>>, HttpError> {
    let state = lock_game(&shared)?;
    require_game(&state, &gid)?;
    Ok(Json(state.games.game(&gid).map(|game| game.zones.clone())))
}

async fn game_nodes(
    State(shared): State<Shared>,
    Path(gid): Path<String>,
    Query(query): Query<NodeQuery>,
) -> Result<Json<Nodes>, HttpError> {
    const PAGE_SIZE: usize = 20;
    let state = lock_game(&shared)?;
    require_game(&state, &gid)?;
    let profile = state
        .games
        .game(&gid)
        .and_then(|game| game.profile.as_ref())
        .filter(|profile| query.sid.as_ref().is_none_or(|sid| sid == &profile.sid))
        .ok_or_else(|| (StatusCode::CONFLICT, "区服配置已变更，请刷新节点。".into()))?;
    let nodes = &profile.candidates;
    let can_auto_select = !nodes.is_empty();
    let total = nodes.len();
    let pages = total.div_ceil(PAGE_SIZE).max(1);
    let page = query.page.clamp(1, pages);
    let start = (page - 1) * PAGE_SIZE;
    let nodes = nodes.iter().skip(start).take(PAGE_SIZE).cloned().collect();
    Ok(Json(Nodes {
        sid: profile.sid.clone(),
        revision: profile.revision,
        nodes,
        can_auto_select,
        total,
        page,
        pages,
    }))
}

async fn game_node(
    State(shared): State<Shared>,
    Path((gid, index)): Path<(String, usize)>,
    Query(query): Query<NodeDetailQuery>,
) -> Result<Json<Map<String, Value>>, HttpError> {
    let state = lock_game(&shared)?;
    require_game(&state, &gid)?;
    let node = state
        .games
        .game(&gid)
        .and_then(|game| game.profile.as_ref())
        .filter(|cached| query.sid == cached.sid && query.revision == cached.revision)
        .filter(|cached| cached.select_candidate(Some(index)).is_some())
        .and_then(|cached| cached.profile.nodes().get(index))
        .and_then(Value::as_object)
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                "该节点配置已变更，请重新查看节点列表。".into(),
            )
        })?;
    const PUBLIC_FIELDS: &[&str] = &[
        "id",
        "name",
        "type",
        "location",
        "rtt",
        "line",
        "online",
        "total",
        "weight",
        "vip",
        "is_netbar",
        "nb_type",
        "port",
        "tls_port",
        "quic_port",
        "ip",
        "ipv6",
        "ipv6_enable",
        "sni_ip",
        "netask_port",
    ];
    Ok(Json(
        node.iter()
            .map(|(key, value)| {
                let value = if PUBLIC_FIELDS.contains(&key.as_str())
                    && !(value.is_array() || value.is_object())
                {
                    value.clone()
                } else {
                    Value::String("已隐藏".into())
                };
                (key.clone(), value)
            })
            .collect(),
    ))
}

async fn game_profile(
    State(shared): State<Shared>,
    Path(gid): Path<String>,
    Extension(journal): Extension<Journal>,
    Json(input): Json<ProfileInput>,
) -> Result<Json<ProfileSummary>, HttpError> {
    tokio::task::spawn_blocking(move || {
        let op = journal.begin("网页", "游戏配置", "刷新节点和加速配置");
        let result = (|| {
            let mut state = lock_game(&shared)?;
            let game = require_game(&state, &gid)?;
            let (index, zone) = state
                .games
                .configs
                .iter()
                .enumerate()
                .filter(|(_, game)| game.gid == gid)
                .find_map(|(index, game)| {
                    game.zones
                        .iter()
                        .find_map(|zone| zone.server_name(&input.sid))
                        .map(|zone| (index, zone))
                })
                .ok_or_else(|| (StatusCode::BAD_REQUEST, "请选择此游戏的区服。".into()))?;
            op.step(Step::new(
                "目标游戏与区服",
                Outcome::Passed,
                format!("{game} · {zone}（本地缓存）"),
            ));
            let component = state.game_component()?;
            state.games.configs[index].profile = None;
            let profile = state.query_control(&op, |control| control.profile(&gid, &input.sid))?;
            state.ensure_current_component(&component)?;
            let summary = profile.summary();
            let cached = CachedProfile::new(
                input.sid,
                crate::engine_run::next_id(),
                profile,
                component.can_accelerate(),
            );
            op.step(Step::new(
                "应用官方配置",
                Outcome::Passed,
                format!(
                    "{} 个可启动的路由节点 · 域名规则 {}",
                    cached.candidates.len(),
                    if summary.domain_rules { "有" } else { "无" }
                ),
            ));
            if !summary.domain_fields.is_empty() {
                op.step(Step::new(
                    "域名配置来源",
                    Outcome::Passed,
                    summary.domain_fields.join("、"),
                ));
            }
            state.games.configs[index].profile = Some(cached);
            Ok(Json(summary))
        })();
        op.finish_http(&result, |Json(summary)| {
            (
                Outcome::Passed,
                format!("官方返回 {} 个节点，已更新本次配置。", summary.node_count),
            )
        });
        result
    })
    .await
    .map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "加速配置查询处理异常。".into(),
        )
    })?
}

#[derive(Deserialize)]
struct StartInput {
    sid: String,
    revision: u64,
    node_index: Option<usize>,
}

async fn start_game(
    State(shared): State<Shared>,
    Extension(run): Extension<EngineRun>,
    Extension(journal): Extension<Journal>,
    Path(gid): Path<String>,
    Json(input): Json<StartInput>,
) -> Result<(StatusCode, Json<Activity>), HttpError> {
    let start = run
        .try_start()
        .ok_or_else(|| (StatusCode::CONFLICT, "已有加速任务正在启动。".into()))?;
    let (game, node, node_id, node_index) = {
        let state = lock_game(&shared)?;
        let game = require_game(&state, &gid)?.to_owned();
        let cached = state
            .games
            .game(&gid)
            .and_then(|game| game.profile.as_ref())
            .filter(|profile| profile.sid == input.sid && profile.revision == input.revision)
            .ok_or_else(|| (StatusCode::CONFLICT, "节点配置已变更，请刷新节点。".into()))?;
        let candidate = cached.select_candidate(input.node_index).ok_or_else(|| {
            let reason = match input.node_index {
                Some(_) => "所选节点无法使用路由引擎。",
                None => "当前区服没有可启动的路由节点。",
            };
            (StatusCode::UNPROCESSABLE_ENTITY, reason.into())
        })?;
        let node_index = candidate.index;
        let node = candidate
            .name
            .clone()
            .unwrap_or_else(|| format!("节点 {}", node_index + 1));
        let node_id = candidate
            .id
            .clone()
            .ok_or_else(|| (StatusCode::CONFLICT, "节点缺少标识，请刷新节点。".into()))?;
        (game, node, node_id, node_index)
    };
    let previous = run.activity();
    if let Some(active) = &previous
        && active.gid == gid
        && active.revision == input.revision
        && active.node_id == node_id
        && !active.stopping
    {
        return Ok((StatusCode::OK, Json(active.clone())));
    }

    let op = journal.begin("网页", "加速控制", "启动路由会话");
    let started = Instant::now();
    let control_state = shared.clone();
    let control_game = gid.clone();
    let revision = input.revision;
    let (_start, (grant, session), op) = tokio::task::spawn_blocking(move || {
        let result = (|| {
            let capture = crate::wine::capture::preflight()
                .map_err(|error| (StatusCode::SERVICE_UNAVAILABLE, error.to_string()))?;
            tracing::info!("{}", capture.description());
            let mut state = lock_game(&control_state)?;
            require_game(&state, &control_game)?;
            let profile = state
                .games
                .game(&control_game)
                .and_then(|game| game.profile.as_ref())
                .filter(|cached| {
                    cached.revision == revision
                        && cached.select_candidate(Some(node_index)).is_some()
                })
                .map(|cached| cached.profile.clone())
                .ok_or_else(|| (StatusCode::CONFLICT, "节点配置已变更，请刷新节点。".into()))?;
            let component = state.game_component()?;
            state
                .request_control(&op, false, |control| {
                    control.authorize_route_with(
                        &profile,
                        node_index,
                        |grant, active_profile| {
                            let mut session = crate::route::Namespace::prepare_route(
                                grant, None, &component, capture,
                            )?;
                            session.targets = component
                                .catalog
                                .as_ref()
                                .map(|c| c.targets(&control_game, active_profile))
                                .unwrap_or_default();
                            Ok(session)
                        },
                        crate::route::Namespace::connect_node,
                    )
                })?
                .ok_or_else(|| {
                    (
                        StatusCode::CONFLICT,
                        "所选节点配置已变更，请刷新节点。".into(),
                    )
                })
        })();
        match result {
            Ok(grant) => Ok((start, grant, op)),
            Err(error) => {
                let reason = &error.1;
                op.check(
                    "acceleration",
                    started,
                    Step::new("启动授权", Outcome::Failed, reason),
                    vec![],
                );
                op.finish(Outcome::Failed, reason);
                Err(error)
            }
        }
    })
    .await
    .map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "加速授权任务异常。".into(),
        )
    })??;
    op.step(Step::new(
        "启动授权",
        Outcome::Passed,
        "网易已确认加速授权和路由规则请求。",
    ));

    if let Some(active) = previous {
        run.stop(active.id);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
        while run
            .activity()
            .is_some_and(|pending| pending.id == active.id)
        {
            if tokio::time::Instant::now() >= deadline {
                return Err((StatusCode::CONFLICT, "上一会话仍在停止。".into()));
            }
            tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        }
    }
    let state = lock(&shared)?;
    require_game(&state, &gid)?;
    if !state
        .games
        .game(&gid)
        .and_then(|game| game.profile.as_ref())
        .is_some_and(|cached| cached.revision == input.revision)
    {
        return Err((StatusCode::CONFLICT, "节点配置已变更，请刷新节点。".into()));
    }
    let guard = run
        .begin(
            gid,
            game,
            node,
            node_id,
            input.revision,
            session.component_build(),
        )
        .ok_or_else(|| (StatusCode::CONFLICT, "已有加速任务正在处理。".into()))?;
    let active = run.activity().expect("newly reserved session");
    let components = state.components.clone();
    drop(state);
    op.step(Step::new(
        "游戏区服与节点",
        Outcome::Passed,
        format!(
            "会话 #{} · 已使用当前控制连接的区服配置 · {} · tun2proxy.dll 构建 {}",
            guard.id(),
            active.node,
            active.component_build,
        ),
    ));
    tokio::task::spawn_blocking(move || {
        guard.serve(&grant, session, op);
        if let Some(components) = components {
            components.session_ended(&journal);
        }
    });
    Ok((StatusCode::OK, Json(active)))
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum GroupAction {
    Suggest {
        id: u64,
    },
    Inspect {
        id: u64,
        query: String,
    },
    Bind {
        id: u64,
        revision: u64,
        group_ids: Vec<usize>,
    },
    Auto {
        id: u64,
    },
}

async fn application_groups(
    Extension(run): Extension<EngineRun>,
    Json(action): Json<GroupAction>,
) -> Result<Json<Value>, HttpError> {
    use uu_linux_hybrid_hostd::protocol::{Event, MAX_SELECT, Request};
    let (id, request) = match action {
        GroupAction::Suggest { id } => (id, Request::Suggest),
        GroupAction::Inspect { id, query } if !query.trim().is_empty() && query.len() <= 64 => {
            (id, Request::Inspect { query })
        }
        GroupAction::Bind {
            id,
            revision,
            group_ids,
        } if (1..=MAX_SELECT).contains(&group_ids.len()) && !group_ids.contains(&0) => (
            id,
            Request::Bind {
                revision,
                group_ids,
            },
        ),
        GroupAction::Auto { id } => (id, Request::Auto),
        _ => return Err((StatusCode::BAD_REQUEST, "无效的应用分组。".into())),
    };
    let reply = run
        .group_command(id, request)
        .map_err(|e| (StatusCode::CONFLICT, e.into()))?;
    match tokio::time::timeout(std::time::Duration::from_secs(6), reply).await {
        Ok(Ok(Event::Selection(selection))) => Ok(Json(serde_json::json!(selection))),
        Ok(Ok(Event::Applied)) => Ok(Json(serde_json::json!({}))),
        Ok(Ok(Event::Rejected { reason })) => Err((StatusCode::CONFLICT, reason)),
        Ok(_) => Err((StatusCode::CONFLICT, "会话已结束，请刷新后重试。".into())),
        Err(_) => Err((
            StatusCode::GATEWAY_TIMEOUT,
            "当前会话繁忙，请稍后重试。".into(),
        )),
    }
}

async fn verify_steam(
    Extension(run): Extension<EngineRun>,
    Extension(journal): Extension<Journal>,
) -> Result<StatusCode, HttpError> {
    verify_session(run, journal, crate::route::HOST.to_owned(), true).await
}

#[derive(Deserialize)]
struct RouteCheckInput {
    host: String,
}

async fn verify_route(
    Extension(run): Extension<EngineRun>,
    Extension(journal): Extension<Journal>,
    Json(input): Json<RouteCheckInput>,
) -> Result<StatusCode, HttpError> {
    let host = input.host.trim().trim_end_matches('.').to_ascii_lowercase();
    if !crate::route::valid_host(&host) {
        return Err((
            StatusCode::BAD_REQUEST,
            "请输入域名，例如 steamcommunity.com。".into(),
        ));
    }
    verify_session(run, journal, host, false).await
}

async fn verify_session(
    run: EngineRun,
    journal: Journal,
    host: String,
    steam_only: bool,
) -> Result<StatusCode, HttpError> {
    let (key, title) = if steam_only {
        ("steam_accelerated", "Steam 社区加速链路")
    } else {
        ("route_check", "当前会话域名检测")
    };
    let started = Instant::now();
    let op = journal.begin("网页", "自检", title);
    op.step(Step::new("目标域名", Outcome::Passed, &host));
    let result = async {
        let response = run
            .verify(host.clone(), steam_only)
            .map_err(|error| (StatusCode::CONFLICT, error.into()))?;
        let result = response
            .await
            .map_err(|_| (StatusCode::CONFLICT, "加速会话已结束。".into()))?;
        result.map_err(|error| (StatusCode::BAD_GATEWAY, error.to_string()))
    }
    .await;
    let (outcome, detail) = match &result {
        Ok((code, packets)) => (
            Outcome::Passed,
            format!("{host} · HTTPS {code} · 证书校验通过 · 本次回注 {packets} 个 IP 包"),
        ),
        Err((StatusCode::CONFLICT, detail)) => (Outcome::Skipped, detail.clone()),
        Err((_, detail)) => (Outcome::Failed, detail.clone()),
    };
    op.check(key, started, Step::new(title, outcome, &detail), vec![]);
    op.finish(outcome, detail);
    result.map(|_| StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[test]
    fn sends_the_real_name_requirement_as_a_denied_start() {
        let message = uu_linux_hybrid::control::REAL_NAME_REQUIRED;
        let error = std::io::Error::new(std::io::ErrorKind::PermissionDenied, message);
        assert_eq!(
            super::super::control_error(error),
            (StatusCode::FORBIDDEN, message.into())
        );
    }

    #[tokio::test]
    async fn game_queries_require_an_account() {
        let state = Arc::new(Mutex::new(LoginState::default()));
        let result = game_zones(
            State(Arc::clone(&state)),
            Path("test-game".into()),
            Extension(Journal::default()),
        )
        .await;
        assert!(matches!(result, Err((StatusCode::UNAUTHORIZED, _))));
        let result = game_profile(
            State(state),
            Path("test-game".into()),
            Extension(Journal::default()),
            Json(ProfileInput { sid: "test".into() }),
        )
        .await;
        assert!(matches!(result, Err((StatusCode::UNAUTHORIZED, _))));
    }
}
