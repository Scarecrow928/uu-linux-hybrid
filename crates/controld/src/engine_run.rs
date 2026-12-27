use std::{
    io,
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Receiver, SyncSender},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::oneshot;
use uu_linux_hybrid_hostd::protocol::{Event, Request, Routing, Source, State};

use serde::Serialize;

use crate::{
    journal::{Operation, Outcome, Step},
    route::Namespace,
};

// Tabs survive controller restarts. Start the sequence at Unix microseconds
// so stale session IDs and profile revisions do not immediately repeat.
// These are JS-safe comparison values, never authorization credentials.
pub(crate) fn next_id() -> u64 {
    static NEXT: LazyLock<AtomicU64> = LazyLock::new(|| {
        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        AtomicU64::new(elapsed.as_micros() as u64)
    });
    NEXT.fetch_add(1, Ordering::Relaxed)
}

#[derive(Clone, Default)]
pub struct EngineRun {
    slot: Arc<Mutex<Slot>>,
    start: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Clone, Serialize)]
pub struct Failure {
    id: u64,
    gid: String,
    game: String,
    detail: String,
}

#[derive(Default)]
struct Slot {
    failure: Option<Failure>,
    receiver: Option<std::os::unix::net::UnixDatagram>,
    shutting_down: bool,
    metrics: Option<crate::metrics::Metrics>,
    active: Option<Activity>,
    commands: Option<SyncSender<SessionCommand>>,
}

#[derive(Clone, Serialize)]
pub struct Activity {
    pub id: u64,
    pub gid: String,
    game: String,
    pub node: String,
    pub node_id: String,
    pub component_build: i32,
    #[serde(skip)]
    pub revision: u64,
    pub ready: bool,
    pub host_connected: bool,
    web_only: bool,
    steam_id: Option<u32>,
    routing: Option<Routing>,
    pub stopping: bool,
    #[serde(skip)]
    cancel: Arc<AtomicBool>,
}

pub enum Stop {
    Requested,
    AlreadyStopping,
    Idle,
    Stale,
}

type ProbeResult = io::Result<(u16, usize)>;

enum SessionCommand {
    Check {
        host: String,
        reply: oneshot::Sender<ProbeResult>,
    },
    Group {
        request: Request,
        reply: oneshot::Sender<Event>,
    },
}

pub struct Guard {
    run: EngineRun,
    id: u64,
    cancel: Arc<AtomicBool>,
    commands: Receiver<SessionCommand>,
}

impl Slot {
    fn sample(&mut self) {
        if let (Some(rx), Some(m)) = (&self.receiver, &mut self.metrics) {
            m.drain(rx);
        }
    }
}
impl EngineRun {
    pub fn try_start(&self) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        let start = self.start.clone().try_lock_owned().ok()?;
        (!self.slot.lock().unwrap().shutting_down).then_some(start)
    }

    pub fn begin(
        &self,
        gid: String,
        game: String,
        node: String,
        node_id: String,
        revision: u64,
        component_build: i32,
    ) -> Option<Guard> {
        let mut slot = self.slot.lock().unwrap();
        if slot.active.is_some() || slot.shutting_down {
            return None;
        }
        slot.failure = None;
        let id = next_id();
        let cancel = Arc::new(AtomicBool::new(false));
        let (commands, receiver) = mpsc::sync_channel(1);
        slot.commands = Some(commands);
        slot.active = Some(Activity {
            id,
            gid,
            game,
            node,
            node_id,
            revision,
            component_build,
            ready: false,
            host_connected: false,
            web_only: false,
            steam_id: None,
            routing: None,
            stopping: false,
            cancel: Arc::clone(&cancel),
        });
        Some(Guard {
            run: self.clone(),
            id,
            cancel,
            commands: receiver,
        })
    }

    pub fn failure(&self) -> Option<Failure> {
        self.slot.lock().unwrap().failure.clone()
    }
    pub fn metrics(&self) -> Option<crate::metrics::Snapshot> {
        let mut slot = self.slot.lock().unwrap();
        slot.sample();
        Some(slot.metrics.as_ref()?.snapshot(slot.active.as_ref()?.id))
    }
    pub fn activity(&self) -> Option<Activity> {
        self.slot.lock().unwrap().active.clone()
    }

    pub fn verify(
        &self,
        host: String,
        steam_only: bool,
    ) -> Result<oneshot::Receiver<ProbeResult>, &'static str> {
        let slot = self.slot.lock().unwrap();
        if !slot.active.as_ref().is_some_and(|active| {
            active.ready && !active.stopping && (!steam_only || active.gid == crate::route::GAME)
        }) {
            return Err(if steam_only {
                "请先启动 Steam 商店路由会话。"
            } else {
                "请先启动游戏的路由会话。"
            });
        }
        let (reply, result) = oneshot::channel();
        slot.commands
            .as_ref()
            .unwrap()
            .try_send(SessionCommand::Check { host, reply })
            .map_err(|_| "路由会话正在处理检测。")?;
        Ok(result)
    }

    pub fn group_command(
        &self,
        id: u64,
        request: Request,
    ) -> Result<oneshot::Receiver<Event>, &'static str> {
        let slot = self.slot.lock().unwrap();
        let status = slot
            .active
            .as_ref()
            .filter(|s| s.id == id && s.ready && s.host_connected && !s.stopping)
            .and_then(|s| s.routing.as_ref())
            .ok_or("当前会话无法选择应用分组。")?;
        match request {
            Request::Suggest | Request::Inspect { .. } | Request::Bind { .. }
                if status.state == State::Waiting => {}
            Request::Auto if status.source == Some(Source::Manual) => {}
            _ => return Err("分流状态已变化，请刷新后重试。"),
        }
        let (reply, rx) = oneshot::channel();
        slot.commands
            .as_ref()
            .unwrap()
            .try_send(SessionCommand::Group { request, reply })
            .map_err(|_| "当前会话正在处理其他操作。")?;
        Ok(rx)
    }

    pub fn shutdown(&self) {
        let mut slot = self.slot.lock().unwrap();
        slot.shutting_down = true;
        if let Some(active) = &mut slot.active {
            active.cancel.store(true, Ordering::Release);
            active.stopping = true;
        }
    }

    pub fn stop_current(&self) {
        if let Some(active) = self.activity() {
            self.stop(active.id);
        }
    }

    pub fn stop(&self, id: u64) -> Stop {
        let mut slot = self.slot.lock().unwrap();
        match &mut slot.active {
            Some(active) if active.id == id && active.stopping => Stop::AlreadyStopping,
            Some(active) if active.id == id => {
                active.cancel.store(true, Ordering::Release);
                active.stopping = true;
                Stop::Requested
            }
            None => Stop::Idle,
            _ => Stop::Stale,
        }
    }
}

impl Guard {
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn serve(
        self,
        grant: &uu_linux_hybrid::control::RouteGrant,
        mut session: Namespace,
        op: Operation,
    ) {
        let started = Instant::now();
        let mut steps = Vec::new();
        let result = (|| -> Result<(), Box<dyn std::error::Error>> {
            let active = if self.cancel_flag().load(Ordering::Acquire) {
                Ok(())
            } else {
                session.finish_route(grant, None).and_then(|()| {
                    let web_only = !session.targets.enabled()
                        && (!grant.sni.hosts.is_empty() || !grant.resolve_hosts.is_empty());
                    self.run_session(&mut session, &op, started, web_only)
                        .map_err(Into::into)
                })
            };
            let rollback = session
                .release_host()
                .inspect(|result| {
                    steps.push(match result {
                        Ok(()) => Step::new(
                            "宿主机网络回滚",
                            Outcome::Passed,
                            "辅助服务已确认清理本次会话的 DNS 分流、策略路由和虚拟网卡。",
                        ),
                        Err(error) => {
                            Step::new("宿主机网络回滚", Outcome::Failed, error.to_string())
                        }
                    });
                })
                .unwrap_or(Ok(()));
            let stopped = session.stop();
            active?;
            rollback?;
            stopped?;
            Ok(())
        })();
        let (outcome, detail) = match result {
            Ok(()) => (
                Outcome::Passed,
                "路由会话已停止，隔离资源已释放。".to_owned(),
            ),
            Err(error) => (Outcome::Failed, error.to_string()),
        };
        if outcome == Outcome::Failed {
            let mut slot = self.run.slot.lock().unwrap();
            slot.failure = slot.active.as_ref().map(|a| Failure {
                id: a.id,
                gid: a.gid.clone(),
                game: a.game.clone(),
                detail: detail.clone(),
            });
        }
        op.check(
            "acceleration",
            started,
            Step::new("加速控制", outcome, &detail),
            steps,
        );
        op.finish(outcome, detail);
    }

    fn run_session(
        &self,
        session: &mut Namespace,
        op: &Operation,
        started: Instant,
        web_only: bool,
    ) -> io::Result<()> {
        let ready = session.wait_ready(self.cancel_flag());
        if self.cancel_flag().load(Ordering::Acquire) {
            return Ok(());
        }
        ready?;
        self.publish_routing(session, op);
        let host_connected = session.host_connected();
        let Some(gid) = self.mark_ready(host_connected, session.targets.app, web_only) else {
            return Ok(());
        };
        if let Err(e) = crate::recent::record(&gid) {
            tracing::warn!(reason = %e, "无法保存最近加速记录");
        }
        op.check(
            "acceleration",
            started,
            Step::new(
                "加速控制",
                Outcome::Passed,
                "官方路由引擎和隔离 TUN 已就绪。",
            ),
            vec![Step::new(
                "宿主机流量接入",
                if host_connected {
                    Outcome::Passed
                } else {
                    Outcome::Skipped
                },
                if host_connected {
                    "已安装本机 DNS 分流，按官方 DNS 映射建立路由。"
                } else {
                    "当前会话使用隔离网络入口。"
                },
            )],
        );
        self.run.slot.lock().unwrap().receiver = session.metrics.take();
        while !self.cancel_flag().load(Ordering::Acquire) {
            session.check_running()?;
            self.publish_routing(session, op);
            let Ok(command) = self.commands.recv_timeout(Duration::from_millis(120)) else {
                continue;
            };
            if self.cancel_flag().load(Ordering::Acquire) {
                break;
            }
            match command {
                SessionCommand::Check { host, reply } if !reply.is_closed() => {
                    let result = session.verify(&host, self.cancel_flag());
                    let out_of_sync = result
                        .as_ref()
                        .is_err_and(|err| err.kind() == io::ErrorKind::TimedOut);
                    let _ = reply.send(result);
                    if out_of_sync {
                        return Err(io::Error::other("路由检测响应超时，已关闭当前会话"));
                    }
                }
                SessionCommand::Group { request, reply } if !reply.is_closed() => {
                    let event = session.request(request)?;
                    self.publish_routing(session, op);
                    let _ = reply.send(event);
                }
                _ => {}
            }
        }
        Ok(())
    }
    fn publish_routing(&self, session: &Namespace, op: &Operation) {
        let changed = {
            let mut slot = self.run.slot.lock().unwrap();
            slot.sample();
            if let Some(metrics) = slot.metrics.as_mut() {
                metrics.game = session.game_traffic();
            }
            slot.active.as_mut().is_some_and(|active| {
                if active.routing.as_ref() == session.routing() {
                    return false;
                }
                active.routing = session.routing().cloned();
                true
            })
        };
        if changed {
            let (result, detail) = match session.routing().map(|r| r.state) {
                Some(State::Bound) => (Outcome::Passed, "游戏分流规则已安装"),
                Some(State::Waiting) => (Outcome::Skipped, "等待游戏启动"),
                _ => (Outcome::Skipped, "游戏分组不可用，仅按域名分流"),
            };
            op.step(Step::new("游戏分流", result, detail));
        }
    }

    fn mark_ready(
        &self,
        host_connected: bool,
        steam_id: Option<u32>,
        web_only: bool,
    ) -> Option<String> {
        let mut slot = self.run.slot.lock().unwrap();
        let active = slot.active.as_mut()?;
        if active.stopping || active.ready || self.cancel.load(Ordering::Acquire) {
            return None;
        }
        active.ready = true;
        active.host_connected = host_connected;
        active.steam_id = steam_id;
        active.web_only = host_connected && web_only;
        let gid = active.gid.clone();
        slot.metrics = Some(crate::metrics::Metrics::new());
        Some(gid)
    }

    pub fn cancel_flag(&self) -> &AtomicBool {
        &self.cancel
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        let mut slot = self.run.slot.lock().unwrap();
        slot.active = None;
        slot.receiver = None;
        slot.metrics = None;
        slot.commands = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(run: &EngineRun, game: &str, revision: u64) -> Option<Guard> {
        run.begin(
            game.into(),
            game.into(),
            "Node".into(),
            "east".into(),
            revision,
            5267,
        )
    }

    #[test]
    fn only_host_sessions_can_report_web_acceleration() {
        let run = EngineRun::default();
        for connected in [false, true] {
            let guard = fixture(&run, "web", 1).unwrap();
            guard.mark_ready(connected, None, true).unwrap();
            let state = serde_json::to_value(run.activity().unwrap()).unwrap();
            assert_eq!(state["web_only"], connected);
            assert_eq!(state["node_id"], "east");
            assert!(state["routing"].is_null());
        }
    }

    #[test]
    fn a_stale_tab_cannot_stop_the_first_session_of_a_new_controller() {
        let previous_id = fixture(&EngineRun::default(), "game", 1).unwrap().id();
        let restarted = EngineRun::default();
        let current = fixture(&restarted, "game", 1).unwrap();
        assert!(matches!(restarted.stop(previous_id), Stop::Stale));
        assert!(!current.cancel_flag().load(Ordering::Acquire));
        assert!(current.id() < 1 << 53);
    }

    #[test]
    fn group_requests_follow_the_live_host_session() {
        let run = EngineRun::default();
        let guard = fixture(&run, "a", 1).unwrap();
        let id = guard.id();
        let inspect = || Request::Inspect {
            query: "sample".into(),
        };
        assert!(run.group_command(id, inspect()).is_err());
        assert!(run.group_command(id, Request::Suggest).is_err());
        guard.mark_ready(true, None, false);
        assert!(run.group_command(id, inspect()).is_err());
        run.slot.lock().unwrap().active.as_mut().unwrap().routing = Some(Routing {
            state: State::Waiting,
            source: None,
            groups: 0,
            units: vec![],
            revision: 1,
        });
        assert!(run.group_command(id + 1, inspect()).is_err());
        assert!(run.group_command(id, Request::Stop).is_err());
        assert!(run.group_command(id, Request::Auto).is_err());
        let _suggestion = run.group_command(id, Request::Suggest).unwrap();
        drop(guard.commands.try_recv().unwrap());
        let _pending = run.group_command(id, inspect()).unwrap();
        assert!(run.group_command(id, inspect()).is_err());
        drop(guard.commands.try_recv().unwrap());
        run.stop(id);
        assert!(run.group_command(id, inspect()).is_err());
        assert!(run.group_command(id, Request::Suggest).is_err());
        drop(guard);
        assert!(run.activity().is_none());
    }

    #[test]
    fn metrics_endpoint_drains_samples_while_session_thread_is_busy() {
        let run = EngineRun::default();
        let guard = fixture(&run, "a", 1).unwrap();
        guard.mark_ready(true, None, false);
        let (rx, tx) = std::os::unix::net::UnixDatagram::pair().unwrap();
        rx.set_nonblocking(true).unwrap();
        run.slot.lock().unwrap().receiver = Some(rx);
        tx.send(br#"[1000,{"up":12,"down":34,"tx":1,"rx":2}]"#)
            .unwrap();
        let sample = serde_json::to_value(run.metrics()).unwrap();
        assert_eq!(sample["totals"]["down"], 34);
    }

    #[test]
    fn only_one_start_can_submit_authorization() {
        let run = EngineRun::default();
        let pending = run.try_start().unwrap();
        assert!(run.clone().try_start().is_none());
        assert!(run.activity().is_none());
        drop(pending);
        assert!(run.try_start().is_some());
    }

    #[test]
    fn shutdown_cancels_active_session_and_rejects_late_commit() {
        let run = EngineRun::default();
        let active = fixture(&run, "first", 1).unwrap();
        let pending = run.try_start().unwrap();
        run.shutdown();
        assert!(active.cancel_flag().load(Ordering::Acquire));
        drop(active);
        assert!(fixture(&run, "late", 2).is_none());
        drop(pending);
        assert!(run.try_start().is_none());
    }

    #[test]
    fn only_first_successful_transition_returns_a_recent_game() {
        let run = EngineRun::default();
        let guard = fixture(&run, "a", 1).unwrap();
        assert!(run.metrics().is_none());
        assert_eq!(guard.mark_ready(true, None, false).as_deref(), Some("a"));
        assert!(guard.mark_ready(true, None, false).is_none());
        assert!(run.metrics().is_some());
        drop(guard);
        assert!(run.metrics().is_none());
        let cancelled = fixture(&run, "b", 1).unwrap();
        run.stop(cancelled.id());
        assert!(cancelled.mark_ready(false, None, false).is_none());
    }

    #[test]
    fn stale_stop_cannot_cancel_the_next_task() {
        let run = EngineRun::default();
        let first = fixture(&run, "first", 1).unwrap();
        let first_id = run.activity().unwrap().id;
        assert!(fixture(&run, "other", 1).is_none());
        assert!(matches!(run.stop(first_id), Stop::Requested));
        assert!(first.cancel_flag().load(Ordering::Acquire));
        drop(first);
        assert!(run.activity().is_none());

        let next = fixture(&run, "next", 2).unwrap();
        assert!(matches!(run.stop(first_id), Stop::Stale));
        assert!(!next.cancel_flag().load(Ordering::Acquire));
    }
}
