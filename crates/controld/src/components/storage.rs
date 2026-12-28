//! Managed copies only. Client-supplied IDs are matched against the local inventory.
use super::*;
use crate::engine_run::EngineRun;
use axum::{Extension, extract::Path as Param, routing::post};
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) fn timestamp_ns(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

#[derive(Serialize)]
pub(super) struct CopyInfo {
    pub id: String,
    pub path: PathBuf,
    pub build: i32,
    installed_at: f64,
}

pub(super) fn copies(versions: &Path) -> io::Result<Vec<CopyInfo>> {
    let mut items = Vec::new();
    let entries = match fs::read_dir(versions) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(items),
        result => result?,
    };
    for entry in entries {
        let entry = entry?;
        let Ok(id) = entry.file_name().into_string() else {
            continue;
        };
        let Some(build) = version_build(&id) else {
            continue;
        };
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let path = entry.path();
        let manifest = read_manifest(&path).ok();
        let installed = manifest
            .map(|m| m.installed_at_ns)
            .filter(|n| *n > 0)
            .unwrap_or_else(|| {
                entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .map(timestamp_ns)
                    .unwrap_or_default()
            });
        items.push(CopyInfo {
            id,
            path,
            build,
            installed_at: installed as f64 / 1e9,
        });
    }
    items.sort_by(|a, b| {
        b.installed_at
            .total_cmp(&a.installed_at)
            .then_with(|| b.id.cmp(&a.id))
    });
    Ok(items)
}

#[derive(Serialize)]
struct LocalFile {
    name: String,
    size: u64,
}

#[derive(Serialize)]
struct Item {
    #[serde(flatten)]
    info: CopyInfo,
    active: bool,
    valid: bool,
    files: Vec<LocalFile>,
}

#[derive(Serialize)]
struct Inventory {
    retention: usize,
    items: Vec<Item>,
}

// Keep both directory descriptors open while unlinking. Never recursively erase
// user files or follow a substituted link, even for explicit removal.
struct Directory {
    root: DirectoryHandle,
    x64: Option<File>,
    files: Vec<LocalFile>,
}

fn anchored(dir: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
}

impl Directory {
    fn inspect(path: &Path, exclusive: bool) -> io::Result<Self> {
        let root = open_component_directory(path)?;
        if exclusive {
            root.try_lock().map_err(|err| match err {
                std::fs::TryLockError::WouldBlock => io::Error::other("组件正在使用，请稍后重试。"),
                std::fs::TryLockError::Error(error) => error,
            })?;
        }
        let mut dir = Self {
            root: DirectoryHandle {
                file: root,
                locked: exclusive,
            },
            x64: None,
            files: vec![],
        };
        let uid = unsafe { libc::geteuid() };
        for sub in [false, true] {
            let handle = if sub {
                let Some(handle) = &dir.x64 else { break };
                handle
            } else {
                &dir.root.file
            };
            if handle.metadata()?.uid() != uid {
                return Err(invalid("组件目录所有者不符"));
            }
            for file in fs::read_dir(anchored(handle))? {
                let file = file?;
                let name = file
                    .file_name()
                    .into_string()
                    .map_err(|_| invalid("组件目录包含未知文件"))?;
                let meta = file.path().symlink_metadata()?;
                if meta.uid() != uid {
                    return Err(invalid("组件文件所有者不符"));
                }
                if !sub && name == "x64" && meta.is_dir() {
                    dir.x64 = Some(open_component_directory(&file.path())?);
                    continue;
                }
                let known = if sub {
                    wine::HTTPS_MODULES.contains(&name.as_str())
                } else {
                    name == "manifest.json"
                        || OPTIONAL_FILES.contains(&name.as_str())
                        || X86_FILES.contains(&name.as_str())
                };
                if !meta.is_file() || !known {
                    return Err(invalid("组件目录包含未知文件或非普通文件，已保留。"));
                }
                dir.files.push(LocalFile {
                    name: if sub { format!("x64/{name}") } else { name },
                    size: meta.len(),
                });
            }
        }
        dir.files.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(dir)
    }

    // Listing must not hash every DLL and decode every game catalog. Activation
    // and fallback always check the files and run the engines again.
    fn complete(&self, build: i32) -> bool {
        let Ok(manifest) = read_manifest(&anchored(&self.root.file)) else {
            return false;
        };
        manifest.build == build
            && manifest.files.contains_key("cache.data")
            && X86_FILES
                .iter()
                .all(|name| manifest.files.contains_key(*name))
            && self.files.len() == manifest.files.len() + 1
            && self
                .files
                .iter()
                .all(|file| file.name == "manifest.json" || manifest.files.contains_key(&file.name))
    }

    fn remove(self, path: &Path) -> io::Result<()> {
        let root = anchored(&self.root.file);
        for file in self.files {
            if let Some(name) = file.name.strip_prefix("x64/") {
                fs::remove_file(anchored(self.x64.as_ref().unwrap()).join(name))?;
            } else {
                fs::remove_file(root.join(file.name))?;
            }
        }
        if self.x64.is_some() {
            fs::remove_dir(root.join("x64"))?;
        }
        fs::remove_dir(path)
    }
}

enum Action {
    Activate(String),
    Recheck(String),
    Delete(Option<String>),
    Retain(usize),
}

impl Components {
    fn retention(&self) -> io::Result<usize> {
        match fs::read_to_string(self.root.join("retention")) {
            Ok(value) => value
                .trim()
                .parse()
                .map_err(|_| invalid("无效的组件保留数量")),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(3),
            Err(err) => Err(err),
        }
    }

    fn inventory(&self) -> io::Result<Inventory> {
        let retention = self.retention()?;
        let active = self.snapshot().ok().flatten();
        let mut items = vec![];
        if self.override_dir.is_none() && self.root.try_exists()? {
            let versions = self.root.join("versions");
            if versions.try_exists()? {
                check_directory_chain(&versions)?;
                for info in copies(&versions)? {
                    let current = active.as_ref().is_some_and(|c| c.directory == info.path);
                    let dir = Directory::inspect(&info.path, false);
                    let valid = dir.as_ref().is_ok_and(|d| d.complete(info.build));
                    items.push(Item {
                        info,
                        active: current,
                        valid,
                        files: dir.map(|d| d.files).unwrap_or_default(),
                    });
                }
            }
        }
        Ok(Inventory { retention, items })
    }

    fn replace(&self, name: &str, value: &str) -> io::Result<()> {
        let stage = Scratch::new(&self.versions_dir()?, "stage")?;
        let temp = stage.0.join(name);
        write_file(&temp, value.as_bytes())?;
        fs::rename(temp, self.root.join(name))
    }

    fn select(
        &self,
        slot: &mut Option<Arc<Component>>,
        component: Option<Arc<Component>>,
    ) -> io::Result<()> {
        installer::check_cancelled(&self.shutting_down)?;
        if let Some(current) = &component {
            let name = current.directory.file_name().unwrap().to_string_lossy();
            self.replace("active", &format!("{name}\n"))?;
        } else if let Err(err) = fs::remove_file(self.root.join("active"))
            && err.kind() != io::ErrorKind::NotFound
        {
            return Err(err);
        }
        *slot = component;
        if let Err(error) = File::open(&self.root).and_then(|dir| dir.sync_all()) {
            tracing::warn!(%error,"组件目录同步失败");
        }
        Ok(())
    }

    pub(super) fn publish(&self, component: Option<Arc<Component>>) -> io::Result<()> {
        self.select(&mut lock(&self.selected), component)
    }

    // The caller holds update.lock. Auto-cleanup never deletes damaged copies.
    pub(super) fn prune(&self) -> io::Result<()> {
        let limit = self.retention()?;
        if limit == 0 {
            return Ok(());
        }
        let active = self.active_version()?.map(|(_, path)| path);
        let items = copies(&self.versions_dir()?)?;
        let mut excess = items.len().saturating_sub(limit);
        // Protect the latest download even if it failed activation and the
        // user keeps just one copy. No compatibility history is persisted.
        let newest = items.first().map(|item| item.path.clone());
        for item in items.into_iter().rev() {
            if excess == 0 {
                break;
            }
            if Some(&item.path) == active.as_ref() || Some(&item.path) == newest.as_ref() {
                continue;
            }
            let Ok(dir) = Directory::inspect(&item.path, true) else {
                continue;
            };
            let Ok(manifest) = check_manifest(&anchored(&dir.root.file), item.build) else {
                continue;
            };
            if !manifest.files.contains_key("cache.data") {
                continue;
            }
            dir.remove(&item.path)?;
            excess -= 1;
        }
        Ok(())
    }

    pub(crate) fn purge(&self) -> io::Result<()> {
        self.with_update_lock(|| {
            self.apply(Action::Delete(None))?;
            let path = self.root.join("retention");
            if path.is_file() {
                fs::remove_file(path)?;
            }
            Ok(())
        })
    }

    fn checked_copy(&self, item: CopyInfo) -> io::Result<Arc<Component>> {
        self.progress(1);
        Directory::inspect(&item.path, false)?;
        let candidate = read_candidate(item.path, item.build)?;
        let checks = self.validate(&candidate.directory, item.build)?;
        checks.require_usable()?;
        candidate.checked(checks)
    }

    fn apply(&self, action: Action) -> io::Result<()> {
        let versions = self.versions_dir()?;
        match action {
            Action::Retain(n) => {
                let previous = self.retention()?;
                self.replace("retention", &n.to_string())?;
                if n > 0 && (previous == 0 || n < previous) {
                    self.prune()?;
                }
                Ok(())
            }
            Action::Recheck(id) => {
                let active = self
                    .active_version()?
                    .ok_or_else(|| invalid("尚未启用组件。"))?;
                if active.1.file_name() != Some(id.as_ref()) {
                    return Err(invalid("当前组件已更换，请刷新后重试。"));
                }
                wine::capture::reset();
                self.recheck_active().map(|_| ())
            }
            Action::Activate(id) => {
                let item = copies(&versions)?
                    .into_iter()
                    .find(|item| item.id == id)
                    .ok_or_else(|| invalid("组件副本不存在"))?;
                let component = self.checked_copy(item)?;
                self.publish(Some(component))?;
                self.prune()
            }
            Action::Delete(id) => {
                let (targets, remaining): (Vec<_>, Vec<_>) = copies(&versions)?
                    .into_iter()
                    .partition(|item| id.as_ref().is_none_or(|id| *id == item.id));
                if id.is_some() && targets.is_empty() {
                    return Err(invalid("组件副本不存在"));
                }
                let active = self.active_version().ok().flatten();
                let switching = id.is_none()
                    || active
                        .as_ref()
                        .is_some_and(|(_, path)| targets.iter().any(|item| item.path == *path));
                // Keep the old snapshot readable while probing replacement copies.
                let mut fallback = None;
                if switching {
                    for item in remaining {
                        installer::check_cancelled(&self.shutting_down)?;
                        if let Ok(component) = self.checked_copy(item) {
                            if component.can_accelerate() {
                                fallback = Some(component);
                                break;
                            }
                            // An offline engine still provides a usable catalog.
                            fallback.get_or_insert(component);
                        }
                    }
                }
                installer::check_cancelled(&self.shutting_down)?;
                let mut slot = lock(&self.selected);
                let previous = if switching { slot.take() } else { None };
                let mut previous = previous.map(Arc::unwrap_or_clone);
                if let Some(c) = &mut previous {
                    c.lease = None;
                }
                let locked: io::Result<_> = (|| {
                    let locked = targets
                        .iter()
                        .map(|item| Directory::inspect(&item.path, true))
                        .collect::<io::Result<Vec<_>>>()?;
                    if switching {
                        self.select(&mut slot, fallback)?;
                    }
                    Ok(locked)
                })();
                let locked = locked.inspect_err(|_| {
                    if let Some(mut c) = previous
                        && let Ok(lease) = pin_directory(&c.directory)
                    {
                        c.lease = Some(lease);
                        *slot = Some(Arc::new(c));
                    }
                })?;
                for (item, dir) in targets.iter().zip(locked) {
                    dir.remove(&item.path)?;
                }
                Ok(())
            }
        }
    }
}

type ApiState = (Components, Journal, bool);
type Error = (StatusCode, String);

#[derive(Deserialize)]
struct Preference {
    retention: usize,
}

pub(super) fn routes(run: EngineRun) -> Router<ApiState> {
    Router::new()
        .route(
            "/api/components/local",
            get(list).delete(|State(s), Extension(run)| change(s, run, Action::Delete(None))),
        )
        .route(
            "/api/components/local/{id}",
            axum::routing::delete(|State(s), Extension(run), Param(id)| {
                change(s, run, Action::Delete(Some(id)))
            }),
        )
        .route(
            "/api/components/local/{id}/activate",
            post(|State(s), Extension(run), Param(id)| change(s, run, Action::Activate(id))),
        )
        .route(
            "/api/components/local/{id}/recheck",
            post(|State(s), Extension(run), Param(id)| change(s, run, Action::Recheck(id))),
        )
        .route(
            "/api/components/retention",
            post(|State(s), Extension(run), Json(Preference { retention })| {
                change(s, run, Action::Retain(retention))
            }),
        )
        .layer(Extension(run))
}

async fn list(State((store, _, _)): State<ApiState>) -> Result<Json<Inventory>, Error> {
    tokio::task::spawn_blocking(move || store.inventory())
        .await
        .map_err(update_failure)?
        .map(Json)
        .map_err(update_failure)
}

async fn change(
    (store, journal, writable): ApiState,
    run: EngineRun,
    action: Action,
) -> Result<Json<serde_json::Value>, Error> {
    if !writable || store.override_dir.is_some() {
        return Err((StatusCode::FORBIDDEN, "仅支持在本机管理托管组件。".into()));
    }
    let (label, task) = match action {
        Action::Activate(_) => ("启用客户端组件", "switching"),
        Action::Recheck(_) => ("重新检测引擎兼容性", "rechecking"),
        Action::Delete(_) => ("清除客户端组件", "cleaning"),
        Action::Retain(0 | 1 | 2 | 3 | 5 | 10) => ("设置组件保留数量", "cleaning"),
        Action::Retain(_) => {
            return Err((StatusCode::BAD_REQUEST, "不支持的组件保留数量。".into()));
        }
    };
    let start = run.try_start().ok_or_else(|| {
        (
            StatusCode::CONFLICT,
            "正在启动加速或管理组件，请稍后重试。".into(),
        )
    })?;
    if run.activity().is_some() {
        return Err((StatusCode::CONFLICT, "请先停止当前加速会话。".into()));
    }
    {
        let mut state = lock(&store.update);
        if state.running.is_some() || state.local_task.is_some() {
            return Err((StatusCode::CONFLICT, "组件正在更新或管理中。".into()));
        }
        state.local_task = Some(task);
    }
    tokio::task::spawn_blocking(move || {
        let _guard = start;
        let op = journal.begin("网页", "组件", label);
        let previous = store.active_version().ok();
        let recheck = matches!(action, Action::Recheck(_));
        let result = store
            .engine_gate
            .try_lock()
            .map_err(|_| io::Error::other("正在检测引擎，请稍后重试。"))
            .and_then(|_gate| store.with_update_lock(|| store.apply(action)));
        if recheck || previous != store.active_version().ok() {
            journal.invalidate_engine();
        }
        {
            let mut state = lock(&store.update);
            state.local_task = None;
            state.validation_step = None;
            state.recent = None;
            state.revision += 1;
        }
        store.refresh_checks(&op);
        match result {
            Ok(()) => {
                op.finish(Outcome::Passed, label);
                Ok(Json(serde_json::json!({"ok":true})))
            }
            Err(error) => {
                op.finish(Outcome::Failed, error.to_string());
                Err((StatusCode::CONFLICT, error.to_string()))
            }
        }
    })
    .await
    .map_err(update_failure)?
}

impl Components {
    pub(crate) fn session_ended(&self, journal: &Journal) {
        if self.override_dir.is_some() {
            return;
        }
        let result = self.with_update_lock(|| self.prune());
        if let Err(error) = result {
            tracing::warn!(%error,"会话结束后回收组件失败");
        }
        lock(&self.update).revision += 1;
        journal.notify();
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{install_fixture, install_fixture_with_mode, new_store};
    use super::*;

    fn manage(store: &Components, action: Action) -> io::Result<()> {
        store.with_update_lock(|| store.apply(action))
    }

    fn install(store: &Components, build: i32) -> String {
        install_fixture_with_mode(store, build, true, UpdateMode::Repair).unwrap();
        store
            .require()
            .unwrap()
            .directory
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned()
    }

    #[tokio::test]
    async fn activation_checks_both_engines_without_persisting_results_or_reprobing_on_reads() {
        use std::sync::atomic::AtomicUsize;
        static CHECKS: AtomicUsize = AtomicUsize::new(0);
        let root = test_scratch("activation");
        let mut store = new_store(&root.0);
        let older = install(&store, 5264);
        let current = install(&store, 5265);
        let manifest = root.0.join("versions").join(&current).join("manifest.json");
        let before = fs::read(&manifest).unwrap();
        let fields: serde_json::Value = serde_json::from_slice(&before).unwrap();
        assert_eq!(fields.as_object().unwrap().len(), 4);
        drop(store);

        store = new_store(&root.0);
        store.fixture_check = Some(|_| {
            CHECKS.fetch_add(1, Ordering::SeqCst);
            EngineChecks::fixture(true, false)
        });
        store.initialize(Journal::default());
        store.wait_initialized().await;
        let first = store.require().unwrap();
        assert!(first.supports(Engine::Tun2Proxy));
        assert!(!first.supports(Engine::LocalProxy));
        for _ in 0..3 {
            store.inventory().unwrap();
            let state = status(State((store.clone(), Journal::default(), true)))
                .await
                .0;
            assert_eq!(state.task, "idle");
            assert_eq!(state.validation_step, None);
            assert_eq!(state.active_id.as_deref(), Some(current.as_str()));
            let engines = serde_json::to_value(state.engines.unwrap()).unwrap();
            assert_eq!(engines["route"]["status"], "compatible");
            assert_eq!(engines["process"]["status"], "failed");
        }
        assert_eq!(CHECKS.load(Ordering::SeqCst), 1);
        assert!(manage(&store, Action::Recheck(older.clone())).is_err());
        manage(&store, Action::Recheck(current.clone())).unwrap();
        assert_eq!(CHECKS.load(Ordering::SeqCst), 2);
        assert!(Arc::ptr_eq(&first, &store.require().unwrap()));

        store.fixture_check = Some(|_| EngineChecks::fixture(false, false));
        assert!(manage(&store, Action::Activate(older)).is_err());
        assert!(Arc::ptr_eq(&first, &store.require().unwrap()));
        assert!(manage(&store, Action::Recheck(current.clone())).is_err());
        assert!(store.require().is_err());
        let failed = status(State((store.clone(), Journal::default(), true)))
            .await
            .0;
        assert!(!failed.catalog_ready && failed.build.is_none());
        assert!(failed.error.unwrap().contains("没有可用引擎"));
        assert_eq!(failed.active_id, Some(current.clone()));
        assert_eq!(fs::read(&manifest).unwrap(), before);
        drop(store);

        let mut restarted = new_store(&root.0);
        restarted.fixture_check = Some(|_| EngineChecks::fixture(false, true));
        restarted.initialize(Journal::default());
        restarted.wait_initialized().await;
        let newer = restarted.require().unwrap();
        assert!(!newer.supports(Engine::Tun2Proxy));
        assert!(newer.supports(Engine::LocalProxy));
        assert_eq!(fs::read(manifest).unwrap(), before);
        assert!(first.supports(Engine::Tun2Proxy));
    }

    #[tokio::test]
    async fn startup_never_returns_unchecked_files_or_stale_checks_after_tampering() {
        let root = test_scratch("startup-check");
        let mut store = new_store(&root.0);
        install(&store, 5265);
        let gate = store.engine_gate.clone();
        let guard = lock(&gate);
        store.initialize(Journal::default());
        assert!(store.current().unwrap().is_none());
        assert!(store.while_idle(|| Ok(())).is_err());
        drop(guard);
        store.wait_initialized().await;
        let active = store.require().unwrap();
        fs::write(active.directory.join("tun2proxy.dll"), b"changed").unwrap();
        assert!(store.require().is_err());
        assert!(store.require().is_err());
    }

    #[test]
    fn update_cannot_silently_replace_working_routes_with_an_offline_only_engine() {
        let root = test_scratch("partial-update");
        let mut store = new_store(&root.0);
        let old = install(&store, 5264);
        assert!(install_fixture(&store, 5265, false).is_err());
        let error = store
            .with_update_lock(|| {
                store.install(
                    5265,
                    UpdateMode::Check,
                    |_| panic!("must reuse download"),
                    |_| Ok(EngineChecks::fixture(false, true)),
                )
            })
            .unwrap_err();
        assert!(error.to_string().contains("仅开放路由节点"));
        assert!(store.require().unwrap().directory.ends_with(&old));
        store.fixture_check = Some(|_| EngineChecks::fixture(false, true));
        let newest = store.inventory().unwrap().items[0].info.id.clone();
        manage(&store, Action::Activate(newest)).unwrap();
        assert!(!store.require().unwrap().supports(Engine::Tun2Proxy));
    }

    #[test]
    fn corrupt_active_copy_is_not_advertised_after_restart() {
        let root = test_scratch("damaged-active");
        let store = new_store(&root.0);
        install(&store, 5264);
        let path = store.require().unwrap().directory.join("cache.data");
        fs::write(path, []).unwrap();
        for store in [store, new_store(&root.0)] {
            assert!(store.current().is_err());
            let items = store.inventory().unwrap().items;
            assert!(!items[0].active);
        }
    }

    #[tokio::test]
    async fn managed_copies_keep_the_configured_path_through_a_symlinked_parent() {
        let root = test_scratch("linked-parent");
        let alias = root.0.join("data");
        std::os::unix::fs::symlink(&root.0, &alias).unwrap();
        let mut store = new_store(&alias.join("components"));
        store.initialize(Journal::default());
        store.wait_initialized().await;
        let older = install(&store, 5266);
        let newer = install(&store, 5267);
        manage(&store, Action::Activate(older.clone())).unwrap();
        assert!(store.inventory().unwrap().items[1].active);
        manage(&store, Action::Delete(Some(older))).unwrap();
        assert!(store.require().unwrap().directory.ends_with(newer));
        assert!(store.inventory().unwrap().items[0].active);
    }

    #[test]
    fn newest_first_manual_choice_survives_restart_and_delete_selects_latest() {
        let root = test_scratch("uu-copies");
        let store = new_store(&root.0);
        let first = install(&store, 5256);
        let second = install(&store, 5263);
        let third = install(&store, 5263);
        let list = store.inventory().unwrap();
        assert_eq!(list.retention, 3);
        assert_eq!(
            list.items.iter().map(|i| &i.info.id).collect::<Vec<_>>(),
            [&third, &second, &first]
        );
        assert!(list.items[0].active && list.items.iter().all(|i| i.valid));
        assert!(
            list.items[0]
                .files
                .iter()
                .any(|f| f.name == "cache.data" && f.size > 0)
        );
        manage(&store, Action::Activate(first.clone())).unwrap();
        drop(store);
        let store = new_store(&root.0);
        assert_eq!(store.require().unwrap().build, 5256);
        manage(&store, Action::Retain(2)).unwrap();
        assert!(!root.0.join("versions").join(second).exists());
        manage(&store, Action::Delete(Some(first))).unwrap();
        assert!(store.require().unwrap().directory.ends_with(&third));
        manage(&store, Action::Delete(None)).unwrap();
        assert!(store.current().unwrap().is_none());
        let restarted = new_store(&root.0);
        let empty = restarted.inventory().unwrap();
        assert_eq!(empty.retention, 2);
        assert!(empty.items.is_empty());
        assert_ne!(third, install(&restarted, 5263));
        assert!(manage(&restarted, Action::Delete(Some(third))).is_err());
        assert!(restarted.current().unwrap().is_some());
    }

    #[test]
    fn rejected_copy_can_be_retested_without_download_or_persisted_checks() {
        let root = test_scratch("uu-recheck");
        let store = new_store(&root.0);
        manage(&store, Action::Retain(1)).unwrap();
        let old = install(&store, 5256);
        assert!(install_fixture(&store, 5263, false).is_err());
        drop(store);
        let mut store = new_store(&root.0);
        store.fixture_check = Some(|_| EngineChecks::fixture(false, false));
        let items = store.inventory().unwrap().items;
        assert_eq!(items.len(), 2);
        assert!(items[0].valid && !items[0].active);
        let id = items[0].info.id.clone();
        assert!(manage(&store, Action::Activate(id.clone())).is_err());
        assert!(store.require().unwrap().directory.ends_with(&old));
        let retry = |good| {
            store.with_update_lock(|| {
                store.install(
                    5263,
                    UpdateMode::Check,
                    |_| panic!("must reuse the existing download"),
                    |_| Ok(EngineChecks::fixture(good, false)),
                )
            })
        };
        assert!(retry(false).is_err());
        retry(true).unwrap();
        let items = store.inventory().unwrap().items;
        assert_eq!(items.len(), 1);
        assert!(items[0].active && items[0].valid);
        assert_eq!(items[0].info.id, id);
    }

    #[test]
    fn shutdown_skips_fallback_checks_and_preserves_the_active_copy() {
        let root = test_scratch("cancel-fallback");
        let mut store = new_store(&root.0);
        install(&store, 5264);
        let current = install(&store, 5265);
        store.fixture_check = Some(|_| panic!("unexpected probe after shutdown"));
        store.shutdown();
        let error = manage(&store, Action::Delete(Some(current.clone()))).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert!(store.require().unwrap().directory.ends_with(current));
        assert_eq!(store.inventory().unwrap().items.len(), 2);
    }

    #[test]
    fn deletion_prefers_a_working_route_but_keeps_a_catalog_as_last_resort() {
        let root = test_scratch("route-fallback");
        let mut store = new_store(&root.0);
        let working = install(&store, 5265);
        let offline = install(&store, 5266);
        let active = install(&store, 5267);
        store.fixture_check = Some(|build| EngineChecks::fixture(build != 5266, true));
        manage(&store, Action::Delete(Some(active))).unwrap();
        assert!(store.require().unwrap().directory.ends_with(&working));
        manage(&store, Action::Delete(Some(working))).unwrap();
        assert!(store.require().unwrap().directory.ends_with(offline));
    }

    #[test]
    fn deletion_checks_fallback_and_pruning_keeps_newest() {
        let root = test_scratch("uu-skip");
        let mut store = new_store(&root.0);
        store.fixture_check = Some(|build| EngineChecks::fixture(build != 5263, false));
        let old = install(&store, 5256);
        assert!(install_fixture(&store, 5263, false).is_err());
        let latest = install(&store, 5264);
        manage(&store, Action::Delete(Some(latest))).unwrap();
        assert!(store.require().unwrap().directory.ends_with(old));
        install(&store, 5264);
        manage(&store, Action::Retain(2)).unwrap();
        let items = store.inventory().unwrap().items;
        assert_eq!(items.len(), 2);
        assert!(items.iter().all(|item| item.valid));
    }

    #[test]
    fn inherited_descriptors_do_not_extend_component_locks() {
        let root = test_scratch("rollback-lock");
        let dir = Directory::inspect(&root.0, true).unwrap();
        // A concurrent child holds the same open file description until exec.
        let _inherited = dir.root.file.try_clone().unwrap();
        assert!(pin_directory(&root.0).is_err());
        drop(dir);
        let shared = pin_directory(&root.0).unwrap();
        let _inherited_shared = shared.file.try_clone().unwrap();
        let other = shared.clone();
        drop(shared);
        assert!(Directory::inspect(&root.0, true).is_err());
        drop(other);
        Directory::inspect(&root.0, true).unwrap();
    }

    #[test]
    fn unlimited_and_deferred_cleanup_respect_live_leases() {
        let root = test_scratch("uu-limit");
        let store = new_store(&root.0);
        manage(&store, Action::Retain(0)).unwrap();
        for _ in 0..4 {
            install(&store, 5263);
        }
        assert_eq!(store.inventory().unwrap().items.len(), 4);
        manage(&store, Action::Retain(1)).unwrap();
        let held = store.require().unwrap();
        let latest = install(&store, 5263);
        assert_eq!(store.inventory().unwrap().items.len(), 2);
        assert!(manage(&store, Action::Delete(None)).is_err());
        assert!(store.require().unwrap().directory.ends_with(latest));
        drop(held);
        store.session_ended(&Journal::default());
        assert_eq!(store.inventory().unwrap().items.len(), 1);
    }

    #[test]
    fn damaged_copies_can_be_removed_but_foreign_files_are_never_deleted() {
        let root = test_scratch("uu-remove");
        let store = new_store(&root.0);
        let broken = install(&store, 5256);
        let path = store.require().unwrap().directory.clone();
        let current = install(&store, 5263);
        fs::remove_file(path.join("cache.data")).unwrap();
        assert!(manage(&store, Action::Activate(broken.clone())).is_err());
        assert!(manage(&store, Action::Delete(Some("../active".into()))).is_err());
        fs::write(path.join("notes"), b"private").unwrap();
        assert!(manage(&store, Action::Delete(None)).is_err());
        assert_eq!(fs::read(path.join("notes")).unwrap(), b"private");
        fs::remove_file(path.join("notes")).unwrap();
        manage(&store, Action::Delete(Some(current))).unwrap();
        assert!(store.current().unwrap().is_none());
        manage(&store, Action::Delete(Some(broken))).unwrap();
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn mutations_cannot_race_start_stop_or_update() {
        let root = test_scratch("uu-busy");
        let store = new_store(&root.0);
        install_fixture(&store, 5263, true).unwrap();
        let run = EngineRun::default();
        let delete = || {
            change(
                (store.clone(), Journal::default(), true),
                run.clone(),
                Action::Delete(None),
            )
        };
        let start = run.try_start().unwrap();
        assert_eq!(delete().await.unwrap_err().0, StatusCode::CONFLICT);
        let guard = run
            .begin(
                "game".into(),
                "name".into(),
                "node".into(),
                "n".into(),
                1,
                5263,
            )
            .unwrap();
        drop(start);
        assert!(delete().await.is_err());
        run.stop_current();
        assert!(delete().await.is_err());
        assert!(store.require().is_ok());
        drop(guard);
        let store2 = store.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let (finish, wait) = std::sync::mpsc::channel();
        let task = tokio::spawn(async move {
            store2
                .update_with(UpdateMode::Check, move || {
                    tx.send(()).unwrap();
                    wait.recv().unwrap();
                    Ok(UpdateResult {
                        build: 5263,
                        changed: false,
                    })
                })
                .await
        });
        rx.await.unwrap();
        assert!(delete().await.is_err());
        finish.send(()).unwrap();
        task.await.unwrap().unwrap();
        let _ = delete().await.unwrap();
        assert!(store.current().unwrap().is_none());
    }
}
