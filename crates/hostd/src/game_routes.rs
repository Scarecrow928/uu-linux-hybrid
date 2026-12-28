use super::*;
use crate::discovery::{Discovery, Groups};

use std::time::{Duration, Instant};

pub(super) struct GameRoutes<'a> {
    routes: &'a routes::Routes,
    discovery: Discovery,
    sampler: Option<traffic::Sampler>,
    groups: Groups,
    next: Instant,
    status: Option<Routing>,
}

impl<'a> GameRoutes<'a> {
    pub(super) fn watch_fd(&self) -> i32 {
        self.discovery.watch.as_ref().map_or(-1, AsRawFd::as_raw_fd)
    }
    pub(super) fn changed(&mut self) {
        let mut buf = [0; 4096];
        if let Some(file) = &mut self.discovery.watch {
            let _ = file.read(&mut buf);
        }
        self.next = Instant::now();
    }

    pub(super) fn start(
        uid: u32,
        targets: protocol::Targets,
        routes: &'a routes::Routes,
        fixture: bool,
    ) -> io::Result<Self> {
        let owner = if fixture {
            fs::read_to_string("/proc/self/uid_map")?
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse().ok())
                .ok_or(io::ErrorKind::InvalidData)?
        } else {
            uid
        };
        let root = PathBuf::from(format!(
            "user.slice/user-{owner}.slice/user@{owner}.service/app.slice"
        ));
        let mut game = Self {
            routes,
            discovery: Discovery::new(uid, root, targets)?,
            sampler: None,
            groups: Groups::new(),
            next: Instant::now(),
            status: None,
        };
        game.refresh()?;
        Ok(game)
    }

    pub(super) fn refresh(&mut self) -> io::Result<()> {
        if let (Some(sampler), Some(status)) = (&mut self.sampler, self.status.as_ref()) {
            sampler.tick(&self.routes.firewall, status.revision);
        }
        if Instant::now() < self.next {
            return Ok(());
        }
        self.next = Instant::now() + Duration::from_secs(1);
        let found = self.discovery.find();
        let (mut groups, mut source, mut state) = match found {
            Ok((groups, source)) if !groups.is_empty() => (groups, Some(source), State::Bound),
            Ok(_) => (Groups::new(), None, State::Waiting),
            Err(_) => (Groups::new(), None, State::Unsupported),
        };
        if self.groups != groups {
            self.sampler = None;
            let config = self.rules(&groups);
            if self.routes.apply(&config).is_err()
                || (matches!(
                    source,
                    Some(protocol::Source::Manual | protocol::Source::Process)
                ) && groups
                    .iter()
                    .any(|(path, &inode)| !discovery::same_group(path, inode)))
            {
                // A failed transaction leaves old rules. A reused path may name a new group.
                self.routes.apply(&self.routes.flush_game_rules())?;
                groups.clear();
                state = State::Unsupported;
                source = None;
                self.next = Instant::now() + Duration::from_secs(3);
            } else if !groups.is_empty() {
                self.sampler = Some(traffic::Sampler::new());
            }
        }
        if self.groups != groups
            || self
                .status
                .as_ref()
                .is_none_or(|s| s.state != state || s.source != source)
        {
            self.groups = groups;
            let status = Routing {
                state,
                source,
                groups: self.groups.len(),
                units: self
                    .groups
                    .keys()
                    .filter_map(|path| path.file_name()?.to_str())
                    .take(protocol::MAX_RESULTS)
                    .map(str::to_owned)
                    .collect(),
                revision: self.status.as_ref().map_or(1, |s| s.revision + 1),
            };
            self.discovery.invalidate();
            if state == State::Unsupported {
                self.discovery.auto()
            }
            Event::Routing(status.clone()).report()?;
            self.status = Some(status);
        }
        Ok(())
    }

    pub(super) fn command(&mut self, command: Request) -> io::Result<Event> {
        use protocol::Source;
        let reject = |reason: &str| Event::Rejected {
            reason: reason.into(),
        };
        // An automatic target may have appeared since the last preview.
        if matches!(command, Request::Bind { .. }) {
            self.next = Instant::now();
            self.refresh()?;
        }
        let waiting = self
            .status
            .as_ref()
            .is_some_and(|s| s.state == State::Waiting);
        let binding = match command {
            Request::Suggest if waiting => {
                return Ok(self.discovery.suggest().unwrap_or_else(reject));
            }
            Request::Inspect { query } if waiting => {
                return Ok(self.discovery.inspect(&query).unwrap_or_else(reject));
            }
            Request::Bind {
                revision,
                group_ids,
            } if waiting => {
                if let Err(e) = self.discovery.bind(revision, &group_ids) {
                    return Ok(reject(e));
                }
                true
            }
            Request::Auto
                if self
                    .status
                    .as_ref()
                    .is_some_and(|s| s.source == Some(Source::Manual)) =>
            {
                self.discovery.auto();
                false
            }
            _ => return Ok(reject("分流状态已变化，请刷新后重试。")),
        };
        self.next = Instant::now();
        self.refresh()?;
        if binding
            && !self
                .status
                .as_ref()
                .is_some_and(|s| s.source == Some(Source::Manual))
        {
            return Ok(reject("无法绑定该分组，请检查进程状态。"));
        }
        Ok(Event::Applied)
    }

    fn rules(&self, groups: &Groups) -> String {
        let table = &self.routes.firewall;
        let mut config = self.routes.flush_game_rules();
        if groups.is_empty() {
            return config;
        }
        writeln!(config,r#"add rule inet {table} hits counter meta mark set {}
add rule inet {table} game fib daddr type != unicast return
add rule inet {table} game ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3 }} return"#, self.routes.mark()).unwrap();
        // nft resolves each path to a cgroup ID when installing the transaction.
        let mut levels = std::collections::BTreeMap::<usize, Vec<String>>::new();
        for path in groups.keys() {
            levels
                .entry(path.components().count())
                .or_default()
                .push(format!("\"{}\"", path.display()));
        }
        for (level, paths) in levels {
            let selector = if paths.len() == 1 {
                paths[0].clone()
            } else {
                format!("{{ {} }}", paths.join(", "))
            };
            writeln!(config,"add rule inet {table} game ip protocol {{ tcp, udp }} th dport != 53 socket cgroupv2 level {level} {selector} goto hits").unwrap();
        }
        config
    }
}
