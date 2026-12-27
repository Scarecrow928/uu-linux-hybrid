use super::*;
use crate::discovery::{Discovery, Groups};

use std::time::{Duration, Instant};

pub(super) struct GameRoutes {
    uid: u32,
    discovery: Discovery,
    firewall: String,
    mark: String,
    sampler: Option<traffic::Sampler>,
    groups: Groups,
    watch: Option<fs::File>,
    next: Instant,
    status: Option<Routing>,
}

fn table(id: u32) -> String {
    (3_000_000_000u64 + (id as u64 % 1_000_000_000)).to_string()
}
fn mark(id: u32) -> String {
    (0x55000000 | (id & 0xffffff)).to_string()
}
fn firewall(id: u32) -> String {
    format!("uu_linux_hybrid_game_{id}")
}

fn policy_rule(action: &str, id: u32) -> io::Result<()> {
    let table = table(id);
    let mark = mark(id);
    let args = [
        "rule", action, "pref", "16000", "fwmark", &mark, "lookup", &table, "protocol", "242",
    ];
    if action == "del" {
        PolicyRoutes::delete_rule(&table, &args)
    } else {
        ip(&args)
    }
}

pub(super) fn cleanup(id: u32) -> io::Result<()> {
    let firewall = DnsRedirect::remove(&firewall(id));
    firewall.and(policy_rule("del", id))
}

// Watch before the first scan. Reconcile periodically even if the directory
// is recreated, the event queue overflows or inotify is unavailable.
fn watch(root: &Path) -> io::Result<fs::File> {
    let path = std::ffi::CString::new(
        Path::new("/sys/fs/cgroup")
            .join(root)
            .as_os_str()
            .as_encoded_bytes(),
    )?;
    let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { fs::File::from_raw_fd(fd) };
    if unsafe {
        libc::inotify_add_watch(
            fd,
            path.as_ptr(),
            libc::IN_CREATE | libc::IN_DELETE | libc::IN_MOVE,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

impl GameRoutes {
    pub(super) fn watch_fd(&self) -> i32 {
        self.watch.as_ref().map_or(-1, AsRawFd::as_raw_fd)
    }
    pub(super) fn changed(&mut self) {
        let mut buf = [0; 4096];
        if let Some(file) = &mut self.watch {
            let _ = file.read(&mut buf);
        }
        self.next = Instant::now();
    }

    pub(super) fn start(
        id: u32,
        uid: u32,
        targets: protocol::Targets,
        link: &HostLink,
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
        let table = table(id);
        let mut game = Self {
            uid,
            firewall: firewall(id),
            mark: mark(id),
            watch: targets.app.and_then(|_| watch(&root).ok()),
            discovery: Discovery::new(uid, root, targets)?,
            sampler: None,
            groups: Groups::new(),
            next: Instant::now(),
            status: None,
        };
        fs::write(
            format!("/proc/sys/net/ipv4/conf/{}/rp_filter", link.name),
            "2",
        )?;
        ip(&[
            "route", "add", "default", "via", PEER, "dev", &link.name, "table", &table,
        ])?;
        policy_rule("add", id)?;
        game.refresh()?;
        Ok(game)
    }

    pub(super) fn refresh(&mut self) -> io::Result<()> {
        if let (Some(sampler), Some(status)) = (&mut self.sampler, self.status.as_ref()) {
            sampler.tick(&self.firewall, status.revision);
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
            if nft(&config).is_err()
                || (source == Some(protocol::Source::Manual)
                    && groups
                        .iter()
                        .any(|(path, &inode)| !discovery::same_group(path, inode)))
            {
                // A failed transaction leaves old rules. A reused path may name a new group.
                DnsRedirect::remove(&self.firewall)?;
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
            Request::Inspect { query } if waiting => {
                return Ok(match self.discovery.inspect(&query) {
                    Ok(selection) => selection,
                    Err(e) => reject(e),
                });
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
        let table = &self.firewall;
        let mut config = format!("add table inet {table}\ndelete table inet {table}\n");
        if groups.is_empty() {
            return config;
        }
        writeln!(config,r#"table inet {table} {{
 chain hits {{
  counter meta mark set {}
 }}
 chain out {{
  type route hook output priority mangle; policy accept;
  meta skuid != {} return
  meta mark != 0 return
  fib daddr type != unicast return
  ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3 }} return"#, self.mark,self.uid).unwrap();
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
            writeln!(config,"  ip protocol {{ tcp, udp }} th dport != 53 socket cgroupv2 level {level} {selector} goto hits").unwrap();
        }
        config.push_str(" }\n}\n");
        config
    }
}
