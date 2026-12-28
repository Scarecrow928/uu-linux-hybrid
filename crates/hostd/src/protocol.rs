//! One controller and one host lease per Unix stream. Requests are serialized.
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    io::{self, Write},
    os::fd::RawFd,
    time::Instant,
};

const MAX_FRAME: usize = 32 * 1024;
pub const MAX_SELECT: usize = 16;
pub const MAX_RESULTS: usize = 32;
pub const MAX_NAMES: usize = 64;

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Targets {
    pub app: Option<u32>,
    #[serde(default)]
    pub names: Vec<String>,
    // Only a separately confirmed, unambiguous launcher can activate a route.
    #[serde(default)]
    pub hints: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher: Option<String>,
    #[serde(default)]
    pub manual: bool,
}

impl Targets {
    pub fn enabled(&self) -> bool {
        self.app.is_some() || self.manual || !self.names.is_empty()
    }

    pub fn valid(&self) -> bool {
        self.app != Some(0)
            && self.names.len() <= MAX_NAMES
            && self.names.iter().all(|s| exact_name(s))
            && (self.hints.is_empty() || self.manual)
            && self.hints.len() <= MAX_NAMES
            && self.hints.iter().all(|s| valid_hint(s))
            && self.launcher.as_ref().is_none_or(|name| {
                self.app.is_none() && self.hints.contains(name) && launcher_alias(name)
            })
    }

    pub fn add_hints<'a>(&mut self, terms: impl Iterator<Item = &'a str>) {
        if !self.manual {
            return;
        }
        for term in terms.map(str::trim) {
            if self.hints.len() >= MAX_NAMES {
                break;
            }
            if valid_hint(term) && !self.hints.iter().any(|s| s.eq_ignore_ascii_case(term)) {
                self.hints.push(term.to_owned());
            }
        }
    }
}

pub fn launcher_alias(s: &str) -> bool {
    s.to_ascii_lowercase()
        .strip_suffix(" launcher")
        .is_some_and(|brand| valid_hint(brand) && exact_name(brand))
}

pub(crate) fn valid_hint(s: &str) -> bool {
    s.len() <= 128
        && s.bytes().any(|b| b.is_ascii_alphabetic())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" ._-".contains(&b))
}

/// Only literal application images can serve as automatic hints.
pub fn exact_name(name: &str) -> bool {
    if name.is_empty()
        || name.len() > 128
        || name.trim() != name
        || name
            .chars()
            .any(|c| c.is_control() || "/\\:*?;[]|<>\"".contains(c))
    {
        return false;
    }
    let name = name.to_ascii_lowercase();
    let base = name.strip_suffix(".exe").unwrap_or(&name);
    !matches!(
        base,
        "" | "."
            | ".."
            | "java"
            | "javaw"
            | "wine"
            | "wine64"
            | "wineserver"
            | "explorer"
            | "start"
            | "services"
            | "svchost"
            | "steam"
            | "steamwebhelper"
            | "launcher"
            | "game"
            | "client"
            | "node"
            | "nodejs"
            | "electron"
            | "chrome"
            | "firefox"
            | "msedge"
            | "chromium"
            | "bash"
            | "sh"
            | "cmd"
            | "powershell"
            | "systemd"
            | "uu-linux-hybrid-controld"
    ) && !base.starts_with("python")
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    Ping,
    Open {
        pid: u32,
    },
    Activate(Targets),
    CheckMapping {
        address: std::net::Ipv4Addr,
    },
    Suggest,
    Inspect {
        query: String,
    },
    Bind {
        revision: u64,
        group_ids: Vec<usize>,
    },
    Auto,
    Stop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Waiting,
    Bound,
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Steam,
    Process,
    Manual,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Routing {
    pub state: State,
    pub source: Option<Source>,
    pub groups: usize,
    /// Leaf unit names only. Bound the preview independently of the number of rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub units: Vec<String>,
    pub revision: u64,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct Process {
    pub pid: u32,
    pub name: String,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct ApplicationGroup {
    pub id: usize,
    pub unit: String,
    pub members: Vec<Process>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct Selection {
    pub revision: u64,
    pub groups: Vec<ApplicationGroup>,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Traffic {
    pub packets: u64,
    pub bytes: u64,
    pub sampled_at_ms: u64,
    pub revision: u64,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    Pong,
    LinkReady,
    HostReady,
    Mapping { mapped: bool },
    HostStopped,
    Routing(Routing),
    Traffic(Traffic),
    Selection(Selection),
    Applied,
    Rejected { reason: String },
}

pub fn send(mut out: impl Write, value: &impl Serialize) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(value)?;
    if bytes.len() >= MAX_FRAME {
        return Err(io::Error::other("宿主消息过长"));
    }
    bytes.push(b'\n');
    out.write_all(&bytes)
}
impl Event {
    pub(crate) fn report(&self) -> io::Result<()> {
        send(io::stdout().lock(), self)
    }
}

#[derive(Default)]
pub struct Frames(Vec<u8>);
impl Frames {
    pub fn complete(&self) -> bool {
        self.0.contains(&b'\n')
    }
    // Read from the same descriptor throughout the lease, including activation.
    // A zero deadline drains ready bytes without waiting for a partial line.
    pub fn receive<T: DeserializeOwned>(
        &mut self,
        fd: RawFd,
        deadline: Instant,
    ) -> io::Result<Option<T>> {
        loop {
            if let Some(i) = self.0.iter().position(|b| *b == b'\n') {
                let value = serde_json::from_slice(&self.0[..i]).map_err(|_| {
                    io::Error::other("宿主消息格式错误，请同步更新 hostd 和控制端。")
                })?;
                self.0.drain(..=i);
                return Ok(Some(value));
            }
            let mut buf = [0u8; 4096];
            let room = buf.len().min(MAX_FRAME - self.0.len());
            if room == 0 {
                return Err(io::Error::other("宿主消息过长"));
            }
            let mut poll = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let timeout = deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as i32;
            match unsafe { libc::poll(&mut poll, 1, timeout) } {
                -1 => return Err(io::Error::last_os_error()),
                0 => return Ok(None),
                _ => {}
            }
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), room) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.0.extend_from_slice(&buf[..n as usize]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::{fd::AsRawFd, unix::net::UnixStream};
    #[test]
    fn launcher_needs_an_explicit_non_steam_hint() {
        let mut targets = Targets {
            manual: true,
            launcher: Some("Minecraft Launcher".into()),
            ..Targets::default()
        };
        assert!(!targets.valid());
        targets.add_hints(["Minecraft Launcher", "Java Launcher", "Minecraft"].into_iter());
        assert!(targets.valid());
        targets.app = Some(730);
        assert!(!targets.valid());
        targets.app = None;
        for term in ["Java Launcher", "Minecraft"] {
            targets.launcher = Some(term.into());
            assert!(!targets.valid());
        }
    }
    #[test]
    fn catalog_hints_are_bounded_and_never_enable_routing() {
        let mut targets = Targets::default();
        targets.add_hints(["Moon Racer"].into_iter());
        assert!(targets.hints.is_empty() && !targets.enabled());
        targets.hints.push("Moon Racer".into());
        assert!(!targets.valid() && !targets.enabled());
        targets.manual = true;
        targets.add_hints(
            [
                " moon racer ",
                "含汉字",
                "*.exe",
                "/app",
                "123",
                "Lunar Client",
            ]
            .into_iter(),
        );
        assert_eq!(targets.hints, ["Moon Racer", "Lunar Client"]);
        let values = (0..MAX_NAMES)
            .map(|i| format!("{i:0>127}x"))
            .collect::<Vec<_>>();
        targets.add_hints(values.iter().map(String::as_str));
        targets.names = values;
        assert_eq!(targets.hints.len(), MAX_NAMES);
        assert!(targets.valid());
        send(io::sink(), &Request::Activate(targets.clone())).unwrap();
        targets.hints.push("extra".into());
        assert!(!targets.valid());
        targets.hints = vec!["x".repeat(129)];
        assert!(!targets.valid());
    }

    #[test]
    fn bounded_commands() {
        let (r, mut w) = UnixStream::pair().unwrap();
        let mut f = Frames::default();
        w.write_all(br#"{"type":"act"#).unwrap();
        assert!(
            f.receive::<Request>(r.as_raw_fd(), Instant::now())
                .unwrap()
                .is_none()
        );
        writeln!(w, "ivate\",\"app\":730}}").unwrap();
        send(&w, &Request::Stop).unwrap();
        assert!(matches!(
            f.receive(r.as_raw_fd(), Instant::now()),
            Ok(Some(Request::Activate(Targets { app: Some(730), .. })))
        ));
        assert!(matches!(
            f.receive(r.as_raw_fd(), Instant::now()),
            Ok(Some(Request::Stop))
        ));
        w.write_all(&vec![b'a'; MAX_FRAME]).unwrap();
        assert!(f.receive::<Request>(r.as_raw_fd(), Instant::now()).is_err());
    }
}
