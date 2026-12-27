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
    }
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
