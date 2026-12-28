use std::{
    env, fs, io,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::OnceLock,
};

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Ingress {
    Auto,
    Required,
    Disabled,
}

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CredentialBackend {
    #[default]
    Systemd,
    File,
    Disabled,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FileConfig {
    listen: Option<SocketAddr>,
    lan_test: Option<bool>,
    host_ingress: Option<Ingress>,
    host_gid: Option<u32>,
    state_dir: Option<PathBuf>,
    components_dir: Option<PathBuf>,
    cache_dir: Option<PathBuf>,
    install_temp_dir: Option<PathBuf>,
    wine: Option<PathBuf>,
    wineserver: Option<PathBuf>,
    engine_dir: Option<PathBuf>,
    engine_build: Option<i32>,
    credential_path: Option<PathBuf>,
    credential_backend: Option<CredentialBackend>,
    credential_key_path: Option<PathBuf>,
    web_password_file: Option<PathBuf>,
}

pub struct Config {
    pub container_root: Option<PathBuf>,
    pub listen: SocketAddr,
    pub lan_test: bool,
    pub components_dir: PathBuf,
    pub state_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub install_temp_dir: PathBuf,
    pub wine: PathBuf,
    pub wineserver: PathBuf,
    pub engine_dir: Option<PathBuf>,
    pub engine_build: Option<i32>,
    pub credential_path: PathBuf,
    pub credential_backend: CredentialBackend,
    pub credential_key_path: Option<PathBuf>,
    pub web_password_file: Option<PathBuf>,
    pub ingress: Ingress,
    pub host_gid: Option<u32>,
}

pub fn get() -> io::Result<&'static Config> {
    static CONFIG: OnceLock<Result<Config, String>> = OnceLock::new();
    CONFIG
        .get_or_init(|| Config::load().map_err(|error| error.to_string()))
        .as_ref()
        .map_err(|reason| io::Error::other(reason.clone()))
}

pub(crate) fn xdg(key: &str, suffix: &str) -> Option<PathBuf> {
    env::var_os(key)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| p.join(suffix))
        })
}

impl Config {
    fn load() -> io::Result<Self> {
        let cwd = env::current_dir()?;
        let container_root = env::var_os("UU_CONTAINER_ROOT").map(PathBuf::from);
        if container_root
            .as_ref()
            .is_some_and(|p| !p.is_absolute() || p.parent().is_none())
        {
            return Err(io::Error::other("容器数据目录必须是独立的绝对路径"));
        }
        let container = |name: &str| container_root.as_ref().map(|p| p.join(name));
        let explicit = env::var_os("UU_CONFIG").map(|p| cwd.join(p));
        let config = explicit
            .clone()
            .or_else(|| container("config.toml"))
            .or_else(|| {
                xdg("XDG_CONFIG_HOME", ".config")
                    .map(|path| path.join("uu-linux-hybrid/config.toml"))
            });
        let file = match config.as_deref().map(fs::read_to_string) {
            Some(Ok(contents)) => toml::from_str::<FileConfig>(&contents).map_err(|error| {
                // TOML's Display includes the source line and sometimes the value.
                let location = error
                    .span()
                    .map(|span| {
                        let line = contents.as_bytes()[..span.start]
                            .iter()
                            .filter(|&&b| b == b'\n')
                            .count()
                            + 1;
                        format!("（第 {line} 行）")
                    })
                    .unwrap_or_default();
                io::Error::other(format!("配置文件格式错误{location}，请检查选项名称和值。"))
            })?,
            Some(Err(error)) if explicit.is_some() || error.kind() != io::ErrorKind::NotFound => {
                return Err(error);
            }
            _ => FileConfig::default(),
        };
        let base = config.as_deref().and_then(Path::parent).unwrap_or(&cwd);
        let path = |key: &str, file: Option<PathBuf>| {
            env::var_os(key)
                .map(|value| cwd.join(value))
                .or_else(|| file.map(|value| base.join(value)))
        };
        let required = |path: Option<PathBuf>, key| {
            path.ok_or_else(|| io::Error::other(format!("未设置 {key}，也无法定位用户目录")))
        };
        let executable = |key: &str, file: Option<PathBuf>| {
            let resolve = |root: &Path, value: PathBuf| {
                if value.components().count() == 1
                    && !value.is_absolute()
                    && value.parent() == Some(Path::new(""))
                {
                    value
                } else {
                    root.join(value)
                }
            };
            env::var_os(key)
                .map(|value| resolve(&cwd, value.into()))
                .or_else(|| file.map(|value| resolve(base, value)))
        };

        let lan_test = switch("UU_LAN_TEST")?.or(file.lan_test).unwrap_or(false);
        // Compose passes an empty string when the optional override is unset.
        let listen = if env::var_os("UU_LISTEN").is_some_and(|s| s.is_empty()) {
            None
        } else {
            parse_env("UU_LISTEN")?
        }
        .or(file.listen)
        .unwrap_or(SocketAddr::from((
            if lan_test {
                [0, 0, 0, 0]
            } else {
                [127, 0, 0, 1]
            },
            8787,
        )));
        if listen.port() == 0 {
            return Err(io::Error::other("网页监听端口不能为 0"));
        }
        let wine = executable("UU_WINE", file.wine).unwrap_or_else(|| "wine".into());
        let wineserver = executable("UU_WINESERVER", file.wineserver).unwrap_or_else(|| {
            if wine.is_absolute() {
                wine.with_file_name("wineserver")
            } else {
                "wineserver".into()
            }
        });
        let resolve_command = |command: PathBuf| {
            if command.is_absolute() {
                command
            } else {
                env::var_os("PATH")
                    .and_then(|path| {
                        use std::os::unix::fs::PermissionsExt;
                        env::split_paths(&path)
                            .map(|dir| cwd.join(dir).join(&command))
                            .find(|candidate| {
                                candidate.metadata().is_ok_and(|info| {
                                    info.is_file() && info.permissions().mode() & 0o111 != 0
                                })
                            })
                    })
                    .unwrap_or(command)
            }
        };
        let cache_dir = required(
            path("UU_CACHE_DIR", file.cache_dir)
                .or_else(|| container("cache"))
                .or_else(|| xdg("XDG_CACHE_HOME", ".cache").map(|p| p.join("uu-linux-hybrid"))),
            "UU_CACHE_DIR",
        )?;
        let credential_backend = match env::var("UU_CREDENTIAL_BACKEND").as_deref() {
            Ok("systemd") => CredentialBackend::Systemd,
            Ok("file") => CredentialBackend::File,
            Ok("disabled") => CredentialBackend::Disabled,
            Err(env::VarError::NotPresent) => {
                file.credential_backend
                    .unwrap_or(if container_root.is_some() {
                        CredentialBackend::File
                    } else {
                        CredentialBackend::Systemd
                    })
            }
            _ => return Err(io::Error::other("UU_CREDENTIAL_BACKEND 配置无效")),
        };
        let credential_key_path = path("UU_CREDENTIAL_KEY_PATH", file.credential_key_path)
            .or_else(|| container("account.key"));
        if matches!(credential_backend, CredentialBackend::File) && credential_key_path.is_none() {
            return Err(io::Error::other("文件凭据后端需要指定密钥文件路径"));
        }
        let credential_filename = match credential_backend {
            CredentialBackend::File => "account.file.cred",
            _ => "account.cred",
        };
        let state_dir = required(
            path("UU_STATE_DIR", file.state_dir)
                .or_else(|| container("state"))
                .or_else(|| {
                    xdg("XDG_STATE_HOME", ".local/state").map(|p| p.join("uu-linux-hybrid"))
                }),
            "UU_STATE_DIR",
        )?;
        let credential_path = path("UU_CREDENTIAL_PATH", file.credential_path)
            .unwrap_or_else(|| state_dir.join(credential_filename));
        let web_password_file = path("UU_WEB_PASSWORD_FILE", file.web_password_file);
        let recent = state_dir.join(crate::recent::FILE_NAME);
        let pending = state_dir.join(crate::recent::TEMP_NAME);
        let files = [
            config.as_ref(),
            Some(&recent),
            Some(&pending),
            (!matches!(credential_backend, CredentialBackend::Disabled))
                .then_some(&credential_path),
            credential_key_path
                .as_ref()
                .filter(|_| matches!(credential_backend, CredentialBackend::File)),
            web_password_file.as_ref(),
        ];
        separate_files(files.into_iter().flatten())?;
        Ok(Self {
            listen,
            lan_test: lan_test || !listen.ip().is_loopback(),
            components_dir: required(
                path("UU_COMPONENTS_DIR", file.components_dir)
                    .or_else(|| container("components"))
                    .or_else(|| {
                        xdg("XDG_DATA_HOME", ".local/share")
                            .map(|p| p.join("uu-linux-hybrid/components"))
                    }),
                "UU_COMPONENTS_DIR",
            )?,
            install_temp_dir: path("UU_INSTALL_TEMP_DIR", file.install_temp_dir).unwrap_or_else(
                || {
                    if container_root.is_some() {
                        "/tmp/uu-linux-hybrid-runtime/install".into()
                    } else {
                        env::temp_dir()
                            .join(format!("uu-linux-hybrid-{}", unsafe { libc::geteuid() }))
                    }
                },
            ),
            cache_dir,
            wine: resolve_command(wine),
            wineserver: resolve_command(wineserver),
            engine_dir: path("UU_ENGINE_DIR", file.engine_dir),
            engine_build: parse_env("UU_ENGINE_BUILD")?.or(file.engine_build),
            credential_path,
            state_dir,
            credential_backend,
            credential_key_path,
            web_password_file,
            ingress: match switch("UU_HOST_INGRESS")? {
                Some(false) => Ingress::Disabled,
                Some(true) => Ingress::Required,
                None => file.host_ingress.unwrap_or(if container_root.is_some() {
                    Ingress::Required
                } else {
                    Ingress::Auto
                }),
            },
            host_gid: parse_env("UU_HOST_GID")?
                .or(file.host_gid)
                .or_else(|| container_root.as_ref().map(|_| unsafe { libc::getegid() })),
            container_root,
        })
    }
}

fn switch(name: &str) -> io::Result<Option<bool>> {
    match env::var(name).as_deref() {
        Ok("0") => Ok(Some(false)),
        Ok("1") => Ok(Some(true)),
        Err(env::VarError::NotPresent) => Ok(None),
        _ => Err(io::Error::other(format!("{name} 只接受 0 或 1"))),
    }
}

fn parse_env<T: std::str::FromStr>(name: &str) -> io::Result<Option<T>> {
    match env::var(name) {
        Ok(value) => value
            .parse()
            .map(Some)
            .map_err(|_| io::Error::other(format!("{name} 配置无效"))),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(io::Error::other(error)),
    }
}

// Resolve the parent directory even if the destination doesn't exist yet.
// A fresh volume may still be missing the directories before a "..".
fn destination(path: &Path) -> PathBuf {
    let mut name = PathBuf::new();
    for part in path.components() {
        if part == std::path::Component::ParentDir {
            name = name.canonicalize().unwrap_or(name);
            name.pop();
        } else {
            name.push(part);
        }
    }
    if let (Some(parent), Some(file)) = (name.parent(), name.file_name())
        && let Ok(dir) = parent.canonicalize()
    {
        return dir.join(file);
    }
    name
}

// Session and recent-game writes replace their destinations. Logout unlinks the session.
fn separate_files<'a>(paths: impl IntoIterator<Item = &'a PathBuf>) -> io::Result<()> {
    use std::{collections::HashSet, os::unix::fs::MetadataExt};
    let mut names = HashSet::new();
    let mut inodes = HashSet::new();
    for path in paths {
        let duplicate = path
            .metadata()
            .is_ok_and(|m| !inodes.insert((m.dev(), m.ino())));
        if !names.insert(destination(path)) || duplicate {
            return Err(io::Error::other(
                "配置、最近游戏、账号凭据、密钥和网页管理密码不能共用文件",
            ));
        }
    }
    Ok(())
}

#[test]
fn secrets_must_be_separate_from_the_session_file() {
    let root = crate::components::test_scratch("secret-paths");
    let secret = root.0.join("key");
    let session = root.0.join("session");
    assert!(separate_files([&secret, &secret]).is_err());
    let link = root.0.join("dir");
    std::os::unix::fs::symlink(&root.0, &link).unwrap();
    assert!(separate_files([&secret, &link.join("key")]).is_err());
    fs::write(&secret, b"fixture").unwrap();
    separate_files([&session, &secret]).unwrap();
    let alias = root.0.join("alias");
    fs::hard_link(&secret, &alias).unwrap();
    assert!(separate_files([&session, &secret, &alias]).is_err());
    std::os::unix::fs::symlink(&secret, &session).unwrap();
    assert!(separate_files([&session, &secret]).is_err());
}
