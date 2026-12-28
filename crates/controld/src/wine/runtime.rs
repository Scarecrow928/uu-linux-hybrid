//! Shared staging for a private, caller-owned Wine directory.
use super::abi;
use crate::acceleration::Engine;
use std::{
    fs::{self, File},
    io,
    path::Path,
    process::{Command, Stdio},
};

pub const COMPAT_LOCK: &str = "compat.lock";
pub const MODULES: &[&str] = &["uu_fp.dll", "uu_dp.dll", "msvcp140.dll", "vcruntime140.dll"];
pub const COMPAT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/compat.exe"));
pub const TUN_ADAPTER: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/uu-linux-hybrid-wintun.dll"));
pub fn stop_server(prefix: &Path, server: &Path) -> io::Result<()> {
    if !prefix.is_dir() {
        return Ok(());
    }
    let control = |operation| {
        Command::new("timeout")
            .args(["-k", "1s", "5s"])
            .arg(server)
            .arg(operation)
            .env("WINEPREFIX", prefix)
            .env_remove("WINEARCH")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
    };
    let _ = control("-k")?;
    if !control("-w")?.success() {
        return Err(io::Error::other("未能结束 Wine 服务"));
    }
    Ok(())
}

pub fn stage_engine(
    source: &Path,
    directory: &Path,
    engine: Engine,
) -> Result<(File, abi::Compatibility), String> {
    let lock = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(directory.join(COMPAT_LOCK))
        .map_err(|error| format!("无法打开引擎运行锁（{error}）"))?;
    lock.try_lock()
        .map_err(|error| format!("无法锁定引擎运行目录（{error}）"))?;
    let read = |module: &str| {
        fs::read(source.join(module)).map_err(|error| format!("读取 {module} 失败（{error}）"))
    };
    let image = read(engine.dll())?;
    let compatibility = abi::inspect(engine, &image)?;
    let write = |module: &str, data: &[u8]| {
        fs::write(directory.join(module), data)
            .map_err(|error| format!("写入 {module} 失败（{error}）"))
    };
    for &module in MODULES {
        write(module, &read(module)?)?;
    }
    write(engine.dll(), &image)?;
    Ok((lock, compatibility))
}

// Let the installed Wine select the prefix architecture, including pure WoW64.
pub fn configure_environment(command: &mut Command, prefix: &Path, server: &Path) {
    command
        .env_remove("WINEARCH")
        .env("WINESERVER", server)
        .env("WINEPREFIX", prefix)
        .env("WINEDEBUG", "-all")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY");
}
