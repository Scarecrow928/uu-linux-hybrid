use crate::{cache, components::Components, config, images, wine};
use std::{fs, io};

pub fn run(apply: bool) -> io::Result<()> {
    if unsafe { libc::geteuid() } == 0 {
        return Err(io::Error::other("请用普通用户清理个人数据"));
    }
    let cfg = config::get()?;
    let root = |key, suffix| {
        config::xdg(key, suffix)
            .map(|p| p.join("uu-linux-hybrid"))
            .ok_or_else(|| io::Error::other("无法确定个人数据目录"))
    };
    let data = root("XDG_DATA_HOME", ".local/share")?.join("components");
    let cache = root("XDG_CACHE_HOME", ".cache")?;
    let state = root("XDG_STATE_HOME", ".local/state")?;
    let file = root("XDG_CONFIG_HOME", ".config")?.join("config.toml");
    if cfg.components_dir != data
        || cfg.cache_dir != cache
        || cfg.state_dir != state
        || cfg.engine_dir.is_some()
        || std::env::var_os("UU_CONFIG").is_some()
        || ![state.join("account.cred"), state.join("account.file.cred")]
            .contains(&cfg.credential_path)
    {
        return Err(io::Error::other("发现自定义数据路径，请手动清理。"));
    }
    let wine_dir = cache.join("wine");
    let images_dir = cache.join("images");
    let files = [
        state.join(crate::recent::FILE_NAME),
        state.join("account.cred"),
        state.join("account.file.cred"),
        file,
    ];
    for path in [&data, &wine_dir, &images_dir].into_iter().chain(&files) {
        if !path.try_exists()? {
            continue;
        }
        if path.canonicalize()? != *path
            || [&cfg.credential_key_path, &cfg.web_password_file]
                .into_iter()
                .flatten()
                .any(|p| p.starts_with(path) || p.canonicalize().is_ok_and(|p| p.starts_with(path)))
        {
            return Err(io::Error::other(format!(
                "拒绝清理符号链接或包含外部密钥的路径 {}",
                path.display()
            )));
        }
        if !apply {
            println!(
                "  {}（约 {} KiB）",
                path.display(),
                cache::usage(path)? / 1024
            );
        }
    }
    if !apply {
        println!(
            "将永久删除上述位置的托管组件、Wine 环境、图片、配置和登录信息。Wine 前缀会整体删除，保留外部密钥。"
        );
        return Ok(());
    }
    wine::reset_cache(&wine_dir)?;
    images::clear(&images_dir)?;
    if data.try_exists()? {
        Components::configured()?.purge()?;
    }
    for path in &files {
        if path.is_file() {
            fs::remove_file(path)?;
        }
    }
    Ok(())
}
