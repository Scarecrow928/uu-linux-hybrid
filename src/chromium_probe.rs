use std::{
    io::{self, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    os::unix::process::CommandExt,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use serde_json::{Value, json};

use crate::{steam_probe::HOST, tun};

pub fn start(address: &str) -> io::Result<Child> {
    Command::new("setpriv")
        .args(["--inh-caps=-all", "--ambient-caps=-all"])
        .arg(std::env::current_exe()?)
        .args(["--steam-chromium-worker", address])
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .process_group(0)
        .stdout(Stdio::piped())
        .spawn()
}

pub struct HostBrowser {
    child: Child,
    output: std::io::BufReader<std::process::ChildStdout>,
}

impl HostBrowser {
    pub fn start() -> io::Result<Self> {
        use std::io::BufRead;
        let mut child = Command::new("setpriv")
            .args(["--inh-caps=-all", "--ambient-caps=-all"])
            .arg(std::env::current_exe()?)
            .arg("--steam-chromium-host-worker")
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("http_proxy")
            .env_remove("https_proxy")
            .env_remove("all_proxy")
            .env_remove("HTTP_PROXY")
            .env_remove("HTTPS_PROXY")
            .env_remove("ALL_PROXY")
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut browser = Self {
            output: std::io::BufReader::new(child.stdout.take().unwrap()),
            child,
        };
        let mut ready = String::new();
        browser.output.read_line(&mut ready)?;
        if ready.trim() != "browser_ready" {
            return Err(io::Error::other("无头 Chromium 未进入等待状态"));
        }
        Ok(browser)
    }

    pub fn visit(&mut self) -> io::Result<()> {
        writeln!(self.child.stdin.take().unwrap(), "visit")?;
        io::copy(&mut self.output, &mut io::stdout().lock())?;
        if !self.child.wait()?.success() {
            return Err(io::Error::other("Chromium 默认网络配置验收未通过"));
        }
        Ok(())
    }
}

impl Drop for HostBrowser {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            unsafe { libc::kill(-(self.child.id() as i32), libc::SIGKILL) };
            let _ = self.child.wait();
        }
    }
}

pub fn run(address: Option<Ipv4Addr>) -> Result<(), Box<dyn std::error::Error>> {
    tun::require_isolation()?;
    let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
        .local_addr()?
        .port();
    let mut driver = Command::new("chromedriver")
        .arg(format!("--port={port}"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()?;
    let result = inspect_page(port, address);
    let _ = driver.kill();
    let _ = driver.wait();
    let (status, size) = result?;
    println!("无头 Chromium 已渲染 Steam 社区首页，HTTPS {status}，页面正文 {size} 字符");
    Ok(())
}

fn inspect_page(port: u16, address: Option<Ipv4Addr>) -> io::Result<(u64, u64)> {
    let deadline = Instant::now() + Duration::from_secs(3);
    while TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err() {
        if Instant::now() >= deadline {
            return Err(io::Error::other("ChromeDriver 未启动"));
        }
        thread::sleep(Duration::from_millis(50));
    }
    let mut args = vec![
        "--headless".to_owned(),
        "--disable-background-networking".to_owned(),
        "--lang=en-US".to_owned(),
    ];
    if let Some(address) = address {
        args.extend([
            "--disable-quic".into(),
            "--no-proxy-server".into(),
            format!("--host-resolver-rules=MAP {HOST} {address}, MAP * ~NOTFOUND"),
        ]);
    }
    let session = request(
        port,
        "POST",
        "/session",
        json!({
            "capabilities": {
                "alwaysMatch": {
                    "browserName": "chrome",
                    "acceptInsecureCerts": false,
                    "pageLoadStrategy": "none",
                    "goog:chromeOptions": {
                        "args": args
                    }
                }
            }
        }),
    )?;
    let id = session["sessionId"]
        .as_str()
        .filter(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        .ok_or_else(|| io::Error::other("ChromeDriver 未返回会话 ID"))?;
    let path = format!("/session/{id}");
    let result = (|| {
        if address.is_none() {
            println!("browser_ready");
            if crate::steam_probe::read_command(&mut io::stdin().lock())? != "visit" {
                return Err(io::Error::other("未收到 Chromium 测试请求"));
            }
        }
        read_page(port, &path)
    })();
    let _ = request(port, "DELETE", &path, Value::Null);
    result
}

fn read_page(port: u16, session: &str) -> io::Result<(u64, u64)> {
    request(
        port,
        "POST",
        &format!("{session}/url"),
        json!({"url": format!("https://{HOST}/")}),
    )?;
    let script = r#"
        const nav = performance.getEntriesByType('navigation')[0];
        return {
            url: location.origin,
            status: nav?.responseStatus,
            length: document.body?.innerText.length,
            header: document.getElementById('global_header') !== null
        };
    "#;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let page = request(
            port,
            "POST",
            &format!("{session}/execute/sync"),
            json!({"script": script, "args": []}),
        )?;
        let status = page["status"].as_u64().unwrap_or(0);
        let size = page["length"].as_u64().unwrap_or(0);
        if page["url"] == format!("https://{HOST}")
            && (200..300).contains(&status)
            && size > 0
            && page["header"] == true
        {
            return Ok((status, size));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::other(format!(
                "无头 Chromium 未渲染 Steam 社区首页（HTTP {status:03}，正文 {size} 字符）"
            )));
        }
        thread::sleep(Duration::from_millis(200));
    }
}

fn request(port: u16, method: &str, path: &str, body: Value) -> io::Result<Value> {
    let mut command = Command::new("curl");
    command.args([
        "-q",
        "--noproxy",
        "*",
        "--silent",
        "--show-error",
        "--max-time",
        "6",
        "-X",
        method,
    ]);
    if !body.is_null() {
        command.args([
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
        ]);
    }
    let mut child = command
        .arg(format!("http://127.0.0.1:{port}{path}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let input = child.stdin.take().unwrap();
    let written = if body.is_null() {
        Ok(())
    } else {
        let mut input = input;
        input.write_all(body.to_string().as_bytes())
    };
    let output = child.wait_with_output()?;
    written?;
    if !output.status.success() {
        return Err(io::Error::other("ChromeDriver 本地请求失败"));
    }
    let payload: Value = serde_json::from_slice(&output.stdout)?;
    let value = payload
        .get("value")
        .ok_or_else(|| io::Error::other("ChromeDriver 应答格式无效"))?;
    if let Some(error) = value["error"].as_str() {
        return Err(io::Error::other(format!(
            "ChromeDriver {path} 返回 {error}"
        )));
    }
    Ok(value.clone())
}
