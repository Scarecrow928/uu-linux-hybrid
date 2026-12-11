use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream},
    os::unix::ffi::OsStrExt,
    process::Command,
    thread,
    time::{Duration, Instant},
};

use openssl::{
    asn1::Asn1Time,
    hash::MessageDigest,
    pkey::PKey,
    rsa::Rsa,
    ssl::{SslConnector, SslMethod},
    x509::{X509, X509NameBuilder, extension::SubjectAlternativeName},
};
use serde_json::json;
use uu_linux_hybrid::acceleration::{Engine, HttpsRules};

use crate::wine::Client;

const HOST: &str = "fixture.invalid";
const ORIGIN: &str = "127.0.0.2";
const MARKER: &str = "uu-linux-hybrid-fixture-origin";
const TARGET: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 443));

pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    let namespace = fs::read_link("/proc/self/ns/net")?;
    let status = Command::new("timeout")
        .args([
            "-k",
            "3s",
            "40s",
            "unshare",
            "--user",
            "--map-root-user",
            "--net",
            "--",
        ])
        .arg(std::env::current_exe()?)
        .arg("--https-engine-fixture")
        .arg(namespace)
        .status()?;
    if !status.success() {
        return Err(format!("隔离 HTTPS 引擎自检失败（{status}）").into());
    }
    Ok(())
}

pub fn in_namespace(parent: &std::ffi::OsStr) -> Result<(), Box<dyn std::error::Error>> {
    let namespace = fs::read_link("/proc/self/ns/net")?;
    if !parent.as_bytes().starts_with(b"net:[") || namespace.as_os_str() == parent {
        return Err("HTTPS 引擎自检需要独立网络命名空间".into());
    }
    if !Command::new("ip")
        .args(["link", "set", "lo", "up"])
        .status()?
        .success()
    {
        return Err("无法启用自检命名空间的回环接口".into());
    }

    let cert_key = PKey::from_rsa(Rsa::generate(2048)?)?;
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_text("CN", HOST)?;
    let name = name.build();
    let mut cert = X509::builder()?;
    cert.set_version(2)?;
    cert.set_subject_name(&name)?;
    cert.set_issuer_name(&name)?;
    cert.set_pubkey(&cert_key)?;
    cert.set_not_before(Asn1Time::days_from_now(0)?.as_ref())?;
    cert.set_not_after(Asn1Time::days_from_now(1)?.as_ref())?;
    let sans = SubjectAlternativeName::new()
        .dns(HOST)
        .build(&cert.x509v3_context(None, None))?;
    cert.append_extension(sans)?;
    cert.sign(&cert_key, MessageDigest::sha256())?;
    let cert = cert.build();

    let listener = TcpListener::bind((ORIGIN, 80))?;
    let backend = thread::spawn(move || respond(listener));
    let rule = json!({
        "mode": "process",
        "backend_use_https": false,
        "proxy_hosts": [{
            "host": HOST,
            "bind_ip": "127.0.0.1",
            "to_host": ORIGIN,
            "is_http": false,
            "is_https": true,
            "cert": String::from_utf8(cert.to_pem()?)?,
            "key": String::from_utf8(cert_key.rsa()?.private_key_to_pem()?)?
        }]
    });
    let mut game = json!({
        "cdn_config": [{"id": "65e569a9b565b46d219de2ee", "domain": ORIGIN, "key": "fixture-only"}],
        "cdn_https_config_list": [rule.to_string()],
    });
    game["cdn_acc_disable"] = 1.into();
    if HttpsRules::from_game(&game).is_some() {
        return Err("HTTPS 引擎未遵循配置禁用标志".into());
    }
    game["cdn_acc_disable"] = 0.into();
    let rules = HttpsRules::from_game(&game).ok_or("无法读取 HTTPS 测试配置")?;
    if !rules.supports(Engine::LocalProxy) || rules.supports(Engine::Tun2Proxy) {
        return Err("HTTPS 引擎模式筛选与测试配置不一致".into());
    }
    let startup = [("acc_configs".into(), rules.configs.into())]
        .into_iter()
        .collect();
    let mut helper = Client::new()?.start_https(&rules.cdn.into(), startup, 0)?;
    let deadline = Instant::now() + Duration::from_secs(25);
    let socket = loop {
        if !helper.running()? {
            return Err("HTTPS 引擎在开始监听前退出".into());
        }
        if let Ok(socket) = TcpStream::connect_timeout(&TARGET, Duration::from_millis(100)) {
            break socket;
        }
        if Instant::now() >= deadline {
            return Err("等待 HTTPS 引擎监听超时".into());
        }
        thread::sleep(Duration::from_millis(50));
    };
    socket.set_read_timeout(Some(Duration::from_secs(4)))?;
    socket.set_write_timeout(Some(Duration::from_secs(4)))?;
    let mut connector = SslConnector::builder(SslMethod::tls())?;
    connector.cert_store_mut().add_cert(cert)?;
    let mut stream = connector.build().connect(HOST, socket)?;
    write!(
        stream,
        "GET /fixture HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n"
    )?;
    let mut response = String::new();
    stream.take(8_192).read_to_string(&mut response)?;
    backend.join().map_err(|_| "测试源站异常退出")??;
    if !response.starts_with("HTTP/1.1 200 ") || !response.contains(MARKER) {
        return Err("测试响应未通过官方 HTTPS 引擎转发".into());
    }
    helper.stop()?;
    if TcpStream::connect_timeout(&TARGET, Duration::from_millis(100)).is_ok() {
        return Err("官方 HTTPS 引擎停止后仍在监听".into());
    }
    println!("官方 HTTPS 引擎自检通过。TLS 域名验证、源站转发和停止均已核对。");
    Ok(())
}

fn respond(listener: TcpListener) -> io::Result<()> {
    let (stream, _) = listener.accept()?;
    stream.set_read_timeout(Some(Duration::from_secs(4)))?;
    stream.set_write_timeout(Some(Duration::from_secs(4)))?;
    let mut reader = BufReader::new(stream);
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Err(io::Error::other("官方引擎提前断开测试源站"));
        }
        if line == "\r\n" {
            break;
        }
    }
    write!(
        reader.get_mut(),
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{MARKER}",
        MARKER.len()
    )
}
