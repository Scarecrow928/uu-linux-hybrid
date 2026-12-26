use super::{NodeKind, ProcessBridge, ProcessIngress, assert_older_profile_is_refreshed};
use crate::acceleration::Engine;
use crate::wine::runtime;
use std::{
    fs,
    io::{self, Read, Write},
    net::{SocketAddrV4, TcpListener, TcpStream, UdpSocket},
    path::PathBuf,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
const TEST: &str = "control::tests::ingress::transparent_process_ingress";

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
#[ignore = "requires UU_ENGINE_DIR, Wine, MinGW, nft and unprivileged user/network namespaces"]
fn transparent_process_ingress() -> Result {
    if let Some(parent) = std::env::var_os("UU_PROCESS_PARENT_NETNS") {
        assert_ne!(fs::read_link("/proc/self/ns/net")?.as_os_str(), parent);
        return worker();
    }
    let source = PathBuf::from(std::env::var_os("UU_ENGINE_DIR").ok_or("UU_ENGINE_DIR")?);
    let mut suffix = [0u8; 16];
    openssl::rand::rand_bytes(&mut suffix)?;
    let directory = std::env::temp_dir().join(format!(".process-ingress-{suffix:02x?}"));
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(&directory)?;
    let scratch = Scratch(directory);
    let (_lock, _) = runtime::stage_engine(&source, &scratch.0, Engine::LocalProxy)?;
    let game = scratch.0.join("game.exe");
    let worker = scratch.0.join("ingress.exe");
    for (source, output) in [("flow.c", &game), ("ingress.c", &worker)] {
        assert!(
            Command::new("i686-w64-mingw32-gcc")
                .args([
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    &format!("../../engine/tests/{source}"),
                    "-liphlpapi",
                    "-lws2_32",
                    "-o"
                ])
                .arg(output)
                .status()?
                .success()
        );
    }
    fs::copy(game, scratch.0.join("launcher.exe"))?;
    let server =
        PathBuf::from(std::env::var_os("UU_WINESERVER").unwrap_or_else(|| "wineserver".into()));
    let wine = std::env::var_os("UU_WINE").unwrap_or_else(|| "wine".into());
    let mut launch = Command::new("timeout");
    runtime::configure_environment(&mut launch, &scratch.0.join("prefix"), &server);
    let setup = r#"
            ip link set lo up
            ip addr add 192.0.2.2/32 dev lo
            ip addr add 192.0.2.3/32 dev lo
            ip addr add 192.0.2.33/32 dev lo
            gid=$(id -g)
            echo "$gid $gid" > /proc/sys/net/ipv4/ping_group_range
            nft add table ip test
            nft 'add chain ip test in { type filter hook prerouting priority mangle; }'
            nft add rule ip test in ip saddr 192.0.2.3 ip daddr 192.0.2.2 meta l4proto tcp tproxy to 127.0.0.1:37845
            nft add rule ip test in udp sport 20000 ip daddr 192.0.2.2 tproxy to 127.0.0.1:37845
            exec "$@"
        "#;
    let result = launch
        .current_dir(&scratch.0)
        .env(
            "UU_PROCESS_PARENT_NETNS",
            fs::read_link("/proc/self/ns/net")?,
        )
        .env("TEST_WINE", wine)
        .env(
            "WINEDLLOVERRIDES",
            "mscoree,mshtml,winedbg,winemenubuilder.exe=",
        )
        .args([
            "-k",
            "2s",
            "50s",
            "unshare",
            "--user",
            "--map-current-user",
            "--net",
            "--keep-caps",
        ])
        .args(["--", "sh", "-ec", setup, "process-test"])
        .arg(std::env::current_exe()?)
        .args([TEST, "--ignored", "--exact", "--nocapture"])
        .status();
    runtime::stop_server(&scratch.0.join("prefix"), &server)?;
    assert!(result?.success());
    Ok(())
}

fn wine(program: &str) -> Command {
    let mut cmd = Command::new("setpriv");
    cmd.args([
        "--bounding-set=-all",
        "--inh-caps=-all",
        "--ambient-caps=-all",
        "--",
    ])
    .arg(std::env::var_os("TEST_WINE").unwrap());
    cmd.arg(program);
    cmd
}

fn worker() -> Result {
    let start = || {
        let cmd = wine("./ingress.exe");
        let (grant, peer) = assert_older_profile_is_refreshed(true, NodeKind::Process).unwrap();
        ProcessBridge::launch(cmd, grant).map(|bridge| (bridge, peer))
    };
    // Occupy the default port before the DLL starts. Its actual listener
    // must be used, and only that listener may disappear on shutdown.
    let occupied = TcpListener::bind(("127.0.0.1", 1111))?;
    let ingress = ProcessIngress::bind(37845)?;
    ingress.set_read_timeout(Some(Duration::from_secs(3)))?;
    let native = UdpSocket::bind(("127.0.0.1", 0))?;
    let baseline = listeners()?;
    let (mut engine, mut peer) = start()?;
    assert_ne!(listeners()?, baseline);
    let local = TcpStream::connect(("127.0.0.1", 37845))?;
    assert_eq!(
        ingress.accept(&mut engine).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    drop(local);
    native.send_to(b"linux", ("127.0.0.1", 37845))?;
    let (_, flow) = ingress.receive(&mut [0; 8])?;
    assert!(matches!(engine.udp(flow), Err(e) if e.kind()==io::ErrorKind::NotFound));
    for (exe, case) in [
        ("./launcher.exe", "launcher"),
        ("./game.exe", "other-port"),
        ("./game.exe", "matched"),
    ] {
        exercise(&ingress, &mut engine, exe, case)?;
    }
    engine.stop()?;
    assert_eq!(peer.read(&mut [0])?, 0);
    assert_released(&baseline)?;
    // Simulate an unexpected termination and verify a clean restart.
    drop(start()?);
    assert_released(&baseline)?;
    let (mut engine, peer) = start()?;
    drop(peer);
    assert!(engine.maintain().is_err());
    drop(engine);
    assert_released(&baseline)?;
    assert!(TcpStream::connect(occupied.local_addr()?).is_ok());
    Ok(())
}

// Wine owns sockets in wineserver, which can outlive the Unix loader.
// Compare the complete isolated listener set, excluding TCP TIME_WAIT.
fn listeners() -> io::Result<Vec<String>> {
    let mut result = Vec::new();
    for (protocol, state) in [("tcp", "0A"), ("udp", "07")] {
        for line in fs::read_to_string(format!("/proc/net/{protocol}"))?
            .lines()
            .skip(1)
        {
            let mut fields = line.split_whitespace();
            let Some(address) = fields.nth(1) else {
                continue;
            };
            if fields.nth(1) == Some(state) {
                result.push(format!("{protocol} {address}"));
            }
        }
    }
    result.sort();
    Ok(result)
}

fn assert_released(baseline: &[String]) -> Result {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if listeners()? == baseline {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(listeners()?, baseline);
    Ok(())
}

fn exercise(ingress: &ProcessIngress, engine: &mut ProcessBridge, exe: &str, case: &str) -> Result {
    let other_port = case == "other-port";
    let target = SocketAddrV4::new("192.0.2.2".parse()?, if other_port { 25566 } else { 25565 });
    let node = ("192.0.2.33", 42000);
    let direct_tcp = TcpListener::bind(target)?;
    let direct_udp = UdpSocket::bind(target)?;
    let node_tcp = TcpListener::bind(node)?;
    let node_udp = UdpSocket::bind(node)?;
    for socket in [&direct_udp, &node_udp] {
        socket.set_read_timeout(Some(Duration::from_secs(4)))?;
    }
    let mut game = wine(exe).arg(case).stdin(Stdio::piped()).spawn()?;
    let mut input = game.stdin.take().unwrap();
    let (mut accepted, mut stream) = ingress.accept(engine)?;
    input.write_all(b"T")?;
    let mut data = [0; 3];
    accepted.read_exact(&mut data)?;
    assert_eq!(&data, b"tcp");
    stream.write_all(&data)?;
    let (n, flow) = ingress.receive(&mut data)?;
    assert_eq!(&data[..n], b"\xff\xffu");
    let mut association = engine.udp(flow)?;
    association.send(&data)?;
    let (silent_tcp, silent_udp) = if case == "matched" {
        let mut frame = [0; 2048];
        assert!(node_tcp.accept()?.0.read(&mut frame)? > 0);
        assert!(node_udp.recv(&mut frame)? > 0);
        (direct_tcp, direct_udp)
    } else {
        let mut peer = direct_tcp.accept()?.0;
        peer.read_exact(&mut data)?;
        assert_eq!(&data, b"tcp");
        peer.write_all(&data)?;
        stream.read_exact(&mut data)?;
        accepted.write_all(&data)?;
        let (n, peer) = direct_udp.recv_from(&mut data)?;
        assert_eq!(&data[..n], b"\xff\xffu");
        direct_udp.send_to(&data, peer)?;
        drop(direct_udp);
        assert_eq!(association.forward_reply(&mut [0; 65536])?, 3);
        let (n, next) = ingress.receive(&mut data)?;
        assert!(next == flow);
        assert_eq!(&data[..n], b"two");
        (node_tcp, node_udp)
    };
    input.write_all(b"Q")?;
    let status = game.wait()?;
    assert!(status.success(), "{case} {status}");
    silent_tcp.set_nonblocking(true)?;
    silent_udp.set_nonblocking(true)?;
    assert_eq!(
        silent_tcp.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        silent_udp.recv(&mut data).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    Ok(())
}
