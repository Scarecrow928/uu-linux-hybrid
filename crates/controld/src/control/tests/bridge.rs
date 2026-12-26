//! Private Linux ↔ Wine ingress. The source must come from the intercepted
//! socket and both endpoints must belong to the isolated worker's namespace.
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpStream, UdpSocket},
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::net::UnixStream,
    },
    process::{Child, Command},
    time::{Duration, Instant},
};

use super::{DatagramFlow, ProcessGrant};

const IO_TIMEOUT: Duration = Duration::from_secs(3);
const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
// With the negotiated UDP options the DLL adds two bytes after the endpoint.
const UDP_HEADER: usize = 12;

pub struct ProcessBridge {
    child: Child,
    pipe: BufReader<UnixStream>,
    port: u16,
    control: super::NodeControl,
}

fn endpoint(address: SocketAddrV4) -> [u8; 6] {
    let mut wire = [0; 6];
    wire[..4].copy_from_slice(&address.ip().octets());
    wire[4..].copy_from_slice(&address.port().to_be_bytes());
    wire
}

impl ProcessBridge {
    /// Launch only after staging the verified DLL in a dedicated Wine prefix.
    pub fn launch(mut command: Command, grant: ProcessGrant) -> io::Result<Self> {
        let (client, worker) = UnixStream::pair()?;
        client.set_read_timeout(Some(Duration::from_secs(30)))?;
        client.set_write_timeout(Some(IO_TIMEOUT))?;
        let mut config = Vec::new();
        grant.write_config(&mut config)?;
        let child = command
            .stdin(OwnedFd::from(worker.try_clone()?))
            .stdout(OwnedFd::from(worker))
            .spawn()?;
        drop(command);
        let mut bridge = Self {
            child,
            pipe: BufReader::new(client),
            port: 0,
            control: grant.control,
        };
        let result = bridge.pipe.get_mut().write_all(&config);
        config.fill(0);
        result?;
        bridge.port = u16::try_from(bridge.status("process_port=")?)
            .ok()
            .filter(|p| (1..u16::MAX).contains(p))
            .ok_or_else(|| io::Error::other("进程引擎未返回有效端口"))?;
        bridge.pipe.get_mut().set_read_timeout(Some(IO_TIMEOUT))?;
        Ok(bridge)
    }

    /// Service the main link while idle as well as before accepting new flows.
    /// Loss of the authorization channel ends this engine instance.
    pub fn maintain(&mut self) -> io::Result<()> {
        let result = self.check_link();
        if result.is_err() {
            self.port = 0;
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        result
    }

    fn check_link(&mut self) -> io::Result<()> {
        if self.child.try_wait()?.is_some() || self.port == 0 {
            return Err(io::Error::other("进程引擎已退出"));
        }
        let mut fd = libc::pollfd {
            fd: self.control.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: fd describes one live control socket and one writable pollfd.
        let ready = unsafe { libc::poll(&mut fd, 1, 0) };
        if ready < 0 {
            return Err(io::Error::last_os_error());
        }
        if ready > 0 {
            self.control.read_updates()?;
        }
        self.control.heartbeat_if_due(Instant::now())
    }

    fn status(&mut self, marker: &str) -> io::Result<u32> {
        let mut line = String::new();
        self.pipe.by_ref().take(64).read_line(&mut line)?;
        line.strip_suffix('\n')
            .and_then(|s| s.strip_prefix(marker))
            .and_then(|s| s.trim_end().parse().ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "进程引擎响应无效"))
    }

    fn header(
        &mut self,
        op: u8,
        source: SocketAddrV4,
        target: SocketAddrV4,
    ) -> io::Result<[u8; 22]> {
        let mut request = [op; 13];
        request[1..7].copy_from_slice(&endpoint(source));
        request[7..].copy_from_slice(&endpoint(target));
        self.maintain()?;
        // Losing synchronization must never associate the next flow with a stale reply.
        let port = std::mem::take(&mut self.port);
        self.pipe.get_mut().write_all(&request)?;
        let owner = self.status("owner=")?;
        self.port = port;
        if owner == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "无法确认套接字所属的 Wine 进程",
            ));
        }
        let mut header = [0; 22];
        header[8..12].copy_from_slice(&owner.to_le_bytes());
        header[16..].copy_from_slice(&request[7..]);
        Ok(header)
    }

    pub(super) fn tcp(
        &mut self,
        source: SocketAddrV4,
        target: SocketAddrV4,
    ) -> io::Result<TcpStream> {
        let header = self.header(b'T', source, target)?;
        let mut socket = TcpStream::connect_timeout(&(LOCAL, self.port).into(), IO_TIMEOUT)?;
        socket.set_write_timeout(Some(IO_TIMEOUT))?;
        socket.write_all(&header)?;
        Ok(socket)
    }

    pub fn udp(&mut self, flow: DatagramFlow) -> io::Result<ProcessDatagram> {
        let header = self.header(b'U', flow.source, flow.target)?;
        let socket = UdpSocket::bind((LOCAL, 0))?;
        socket.connect((LOCAL, self.port))?;
        socket.set_read_timeout(Some(IO_TIMEOUT))?;
        Ok(ProcessDatagram {
            socket,
            header,
            flow,
            reply: None,
        })
    }

    pub fn stop(mut self) -> io::Result<()> {
        self.pipe.get_mut().write_all(b"Q")?;
        if self.status("stop_result=")? != 0 {
            return Err(io::Error::other("进程引擎停止失败"));
        }
        let deadline = Instant::now() + IO_TIMEOUT;
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait()? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(io::Error::other("进程引擎异常退出"))
                };
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Err(io::ErrorKind::TimedOut.into())
    }
}

impl Drop for ProcessBridge {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// One association per source and destination, discarded with the game flow.
pub struct ProcessDatagram {
    socket: UdpSocket,
    header: [u8; 22],
    flow: DatagramFlow,
    reply: Option<UdpSocket>,
}

impl ProcessDatagram {
    pub fn send(&self, data: &[u8]) -> io::Result<()> {
        if data.len() > 65507 - self.header.len() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let frame = [self.header.as_slice(), data].concat();
        self.socket.send(&frame)?;
        Ok(())
    }

    pub fn forward_reply(&mut self, buffer: &mut [u8; 65536]) -> io::Result<usize> {
        let count = self.socket.recv(buffer)?;
        if count < UDP_HEADER || buffer[4..10] != self.header[16..] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "进程引擎 UDP 回包来源不符",
            ));
        }
        if self.reply.is_none() {
            self.reply = Some(self.flow.return_socket()?);
        }
        self.reply
            .as_ref()
            .unwrap()
            .send_to(&buffer[UDP_HEADER..count], self.flow.source)
    }
}
