//! IPv4 TPROXY sockets for the isolated worker. Only Linux supplies the
//! original endpoints. The Wine loader independently resolves the owner.
use super::ProcessBridge;
use socket2::{Domain, SockRef, Socket, Type};
use std::{
    io,
    mem::{size_of, zeroed},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket},
    os::fd::AsRawFd,
};

pub struct ProcessIngress {
    tcp: TcpListener,
    udp: UdpSocket,
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct DatagramFlow {
    pub(super) source: SocketAddrV4,
    pub(super) target: SocketAddrV4,
}

impl DatagramFlow {
    pub(super) fn return_socket(self) -> io::Result<UdpSocket> {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
        socket.set_ip_transparent_v4(true)?;
        socket.set_reuse_address(true)?;
        socket.bind(&self.target.into())?;
        // A connected return socket would capture the next game packet before TPROXY.
        Ok(socket.into())
    }
}

impl ProcessIngress {
    pub fn bind(port: u16) -> io::Result<Self> {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
        SockRef::from(&tcp).set_ip_transparent_v4(true)?;
        let udp = UdpSocket::bind(tcp.local_addr()?)?;
        SockRef::from(&udp).set_ip_transparent_v4(true)?;
        let enabled: libc::c_int = 1;
        // SAFETY: the live socket receives a single integer option.
        if unsafe {
            libc::setsockopt(
                udp.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_RECVORIGDSTADDR,
                (&enabled as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as _,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { tcp, udp })
    }

    pub fn set_read_timeout(&self, timeout: Option<std::time::Duration>) -> io::Result<()> {
        self.udp.set_read_timeout(timeout)
    }

    pub fn accept(&self, engine: &mut ProcessBridge) -> io::Result<(TcpStream, TcpStream)> {
        let (client, source) = self.tcp.accept()?;
        let (SocketAddr::V4(source), SocketAddr::V4(target)) = (source, client.local_addr()?)
        else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let upstream = engine.tcp(source, target)?;
        Ok((client, upstream))
    }

    pub fn receive(&self, data: &mut [u8]) -> io::Result<(usize, DatagramFlow)> {
        let mut control = [0usize; 8];
        let mut iov = libc::iovec {
            iov_base: data.as_mut_ptr().cast(),
            iov_len: data.len(),
        };
        // SAFETY: plain C socket structures permit an all-zero representation.
        let (mut peer, mut msg): (libc::sockaddr_in, libc::msghdr) = unsafe { zeroed() };
        msg.msg_name = (&mut peer as *mut libc::sockaddr_in).cast();
        msg.msg_namelen = size_of::<libc::sockaddr_in>() as _;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = size_of_val(&control);
        // SAFETY: all buffers described by msg are writable and live until return.
        let n = unsafe { libc::recvmsg(self.udp.as_raw_fd(), &mut msg, 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let invalid =
            || io::Error::new(io::ErrorKind::InvalidData, "UDP 数据报不完整或缺少原始目标");
        if msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0
            || msg.msg_namelen as usize != size_of::<libc::sockaddr_in>()
        {
            return Err(invalid());
        }
        let address = |raw: libc::sockaddr_in| {
            if raw.sin_family as i32 != libc::AF_INET || raw.sin_port == 0 {
                return Err(invalid());
            }
            Ok(SocketAddrV4::new(
                Ipv4Addr::from(raw.sin_addr.s_addr.to_ne_bytes()),
                u16::from_be(raw.sin_port),
            ))
        };
        // SAFETY: the kernel wrote a complete ancillary record to an aligned
        // buffer. IP_RECVORIGDSTADDR is the only ancillary option enabled.
        let original = unsafe {
            let header = libc::CMSG_FIRSTHDR(&msg);
            if header.is_null()
                || (*header).cmsg_level != libc::IPPROTO_IP
                || (*header).cmsg_type != libc::IP_ORIGDSTADDR
                || (*header).cmsg_len > msg.msg_controllen
                || (*header).cmsg_len
                    != libc::CMSG_LEN(size_of::<libc::sockaddr_in>() as _) as usize
            {
                return Err(invalid());
            }
            libc::CMSG_DATA(header)
                .cast::<libc::sockaddr_in>()
                .read_unaligned()
        };
        Ok((
            n as usize,
            DatagramFlow {
                source: address(peer)?,
                target: address(original)?,
            },
        ))
    }
}
