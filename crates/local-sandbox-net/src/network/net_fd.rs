//! Inherited `AF_UNIX` `SOCK_DGRAM` socketpair allocation, validation, buffer sizing,
//! and runt-frame filtering.

use crate::error::{NetError, NetResult};
#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::net::UnixDatagram as StdUnixDatagram;
#[cfg(unix)]
use tokio::net::UnixDatagram as TokioUnixDatagram;

/// Minimum Ethernet frame length (14-byte Ethernet II header).
pub const ETHERNET_MIN_LEN: usize = 14;

/// Minimum `SO_SNDBUF` size requested on socketpair descriptors (`1 MiB`).
pub const NET_FD_MIN_SEND_BUF: usize = 1024 * 1024;

/// Target `SO_RCVBUF` size requested on socketpair descriptors (`4 MiB`).
pub const NET_FD_TARGET_RECV_BUF: usize = 4 * 1024 * 1024;

/// Fallback minimum `SO_RCVBUF` size requested on socketpair descriptors (`1 MiB`).
pub const NET_FD_MIN_RECV_BUF: usize = 1024 * 1024;

/// Allocates a connected `AF_UNIX` `SOCK_DGRAM` socketpair `(backend_fd, vm_fd)` and raises
/// socket send/receive buffers on both ends.
#[cfg(unix)]
pub fn allocate_network_socketpair() -> NetResult<(OwnedFd, OwnedFd)> {
    let (backend_sock, vm_sock) = StdUnixDatagram::pair().map_err(|err| {
        NetError::Backend(format!(
            "network_socketpair: failed to allocate AF_UNIX SOCK_DGRAM pair: {err}"
        ))
    })?;
    ensure_net_fd_buffers(backend_sock.as_fd());
    ensure_net_fd_buffers(vm_sock.as_fd());
    Ok((backend_sock.into(), vm_sock.into()))
}

/// Non-Unix stub returning [`NetError::Unsupported`].
#[cfg(not(unix))]
pub fn allocate_network_socketpair() -> NetResult<()> {
    Err(NetError::Unsupported("network_socketpair".to_string()))
}

/// Validates that `fd` is a connected `AF_UNIX` `SOCK_DGRAM` socket with raw fd `>= 3`.
#[cfg(unix)]
pub fn validate_net_fd(fd: BorrowedFd<'_>) -> NetResult<()> {
    use rustix::net::{getpeername, getsockname, sockopt, AddressFamily, SocketType};

    let raw = fd.as_raw_fd();
    if raw < 3 {
        return Err(NetError::InvalidInput(format!(
            "invalid net fd {raw}: must be >= 3"
        )));
    }
    let sotype = sockopt::socket_type(fd).map_err(|err| {
        NetError::InvalidInput(format!("inspect net fd {raw} socket type: {err}"))
    })?;
    if sotype != SocketType::DGRAM {
        return Err(NetError::InvalidInput(format!(
            "net fd {raw} has socket type {sotype:?}, want SOCK_DGRAM"
        )));
    }
    let local = getsockname(fd).map_err(|err| {
        NetError::InvalidInput(format!("inspect net fd {raw} local address: {err}"))
    })?;
    if local.address_family() != AddressFamily::UNIX {
        return Err(NetError::InvalidInput(format!(
            "net fd {raw} must be an AF_UNIX socket"
        )));
    }
    let peer = getpeername(fd).map_err(|err| {
        NetError::InvalidInput(format!(
            "inspect net fd {raw} peer address (must be a connected socketpair): {err}"
        ))
    })?;
    match peer {
        Some(addr) if addr.address_family() != AddressFamily::UNIX => Err(NetError::InvalidInput(
            format!("net fd {raw} peer must be an AF_UNIX socket"),
        )),
        // On macOS, rustix maps an unnamed connected AF_UNIX peer (e.g. socketpair) to
        // `Ok(None)` while unconnected sockets return `Err(ENOTCONN)` above.
        Some(_) | None => Ok(()),
    }
}

/// Best-effort raises `SO_SNDBUF >= 1 MiB` and `SO_RCVBUF` to `4 MiB` (falling back to
/// `1 MiB`) on `fd`.
#[cfg(unix)]
pub fn ensure_net_fd_buffers(fd: BorrowedFd<'_>) {
    use rustix::net::sockopt;

    let send_too_small =
        sockopt::socket_send_buffer_size(fd).map_or(true, |cur| cur < NET_FD_MIN_SEND_BUF);
    if send_too_small {
        let _ = sockopt::set_socket_send_buffer_size(fd, NET_FD_MIN_SEND_BUF);
    }

    let cur_recv = sockopt::socket_recv_buffer_size(fd);
    let recv_too_small = cur_recv
        .as_ref()
        .map_or(true, |&cur| cur < NET_FD_TARGET_RECV_BUF);
    if recv_too_small && sockopt::set_socket_recv_buffer_size(fd, NET_FD_TARGET_RECV_BUF).is_err() {
        let below_min = cur_recv.map_or(true, |cur| cur < NET_FD_MIN_RECV_BUF);
        if below_min {
            let _ = sockopt::set_socket_recv_buffer_size(fd, NET_FD_MIN_RECV_BUF);
        }
    }
}

/// Async raw-Ethernet `AF_UNIX` `SOCK_DGRAM` tap adapter dropping runt frames `< 14` bytes.
#[cfg(unix)]
#[derive(Debug)]
pub struct NetFdTap {
    socket: TokioUnixDatagram,
}

#[cfg(unix)]
impl NetFdTap {
    /// Validates `fd`, raises socket buffers, duplicates `fd` cleanly, and wraps it into an
    /// async [`NetFdTap`].
    pub fn from_owned_fd(fd: OwnedFd) -> NetResult<Self> {
        validate_net_fd(fd.as_fd())?;
        ensure_net_fd_buffers(fd.as_fd());
        let std_sock = StdUnixDatagram::from(fd);
        std_sock
            .set_nonblocking(true)
            .map_err(|err| NetError::Backend(format!("set net fd nonblocking: {err}")))?;
        let socket = TokioUnixDatagram::from_std(std_sock).map_err(|err| {
            NetError::Backend(format!("wrap net fd into tokio UnixDatagram: {err}"))
        })?;
        Ok(Self { socket })
    }

    /// Wraps an already-configured [`TokioUnixDatagram`] (useful for unit tests).
    #[must_use]
    pub const fn from_tokio(socket: TokioUnixDatagram) -> Self {
        Self { socket }
    }

    /// Receives one raw Ethernet frame, discarding runt datagrams shorter than
    /// [`ETHERNET_MIN_LEN`] (14 bytes).
    pub async fn recv_frame(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let n = self.socket.recv(buf).await?;
            if n < ETHERNET_MIN_LEN {
                continue;
            }
            return Ok(n);
        }
    }

    /// Attempts to receive a frame without blocking, discarding runt datagrams `< 14` bytes.
    pub fn try_recv_frame(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let n = self.socket.try_recv(buf)?;
            if n < ETHERNET_MIN_LEN {
                continue;
            }
            return Ok(n);
        }
    }

    /// Sends one raw Ethernet frame over the connected socketpair.
    pub async fn send_frame(&self, frame: &[u8]) -> io::Result<usize> {
        self.socket.send(frame).await
    }

    /// Attempts to send one raw Ethernet frame without awaiting; falls back to async send if
    /// `WouldBlock`.
    pub fn try_send_frame(&self, frame: &[u8]) -> io::Result<usize> {
        self.socket.try_send(frame)
    }

    /// Returns a reference to the underlying [`TokioUnixDatagram`].
    #[must_use]
    pub const fn socket(&self) -> &TokioUnixDatagram {
        &self.socket
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::net::{UnixDatagram, UnixStream};

    #[test]
    fn validate_net_fd_accepts_pair_and_rejects_invalid_sockets() {
        let (a, b) = allocate_network_socketpair().unwrap();
        validate_net_fd(a.as_fd()).unwrap();
        validate_net_fd(b.as_fd()).unwrap();

        let unconnected = UnixDatagram::unbound().unwrap();
        assert!(validate_net_fd(unconnected.as_fd()).is_err());

        let (stream_a, _stream_b) = UnixStream::pair().unwrap();
        assert!(validate_net_fd(stream_a.as_fd()).is_err());

        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(validate_net_fd(udp.as_fd()).is_err());
    }
}
