//! Layer-2 Ethernet frame transport abstraction feeding `smoltcp`.

#[cfg(unix)]
use crate::network::net_fd::NetFdTap;
#[cfg(unix)]
use std::future::Future;
#[cfg(unix)]
use std::io;

/// Cancel-safe Layer-2 Ethernet frame transport consumed by the `smoltcp` reactor.
///
/// Implementations include [`NetFdTap`] (`AF_UNIX` `SOCK_DGRAM` socketpairs on macOS) and
/// [`crate::network::VsockFrameTap`] (length-prefixed `AF_UNIX` `SOCK_STREAM` frames bridged
/// over Firecracker `virtio-vsock` on Linux).
#[cfg(unix)]
pub trait FrameTap: Send {
    /// Receives one raw Ethernet frame into `buf`, discarding runt frames shorter than
    /// [`crate::network::ETHERNET_MIN_LEN`] (14 bytes).
    ///
    /// Implementations MUST be cancel-safe when polled inside `tokio::select!`.
    fn recv_frame(&mut self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;

    /// Attempts to receive one raw Ethernet frame into `buf` without awaiting.
    fn try_recv_frame(&mut self, buf: &mut [u8]) -> io::Result<usize>;

    /// Sends one raw Ethernet frame asynchronously.
    ///
    /// Implementations MUST be cancel-safe when polled inside `tokio::select!`.
    fn send_frame(&self, frame: &[u8]) -> impl Future<Output = io::Result<usize>> + Send;

    /// Attempts to send one raw Ethernet frame without awaiting.
    fn try_send_frame(&self, frame: &[u8]) -> io::Result<usize>;
}

#[cfg(unix)]
impl FrameTap for NetFdTap {
    fn recv_frame(&mut self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send {
        Self::recv_frame(self, buf)
    }

    fn try_recv_frame(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        Self::try_recv_frame(self, buf)
    }

    fn send_frame(&self, frame: &[u8]) -> impl Future<Output = io::Result<usize>> + Send {
        Self::send_frame(self, frame)
    }

    fn try_send_frame(&self, frame: &[u8]) -> io::Result<usize> {
        Self::try_send_frame(self, frame)
    }
}
