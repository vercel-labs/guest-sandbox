//! Raw `AF_VSOCK` listener and client helpers used inside Linux microVM guests.

use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{unix::AsyncFd, AsyncRead, AsyncWrite, ReadBuf};

const AF_VSOCK: i32 = libc::AF_VSOCK;

/// Well-known `AF_VSOCK` CID for the hypervisor host (`VMADDR_CID_HOST`).
pub const VMADDR_CID_HOST: u32 = 2;

#[repr(C)]
#[allow(clippy::struct_field_names)]
struct SockaddrVm {
    svm_family: libc::sa_family_t,
    svm_reserved1: u16,
    svm_port: u32,
    svm_cid: u32,
    svm_zero: [u8; 4],
}

fn make_sockaddr_vm(cid: u32, port: u32) -> SockaddrVm {
    SockaddrVm {
        svm_family: libc::sa_family_t::try_from(AF_VSOCK).expect("AF_VSOCK must fit sa_family_t"),
        svm_reserved1: 0,
        svm_port: port,
        svm_cid: cid,
        svm_zero: [0; 4],
    }
}

/// Open a blocking `SOCK_STREAM | SOCK_CLOEXEC` `AF_VSOCK` connection to `(cid, port)`.
pub fn connect_vsock(cid: u32, port: u32) -> io::Result<OwnedFd> {
    let fd = unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let addr = make_sockaddr_vm(cid, port);
    let rc = unsafe {
        libc::connect(
            owned.as_raw_fd(),
            (&raw const addr).cast::<libc::sockaddr>(),
            libc::socklen_t::try_from(std::mem::size_of::<SockaddrVm>())
                .expect("sockaddr_vm size must fit socklen_t"),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(owned)
}

/// Blocking `AF_VSOCK` listener.
pub struct RawVsockListener {
    fd: OwnedFd,
}

impl RawVsockListener {
    /// Bind a raw vsock listener with `SOCK_CLOEXEC`.
    pub fn bind(cid: u32, port: u32) -> io::Result<Self> {
        let fd = unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let addr = make_sockaddr_vm(cid, port);
        if unsafe {
            libc::bind(
                owned.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                libc::socklen_t::try_from(std::mem::size_of::<SockaddrVm>())
                    .expect("sockaddr_vm size must fit socklen_t"),
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::listen(owned.as_raw_fd(), 128) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd: owned })
    }

    /// Accept one incoming connection with `SOCK_CLOEXEC`.
    pub fn accept(&self) -> io::Result<(OwnedFd, u32)> {
        let mut peer: SockaddrVm = unsafe { std::mem::zeroed() };
        let mut len = libc::socklen_t::try_from(std::mem::size_of::<SockaddrVm>())
            .expect("sockaddr_vm size must fit socklen_t");
        let conn = unsafe {
            libc::accept4(
                self.fd.as_raw_fd(),
                (&raw mut peer).cast::<libc::sockaddr>(),
                &raw mut len,
                libc::SOCK_CLOEXEC,
            )
        };
        if conn < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((unsafe { OwnedFd::from_raw_fd(conn) }, peer.svm_cid))
    }
}

/// Async wrapper for an accepted vsock stream.
pub struct AsyncVsockStream {
    inner: AsyncFd<OwnedFd>,
}

impl AsyncVsockStream {
    /// Wrap an accepted vsock file descriptor.
    pub fn new(fd: OwnedFd) -> io::Result<Self> {
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            inner: unsafe { AsyncFd::register(fd) }.map_err(|err| err.into_parts().1)?,
        })
    }
}

impl AsyncRead for AsyncVsockStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            let mut guard = match self.inner.poll_read_ready(cx) {
                Poll::Ready(Ok(guard)) => guard,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            };
            let unfilled = buf.initialize_unfilled();
            let read = unsafe {
                libc::read(
                    self.inner.get_ref().as_raw_fd(),
                    unfilled.as_mut_ptr().cast::<libc::c_void>(),
                    unfilled.len(),
                )
            };
            if read >= 0 {
                buf.advance(read.cast_unsigned());
                return Poll::Ready(Ok(()));
            }
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if error.kind() == io::ErrorKind::WouldBlock {
                guard.clear_ready();
                continue;
            }
            return Poll::Ready(Err(error));
        }
    }
}

impl AsyncWrite for AsyncVsockStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            let mut guard = match self.inner.poll_write_ready(cx) {
                Poll::Ready(Ok(guard)) => guard,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            };
            let written = unsafe {
                libc::write(
                    self.inner.get_ref().as_raw_fd(),
                    buf.as_ptr().cast::<libc::c_void>(),
                    buf.len(),
                )
            };
            if written >= 0 {
                return Poll::Ready(Ok(written.cast_unsigned()));
            }
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if error.kind() == io::ErrorKind::WouldBlock {
                guard.clear_ready();
                continue;
            }
            return Poll::Ready(Err(error));
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        unsafe {
            libc::shutdown(self.inner.get_ref().as_raw_fd(), libc::SHUT_WR);
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for AsyncVsockStream {
    fn drop(&mut self) {
        // Firecracker's vsock UDS mux only closes the host socket once both RCV
        // and SEND shutdown flags are set; issuing `SHUT_RDWR` on drop ensures
        // Firecracker drains pending TX bytes and delivers clean EOF to the host.
        unsafe {
            libc::shutdown(self.inner.get_ref().as_raw_fd(), libc::SHUT_RDWR);
        }
    }
}

impl Unpin for AsyncVsockStream {}
