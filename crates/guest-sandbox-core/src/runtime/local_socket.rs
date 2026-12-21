//! Zero-`unsafe` cross-platform async `AF_UNIX` stream and listener transport.
//!
//! - On Unix (`#[cfg(unix)]`), wraps `tokio::net::{UnixStream, UnixListener}` with zero overhead.
//! - On Windows (`#[cfg(windows)]`), wraps `socket2::Socket` (`Domain::UNIX`) inside
//!   `async_io::Async<socket2::Socket>` readiness polling (`polling`/wepoll). Because readiness
//!   polling never lends borrowed stack buffers to kernel `OVERLAPPED` I/O, `AsyncRead`/`AsyncWrite`
//!   are strictly cancel-safe under `tokio::select!`, `tokio::time::timeout`, and task aborts
//!   while keeping `guest-sandbox-core` 100% `#![forbid(unsafe_code)]`.

use std::io;
use std::path::Path;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

#[cfg(unix)]
mod imp {
    use super::{io, AsyncRead, AsyncWrite, AsyncWriteExt, Context, Path, Pin, Poll, ReadBuf};
    use std::os::unix::net::UnixListener as StdUnixListener;
    use tokio::net::{
        unix::{OwnedReadHalf as TokioOwnedReadHalf, OwnedWriteHalf as TokioOwnedWriteHalf},
        UnixListener as TokioUnixListener, UnixStream as TokioUnixStream,
    };

    /// Blocking bound `AF_UNIX` stream listener convertible into an async [`LocalListener`].
    #[derive(Debug)]
    pub struct StdLocalListener {
        inner: StdUnixListener,
    }

    impl StdLocalListener {
        /// Bind a new `AF_UNIX` `SOCK_STREAM` listener at `path`.
        pub fn bind(path: impl AsRef<Path>) -> io::Result<Self> {
            Ok(Self {
                inner: StdUnixListener::bind(path)?,
            })
        }

        /// Convert this listener to non-blocking mode and register it for async `accept`.
        pub fn into_async(self) -> io::Result<LocalListener> {
            self.inner.set_nonblocking(true)?;
            let inner = TokioUnixListener::from_std(self.inner)?;
            Ok(LocalListener { inner })
        }
    }

    /// Async `AF_UNIX` stream listener.
    #[derive(Debug)]
    pub struct LocalListener {
        inner: TokioUnixListener,
    }

    impl LocalListener {
        /// Bind a new async `AF_UNIX` `SOCK_STREAM` listener at `path`.
        pub fn bind(path: impl AsRef<Path>) -> io::Result<Self> {
            StdLocalListener::bind(path)?.into_async()
        }

        /// Accept the next incoming `AF_UNIX` stream connection.
        pub async fn accept(&self) -> io::Result<LocalStream> {
            let (stream, _addr) = self.inner.accept().await?;
            Ok(LocalStream { inner: stream })
        }
    }

    /// Async `AF_UNIX` stream connection.
    #[derive(Debug)]
    pub struct LocalStream {
        inner: TokioUnixStream,
    }

    impl LocalStream {
        /// Connect asynchronously to an `AF_UNIX` `SOCK_STREAM` listener at `path`.
        pub async fn connect(path: impl AsRef<Path>) -> io::Result<Self> {
            let inner = TokioUnixStream::connect(path).await?;
            Ok(Self { inner })
        }

        /// Split this stream into independent owned read and write halves.
        #[must_use]
        pub fn into_split(self) -> (OwnedReadHalf, OwnedWriteHalf) {
            let (read_half, write_half) = self.inner.into_split();
            (
                OwnedReadHalf { inner: read_half },
                OwnedWriteHalf { inner: write_half },
            )
        }

        /// Half-close the write side (`SHUT_WR`) so the peer observes EOF after draining
        /// buffered bytes while the reverse direction stays open.
        pub async fn shutdown_write(&mut self) -> io::Result<()> {
            self.shutdown().await
        }
    }

    impl AsyncRead for LocalStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for LocalStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// Owned read half returned by [`LocalStream::into_split`].
    #[derive(Debug)]
    pub struct OwnedReadHalf {
        inner: TokioOwnedReadHalf,
    }

    impl AsyncRead for OwnedReadHalf {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    /// Owned write half returned by [`LocalStream::into_split`].
    #[derive(Debug)]
    pub struct OwnedWriteHalf {
        inner: TokioOwnedWriteHalf,
    }

    impl OwnedWriteHalf {
        /// Half-close the write side (`SHUT_WR`).
        pub async fn shutdown_write(&mut self) -> io::Result<()> {
            self.shutdown().await
        }
    }

    impl AsyncWrite for OwnedWriteHalf {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::{io, AsyncRead, AsyncWrite, AsyncWriteExt, Context, Path, Pin, Poll, ReadBuf};
    use async_io::Async;
    use socket2::{Domain, SockAddr, Socket, Type};
    use std::io::{Read as _, Write as _};
    use std::net::Shutdown;
    use std::sync::Arc;
    use std::task::ready;

    /// Winsock `WSAEWOULDBLOCK` (10035) and `WSAEINPROGRESS` (10036).
    const WSAEWOULDBLOCK: i32 = 10035;
    const WSAEINPROGRESS: i32 = 10036;

    fn is_connect_in_progress(err: &io::Error) -> bool {
        err.kind() == io::ErrorKind::WouldBlock
            || matches!(err.raw_os_error(), Some(WSAEWOULDBLOCK | WSAEINPROGRESS))
    }

    fn poll_read_socket(
        inner: &Async<Socket>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            match inner.get_ref().read(buf.initialize_unfilled()) {
                Ok(n) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => return Poll::Ready(Err(err)),
            }
            ready!(inner.poll_readable(cx))?;
        }
    }

    fn poll_write_socket(
        inner: &Async<Socket>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            match inner.get_ref().write(buf) {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                res => return Poll::Ready(res),
            }
            ready!(inner.poll_writable(cx))?;
        }
    }

    fn shutdown_socket_write(inner: &Async<Socket>) -> io::Result<()> {
        match inner.get_ref().shutdown(Shutdown::Write) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotConnected => Ok(()),
            Err(err) => Err(err),
        }
    }

    /// Blocking bound Windows `AF_UNIX` stream listener convertible into an async [`LocalListener`].
    #[derive(Debug)]
    pub struct StdLocalListener {
        inner: Socket,
    }

    impl StdLocalListener {
        /// Bind a new Windows `AF_UNIX` `SOCK_STREAM` listener at `path`.
        pub fn bind(path: impl AsRef<Path>) -> io::Result<Self> {
            let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
            socket.set_no_inherit(true)?;
            let addr = SockAddr::unix(path.as_ref())?;
            socket.bind(&addr)?;
            socket.listen(128)?;
            Ok(Self { inner: socket })
        }

        /// Convert this listener to non-blocking mode and register it for async `accept`.
        pub fn into_async(self) -> io::Result<LocalListener> {
            self.inner.set_nonblocking(true)?;
            let inner = Async::new_nonblocking(self.inner)?;
            Ok(LocalListener { inner })
        }
    }

    /// Async Windows `AF_UNIX` stream listener backed by `async-io` readiness polling.
    #[derive(Debug)]
    pub struct LocalListener {
        inner: Async<Socket>,
    }

    impl LocalListener {
        /// Bind a new async Windows `AF_UNIX` `SOCK_STREAM` listener at `path`.
        pub fn bind(path: impl AsRef<Path>) -> io::Result<Self> {
            StdLocalListener::bind(path)?.into_async()
        }

        /// Accept the next incoming Windows `AF_UNIX` stream connection.
        pub async fn accept(&self) -> io::Result<LocalStream> {
            let (socket, _addr) = self.inner.read_with(Socket::accept).await?;
            socket.set_no_inherit(true)?;
            socket.set_nonblocking(true)?;
            let stream = Async::new_nonblocking(socket)?;
            Ok(LocalStream {
                inner: Arc::new(stream),
            })
        }
    }

    /// Async Windows `AF_UNIX` stream connection backed by `async-io` readiness polling.
    #[derive(Debug)]
    pub struct LocalStream {
        inner: Arc<Async<Socket>>,
    }

    impl LocalStream {
        /// Connect asynchronously to a Windows `AF_UNIX` `SOCK_STREAM` listener at `path`.
        pub async fn connect(path: impl AsRef<Path>) -> io::Result<Self> {
            let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
            socket.set_no_inherit(true)?;
            socket.set_nonblocking(true)?;
            let addr = SockAddr::unix(path.as_ref())?;
            match socket.connect(&addr) {
                Ok(()) => {
                    let stream = Async::new_nonblocking(socket)?;
                    Ok(Self {
                        inner: Arc::new(stream),
                    })
                }
                Err(err) if is_connect_in_progress(&err) => {
                    let stream = Async::new_nonblocking(socket)?;
                    stream.writable().await?;
                    if let Some(sock_err) = stream.get_ref().take_error()? {
                        return Err(sock_err);
                    }
                    Ok(Self {
                        inner: Arc::new(stream),
                    })
                }
                Err(err) => Err(err),
            }
        }

        /// Split this stream into independent owned read and write halves sharing the underlying
        /// readiness-polled socket.
        #[must_use]
        pub fn into_split(self) -> (OwnedReadHalf, OwnedWriteHalf) {
            (
                OwnedReadHalf {
                    inner: Arc::clone(&self.inner),
                },
                OwnedWriteHalf { inner: self.inner },
            )
        }

        /// Half-close the write side (`SD_SEND`) so the peer observes EOF after draining
        /// buffered bytes while the reverse direction stays open.
        pub async fn shutdown_write(&mut self) -> io::Result<()> {
            self.shutdown().await
        }
    }

    impl AsyncRead for LocalStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            poll_read_socket(&self.inner, cx, buf)
        }
    }

    impl AsyncWrite for LocalStream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            poll_write_socket(&self.inner, cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(shutdown_socket_write(&self.inner))
        }
    }

    /// Owned read half returned by [`LocalStream::into_split`].
    #[derive(Debug)]
    pub struct OwnedReadHalf {
        inner: Arc<Async<Socket>>,
    }

    impl AsyncRead for OwnedReadHalf {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            poll_read_socket(&self.inner, cx, buf)
        }
    }

    /// Owned write half returned by [`LocalStream::into_split`].
    #[derive(Debug)]
    pub struct OwnedWriteHalf {
        inner: Arc<Async<Socket>>,
    }

    impl OwnedWriteHalf {
        /// Half-close the write side (`SD_SEND`).
        pub async fn shutdown_write(&mut self) -> io::Result<()> {
            self.shutdown().await
        }
    }

    impl AsyncWrite for OwnedWriteHalf {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            poll_write_socket(&self.inner, cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(shutdown_socket_write(&self.inner))
        }
    }
}

pub use imp::{LocalListener, LocalStream, OwnedReadHalf, OwnedWriteHalf, StdLocalListener};

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn roundtrip_bidirectional_and_split() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("rt.sock");
        let listener = LocalListener::bind(&sock).expect("bind");

        let server = tokio::spawn(async move {
            let stream = listener.accept().await.expect("accept");
            let (mut reader, mut writer) = stream.into_split();
            let mut buf = [0_u8; 16];
            reader.read_exact(&mut buf).await.expect("server read");
            assert_eq!(&buf, b"ping-from-client");
            writer
                .write_all(b"pong-from-server")
                .await
                .expect("server write");
            writer.shutdown_write().await.expect("server shutdown");
        });

        let client = LocalStream::connect(&sock).await.expect("connect");
        let (mut reader, mut writer) = client.into_split();
        writer
            .write_all(b"ping-from-client")
            .await
            .expect("client write");
        let mut reply = Vec::new();
        reader.read_to_end(&mut reply).await.expect("client read");
        assert_eq!(reply, b"pong-from-server");
        server.await.expect("server task");
    }

    #[tokio::test]
    async fn cancel_safety_under_tokio_select() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("cancel.sock");
        let listener = LocalListener::bind(&sock).expect("bind");
        let allow_write = std::sync::Arc::new(tokio::sync::Notify::new());
        let server_allow_write = std::sync::Arc::clone(&allow_write);

        let server = tokio::spawn(async move {
            let mut stream = listener.accept().await.expect("accept");
            server_allow_write.notified().await;
            stream
                .write_all(b"after-cancellations!")
                .await
                .expect("server write");
            stream.shutdown_write().await.expect("server shutdown");
        });

        let mut client = LocalStream::connect(&sock).await.expect("connect");
        let mut canceled_count = 0_u32;
        let mut received = Vec::new();
        let mut chunk = [0_u8; 64];

        while received.len() < 20 {
            tokio::select! {
                () = tokio::time::sleep(Duration::from_millis(5)) => {
                    canceled_count += 1;
                    if canceled_count == 2 {
                        allow_write.notify_one();
                    }
                }
                res = client.read(&mut chunk) => {
                    let n = res.expect("client read");
                    if n == 0 {
                        break;
                    }
                    received.extend_from_slice(&chunk[..n]);
                }
            }
        }

        assert!(
            canceled_count >= 2,
            "expected at least two select! cancellations before peer wrote"
        );
        assert_eq!(received, b"after-cancellations!");
        server.await.expect("server task");
    }

    #[tokio::test]
    async fn half_close_shutdown_write_drains_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("halfclose.sock");
        let listener = LocalListener::bind(&sock).expect("bind");

        let payload_len = 2 * 1024 * 1024_usize;
        let payload: Vec<u8> = (0..payload_len)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let expected_server = payload.clone();

        let server = tokio::spawn(async move {
            let mut stream = listener.accept().await.expect("accept");
            let mut got = Vec::with_capacity(payload_len);
            stream
                .read_to_end(&mut got)
                .await
                .expect("server read_to_end after client shutdown_write");
            assert_eq!(got.len(), expected_server.len());
            assert_eq!(got, expected_server);
            stream
                .write_all(b"HALF-CLOSE-ACK")
                .await
                .expect("server reply on reverse direction");
            stream.shutdown_write().await.expect("server shutdown");
        });

        let mut client = LocalStream::connect(&sock).await.expect("connect");
        client.write_all(&payload).await.expect("client write 2MiB");
        client
            .shutdown_write()
            .await
            .expect("client shutdown_write");

        let mut ack = Vec::new();
        client.read_to_end(&mut ack).await.expect("client read ack");
        assert_eq!(ack, b"HALF-CLOSE-ACK");
        server.await.expect("server task");
    }
}
