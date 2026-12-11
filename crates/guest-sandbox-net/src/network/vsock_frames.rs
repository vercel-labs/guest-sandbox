//! Cancel-safe Layer-2 Ethernet frame tap over a host Unix domain stream listener for
//! Firecracker hybrid `virtio-vsock` (`<uds_path>_<port>`).
//!
//! Firecracker routes guest-initiated `connect(VMADDR_CID_HOST, port)` connections to a host
//! Unix domain listener bound at `<vsock_path>_<port>`. This module decouples socket accept,
//! frame reading, and frame writing into dedicated Tokio tasks communicating with the `smoltcp`
//! reactor over bounded `mpsc` channels so:
//!
//! - [`VsockFrameTap::recv_frame`], [`VsockFrameTap::try_recv_frame`],
//!   [`VsockFrameTap::send_frame`], and [`VsockFrameTap::try_send_frame`] are strictly
//!   cancel-safe inside `tokio::select!` and drop on backpressure.
//! - Only **one** guest stream is active at a time; any concurrent second connection is
//!   immediately closed so unprivileged guest processes cannot hijack PID 1's `eth0` relay.
//! - The brief window before the first guest connection (or during snapshot restore reconnect)
//!   is tolerated without returning errors or marking the network session unhealthy.

use crate::error::{NetError, NetResult};
use crate::network::frame_tap::FrameTap;
use crate::network::net_fd::ETHERNET_MIN_LEN;
use crate::network::tap::TAP_MTU;
#[cfg(unix)]
use guest_sandbox_core::runtime::prepare_unix_socket_path;
#[cfg(not(unix))]
use guest_sandbox_core::runtime::validate_unix_socket_path;
use guest_sandbox_core::runtime::{LocalListener, OwnedReadHalf, OwnedWriteHalf, StdLocalListener};
#[cfg(unix)]
use std::fs;
use std::future::Future;
use std::io;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};

/// Maximum valid Layer-2 Ethernet frame length carried over vsock (`14`-byte header + `1500`-byte MTU).
pub const VSOCK_MAX_FRAME_LEN: usize = ETHERNET_MIN_LEN + TAP_MTU;

const VSOCK_RX_CHANNEL_CAPACITY: usize = 512;
const VSOCK_TX_CHANNEL_CAPACITY: usize = 512;

/// Bind a host owner-only `AF_UNIX` `SOCK_STREAM` listener at `dir.join(file_name)`.
///
/// - On Unix, uses the shared 96-byte `sun_path` validation / short-symlink helper, refuses to
///   overwrite a symlink, removes any stale socket file, binds, and enforces `0600` permissions.
/// - On Windows, validates the path fits within `MAX_UNIX_SOCKET_PATH_BYTES`, removes any stale
///   `IO_REPARSE_TAG_AF_UNIX` socket file (refusing regular files, symlinks, and mount points),
///   and binds a non-inheritable `AF_UNIX` listener inside the owner-only directory `dir`.
pub fn bind_vsock_frame_listener(
    dir: &Path,
    file_name: &str,
) -> NetResult<(StdLocalListener, PathBuf)> {
    #[cfg(unix)]
    {
        bind_vsock_frame_listener_unix(dir, file_name)
    }

    #[cfg(windows)]
    {
        bind_vsock_frame_listener_windows(dir, file_name)
    }
}

#[cfg(unix)]
fn bind_vsock_frame_listener_unix(
    dir: &Path,
    file_name: &str,
) -> NetResult<(StdLocalListener, PathBuf)> {
    let path_guard = prepare_unix_socket_path(dir, file_name)
        .map_err(|err| NetError::InvalidInput(err.to_string()))?;
    let target_path = path_guard.target_path().to_path_buf();

    match fs::symlink_metadata(&target_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(NetError::InvalidInput(format!(
                    "refusing to bind vsock frame listener over symlink '{}'",
                    target_path.display()
                )));
            }
            fs::remove_file(&target_path).map_err(|err| {
                NetError::Backend(format!(
                    "remove stale vsock frame listener '{}': {err}",
                    target_path.display()
                ))
            })?;
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(NetError::Backend(format!(
                "inspect vsock frame listener path '{}': {err}",
                target_path.display()
            )));
        }
    }

    let listener = StdLocalListener::bind(path_guard.bind_path()).map_err(|err| {
        NetError::Backend(format!(
            "bind vsock frame listener '{}' (via '{}'): {err}",
            target_path.display(),
            path_guard.bind_path().display()
        ))
    })?;

    if let Err(err) = fs::set_permissions(path_guard.bind_path(), fs::Permissions::from_mode(0o600))
    {
        drop(listener);
        let _ = fs::remove_file(&target_path);
        return Err(NetError::Backend(format!(
            "chmod 0600 vsock frame listener '{}': {err}",
            target_path.display()
        )));
    }

    // `bind()` already created and bound the socket inode inside `dir`; dropping `path_guard`
    // immediately removes any temporary `0700` short-symlink directory.
    drop(path_guard);
    Ok((listener, target_path))
}

#[cfg(windows)]
fn bind_vsock_frame_listener_windows(
    dir: &Path,
    file_name: &str,
) -> NetResult<(StdLocalListener, PathBuf)> {
    use std::path::Component;
    if file_name.is_empty()
        || file_name == "."
        || file_name == ".."
        || file_name.contains(['/', '\\', '\0'])
    {
        return Err(NetError::InvalidInput(format!(
            "invalid vsock socket filename '{file_name}'"
        )));
    }
    if dir.as_os_str().is_empty()
        || dir
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(NetError::InvalidInput(format!(
            "invalid vsock socket directory '{}'",
            dir.display()
        )));
    }
    let target_path = dir.join(file_name);
    validate_unix_socket_path(&target_path)
        .map_err(|err| NetError::InvalidInput(err.to_string()))?;
    guest_sandbox_win32::verify_dir_owner_only(dir).map_err(|err| {
        if err.kind() == io::ErrorKind::InvalidInput {
            NetError::InvalidInput(err.to_string())
        } else {
            NetError::Backend(format!(
                "verify vsock socket directory '{}': {err}",
                dir.display()
            ))
        }
    })?;
    guest_sandbox_win32::remove_stale_unix_socket(&target_path).map_err(|err| {
        if err.kind() == io::ErrorKind::InvalidInput {
            NetError::InvalidInput(err.to_string())
        } else {
            NetError::Backend(format!(
                "remove stale vsock frame listener '{}': {err}",
                target_path.display()
            ))
        }
    })?;
    let listener = StdLocalListener::bind(&target_path).map_err(|err| {
        NetError::Backend(format!(
            "bind vsock frame listener '{}': {err}",
            target_path.display()
        ))
    })?;
    if let Err(err) = guest_sandbox_win32::set_unix_socket_owner_only(&target_path) {
        drop(listener);
        let _ = guest_sandbox_win32::remove_stale_unix_socket(&target_path);
        return Err(NetError::Backend(format!(
            "restrict vsock frame listener DACL '{}': {err}",
            target_path.display()
        )));
    }
    Ok((listener, target_path))
}

/// Cancel-safe, single-active-stream Layer-2 Ethernet tap backed by a host `LocalListener`.
#[derive(Debug)]
pub struct VsockFrameTap {
    rx: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::Sender<Vec<u8>>,
    connected: Arc<AtomicBool>,
    drop_tx: watch::Sender<bool>,
}

impl Drop for VsockFrameTap {
    fn drop(&mut self) {
        let _ = self.drop_tx.send(true);
    }
}

impl VsockFrameTap {
    /// Converts a blocking [`StdLocalListener`] into an async [`LocalListener`]
    /// and starts the background accept/reader/writer tasks.
    pub fn from_std_listener(
        listener: StdLocalListener,
        shutdown_rx: watch::Receiver<bool>,
    ) -> NetResult<Self> {
        let async_listener = listener.into_async().map_err(|err| {
            NetError::Backend(format!(
                "wrap vsock listener into async LocalListener: {err}"
            ))
        })?;
        Ok(Self::from_local_listener(async_listener, shutdown_rx))
    }

    /// Wraps an already-bound async [`LocalListener`] and starts the background
    /// accept/reader/writer supervisor task.
    #[must_use]
    pub fn from_local_listener(
        listener: LocalListener,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Self {
        let (rx_tx, rx) = mpsc::channel(VSOCK_RX_CHANNEL_CAPACITY);
        let (tx, tx_rx) = mpsc::channel(VSOCK_TX_CHANNEL_CAPACITY);
        let connected = Arc::new(AtomicBool::new(false));
        let (drop_tx, drop_rx) = watch::channel(false);

        tokio::spawn(run_accept_supervisor(
            listener,
            rx_tx,
            tx_rx,
            Arc::clone(&connected),
            shutdown_rx,
            drop_rx,
        ));

        Self {
            rx,
            tx,
            connected,
            drop_tx,
        }
    }

    /// Returns `true` when an active guest frame stream is currently connected.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    /// Receives one raw Ethernet frame into `buf`. Strictly cancel-safe in `tokio::select!`.
    pub async fn recv_frame(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let Some(frame) = self.rx.recv().await else {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "vsock frame tap closed",
                ));
            };
            if frame.len() < ETHERNET_MIN_LEN {
                continue;
            }
            if frame.len() > buf.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "vsock frame length {} exceeds receive buffer {}",
                        frame.len(),
                        buf.len()
                    ),
                ));
            }
            buf[..frame.len()].copy_from_slice(&frame);
            return Ok(frame.len());
        }
    }

    /// Attempts to receive one raw Ethernet frame without blocking.
    pub fn try_recv_frame(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.rx.try_recv() {
                Ok(frame) => {
                    if frame.len() < ETHERNET_MIN_LEN {
                        continue;
                    }
                    if frame.len() > buf.len() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "vsock frame length {} exceeds receive buffer {}",
                                frame.len(),
                                buf.len()
                            ),
                        ));
                    }
                    buf[..frame.len()].copy_from_slice(&frame);
                    return Ok(frame.len());
                }
                Err(mpsc::error::TryRecvError::Empty) => {
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                }
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "vsock frame tap closed",
                    ));
                }
            }
        }
    }

    /// Queues one raw Ethernet frame for asynchronous transmission, dropping on backpressure
    /// or while no guest stream is connected. Strictly cancel-safe in `tokio::select!`.
    pub async fn send_frame(&self, frame: &[u8]) -> io::Result<usize> {
        std::future::ready(self.try_send_frame(frame)).await
    }

    /// Attempts to enqueue one raw Ethernet frame without blocking, dropping on backpressure
    /// or while no guest stream is connected.
    pub fn try_send_frame(&self, frame: &[u8]) -> io::Result<usize> {
        if !(ETHERNET_MIN_LEN..=VSOCK_MAX_FRAME_LEN).contains(&frame.len()) {
            return Ok(0);
        }
        if !self.connected.load(Ordering::Acquire) {
            return Ok(frame.len());
        }
        match self.tx.try_send(frame.to_vec()) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => Ok(frame.len()),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "vsock frame tap writer closed",
            )),
        }
    }
}

impl FrameTap for VsockFrameTap {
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

fn is_shutdown(shutdown_rx: &watch::Receiver<bool>, drop_rx: &watch::Receiver<bool>) -> bool {
    *shutdown_rx.borrow() || *drop_rx.borrow()
}

async fn run_accept_supervisor(
    listener: LocalListener,
    rx_tx: mpsc::Sender<Vec<u8>>,
    mut tx_rx: mpsc::Receiver<Vec<u8>>,
    connected: Arc<AtomicBool>,
    mut shutdown_rx: watch::Receiver<bool>,
    mut drop_rx: watch::Receiver<bool>,
) {
    loop {
        connected.store(false, Ordering::Release);
        if is_shutdown(&shutdown_rx, &drop_rx) || rx_tx.is_closed() {
            break;
        }

        // Wait for the next guest stream while draining any stale outbound frames.
        let stream = loop {
            if is_shutdown(&shutdown_rx, &drop_rx) || rx_tx.is_closed() {
                return;
            }
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        return;
                    }
                }
                res = drop_rx.changed() => {
                    if res.is_err() || *drop_rx.borrow() {
                        return;
                    }
                }
                frame = tx_rx.recv() => {
                    if frame.is_none() {
                        return;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok(stream) => break stream,
                        Err(err) => {
                            tracing::debug!(error = %err, "vsock frame tap accept failed");
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    }
                }
            }
        };

        let (read_half, write_half) = stream.into_split();
        let (close_tx, close_rx_reader) = watch::channel(false);
        let close_rx_writer = close_tx.subscribe();
        let mut stream_closed_rx = close_tx.subscribe();

        connected.store(true, Ordering::Release);
        let reader_task = tokio::spawn(run_stream_reader(
            read_half,
            rx_tx.clone(),
            close_tx.clone(),
            close_rx_reader,
        ));
        let writer_task = tokio::spawn(run_stream_writer(
            write_half,
            tx_rx,
            close_tx.clone(),
            close_rx_writer,
        ));

        // Single-active-stream security rule: while this stream is live, accept and immediately
        // close any additional guest connection without disturbing reader/writer framing.
        loop {
            if *stream_closed_rx.borrow() || is_shutdown(&shutdown_rx, &drop_rx) {
                break;
            }
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                res = drop_rx.changed() => {
                    if res.is_err() || *drop_rx.borrow() {
                        break;
                    }
                }
                _ = stream_closed_rx.changed() => {
                    break;
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok(rogue_stream) => {
                            drop(rogue_stream);
                        }
                        Err(err) => {
                            tracing::debug!(error = %err, "vsock frame tap accept error while active");
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    }
                }
            }
        }

        connected.store(false, Ordering::Release);
        let _ = close_tx.send(true);
        let _ = reader_task.await;
        match writer_task.await {
            Ok(recovered_tx_rx) => tx_rx = recovered_tx_rx,
            Err(_) => return,
        }
        // Discard any outbound frames queued right before stream teardown so the next stream
        // starts clean.
        while tx_rx.try_recv().is_ok() {}
    }
}

async fn run_stream_reader(
    mut read_half: OwnedReadHalf,
    rx_tx: mpsc::Sender<Vec<u8>>,
    close_tx: watch::Sender<bool>,
    mut close_rx: watch::Receiver<bool>,
) {
    let mut hdr = [0u8; 2];
    loop {
        if *close_rx.borrow() {
            break;
        }
        let hdr_res = tokio::select! {
            biased;
            _ = close_rx.changed() => break,
            res = read_half.read_exact(&mut hdr) => res,
        };
        if hdr_res.is_err() {
            break;
        }

        let len = usize::from(u16::from_le_bytes(hdr));
        if !(ETHERNET_MIN_LEN..=VSOCK_MAX_FRAME_LEN).contains(&len) {
            tracing::debug!(
                frame_len = len,
                "vsock frame tap closing stream after invalid Ethernet frame length"
            );
            break;
        }

        let mut frame = vec![0u8; len];
        let body_res = tokio::select! {
            biased;
            _ = close_rx.changed() => break,
            res = read_half.read_exact(&mut frame) => res,
        };
        if body_res.is_err() {
            break;
        }

        match rx_tx.try_send(frame) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
            Err(mpsc::error::TrySendError::Closed(_)) => break,
        }
    }
    let _ = close_tx.send(true);
}

async fn run_stream_writer(
    mut write_half: OwnedWriteHalf,
    mut tx_rx: mpsc::Receiver<Vec<u8>>,
    close_tx: watch::Sender<bool>,
    mut close_rx: watch::Receiver<bool>,
) -> mpsc::Receiver<Vec<u8>> {
    let mut wire_buf = [0u8; 2 + VSOCK_MAX_FRAME_LEN];
    loop {
        if *close_rx.borrow() {
            break;
        }
        let maybe_frame = tokio::select! {
            biased;
            _ = close_rx.changed() => break,
            frame = tx_rx.recv() => frame,
        };
        let Some(frame) = maybe_frame else {
            break;
        };
        if !(ETHERNET_MIN_LEN..=VSOCK_MAX_FRAME_LEN).contains(&frame.len()) {
            continue;
        }
        let Ok(len_u16) = u16::try_from(frame.len()) else {
            continue;
        };
        wire_buf[..2].copy_from_slice(&len_u16.to_le_bytes());
        wire_buf[2..2 + frame.len()].copy_from_slice(&frame);

        let write_res = tokio::select! {
            biased;
            _ = close_rx.changed() => break,
            res = write_half.write_all(&wire_buf[..2 + frame.len()]) => res,
        };
        if write_res.is_err() {
            break;
        }
    }
    let _ = close_tx.send(true);
    tx_rx
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::{NetBackend, NetOptions, GATEWAY_IP, GATEWAY_MAC};
    use crate::policy::PolicyStore;
    use guest_sandbox_core::runtime::LocalStream;
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{
        EthernetAddress, EthernetFrame, EthernetProtocol, Icmpv4Packet, Icmpv4Repr, IpProtocol,
        Ipv4Packet, Ipv4Repr,
    };
    use std::net::Ipv4Addr;
    use tokio::sync::oneshot;

    async fn write_framed(stream: &mut LocalStream, frame: &[u8]) {
        let len = u16::try_from(frame.len()).unwrap();
        stream.write_all(&len.to_le_bytes()).await.unwrap();
        stream.write_all(frame).await.unwrap();
    }

    async fn read_framed(stream: &mut LocalStream) -> io::Result<Vec<u8>> {
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).await?;
        let len = usize::from(u16::from_le_bytes(hdr));
        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf).await?;
        Ok(buf)
    }

    fn build_icmp_echo_request(
        src_mac: [u8; 6],
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        seq_no: u16,
    ) -> Vec<u8> {
        let checksums = ChecksumCapabilities::default();
        let icmp_repr = Icmpv4Repr::EchoRequest {
            ident: 0x4242,
            seq_no,
            data: b"vsock-frame-tap-ping",
        };
        let ip_repr = Ipv4Repr {
            src_addr: src_ip,
            dst_addr: dst_ip,
            next_header: IpProtocol::Icmp,
            payload_len: icmp_repr.buffer_len(),
            hop_limit: 64,
        };
        let mut frame =
            vec![
                0u8;
                EthernetFrame::<&[u8]>::buffer_len(ip_repr.buffer_len() + ip_repr.payload_len)
            ];
        let mut eth = EthernetFrame::new_unchecked(&mut frame);
        eth.set_src_addr(EthernetAddress(src_mac));
        eth.set_dst_addr(EthernetAddress(GATEWAY_MAC));
        eth.set_ethertype(EthernetProtocol::Ipv4);
        let mut ip = Ipv4Packet::new_unchecked(eth.payload_mut());
        ip_repr.emit(&mut ip, &checksums);
        let mut icmp = Icmpv4Packet::new_unchecked(ip.payload_mut());
        icmp_repr.emit(&mut icmp, &checksums);
        frame
    }

    fn owner_only_test_dir() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        {
            let sock_dir = dir.path().join("sock");
            guest_sandbox_win32::create_dir_owner_only(&sock_dir).unwrap();
            (dir, sock_dir)
        }
        #[cfg(not(windows))]
        {
            let sock_dir = dir.path().to_path_buf();
            (dir, sock_dir)
        }
    }

    #[tokio::test]
    async fn vsock_frame_tap_is_cancel_safe_across_select_with_split_frames() {
        let (_dir, sock_dir) = owner_only_test_dir();
        let (std_listener, sock_path) =
            bind_vsock_frame_listener(&sock_dir, "vsock.sock_1025").unwrap();
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tap = VsockFrameTap::from_std_listener(std_listener, shutdown_rx).unwrap();

        // Tolerates send before any guest connects.
        let pre_connect = vec![0x11u8; 64];
        assert_eq!(tap.try_send_frame(&pre_connect).unwrap(), pre_connect.len());
        assert_eq!(
            tap.send_frame(&pre_connect).await.unwrap(),
            pre_connect.len()
        );

        let mut client = LocalStream::connect(&sock_path).await.unwrap();

        // Write first frame in two chunks while repeatedly cancelling `tap.recv_frame` in select!.
        let frame1: Vec<u8> = (0..120u8).collect();
        let frame2: Vec<u8> = (120..220u8).collect();
        let len1 = u16::try_from(frame1.len()).unwrap().to_le_bytes();
        client.write_all(&len1).await.unwrap();
        client.write_all(&frame1[..50]).await.unwrap();

        let mut rx_buf = [0u8; 2048];
        for _ in 0..5 {
            tokio::select! {
                biased;
                res = tap.recv_frame(&mut rx_buf) => {
                    panic!("frame1 is incomplete; recv_frame must not return early: {res:?}");
                }
                () = tokio::time::sleep(Duration::from_millis(5)) => {}
            }
        }

        // Complete frame1 and immediately follow with frame2.
        client.write_all(&frame1[50..]).await.unwrap();
        write_framed(&mut client, &frame2).await;

        let n1 = tokio::time::timeout(Duration::from_secs(2), tap.recv_frame(&mut rx_buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rx_buf[..n1], frame1.as_slice());

        let n2 = tokio::time::timeout(Duration::from_secs(2), tap.recv_frame(&mut rx_buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rx_buf[..n2], frame2.as_slice());
    }

    #[tokio::test]
    async fn vsock_frame_tap_enforces_single_active_stream_and_recovers_after_eof() {
        let (_dir, sock_dir) = owner_only_test_dir();
        let (std_listener, sock_path) =
            bind_vsock_frame_listener(&sock_dir, "vsock.sock_1025").unwrap();
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tap = VsockFrameTap::from_std_listener(std_listener, shutdown_rx).unwrap();

        // 1. Primary (PID 1) stream connects and establishes live framing.
        let mut primary = LocalStream::connect(&sock_path).await.unwrap();
        let frame_a = vec![0xAAu8; 64];
        write_framed(&mut primary, &frame_a).await;
        let mut rx_buf = [0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(2), tap.recv_frame(&mut rx_buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rx_buf[..n], frame_a.as_slice());
        assert!(tap.is_connected());

        // 2. Second concurrent (rogue) client connects while primary is live -> immediately closed.
        let mut rogue = LocalStream::connect(&sock_path).await.unwrap();
        let mut probe = [0u8; 16];
        let rogue_read = tokio::time::timeout(Duration::from_secs(2), rogue.read(&mut probe))
            .await
            .expect("rogue stream must close promptly");
        assert!(
            matches!(rogue_read, Ok(0) | Err(_)),
            "rogue stream must be rejected with EOF/reset, got {rogue_read:?}"
        );

        // 3. Primary stream stays completely intact both directions!
        let frame_b = vec![0xBBu8; 80];
        write_framed(&mut primary, &frame_b).await;
        let n = tokio::time::timeout(Duration::from_secs(2), tap.recv_frame(&mut rx_buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rx_buf[..n], frame_b.as_slice());

        let host_frame = vec![0xCCu8; 72];
        tap.send_frame(&host_frame).await.unwrap();
        let got_host = tokio::time::timeout(Duration::from_secs(2), read_framed(&mut primary))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_host, host_frame);

        // 4. Primary disconnects (EOF) -> replacement stream is cleanly accepted.
        drop(primary);
        for _ in 0..100 {
            if !tap.is_connected() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(!tap.is_connected());

        let mut replacement = LocalStream::connect(&sock_path).await.unwrap();
        let frame_c = vec![0xDDu8; 96];
        write_framed(&mut replacement, &frame_c).await;
        let n = tokio::time::timeout(Duration::from_secs(2), tap.recv_frame(&mut rx_buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rx_buf[..n], frame_c.as_slice());
    }

    #[tokio::test]
    async fn vsock_frame_tap_closes_stream_on_invalid_length_and_accepts_reconnect() {
        let (_dir, sock_dir) = owner_only_test_dir();
        let (std_listener, sock_path) =
            bind_vsock_frame_listener(&sock_dir, "vsock.sock_1025").unwrap();
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tap = VsockFrameTap::from_std_listener(std_listener, shutdown_rx).unwrap();

        for bad_len in [0u16, 13u16, 1515u16, u16::MAX] {
            let mut bad = LocalStream::connect(&sock_path).await.unwrap();
            bad.write_all(&bad_len.to_le_bytes()).await.unwrap();
            let mut probe = [0u8; 8];
            let res = tokio::time::timeout(Duration::from_secs(2), bad.read(&mut probe))
                .await
                .expect("invalid frame length must close stream");
            assert!(matches!(res, Ok(0) | Err(_)), "bad_len={bad_len}: {res:?}");
        }

        // Subsequent valid client connects cleanly.
        let mut good = LocalStream::connect(&sock_path).await.unwrap();
        let valid = vec![0x55u8; 64];
        write_framed(&mut good, &valid).await;
        let mut rx_buf = [0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(2), tap.recv_frame(&mut rx_buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rx_buf[..n], valid.as_slice());
    }

    #[tokio::test]
    async fn net_backend_serves_icmp_round_trip_over_vsock_frame_tap() {
        let (_dir, sock_dir) = owner_only_test_dir();
        let (std_listener, sock_path) =
            bind_vsock_frame_listener(&sock_dir, "vsock.sock_1025").unwrap();

        let policies = Arc::new(PolicyStore::new());
        let backend = NetBackend::new(policies, NetOptions::default()).unwrap();
        let (ready_tx, ready_rx) = oneshot::channel();
        let backend_bg = Arc::clone(&backend);
        let task = tokio::spawn(async move {
            backend_bg
                .serve_vsock_listener(std_listener, Some(ready_tx))
                .await
        });

        // Backend becomes ready BEFORE any guest connects.
        tokio::time::timeout(Duration::from_secs(2), ready_rx)
            .await
            .expect("reactor ready timeout")
            .expect("reactor ready dropped");

        let guest_mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
        let guest_ip = Ipv4Addr::new(192, 168, 64, 2);

        let mut guest = LocalStream::connect(&sock_path).await.unwrap();
        let ping = build_icmp_echo_request(guest_mac, guest_ip, GATEWAY_IP, 1);
        write_framed(&mut guest, &ping).await;

        let reply = tokio::time::timeout(Duration::from_secs(2), read_framed(&mut guest))
            .await
            .unwrap()
            .unwrap();
        let eth = EthernetFrame::new_checked(&reply).unwrap();
        assert_eq!(eth.ethertype(), EthernetProtocol::Ipv4);
        assert_eq!(eth.src_addr(), EthernetAddress(GATEWAY_MAC));
        assert_eq!(eth.dst_addr(), EthernetAddress(guest_mac));
        let ipv4 = Ipv4Packet::new_checked(eth.payload()).unwrap();
        assert_eq!(ipv4.src_addr(), GATEWAY_IP);
        assert_eq!(ipv4.dst_addr(), guest_ip);
        let icmp = Icmpv4Packet::new_checked(ipv4.payload()).unwrap();
        let icmp_repr = Icmpv4Repr::parse(&icmp, &ChecksumCapabilities::default()).unwrap();
        assert!(matches!(
            icmp_repr,
            Icmpv4Repr::EchoReply {
                ident: 0x4242,
                seq_no: 1,
                data: b"vsock-frame-tap-ping",
            }
        ));

        // Reconnect and send a second ICMP ping (simulating snapshot restore reconnect).
        drop(guest);
        let mut guest2 = LocalStream::connect(&sock_path).await.unwrap();
        let ping2 = build_icmp_echo_request(guest_mac, guest_ip, GATEWAY_IP, 2);
        write_framed(&mut guest2, &ping2).await;

        let reply2 = tokio::time::timeout(Duration::from_secs(2), read_framed(&mut guest2))
            .await
            .unwrap()
            .unwrap();
        let eth2 = EthernetFrame::new_checked(&reply2).unwrap();
        let ipv4_2 = Ipv4Packet::new_checked(eth2.payload()).unwrap();
        let icmp2 = Icmpv4Packet::new_checked(ipv4_2.payload()).unwrap();
        let icmp_repr2 = Icmpv4Repr::parse(&icmp2, &ChecksumCapabilities::default()).unwrap();
        assert!(matches!(
            icmp_repr2,
            Icmpv4Repr::EchoReply {
                ident: 0x4242,
                seq_no: 2,
                ..
            }
        ));

        backend.close_connections();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn bind_vsock_frame_listener_rejects_non_owner_only_dir() {
        let (_dir, sock_dir) = owner_only_test_dir();
        let status = std::process::Command::new("icacls")
            .arg(&sock_dir)
            .args(["/grant", "*S-1-5-32-545:(OI)(CI)R"])
            .status()
            .expect("run icacls to broaden DACL");
        assert!(status.success(), "icacls grant failed: {status}");

        let err = bind_vsock_frame_listener(&sock_dir, "vsock.sock_1025")
            .expect_err("must reject directory readable by BUILTIN\\Users");
        assert!(
            matches!(err, NetError::Backend(_)),
            "unexpected error: {err:?}"
        );
        assert!(!sock_dir.join("vsock.sock_1025").exists());
    }
}
