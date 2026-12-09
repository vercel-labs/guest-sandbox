//! Guest-side `eth0` TAP device and `AF_VSOCK` Ethernet frame relay (RFC 0013).
//!
//! On rootless Linux Firecracker microVMs (no host `virtio-net` or host TAP),
//! PID 1 opens `/dev/net/tun` with `IFF_TAP | IFF_NO_PI` named `eth0` and
//! relays raw Layer-2 Ethernet frames over a guest-initiated `AF_VSOCK` stream
//! to `(VMADDR_CID_HOST, port)` using a 2-byte little-endian `u16` length
//! prefix (`14..=1514` bytes).

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::VecDeque;

/// Minimum valid Ethernet frame length (14-byte header: dst MAC + src MAC + `EtherType`).
pub const MIN_ETH_FRAME_BYTES: usize = 14;
/// Maximum valid Ethernet frame length (14-byte header + 1500-byte MTU payload).
pub const MAX_ETH_FRAME_BYTES: usize = 1514;
/// Wire prefix length for framed Ethernet packets (little-endian `u16`).
pub const FRAME_LEN_PREFIX_BYTES: usize = 2;
/// TAP read buffer size (exceeds 1514 bytes so oversized frames are detected and
/// dropped cleanly rather than truncating silently or tearing down the vsock stream).
pub const TAP_READ_BUF_BYTES: usize = 2048;
/// Bounded TAP -> vsock transmit queue capacity in frames.
pub const MAX_TX_QUEUE_FRAMES: usize = 256;

/// Returns `true` when `len` is a valid standard Ethernet frame size (`14..=1514`).
#[must_use]
pub const fn is_valid_frame_len(len: usize) -> bool {
    len >= MIN_ETH_FRAME_BYTES && len <= MAX_ETH_FRAME_BYTES
}

/// Encode a raw Ethernet frame with its 2-byte little-endian length prefix.
///
/// Returns `None` if `frame.len()` is outside `14..=1514` bytes.
#[must_use]
pub fn encode_framed_packet(frame: &[u8]) -> Option<Vec<u8>> {
    if !is_valid_frame_len(frame.len()) {
        return None;
    }
    let len_u16 = u16::try_from(frame.len()).ok()?;
    let mut out = Vec::with_capacity(FRAME_LEN_PREFIX_BYTES + frame.len());
    out.extend_from_slice(&len_u16.to_le_bytes());
    out.extend_from_slice(frame);
    Some(out)
}

/// Bounded transmit queue holding length-prefixed Ethernet frames for TAP -> vsock.
///
/// Drops newly arriving frames on backpressure (tail drop) so a partially
/// written head frame is never split or corrupted on the byte stream.
#[derive(Debug)]
pub struct FrameTxQueue {
    queue: VecDeque<Vec<u8>>,
    write_offset: usize,
    max_frames: usize,
}

impl FrameTxQueue {
    /// Create a transmit queue holding at most `max_frames` frames.
    #[must_use]
    pub fn new(max_frames: usize) -> Self {
        Self {
            queue: VecDeque::with_capacity(max_frames.min(MAX_TX_QUEUE_FRAMES)),
            write_offset: 0,
            max_frames,
        }
    }

    /// Returns `true` if there are no queued frames awaiting transmission.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Number of frames currently buffered in the queue.
    #[cfg(test)]
    #[must_use]
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// Enqueue a raw Ethernet frame if its length is valid (`14..=1514`) and
    /// capacity remains; returns `true` if enqueued or `false` if dropped.
    pub fn push_frame(&mut self, raw_eth_frame: &[u8]) -> bool {
        if self.queue.len() >= self.max_frames {
            return false;
        }
        let Some(framed) = encode_framed_packet(raw_eth_frame) else {
            return false;
        };
        self.queue.push_back(framed);
        true
    }

    /// Remaining unsent byte slice of the head frame, if any.
    #[must_use]
    pub fn front_remaining(&self) -> Option<&[u8]> {
        let front = self.queue.front()?;
        front.get(self.write_offset..)
    }

    /// Advance the head frame by `written` bytes, popping it once completely sent.
    pub fn advance(&mut self, written: usize) {
        let Some(front) = self.queue.front() else {
            self.write_offset = 0;
            return;
        };
        let next_offset = self.write_offset.saturating_add(written);
        if next_offset >= front.len() {
            self.queue.pop_front();
            self.write_offset = 0;
        } else {
            self.write_offset = next_offset;
        }
    }

    /// Discard all queued frames (used when resetting the vsock stream).
    pub fn clear(&mut self) {
        self.queue.clear();
        self.write_offset = 0;
    }
}

/// Framing error returned by [`FrameStreamDecoder`] when the stream length prefix is invalid.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameDecodeError {
    /// Received a 2-byte little-endian length prefix outside `14..=1514` bytes.
    InvalidFrameLength(u16),
}

/// Fixed-memory incremental decoder for length-prefixed Ethernet frames read from `AF_VSOCK`.
#[derive(Debug)]
pub struct FrameStreamDecoder {
    len_buf: [u8; FRAME_LEN_PREFIX_BYTES],
    len_filled: usize,
    frame_len: usize,
    payload: Vec<u8>,
    payload_filled: usize,
}

impl Default for FrameStreamDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameStreamDecoder {
    /// Create a new decoder with a single reusable `MAX_ETH_FRAME_BYTES` buffer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            len_buf: [0; FRAME_LEN_PREFIX_BYTES],
            len_filled: 0,
            frame_len: 0,
            payload: vec![0; MAX_ETH_FRAME_BYTES],
            payload_filled: 0,
        }
    }

    /// Reset all partial framing state (used after vsock disconnect/reconnect).
    pub fn reset(&mut self) {
        self.len_filled = 0;
        self.frame_len = 0;
        self.payload_filled = 0;
    }

    /// Feed arbitrary stream bytes and invoke `on_frame` for each complete Ethernet frame.
    pub fn feed<F>(&mut self, mut chunk: &[u8], mut on_frame: F) -> Result<(), FrameDecodeError>
    where
        F: FnMut(&[u8]),
    {
        while !chunk.is_empty() {
            if self.frame_len == 0 {
                let need = FRAME_LEN_PREFIX_BYTES.saturating_sub(self.len_filled);
                let take = need.min(chunk.len());
                if let (Some(dst), Some(src)) = (
                    self.len_buf
                        .get_mut(self.len_filled..self.len_filled + take),
                    chunk.get(..take),
                ) {
                    dst.copy_from_slice(src);
                }
                self.len_filled += take;
                chunk = &chunk[take..];

                if self.len_filled == FRAME_LEN_PREFIX_BYTES {
                    let raw_len = u16::from_le_bytes(self.len_buf);
                    let len = usize::from(raw_len);
                    self.len_filled = 0;
                    if !is_valid_frame_len(len) {
                        return Err(FrameDecodeError::InvalidFrameLength(raw_len));
                    }
                    self.frame_len = len;
                    self.payload_filled = 0;
                }
            } else {
                let need = self.frame_len.saturating_sub(self.payload_filled);
                let take = need.min(chunk.len());
                if let (Some(dst), Some(src)) = (
                    self.payload
                        .get_mut(self.payload_filled..self.payload_filled + take),
                    chunk.get(..take),
                ) {
                    dst.copy_from_slice(src);
                }
                self.payload_filled += take;
                chunk = &chunk[take..];

                if self.payload_filled == self.frame_len {
                    if let Some(frame) = self.payload.get(..self.frame_len) {
                        on_frame(frame);
                    }
                    self.frame_len = 0;
                    self.payload_filled = 0;
                }
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{
        FrameDecodeError, FrameStreamDecoder, FrameTxQueue, MAX_TX_QUEUE_FRAMES, TAP_READ_BUF_BYTES,
    };
    use std::{
        io,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
        sync::mpsc,
        time::Duration,
    };

    const IFF_TAP: i16 = 0x0002;
    const IFF_NO_PI: i16 = 0x1000;
    #[allow(clippy::cast_possible_wrap, clippy::cast_lossless)]
    const TUNSETIFF: libc::Ioctl = 0x4004_54ca_u32 as libc::Ioctl;
    const VSOCK_READ_BUF_BYTES: usize = 16 * 1024;
    const MAX_BATCH_READS_PER_POLL: usize = 64;
    const INITIAL_RECONNECT_BACKOFF: Duration = Duration::from_millis(10);
    const MAX_RECONNECT_BACKOFF: Duration = Duration::from_millis(250);

    #[repr(C)]
    struct IfReq {
        ifr_name: [u8; 16],
        ifr_flags: i16,
        _pad: [u8; 22],
    }

    /// Open `/dev/net/tun` and attach a Layer-2 TAP interface named `eth0`
    /// (`IFF_TAP | IFF_NO_PI`, without `IFF_VNET_HDR` so GSO/TSO stay disabled).
    pub fn open_eth0_tap() -> io::Result<OwnedFd> {
        let raw_fd = unsafe {
            libc::open(
                c"/dev/net/tun".as_ptr(),
                libc::O_RDWR | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let mut ifr = IfReq {
            ifr_name: [0; 16],
            ifr_flags: IFF_TAP | IFF_NO_PI,
            _pad: [0; 22],
        };
        ifr.ifr_name[..4].copy_from_slice(b"eth0");

        let rc = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF, &raw mut ifr) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    }

    /// Spawn a dedicated, panic-free OS thread (isolated from Tokio) relaying
    /// Ethernet frames full-duplex between `tap_fd` and `(VMADDR_CID_HOST, port)`.
    ///
    /// Signals the returned receiver once the first vsock connection succeeds.
    /// On vsock reset/EOF (for example `VIRTIO_VSOCK_EVENT_TRANSPORT_RESET` on
    /// Firecracker snapshot restore), drops only the vsock fd while keeping
    /// `tap_fd` and `eth0` intact and reconnects automatically.
    #[must_use]
    pub fn spawn_eth0_vsock_relay(tap_fd: OwnedFd, port: u32) -> mpsc::Receiver<()> {
        let (ready_tx, ready_rx) = mpsc::channel();
        if let Err(error) = std::thread::Builder::new()
            .name("eth0-vsock-relay".to_string())
            .spawn(move || relay_thread_main(&tap_fd, port, ready_tx))
        {
            eprintln!(
                "local-sandbox-guest-agent: warning: failed spawning eth0-vsock-relay thread: {error}"
            );
        }
        ready_rx
    }

    fn set_nonblocking(fd: &OwnedFd) -> io::Result<()> {
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn relay_thread_main(tap_fd: &OwnedFd, port: u32, ready_tx: mpsc::Sender<()>) {
        let mut ready_tx = Some(ready_tx);
        let mut tx_queue = FrameTxQueue::new(MAX_TX_QUEUE_FRAMES);
        let mut decoder = FrameStreamDecoder::new();
        let mut tap_buf = [0_u8; TAP_READ_BUF_BYTES];
        let mut vsock_buf = [0_u8; VSOCK_READ_BUF_BYTES];
        let mut backoff = INITIAL_RECONNECT_BACKOFF;

        loop {
            let Ok(vsock_fd) =
                crate::vsock_raw::connect_vsock(crate::vsock_raw::VMADDR_CID_HOST, port)
            else {
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(MAX_RECONNECT_BACKOFF);
                continue;
            };

            if let Err(error) = set_nonblocking(&vsock_fd) {
                eprintln!(
                    "local-sandbox-guest-agent: warning: eth0 vsock O_NONBLOCK failed: {error}"
                );
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(MAX_RECONNECT_BACKOFF);
                continue;
            }

            backoff = INITIAL_RECONNECT_BACKOFF;
            tx_queue.clear();
            decoder.reset();

            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(());
            }

            run_relay_session(
                tap_fd,
                &vsock_fd,
                &mut tx_queue,
                &mut decoder,
                &mut tap_buf,
                &mut vsock_buf,
            );
            // `vsock_fd` drops here while `tap_fd` stays open so `eth0` remains up.
        }
    }

    fn run_relay_session(
        tap_fd: &OwnedFd,
        vsock_fd: &OwnedFd,
        tx_queue: &mut FrameTxQueue,
        decoder: &mut FrameStreamDecoder,
        tap_buf: &mut [u8; TAP_READ_BUF_BYTES],
        vsock_buf: &mut [u8; VSOCK_READ_BUF_BYTES],
    ) {
        loop {
            let vsock_poll_mask = if tx_queue.is_empty() {
                libc::POLLIN
            } else {
                libc::POLLIN | libc::POLLOUT
            };
            let mut fds = [
                libc::pollfd {
                    fd: tap_fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: vsock_fd.as_raw_fd(),
                    events: vsock_poll_mask,
                    revents: 0,
                },
            ];

            let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                eprintln!("local-sandbox-guest-agent: warning: eth0 relay poll error: {err}");
                return;
            }

            let tap_ready = fds[0].revents;
            let vsock_ready = fds[1].revents;

            if tap_ready & libc::POLLIN != 0 {
                drain_tap_into_tx_queue(tap_fd, tx_queue, tap_buf);
            } else if tap_ready & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                // Keep the relay alive without busy-spinning if TAP is temporarily down.
                std::thread::sleep(Duration::from_millis(50));
            }

            if vsock_ready & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                return;
            }

            if vsock_ready & libc::POLLIN != 0
                && !drain_vsock_into_tap(vsock_fd, tap_fd, decoder, vsock_buf)
            {
                return;
            }

            if !tx_queue.is_empty() && !flush_tx_queue_to_vsock(vsock_fd, tx_queue) {
                return;
            }
        }
    }

    fn drain_tap_into_tx_queue(
        tap_fd: &OwnedFd,
        tx_queue: &mut FrameTxQueue,
        tap_buf: &mut [u8; TAP_READ_BUF_BYTES],
    ) {
        for _ in 0..MAX_BATCH_READS_PER_POLL {
            let n = unsafe {
                libc::read(
                    tap_fd.as_raw_fd(),
                    tap_buf.as_mut_ptr().cast::<libc::c_void>(),
                    tap_buf.len(),
                )
            };
            if n > 0 {
                let len = n.cast_unsigned();
                if let Some(frame) = tap_buf.get(..len) {
                    let _ = tx_queue.push_frame(frame);
                }
                continue;
            }
            if n == 0 {
                break;
            }
            let err = io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::EINTR | libc::EMSGSIZE)) {
                continue;
            }
            break;
        }
    }

    /// Returns `false` if `vsock_fd` hit EOF/reset/framing error and must reconnect.
    fn drain_vsock_into_tap(
        vsock_fd: &OwnedFd,
        tap_fd: &OwnedFd,
        decoder: &mut FrameStreamDecoder,
        vsock_buf: &mut [u8; VSOCK_READ_BUF_BYTES],
    ) -> bool {
        for _ in 0..MAX_BATCH_READS_PER_POLL {
            let n = unsafe {
                libc::read(
                    vsock_fd.as_raw_fd(),
                    vsock_buf.as_mut_ptr().cast::<libc::c_void>(),
                    vsock_buf.len(),
                )
            };
            if n == 0 {
                return false;
            }
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    return true;
                }
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return false;
            }
            let len = n.cast_unsigned();
            if let Some(chunk) = vsock_buf.get(..len) {
                match decoder.feed(chunk, |frame| write_tap_frame(tap_fd, frame)) {
                    Ok(()) => {}
                    Err(FrameDecodeError::InvalidFrameLength(bad_len)) => {
                        eprintln!(
                            "local-sandbox-guest-agent: warning: invalid vsock Ethernet frame length {bad_len}; reconnecting"
                        );
                        return false;
                    }
                }
            }
        }
        true
    }

    fn write_tap_frame(tap_fd: &OwnedFd, frame: &[u8]) {
        loop {
            let n = unsafe {
                libc::write(
                    tap_fd.as_raw_fd(),
                    frame.as_ptr().cast::<libc::c_void>(),
                    frame.len(),
                )
            };
            if n >= 0 {
                return;
            }
            if io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                // Drop RX frame on TAP backpressure or interface-down state without tearing down vsock.
                return;
            }
        }
    }

    /// Returns `false` if `vsock_fd` hit EOF/reset/error and must reconnect.
    fn flush_tx_queue_to_vsock(vsock_fd: &OwnedFd, tx_queue: &mut FrameTxQueue) -> bool {
        while let Some(slice) = tx_queue.front_remaining() {
            let n = unsafe {
                libc::send(
                    vsock_fd.as_raw_fd(),
                    slice.as_ptr().cast::<libc::c_void>(),
                    slice.len(),
                    libc::MSG_NOSIGNAL,
                )
            };
            if n > 0 {
                tx_queue.advance(n.cast_unsigned());
                continue;
            }
            if n == 0 {
                return false;
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return true;
            }
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return false;
        }
        true
    }
}

#[cfg(target_os = "linux")]
pub use linux::{open_eth0_tap, spawn_eth0_vsock_relay};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ethernet_frame_length_bounds() {
        assert!(!is_valid_frame_len(0));
        assert!(!is_valid_frame_len(MIN_ETH_FRAME_BYTES - 1));
        assert!(is_valid_frame_len(MIN_ETH_FRAME_BYTES));
        assert!(is_valid_frame_len(64));
        assert!(is_valid_frame_len(MAX_ETH_FRAME_BYTES));
        assert!(!is_valid_frame_len(MAX_ETH_FRAME_BYTES + 1));
        assert!(!is_valid_frame_len(TAP_READ_BUF_BYTES));
    }

    #[test]
    fn encodes_and_decodes_frames_across_arbitrary_chunk_boundaries() {
        let f1 = vec![0x11_u8; MIN_ETH_FRAME_BYTES];
        let f2: Vec<u8> = (0..128_u8).collect();
        let f3 = vec![0xab_u8; MAX_ETH_FRAME_BYTES];

        let mut wire = Vec::new();
        wire.extend_from_slice(&encode_framed_packet(&f1).unwrap());
        wire.extend_from_slice(&encode_framed_packet(&f2).unwrap());
        wire.extend_from_slice(&encode_framed_packet(&f3).unwrap());

        // Check little-endian prefix on f1 (14 = 0x000e) and f3 (1514 = 0x05ea).
        assert_eq!(&wire[0..2], &[14, 0]);
        let f3_prefix_offset = (2 + f1.len()) + (2 + f2.len());
        assert_eq!(&wire[f3_prefix_offset..f3_prefix_offset + 2], &[0xea, 0x05]);

        // Feed 1 byte at a time to exercise split length headers and payloads.
        let mut decoder = FrameStreamDecoder::new();
        let mut frames = Vec::new();
        for byte in &wire {
            decoder
                .feed(std::slice::from_ref(byte), |frame| {
                    frames.push(frame.to_vec());
                })
                .unwrap();
        }
        assert_eq!(frames, vec![f1.clone(), f2.clone(), f3.clone()]);

        // Feed all coalesced frames in a single chunk.
        frames.clear();
        decoder
            .feed(&wire, |frame| frames.push(frame.to_vec()))
            .unwrap();
        assert_eq!(frames, vec![f1, f2, f3]);
    }

    #[test]
    fn decoder_rejects_out_of_range_lengths_and_recovers_after_reset() {
        let mut decoder = FrameStreamDecoder::new();
        let err = decoder.feed(&0_u16.to_le_bytes(), |_| {}).unwrap_err();
        assert_eq!(err, FrameDecodeError::InvalidFrameLength(0));

        decoder.reset();
        let err = decoder.feed(&13_u16.to_le_bytes(), |_| {}).unwrap_err();
        assert_eq!(err, FrameDecodeError::InvalidFrameLength(13));

        decoder.reset();
        let err = decoder.feed(&1515_u16.to_le_bytes(), |_| {}).unwrap_err();
        assert_eq!(err, FrameDecodeError::InvalidFrameLength(1515));

        // Reset restores clean parsing for subsequent streams (e.g. after snapshot restore).
        decoder.reset();
        let valid = vec![0x42_u8; 60];
        let encoded = encode_framed_packet(&valid).unwrap();
        let mut got = Vec::new();
        decoder
            .feed(&encoded, |frame| got.push(frame.to_vec()))
            .unwrap();
        assert_eq!(got, vec![valid]);
    }

    #[test]
    fn tx_queue_drops_invalid_frames_and_enforces_backpressure_preserving_partial_head() {
        let mut q = FrameTxQueue::new(2);
        assert!(q.is_empty());

        // Reject undersized and oversized frames.
        assert!(!q.push_frame(&[0_u8; 13]));
        assert!(!q.push_frame(&[0_u8; 1515]));
        assert!(q.is_empty());

        let first = vec![0xaa_u8; 20];
        let second = vec![0xbb_u8; 24];
        let third = vec![0xcc_u8; 30];

        assert!(q.push_frame(&first));
        assert!(q.push_frame(&second));
        // Queue is full (2 frames): tail-drop third frame cleanly.
        assert!(!q.push_frame(&third));
        assert_eq!(q.len(), 2);

        // Simulate partial write of head frame (5 bytes written), then another full drop.
        let head = q.front_remaining().unwrap().to_vec();
        assert_eq!(head.len(), 22);
        q.advance(5);
        assert!(!q.push_frame(&third));
        assert_eq!(q.front_remaining().unwrap(), &head[5..]);

        // Finish head frame, now space opens for third frame.
        q.advance(head.len() - 5);
        assert_eq!(q.len(), 1);
        assert!(q.push_frame(&third));
        assert_eq!(q.len(), 2);

        // Clear resets queue and write offset cleanly for reconnect.
        q.advance(3);
        q.clear();
        assert!(q.is_empty());
        assert_eq!(q.front_remaining(), None);
    }
}
