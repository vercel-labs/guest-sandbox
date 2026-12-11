//! Raw Linux `RTNETLINK` guest network configuration without external tools.
//!
//! Brings up loopback (`lo`: `127.0.0.1/8`, `::1/128`) and, when `eth0` is
//! present, configures MTU `1500`, static IPv4 `192.168.64.2/24`, link UP,
//! and default IPv4 route via `192.168.64.254`.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

/// Guest static IPv4 address on `eth0`.
pub const GUEST_IPV4_ADDR: [u8; 4] = [192, 168, 64, 2];
/// Guest static IPv4 prefix length on `eth0`.
pub const GUEST_IPV4_PREFIX_LEN: u8 = 24;
/// Guest broadcast IPv4 address on `eth0`.
pub const GUEST_IPV4_BROADCAST: [u8; 4] = [192, 168, 64, 255];
/// Guest default gateway and DNS resolver IPv4 address.
pub const GUEST_IPV4_GATEWAY: [u8; 4] = [192, 168, 64, 254];
/// Guest `eth0` MTU.
pub const GUEST_ETH0_MTU: u32 = 1500;

// Linux RTNETLINK protocol constants (architecture-independent ABI).
const RTM_NEWLINK: u16 = 16;
const RTM_NEWADDR: u16 = 20;
const RTM_NEWROUTE: u16 = 24;

const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_REPLACE: u16 = 0x0100;
const NLM_F_CREATE: u16 = 0x0400;

const NLMSG_ERROR: u16 = 0x0002;

const IFF_UP: u32 = 0x0001;
const IFLA_MTU: u16 = 4;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_BROADCAST: u16 = 4;
const IFA_F_PERMANENT: u8 = 0x80;

const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;

const RT_TABLE_MAIN: u8 = 254;
const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_HOST: u8 = 254;
const RTN_UNICAST: u8 = 1;

const AF_UNSPEC_U8: u8 = 0;
const AF_INET_U8: u8 = 2;
const AF_INET6_U8: u8 = 10;

/// Align `len` up to a 4-byte netlink boundary.
const fn nl_align(len: usize) -> usize {
    (len + 3) & !3
}

/// Append a 4-byte-aligned `rtattr` TLV to `buf`.
fn push_rtattr(buf: &mut Vec<u8>, rta_type: u16, payload: &[u8]) {
    let rta_len = u16::try_from(4 + payload.len()).expect("rtattr payload must fit u16");
    buf.extend_from_slice(&rta_len.to_ne_bytes());
    buf.extend_from_slice(&rta_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let padded = nl_align(buf.len());
    buf.resize(padded, 0);
}

/// Begin an `nlmsghdr` (16 bytes) and return the buffer.
fn begin_nlmsg(nlmsg_type: u16, nlmsg_flags: u16, seq: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&0_u32.to_ne_bytes()); // nlmsg_len placeholder
    buf.extend_from_slice(&nlmsg_type.to_ne_bytes());
    buf.extend_from_slice(&nlmsg_flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0_u32.to_ne_bytes()); // nlmsg_pid (kernel = 0)
    buf
}

/// Finalize `nlmsg_len` in the header of `buf`.
fn finish_nlmsg(mut buf: Vec<u8>) -> Vec<u8> {
    let padded = nl_align(buf.len());
    buf.resize(padded, 0);
    let len = u32::try_from(buf.len()).expect("netlink message must fit u32");
    buf[0..4].copy_from_slice(&len.to_ne_bytes());
    buf
}

/// Build an `RTM_NEWLINK` message bringing `ifindex` UP with an optional MTU.
#[must_use]
pub fn build_set_link_up_msg(ifindex: u32, mtu: Option<u32>, seq: u32) -> Vec<u8> {
    let mut buf = begin_nlmsg(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    // struct ifinfomsg (16 bytes)
    buf.push(AF_UNSPEC_U8); // ifi_family
    buf.push(0); // __ifi_pad
    buf.extend_from_slice(&0_u16.to_ne_bytes()); // ifi_type
    buf.extend_from_slice(&(ifindex.cast_signed()).to_ne_bytes()); // ifi_index
    buf.extend_from_slice(&IFF_UP.to_ne_bytes()); // ifi_flags
    buf.extend_from_slice(&IFF_UP.to_ne_bytes()); // ifi_change
    if let Some(mtu) = mtu {
        push_rtattr(&mut buf, IFLA_MTU, &mtu.to_ne_bytes());
    }
    finish_nlmsg(buf)
}

/// Build an `RTM_NEWADDR` message assigning an IPv4 address (and optional broadcast).
#[must_use]
pub fn build_add_ipv4_addr_msg(
    ifindex: u32,
    addr: [u8; 4],
    prefix_len: u8,
    broadcast: Option<[u8; 4]>,
    scope: u8,
    seq: u32,
) -> Vec<u8> {
    let mut buf = begin_nlmsg(
        RTM_NEWADDR,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    // struct ifaddrmsg (8 bytes)
    buf.push(AF_INET_U8); // ifa_family
    buf.push(prefix_len); // ifa_prefixlen
    buf.push(0); // ifa_flags
    buf.push(scope); // ifa_scope
    buf.extend_from_slice(&ifindex.to_ne_bytes()); // ifa_index

    push_rtattr(&mut buf, IFA_LOCAL, &addr);
    push_rtattr(&mut buf, IFA_ADDRESS, &addr);
    if let Some(bcast) = broadcast {
        push_rtattr(&mut buf, IFA_BROADCAST, &bcast);
    }
    finish_nlmsg(buf)
}

/// Build an `RTM_NEWADDR` message assigning an IPv6 address.
#[must_use]
pub fn build_add_ipv6_addr_msg(
    ifindex: u32,
    addr: [u8; 16],
    prefix_len: u8,
    scope: u8,
    seq: u32,
) -> Vec<u8> {
    let mut buf = begin_nlmsg(
        RTM_NEWADDR,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    // struct ifaddrmsg (8 bytes)
    buf.push(AF_INET6_U8);
    buf.push(prefix_len);
    buf.push(IFA_F_PERMANENT);
    buf.push(scope);
    buf.extend_from_slice(&ifindex.to_ne_bytes());

    push_rtattr(&mut buf, IFA_LOCAL, &addr);
    push_rtattr(&mut buf, IFA_ADDRESS, &addr);
    finish_nlmsg(buf)
}

/// Build an `RTM_NEWROUTE` message installing the default IPv4 route via `gateway`.
#[must_use]
pub fn build_add_default_ipv4_route_msg(ifindex: u32, gateway: [u8; 4], seq: u32) -> Vec<u8> {
    let mut buf = begin_nlmsg(
        RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    // struct rtmsg (12 bytes)
    buf.push(AF_INET_U8); // rtm_family
    buf.push(0); // rtm_dst_len (0.0.0.0/0)
    buf.push(0); // rtm_src_len
    buf.push(0); // rtm_tos
    buf.push(RT_TABLE_MAIN); // rtm_table
    buf.push(RTPROT_BOOT); // rtm_protocol
    buf.push(RT_SCOPE_UNIVERSE); // rtm_scope
    buf.push(RTN_UNICAST); // rtm_type
    buf.extend_from_slice(&0_u32.to_ne_bytes()); // rtm_flags

    push_rtattr(&mut buf, RTA_GATEWAY, &gateway);
    push_rtattr(&mut buf, RTA_OIF, &ifindex.to_ne_bytes());
    finish_nlmsg(buf)
}

/// Parse an `NLMSG_ERROR` ACK buffer and return `Ok(())` or the positive Linux errno.
pub fn parse_nlmsg_ack(resp: &[u8]) -> Result<(), i32> {
    if resp.len() < 20 {
        return Err(libc::EPROTO);
    }
    let msg_len = u32::from_ne_bytes([resp[0], resp[1], resp[2], resp[3]]) as usize;
    let msg_type = u16::from_ne_bytes([resp[4], resp[5]]);
    if msg_len < 20 || msg_len > resp.len() || msg_type != NLMSG_ERROR {
        return Err(libc::EPROTO);
    }
    let error = i32::from_ne_bytes([resp[16], resp[17], resp[18], resp[19]]);
    if error == 0 {
        Ok(())
    } else {
        Err(error.saturating_neg())
    }
}

/// Configure guest `lo` and optional `eth0` interfaces over raw `RTNETLINK`.
#[cfg(target_os = "linux")]
pub fn configure_guest_network() -> std::io::Result<()> {
    let mut sock = NetlinkSocket::open()?;

    let lo_index = if_nametoindex(c"lo");
    if lo_index != 0 {
        let msg = build_add_ipv4_addr_msg(
            lo_index,
            [127, 0, 0, 1],
            8,
            None,
            RT_SCOPE_HOST,
            sock.next_seq(),
        );
        sock.send_expect_ok(&msg, true)?;
        let ipv6_loopback = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let msg =
            build_add_ipv6_addr_msg(lo_index, ipv6_loopback, 128, RT_SCOPE_HOST, sock.next_seq());
        if let Err(error) = sock.send_expect_ok(&msg, true) {
            eprintln!("guest-sandbox-guest-agent: warning: could not add ::1/128 on lo: {error}");
        }
        let msg = build_set_link_up_msg(lo_index, None, sock.next_seq());
        sock.send_expect_ok(&msg, false)?;
    }

    let eth0_index = if_nametoindex(c"eth0");
    if eth0_index != 0 {
        let msg = build_set_link_up_msg(eth0_index, Some(GUEST_ETH0_MTU), sock.next_seq());
        sock.send_expect_ok(&msg, false)?;
        let msg = build_add_ipv4_addr_msg(
            eth0_index,
            GUEST_IPV4_ADDR,
            GUEST_IPV4_PREFIX_LEN,
            Some(GUEST_IPV4_BROADCAST),
            RT_SCOPE_UNIVERSE,
            sock.next_seq(),
        );
        sock.send_expect_ok(&msg, true)?;
        let msg = build_add_default_ipv4_route_msg(eth0_index, GUEST_IPV4_GATEWAY, sock.next_seq());
        sock.send_expect_ok(&msg, true)?;
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn if_nametoindex(name: &std::ffi::CStr) -> u32 {
    unsafe { libc::if_nametoindex(name.as_ptr()) }
}

#[cfg(target_os = "linux")]
struct NetlinkSocket {
    fd: std::os::fd::OwnedFd,
    seq: u32,
}

#[cfg(target_os = "linux")]
impl NetlinkSocket {
    fn open() -> std::io::Result<Self> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if raw < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family =
            libc::sa_family_t::try_from(libc::AF_NETLINK).expect("AF_NETLINK must fit sa_family_t");
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_nl>())
                    .expect("sockaddr_nl size must fit socklen_t"),
            )
        };
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self { fd, seq: 1 })
    }

    fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1);
        s
    }

    fn send_expect_ok(&self, msg: &[u8], allow_eexist: bool) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;

        let sent = unsafe {
            libc::send(
                self.fd.as_raw_fd(),
                msg.as_ptr().cast::<libc::c_void>(),
                msg.len(),
                0,
            )
        };
        if sent < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut resp = [0_u8; 4096];
        let received = unsafe {
            libc::recv(
                self.fd.as_raw_fd(),
                resp.as_mut_ptr().cast::<libc::c_void>(),
                resp.len(),
                0,
            )
        };
        if received < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let n = usize::try_from(received).unwrap_or(0);
        match parse_nlmsg_ack(&resp[..n]) {
            Ok(()) => Ok(()),
            Err(errno) if allow_eexist && errno == libc::EEXIST => Ok(()),
            Err(errno) => Err(std::io::Error::from_raw_os_error(errno)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_aligned_set_link_up_with_mtu() {
        let msg = build_set_link_up_msg(2, Some(GUEST_ETH0_MTU), 7);
        // 16 (nlmsghdr) + 16 (ifinfomsg) + 8 (IFLA_MTU rtattr) = 40
        assert_eq!(msg.len(), 40);
        assert_eq!(u32::from_ne_bytes(msg[0..4].try_into().unwrap()), 40);
        assert_eq!(
            u16::from_ne_bytes(msg[4..6].try_into().unwrap()),
            RTM_NEWLINK
        );
        assert_eq!(
            u16::from_ne_bytes(msg[6..8].try_into().unwrap()),
            NLM_F_REQUEST | NLM_F_ACK
        );
        assert_eq!(u32::from_ne_bytes(msg[8..12].try_into().unwrap()), 7);
        assert_eq!(i32::from_ne_bytes(msg[20..24].try_into().unwrap()), 2);
        assert_eq!(u32::from_ne_bytes(msg[24..28].try_into().unwrap()), IFF_UP);
        assert_eq!(u32::from_ne_bytes(msg[28..32].try_into().unwrap()), IFF_UP);
        assert_eq!(u16::from_ne_bytes(msg[32..34].try_into().unwrap()), 8);
        assert_eq!(
            u16::from_ne_bytes(msg[34..36].try_into().unwrap()),
            IFLA_MTU
        );
        assert_eq!(
            u32::from_ne_bytes(msg[36..40].try_into().unwrap()),
            GUEST_ETH0_MTU
        );
    }

    #[test]
    fn builds_aligned_ipv4_addr_and_default_route() {
        let addr_msg = build_add_ipv4_addr_msg(
            2,
            GUEST_IPV4_ADDR,
            GUEST_IPV4_PREFIX_LEN,
            Some(GUEST_IPV4_BROADCAST),
            RT_SCOPE_UNIVERSE,
            8,
        );
        // 16 (nlmsghdr) + 8 (ifaddrmsg) + 3 * 8 (LOCAL, ADDRESS, BROADCAST) = 48
        assert_eq!(addr_msg.len(), 48);
        assert_eq!(addr_msg[16], AF_INET_U8);
        assert_eq!(addr_msg[17], 24);
        assert_eq!(&addr_msg[28..32], &GUEST_IPV4_ADDR);
        assert_eq!(&addr_msg[36..40], &GUEST_IPV4_ADDR);
        assert_eq!(&addr_msg[44..48], &GUEST_IPV4_BROADCAST);

        let route_msg = build_add_default_ipv4_route_msg(2, GUEST_IPV4_GATEWAY, 9);
        // 16 (nlmsghdr) + 12 (rtmsg) + 8 (RTA_GATEWAY) + 8 (RTA_OIF) = 44
        assert_eq!(route_msg.len(), 44);
        assert_eq!(route_msg[16], AF_INET_U8);
        assert_eq!(route_msg[20], RT_TABLE_MAIN);
        assert_eq!(route_msg[23], RTN_UNICAST);
        assert_eq!(&route_msg[32..36], &GUEST_IPV4_GATEWAY);
        assert_eq!(u32::from_ne_bytes(route_msg[40..44].try_into().unwrap()), 2);
    }

    #[test]
    fn parses_nlmsg_ack_success_and_error() {
        let mut ack = vec![0_u8; 36];
        ack[0..4].copy_from_slice(&36_u32.to_ne_bytes());
        ack[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        ack[16..20].copy_from_slice(&0_i32.to_ne_bytes());
        assert_eq!(parse_nlmsg_ack(&ack), Ok(()));

        ack[16..20].copy_from_slice(&(-libc::EEXIST).to_ne_bytes());
        assert_eq!(parse_nlmsg_ack(&ack), Err(libc::EEXIST));
    }

    #[test]
    fn builds_aligned_ipv6_loopback_addr() {
        let lo_v6 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let msg = build_add_ipv6_addr_msg(1, lo_v6, 128, RT_SCOPE_HOST, 3);
        // 16 (nlmsghdr) + 8 (ifaddrmsg) + 2 * 20 (LOCAL, ADDRESS) = 64
        assert_eq!(msg.len(), 64);
        assert_eq!(msg[16], AF_INET6_U8);
        assert_eq!(msg[17], 128);
        assert_eq!(&msg[28..44], &lo_v6);
        assert_eq!(&msg[48..64], &lo_v6);
    }
}
