//! `smoltcp::phy::Device` Ethernet tap adapter, `filtered_endpoint` packet admission
//! filter, and explicit `ICMPv4` echo handling for `192.168.64.254` / `192.168.64.1`.

use crate::policy::{PolicyStore, ServiceStore};
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;
use smoltcp::wire::{
    ArpPacket, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol, HardwareAddress,
    Icmpv4Packet, Icmpv4Repr, IpAddress, IpCidr, IpProtocol, Ipv4Address, Ipv4Cidr, Ipv4Packet,
    Ipv4Repr,
};
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

/// Guest subnet CIDR (`192.168.64.0/24`).
pub const GUEST_SUBNET: &str = "192.168.64.0/24";

/// Virtual gateway IP address (`192.168.64.254`).
pub const GATEWAY_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 64, 254);

/// Virtual host IP address (`192.168.64.1`).
pub const HOST_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 64, 1);

/// Guest subnet broadcast IP address (`192.168.64.255`).
pub const BROADCAST_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 64, 255);

/// Host loopback IP address (`127.0.0.1`).
pub const HOST_LOOPBACK_IP: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// Gateway Ethernet MAC address (`5a:94:ef:e4:0c:dd`).
pub const GATEWAY_MAC: [u8; 6] = [0x5a, 0x94, 0xef, 0xe4, 0x0c, 0xdd];

/// Reserved host Ethernet MAC address (`5a:94:ef:e4:0c:de`).
pub const HOST_MAC: [u8; 6] = [0x5a, 0x94, 0xef, 0xe4, 0x0c, 0xde];

/// Tap device MTU (`1500` bytes).
pub const TAP_MTU: usize = 1500;

/// Packet admission filter enforcing `subnets.deny` and gateway/DHCP/DNS boundaries.
#[derive(Clone)]
pub struct FilteredEndpoint {
    policies: Arc<PolicyStore>,
    services: Option<Arc<ServiceStore>>,
}

impl std::fmt::Debug for FilteredEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilteredEndpoint")
            .field("has_services", &self.services.is_some())
            .finish_non_exhaustive()
    }
}

impl FilteredEndpoint {
    /// Creates a [`FilteredEndpoint`] enforcing `policies` and exempting TCP to active
    /// registered `.internal` service VIPs in `services` from `subnets.deny`.
    #[must_use]
    pub const fn new(policies: Arc<PolicyStore>, services: Option<Arc<ServiceStore>>) -> Self {
        Self { policies, services }
    }

    /// Returns `true` if the raw L2 Ethernet `frame` is admitted into `smoltcp::Interface`.
    #[must_use]
    pub fn allows_ethernet_frame(&self, frame: &[u8]) -> bool {
        let Ok(eth) = EthernetFrame::new_checked(frame) else {
            return false;
        };
        match eth.ethertype() {
            EthernetProtocol::Arp => allow_arp_frame(eth.payload()),
            EthernetProtocol::Ipv4 => {
                let payload = eth.payload();
                if self.policies.has_subnet_deny() && !self.allows_ipv4_subnets(payload) {
                    return false;
                }
                if !self.policies.is_restrictive() {
                    return true;
                }
                let Ok(ip) = Ipv4Packet::new_checked(payload) else {
                    return false;
                };
                let dst = ip.dst_addr();
                dst == GATEWAY_IP
                    || dst == HOST_IP
                    || dst == BROADCAST_IP
                    || dst == Ipv4Addr::BROADCAST
                    || ip.next_header() == IpProtocol::Tcp
            }
            EthernetProtocol::Ipv6 | EthernetProtocol::Unknown(_) => false,
        }
    }

    /// Checks IPv4 `subnets.deny` rules.
    ///
    /// Gateway, host VIP, and broadcast addresses are always allowed here; TCP packets
    /// targeting an active registered `.internal` service VIP are exempted from `subnets.deny`.
    #[must_use]
    pub fn allows_ipv4_subnets(&self, ip_bytes: &[u8]) -> bool {
        let Ok(ip) = Ipv4Packet::new_checked(ip_bytes) else {
            return false;
        };
        let dst = ip.dst_addr();
        if dst == GATEWAY_IP || dst == HOST_IP || dst == BROADCAST_IP || dst == Ipv4Addr::BROADCAST
        {
            return true;
        }
        let addr = IpAddr::V4(dst);
        if ip.next_header() == IpProtocol::Tcp {
            if let Some(services) = &self.services {
                if services.by_ip(addr).is_some() {
                    return true;
                }
            }
        }
        !self.policies.denies_destination(addr)
    }

    /// Checks IPv6 `subnets.deny` rules.
    #[must_use]
    pub fn allows_ipv6_subnets(&self, ip_bytes: &[u8]) -> bool {
        if ip_bytes.len() < 40 || (ip_bytes[0] >> 4) != 6 {
            return false;
        }
        let payload_len = usize::from(u16::from_be_bytes([ip_bytes[4], ip_bytes[5]]));
        if ip_bytes.len() < 40 + payload_len {
            return false;
        }
        let Ok(dst_bytes): Result<[u8; 16], _> = ip_bytes[24..40].try_into() else {
            return false;
        };
        let addr = IpAddr::V6(Ipv6Addr::from(dst_bytes));
        !self.policies.denies_destination(addr)
    }

    /// Builds an explicit `ICMPv4` Echo Reply frame ONLY when `dst_ip` is `192.168.64.254` or
    /// `192.168.64.1` and not blocked by `subnets.deny`.
    ///
    /// Returns `None` for non-ICMP frames, non-Echo-Request ICMP packets, or any external IP
    /// (preventing ICMP echo spoofing when `any_ip` is enabled).
    #[must_use]
    pub fn try_build_icmp_echo_reply(&self, frame: &[u8]) -> Option<Vec<u8>> {
        let eth = EthernetFrame::new_checked(frame).ok()?;
        if eth.ethertype() != EthernetProtocol::Ipv4 {
            return None;
        }
        let ipv4 = Ipv4Packet::new_checked(eth.payload()).ok()?;
        let checksums = ChecksumCapabilities::default();
        let ipv4_repr = Ipv4Repr::parse(&ipv4, &checksums).ok()?;
        if ipv4_repr.next_header != IpProtocol::Icmp {
            return None;
        }
        let icmp = Icmpv4Packet::new_checked(ipv4.payload()).ok()?;
        let icmp_repr = Icmpv4Repr::parse(&icmp, &checksums).ok()?;
        let Icmpv4Repr::EchoRequest {
            ident,
            seq_no,
            data,
        } = icmp_repr
        else {
            return None;
        };

        let dst_ip = ipv4_repr.dst_addr;
        if dst_ip != GATEWAY_IP && dst_ip != HOST_IP {
            return None;
        }
        if self.policies.denies_destination(IpAddr::V4(dst_ip)) {
            return None;
        }

        let reply_icmp = Icmpv4Repr::EchoReply {
            ident,
            seq_no,
            data,
        };
        let reply_ip = Ipv4Repr {
            src_addr: ipv4_repr.dst_addr,
            dst_addr: ipv4_repr.src_addr,
            next_header: IpProtocol::Icmp,
            payload_len: reply_icmp.buffer_len(),
            hop_limit: 64,
        };
        let ip_len = reply_ip.buffer_len() + reply_ip.payload_len;
        let total_len = EthernetFrame::<&[u8]>::buffer_len(ip_len);
        let mut out = vec![0u8; total_len];
        {
            let mut out_eth = EthernetFrame::new_unchecked(&mut out);
            out_eth.set_src_addr(EthernetAddress(GATEWAY_MAC));
            out_eth.set_dst_addr(eth.src_addr());
            out_eth.set_ethertype(EthernetProtocol::Ipv4);

            let mut out_ip = Ipv4Packet::new_unchecked(out_eth.payload_mut());
            reply_ip.emit(&mut out_ip, &checksums);

            let mut out_icmp = Icmpv4Packet::new_unchecked(out_ip.payload_mut());
            reply_icmp.emit(&mut out_icmp, &checksums);
        }
        Some(out)
    }
}

fn allow_arp_frame(arp_payload: &[u8]) -> bool {
    let Ok(arp) = ArpPacket::new_checked(arp_payload) else {
        return false;
    };
    let Ok(ArpRepr::EthernetIpv4 {
        target_protocol_addr,
        ..
    }) = ArpRepr::parse(&arp)
    else {
        return false;
    };
    let target = target_protocol_addr;
    target == GATEWAY_IP || target == HOST_IP
}

/// Virtual Ethernet `smoltcp::phy::Device` backed by in-memory RX/TX frame queues.
#[derive(Debug, Default)]
pub struct TapDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl TapDevice {
    /// Creates an empty [`TapDevice`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Enqueues one inbound Ethernet frame for `smoltcp::Interface` to consume.
    ///
    /// Drops excess frames when the RX queue has reached [`MAX_TAP_RX_QUEUE`] so
    /// outbound TX backpressure cannot grow host memory unboundedly.
    pub fn push_rx(&mut self, frame: Vec<u8>) {
        if self.rx_queue.len() >= MAX_TAP_RX_QUEUE {
            return;
        }
        self.rx_queue.push_back(frame);
    }

    /// Returns the number of queued inbound frames waiting for `smoltcp::Interface`.
    #[must_use]
    pub fn rx_len(&self) -> usize {
        self.rx_queue.len()
    }

    /// Pops the next outbound Ethernet frame emitted by `smoltcp::Interface`.
    pub fn pop_tx(&mut self) -> Option<Vec<u8>> {
        self.tx_queue.pop_front()
    }

    /// Returns `true` if outbound frames are waiting to be written to the socketpair.
    #[must_use]
    pub fn has_tx(&self) -> bool {
        !self.tx_queue.is_empty()
    }
}

/// Inbound frame token consumed by `smoltcp::Interface`.
pub struct TapRxToken(Vec<u8>);

impl RxToken for TapRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

/// Outbound frame token produced by `smoltcp::Interface`.
pub struct TapTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl TxToken for TapTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        self.0.push_back(buf);
        result
    }
}

/// Maximum number of inbound Ethernet frames buffered in [`TapDevice`].
pub const MAX_TAP_RX_QUEUE: usize = 1024;
const MAX_TAP_TX_QUEUE: usize = 1024;

impl Device for TapDevice {
    type RxToken<'a> = TapRxToken;
    type TxToken<'a> = TapTxToken<'a>;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.tx_queue.len() >= MAX_TAP_TX_QUEUE {
            return None;
        }
        let frame = self.rx_queue.pop_front()?;
        Some((TapRxToken(frame), TapTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        if self.tx_queue.len() >= MAX_TAP_TX_QUEUE {
            return None;
        }
        Some(TapTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = TAP_MTU;
        caps.max_burst_size = Some(64);
        caps
    }
}

/// Creates a `smoltcp::iface::Interface` configured with `GATEWAY_MAC`, `any_ip = true`,
/// `192.168.64.254/24`, `192.168.64.1/24`, and a default IPv4 route.
#[must_use]
pub fn create_interface(device: &mut TapDevice, now: Instant) -> Interface {
    let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress(GATEWAY_MAC)));
    config.random_seed = rand_seed();
    let mut iface = Interface::new(config, device, now);
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::Ipv4(Ipv4Cidr::new(GATEWAY_IP, 24)));
        let _ = addrs.push(IpCidr::Ipv4(Ipv4Cidr::new(HOST_IP, 24)));
    });
    let _ = iface.routes_mut().add_default_ipv4_route(GATEWAY_IP);
    iface
}

/// Polls `iface` until ingress/egress settles and returns `true` if socket state may have
/// changed.
pub fn poll_interface(
    iface: &mut Interface,
    now: Instant,
    device: &mut TapDevice,
    sockets: &mut SocketSet<'_>,
) -> bool {
    matches!(
        iface.poll(now, device, sockets),
        smoltcp::iface::PollResult::SocketStateChanged
    )
}

/// Returns the gateway IP formatted as a `smoltcp::wire::IpAddress`.
#[must_use]
pub const fn gateway_smoltcp_ip() -> IpAddress {
    IpAddress::Ipv4(Ipv4Address::from_octets(GATEWAY_IP.octets()))
}

/// Returns the host IP formatted as a `smoltcp::wire::IpAddress`.
#[must_use]
pub const fn host_smoltcp_ip() -> IpAddress {
    IpAddress::Ipv4(Ipv4Address::from_octets(HOST_IP.octets()))
}

fn rand_seed() -> u64 {
    let bytes = uuid::Uuid::new_v4().into_bytes();
    u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{PolicyMode, PolicySnapshot, SubnetSet};

    fn arp_request_frame(src_mac: [u8; 6], src_ip: Ipv4Addr, target_ip: Ipv4Addr) -> Vec<u8> {
        let repr = ArpRepr::EthernetIpv4 {
            operation: smoltcp::wire::ArpOperation::Request,
            source_hardware_addr: EthernetAddress(src_mac),
            source_protocol_addr: src_ip,
            target_hardware_addr: EthernetAddress([0; 6]),
            target_protocol_addr: target_ip,
        };
        let mut frame = vec![0u8; EthernetFrame::<&[u8]>::buffer_len(repr.buffer_len())];
        let mut eth = EthernetFrame::new_unchecked(&mut frame);
        eth.set_src_addr(EthernetAddress(src_mac));
        eth.set_dst_addr(EthernetAddress::BROADCAST);
        eth.set_ethertype(EthernetProtocol::Arp);
        repr.emit(&mut ArpPacket::new_unchecked(eth.payload_mut()));
        frame
    }

    fn icmp_echo_frame(src_mac: [u8; 6], src_ip: Ipv4Addr, dst_ip: Ipv4Addr) -> Vec<u8> {
        let checksums = ChecksumCapabilities::default();
        let data = b"ping";
        let icmp_repr = Icmpv4Repr::EchoRequest {
            ident: 0x1234,
            seq_no: 7,
            data,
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

    #[test]
    fn arp_and_icmp_never_spoof_guest_or_external_ips() {
        let policies = Arc::new(PolicyStore::new());
        let ep = FilteredEndpoint::new(Arc::clone(&policies), None);
        let guest_mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
        let guest_ip = Ipv4Addr::new(192, 168, 64, 2);

        assert!(ep.allows_ethernet_frame(&arp_request_frame(guest_mac, guest_ip, GATEWAY_IP)));
        assert!(ep.allows_ethernet_frame(&arp_request_frame(guest_mac, guest_ip, HOST_IP)));
        assert!(!ep.allows_ethernet_frame(&arp_request_frame(
            guest_mac,
            guest_ip,
            Ipv4Addr::new(192, 168, 64, 3),
        )));
        assert!(!ep.allows_ethernet_frame(&arp_request_frame(
            guest_mac,
            guest_ip,
            Ipv4Addr::new(8, 8, 8, 8),
        )));

        // ICMP echo answered ONLY for GATEWAY_IP and HOST_IP.
        assert!(ep
            .try_build_icmp_echo_reply(&icmp_echo_frame(guest_mac, guest_ip, GATEWAY_IP))
            .is_some());
        assert!(ep
            .try_build_icmp_echo_reply(&icmp_echo_frame(guest_mac, guest_ip, HOST_IP))
            .is_some());
        assert!(ep
            .try_build_icmp_echo_reply(&icmp_echo_frame(
                guest_mac,
                guest_ip,
                Ipv4Addr::new(93, 184, 216, 34),
            ))
            .is_none());

        // Deny host IP via subnets.deny -> ICMP echo reply suppressed for host IP.
        policies
            .apply(PolicySnapshot {
                revision: 1,
                mode: PolicyMode::AllowAll,
                subnets: SubnetSet::from_strings(&[], &["192.168.64.1/32".into()]).unwrap(),
                ..PolicySnapshot::default()
            })
            .unwrap();
        assert!(ep
            .try_build_icmp_echo_reply(&icmp_echo_frame(guest_mac, guest_ip, HOST_IP))
            .is_none());
    }

    #[test]
    fn filtered_endpoint_drops_ipv6_and_unknown_ethertypes_even_under_allow_all() {
        let policies = Arc::new(PolicyStore::new());
        policies
            .apply(PolicySnapshot {
                revision: 1,
                mode: PolicyMode::AllowAll,
                ..PolicySnapshot::default()
            })
            .unwrap();
        let ep = FilteredEndpoint::new(policies, None);
        let guest_mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

        let mut ipv6_frame = vec![0u8; 14 + 40];
        {
            let mut eth = EthernetFrame::new_unchecked(&mut ipv6_frame);
            eth.set_src_addr(EthernetAddress(guest_mac));
            eth.set_dst_addr(EthernetAddress(GATEWAY_MAC));
            eth.set_ethertype(EthernetProtocol::Ipv6);
            let p = eth.payload_mut();
            p[0] = 0x60;
            p[6] = 58;
            p[7] = 64;
            p[8..24].copy_from_slice(&"2001:db8::2".parse::<Ipv6Addr>().unwrap().octets());
            p[24..40].copy_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        }
        assert!(!ep.allows_ethernet_frame(&ipv6_frame));

        let mut unknown_frame = vec![0u8; 60];
        {
            let mut eth = EthernetFrame::new_unchecked(&mut unknown_frame);
            eth.set_src_addr(EthernetAddress(guest_mac));
            eth.set_dst_addr(EthernetAddress(GATEWAY_MAC));
            eth.set_ethertype(EthernetProtocol::Unknown(0x88cc));
        }
        assert!(!ep.allows_ethernet_frame(&unknown_frame));
    }

    #[test]
    fn tap_device_push_rx_enforces_queue_cap() {
        let mut dev = TapDevice::new();
        for _ in 0..MAX_TAP_RX_QUEUE {
            dev.push_rx(vec![0u8; 60]);
        }
        assert_eq!(dev.rx_len(), MAX_TAP_RX_QUEUE);
        dev.push_rx(vec![1u8; 60]);
        assert_eq!(dev.rx_len(), MAX_TAP_RX_QUEUE);
    }
}
