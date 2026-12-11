//! In-process `DHCPv4` server intercepting UDP port 67 over `smoltcp::wire` frames
//! (`192.168.64.2..=253`, 3600s lease, Offer/Ack/Nak/Release).

use crate::network::tap::{GATEWAY_IP, GATEWAY_MAC};
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    DhcpMessageType, DhcpPacket, DhcpRepr, EthernetAddress, EthernetFrame, EthernetProtocol,
    IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr, DHCP_CLIENT_PORT,
    DHCP_SERVER_PORT,
};
use std::collections::HashMap;
use std::net::Ipv4Addr;

/// First host octet allocated to DHCP clients (`192.168.64.2`).
pub const DHCP_POOL_START: u8 = 2;

/// Last host octet allocated to DHCP clients (`192.168.64.253`).
pub const DHCP_POOL_END: u8 = 253;

/// Default `DHCPv4` lease duration in seconds (`3600` seconds).
pub const DHCP_DEFAULT_LEASE_SECS: u32 = 3600;

/// Subnet mask advertised to DHCP clients (`255.255.255.0`).
const SUBNET_MASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);

/// Stateful `DHCPv4` server allocating leases from `192.168.64.2..=192.168.64.253` keyed by
/// client Ethernet MAC (`chaddr`).
#[derive(Debug, Default)]
pub struct DhcpServer {
    leases_by_mac: HashMap<[u8; 6], Ipv4Addr>,
    mac_by_ip: HashMap<Ipv4Addr, [u8; 6]>,
}

impl DhcpServer {
    /// Creates an empty [`DhcpServer`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the currently leased IPv4 address for `mac`, if any.
    #[must_use]
    pub fn lease_for_mac(&self, mac: [u8; 6]) -> Option<Ipv4Addr> {
        self.leases_by_mac.get(&mac).copied()
    }

    /// Returns `true` if `frame` is an Ethernet IPv4 UDP packet targeting DHCP server port 67.
    #[must_use]
    pub fn is_dhcp_request_frame(frame: &[u8]) -> bool {
        let Ok(eth) = EthernetFrame::new_checked(frame) else {
            return false;
        };
        if eth.ethertype() != EthernetProtocol::Ipv4 {
            return false;
        }
        let Ok(ip) = Ipv4Packet::new_checked(eth.payload()) else {
            return false;
        };
        if ip.frag_offset() != 0 || ip.more_frags() {
            return false;
        }
        if ip.next_header() != IpProtocol::Udp {
            return false;
        }
        let Ok(udp) = UdpPacket::new_checked(ip.payload()) else {
            return false;
        };
        udp.dst_port() == DHCP_SERVER_PORT
    }

    /// Processes a raw inbound Ethernet frame if it is a `DHCPv4` request on UDP port 67.
    ///
    /// Returns `Some(reply_ethernet_frame)` when a DHCP Offer/Ack/Nak should be transmitted to
    /// the guest, or `None` if the frame was not DHCP or required no reply (e.g. `Release`).
    pub fn handle_frame(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        let eth = EthernetFrame::new_checked(frame).ok()?;
        if eth.ethertype() != EthernetProtocol::Ipv4 {
            return None;
        }
        let ip = Ipv4Packet::new_checked(eth.payload()).ok()?;
        if ip.frag_offset() != 0 || ip.more_frags() {
            return None;
        }
        let checksums = ChecksumCapabilities::default();
        let ip_repr = Ipv4Repr::parse(&ip, &checksums).ok()?;
        if ip_repr.next_header != IpProtocol::Udp {
            return None;
        }
        let udp = UdpPacket::new_checked(ip.payload()).ok()?;
        let udp_repr = UdpRepr::parse(
            &udp,
            &ip_repr.src_addr.into(),
            &ip_repr.dst_addr.into(),
            &checksums,
        )
        .ok()?;
        if udp_repr.dst_port != DHCP_SERVER_PORT {
            return None;
        }

        let dhcp_packet = DhcpPacket::new_checked(udp.payload()).ok()?;
        let req = DhcpRepr::parse(&dhcp_packet).ok()?;
        let mac = req.client_hardware_address.0;
        let server_smol = GATEWAY_IP;

        let reply_repr = match req.message_type {
            DhcpMessageType::Discover => {
                let requested = req.requested_ip;
                let offered = self.allocate_or_reuse(mac, requested)?;
                build_offer_or_ack(DhcpMessageType::Offer, &req, offered, server_smol)
            }
            DhcpMessageType::Request => {
                if let Some(sid) = req.server_identifier {
                    if sid != GATEWAY_IP {
                        // Addressed to a different DHCP server.
                        return None;
                    }
                }
                let requested = req.requested_ip.or_else(|| {
                    let ci = req.client_ip;
                    (!ci.is_unspecified()).then_some(ci)
                });
                match self.confirm_or_assign(mac, requested) {
                    Some(assigned) => {
                        build_offer_or_ack(DhcpMessageType::Ack, &req, assigned, server_smol)
                    }
                    None => build_nak(&req, server_smol),
                }
            }
            DhcpMessageType::Release | DhcpMessageType::Decline => {
                self.release_mac(mac, req.client_ip);
                return None;
            }
            DhcpMessageType::Inform => {
                let dns_servers = std::iter::once(server_smol).collect();
                DhcpRepr {
                    message_type: DhcpMessageType::Ack,
                    transaction_id: req.transaction_id,
                    secs: req.secs,
                    client_hardware_address: req.client_hardware_address,
                    client_ip: req.client_ip,
                    your_ip: Ipv4Address::UNSPECIFIED,
                    server_ip: server_smol,
                    router: Some(server_smol),
                    subnet_mask: Some(SUBNET_MASK),
                    relay_agent_ip: req.relay_agent_ip,
                    broadcast: req.broadcast,
                    requested_ip: None,
                    client_identifier: req.client_identifier,
                    server_identifier: Some(server_smol),
                    parameter_request_list: None,
                    dns_servers: Some(dns_servers),
                    max_size: None,
                    lease_duration: None,
                    renew_duration: None,
                    rebind_duration: None,
                    additional_options: &[],
                }
            }
            _ => return None,
        };

        Some(emit_dhcp_reply_frame(&req, &reply_repr, server_smol))
    }

    fn allocate_or_reuse(&mut self, mac: [u8; 6], requested: Option<Ipv4Addr>) -> Option<Ipv4Addr> {
        if let Some(&existing) = self.leases_by_mac.get(&mac) {
            return Some(existing);
        }
        if let Some(ip) = requested {
            if in_pool(ip) && !self.mac_by_ip.contains_key(&ip) {
                self.bind(mac, ip);
                return Some(ip);
            }
        }
        for octet in DHCP_POOL_START..=DHCP_POOL_END {
            let candidate = Ipv4Addr::new(192, 168, 64, octet);
            if !self.mac_by_ip.contains_key(&candidate) {
                self.bind(mac, candidate);
                return Some(candidate);
            }
        }
        None
    }

    fn confirm_or_assign(&mut self, mac: [u8; 6], requested: Option<Ipv4Addr>) -> Option<Ipv4Addr> {
        let existing = self.leases_by_mac.get(&mac).copied();
        match (existing, requested) {
            (Some(bound), Some(req_ip)) => {
                if bound == req_ip {
                    return Some(bound);
                }
                if in_pool(req_ip) && !self.mac_by_ip.contains_key(&req_ip) {
                    self.mac_by_ip.remove(&bound);
                    self.bind(mac, req_ip);
                    return Some(req_ip);
                }
                None
            }
            (Some(bound), None) => Some(bound),
            (None, Some(req_ip)) => {
                if in_pool(req_ip) && !self.mac_by_ip.contains_key(&req_ip) {
                    self.bind(mac, req_ip);
                    Some(req_ip)
                } else {
                    None
                }
            }
            (None, None) => None,
        }
    }

    fn bind(&mut self, mac: [u8; 6], ip: Ipv4Addr) {
        self.leases_by_mac.insert(mac, ip);
        self.mac_by_ip.insert(ip, mac);
    }

    fn release_mac(&mut self, mac: [u8; 6], client_ip: Ipv4Addr) {
        if let Some(bound) = self.leases_by_mac.get(&mac).copied() {
            if client_ip.is_unspecified() || bound == client_ip {
                self.leases_by_mac.remove(&mac);
                self.mac_by_ip.remove(&bound);
            }
        }
    }
}

const fn in_pool(ip: Ipv4Addr) -> bool {
    let [a, b, c, d] = ip.octets();
    a == 192 && b == 168 && c == 64 && d >= DHCP_POOL_START && d <= DHCP_POOL_END
}

fn build_offer_or_ack<'a>(
    message_type: DhcpMessageType,
    req: &DhcpRepr<'a>,
    assigned: Ipv4Addr,
    server_smol: Ipv4Address,
) -> DhcpRepr<'a> {
    let dns_servers = std::iter::once(server_smol).collect();
    DhcpRepr {
        message_type,
        transaction_id: req.transaction_id,
        secs: 0,
        client_hardware_address: req.client_hardware_address,
        client_ip: req.client_ip,
        your_ip: assigned,
        server_ip: server_smol,
        router: Some(server_smol),
        subnet_mask: Some(SUBNET_MASK),
        relay_agent_ip: req.relay_agent_ip,
        broadcast: req.broadcast,
        requested_ip: None,
        client_identifier: req.client_identifier,
        server_identifier: Some(server_smol),
        parameter_request_list: None,
        dns_servers: Some(dns_servers),
        max_size: None,
        lease_duration: Some(DHCP_DEFAULT_LEASE_SECS),
        renew_duration: Some(DHCP_DEFAULT_LEASE_SECS / 2),
        rebind_duration: Some((DHCP_DEFAULT_LEASE_SECS * 7) / 8),
        additional_options: &[],
    }
}

fn build_nak<'a>(req: &DhcpRepr<'a>, server_smol: Ipv4Address) -> DhcpRepr<'a> {
    DhcpRepr {
        message_type: DhcpMessageType::Nak,
        transaction_id: req.transaction_id,
        secs: 0,
        client_hardware_address: req.client_hardware_address,
        client_ip: Ipv4Address::UNSPECIFIED,
        your_ip: Ipv4Address::UNSPECIFIED,
        server_ip: server_smol,
        router: None,
        subnet_mask: None,
        relay_agent_ip: req.relay_agent_ip,
        broadcast: true,
        requested_ip: None,
        client_identifier: req.client_identifier,
        server_identifier: Some(server_smol),
        parameter_request_list: None,
        dns_servers: None,
        max_size: None,
        lease_duration: None,
        renew_duration: None,
        rebind_duration: None,
        additional_options: &[],
    }
}

fn emit_dhcp_reply_frame(
    req: &DhcpRepr<'_>,
    reply: &DhcpRepr<'_>,
    server_smol: Ipv4Address,
) -> Vec<u8> {
    let checksums = ChecksumCapabilities::default();
    let dhcp_len = reply.buffer_len();
    let udp_repr = UdpRepr {
        src_port: DHCP_SERVER_PORT,
        dst_port: DHCP_CLIENT_PORT,
    };
    let use_broadcast = req.broadcast
        || reply.message_type == DhcpMessageType::Nak
        || req.client_ip == Ipv4Address::UNSPECIFIED;
    let dst_mac = if use_broadcast {
        EthernetAddress::BROADCAST
    } else {
        req.client_hardware_address
    };
    let dst_ip = if use_broadcast {
        Ipv4Address::BROADCAST
    } else {
        req.client_ip
    };
    let ip_repr = Ipv4Repr {
        src_addr: server_smol,
        dst_addr: dst_ip,
        next_header: IpProtocol::Udp,
        payload_len: udp_repr.header_len() + dhcp_len,
        hop_limit: 64,
    };
    let total_len = EthernetFrame::<&[u8]>::buffer_len(ip_repr.buffer_len() + ip_repr.payload_len);
    let mut frame = vec![0u8; total_len];
    {
        let mut eth = EthernetFrame::new_unchecked(&mut frame);
        eth.set_src_addr(EthernetAddress(GATEWAY_MAC));
        eth.set_dst_addr(dst_mac);
        eth.set_ethertype(EthernetProtocol::Ipv4);

        let mut ip = Ipv4Packet::new_unchecked(eth.payload_mut());
        ip_repr.emit(&mut ip, &checksums);

        let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
        udp_repr.emit(
            &mut udp,
            &ip_repr.src_addr.into(),
            &ip_repr.dst_addr.into(),
            dhcp_len,
            |payload| {
                let mut dhcp = DhcpPacket::new_unchecked(payload);
                let _ = reply.emit(&mut dhcp);
            },
            &checksums,
        );
    }
    frame
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_dhcp_req_frame(
        msg_type: DhcpMessageType,
        mac: [u8; 6],
        client_ip: Ipv4Addr,
        requested_ip: Option<Ipv4Addr>,
        server_id: Option<Ipv4Addr>,
    ) -> Vec<u8> {
        let req = DhcpRepr {
            message_type: msg_type,
            transaction_id: 0x1122_3344,
            secs: 0,
            client_hardware_address: EthernetAddress(mac),
            client_ip,
            your_ip: Ipv4Address::UNSPECIFIED,
            server_ip: Ipv4Address::UNSPECIFIED,
            router: None,
            subnet_mask: None,
            relay_agent_ip: Ipv4Address::UNSPECIFIED,
            broadcast: true,
            requested_ip,
            client_identifier: None,
            server_identifier: server_id,
            parameter_request_list: None,
            dns_servers: None,
            max_size: None,
            lease_duration: None,
            renew_duration: None,
            rebind_duration: None,
            additional_options: &[],
        };
        let checksums = ChecksumCapabilities::default();
        let dhcp_len = req.buffer_len();
        let udp_repr = UdpRepr {
            src_port: DHCP_CLIENT_PORT,
            dst_port: DHCP_SERVER_PORT,
        };
        let ip_repr = Ipv4Repr {
            src_addr: Ipv4Addr::UNSPECIFIED,
            dst_addr: Ipv4Addr::BROADCAST,
            next_header: IpProtocol::Udp,
            payload_len: udp_repr.header_len() + dhcp_len,
            hop_limit: 64,
        };
        let mut frame =
            vec![
                0u8;
                EthernetFrame::<&[u8]>::buffer_len(ip_repr.buffer_len() + ip_repr.payload_len)
            ];
        let mut eth = EthernetFrame::new_unchecked(&mut frame);
        eth.set_src_addr(EthernetAddress(mac));
        eth.set_dst_addr(EthernetAddress::BROADCAST);
        eth.set_ethertype(EthernetProtocol::Ipv4);
        let mut ip = Ipv4Packet::new_unchecked(eth.payload_mut());
        ip_repr.emit(&mut ip, &checksums);
        let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
        udp_repr.emit(
            &mut udp,
            &ip_repr.src_addr.into(),
            &ip_repr.dst_addr.into(),
            dhcp_len,
            |payload| {
                let mut dhcp = DhcpPacket::new_unchecked(payload);
                let _ = req.emit(&mut dhcp);
            },
            &checksums,
        );
        frame
    }

    #[test]
    fn dhcp_discover_offer_request_ack_nak_and_release() {
        let mut server = DhcpServer::new();
        let mac1 = [0x52, 0x54, 0x00, 0x00, 0x00, 0x01];
        let mac2 = [0x52, 0x54, 0x00, 0x00, 0x00, 0x02];

        let disc = build_dhcp_req_frame(
            DhcpMessageType::Discover,
            mac1,
            Ipv4Addr::UNSPECIFIED,
            None,
            None,
        );
        assert!(DhcpServer::is_dhcp_request_frame(&disc));
        let offer_frame = server.handle_frame(&disc).expect("DHCPOFFER");
        let eth = EthernetFrame::new_checked(&offer_frame).unwrap();
        assert_eq!(eth.dst_addr(), EthernetAddress::BROADCAST);
        let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        let pkt = DhcpPacket::new_checked(udp.payload()).unwrap();
        let offer = DhcpRepr::parse(&pkt).unwrap();
        assert_eq!(offer.message_type, DhcpMessageType::Offer);
        assert_eq!(offer.your_ip, Ipv4Addr::new(192, 168, 64, 2));
        assert_eq!(offer.lease_duration, Some(DHCP_DEFAULT_LEASE_SECS));

        // Request from mac2 for mac1's IP -> NAK.
        let bad_req = build_dhcp_req_frame(
            DhcpMessageType::Request,
            mac2,
            Ipv4Addr::UNSPECIFIED,
            Some(Ipv4Addr::new(192, 168, 64, 2)),
            Some(GATEWAY_IP),
        );
        let nak_frame = server.handle_frame(&bad_req).expect("DHCPNAK");
        let eth = EthernetFrame::new_checked(&nak_frame).unwrap();
        let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        let pkt = DhcpPacket::new_checked(udp.payload()).unwrap();
        assert_eq!(
            DhcpRepr::parse(&pkt).unwrap().message_type,
            DhcpMessageType::Nak
        );

        // Request from mac1 -> ACK.
        let good_req = build_dhcp_req_frame(
            DhcpMessageType::Request,
            mac1,
            Ipv4Addr::UNSPECIFIED,
            Some(Ipv4Addr::new(192, 168, 64, 2)),
            Some(GATEWAY_IP),
        );
        let ack_frame = server.handle_frame(&good_req).expect("DHCPACK");
        let eth = EthernetFrame::new_checked(&ack_frame).unwrap();
        let ip = Ipv4Packet::new_checked(eth.payload()).unwrap();
        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        let pkt = DhcpPacket::new_checked(udp.payload()).unwrap();
        let ack = DhcpRepr::parse(&pkt).unwrap();
        assert_eq!(ack.message_type, DhcpMessageType::Ack);
        assert_eq!(
            server.lease_for_mac(mac1),
            Some(Ipv4Addr::new(192, 168, 64, 2))
        );

        // Release frees the lease.
        let rel = build_dhcp_req_frame(
            DhcpMessageType::Release,
            mac1,
            Ipv4Addr::new(192, 168, 64, 2),
            None,
            None,
        );
        assert!(server.handle_frame(&rel).is_none());
        assert_eq!(server.lease_for_mac(mac1), None);

        // Fragmented IPv4 frames must not be intercepted as DHCP.
        let mut frag_more = disc.clone();
        {
            let mut eth = EthernetFrame::new_unchecked(&mut frag_more);
            let mut ip = Ipv4Packet::new_unchecked(eth.payload_mut());
            ip.set_more_frags(true);
            ip.fill_checksum();
        }
        assert!(!DhcpServer::is_dhcp_request_frame(&frag_more));
        assert!(server.handle_frame(&frag_more).is_none());

        let mut frag_offset = disc;
        {
            let mut eth = EthernetFrame::new_unchecked(&mut frag_offset);
            let mut ip = Ipv4Packet::new_unchecked(eth.payload_mut());
            ip.set_frag_offset(8);
            ip.fill_checksum();
        }
        assert!(!DhcpServer::is_dhcp_request_frame(&frag_offset));
        assert!(server.handle_frame(&frag_offset).is_none());
    }
}
