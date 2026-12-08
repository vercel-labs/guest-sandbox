//! CIDR subnet sets with IPv4-mapped IPv6 normalization.

use crate::error::{NetError, NetResult};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

/// Unmaps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to `IpAddr::V4`.
#[must_use]
pub const fn unmap_ip(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let o = v6.octets();
            if o[0] == 0
                && o[1] == 0
                && o[2] == 0
                && o[3] == 0
                && o[4] == 0
                && o[5] == 0
                && o[6] == 0
                && o[7] == 0
                && o[8] == 0
                && o[9] == 0
                && o[10] == 0xff
                && o[11] == 0xff
            {
                IpAddr::V4(Ipv4Addr::new(o[12], o[13], o[14], o[15]))
            } else {
                IpAddr::V6(v6)
            }
        }
    }
}

/// Returns whether `addr` is an IPv4-mapped IPv6 address (`::ffff:0:0/96`).
#[must_use]
pub const fn is_ipv4_mapped(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(_) => false,
        IpAddr::V6(v6) => {
            let o = v6.octets();
            o[0] == 0
                && o[1] == 0
                && o[2] == 0
                && o[3] == 0
                && o[4] == 0
                && o[5] == 0
                && o[6] == 0
                && o[7] == 0
                && o[8] == 0
                && o[9] == 0
                && o[10] == 0xff
                && o[11] == 0xff
        }
    }
}

/// Normalized CIDR prefix (masked network address and prefix length).
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct IpPrefix {
    addr: IpAddr,
    bits: u8,
}

impl IpPrefix {
    /// Constructs a prefix from an address and prefix length without masking host bits.
    ///
    /// Returns `None` if `bits` exceeds 32 for IPv4 or 128 for IPv6.
    #[must_use]
    pub const fn new(addr: IpAddr, bits: u8) -> Option<Self> {
        let max_bits = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if bits > max_bits {
            return None;
        }
        Some(Self { addr, bits })
    }

    /// Parses a CIDR string (rejecting zone IDs, leading-zero prefix lengths, and invalid bits).
    pub fn parse(raw: &str) -> NetResult<Self> {
        let (addr_str, bits_str) = raw
            .split_once('/')
            .ok_or_else(|| NetError::InvalidInput(format!("invalid CIDR {raw:?}")))?;
        if addr_str.contains('%') {
            return Err(NetError::InvalidInput(format!("invalid CIDR {raw:?}")));
        }
        let addr: IpAddr = addr_str
            .parse()
            .map_err(|_| NetError::InvalidInput(format!("invalid CIDR {raw:?}")))?;
        if bits_str.is_empty()
            || !bits_str.bytes().all(|b| b.is_ascii_digit())
            || (bits_str.len() > 1 && bits_str.starts_with('0'))
        {
            return Err(NetError::InvalidInput(format!("invalid CIDR {raw:?}")));
        }
        let bits: u8 = bits_str
            .parse()
            .map_err(|_| NetError::InvalidInput(format!("invalid CIDR {raw:?}")))?;
        Self::new(addr, bits).ok_or_else(|| NetError::InvalidInput(format!("invalid CIDR {raw:?}")))
    }

    /// Returns the base IP address of this prefix.
    #[must_use]
    pub const fn addr(self) -> IpAddr {
        self.addr
    }

    /// Returns the prefix length in bits.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.bits
    }

    /// Returns a copy with host bits zeroed.
    #[must_use]
    pub const fn masked(self) -> Self {
        let addr = match self.addr {
            IpAddr::V4(v4) => {
                let mask = if self.bits == 0 {
                    0
                } else {
                    !0u32 << (32 - self.bits)
                };
                IpAddr::V4(Ipv4Addr::from_bits(v4.to_bits() & mask))
            }
            IpAddr::V6(v6) => {
                let mask = if self.bits == 0 {
                    0
                } else {
                    !0u128 << (128 - self.bits)
                };
                IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & mask))
            }
        };
        Self {
            addr,
            bits: self.bits,
        }
    }

    /// Reports whether `addr` falls within this prefix (without unmapping `addr`).
    #[must_use]
    pub const fn contains(self, addr: IpAddr) -> bool {
        match (self.addr, addr) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if self.bits == 0 {
                    0
                } else {
                    !0u32 << (32 - self.bits)
                };
                (net.to_bits() & mask) == (ip.to_bits() & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if self.bits == 0 {
                    0
                } else {
                    !0u128 << (128 - self.bits)
                };
                (net.to_bits() & mask) == (ip.to_bits() & mask)
            }
            _ => false,
        }
    }
}

impl FromStr for IpPrefix {
    type Err = NetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for IpPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.bits)
    }
}

impl fmt::Debug for IpPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

impl Serialize for IpPrefix {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for IpPrefix {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// CIDR allow and deny set applied to egress destinations.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SubnetSet {
    /// Allowed CIDR prefixes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<IpPrefix>,
    /// Denied CIDR prefixes. Denial always wins over allow.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<IpPrefix>,
}

impl SubnetSet {
    /// Reports whether both `allow` and `deny` lists are empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.allow.is_empty() && self.deny.is_empty()
    }

    /// Reports whether `addr` falls inside a denied subnet.
    #[must_use]
    pub fn denies(&self, addr: IpAddr) -> bool {
        let addr = unmap_ip(addr);
        self.deny.iter().any(|prefix| prefix.contains(addr))
    }

    /// Reports whether `addr` is permitted by `allow`, with `deny` taking precedence.
    #[must_use]
    pub fn allows(&self, addr: IpAddr) -> bool {
        if self.denies(addr) {
            return false;
        }
        let addr = unmap_ip(addr);
        self.allow.iter().any(|prefix| prefix.contains(addr))
    }

    /// Reports whether `ip` is explicitly allowed as a `/32` host route without
    /// falling back to a broader CIDR (used to gate `HOST_IP -> HOST_LOOPBACK_IP`).
    #[must_use]
    pub fn allows_exact_ipv4(&self, ip: Ipv4Addr) -> bool {
        if self.denies(IpAddr::V4(ip)) {
            return false;
        }
        self.allow
            .iter()
            .any(|prefix| prefix.bits() == 32 && prefix.addr() == IpAddr::V4(ip))
    }

    /// Validates, unmaps IPv4-mapped IPv6 prefixes, and masks network bits.
    pub fn compile(self) -> NetResult<Self> {
        Ok(Self {
            allow: compile_prefixes("allow", &self.allow)?,
            deny: compile_prefixes("deny", &self.deny)?,
        })
    }

    /// Parses string CIDR lists into a compiled [`SubnetSet`].
    pub fn from_strings(allow: &[String], deny: &[String]) -> NetResult<Self> {
        let allow_prefixes: Vec<IpPrefix> = allow
            .iter()
            .map(|s| IpPrefix::parse(s))
            .collect::<NetResult<_>>()?;
        let deny_prefixes: Vec<IpPrefix> = deny
            .iter()
            .map(|s| IpPrefix::parse(s))
            .collect::<NetResult<_>>()?;
        Self {
            allow: allow_prefixes,
            deny: deny_prefixes,
        }
        .compile()
    }
}

impl fmt::Display for SubnetSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let allow: Vec<String> = self.allow.iter().map(ToString::to_string).collect();
        let deny: Vec<String> = self.deny.iter().map(ToString::to_string).collect();
        write!(
            f,
            "subnets{{allow={} deny={}}}",
            allow.join(","),
            deny.join(",")
        )
    }
}

fn compile_prefixes(field: &str, prefixes: &[IpPrefix]) -> NetResult<Vec<IpPrefix>> {
    let mut compiled = Vec::with_capacity(prefixes.len());
    for &prefix in prefixes {
        let addr = prefix.addr();
        let normalized = if is_ipv4_mapped(addr) {
            if prefix.bits() < 96 {
                return Err(NetError::InvalidInput(format!(
                    "subnets.{field} contains an invalid IPv4-mapped prefix"
                )));
            }
            let bits = prefix.bits() - 96;
            IpPrefix::new(unmap_ip(addr), bits).ok_or_else(|| {
                NetError::InvalidInput(format!(
                    "subnets.{field} contains an invalid IPv4-mapped prefix"
                ))
            })?
        } else {
            prefix
        };
        compiled.push(normalized.masked());
    }
    Ok(compiled)
}
