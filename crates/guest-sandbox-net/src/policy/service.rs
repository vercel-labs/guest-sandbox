//! Local `.internal` service registry and `198.19.254.0/24` sticky VIP allocation.

use crate::error::{NetError, NetResult};
use crate::policy::rule::normalize_host;
use crate::policy::subnet::{unmap_ip, IpPrefix};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use guest_sandbox_core::runtime::NetworkServiceSpec;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, RwLock},
};
use x509_parser::prelude::{FromDer, X509Certificate};

/// Maximum number of registered `.internal` services per sandbox.
pub const MAX_SERVICES: usize = 16;

/// Reserved virtual IP pool prefix (`198.19.254.0/24`, inside `198.18.0.0/15`).
pub const SERVICE_VIP_PREFIX: IpPrefix =
    match IpPrefix::new(IpAddr::V4(Ipv4Addr::new(198, 19, 254, 0)), 24) {
        Some(prefix) => prefix,
        None => unreachable!(),
    };

/// Reports whether `addr` falls in the reserved local-service virtual IP pool (`198.19.254.0/24`).
#[must_use]
pub fn is_service_vip(addr: IpAddr) -> bool {
    SERVICE_VIP_PREFIX.contains(unmap_ip(addr))
}

/// Reports whether `raw` falls in the reserved `.internal` namespace, excluding
/// `containers.internal` and its subdomains.
#[must_use]
pub fn is_reserved_service_host(raw: &str) -> bool {
    let mut host = raw.trim();
    if let Some(split_host) = split_host_port(host) {
        host = split_host;
    }
    host = host.trim_matches(|c| c == '[' || c == ']');
    let lowered = host.to_ascii_lowercase();
    let host = lowered.trim_end_matches('.');
    if host.is_empty() {
        return false;
    }
    if host == "containers.internal" || host.ends_with(".containers.internal") {
        return false;
    }
    host == "internal" || host.ends_with(".internal")
}

fn split_host_port(hostport: &str) -> Option<&str> {
    if let Some(rest) = hostport.strip_prefix('[') {
        let end = rest.find(']')?;
        let after = &rest[end + 1..];
        if after.starts_with(':') {
            return Some(&rest[..end]);
        }
        return None;
    }
    let colon = hostport.find(':')?;
    if hostport[colon + 1..].contains(':') {
        return None;
    }
    Some(&hostport[..colon])
}

/// One owner-registered local service destination.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServiceSpec {
    /// Normalized `.internal` hostname.
    pub host: String,
    /// Host loopback TCP port.
    pub loopback_port: u16,
    /// Internal protocol (`"http"` or `"tls-http"`).
    pub protocol: String,
    /// Base64-encoded DER server certificate (required for `"tls-http"`, empty for `"http"`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server_certificate: String,
}

impl From<&NetworkServiceSpec> for ServiceSpec {
    fn from(spec: &NetworkServiceSpec) -> Self {
        Self {
            host: spec.host.clone(),
            loopback_port: spec.loopback_port,
            protocol: spec.protocol.clone(),
            server_certificate: spec.server_certificate.clone(),
        }
    }
}

/// Validated local service route with assigned VIP and monotonic generation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceRoute {
    /// Normalized `.internal` hostname.
    pub host: String,
    /// Host loopback TCP port.
    pub loopback_port: u16,
    /// Internal protocol (`"http"` or `"tls-http"`).
    pub protocol: String,
    /// Base64-encoded DER server certificate.
    pub server_certificate: String,
    /// Assigned virtual IP in `198.19.254.1..=254`.
    pub virtual_ip: IpAddr,
    /// Monotonic registration generation.
    pub generation: u64,
}

/// Wire summary of an active local service route.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServiceSummary {
    /// Normalized `.internal` hostname.
    pub host: String,
    /// Host loopback TCP port.
    pub loopback_port: u16,
    /// Internal protocol (`"http"` or `"tls-http"`).
    pub protocol: String,
    /// Base64-encoded DER server certificate.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server_certificate: String,
    /// Assigned virtual IP string.
    pub virtual_ip: String,
}

#[derive(Clone, Default)]
struct ServiceSnapshotInner {
    routes: Vec<ServiceRoute>,
    by_host: HashMap<String, ServiceRoute>,
    by_ip: HashMap<IpAddr, ServiceRoute>,
}

/// Immutable point-in-time snapshot of registered local services.
#[derive(Clone, Default)]
pub struct ServiceSnapshot {
    inner: Arc<ServiceSnapshotInner>,
}

impl ServiceSnapshot {
    /// Returns the registered service route for a raw or normalized hostname.
    #[must_use]
    pub fn by_host(&self, host: &str) -> Option<&ServiceRoute> {
        if self.inner.by_host.is_empty() {
            return None;
        }
        let lowered = host.trim().to_ascii_lowercase();
        let normalized = lowered.strip_suffix('.').unwrap_or(&lowered);
        self.inner.by_host.get(normalized)
    }

    /// Returns the registered service route assigned to `addr`.
    #[must_use]
    pub fn by_ip(&self, addr: IpAddr) -> Option<&ServiceRoute> {
        if self.inner.by_ip.is_empty() {
            return None;
        }
        self.inner.by_ip.get(&unmap_ip(addr))
    }

    /// Returns all active service routes in sorted host order.
    #[must_use]
    pub fn routes(&self) -> &[ServiceRoute] {
        &self.inner.routes
    }

    /// Returns sorted summaries for all active service routes.
    #[must_use]
    pub fn summary(&self) -> Vec<ServiceSummary> {
        self.inner
            .routes
            .iter()
            .map(|route| ServiceSummary {
                host: route.host.clone(),
                loopback_port: route.loopback_port,
                protocol: route.protocol.clone(),
                server_certificate: route.server_certificate.clone(),
                virtual_ip: route.virtual_ip.to_string(),
            })
            .collect()
    }
}

struct ServiceStoreState {
    current: ServiceSnapshot,
    sticky_vip: BTreeMap<String, IpAddr>,
    next_generation: u64,
    revoked: bool,
}

/// Thread-safe store owning active `.internal` service routes for one sandbox.
pub struct ServiceStore {
    state: RwLock<ServiceStoreState>,
}

impl Default for ServiceStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceStore {
    /// Creates an empty service registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: RwLock::new(ServiceStoreState {
                current: ServiceSnapshot::default(),
                sticky_vip: BTreeMap::new(),
                next_generation: 0,
                revoked: false,
            }),
        }
    }

    /// Returns the immutable active service snapshot.
    #[must_use]
    pub fn current(&self) -> ServiceSnapshot {
        self.read_state().current.clone()
    }

    /// Returns the active service route for `host`, if registered.
    #[must_use]
    pub fn by_host(&self, host: &str) -> Option<ServiceRoute> {
        self.read_state().current.by_host(host).cloned()
    }

    /// Returns the active service route for `addr`, if registered.
    #[must_use]
    pub fn by_ip(&self, addr: IpAddr) -> Option<ServiceRoute> {
        self.read_state().current.by_ip(addr).cloned()
    }

    /// Reports whether `(host, loopback_port, generation)` is currently registered.
    #[must_use]
    pub fn matches(&self, host: &str, loopback_port: u16, generation: u64) -> bool {
        if generation == 0 {
            return false;
        }
        let guard = self.read_state();
        if guard.revoked {
            return false;
        }
        guard.current.by_host(host).is_some_and(|route| {
            route.loopback_port == loopback_port && route.generation == generation
        })
    }

    /// Permanently clears all registered routes and rejects all subsequent updates.
    pub fn revoke(&self) -> Vec<ServiceRoute> {
        let mut guard = self.write_state();
        guard.revoked = true;
        let removed = guard.current.inner.routes.clone();
        guard.current = ServiceSnapshot::default();
        removed
    }

    /// Returns active service summaries.
    #[must_use]
    pub fn summary(&self) -> Vec<ServiceSummary> {
        self.read_state().current.summary()
    }

    /// Atomically replaces the registered service set. Returns `(removed_routes, changed)`.
    pub fn apply(&self, specs: &[ServiceSpec]) -> NetResult<(Vec<ServiceRoute>, bool)> {
        let normalized = validate_service_specs(specs)?;
        let mut guard = self.write_state();
        if guard.revoked {
            return Err(NetError::ServicesRevoked);
        }
        if service_routes_match_specs(&guard.current.inner.routes, &normalized) {
            return Ok((Vec::new(), false));
        }

        let mut used_vip = BTreeSet::new();
        let mut assigned: Vec<Option<IpAddr>> = vec![None; normalized.len()];

        // First pass: preserve VIPs for hosts that already have a current or sticky VIP.
        for (i, spec) in normalized.iter().enumerate() {
            if let Some(existing) = guard.current.inner.by_host.get(&spec.host) {
                assigned[i] = Some(existing.virtual_ip);
                used_vip.insert(existing.virtual_ip);
                continue;
            }
            if let Some(&vip) = guard.sticky_vip.get(&spec.host) {
                if used_vip.insert(vip) {
                    assigned[i] = Some(vip);
                }
            }
        }

        // Second pass: allocate free VIPs from 198.19.254.1..=254 for new hosts.
        let mut routes = Vec::with_capacity(normalized.len());
        let mut by_host = HashMap::with_capacity(normalized.len());
        let mut by_ip = HashMap::with_capacity(normalized.len());

        for (i, spec) in normalized.into_iter().enumerate() {
            let vip = if let Some(vip) = assigned[i] {
                vip
            } else {
                let allocated = allocate_service_vip(&used_vip, &guard.sticky_vip)?;
                used_vip.insert(allocated);
                allocated
            };
            guard
                .sticky_vip
                .retain(|old_host, old_vip| !(*old_vip == vip && old_host != &spec.host));
            guard.sticky_vip.insert(spec.host.clone(), vip);

            let generation = match guard.current.inner.by_host.get(&spec.host) {
                Some(existing)
                    if existing.loopback_port == spec.loopback_port
                        && existing.protocol == spec.protocol
                        && existing.server_certificate == spec.server_certificate
                        && existing.virtual_ip == vip =>
                {
                    existing.generation
                }
                _ => {
                    guard.next_generation += 1;
                    guard.next_generation
                }
            };

            let route = ServiceRoute {
                host: spec.host,
                loopback_port: spec.loopback_port,
                protocol: spec.protocol,
                server_certificate: spec.server_certificate,
                virtual_ip: vip,
                generation,
            };
            by_host.insert(route.host.clone(), route.clone());
            by_ip.insert(route.virtual_ip, route.clone());
            routes.push(route);
        }

        let mut removed = Vec::new();
        for old_route in &guard.current.inner.routes {
            let still_same = by_host.get(&old_route.host).is_some_and(|next_route| {
                next_route.loopback_port == old_route.loopback_port
                    && next_route.protocol == old_route.protocol
                    && next_route.server_certificate == old_route.server_certificate
                    && next_route.virtual_ip == old_route.virtual_ip
            });
            if !still_same {
                removed.push(old_route.clone());
            }
        }

        guard.current = ServiceSnapshot {
            inner: Arc::new(ServiceSnapshotInner {
                routes,
                by_host,
                by_ip,
            }),
        };
        Ok((removed, true))
    }

    fn read_state(&self) -> std::sync::RwLockReadGuard<'_, ServiceStoreState> {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write_state(&self) -> std::sync::RwLockWriteGuard<'_, ServiceStoreState> {
        self.state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Validates and normalizes an internal service hostname (`*.internal`, excluding
/// `containers.internal` and its subdomains).
pub fn normalize_service_host(raw: &str) -> NetResult<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let host = trimmed.strip_suffix('.').unwrap_or(&trimmed);
    if host.is_empty() {
        return Err(NetError::InvalidInput("service host is empty".to_string()));
    }
    if host.len() > 253 {
        return Err(NetError::InvalidInput(format!(
            "service host {raw:?} exceeds 253 characters"
        )));
    }
    if host
        .bytes()
        .any(|b| matches!(b, b' ' | b'*' | b'/' | b':' | b'\\' | b'\t' | b'\r' | b'\n'))
    {
        return Err(NetError::InvalidInput(format!(
            "service host {raw:?} contains an invalid character"
        )));
    }
    if host.parse::<IpAddr>().is_ok() {
        return Err(NetError::InvalidInput(format!(
            "service host {raw:?} must not be an IP address"
        )));
    }
    let normalized = normalize_host(host)
        .map_err(|err| NetError::InvalidInput(format!("service host {raw:?}: {err}")))?;
    if !normalized.ends_with(".internal") || normalized.len() <= ".internal".len() {
        return Err(NetError::InvalidInput(format!(
            "service host {raw:?} must end with .internal"
        )));
    }
    if normalized == "containers.internal" || normalized.ends_with(".containers.internal") {
        return Err(NetError::InvalidInput(format!(
            "service host {raw:?} is reserved"
        )));
    }
    Ok(normalized)
}

/// Validates, normalizes, and sorts a slice of service specifications.
pub fn validate_service_specs(specs: &[ServiceSpec]) -> NetResult<Vec<ServiceSpec>> {
    if specs.len() > MAX_SERVICES {
        return Err(NetError::InvalidInput(format!(
            "too many services: {} exceeds maximum {MAX_SERVICES}",
            specs.len()
        )));
    }
    let mut normalized = Vec::with_capacity(specs.len());
    let mut seen = BTreeSet::new();
    for (i, spec) in specs.iter().enumerate() {
        let host = normalize_service_host(&spec.host)
            .map_err(|err| NetError::InvalidInput(format!("services[{i}]: {err}")))?;
        if !seen.insert(host.clone()) {
            return Err(NetError::InvalidInput(format!(
                "services[{i}]: duplicate service host {host:?}"
            )));
        }
        if spec.loopback_port == 0 {
            return Err(NetError::InvalidInput(format!(
                "services[{i}]: loopback_port must be nonzero"
            )));
        }
        if spec.protocol != "http" && spec.protocol != "tls-http" {
            return Err(NetError::InvalidInput(format!(
                "services[{i}]: unsupported service protocol {:?}",
                spec.protocol
            )));
        }
        if spec.protocol == "tls-http" {
            parse_service_certificate_der(&spec.server_certificate)
                .map_err(|err| NetError::InvalidInput(format!("services[{i}]: {err}")))?;
        } else if !spec.server_certificate.is_empty() {
            return Err(NetError::InvalidInput(format!(
                "services[{i}]: certificate requires tls-http"
            )));
        }
        normalized.push(ServiceSpec {
            host,
            loopback_port: spec.loopback_port,
            protocol: spec.protocol.clone(),
            server_certificate: spec.server_certificate.clone(),
        });
    }
    normalized.sort_by(|a, b| a.host.cmp(&b.host));
    Ok(normalized)
}

/// Decodes and validates a base64-encoded X.509 DER service certificate.
pub fn parse_service_certificate_der(encoded: &str) -> NetResult<Vec<u8>> {
    if encoded.is_empty() || encoded.len() > 16 * 1024 {
        return Err(NetError::InvalidInput(
            "service certificate is missing or too large".to_string(),
        ));
    }
    let der = BASE64
        .decode(encoded)
        .map_err(|_| NetError::InvalidInput("invalid service certificate encoding".to_string()))?;
    let (remainder, _cert) = X509Certificate::from_der(&der)
        .map_err(|_| NetError::InvalidInput("invalid service certificate".to_string()))?;
    if !remainder.is_empty() {
        return Err(NetError::InvalidInput(
            "invalid service certificate".to_string(),
        ));
    }
    Ok(der)
}

fn service_routes_match_specs(routes: &[ServiceRoute], specs: &[ServiceSpec]) -> bool {
    if routes.len() != specs.len() {
        return false;
    }
    routes.iter().zip(specs.iter()).all(|(route, spec)| {
        route.host == spec.host
            && route.loopback_port == spec.loopback_port
            && route.protocol == spec.protocol
            && route.server_certificate == spec.server_certificate
    })
}

fn allocate_service_vip(
    used: &BTreeSet<IpAddr>,
    sticky: &BTreeMap<String, IpAddr>,
) -> NetResult<IpAddr> {
    let sticky_set: BTreeSet<IpAddr> = sticky.values().copied().collect();
    for allow_sticky in [false, true] {
        for octet in 1..=254u8 {
            let candidate = IpAddr::V4(Ipv4Addr::new(198, 19, 254, octet));
            if used.contains(&candidate) {
                continue;
            }
            if !allow_sticky && sticky_set.contains(&candidate) {
                continue;
            }
            return Ok(candidate);
        }
    }
    Err(NetError::InvalidInput(
        "service virtual IP pool exhausted".to_string(),
    ))
}
