//! Route allocation seam for managed sandboxes.

use crate::{
    CreateSandboxRouteRequest, SandboxError, SandboxId, SandboxResult, SandboxRoute,
    SandboxRouteProtocol,
};

/// Route requests to add, remove, or retarget when a sandbox's route set changes.
///
/// Requests are matched by guest target port, because the proxy listens per port.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct RouteDiff {
    /// Routes targeting guest ports not previously exposed.
    pub added: Vec<CreateSandboxRouteRequest>,
    /// Routes targeting guest ports removed from the new route set.
    pub removed: Vec<CreateSandboxRouteRequest>,
    /// Routes keeping the same guest port with updated metadata (name or protocol).
    pub changed: Vec<CreateSandboxRouteRequest>,
}

/// Diff two route sets by target port.
#[must_use]
pub fn diff_routes(
    current: &[CreateSandboxRouteRequest],
    next: &[CreateSandboxRouteRequest],
) -> RouteDiff {
    RouteDiff {
        added: next
            .iter()
            .filter(|request| !has_port(current, request.target_port))
            .cloned()
            .collect(),
        removed: current
            .iter()
            .filter(|request| !has_port(next, request.target_port))
            .cloned()
            .collect(),
        changed: next
            .iter()
            .filter(|request| {
                current
                    .iter()
                    .any(|known| known.target_port == request.target_port && known != *request)
            })
            .cloned()
            .collect(),
    }
}

fn has_port(requests: &[CreateSandboxRouteRequest], target_port: u16) -> bool {
    requests
        .iter()
        .any(|request| request.target_port == target_port)
}

/// Host port of a proxied route, read from the URL the route was built with.
pub fn listener_port(route: &SandboxRoute) -> SandboxResult<u16> {
    route
        .url
        .rsplit(':')
        .next()
        .and_then(|port| port.parse::<u16>().ok())
        .ok_or_else(|| {
            SandboxError::provider(format!(
                "route {} has no listener port in {}",
                route.name, route.url
            ))
        })
}

/// Host loopback port of a runtime-owned proxied HTTP route (`http://127.0.0.1:<port>`).
///
/// Rejects non-HTTP routes, non-loopback hosts, and port 0 so service
/// registration can never target arbitrary host or LAN endpoints.
pub fn loopback_http_listener_port(route: &SandboxRoute) -> SandboxResult<u16> {
    if route.protocol != SandboxRouteProtocol::Http {
        return Err(SandboxError::conflict(format!(
            "route {} is not an http route",
            route.name
        )));
    }
    let port_str = route.url.strip_prefix("http://127.0.0.1:").ok_or_else(|| {
        SandboxError::provider(format!(
            "route {} does not target runtime-owned loopback: {}",
            route.name, route.url
        ))
    })?;
    port_str
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| {
            SandboxError::provider(format!(
                "route {} has invalid loopback listener port in {}",
                route.name, route.url
            ))
        })
}

/// Fakeable route allocation boundary.
pub trait RouteAllocator: Send + Sync {
    /// Allocate client-visible routes for `requests`.
    fn allocate(
        &self,
        sandbox_id: SandboxId,
        requests: &[CreateSandboxRouteRequest],
    ) -> SandboxResult<Vec<SandboxRoute>>;

    /// Release previously allocated routes for `sandbox_id`.
    fn release(&self, sandbox_id: SandboxId, routes: &[SandboxRoute]) -> SandboxResult<()>;
}

/// Deterministic route allocator for local loopback routes.
pub struct LocalRouteAllocator {
    host: String,
}

impl LocalRouteAllocator {
    /// Create an allocator targeting `host` (typically `"127.0.0.1"`).
    #[must_use]
    pub fn new(host: String) -> Self {
        Self { host }
    }
}

impl RouteAllocator for LocalRouteAllocator {
    fn allocate(
        &self,
        _sandbox_id: SandboxId,
        requests: &[CreateSandboxRouteRequest],
    ) -> SandboxResult<Vec<SandboxRoute>> {
        Ok(requests
            .iter()
            .map(|request| SandboxRoute {
                name: request.name.clone(),
                protocol: request.protocol,
                target_port: request.target_port,
                url: format!(
                    "{}://{}:{}",
                    protocol_scheme(request.protocol),
                    self.host,
                    request.target_port
                ),
            })
            .collect())
    }

    fn release(&self, _sandbox_id: SandboxId, _routes: &[SandboxRoute]) -> SandboxResult<()> {
        Ok(())
    }
}

/// Return the URL scheme string corresponding to `protocol`.
#[must_use]
pub const fn protocol_scheme(protocol: SandboxRouteProtocol) -> &'static str {
    match protocol {
        SandboxRouteProtocol::Http => "http",
        SandboxRouteProtocol::Https => "https",
        SandboxRouteProtocol::Tcp => "tcp",
    }
}
