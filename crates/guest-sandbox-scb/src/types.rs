//! Core domain types for Sandbox Credential Binding (SCB) v0.1.

use std::collections::BTreeMap;
use std::fmt;

use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use zeroize::Zeroize;

/// Supported SCB specification version handled by this crate.
pub const SPEC_VERSION: &str = "0.1";

/// Default placeholder prefix when omitted by a profile.
pub const DEFAULT_PLACEHOLDER_PREFIX: &str = "scb_ph_v1_";

/// Maximum accepted length of a placeholder token in bytes.
pub const PLACEHOLDER_MAX_LEN: usize = 256;

/// Maximum accepted length of an HTTP header name in bytes.
pub const HEADER_NAME_MAX_LEN: usize = 256;

/// Maximum accepted length of an HTTP header value in bytes.
pub const HEADER_VALUE_MAX_LEN: usize = 8192;

/// Capability identifiers implemented by `guest-sandbox-scb`.
pub const SUPPORTED_CAPABILITIES: &[&str] = &[
    "scb.core",
    "scb.l7_rules",
    "scb.inject",
    "scb.basic_username",
    "scb.query",
];

/// Capability identifiers defined by SCB v0.1.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Capability {
    /// Mandatory header-only core capability (`scb.core`).
    Core,
    /// Method and canonical path glob L7 authorization (`scb.l7_rules`).
    L7Rules,
    /// Unconditional header/query credential injection (`scb.inject`).
    Inject,
    /// HTTP Basic username slot (`scb.basic_username`).
    BasicUsername,
    /// URL query parameter substitution (`scb.query`).
    Query,
    /// URL path template substitution (`scb.path_template`) — currently unsupported.
    PathTemplate,
    /// AWS `SigV4` request re-signing (`scb.aws_sigv4`) — currently unsupported.
    AwsSigV4,
    /// Unrecognized capability string.
    Unknown(String),
}

impl Capability {
    /// Parses a capability string into [`Capability`].
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw {
            "scb.core" => Self::Core,
            "scb.l7_rules" => Self::L7Rules,
            "scb.inject" => Self::Inject,
            "scb.basic_username" => Self::BasicUsername,
            "scb.query" => Self::Query,
            "scb.path_template" => Self::PathTemplate,
            "scb.aws_sigv4" => Self::AwsSigV4,
            other => Self::Unknown(other.to_owned()),
        }
    }

    /// Returns the wire capability identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Core => "scb.core",
            Self::L7Rules => "scb.l7_rules",
            Self::Inject => "scb.inject",
            Self::BasicUsername => "scb.basic_username",
            Self::Query => "scb.query",
            Self::PathTemplate => "scb.path_template",
            Self::AwsSigV4 => "scb.aws_sigv4",
            Self::Unknown(s) => s.as_str(),
        }
    }

    /// Returns whether this implementation supports the capability.
    #[must_use]
    pub const fn is_supported(&self) -> bool {
        matches!(
            self,
            Self::Core | Self::L7Rules | Self::Inject | Self::BasicUsername | Self::Query
        )
    }
}

/// Ephemeral secret bytes stored in host proxy memory and zeroized on drop.
///
/// [`fmt::Debug`] and [`fmt::Display`] always emit `[REDACTED]` so resolved
/// secrets cannot accidentally leak into logs, tracing spans, or error strings.
#[derive(Clone)]
pub struct SecretValue(String);

impl SecretValue {
    /// Wraps a resolved secret string.
    #[must_use]
    pub const fn new(value: String) -> Self {
        Self(value)
    }

    /// Exposes the underlying secret string for controlled proxy substitution.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for SecretValue {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl PartialEq for SecretValue {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.as_bytes().ct_eq(other.0.as_bytes()))
    }
}

impl Eq for SecretValue {}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue([REDACTED])")
    }
}

impl fmt::Display for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Validated opaque placeholder token with constant-time equality matching.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Placeholder(String);

impl Placeholder {
    /// Creates a [`Placeholder`] from a validated placeholder string.
    #[must_use]
    pub const fn from_validated(value: String) -> Self {
        Self(value)
    }

    /// Returns the placeholder string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Performs a constant-time byte comparison against `candidate`.
    #[must_use]
    pub fn ct_eq(&self, candidate: &str) -> bool {
        bool::from(self.0.as_bytes().ct_eq(candidate.as_bytes()))
    }
}

/// Credential placement kind defined by SCB v0.1 §4.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlacementKind {
    /// HTTP `Authorization` header with an explicit scheme (`bearer`, `token`, ...).
    Authorization,
    /// Password portion of `Authorization: Basic ...`.
    AuthorizationBasicPassword,
    /// Username portion of `Authorization: Basic ...`.
    AuthorizationBasicUsername,
    /// Arbitrary HTTP header with optional prefix.
    Header,
    /// URL query parameter.
    Query,
    /// Path template substitution (capability `scb.path_template`).
    PathTemplate,
    /// AWS `SigV4` request signing (capability `scb.aws_sigv4`).
    AwsSigV4,
}

/// A single placement declaration on a credential definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placement {
    /// Placement kind.
    pub kind: PlacementKind,
    /// Authorization scheme (for [`PlacementKind::Authorization`], stored lowercase).
    pub scheme: Option<String>,
    /// Target header name (for [`PlacementKind::Header`], stored lowercase).
    pub name: Option<String>,
    /// Optional literal prefix before placeholder/secret (for [`PlacementKind::Header`]).
    pub prefix: Option<String>,
    /// Query parameter name (for [`PlacementKind::Query`]).
    pub param: Option<String>,
    /// Path template pattern (for [`PlacementKind::PathTemplate`]).
    pub pattern: Option<String>,
    /// AWS service name (for [`PlacementKind::AwsSigV4`]).
    pub service: Option<String>,
    /// AWS region name (for [`PlacementKind::AwsSigV4`]).
    pub region: Option<String>,
}

/// Guest file template declared on a credential definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileTemplate {
    /// Path inside the sandbox.
    pub path: String,
    /// File template content referencing `{{placeholder}}` or env vars.
    pub content: String,
    /// Optional POSIX integer mode (`0..=511`, e.g. `384` for `0o600`).
    pub mode: Option<u16>,
}

/// Logical credential slot declared in a [`Profile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialDef {
    /// Unique identifier within the profile.
    pub id: String,
    /// Whether this credential must be bound on every grant (SCB §4.2.2; defaults to `true`).
    pub required: bool,
    /// Optional custom placeholder prefix overriding [`DEFAULT_PLACEHOLDER_PREFIX`].
    pub placeholder_prefix: Option<String>,
    /// Declared HTTP/URL/SigV4 placements.
    pub placements: Vec<Placement>,
    /// Optional POSIX environment variable names rendered on the host (SCB §4.2.2).
    pub env: Vec<String>,
    /// Optional guest file templates rendered on the host.
    pub files: Vec<FileTemplate>,
}

/// Action taken by an L7 endpoint rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleAction {
    /// Permit matching requests.
    Allow,
    /// Deny matching requests (`deny` takes precedence over `allow`).
    Deny,
}

/// Layer-7 endpoint authorization rule (capability `scb.l7_rules`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// Whether matching requests are allowed or denied.
    pub action: RuleAction,
    /// Normalized uppercase HTTP methods permitted/denied by this rule (`None` = any method).
    pub methods: Option<Vec<String>>,
    /// Path globs (`/`-delimited segments supporting `*` and `**`).
    pub paths: Vec<String>,
}

/// Endpoint target and optional L7 rules declared in a [`Profile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// Normalized lowercase DNS host or IP literal (without brackets/trailing dot).
    pub host: String,
    /// Destination TCP port (`1..=65535`).
    pub port: u16,
    /// Optional subset of `profile.credentials[].id` permitted on this endpoint (`None` = all).
    pub credentials: Option<Vec<String>>,
    /// Optional L7 rules (an empty list allows any method/path on this endpoint).
    pub rules: Vec<Rule>,
}

impl Endpoint {
    /// Returns whether this endpoint's `(host, port)` pattern matches `(dest_host, dest_port)`.
    ///
    /// Supports exact normalized matches and multi-label leading wildcards (`*.example.com`
    /// per SCB §6.2).
    #[must_use]
    pub fn matches(&self, dest_host: &str, dest_port: u16) -> bool {
        self.port == dest_port && host_pattern_matches(&self.host, dest_host)
    }

    /// Returns whether two endpoints can both match some common `(host, port)`.
    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        if self.port != other.port {
            return false;
        }
        host_patterns_overlap(&self.host, &other.host)
    }
}

/// Returns whether two host patterns can both match some common hostname.
#[must_use]
pub fn host_patterns_overlap(a: &str, b: &str) -> bool {
    if a == b || host_pattern_matches(a, b) || host_pattern_matches(b, a) {
        return true;
    }
    if let (Some(sa), Some(sb)) = (a.strip_prefix("*."), b.strip_prefix("*.")) {
        return sa == sb || sa.ends_with(&format!(".{sb}")) || sb.ends_with(&format!(".{sa}"));
    }
    false
}

/// Returns whether every host matched by `inner` is also matched by `outer`.
#[must_use]
pub fn host_pattern_covers(outer: &str, inner: &str) -> bool {
    if outer == inner {
        return true;
    }
    if let Some(outer_suffix) = outer.strip_prefix("*.") {
        if let Some(inner_suffix) = inner.strip_prefix("*.") {
            return inner_suffix == outer_suffix
                || inner_suffix.ends_with(&format!(".{outer_suffix}"));
        }
        return host_pattern_matches(outer, inner);
    }
    false
}

/// Validates a strict SCB v0.1 `endpoint.host` pattern (§4.2.3).
///
/// Rejects uppercase characters, trailing or leading dots, whitespace/control bytes,
/// colons, invalid wildcard positions, single-label wildcards (`*.com`), and numeric-TLD
/// wildcards (`*.1.2.3`).
#[must_use]
pub fn is_valid_host_pattern(pattern: &str) -> bool {
    if pattern.is_empty()
        || pattern.len() > 253
        || pattern.contains(':')
        || pattern.starts_with('.')
        || pattern.ends_with('.')
        || pattern.bytes().any(|b| {
            b.is_ascii_uppercase() || b.is_ascii_whitespace() || !(0x20..0x7f).contains(&b)
        })
    {
        return false;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if suffix.contains('*') || suffix.is_empty() {
            return false;
        }
        let labels: Vec<&str> = suffix.split('.').collect();
        if labels.len() < 2 {
            return false;
        }
        if !labels.iter().all(|l| is_strict_lowercase_dns_label(l)) {
            return false;
        }
        let last = labels[labels.len() - 1];
        if last.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        return true;
    }
    if pattern.contains('*') {
        return false;
    }
    pattern.split('.').all(is_strict_lowercase_dns_label)
}

fn is_strict_lowercase_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Checks whether `pattern` (exact host or wildcard `*.domain`) matches `host` per SCB §6.2.
#[must_use]
pub fn host_pattern_matches(pattern: &str, host: &str) -> bool {
    if pattern == host {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        // SCB §6.2: `*.example.com` matches one or more non-empty DNS labels before `.example.com`.
        if host.parse::<std::net::IpAddr>().is_ok() {
            return false;
        }
        if let Some(prefix) = host.strip_suffix(suffix) {
            if let Some(labels) = prefix.strip_suffix('.') {
                return !labels.is_empty() && labels.split('.').all(|l| !l.is_empty());
            }
        }
    }
    false
}

/// Reusable credential-binding profile (§4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    /// Must equal [`SPEC_VERSION`] (`"0.1"`).
    pub spec_version: String,
    /// Profile identifier.
    pub id: String,
    /// Logical credentials declared by the profile.
    pub credentials: Vec<CredentialDef>,
    /// Destination endpoints bound to this profile.
    pub endpoints: Vec<Endpoint>,
}

/// How credentials in a grant are presented by the sandbox (`§4.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GrantMode {
    /// Guest sends opaque placeholder; proxy verifies and replaces with secret.
    Placeholder,
    /// Guest sends unauthenticated request to endpoint; proxy injects secret.
    Inject,
}

/// Resolved secret payload handed to the host proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedSecret {
    /// Inline ephemeral secret bytes.
    Inline(SecretValue),
}

/// Concrete placeholder/secret binding for a profile credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedBinding {
    /// Placeholder token (required in `placeholder` mode, absent or unused in `inject` mode).
    pub placeholder: Option<Placeholder>,
    /// Resolved secret value held in memory.
    pub secret: ResolvedSecret,
}

/// Fully resolved proxy grant installed into [`crate::GrantStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedGrant {
    /// Must equal [`SPEC_VERSION`] (`"0.1"`).
    pub spec_version: String,
    /// Unique identifier for this grant.
    pub grant_id: String,
    /// Presentation/injection mode.
    pub mode: GrantMode,
    /// Optional hard expiration timestamp (UTC). `None` means no expiry.
    pub expires_at: Option<OffsetDateTime>,
    /// Profile governing endpoints, rules, and placements.
    pub profile: Profile,
    /// Bindings keyed by `profile.credentials[].id`.
    pub bindings: BTreeMap<String, ResolvedBinding>,
    /// Capability identifiers required by this grant (declared + inferred).
    pub effective_capabilities: Vec<Capability>,
}

/// Normalizes a hostname for endpoint and authority comparisons:
/// lowercases ASCII, trims a single trailing `.` on hostnames, and strips IPv6 `[` / `]`.
#[must_use]
pub fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let no_dot = unbracketed.strip_suffix('.').unwrap_or(unbracketed);
    no_dot.to_ascii_lowercase()
}

/// Returns whether `host` (already normalized without brackets/trailing dot) is a valid
/// concrete DNS hostname or IP address literal.
#[must_use]
pub fn is_valid_concrete_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if host.contains(':') || host.contains('*') {
        return false;
    }
    is_valid_dns_domain(host)
}

/// Returns whether `domain` consists of non-empty valid DNS hostname labels.
#[must_use]
pub fn is_valid_dns_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 {
        return false;
    }
    domain.split('.').all(is_valid_dns_label)
}

fn is_valid_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes[0] != b'-'
        && bytes[bytes.len() - 1] != b'-'
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Splits a `Host` or URI authority header into normalized `(host, optional_port)`.
/// Returns `None` if malformed (for example userinfo `@`, empty host, invalid DNS/IP, or invalid port).
#[must_use]
pub fn split_authority(raw: &str) -> Option<(String, Option<u16>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('@')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f || b >= 0x80)
    {
        return None;
    }

    if let Some(after_open) = trimmed.strip_prefix('[') {
        let close_idx = after_open.find(']')?;
        let host_part = &after_open[..close_idx];
        let rest = &after_open[close_idx + 1..];
        let norm = normalize_host(host_part);
        if norm.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        if rest.is_empty() {
            return Some((norm, None));
        }
        let port_str = rest.strip_prefix(':')?;
        let port = parse_valid_port(port_str)?;
        return Some((norm, Some(port)));
    }

    // Bare IPv6 literal without brackets/port.
    if trimmed.matches(':').count() > 1 {
        let norm = normalize_host(trimmed);
        return norm
            .parse::<std::net::Ipv6Addr>()
            .ok()
            .map(|_| (norm, None));
    }

    if let Some((host_part, port_str)) = trimmed.split_once(':') {
        let norm = normalize_host(host_part);
        if !is_valid_concrete_host(&norm) {
            return None;
        }
        let port = parse_valid_port(port_str)?;
        Some((norm, Some(port)))
    } else {
        let norm = normalize_host(trimmed);
        if !is_valid_concrete_host(&norm) {
            return None;
        }
        Some((norm, None))
    }
}

fn parse_valid_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    if port == 0 {
        None
    } else {
        Some(port)
    }
}
