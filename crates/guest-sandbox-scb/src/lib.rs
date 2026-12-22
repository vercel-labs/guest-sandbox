#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Pure safe Rust implementation of the Sandbox Credential Binding (SCB) v0.1
//! proxy specification.
//!
//! `guest-sandbox-scb` separates credential admission and proxy substitution
//! from low-level packet tapping:
//!
//! - [`parse`] parses and validates SCB `0.1` resolved grants and enforces
//!   capability negotiation (`scb.core`, `scb.l7_rules`, `scb.inject`,
//!   `scb.basic_username`, `scb.query`), failing closed with
//!   [`ErrorCode::Unsupported`] for unimplemented capabilities.
//! - [`path`] implements RFC 3986 path canonicalization and segment-glob
//!   matching with `%2F`/`%5C`/`\`/NUL rejection.
//! - [`store`] manages active grants, same-grant refresh vs. connection
//!   retirement, fail-closed revocation tombstones, and secret redaction.
//! - [`eval`] evaluates Stage B HTTPS (and plaintext HTTP refusal) requests
//!   according to SCB §6.2–§6.5 without scanning request bodies.
//! - [`ca`] and [`proxy`] provide an `rcgen` + `rustls` + `hyper` Stage B
//!   MITM proxy with `GrantConnections` keep-alive retirement.
//! - [`authoring`], [`dial`], and [`handoff`] define the host `SecretSource`
//!   and placeholder-minting contracts, SSRF/DNS-rebinding-guarded upstream
//!   dialing, and the L4 handoff wire frame.

pub mod authoring;
pub mod ca;
pub mod connect;
pub mod dial;
pub mod error;
pub mod eval;
pub mod handoff;
pub mod parse;
pub mod path;
pub mod proxy;
pub mod sources;
pub mod store;
pub mod types;

pub use authoring::{
    mint_placeholder, parse_authoring_grant, parse_authoring_grant_with_options,
    parse_authoring_grants, parse_authoring_grants_with_options, render_guest_artifacts,
    AuthoringBinding, AuthoringGrant, GrantRefreshConfig, GrantRefreshManager, PreparedGrants,
    RefreshReport, RenderedGuestEnv, RenderedGuestFile, ResolvedSecretMaterial, SecretRef,
    SecretResolverRegistry, SecretSource,
};
pub use ca::{
    CertAuthority, LeafCert, CA_VALIDITY, LEAF_CACHE_LIMIT, LEAF_VALIDITY, MAX_CA_KEYPAIR_BYTES,
};
pub use connect::ConnectServer;
pub use dial::{is_non_public_reserved, DialPolicy, IpCidr, PolicyAwareDialer};
pub use error::{ErrorBody, ErrorCode, ScbError};
pub use eval::{
    evaluate_request, EvalOutcome, PassthroughRequest, ProxyRequest, RequestHeader, UpstreamRewrite,
};
pub use handoff::{
    read_handoff_header, write_handoff_header, HandoffHeader, HANDOFF_HEADER_MAX_BYTES,
    HANDOFF_PROTOCOL_VERSION,
};
pub use parse::{
    canonicalize_guest_file_path, parse_resolved_grant, parse_resolved_grant_with_options,
    parse_resolved_grants, parse_resolved_grants_with_options, AdmissionOptions, GrantSet,
};
pub use path::{canonicalize_path, segment_glob_match};
#[doc(hidden)]
pub use proxy::TcpUpstreamDialer;
pub use proxy::{GrantConnections, GrantLifecycleObserver, ProxyConfig, ScbProxy, UpstreamDialer};
pub use sources::{
    EnvSecretSource, OnePasswordSecretSource, OpCommandOutput, OpCommandRunner,
    SystemOpCommandRunner, DEFAULT_OP_TIMEOUT,
};
pub use store::{
    redact_known_secrets, Clock, GrantStore, GrantSummary, StoreDiff, SystemClock,
    MIN_TOMBSTONE_RETENTION,
};
pub use types::{
    host_pattern_covers, host_patterns_overlap, is_valid_host_pattern, normalize_host, Capability,
    CredentialDef, Endpoint, FileTemplate, GrantMode, Placeholder, Placement, PlacementKind,
    Profile, ResolvedBinding, ResolvedGrant, ResolvedSecret, Rule, RuleAction, SecretValue,
    DEFAULT_PLACEHOLDER_PREFIX, HEADER_NAME_MAX_LEN, HEADER_VALUE_MAX_LEN, PLACEHOLDER_MAX_LEN,
    SPEC_VERSION, SUPPORTED_CAPABILITIES,
};
