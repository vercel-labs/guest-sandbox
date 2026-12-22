//! SCB v0.1 request evaluation engine (SCB §6.2–§6.5).
//!
//! Evaluates incoming proxy requests without ever inspecting request bodies
//! (SCB-11) and returns either a passthrough/rewritten upstream request or a
//! structured [`ScbError`].

use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use zeroize::Zeroizing;

use crate::error::{ErrorCode, ScbError};
use crate::path::{canonicalize_path, segment_glob_match};
use crate::store::{EvalSnapshot, GrantStore};
use crate::types::{
    normalize_host, split_authority, Endpoint, GrantMode, Placeholder, Placement, PlacementKind,
    ResolvedGrant, ResolvedSecret, Rule, RuleAction, HEADER_VALUE_MAX_LEN,
};

/// Single HTTP header as seen on the proxy request/upstream wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHeader {
    /// Header name (trimmed, original or canonical HTTP case).
    pub name: String,
    /// Header value string.
    pub value: String,
}

/// Incoming HTTP/HTTPS request metadata presented to [`evaluate_request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyRequest {
    /// Whether the client connection terminated TLS via SCB MITM.
    pub is_tls: bool,
    /// `ClientHello` SNI hostname, if present when `is_tls` is `true`.
    pub sni: Option<String>,
    /// Optional pinned connection host (e.g. from CONNECT/handoff metadata).
    pub pinned_host: Option<String>,
    /// URI scheme from an absolute-form request target, if any.
    pub uri_scheme: Option<String>,
    /// Authority from an absolute-form URI, if any.
    pub uri_authority: Option<String>,
    /// Raw `Host` headers observed on the request (duplicate `Host` fails closed).
    pub host_headers: Vec<String>,
    /// Connected destination port.
    pub connected_port: u16,
    /// HTTP method (`GET`, `POST`, ...).
    pub method: String,
    /// Raw request path and optional `?query` (origin-form `/path?query`).
    pub raw_target: String,
    /// Ordered incoming request headers (excluding pseudo/hop-by-hop handling done by caller).
    pub headers: Vec<RequestHeader>,
}

/// Canonicalized outbound destination and request target for a passthrough request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassthroughRequest {
    /// Validated destination host.
    pub host: String,
    /// Validated destination port.
    pub port: u16,
    /// Canonicalized request-target (`canonical_path` when path canonicalization ran,
    /// otherwise raw path, plus optional raw `?query`).
    pub target: String,
}

/// Rewritten request target and headers produced on a successful evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamRewrite {
    /// Validated destination host.
    pub host: String,
    /// Validated destination port.
    pub port: u16,
    /// Canonicalized request-target (`canonical_path` + optional rewritten `?query`) to send upstream.
    pub target: String,
    /// Final headers to forward upstream.
    pub headers: Vec<RequestHeader>,
    /// Active `grant_id`s bound to this forwarded request (used for keep-alive retirement).
    pub bound_grant_ids: Vec<String>,
    /// Snapshot authorization revisions for each bound grant (used to detect concurrent narrowing).
    pub(crate) bound_grant_revisions: Vec<(String, u64)>,
}

impl UpstreamRewrite {
    /// Returns the snapshot `(grant_id, authorization_revision)` pairs bound to
    /// this rewrite so callers can revalidate against concurrent grant narrowing.
    #[must_use]
    pub fn bound_grant_revisions(&self) -> &[(String, u64)] {
        &self.bound_grant_revisions
    }
}

/// Result of SCB evaluation for a single request.
///
/// Both variants carry the validated destination `(host, port)` and canonicalized
/// outbound `target` so callers never re-read or forward raw client paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvalOutcome {
    /// Request contains no placeholders and no bound `inject` grants; forward using
    /// its canonicalized outbound destination and target.
    Passthrough(PassthroughRequest),
    /// Request was authorized and (for bound slots) placeholders/injections were applied.
    Forward(UpstreamRewrite),
}

impl EvalOutcome {
    /// Returns the validated destination host.
    #[must_use]
    pub fn dest_host(&self) -> &str {
        match self {
            Self::Passthrough(pt) => &pt.host,
            Self::Forward(rw) => &rw.host,
        }
    }

    /// Returns the validated destination port.
    #[must_use]
    pub const fn dest_port(&self) -> u16 {
        match self {
            Self::Passthrough(pt) => pt.port,
            Self::Forward(rw) => rw.port,
        }
    }

    /// Returns the canonicalized outbound request-target (`path` + optional `?query`).
    #[must_use]
    pub fn target(&self) -> &str {
        match self {
            Self::Passthrough(pt) => &pt.target,
            Self::Forward(rw) => &rw.target,
        }
    }

    /// Returns `true` if this outcome is [`EvalOutcome::Passthrough`].
    #[must_use]
    pub const fn is_passthrough(&self) -> bool {
        matches!(self, Self::Passthrough(_))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlaceholderStatus {
    Active,
    Revoked,
    Expired,
}

#[derive(Debug, Clone)]
enum FoundSlot {
    AuthScheme {
        header_idx: usize,
        raw_scheme: String,
        scheme_lower: String,
        credential_id: String,
        grant_id: String,
        status: PlaceholderStatus,
    },
    BasicUser {
        header_idx: usize,
        credential_id: String,
        grant_id: String,
        status: PlaceholderStatus,
    },
    BasicPass {
        header_idx: usize,
        credential_id: String,
        grant_id: String,
        status: PlaceholderStatus,
    },
    NamedHeader {
        header_idx: usize,
        header_name_lower: String,
        raw_value: String,
        credential_id: String,
        grant_id: String,
        status: PlaceholderStatus,
    },
    QueryParam {
        param_index: usize,
        param_name: String,
        credential_id: String,
        grant_id: String,
        status: PlaceholderStatus,
    },
    /// Found inside `Proxy-Authorization` or an unrecognized token fragment.
    InvalidSlot { status: PlaceholderStatus },
}

#[derive(Debug, Clone, Copy)]
struct PlaceholderRef<'a> {
    grant_id: &'a str,
    credential_id: &'a str,
    placeholder: &'a Placeholder,
    status: PlaceholderStatus,
}

struct InspectedSlots {
    headers: BTreeSet<String>,
    query_params: BTreeSet<String>,
    header_prefixes: BTreeMap<String, Vec<String>>,
}

/// Evaluates `req` against `store` per SCB §6.2–§6.5.
///
/// Never inspects request bodies (`SCB-11`), checks SNI/`Host` alignment, rejects
/// plaintext placeholder/inject attempts, validates canonical paths and duplicate
/// credential slots, and substitutes real secrets into exact placements.
///
/// # Errors
/// Returns [`ScbError`] with an explicit SCB error code (`scb_plaintext_refused`,
/// `scb_authority_mismatch`, `scb_malformed_path`, `scb_duplicate_slot`,
/// `scb_grant_revoked`, `scb_grant_expired`, `scb_placeholder_misbound`, or
/// `scb_endpoint_denied`).
pub fn evaluate_request(store: &GrantStore, req: &ProxyRequest) -> Result<EvalOutcome, ScbError> {
    let snap = store.snapshot_for_eval();
    let known = collect_placeholders(&snap);
    let inspected = collect_inspected_slots(&snap);

    // Inspect candidate credential slots for known placeholders first on plaintext HTTP
    // so plaintext placeholder usage ALWAYS fails closed with `scb_plaintext_refused`.
    if !req.is_tls {
        let found = scan_request_slots(req, &known, &inspected);
        if !found.is_empty() {
            return Err(ScbError::new(
                ErrorCode::PlaintextRefused,
                "credential placeholder used over plaintext HTTP",
            ));
        }
        let (host, port) = resolve_destination(req)?;
        let has_inject = snap.grants.iter().any(|g| {
            g.mode == GrantMode::Inject
                && g.expires_at.is_none_or(|exp| snap.now < exp)
                && g.profile.endpoints.iter().any(|ep| ep.matches(&host, port))
        });
        if has_inject {
            return Err(ScbError::new(
                ErrorCode::PlaintextRefused,
                "inject grant cannot execute over plaintext HTTP",
            ));
        }
        return Ok(EvalOutcome::Passthrough(PassthroughRequest {
            host,
            port,
            target: req.raw_target.clone(),
        }));
    }

    let (dest_host, dest_port) = resolve_destination(req)?;

    let needs_canon = snap.grants.iter().any(|g| {
        let matches_ep = g
            .profile
            .endpoints
            .iter()
            .filter(|ep| ep.matches(&dest_host, dest_port))
            .any(|ep| !ep.rules.is_empty());
        let matches_host = g
            .profile
            .endpoints
            .iter()
            .any(|ep| ep.matches(&dest_host, dest_port));
        let uses_path_template = g.profile.credentials.iter().any(|c| {
            c.placements
                .iter()
                .any(|p| p.kind == PlacementKind::PathTemplate)
        });
        matches_ep || (matches_host && uses_path_template)
    });
    let canonical_path_opt = if needs_canon {
        Some(canonicalize_path(&req.raw_target)?)
    } else {
        None
    };
    let canonical_path = canonical_path_opt.as_deref().unwrap_or("");
    let base_target = build_canonical_target(&req.raw_target, canonical_path_opt.as_deref());

    check_duplicate_slots(req, &snap, &dest_host, dest_port)?;

    let found = scan_request_slots(req, &known, &inspected);
    evaluate_step3_and_step4(
        &snap,
        req,
        &found,
        &dest_host,
        dest_port,
        canonical_path,
        &base_target,
    )
}

fn build_canonical_target(raw_target: &str, canonical_path: Option<&str>) -> String {
    let Some(canon_path) = canonical_path else {
        return raw_target.to_owned();
    };
    match raw_target.split_once('?') {
        Some((_, raw_query)) => format!("{canon_path}?{raw_query}"),
        None => canon_path.to_owned(),
    }
}

fn resolve_destination(req: &ProxyRequest) -> Result<(String, u16), ScbError> {
    if req.host_headers.is_empty() {
        return Err(ScbError::new(
            ErrorCode::AuthorityMismatch,
            "missing Host header in request",
        ));
    }
    if req.host_headers.len() > 1 {
        return Err(ScbError::new(
            ErrorCode::AuthorityMismatch,
            "multiple Host headers in request",
        ));
    }

    let (hdr_host, hdr_port) = split_authority(&req.host_headers[0])
        .ok_or_else(|| ScbError::new(ErrorCode::AuthorityMismatch, "malformed Host header"))?;

    if let Some(p) = hdr_port {
        if p != req.connected_port {
            return Err(ScbError::new(
                ErrorCode::AuthorityMismatch,
                format!(
                    "Host port {p} does not match connected port {}",
                    req.connected_port
                ),
            ));
        }
    }

    if let Some(scheme) = req.uri_scheme.as_deref() {
        let expected_scheme = if req.is_tls { "https" } else { "http" };
        if !scheme.eq_ignore_ascii_case(expected_scheme) {
            return Err(ScbError::new(
                ErrorCode::AuthorityMismatch,
                format!("URI scheme '{scheme}' does not match transport protocol"),
            ));
        }
    }

    if let Some(raw_auth) = req.uri_authority.as_deref() {
        let (uh, up) = split_authority(raw_auth).ok_or_else(|| {
            ScbError::new(ErrorCode::AuthorityMismatch, "malformed URI authority")
        })?;
        if uh != hdr_host {
            return Err(ScbError::new(
                ErrorCode::AuthorityMismatch,
                "URI authority does not match Host header",
            ));
        }
        let default_port = if req.is_tls { 443 } else { 80 };
        if up.unwrap_or(default_port) != req.connected_port {
            return Err(ScbError::new(
                ErrorCode::AuthorityMismatch,
                "URI authority port does not match connected port",
            ));
        }
    }

    if let Some(pin) = req.pinned_host.as_deref() {
        if normalize_host(pin) != hdr_host {
            return Err(ScbError::new(
                ErrorCode::AuthorityMismatch,
                format!("Host '{hdr_host}' does not match pinned connection host '{pin}'"),
            ));
        }
    }

    if req.is_tls {
        match req.sni.as_deref() {
            Some(raw_sni) => {
                if normalize_host(raw_sni) != hdr_host {
                    return Err(ScbError::new(
                        ErrorCode::AuthorityMismatch,
                        format!("TLS SNI '{raw_sni}' does not match Host '{hdr_host}'"),
                    ));
                }
            }
            None => {
                if hdr_host.parse::<std::net::IpAddr>().is_err() {
                    return Err(ScbError::new(
                        ErrorCode::AuthorityMismatch,
                        "missing TLS SNI for non-IP HTTPS host",
                    ));
                }
            }
        }
    }

    Ok((hdr_host, hdr_port.unwrap_or(req.connected_port)))
}

fn check_duplicate_slots(
    req: &ProxyRequest,
    snap: &EvalSnapshot,
    dest_host: &str,
    dest_port: u16,
) -> Result<(), ScbError> {
    let mut auth_count = 0usize;
    let mut proxy_auth_count = 0usize;
    for h in &req.headers {
        let lower = h.name.to_ascii_lowercase();
        if lower == "authorization" {
            auth_count += 1;
        } else if lower == "proxy-authorization" {
            proxy_auth_count += 1;
        }
    }
    if auth_count > 1 || proxy_auth_count > 1 {
        return Err(ScbError::new(
            ErrorCode::DuplicateSlot,
            "duplicate Authorization or Proxy-Authorization header",
        ));
    }

    // Scope header/query duplicate and smuggling checks to active grants matching `(dest_host, dest_port)`.
    let mut active_query_params: BTreeSet<&str> = BTreeSet::new();
    for grant in &snap.grants {
        if !grant
            .profile
            .endpoints
            .iter()
            .any(|ep| ep.matches(dest_host, dest_port))
        {
            continue;
        }
        for cred in &grant.profile.credentials {
            for placement in &cred.placements {
                match placement.kind {
                    PlacementKind::Header => {
                        if let Some(target_name) = placement.name.as_deref() {
                            let count = req
                                .headers
                                .iter()
                                .filter(|h| h.name.eq_ignore_ascii_case(target_name))
                                .count();
                            if count > 1 {
                                return Err(ScbError::new(
                                    ErrorCode::DuplicateSlot,
                                    format!("duplicate header slot '{target_name}'"),
                                ));
                            }
                        }
                    }
                    PlacementKind::Query => {
                        if let Some(target_param) = placement.param.as_deref() {
                            active_query_params.insert(target_param);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    if !active_query_params.is_empty() {
        if let Some(query) = query_slice(&req.raw_target) {
            // §4.3.5: Reject semicolon query-delimiter smuggling alongside a bound query param.
            if query.contains(';') {
                for token in query.split(['&', ';']) {
                    let raw_k = token.split('=').next().unwrap_or("");
                    if active_query_params.contains(raw_k)
                        || (raw_k.contains('%')
                            && decode_query_component(raw_k)
                                .is_ok_and(|dk| active_query_params.contains(dk.as_str())))
                    {
                        return Err(ScbError::new(
                            ErrorCode::DuplicateSlot,
                            "semicolon query delimiter smuggling on bound query parameter",
                        ));
                    }
                }
            }

            let mut literal_counts: BTreeMap<&str, usize> = BTreeMap::new();
            for (raw_k, _) in split_raw_query(query) {
                // §4.3.5: Reject percent-encoded query-parameter aliases for bound slots.
                if raw_k.contains('%')
                    && decode_query_component(raw_k)
                        .is_ok_and(|dk| active_query_params.contains(dk.as_str()))
                {
                    return Err(ScbError::new(
                        ErrorCode::DuplicateSlot,
                        format!("percent-encoded query parameter alias '{raw_k}' is forbidden"),
                    ));
                }
                if active_query_params.contains(raw_k) {
                    let c = literal_counts.entry(raw_k).or_insert(0);
                    *c += 1;
                    if *c > 1 {
                        return Err(ScbError::new(
                            ErrorCode::DuplicateSlot,
                            format!("duplicate query slot '{raw_k}'"),
                        ));
                    }
                }
            }
        }
    }

    Ok(())
}

fn collect_placeholders(snap: &EvalSnapshot) -> Vec<PlaceholderRef<'_>> {
    // Defense in depth (§7.2): prioritize revoked and expired tombstones BEFORE active
    // placeholder owners so a tombstoned placeholder can never be shadowed by an active grant.
    let mut refs = Vec::new();
    for tomb in &snap.revoked_tombstones {
        refs.push(PlaceholderRef {
            grant_id: "",
            credential_id: "",
            placeholder: &tomb.placeholder,
            status: PlaceholderStatus::Revoked,
        });
    }
    for tomb in &snap.expired_tombstones {
        refs.push(PlaceholderRef {
            grant_id: "",
            credential_id: "",
            placeholder: &tomb.placeholder,
            status: PlaceholderStatus::Expired,
        });
    }
    for grant in &snap.grants {
        for (cred_id, binding) in &grant.bindings {
            if let Some(ph) = &binding.placeholder {
                refs.push(PlaceholderRef {
                    grant_id: &grant.grant_id,
                    credential_id: cred_id,
                    placeholder: ph,
                    status: PlaceholderStatus::Active,
                });
            }
        }
    }
    refs
}

fn collect_inspected_slots(snap: &EvalSnapshot) -> InspectedSlots {
    let mut headers = BTreeSet::from(["x-api-key".to_owned(), "api-key".to_owned()]);
    let mut query_params = BTreeSet::new();
    let mut header_prefixes: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for grant in &snap.grants {
        for cred in &grant.profile.credentials {
            for p in &cred.placements {
                match p.kind {
                    PlacementKind::Header => {
                        if let Some(name) = p.name.as_deref() {
                            let lower = name.to_ascii_lowercase();
                            headers.insert(lower.clone());
                            if let Some(pfx) = p.prefix.as_deref().filter(|s| !s.is_empty()) {
                                let list = header_prefixes.entry(lower).or_default();
                                if !list.iter().any(|existing| existing == pfx) {
                                    list.push(pfx.to_owned());
                                }
                            }
                        }
                    }
                    PlacementKind::Query => {
                        if let Some(param) = p.param.as_deref() {
                            query_params.insert(param.to_owned());
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    for tomb in snap
        .revoked_tombstones
        .iter()
        .chain(snap.expired_tombstones.iter())
    {
        headers.extend(tomb.declared_headers.iter().cloned());
        for (lower, prefixes) in &tomb.declared_header_prefixes {
            let list = header_prefixes.entry(lower.clone()).or_default();
            for pfx in prefixes {
                if !list.iter().any(|existing| existing == pfx) {
                    list.push(pfx.clone());
                }
            }
        }
        query_params.extend(tomb.declared_query_params.iter().cloned());
    }

    InspectedSlots {
        headers,
        query_params,
        header_prefixes,
    }
}

fn match_known_placeholder<'a>(
    candidate: &str,
    known: &[PlaceholderRef<'a>],
) -> Option<PlaceholderRef<'a>> {
    let mut matched = None;
    for entry in known {
        if entry.placeholder.ct_eq(candidate) && matched.is_none() {
            matched = Some(*entry);
        }
    }
    matched
}

fn scan_request_slots(
    req: &ProxyRequest,
    known: &[PlaceholderRef<'_>],
    inspected: &InspectedSlots,
) -> Vec<FoundSlot> {
    let mut found = Vec::new();
    if known.is_empty() {
        return found;
    }

    for (idx, h) in req.headers.iter().enumerate() {
        let lower = h.name.to_ascii_lowercase();
        if lower == "authorization" {
            scan_authorization_header(idx, &h.value, known, &mut found);
        } else if lower == "proxy-authorization" {
            scan_proxy_authorization_header(&h.value, known, &mut found);
        } else if inspected.headers.contains(&lower) {
            let prefixes = inspected
                .header_prefixes
                .get(&lower)
                .map_or(&[][..], Vec::as_slice);
            scan_named_header(idx, &lower, &h.value, prefixes, known, &mut found);
        }
    }

    scan_query_params(&req.raw_target, &inspected.query_params, known, &mut found);
    found
}

fn decode_basic_parts(rest: &str) -> Option<(Zeroizing<Vec<u8>>, usize)> {
    let decoded_bytes = Zeroizing::new(BASE64_STANDARD.decode(rest.trim()).ok()?);
    let colon_pos = decoded_bytes.iter().position(|&b| b == b':')?;
    Some((decoded_bytes, colon_pos))
}

fn split_strict_single_space(trimmed: &str) -> Option<(&str, &str)> {
    let idx = trimmed.find(' ')?;
    let scheme = &trimmed[..idx];
    let rest = &trimmed[idx + 1..];
    if scheme.is_empty()
        || scheme.contains('\t')
        || rest.is_empty()
        || rest.starts_with([' ', '\t'])
    {
        return None;
    }
    Some((scheme, rest))
}

fn scan_authorization_header(
    idx: usize,
    value: &str,
    known: &[PlaceholderRef<'_>],
    found: &mut Vec<FoundSlot>,
) {
    let trimmed = value.trim_matches([' ', '\t']);
    // §4.3.1: Require strictly a single SP (0x20) between scheme and credentials.
    // Non-canonical whitespace (multiple spaces or tabs) carrying a known placeholder
    // must fail closed as an invalid/misbound slot rather than being silently accepted.
    if let Some((raw_scheme, rest)) = split_strict_single_space(trimmed) {
        let scheme_lower = raw_scheme.to_ascii_lowercase();
        if scheme_lower == "basic" {
            if let Some((decoded_bytes, colon_pos)) = decode_basic_parts(rest) {
                let user_bytes = &decoded_bytes[..colon_pos];
                let pass_bytes = &decoded_bytes[colon_pos + 1..];
                if let Ok(user) = std::str::from_utf8(user_bytes) {
                    if let Some(m) = match_known_placeholder(user, known) {
                        found.push(FoundSlot::BasicUser {
                            header_idx: idx,
                            credential_id: m.credential_id.to_owned(),
                            grant_id: m.grant_id.to_owned(),
                            status: m.status,
                        });
                    }
                }
                if let Ok(pass) = std::str::from_utf8(pass_bytes) {
                    if let Some(m) = match_known_placeholder(pass, known) {
                        found.push(FoundSlot::BasicPass {
                            header_idx: idx,
                            credential_id: m.credential_id.to_owned(),
                            grant_id: m.grant_id.to_owned(),
                            status: m.status,
                        });
                    }
                }
                return;
            }
        }
        if let Some(m) = match_known_placeholder(rest, known) {
            found.push(FoundSlot::AuthScheme {
                header_idx: idx,
                raw_scheme: raw_scheme.to_owned(),
                scheme_lower,
                credential_id: m.credential_id.to_owned(),
                grant_id: m.grant_id.to_owned(),
                status: m.status,
            });
        }
        return;
    }

    // Non-canonical whitespace: detect any known placeholder (raw or Basic-decoded) and
    // record it as InvalidSlot so it always fails closed (§4.3.1).
    if let Some((raw_scheme, rest)) = split_once_ows(trimmed) {
        if raw_scheme.eq_ignore_ascii_case("basic") {
            if let Some((decoded_bytes, colon_pos)) = decode_basic_parts(rest) {
                if let Ok(user) = std::str::from_utf8(&decoded_bytes[..colon_pos]) {
                    if let Some(m) = match_known_placeholder(user, known) {
                        found.push(FoundSlot::InvalidSlot { status: m.status });
                    }
                }
                if let Ok(pass) = std::str::from_utf8(&decoded_bytes[colon_pos + 1..]) {
                    if let Some(m) = match_known_placeholder(pass, known) {
                        found.push(FoundSlot::InvalidSlot { status: m.status });
                    }
                }
            }
        }
        if let Some(m) = match_known_placeholder(rest.trim(), known) {
            found.push(FoundSlot::InvalidSlot { status: m.status });
        }
    }
}

fn scan_proxy_authorization_header(
    value: &str,
    known: &[PlaceholderRef<'_>],
    found: &mut Vec<FoundSlot>,
) {
    for tok in value.split_whitespace() {
        if let Some(m) = match_known_placeholder(tok, known) {
            found.push(FoundSlot::InvalidSlot { status: m.status });
        }
    }
    if let Some((raw_scheme, rest)) = split_once_ows(value.trim()) {
        if raw_scheme.eq_ignore_ascii_case("basic") {
            if let Some((decoded_bytes, colon_pos)) = decode_basic_parts(rest) {
                if let Ok(user) = std::str::from_utf8(&decoded_bytes[..colon_pos]) {
                    if let Some(m) = match_known_placeholder(user, known) {
                        found.push(FoundSlot::InvalidSlot { status: m.status });
                    }
                }
                if let Ok(pass) = std::str::from_utf8(&decoded_bytes[colon_pos + 1..]) {
                    if let Some(m) = match_known_placeholder(pass, known) {
                        found.push(FoundSlot::InvalidSlot { status: m.status });
                    }
                }
            }
        }
    }
}

fn scan_named_header(
    idx: usize,
    lower_name: &str,
    raw_value: &str,
    prefixes: &[String],
    known: &[PlaceholderRef<'_>],
    found: &mut Vec<FoundSlot>,
) {
    let push_match = |found: &mut Vec<FoundSlot>, m: PlaceholderRef<'_>| {
        found.push(FoundSlot::NamedHeader {
            header_idx: idx,
            header_name_lower: lower_name.to_owned(),
            raw_value: raw_value.to_owned(),
            credential_id: m.credential_id.to_owned(),
            grant_id: m.grant_id.to_owned(),
            status: m.status,
        });
    };

    if let Some(m) = match_known_placeholder(raw_value.trim(), known) {
        push_match(found, m);
        return;
    }
    for pfx in prefixes {
        if let Some(tail) = raw_value.strip_prefix(pfx.as_str()) {
            if let Some(m) = match_known_placeholder(tail.trim(), known) {
                push_match(found, m);
                return;
            }
        }
    }
    if let Some((_, tail)) = raw_value.rsplit_once(' ') {
        if let Some(m) = match_known_placeholder(tail.trim(), known) {
            push_match(found, m);
            return;
        }
    }
    for tok in raw_value.split_whitespace() {
        if let Some(m) = match_known_placeholder(tok, known) {
            push_match(found, m);
            break;
        }
    }
}

fn scan_query_params(
    raw_target: &str,
    inspected_query_params: &BTreeSet<String>,
    known: &[PlaceholderRef<'_>],
    found: &mut Vec<FoundSlot>,
) {
    let Some(query) = query_slice(raw_target) else {
        return;
    };
    // If the query string contains `;`, check semicolon-delimited tokens for known placeholders
    // so semicolon-smuggled placeholders fail closed even on non-matching hosts.
    if query.contains(';') {
        for token in query.split(['&', ';']) {
            if let Some((_, raw_val)) = token.split_once('=') {
                if let Ok(dec_val) = decode_query_component(raw_val) {
                    if let Some(m) = match_known_placeholder(&dec_val, known) {
                        found.push(FoundSlot::InvalidSlot { status: m.status });
                    }
                }
            }
        }
        return;
    }

    for (p_idx, (raw_key, raw_val)) in split_raw_query(query).into_iter().enumerate() {
        let Some(raw_val) = raw_val else { continue };
        let Ok(dec_val) = decode_query_component(raw_val) else {
            continue;
        };
        // §4.3.5: Only literal (non-percent-encoded) query parameter names match a declared
        // QueryParam slot; a percent-encoded alias carrying a known placeholder fails closed.
        if !raw_key.contains('%') && inspected_query_params.contains(raw_key) {
            if let Some(m) = match_known_placeholder(&dec_val, known) {
                found.push(FoundSlot::QueryParam {
                    param_index: p_idx,
                    param_name: raw_key.to_owned(),
                    credential_id: m.credential_id.to_owned(),
                    grant_id: m.grant_id.to_owned(),
                    status: m.status,
                });
            }
        } else if raw_key.contains('%') {
            if let Some(m) = match_known_placeholder(&dec_val, known) {
                found.push(FoundSlot::InvalidSlot { status: m.status });
            }
        }
    }
}

#[derive(Default)]
struct SlotClaims {
    auth_header_claimed: bool,
    basic_user_claimed: bool,
    basic_pass_claimed: bool,
    custom_headers: BTreeSet<String>,
    query_params: BTreeSet<String>,
}

fn evaluate_step3_and_step4(
    snap: &EvalSnapshot,
    req: &ProxyRequest,
    found: &[FoundSlot],
    dest_host: &str,
    dest_port: u16,
    canonical_path: &str,
    base_target: &str,
) -> Result<EvalOutcome, ScbError> {
    if found
        .iter()
        .any(|s| s.status() == PlaceholderStatus::Revoked)
    {
        return Err(ScbError::new(
            ErrorCode::GrantRevoked,
            "credential placeholder belongs to a revoked grant",
        ));
    }
    if found
        .iter()
        .any(|s| s.status() == PlaceholderStatus::Expired)
    {
        return Err(ScbError::new(
            ErrorCode::GrantExpired,
            "credential placeholder belongs to an expired grant",
        ));
    }

    let mut out_headers = req.headers.clone();
    let mut query_rewrites: Vec<(usize, String)> = Vec::new();
    let mut query_appends: Vec<(String, String, String)> = Vec::new();
    let mut bound_grant_ids: Vec<String> = Vec::new();
    let mut claims = SlotClaims::default();

    if !found.is_empty() {
        apply_step3_placeholders(
            snap,
            req,
            found,
            dest_host,
            dest_port,
            canonical_path,
            &mut out_headers,
            &mut query_rewrites,
            &mut bound_grant_ids,
            &mut claims,
        )?;
    }

    apply_step4_inject_grants(
        snap,
        req,
        dest_host,
        dest_port,
        canonical_path,
        &mut out_headers,
        &mut query_appends,
        &mut bound_grant_ids,
        &mut claims,
    )?;

    if bound_grant_ids.is_empty() {
        return Ok(EvalOutcome::Passthrough(PassthroughRequest {
            host: dest_host.to_owned(),
            port: dest_port,
            target: base_target.to_owned(),
        }));
    }

    let after_rewrites = rewrite_target_query(base_target, &query_rewrites);
    let final_target = append_or_replace_query(&after_rewrites, &query_appends);
    let bound_grant_revisions: Vec<(String, u64)> = bound_grant_ids
        .iter()
        .map(|id| {
            (
                id.clone(),
                snap.grant_revisions.get(id).copied().unwrap_or(0),
            )
        })
        .collect();

    Ok(EvalOutcome::Forward(UpstreamRewrite {
        host: dest_host.to_owned(),
        port: dest_port,
        target: final_target,
        headers: out_headers,
        bound_grant_ids,
        bound_grant_revisions,
    }))
}

#[allow(clippy::too_many_arguments)]
fn apply_step3_placeholders(
    snap: &EvalSnapshot,
    req: &ProxyRequest,
    found: &[FoundSlot],
    dest_host: &str,
    dest_port: u16,
    canonical_path: &str,
    out_headers: &mut [RequestHeader],
    query_rewrites: &mut Vec<(usize, String)>,
    bound_grant_ids: &mut Vec<String>,
    claims: &mut SlotClaims,
) -> Result<(), ScbError> {
    let validated_grants =
        validate_step3_slots(snap, req, found, dest_host, dest_port, canonical_path)?;

    let mut basic_user_override: Option<(usize, &str)> = None;
    let mut basic_pass_override: Option<(usize, &str)> = None;

    for slot in found {
        let grant = validated_grants[slot.grant_id()];
        apply_single_step3_slot(
            grant,
            slot,
            out_headers,
            query_rewrites,
            &mut basic_user_override,
            &mut basic_pass_override,
            claims,
        )?;
    }

    if claims.basic_user_claimed || claims.basic_pass_claimed {
        claims.auth_header_claimed = true;
        rewrite_basic_auth_header(
            &req.headers,
            out_headers,
            basic_user_override,
            basic_pass_override,
        )?;
    }

    for gid in validated_grants.keys() {
        bound_grant_ids.push((*gid).to_owned());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn apply_single_step3_slot<'a>(
    grant: &'a ResolvedGrant,
    slot: &FoundSlot,
    out_headers: &mut [RequestHeader],
    query_rewrites: &mut Vec<(usize, String)>,
    basic_user_override: &mut Option<(usize, &'a str)>,
    basic_pass_override: &mut Option<(usize, &'a str)>,
    claims: &mut SlotClaims,
) -> Result<(), ScbError> {
    match slot {
        FoundSlot::InvalidSlot { .. } => unreachable!("validated above"),
        FoundSlot::AuthScheme {
            header_idx,
            raw_scheme,
            scheme_lower,
            credential_id,
            ..
        } => {
            if claims.auth_header_claimed {
                return Err(ScbError::new(
                    ErrorCode::GrantConflict,
                    "multiple grants target Authorization header",
                ));
            }
            claims.auth_header_claimed = true;
            find_matching_placement(grant, credential_id, |p| {
                p.kind == PlacementKind::Authorization
                    && p.scheme.as_deref() == Some(scheme_lower.as_str())
            })?;
            let secret = get_inline_secret(grant, credential_id)?;
            out_headers[*header_idx].value = format!("{raw_scheme} {secret}");
        }
        FoundSlot::BasicUser {
            header_idx,
            credential_id,
            ..
        } => {
            if claims.auth_header_claimed || claims.basic_user_claimed {
                return Err(ScbError::new(
                    ErrorCode::GrantConflict,
                    "multiple grants target Authorization Basic username slot",
                ));
            }
            claims.basic_user_claimed = true;
            find_matching_placement(grant, credential_id, |p| {
                p.kind == PlacementKind::AuthorizationBasicUsername
            })?;
            *basic_user_override = Some((*header_idx, get_inline_secret(grant, credential_id)?));
        }
        FoundSlot::BasicPass {
            header_idx,
            credential_id,
            ..
        } => {
            if claims.auth_header_claimed || claims.basic_pass_claimed {
                return Err(ScbError::new(
                    ErrorCode::GrantConflict,
                    "multiple grants target Authorization Basic password slot",
                ));
            }
            claims.basic_pass_claimed = true;
            find_matching_placement(grant, credential_id, |p| {
                p.kind == PlacementKind::AuthorizationBasicPassword
            })?;
            *basic_pass_override = Some((*header_idx, get_inline_secret(grant, credential_id)?));
        }
        FoundSlot::NamedHeader {
            header_idx,
            header_name_lower,
            raw_value,
            credential_id,
            ..
        } => {
            if !claims.custom_headers.insert(header_name_lower.clone()) {
                return Err(ScbError::new(
                    ErrorCode::GrantConflict,
                    format!("multiple grants target header '{header_name_lower}'"),
                ));
            }
            let placeholder = grant
                .bindings
                .get(credential_id)
                .and_then(|b| b.placeholder.as_ref())
                .ok_or_else(|| ScbError::new(ErrorCode::PlaceholderMisbound, "missing binding"))?;
            let placement = find_matching_placement(grant, credential_id, |p| {
                p.kind == PlacementKind::Header
                    && p.name.as_deref() == Some(header_name_lower.as_str())
                    && match p.prefix.as_deref() {
                        None => placeholder.ct_eq(raw_value.trim()),
                        Some(pfx) => raw_value
                            .strip_prefix(pfx)
                            .is_some_and(|tail| placeholder.ct_eq(tail.trim())),
                    }
            })?;
            let secret = get_inline_secret(grant, credential_id)?;
            let prefix = placement.prefix.as_deref().unwrap_or("");
            out_headers[*header_idx].value = format!("{prefix}{secret}");
        }
        FoundSlot::QueryParam {
            param_index,
            param_name,
            credential_id,
            ..
        } => {
            if !claims.query_params.insert(param_name.clone()) {
                return Err(ScbError::new(
                    ErrorCode::GrantConflict,
                    format!("multiple grants target query parameter '{param_name}'"),
                ));
            }
            find_matching_placement(grant, credential_id, |p| {
                p.kind == PlacementKind::Query && p.param.as_deref() == Some(param_name)
            })?;
            let secret = get_inline_secret(grant, credential_id)?;
            query_rewrites.push((*param_index, encode_rfc3986_unreserved(secret)));
        }
    }
    Ok(())
}

fn validate_step3_slots<'a>(
    snap: &'a EvalSnapshot,
    req: &ProxyRequest,
    found: &'a [FoundSlot],
    dest_host: &str,
    dest_port: u16,
    canonical_path: &str,
) -> Result<BTreeMap<&'a str, &'a ResolvedGrant>, ScbError> {
    let mut validated_grants: BTreeMap<&str, &ResolvedGrant> = BTreeMap::new();
    for slot in found {
        if matches!(slot, FoundSlot::InvalidSlot { .. }) {
            return Err(ScbError::new(
                ErrorCode::PlaceholderMisbound,
                "placeholder placed in disallowed header slot",
            ));
        }
        let gid = slot.grant_id();
        let cred_id = slot.credential_id();
        let grant = if let Some(existing) = validated_grants.get(gid) {
            *existing
        } else {
            let g = snap
                .grants
                .iter()
                .find(|g| g.grant_id == gid)
                .ok_or_else(|| {
                    ScbError::new(ErrorCode::GrantRevoked, "credential grant no longer exists")
                })?;
            if g.expires_at.is_some_and(|exp| snap.now >= exp) {
                return Err(ScbError::new(
                    ErrorCode::GrantExpired,
                    "credential grant has expired",
                ));
            }
            if g.mode != GrantMode::Placeholder {
                return Err(ScbError::new(
                    ErrorCode::PlaceholderMisbound,
                    "placeholder matched an inject-only grant",
                ));
            }
            validated_grants.insert(gid, g);
            g
        };

        let matching_eps: Vec<&Endpoint> = grant
            .profile
            .endpoints
            .iter()
            .filter(|ep| {
                ep.matches(dest_host, dest_port)
                    && ep
                        .credentials
                        .as_ref()
                        .is_none_or(|allowed| allowed.iter().any(|id| id == cred_id))
            })
            .collect();
        if matching_eps.is_empty() {
            return Err(ScbError::new(
                ErrorCode::PlaceholderMisbound,
                format!("placeholder cannot be sent to '{dest_host}:{dest_port}'"),
            ));
        }
        check_endpoints_l7_rules(&matching_eps, &req.method, canonical_path)?;
    }
    Ok(validated_grants)
}

fn rewrite_basic_auth_header(
    in_headers: &[RequestHeader],
    out_headers: &mut [RequestHeader],
    basic_user_override: Option<(usize, &str)>,
    basic_pass_override: Option<(usize, &str)>,
) -> Result<(), ScbError> {
    let header_idx = basic_user_override
        .map(|(i, _)| i)
        .or_else(|| basic_pass_override.map(|(i, _)| i))
        .unwrap_or(0);
    let raw_val = &in_headers[header_idx].value;
    let Some((raw_scheme, rest)) = split_once_ows(raw_val.trim()) else {
        return Err(ScbError::new(
            ErrorCode::PlaceholderMisbound,
            "malformed Basic authorization header",
        ));
    };
    let decoded_bytes = Zeroizing::new(BASE64_STANDARD.decode(rest.trim()).map_err(|_| {
        ScbError::new(
            ErrorCode::PlaceholderMisbound,
            "invalid Base64 in Basic authorization header",
        )
    })?);
    let colon_pos = decoded_bytes
        .iter()
        .position(|&b| b == b':')
        .ok_or_else(|| {
            ScbError::new(
                ErrorCode::PlaceholderMisbound,
                "Basic authorization payload missing ':'",
            )
        })?;
    let orig_user = &decoded_bytes[..colon_pos];
    let orig_pass = &decoded_bytes[colon_pos + 1..];
    let final_user = basic_user_override.map_or(orig_user, |(_, u)| u.as_bytes());
    let final_pass = basic_pass_override.map_or(orig_pass, |(_, p)| p.as_bytes());
    let mut combined = Zeroizing::new(Vec::with_capacity(final_user.len() + 1 + final_pass.len()));
    combined.extend_from_slice(final_user);
    combined.push(b':');
    combined.extend_from_slice(final_pass);
    if combined.len() > HEADER_VALUE_MAX_LEN {
        return Err(ScbError::new(
            ErrorCode::PlaceholderMisbound,
            "encoded authorization exceeds header size limit",
        ));
    }
    let encoded = BASE64_STANDARD.encode(combined.as_slice());
    out_headers[header_idx].value = format!("{raw_scheme} {encoded}");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn apply_step4_inject_grants(
    snap: &EvalSnapshot,
    req: &ProxyRequest,
    dest_host: &str,
    dest_port: u16,
    canonical_path: &str,
    out_headers: &mut Vec<RequestHeader>,
    query_appends: &mut Vec<(String, String, String)>,
    bound_grant_ids: &mut Vec<String>,
    claims: &mut SlotClaims,
) -> Result<(), ScbError> {
    for grant in &snap.grants {
        if grant.mode != GrantMode::Inject || grant.expires_at.is_some_and(|exp| snap.now >= exp) {
            continue;
        }
        let matching_eps: Vec<&Endpoint> = grant
            .profile
            .endpoints
            .iter()
            .filter(|ep| ep.matches(dest_host, dest_port))
            .collect();
        if matching_eps.is_empty() {
            continue;
        }
        if apply_single_inject_grant(
            grant,
            &matching_eps,
            &req.method,
            canonical_path,
            out_headers,
            query_appends,
            claims,
        )? {
            bound_grant_ids.push(grant.grant_id.clone());
        }
    }
    Ok(())
}

#[derive(Default)]
struct InjectAuthState<'a> {
    grant_claims_auth: bool,
    basic_user: Option<&'a str>,
    basic_pass: Option<&'a str>,
}

fn inject_credential_placements<'a>(
    secret: &'a str,
    placements: &[Placement],
    out_headers: &mut Vec<RequestHeader>,
    query_appends: &mut Vec<(String, String, String)>,
    claims: &mut SlotClaims,
    auth: &mut InjectAuthState<'a>,
) -> Result<(), ScbError> {
    for placement in placements {
        match placement.kind {
            PlacementKind::Authorization => {
                if claims.auth_header_claimed || auth.grant_claims_auth {
                    return Err(ScbError::new(
                        ErrorCode::GrantConflict,
                        "inject grant conflicts on Authorization slot",
                    ));
                }
                auth.grant_claims_auth = true;
                let scheme = title_case_scheme(placement.scheme.as_deref().unwrap_or("bearer"));
                set_or_replace_header(out_headers, "Authorization", format!("{scheme} {secret}"));
            }
            PlacementKind::AuthorizationBasicUsername => {
                if claims.auth_header_claimed || auth.basic_user.is_some() {
                    return Err(ScbError::new(
                        ErrorCode::GrantConflict,
                        "inject grant conflicts on Authorization Basic slot",
                    ));
                }
                auth.basic_user = Some(secret);
            }
            PlacementKind::AuthorizationBasicPassword => {
                if claims.auth_header_claimed || auth.basic_pass.is_some() {
                    return Err(ScbError::new(
                        ErrorCode::GrantConflict,
                        "inject grant conflicts on Authorization Basic slot",
                    ));
                }
                auth.basic_pass = Some(secret);
            }
            PlacementKind::Header => {
                if let Some(name) = placement.name.as_deref() {
                    let lower = name.to_ascii_lowercase();
                    if !claims.custom_headers.insert(lower.clone()) {
                        return Err(ScbError::new(
                            ErrorCode::GrantConflict,
                            format!("inject grant conflicts on header slot '{lower}'"),
                        ));
                    }
                    let pfx = placement.prefix.as_deref().unwrap_or("");
                    set_or_replace_header(out_headers, name, format!("{pfx}{secret}"));
                }
            }
            PlacementKind::Query => {
                if let Some(param) = placement.param.as_deref() {
                    if !claims.query_params.insert(param.to_owned()) {
                        return Err(ScbError::new(
                            ErrorCode::GrantConflict,
                            format!("inject grant conflicts on query slot '{param}'"),
                        ));
                    }
                    query_appends.push((
                        param.to_owned(),
                        encode_rfc3986_unreserved(param),
                        encode_rfc3986_unreserved(secret),
                    ));
                }
            }
            PlacementKind::PathTemplate | PlacementKind::AwsSigV4 => {}
        }
    }
    Ok(())
}

fn apply_single_inject_grant(
    grant: &ResolvedGrant,
    matching_eps: &[&Endpoint],
    method: &str,
    canonical_path: &str,
    out_headers: &mut Vec<RequestHeader>,
    query_appends: &mut Vec<(String, String, String)>,
    claims: &mut SlotClaims,
) -> Result<bool, ScbError> {
    let mut auth = InjectAuthState::default();
    let mut injected_any = false;

    for cred in &grant.profile.credentials {
        let cred_eps: Vec<&Endpoint> = matching_eps
            .iter()
            .copied()
            .filter(|ep| {
                ep.credentials
                    .as_ref()
                    .is_none_or(|ids| ids.iter().any(|id| id == &cred.id))
            })
            .collect();
        if cred_eps.is_empty()
            || check_endpoints_l7_rules(&cred_eps, method, canonical_path).is_err()
        {
            continue;
        }
        if !grant.bindings.contains_key(&cred.id) && !cred.required {
            continue;
        }
        let secret = get_inline_secret(grant, &cred.id)?;
        injected_any = true;
        inject_credential_placements(
            secret,
            &cred.placements,
            out_headers,
            query_appends,
            claims,
            &mut auth,
        )?;
    }

    if auth.basic_user.is_some() || auth.basic_pass.is_some() {
        if claims.auth_header_claimed || auth.grant_claims_auth {
            return Err(ScbError::new(
                ErrorCode::GrantConflict,
                "inject grant conflicts on Authorization slot",
            ));
        }
        auth.grant_claims_auth = true;
        let combined = Zeroizing::new(format!(
            "{}:{}",
            auth.basic_user.unwrap_or(""),
            auth.basic_pass.unwrap_or("")
        ));
        let encoded = BASE64_STANDARD.encode(combined.as_bytes());
        set_or_replace_header(out_headers, "Authorization", format!("Basic {encoded}"));
    }

    if auth.grant_claims_auth {
        claims.auth_header_claimed = true;
    }
    Ok(injected_any)
}

fn check_endpoints_l7_rules(
    endpoints: &[&Endpoint],
    method: &str,
    canonical_path: &str,
) -> Result<(), ScbError> {
    if endpoints.is_empty() {
        return Err(ScbError::new(
            ErrorCode::EndpointDenied,
            "no matching endpoint",
        ));
    }
    if endpoints.iter().all(|ep| ep.rules.is_empty()) {
        return Ok(());
    }
    let method_upper = method.to_ascii_uppercase();

    // Defense-in-depth conjunctive fail-closed evaluation: EVERY matching endpoint
    // must authorize the request (matching @scb/core).
    for ep in endpoints {
        if ep.rules.is_empty() {
            continue;
        }
        for rule in ep.rules.iter().filter(|r| r.action == RuleAction::Deny) {
            if rule_matches(rule, &method_upper, canonical_path) {
                return Err(ScbError::new(
                    ErrorCode::EndpointDenied,
                    format!("request denied by endpoint rule on '{canonical_path}'"),
                ));
            }
        }
        let has_allow = ep.rules.iter().any(|r| r.action == RuleAction::Allow);
        if has_allow
            && !ep
                .rules
                .iter()
                .filter(|r| r.action == RuleAction::Allow)
                .any(|rule| rule_matches(rule, &method_upper, canonical_path))
        {
            return Err(ScbError::new(
                ErrorCode::EndpointDenied,
                format!("no endpoint allow rule matched {method_upper} '{canonical_path}'"),
            ));
        }
    }

    Ok(())
}

fn rule_matches(rule: &Rule, method_upper: &str, canonical_path: &str) -> bool {
    let method_ok = rule
        .methods
        .as_ref()
        .is_none_or(|methods| methods.iter().any(|m| m == method_upper));
    let path_ok = rule.paths.is_empty()
        || rule
            .paths
            .iter()
            .any(|pat| segment_glob_match(pat, canonical_path));
    method_ok && path_ok
}

fn find_matching_placement<'a>(
    grant: &'a ResolvedGrant,
    credential_id: &str,
    pred: impl Fn(&Placement) -> bool,
) -> Result<&'a Placement, ScbError> {
    let cred = grant
        .profile
        .credentials
        .iter()
        .find(|c| c.id == credential_id)
        .ok_or_else(|| ScbError::new(ErrorCode::PlaceholderMisbound, "credential not found"))?;
    cred.placements.iter().find(|p| pred(p)).ok_or_else(|| {
        ScbError::new(
            ErrorCode::PlaceholderMisbound,
            "placeholder presented in unauthorized slot or prefix",
        )
    })
}

fn get_inline_secret<'a>(
    grant: &'a ResolvedGrant,
    credential_id: &str,
) -> Result<&'a str, ScbError> {
    let binding = grant.bindings.get(credential_id).ok_or_else(|| {
        ScbError::new(
            ErrorCode::PlaceholderMisbound,
            "missing secret binding for credential",
        )
    })?;
    match &binding.secret {
        ResolvedSecret::Inline(s) => Ok(s.expose()),
    }
}

fn set_or_replace_header(headers: &mut Vec<RequestHeader>, name: &str, value: String) {
    if let Some(existing) = headers
        .iter_mut()
        .find(|h| h.name.eq_ignore_ascii_case(name))
    {
        existing.value = value;
    } else {
        headers.push(RequestHeader {
            name: name.to_owned(),
            value,
        });
    }
}

fn title_case_scheme(lower: &str) -> String {
    let mut chars = lower.chars();
    match chars.next() {
        None => String::new(),
        Some(first) => {
            let mut out = String::new();
            out.push(first.to_ascii_uppercase());
            out.push_str(chars.as_str());
            out
        }
    }
}

fn split_once_ows(s: &str) -> Option<(&str, &str)> {
    let idx = s.find([' ', '\t'])?;
    Some((&s[..idx], s[idx + 1..].trim_start_matches([' ', '\t'])))
}

fn query_slice(raw_target: &str) -> Option<&str> {
    let (_, after_q) = raw_target.split_once('?')?;
    Some(after_q.split('#').next().unwrap_or(after_q))
}

fn split_raw_query(query: &str) -> Vec<(&str, Option<&str>)> {
    if query.is_empty() {
        return Vec::new();
    }
    query
        .split('&')
        .map(|part| match part.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (part, None),
        })
        .collect()
}

fn decode_query_component(raw: &str) -> Result<String, ()> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(());
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or(())?;
            let lo = hex_nibble(bytes[i + 2]).ok_or(())?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn encode_rfc3986_unreserved(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(upper_hex_nibble(b >> 4));
            out.push(upper_hex_nibble(b & 0x0f));
        }
    }
    out
}

const fn upper_hex_nibble(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'A' + (n - 10)) as char,
        _ => '0',
    }
}

fn rewrite_target_query(raw_target: &str, rewrites: &[(usize, String)]) -> String {
    if rewrites.is_empty() {
        return raw_target.to_owned();
    }
    let Some((path_part, raw_query)) = raw_target.split_once('?') else {
        return raw_target.to_owned();
    };
    let mut rebuilt = String::with_capacity(raw_target.len() + 32);
    rebuilt.push_str(path_part);
    rebuilt.push('?');
    for (idx, part) in raw_query.split('&').enumerate() {
        if idx > 0 {
            rebuilt.push('&');
        }
        if let Some((_, encoded_secret)) = rewrites.iter().find(|(p_idx, _)| *p_idx == idx) {
            if let Some((raw_k, _)) = part.split_once('=') {
                rebuilt.push_str(raw_k);
                rebuilt.push('=');
                rebuilt.push_str(encoded_secret);
            } else {
                rebuilt.push_str(part);
            }
        } else {
            rebuilt.push_str(part);
        }
    }
    rebuilt
}

fn append_or_replace_query(raw_target: &str, pairs: &[(String, String, String)]) -> String {
    if pairs.is_empty() {
        return raw_target.to_owned();
    }
    let (path_part, existing_q) = match raw_target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_target, None),
    };
    let mut parts: Vec<String> = existing_q
        .filter(|q| !q.is_empty())
        .map(|q| q.split('&').map(ToOwned::to_owned).collect())
        .unwrap_or_default();

    for (raw_param, enc_k, enc_v) in pairs {
        let mut replaced = false;
        for existing in &mut parts {
            let key_part = existing.split('=').next().unwrap_or("");
            if decode_query_component(key_part).as_deref() == Ok(raw_param.as_str()) {
                *existing = format!("{enc_k}={enc_v}");
                replaced = true;
                break;
            }
        }
        if !replaced {
            parts.push(format!("{enc_k}={enc_v}"));
        }
    }

    format!("{path_part}?{}", parts.join("&"))
}

impl FoundSlot {
    const fn status(&self) -> PlaceholderStatus {
        match self {
            Self::AuthScheme { status, .. }
            | Self::BasicUser { status, .. }
            | Self::BasicPass { status, .. }
            | Self::NamedHeader { status, .. }
            | Self::QueryParam { status, .. }
            | Self::InvalidSlot { status } => *status,
        }
    }

    fn grant_id(&self) -> &str {
        match self {
            Self::AuthScheme { grant_id, .. }
            | Self::BasicUser { grant_id, .. }
            | Self::BasicPass { grant_id, .. }
            | Self::NamedHeader { grant_id, .. }
            | Self::QueryParam { grant_id, .. } => grant_id,
            Self::InvalidSlot { .. } => "",
        }
    }

    fn credential_id(&self) -> &str {
        match self {
            Self::AuthScheme { credential_id, .. }
            | Self::BasicUser { credential_id, .. }
            | Self::BasicPass { credential_id, .. }
            | Self::NamedHeader { credential_id, .. }
            | Self::QueryParam { credential_id, .. } => credential_id,
            Self::InvalidSlot { .. } => "",
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::parse::AdmissionOptions;

    use super::*;

    fn test_store() -> GrantStore {
        GrantStore::new().with_admission_options(AdmissionOptions {
            allow_non_expiring: true,
        })
    }

    fn test_req(headers: Vec<(&str, &str)>) -> ProxyRequest {
        ProxyRequest {
            is_tls: true,
            sni: Some("api.example.test".to_owned()),
            pinned_host: None,
            uri_scheme: None,
            uri_authority: None,
            host_headers: vec!["api.example.test".to_owned()],
            connected_port: 443,
            method: "GET".to_owned(),
            raw_target: "/v1/items".to_owned(),
            headers: headers
                .into_iter()
                .map(|(n, v)| RequestHeader {
                    name: n.to_owned(),
                    value: v.to_owned(),
                })
                .collect(),
        }
    }

    #[test]
    fn bearer_and_query_encoding() {
        let store = test_store();
        store
            .set_grants_json(&[json!({
                "spec_version": "0.1",
                "grant_id": "gr-q",
                "expires_at": null,
                "mode": "placeholder",
                "profile": {
                    "spec_version": "0.1",
                    "id": "q",
                    "credentials": [{ "id": "k", "placements": [{ "kind": "query", "param": "key" }] }],
                    "endpoints": [{ "host": "api.example.test", "port": 443 }]
                },
                "bindings": {
                    "k": {
                        "placeholder": "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
                        "secret": { "kind": "inline", "value": "sec&a=1+2" }
                    }
                }
            })])
            .unwrap();

        let mut req = test_req(vec![]);
        req.raw_target = "/v1/search?q=rust+lang&key=scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa".to_owned();
        let EvalOutcome::Forward(rw) = evaluate_request(&store, &req).unwrap() else {
            panic!("expected Forward");
        };
        assert_eq!(rw.target, "/v1/search?q=rust+lang&key=sec%26a%3D1%2B2");
    }

    #[test]
    fn canonical_outbound_target_is_forwarded_for_normalized_paths() {
        let store = test_store();
        let ph = "scb_ph_v1_canonicalpath123456789012";
        store
            .set_grants_json(&[json!({
                "spec_version": "0.1",
                "grant_id": "gr-canon",
                "expires_at": null,
                "mode": "placeholder",
                "profile": {
                    "spec_version": "0.1",
                    "id": "canon",
                    "credentials": [{ "id": "t", "placements": [{ "kind": "authorization", "scheme": "bearer" }] }],
                    "endpoints": [{
                        "host": "api.example.test",
                        "port": 443,
                        "rules": [{ "action": "allow", "methods": ["GET"], "paths": ["/v1/ok"] }]
                    }]
                },
                "bindings": {
                    "t": {
                        "placeholder": ph,
                        "secret": { "kind": "inline", "value": "real-canon-secret" }
                    }
                }
            })])
            .unwrap();

        let auth = format!("Bearer {ph}");
        for raw in ["/v1/a/../ok", "/v1//ok", "/v1/%6fk", "/v1/a/../ok?x=1"] {
            let mut req = test_req(vec![("Authorization", auth.as_str())]);
            req.raw_target = raw.to_owned();
            let EvalOutcome::Forward(rw) = evaluate_request(&store, &req).unwrap() else {
                panic!("expected Forward for {raw}");
            };
            let expected = if raw.contains('?') {
                "/v1/ok?x=1"
            } else {
                "/v1/ok"
            };
            assert_eq!(rw.target, expected, "raw={raw}");
        }
    }

    #[test]
    fn authorization_rejects_non_canonical_whitespace_carrying_placeholder() {
        let store = test_store();
        let ph = "scb_ph_v1_strictwhitespace123456789";
        let ph_basic = "scb_ph_v1_strictbasicws123456789012";
        store
            .set_grants_json(&[
                json!({
                    "spec_version": "0.1",
                    "grant_id": "gr-ws-bearer",
                    "expires_at": null,
                    "mode": "placeholder",
                    "profile": {
                        "spec_version": "0.1",
                        "id": "ws-bearer",
                        "credentials": [{ "id": "t", "placements": [{ "kind": "authorization", "scheme": "bearer" }] }],
                        "endpoints": [{ "host": "api.example.test", "port": 443 }]
                    },
                    "bindings": {
                        "t": {
                            "placeholder": ph,
                            "secret": { "kind": "inline", "value": "real-ws-secret" }
                        }
                    }
                }),
                json!({
                    "spec_version": "0.1",
                    "grant_id": "gr-ws-basic",
                    "expires_at": null,
                    "mode": "placeholder",
                    "profile": {
                        "spec_version": "0.1",
                        "id": "ws-basic",
                        "credentials": [{ "id": "pw", "placements": [{ "kind": "authorization_basic_password" }] }],
                        "endpoints": [{ "host": "api.example.test", "port": 443 }]
                    },
                    "bindings": {
                        "pw": {
                            "placeholder": ph_basic,
                            "secret": { "kind": "inline", "value": "real-basic-pw" }
                        }
                    }
                }),
            ])
            .unwrap();

        // Single SP works.
        let ok_req = test_req(vec![("Authorization", &format!("Bearer {ph}"))]);
        assert!(matches!(
            evaluate_request(&store, &ok_req).unwrap(),
            EvalOutcome::Forward(_)
        ));

        // Double space and tab fail closed with PlaceholderMisbound (§4.3.1).
        for bad_hdr in [format!("Bearer  {ph}"), format!("Bearer\t{ph}")] {
            let req = test_req(vec![("Authorization", bad_hdr.as_str())]);
            assert_eq!(
                evaluate_request(&store, &req).unwrap_err().code,
                ErrorCode::PlaceholderMisbound,
                "header={bad_hdr:?}"
            );
        }

        // Plaintext multi-space still fails closed with PlaintextRefused.
        let mut plain_req = test_req(vec![("Authorization", &format!("Bearer  {ph}"))]);
        plain_req.is_tls = false;
        assert_eq!(
            evaluate_request(&store, &plain_req).unwrap_err().code,
            ErrorCode::PlaintextRefused
        );

        // Multi-space Basic carrying placeholder fails closed with PlaceholderMisbound.
        let b64 = BASE64_STANDARD.encode(format!("user:{ph_basic}"));
        let bad_basic = test_req(vec![("Authorization", &format!("Basic  {b64}"))]);
        assert_eq!(
            evaluate_request(&store, &bad_basic).unwrap_err().code,
            ErrorCode::PlaceholderMisbound
        );
    }

    #[test]
    fn query_rejects_percent_encoded_alias_and_semicolon_smuggling() {
        let store = test_store();
        let ph = "scb_ph_v1_queryalias123456789012345";
        store
            .set_grants_json(&[json!({
                "spec_version": "0.1",
                "grant_id": "gr-q-smuggle",
                "expires_at": null,
                "mode": "placeholder",
                "profile": {
                    "spec_version": "0.1",
                    "id": "q-smuggle",
                    "credentials": [{ "id": "k", "placements": [{ "kind": "query", "param": "key" }] }],
                    "endpoints": [{ "host": "api.example.test", "port": 443 }]
                },
                "bindings": {
                    "k": {
                        "placeholder": ph,
                        "secret": { "kind": "inline", "value": "real-q-secret" }
                    }
                }
            })])
            .unwrap();

        // Percent-encoded alias `%6b%65%79` on matching host rejects with DuplicateSlot (§4.3.5).
        let mut alias_req = test_req(vec![]);
        alias_req.raw_target = format!("/v1/search?%6b%65%79={ph}");
        assert_eq!(
            evaluate_request(&store, &alias_req).unwrap_err().code,
            ErrorCode::DuplicateSlot
        );

        // Semicolon smuggling alongside bound param rejects with DuplicateSlot (§4.3.5).
        let mut semi_req = test_req(vec![]);
        semi_req.raw_target = format!("/v1/search?x=1;key={ph}");
        assert_eq!(
            evaluate_request(&store, &semi_req).unwrap_err().code,
            ErrorCode::DuplicateSlot
        );

        // Percent-encoded alias carrying placeholder on an unrelated host fails closed with PlaceholderMisbound.
        let mut foreign_alias = test_req(vec![]);
        foreign_alias.sni = Some("other.example.test".to_owned());
        foreign_alias.host_headers = vec!["other.example.test".to_owned()];
        foreign_alias.raw_target = format!("/v1/search?%6b%65%79={ph}");
        assert_eq!(
            evaluate_request(&store, &foreign_alias).unwrap_err().code,
            ErrorCode::PlaceholderMisbound
        );
    }

    #[test]
    fn hostless_missing_sni_and_pinned_host_checks() {
        let store = test_store();

        // Missing Host header fails closed even when uri_authority is present.
        let mut missing_host = test_req(vec![]);
        missing_host.host_headers.clear();
        missing_host.uri_authority = Some("api.example.test".to_owned());
        assert_eq!(
            evaluate_request(&store, &missing_host).unwrap_err().code,
            ErrorCode::AuthorityMismatch
        );

        // Wrong uri_scheme on TLS fails closed.
        let mut bad_scheme = test_req(vec![]);
        bad_scheme.uri_scheme = Some("http".to_owned());
        bad_scheme.uri_authority = Some("api.example.test".to_owned());
        assert_eq!(
            evaluate_request(&store, &bad_scheme).unwrap_err().code,
            ErrorCode::AuthorityMismatch
        );

        // Missing SNI for hostname rejects; missing SNI for IP literal matching Host/pin allows.
        let mut no_sni = test_req(vec![]);
        no_sni.sni = None;
        assert_eq!(
            evaluate_request(&store, &no_sni).unwrap_err().code,
            ErrorCode::AuthorityMismatch
        );

        let mut ip_no_sni = test_req(vec![]);
        ip_no_sni.sni = None;
        ip_no_sni.pinned_host = Some("203.0.113.10".to_owned());
        ip_no_sni.host_headers = vec!["203.0.113.10".to_owned()];
        assert!(evaluate_request(&store, &ip_no_sni)
            .unwrap()
            .is_passthrough());
    }

    #[test]
    fn multi_grant_disjoint_slots_endpoint_creds_and_deny_only_rules() {
        let store = test_store();
        store
            .set_grants_json(&[
                json!({
                    "spec_version": "0.1",
                    "grant_id": "gr-bearer",
                    "expires_at": null,
                    "mode": "placeholder",
                    "profile": {
                        "spec_version": "0.1",
                        "id": "bearer-p",
                        "credentials": [{
                            "id": "tok",
                            "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                        }],
                        "endpoints": [{
                            "host": "api.example.test",
                            "port": 443,
                            "credentials": ["tok"],
                            "rules": [{ "action": "deny", "paths": ["/admin/**"] }]
                        }]
                    },
                    "bindings": {
                        "tok": {
                            "placeholder": "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
                            "secret": { "kind": "inline", "value": "sec-bearer" }
                        }
                    }
                }),
                json!({
                    "spec_version": "0.1",
                    "grant_id": "gr-key",
                    "expires_at": null,
                    "mode": "placeholder",
                    "profile": {
                        "spec_version": "0.1",
                        "id": "key-p",
                        "credentials": [
                            {
                                "id": "k1",
                                "placements": [{ "kind": "header", "name": "X-API-Key", "prefix": "Token=" }]
                            },
                            {
                                "id": "k2",
                                "required": false,
                                "placements": [{ "kind": "header", "name": "X-Other-Key" }]
                            }
                        ],
                        "endpoints": [{
                            "host": "api.example.test",
                            "port": 443,
                            "credentials": ["k1"]
                        }]
                    },
                    "bindings": {
                        "k1": {
                            "placeholder": "scb_ph_v1_bbbbbbbbbbbbbbbbbbbbbb",
                            "secret": { "kind": "inline", "value": "sec-key-1" }
                        },
                        "k2": {
                            "placeholder": "scb_ph_v1_cccccccccccccccccccccc",
                            "secret": { "kind": "inline", "value": "sec-key-2" }
                        }
                    }
                }),
            ])
            .unwrap();

        // Both disjoint grants + deny-only allows non-/admin/** and methods: None matches any method.
        let mut req = test_req(vec![
            ("Authorization", "Bearer scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa"),
            ("X-API-Key", "Token=scb_ph_v1_bbbbbbbbbbbbbbbbbbbbbb"),
        ]);
        req.method = "POST".to_owned();
        let EvalOutcome::Forward(rw) = evaluate_request(&store, &req).unwrap() else {
            panic!("expected Forward");
        };
        assert_eq!(
            rw.bound_grant_ids,
            vec!["gr-bearer".to_owned(), "gr-key".to_owned()]
        );
        assert_eq!(rw.headers[0].value, "Bearer sec-bearer");
        assert_eq!(rw.headers[1].value, "Token=sec-key-1");

        // Deny-only rule denies /admin/users.
        let mut denied = req;
        denied.raw_target = "/admin/users".to_owned();
        assert_eq!(
            evaluate_request(&store, &denied).unwrap_err().code,
            ErrorCode::EndpointDenied
        );

        // k2 is excluded by endpoint.credentials = ["k1"].
        let misbound = test_req(vec![("X-Other-Key", "scb_ph_v1_cccccccccccccccccccccc")]);
        assert_eq!(
            evaluate_request(&store, &misbound).unwrap_err().code,
            ErrorCode::PlaceholderMisbound
        );
    }

    #[test]
    fn inject_rule_denied_skips_cleanly_and_query_replaces_or_rejects_alias() {
        let store = test_store();
        store
            .set_grants_json(&[json!({
                "spec_version": "0.1",
                "grant_id": "gr-inj",
                "expires_at": null,
                "mode": "inject",
                "profile": {
                    "spec_version": "0.1",
                    "id": "inj-q",
                    "credentials": [{
                        "id": "api_key",
                        "placements": [{ "kind": "query", "param": "api_key" }]
                    }],
                    "endpoints": [{
                        "host": "api.example.test",
                        "port": 443,
                        "rules": [{ "action": "allow", "methods": ["POST"], "paths": ["/v1/infer"] }]
                    }]
                },
                "bindings": {
                    "api_key": { "secret": { "kind": "inline", "value": "real-inj-secret" } }
                }
            })])
            .unwrap();

        // Unmatched GET /health skips inject grant instead of blocking passthrough.
        let mut get_health = test_req(vec![]);
        get_health.raw_target = "/health".to_owned();
        assert!(evaluate_request(&store, &get_health)
            .unwrap()
            .is_passthrough());

        // Literal existing parameter `api_key` is replaced cleanly.
        let mut post_infer = test_req(vec![]);
        post_infer.method = "POST".to_owned();
        post_infer.raw_target = "/v1/infer?api_key=old&other=1".to_owned();
        let EvalOutcome::Forward(rw) = evaluate_request(&store, &post_infer).unwrap() else {
            panic!("expected Forward");
        };
        assert_eq!(rw.target, "/v1/infer?api_key=real-inj-secret&other=1");

        // Percent-encoded alias `%61pi_key` is rejected as smuggling (§4.3.5).
        let mut post_alias = test_req(vec![]);
        post_alias.method = "POST".to_owned();
        post_alias.raw_target = "/v1/infer?%61pi_key=old&other=1".to_owned();
        assert_eq!(
            evaluate_request(&store, &post_alias).unwrap_err().code,
            ErrorCode::DuplicateSlot
        );
    }

    #[test]
    fn inject_per_endpoint_credential_l7_rules_stay_isolated() {
        let store = test_store();
        store
            .set_grants_json(&[json!({
                "spec_version": "0.1",
                "grant_id": "gr-inj-isolated",
                "expires_at": null,
                "mode": "inject",
                "profile": {
                    "spec_version": "0.1",
                    "id": "inj-split",
                    "credentials": [
                        {
                            "id": "read_tok",
                            "placements": [{ "kind": "header", "name": "X-Read-Key" }]
                        },
                        {
                            "id": "admin_tok",
                            "placements": [{ "kind": "header", "name": "X-Admin-Key" }]
                        }
                    ],
                    "endpoints": [
                        {
                            "host": "api.example.test",
                            "port": 443,
                            "credentials": ["read_tok"],
                            "rules": [{ "action": "allow", "methods": ["GET"], "paths": ["/public/**"] }]
                        },
                        {
                            "host": "api.example.test",
                            "port": 443,
                            "credentials": ["admin_tok"],
                            "rules": [{ "action": "allow", "methods": ["POST"], "paths": ["/admin/**"] }]
                        }
                    ]
                },
                "bindings": {
                    "read_tok": { "secret": { "kind": "inline", "value": "read-secret" } },
                    "admin_tok": { "secret": { "kind": "inline", "value": "admin-secret" } }
                }
            })])
            .unwrap();

        let mut get_pub = test_req(vec![]);
        get_pub.method = "GET".to_owned();
        get_pub.raw_target = "/public/info".to_owned();
        let EvalOutcome::Forward(rw_pub) = evaluate_request(&store, &get_pub).unwrap() else {
            panic!("expected Forward for GET /public/info");
        };
        assert!(rw_pub
            .headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("x-read-key") && h.value == "read-secret"));
        assert!(!rw_pub
            .headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("x-admin-key")));

        let mut post_admin = test_req(vec![]);
        post_admin.method = "POST".to_owned();
        post_admin.raw_target = "/admin/run".to_owned();
        let EvalOutcome::Forward(rw_admin) = evaluate_request(&store, &post_admin).unwrap() else {
            panic!("expected Forward for POST /admin/run");
        };
        assert!(rw_admin
            .headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("x-admin-key") && h.value == "admin-secret"));
        assert!(!rw_admin
            .headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("x-read-key")));

        let mut del_other = test_req(vec![]);
        del_other.method = "DELETE".to_owned();
        del_other.raw_target = "/other".to_owned();
        assert!(evaluate_request(&store, &del_other)
            .unwrap()
            .is_passthrough());
    }

    #[test]
    fn inject_skips_unbound_optional_credentials() {
        let store = test_store();
        store
            .set_grants_json(&[json!({
                "spec_version": "0.1",
                "grant_id": "gr-inj-opt",
                "expires_at": null,
                "mode": "inject",
                "profile": {
                    "spec_version": "0.1",
                    "id": "inj-opt",
                    "credentials": [
                        {
                            "id": "required_tok",
                            "required": true,
                            "placements": [{ "kind": "header", "name": "X-Required" }]
                        },
                        {
                            "id": "optional_tok",
                            "required": false,
                            "placements": [{ "kind": "header", "name": "X-Optional" }]
                        }
                    ],
                    "endpoints": [
                        {
                            "host": "api.example.test",
                            "port": 443,
                            "credentials": ["required_tok", "optional_tok"],
                            "rules": [{ "action": "allow", "methods": ["GET"], "paths": ["/both/**"] }]
                        },
                        {
                            "host": "opt.example.test",
                            "port": 443,
                            "credentials": ["optional_tok"],
                            "rules": [{ "action": "allow", "methods": ["GET"], "paths": ["/opt-only/**"] }]
                        }
                    ]
                },
                "bindings": {
                    "required_tok": { "secret": { "kind": "inline", "value": "req-secret" } }
                }
            })])
            .unwrap();

        let mut both_req = test_req(vec![]);
        both_req.method = "GET".to_owned();
        both_req.raw_target = "/both/data".to_owned();
        let EvalOutcome::Forward(rw) = evaluate_request(&store, &both_req).unwrap() else {
            panic!("expected Forward when required credential is bound and optional is unbound");
        };
        assert!(rw
            .headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("x-required") && h.value == "req-secret"));
        assert!(!rw
            .headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("x-optional")));

        let mut opt_only_req = test_req(vec![]);
        opt_only_req.sni = Some("opt.example.test".to_owned());
        opt_only_req.host_headers = vec!["opt.example.test".to_owned()];
        opt_only_req.method = "GET".to_owned();
        opt_only_req.raw_target = "/opt-only/data".to_owned();
        assert!(evaluate_request(&store, &opt_only_req)
            .unwrap()
            .is_passthrough());
    }

    #[test]
    fn prefixed_header_tombstone_rejects_revoked_and_expired_replays() {
        let store = test_store();
        let ph = "scb_ph_v1_prefixedheaderreplay1234";
        store
            .set_grants_json(&[json!({
                "spec_version": "0.1",
                "grant_id": "gr-pfx",
                "expires_at": null,
                "mode": "placeholder",
                "profile": {
                    "spec_version": "0.1",
                    "id": "pfx",
                    "credentials": [{
                        "id": "tok",
                        "placements": [{
                            "kind": "header",
                            "name": "X-API-Key",
                            "prefix": "Token="
                        }]
                    }],
                    "endpoints": [{ "host": "api.example.test", "port": 443 }]
                },
                "bindings": {
                    "tok": {
                        "placeholder": ph,
                        "secret": { "kind": "inline", "value": "real-prefixed-secret" }
                    }
                }
            })])
            .unwrap();

        let header_val = format!("Token={ph}");
        let replay = test_req(vec![("X-API-Key", header_val.as_str())]);
        assert!(matches!(
            evaluate_request(&store, &replay).unwrap(),
            EvalOutcome::Forward(_)
        ));

        assert!(store.revoke_grant("gr-pfx"));
        let err = evaluate_request(&store, &replay).unwrap_err();
        assert_eq!(err.code, ErrorCode::GrantRevoked);

        // Also verify expired tombstones retain custom header prefixes.
        let ph_exp = "scb_ph_v1_prefixedheaderexpire1234";
        store
            .set_grants_json(&[json!({
                "spec_version": "0.1",
                "grant_id": "gr-pfx-exp",
                "expires_at": "2020-01-01T00:00:00Z",
                "mode": "placeholder",
                "profile": {
                    "spec_version": "0.1",
                    "id": "pfx-exp",
                    "credentials": [{
                        "id": "tok",
                        "placements": [{
                            "kind": "header",
                            "name": "X-Custom-Auth",
                            "prefix": "ApiKey "
                        }]
                    }],
                    "endpoints": [{ "host": "api.example.test", "port": 443 }]
                },
                "bindings": {
                    "tok": {
                        "placeholder": ph_exp,
                        "secret": { "kind": "inline", "value": "expired-prefixed-secret" }
                    }
                }
            })])
            .unwrap();
        let exp_val = format!("ApiKey {ph_exp}");
        let exp_replay = test_req(vec![("X-Custom-Auth", exp_val.as_str())]);
        let err_exp = evaluate_request(&store, &exp_replay).unwrap_err();
        assert_eq!(err_exp.code, ErrorCode::GrantExpired);
    }
}
