//! Session-scoped bearer tokens (`owner`, `exec`, `read`) and request authorization
//! middleware for `guest-sandbox-daemon` (RFC 0017 Phase 2).

use crate::{
    session::{ActiveSessionGuard, PinnedSession},
    DaemonError, DaemonState,
};
use axum::{
    extract::{rejection::JsonRejection, Extension, Path, Request, State},
    http::{header, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{delete, post},
    Json, Router,
};
use guest_sandbox_core::{ResolvedSession, SandboxError, SandboxId, SandboxStatus, SessionId};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio_util::sync::CancellationToken;

/// Maximum number of active session-scoped bearer tokens retained per session.
pub(crate) const MAX_TOKENS_PER_SESSION: usize = 64;
/// Maximum explicit TTL accepted when minting a session token (`30 days` in ms).
pub(crate) const MAX_TOKEN_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// Maximum UTF-8 byte length for an optional token label.
const MAX_TOKEN_LABEL_BYTES: usize = 128;

/// Role assigned to a session-scoped bearer token.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SessionTokenRole {
    /// Full control over one bound `SessionId` (including `grants`, `network-policy`,
    /// `services`, `stop`, `snapshot`, `extend-timeout`, and delegating `exec`/`read` tokens).
    Owner,
    /// Execution access to one bound `SessionId` (`cmd`, `fs/{read,write,mkdir}`, `logs`, `pty`).
    Exec,
    /// Read-only inspection of one bound `SessionId` (`GET` session, `GET /cmd/*`, `logs`, `fs/read`).
    Read,
}

impl SessionTokenRole {
    /// Canonical lowercase wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Exec => "exec",
            Self::Read => "read",
        }
    }
}

/// Authenticated caller identity attached to every request by [`authorize`].
#[derive(Clone, Debug)]
pub(crate) enum AuthPrincipal {
    /// Full daemon-wide bearer token from `runtime.json`.
    DaemonAdmin,
    /// Bearer token scoped strictly to one live `SessionId` and [`SessionTokenRole`].
    Session(SessionPrincipal),
}

/// Details for an authenticated session-scoped token.
#[derive(Clone, Debug)]
pub(crate) struct SessionPrincipal {
    pub(crate) token_id: String,
    pub(crate) sandbox_id: SandboxId,
    pub(crate) session_id: SessionId,
    pub(crate) role: SessionTokenRole,
    pub(crate) expires_at_unix_ms: Option<u64>,
    pub(crate) cancel_token: CancellationToken,
}

impl AuthPrincipal {
    /// Returns `(cancel_token, expires_at_unix_ms)` when authenticated with a session token.
    pub(crate) fn session_revocation(&self) -> Option<(CancellationToken, Option<u64>)> {
        match self {
            Self::DaemonAdmin => None,
            Self::Session(session) => {
                Some((session.cancel_token.clone(), session.expires_at_unix_ms))
            }
        }
    }
}

/// Secret-free summary returned by `GET` and `DELETE /v1/local/sessions/{sessionId}/tokens`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionTokenSummary {
    /// Opaque public token identifier (`st_...`) used for listing and revocation.
    pub token_id: String,
    /// Bound `SessionId` (`se_...`) this token authorizes.
    pub session_id: String,
    /// Authorization tier (`owner`, `exec`, or `read`).
    pub role: SessionTokenRole,
    /// Optional human-readable caller label.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Unix epoch timestamp in milliseconds when the token was minted.
    pub created_at: u64,
    /// Optional Unix epoch expiration timestamp in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

/// One-time response returned by `POST /v1/local/sessions/{sessionId}/tokens`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateSessionTokenResponse {
    token: String,
    token_id: String,
    session_id: String,
    role: SessionTokenRole,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    created_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ListSessionTokensResponse {
    session_id: String,
    tokens: Vec<SessionTokenSummary>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RevokeSessionTokenResponse {
    revoked: bool,
    token_id: String,
    tokens: Vec<SessionTokenSummary>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateSessionTokenRequest {
    role: SessionTokenRole,
    #[serde(default)]
    expires_in_ms: Option<u64>,
    #[serde(default)]
    label: Option<String>,
}

#[derive(Clone)]
struct StoredSessionToken {
    token_id: String,
    token_hash: [u8; 32],
    sandbox_id: SandboxId,
    session_id: SessionId,
    role: SessionTokenRole,
    label: Option<String>,
    created_at_unix_ms: u64,
    expires_at_unix_ms: Option<u64>,
    parent_token_id: Option<String>,
    cancel_token: CancellationToken,
}

impl StoredSessionToken {
    fn summary(&self) -> SessionTokenSummary {
        SessionTokenSummary {
            token_id: self.token_id.clone(),
            session_id: self.session_id.to_string(),
            role: self.role,
            label: self.label.clone(),
            created_at: self.created_at_unix_ms,
            expires_at: self.expires_at_unix_ms,
        }
    }

    fn is_expired(&self, now_ms: u64) -> bool {
        self.expires_at_unix_ms.is_some_and(|exp| now_ms >= exp)
    }

    fn to_principal(&self) -> SessionPrincipal {
        SessionPrincipal {
            token_id: self.token_id.clone(),
            sandbox_id: self.sandbox_id,
            session_id: self.session_id,
            role: self.role,
            expires_at_unix_ms: self.expires_at_unix_ms,
            cancel_token: self.cancel_token.clone(),
        }
    }
}

#[derive(Default)]
struct TokenStoreInner {
    by_hash: BTreeMap<[u8; 32], StoredSessionToken>,
}

/// In-memory store of SHA-256-hashed session-scoped bearer tokens owned by [`DaemonState`].
#[derive(Clone, Default)]
pub(crate) struct SessionTokenStore {
    inner: Arc<Mutex<TokenStoreInner>>,
}

/// Error returned by [`SessionTokenStore::issue`].
pub(crate) enum IssueTokenError {
    /// The delegating parent `owner` token was revoked or expired before issuance completed.
    ParentRevoked,
    /// Capacity or other sandbox error.
    Sandbox(SandboxError),
}

impl SessionTokenStore {
    fn prune_expired_locked(inner: &mut TokenStoreInner, now_ms: u64) {
        let expired: Vec<[u8; 32]> = inner
            .by_hash
            .iter()
            .filter_map(|(hash, entry)| entry.is_expired(now_ms).then_some(*hash))
            .collect();
        for hash in expired {
            if let Some(entry) = inner.by_hash.remove(&hash) {
                entry.cancel_token.cancel();
            }
        }
    }

    /// Mint a new opaque session token, returning `(raw_secret_token, summary)`.
    ///
    /// When `parent_token_id` is `Some`, verifies atomically under the store mutex that the
    /// parent `owner` token is still active and unexpired for `(sandbox_id, session_id)` before
    /// inserting the delegated child token (preventing in-flight delegation races across
    /// concurrent revocation).
    pub(crate) fn issue(
        &self,
        sandbox_id: SandboxId,
        session_id: SessionId,
        role: SessionTokenRole,
        label: Option<String>,
        expires_at_unix_ms: Option<u64>,
        parent_token_id: Option<String>,
    ) -> Result<(String, SessionTokenSummary), IssueTokenError> {
        let now_ms = now_unix_ms();
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::prune_expired_locked(&mut inner, now_ms);

        if let Some(parent_id) = parent_token_id.as_deref() {
            let parent_active = inner.by_hash.values().any(|entry| {
                entry.token_id == parent_id
                    && entry.sandbox_id == sandbox_id
                    && entry.session_id == session_id
                    && entry.role == SessionTokenRole::Owner
                    && !entry.is_expired(now_ms)
            });
            if !parent_active {
                return Err(IssueTokenError::ParentRevoked);
            }
        }

        let session_count = inner
            .by_hash
            .values()
            .filter(|entry| entry.session_id == session_id)
            .count();
        if session_count >= MAX_TOKENS_PER_SESSION {
            return Err(IssueTokenError::Sandbox(SandboxError::conflict(format!(
                "session {session_id} already has the maximum of {MAX_TOKENS_PER_SESSION} active tokens"
            ))));
        }

        let raw_token = format!(
            "gs_ses_{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let token_hash = sha256_token(&raw_token);
        let token_id = format!("st_{}", &uuid::Uuid::new_v4().simple().to_string()[..16]);

        let entry = StoredSessionToken {
            token_id,
            token_hash,
            sandbox_id,
            session_id,
            role,
            label,
            created_at_unix_ms: now_ms,
            expires_at_unix_ms,
            parent_token_id,
            cancel_token: CancellationToken::new(),
        };
        let summary = entry.summary();
        inner.by_hash.insert(token_hash, entry);
        Ok((raw_token, summary))
    }

    /// Look up a raw bearer token by SHA-256 digest, enforcing TTL expiry.
    pub(crate) fn lookup(&self, raw_token: &str) -> Option<SessionPrincipal> {
        let now_ms = now_unix_ms();
        let hash = sha256_token(raw_token);
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = inner.by_hash.get(&hash) {
            if entry.is_expired(now_ms) {
                if let Some(removed) = inner.by_hash.remove(&hash) {
                    removed.cancel_token.cancel();
                }
                return None;
            }
            return Some(entry.to_principal());
        }
        None
    }

    /// List secret-free summaries of active tokens bound to `session_id`.
    pub(crate) fn list_session(&self, session_id: SessionId) -> Vec<SessionTokenSummary> {
        let now_ms = now_unix_ms();
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::prune_expired_locked(&mut inner, now_ms);
        let mut items: Vec<SessionTokenSummary> = inner
            .by_hash
            .values()
            .filter(|entry| entry.session_id == session_id)
            .map(StoredSessionToken::summary)
            .collect();
        items.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.token_id.cmp(&b.token_id))
        });
        items
    }

    /// Revoke one token (and any attenuated child tokens delegated by it).
    ///
    /// When `allow_owner_revocation` is `false` (caller is a session `owner` rather than
    /// daemon admin), attempting to revoke an `owner` token returns `Err(ForbiddenOwnerRevocation)`.
    pub(crate) fn revoke_token(
        &self,
        session_id: SessionId,
        token_id: &str,
        allow_owner_revocation: bool,
    ) -> Result<(bool, Vec<SessionTokenSummary>), ()> {
        let now_ms = now_unix_ms();
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::prune_expired_locked(&mut inner, now_ms);

        let target = inner
            .by_hash
            .values()
            .find(|entry| entry.session_id == session_id && entry.token_id == token_id)
            .map(|entry| (entry.token_hash, entry.role));

        let Some((target_hash, target_role)) = target else {
            let remaining = Self::collect_session_summaries(&inner, session_id);
            return Ok((false, remaining));
        };

        if !allow_owner_revocation && target_role == SessionTokenRole::Owner {
            return Err(());
        }

        let mut to_remove = vec![target_hash];
        for (hash, entry) in &inner.by_hash {
            if entry.session_id == session_id
                && entry.parent_token_id.as_deref() == Some(token_id)
                && *hash != target_hash
            {
                to_remove.push(*hash);
            }
        }
        for hash in to_remove {
            if let Some(removed) = inner.by_hash.remove(&hash) {
                removed.cancel_token.cancel();
            }
        }

        let remaining = Self::collect_session_summaries(&inner, session_id);
        Ok((true, remaining))
    }

    /// Revoke every token bound to `session_id` and cancel any active PTY streams.
    pub(crate) fn revoke_session(&self, session_id: SessionId) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let hashes: Vec<[u8; 32]> = inner
            .by_hash
            .iter()
            .filter_map(|(hash, entry)| (entry.session_id == session_id).then_some(*hash))
            .collect();
        for hash in hashes {
            if let Some(removed) = inner.by_hash.remove(&hash) {
                removed.cancel_token.cancel();
            }
        }
    }

    /// Revoke every token bound to any session of `sandbox_id`.
    pub(crate) fn revoke_sandbox(&self, sandbox_id: SandboxId) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let hashes: Vec<[u8; 32]> = inner
            .by_hash
            .iter()
            .filter_map(|(hash, entry)| (entry.sandbox_id == sandbox_id).then_some(*hash))
            .collect();
        for hash in hashes {
            if let Some(removed) = inner.by_hash.remove(&hash) {
                removed.cancel_token.cancel();
            }
        }
    }

    /// Revoke all tokens across the daemon (called on graceful shutdown).
    pub(crate) fn revoke_all(&self) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entries = std::mem::take(&mut inner.by_hash);
        for (_, entry) in entries {
            entry.cancel_token.cancel();
        }
    }

    fn collect_session_summaries(
        inner: &TokenStoreInner,
        session_id: SessionId,
    ) -> Vec<SessionTokenSummary> {
        let mut items: Vec<SessionTokenSummary> = inner
            .by_hash
            .values()
            .filter(|entry| entry.session_id == session_id)
            .map(StoredSessionToken::summary)
            .collect();
        items.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.token_id.cmp(&b.token_id))
        });
        items
    }
}

/// State shared with the [`authorize`] authentication and RBAC middleware.
#[derive(Clone)]
pub(crate) struct AuthMiddlewareState {
    daemon_state: DaemonState,
    admin_token: String,
}

impl AuthMiddlewareState {
    pub(crate) fn new(daemon_state: DaemonState, admin_token: String) -> Self {
        Self {
            daemon_state,
            admin_token,
        }
    }
}

/// Add canonical `/v1/local/sessions/{session_id}/tokens` routes to the daemon router.
pub(crate) fn add_routes(router: Router<DaemonState>) -> Router<DaemonState> {
    router
        .route(
            "/v1/local/sessions/{session_id}/tokens",
            post(create_session_token).get(list_session_tokens),
        )
        .route(
            "/v1/local/sessions/{session_id}/tokens/{token_id}",
            delete(delete_session_token),
        )
}

/// Authenticate either the daemon-wide admin bearer token or an active session-scoped bearer
/// token and enforce per-role session route permissions before invoking handlers.
pub(crate) async fn authorize(
    State(auth): State<AuthMiddlewareState>,
    mut request: Request,
    next: Next,
) -> Response {
    let Some(raw_token) = extract_bearer_token(&request) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };

    if constant_time_eq(raw_token.as_bytes(), auth.admin_token.as_bytes()) {
        request.extensions_mut().insert(AuthPrincipal::DaemonAdmin);
        return next.run(request).await;
    }

    let Some(session_principal) = auth.daemon_state.session_tokens.lookup(raw_token) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };

    // Structurally invalidate tokens the moment their bound session stops, resumes, or crashes.
    let session_live = matches!(
        auth.daemon_state
            .provider
            .resolve_session(session_principal.session_id)
            .await,
        Ok(ResolvedSession::Current(sandbox))
            if sandbox.id == session_principal.sandbox_id
                && sandbox.status == SandboxStatus::Running
    );
    if !session_live {
        auth.daemon_state
            .session_tokens
            .revoke_session(session_principal.session_id);
        return StatusCode::UNAUTHORIZED.into_response();
    }

    if !is_session_route_allowed(
        request.method(),
        request.uri().path(),
        session_principal.session_id,
        session_principal.role,
    ) {
        return forbidden_response(&format!(
            "session {} token (role: {}) is not permitted to access {} {}",
            session_principal.session_id,
            session_principal.role.as_str(),
            request.method(),
            request.uri().path()
        ));
    }

    request
        .extensions_mut()
        .insert(AuthPrincipal::Session(session_principal));
    next.run(request).await
}

/// Fail-closed route permission matrix for session-scoped bearer tokens.
pub(crate) fn is_session_route_allowed(
    method: &Method,
    path: &str,
    bound_session_id: SessionId,
    role: SessionTokenRole,
) -> bool {
    if path == "/health" || path == "/capabilities" {
        return *method == Method::GET;
    }

    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    let segments: Vec<&str> = rest.split('/').collect();
    let expected_sid = bound_session_id.to_string();

    match segments.as_slice() {
        ["v2", "sandboxes", "sessions", raw_sid, tail @ ..] if *raw_sid == expected_sid => {
            match (method, tail) {
                // Read-tier session operations (allowed for owner, exec, read).
                (&Method::GET, []) | (&Method::POST, ["fs", "read"]) => true,
                (&Method::GET, ["cmd", cmd_id] | ["cmd", cmd_id, "logs"])
                    if is_safe_segment(cmd_id) =>
                {
                    true
                }

                // Exec-tier session operations (allowed for owner, exec).
                (&Method::POST, ["cmd" | "interactive"] | ["fs", "write" | "mkdir"]) => {
                    matches!(role, SessionTokenRole::Owner | SessionTokenRole::Exec)
                }
                (&Method::POST, ["cmd", cmd_id, "kill" | "stdin"]) if is_safe_segment(cmd_id) => {
                    matches!(role, SessionTokenRole::Owner | SessionTokenRole::Exec)
                }

                // Owner-only control-plane session operations.
                // Note: `POST /services` can target other sandboxes' published ports, so cross-sandbox
                // service registration stays daemon-admin-only while `owner` retains read-only `GET /services`.
                (&Method::POST, ["stop" | "extend-timeout" | "snapshot" | "network-policy"])
                | (&Method::GET, ["services"]) => role == SessionTokenRole::Owner,

                _ => false,
            }
        }
        ["v1", "local", "sessions", raw_sid, tail @ ..] if *raw_sid == expected_sid => {
            match (method, tail) {
                (&Method::GET, ["pty"]) => {
                    matches!(role, SessionTokenRole::Owner | SessionTokenRole::Exec)
                }
                (&Method::GET | &Method::PUT, ["grants"])
                | (&Method::GET | &Method::POST, ["tokens"]) => role == SessionTokenRole::Owner,
                (&Method::DELETE, ["grants" | "tokens", item_id]) if is_safe_segment(item_id) => {
                    role == SessionTokenRole::Owner
                }
                _ => false,
            }
        }
        _ => false,
    }
}

fn is_safe_segment(segment: &str) -> bool {
    if segment.is_empty() || segment == "." || segment == ".." {
        return false;
    }
    let lower = segment.to_ascii_lowercase();
    !lower.contains("%2f") && !lower.contains("%5c") && !lower.contains("%00")
}

fn extract_bearer_token(request: &Request) -> Option<&str> {
    let raw = request
        .headers()
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let token = raw.strip_prefix("Bearer ")?;
    if token.is_empty() {
        return None;
    }
    Some(token)
}

pub(crate) fn forbidden_response(message: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "code": "forbidden",
            "message": message,
            "error": {
                "code": "forbidden",
                "message": message,
            },
        })),
    )
        .into_response()
}

fn validate_label(label: Option<String>) -> Result<Option<String>, SandboxError> {
    let Some(raw) = label else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_TOKEN_LABEL_BYTES {
        return Err(SandboxError::invalid_request(format!(
            "token label exceeds maximum length of {MAX_TOKEN_LABEL_BYTES} bytes"
        )));
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(SandboxError::invalid_request(
            "token label must not contain control characters",
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

async fn create_session_token(
    State(state): State<DaemonState>,
    Path(session_ref): Path<String>,
    principal: Option<Extension<AuthPrincipal>>,
    payload: Result<Json<CreateSessionTokenRequest>, JsonRejection>,
) -> Result<Response, DaemonError> {
    let Json(req) = payload.map_err(|rejection| {
        SandboxError::invalid_request(format!("invalid session token request: {rejection}"))
    })?;

    let caller = principal.map_or(AuthPrincipal::DaemonAdmin, |Extension(p)| p);
    let (parent_token_id, parent_expires_at) = match &caller {
        AuthPrincipal::DaemonAdmin => (None, None),
        AuthPrincipal::Session(session) => {
            if session.role != SessionTokenRole::Owner {
                return Ok(forbidden_response(
                    "only daemon admin or session owner tokens may mint session tokens",
                ));
            }
            if req.role == SessionTokenRole::Owner {
                return Ok(forbidden_response(
                    "session owner tokens may only delegate attenuated exec or read tokens",
                ));
            }
            (Some(session.token_id.clone()), session.expires_at_unix_ms)
        }
    };

    let label = validate_label(req.label)?;
    let now_ms = now_unix_ms();
    let requested_expires_at = match req.expires_in_ms {
        Some(0) => {
            return Err(
                SandboxError::invalid_request("expiresInMs must be a positive integer").into(),
            );
        }
        Some(ttl) if ttl > MAX_TOKEN_TTL_MS => {
            return Err(SandboxError::invalid_request(format!(
                "expiresInMs exceeds maximum allowed TTL ({MAX_TOKEN_TTL_MS} ms)"
            ))
            .into());
        }
        Some(ttl) => Some(now_ms.saturating_add(ttl)),
        None => None,
    };

    // Attenuated tokens minted by an expiring owner token cannot outlive their parent.
    let expires_at = match (requested_expires_at, parent_expires_at) {
        (Some(child_exp), Some(parent_exp)) if child_exp > parent_exp => {
            return Err(SandboxError::invalid_request(
                "delegated token expiresInMs cannot exceed the parent owner token expiration",
            )
            .into());
        }
        (Some(child_exp), _) => Some(child_exp),
        (None, Some(parent_exp)) => Some(parent_exp),
        (None, None) => None,
    };

    let pinned = PinnedSession::resolve_active(&state, &session_ref).await?;
    let active = ActiveSessionGuard::acquire_pinned(&state, pinned).await?;
    if active.sandbox().status != SandboxStatus::Running {
        if active.sandbox().status == SandboxStatus::Stopped {
            return Err(SandboxError::sandbox_stopped(active.sandbox_id()).into());
        }
        return Err(SandboxError::conflict(format!(
            "sandbox {} is not running (status: {:?})",
            active.sandbox_id(),
            active.sandbox().status
        ))
        .into());
    }

    let (raw_token, summary) = match state.session_tokens.issue(
        active.sandbox_id(),
        active.session_id(),
        req.role,
        label,
        expires_at,
        parent_token_id,
    ) {
        Ok(minted) => minted,
        Err(IssueTokenError::ParentRevoked) => {
            return Ok(StatusCode::UNAUTHORIZED.into_response());
        }
        Err(IssueTokenError::Sandbox(err)) => return Err(err.into()),
    };

    Ok((
        StatusCode::CREATED,
        Json(CreateSessionTokenResponse {
            token: raw_token,
            token_id: summary.token_id,
            session_id: summary.session_id,
            role: summary.role,
            label: summary.label,
            created_at: summary.created_at,
            expires_at: summary.expires_at,
        }),
    )
        .into_response())
}

async fn list_session_tokens(
    State(state): State<DaemonState>,
    Path(session_ref): Path<String>,
    principal: Option<Extension<AuthPrincipal>>,
) -> Result<Response, DaemonError> {
    let caller = principal.map_or(AuthPrincipal::DaemonAdmin, |Extension(p)| p);
    if let AuthPrincipal::Session(session) = &caller {
        if session.role != SessionTokenRole::Owner {
            return Ok(forbidden_response(
                "only daemon admin or session owner tokens may list session tokens",
            ));
        }
    }

    let pinned = PinnedSession::resolve_active(&state, &session_ref).await?;
    let tokens = state.session_tokens.list_session(pinned.session_id);
    Ok(Json(ListSessionTokensResponse {
        session_id: pinned.session_id.to_string(),
        tokens,
    })
    .into_response())
}

async fn delete_session_token(
    State(state): State<DaemonState>,
    Path((session_ref, token_id)): Path<(String, String)>,
    principal: Option<Extension<AuthPrincipal>>,
) -> Result<Response, DaemonError> {
    let caller = principal.map_or(AuthPrincipal::DaemonAdmin, |Extension(p)| p);
    let allow_owner_revocation = match &caller {
        AuthPrincipal::DaemonAdmin => true,
        AuthPrincipal::Session(session) => {
            if session.role != SessionTokenRole::Owner {
                return Ok(forbidden_response(
                    "only daemon admin or session owner tokens may revoke session tokens",
                ));
            }
            false
        }
    };

    let pinned = PinnedSession::resolve_active(&state, &session_ref).await?;
    let Ok((revoked, tokens)) =
        state
            .session_tokens
            .revoke_token(pinned.session_id, &token_id, allow_owner_revocation)
    else {
        return Ok(forbidden_response(
            "session owner tokens may only revoke attenuated exec or read tokens",
        ));
    };

    Ok(Json(RevokeSessionTokenResponse {
        revoked,
        token_id,
        tokens,
    })
    .into_response())
}

fn sha256_token(token: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hasher.finalize().into()
}

pub(crate) fn now_unix_ms() -> u64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}
