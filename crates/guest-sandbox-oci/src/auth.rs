//! Registry credential discovery (`~/.docker/config.json`, `ghcr.io` and
//! `vcr.vercel.com` CLI/env tokens) and OCI Distribution `WWW-Authenticate`
//! (`Bearer` and `Basic`) challenge handling.

use crate::{
    error::{OciError, OciResult},
    sparse::open_regular_nofollow,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use serde::Deserialize;
use std::{
    collections::HashMap,
    fmt, fs,
    io::Read,
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant},
};
use tokio::{io::AsyncWriteExt, process::Command, sync::Mutex, time::timeout};

const CREDENTIAL_HELPER_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_TOKEN_TTL: Duration = Duration::from_mins(1);
const MAX_TOKEN_TTL: Duration = Duration::from_hours(1);
const MAX_VERCEL_AUTH_FILE_BYTES: u64 = 64 * 1024;
const VERCEL_CONTAINER_REGISTRY: &str = "vcr.vercel.com";

/// Scoped registry username/secret pair. Never prints `secret` in `Debug`.
#[derive(Clone, Eq, PartialEq)]
pub struct RegistryCredential {
    /// Registry login username.
    pub username: String,
    /// Registry password, PAT, or identity token.
    pub secret: String,
}

impl fmt::Debug for RegistryCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistryCredential")
            .field("username", &self.username)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// Parsed `WWW-Authenticate: Bearer ...` challenge parameters.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BearerChallenge {
    /// Token endpoint URL.
    pub realm: String,
    /// Optional `service` parameter.
    pub service: Option<String>,
    /// Optional `scope` parameter.
    pub scope: Option<String>,
}

/// Return `true` if a `WWW-Authenticate` header value uses the HTTP `Basic` scheme.
#[must_use]
pub fn parse_basic_challenge(header_value: &str) -> bool {
    let trimmed = header_value.trim();
    if trimmed.len() < 5 || !trimmed[..5].eq_ignore_ascii_case("basic") {
        return false;
    }
    let after = &trimmed[5..];
    after.is_empty() || after.chars().next().is_some_and(char::is_whitespace)
}

/// Parse a `WWW-Authenticate` header value if it uses the `Bearer` scheme.
#[must_use]
pub fn parse_bearer_challenge(header_value: &str) -> Option<BearerChallenge> {
    let trimmed = header_value.trim();
    let rest = if trimmed.len() >= 6 && trimmed[..6].eq_ignore_ascii_case("bearer") {
        let after = &trimmed[6..];
        if !after.is_empty() && !after.chars().next()?.is_whitespace() {
            return None;
        }
        after.trim()
    } else {
        return None;
    };

    let mut params = HashMap::<String, String>::new();
    let mut cursor = rest;
    while !cursor.is_empty() {
        cursor = cursor.trim_start_matches(|c: char| c == ',' || c.is_whitespace());
        if cursor.is_empty() {
            break;
        }
        let Some((raw_key, after_eq)) = cursor.split_once('=') else {
            break;
        };
        let key = raw_key.trim().to_ascii_lowercase();
        let after_eq = after_eq.trim_start();
        let (value, remaining) = if let Some(quoted) = after_eq.strip_prefix('"') {
            parse_quoted_value(quoted)?
        } else if let Some((val, tail)) = after_eq.split_once(',') {
            (val.trim().to_string(), tail)
        } else {
            (after_eq.trim().to_string(), "")
        };
        params.insert(key, value);
        cursor = remaining;
    }

    let realm = params.remove("realm")?;
    if realm.is_empty() {
        return None;
    }
    Some(BearerChallenge {
        realm,
        service: params.remove("service").filter(|s| !s.is_empty()),
        scope: params.remove("scope").filter(|s| !s.is_empty()),
    })
}

fn parse_quoted_value(input: &str) -> Option<(String, &str)> {
    let mut out = String::new();
    let mut escaped = false;
    for (idx, ch) in input.char_indices() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some((out, &input[idx + 1..]));
        } else {
            out.push(ch);
        }
    }
    None
}

/// Token cache shared across requests within an [`crate::OciClient`].
/// Keyed by `(registry, realm, service, scope)` so tokens are never reused across registries.
#[derive(Debug, Default)]
pub(crate) struct TokenCache {
    entries: Mutex<HashMap<(String, String, String, String), CachedToken>>,
}

#[derive(Clone)]
struct CachedToken {
    token: String,
    expires_at: Instant,
}

impl fmt::Debug for CachedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedToken")
            .field("token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl TokenCache {
    pub(crate) async fn get(&self, key: &(String, String, String, String)) -> Option<String> {
        let mut guard = self.entries.lock().await;
        if let Some(entry) = guard.get(key) {
            if Instant::now() < entry.expires_at {
                return Some(entry.token.clone());
            }
            guard.remove(key);
        }
        None
    }

    pub(crate) async fn insert(
        &self,
        key: (String, String, String, String),
        token: String,
        ttl: Duration,
    ) {
        let clamped = ttl.min(MAX_TOKEN_TTL);
        if clamped.is_zero() {
            return;
        }
        let Some(expires_at) = Instant::now().checked_add(clamped) else {
            return;
        };
        let mut guard = self.entries.lock().await;
        guard.insert(key, CachedToken { token, expires_at });
    }
}

/// Short-lived cache of resolved HTTP Basic credentials within an [`crate::OciClient`].
/// Keyed by lowercase registry host so credentials are never shared across registries.
#[derive(Debug, Default)]
pub(crate) struct BasicCredentialCache {
    entries: Mutex<HashMap<String, CachedCredential>>,
}

#[derive(Clone)]
struct CachedCredential {
    credential: RegistryCredential,
    expires_at: Instant,
}

impl fmt::Debug for CachedCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedCredential")
            .field("credential", &self.credential)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl BasicCredentialCache {
    pub(crate) async fn get(&self, registry_key: &str) -> Option<RegistryCredential> {
        let mut guard = self.entries.lock().await;
        if let Some(entry) = guard.get(registry_key) {
            if Instant::now() < entry.expires_at {
                return Some(entry.credential.clone());
            }
            guard.remove(registry_key);
        }
        None
    }

    pub(crate) async fn insert(&self, registry_key: String, credential: RegistryCredential) {
        let Some(expires_at) = Instant::now().checked_add(DEFAULT_TOKEN_TTL) else {
            return;
        };
        let mut guard = self.entries.lock().await;
        guard.insert(
            registry_key,
            CachedCredential {
                credential,
                expires_at,
            },
        );
    }

    pub(crate) async fn remove(&self, registry_key: &str) {
        let mut guard = self.entries.lock().await;
        guard.remove(registry_key);
    }
}

#[derive(Debug, Default, Deserialize)]
struct VercelCliAuthFile {
    token: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DockerConfigFile {
    #[serde(default)]
    auths: HashMap<String, DockerAuthEntry>,
    #[serde(default)]
    cred_helpers: HashMap<String, String>,
    #[serde(default)]
    creds_store: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct DockerAuthEntry {
    auth: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct CredentialHelperResponse {
    username: Option<String>,
    secret: Option<String>,
}

/// Source options for resolving host registry credentials.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CredentialLookupOptions {
    /// Override directory containing `config.json` (defaults to `$DOCKER_CONFIG` or `$HOME/.docker`).
    pub docker_config_dir: Option<PathBuf>,
    /// Allow invoking `gh auth token --hostname github.com` for `ghcr.io`.
    pub allow_gh_cli_token: bool,
    /// Allow reading `VERCEL_TOKEN` or the Vercel CLI `auth.json` token for `vcr.vercel.com`.
    pub allow_vercel_cli_token: bool,
    /// Override path to the Vercel CLI `auth.json` file (used primarily in tests).
    pub vercel_auth_file: Option<PathBuf>,
}

impl Default for CredentialLookupOptions {
    fn default() -> Self {
        Self {
            docker_config_dir: None,
            allow_gh_cli_token: true,
            allow_vercel_cli_token: true,
            vercel_auth_file: None,
        }
    }
}

/// Resolve credentials scoped strictly to `registry`.
pub async fn resolve_registry_credential(
    registry: &str,
    options: &CredentialLookupOptions,
) -> Option<RegistryCredential> {
    if let Some(config_dir) = resolve_docker_config_dir(options.docker_config_dir.as_deref()) {
        if let Some(cred) = lookup_docker_config(&config_dir, registry).await {
            return Some(cred);
        }
    }

    if registry.eq_ignore_ascii_case("ghcr.io") {
        for var in ["GITHUB_TOKEN", "GH_TOKEN"] {
            if let Some(token) = std::env::var_os(var)
                .map(|val| val.to_string_lossy().trim().to_string())
                .filter(|val| !val.is_empty())
            {
                return Some(RegistryCredential {
                    username: "x-access-token".to_string(),
                    secret: token,
                });
            }
        }
        if options.allow_gh_cli_token {
            if let Some(token) = query_gh_auth_token().await {
                return Some(RegistryCredential {
                    username: "x-access-token".to_string(),
                    secret: token,
                });
            }
        }
    }

    if registry.eq_ignore_ascii_case(VERCEL_CONTAINER_REGISTRY) && options.allow_vercel_cli_token {
        if let Some(token) = resolve_vercel_token(options.vercel_auth_file.as_deref()) {
            return Some(RegistryCredential {
                username: "vercel".to_string(),
                secret: token,
            });
        }
    }

    None
}

fn resolve_vercel_token(override_auth_file: Option<&Path>) -> Option<String> {
    if let Some(path) = override_auth_file {
        return read_vercel_cli_auth_token(path);
    }
    if let Some(token) = std::env::var_os("VERCEL_TOKEN")
        .map(|val| val.to_string_lossy().trim().to_string())
        .filter(|val| !val.is_empty())
    {
        return Some(token);
    }
    for path in default_vercel_cli_auth_paths() {
        if let Some(token) = read_vercel_cli_auth_token(&path) {
            return Some(token);
        }
    }
    None
}

fn read_vercel_cli_auth_token(path: &Path) -> Option<String> {
    let file = open_regular_nofollow(path).ok()?;
    let mut raw = Vec::new();
    file.take(MAX_VERCEL_AUTH_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .ok()?;
    if raw.len() as u64 > MAX_VERCEL_AUTH_FILE_BYTES {
        return None;
    }
    let parsed: VercelCliAuthFile = serde_json::from_slice(&raw).ok()?;
    parsed
        .token
        .map(|token| token.trim().to_string())
        .filter(|token| !token.is_empty())
}

fn default_vercel_cli_auth_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    #[cfg(target_os = "macos")]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            paths.push(PathBuf::from(xdg).join("com.vercel.cli").join("auth.json"));
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            let home = PathBuf::from(home);
            paths.push(
                home.join("Library")
                    .join("Application Support")
                    .join("com.vercel.cli")
                    .join("auth.json"),
            );
            paths.push(
                home.join(".local")
                    .join("share")
                    .join("com.vercel.cli")
                    .join("auth.json"),
            );
        }
    }
    #[cfg(windows)]
    {
        if let Some(appdata) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
            paths.push(
                PathBuf::from(appdata)
                    .join("com.vercel.cli")
                    .join("Data")
                    .join("auth.json"),
            );
        }
        if let Some(local_appdata) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            paths.push(
                PathBuf::from(local_appdata)
                    .join("com.vercel.cli")
                    .join("Data")
                    .join("auth.json"),
            );
        }
        if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
            paths.push(
                PathBuf::from(profile)
                    .join(".local")
                    .join("share")
                    .join("com.vercel.cli")
                    .join("auth.json"),
            );
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            paths.push(PathBuf::from(xdg).join("com.vercel.cli").join("auth.json"));
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            paths.push(
                PathBuf::from(home)
                    .join(".local")
                    .join("share")
                    .join("com.vercel.cli")
                    .join("auth.json"),
            );
        }
    }
    paths
}

fn resolve_docker_config_dir(override_dir: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = override_dir {
        return Some(dir.to_path_buf());
    }
    if let Some(env_dir) = std::env::var_os("DOCKER_CONFIG").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(env_dir));
    }
    let home = std::env::var_os("HOME").filter(|v| !v.is_empty());
    #[cfg(windows)]
    let home = home.or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()));
    home.map(|home| PathBuf::from(home).join(".docker"))
}

fn docker_registry_keys(registry: &str) -> Vec<String> {
    let lowered = registry.to_ascii_lowercase();
    if lowered == "registry-1.docker.io" || lowered == "docker.io" || lowered == "index.docker.io" {
        vec![
            "https://index.docker.io/v1/".to_string(),
            "https://index.docker.io/v1".to_string(),
            "index.docker.io".to_string(),
            "registry-1.docker.io".to_string(),
            "docker.io".to_string(),
        ]
    } else {
        vec![
            lowered.clone(),
            format!("https://{lowered}"),
            format!("https://{lowered}/v2/"),
        ]
    }
}

async fn lookup_docker_config(config_dir: &Path, registry: &str) -> Option<RegistryCredential> {
    let config_path = config_dir.join("config.json");
    let raw = fs::read(&config_path).ok()?;
    let config: DockerConfigFile = serde_json::from_slice(&raw).ok()?;
    let candidate_keys = docker_registry_keys(registry);

    for key in &candidate_keys {
        if let Some(helper) = config.cred_helpers.get(key) {
            if !helper.is_empty() {
                if let Some(cred) = invoke_docker_credential_helper(helper, key).await {
                    return Some(cred);
                }
            }
        }
    }

    if let Some(store) = config.creds_store.as_deref().filter(|s| !s.is_empty()) {
        for key in &candidate_keys {
            if let Some(cred) = invoke_docker_credential_helper(store, key).await {
                return Some(cred);
            }
        }
    }

    for key in &candidate_keys {
        if let Some(auth_b64) = config
            .auths
            .get(key)
            .and_then(|entry| entry.auth.as_deref())
        {
            if let Some(cred) = decode_docker_auth_entry(auth_b64) {
                return Some(cred);
            }
        }
    }

    None
}

fn decode_docker_auth_entry(encoded: &str) -> Option<RegistryCredential> {
    let bytes = BASE64_STANDARD.decode(encoded.trim()).ok()?;
    let decoded = String::from_utf8(bytes).ok()?;
    let (username, secret) = decoded.split_once(':')?;
    if username.is_empty() && secret.is_empty() {
        return None;
    }
    Some(RegistryCredential {
        username: username.to_string(),
        secret: secret.to_string(),
    })
}

fn is_safe_helper_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

async fn invoke_docker_credential_helper(
    helper: &str,
    server_url: &str,
) -> Option<RegistryCredential> {
    if !is_safe_helper_name(helper) {
        return None;
    }
    let binary = format!("docker-credential-{helper}");
    let mut cmd = Command::new(&binary);
    cmd.arg("get")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(guest_sandbox_win32::CREATE_NO_WINDOW_FLAG);
    let mut child = cmd.spawn().ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(server_url.as_bytes()).await;
        let _ = stdin.shutdown().await;
    }
    let output = timeout(CREDENTIAL_HELPER_TIMEOUT, child.wait_with_output())
        .await
        .ok()?
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let parsed: CredentialHelperResponse = serde_json::from_slice(&output.stdout).ok()?;
    let secret = parsed.secret.filter(|s| !s.is_empty())?;
    Some(RegistryCredential {
        username: parsed.username.unwrap_or_default(),
        secret,
    })
}

async fn query_gh_auth_token() -> Option<String> {
    let mut cmd = Command::new("gh");
    cmd.args(["auth", "token", "--hostname", "github.com"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(guest_sandbox_win32::CREATE_NO_WINDOW_FLAG);
    let child = cmd.spawn().ok()?;
    let output = timeout(CREDENTIAL_HELPER_TIMEOUT, child.wait_with_output())
        .await
        .ok()?
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let token = String::from_utf8(output.stdout).ok()?.trim().to_string();
    if token.is_empty() {
        None
    } else {
        Some(token)
    }
}

pub(crate) fn token_ttl_from_response(expires_in: Option<u64>) -> Duration {
    match expires_in {
        Some(0) => Duration::ZERO,
        Some(secs) if secs <= 5 => Duration::from_secs(secs.saturating_sub(1)),
        Some(secs) => Duration::from_secs(secs.saturating_sub(5)).min(MAX_TOKEN_TTL),
        None => DEFAULT_TOKEN_TTL,
    }
}

pub(crate) fn validate_token_realm_url(
    raw_realm: &str,
    allow_insecure_localhost: bool,
) -> OciResult<reqwest::Url> {
    let url = reqwest::Url::parse(raw_realm).map_err(|error| {
        OciError::InvalidManifest(format!(
            "invalid Bearer auth realm URL {raw_realm:?}: {error}"
        ))
    })?;
    let host = url.host_str().unwrap_or_default();
    let is_local = host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1";
    match url.scheme() {
        "https" => Ok(url),
        "http" if allow_insecure_localhost && is_local => Ok(url),
        scheme => Err(OciError::InvalidManifest(format!(
            "refusing Bearer auth over insecure scheme {scheme:?}"
        ))),
    }
}

pub(crate) fn validate_token_realm_for_registry(
    realm_url: &reqwest::Url,
    registry_url: &reqwest::Url,
    registry: &str,
) -> OciResult<()> {
    let same_origin = realm_url.scheme() == registry_url.scheme()
        && realm_url
            .host_str()
            .unwrap_or_default()
            .eq_ignore_ascii_case(registry_url.host_str().unwrap_or_default())
        && realm_url.port_or_known_default() == registry_url.port_or_known_default();
    if same_origin {
        return Ok(());
    }

    if realm_url.scheme() == "https" && realm_url.port_or_known_default() == Some(443) {
        let reg_host = registry_url
            .host_str()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let realm_host = realm_url
            .host_str()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let trusted_separate_host = match reg_host.as_str() {
            "registry-1.docker.io" | "docker.io" | "index.docker.io" => {
                matches!(
                    realm_host.as_str(),
                    "auth.docker.io" | "registry-1.docker.io" | "index.docker.io"
                )
            }
            "gcr.io" => matches!(realm_host.as_str(), "gcr.io" | "oauth2.googleapis.com"),
            host if host.ends_with(".gcr.io") || host.ends_with("-docker.pkg.dev") => {
                matches!(realm_host.as_str(), "gcr.io" | "oauth2.googleapis.com")
                    || realm_host == host
            }
            host if host == "public.ecr.aws" || host.ends_with(".amazonaws.com") => {
                realm_host == "public.ecr.aws" || realm_host == host
            }
            host if host == "mcr.microsoft.com" || host.ends_with(".azurecr.io") => {
                realm_host == "login.microsoftonline.com" || realm_host == host
            }
            _ => false,
        };
        if trusted_separate_host {
            return Ok(());
        }
    }

    Err(OciError::Unauthorized {
        registry: registry.to_string(),
        detail: format!(
            "refusing Bearer token exchange with untrusted realm origin {}",
            realm_url.host_str().unwrap_or_default()
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bearer_challenge_headers() {
        let parsed = parse_bearer_challenge(
            r#"Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:vercel-labs/guest-sandbox/kernel:pull""#,
        )
        .expect("should parse bearer challenge");
        assert_eq!(parsed.realm, "https://ghcr.io/token");
        assert_eq!(parsed.service.as_deref(), Some("ghcr.io"));
        assert_eq!(
            parsed.scope.as_deref(),
            Some("repository:vercel-labs/guest-sandbox/kernel:pull")
        );

        let unquoted = parse_bearer_challenge(
            "bearer realm=\"http://127.0.0.1:5000/v2/token\", service=registry",
        )
        .expect("should parse lowercase bearer");
        assert_eq!(unquoted.service.as_deref(), Some("registry"));
        assert_eq!(unquoted.scope, None);

        assert!(parse_bearer_challenge("Basic realm=\"registry\"").is_none());

        assert!(parse_basic_challenge(
            r#"Basic realm="Vercel Container Registry""#
        ));
        assert!(parse_basic_challenge("basic"));
        assert!(parse_basic_challenge("  BASIC realm=\"vcr\" "));
        assert!(!parse_basic_challenge("BasicAuth realm=\"vcr\""));
        assert!(!parse_basic_challenge(
            r#"Bearer realm="https://ghcr.io/token""#
        ));
        assert!(!parse_basic_challenge(""));
    }

    #[tokio::test]
    async fn vercel_cli_auth_json_lookup_scopes_to_vcr_and_rejects_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let auth_path = dir.path().join("auth.json");
        fs::write(
            &auth_path,
            serde_json::json!({
                "token": "  vca_test_secret_token  ",
                "userId": "usr_123"
            })
            .to_string(),
        )
        .unwrap();

        let opts = CredentialLookupOptions {
            docker_config_dir: Some(dir.path().join("no-docker")),
            allow_gh_cli_token: false,
            allow_vercel_cli_token: true,
            vercel_auth_file: Some(auth_path.clone()),
        };

        let vcr = resolve_registry_credential("vcr.vercel.com", &opts)
            .await
            .expect("should resolve vcr.vercel.com token");
        assert_eq!(vcr.username, "vercel");
        assert_eq!(vcr.secret, "vca_test_secret_token");
        assert!(!format!("{vcr:?}").contains("vca_test_secret_token"));

        // Must never leak Vercel token to unrelated registries.
        assert!(resolve_registry_credential("registry-1.docker.io", &opts)
            .await
            .is_none());

        // Disabled flag skips auth.json lookup.
        let disabled = CredentialLookupOptions {
            allow_vercel_cli_token: false,
            ..opts.clone()
        };
        assert!(resolve_registry_credential("vcr.vercel.com", &disabled)
            .await
            .is_none());

        // Symlink auth.json must be rejected.
        #[cfg(unix)]
        {
            let link_path = dir.path().join("auth-link.json");
            std::os::unix::fs::symlink(&auth_path, &link_path).unwrap();
            let link_opts = CredentialLookupOptions {
                vercel_auth_file: Some(link_path),
                ..opts
            };
            assert!(resolve_registry_credential("vcr.vercel.com", &link_opts)
                .await
                .is_none());
        }
    }

    #[tokio::test]
    async fn docker_config_lookup_resolves_scoped_auth_and_redacts_debug() {
        let dir = tempfile::tempdir().unwrap();
        let encoded = BASE64_STANDARD.encode("alice:super-secret-token");
        fs::write(
            dir.path().join("config.json"),
            serde_json::json!({
                "auths": {
                    "https://index.docker.io/v1/": { "auth": encoded },
                    "ghcr.io": { "auth": BASE64_STANDARD.encode("ghuser:ghpat") }
                }
            })
            .to_string(),
        )
        .unwrap();

        let opts = CredentialLookupOptions {
            docker_config_dir: Some(dir.path().to_path_buf()),
            allow_gh_cli_token: false,
            allow_vercel_cli_token: false,
            vercel_auth_file: None,
        };
        let hub = resolve_registry_credential("registry-1.docker.io", &opts)
            .await
            .unwrap();
        assert_eq!(hub.username, "alice");
        assert_eq!(hub.secret, "super-secret-token");
        assert!(!format!("{hub:?}").contains("super-secret-token"));

        let ghcr = resolve_registry_credential("ghcr.io", &opts).await.unwrap();
        assert_eq!(ghcr.username, "ghuser");

        assert!(resolve_registry_credential("quay.io", &opts)
            .await
            .is_none());
    }

    #[test]
    fn validates_helper_names_and_realm_urls() {
        assert!(is_safe_helper_name("osxkeychain"));
        assert!(is_safe_helper_name("desktop"));
        assert!(!is_safe_helper_name("../evil"));
        assert!(!is_safe_helper_name("foo/bar"));

        assert!(validate_token_realm_url("https://auth.docker.io/token", false).is_ok());
        assert!(validate_token_realm_url("http://127.0.0.1:5000/token", false).is_err());
        assert!(validate_token_realm_url("http://127.0.0.1:5000/token", true).is_ok());
        assert!(validate_token_realm_url("http://evil.example/token", true).is_err());
    }

    #[tokio::test]
    async fn clamps_token_ttl_and_scopes_token_cache_by_registry() {
        assert_eq!(token_ttl_from_response(Some(u64::MAX)), MAX_TOKEN_TTL);
        assert_eq!(token_ttl_from_response(Some(120)), Duration::from_secs(115));
        assert_eq!(token_ttl_from_response(Some(10)), Duration::from_secs(5));
        assert_eq!(token_ttl_from_response(Some(5)), Duration::from_secs(4));
        assert_eq!(token_ttl_from_response(Some(1)), Duration::ZERO);
        assert_eq!(token_ttl_from_response(Some(0)), Duration::ZERO);
        assert_eq!(token_ttl_from_response(None), DEFAULT_TOKEN_TTL);

        let cache = TokenCache::default();
        let zero_key = (
            "ghcr.io".to_string(),
            "https://shared.example/token".to_string(),
            "svc".to_string(),
            "zero".to_string(),
        );
        cache
            .insert(zero_key.clone(), "do-not-cache".to_string(), Duration::ZERO)
            .await;
        assert!(cache.get(&zero_key).await.is_none());
        let key_ghcr = (
            "ghcr.io".to_string(),
            "https://shared.example/token".to_string(),
            "svc".to_string(),
            "repo:pull".to_string(),
        );
        let key_evil = (
            "evil.example".to_string(),
            "https://shared.example/token".to_string(),
            "svc".to_string(),
            "repo:pull".to_string(),
        );
        cache
            .insert(key_ghcr.clone(), "secret-token".to_string(), Duration::MAX)
            .await;
        assert!(!format!("{cache:?}").contains("secret-token"));
        assert_eq!(cache.get(&key_ghcr).await.as_deref(), Some("secret-token"));
        assert!(cache.get(&key_evil).await.is_none());

        let reg_docker = reqwest::Url::parse("https://registry-1.docker.io/v2/").unwrap();
        let realm_docker = reqwest::Url::parse("https://auth.docker.io/token").unwrap();
        let realm_evil = reqwest::Url::parse("https://evil.example/token").unwrap();
        assert!(validate_token_realm_for_registry(
            &realm_docker,
            &reg_docker,
            "registry-1.docker.io"
        )
        .is_ok());
        assert!(validate_token_realm_for_registry(
            &realm_evil,
            &reg_docker,
            "registry-1.docker.io"
        )
        .is_err());

        let reg_local = reqwest::Url::parse("http://127.0.0.1:5001/v2/").unwrap();
        let realm_local_same = reqwest::Url::parse("http://127.0.0.1:5001/token").unwrap();
        let realm_local_other = reqwest::Url::parse("http://127.0.0.1:5002/token").unwrap();
        assert!(
            validate_token_realm_for_registry(&realm_local_same, &reg_local, "127.0.0.1:5001")
                .is_ok()
        );
        assert!(validate_token_realm_for_registry(
            &realm_local_other,
            &reg_local,
            "127.0.0.1:5001"
        )
        .is_err());
    }
}
