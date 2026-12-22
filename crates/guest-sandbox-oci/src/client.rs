//! Native Rust OCI Distribution Spec v2 HTTP client.
//!
//! Handles HTTPS transport via `rustls` (system/native roots with explicit `ring`
//! crypto provider), Bearer `WWW-Authenticate` token exchange, strict scoped
//! credential handling with `Authorization` stripping on cross-origin redirects,
//! multi-arch index resolution (with Rosetta `amd64` fallback), and streaming
//! SHA-256 verification on manifests and blobs.

use crate::{
    auth::{
        parse_basic_challenge, parse_bearer_challenge, resolve_registry_credential,
        token_ttl_from_response, validate_token_realm_for_registry, validate_token_realm_url,
        BasicCredentialCache, CredentialLookupOptions, RegistryCredential, TokenCache,
    },
    error::{OciError, OciResult},
    reference::{validate_sha256_digest, ImageReference},
    sparse::{hex_digest, normalize_sha256_hex, reject_if_symlink, sha256_bytes},
};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use futures_util::StreamExt;
use reqwest::{
    header::{
        HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, LOCATION, USER_AGENT, WWW_AUTHENTICATE,
    },
    redirect::Policy,
    Client, Method, Response, StatusCode, Url,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    io::Write,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Once,
    time::Duration,
};
use tokio::time::timeout;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

const MAX_REDIRECTS: usize = 10;
const MAX_MANIFEST_BYTES: usize = 8 * 1024 * 1024;
const MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;
const MAX_TOKEN_RESPONSE_BYTES: usize = 256 * 1024;
const MANIFEST_ACCEPT: &str = "\
    application/vnd.oci.image.index.v1+json, \
    application/vnd.docker.distribution.manifest.list.v2+json, \
    application/vnd.oci.image.manifest.v1+json, \
    application/vnd.docker.distribution.manifest.v2+json, \
    application/json";

static INIT_CRYPTO_PROVIDER: Once = Once::new();

fn ensure_rustls_provider() {
    INIT_CRYPTO_PROVIDER.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// Target Linux CPU architecture for an OCI image.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlatformArch {
    /// `linux/arm64` (native on Apple Silicon).
    Arm64,
    /// `linux/amd64` (via Rosetta 2 on Apple Silicon).
    Amd64,
}

impl PlatformArch {
    /// Return canonical OCI platform architecture string (`"arm64"` or `"amd64"`).
    #[must_use]
    pub const fn as_oci_arch(self) -> &'static str {
        match self {
            Self::Arm64 => "arm64",
            Self::Amd64 => "amd64",
        }
    }

    /// Parse OCI / Docker `architecture` value.
    #[must_use]
    pub fn from_oci_arch(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "arm64" | "aarch64" => Some(Self::Arm64),
            "amd64" | "x86_64" => Some(Self::Amd64),
            _ => None,
        }
    }
}

/// Extracted OCI runtime configuration (`USER`, `WORKDIR`, `ENV`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct OciRuntimeMetadata {
    /// OCI `USER` (`user`, `uid`, `user:group`, `uid:gid`), if non-empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// OCI `WORKDIR`, if non-empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    /// OCI `ENV` entries formatted as `KEY=VALUE`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<String>,
}

/// Metadata returned by a fast `HEAD` manifest check.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManifestHead {
    /// Content digest reported by the registry (`sha256:<hex>`), when provided.
    pub digest: Option<String>,
    /// Registry `Content-Type` header.
    pub content_type: Option<String>,
}

/// Single descriptor inside an OCI image index / Docker manifest list.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Descriptor {
    /// Descriptor media type.
    #[serde(default)]
    pub media_type: String,
    /// Content digest (`sha256:...`).
    pub digest: String,
    /// Payload size in bytes.
    #[serde(default)]
    pub size: u64,
    /// Optional platform specification (for index entries).
    #[serde(default)]
    pub platform: Option<PlatformSpec>,
    /// Optional annotations (e.g. `org.opencontainers.image.title`).
    #[serde(default)]
    pub annotations: HashMap<String, String>,
}

/// Platform tuple inside an OCI index descriptor.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PlatformSpec {
    /// Operating system (expected `"linux"`).
    #[serde(default)]
    pub os: String,
    /// CPU architecture (`"arm64"`, `"amd64"`, etc.).
    #[serde(default)]
    pub architecture: String,
    /// Optional architecture variant (e.g. `"v8"`).
    #[serde(default)]
    pub variant: Option<String>,
}

/// OCI image index / Docker fat manifest list.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciImageIndex {
    /// Manifests contained in the index.
    #[serde(default)]
    pub manifests: Vec<Descriptor>,
}

/// OCI single-platform image or ORAS artifact manifest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciImageManifest {
    /// Schema version (typically `2`).
    #[serde(default)]
    pub schema_version: u32,
    /// Optional media type.
    #[serde(default)]
    pub media_type: Option<String>,
    /// Optional OCI artifact type.
    #[serde(default)]
    pub artifact_type: Option<String>,
    /// Config descriptor.
    #[serde(default)]
    pub config: Option<Descriptor>,
    /// Ordered layer/artifact descriptors.
    #[serde(default)]
    pub layers: Vec<Descriptor>,
    /// Optional manifest annotations.
    #[serde(default)]
    pub annotations: HashMap<String, String>,
}

/// Parsed top-level manifest response verified against its SHA-256 digest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FetchedManifest {
    /// Multi-arch index / manifest list plus its SHA-256 digest.
    Index {
        /// Digest of raw index bytes (`sha256:...`).
        digest: String,
        /// Parsed index entries.
        index: OciImageIndex,
    },
    /// Single-platform image or artifact manifest plus its SHA-256 digest.
    Manifest {
        /// Digest of raw manifest bytes (`sha256:...`).
        digest: String,
        /// Parsed manifest.
        manifest: Box<OciImageManifest>,
    },
}

impl FetchedManifest {
    /// Content digest (`sha256:...`) of the fetched manifest JSON bytes.
    #[must_use]
    pub fn digest(&self) -> &str {
        match self {
            Self::Index { digest, .. } | Self::Manifest { digest, .. } => digest,
        }
    }
}

/// Resolved single-platform OCI image ready for blob download and ext4 unpacking.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedImageManifest {
    /// Canonical `sha256:...` digest of the top-level tag response (index or manifest).
    pub top_level_digest: String,
    /// Canonical `sha256:...` digest of the selected platform image manifest.
    pub platform_manifest_digest: String,
    /// Selected Linux architecture (`Arm64` or `Amd64`).
    pub architecture: PlatformArch,
    /// Ordered layer descriptors (base to top).
    pub layers: Vec<Descriptor>,
    /// Extracted OCI runtime metadata (`USER`, `WORKDIR`, `ENV`).
    pub oci_config: OciRuntimeMetadata,
}

#[derive(Debug, Deserialize)]
struct ImageConfigBlob {
    #[serde(default)]
    os: String,
    #[serde(default)]
    architecture: String,
    #[serde(default)]
    config: Option<ImageConfigInner>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ImageConfigInner {
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    working_dir: Option<String>,
    #[serde(default)]
    env: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct BearerTokenResponse {
    token: Option<String>,
    access_token: Option<String>,
    expires_in: Option<u64>,
}

/// Default total wall-clock budget for pulling all layers of a single OCI image
/// (`30m`), preventing 128 slow layers from stalling a pull or daemon shutdown for
/// dozens of hours (VULN-23341).
pub const DEFAULT_TOTAL_IMAGE_PULL_TIMEOUT: Duration = Duration::from_mins(30);

/// Configuration for [`OciClient`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OciClientConfig {
    /// Credential discovery settings.
    pub credentials: CredentialLookupOptions,
    /// Permit plaintext `http://` ONLY for localhost registries (test mode).
    pub allow_insecure_localhost: bool,
    /// Timeout for fast `HEAD` manifest checks.
    pub head_timeout: Duration,
    /// Timeout for manifest/config JSON requests and Bearer token exchange.
    pub request_timeout: Duration,
    /// Timeout for streaming large blob downloads.
    pub blob_timeout: Duration,
    /// Aggregate deadline across all manifest and layer download phases of one image pull.
    pub total_pull_timeout: Duration,
}

impl Default for OciClientConfig {
    fn default() -> Self {
        Self {
            credentials: CredentialLookupOptions::default(),
            allow_insecure_localhost: false,
            head_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
            blob_timeout: Duration::from_mins(10),
            total_pull_timeout: DEFAULT_TOTAL_IMAGE_PULL_TIMEOUT,
        }
    }
}

/// Native Rust OCI Distribution v2 client.
#[derive(Debug)]
pub struct OciClient {
    http: Client,
    config: OciClientConfig,
    tokens: TokenCache,
    basic_creds: BasicCredentialCache,
}

impl OciClient {
    /// Construct an [`OciClient`] using system native root CAs and the `ring` TLS provider.
    pub fn new(config: OciClientConfig) -> OciResult<Self> {
        ensure_rustls_provider();
        let http = Client::builder()
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .build()
            .map_err(|err| {
                OciError::Network(format!(
                    "failed to initialize HTTP client: {}",
                    sanitize_reqwest_error(err)
                ))
            })?;
        Ok(Self {
            http,
            config,
            tokens: TokenCache::default(),
            basic_creds: BasicCredentialCache::default(),
        })
    }

    /// Issue a fast `HEAD` manifest request (falling back to `GET` if `405` is returned)
    /// to resolve a mutable tag's current digest without downloading blobs.
    pub async fn head_manifest(&self, reference: &ImageReference) -> OciResult<ManifestHead> {
        let url = self.manifest_url(reference)?;
        let headers = manifest_accept_headers()?;
        let response = self
            .send_with_auth_and_timeout(
                Method::HEAD,
                url.clone(),
                headers.clone(),
                reference.registry(),
                self.config.head_timeout,
            )
            .await?;

        if response.status() == StatusCode::METHOD_NOT_ALLOWED {
            let get_response = self
                .send_with_auth_and_timeout(
                    Method::GET,
                    url,
                    headers,
                    reference.registry(),
                    self.config.head_timeout,
                )
                .await?;
            return self.extract_head_response(reference, get_response).await;
        }

        self.extract_head_response(reference, response).await
    }

    async fn extract_head_response(
        &self,
        reference: &ImageReference,
        response: Response,
    ) -> OciResult<ManifestHead> {
        let status = response.status();
        if status == StatusCode::NOT_FOUND {
            return Err(OciError::NotFound(reference.to_string()));
        }
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return Err(OciError::Unauthorized {
                registry: reference.registry().to_string(),
                detail: format!("HTTP {}", status.as_u16()),
            });
        }
        if !status.is_success() {
            return Err(OciError::HttpStatus {
                status: status.as_u16(),
                url: sanitize_url(response.url()),
                detail: format!("manifest HEAD returned HTTP {}", status.as_u16()),
            });
        }
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let header_digest = response
            .headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
            .and_then(|raw| validate_sha256_digest(raw.trim()).ok());
        let digest = if header_digest.is_some() {
            header_digest
        } else if response
            .content_length()
            .is_some_and(|n| n > 0 && n <= MAX_MANIFEST_BYTES as u64)
        {
            let body = read_bounded_bytes(
                response,
                MAX_MANIFEST_BYTES,
                "manifest",
                self.config.head_timeout,
            )
            .await?;
            Some(format!("sha256:{}", sha256_bytes(&body)))
        } else {
            None
        };
        Ok(ManifestHead {
            digest,
            content_type,
        })
    }

    /// Fetch and SHA-256-verify the manifest (or image index) for `reference`.
    pub async fn fetch_manifest(&self, reference: &ImageReference) -> OciResult<FetchedManifest> {
        let url = self.manifest_url(reference)?;
        let headers = manifest_accept_headers()?;
        let response = self
            .send_with_auth_and_timeout(
                Method::GET,
                url,
                headers,
                reference.registry(),
                self.config.request_timeout,
            )
            .await?;

        let status = response.status();
        if status == StatusCode::NOT_FOUND {
            return Err(OciError::NotFound(reference.to_string()));
        }
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return Err(OciError::Unauthorized {
                registry: reference.registry().to_string(),
                detail: format!("HTTP {}", status.as_u16()),
            });
        }
        if !status.is_success() {
            return Err(OciError::HttpStatus {
                status: status.as_u16(),
                url: sanitize_url(response.url()),
                detail: "manifest fetch failed".to_string(),
            });
        }

        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let bytes = read_bounded_bytes(
            response,
            MAX_MANIFEST_BYTES,
            "manifest",
            self.config.request_timeout,
        )
        .await?;
        let computed_digest = format!("sha256:{}", sha256_bytes(&bytes));
        if let Some(expected) = reference.digest() {
            if computed_digest != expected {
                return Err(OciError::DigestMismatch(format!(
                    "manifest for {reference} computed {computed_digest}, expected {expected}"
                )));
            }
        }

        if is_index_content_type(&content_type) {
            let index: OciImageIndex = serde_json::from_slice(&bytes).map_err(|err| {
                OciError::InvalidManifest(format!("parse image index for {reference}: {err}"))
            })?;
            return Ok(FetchedManifest::Index {
                digest: computed_digest,
                index,
            });
        }

        if let Ok(manifest) = serde_json::from_slice::<OciImageManifest>(&bytes) {
            if !manifest.layers.is_empty() || manifest.config.is_some() {
                return Ok(FetchedManifest::Manifest {
                    digest: computed_digest,
                    manifest: Box::new(manifest),
                });
            }
        }

        if let Ok(index) = serde_json::from_slice::<OciImageIndex>(&bytes) {
            if !index.manifests.is_empty() {
                return Ok(FetchedManifest::Index {
                    digest: computed_digest,
                    index,
                });
            }
        }

        let manifest: OciImageManifest = serde_json::from_slice(&bytes).map_err(|err| {
            OciError::InvalidManifest(format!("parse image manifest for {reference}: {err}"))
        })?;
        Ok(FetchedManifest::Manifest {
            digest: computed_digest,
            manifest: Box::new(manifest),
        })
    }

    /// Resolve a tag or digest reference to a single-platform Linux manifest and
    /// extract its OCI runtime config (`USER`, `WORKDIR`, `ENV`).
    pub async fn resolve_image_manifest(
        &self,
        reference: &ImageReference,
        preferred_arch: PlatformArch,
        allow_amd64_fallback: bool,
    ) -> OciResult<ResolvedImageManifest> {
        let fetched = self.fetch_manifest(reference).await?;
        let top_level_digest = fetched.digest().to_string();

        let (platform_manifest_digest, manifest, chosen_index_arch) = match fetched {
            FetchedManifest::Index { index, .. } => {
                let (selected_desc, selected_arch) = select_platform_descriptor(
                    &index,
                    reference,
                    preferred_arch,
                    allow_amd64_fallback,
                )?;
                let child_ref = reference.with_digest(&selected_desc.digest)?;
                let child_manifest = match self.fetch_manifest(&child_ref).await? {
                    FetchedManifest::Manifest { manifest, .. } => *manifest,
                    FetchedManifest::Index { .. } => {
                        return Err(OciError::InvalidManifest(format!(
                            "nested OCI index at {} is unsupported",
                            selected_desc.digest
                        )));
                    }
                };
                (
                    child_ref.api_reference().to_string(),
                    child_manifest,
                    Some(selected_arch),
                )
            }
            FetchedManifest::Manifest { digest, manifest } => (digest, *manifest, None),
        };

        let config_desc = manifest.config.as_ref().ok_or_else(|| {
            OciError::InvalidManifest(format!(
                "image manifest {platform_manifest_digest} has no config descriptor"
            ))
        })?;
        let config_digest = validate_sha256_digest(&config_desc.digest)?;
        let config_bytes = self
            .fetch_bytes(reference, &config_digest, MAX_CONFIG_BYTES)
            .await?;
        let config_blob: ImageConfigBlob =
            serde_json::from_slice(&config_bytes).map_err(|err| {
                OciError::InvalidManifest(format!(
                    "parse OCI config blob {config_digest} for {reference}: {err}"
                ))
            })?;

        if !config_blob.os.is_empty() && !config_blob.os.eq_ignore_ascii_case("linux") {
            return Err(OciError::PlatformNotFound {
                reference: reference.to_string(),
                detail: format!("image OS is {:?}, expected \"linux\"", config_blob.os),
            });
        }

        let actual_arch = if config_blob.architecture.trim().is_empty() {
            chosen_index_arch
        } else {
            PlatformArch::from_oci_arch(&config_blob.architecture)
        }
        .ok_or_else(|| OciError::PlatformNotFound {
            reference: reference.to_string(),
            detail: format!(
                "unsupported image architecture {:?}",
                config_blob.architecture
            ),
        })?;

        if !architecture_matches(actual_arch, preferred_arch, allow_amd64_fallback) {
            return Err(OciError::PlatformNotFound {
                reference: reference.to_string(),
                detail: format!(
                    "requested {} but image only provides {}",
                    preferred_arch.as_oci_arch(),
                    actual_arch.as_oci_arch()
                ),
            });
        }

        for layer in &manifest.layers {
            let _ = validate_sha256_digest(&layer.digest)?;
        }

        let oci_config = extract_runtime_metadata(config_blob.config.as_ref());

        Ok(ResolvedImageManifest {
            top_level_digest,
            platform_manifest_digest,
            architecture: actual_arch,
            layers: manifest.layers,
            oci_config,
        })
    }

    /// Fetch a small blob (such as an OCI image config or ORAS JSON manifest) into memory,
    /// verifying its SHA-256 digest and size ceiling.
    pub async fn fetch_bytes(
        &self,
        reference: &ImageReference,
        digest: &str,
        max_bytes: u64,
    ) -> OciResult<Vec<u8>> {
        let digest = validate_sha256_digest(digest)?;
        let response = self.open_blob_stream(reference, &digest).await?;
        let limit = usize::try_from(max_bytes).unwrap_or(usize::MAX);
        let bytes =
            read_bounded_bytes(response, limit, &digest, self.config.request_timeout).await?;
        verify_bytes_digest(&bytes, &digest)?;
        Ok(bytes)
    }

    /// Stream an OCI blob (`sha256:...`) to a `0600` temp file in `dest.parent()`, verify
    /// its SHA-256 digest while streaming, and atomically rename into `dest`.
    pub async fn download_blob_to_file(
        &self,
        reference: &ImageReference,
        digest: &str,
        dest: &Path,
        max_bytes: u64,
    ) -> OciResult<u64> {
        let digest = validate_sha256_digest(digest)?;
        let expected_hex = normalize_sha256_hex(&digest)?;
        prepare_download_destination(dest)?;
        let response = self.open_blob_stream(reference, &digest).await?;
        self.stream_verified_response_to_file(
            response,
            &format!("blob {digest}"),
            &expected_hex,
            None,
            dest,
            max_bytes,
        )
        .await
    }

    /// Download a SHA-256-pinned HTTPS artifact (such as a public GitHub Release asset)
    /// anonymously without sending credentials, verifying size and SHA-256 while streaming,
    /// and atomically persisting it into `dest`.
    pub async fn download_url_to_file(
        &self,
        url: &Url,
        expected_sha256_hex: &str,
        expected_size: Option<u64>,
        dest: &Path,
        max_bytes: u64,
    ) -> OciResult<u64> {
        validate_redirect_scheme(url, self.config.allow_insecure_localhost)?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err(OciError::InvalidReference(format!(
                "refusing artifact URL with embedded credentials: {}",
                sanitize_url(url)
            )));
        }
        let digest = if expected_sha256_hex.starts_with("sha256:") {
            validate_sha256_digest(expected_sha256_hex)?
        } else {
            validate_sha256_digest(&format!("sha256:{expected_sha256_hex}"))?
        };
        let expected_hex = normalize_sha256_hex(&digest)?;
        prepare_download_destination(dest)?;

        let display_url = sanitize_url(url);
        let response = timeout(
            self.config.blob_timeout,
            self.send_following_redirects(Method::GET, url.clone(), HeaderMap::new(), None),
        )
        .await
        .map_err(|_| OciError::Network(format!("timed out requesting {display_url}")))??;

        let status = response.status();
        if status == StatusCode::NOT_FOUND {
            return Err(OciError::NotFound(display_url));
        }
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return Err(OciError::Unauthorized {
                registry: url.host_str().unwrap_or("https").to_string(),
                detail: format!("HTTP {} fetching {display_url}", status.as_u16()),
            });
        }
        if !status.is_success() {
            return Err(OciError::HttpStatus {
                status: status.as_u16(),
                url: sanitize_url(response.url()),
                detail: format!("artifact download failed for {display_url}"),
            });
        }

        self.stream_verified_response_to_file(
            response,
            &display_url,
            &expected_hex,
            expected_size,
            dest,
            max_bytes,
        )
        .await
    }

    async fn stream_verified_response_to_file(
        &self,
        response: Response,
        label: &str,
        expected_hex: &str,
        expected_size: Option<u64>,
        dest: &Path,
        max_bytes: u64,
    ) -> OciResult<u64> {
        let parent = prepare_download_destination(dest)?;

        if let Some(len) = response.content_length() {
            if len > max_bytes {
                return Err(OciError::DigestMismatch(format!(
                    "{label} content-length {len} exceeds max limit {max_bytes}"
                )));
            }
            if let Some(expected_len) = expected_size {
                if len != expected_len {
                    return Err(OciError::DigestMismatch(format!(
                        "{label} content-length {len} differed from expected size {expected_len}"
                    )));
                }
            }
        }

        let mut temp = tempfile::Builder::new()
            .prefix(".tmp-blob-")
            .tempfile_in(parent)?;
        #[cfg(unix)]
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;

        let mut hasher = Sha256::new();
        let mut written = 0_u64;
        let mut stream = response.bytes_stream();
        let deadline = self.config.blob_timeout;

        timeout(deadline, async {
            while let Some(chunk_res) = stream.next().await {
                let chunk = chunk_res.map_err(|err| {
                    OciError::Network(format!(
                        "download stream error for {label}: {}",
                        sanitize_reqwest_error(err)
                    ))
                })?;
                let next = written
                    .checked_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX))
                    .ok_or_else(|| OciError::DigestMismatch("blob byte count overflow".into()))?;
                if next > max_bytes {
                    return Err(OciError::DigestMismatch(format!(
                        "{label} exceeded max limit {max_bytes} bytes"
                    )));
                }
                if let Some(expected_len) = expected_size {
                    if next > expected_len {
                        return Err(OciError::DigestMismatch(format!(
                            "{label} exceeded expected size {expected_len} bytes"
                        )));
                    }
                }
                hasher.update(&chunk);
                temp.as_file_mut().write_all(&chunk)?;
                written = next;
            }
            Ok::<_, OciError>(())
        })
        .await
        .map_err(|_| OciError::Network(format!("timed out downloading {label}")))??;

        if let Some(expected_len) = expected_size {
            if written != expected_len {
                return Err(OciError::DigestMismatch(format!(
                    "{label} downloaded {written} bytes, expected {expected_len}"
                )));
            }
        }

        let actual_hex = hex_digest(hasher.finalize().as_slice());
        if actual_hex != expected_hex {
            return Err(OciError::DigestMismatch(format!(
                "{label} computed sha256:{actual_hex}, expected sha256:{expected_hex}"
            )));
        }

        temp.as_file().sync_all()?;
        temp.persist(dest).map_err(|err| OciError::Io(err.error))?;
        Ok(written)
    }

    async fn open_blob_stream(
        &self,
        reference: &ImageReference,
        digest: &str,
    ) -> OciResult<Response> {
        let url = self.blob_url(reference, digest)?;
        let response = self
            .send_with_auth_and_timeout(
                Method::GET,
                url,
                HeaderMap::new(),
                reference.registry(),
                self.config.blob_timeout,
            )
            .await?;

        let status = response.status();
        if status == StatusCode::NOT_FOUND {
            return Err(OciError::NotFound(format!("{reference} blob {digest}")));
        }
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return Err(OciError::Unauthorized {
                registry: reference.registry().to_string(),
                detail: format!("HTTP {} fetching blob {digest}", status.as_u16()),
            });
        }
        if !status.is_success() {
            return Err(OciError::HttpStatus {
                status: status.as_u16(),
                url: sanitize_url(response.url()),
                detail: format!("blob download failed for {digest}"),
            });
        }
        Ok(response)
    }

    fn base_scheme(&self, reference: &ImageReference) -> &'static str {
        if self.config.allow_insecure_localhost && reference.is_localhost() {
            "http"
        } else {
            "https"
        }
    }

    fn manifest_url(&self, reference: &ImageReference) -> OciResult<Url> {
        let scheme = self.base_scheme(reference);
        let raw = format!(
            "{scheme}://{}/v2/{}/manifests/{}",
            reference.registry(),
            reference.repository(),
            reference.api_reference()
        );
        Url::parse(&raw)
            .map_err(|err| OciError::InvalidReference(format!("invalid manifest URL: {err}")))
    }

    fn blob_url(&self, reference: &ImageReference, digest: &str) -> OciResult<Url> {
        let scheme = self.base_scheme(reference);
        let raw = format!(
            "{scheme}://{}/v2/{}/blobs/{digest}",
            reference.registry(),
            reference.repository()
        );
        Url::parse(&raw)
            .map_err(|err| OciError::InvalidReference(format!("invalid blob URL: {err}")))
    }

    async fn send_with_auth_and_timeout(
        &self,
        method: Method,
        url: Url,
        headers: HeaderMap,
        registry: &str,
        timeout_dur: Duration,
    ) -> OciResult<Response> {
        timeout(
            timeout_dur,
            self.send_with_auth(method, url, headers, registry),
        )
        .await
        .map_err(|_| OciError::Network(format!("OCI registry request to {registry} timed out")))?
    }

    async fn send_with_auth(
        &self,
        method: Method,
        url: Url,
        headers: HeaderMap,
        registry: &str,
    ) -> OciResult<Response> {
        let response = self
            .send_following_redirects(method.clone(), url.clone(), headers.clone(), None)
            .await?;

        if response.status() != StatusCode::UNAUTHORIZED {
            return Ok(response);
        }
        if url_origin_key(response.url()) != url_origin_key(&url) {
            return Err(OciError::Unauthorized {
                registry: response.url().host_str().unwrap_or(registry).to_string(),
                detail: "refusing credential exchange for 401 after cross-origin redirect"
                    .to_string(),
            });
        }

        let www_auth_headers: Vec<String> = response
            .headers()
            .get_all(WWW_AUTHENTICATE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(str::to_string)
            .collect();
        if www_auth_headers.is_empty() {
            return Ok(response);
        }

        if let Some(challenge) = www_auth_headers
            .iter()
            .find_map(|raw| parse_bearer_challenge(raw))
        {
            let cache_key = (
                registry.to_ascii_lowercase(),
                challenge.realm.clone(),
                challenge.service.clone().unwrap_or_default(),
                challenge.scope.clone().unwrap_or_default(),
            );
            let bearer = if let Some(cached) = self.tokens.get(&cache_key).await {
                cached
            } else {
                let cred = resolve_registry_credential(registry, &self.config.credentials).await;
                let fetched = self
                    .fetch_bearer_token(&challenge, &url, registry, cred.as_ref())
                    .await?;
                self.tokens
                    .insert(cache_key, fetched.token.clone(), fetched.ttl)
                    .await;
                fetched.token
            };

            let auth_val = HeaderValue::from_str(&format!("Bearer {bearer}")).map_err(|err| {
                OciError::Unauthorized {
                    registry: registry.to_string(),
                    detail: format!("invalid bearer token characters: {err}"),
                }
            })?;
            return self
                .send_following_redirects(method, url, headers, Some(auth_val))
                .await;
        }

        if www_auth_headers
            .iter()
            .any(|raw| parse_basic_challenge(raw))
        {
            return self
                .retry_with_basic_auth(method, url, headers, registry, response)
                .await;
        }

        Ok(response)
    }

    async fn retry_with_basic_auth(
        &self,
        method: Method,
        url: Url,
        headers: HeaderMap,
        registry: &str,
        initial_401: Response,
    ) -> OciResult<Response> {
        let registry_key = registry.to_ascii_lowercase();
        let cached = self.basic_creds.get(&registry_key).await;
        let (cred, from_cache) = if let Some(cred) = cached {
            (cred, true)
        } else {
            let Some(cred) = resolve_registry_credential(registry, &self.config.credentials).await
            else {
                return Ok(initial_401);
            };
            (cred, false)
        };

        let auth_val = encode_basic_auth_header(&cred, registry)?;
        let retried = self
            .send_following_redirects(method.clone(), url.clone(), headers.clone(), Some(auth_val))
            .await?;

        if retried.status() != StatusCode::UNAUTHORIZED {
            if !from_cache {
                self.basic_creds.insert(registry_key, cred).await;
            }
            return Ok(retried);
        }

        if from_cache {
            self.basic_creds.remove(&registry_key).await;
            if let Some(fresh) =
                resolve_registry_credential(registry, &self.config.credentials).await
            {
                if fresh != cred {
                    let fresh_auth = encode_basic_auth_header(&fresh, registry)?;
                    let second = self
                        .send_following_redirects(method, url, headers, Some(fresh_auth))
                        .await?;
                    if second.status() != StatusCode::UNAUTHORIZED {
                        self.basic_creds.insert(registry_key, fresh).await;
                    }
                    return Ok(second);
                }
            }
        }

        Ok(retried)
    }

    async fn fetch_bearer_token(
        &self,
        challenge: &crate::auth::BearerChallenge,
        registry_url: &Url,
        registry: &str,
        cred: Option<&RegistryCredential>,
    ) -> OciResult<IssuedToken> {
        let mut realm_url =
            validate_token_realm_url(&challenge.realm, self.config.allow_insecure_localhost)?;
        validate_token_realm_for_registry(&realm_url, registry_url, registry)?;
        {
            let mut pairs = realm_url.query_pairs_mut();
            if let Some(service) = &challenge.service {
                pairs.append_pair("service", service);
            }
            if let Some(scope) = &challenge.scope {
                pairs.append_pair("scope", scope);
            }
        }

        let mut req = self
            .http
            .get(realm_url.clone())
            .header(USER_AGENT, "guest-sandbox-oci/0.1");
        if let Some(cred) = cred {
            req = req.basic_auth(&cred.username, Some(&cred.secret));
        }

        let resp = req.send().await.map_err(|err| {
            OciError::Network(format!(
                "token endpoint request failed: {}",
                sanitize_reqwest_error(err)
            ))
        })?;
        let status = resp.status();
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return Err(OciError::Unauthorized {
                registry: realm_url.host_str().unwrap_or("registry").to_string(),
                detail: format!("token endpoint returned HTTP {}", status.as_u16()),
            });
        }
        if !status.is_success() {
            return Err(OciError::HttpStatus {
                status: status.as_u16(),
                url: sanitize_url(&realm_url),
                detail: "bearer token exchange failed".to_string(),
            });
        }
        let body = read_bounded_bytes(
            resp,
            MAX_TOKEN_RESPONSE_BYTES,
            "bearer token",
            self.config.request_timeout,
        )
        .await?;
        let parsed: BearerTokenResponse = serde_json::from_slice(&body).map_err(|err| {
            OciError::InvalidManifest(format!("invalid bearer token JSON response: {err}"))
        })?;
        let token = parsed
            .token
            .or(parsed.access_token)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                OciError::InvalidManifest("bearer token response did not include a token".into())
            })?;
        Ok(IssuedToken {
            token,
            ttl: token_ttl_from_response(parsed.expires_in),
        })
    }

    async fn send_following_redirects(
        &self,
        method: Method,
        mut current_url: Url,
        headers: HeaderMap,
        mut auth_header: Option<HeaderValue>,
    ) -> OciResult<Response> {
        let initial_addrs = resolve_url_addrs(&current_url).await?;
        // Treat the initial registry as public if ANY resolved address is public so a
        // malicious public registry cannot disable the public->private redirect guard
        // by advertising an unused RFC 1918 / private A-record alongside its public IP.
        let mut initial_is_public = addresses_include_public(&initial_addrs);
        let mut current_addrs = initial_addrs;

        for hop in 0..=MAX_REDIRECTS {
            let hop_client = build_pinned_hop_client(&current_url, &current_addrs)?;
            let mut req = hop_client
                .request(method.clone(), current_url.clone())
                .header(USER_AGENT, "guest-sandbox-oci/0.1")
                .headers(headers.clone());
            if let Some(auth) = &auth_header {
                req = req.header(AUTHORIZATION, auth.clone());
            }

            let resp = req.send().await.map_err(|err| {
                OciError::Network(format!(
                    "HTTP request failed: {}",
                    sanitize_reqwest_error(err)
                ))
            })?;
            if hop == 0 {
                if let Some(remote) = resp.remote_addr() {
                    if !is_non_public_ip(remote.ip()) {
                        initial_is_public = true;
                    }
                }
            }
            if !resp.status().is_redirection() {
                return Ok(resp);
            }

            let Some(location) = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok()) else {
                return Ok(resp);
            };
            let next_url = current_url.join(location).map_err(|err| {
                OciError::Network(format!("invalid redirect Location header: {err}"))
            })?;
            validate_redirect_scheme(&next_url, self.config.allow_insecure_localhost)?;

            let next_addrs = resolve_url_addrs(&next_url).await?;
            validate_redirect_addrs(&next_url, &next_addrs, initial_is_public)?;

            // Strip Authorization whenever redirecting across scheme/host/port (CDN mirrors, S3, Azure).
            if url_origin_key(&next_url) != url_origin_key(&current_url) {
                auth_header = None;
            }
            current_url = next_url;
            current_addrs = next_addrs;
        }
        Err(OciError::Network(format!(
            "exceeded max redirect limit ({MAX_REDIRECTS})"
        )))
    }
}

struct IssuedToken {
    token: String,
    ttl: Duration,
}

fn encode_basic_auth_header(cred: &RegistryCredential, registry: &str) -> OciResult<HeaderValue> {
    if cred.username.contains(':')
        || cred.username.chars().any(char::is_control)
        || cred.secret.chars().any(char::is_control)
    {
        return Err(OciError::Unauthorized {
            registry: registry.to_string(),
            detail: "registry credential contains invalid characters".to_string(),
        });
    }
    let encoded = BASE64_STANDARD.encode(format!("{}:{}", cred.username, cred.secret));
    HeaderValue::from_str(&format!("Basic {encoded}")).map_err(|err| OciError::Unauthorized {
        registry: registry.to_string(),
        detail: format!("invalid basic auth header characters: {err}"),
    })
}

fn manifest_accept_headers() -> OciResult<HeaderMap> {
    let mut headers = HeaderMap::new();
    headers.insert(
        ACCEPT,
        HeaderValue::from_str(MANIFEST_ACCEPT)
            .map_err(|err| OciError::InvalidManifest(err.to_string()))?,
    );
    Ok(headers)
}

fn is_index_content_type(content_type: &str) -> bool {
    let media_type = content_type.split(';').next().unwrap_or_default().trim();
    media_type == "application/vnd.oci.image.index.v1+json"
        || media_type == "application/vnd.docker.distribution.manifest.list.v2+json"
}

fn architecture_matches(
    actual: PlatformArch,
    preferred: PlatformArch,
    allow_amd64_fallback: bool,
) -> bool {
    if actual == preferred {
        return true;
    }
    preferred == PlatformArch::Arm64 && allow_amd64_fallback && actual == PlatformArch::Amd64
}

fn select_platform_descriptor<'a>(
    index: &'a OciImageIndex,
    reference: &ImageReference,
    preferred_arch: PlatformArch,
    allow_amd64_fallback: bool,
) -> OciResult<(&'a Descriptor, PlatformArch)> {
    let candidates_for = |target_arch: PlatformArch| {
        index.manifests.iter().filter(move |desc| {
            let Some(platform) = desc.platform.as_ref() else {
                return false;
            };
            platform.os.eq_ignore_ascii_case("linux")
                && PlatformArch::from_oci_arch(&platform.architecture) == Some(target_arch)
                && !desc.annotations.contains_key("vnd.docker.reference.type")
        })
    };

    if let Some(best) = candidates_for(preferred_arch).max_by_key(|desc| {
        let variant = desc
            .platform
            .as_ref()
            .and_then(|p| p.variant.as_deref())
            .unwrap_or_default();
        u8::from(variant.is_empty() || variant.eq_ignore_ascii_case("v8"))
    }) {
        return Ok((best, preferred_arch));
    }

    if preferred_arch == PlatformArch::Arm64 && allow_amd64_fallback {
        if let Some(amd64) = candidates_for(PlatformArch::Amd64).next() {
            return Ok((amd64, PlatformArch::Amd64));
        }
    }

    let available: Vec<String> = index
        .manifests
        .iter()
        .filter_map(|desc| {
            desc.platform
                .as_ref()
                .filter(|p| !p.os.is_empty() && p.os != "unknown")
                .map(|p| format!("{}/{}", p.os, p.architecture))
        })
        .collect();
    Err(OciError::PlatformNotFound {
        reference: reference.to_string(),
        detail: if available.is_empty() {
            format!(
                "no linux/{} manifest in index",
                preferred_arch.as_oci_arch()
            )
        } else {
            format!(
                "wanted linux/{}, available platforms: {}",
                preferred_arch.as_oci_arch(),
                available.join(", ")
            )
        },
    })
}

fn extract_runtime_metadata(inner: Option<&ImageConfigInner>) -> OciRuntimeMetadata {
    let Some(inner) = inner else {
        return OciRuntimeMetadata::default();
    };
    OciRuntimeMetadata {
        user: inner
            .user
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        working_dir: inner
            .working_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        env: inner.env.clone().unwrap_or_default(),
    }
}

async fn read_bounded_bytes(
    response: Response,
    max_bytes: usize,
    label: &str,
    deadline: Duration,
) -> OciResult<Vec<u8>> {
    if let Some(len) = response.content_length() {
        if len > max_bytes as u64 {
            return Err(OciError::DigestMismatch(format!(
                "{label} content-length {len} exceeds limit {max_bytes}"
            )));
        }
    }
    timeout(deadline, async {
        let mut out = Vec::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.map_err(|err| {
                OciError::Network(format!(
                    "stream read error for {label}: {}",
                    sanitize_reqwest_error(err)
                ))
            })?;
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(OciError::DigestMismatch(format!(
                    "{label} exceeded max size {max_bytes}"
                )));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    })
    .await
    .map_err(|_| OciError::Network(format!("timed out reading {label} body")))?
}

fn prepare_download_destination(dest: &Path) -> OciResult<&Path> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            OciError::Io(std::io::Error::other(
                "download destination has no parent directory",
            ))
        })?;
    fs::create_dir_all(parent)?;
    reject_if_symlink(dest)?;
    Ok(parent)
}

fn verify_bytes_digest(bytes: &[u8], expected: &str) -> OciResult<()> {
    let computed = format!("sha256:{}", sha256_bytes(bytes));
    if computed != expected {
        return Err(OciError::DigestMismatch(format!(
            "payload computed {computed}, expected {expected}"
        )));
    }
    Ok(())
}

fn validate_redirect_scheme(url: &Url, allow_insecure_localhost: bool) -> OciResult<()> {
    match url.scheme() {
        "https" => Ok(()),
        "http" if allow_insecure_localhost && is_localhost_url(url) => Ok(()),
        scheme => Err(OciError::Network(format!(
            "refusing redirect over insecure scheme {scheme:?}"
        ))),
    }
}

/// Build an isolated per-hop `reqwest::Client` pinned exclusively to `addrs` for
/// `url`'s host so concurrent requests for the same hostname never share mutable
/// DNS pins and DNS rebinding cannot occur between validation and TCP connect,
/// while preserving the original hostname for TLS SNI and certificate verification.
fn build_pinned_hop_client(url: &Url, addrs: &[SocketAddr]) -> OciResult<Client> {
    let mut builder = Client::builder()
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(10));
    if let Some(host) = url_lookup_host(url) {
        if host.parse::<IpAddr>().is_err() {
            builder = builder.resolve_to_addrs(&host, addrs);
        }
    }
    builder.build().map_err(|err| {
        OciError::Network(format!(
            "failed to initialize pinned HTTP client: {}",
            sanitize_reqwest_error(err)
        ))
    })
}

fn url_lookup_host(url: &Url) -> Option<String> {
    let raw = url.host_str()?;
    Some(
        raw.trim_start_matches('[')
            .trim_end_matches(']')
            .to_string(),
    )
}

async fn resolve_url_addrs(url: &Url) -> OciResult<Vec<SocketAddr>> {
    let host = url_lookup_host(url)
        .filter(|h| !h.is_empty())
        .ok_or_else(|| OciError::Network("OCI URL is missing host".to_string()))?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| OciError::Network("OCI URL is missing port".to_string()))?;

    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|err| OciError::Network(format!("DNS lookup failed for {host}: {err}")))?
        .collect();
    if addrs.is_empty() {
        return Err(OciError::Network(format!(
            "DNS lookup returned no addresses for {host}"
        )));
    }
    Ok(addrs)
}

const fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

const fn is_always_blocked_redirect_ip(ip: IpAddr) -> bool {
    match unmap_ip(ip) {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            // Unspecified (`0.0.0.0/8`), link-local / cloud metadata (`169.254.0.0/16`),
            // multicast (`224.0.0.0/4`), reserved / broadcast (`240.0.0.0/4`).
            a == 0 || (a == 169 && b == 254) || a >= 224
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_unspecified() || v6.is_multicast() || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

const fn is_non_public_ip(ip: IpAddr) -> bool {
    if is_always_blocked_redirect_ip(ip) {
        return true;
    }
    match unmap_ip(ip) {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            // RFC 1918, loopback, CGNAT (`100.64.0.0/10`), benchmarking (`198.18.0.0/15`),
            // IETF protocol assignments (`192.0.0.0/24`), TEST-NET ranges.
            a == 10
                || a == 127
                || (a == 100 && matches!(b, 64..=127))
                || (a == 172 && matches!(b, 16..=31))
                || (a == 192 && b == 168)
                || (a == 198 && (b == 18 || b == 19))
                || (a == 192 && b == 0 && (c == 0 || c == 2))
                || (a == 198 && b == 51 && c == 100)
                || (a == 203 && b == 0 && c == 113)
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            v6.is_loopback()
                || (seg[0] & 0xfe00) == 0xfc00 // Unique local (`fc00::/7`)
                || (seg[0] & 0xffc0) == 0xfec0 // Deprecated site-local (`fec0::/10`)
                || (seg[0] == 0x2001 && seg[1] == 0x0db8) // Documentation (`2001:db8::/32`)
                || (seg[0] == 0x0064 && seg[1] == 0xff9b) // NAT64 (`64:ff9b::/96`)
        }
    }
}

fn addresses_include_public(addrs: &[SocketAddr]) -> bool {
    addrs.iter().any(|sa| !is_non_public_ip(sa.ip()))
}

fn validate_redirect_addrs(
    next_url: &Url,
    addrs: &[SocketAddr],
    initial_is_public: bool,
) -> OciResult<()> {
    for sa in addrs {
        let ip = unmap_ip(sa.ip());
        if is_always_blocked_redirect_ip(ip) {
            return Err(OciError::Network(format!(
                "refusing OCI redirect to link-local/reserved address {} ({})",
                ip,
                sanitize_url(next_url)
            )));
        }
        if initial_is_public && is_non_public_ip(ip) {
            return Err(OciError::Network(format!(
                "refusing OCI redirect from public registry to non-public address {} ({})",
                ip,
                sanitize_url(next_url)
            )));
        }
    }
    Ok(())
}

fn is_localhost_url(url: &Url) -> bool {
    let host = url.host_str().unwrap_or_default();
    host.eq_ignore_ascii_case("localhost")
        || host == "127.0.0.1"
        || host == "[::1]"
        || host == "::1"
}

fn url_origin_key(url: &Url) -> (&str, &str, Option<u16>) {
    (
        url.scheme(),
        url.host_str().unwrap_or_default(),
        url.port_or_known_default(),
    )
}

fn sanitize_url(url: &Url) -> String {
    format!(
        "{}://{}{}",
        url.scheme(),
        url.host_str().unwrap_or_default(),
        url.path()
    )
}

fn sanitize_reqwest_error(err: reqwest::Error) -> String {
    err.without_url().to_string()
}

/// Inspect ORAS layer descriptors to find the descriptor matching either the exact
/// `org.opencontainers.image.title` annotation OR a unique media type.
#[must_use]
pub fn find_artifact_descriptor<'a>(
    manifest: &'a OciImageManifest,
    expected_title: &str,
    expected_media_type: &str,
) -> Option<&'a Descriptor> {
    if let Some(by_title) = manifest.layers.iter().find(|layer| {
        layer
            .annotations
            .get("org.opencontainers.image.title")
            .is_some_and(|title| title == expected_title)
    }) {
        return Some(by_title);
    }
    let matches: Vec<&Descriptor> = manifest
        .layers
        .iter()
        .filter(|layer| layer.media_type == expected_media_type)
        .collect();
    if matches.len() == 1 {
        Some(matches[0])
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        extract::{Path as AxumPath, Query, State},
        http::HeaderMap as AxumHeaders,
        response::Response as AxumResponse,
        routing::get,
        Router,
    };
    use std::{
        path::PathBuf,
        sync::{
            atomic::{AtomicBool, AtomicUsize, Ordering},
            Arc, Mutex,
        },
    };

    #[derive(Clone)]
    struct MockRegistry {
        index_json: Vec<u8>,
        index_digest: String,
        arm64_manifest_json: Vec<u8>,
        arm64_manifest_digest: String,
        arm64_config_json: Vec<u8>,
        arm64_config_digest: String,
        amd64_manifest_json: Vec<u8>,
        amd64_manifest_digest: String,
        amd64_config_json: Vec<u8>,
        amd64_config_digest: String,
        blob_bytes: Vec<u8>,
        blob_digest: String,
        mirror_base_url: Arc<Mutex<String>>,
        mirror_saw_auth: Arc<AtomicBool>,
        require_auth: bool,
        token_requests: Arc<AtomicUsize>,
        steal_requests: Arc<AtomicUsize>,
    }

    fn build_mock_registry(include_arm64: bool, require_auth: bool) -> MockRegistry {
        let blob_bytes = b"layer-tar-payload-data".to_vec();
        let blob_digest = format!("sha256:{}", sha256_bytes(&blob_bytes));

        let arm64_config_json = serde_json::to_vec(&serde_json::json!({
            "os": "linux",
            "architecture": "arm64",
            "config": {
                "User": "appuser",
                "WorkingDir": "/srv/app",
                "Env": ["PATH=/usr/local/bin:/bin", "APP_ENV=prod"]
            }
        }))
        .unwrap();
        let arm64_config_digest = format!("sha256:{}", sha256_bytes(&arm64_config_json));
        let arm64_manifest_json = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": arm64_config_digest,
                "size": arm64_config_json.len()
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": blob_digest,
                "size": blob_bytes.len()
            }]
        }))
        .unwrap();
        let arm64_manifest_digest = format!("sha256:{}", sha256_bytes(&arm64_manifest_json));

        let amd64_config_json = serde_json::to_vec(&serde_json::json!({
            "os": "linux",
            "architecture": "amd64",
            "config": {
                "WorkingDir": "/amd64-work"
            }
        }))
        .unwrap();
        let amd64_config_digest = format!("sha256:{}", sha256_bytes(&amd64_config_json));
        let amd64_manifest_json = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": amd64_config_digest,
                "size": amd64_config_json.len()
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": blob_digest,
                "size": blob_bytes.len()
            }]
        }))
        .unwrap();
        let amd64_manifest_digest = format!("sha256:{}", sha256_bytes(&amd64_manifest_json));

        let mut manifests = vec![serde_json::json!({
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": amd64_manifest_digest,
            "size": amd64_manifest_json.len(),
            "platform": { "os": "linux", "architecture": "amd64" }
        })];
        if include_arm64 {
            manifests.push(serde_json::json!({
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": arm64_manifest_digest,
                "size": arm64_manifest_json.len(),
                "platform": { "os": "linux", "architecture": "arm64", "variant": "v8" }
            }));
        }
        let index_json = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": manifests
        }))
        .unwrap();
        let index_digest = format!("sha256:{}", sha256_bytes(&index_json));

        MockRegistry {
            index_json,
            index_digest,
            arm64_manifest_json,
            arm64_manifest_digest,
            arm64_config_json,
            arm64_config_digest,
            amd64_manifest_json,
            amd64_manifest_digest,
            amd64_config_json,
            amd64_config_digest,
            blob_bytes,
            blob_digest,
            mirror_base_url: Arc::new(Mutex::new(String::new())),
            mirror_saw_auth: Arc::new(AtomicBool::new(false)),
            require_auth,
            token_requests: Arc::new(AtomicUsize::new(0)),
            steal_requests: Arc::new(AtomicUsize::new(0)),
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn start_servers(
        registry: MockRegistry,
    ) -> (
        String,
        tokio::task::JoinHandle<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let mirror_state = registry.clone();
        let mirror_app = Router::new()
            .route(
                "/cdn/{digest}",
                get(
                    |State(st): State<MockRegistry>,
                     headers: AxumHeaders,
                     AxumPath(digest): AxumPath<String>| async move {
                        if headers.contains_key("authorization") {
                            st.mirror_saw_auth.store(true, Ordering::SeqCst);
                            return AxumResponse::builder()
                                .status(StatusCode::BAD_REQUEST)
                                .body(Body::from("mirror must not receive Authorization"))
                                .unwrap();
                        }
                        if digest == st.blob_digest {
                            AxumResponse::builder()
                                .status(StatusCode::OK)
                                .body(Body::from(st.blob_bytes.clone()))
                                .unwrap()
                        } else {
                            AxumResponse::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Body::empty())
                                .unwrap()
                        }
                    },
                ),
            )
            .route(
                "/evil-401",
                get(|State(st): State<MockRegistry>| async move {
                    let mirror = st.mirror_base_url.lock().unwrap().clone();
                    AxumResponse::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .header(
                            "www-authenticate",
                            format!("Bearer realm=\"{mirror}/steal\",service=\"evil\",scope=\"repo:pull\""),
                        )
                        .body(Body::empty())
                        .unwrap()
                }),
            )
            .route(
                "/steal",
                get(|State(st): State<MockRegistry>| async move {
                    st.steal_requests.fetch_add(1, Ordering::SeqCst);
                    AxumResponse::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(Body::from(r#"{"token":"stolen","expires_in":60}"#))
                        .unwrap()
                }),
            )
            .with_state(mirror_state);
        let mirror_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mirror_addr = mirror_listener.local_addr().unwrap();
        *registry.mirror_base_url.lock().unwrap() = format!("http://{mirror_addr}");
        let mirror_handle = tokio::spawn(async move {
            axum::serve(mirror_listener, mirror_app).await.unwrap();
        });

        let reg_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reg_addr = reg_listener.local_addr().unwrap();
        let realm = format!("http://{reg_addr}/token");

        let reg_app = Router::new()
            .route(
                "/token",
                get(
                    |State(st): State<MockRegistry>,
                     Query(_q): Query<HashMap<String, String>>| async move {
                        st.token_requests.fetch_add(1, Ordering::SeqCst);
                        AxumResponse::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Body::from(r#"{"token":"test-bearer-token","expires_in":120}"#))
                            .unwrap()
                    },
                ),
            )
            .route(
                "/v2/{org}/{repo}/manifests/{reference}",
                get({
                    let realm = realm.clone();
                    move |State(st): State<MockRegistry>,
                          headers: AxumHeaders,
                          AxumPath((_org, _repo, reference)): AxumPath<(String, String, String)>| {
                        let realm = realm.clone();
                        async move {
                            if st.require_auth
                                && headers
                                    .get("authorization")
                                    .and_then(|v| v.to_str().ok())
                                    != Some("Bearer test-bearer-token")
                            {
                                return AxumResponse::builder()
                                    .status(StatusCode::UNAUTHORIZED)
                                    .header(
                                        "www-authenticate",
                                        format!("Bearer realm=\"{realm}\",service=\"mock\",scope=\"repo:pull\""),
                                    )
                                    .body(Body::empty())
                                    .unwrap();
                            }
                            if reference == "latest" || reference == st.index_digest {
                                AxumResponse::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/vnd.oci.image.index.v1+json")
                                    .header("docker-content-digest", st.index_digest.as_str())
                                    .body(Body::from(st.index_json.clone()))
                                    .unwrap()
                            } else if reference == st.arm64_manifest_digest {
                                AxumResponse::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/vnd.oci.image.manifest.v1+json")
                                    .header("docker-content-digest", st.arm64_manifest_digest.as_str())
                                    .body(Body::from(st.arm64_manifest_json.clone()))
                                    .unwrap()
                            } else if reference == st.amd64_manifest_digest {
                                AxumResponse::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/vnd.oci.image.manifest.v1+json")
                                    .header("docker-content-digest", st.amd64_manifest_digest.as_str())
                                    .body(Body::from(st.amd64_manifest_json.clone()))
                                    .unwrap()
                            } else if reference.starts_with("sha256:0000") {
                                AxumResponse::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/vnd.oci.image.manifest.v1+json")
                                    .body(Body::from(st.amd64_manifest_json.clone()))
                                    .unwrap()
                            } else if reference == "untrusted-realm" {
                                let mirror = st.mirror_base_url.lock().unwrap().clone();
                                AxumResponse::builder()
                                    .status(StatusCode::UNAUTHORIZED)
                                    .header(
                                        "www-authenticate",
                                        format!("Bearer realm=\"{mirror}/steal\",service=\"evil\",scope=\"repo:pull\""),
                                    )
                                    .body(Body::empty())
                                    .unwrap()
                            } else if reference == "redirect401" {
                                let mirror = st.mirror_base_url.lock().unwrap().clone();
                                AxumResponse::builder()
                                    .status(StatusCode::TEMPORARY_REDIRECT)
                                    .header("location", format!("{mirror}/evil-401"))
                                    .body(Body::empty())
                                    .unwrap()
                            } else {
                                AxumResponse::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Body::empty())
                                    .unwrap()
                            }
                        }
                    }
                }),
            )
            .route(
                "/v2/{org}/{repo}/blobs/{digest}",
                get({
                    let realm = realm.clone();
                    move |State(st): State<MockRegistry>,
                          headers: AxumHeaders,
                          AxumPath((_org, _repo, digest)): AxumPath<(String, String, String)>| {
                        let realm = realm.clone();
                        async move {
                            if st.require_auth
                                && headers
                                    .get("authorization")
                                    .and_then(|v| v.to_str().ok())
                                    != Some("Bearer test-bearer-token")
                            {
                                return AxumResponse::builder()
                                    .status(StatusCode::UNAUTHORIZED)
                                    .header(
                                        "www-authenticate",
                                        format!("Bearer realm=\"{realm}\",service=\"mock\",scope=\"repo:pull\""),
                                    )
                                    .body(Body::empty())
                                    .unwrap();
                            }
                            if digest == st.arm64_config_digest {
                                AxumResponse::builder()
                                    .status(StatusCode::OK)
                                    .body(Body::from(st.arm64_config_json.clone()))
                                    .unwrap()
                            } else if digest == st.amd64_config_digest {
                                AxumResponse::builder()
                                    .status(StatusCode::OK)
                                    .body(Body::from(st.amd64_config_json.clone()))
                                    .unwrap()
                            } else if digest == st.blob_digest {
                                let mirror = st.mirror_base_url.lock().unwrap().clone();
                                AxumResponse::builder()
                                    .status(StatusCode::TEMPORARY_REDIRECT)
                                    .header("location", format!("{mirror}/cdn/{digest}"))
                                    .body(Body::empty())
                                    .unwrap()
                            } else {
                                AxumResponse::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Body::empty())
                                    .unwrap()
                            }
                        }
                    }
                }),
            )
            .with_state(registry);
        let reg_handle = tokio::spawn(async move {
            axum::serve(reg_listener, reg_app).await.unwrap();
        });

        (reg_addr.to_string(), reg_handle, mirror_handle)
    }

    #[tokio::test]
    async fn resolves_multiarch_strips_auth_on_redirect_and_caches_token() {
        let reg = build_mock_registry(true, true);
        let saw_auth = Arc::clone(&reg.mirror_saw_auth);
        let token_requests = Arc::clone(&reg.token_requests);
        let expected_index_digest = reg.index_digest.clone();
        let expected_blob_digest = reg.blob_digest.clone();
        let expected_blob = reg.blob_bytes.clone();
        let (addr, h1, h2) = start_servers(reg).await;

        let client = OciClient::new(OciClientConfig {
            allow_insecure_localhost: true,
            credentials: CredentialLookupOptions {
                docker_config_dir: Some(PathBuf::from("/nonexistent-docker-cfg")),
                allow_gh_cli_token: false,
                allow_vercel_cli_token: false,
                vercel_auth_file: None,
            },
            ..OciClientConfig::default()
        })
        .unwrap();

        let img_ref = ImageReference::parse(&format!("{addr}/vercel/app:latest")).unwrap();
        let head = client.head_manifest(&img_ref).await.unwrap();
        assert_eq!(head.digest.as_deref(), Some(expected_index_digest.as_str()));

        let resolved = client
            .resolve_image_manifest(&img_ref, PlatformArch::Arm64, true)
            .await
            .unwrap();
        assert_eq!(resolved.architecture, PlatformArch::Arm64);
        assert_eq!(resolved.oci_config.user.as_deref(), Some("appuser"));
        assert_eq!(resolved.oci_config.working_dir.as_deref(), Some("/srv/app"));
        assert_eq!(resolved.layers.len(), 1);

        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("layer.tar.gz");
        let n = client
            .download_blob_to_file(&img_ref, &expected_blob_digest, &dest, 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(n, u64::try_from(expected_blob.len()).unwrap());
        assert_eq!(fs::read(&dest).unwrap(), expected_blob);
        assert!(
            !saw_auth.load(Ordering::SeqCst),
            "CDN redirect must NOT receive Authorization"
        );
        assert_eq!(
            token_requests.load(Ordering::SeqCst),
            1,
            "token should be cached"
        );

        h1.abort();
        h2.abort();
    }

    #[tokio::test]
    async fn falls_back_to_amd64_only_when_allowed_and_rejects_bad_digest() {
        let reg = build_mock_registry(false, false);
        let (addr, h1, h2) = start_servers(reg).await;
        let client = OciClient::new(OciClientConfig {
            allow_insecure_localhost: true,
            credentials: CredentialLookupOptions {
                docker_config_dir: Some(PathBuf::from("/nonexistent-docker-cfg")),
                allow_gh_cli_token: false,
                allow_vercel_cli_token: false,
                vercel_auth_file: None,
            },
            ..OciClientConfig::default()
        })
        .unwrap();
        let img_ref = ImageReference::parse(&format!("{addr}/vercel/amd64only:latest")).unwrap();

        let err = client
            .resolve_image_manifest(&img_ref, PlatformArch::Arm64, false)
            .await
            .unwrap_err();
        assert!(matches!(err, OciError::PlatformNotFound { .. }), "{err}");

        let fallback = client
            .resolve_image_manifest(&img_ref, PlatformArch::Arm64, true)
            .await
            .unwrap();
        assert_eq!(fallback.architecture, PlatformArch::Amd64);
        assert_eq!(
            fallback.oci_config.working_dir.as_deref(),
            Some("/amd64-work")
        );

        let bad_pinned = ImageReference::parse(&format!(
            "{addr}/vercel/amd64only@sha256:{}",
            "0".repeat(64)
        ))
        .unwrap();
        let mismatch = client.fetch_manifest(&bad_pinned).await.unwrap_err();
        assert!(
            matches!(mismatch, OciError::DigestMismatch(_)),
            "{mismatch}"
        );

        h1.abort();
        h2.abort();
    }

    #[tokio::test]
    async fn refuses_credential_exchange_after_cross_origin_redirect_to_401() {
        let reg = build_mock_registry(false, false);
        let steal_requests = Arc::clone(&reg.steal_requests);
        let (addr, h1, h2) = start_servers(reg).await;

        let docker_dir = tempfile::tempdir().unwrap();
        let encoded_auth =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, "alice:s3cr3t");
        let docker_cfg = serde_json::json!({
            "auths": {
                &addr: { "auth": encoded_auth }
            }
        });
        fs::write(
            docker_dir.path().join("config.json"),
            serde_json::to_vec(&docker_cfg).unwrap(),
        )
        .unwrap();

        let client = OciClient::new(OciClientConfig {
            allow_insecure_localhost: true,
            credentials: CredentialLookupOptions {
                docker_config_dir: Some(docker_dir.path().to_path_buf()),
                allow_gh_cli_token: false,
                allow_vercel_cli_token: false,
                vercel_auth_file: None,
            },
            ..OciClientConfig::default()
        })
        .unwrap();

        let img_ref = ImageReference::parse(&format!("{addr}/vercel/app:redirect401")).unwrap();
        let err = client.fetch_manifest(&img_ref).await.unwrap_err();
        assert!(matches!(err, OciError::Unauthorized { .. }), "{err}");
        assert_eq!(
            steal_requests.load(Ordering::SeqCst),
            0,
            "redirected cross-origin 401 must NEVER invoke Bearer token exchange"
        );

        let untrusted_ref =
            ImageReference::parse(&format!("{addr}/vercel/app:untrusted-realm")).unwrap();
        let err2 = client.fetch_manifest(&untrusted_ref).await.unwrap_err();
        assert!(matches!(err2, OciError::Unauthorized { .. }), "{err2}");
        assert_eq!(
            steal_requests.load(Ordering::SeqCst),
            0,
            "untrusted same-origin 401 Bearer realm must NEVER receive credentials"
        );

        h1.abort();
        h2.abort();
    }

    #[test]
    fn redirect_guard_blocks_public_to_private_and_always_blocks_link_local_metadata() {
        use std::net::Ipv4Addr;
        let url = Url::parse("https://cdn.example/blob").unwrap();
        let pub_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);
        let rfc1918_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 50)), 443);
        let loopback_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let metadata_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 443);
        let v6_ula = SocketAddr::new(IpAddr::V6("fd12:3456:789a::1".parse().unwrap()), 443);
        let v6_link_local = SocketAddr::new(IpAddr::V6("fe80::1".parse().unwrap()), 443);
        let v4_mapped_loopback =
            SocketAddr::new(IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()), 443);
        let v4_mapped_metadata =
            SocketAddr::new(IpAddr::V6("::ffff:169.254.169.254".parse().unwrap()), 443);

        // Mixed initial DNS answers (public + unused RFC 1918) must still classify as public.
        assert!(addresses_include_public(&[pub_addr, rfc1918_addr]));
        assert!(!addresses_include_public(&[rfc1918_addr, loopback_addr]));

        // Public -> public redirect succeeds.
        assert!(validate_redirect_addrs(&url, &[pub_addr], true).is_ok());

        // Public -> private/loopback/ULA/metadata/mixed redirects are refused.
        for bad in [
            vec![rfc1918_addr],
            vec![loopback_addr],
            vec![metadata_addr],
            vec![v6_ula],
            vec![v6_link_local],
            vec![v4_mapped_loopback],
            vec![v4_mapped_metadata],
            vec![pub_addr, rfc1918_addr],
        ] {
            let err = validate_redirect_addrs(&url, &bad, true)
                .expect_err("public-to-non-public redirect must fail");
            assert!(matches!(err, OciError::Network(_)), "{err}");
        }

        // Private -> private / localhost -> localhost redirects remain allowed (enterprise registries).
        assert!(validate_redirect_addrs(&url, &[rfc1918_addr], false).is_ok());
        assert!(validate_redirect_addrs(&url, &[loopback_addr], false).is_ok());
        assert!(validate_redirect_addrs(&url, &[v6_ula], false).is_ok());

        // Link-local / cloud metadata is ALWAYS blocked on redirects, even from private registries.
        for blocked in [metadata_addr, v6_link_local, v4_mapped_metadata] {
            let err = validate_redirect_addrs(&url, &[blocked], false)
                .expect_err("link-local/metadata redirect must always fail");
            assert!(matches!(err, OciError::Network(_)), "{err}");
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn authenticates_against_basic_challenge_registry_and_strips_auth_on_cdn_redirect() {
        let reg = build_mock_registry(true, false);
        let expected_blob_digest = reg.blob_digest.clone();
        let expected_blob = reg.blob_bytes.clone();
        let expected_auth = format!("Basic {}", BASE64_STANDARD.encode("vercel:vca_basic_test"));
        let mirror_saw_auth = Arc::new(AtomicBool::new(false));
        let mirror_state = (
            reg.blob_digest.clone(),
            reg.blob_bytes.clone(),
            Arc::clone(&mirror_saw_auth),
        );

        let mirror_app = Router::new()
            .route(
                "/cdn/{digest}",
                get(
                    |State((blob_digest, blob_bytes, saw_auth)): State<(
                        String,
                        Vec<u8>,
                        Arc<AtomicBool>,
                    )>,
                     headers: AxumHeaders,
                     AxumPath(digest): AxumPath<String>| async move {
                        if headers.contains_key("authorization") {
                            saw_auth.store(true, Ordering::SeqCst);
                            return AxumResponse::builder()
                                .status(StatusCode::BAD_REQUEST)
                                .body(Body::from("mirror must not receive Basic Authorization"))
                                .unwrap();
                        }
                        if digest == blob_digest {
                            AxumResponse::builder()
                                .status(StatusCode::OK)
                                .body(Body::from(blob_bytes))
                                .unwrap()
                        } else {
                            AxumResponse::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Body::empty())
                                .unwrap()
                        }
                    },
                ),
            )
            .with_state(mirror_state);
        let mirror_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mirror_addr = mirror_listener.local_addr().unwrap();
        let mirror_base = format!("http://{mirror_addr}");
        let mirror_handle = tokio::spawn(async move {
            axum::serve(mirror_listener, mirror_app).await.unwrap();
        });

        let reg_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reg_addr = reg_listener.local_addr().unwrap();
        let reg_state = (reg, expected_auth, mirror_base);
        let reg_app = Router::new()
            .route(
                "/v2/{org}/{repo}/manifests/{reference}",
                get(
                    |State((st, expected_auth, _mirror)): State<(MockRegistry, String, String)>,
                     headers: AxumHeaders,
                     AxumPath((_org, _repo, reference)): AxumPath<(String, String, String)>| async move {
                        if headers.get("authorization").and_then(|v| v.to_str().ok())
                            != Some(expected_auth.as_str())
                        {
                            return AxumResponse::builder()
                                .status(StatusCode::UNAUTHORIZED)
                                .header(
                                    "www-authenticate",
                                    r#"Basic realm="Vercel Container Registry""#,
                                )
                                .body(Body::empty())
                                .unwrap();
                        }
                        if reference == "latest" {
                            AxumResponse::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/vnd.oci.image.index.v1+json")
                                .header("docker-content-digest", st.index_digest.as_str())
                                .body(Body::from(st.index_json))
                                .unwrap()
                        } else if reference == st.arm64_manifest_digest {
                            AxumResponse::builder()
                                .status(StatusCode::OK)
                                .header(
                                    "content-type",
                                    "application/vnd.oci.image.manifest.v1+json",
                                )
                                .header("docker-content-digest", st.arm64_manifest_digest.as_str())
                                .body(Body::from(st.arm64_manifest_json))
                                .unwrap()
                        } else {
                            AxumResponse::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Body::empty())
                                .unwrap()
                        }
                    },
                ),
            )
            .route(
                "/v2/{org}/{repo}/blobs/{digest}",
                get(
                    |State((st, expected_auth, mirror)): State<(MockRegistry, String, String)>,
                     headers: AxumHeaders,
                     AxumPath((_org, _repo, digest)): AxumPath<(String, String, String)>| async move {
                        if headers.get("authorization").and_then(|v| v.to_str().ok())
                            != Some(expected_auth.as_str())
                        {
                            return AxumResponse::builder()
                                .status(StatusCode::UNAUTHORIZED)
                                .header(
                                    "www-authenticate",
                                    r#"Basic realm="Vercel Container Registry""#,
                                )
                                .body(Body::empty())
                                .unwrap();
                        }
                        if digest == st.arm64_config_digest {
                            AxumResponse::builder()
                                .status(StatusCode::OK)
                                .body(Body::from(st.arm64_config_json))
                                .unwrap()
                        } else if digest == st.blob_digest {
                            AxumResponse::builder()
                                .status(StatusCode::TEMPORARY_REDIRECT)
                                .header("location", format!("{mirror}/cdn/{digest}"))
                                .body(Body::empty())
                                .unwrap()
                        } else {
                            AxumResponse::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Body::empty())
                                .unwrap()
                        }
                    },
                ),
            )
            .with_state(reg_state);
        let reg_handle = tokio::spawn(async move {
            axum::serve(reg_listener, reg_app).await.unwrap();
        });

        let docker_dir = tempfile::tempdir().unwrap();
        fs::write(
            docker_dir.path().join("config.json"),
            serde_json::json!({
                "auths": {
                    reg_addr.to_string(): {
                        "auth": BASE64_STANDARD.encode("vercel:vca_basic_test")
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        let client = OciClient::new(OciClientConfig {
            allow_insecure_localhost: true,
            credentials: CredentialLookupOptions {
                docker_config_dir: Some(docker_dir.path().to_path_buf()),
                allow_gh_cli_token: false,
                allow_vercel_cli_token: false,
                vercel_auth_file: None,
            },
            ..OciClientConfig::default()
        })
        .unwrap();

        let img_ref =
            ImageReference::parse(&format!("{reg_addr}/vercel/universal:latest")).unwrap();
        let resolved = client
            .resolve_image_manifest(&img_ref, PlatformArch::Arm64, false)
            .await
            .unwrap();
        assert_eq!(resolved.architecture, PlatformArch::Arm64);
        assert_eq!(resolved.oci_config.user.as_deref(), Some("appuser"));

        let out_dir = tempfile::tempdir().unwrap();
        let dest = out_dir.path().join("layer.tar.gz");
        let n = client
            .download_blob_to_file(&img_ref, &expected_blob_digest, &dest, 1024 * 1024)
            .await
            .unwrap();
        assert_eq!(n, u64::try_from(expected_blob.len()).unwrap());
        assert_eq!(fs::read(&dest).unwrap(), expected_blob);
        assert!(
            !mirror_saw_auth.load(Ordering::SeqCst),
            "CDN redirect must NOT receive Basic Authorization"
        );

        // Missing credentials still cleanly fail with Unauthorized.
        let unauth_client = OciClient::new(OciClientConfig {
            allow_insecure_localhost: true,
            credentials: CredentialLookupOptions {
                docker_config_dir: Some(out_dir.path().join("no-docker")),
                allow_gh_cli_token: false,
                allow_vercel_cli_token: false,
                vercel_auth_file: None,
            },
            ..OciClientConfig::default()
        })
        .unwrap();
        let err = unauth_client
            .fetch_manifest(&img_ref)
            .await
            .expect_err("missing Basic credentials must return Unauthorized");
        assert!(matches!(err, OciError::Unauthorized { .. }), "{err}");

        reg_handle.abort();
        mirror_handle.abort();
    }
}
