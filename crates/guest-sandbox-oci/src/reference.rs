//! OCI image reference parsing and canonical normalization.

use crate::error::{OciError, OciResult};
use std::fmt;

const DEFAULT_REGISTRY: &str = "registry-1.docker.io";
const VERCEL_CONTAINER_REGISTRY: &str = "vcr.vercel.com";
const DEFAULT_TAG: &str = "latest";

/// Canonicalized OCI Distribution v2 image reference.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct ImageReference {
    registry: String,
    repository: String,
    tag: Option<String>,
    digest: Option<String>,
}

impl ImageReference {
    /// Parse an OCI reference (e.g. `alpine:3.21`, `node`, `ghcr.io/org/app@sha256:...`).
    pub fn parse(raw: &str) -> OciResult<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(OciError::InvalidReference(
                "image reference must not be empty".to_string(),
            ));
        }
        if trimmed.contains("://")
            || trimmed.contains('?')
            || trimmed.contains('#')
            || trimmed.contains('\\')
            || trimmed.chars().any(char::is_control)
            || trimmed.chars().any(char::is_whitespace)
        {
            return Err(OciError::InvalidReference(format!(
                "unsupported characters or scheme in reference {raw:?}"
            )));
        }

        let (name_part, digest) = if let Some((left, right)) = trimmed.split_once('@') {
            if left.is_empty() {
                return Err(OciError::InvalidReference(format!(
                    "missing repository name before '@' in {raw:?}"
                )));
            }
            (left, Some(validate_sha256_digest(right)?))
        } else {
            (trimmed, None)
        };

        let last_slash = name_part.rfind('/');
        let (repo_and_registry, tag) = if let Some(colon_idx) = name_part.rfind(':') {
            let after_last_slash = last_slash.is_none_or(|slash| colon_idx > slash);
            if after_last_slash {
                let tag_str = &name_part[colon_idx + 1..];
                validate_tag(tag_str)?;
                (&name_part[..colon_idx], Some(tag_str.to_string()))
            } else {
                (name_part, None)
            }
        } else {
            (name_part, None)
        };

        let (registry, repository) = split_registry_and_repo(repo_and_registry)?;
        validate_repository(&repository)?;

        let tag = if tag.is_none() && digest.is_none() {
            Some(DEFAULT_TAG.to_string())
        } else {
            tag
        };

        Ok(Self {
            registry,
            repository,
            tag,
            digest,
        })
    }

    /// Canonical registry host (and optional `:port`), e.g. `registry-1.docker.io` or `ghcr.io`.
    #[must_use]
    pub fn registry(&self) -> &str {
        &self.registry
    }

    /// Repository path without leading or trailing slash, e.g. `library/alpine`.
    #[must_use]
    pub fn repository(&self) -> &str {
        &self.repository
    }

    /// Explicit or defaulted tag, if present.
    #[must_use]
    pub fn tag(&self) -> Option<&str> {
        self.tag.as_deref()
    }

    /// Pinned `sha256:<64hex>` manifest digest, if specified.
    #[must_use]
    pub fn digest(&self) -> Option<&str> {
        self.digest.as_deref()
    }

    /// Whether this reference pins an immutable manifest digest (`@sha256:...`).
    #[must_use]
    pub const fn is_digest_pinned(&self) -> bool {
        self.digest.is_some()
    }

    /// Target identifier passed in `/v2/<repository>/manifests/<reference>`.
    /// Prefers digest when pinned, otherwise tag.
    #[must_use]
    pub fn api_reference(&self) -> &str {
        self.digest
            .as_deref()
            .or(self.tag.as_deref())
            .unwrap_or(DEFAULT_TAG)
    }

    /// Canonical string used as key in mutable tag cache (`registry/repository:tag`).
    /// Returns `None` for digest-only references.
    #[must_use]
    pub fn canonical_tag_key(&self) -> Option<String> {
        self.tag
            .as_deref()
            .map(|tag| format!("{}/{}:{tag}", self.registry, self.repository))
    }

    /// Return a copy of this reference pinned to `digest` (dropping any tag).
    pub fn with_digest(&self, digest: &str) -> OciResult<Self> {
        let digest = validate_sha256_digest(digest)?;
        Ok(Self {
            registry: self.registry.clone(),
            repository: self.repository.clone(),
            tag: None,
            digest: Some(digest),
        })
    }

    /// Determine whether plaintext HTTP is allowed for this registry (localhost only).
    #[must_use]
    pub fn is_localhost(&self) -> bool {
        let host = self
            .registry
            .split_once(':')
            .map_or(self.registry.as_str(), |(h, _)| h);
        host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]"
    }
}

impl fmt::Display for ImageReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.registry, self.repository)?;
        if let Some(tag) = &self.tag {
            write!(f, ":{tag}")?;
        }
        if let Some(digest) = &self.digest {
            write!(f, "@{digest}")?;
        }
        Ok(())
    }
}

/// Normalize and validate a `sha256:<64hex>` OCI digest string.
pub fn validate_sha256_digest(raw: &str) -> OciResult<String> {
    let Some(hex) = raw.strip_prefix("sha256:") else {
        return Err(OciError::InvalidReference(format!(
            "unsupported digest algorithm {raw:?}: expected sha256:<64 hex chars>"
        )));
    };
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(OciError::InvalidReference(format!(
            "malformed sha256 digest {raw:?}: expected 64 hex characters"
        )));
    }
    Ok(format!("sha256:{}", hex.to_ascii_lowercase()))
}

fn validate_tag(tag: &str) -> OciResult<()> {
    if tag.is_empty() || tag.len() > 128 {
        return Err(OciError::InvalidReference(format!(
            "tag {tag:?} must be 1..=128 characters"
        )));
    }
    if tag.starts_with('.') || tag.starts_with('-') {
        return Err(OciError::InvalidReference(format!(
            "tag {tag:?} must not begin with '.' or '-'"
        )));
    }
    if !tag
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(OciError::InvalidReference(format!(
            "tag {tag:?} contains unsupported characters"
        )));
    }
    Ok(())
}

fn split_registry_and_repo(raw: &str) -> OciResult<(String, String)> {
    let Some((first, rest)) = raw.split_once('/') else {
        return Ok((DEFAULT_REGISTRY.to_string(), format!("library/{raw}")));
    };
    let looks_like_registry = first.contains('.') || first.contains(':') || first == "localhost";
    if looks_like_registry {
        if rest.is_empty() {
            return Err(OciError::InvalidReference(format!(
                "missing repository path after registry {first:?}"
            )));
        }
        let registry = normalize_registry(first)?;
        let repository = if registry == DEFAULT_REGISTRY && !rest.contains('/') {
            format!("library/{rest}")
        } else {
            rest.to_string()
        };
        Ok((registry, repository))
    } else if is_vercel_sandbox_repo(raw) {
        Ok((VERCEL_CONTAINER_REGISTRY.to_string(), raw.to_string()))
    } else {
        Ok((DEFAULT_REGISTRY.to_string(), raw.to_string()))
    }
}

fn is_vercel_sandbox_repo(raw: &str) -> bool {
    raw.starts_with("vercel/sandbox/") || raw.starts_with("vercel-labs/sandbox/")
}

fn normalize_registry(host: &str) -> OciResult<String> {
    if host.is_empty() || host == "." || host == ".." {
        return Err(OciError::InvalidReference(format!(
            "invalid registry host {host:?}"
        )));
    }
    let lowered = host.to_ascii_lowercase();
    let (hostname, port) = match lowered.split_once(':') {
        Some((h, p)) => {
            if h.is_empty() || p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(OciError::InvalidReference(format!(
                    "invalid registry host:port {host:?}"
                )));
            }
            (h, Some(p))
        }
        None => (lowered.as_str(), None),
    };
    if hostname.starts_with('.')
        || hostname.ends_with('.')
        || hostname.contains("..")
        || !hostname
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
    {
        return Err(OciError::InvalidReference(format!(
            "invalid registry hostname {host:?}"
        )));
    }
    let normalized_host =
        if port.is_none() && (hostname == "docker.io" || hostname == "index.docker.io") {
            DEFAULT_REGISTRY.to_string()
        } else if let Some(p) = port {
            format!("{hostname}:{p}")
        } else {
            hostname.to_string()
        };
    Ok(normalized_host)
}

fn validate_repository(repo: &str) -> OciResult<()> {
    if repo.is_empty() || repo.len() > 255 || repo.starts_with('/') || repo.ends_with('/') {
        return Err(OciError::InvalidReference(format!(
            "invalid repository path {repo:?}"
        )));
    }
    for segment in repo.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(OciError::InvalidReference(format!(
                "invalid repository segment in {repo:?}"
            )));
        }
        if !segment.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.')
        }) {
            return Err(OciError::InvalidReference(format!(
                "repository {repo:?} contains invalid characters"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_docker_hub_and_registry_references() {
        let bare = ImageReference::parse("alpine").unwrap();
        assert_eq!(bare.registry(), "registry-1.docker.io");
        assert_eq!(bare.repository(), "library/alpine");
        assert_eq!(bare.tag(), Some("latest"));
        assert_eq!(
            bare.to_string(),
            "registry-1.docker.io/library/alpine:latest"
        );

        let docker_io = ImageReference::parse("docker.io/node:24-slim").unwrap();
        assert_eq!(docker_io.registry(), "registry-1.docker.io");
        assert_eq!(docker_io.repository(), "library/node");
        assert_eq!(docker_io.tag(), Some("24-slim"));

        let org = ImageReference::parse("myteam/app:v2").unwrap();
        assert_eq!(org.registry(), "registry-1.docker.io");
        assert_eq!(org.repository(), "myteam/app");
        assert_eq!(org.tag(), Some("v2"));

        let localhost = ImageReference::parse("localhost:5000/test/img:dev").unwrap();
        assert_eq!(localhost.registry(), "localhost:5000");
        assert_eq!(localhost.repository(), "test/img");
        assert_eq!(localhost.tag(), Some("dev"));
        assert!(localhost.is_localhost());

        let pinned = ImageReference::parse(&format!(
            "ghcr.io/vercel-labs/guest-sandbox/kernel:v1@sha256:{}",
            "A".repeat(64)
        ))
        .unwrap();
        assert!(pinned.is_digest_pinned());
        assert_eq!(
            pinned.api_reference(),
            &format!("sha256:{}", "a".repeat(64))
        );

        let vcr_universal = ImageReference::parse("vercel/sandbox/universal").unwrap();
        assert_eq!(vcr_universal.registry(), "vcr.vercel.com");
        assert_eq!(vcr_universal.repository(), "vercel/sandbox/universal");
        assert_eq!(vcr_universal.tag(), Some("latest"));
        assert_eq!(
            vcr_universal.to_string(),
            "vcr.vercel.com/vercel/sandbox/universal:latest"
        );

        let vcr_labs = ImageReference::parse("vercel-labs/sandbox/custom:v1").unwrap();
        assert_eq!(vcr_labs.registry(), "vcr.vercel.com");
        assert_eq!(vcr_labs.repository(), "vercel-labs/sandbox/custom");
        assert_eq!(vcr_labs.tag(), Some("v1"));

        let vcr_explicit =
            ImageReference::parse("vcr.vercel.com/vercel/sandbox/universal:latest").unwrap();
        assert_eq!(vcr_explicit, vcr_universal);

        let non_sandbox_vercel = ImageReference::parse("vercel/other:v1").unwrap();
        assert_eq!(non_sandbox_vercel.registry(), "registry-1.docker.io");
        assert_eq!(non_sandbox_vercel.repository(), "vercel/other");
    }

    #[test]
    fn rejects_invalid_references() {
        for bad in [
            "",
            "  ",
            "https://ghcr.io/foo/bar",
            "ghcr.io/foo/../bar:latest",
            "ghcr.io/FOO/bar:latest",
            "alpine:../etc",
            "alpine@sha512:abcd",
            "ghcr.io/",
            "bad ref:latest",
        ] {
            assert!(
                ImageReference::parse(bad).is_err(),
                "expected error for {bad:?}"
            );
        }
    }
}
