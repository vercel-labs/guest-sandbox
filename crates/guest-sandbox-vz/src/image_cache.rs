//! Digest-keyed OCI rootfs image cache and [`ImageResolver`] for `guest-sandbox-vz`.
//!
//! Delegates shared OCI caching, tag indexing, and architecture selection to
//! [`guest_sandbox_oci::OciImageResolver`], supplying Apple Silicon's `Arm64`
//! native architecture, optional Rosetta `X86_64` fallback, and [`VzUnpackVmRunner`].

use crate::{
    unpack::{UnpackOciRequest, VzUnpackVmRunner},
    VzConfig,
};
use guest_sandbox_core::{
    runtime::{ImageResolver, ResolvedSandboxImage},
    SandboxArchitecture, SandboxResult,
};
use guest_sandbox_oci::OciClientConfig;
pub use guest_sandbox_oci::{
    is_default_image_alias, sanitize_working_dir, CachedImageEntry, CachedImageMetadata,
    OciImageResolver, RemovedImageReport, UnpackOciReport, UnpackVmRequest, UnpackVmRunner,
};
use std::{path::PathBuf, sync::Arc};

/// Callback executing the air-gapped OCI-to-ext4 microVM unpacker.
pub type OciUnpackFn = Arc<dyn Fn(UnpackOciRequest) -> SandboxResult<()> + Send + Sync>;

struct FnUnpackRunner {
    vz_runner_binary: PathBuf,
    kernel_path: PathBuf,
    initrd_path: PathBuf,
    unpacker: OciUnpackFn,
}

impl UnpackVmRunner for FnUnpackRunner {
    fn unpack(&self, request: UnpackVmRequest) -> SandboxResult<UnpackOciReport> {
        let vz_req = UnpackOciRequest::from_vm_request(
            self.vz_runner_binary.clone(),
            self.kernel_path.clone(),
            self.initrd_path.clone(),
            request,
        );
        let output_disk = vz_req.output_disk.clone();
        let disk_size_bytes = vz_req.disk_size_mib.saturating_mul(1024 * 1024);
        let layers_applied = vz_req.layers.len();
        let oci_config = vz_req.oci_config.clone();
        (self.unpacker)(vz_req)?;
        Ok(UnpackOciReport {
            output_disk,
            disk_size_bytes,
            layers_applied,
            entries_extracted: 0,
            xattrs_seen: 0,
            elapsed_ms: 0,
            oci_config,
        })
    }
}

/// OCI image puller, unpacker, and disk cache backing [`ImageResolver`] for [`crate::VzProvider`].
#[derive(Clone)]
pub struct VzImageResolver {
    vz_runner_binary: PathBuf,
    kernel_path: PathBuf,
    initrd_path: PathBuf,
    inner: OciImageResolver,
}

impl VzImageResolver {
    /// Build a resolver from an existing [`VzConfig`].
    #[must_use]
    pub fn from_config(config: &VzConfig) -> Self {
        Self::new(
            config.images_dir.clone(),
            config.base_image_path.clone(),
            config.vz_runner_binary.clone(),
            config.kernel_path.clone(),
            config.initrd_path.clone(),
            config.offline,
            config.rosetta
                && config
                    .supported_architectures
                    .contains(&SandboxArchitecture::X86_64),
            OciClientConfig::default(),
        )
    }

    /// Build a resolver with explicit paths, offline policy, and OCI client settings.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        images_dir: PathBuf,
        base_image_path: PathBuf,
        vz_runner_binary: PathBuf,
        kernel_path: PathBuf,
        initrd_path: PathBuf,
        offline: bool,
        allow_amd64_fallback: bool,
        oci_config: OciClientConfig,
    ) -> Self {
        let supported_architectures = if allow_amd64_fallback {
            vec![SandboxArchitecture::Arm64, SandboxArchitecture::X86_64]
        } else {
            vec![SandboxArchitecture::Arm64]
        };
        let runner: Arc<dyn UnpackVmRunner> = Arc::new(VzUnpackVmRunner::new(
            vz_runner_binary.clone(),
            kernel_path.clone(),
            initrd_path.clone(),
        ));
        let inner = OciImageResolver::new(
            images_dir,
            base_image_path,
            SandboxArchitecture::Arm64,
            supported_architectures,
            offline,
            oci_config,
            runner,
        );
        Self {
            vz_runner_binary,
            kernel_path,
            initrd_path,
            inner,
        }
    }

    /// Override the microVM unpacker function (for unit tests).
    #[must_use]
    pub fn with_unpacker(mut self, unpacker: OciUnpackFn) -> Self {
        let runner: Arc<dyn UnpackVmRunner> = Arc::new(FnUnpackRunner {
            vz_runner_binary: self.vz_runner_binary.clone(),
            kernel_path: self.kernel_path.clone(),
            initrd_path: self.initrd_path.clone(),
            unpacker,
        });
        self.inner = self.inner.with_unpacker(runner);
        self
    }

    /// Pull or reuse a cached OCI image and return its local ext4 disk path and metadata.
    pub async fn pull_image(
        &self,
        raw_ref: &str,
        requested_architecture: Option<SandboxArchitecture>,
    ) -> SandboxResult<ResolvedSandboxImage> {
        self.inner.pull_image(raw_ref, requested_architecture).await
    }

    /// List all cached OCI images in `<images_dir>/oci/`.
    pub fn list_images(&self) -> SandboxResult<Vec<CachedImageEntry>> {
        self.inner.list_images()
    }

    /// Remove a cached image by tag reference, `sha256:<hex>`, or unique hex digest prefix.
    pub fn remove_image(&self, target: &str) -> SandboxResult<RemovedImageReport> {
        self.inner.remove_image(target)
    }
}

impl ImageResolver for VzImageResolver {
    fn resolve(
        &self,
        image: &str,
        requested_architecture: Option<SandboxArchitecture>,
    ) -> SandboxResult<ResolvedSandboxImage> {
        self.inner.resolve(image, requested_architecture)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        extract::Path as AxumPath,
        http::{header, StatusCode},
        response::Response,
        routing::{get, head},
        Router,
    };
    use guest_sandbox_core::SandboxError;
    use guest_sandbox_oci::{sha256_bytes, CredentialLookupOptions};
    use serde_json::json;
    use std::{
        collections::BTreeMap,
        fs::{self, File},
        io::Write,
        path::Path,
        sync::atomic::{AtomicUsize, Ordering},
    };
    use tokio::net::TcpListener;

    const DEFAULT_ALIASES: [&str; 3] = ["vercel/sandbox/node:24", "node24", "default"];
    const CANONICAL_DEFAULT_IMAGE: &str = "vercel/sandbox/node:24";

    type ManifestStore = Arc<std::sync::Mutex<BTreeMap<String, (String, Vec<u8>)>>>;
    type BlobStore = Arc<std::sync::Mutex<BTreeMap<String, Vec<u8>>>>;

    #[derive(Clone)]
    struct MockRegistry {
        manifests: ManifestStore,
        blobs: BlobStore,
        head_calls: Arc<AtomicUsize>,
        get_calls: Arc<AtomicUsize>,
        auth_status: Arc<std::sync::Mutex<Option<StatusCode>>>,
    }

    impl MockRegistry {
        fn new() -> Self {
            Self {
                manifests: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
                blobs: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
                head_calls: Arc::new(AtomicUsize::new(0)),
                get_calls: Arc::new(AtomicUsize::new(0)),
                auth_status: Arc::new(std::sync::Mutex::new(None)),
            }
        }

        fn insert_image(
            &self,
            repo: &str,
            tag: Option<&str>,
            arch: &str,
            working_dir: Option<&str>,
            layer_payload: &[u8],
        ) -> String {
            let layer_digest = format!("sha256:{}", sha256_bytes(layer_payload));
            self.blobs
                .lock()
                .unwrap()
                .insert(layer_digest.clone(), layer_payload.to_vec());

            let mut config_obj = json!({
                "architecture": arch,
                "os": "linux",
                "config": {
                    "Env": ["PATH=/usr/local/bin:/usr/bin:/bin"]
                }
            });
            if let Some(wd) = working_dir {
                config_obj["config"]["WorkingDir"] = json!(wd);
            }
            let config_bytes = serde_json::to_vec(&config_obj).unwrap();
            let config_digest = format!("sha256:{}", sha256_bytes(&config_bytes));
            self.blobs
                .lock()
                .unwrap()
                .insert(config_digest.clone(), config_bytes.clone());

            let manifest = json!({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {
                    "mediaType": "application/vnd.oci.image.config.v1+json",
                    "digest": config_digest,
                    "size": config_bytes.len(),
                },
                "layers": [{
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": layer_digest,
                    "size": layer_payload.len(),
                }]
            });
            let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
            let manifest_digest = format!("sha256:{}", sha256_bytes(&manifest_bytes));
            let mut manifests = self.manifests.lock().unwrap();
            manifests.insert(
                format!("{repo}:{manifest_digest}"),
                (
                    "application/vnd.oci.image.manifest.v1+json".to_string(),
                    manifest_bytes.clone(),
                ),
            );
            if let Some(tag) = tag {
                manifests.insert(
                    format!("{repo}:{tag}"),
                    (
                        "application/vnd.oci.image.manifest.v1+json".to_string(),
                        manifest_bytes,
                    ),
                );
            }
            manifest_digest
        }

        fn insert_multiarch_index(
            &self,
            repo: &str,
            tag: &str,
            arm64_digest: &str,
            amd64_digest: &str,
        ) -> String {
            let index = json!({
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [
                    {
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "digest": arm64_digest,
                        "size": 100,
                        "platform": { "architecture": "arm64", "os": "linux" }
                    },
                    {
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "digest": amd64_digest,
                        "size": 100,
                        "platform": { "architecture": "amd64", "os": "linux" }
                    }
                ]
            });
            let bytes = serde_json::to_vec(&index).unwrap();
            let digest = format!("sha256:{}", sha256_bytes(&bytes));
            let mut manifests = self.manifests.lock().unwrap();
            manifests.insert(
                format!("{repo}:{digest}"),
                (
                    "application/vnd.oci.image.index.v1+json".to_string(),
                    bytes.clone(),
                ),
            );
            manifests.insert(
                format!("{repo}:{tag}"),
                ("application/vnd.oci.image.index.v1+json".to_string(), bytes),
            );
            digest
        }

        async fn start(self) -> String {
            async fn handle_head(
                axum::extract::State(state): axum::extract::State<MockRegistry>,
                AxumPath((repo, reference)): AxumPath<(String, String)>,
            ) -> Response {
                state.head_calls.fetch_add(1, Ordering::SeqCst);
                if let Some(status) = *state.auth_status.lock().unwrap() {
                    return Response::builder()
                        .status(status)
                        .body(Body::empty())
                        .unwrap();
                }
                let manifests = state.manifests.lock().unwrap();
                let Some((ct, bytes)) = manifests.get(&format!("{repo}:{reference}")) else {
                    return Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Body::empty())
                        .unwrap();
                };
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, ct.as_str())
                    .header(
                        "docker-content-digest",
                        format!("sha256:{}", sha256_bytes(bytes)),
                    )
                    .body(Body::empty())
                    .unwrap()
            }

            async fn handle_get(
                axum::extract::State(state): axum::extract::State<MockRegistry>,
                AxumPath((repo, reference)): AxumPath<(String, String)>,
            ) -> Response {
                state.get_calls.fetch_add(1, Ordering::SeqCst);
                if let Some(status) = *state.auth_status.lock().unwrap() {
                    return Response::builder()
                        .status(status)
                        .body(Body::empty())
                        .unwrap();
                }
                let manifests = state.manifests.lock().unwrap();
                let Some((ct, bytes)) = manifests.get(&format!("{repo}:{reference}")) else {
                    return Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Body::empty())
                        .unwrap();
                };
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, ct.as_str())
                    .header(
                        "docker-content-digest",
                        format!("sha256:{}", sha256_bytes(bytes)),
                    )
                    .body(Body::from(bytes.clone()))
                    .unwrap()
            }

            async fn handle_blob(
                axum::extract::State(state): axum::extract::State<MockRegistry>,
                AxumPath((_repo, digest)): AxumPath<(String, String)>,
            ) -> Response {
                state.get_calls.fetch_add(1, Ordering::SeqCst);
                let blobs = state.blobs.lock().unwrap();
                let Some(bytes) = blobs.get(&digest) else {
                    return Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Body::empty())
                        .unwrap();
                };
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Body::from(bytes.clone()))
                    .unwrap()
            }

            let app = Router::new()
                .route(
                    "/v2/{repo}/manifests/{reference}",
                    head(handle_head).get(handle_get),
                )
                .route("/v2/{repo}/blobs/{digest}", get(handle_blob))
                .with_state(self);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });
            format!("{addr}")
        }
    }

    fn fake_unpacker(unpack_calls: Arc<AtomicUsize>) -> OciUnpackFn {
        Arc::new(move |req: UnpackOciRequest| {
            unpack_calls.fetch_add(1, Ordering::SeqCst);
            let mut img = vec![0_u8; 2048];
            img[0x438] = 0x53;
            img[0x439] = 0xEF;
            let mut f = File::create(&req.output_disk).unwrap();
            f.write_all(&img).unwrap();
            Ok(())
        })
    }

    fn test_resolver(
        images_dir: &Path,
        offline: bool,
        unpack_calls: Arc<AtomicUsize>,
    ) -> VzImageResolver {
        let oci_config = OciClientConfig {
            credentials: CredentialLookupOptions {
                docker_config_dir: Some(images_dir.join("no-docker-config")),
                allow_gh_cli_token: false,
                allow_vercel_cli_token: false,
                vercel_auth_file: None,
            },
            allow_insecure_localhost: true,
            ..OciClientConfig::default()
        };
        VzImageResolver::new(
            images_dir.to_path_buf(),
            images_dir.join("default.ext4"),
            images_dir.join("vz"),
            images_dir.join("kernel"),
            images_dir.join("initrd"),
            offline,
            true,
            oci_config,
        )
        .with_unpacker(fake_unpacker(unpack_calls))
    }

    #[test]
    fn default_aliases_use_base_image_with_zero_network() {
        let dir = tempfile::tempdir().unwrap();
        let mut ext4 = vec![0_u8; 2048];
        ext4[0x438] = 0x53;
        ext4[0x439] = 0xEF;
        fs::write(dir.path().join("default.ext4"), &ext4).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let resolver = test_resolver(dir.path(), true, calls.clone());
        for alias in DEFAULT_ALIASES {
            let image = resolver.resolve(alias, None).unwrap();
            assert_eq!(image.disk_path, dir.path().join("default.ext4"));
            assert_eq!(image.architecture, SandboxArchitecture::Arm64);
            assert_eq!(image.image_ref, CANONICAL_DEFAULT_IMAGE);
        }
        assert!(matches!(
            resolver.resolve("node24", Some(SandboxArchitecture::X86_64)),
            Err(SandboxError::Unsupported { operation }) if operation == "architecture"
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn caches_multiarch_tags_hits_head_fails_closed_on_auth_and_removes() {
        let registry = MockRegistry::new();
        let arm_digest = registry.insert_image("app", None, "arm64", Some("/srv"), b"arm-layer");
        let amd_digest = registry.insert_image("app", None, "amd64", Some("/../bad"), b"amd-layer");
        registry.insert_multiarch_index("app", "v1", &arm_digest, &amd_digest);
        let host = registry.clone().start().await;

        let dir = tempfile::tempdir().unwrap();
        let unpacks = Arc::new(AtomicUsize::new(0));
        let resolver = test_resolver(dir.path(), false, unpacks.clone());
        let tag_ref = format!("{host}/app:v1");

        // 1. Pull arm64 default -> populates arm64 cache + preserves /srv WORKDIR.
        let r1 = resolver.pull_image(&tag_ref, None).await.unwrap();
        assert_eq!(r1.architecture, SandboxArchitecture::Arm64);
        assert_eq!(r1.default_cwd.as_deref(), Some("/srv"));
        assert_eq!(unpacks.load(Ordering::SeqCst), 1);

        // 2. Pull amd64 on same tag -> pulls amd64 without clobbering arm64; unsafe WORKDIR ignored.
        let r2 = resolver
            .pull_image(&tag_ref, Some(SandboxArchitecture::X86_64))
            .await
            .unwrap();
        assert_eq!(r2.architecture, SandboxArchitecture::X86_64);
        assert_eq!(r2.default_cwd, None);
        assert_eq!(unpacks.load(Ordering::SeqCst), 2);

        // 3. Re-pull arm64 -> single HEAD check, 0 extra GET/unpack calls.
        let gets_before = registry.get_calls.load(Ordering::SeqCst);
        let r3 = resolver.pull_image(&tag_ref, None).await.unwrap();
        assert_eq!(r3.disk_path, r1.disk_path);
        assert_eq!(registry.get_calls.load(Ordering::SeqCst), gets_before);
        assert_eq!(unpacks.load(Ordering::SeqCst), 2);

        // 4. Digest-pinned index pull -> zero network calls.
        let heads_before = registry.head_calls.load(Ordering::SeqCst);
        let pinned = resolver
            .pull_image(&format!("{host}/app@{arm_digest}"), None)
            .await
            .unwrap();
        assert_eq!(pinned.disk_path, r1.disk_path);
        assert_eq!(registry.head_calls.load(Ordering::SeqCst), heads_before);
        assert_eq!(registry.get_calls.load(Ordering::SeqCst), gets_before);

        // 5. Auth and 404 failures fail closed even when cached!
        for status in [StatusCode::UNAUTHORIZED, StatusCode::NOT_FOUND] {
            *registry.auth_status.lock().unwrap() = Some(status);
            assert!(resolver.pull_image(&tag_ref, None).await.is_err());
        }
        *registry.auth_status.lock().unwrap() = None;

        // 6. Upstream tag digest update triggers re-pull and unpack.
        let new_arm_digest =
            registry.insert_image("app", None, "arm64", Some("/app2"), b"arm-layer-v2");
        registry.insert_multiarch_index("app", "v1", &new_arm_digest, &amd_digest);
        let updated = resolver.pull_image(&tag_ref, None).await.unwrap();
        assert_eq!(updated.default_cwd.as_deref(), Some("/app2"));
        assert_eq!(unpacks.load(Ordering::SeqCst), 3);

        // 7. Offline mode serves cached tag.
        let offline_resolver = test_resolver(dir.path(), true, unpacks.clone());
        let off = offline_resolver.pull_image(&tag_ref, None).await.unwrap();
        assert_eq!(off.disk_path, updated.disk_path);

        // 8. Network unreachable error while online falls back cleanly to cached tag.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_host = listener.local_addr().unwrap();
        drop(listener);
        let dead_ref = format!("{closed_host}/app:v1");
        resolver
            .inner
            .record_tag_for_test(Some(&dead_ref), &new_arm_digest, &new_arm_digest, "arm64")
            .unwrap();
        let net_fallback = resolver.pull_image(&dead_ref, None).await.unwrap();
        assert_eq!(net_fallback.disk_path, updated.disk_path);

        // 9. Holding a disk lease blocks remove_image with Conflict until released.
        drop((r1, r2, r3, pinned, updated, off, net_fallback));
        resolver.remove_image(&dead_ref).unwrap();
        let held = resolver.pull_image(&tag_ref, None).await.unwrap();
        assert!(held.disk_lease.is_some());
        assert!(matches!(
            resolver.remove_image(&tag_ref),
            Err(SandboxError::Conflict { .. })
        ));
        drop(held);

        // 10. list_images & remove_image clean up tags and orphaned digests once unleased.
        let listed = resolver.list_images().unwrap();
        assert_eq!(listed.len(), 3);
        let removed = resolver.remove_image(&tag_ref).unwrap();
        assert_eq!(removed.removed_tags, vec![tag_ref]);
        assert_eq!(removed.removed_digests.len(), 1);
        assert_eq!(resolver.list_images().unwrap().len(), 2);
        for remaining in resolver.list_images().unwrap() {
            resolver.remove_image(&remaining.digest).unwrap();
        }
        assert!(resolver.list_images().unwrap().is_empty());
    }

    #[tokio::test]
    async fn online_unspecified_arch_prefers_arm64_even_after_amd64_pull() {
        let registry = MockRegistry::new();
        let arm_digest = registry.insert_image("app", None, "arm64", Some("/arm"), b"arm");
        let amd_digest = registry.insert_image("app", None, "amd64", Some("/amd"), b"amd");
        registry.insert_multiarch_index("app", "multi", &arm_digest, &amd_digest);
        let host = registry.start().await;

        let dir = tempfile::tempdir().unwrap();
        let unpacks = Arc::new(AtomicUsize::new(0));
        let resolver = test_resolver(dir.path(), false, unpacks.clone());
        let tag_ref = format!("{host}/app:multi");

        let x86 = resolver
            .pull_image(&tag_ref, Some(SandboxArchitecture::X86_64))
            .await
            .unwrap();
        assert_eq!(x86.architecture, SandboxArchitecture::X86_64);

        let default_pull = resolver.pull_image(&tag_ref, None).await.unwrap();
        assert_eq!(default_pull.architecture, SandboxArchitecture::Arm64);
        assert_eq!(default_pull.default_cwd.as_deref(), Some("/arm"));
        assert_eq!(unpacks.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn sanitize_working_dir_rejects_terminal_control_sequences() {
        assert_eq!(sanitize_working_dir(Some("/srv")), Some("/srv".to_string()));
        assert_eq!(sanitize_working_dir(Some("/srv\x1b[31m")), None);
        assert_eq!(sanitize_working_dir(Some("/srv\x07")), None);
    }

    #[test]
    fn from_config_disables_amd64_when_rosetta_is_false() {
        let config = VzConfig {
            supported_architectures: vec![SandboxArchitecture::Arm64, SandboxArchitecture::X86_64],
            rosetta: false,
            ..VzConfig::default()
        };
        let resolver = VzImageResolver::from_config(&config);
        assert_eq!(
            resolver.inner.supported_architectures(),
            &[SandboxArchitecture::Arm64]
        );
    }

    #[tokio::test]
    async fn removing_index_digest_preserves_shared_platform_disk_used_by_other_tag() {
        let registry = MockRegistry::new();
        let shared_arm = registry.insert_image("app", None, "arm64", Some("/shared"), b"shared");
        let amd_a = registry.insert_image("app", None, "amd64", Some("/a"), b"amd-a");
        let amd_b = registry.insert_image("app", None, "amd64", Some("/b"), b"amd-b");
        let idx_a = registry.insert_multiarch_index("app", "a", &shared_arm, &amd_a);
        let _idx_b = registry.insert_multiarch_index("app", "b", &shared_arm, &amd_b);
        let host = registry.start().await;

        let dir = tempfile::tempdir().unwrap();
        let resolver = test_resolver(dir.path(), false, Arc::new(AtomicUsize::new(0)));
        let res_a = resolver
            .pull_image(&format!("{host}/app:a"), None)
            .await
            .unwrap();
        let res_b = resolver
            .pull_image(&format!("{host}/app:b"), None)
            .await
            .unwrap();
        assert_eq!(res_a.disk_path, res_b.disk_path);
        drop((res_a, res_b));

        let removed = resolver.remove_image(&idx_a).unwrap();
        assert!(removed.removed_digests.is_empty());
        assert_eq!(removed.removed_tags, vec![format!("{host}/app:a")]);
        let remaining = resolver.list_images().unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].tags, vec![format!("{host}/app:b")]);
        assert!(remaining[0].disk_path.is_file());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resolves_via_sync_bridge_inside_tokio_runtime() {
        let registry = MockRegistry::new();
        registry.insert_image("app", Some("ok"), "arm64", Some("/app"), b"layer");
        let host = registry.start().await;
        let dir = tempfile::tempdir().unwrap();
        let resolver = test_resolver(dir.path(), false, Arc::new(AtomicUsize::new(0)));
        let image = resolver.resolve(&format!("{host}/app:ok"), None).unwrap();
        assert_eq!(image.default_cwd.as_deref(), Some("/app"));
    }
}
