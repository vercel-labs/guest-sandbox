//! Preparing and verifying one pinned base disk image before accepting guest work.

use anyhow::{bail, ensure, Context};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

const RUNTIME_MANIFEST_FILE: &str = "runtime-image.manifest.json";

#[derive(Clone)]
pub(crate) struct Startup {
    cancellation: CancellationToken,
    started: Instant,
}

impl Startup {
    pub(crate) fn new() -> Self {
        Self {
            cancellation: CancellationToken::new(),
            started: Instant::now(),
        }
    }

    pub(crate) fn cancellation(&self) -> CancellationToken {
        self.cancellation.clone()
    }

    pub(crate) fn check_cancelled(&self) -> anyhow::Result<()> {
        if self.cancellation.is_cancelled() {
            return Err(StartupCancelled.into());
        }
        Ok(())
    }

    pub(crate) fn phase(&self, name: &'static str) -> anyhow::Result<Phase> {
        self.check_cancelled()?;
        let phase = Phase {
            startup: self.clone(),
            name,
            started: Instant::now(),
        };
        phase.report("started", None);
        Ok(phase)
    }

    pub(crate) fn cancelled(&self) {
        emit(&json!({
            "event": "local-sandbox-daemon-startup",
            "state": "cancelled",
            "elapsedMs": self.started.elapsed().as_millis(),
        }));
    }
}

#[derive(Debug)]
pub(crate) struct StartupCancelled;

impl std::fmt::Display for StartupCancelled {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("daemon startup cancelled")
    }
}

impl std::error::Error for StartupCancelled {}

pub(crate) struct Phase {
    startup: Startup,
    name: &'static str,
    started: Instant,
}

impl Phase {
    fn report(&self, state: &str, bytes: Option<(u64, u64)>) {
        let mut event = json!({
            "event": "local-sandbox-daemon-startup",
            "phase": self.name,
            "state": state,
            "elapsedMs": self.startup.started.elapsed().as_millis(),
            "phaseElapsedMs": self.started.elapsed().as_millis(),
        });
        if let Some((done, total)) = bytes {
            event["bytesVerified"] = done.into();
            event["totalBytes"] = total.into();
        }
        emit(&event);
    }

    pub(crate) fn complete(self) -> anyhow::Result<()> {
        self.startup.check_cancelled()?;
        self.report("completed", None);
        Ok(())
    }
}

fn emit(event: &Value) {
    // Progress is diagnostic output, never a reason to abandon owned resources.
    let _ = writeln!(std::io::stderr().lock(), "{event}");
}

/// Pin `installed` into `<instance>/base.img`, stream-hash it, and verify any
/// optional digest sidecar or runtime image manifest adjacent to `installed`.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn prepare_image(
    installed: &Path,
    instance: &Path,
    startup: &Startup,
) -> anyhow::Result<(PathBuf, String)> {
    prepare_image_with_expected(installed, instance, None, startup)
}

/// Variant of [`prepare_image`] that additionally enforces `expected_digest_pin`
/// (from `runtime-lock.json` when booting the auto-pulled default image).
#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", target_os = "windows", test)),
    allow(dead_code)
)]
pub(crate) fn prepare_image_with_expected(
    installed: &Path,
    instance: &Path,
    expected_digest_pin: Option<&str>,
    startup: &Startup,
) -> anyhow::Result<(PathBuf, String)> {
    let phase = startup.phase("inspect_image")?;
    local_sandbox_core::runtime::validate_ext4_disk_image(installed)
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    let from_files = inspect_image_expectations(installed)?;
    let normalized_pin = expected_digest_pin.map(str::to_ascii_lowercase);
    let expected = match (normalized_pin, from_files) {
        (Some(pin), Some(file_digest)) => {
            ensure!(
                pin == file_digest,
                "image digest pin {pin} differs from adjacent manifest/sidecar {file_digest}"
            );
            Some(pin)
        }
        (Some(pin), None) => Some(pin),
        (None, other) => other,
    };
    phase.complete()?;
    pin_instance_image(installed, instance, expected.as_deref(), startup)
}

/// Inspect optional `<image>.sha256` and `runtime-image.manifest.json` files
/// adjacent to `image` and return the expected lowercase hex SHA-256, if any.
fn inspect_image_expectations(image: &Path) -> anyhow::Result<Option<String>> {
    let sidecar = read_optional_sidecar_digest(image)?;
    let manifest_path = image.with_file_name(RUNTIME_MANIFEST_FILE);
    let manifest = match fs::read(&manifest_path) {
        Ok(bytes) => Some(
            serde_json::from_slice::<Value>(&bytes)
                .with_context(|| format!("parse {}", manifest_path.display()))?,
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(error).with_context(|| format!("read {}", manifest_path.display()));
        }
    };
    let manifest_digest = manifest
        .as_ref()
        .map(|manifest| {
            verify_manifest_identity(
                manifest,
                sidecar.as_deref(),
                option_env!("LOCAL_SANDBOX_BUILD_COMMIT").filter(|value| !value.is_empty()),
                option_env!("LOCAL_SANDBOX_BUILD_TREE").filter(|value| !value.is_empty()),
            )
        })
        .transpose()?;
    Ok(sidecar.or(manifest_digest))
}

fn read_optional_sidecar_digest(image: &Path) -> anyhow::Result<Option<String>> {
    let path = image_digest_path(image);
    let contents = match fs::read_to_string(&path) {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
    };
    let token = contents
        .split_whitespace()
        .next()
        .with_context(|| format!("digest sidecar {} is empty", path.display()))?;
    normalize_sha256(token, "image digest sidecar").map(Some)
}

fn verify_manifest_identity(
    manifest: &Value,
    sidecar_digest: Option<&str>,
    build_commit: Option<&str>,
    build_tree: Option<&str>,
) -> anyhow::Result<String> {
    ensure!(
        manifest["schema_version"] == 1,
        "unsupported runtime image manifest schema_version"
    );
    let expanded = manifest["expanded_sha256"]
        .as_str()
        .context("runtime image manifest is missing expanded_sha256")?;
    let expanded = normalize_sha256(expanded, "runtime image manifest expanded_sha256")?;
    if let Some(sidecar) = sidecar_digest {
        ensure!(
            expanded == sidecar,
            "runtime image manifest expanded_sha256 differs from digest sidecar"
        );
    }
    if let (Some(expected_commit), Some(actual_commit)) = (
        build_commit.filter(|value| !value.is_empty()),
        manifest["producer"]["commit"]
            .as_str()
            .filter(|value| !value.is_empty()),
    ) {
        ensure!(
            actual_commit == expected_commit,
            "runtime image producer commit differs from this daemon build"
        );
    }
    if let (Some(expected_tree), Some(actual_tree)) = (
        build_tree.filter(|value| !value.is_empty()),
        manifest["producer"]["tree"]
            .as_str()
            .filter(|value| !value.is_empty()),
    ) {
        ensure!(
            actual_tree == expected_tree,
            "runtime image producer tree differs from this daemon build"
        );
    }
    Ok(expanded)
}

fn normalize_sha256(value: &str, label: &str) -> anyhow::Result<String> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("{label} must be a 64-character hex sha256 digest");
    }
    Ok(value.to_ascii_lowercase())
}

fn image_digest_path(image: &Path) -> PathBuf {
    let mut path = image.as_os_str().to_os_string();
    path.push(".sha256");
    PathBuf::from(path)
}

fn pin_instance_image(
    installed: &Path,
    instance: &Path,
    expected: Option<&str>,
    startup: &Startup,
) -> anyhow::Result<(PathBuf, String)> {
    // Pin before verifying, so a later installation cannot change this instance.
    let phase = startup.phase("pin_image")?;
    let pinned = instance.join("base.img");
    match fs::symlink_metadata(&pinned) {
        Ok(metadata) => {
            ensure!(
                !metadata.file_type().is_symlink(),
                "pinned image must not be a symlink"
            );
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            local_sandbox_core::runtime::copy_base_image(installed, &pinned)?;
        }
        Err(error) => return Err(error.into()),
    }
    phase.complete()?;
    let digest = verified_image_digest(&pinned, expected, startup)?;
    Ok((pinned, digest))
}

fn verified_image_digest(
    image: &Path,
    expected: Option<&str>,
    startup: &Startup,
) -> anyhow::Result<String> {
    let phase = startup.phase("verify_image")?;
    let mut file = fs::File::open(image)?;
    let total = file.metadata()?.len();
    phase.report("progress", Some((0, total)));
    let mut last_report = Instant::now();
    let digest = verify_reader(&mut file, expected, startup, |done| {
        if last_report.elapsed() >= Duration::from_secs(1) {
            phase.report("progress", Some((done, total)));
            last_report = Instant::now();
        }
    })?;
    // A completed phase means the entire digest was computed and verified. A
    // mismatch or cancellation must never publish verification success.
    phase.report("progress", Some((total, total)));
    phase.complete()?;
    Ok(digest)
}

fn verify_reader(
    reader: &mut impl Read,
    expected: Option<&str>,
    startup: &Startup,
    mut progress: impl FnMut(u64),
) -> anyhow::Result<String> {
    let mut hash = Sha256::new();
    let mut buffer = vec![0; 1024 * 1024];
    let mut done = 0;
    loop {
        startup.check_cancelled()?;
        let count = reader.read(&mut buffer)?;
        startup.check_cancelled()?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
        done += u64::try_from(count)?;
        progress(done);
    }
    let actual = format!("{:x}", hash.finalize());
    if let Some(expected) = expected {
        if expected != actual {
            bail!("installed image differs from its expected sha256 digest");
        }
    }
    Ok(format!("sha256:{actual}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn full_verification_matches_independent_sha256_vectors() {
        for (data, expected) in [
            (
                b"abc".to_vec(),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                vec![b'a'; 1_000_000],
                "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
            ),
        ] {
            assert_eq!(
                verify_reader(
                    &mut Cursor::new(data),
                    Some(expected),
                    &Startup::new(),
                    |_| {}
                )
                .unwrap(),
                format!("sha256:{expected}")
            );
        }
    }

    #[test]
    fn verifies_the_whole_stream_including_the_last_partial_chunk() {
        let data = vec![42; 2 * 1024 * 1024 + 7];
        let expected = format!("{:x}", Sha256::digest(&data));
        let mut progress = Vec::new();
        let digest = verify_reader(
            &mut Cursor::new(&data),
            Some(&expected),
            &Startup::new(),
            |n| {
                progress.push(n);
            },
        )
        .unwrap();
        assert_eq!(digest, format!("sha256:{expected}"));
        assert_eq!(progress, [1_048_576, 2_097_152, 2_097_159]);
        let mut changed = data;
        *changed.last_mut().unwrap() ^= 1;
        assert!(verify_reader(
            &mut Cursor::new(changed),
            Some(&expected),
            &Startup::new(),
            |_| {}
        )
        .is_err());
    }

    #[test]
    fn hashes_image_without_an_expected_digest() {
        let data = b"plain-disk-image";
        let expected = format!("sha256:{:x}", Sha256::digest(data));
        assert_eq!(
            verify_reader(&mut Cursor::new(data), None, &Startup::new(), |_| {}).unwrap(),
            expected
        );
    }

    #[test]
    fn cancellation_during_a_read_cannot_report_or_accept_that_chunk() {
        struct CancelOnRead {
            cancellation: CancellationToken,
            reads: usize,
        }
        impl Read for CancelOnRead {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                self.reads += 1;
                buffer[0] = 42;
                self.cancellation.cancel();
                Ok(1)
            }
        }
        let startup = Startup::new();
        let mut reader = CancelOnRead {
            cancellation: startup.cancellation(),
            reads: 0,
        };
        let error = verify_reader(&mut reader, None, &startup, |_| {
            panic!("cancelled bytes must not be accepted")
        })
        .unwrap_err();
        assert!(error.is::<StartupCancelled>());
        assert_eq!(reader.reads, 1);
    }

    #[test]
    fn cancellation_between_chunks_does_not_read_the_next_chunk() {
        let startup = Startup::new();
        let data = vec![42; 2 * 1024 * 1024];
        let mut reader = Cursor::new(data);
        let error = verify_reader(&mut reader, None, &startup, |_| {
            startup.cancellation().cancel();
        })
        .unwrap_err();
        assert!(error.is::<StartupCancelled>());
        assert_eq!(reader.position(), 1_048_576);
    }

    #[test]
    fn cancelled_phase_cannot_be_completed() {
        let startup = Startup::new();
        let phase = startup.phase("test").unwrap();
        startup.cancellation().cancel();
        assert!(phase.complete().unwrap_err().is::<StartupCancelled>());
        assert!(startup.phase("next").is_err());
    }

    #[test]
    fn manifest_verification_checks_producer_only_when_both_sides_are_set() {
        let commit = "a".repeat(40);
        let tree = "b".repeat(40);
        let digest = "c".repeat(64);
        let manifest = json!({
            "schema_version": 1,
            "producer": { "commit": commit, "tree": tree },
            "expanded_sha256": digest,
        });

        assert_eq!(
            verify_manifest_identity(&manifest, Some(&digest), Some(&commit), Some(&tree)).unwrap(),
            digest
        );
        // Local development builds without CI env vars accept the manifest.
        assert_eq!(
            verify_manifest_identity(&manifest, Some(&digest), None, None).unwrap(),
            digest
        );
        // Manifests without producer metadata are accepted even when CI env vars are set.
        let minimal = json!({ "schema_version": 1, "expanded_sha256": digest });
        assert_eq!(
            verify_manifest_identity(&minimal, None, Some(&commit), Some(&tree)).unwrap(),
            digest
        );
        // Mismatched sidecar or mismatched CI producer fails.
        assert!(verify_manifest_identity(&manifest, Some(&"0".repeat(64)), None, None).is_err());
        assert!(verify_manifest_identity(
            &manifest,
            Some(&digest),
            Some(&"e".repeat(40)),
            Some(&tree)
        )
        .is_err());
    }

    fn ext4_stub(tag: &[u8]) -> Vec<u8> {
        let mut buf = vec![0_u8; 4096];
        buf[0x438] = 0x53;
        buf[0x439] = 0xEF;
        let len = tag.len().min(64);
        buf[..len].copy_from_slice(&tag[..len]);
        buf
    }

    #[test]
    fn prepare_image_works_without_sidecar_or_manifest() {
        let root = tempfile::tempdir().unwrap();
        let instance = root.path().join("instance");
        fs::create_dir(&instance).unwrap();
        let installed = root.path().join("base.ext4");
        let bytes = ext4_stub(b"generic ext4 disk");
        fs::write(&installed, &bytes).unwrap();
        let expected = format!("sha256:{:x}", Sha256::digest(&bytes));

        let (pinned, digest) = prepare_image(&installed, &instance, &Startup::new()).unwrap();
        assert_eq!(pinned, instance.join("base.img"));
        assert_eq!(digest, expected);
    }

    #[test]
    fn prepare_image_rejects_legacy_uefi_gpt_disk_image() {
        let root = tempfile::tempdir().unwrap();
        let instance = root.path().join("instance");
        fs::create_dir(&instance).unwrap();
        let legacy = root.path().join("legacy-base.img");
        let mut gpt = vec![0_u8; 4096];
        gpt[0x1FE] = 0x55;
        gpt[0x1FF] = 0xAA;
        gpt[0x200..0x208].copy_from_slice(b"EFI PART");
        fs::write(&legacy, gpt).unwrap();

        let err = prepare_image(&legacy, &instance, &Startup::new())
            .unwrap_err()
            .to_string();
        assert!(err.contains("GPT/UEFI"), "{err}");
        assert!(!instance.join("base.img").exists());
    }

    #[test]
    fn instance_image_does_not_follow_installed_image_replacement() {
        let root = tempfile::tempdir().unwrap();
        let instance = root.path().join("instance");
        fs::create_dir(&instance).unwrap();
        let installed = root.path().join("custom-disk.raw");
        fs::write(&installed, b"original environment").unwrap();
        let digest = format!("{:x}", Sha256::digest(b"original environment"));
        fs::write(
            image_digest_path(&installed),
            format!("{digest}  base.img\n"),
        )
        .unwrap();

        let (pinned, identity) =
            pin_instance_image(&installed, &instance, Some(&digest), &Startup::new()).unwrap();
        fs::write(&installed, b"new environment").unwrap();
        assert_eq!(fs::read(&pinned).unwrap(), b"original environment");
        assert_eq!(identity, format!("sha256:{digest}"));
        assert!(verified_image_digest(&installed, Some(&digest), &Startup::new()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn pin_instance_image_refuses_symlinks() {
        let root = tempfile::tempdir().unwrap();
        let instance = root.path().join("instance");
        fs::create_dir(&instance).unwrap();
        let installed = root.path().join("source.img");
        fs::write(&installed, b"source").unwrap();
        std::os::unix::fs::symlink(&installed, instance.join("base.img")).unwrap();

        let error = pin_instance_image(&installed, &instance, None, &Startup::new())
            .unwrap_err()
            .to_string();
        assert!(error.contains("symlink"), "{error}");
    }
}
