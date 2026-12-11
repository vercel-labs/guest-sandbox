//! Prebuilt pure-OCI ext4 runtime disk bundles.
//!
//! Packages and restores verified zstd-compressed pure ext4 disk images with
//! digest manifests for direct-kernel `local-sandbox-vz` boot (RFC 0011).

use anyhow::{bail, Context};
use clap::Subcommand;
use local_sandbox_core::runtime::validate_ext4_disk_image;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
};

use crate::image_bundle::{self, ImageBundleProducer};

const MANIFEST: &str = "runtime-image.manifest.json";
const DEFAULT_PROFILE: &str = "base";
const DEFAULT_BASE_DOCKERFILE: &str = include_str!("../../../docker/runtime-node24.Dockerfile");

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Package a validated pure-OCI ext4 image into a verified zstd bundle.
    Build {
        /// Path to an unpacked pure ext4 filesystem image.
        #[arg(long)]
        from_ext4: PathBuf,
        /// New directory for the compressed disk and manifest.
        #[arg(long)]
        output: PathBuf,
        /// Optional Dockerfile path whose contents identify the image recipe.
        /// Defaults to the built-in generic Linux/Node/bash base recipe.
        #[arg(long)]
        dockerfile: Option<PathBuf>,
    },
    /// Verify and restore a pure-OCI ext4 runtime disk bundle into a new directory.
    Install {
        /// Path to the bundle directory containing `base.img.zst` and `runtime-image.manifest.json`.
        #[arg(long)]
        from_bundle: PathBuf,
        /// New installation directory; existing images are never overwritten.
        #[arg(long)]
        output: PathBuf,
        /// Optional Dockerfile path expected by the bundle manifest.
        /// Defaults to the built-in generic Linux/Node/bash base recipe.
        #[arg(long)]
        dockerfile: Option<PathBuf>,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct Manifest {
    schema_version: u32,
    profile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    producer: Option<ImageBundleProducer>,
    target_arch: String,
    recipe_sha256: String,
    compressed_sha256: String,
    compressed_size: u64,
    expanded_sha256: String,
    expanded_size: u64,
}

pub(crate) fn run(command: Command) -> anyhow::Result<()> {
    match command {
        Command::Build {
            from_ext4,
            output,
            dockerfile,
        } => {
            let recipe_sha256 = resolve_recipe_sha256(dockerfile.as_deref())?;
            let manifest = build(&from_ext4, &output, &recipe_sha256)?;
            println!("{}", serde_json::to_string_pretty(&manifest)?);
        }
        Command::Install {
            from_bundle,
            output,
            dockerfile,
        } => {
            let recipe_sha256 = resolve_recipe_sha256(dockerfile.as_deref())?;
            let manifest =
                read_verified_manifest(&from_bundle, compiled_producer().as_ref(), &recipe_sha256)?;
            let parent = output
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            fs::create_dir_all(parent)?;
            let name = output
                .file_name()
                .context("installation needs a directory name")?;
            let lock_path = parent.join(format!(".{}.install.lock", name.to_string_lossy()));
            let lock = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .open(lock_path)?;
            lock.try_lock().map_err(|error| match error {
                fs::TryLockError::WouldBlock => {
                    anyhow::anyhow!("another image installation is in progress")
                }
                fs::TryLockError::Error(io_err) => {
                    anyhow::Error::new(io_err).context("another image installation is in progress")
                }
            })?;
            if output.exists() {
                bail!("image installation {} already exists", output.display());
            }
            let staging = tempfile::Builder::new()
                .prefix(".runtime-image-install-")
                .tempdir_in(parent)?;
            restore(&from_bundle, staging.path(), &manifest)?;
            let restored_image = staging.path().join("base.img");
            validate_ext4_disk_image(&restored_image)
                .map_err(|error| anyhow::anyhow!(error.to_string()))
                .context("validate restored ext4 image before installation")?;
            fs::rename(staging.path(), &output).context("promote verified runtime image")?;
            println!(
                "{}",
                serde_json::json!({
                    "image": output.join("base.img"),
                    "imageDigest": format!("sha256:{}", manifest.expanded_sha256),
                    "producer": manifest.producer,
                })
            );
        }
    }
    Ok(())
}

fn resolve_recipe_sha256(dockerfile: Option<&Path>) -> anyhow::Result<String> {
    match dockerfile {
        Some(path) => {
            if !path.is_file() {
                bail!("dockerfile {} is not a file", path.display());
            }
            image_bundle::sha256_file(path)
        }
        None => Ok(image_bundle::sha256_bytes(
            DEFAULT_BASE_DOCKERFILE.as_bytes(),
        )),
    }
}

fn compiled_producer() -> Option<ImageBundleProducer> {
    let commit = option_env!("LOCAL_SANDBOX_BUILD_COMMIT").unwrap_or("");
    let tree = option_env!("LOCAL_SANDBOX_BUILD_TREE").unwrap_or("");
    if is_git_oid(commit) && is_git_oid(tree) {
        Some(ImageBundleProducer {
            commit: commit.to_string(),
            tree: tree.to_string(),
        })
    } else {
        None
    }
}

fn is_git_oid(oid: &str) -> bool {
    oid.len() == 40 && oid.bytes().all(|b| b.is_ascii_hexdigit())
}

fn build(ext4_image: &Path, output: &Path, recipe_sha256: &str) -> anyhow::Result<Manifest> {
    if !ext4_image.is_file() {
        bail!(
            "ext4 image {} is missing or not a file",
            ext4_image.display()
        );
    }
    validate_ext4_disk_image(ext4_image).map_err(|error| anyhow::anyhow!(error.to_string()))?;
    if output.exists() {
        bail!("bundle output {} already exists", output.display());
    }
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let staging = tempfile::Builder::new()
        .prefix(".runtime-image-bundle-")
        .tempdir_in(parent)?;
    let archive = staging.path().join(image_bundle::IMAGE_BUNDLE_ARCHIVE);
    let (expanded_sha256, expanded_size) = image_bundle::compress_image(ext4_image, &archive)?;
    let manifest = Manifest {
        schema_version: 1,
        profile: DEFAULT_PROFILE.into(),
        producer: compiled_producer(),
        target_arch: "linux/arm64".into(),
        recipe_sha256: recipe_sha256.into(),
        compressed_sha256: image_bundle::sha256_file(&archive)?,
        compressed_size: fs::metadata(&archive)?.len(),
        expanded_sha256,
        expanded_size,
    };
    validate(&manifest, compiled_producer().as_ref(), recipe_sha256)?;
    fs::write(
        staging.path().join(MANIFEST),
        serde_json::to_vec_pretty(&manifest)?,
    )?;
    fs::rename(staging.path(), output)?;
    Ok(manifest)
}

fn validate(
    manifest: &Manifest,
    expected_producer: Option<&ImageBundleProducer>,
    expected_recipe_sha256: &str,
) -> anyhow::Result<()> {
    if manifest.schema_version != 1
        || manifest.profile != DEFAULT_PROFILE
        || manifest.target_arch != "linux/arm64"
    {
        bail!("unsupported runtime image schema, profile, or architecture");
    }
    if let (Some(expected), Some(actual)) = (expected_producer, manifest.producer.as_ref()) {
        if actual != expected {
            bail!("runtime image and installer must come from the same source build");
        }
    }
    if manifest.recipe_sha256 != expected_recipe_sha256 {
        bail!("runtime recipe differs from the installer");
    }
    for (label, hash) in [
        ("compressed disk", &manifest.compressed_sha256),
        ("expanded disk", &manifest.expanded_sha256),
    ] {
        image_bundle::validate_sha256(label, hash)?;
    }
    if manifest.expanded_size == 0
        || manifest.expanded_size > image_bundle::MAX_RESTORED_IMAGE_SIZE_BYTES
        || manifest.compressed_size == 0
    {
        bail!("runtime image has an invalid size");
    }
    Ok(())
}

fn read_verified_manifest(
    directory: &Path,
    expected_producer: Option<&ImageBundleProducer>,
    expected_recipe_sha256: &str,
) -> anyhow::Result<Manifest> {
    let manifest: Manifest = serde_json::from_slice(&fs::read(directory.join(MANIFEST))?)?;
    validate(&manifest, expected_producer, expected_recipe_sha256)?;
    let archive = directory.join(image_bundle::IMAGE_BUNDLE_ARCHIVE);
    if fs::metadata(&archive)?.len() != manifest.compressed_size
        || image_bundle::sha256_file(&archive)? != manifest.compressed_sha256
    {
        bail!("runtime compressed disk differs from its manifest");
    }
    Ok(manifest)
}

fn restore(directory: &Path, staging: &Path, manifest: &Manifest) -> anyhow::Result<()> {
    image_bundle::restore_sparse_image(
        &directory.join(image_bundle::IMAGE_BUNDLE_ARCHIVE),
        &staging.join("base.img"),
        manifest.expanded_size,
        &manifest.expanded_sha256,
    )?;
    fs::write(
        staging.join("base.img.sha256"),
        format!("{}  base.img\n", manifest.expanded_sha256),
    )?;
    fs::write(staging.join(MANIFEST), serde_json::to_vec_pretty(manifest)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ext4_stub_bytes() -> Vec<u8> {
        let mut buf = vec![0_u8; 8192];
        buf[0x438] = 0x53;
        buf[0x439] = 0xEF;
        buf[..16].copy_from_slice(b"guest filesystem");
        buf
    }

    fn fixture(directory: &Path, recipe_sha256: &str) -> Manifest {
        let image = directory.join("source.ext4");
        fs::write(&image, ext4_stub_bytes()).unwrap();
        let archive = directory.join(image_bundle::IMAGE_BUNDLE_ARCHIVE);
        let (expanded_sha256, expanded_size) =
            image_bundle::compress_image(&image, &archive).unwrap();
        let manifest = Manifest {
            schema_version: 1,
            profile: DEFAULT_PROFILE.into(),
            producer: Some(ImageBundleProducer {
                commit: "a".repeat(40),
                tree: "b".repeat(40),
            }),
            target_arch: "linux/arm64".into(),
            recipe_sha256: recipe_sha256.into(),
            compressed_sha256: image_bundle::sha256_file(&archive).unwrap(),
            compressed_size: fs::metadata(archive).unwrap().len(),
            expanded_sha256,
            expanded_size,
        };
        fs::write(
            directory.join(MANIFEST),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        manifest
    }

    #[test]
    fn builds_and_restores_verified_ext4_bundle() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source.ext4");
        fs::write(&source, ext4_stub_bytes()).unwrap();
        let bundle = root.path().join("bundle");
        let recipe_sha256 = resolve_recipe_sha256(None).unwrap();

        let built = build(&source, &bundle, &recipe_sha256).unwrap();
        let manifest =
            read_verified_manifest(&bundle, built.producer.as_ref(), &recipe_sha256).unwrap();
        let staging = tempfile::tempdir().unwrap();
        restore(&bundle, staging.path(), &manifest).unwrap();
        let restored = staging.path().join("base.img");
        validate_ext4_disk_image(&restored).unwrap();
        assert_eq!(fs::read(&restored).unwrap(), fs::read(&source).unwrap());
        assert!(fs::read_to_string(staging.path().join("base.img.sha256"))
            .unwrap()
            .starts_with(&manifest.expanded_sha256));
    }

    #[test]
    fn supports_explicit_dockerfile_recipe_verification() {
        let bundle = tempfile::tempdir().unwrap();
        let dockerfile = bundle.path().join("Dockerfile");
        fs::write(&dockerfile, "FROM amazonlinux:2023\n").unwrap();
        let recipe_sha256 = resolve_recipe_sha256(Some(&dockerfile)).unwrap();
        let expected = fixture(bundle.path(), &recipe_sha256);

        let manifest =
            read_verified_manifest(bundle.path(), expected.producer.as_ref(), &recipe_sha256)
                .unwrap();
        assert_eq!(manifest.profile, "base");

        let default_sha = resolve_recipe_sha256(None).unwrap();
        assert!(
            read_verified_manifest(bundle.path(), expected.producer.as_ref(), &default_sha)
                .unwrap_err()
                .to_string()
                .contains("recipe differs")
        );
    }

    #[test]
    fn rejects_mismatched_build_and_corrupt_archive() {
        let bundle = tempfile::tempdir().unwrap();
        let recipe_sha256 = resolve_recipe_sha256(None).unwrap();
        let manifest = fixture(bundle.path(), &recipe_sha256);
        let other = ImageBundleProducer {
            commit: "e".repeat(40),
            tree: "b".repeat(40),
        };
        assert!(
            read_verified_manifest(bundle.path(), Some(&other), &recipe_sha256)
                .unwrap_err()
                .to_string()
                .contains("same source build")
        );
        let archive = bundle.path().join(image_bundle::IMAGE_BUNDLE_ARCHIVE);
        let mut bytes = fs::read(&archive).unwrap();
        bytes[0] ^= 1;
        fs::write(archive, bytes).unwrap();
        assert!(
            read_verified_manifest(bundle.path(), manifest.producer.as_ref(), &recipe_sha256)
                .unwrap_err()
                .to_string()
                .contains("differs from its manifest")
        );
    }

    #[test]
    fn rejects_wrong_expanded_identity_and_oversized_disks() {
        let bundle = tempfile::tempdir().unwrap();
        let recipe_sha256 = resolve_recipe_sha256(None).unwrap();
        let mut manifest = fixture(bundle.path(), &recipe_sha256);
        let staging = tempfile::tempdir().unwrap();
        manifest.expanded_sha256 = "0".repeat(64);
        assert!(restore(bundle.path(), staging.path(), &manifest).is_err());
        manifest.expanded_size = image_bundle::MAX_RESTORED_IMAGE_SIZE_BYTES + 1;
        assert!(validate(&manifest, manifest.producer.as_ref(), &recipe_sha256).is_err());
    }
}
