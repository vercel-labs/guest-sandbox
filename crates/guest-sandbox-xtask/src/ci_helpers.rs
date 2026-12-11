//! Typed CI verification and packaging helpers replacing inline workflow scripts.

use std::collections::HashMap;
use std::env;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};

use crate::hash::sha256_file_with_size;

/// CLI arguments for `crate-version`.
#[derive(Debug, Args)]
pub(crate) struct CrateVersionArgs {
    /// Path to a crate's `Cargo.toml`.
    pub(crate) manifest_path: PathBuf,
}

/// Supported kernel architectures for `verify-kernel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum KernelArch {
    /// ARM64 uncompressed Linux `Image` (`ARMd` magic at `0x38`).
    Arm64,
    /// `x86_64` uncompressed ELF 64-bit `vmlinux` (`e_machine == 62`).
    #[value(name = "x86_64")]
    X86_64,
}

/// CLI arguments for `verify-kernel`.
#[derive(Debug, Args)]
pub(crate) struct VerifyKernelArgs {
    /// Expected architecture (`arm64` or `x86_64`).
    #[arg(long, value_enum)]
    pub(crate) arch: KernelArch,

    /// Path to the extracted `vmlinux` image.
    pub(crate) path: PathBuf,
}

/// CLI arguments for `verify-ext4`.
#[derive(Debug, Args)]
pub(crate) struct VerifyExt4Args {
    /// Path to the ext4 disk image.
    pub(crate) path: PathBuf,
}

/// CLI arguments for `hash-dir-files`.
#[derive(Debug, Args)]
pub(crate) struct HashDirFilesArgs {
    /// Directory containing files to hash.
    pub(crate) dir: PathBuf,

    /// File names to exclude (may be repeated).
    #[arg(long)]
    pub(crate) exclude: Vec<String>,
}

/// CLI arguments for `verify-oci-manifest-checksums`.
#[derive(Debug, Args)]
pub(crate) struct VerifyOciManifestChecksumsArgs {
    /// Path to remote OCI manifest JSON fetched via `oras manifest fetch`.
    pub(crate) manifest: PathBuf,

    /// Path to local `SHA256SUMS` file.
    pub(crate) sha256sums: PathBuf,

    /// Layer titles required to exist in the OCI manifest (may be repeated).
    #[arg(long)]
    pub(crate) require_layer: Vec<String>,
}

/// CLI arguments for `prepare-apple-signing`.
#[derive(Debug, Args)]
pub(crate) struct PrepareAppleSigningArgs {
    /// Directory to write `developer-id.p12`, `p12-password`, and `api-key.json` (`0600`).
    #[arg(long)]
    pub(crate) signing_dir: PathBuf,
}

/// CLI arguments for `verify-vz-version`.
#[derive(Debug, Args)]
pub(crate) struct VerifyVzVersionArgs {
    /// Expected `build.version`.
    #[arg(long)]
    pub(crate) version: String,

    /// Expected `build.build_key`.
    #[arg(long)]
    pub(crate) build_key: String,

    /// Expected `build.source_revision`.
    #[arg(long)]
    pub(crate) source_revision: String,
}

#[derive(Debug, Serialize)]
struct HashedFileEntry {
    file: String,
    sha256: String,
    size: u64,
}

#[derive(Debug, Deserialize)]
struct OciManifest {
    #[serde(default)]
    layers: Vec<OciLayer>,
}

#[derive(Debug, Deserialize)]
struct OciLayer {
    digest: String,
    #[serde(default)]
    annotations: HashMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct VzVersionPayload {
    protocol_version: u64,
    build: VzBuildInfo,
}

#[derive(Debug, Deserialize)]
struct VzBuildInfo {
    version: String,
    build_key: String,
    source_revision: String,
}

fn extract_package_version(toml_text: &str) -> Result<String> {
    let mut in_package = false;
    for raw_line in toml_text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') {
            let header = trimmed.split('#').next().unwrap_or("").trim();
            in_package = header == "[package]";
            continue;
        }
        if !in_package {
            continue;
        }
        if let Some((key, rest)) = trimmed.split_once('=') {
            if key.trim() == "version" {
                let value_part = rest.split('#').next().unwrap_or("").trim();
                if let Some(unquoted) = value_part
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .or_else(|| {
                        value_part
                            .strip_prefix('\'')
                            .and_then(|s| s.strip_suffix('\''))
                    })
                {
                    if !unquoted.is_empty() {
                        return Ok(unquoted.to_string());
                    }
                }
                bail!("unsupported [package].version value: {value_part}");
            }
        }
    }
    bail!("[package].version not found")
}

/// Runs `crate-version`.
pub(crate) fn run_crate_version(args: &CrateVersionArgs) -> Result<()> {
    let content = fs::read_to_string(&args.manifest_path)
        .with_context(|| format!("failed to read {}", args.manifest_path.display()))?;
    let version = extract_package_version(&content)
        .with_context(|| format!("in {}", args.manifest_path.display()))?;
    println!("{version}");
    Ok(())
}

/// Runs `verify-kernel`.
pub(crate) fn run_verify_kernel(args: &VerifyKernelArgs) -> Result<()> {
    let mut file = File::open(&args.path)
        .with_context(|| format!("failed to open {}", args.path.display()))?;
    let mut header = [0u8; 64];
    let n = file.read(&mut header)?;
    let header = &header[..n];

    match args.arch {
        KernelArch::Arm64 => {
            if header.len() < 64 || &header[0x38..0x3c] != b"ARMd" {
                let magic = if header.len() >= 0x3c {
                    &header[0x38..0x3c]
                } else {
                    &[]
                };
                bail!(
                    "extracted kernel is not an uncompressed arm64 Linux Image (magic at 0x38: {magic:?})"
                );
            }
        }
        KernelArch::X86_64 => {
            let class = header.get(4).copied();
            let machine = if header.len() >= 20 {
                Some(u16::from_le_bytes([header[18], header[19]]))
            } else {
                None
            };
            if header.len() < 20
                || &header[0..4] != b"\x7fELF"
                || class != Some(2)
                || machine != Some(62)
            {
                let magic = &header[..header.len().min(4)];
                bail!(
                    "extracted kernel is not an uncompressed ELF 64-bit x86-64 vmlinux \
                     (magic={magic:?}, class={class:?}, machine={machine:?})"
                );
            }
        }
    }
    Ok(())
}

/// Runs `verify-ext4`.
pub(crate) fn run_verify_ext4(args: &VerifyExt4Args) -> Result<()> {
    let mut file = File::open(&args.path)
        .with_context(|| format!("failed to open {}", args.path.display()))?;
    file.seek(SeekFrom::Start(0x438))?;
    let mut magic = [0u8; 2];
    file.read_exact(&mut magic).with_context(|| {
        format!(
            "{} is too small for an ext4 superblock",
            args.path.display()
        )
    })?;
    if magic != [0x53, 0xef] {
        bail!("unexpected ext4 magic: {magic:?}");
    }
    Ok(())
}

/// Runs `hash-dir-files`.
pub(crate) fn run_hash_dir_files(args: &HashDirFilesArgs) -> Result<()> {
    let mut paths: Vec<PathBuf> = fs::read_dir(&args.dir)
        .with_context(|| format!("failed to read directory {}", args.dir.display()))?
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .map(|e| e.path())
        .collect();
    paths.sort_by(|a, b| a.file_name().cmp(&b.file_name()));

    let mut entries = Vec::new();
    for path in paths {
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if args.exclude.iter().any(|ex| ex == name) {
            continue;
        }
        let (sha256, size) = sha256_file_with_size(&path)?;
        entries.push(HashedFileEntry {
            file: name.to_string(),
            sha256,
            size,
        });
    }

    println!("{}", serde_json::to_string(&entries)?);
    Ok(())
}

/// Runs `verify-oci-manifest-checksums`.
pub(crate) fn run_verify_oci_manifest_checksums(
    args: &VerifyOciManifestChecksumsArgs,
) -> Result<()> {
    let manifest_raw = fs::read_to_string(&args.manifest)
        .with_context(|| format!("failed to read {}", args.manifest.display()))?;
    let manifest: OciManifest =
        serde_json::from_str(&manifest_raw).context("failed to parse OCI manifest JSON")?;

    let mut layers = HashMap::new();
    for layer in manifest.layers {
        if let Some(title) = layer.annotations.get("org.opencontainers.image.title") {
            layers.insert(title.clone(), layer.digest);
        }
    }

    let sums_raw = fs::read_to_string(&args.sha256sums)
        .with_context(|| format!("failed to read {}", args.sha256sums.display()))?;
    for line in sums_raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(expected_hex) = parts.next() else {
            continue;
        };
        let Some(filename) = parts.next().map(str::trim).filter(|s| !s.is_empty()) else {
            bail!("malformed SHA256SUMS line: {trimmed:?}");
        };
        let actual = layers.get(filename).map(String::as_str);
        let expected = format!("sha256:{expected_hex}");
        if actual != Some(expected.as_str()) {
            bail!(
                "source layer digest mismatch for {filename}: remote={actual:?} expected={expected:?}"
            );
        }
    }

    for required in &args.require_layer {
        if !layers.contains_key(required) {
            bail!("remote Corresponding Source manifest missing {required}");
        }
    }
    Ok(())
}

fn write_private_file(path: &Path, data: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("failed to create private file {}", path.display()))?;
        file.write_all(data)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, data).with_context(|| format!("failed to write {}", path.display()))?;
        Ok(())
    }
}

fn decode_apple_api_key(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let mut candidates = Vec::new();
    if !trimmed.is_empty() {
        candidates.push(trimmed.to_string());
        if let Ok(decoded) = BASE64_STANDARD.decode(trimmed) {
            if let Ok(text) = String::from_utf8(decoded) {
                candidates.push(text);
            }
        }
    }

    for candidate in candidates {
        let Ok(serde_json::Value::Object(map)) = serde_json::from_str(&candidate) else {
            continue;
        };
        let valid = ["key_id", "issuer_id", "private_key"].iter().all(|field| {
            map.get(*field)
                .and_then(serde_json::Value::as_str)
                .is_some_and(|val| !val.is_empty())
        });
        if valid {
            return Ok(candidate);
        }
    }

    bail!("APPLE_API_KEY is not rcodesign JSON with key_id, issuer_id, and private_key");
}

fn prepare_apple_signing_from_values(
    signing_dir: &Path,
    cert_data_b64: &str,
    cert_password: &str,
    api_key_raw: &str,
) -> Result<()> {
    fs::create_dir_all(signing_dir)?;
    let p12 = BASE64_STANDARD
        .decode(cert_data_b64.trim())
        .context("APPLE_CERT_DATA is not valid base64")?;
    if p12.is_empty() {
        bail!("APPLE_CERT_DATA decoded to empty bytes");
    }
    write_private_file(&signing_dir.join("developer-id.p12"), &p12)?;
    write_private_file(&signing_dir.join("p12-password"), cert_password.as_bytes())?;

    let api_key_json = decode_apple_api_key(api_key_raw)?;
    write_private_file(&signing_dir.join("api-key.json"), api_key_json.as_bytes())?;
    Ok(())
}

/// Runs `prepare-apple-signing`.
pub(crate) fn run_prepare_apple_signing(args: &PrepareAppleSigningArgs) -> Result<()> {
    let cert_data = env::var("APPLE_CERT_DATA").context("missing APPLE_CERT_DATA")?;
    let cert_password = env::var("APPLE_CERT_PASSWORD").context("missing APPLE_CERT_PASSWORD")?;
    let api_key = env::var("APPLE_API_KEY").context("missing APPLE_API_KEY")?;
    prepare_apple_signing_from_values(&args.signing_dir, &cert_data, &cert_password, &api_key)
}

fn verify_vz_version_json(raw_json: &str, args: &VerifyVzVersionArgs) -> Result<u64> {
    let payload: VzVersionPayload =
        serde_json::from_str(raw_json).context("failed to parse --version-json output")?;
    if payload.protocol_version != 1 {
        bail!(
            "unexpected protocol_version: expected 1, got {}",
            payload.protocol_version
        );
    }
    if payload.build.version != args.version {
        bail!(
            "build.version mismatch: expected {:?}, got {:?}",
            args.version,
            payload.build.version
        );
    }
    if payload.build.build_key != args.build_key {
        bail!(
            "build.build_key mismatch: expected {:?}, got {:?}",
            args.build_key,
            payload.build.build_key
        );
    }
    if payload.build.source_revision != args.source_revision {
        bail!(
            "build.source_revision mismatch: expected {:?}, got {:?}",
            args.source_revision,
            payload.build.source_revision
        );
    }
    Ok(payload.protocol_version)
}

/// Runs `verify-vz-version`.
pub(crate) fn run_verify_vz_version(args: &VerifyVzVersionArgs) -> Result<()> {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let protocol_version = verify_vz_version_json(&input, args)?;
    println!("{protocol_version}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn extracts_package_version_from_cargo_toml() {
        let sample = r#"
[workspace]
version = "9.9.9"

[package]
name = "guest-sandbox-daemon"
version = "0.1.0" # inline comment
edition.workspace = true
"#;
        assert_eq!(extract_package_version(sample).expect("version"), "0.1.0");
    }

    #[test]
    fn verifies_arm64_and_x86_64_kernel_headers() {
        let tmp = TempDir::new().expect("tempdir");

        let arm_ok = tmp.path().join("vmlinux-arm64");
        let mut arm_bytes = vec![0u8; 64];
        arm_bytes[0x38..0x3c].copy_from_slice(b"ARMd");
        fs::write(&arm_ok, &arm_bytes).expect("write arm");
        run_verify_kernel(&VerifyKernelArgs {
            arch: KernelArch::Arm64,
            path: arm_ok,
        })
        .expect("arm64 ok");

        let x86_ok = tmp.path().join("vmlinux-x86_64");
        let mut x86_bytes = vec![0u8; 64];
        x86_bytes[0..4].copy_from_slice(b"\x7fELF");
        x86_bytes[4] = 2;
        x86_bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
        fs::write(&x86_ok, &x86_bytes).expect("write x86");
        run_verify_kernel(&VerifyKernelArgs {
            arch: KernelArch::X86_64,
            path: x86_ok.clone(),
        })
        .expect("x86_64 ok");

        assert!(run_verify_kernel(&VerifyKernelArgs {
            arch: KernelArch::Arm64,
            path: x86_ok,
        })
        .is_err());
    }

    #[test]
    fn verifies_ext4_magic() {
        let tmp = TempDir::new().expect("tempdir");
        let img = tmp.path().join("root.ext4");
        let mut bytes = vec![0u8; 0x500];
        bytes[0x438] = 0x53;
        bytes[0x439] = 0xef;
        fs::write(&img, &bytes).expect("write ext4");
        run_verify_ext4(&VerifyExt4Args { path: img }).expect("valid ext4");
    }

    #[test]
    fn verifies_oci_manifest_checksums() {
        let tmp = TempDir::new().expect("tempdir");
        let manifest = tmp.path().join("manifest.json");
        let sums = tmp.path().join("SHA256SUMS");
        fs::write(
            &manifest,
            r#"{
              "layers": [
                {"digest": "sha256:aaaa", "annotations": {"org.opencontainers.image.title": "COPYING"}},
                {"digest": "sha256:bbbb", "annotations": {"org.opencontainers.image.title": "MANIFEST.json"}},
                {"digest": "sha256:cccc", "annotations": {"org.opencontainers.image.title": "SHA256SUMS"}}
              ]
            }"#,
        )
        .expect("write manifest");
        fs::write(&sums, "aaaa  COPYING\n").expect("write sums");

        run_verify_oci_manifest_checksums(&VerifyOciManifestChecksumsArgs {
            manifest: manifest.clone(),
            sha256sums: sums.clone(),
            require_layer: vec!["MANIFEST.json".to_string(), "SHA256SUMS".to_string()],
        })
        .expect("valid manifest");

        fs::write(&sums, "dead  COPYING\n").expect("write bad sums");
        assert!(
            run_verify_oci_manifest_checksums(&VerifyOciManifestChecksumsArgs {
                manifest,
                sha256sums: sums,
                require_layer: vec!["MANIFEST.json".to_string()],
            })
            .is_err()
        );
    }

    #[test]
    fn prepares_apple_signing_files_from_raw_and_b64_api_key() {
        let tmp = TempDir::new().expect("tempdir");
        let api_json = r#"{"key_id":"K1","issuer_id":"I1","private_key":"PEM"}"#;
        let api_b64 = BASE64_STANDARD.encode(api_json);
        let cert_b64 = BASE64_STANDARD.encode(b"p12-bytes");

        prepare_apple_signing_from_values(tmp.path(), &cert_b64, "secret", &api_b64)
            .expect("prepare signing");

        assert_eq!(
            fs::read(tmp.path().join("developer-id.p12")).expect("p12"),
            b"p12-bytes"
        );
        assert_eq!(
            fs::read_to_string(tmp.path().join("p12-password")).expect("pw"),
            "secret"
        );
        assert_eq!(
            fs::read_to_string(tmp.path().join("api-key.json")).expect("api"),
            api_json
        );
    }

    #[test]
    fn verifies_vz_version_json_payload() {
        let json = r#"{"protocol_version":1,"build":{"version":"0.1.0","build_key":"vz-v1-abc","source_revision":"deadbeef"}}"#;
        let args = VerifyVzVersionArgs {
            version: "0.1.0".to_string(),
            build_key: "vz-v1-abc".to_string(),
            source_revision: "deadbeef".to_string(),
        };
        assert_eq!(verify_vz_version_json(json, &args).expect("ok"), 1);
    }
}
