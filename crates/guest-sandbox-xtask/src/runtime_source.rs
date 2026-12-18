//! Amazon Linux 2023 + Node.js Complete Corresponding Source collector and multi-arch merger.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{LazyLock, Mutex};
use std::thread;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::Args;
use flate2::read::GzDecoder;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use crate::hash::{hex_lower, sha256_bytes, sha256_file, sha256_file_with_size};
use crate::xml::{attr, parse_xml_events, XmlEvent};

const RPM_MAGIC: &[u8; 4] = b"\xed\xab\xee\xdb";
const USER_AGENT: &str = "guest-sandbox-runtime-source-collector/1";

static SRPM_NAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9._+-]+\.(?:src|nosrc)\.rpm$").expect("valid SRPM regex")
});
static NODE_TARBALL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^node-v([0-9]+\.[0-9]+\.[0-9]+)\.tar\.xz$").expect("valid Node tarball regex")
});
static NODE_VERSION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9]+\.[0-9]+\.[0-9]+$").expect("valid semver regex"));
static HEX64_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9a-f]{64}$").expect("valid hex64 regex"));
static COPYLEFT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:^|[^A-Za-z0-9])(A?L?GPL(?:v?[0-9]|[^A-Za-z0-9]|$)|GFDL|MPL|CDDL|EPL|CPL|EUPL|CC-BY-SA|QPL|Sleepycat)",
    )
    .expect("valid copyleft regex")
});

/// CLI arguments for `collect-runtime-source`.
#[derive(Debug, Args)]
pub(crate) struct CollectRuntimeSourceArgs {
    /// Path to unpacked Amazon Linux 2023 runtime rootfs directory.
    #[arg(long)]
    pub(crate) rootfs: PathBuf,

    /// Destination directory for the collected source bundle.
    #[arg(long)]
    pub(crate) output: PathBuf,

    /// Destination file for embeddable `SOURCE.txt`.
    #[arg(long)]
    pub(crate) source_notice_output: PathBuf,

    /// Deterministic build key.
    #[arg(long)]
    pub(crate) build_key: String,

    /// Runtime OCI repository (`ghcr.io/.../runtime-node24`), when publishing to OCI.
    #[arg(long, default_value = "")]
    pub(crate) oci_repository: String,

    /// Public GitHub Release download base URL
    /// (`https://github.com/<owner>/<repo>/releases/download/<tag>`).
    #[arg(long)]
    pub(crate) release_url: Option<String>,

    /// SHA-256 of the Dockerfile recipe.
    #[arg(long)]
    pub(crate) recipe_sha256: String,

    /// Git commit revision of the recipe/workflow.
    #[arg(long)]
    pub(crate) source_revision: String,

    /// Parallel SRPM download workers (`1..=32`).
    #[arg(long, default_value_t = 8)]
    pub(crate) workers: usize,
}

/// CLI arguments for `merge-runtime-sources`.
#[derive(Debug, Args)]
pub(crate) struct MergeRuntimeSourcesArgs {
    /// Directory containing arm64 corresponding source artifacts.
    #[arg(long)]
    pub(crate) arm64_dir: PathBuf,

    /// Directory containing `x86_64` corresponding source artifacts.
    #[arg(long = "x86-64-dir")]
    pub(crate) x86_64_dir: PathBuf,

    /// Destination directory for the merged multi-arch source bundle.
    #[arg(long)]
    pub(crate) output_dir: PathBuf,

    /// Deterministic build key.
    #[arg(long)]
    pub(crate) build_key: String,

    /// Runtime OCI repository.
    #[arg(long)]
    pub(crate) runtime_repository: String,

    /// Corresponding source OCI repository.
    #[arg(long)]
    pub(crate) source_repository: String,

    /// SHA-256 of the Dockerfile recipe.
    #[arg(long)]
    pub(crate) recipe_sha256: String,

    /// Git commit revision of the recipe/workflow.
    #[arg(long)]
    pub(crate) source_revision: String,
}

#[derive(Debug, Clone)]
struct SrpmPackageMeta {
    binary_packages: Vec<String>,
    licenses: BTreeSet<String>,
    copyleft: bool,
}

#[derive(Debug, Clone)]
struct ParsedPackages {
    srpms: BTreeMap<String, SrpmPackageMeta>,
    license_counts: BTreeMap<String, usize>,
    rpm_count: usize,
    pubkey_entries: Vec<String>,
}

#[derive(Debug, Clone)]
struct MirrorSrpmEntry {
    url: String,
    sha256: String,
    size: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NodejsSourceInfo {
    version: String,
    source_tarball: String,
    source_sha256: String,
    source_size: u64,
    source_url: String,
    shasums_file: String,
    shasums_sha256: String,
    shasums_size: u64,
    shasums_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SrpmRecord {
    file: String,
    sha256: String,
    size: u64,
    copyleft: bool,
    licenses: Vec<String>,
    binary_packages: Vec<String>,
    url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ArtifactEntry {
    file: String,
    sha256: String,
    size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SingleArchSummary {
    total_packages: usize,
    rpm_packages: usize,
    pubkey_entries: usize,
    non_rpm_packages: usize,
    unique_srpms: usize,
    copyleft_srpms: usize,
    fetched_srpms: usize,
    missing_copyleft_srpms: usize,
    missing_other_srpms: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SingleArchArtifacts {
    srpms_tar: ArtifactEntry,
    packages_tsv: ArtifactEntry,
    licenses_txt: ArtifactEntry,
    sha256sums: ArtifactEntry,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SingleArchManifest {
    schema_version: u32,
    runtime: String,
    target_arch: String,
    build_key: String,
    recipe_sha256: String,
    source_revision: String,
    runtime_repository: String,
    source_repository: String,
    al2023_releasever: String,
    al2023_source_mirrors: Vec<String>,
    summary: SingleArchSummary,
    nodejs: NodejsSourceInfo,
    artifacts: SingleArchArtifacts,
    pubkey_entries: Vec<String>,
    srpms: Vec<SrpmRecord>,
}

#[derive(Debug, Clone, Serialize)]
struct MergedReleasever {
    arm64: String,
    x86_64: String,
}

#[derive(Debug, Clone, Serialize)]
#[allow(clippy::struct_field_names)]
struct MergedSummary {
    unique_srpms: usize,
    copyleft_srpms: usize,
    missing_copyleft_srpms: usize,
    missing_other_srpms: usize,
}

#[derive(Debug, Clone, Serialize)]
struct MergedArtifacts {
    srpms_tar: ArtifactEntry,
    sha256sums: ArtifactEntry,
}

#[derive(Debug, Clone, Serialize)]
struct MergedManifest {
    schema_version: u32,
    runtime: String,
    target_arches: Vec<String>,
    build_key: String,
    recipe_sha256: String,
    source_revision: String,
    runtime_repository: String,
    source_repository: String,
    al2023_releasever: MergedReleasever,
    summary: MergedSummary,
    nodejs: NodejsSourceInfo,
    artifacts: MergedArtifacts,
}

fn is_copyleft(license_expr: &str) -> bool {
    COPYLEFT_RE.is_match(license_expr)
}

fn percent_encode_href(href: &str) -> String {
    let mut out = String::with_capacity(href.len());
    for byte in href.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(*byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn url_join(base: &str, relative: &str) -> String {
    if relative.starts_with("https://") || relative.starts_with("http://") {
        return relative.to_string();
    }
    if let Some(abs_path) = relative.strip_prefix('/') {
        if let Some(scheme_end) = base.find("://") {
            let after_scheme = &base[scheme_end + 3..];
            let authority = after_scheme
                .find('/')
                .map_or(after_scheme, |idx| &after_scheme[..idx]);
            return format!("{}{authority}/{abs_path}", &base[..scheme_end + 3]);
        }
    }
    let clean_rel = relative.strip_prefix("./").unwrap_or(relative);
    if base.ends_with('/') {
        format!("{base}{clean_rel}")
    } else {
        match base.rfind('/') {
            Some(idx) => format!("{}/{clean_rel}", &base[..idx]),
            None => format!("{base}/{clean_rel}"),
        }
    }
}

fn fetch_bytes(url: &str, retries: u32, timeout_secs: u32) -> Result<Vec<u8>> {
    let mut last_err = String::new();
    for attempt in 1..=retries {
        let output = Command::new("curl")
            .args([
                "-fsSL",
                "--connect-timeout",
                "30",
                "--max-time",
                &timeout_secs.to_string(),
                "-A",
                USER_AGENT,
                url,
            ])
            .output();
        match output {
            Ok(out) if out.status.success() => return Ok(out.stdout),
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                last_err = format!("curl exited with {}: {}", out.status, stderr.trim());
            }
            Err(err) => {
                last_err = err.to_string();
            }
        }
        if attempt < retries {
            let delay = (1u64 << attempt).min(15);
            thread::sleep(Duration::from_secs(delay));
        }
    }
    bail!("failed to fetch {url} after {retries} attempts: {last_err}");
}

fn download_verified(
    url: &str,
    dest: &Path,
    expected_sha256: &str,
    expected_size: Option<u64>,
    require_rpm_magic: bool,
    retries: u32,
    timeout_secs: u32,
) -> Result<(String, u64)> {
    let file_name = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp_path = dest.with_file_name(format!(".{file_name}.part"));
    let expected_lower = expected_sha256.to_lowercase();
    let mut last_err = String::new();

    for attempt in 1..=retries {
        let result = download_once(
            url,
            &tmp_path,
            &file_name,
            &expected_lower,
            expected_size,
            require_rpm_magic,
            timeout_secs,
        );
        match result {
            Ok((sha, size)) => {
                fs::rename(&tmp_path, dest).with_context(|| {
                    format!(
                        "failed to move {} to {}",
                        tmp_path.display(),
                        dest.display()
                    )
                })?;
                return Ok((sha, size));
            }
            Err(err) => {
                last_err = err.to_string();
                let _ = fs::remove_file(&tmp_path);
                if attempt < retries {
                    let delay = (1u64 << attempt).min(15);
                    thread::sleep(Duration::from_secs(delay));
                }
            }
        }
    }
    bail!("failed to download {file_name} from {url}: {last_err}");
}

fn download_once(
    url: &str,
    tmp_path: &Path,
    file_name: &str,
    expected_sha256_lower: &str,
    expected_size: Option<u64>,
    require_rpm_magic: bool,
    timeout_secs: u32,
) -> Result<(String, u64)> {
    let mut child = Command::new("curl")
        .args([
            "-fsSL",
            "--connect-timeout",
            "30",
            "--max-time",
            &timeout_secs.to_string(),
            "-A",
            USER_AGENT,
            url,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to spawn curl")?;

    let mut stdout = child.stdout.take().context("curl stdout missing")?;
    let mut out_file = File::create(tmp_path)
        .with_context(|| format!("failed to create {}", tmp_path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut size = 0u64;
    let mut first_bytes = Vec::with_capacity(4);

    loop {
        let n = stdout
            .read(&mut buf)
            .context("failed reading curl stdout")?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        if first_bytes.len() < 4 {
            let need = (4 - first_bytes.len()).min(chunk.len());
            first_bytes.extend_from_slice(&chunk[..need]);
        }
        hasher.update(chunk);
        out_file.write_all(chunk)?;
        size += u64::try_from(n).context("chunk size overflow")?;
    }
    out_file.flush()?;

    let status = child.wait().context("failed waiting for curl")?;
    if !status.success() {
        let mut stderr_msg = String::new();
        if let Some(mut stderr) = child.stderr.take() {
            let _ = stderr.read_to_string(&mut stderr_msg);
        }
        bail!("curl exited with {status}: {}", stderr_msg.trim());
    }

    let actual_sha256 = hex_lower(&hasher.finalize());
    if actual_sha256 != expected_sha256_lower {
        bail!(
            "SHA-256 mismatch for {file_name}: expected {expected_sha256_lower}, got {actual_sha256}"
        );
    }
    if let Some(exp_size) = expected_size {
        if size != exp_size {
            bail!("size mismatch for {file_name}: expected {exp_size}, got {size}");
        }
    }
    if require_rpm_magic && first_bytes.as_slice() != RPM_MAGIC {
        bail!("{file_name} is not a valid RPM file (magic {first_bytes:?})");
    }

    Ok((actual_sha256, size))
}

fn read_dnf_vars(rootfs: &Path, releasever: &str) -> BTreeMap<String, String> {
    let mut vars = BTreeMap::new();
    vars.insert("releasever".to_string(), releasever.to_string());
    vars.insert("basearch".to_string(), "aarch64".to_string());

    let vars_dir = rootfs.join("etc/dnf/vars");
    if vars_dir.is_dir() {
        if let Ok(read_dir) = fs::read_dir(&vars_dir) {
            let mut entries: Vec<PathBuf> =
                read_dir.filter_map(|e| e.ok().map(|e| e.path())).collect();
            entries.sort();
            for entry in entries {
                if entry.is_file() {
                    if let (Some(name), Ok(bytes)) =
                        (entry.file_name().and_then(|n| n.to_str()), fs::read(&entry))
                    {
                        let val = String::from_utf8_lossy(&bytes).trim().to_string();
                        if !val.is_empty() {
                            vars.insert(name.to_string(), val);
                        }
                    }
                }
            }
        }
    }

    if !releasever.is_empty() {
        vars.insert("releasever".to_string(), releasever.to_string());
    }
    vars
}

fn substitute_dnf_vars(raw: &str, vars: &BTreeMap<String, String>) -> String {
    let mut result = raw.trim().to_string();
    for (key, val) in vars {
        result = result
            .replace(&format!("${{{key}}}"), val)
            .replace(&format!("${key}"), val);
    }
    result
}

fn parse_repo_section_urls(content: &str, section_name: &str) -> Vec<String> {
    let mut urls = Vec::new();
    let mut in_section = false;
    let mut active_key: Option<String> = None;

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let sec = trimmed[1..trimmed.len() - 1].trim();
            in_section = sec == section_name;
            active_key = None;
            continue;
        }
        if !in_section {
            continue;
        }
        let is_continuation = raw_line.starts_with(' ') || raw_line.starts_with('\t');
        if is_continuation {
            if matches!(active_key.as_deref(), Some("mirrorlist" | "baseurl")) {
                urls.push(trimmed.to_string());
            }
            continue;
        }
        if let Some((k, v)) = raw_line.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "mirrorlist" || key == "baseurl" {
                active_key = Some(key);
                if !val.is_empty() {
                    urls.push(val.to_string());
                }
            } else {
                active_key = None;
            }
        }
    }
    urls
}

fn discover_source_mirrorlists(rootfs: &Path, releasever: &str) -> Vec<String> {
    let vars = read_dnf_vars(rootfs, releasever);
    let mut candidates = Vec::new();

    let repos_dir = rootfs.join("etc/yum.repos.d");
    if repos_dir.is_dir() {
        if let Ok(read_dir) = fs::read_dir(&repos_dir) {
            let mut repo_files: Vec<PathBuf> = read_dir
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("repo"))
                .collect();
            repo_files.sort();
            for repo_file in repo_files {
                if let Ok(content) = fs::read_to_string(&repo_file) {
                    for raw_val in parse_repo_section_urls(&content, "amazonlinux-source") {
                        let resolved = substitute_dnf_vars(&raw_val, &vars);
                        if (resolved.starts_with("https://") || resolved.starts_with("http://"))
                            && !resolved.contains('$')
                        {
                            candidates.push(resolved);
                        }
                    }
                }
            }
        }
    }

    if !releasever.is_empty() && releasever != "latest" {
        candidates.push(format!(
            "https://cdn.amazonlinux.com/al2023/core/mirrors/{releasever}/SRPMS/mirror.list"
        ));
    }
    candidates.push(
        "https://cdn.amazonlinux.com/al2023/core/mirrors/latest/SRPMS/mirror.list".to_string(),
    );

    let mut deduped = Vec::new();
    for url in candidates {
        if !deduped.contains(&url) {
            deduped.push(url);
        }
    }
    deduped
}

fn resolve_mirror_bases(candidate_url: &str) -> Result<Vec<String>> {
    if candidate_url.ends_with('/') {
        return Ok(vec![candidate_url.to_string()]);
    }
    let bytes = fetch_bytes(candidate_url, 4, 60)?;
    let text = String::from_utf8_lossy(&bytes);
    let mut bases = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut base = trimmed.to_string();
        if !base.ends_with('/') {
            base.push('/');
        }
        bases.push(base);
    }
    if bases.is_empty() {
        bail!("mirrorlist {candidate_url} returned no mirror URLs");
    }
    Ok(bases)
}

#[derive(Debug, Default)]
struct RepomdPrimary {
    href: Option<String>,
    sha256: Option<String>,
    open_sha256: Option<String>,
}

fn parse_repomd_primary(repomd_xml: &str) -> Result<RepomdPrimary> {
    let mut in_primary = false;
    let mut found_primary = false;
    let mut current_checksum: Option<bool> = None; // Some(true)=checksum, Some(false)=open-checksum
    let mut text_buf = String::new();
    let mut result = RepomdPrimary::default();

    parse_xml_events(repomd_xml, |event| {
        if found_primary {
            return Ok(());
        }
        match event {
            XmlEvent::Start {
                name,
                attrs,
                self_closing,
            } => {
                if name == "data" && attr(&attrs, "type") == Some("primary") {
                    in_primary = !self_closing;
                } else if in_primary {
                    if name == "location" {
                        if let Some(href) = attr(&attrs, "href") {
                            result.href = Some(href.to_string());
                        }
                    } else if name == "checksum"
                        && attr(&attrs, "type") == Some("sha256")
                        && !self_closing
                    {
                        current_checksum = Some(true);
                        text_buf.clear();
                    } else if name == "open-checksum"
                        && attr(&attrs, "type") == Some("sha256")
                        && !self_closing
                    {
                        current_checksum = Some(false);
                        text_buf.clear();
                    }
                }
            }
            XmlEvent::Text(text) => {
                if current_checksum.is_some() {
                    text_buf.push_str(&text);
                }
            }
            XmlEvent::End { name } => {
                if in_primary {
                    if name == "checksum" && current_checksum == Some(true) {
                        let val = text_buf.trim().to_ascii_lowercase();
                        if !val.is_empty() {
                            result.sha256 = Some(val);
                        }
                        current_checksum = None;
                    } else if name == "open-checksum" && current_checksum == Some(false) {
                        let val = text_buf.trim().to_ascii_lowercase();
                        if !val.is_empty() {
                            result.open_sha256 = Some(val);
                        }
                        current_checksum = None;
                    } else if name == "data" {
                        in_primary = false;
                        found_primary = true;
                    }
                }
            }
        }
        Ok(())
    })?;

    Ok(result)
}

fn parse_primary_srpm_index(
    primary_xml: &str,
    mirror_base: &str,
    primary_url: &str,
) -> Result<HashMap<String, MirrorSrpmEntry>> {
    let mut index: HashMap<String, MirrorSrpmEntry> = HashMap::new();
    let mut in_package = false;
    let mut cur_href: Option<String> = None;
    let mut cur_sha256: Option<String> = None;
    let mut cur_size: Option<u64> = None;
    let mut capturing_checksum = false;
    let mut checksum_buf = String::new();

    parse_xml_events(primary_xml, |event| {
        match event {
            XmlEvent::Start {
                name,
                attrs,
                self_closing,
            } => {
                if name == "package" {
                    in_package = !self_closing;
                    cur_href = None;
                    cur_sha256 = None;
                    cur_size = None;
                    capturing_checksum = false;
                } else if in_package {
                    if name == "location" {
                        if let Some(href) = attr(&attrs, "href") {
                            cur_href = Some(href.to_string());
                        }
                    } else if name == "checksum"
                        && attr(&attrs, "type") == Some("sha256")
                        && !self_closing
                    {
                        capturing_checksum = true;
                        checksum_buf.clear();
                    } else if name == "size" {
                        if let Some(pkg_size) = attr(&attrs, "package") {
                            cur_size = pkg_size.parse::<u64>().ok();
                        }
                    }
                }
            }
            XmlEvent::Text(text) => {
                if capturing_checksum {
                    checksum_buf.push_str(&text);
                }
            }
            XmlEvent::End { name } => {
                if in_package {
                    if name == "checksum" && capturing_checksum {
                        let digest = checksum_buf.trim().to_ascii_lowercase();
                        if !digest.is_empty() {
                            cur_sha256 = Some(digest);
                        }
                        capturing_checksum = false;
                    } else if name == "package" {
                        in_package = false;
                        if let (Some(href), Some(digest)) = (cur_href.take(), cur_sha256.take()) {
                            let filename = href
                                .rsplit_once('/')
                                .map_or(href.as_str(), |(_, fname)| fname);
                            if SRPM_NAME_RE.is_match(filename) {
                                let encoded_href = percent_encode_href(&href);
                                let download_url = url_join(mirror_base, &encoded_href);
                                if let Some(existing) = index.get(filename) {
                                    if existing.sha256 != digest {
                                        bail!(
                                            "conflicting SHA-256 entries for {filename} in {primary_url}"
                                        );
                                    }
                                }
                                index.insert(
                                    filename.to_string(),
                                    MirrorSrpmEntry {
                                        url: download_url,
                                        sha256: digest,
                                        size: cur_size.take(),
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    })?;

    Ok(index)
}

fn load_srpm_index_from_mirror(mirror_base: &str) -> Result<HashMap<String, MirrorSrpmEntry>> {
    let repomd_url = url_join(mirror_base, "repodata/repomd.xml");
    let repomd_bytes = fetch_bytes(&repomd_url, 4, 60)?;
    let repomd_xml = String::from_utf8_lossy(&repomd_bytes);
    let primary = parse_repomd_primary(&repomd_xml)?;

    let (Some(primary_href), Some(primary_sha256)) = (primary.href, primary.sha256) else {
        bail!("repomd.xml at {repomd_url} missing sha256 primary metadata");
    };

    let primary_url = url_join(mirror_base, &primary_href);
    let primary_raw = fetch_bytes(&primary_url, 4, 120)?;
    let actual_gz_sha = sha256_bytes(&primary_raw);
    if actual_gz_sha != primary_sha256 {
        bail!(
            "primary metadata SHA-256 mismatch at {primary_url}: expected {primary_sha256}, got {actual_gz_sha}"
        );
    }

    let primary_xml_bytes = if Path::new(&primary_href)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("gz"))
    {
        let mut decoder = GzDecoder::new(&primary_raw[..]);
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .with_context(|| format!("failed to gunzip {primary_url}"))?;
        out
    } else {
        primary_raw
    };

    if let Some(open_sha256) = primary.open_sha256 {
        let actual_open_sha = sha256_bytes(&primary_xml_bytes);
        if actual_open_sha != open_sha256 {
            bail!(
                "uncompressed primary metadata SHA-256 mismatch at {primary_url}: expected {open_sha256}, got {actual_open_sha}"
            );
        }
    }

    let primary_xml = String::from_utf8_lossy(&primary_xml_bytes);
    parse_primary_srpm_index(&primary_xml, mirror_base, &primary_url)
}

fn parse_packages_tsv(packages_path: &Path, expected_node_version: &str) -> Result<ParsedPackages> {
    let content = fs::read_to_string(packages_path)
        .with_context(|| format!("failed to read {}", packages_path.display()))?;
    let mut lines = content.lines();
    let Some(header) = lines.next() else {
        bail!(
            "{} missing expected header 'NAME\\tEVRA\\tLICENSE\\tSOURCERPM'",
            packages_path.display()
        );
    };
    if header != "NAME\tEVRA\tLICENSE\tSOURCERPM" {
        bail!(
            "{} missing expected header 'NAME\\tEVRA\\tLICENSE\\tSOURCERPM'",
            packages_path.display()
        );
    }

    let mut srpms: BTreeMap<String, SrpmPackageMeta> = BTreeMap::new();
    let mut license_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut rpm_count = 0usize;
    let mut pubkey_entries = Vec::new();
    let mut found_nodejs = false;

    for (idx, line) in lines.enumerate() {
        let lineno = idx + 2;
        if line.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() != 4 {
            bail!(
                "{}:{lineno}: expected 4 tab-separated columns",
                packages_path.display()
            );
        }
        let (name, evra, lic, sourcerpm) = (
            parts[0].trim(),
            parts[1].trim(),
            parts[2].trim(),
            parts[3].trim(),
        );
        if name.is_empty() || evra.is_empty() || lic.is_empty() || sourcerpm.is_empty() {
            bail!(
                "{}:{lineno}: empty column in row {line:?}",
                packages_path.display()
            );
        }

        *license_counts.entry(lic.to_string()).or_insert(0) += 1;

        if name == "gpg-pubkey" && sourcerpm == "(none)" {
            pubkey_entries.push(format!("{name}-{evra}"));
            continue;
        }

        if name == "nodejs" {
            if let Some(caps) = NODE_TARBALL_RE.captures(sourcerpm) {
                if &caps[1] != expected_node_version {
                    bail!(
                        "PACKAGES.tsv nodejs source {sourcerpm} does not match NODEJS_VERSION {expected_node_version}"
                    );
                }
                found_nodejs = true;
                continue;
            }
        }

        if SRPM_NAME_RE.is_match(sourcerpm) {
            rpm_count += 1;
            let entry = srpms
                .entry(sourcerpm.to_string())
                .or_insert_with(|| SrpmPackageMeta {
                    binary_packages: Vec::new(),
                    licenses: BTreeSet::new(),
                    copyleft: false,
                });
            entry.binary_packages.push(format!("{name}-{evra}"));
            entry.licenses.insert(lic.to_string());
            if is_copyleft(lic) {
                entry.copyleft = true;
            }
            continue;
        }

        bail!(
            "{}:{lineno}: unsupported or unmapped SOURCERPM for {name} ({evra}, license={lic:?}): {sourcerpm:?}",
            packages_path.display()
        );
    }

    if rpm_count == 0 {
        bail!("{} contains no RPM packages", packages_path.display());
    }
    if !found_nodejs {
        bail!(
            "{} missing nodejs entry for v{expected_node_version}",
            packages_path.display()
        );
    }

    pubkey_entries.sort();
    Ok(ParsedPackages {
        srpms,
        license_counts,
        rpm_count,
        pubkey_entries,
    })
}

fn fetch_nodejs_source(node_version: &str, output_dir: &Path) -> Result<NodejsSourceInfo> {
    let shasums_url = format!("https://nodejs.org/dist/v{node_version}/SHASUMS256.txt");
    let tarball_name = format!("node-v{node_version}.tar.xz");
    let tarball_url = format!("https://nodejs.org/dist/v{node_version}/{tarball_name}");
    let shasums_file = format!("node-v{node_version}-SHASUMS256.txt");

    let shasums_bytes = fetch_bytes(&shasums_url, 4, 60)?;
    let shasums_path = output_dir.join(&shasums_file);
    fs::write(&shasums_path, &shasums_bytes)?;

    let shasums_text = String::from_utf8(shasums_bytes.clone())
        .with_context(|| format!("{shasums_url} was not valid UTF-8"))?;
    let mut expected_sha256 = None;
    for line in shasums_text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() == 2 && parts[1] == tarball_name {
            expected_sha256 = Some(parts[0].to_ascii_lowercase());
            break;
        }
    }
    let Some(expected_sha256) = expected_sha256.filter(|s| HEX64_RE.is_match(s)) else {
        bail!("could not find valid SHA-256 for {tarball_name} in {shasums_url}");
    };

    let tarball_path = output_dir.join(&tarball_name);
    let (actual_sha256, actual_size) = download_verified(
        &tarball_url,
        &tarball_path,
        &expected_sha256,
        None,
        false,
        4,
        120,
    )?;

    Ok(NodejsSourceInfo {
        version: node_version.to_string(),
        source_tarball: tarball_name,
        source_sha256: actual_sha256,
        source_size: actual_size,
        source_url: tarball_url,
        shasums_file,
        shasums_sha256: sha256_bytes(&shasums_bytes),
        shasums_size: u64::try_from(shasums_bytes.len()).context("shasums size overflow")?,
        shasums_url,
    })
}

fn write_deterministic_srpms_tar(
    srpm_dir: &Path,
    srpm_names: &[String],
    dest_tar: &Path,
) -> Result<(String, u64)> {
    let mut sorted_names = srpm_names.to_vec();
    sorted_names.sort();

    let out_file = File::create(dest_tar)
        .with_context(|| format!("failed to create {}", dest_tar.display()))?;
    let mut builder = tar::Builder::new(out_file);

    for name in &sorted_names {
        let src = srpm_dir.join(name);
        let size = fs::metadata(&src)?.len();
        let mut header = tar::Header::new_gnu();
        header.set_size(size);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_username("")?;
        header.set_groupname("")?;
        header.set_entry_type(tar::EntryType::Regular);
        let mut input = File::open(&src)?;
        builder.append_data(&mut header, name, &mut input)?;
    }
    builder.finish()?;
    drop(builder);

    sha256_file_with_size(dest_tar)
}

fn download_srpms_parallel(
    expected_srpms: &[String],
    resolved_srpms: &HashMap<String, MirrorSrpmEntry>,
    srpms_meta: &BTreeMap<String, SrpmPackageMeta>,
    srpm_dir: &Path,
    workers: usize,
) -> Result<Vec<SrpmRecord>> {
    let queue = Mutex::new(expected_srpms.iter().cloned().collect::<VecDeque<_>>());
    let records = Mutex::new(Vec::<SrpmRecord>::with_capacity(expected_srpms.len()));
    let worker_count = workers.min(expected_srpms.len().max(1));

    thread::scope(|scope| -> Result<()> {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            handles.push(scope.spawn(|| -> Result<()> {
                loop {
                    let next = {
                        let mut guard = queue.lock().expect("queue lock poisoned");
                        guard.pop_front()
                    };
                    let Some(srpm_name) = next else {
                        break;
                    };
                    let entry = &resolved_srpms[&srpm_name];
                    let dest = srpm_dir.join(&srpm_name);
                    let (actual_sha256, actual_size) = download_verified(
                        &entry.url,
                        &dest,
                        &entry.sha256,
                        entry.size,
                        true,
                        4,
                        120,
                    )?;
                    let meta = &srpms_meta[&srpm_name];
                    let mut bins = meta.binary_packages.clone();
                    bins.sort();
                    let rec = SrpmRecord {
                        file: srpm_name,
                        sha256: actual_sha256,
                        size: actual_size,
                        copyleft: meta.copyleft,
                        licenses: meta.licenses.iter().cloned().collect(),
                        binary_packages: bins,
                        url: entry.url.clone(),
                    };
                    records.lock().expect("records lock poisoned").push(rec);
                }
                Ok(())
            }));
        }
        for handle in handles {
            handle
                .join()
                .map_err(|_| anyhow::anyhow!("SRPM download worker thread panicked"))??;
        }
        Ok(())
    })?;

    let mut result = records.into_inner().expect("records mutex");
    result.sort_by(|a, b| a.file.cmp(&b.file));
    Ok(result)
}

/// Runs the `collect-runtime-source` subcommand.
#[allow(clippy::too_many_lines)]
pub(crate) fn run_collect_runtime_source(args: &CollectRuntimeSourceArgs) -> Result<()> {
    if args.workers < 1 || args.workers > 32 {
        bail!("--workers must be an integer between 1 and 32");
    }

    let license_dir = args.rootfs.join("usr/share/licenses/guest-sandbox");
    let packages_src = license_dir.join("PACKAGES.tsv");
    let node_version_file = license_dir.join("NODEJS_VERSION");
    let releasever_file = license_dir.join("AL2023_RELEASEVER");
    let notices_src = license_dir.join("THIRD_PARTY_NOTICES.txt");
    let node_license_src = license_dir.join("nodejs/LICENSE");

    for required in [
        &packages_src,
        &node_version_file,
        &notices_src,
        &node_license_src,
    ] {
        let meta = fs::metadata(required);
        if meta.map_or(true, |m| !m.is_file() || m.len() == 0) {
            bail!(
                "required embedded license metadata missing or empty: {}",
                required.display()
            );
        }
    }

    let node_version = fs::read_to_string(&node_version_file)?.trim().to_string();
    if !NODE_VERSION_RE.is_match(&node_version) {
        bail!("invalid NODEJS_VERSION: {node_version:?}");
    }

    let releasever = if releasever_file.is_file() {
        let raw = fs::read_to_string(&releasever_file)?.trim().to_string();
        if raw.is_empty() {
            "latest".to_string()
        } else {
            raw
        }
    } else {
        "latest".to_string()
    };

    let parsed = parse_packages_tsv(&packages_src, &node_version)?;
    let expected_srpms: Vec<String> = parsed.srpms.keys().cloned().collect();
    let copyleft_srpms: Vec<String> = expected_srpms
        .iter()
        .filter(|s| parsed.srpms[*s].copyleft)
        .cloned()
        .collect();

    println!(
        "Enumerated {} RPM packages ({} unique SRPMs, {} copyleft SRPMs) plus Node.js v{node_version}",
        parsed.rpm_count,
        expected_srpms.len(),
        copyleft_srpms.len()
    );

    let mirrorlists = discover_source_mirrorlists(&args.rootfs, &releasever);
    let mut resolved_srpms: HashMap<String, MirrorSrpmEntry> = HashMap::new();
    let mut mirrors_used = Vec::new();

    for candidate in mirrorlists {
        let remaining: Vec<String> = expected_srpms
            .iter()
            .filter(|s| !resolved_srpms.contains_key(*s))
            .cloned()
            .collect();
        if remaining.is_empty() {
            break;
        }
        let bases = match resolve_mirror_bases(&candidate) {
            Ok(b) => b,
            Err(err) => {
                eprintln!("warning: skipping mirrorlist {candidate}: {err}");
                continue;
            }
        };
        for base in bases {
            let index = match load_srpm_index_from_mirror(&base) {
                Ok(idx) => idx,
                Err(err) => {
                    eprintln!("warning: failed loading repodata from {base}: {err}");
                    continue;
                }
            };
            let mut matched_here = 0usize;
            for srpm in &remaining {
                if let Some(entry) = index.get(srpm) {
                    if !resolved_srpms.contains_key(srpm) {
                        resolved_srpms.insert(srpm.clone(), entry.clone());
                        matched_here += 1;
                    }
                }
            }
            if matched_here > 0 {
                println!("Resolved {matched_here} SRPMs from {base}");
                mirrors_used.push(base);
            }
            break;
        }
    }

    let missing_copyleft: Vec<&String> = copyleft_srpms
        .iter()
        .filter(|s| !resolved_srpms.contains_key(*s))
        .collect();
    let missing_other: Vec<&String> = expected_srpms
        .iter()
        .filter(|s| !resolved_srpms.contains_key(*s) && !parsed.srpms[*s].copyleft)
        .collect();

    if !missing_copyleft.is_empty() || !missing_other.is_empty() {
        if !missing_copyleft.is_empty() {
            eprintln!(
                "ERROR: missing {} copyleft/GPL/LGPL SRPM(s) from Amazon Linux 2023 amazonlinux-source:",
                missing_copyleft.len()
            );
            for srpm in &missing_copyleft {
                let meta = &parsed.srpms[*srpm];
                let lics: Vec<&str> = meta.licenses.iter().map(String::as_str).collect();
                let mut bins = meta.binary_packages.clone();
                bins.sort();
                eprintln!(
                    "  - {srpm} [licenses: {}] (binaries: {})",
                    lics.join(", "),
                    bins.join(", ")
                );
            }
        }
        if !missing_other.is_empty() {
            eprintln!(
                "ERROR: missing {} non-copyleft SRPM(s) from Amazon Linux 2023 amazonlinux-source:",
                missing_other.len()
            );
            for srpm in &missing_other {
                let meta = &parsed.srpms[*srpm];
                let lics: Vec<&str> = meta.licenses.iter().map(String::as_str).collect();
                let mut bins = meta.binary_packages.clone();
                bins.sort();
                eprintln!(
                    "  - {srpm} [licenses: {}] (binaries: {})",
                    lics.join(", "),
                    bins.join(", ")
                );
            }
        }
        bail!("missing SRPMs from Amazon Linux 2023 amazonlinux-source");
    }

    fs::create_dir_all(&args.output)?;
    if let Some(parent) = args.source_notice_output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let tmp_dir = TempDir::with_prefix("al2023-srpms-")?;
    let srpm_records = download_srpms_parallel(
        &expected_srpms,
        &resolved_srpms,
        &parsed.srpms,
        tmp_dir.path(),
        args.workers,
    )?;
    println!(
        "Downloaded and SHA-256 verified all {} SRPMs",
        srpm_records.len()
    );

    let srpms_tar_path = args.output.join("al2023-srpms.tar");
    let (srpms_tar_sha256, srpms_tar_size) =
        write_deterministic_srpms_tar(tmp_dir.path(), &expected_srpms, &srpms_tar_path)?;
    drop(tmp_dir);

    let nodejs_info = fetch_nodejs_source(&node_version, &args.output)?;
    println!(
        "Downloaded and SHA-256 verified {} ({} bytes)",
        nodejs_info.source_tarball, nodejs_info.source_size
    );

    let packages_dst = args.output.join("PACKAGES.tsv");
    fs::copy(&packages_src, &packages_dst)?;
    let (packages_sha256, packages_size) = sha256_file_with_size(&packages_dst)?;

    let mut license_summary_lines = vec![
        fs::read_to_string(&notices_src)?.trim_end().to_string(),
        String::new(),
        "Installed Package License Breakdown (from PACKAGES.tsv)".to_string(),
        "-------------------------------------------------------".to_string(),
        format!("Total RPM binary packages: {}", parsed.rpm_count),
        format!(
            "Unique Amazon Linux 2023 SRPMs archived: {} (copyleft: {}, missing: 0)",
            expected_srpms.len(),
            copyleft_srpms.len()
        ),
        format!("Non-RPM distributions: Node.js v{node_version} (MIT)"),
        String::new(),
    ];
    for (lic, count) in &parsed.license_counts {
        let marker = if is_copyleft(lic) { " [copyleft]" } else { "" };
        license_summary_lines.push(format!("  {count:4}  {lic}{marker}"));
    }
    license_summary_lines.extend([
        String::new(),
        format!("Node.js v{node_version} LICENSE AND BUNDLED THIRD-PARTY NOTICES"),
        "===============================================================".to_string(),
        String::new(),
        fs::read_to_string(&node_license_src)?
            .trim_end()
            .to_string(),
        String::new(),
    ]);
    let licenses_dst = args.output.join("LICENSES.txt");
    fs::write(&licenses_dst, license_summary_lines.join("\n"))?;
    let (licenses_sha256, licenses_size) = sha256_file_with_size(&licenses_dst)?;

    let mut checksum_entries = vec![
        ("LICENSES.txt".to_string(), licenses_sha256.clone()),
        ("PACKAGES.tsv".to_string(), packages_sha256.clone()),
        ("al2023-srpms.tar".to_string(), srpms_tar_sha256.clone()),
        (
            nodejs_info.shasums_file.clone(),
            nodejs_info.shasums_sha256.clone(),
        ),
        (
            nodejs_info.source_tarball.clone(),
            nodejs_info.source_sha256.clone(),
        ),
    ];
    checksum_entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut sha256sums_body = String::new();
    for (name, digest) in &checksum_entries {
        let _ = writeln!(sha256sums_body, "{digest}  {name}");
    }
    let sha256sums_dst = args.output.join("SHA256SUMS");
    fs::write(&sha256sums_dst, &sha256sums_body)?;
    let (sha256sums_sha256, sha256sums_size) = sha256_file_with_size(&sha256sums_dst)?;

    let (runtime_repository, source_repository, release_download_url) = if let Some(release_url) =
        args.release_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        let normalized = release_url.trim_end_matches('/').to_string();
        (normalized.clone(), normalized.clone(), Some(normalized))
    } else if !args.oci_repository.trim().is_empty() {
        let repo = args.oci_repository.trim().to_string();
        let src = format!("{repo}-source");
        (repo, src, None)
    } else {
        bail!("either --release-url or --oci-repository must be provided");
    };

    let manifest = SingleArchManifest {
        schema_version: 1,
        runtime: "node24".to_string(),
        target_arch: "linux/arm64".to_string(),
        build_key: args.build_key.clone(),
        recipe_sha256: args.recipe_sha256.clone(),
        source_revision: args.source_revision.clone(),
        runtime_repository: runtime_repository.clone(),
        source_repository: source_repository.clone(),
        al2023_releasever: releasever.clone(),
        al2023_source_mirrors: mirrors_used,
        summary: SingleArchSummary {
            total_packages: parsed.rpm_count + 1,
            rpm_packages: parsed.rpm_count,
            pubkey_entries: parsed.pubkey_entries.len(),
            non_rpm_packages: 1,
            unique_srpms: expected_srpms.len(),
            copyleft_srpms: copyleft_srpms.len(),
            fetched_srpms: srpm_records.len(),
            missing_copyleft_srpms: 0,
            missing_other_srpms: 0,
        },
        nodejs: nodejs_info.clone(),
        artifacts: SingleArchArtifacts {
            srpms_tar: ArtifactEntry {
                file: "al2023-srpms.tar".to_string(),
                sha256: srpms_tar_sha256.clone(),
                size: srpms_tar_size,
            },
            packages_tsv: ArtifactEntry {
                file: "PACKAGES.tsv".to_string(),
                sha256: packages_sha256.clone(),
                size: packages_size,
            },
            licenses_txt: ArtifactEntry {
                file: "LICENSES.txt".to_string(),
                sha256: licenses_sha256.clone(),
                size: licenses_size,
            },
            sha256sums: ArtifactEntry {
                file: "SHA256SUMS".to_string(),
                sha256: sha256sums_sha256.clone(),
                size: sha256sums_size,
            },
        },
        pubkey_entries: parsed.pubkey_entries,
        srpms: srpm_records,
    };

    let manifest_dst = args.output.join("MANIFEST.json");
    let mut manifest_json = serde_json::to_string_pretty(&manifest)?;
    manifest_json.push('\n');
    fs::write(&manifest_dst, &manifest_json)?;
    let manifest_sha256 = sha256_file(&manifest_dst)?;

    let source_notice_lines = if let Some(download_base) = release_download_url {
        let release_page = download_base.replacen("/releases/download/", "/releases/tag/", 1);
        vec![
            "Complete Corresponding Source for guest-sandbox runtime-node24".to_string(),
            "==============================================================".to_string(),
            String::new(),
            format!("Runtime build key:          {}", args.build_key),
            format!("GitHub Release page:        {release_page}"),
            format!("Asset download base URL:    {download_base}"),
            String::new(),
            "Embedded compliance files in this image:".to_string(),
            "  - /usr/share/licenses/guest-sandbox/PACKAGES.tsv".to_string(),
            "  - /usr/share/licenses/guest-sandbox/THIRD_PARTY_NOTICES.txt".to_string(),
            "  - /usr/share/licenses/guest-sandbox/nodejs/LICENSE".to_string(),
            "  - /usr/share/licenses/guest-sandbox/SOURCE.txt".to_string(),
            String::new(),
            "Corresponding source archive contents (published on the same GitHub Release):".to_string(),
            format!(
                "  - Amazon Linux 2023 SRPMs ({} unique SRPMs for this arch, {} copyleft, releasever {releasever}):",
                expected_srpms.len(),
                copyleft_srpms.len()
            ),
            "      al2023-srpms.tar (merged multi-arch SRPM archive; see SHA256SUMS on the release)".to_string(),
            format!("  - Node.js v{node_version} official source tarball:"),
            format!(
                "      {} (sha256: {})",
                nodejs_info.source_tarball, nodejs_info.source_sha256
            ),
            format!(
                "      {} (sha256: {})",
                nodejs_info.shasums_file, nodejs_info.shasums_sha256
            ),
            "  - Per-arch inventory and verification manifests:".to_string(),
            format!("      PACKAGES.tsv (this arch sha256: {packages_sha256})"),
            format!("      LICENSES.txt (this arch sha256: {licenses_sha256})"),
            format!("      SHA256SUMS   (this arch sha256: {sha256sums_sha256})"),
            format!("      MANIFEST.json (this arch sha256: {manifest_sha256})"),
            String::new(),
            "How to retrieve and verify the Complete Corresponding Source:".to_string(),
            "  mkdir -p runtime-node24-source && cd runtime-node24-source".to_string(),
            format!("  curl -fsSLO {download_base}/SHA256SUMS"),
            format!(
                "  awk '{{print $2}}' SHA256SUMS | xargs -I{{}} curl -fsSLO {download_base}/{{}}"
            ),
            "  sha256sum -c SHA256SUMS".to_string(),
            String::new(),
            "Note: The merged multi-arch SHA256SUMS, MANIFEST.json, and finalized SOURCE.txt".to_string(),
            "are published alongside the runtime disk images on the GitHub Release above.".to_string(),
            String::new(),
        ]
    } else {
        vec![
            "Complete Corresponding Source for guest-sandbox runtime-node24".to_string(),
            "==============================================================".to_string(),
            String::new(),
            format!("Runtime build key:          {}", args.build_key),
            format!("Runtime OCI repository:     {runtime_repository}"),
            format!("Source OCI repository:      {source_repository}"),
            format!(
                "Source OCI tag reference:   {source_repository}:{}",
                args.build_key
            ),
            String::new(),
            "Embedded compliance files in this image:".to_string(),
            "  - /usr/share/licenses/guest-sandbox/PACKAGES.tsv".to_string(),
            "  - /usr/share/licenses/guest-sandbox/THIRD_PARTY_NOTICES.txt".to_string(),
            "  - /usr/share/licenses/guest-sandbox/nodejs/LICENSE".to_string(),
            "  - /usr/share/licenses/guest-sandbox/SOURCE.txt".to_string(),
            String::new(),
            "Corresponding source archive contents:".to_string(),
            format!(
                "  - Amazon Linux 2023 SRPMs ({} unique SRPMs, {} copyleft, releasever {releasever}):",
                expected_srpms.len(),
                copyleft_srpms.len()
            ),
            format!("      al2023-srpms.tar (sha256: {srpms_tar_sha256})"),
            format!("  - Node.js v{node_version} official source tarball:"),
            format!(
                "      {} (sha256: {})",
                nodejs_info.source_tarball, nodejs_info.source_sha256
            ),
            format!(
                "      {} (sha256: {})",
                nodejs_info.shasums_file, nodejs_info.shasums_sha256
            ),
            "  - Inventory and verification manifests:".to_string(),
            format!("      PACKAGES.tsv (sha256: {packages_sha256})"),
            format!("      LICENSES.txt (sha256: {licenses_sha256})"),
            format!("      SHA256SUMS   (sha256: {sha256sums_sha256})"),
            format!("      MANIFEST.json (sha256: {manifest_sha256})"),
            String::new(),
            "How to retrieve and verify the Complete Corresponding Source:".to_string(),
            format!(
                "  oras pull {source_repository}:{} -o runtime-node24-source",
                args.build_key
            ),
            "  (cd runtime-node24-source && sha256sum -c SHA256SUMS)".to_string(),
            String::new(),
            "Note: The exact immutable digest reference (runtime-node24-source@sha256:...)".to_string(),
            "is recorded on the published runtime-node24 OCI artifact's manifest,".to_string(),
            "com.vercel.guest-sandbox.corresponding-source annotation, and bundled".to_string(),
            "SOURCE.txt layer.".to_string(),
            String::new(),
        ]
    };
    fs::write(&args.source_notice_output, source_notice_lines.join("\n"))?;
    Ok(())
}

/// Runs the `merge-runtime-sources` subcommand.
#[allow(clippy::too_many_lines)]
pub(crate) fn run_merge_runtime_sources(args: &MergeRuntimeSourcesArgs) -> Result<()> {
    let arm_manifest: SingleArchManifest =
        serde_json::from_str(&fs::read_to_string(args.arm64_dir.join("MANIFEST.json"))?)?;
    let x86_manifest: SingleArchManifest =
        serde_json::from_str(&fs::read_to_string(args.x86_64_dir.join("MANIFEST.json"))?)?;

    if arm_manifest.nodejs.source_sha256 != x86_manifest.nodejs.source_sha256 {
        bail!("Node.js source tarball SHA-256 mismatch between arm64 and x86_64");
    }
    if arm_manifest.nodejs.shasums_sha256 != x86_manifest.nodejs.shasums_sha256 {
        bail!("Node.js SHASUMS256 mismatch between arm64 and x86_64");
    }

    fs::create_dir_all(&args.output_dir)?;

    let node_tarball = &arm_manifest.nodejs.source_tarball;
    let node_shasums = &arm_manifest.nodejs.shasums_file;
    fs::copy(
        args.arm64_dir.join(node_tarball),
        args.output_dir.join(node_tarball),
    )?;
    fs::copy(
        args.arm64_dir.join(node_shasums),
        args.output_dir.join(node_shasums),
    )?;

    fs::copy(
        args.arm64_dir.join("PACKAGES.tsv"),
        args.output_dir.join("PACKAGES-arm64.tsv"),
    )?;
    fs::copy(
        args.x86_64_dir.join("PACKAGES.tsv"),
        args.output_dir.join("PACKAGES-x86_64.tsv"),
    )?;
    fs::copy(
        args.arm64_dir.join("LICENSES.txt"),
        args.output_dir.join("LICENSES-arm64.txt"),
    )?;
    fs::copy(
        args.x86_64_dir.join("LICENSES.txt"),
        args.output_dir.join("LICENSES-x86_64.txt"),
    )?;
    fs::copy(
        args.arm64_dir.join("MANIFEST.json"),
        args.output_dir.join("MANIFEST-arm64.json"),
    )?;
    fs::copy(
        args.x86_64_dir.join("MANIFEST.json"),
        args.output_dir.join("MANIFEST-x86_64.json"),
    )?;

    // Merge both architectures' SRPM tarballs into one deterministic deduplicated tar.
    let mut srpm_hashes: BTreeMap<String, String> = BTreeMap::new();
    let mut copyleft_srpms: BTreeSet<String> = BTreeSet::new();
    let tmp_dir = TempDir::with_prefix("merge-srpms-")?;

    for (sdir, man) in [
        (&args.arm64_dir, &arm_manifest),
        (&args.x86_64_dir, &x86_manifest),
    ] {
        for rec in &man.srpms {
            if rec.copyleft {
                copyleft_srpms.insert(rec.file.clone());
            }
        }
        let tar_file = File::open(sdir.join("al2023-srpms.tar"))?;
        let mut archive = tar::Archive::new(tar_file);
        for entry_res in archive.entries()? {
            let mut entry = entry_res?;
            if !entry.header().entry_type().is_file() {
                continue;
            }
            let entry_path = entry.path()?;
            let Some(name) = entry_path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let name = name.to_string();
            let mut data = Vec::new();
            entry.read_to_end(&mut data)?;
            let digest = sha256_bytes(&data);
            if let Some(existing) = srpm_hashes.get(&name) {
                if existing != &digest {
                    bail!(
                        "conflicting SRPM contents for {name} across arches ({existing} vs {digest})"
                    );
                }
                continue;
            }
            srpm_hashes.insert(name.clone(), digest);
            fs::write(tmp_dir.path().join(&name), &data)?;
        }
    }

    let srpm_names: Vec<String> = srpm_hashes.keys().cloned().collect();
    let merged_tar = args.output_dir.join("al2023-srpms.tar");
    let (srpms_tar_sha256, srpms_tar_size) =
        write_deterministic_srpms_tar(tmp_dir.path(), &srpm_names, &merged_tar)?;
    drop(tmp_dir);

    let tracked = [
        "LICENSES-arm64.txt",
        "LICENSES-x86_64.txt",
        "MANIFEST-arm64.json",
        "MANIFEST-x86_64.json",
        "PACKAGES-arm64.tsv",
        "PACKAGES-x86_64.tsv",
        "al2023-srpms.tar",
        node_shasums.as_str(),
        node_tarball.as_str(),
    ];
    let mut checksums: Vec<(String, String)> = Vec::with_capacity(tracked.len());
    for name in tracked {
        let digest = sha256_file(&args.output_dir.join(name))?;
        checksums.push((name.to_string(), digest));
    }
    checksums.sort_by(|a, b| a.0.cmp(&b.0));

    let mut sha256sums_body = String::new();
    for (name, digest) in &checksums {
        let _ = writeln!(sha256sums_body, "{digest}  {name}");
    }
    let sha256sums_path = args.output_dir.join("SHA256SUMS");
    fs::write(&sha256sums_path, &sha256sums_body)?;
    let (sha256sums_sha256, sha256sums_size) = sha256_file_with_size(&sha256sums_path)?;

    let merged_manifest = MergedManifest {
        schema_version: 2,
        runtime: "node24".to_string(),
        target_arches: vec!["linux/arm64".to_string(), "linux/amd64".to_string()],
        build_key: args.build_key.clone(),
        recipe_sha256: args.recipe_sha256.clone(),
        source_revision: args.source_revision.clone(),
        runtime_repository: args.runtime_repository.clone(),
        source_repository: args.source_repository.clone(),
        al2023_releasever: MergedReleasever {
            arm64: arm_manifest.al2023_releasever,
            x86_64: x86_manifest.al2023_releasever,
        },
        summary: MergedSummary {
            unique_srpms: srpm_hashes.len(),
            copyleft_srpms: copyleft_srpms.len(),
            missing_copyleft_srpms: 0,
            missing_other_srpms: 0,
        },
        nodejs: arm_manifest.nodejs,
        artifacts: MergedArtifacts {
            srpms_tar: ArtifactEntry {
                file: "al2023-srpms.tar".to_string(),
                sha256: srpms_tar_sha256,
                size: srpms_tar_size,
            },
            sha256sums: ArtifactEntry {
                file: "SHA256SUMS".to_string(),
                sha256: sha256sums_sha256,
                size: sha256sums_size,
            },
        },
    };

    let mut manifest_json = serde_json::to_string_pretty(&merged_manifest)?;
    manifest_json.push('\n');
    fs::write(args.output_dir.join("MANIFEST.json"), manifest_json)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_repomd_and_primary_srpm_index() {
        let repomd = r#"<?xml version="1.0" encoding="UTF-8"?>
<repomd xmlns="http://linux.duke.edu/metadata/repo">
  <data type="filelists">
    <checksum type="sha256">1111</checksum>
    <location href="repodata/filelists.xml.gz"/>
  </data>
  <data type="primary">
    <checksum type="sha256">ABCD</checksum>
    <open-checksum type="sha256">EF01</open-checksum>
    <location href="repodata/primary.xml.gz"/>
  </data>
</repomd>"#;

        let parsed = parse_repomd_primary(repomd).expect("parse repomd");
        assert_eq!(parsed.href.as_deref(), Some("repodata/primary.xml.gz"));
        assert_eq!(parsed.sha256.as_deref(), Some("abcd"));
        assert_eq!(parsed.open_sha256.as_deref(), Some("ef01"));

        let primary = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://linux.duke.edu/metadata/common">
  <package type="rpm">
    <checksum type="sha256">0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef</checksum>
    <size package="4096" installed="0" archive="4096"/>
    <location href="Packages/b/bash-5.2+1.src.rpm"/>
  </package>
</metadata>"#;

        let index = parse_primary_srpm_index(
            primary,
            "https://cdn.example.com/al2023/SRPMS/",
            "https://cdn.example.com/al2023/SRPMS/repodata/primary.xml.gz",
        )
        .expect("parse primary");
        let entry = &index["bash-5.2+1.src.rpm"];
        assert_eq!(
            entry.url,
            "https://cdn.example.com/al2023/SRPMS/Packages/b/bash-5.2%2B1.src.rpm"
        );
        assert_eq!(entry.size, Some(4096));
    }

    #[test]
    fn parses_packages_tsv_and_detects_copyleft() {
        let tmp = TempDir::new().expect("tempdir");
        let path = tmp.path().join("PACKAGES.tsv");
        fs::write(
            &path,
            "NAME\tEVRA\tLICENSE\tSOURCERPM\n\
             gpg-pubkey\t1234\tpubkey\t(none)\n\
             bash\t5.2-1.aarch64\tGPLv3+\tbash-5.2-1.src.rpm\n\
             zlib\t1.2-1.aarch64\tzlib\tzlib-1.2-1.src.rpm\n\
             nodejs\t24.0.0\tMIT\tnode-v24.0.0.tar.xz\n",
        )
        .expect("write tsv");

        let parsed = parse_packages_tsv(&path, "24.0.0").expect("parse tsv");
        assert_eq!(parsed.rpm_count, 2);
        assert_eq!(parsed.pubkey_entries, vec!["gpg-pubkey-1234"]);
        assert!(parsed.srpms["bash-5.2-1.src.rpm"].copyleft);
        assert!(!parsed.srpms["zlib-1.2-1.src.rpm"].copyleft);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn merges_arm64_and_x86_64_runtime_sources_deterministically() {
        let tmp = TempDir::new().expect("tempdir");
        let arm_dir = tmp.path().join("source-arm64");
        let x86_dir = tmp.path().join("source-x86_64");
        let out_dir = tmp.path().join("source-dist");
        fs::create_dir(&arm_dir).expect("mkdir arm");
        fs::create_dir(&x86_dir).expect("mkdir x86");

        let srpm_stage = tmp.path().join("srpms");
        fs::create_dir(&srpm_stage).expect("mkdir stage");
        fs::write(srpm_stage.join("shared-1.0.src.rpm"), b"shared-srpm").expect("write shared");
        fs::write(srpm_stage.join("arm-only-1.0.src.rpm"), b"arm-srpm").expect("write arm");
        fs::write(srpm_stage.join("x86-only-1.0.src.rpm"), b"x86-srpm").expect("write x86");

        let (arm_tar_sha, arm_tar_size) = write_deterministic_srpms_tar(
            &srpm_stage,
            &[
                "shared-1.0.src.rpm".to_string(),
                "arm-only-1.0.src.rpm".to_string(),
            ],
            &arm_dir.join("al2023-srpms.tar"),
        )
        .expect("arm tar");
        let (x86_tar_sha, x86_tar_size) = write_deterministic_srpms_tar(
            &srpm_stage,
            &[
                "shared-1.0.src.rpm".to_string(),
                "x86-only-1.0.src.rpm".to_string(),
            ],
            &x86_dir.join("al2023-srpms.tar"),
        )
        .expect("x86 tar");

        let nodejs = NodejsSourceInfo {
            version: "24.0.0".to_string(),
            source_tarball: "node-v24.0.0.tar.xz".to_string(),
            source_sha256: sha256_bytes(b"node-src"),
            source_size: 8,
            source_url: "https://nodejs.org/dist/v24.0.0/node-v24.0.0.tar.xz".to_string(),
            shasums_file: "node-v24.0.0-SHASUMS256.txt".to_string(),
            shasums_sha256: sha256_bytes(b"shasums"),
            shasums_size: 7,
            shasums_url: "https://nodejs.org/dist/v24.0.0/SHASUMS256.txt".to_string(),
        };

        for (dir, tar_sha, tar_size, relver, arch_srpm) in [
            (
                &arm_dir,
                arm_tar_sha,
                arm_tar_size,
                "2023.7",
                "arm-only-1.0.src.rpm",
            ),
            (
                &x86_dir,
                x86_tar_sha,
                x86_tar_size,
                "2023.7",
                "x86-only-1.0.src.rpm",
            ),
        ] {
            fs::write(dir.join("node-v24.0.0.tar.xz"), b"node-src").expect("node");
            fs::write(dir.join("node-v24.0.0-SHASUMS256.txt"), b"shasums").expect("shasums");
            fs::write(dir.join("PACKAGES.tsv"), b"pkgs").expect("pkgs");
            fs::write(dir.join("LICENSES.txt"), b"lics").expect("lics");
            fs::write(dir.join("SHA256SUMS"), b"sums").expect("sums");
            let manifest = SingleArchManifest {
                schema_version: 1,
                runtime: "node24".to_string(),
                target_arch: "linux/arm64".to_string(),
                build_key: "bk".to_string(),
                recipe_sha256: "rec".to_string(),
                source_revision: "rev".to_string(),
                runtime_repository: "ghcr.io/o/r".to_string(),
                source_repository: "ghcr.io/o/r-source".to_string(),
                al2023_releasever: relver.to_string(),
                al2023_source_mirrors: vec![],
                summary: SingleArchSummary {
                    total_packages: 3,
                    rpm_packages: 2,
                    pubkey_entries: 0,
                    non_rpm_packages: 1,
                    unique_srpms: 2,
                    copyleft_srpms: 1,
                    fetched_srpms: 2,
                    missing_copyleft_srpms: 0,
                    missing_other_srpms: 0,
                },
                nodejs: nodejs.clone(),
                artifacts: SingleArchArtifacts {
                    srpms_tar: ArtifactEntry {
                        file: "al2023-srpms.tar".to_string(),
                        sha256: tar_sha,
                        size: tar_size,
                    },
                    packages_tsv: ArtifactEntry {
                        file: "PACKAGES.tsv".to_string(),
                        sha256: sha256_bytes(b"pkgs"),
                        size: 4,
                    },
                    licenses_txt: ArtifactEntry {
                        file: "LICENSES.txt".to_string(),
                        sha256: sha256_bytes(b"lics"),
                        size: 4,
                    },
                    sha256sums: ArtifactEntry {
                        file: "SHA256SUMS".to_string(),
                        sha256: sha256_bytes(b"sums"),
                        size: 4,
                    },
                },
                pubkey_entries: vec![],
                srpms: vec![
                    SrpmRecord {
                        file: "shared-1.0.src.rpm".to_string(),
                        sha256: sha256_bytes(b"shared-srpm"),
                        size: 11,
                        copyleft: true,
                        licenses: vec!["GPLv2".to_string()],
                        binary_packages: vec![],
                        url: String::new(),
                    },
                    SrpmRecord {
                        file: arch_srpm.to_string(),
                        sha256: String::new(),
                        size: 8,
                        copyleft: false,
                        licenses: vec!["MIT".to_string()],
                        binary_packages: vec![],
                        url: String::new(),
                    },
                ],
            };
            fs::write(
                dir.join("MANIFEST.json"),
                serde_json::to_string_pretty(&manifest).expect("json"),
            )
            .expect("write manifest");
        }

        run_merge_runtime_sources(&MergeRuntimeSourcesArgs {
            arm64_dir: arm_dir,
            x86_64_dir: x86_dir,
            output_dir: out_dir.clone(),
            build_key: "bk".to_string(),
            runtime_repository: "ghcr.io/o/r".to_string(),
            source_repository: "ghcr.io/o/r-source".to_string(),
            recipe_sha256: "rec".to_string(),
            source_revision: "rev".to_string(),
        })
        .expect("merge");

        let merged: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(out_dir.join("MANIFEST.json")).expect("read"))
                .expect("json");
        assert_eq!(merged["schema_version"], 2);
        assert_eq!(merged["summary"]["unique_srpms"], 3);
        assert_eq!(merged["summary"]["copyleft_srpms"], 1);
    }
}
