//! Deterministic third-party license and NOTICE bundle generator for Rust artifacts.
//!
//! Reads the locked Cargo dependency graph via `cargo metadata --locked --format-version 1`
//! and extracts LICENSE/COPYING/NOTICE files directly from the local Cargo registry or
//! vendored crate sources.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;

use anyhow::{bail, Context, Result};
use clap::Args;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::hash::sha256_bytes;

const SKIP_DIRS: &[&str] = &[
    ".git", "benches", "bench", "examples", "example", "fuzz", "target", "test", "tests",
    "testdata",
];

const SKIP_EXTENSIONS: &[&str] = &[
    ".c", ".cc", ".cmake", ".cpp", ".go", ".h", ".hpp", ".js", ".json", ".lock", ".mjs", ".py",
    ".rs", ".sh", ".swift", ".toml", ".ts", ".yaml", ".yml",
];

const LICENSE_PREFIXES: &[&str] = &["LICENSE", "LICENCE", "COPYING", "UNLICENSE", "COPYRIGHT"];

const DEFAULT_UPSTREAM_HEADER: &str = "\
This binary distribution includes first-party software licensed under the MIT License
(Copyright (c) 2026 Vercel, Inc.; see the accompanying LICENSE file) together with
the third-party Rust components listed below.";

const TOKEN_MARKERS: &[(&str, &[&str])] = &[
    ("MIT", &["PERMISSION IS HEREBY GRANTED, FREE OF CHARGE"]),
    (
        "MIT-0",
        &[
            "PERMISSION IS HEREBY GRANTED, FREE OF CHARGE",
            "MIT NO ATTRIBUTION",
        ],
    ),
    ("APACHE-2.0", &["APACHE LICENSE"]),
    (
        "APACHE-2.0 WITH LLVM-EXCEPTION",
        &["LLVM EXCEPTION", "APACHE LICENSE"],
    ),
    ("LLVM-EXCEPTION", &["LLVM EXCEPTION"]),
    (
        "BSD-2-CLAUSE",
        &["REDISTRIBUTION AND USE IN SOURCE AND BINARY FORMS"],
    ),
    (
        "BSD-3-CLAUSE",
        &["REDISTRIBUTION AND USE IN SOURCE AND BINARY FORMS"],
    ),
    ("ISC", &["PERMISSION TO USE, COPY, MODIFY"]),
    ("ZLIB", &["ZLIB", "THIS SOFTWARE IS PROVIDED 'AS-IS'"]),
    (
        "0BSD",
        &[
            "ZERO-CLAUSE BSD",
            "PERMISSION TO USE, COPY, MODIFY, AND/OR DISTRIBUTE",
        ],
    ),
    ("UNICODE-3.0", &["UNICODE"]),
    ("UNICODE-DFS-2016", &["UNICODE"]),
    ("MPL-2.0", &["MOZILLA PUBLIC LICENSE"]),
    ("CC0-1.0", &["CC0 1.0", "CREATIVE COMMONS"]),
    (
        "UNLICENSE",
        &[
            "UNLICENSE",
            "FREE AND UNENCUMBERED SOFTWARE RELEASED INTO THE PUBLIC DOMAIN",
        ],
    ),
    ("BSL-1.0", &["BOOST SOFTWARE LICENSE"]),
    (
        "CDLA-PERMISSIVE-2.0",
        &["COMMUNITY DATA LICENSE AGREEMENT", "CDLA-PERMISSIVE-2.0"],
    ),
    ("NCSA", &["UNIVERSITY OF ILLINOIS/NCSA OPEN SOURCE LICENSE"]),
    ("OPENSSL", &["OPENSSL LICENSE"]),
];

static SPDX_SPLIT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\s+(?:AND|OR)\s+|/").expect("valid SPDX split regex"));
static WHITESPACE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\s+").expect("valid whitespace regex"));

/// CLI arguments for `generate-third-party-notices`.
#[derive(Debug, Args)]
pub(crate) struct GenerateNoticesArgs {
    /// Comma-separated list of workspace package names.
    #[arg(long)]
    pub(crate) packages: Option<String>,

    /// Workspace package name (may be repeated; alternative to `--packages`).
    #[arg(long)]
    pub(crate) package: Vec<String>,

    /// Optional path to `Cargo.toml` passed to `cargo metadata --manifest-path`.
    #[arg(long)]
    pub(crate) manifest_path: Option<PathBuf>,

    /// Optional target triple passed to `cargo metadata --filter-platform`.
    #[arg(long)]
    pub(crate) target: Option<String>,

    /// Destination path for the generated notices text file.
    #[arg(long)]
    pub(crate) output: PathBuf,

    /// Optional destination path for structured JSON inventory.
    #[arg(long)]
    pub(crate) manifest_json: Option<PathBuf>,

    /// Document header title.
    #[arg(long, default_value = "THIRD-PARTY SOFTWARE NOTICES AND LICENSES")]
    pub(crate) title: String,

    /// Optional header text replacing the default first-party copyright attribution.
    #[arg(long)]
    pub(crate) upstream_header: Option<String>,

    /// Include dev-dependencies (disabled by default).
    #[arg(long)]
    pub(crate) include_dev: bool,

    /// Pass `--no-default-features` to `cargo metadata`.
    #[arg(long)]
    pub(crate) no_default_features: bool,

    /// Optional feature list passed to `cargo metadata --features`.
    #[arg(long)]
    pub(crate) features: Option<String>,

    /// Pass `--offline` to `cargo metadata`.
    #[arg(long)]
    pub(crate) offline: bool,
}

/// CLI arguments for `generate-firecracker-notices`.
#[derive(Debug, Args)]
pub(crate) struct GenerateFirecrackerNoticesArgs {
    /// Path to checked-out Firecracker repository.
    #[arg(long)]
    pub(crate) repo_dir: PathBuf,

    /// Path to upstream Firecracker `NOTICE` file.
    #[arg(long)]
    pub(crate) notice: PathBuf,

    /// Path to upstream Firecracker `THIRD-PARTY` file.
    #[arg(long)]
    pub(crate) third_party: PathBuf,

    /// Destination path for the generated `THIRD_PARTY_NOTICES.txt`.
    #[arg(long)]
    pub(crate) output: PathBuf,

    /// Firecracker release version (e.g. `v1.18.0`).
    #[arg(long)]
    pub(crate) version: String,

    /// Firecracker source commit SHA.
    #[arg(long)]
    pub(crate) commit: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileKind {
    Notice,
    License,
}

#[derive(Debug, Clone)]
struct CrateTextFile {
    crate_name: String,
    crate_version: String,
    rel_path: String,
    text: String,
}

#[derive(Debug, Clone, Deserialize)]
struct CargoMetadata {
    workspace_members: Vec<String>,
    packages: Vec<CargoPackage>,
    resolve: CargoResolve,
}

#[derive(Debug, Clone, Deserialize)]
struct CargoPackage {
    id: String,
    name: String,
    version: String,
    source: Option<String>,
    manifest_path: String,
    #[serde(default)]
    license: Option<String>,
    #[serde(default)]
    license_file: Option<String>,
    #[serde(default)]
    repository: Option<String>,
    #[serde(default)]
    homepage: Option<String>,
    #[serde(default)]
    authors: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct CargoResolve {
    nodes: Vec<ResolveNode>,
}

#[derive(Debug, Clone, Deserialize)]
struct ResolveNode {
    id: String,
    #[serde(default)]
    deps: Vec<ResolveDep>,
}

#[derive(Debug, Clone, Deserialize)]
struct ResolveDep {
    pkg: String,
    #[serde(default)]
    dep_kinds: Vec<DepKindInfo>,
}

#[derive(Debug, Clone, Deserialize)]
struct DepKindInfo {
    #[serde(default)]
    kind: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct NoticesManifest {
    schema_version: u32,
    title: String,
    packages: Vec<String>,
    target: Option<String>,
    third_party_crate_count: usize,
    notice_file_count: usize,
    unique_license_text_count: usize,
    crates: Vec<CrateRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct CrateRecord {
    name: String,
    version: String,
    license: Option<String>,
    repository: Option<String>,
    notice_files: Vec<String>,
    license_files: Vec<String>,
}

#[derive(Debug, Clone)]
struct MetadataInvocation {
    args: Vec<String>,
    cwd: Option<PathBuf>,
}

#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
struct MetadataRequest<'a> {
    packages: &'a [String],
    target: Option<&'a str>,
    include_dev: bool,
    offline: bool,
    manifest_path: Option<&'a Path>,
    no_default_features: bool,
    features: Option<&'a str>,
    require_external_source: bool,
}

fn file_suffix_lower(name: &str) -> String {
    let trimmed = name.trim_start_matches('.');
    match trimmed.rfind('.') {
        Some(idx) => trimmed[idx..].to_lowercase(),
        None => String::new(),
    }
}

fn is_notice_filename(name: &str) -> bool {
    if SKIP_EXTENSIONS.contains(&file_suffix_lower(name).as_str()) {
        return false;
    }
    let upper = name.to_uppercase();
    upper.starts_with("NOTICE") || upper.contains("NOTICES")
}

fn is_license_filename(name: &str) -> bool {
    if SKIP_EXTENSIONS.contains(&file_suffix_lower(name).as_str()) {
        return false;
    }
    let upper = name.to_uppercase();
    LICENSE_PREFIXES
        .iter()
        .any(|prefix| upper.starts_with(prefix))
}

fn normalize_text(raw: &str) -> String {
    let replaced = raw.replace("\r\n", "\n").replace('\r', "\n");
    let mut lines: Vec<&str> = replaced.split('\n').map(str::trim_end).collect();
    while lines.first().is_some_and(|line| line.is_empty()) {
        lines.remove(0);
    }
    while lines.last().is_some_and(|line| line.is_empty()) {
        lines.pop();
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

fn read_text_file(path: &Path) -> Result<String> {
    let bytes =
        fs::read(path).with_context(|| format!("failed to read text file {}", path.display()))?;
    let raw = String::from_utf8_lossy(&bytes);
    Ok(normalize_text(&raw))
}

fn relative_posix(path: &Path, base: &Path) -> Option<String> {
    let rel = path.strip_prefix(base).ok()?;
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    Some(parts.join("/"))
}

fn resolve_path(path: &Path) -> Result<PathBuf> {
    let resolved = fs::canonicalize(path)
        .with_context(|| format!("failed to resolve path {}", path.display()))?;
    #[cfg(windows)]
    {
        if let Some(s) = resolved.to_str() {
            if let Some(stripped) = s.strip_prefix(r"\\?\") {
                if !stripped.starts_with("UNC\\") {
                    return Ok(PathBuf::from(stripped));
                }
            }
        }
    }
    Ok(resolved)
}

#[allow(clippy::too_many_lines)]
fn collect_crate_files(
    pkg: &CargoPackage,
    skip_non_elected_gpl_copying: bool,
) -> Result<(Vec<CrateTextFile>, Vec<CrateTextFile>)> {
    let manifest_path = Path::new(&pkg.manifest_path);
    let crate_dir = manifest_path.parent().with_context(|| {
        format!(
            "manifest path has no parent directory for {} {}: {}",
            pkg.name, pkg.version, pkg.manifest_path
        )
    })?;
    if !crate_dir.is_dir() {
        bail!(
            "error: crate directory missing for {} {}: {}\n\
             Run `cargo fetch --locked` or `cargo build --locked` before generating notices.",
            pkg.name,
            pkg.version,
            crate_dir.display()
        );
    }

    let canonical_crate_dir = resolve_path(crate_dir)?;
    let spdx = pkg.license.as_deref().unwrap_or("").trim();
    let has_gpl_spdx = spdx.to_uppercase().contains("GPL");

    let mut seen_paths = HashSet::new();
    let mut notices = Vec::new();
    let mut licenses = Vec::new();

    let mut add_file = |path: &Path, base: &Path, kind: FileKind| -> Result<()> {
        let Some(rel) = relative_posix(path, base) else {
            return Ok(());
        };
        if seen_paths.contains(&rel) || !path.is_file() {
            return Ok(());
        }
        let text = read_text_file(path)?;
        if text.trim().is_empty() {
            return Ok(());
        }

        // Skip non-elected GPL COPYING files vendored in subdirectories of dual-licensed
        // C libraries (e.g., zstd-sys declares BSD-3-Clause AND BSD-2-Clause, electing
        // BSD-3-Clause for vendored zstd rather than zstd/COPYING GPLv2).
        if skip_non_elected_gpl_copying && kind == FileKind::License && rel.contains('/') {
            let fname_upper = path
                .file_name()
                .map(|n| n.to_string_lossy().to_uppercase())
                .unwrap_or_default();
            if fname_upper.starts_with("COPYING")
                && text.to_uppercase().contains("GNU GENERAL PUBLIC LICENSE")
                && !has_gpl_spdx
            {
                return Ok(());
            }
        }

        seen_paths.insert(rel.clone());
        let entry = CrateTextFile {
            crate_name: pkg.name.clone(),
            crate_version: pkg.version.clone(),
            rel_path: rel,
            text,
        };
        match kind {
            FileKind::Notice => notices.push(entry),
            FileKind::License => licenses.push(entry),
        }
        Ok(())
    };

    // 1. Explicit license-file declared in Cargo.toml
    if let Some(explicit_license_file) = &pkg.license_file {
        if !explicit_license_file.is_empty() {
            let raw_candidate = crate_dir.join(explicit_license_file);
            if let Ok(candidate) = resolve_path(&raw_candidate) {
                if candidate.is_file() && candidate.starts_with(&canonical_crate_dir) {
                    add_file(&candidate, &canonical_crate_dir, FileKind::License)?;
                }
            }
        }
    }

    // 2. Top-level NOTICE* and LICENSE*/COPYING*/UNLICENSE* files
    let mut top_entries: Vec<PathBuf> = fs::read_dir(crate_dir)
        .with_context(|| format!("failed to read crate directory {}", crate_dir.display()))?
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .map(|entry| entry.path())
        .collect();
    top_entries.sort_by(|a, b| a.file_name().cmp(&b.file_name()));

    for entry in &top_entries {
        if !entry.is_file() {
            continue;
        }
        let Some(name) = entry.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if is_notice_filename(name) {
            add_file(entry, crate_dir, FileKind::Notice)?;
        } else if is_license_filename(name) {
            add_file(entry, crate_dir, FileKind::License)?;
        }
    }

    // 3. Subdirectory NOTICE* and LICENSE*/COPYING* files (e.g. ring, aws-lc-sys,
    //    regex-syntax unicode tables, tracing-core spin)
    let mut dir_stack = Vec::new();
    let mut subdirs: Vec<PathBuf> = top_entries
        .into_iter()
        .filter(|path| {
            path.is_dir()
                && !path.is_symlink()
                && path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| !SKIP_DIRS.contains(&name))
        })
        .collect();
    subdirs.reverse();
    dir_stack.extend(subdirs);

    while let Some(dir) = dir_stack.pop() {
        let mut child_dirs = Vec::new();
        let mut child_files = Vec::new();

        for entry in fs::read_dir(&dir)
            .with_context(|| format!("failed to read directory {}", dir.display()))?
        {
            let entry = entry?;
            let path = entry.path();
            let file_type = entry.file_type()?;
            if file_type.is_dir() {
                if path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| !SKIP_DIRS.contains(&name))
                {
                    child_dirs.push(path);
                }
            } else if path.is_file() {
                child_files.push(path);
            }
        }

        child_files.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
        for fpath in child_files {
            let Some(fname) = fpath.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if is_notice_filename(fname) {
                add_file(&fpath, crate_dir, FileKind::Notice)?;
            } else if is_license_filename(fname) {
                add_file(&fpath, crate_dir, FileKind::License)?;
            }
        }

        child_dirs.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
        child_dirs.reverse();
        dir_stack.extend(child_dirs);
    }

    notices.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    licenses.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok((notices, licenses))
}

fn spdx_tokens(expr: &str) -> Vec<String> {
    let cleaned = expr.replace(['(', ')'], " ");
    let mut tokens = Vec::new();
    for part in SPDX_SPLIT_RE.split(&cleaned) {
        let collapsed = WHITESPACE_RE.replace_all(part, " ");
        let tok = collapsed.trim();
        if !tok.is_empty() {
            tokens.push(tok.to_string());
        }
    }
    tokens
}

fn build_metadata_invocation(req: &MetadataRequest<'_>) -> Result<MetadataInvocation> {
    let mut args = vec![
        "metadata".to_string(),
        "--locked".to_string(),
        "--format-version".to_string(),
        "1".to_string(),
    ];
    let mut cwd = None;
    if let Some(manifest_path) = req.manifest_path {
        if !manifest_path.is_file() {
            bail!(
                "error: Cargo manifest not found: {}",
                manifest_path.display()
            );
        }
        let resolved_manifest = resolve_path(manifest_path)?;
        args.push("--manifest-path".to_string());
        args.push(resolved_manifest.to_string_lossy().into_owned());
        // Run Cargo from the manifest directory so it discovers local `.cargo/config.toml`
        // (such as vendored source replacements for `--offline` builds).
        cwd = resolved_manifest.parent().map(Path::to_path_buf);
    }
    if let Some(target) = req.target {
        args.push("--filter-platform".to_string());
        args.push(target.to_string());
    }
    if req.no_default_features {
        args.push("--no-default-features".to_string());
    }
    if let Some(features) = req.features {
        args.push("--features".to_string());
        args.push(features.to_string());
    }
    if req.offline {
        args.push("--offline".to_string());
    }
    Ok(MetadataInvocation { args, cwd })
}

fn run_cargo_metadata(invocation: &MetadataInvocation) -> Result<String> {
    let mut cmd = Command::new("cargo");
    cmd.args(&invocation.args);
    if let Some(cwd) = &invocation.cwd {
        cmd.current_dir(cwd);
    }
    let output = cmd
        .output()
        .with_context(|| format!("failed to run `cargo {}`", invocation.args.join(" ")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "error: `cargo {}` failed with status {}: {}",
            invocation.args.join(" "),
            output.status,
            stderr.trim()
        );
    }
    String::from_utf8(output.stdout).context("`cargo metadata` output was not valid UTF-8")
}

fn resolve_third_party_crates(
    raw_metadata: &str,
    packages: &[String],
    include_dev: bool,
    require_external_source: bool,
) -> Result<Vec<CargoPackage>> {
    let meta: CargoMetadata =
        serde_json::from_str(raw_metadata).context("failed to parse `cargo metadata` JSON")?;
    let ws_ids: HashSet<&str> = meta.workspace_members.iter().map(String::as_str).collect();
    let pkgs_by_id: HashMap<&str, &CargoPackage> = meta
        .packages
        .iter()
        .map(|pkg| (pkg.id.as_str(), pkg))
        .collect();
    let resolve_nodes: HashMap<&str, &ResolveNode> = meta
        .resolve
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();

    let ws_by_name: BTreeMap<&str, &str> = ws_ids
        .iter()
        .filter_map(|pid| pkgs_by_id.get(pid).map(|pkg| (pkg.name.as_str(), *pid)))
        .collect();

    let missing_roots: Vec<&str> = packages
        .iter()
        .map(String::as_str)
        .filter(|name| !ws_by_name.contains_key(name))
        .collect();
    if !missing_roots.is_empty() {
        let available: Vec<&str> = ws_by_name.keys().copied().collect();
        bail!(
            "error: unknown workspace package(s): {} (available: {})",
            missing_roots.join(", "),
            available.join(", ")
        );
    }

    let mut visited = HashSet::new();
    let mut stack: Vec<&str> = packages
        .iter()
        .map(|name| ws_by_name[name.as_str()])
        .collect();

    while let Some(cur) = stack.pop() {
        if !visited.insert(cur) {
            continue;
        }
        if let Some(node) = resolve_nodes.get(cur) {
            for dep in &node.deps {
                let kinds: HashSet<Option<&str>> =
                    dep.dep_kinds.iter().map(|dk| dk.kind.as_deref()).collect();
                if include_dev
                    || kinds.is_empty()
                    || kinds.contains(&None)
                    || kinds.contains(&Some("build"))
                {
                    stack.push(dep.pkg.as_str());
                }
            }
        }
    }

    let mut third_party: Vec<CargoPackage> = visited
        .into_iter()
        .filter(|pid| !ws_ids.contains(pid))
        .filter_map(|pid| pkgs_by_id.get(pid).copied())
        .filter(|pkg| !require_external_source || pkg.source.is_some())
        .cloned()
        .collect();

    third_party.sort_by(|a, b| {
        (a.name.as_str(), a.version.as_str(), a.id.as_str()).cmp(&(
            b.name.as_str(),
            b.version.as_str(),
            b.id.as_str(),
        ))
    });
    Ok(third_party)
}

fn load_third_party_crates(req: &MetadataRequest<'_>) -> Result<Vec<CargoPackage>> {
    let invocation = build_metadata_invocation(req)?;
    let raw = run_cargo_metadata(&invocation)?;
    resolve_third_party_crates(
        &raw,
        req.packages,
        req.include_dev,
        req.require_external_source,
    )
}

fn token_markers_for(token_upper: &str) -> Vec<&str> {
    TOKEN_MARKERS
        .iter()
        .find(|(key, _)| *key == token_upper)
        .map_or_else(|| vec![token_upper], |(_, markers)| markers.to_vec())
}

#[allow(clippy::too_many_lines)]
fn format_notices_document(
    title: &str,
    packages: &[String],
    target: Option<&str>,
    crates: &[CargoPackage],
    upstream_header: Option<&str>,
) -> Result<(String, NoticesManifest)> {
    let mut all_notices = Vec::new();
    let mut license_groups: HashMap<String, (String, Vec<String>)> = HashMap::new();
    let mut license_order = Vec::new();
    let mut missing_license_files = Vec::new();
    let mut crate_records = Vec::new();

    for pkg in crates {
        let (notices, licenses) = collect_crate_files(pkg, true)?;
        let notice_paths: Vec<String> = notices.iter().map(|n| n.rel_path.clone()).collect();
        let license_paths: Vec<String> = licenses.iter().map(|l| l.rel_path.clone()).collect();
        all_notices.extend(notices);

        let spdx = pkg.license.as_deref().unwrap_or("").trim();
        if licenses.is_empty() && spdx.is_empty() {
            bail!(
                "error: crate {} {} has neither a license file nor a declared SPDX license expression in Cargo.toml",
                pkg.name,
                pkg.version
            );
        }

        for lf in &licenses {
            let digest = sha256_bytes(lf.text.as_bytes());
            let label = format!("{} {} ({})", lf.crate_name, lf.crate_version, lf.rel_path);
            if let Some((_, labels)) = license_groups.get_mut(&digest) {
                labels.push(label);
            } else {
                license_groups.insert(digest.clone(), (lf.text.clone(), vec![label]));
                license_order.push(digest);
            }
        }

        if licenses.is_empty() {
            missing_license_files.push(pkg);
        }

        crate_records.push(CrateRecord {
            name: pkg.name.clone(),
            version: pkg.version.clone(),
            license: (!spdx.is_empty()).then(|| spdx.to_string()),
            repository: pkg
                .repository
                .as_deref()
                .filter(|s| !s.is_empty())
                .or_else(|| pkg.homepage.as_deref().filter(|s| !s.is_empty()))
                .map(str::to_string),
            notice_files: notice_paths,
            license_files: license_paths,
        });
    }

    // Sanity-check that any crate omitting packaged license files uses licenses already
    // represented by verbatim license texts in this bundle.
    let bundled_blob = license_order
        .iter()
        .map(|h| license_groups[h].0.to_uppercase())
        .collect::<Vec<_>>()
        .join("\n");

    for pkg in &missing_license_files {
        let spdx = pkg.license.as_deref().unwrap_or("").trim();
        let tokens = spdx_tokens(spdx);
        let covered = tokens.iter().any(|tok| {
            let upper = tok.to_uppercase();
            token_markers_for(&upper)
                .into_iter()
                .any(|marker| bundled_blob.contains(marker))
        });
        if !covered {
            bail!(
                "error: crate {} {} ({spdx}) omits a packaged license file and no matching license text was bundled",
                pkg.name,
                pkg.version
            );
        }
    }

    let header_lines: Vec<String> = match upstream_header {
        None => DEFAULT_UPSTREAM_HEADER
            .split('\n')
            .map(str::to_string)
            .collect(),
        Some(custom) => {
            let normalized = normalize_text(custom);
            let trimmed = normalized.trim_end_matches('\n');
            if trimmed.trim().is_empty() {
                bail!("error: --upstream-header must not be empty");
            }
            trimmed.split('\n').map(str::to_string).collect()
        }
    };

    let sep = "=".repeat(80);
    let subsep = "-".repeat(80);
    let mut out = vec![sep.clone(), title.to_string(), sep.clone(), String::new()];
    out.extend(header_lines);
    out.push(String::new());
    out.push(format!("Workspace packages : {}", packages.join(", ")));
    out.push(format!(
        "Target platform    : {}",
        target.unwrap_or("all-targets")
    ));
    out.push(format!("Third-party crates : {}", crates.len()));
    out.push(format!("Notice files       : {}", all_notices.len()));
    out.push(format!("Unique license texts: {}", license_order.len()));
    out.push(String::new());

    // Section 1: Component Inventory
    out.push(sep.clone());
    out.push("1. THIRD-PARTY COMPONENT INVENTORY".to_string());
    out.push(sep.clone());
    out.push(String::new());
    for pkg in crates {
        let spdx = pkg
            .license
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| pkg.license_file.as_deref().filter(|s| !s.is_empty()))
            .unwrap_or("SEE LICENSE TEXT");
        let default_url = format!("https://crates.io/crates/{}", pkg.name);
        let url = pkg
            .repository
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| pkg.homepage.as_deref().filter(|s| !s.is_empty()))
            .unwrap_or(&default_url);
        out.push(format!("- {} {} | {spdx} | {url}", pkg.name, pkg.version));
    }
    out.push(String::new());

    // Section 2: Notice Files
    out.push(sep.clone());
    out.push("2. THIRD-PARTY NOTICE FILES".to_string());
    out.push(sep.clone());
    out.push(String::new());
    if all_notices.is_empty() {
        out.push(
            "(No third-party NOTICE files were present in the resolved dependency graph.)"
                .to_string(),
        );
        out.push(String::new());
    } else {
        for notice in &all_notices {
            out.push(subsep.clone());
            out.push(format!(
                "NOTICE: {} {} ({})",
                notice.crate_name, notice.crate_version, notice.rel_path
            ));
            out.push(subsep.clone());
            out.push(String::new());
            out.push(notice.text.trim_end_matches('\n').to_string());
            out.push(String::new());
        }
    }

    // Section 3: License Texts
    out.push(sep.clone());
    out.push("3. THIRD-PARTY LICENSE TEXTS".to_string());
    out.push(sep.clone());
    out.push(String::new());
    for (idx, digest) in license_order.iter().enumerate() {
        let (text, labels) = &license_groups[digest];
        out.push(subsep.clone());
        out.push(format!(
            "LICENSE TEXT {} (sha256: {})",
            idx + 1,
            &digest[..16]
        ));
        out.push("Applies to:".to_string());
        for label in labels {
            out.push(format!("  - {label}"));
        }
        out.push(subsep.clone());
        out.push(String::new());
        out.push(text.trim_end_matches('\n').to_string());
        out.push(String::new());
    }

    if !missing_license_files.is_empty() {
        out.push(subsep.clone());
        out.push("CRATES WITHOUT PACKAGED LICENSE FILES IN CRATES.IO ARCHIVE".to_string());
        out.push(subsep);
        out.push(String::new());
        out.push(
            "The following crates declare their SPDX license expression in Cargo.toml but do"
                .to_string(),
        );
        out.push(
            "not include a standalone LICENSE file in their published crates.io tarball. The"
                .to_string(),
        );
        out.push(
            "verbatim text of their declared license(s) is included in Section 3 above."
                .to_string(),
        );
        out.push(String::new());
        for pkg in &missing_license_files {
            let authors = if pkg.authors.is_empty() {
                "see crate metadata".to_string()
            } else {
                pkg.authors.join(", ")
            };
            let default_url = format!("https://crates.io/crates/{}", pkg.name);
            let url = pkg
                .repository
                .as_deref()
                .filter(|s| !s.is_empty())
                .or_else(|| pkg.homepage.as_deref().filter(|s| !s.is_empty()))
                .unwrap_or(&default_url);
            let lic = pkg.license.as_deref().unwrap_or("None");
            out.push(format!(
                "- {} {} | {lic} | authors: {authors} | {url}",
                pkg.name, pkg.version
            ));
        }
        out.push(String::new());
    }

    let joined = out.join("\n");
    let mut document = joined.trim_end_matches('\n').to_string();
    document.push('\n');

    let manifest = NoticesManifest {
        schema_version: 1,
        title: title.to_string(),
        packages: packages.to_vec(),
        target: target.map(str::to_string),
        third_party_crate_count: crates.len(),
        notice_file_count: all_notices.len(),
        unique_license_text_count: license_order.len(),
        crates: crate_records,
    };

    Ok((document, manifest))
}

fn collect_package_list(args: &GenerateNoticesArgs) -> Result<Vec<String>> {
    let mut seen = HashSet::new();
    let mut packages = Vec::new();
    let mut push_csv = |csv: &str| {
        for item in csv.split(',') {
            let trimmed = item.trim();
            if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
                packages.push(trimmed.to_string());
            }
        }
    };
    if let Some(csv) = &args.packages {
        push_csv(csv);
    }
    for item in &args.package {
        push_csv(item);
    }
    if packages.is_empty() {
        bail!("error: must specify at least one workspace package via --packages or --package");
    }
    Ok(packages)
}

/// Runs the `generate-third-party-notices` subcommand.
pub(crate) fn run_generate_notices(args: &GenerateNoticesArgs) -> Result<()> {
    let packages = collect_package_list(args)?;
    let crates = load_third_party_crates(&MetadataRequest {
        packages: &packages,
        target: args.target.as_deref(),
        include_dev: args.include_dev,
        offline: args.offline,
        manifest_path: args.manifest_path.as_deref(),
        no_default_features: args.no_default_features,
        features: args.features.as_deref(),
        require_external_source: true,
    })?;

    let (document, manifest) = format_notices_document(
        &args.title,
        &packages,
        args.target.as_deref(),
        &crates,
        args.upstream_header.as_deref(),
    )?;

    if let Some(parent) = args.output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(&args.output, document.as_bytes())
        .with_context(|| format!("failed to write {}", args.output.display()))?;

    if let Some(manifest_json_path) = &args.manifest_json {
        if let Some(parent) = manifest_json_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut serialized = serde_json::to_string_pretty(&manifest)?;
        serialized.push('\n');
        fs::write(manifest_json_path, serialized.as_bytes())
            .with_context(|| format!("failed to write {}", manifest_json_path.display()))?;
    }

    let sha256 = sha256_bytes(document.as_bytes());
    eprintln!(
        "Generated {} ({} bytes, crates={}, notices={}, unique_licenses={}, sha256={sha256})",
        args.output.display(),
        document.len(),
        manifest.third_party_crate_count,
        manifest.notice_file_count,
        manifest.unique_license_text_count,
    );
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn format_firecracker_notices_document(
    fc_version: &str,
    fc_commit: &str,
    upstream_notice: &str,
    upstream_third_party: &str,
    third_party: &[CargoPackage],
) -> Result<String> {
    let mut all_notices = Vec::new();
    let mut license_groups: HashMap<String, (String, Vec<String>)> = HashMap::new();
    let mut license_order = Vec::new();

    for pkg in third_party {
        let (notices, licenses) = collect_crate_files(pkg, false)?;
        all_notices.extend(notices);
        for lf in licenses {
            let digest = sha256_bytes(lf.text.as_bytes());
            let label = format!("{} {} ({})", lf.crate_name, lf.crate_version, lf.rel_path);
            if let Some((_, labels)) = license_groups.get_mut(&digest) {
                labels.push(label);
            } else {
                license_groups.insert(digest.clone(), (lf.text, vec![label]));
                license_order.push(digest);
            }
        }
    }

    let sep = "=".repeat(80);
    let sub = "-".repeat(80);
    let mut out = vec![
        sep.clone(),
        format!("FIRECRACKER {fc_version} - THIRD-PARTY SOFTWARE NOTICES AND LICENSES"),
        sep.clone(),
        String::new(),
        format!("Upstream project   : Firecracker {fc_version} (commit {fc_commit})"),
        "Upstream license   : Apache-2.0 (see accompanying LICENSE file)".to_string(),
        format!("Third-party crates : {}", third_party.len()),
        format!("Notice files       : {}", all_notices.len()),
        format!("Unique licenses    : {}", license_order.len()),
        String::new(),
        sep.clone(),
        "1. UPSTREAM FIRECRACKER NOTICE AND THIRD-PARTY DISCLOSURES".to_string(),
        sep.clone(),
        String::new(),
        normalize_text(upstream_notice)
            .trim_end_matches('\n')
            .to_string(),
        String::new(),
        sub.clone(),
        "UPSTREAM THIRD-PARTY FILE".to_string(),
        sub.clone(),
        String::new(),
        normalize_text(upstream_third_party)
            .trim_end_matches('\n')
            .to_string(),
        String::new(),
        sep.clone(),
        "2. RUST CRATE DEPENDENCY INVENTORY (FROM CARGO.LOCK)".to_string(),
        sep.clone(),
        String::new(),
    ];

    for pkg in third_party {
        let spdx = pkg
            .license
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| pkg.license_file.as_deref().filter(|s| !s.is_empty()))
            .unwrap_or("SEE LICENSE TEXT");
        let default_url = format!("https://crates.io/crates/{}", pkg.name);
        let url = pkg
            .repository
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| pkg.homepage.as_deref().filter(|s| !s.is_empty()))
            .unwrap_or(&default_url);
        out.push(format!("- {} {} | {spdx} | {url}", pkg.name, pkg.version));
    }

    out.extend([
        String::new(),
        sep.clone(),
        "3. THIRD-PARTY CRATE NOTICE FILES".to_string(),
        sep.clone(),
        String::new(),
    ]);
    if all_notices.is_empty() {
        out.push("(No third-party crate NOTICE files were present.)".to_string());
        out.push(String::new());
    } else {
        for notice in &all_notices {
            out.extend([
                sub.clone(),
                format!(
                    "NOTICE: {} {} ({})",
                    notice.crate_name, notice.crate_version, notice.rel_path
                ),
                sub.clone(),
                String::new(),
                notice.text.trim_end_matches('\n').to_string(),
                String::new(),
            ]);
        }
    }

    out.extend([
        sep.clone(),
        "4. THIRD-PARTY CRATE LICENSE TEXTS".to_string(),
        sep,
        String::new(),
    ]);
    for (idx, digest) in license_order.iter().enumerate() {
        let (text, labels) = &license_groups[digest];
        out.extend([
            sub.clone(),
            format!("LICENSE TEXT {} (sha256: {})", idx + 1, &digest[..16]),
            "Applies to:".to_string(),
        ]);
        for label in labels {
            out.push(format!("  - {label}"));
        }
        out.extend([
            sub.clone(),
            String::new(),
            text.trim_end_matches('\n').to_string(),
            String::new(),
        ]);
    }

    let joined = out.join("\n");
    let mut document = joined.trim_end_matches('\n').to_string();
    document.push('\n');
    Ok(document)
}

/// Runs the `generate-firecracker-notices` subcommand.
pub(crate) fn run_generate_firecracker_notices(
    args: &GenerateFirecrackerNoticesArgs,
) -> Result<()> {
    let manifest_path = args.repo_dir.join("Cargo.toml");
    let packages = vec!["firecracker".to_string()];
    let third_party = load_third_party_crates(&MetadataRequest {
        packages: &packages,
        target: None,
        include_dev: false,
        offline: false,
        manifest_path: Some(&manifest_path),
        no_default_features: false,
        features: None,
        require_external_source: false,
    })?;

    let upstream_notice_bytes = fs::read(&args.notice)
        .with_context(|| format!("failed to read {}", args.notice.display()))?;
    let upstream_notice = String::from_utf8_lossy(&upstream_notice_bytes);
    let upstream_third_party_bytes = fs::read(&args.third_party)
        .with_context(|| format!("failed to read {}", args.third_party.display()))?;
    let upstream_third_party = String::from_utf8_lossy(&upstream_third_party_bytes);

    let document = format_firecracker_notices_document(
        &args.version,
        &args.commit,
        &upstream_notice,
        &upstream_third_party,
        &third_party,
    )?;

    if let Some(parent) = args.output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(&args.output, document.as_bytes())
        .with_context(|| format!("failed to write {}", args.output.display()))?;

    let sha256 = sha256_bytes(document.as_bytes());
    eprintln!(
        "Generated {} ({} bytes, crates={}, sha256={sha256})",
        args.output.display(),
        document.len(),
        third_party.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use tempfile::TempDir;

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(flatten)]
        args: GenerateNoticesArgs,
    }

    fn make_pkg(
        id: &str,
        name: &str,
        version: &str,
        license: Option<&str>,
        manifest_path: &Path,
    ) -> CargoPackage {
        CargoPackage {
            id: id.to_string(),
            name: name.to_string(),
            version: version.to_string(),
            source: Some("registry+https://github.com/rust-lang/crates.io-index".to_string()),
            manifest_path: manifest_path.to_string_lossy().into_owned(),
            license: license.map(str::to_string),
            license_file: None,
            repository: None,
            homepage: None,
            authors: Vec::new(),
        }
    }

    #[test]
    fn splits_or_and_slash_while_preserving_with_exception() {
        assert_eq!(spdx_tokens("MIT OR Apache-2.0"), vec!["MIT", "Apache-2.0"]);
        assert_eq!(spdx_tokens("MIT/Apache-2.0"), vec!["MIT", "Apache-2.0"]);
        assert_eq!(
            spdx_tokens("(MIT OR Apache-2.0) AND Unicode-3.0"),
            vec!["MIT", "Apache-2.0", "Unicode-3.0"]
        );
        assert_eq!(
            spdx_tokens("Apache-2.0 WITH LLVM-exception"),
            vec!["Apache-2.0 WITH LLVM-exception"]
        );
        assert_eq!(
            spdx_tokens("MIT OR Apache-2.0 WITH LLVM-exception"),
            vec!["MIT", "Apache-2.0 WITH LLVM-exception"]
        );
    }

    #[test]
    fn broadened_token_markers_cover_common_rust_licenses() {
        let cases = [
            ("MPL-2.0", "Mozilla Public License Version 2.0"),
            ("CC0-1.0", "CC0 1.0 Universal Creative Commons Legal Code"),
            (
                "Unlicense",
                "This is free and unencumbered software released into the public domain.",
            ),
            ("BSL-1.0", "Boost Software License - Version 1.0"),
            (
                "CDLA-Permissive-2.0",
                "Community Data License Agreement - Permissive - Version 2.0",
            ),
            (
                "Apache-2.0 WITH LLVM-exception",
                "Apache License Version 2.0 with LLVM Exception",
            ),
        ];

        for (spdx, license_text) in cases {
            let tmp = TempDir::new().expect("tempdir");
            let crate_a = tmp.path().join("crate-a");
            let crate_b = tmp.path().join("crate-b");
            fs::create_dir(&crate_a).expect("mkdir a");
            fs::create_dir(&crate_b).expect("mkdir b");
            fs::write(crate_a.join("Cargo.toml"), "[package]\nname='a'\n").expect("write a");
            fs::write(crate_a.join("LICENSE"), format!("{license_text}\n")).expect("write lic");
            fs::write(crate_b.join("Cargo.toml"), "[package]\nname='b'\n").expect("write b");

            let crates = vec![
                make_pkg(
                    "a 1.0.0",
                    "a",
                    "1.0.0",
                    Some(spdx),
                    &crate_a.join("Cargo.toml"),
                ),
                make_pkg(
                    "b 1.0.0",
                    "b",
                    "1.0.0",
                    Some(spdx),
                    &crate_b.join("Cargo.toml"),
                ),
            ];
            let packages = vec!["root".to_string()];
            let (doc, manifest) = format_notices_document(
                "TEST NOTICES",
                &packages,
                Some("x86_64-pc-windows-msvc"),
                &crates,
                None,
            )
            .expect("format notices");
            assert!(doc.contains("CRATES WITHOUT PACKAGED LICENSE FILES"));
            assert_eq!(manifest.third_party_crate_count, 2);
        }
    }

    #[test]
    fn default_header_preserves_vercel_attribution() {
        let tmp = TempDir::new().expect("tempdir");
        let crate_dir = tmp.path().join("dep");
        fs::create_dir(&crate_dir).expect("mkdir");
        fs::write(crate_dir.join("Cargo.toml"), "[package]\nname='dep'\n").expect("write toml");
        fs::write(
            crate_dir.join("LICENSE"),
            "Permission is hereby granted, free of charge.\n",
        )
        .expect("write license");

        let crates = vec![make_pkg(
            "dep 0.1.0",
            "dep",
            "0.1.0",
            Some("MIT"),
            &crate_dir.join("Cargo.toml"),
        )];
        let packages = vec!["guest-sandbox-daemon".to_string()];
        let (doc, _) = format_notices_document("DEFAULT TITLE", &packages, None, &crates, None)
            .expect("format");
        assert!(doc.contains("Copyright (c) 2026 Vercel, Inc."));
    }

    #[test]
    fn custom_upstream_header_replaces_default() {
        let tmp = TempDir::new().expect("tempdir");
        let crate_dir = tmp.path().join("dep");
        fs::create_dir(&crate_dir).expect("mkdir");
        fs::write(crate_dir.join("Cargo.toml"), "[package]\nname='dep'\n").expect("write toml");
        fs::write(
            crate_dir.join("LICENSE"),
            "Permission is hereby granted, free of charge.\n",
        )
        .expect("write license");

        let crates = vec![make_pkg(
            "dep 0.1.0",
            "dep",
            "0.1.0",
            Some("MIT"),
            &crate_dir.join("Cargo.toml"),
        )];
        let packages = vec!["openvmm".to_string()];
        let (doc, _) = format_notices_document(
            "OPENVMM NOTICES",
            &packages,
            Some("x86_64-pc-windows-msvc"),
            &crates,
            Some("Includes OpenVMM (Copyright (c) Microsoft Corporation)."),
        )
        .expect("format");
        assert!(doc.contains("Copyright (c) Microsoft Corporation"));
        assert!(!doc.contains("Copyright (c) 2026 Vercel, Inc."));
    }

    #[test]
    fn manifest_path_builds_cargo_metadata_in_manifest_directory_offline() {
        let tmp = TempDir::new().expect("tempdir");
        let ws = tmp.path().join("openvmm");
        fs::create_dir(&ws).expect("mkdir ws");
        let manifest = ws.join("Cargo.toml");
        fs::write(&manifest, "[workspace]\n").expect("write manifest");

        let packages = vec!["openvmm".to_string()];
        let req = MetadataRequest {
            packages: &packages,
            target: Some("x86_64-pc-windows-msvc"),
            include_dev: false,
            offline: true,
            manifest_path: Some(&manifest),
            no_default_features: false,
            features: None,
            require_external_source: true,
        };
        let invocation = build_metadata_invocation(&req).expect("build invocation");
        let resolved_manifest = resolve_path(&manifest).expect("resolve manifest");
        let resolved_ws = resolve_path(&ws).expect("resolve ws");

        assert!(invocation.args.contains(&"--locked".to_string()));
        assert!(invocation.args.contains(&"--offline".to_string()));
        assert!(invocation.args.contains(&"--manifest-path".to_string()));
        assert!(invocation
            .args
            .contains(&resolved_manifest.to_string_lossy().into_owned()));
        assert!(invocation.args.contains(&"--filter-platform".to_string()));
        assert!(invocation
            .args
            .contains(&"x86_64-pc-windows-msvc".to_string()));
        assert_eq!(invocation.cwd, Some(resolved_ws));

        let fake_meta = serde_json::json!({
            "workspace_members": ["openvmm 0.6.0"],
            "packages": [
                {
                    "id": "openvmm 0.6.0",
                    "name": "openvmm",
                    "version": "0.6.0",
                    "source": null,
                    "manifest_path": ws.join("openvmm/Cargo.toml")
                },
                {
                    "id": "internal_path_dep 0.6.0",
                    "name": "internal_path_dep",
                    "version": "0.6.0",
                    "source": null,
                    "manifest_path": ws.join("support/Cargo.toml")
                },
                {
                    "id": "vendored_dep 1.2.3",
                    "name": "vendored_dep",
                    "version": "1.2.3",
                    "source": "registry+https://github.com/rust-lang/crates.io-index",
                    "license": "MIT",
                    "manifest_path": ws.join("vendor/vendored_dep/Cargo.toml")
                }
            ],
            "resolve": {
                "nodes": [
                    {
                        "id": "openvmm 0.6.0",
                        "deps": [
                            {"pkg": "internal_path_dep 0.6.0", "dep_kinds": [{"kind": null}]},
                            {"pkg": "vendored_dep 1.2.3", "dep_kinds": [{"kind": null}]}
                        ]
                    },
                    {"id": "internal_path_dep 0.6.0", "deps": []},
                    {"id": "vendored_dep 1.2.3", "deps": []}
                ]
            }
        });

        let crates = resolve_third_party_crates(&fake_meta.to_string(), &packages, false, true)
            .expect("resolve crates");
        let names: Vec<&str> = crates.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, vec!["vendored_dep"]);
    }

    #[test]
    fn parse_args_accepts_package_and_packages() {
        let parsed = TestCli::try_parse_from([
            "test",
            "--package",
            "openvmm",
            "--manifest-path",
            "work/openvmm/Cargo.toml",
            "--offline",
            "--upstream-header",
            "Microsoft MIT",
            "--output",
            "dist/THIRD_PARTY_NOTICES.txt",
        ])
        .expect("parse args");
        assert_eq!(parsed.args.package, vec!["openvmm"]);
        assert!(parsed.args.packages.is_none());
        assert_eq!(
            parsed.args.manifest_path,
            Some(PathBuf::from("work/openvmm/Cargo.toml"))
        );
        assert!(parsed.args.offline);
        assert_eq!(
            parsed.args.upstream_header.as_deref(),
            Some("Microsoft MIT")
        );
    }

    #[test]
    fn firecracker_notices_includes_upstream_and_crate_sections() {
        let tmp = TempDir::new().expect("tempdir");
        let dep_dir = tmp.path().join("dep");
        fs::create_dir(&dep_dir).expect("mkdir");
        fs::write(dep_dir.join("Cargo.toml"), "[package]\nname='dep'\n").expect("toml");
        fs::write(dep_dir.join("LICENSE"), "MIT License\n").expect("lic");
        fs::write(dep_dir.join("NOTICE"), "Dep Notice\n").expect("notice");

        let crates = vec![make_pkg(
            "dep 1.0.0",
            "dep",
            "1.0.0",
            Some("MIT"),
            &dep_dir.join("Cargo.toml"),
        )];
        let doc = format_firecracker_notices_document(
            "v1.18.0",
            "deadbeef",
            "Firecracker Notice\r\n",
            "Upstream Third-Party\n",
            &crates,
        )
        .expect("format firecracker");
        assert!(doc.contains("FIRECRACKER v1.18.0 - THIRD-PARTY SOFTWARE NOTICES AND LICENSES"));
        assert!(doc.contains("1. UPSTREAM FIRECRACKER NOTICE AND THIRD-PARTY DISCLOSURES"));
        assert!(doc.contains("Firecracker Notice"));
        assert!(doc.contains("UPSTREAM THIRD-PARTY FILE"));
        assert!(doc.contains("2. RUST CRATE DEPENDENCY INVENTORY (FROM CARGO.LOCK)"));
        assert!(doc.contains("3. THIRD-PARTY CRATE NOTICE FILES"));
        assert!(doc.contains("4. THIRD-PARTY CRATE LICENSE TEXTS"));
    }
}
