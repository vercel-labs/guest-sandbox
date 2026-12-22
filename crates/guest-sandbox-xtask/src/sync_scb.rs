//! Offline-verifiable SCB v0.1 schema and conformance artifact synchronization (`sync-scb`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use clap::Args;
use serde::{Deserialize, Serialize};

use crate::hash::sha256_file;

const CANONICAL_REPOSITORY: &str = "vercel-labs/sandbox-credential-binding";
const CANONICAL_SPEC_VERSION: &str = "0.1";
const LOCK_FILE_NAME: &str = "scb-conformance.lock.json";
const DEFAULT_TARGET_DIR: &str = "docs/specs";
const SYNCED_SUBDIRS: &[&str] = &["schema/v0.1", "conformance/v0.1"];

/// CLI arguments for `sync-scb`.
#[derive(Debug, Args)]
pub(crate) struct SyncScbArgs {
    /// Local checkout of `vercel-labs/sandbox-credential-binding` to sync from.
    #[arg(long, conflicts_with = "check", required_unless_present = "check")]
    pub(crate) source: Option<PathBuf>,

    /// Verify local pinned files against `scb-conformance.lock.json` without network or git access.
    #[arg(long, conflicts_with = "source", required_unless_present = "source")]
    pub(crate) check: bool,

    /// Override workspace root directory (defaults to the `guest-sandbox` repository root).
    #[arg(long)]
    pub(crate) repo_root: Option<PathBuf>,
}

/// Lockfile schema persisted at `scb-conformance.lock.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ScbConformanceLock {
    repository: String,
    spec_version: String,
    commit: String,
    target_dir: String,
    files: Vec<PinnedFile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PinnedFile {
    path: String,
    sha256: String,
}

/// Runs `cargo xtask sync-scb`.
pub(crate) fn run_sync_scb(args: &SyncScbArgs) -> Result<()> {
    let repo_root = match &args.repo_root {
        Some(path) => path.clone(),
        None => default_repo_root()?,
    };

    if args.check {
        let lock = check_pin(&repo_root)?;
        println!(
            "{LOCK_FILE_NAME} OK: {} files verified at {} ({})",
            lock.files.len(),
            lock.commit,
            lock.repository
        );
        return Ok(());
    }

    let Some(source_dir) = args.source.as_deref() else {
        bail!("either --source <path> or --check must be specified");
    };
    let lock = sync_from_source(source_dir, &repo_root)?;
    println!(
        "Synced {} files from {} @ {} into {}/ and updated {LOCK_FILE_NAME}",
        lock.files.len(),
        lock.repository,
        lock.commit,
        lock.target_dir
    );
    Ok(())
}

fn default_repo_root() -> Result<PathBuf> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .context("failed to locate workspace root from CARGO_MANIFEST_DIR")
}

fn read_git_head_commit(source_dir: &Path) -> Result<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(source_dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .with_context(|| format!("failed to invoke git in {}", source_dir.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "git rev-parse HEAD failed in {}: {}",
            source_dir.display(),
            stderr.trim()
        );
    }
    let commit = String::from_utf8(output.stdout)
        .context("git rev-parse HEAD output was not valid UTF-8")?
        .trim()
        .to_owned();
    validate_commit_sha(&commit)?;
    Ok(commit)
}

fn ensure_clean_source_artifacts(source_dir: &Path) -> Result<()> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(source_dir).args([
        "status",
        "--porcelain",
        "--untracked-files=all",
        "--ignored=matching",
        "--",
    ]);
    for subdir in SYNCED_SUBDIRS {
        cmd.arg(subdir);
    }
    let output = cmd
        .output()
        .with_context(|| format!("failed to invoke git status in {}", source_dir.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "git status failed in {}: {}",
            source_dir.display(),
            stderr.trim()
        );
    }
    let dirty =
        String::from_utf8(output.stdout).context("git status output was not valid UTF-8")?;
    if !dirty.trim().is_empty() {
        bail!(
            "source repository {} has uncommitted changes in synced SCB directories; commit or stash them before syncing:\n{}",
            source_dir.display(),
            dirty.trim_end()
        );
    }
    Ok(())
}

fn validate_commit_sha(commit: &str) -> Result<()> {
    if commit.len() != 40
        || !commit
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        bail!("expected 40-char lowercase hex git commit SHA, got {commit:?}");
    }
    Ok(())
}

fn validate_sha256_hex(digest: &str, path: &str) -> Result<()> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        bail!("invalid sha256 digest for {path}: {digest:?}");
    }
    Ok(())
}

fn validate_pinned_relative_path(rel_path: &str) -> Result<()> {
    if rel_path.is_empty() || rel_path.contains('\\') {
        bail!("invalid pinned file path {rel_path:?}");
    }
    let path = Path::new(rel_path);
    if path.is_absolute() {
        bail!("pinned file path must be relative: {rel_path:?}");
    }
    for component in path.components() {
        if !matches!(component, Component::Normal(_)) {
            bail!("pinned file path contains disallowed component: {rel_path:?}");
        }
    }
    let allowed_prefix = SYNCED_SUBDIRS
        .iter()
        .any(|subdir| rel_path.starts_with(&format!("{subdir}/")));
    if !allowed_prefix {
        bail!("pinned file path {rel_path:?} must live under one of {SYNCED_SUBDIRS:?}");
    }
    Ok(())
}

fn collect_relative_files(root: &Path, subdir: &str) -> Result<Vec<String>> {
    let start = root.join(subdir);
    if !start.is_dir() {
        bail!("required directory does not exist: {}", start.display());
    }
    let mut results = Vec::new();
    collect_files_recursive(root, &start, &mut results)?;
    results.sort();
    Ok(results)
}

fn collect_files_recursive(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .with_context(|| format!("failed to read directory {}", dir.display()))?
        .collect::<std::io::Result<Vec<_>>>()
        .with_context(|| format!("failed to list directory {}", dir.display()))?;
    entries.sort_by_key(fs::DirEntry::file_name);

    for entry in entries {
        let name = entry.file_name();
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        let path = entry.path();
        let file_type = entry
            .file_type()
            .with_context(|| format!("failed to inspect {}", path.display()))?;
        if file_type.is_symlink() {
            bail!(
                "symlinks are not permitted in synced SCB artifacts: {}",
                path.display()
            );
        }
        if file_type.is_dir() {
            collect_files_recursive(root, &path, out)?;
        } else if file_type.is_file() {
            let rel = path
                .strip_prefix(root)
                .with_context(|| format!("{} is not under {}", path.display(), root.display()))?;
            let normalized = path_to_forward_slash(rel)?;
            out.push(normalized);
        }
    }
    Ok(())
}

fn path_to_forward_slash(path: &Path) -> Result<String> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => {
                let s = part
                    .to_str()
                    .with_context(|| format!("non-UTF-8 path component in {}", path.display()))?;
                parts.push(s);
            }
            _ => bail!("unexpected path component in {}", path.display()),
        }
    }
    Ok(parts.join("/"))
}

fn sync_from_source(source_dir: &Path, repo_root: &Path) -> Result<ScbConformanceLock> {
    ensure_clean_source_artifacts(source_dir)?;
    let commit = read_git_head_commit(source_dir)?;
    sync_from_source_with_commit(source_dir, repo_root, &commit)
}

fn sync_from_source_with_commit(
    source_dir: &Path,
    repo_root: &Path,
    commit: &str,
) -> Result<ScbConformanceLock> {
    validate_commit_sha(commit)?;

    let mut rel_files = Vec::new();
    for subdir in SYNCED_SUBDIRS {
        let found = collect_relative_files(source_dir, subdir)?;
        if found.is_empty() {
            bail!(
                "source directory {}/{subdir} contained no files",
                source_dir.display()
            );
        }
        rel_files.extend(found);
    }
    rel_files.sort();

    let target_root = repo_root.join(DEFAULT_TARGET_DIR);
    for subdir in SYNCED_SUBDIRS {
        let dest_subdir = target_root.join(subdir);
        if dest_subdir.exists() {
            fs::remove_dir_all(&dest_subdir)
                .with_context(|| format!("failed to clear {}", dest_subdir.display()))?;
        }
        fs::create_dir_all(&dest_subdir)
            .with_context(|| format!("failed to create {}", dest_subdir.display()))?;
    }

    let mut pinned = Vec::with_capacity(rel_files.len());
    for rel in rel_files {
        validate_pinned_relative_path(&rel)?;
        let src_path = source_dir.join(&rel);
        let dst_path = target_root.join(&rel);
        if let Some(parent) = dst_path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        fs::copy(&src_path, &dst_path).with_context(|| {
            format!(
                "failed to copy {} -> {}",
                src_path.display(),
                dst_path.display()
            )
        })?;
        let sha256 = sha256_file(&dst_path)?;
        pinned.push(PinnedFile { path: rel, sha256 });
    }

    let lock = ScbConformanceLock {
        repository: CANONICAL_REPOSITORY.to_owned(),
        spec_version: CANONICAL_SPEC_VERSION.to_owned(),
        commit: commit.to_owned(),
        target_dir: DEFAULT_TARGET_DIR.to_owned(),
        files: pinned,
    };

    let mut json = serde_json::to_string_pretty(&lock)?;
    json.push('\n');
    let lock_path = repo_root.join(LOCK_FILE_NAME);
    fs::write(&lock_path, json)
        .with_context(|| format!("failed to write {}", lock_path.display()))?;

    Ok(lock)
}

fn check_pin(repo_root: &Path) -> Result<ScbConformanceLock> {
    let lock_path = repo_root.join(LOCK_FILE_NAME);
    let raw = fs::read_to_string(&lock_path)
        .with_context(|| format!("failed to read {}", lock_path.display()))?;
    let lock: ScbConformanceLock = serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse {}", lock_path.display()))?;

    if lock.repository != CANONICAL_REPOSITORY {
        bail!(
            "{LOCK_FILE_NAME}: unexpected repository {:?} (expected {:?})",
            lock.repository,
            CANONICAL_REPOSITORY
        );
    }
    if lock.spec_version != CANONICAL_SPEC_VERSION {
        bail!(
            "{LOCK_FILE_NAME}: unexpected spec_version {:?} (expected {:?})",
            lock.spec_version,
            CANONICAL_SPEC_VERSION
        );
    }
    validate_commit_sha(&lock.commit)?;
    if lock.target_dir != DEFAULT_TARGET_DIR {
        bail!(
            "{LOCK_FILE_NAME}: unexpected target_dir {:?} (expected {:?})",
            lock.target_dir,
            DEFAULT_TARGET_DIR
        );
    }
    if lock.files.is_empty() {
        bail!("{LOCK_FILE_NAME}: files list must not be empty");
    }

    let mut expected_by_path = BTreeMap::new();
    let mut prev_path: Option<&str> = None;
    for entry in &lock.files {
        validate_pinned_relative_path(&entry.path)?;
        validate_sha256_hex(&entry.sha256, &entry.path)?;
        if let Some(prev) = prev_path {
            if entry.path.as_str() <= prev {
                bail!(
                    "{LOCK_FILE_NAME}: files must be strictly sorted and unique ({:?} after {:?})",
                    entry.path,
                    prev
                );
            }
        }
        prev_path = Some(entry.path.as_str());
        expected_by_path.insert(entry.path.clone(), entry.sha256.clone());
    }

    let target_root = repo_root.join(&lock.target_dir);
    let mut disk_files = BTreeSet::new();
    for subdir in SYNCED_SUBDIRS {
        for rel in collect_relative_files(&target_root, subdir)? {
            disk_files.insert(rel);
        }
    }

    let mut failures = Vec::new();
    for (rel, expected_sha) in &expected_by_path {
        let full_path = target_root.join(rel);
        if !full_path.is_file() {
            failures.push(format!("missing pinned file: {}/{rel}", lock.target_dir));
            continue;
        }
        let actual_sha = sha256_file(&full_path)?;
        if &actual_sha != expected_sha {
            failures.push(format!(
                "sha256 mismatch for {}/{rel}: expected {expected_sha}, got {actual_sha}",
                lock.target_dir
            ));
        }
    }

    for rel in &disk_files {
        if !expected_by_path.contains_key(rel) {
            failures.push(format!(
                "unpinned extra file in synced directory: {}/{rel}",
                lock.target_dir
            ));
        }
    }

    if !failures.is_empty() {
        bail!(
            "SCB conformance pin verification failed:\n  - {}",
            failures.join("\n  - ")
        );
    }

    Ok(lock)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const TEST_COMMIT: &str = "1364b785cdc12a773b9a6e7b64ac881efb6fae28";

    fn populate_mock_source(root: &Path) {
        fs::create_dir_all(root.join("schema/v0.1")).expect("schema dir");
        fs::create_dir_all(root.join("conformance/v0.1/admission")).expect("admission dir");
        fs::create_dir_all(root.join("conformance/v0.1/lifecycle")).expect("lifecycle dir");

        fs::write(
            root.join("schema/v0.1/profile.schema.json"),
            "{\"id\":\"p\"}\n",
        )
        .expect("write");
        fs::write(
            root.join("conformance/v0.1/SCB-01.json"),
            "{\"id\":\"SCB-01\"}\n",
        )
        .expect("write");
        fs::write(
            root.join("conformance/v0.1/admission/cases.json"),
            "{\"cases\":[]}\n",
        )
        .expect("write");
        fs::write(
            root.join("conformance/v0.1/lifecycle/cases.json"),
            "{\"cases\":[]}\n",
        )
        .expect("write");
    }

    #[test]
    fn sync_and_check_roundtrip_and_drift_detection() {
        let src = TempDir::new().expect("src tempdir");
        let dst = TempDir::new().expect("dst tempdir");
        populate_mock_source(src.path());

        let lock = sync_from_source_with_commit(src.path(), dst.path(), TEST_COMMIT)
            .expect("sync should succeed");
        assert_eq!(lock.commit, TEST_COMMIT);
        assert_eq!(lock.files.len(), 4);

        // Clean check passes offline.
        let checked = check_pin(dst.path()).expect("clean check should pass");
        assert_eq!(checked, lock);

        // Extra unpinned file is detected.
        let stray = dst.path().join("docs/specs/conformance/v0.1/SCB-99.json");
        fs::write(&stray, "{}\n").expect("write stray");
        let err = check_pin(dst.path()).expect_err("extra file must fail check");
        assert!(
            err.to_string().contains("unpinned extra file"),
            "unexpected error: {err}"
        );
        fs::remove_file(&stray).expect("remove stray");

        // Modified file is detected by sha256 mismatch.
        let target = dst
            .path()
            .join("docs/specs/schema/v0.1/profile.schema.json");
        let original = fs::read(&target).expect("read original");
        fs::write(&target, "{\"id\":\"tampered\"}\n").expect("tamper");
        let err = check_pin(dst.path()).expect_err("tampered file must fail check");
        assert!(
            err.to_string().contains("sha256 mismatch"),
            "unexpected error: {err}"
        );
        fs::write(&target, original).expect("restore");

        // Missing file is detected.
        fs::remove_file(&target).expect("remove");
        let err = check_pin(dst.path()).expect_err("missing file must fail check");
        assert!(
            err.to_string().contains("missing pinned file"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn workspace_scb_conformance_pin_is_valid() {
        let root = default_repo_root().expect("workspace root");
        let lock = check_pin(&root).expect("workspace scb-conformance.lock.json must verify");
        assert_eq!(lock.repository, CANONICAL_REPOSITORY);
        assert_eq!(lock.spec_version, CANONICAL_SPEC_VERSION);
        assert!(!lock.files.is_empty());
    }
}
