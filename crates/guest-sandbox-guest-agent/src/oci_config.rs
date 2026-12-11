//! Image-independent execution identity and OCI runtime defaults.
//!
//! Reads optional OCI image metadata from `/run/guest-sandbox/oci-config.json` or
//! `/etc/guest-sandbox/oci-config.json`, falling back to `vercel-sandbox` when that
//! account exists in `/etc/passwd` and to `root` (`0:0`) with `/vercel/sandbox`
//! otherwise.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

/// Default working directory when OCI metadata does not specify `working_dir`.
pub const DEFAULT_WORKSPACE_DIR: &str = "/vercel/sandbox";

/// Runtime-ephemeral OCI config path (preferred if present).
pub const RUN_OCI_CONFIG_PATH: &str = "/run/guest-sandbox/oci-config.json";

/// Persistent OCI config path written by the unpacker or prebuilt images.
pub const ETC_OCI_CONFIG_PATH: &str = "/etc/guest-sandbox/oci-config.json";

/// Legacy `vercel-sandbox` PATH default preserved for prebuilt runtime images.
pub const VERCEL_SANDBOX_DEFAULT_PATH: &str = "/home/vercel-sandbox/.local/bin:/home/vercel-sandbox/bin:/home/vercel-sandbox/.global/pnpm/bin:/home/vercel-sandbox/.global/npm/bin:/vercel/runtimes/node24/bin:/vercel/runtimes/node22/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Generic POSIX PATH fallback for arbitrary OCI images without a custom `PATH`.
pub const GENERIC_OCI_DEFAULT_PATH: &str =
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Optional OCI runtime defaults persisted beside or inside a guest rootfs.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct OciRuntimeConfig {
    /// OCI `USER` specification (`user`, `uid`, `user:group`, `uid:gid`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// OCI `WORKDIR` path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    /// OCI `ENV` entries formatted as `KEY=VALUE`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<String>,
}

/// Parsed `/etc/passwd` record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PasswdEntry {
    /// Account username.
    pub name: String,
    /// Numeric user id.
    pub uid: u32,
    /// Numeric primary group id.
    pub gid: u32,
    /// Account home directory.
    pub home: String,
}

/// Parsed `/etc/group` record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GroupEntry {
    /// Group name.
    pub name: String,
    /// Numeric group id.
    pub gid: u32,
    /// Supplementary member usernames.
    pub members: Vec<String>,
}

/// Resolved execution identity and defaults for spawned guest commands.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedIdentity {
    /// Effective/real UID to run commands as.
    pub uid: u32,
    /// Effective/real primary GID to run commands as.
    pub gid: u32,
    /// Supplementary group ids from `/etc/group`.
    pub supplementary_gids: Vec<u32>,
    /// Resolved username if present in `/etc/passwd`.
    pub username: Option<String>,
    /// Resolved home directory (`HOME`).
    pub home: String,
    /// Default working directory when a command omits `cwd`.
    pub default_cwd: PathBuf,
    /// Base environment variables derived from OCI metadata and defaults.
    pub default_env: BTreeMap<String, String>,
}

/// Load optional [`OciRuntimeConfig`] from standard guest paths.
#[must_use]
pub fn load_oci_config() -> Option<OciRuntimeConfig> {
    load_oci_config_from(&[
        Path::new(RUN_OCI_CONFIG_PATH),
        Path::new(ETC_OCI_CONFIG_PATH),
    ])
}

/// Load optional [`OciRuntimeConfig`] from the first readable path in `candidates`.
#[must_use]
pub fn load_oci_config_from(candidates: &[&Path]) -> Option<OciRuntimeConfig> {
    for path in candidates {
        match std::fs::read_to_string(path) {
            Ok(content) => match serde_json::from_str::<OciRuntimeConfig>(&content) {
                Ok(config) => return Some(config),
                Err(error) => {
                    eprintln!(
                        "guest-sandbox-guest-agent: ignoring malformed {}: {error}",
                        path.display()
                    );
                }
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                eprintln!(
                    "guest-sandbox-guest-agent: failed reading {}: {error}",
                    path.display()
                );
            }
        }
    }
    None
}

/// Extract environment variables declared in the guest's optional `oci-config.json`
/// without requiring user resolution (used during boot and trust inspection).
#[must_use]
pub fn load_oci_env() -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    if let Some(cfg) = load_oci_config() {
        for entry in &cfg.env {
            if let Some((key, value)) = entry.split_once('=') {
                if !key.is_empty() {
                    env.insert(key.to_string(), value.to_string());
                }
            }
        }
    }
    env
}

/// Resolve execution identity against the live host/guest `/etc/passwd` and `/etc/group`.
///
/// Fails closed with `Err` if `oci-config.json` explicitly specifies a `user`
/// that cannot be resolved against `/etc/passwd` or `/etc/group`.
pub fn resolve_guest_identity() -> Result<ResolvedIdentity, String> {
    let config = load_oci_config();
    let passwd = std::fs::read_to_string("/etc/passwd")
        .map(|s| parse_passwd(&s))
        .unwrap_or_default();
    let groups = std::fs::read_to_string("/etc/group")
        .map(|s| parse_group(&s))
        .unwrap_or_default();
    resolve_identity(config.as_ref(), &passwd, &groups)
}

/// Pure identity resolution from optional OCI config, passwd entries, and group entries.
///
/// When `config.user` is explicitly set (non-empty) and cannot be resolved, this
/// returns `Err` instead of silently falling back to `root`.
pub fn resolve_identity(
    config: Option<&OciRuntimeConfig>,
    passwd: &[PasswdEntry],
    groups: &[GroupEntry],
) -> Result<ResolvedIdentity, String> {
    let vercel_sandbox = passwd.iter().find(|entry| entry.name == "vercel-sandbox");
    let root_entry = passwd.iter().find(|entry| entry.uid == 0);

    let explicit_user = config
        .and_then(|cfg| cfg.user.as_deref())
        .map(str::trim)
        .filter(|spec| !spec.is_empty());

    let (uid, gid, username, home) = if let Some(spec) = explicit_user {
        resolve_user_spec(spec, passwd, groups)?
    } else if let Some(sbx) = vercel_sandbox {
        (
            sbx.uid,
            sbx.gid,
            Some(sbx.name.clone()),
            if sbx.home.is_empty() {
                "/home/vercel-sandbox".to_string()
            } else {
                sbx.home.clone()
            },
        )
    } else {
        let root_home = root_entry
            .map(|entry| entry.home.as_str())
            .filter(|h| !h.is_empty())
            .unwrap_or("/root")
            .to_string();
        let root_name = root_entry
            .map(|entry| entry.name.clone())
            .or_else(|| Some("root".to_string()));
        (0, 0, root_name, root_home)
    };

    let mut supplementary_gids = Vec::new();
    if let Some(ref name) = username {
        for group in groups {
            if group.gid != gid
                && group.members.iter().any(|member| member == name)
                && !supplementary_gids.contains(&group.gid)
            {
                supplementary_gids.push(group.gid);
            }
        }
    }

    let default_cwd = config
        .and_then(|cfg| cfg.working_dir.as_deref())
        .map(str::trim)
        .filter(|dir| !dir.is_empty() && Path::new(dir).is_absolute())
        .map_or_else(|| PathBuf::from(DEFAULT_WORKSPACE_DIR), PathBuf::from);

    let mut default_env = BTreeMap::new();
    if let Some(cfg) = config {
        for entry in &cfg.env {
            if let Some((key, value)) = entry.split_once('=') {
                if !key.is_empty() {
                    default_env.insert(key.to_string(), value.to_string());
                }
            }
        }
    }

    default_env.entry("PATH".to_string()).or_insert_with(|| {
        if vercel_sandbox.is_some() {
            VERCEL_SANDBOX_DEFAULT_PATH.to_string()
        } else {
            GENERIC_OCI_DEFAULT_PATH.to_string()
        }
    });
    default_env
        .entry("HOME".to_string())
        .or_insert_with(|| home.clone());
    if let Some(ref name) = username {
        default_env
            .entry("USER".to_string())
            .or_insert_with(|| name.clone());
    }

    Ok(ResolvedIdentity {
        uid,
        gid,
        supplementary_gids,
        username,
        home,
        default_cwd,
        default_env,
    })
}

fn resolve_user_spec(
    spec: &str,
    passwd: &[PasswdEntry],
    groups: &[GroupEntry],
) -> Result<(u32, u32, Option<String>, String), String> {
    let (user_part, group_part) = match spec.split_once(':') {
        Some((u, g)) => (u.trim(), Some(g.trim()).filter(|g| !g.is_empty())),
        None => (spec.trim(), None),
    };
    if user_part.is_empty() {
        return Err(format!("invalid OCI user specification: {spec:?}"));
    }

    let (uid, default_gid, username, home) = if let Ok(numeric_uid) = user_part.parse::<u32>() {
        if let Some(entry) = passwd.iter().find(|e| e.uid == numeric_uid) {
            (
                entry.uid,
                entry.gid,
                Some(entry.name.clone()),
                fallback_home(&entry.home, entry.uid),
            )
        } else {
            (
                numeric_uid,
                numeric_uid,
                None,
                fallback_home("", numeric_uid),
            )
        }
    } else {
        let entry = passwd
            .iter()
            .find(|e| e.name == user_part)
            .ok_or_else(|| format!("unknown OCI user {user_part:?} in /etc/passwd"))?;
        (
            entry.uid,
            entry.gid,
            Some(entry.name.clone()),
            fallback_home(&entry.home, entry.uid),
        )
    };

    let gid = match group_part {
        None => default_gid,
        Some(g) => {
            if let Ok(numeric_gid) = g.parse::<u32>() {
                numeric_gid
            } else {
                groups
                    .iter()
                    .find(|entry| entry.name == g)
                    .ok_or_else(|| format!("unknown OCI group {g:?} in /etc/group"))?
                    .gid
            }
        }
    };

    Ok((uid, gid, username, home))
}

fn fallback_home(home: &str, uid: u32) -> String {
    if !home.is_empty() {
        home.to_string()
    } else if uid == 0 {
        "/root".to_string()
    } else {
        "/".to_string()
    }
}

/// Parse `/etc/passwd` lines into [`PasswdEntry`] records.
#[must_use]
pub fn parse_passwd(content: &str) -> Vec<PasswdEntry> {
    let mut entries = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split(':');
        let (Some(name), Some(_pw), Some(uid_s), Some(gid_s), Some(_gecos), Some(home)) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            continue;
        };
        let (Ok(uid), Ok(gid)) = (uid_s.parse::<u32>(), gid_s.parse::<u32>()) else {
            continue;
        };
        entries.push(PasswdEntry {
            name: name.to_string(),
            uid,
            gid,
            home: home.to_string(),
        });
    }
    entries
}

/// Parse `/etc/group` lines into [`GroupEntry`] records.
#[must_use]
pub fn parse_group(content: &str) -> Vec<GroupEntry> {
    let mut entries = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split(':');
        let (Some(name), Some(_pw), Some(gid_s), members_opt) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let Ok(gid) = gid_s.parse::<u32>() else {
            continue;
        };
        let members = members_opt
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .map(ToString::to_string)
            .collect();
        entries.push(GroupEntry {
            name: name.to_string(),
            gid,
            members,
        });
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_PASSWD: &str = "\
root:x:0:0:root:/root:/bin/sh
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
vercel-sandbox:x:1000:1000::/home/vercel-sandbox:/bin/bash
appuser:x:1001:1001::/home/appuser:/bin/sh
";

    const SAMPLE_GROUP: &str = "\
root:x:0:
wheel:x:10:vercel-sandbox,appuser
vercel-sandbox:x:1000:
appgroup:x:2000:appuser
";

    #[test]
    fn falls_back_to_vercel_sandbox_when_present_and_no_oci_config() {
        let passwd = parse_passwd(SAMPLE_PASSWD);
        let groups = parse_group(SAMPLE_GROUP);
        let id = resolve_identity(None, &passwd, &groups).unwrap();
        assert_eq!(id.uid, 1000);
        assert_eq!(id.gid, 1000);
        assert_eq!(id.username.as_deref(), Some("vercel-sandbox"));
        assert_eq!(id.supplementary_gids, vec![10]);
        assert_eq!(id.default_cwd, PathBuf::from(DEFAULT_WORKSPACE_DIR));
        assert_eq!(
            id.default_env.get("PATH").map(String::as_str),
            Some(VERCEL_SANDBOX_DEFAULT_PATH)
        );
    }

    #[test]
    fn falls_back_to_root_on_minimal_image_without_vercel_sandbox() {
        let passwd = parse_passwd("root:x:0:0:root:/root:/bin/sh\n");
        let id = resolve_identity(None, &passwd, &[]).unwrap();
        assert_eq!(id.uid, 0);
        assert_eq!(id.gid, 0);
        assert_eq!(id.username.as_deref(), Some("root"));
        assert_eq!(id.home, "/root");
        assert_eq!(id.default_cwd, PathBuf::from(DEFAULT_WORKSPACE_DIR));
        assert_eq!(
            id.default_env.get("PATH").map(String::as_str),
            Some(GENERIC_OCI_DEFAULT_PATH)
        );
    }

    #[test]
    fn honors_oci_user_workdir_and_env() {
        let passwd = parse_passwd(SAMPLE_PASSWD);
        let groups = parse_group(SAMPLE_GROUP);
        let cfg = OciRuntimeConfig {
            user: Some("appuser:appgroup".to_string()),
            working_dir: Some("/srv/app".to_string()),
            env: vec![
                "PATH=/opt/python/bin:/usr/bin".to_string(),
                "PYTHONUNBUFFERED=1".to_string(),
            ],
        };
        let id = resolve_identity(Some(&cfg), &passwd, &groups).unwrap();
        assert_eq!(id.uid, 1001);
        assert_eq!(id.gid, 2000);
        assert_eq!(id.username.as_deref(), Some("appuser"));
        assert_eq!(id.supplementary_gids, vec![10]);
        assert_eq!(id.default_cwd, PathBuf::from("/srv/app"));
        assert_eq!(
            id.default_env.get("PATH").map(String::as_str),
            Some("/opt/python/bin:/usr/bin")
        );
        assert_eq!(
            id.default_env.get("PYTHONUNBUFFERED").map(String::as_str),
            Some("1")
        );
    }

    #[test]
    fn honors_numeric_uid_gid_not_in_passwd() {
        let cfg = OciRuntimeConfig {
            user: Some("65532:65532".to_string()),
            working_dir: Some("/app".to_string()),
            env: Vec::new(),
        };
        let id = resolve_identity(Some(&cfg), &[], &[]).unwrap();
        assert_eq!(id.uid, 65532);
        assert_eq!(id.gid, 65532);
        assert_eq!(id.username, None);
        assert_eq!(id.home, "/");
        assert_eq!(id.default_cwd, PathBuf::from("/app"));
    }

    #[test]
    fn fails_closed_on_unresolvable_explicit_oci_user_or_group() {
        let passwd = parse_passwd(SAMPLE_PASSWD);
        let groups = parse_group(SAMPLE_GROUP);

        for bad_spec in [
            "ghost",
            "appuser:missing-group",
            "1001:missing-group",
            ":1000",
        ] {
            let cfg = OciRuntimeConfig {
                user: Some(bad_spec.to_string()),
                working_dir: None,
                env: Vec::new(),
            };
            let err = resolve_identity(Some(&cfg), &passwd, &groups)
                .expect_err(&format!("expected failure for explicit USER {bad_spec:?}"));
            assert!(!err.is_empty());
        }
    }

    #[test]
    fn loads_first_valid_oci_config_file() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.json");
        let valid = dir.path().join("oci-config.json");
        std::fs::write(
            &valid,
            r#"{"user":"1000:1000","working_dir":"/work","env":["FOO=bar"]}"#,
        )
        .unwrap();

        let loaded = load_oci_config_from(&[missing.as_path(), valid.as_path()]).unwrap();
        assert_eq!(loaded.user.as_deref(), Some("1000:1000"));
        assert_eq!(loaded.working_dir.as_deref(), Some("/work"));
        assert_eq!(loaded.env, vec!["FOO=bar"]);
    }
}
