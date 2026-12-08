//! Kernel command-line (`/proc/cmdline`) parsing for PID 1 boot configuration.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::path::Path;

/// Default guest hostname when `local_sandbox.hostname` is not supplied.
pub const DEFAULT_HOSTNAME: &str = "local-sandbox";
/// Default root block device path when `local_sandbox.rootfs` is not supplied.
pub const DEFAULT_ROOTFS_DEVICE: &str = "/dev/vda";
/// Default virtio-fs mount tag carrying OCI layer tarballs in unpacker mode.
pub const DEFAULT_LAYERS_TAG: &str = "oci-layers";
/// Default unpack plan manifest filename inside the mounted `oci-layers` share.
pub const DEFAULT_UNPACK_PLAN: &str = "unpack-plan.json";

/// Execution mode selected by `local_sandbox.mode=...` on the kernel command line.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BootMode {
    /// Standard sandbox boot (`switch_root` into ext4 rootfs and serve vsock RPCs).
    #[default]
    Normal,
    /// Air-gapped initramfs OCI-to-ext4 unpacker mode (`local_sandbox.mode=unpack`).
    Unpack,
}

/// Parsed PID 1 boot configuration extracted from `/proc/cmdline`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BootConfig {
    /// Operating mode (`normal` or `unpack`).
    pub mode: BootMode,
    /// Guest hostname to apply via `sethostname` and `/etc/hosts`.
    pub hostname: String,
    /// Whether to probe virtio-fs tag `vz-rosetta` and register `binfmt_misc`.
    pub rosetta: bool,
    /// Block device path for the ext4 root filesystem (default `/dev/vda`).
    pub rootfs: String,
    /// Virtio-fs mount tag carrying OCI layers in unpacker mode.
    pub layers_tag: String,
    /// Manifest filename relative to the mounted layers directory in unpacker mode.
    pub unpack_plan: String,
}

impl Default for BootConfig {
    fn default() -> Self {
        Self {
            mode: BootMode::Normal,
            hostname: DEFAULT_HOSTNAME.to_string(),
            rosetta: true,
            rootfs: DEFAULT_ROOTFS_DEVICE.to_string(),
            layers_tag: DEFAULT_LAYERS_TAG.to_string(),
            unpack_plan: DEFAULT_UNPACK_PLAN.to_string(),
        }
    }
}

impl BootConfig {
    /// Read and parse `/proc/cmdline`, falling back to defaults if unavailable.
    #[must_use]
    pub fn from_proc_cmdline() -> Self {
        match std::fs::read_to_string("/proc/cmdline") {
            Ok(content) => Self::parse(&content),
            Err(_) => Self::default(),
        }
    }

    /// Parse a Linux kernel command-line string into [`BootConfig`].
    #[must_use]
    pub fn parse(cmdline: &str) -> Self {
        let mut config = Self::default();
        for token in split_cmdline(cmdline) {
            let Some((key, value)) = token.split_once('=') else {
                continue;
            };
            match key {
                "local_sandbox.mode" => {
                    if value == "unpack" {
                        config.mode = BootMode::Unpack;
                    } else if value == "normal" {
                        config.mode = BootMode::Normal;
                    }
                }
                "local_sandbox.hostname" if is_valid_hostname(value) => {
                    config.hostname = value.to_string();
                }
                "local_sandbox.rosetta" => match value {
                    "0" | "false" | "no" | "off" => config.rosetta = false,
                    "1" | "true" | "yes" | "on" => config.rosetta = true,
                    _ => {}
                },
                "local_sandbox.rootfs" if is_valid_dev_path(value) => {
                    config.rootfs = value.to_string();
                }
                "local_sandbox.layers_tag" if is_valid_tag(value) => {
                    config.layers_tag = value.to_string();
                }
                "local_sandbox.unpack_plan" if is_valid_plan_filename(value) => {
                    config.unpack_plan = value.to_string();
                }
                _ => {}
            }
        }
        config
    }
}

/// Split a Linux kernel command line on whitespace, respecting double quotes.
fn split_cmdline(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;

    for ch in input.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_ascii_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn is_valid_hostname(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

fn is_valid_dev_path(value: &str) -> bool {
    value.starts_with("/dev/")
        && value.len() > "/dev/".len()
        && !value.contains('\0')
        && Path::new(value)
            .components()
            .all(|c| !matches!(c, std::path::Component::ParentDir))
}

fn is_valid_tag(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

fn is_valid_plan_filename(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.contains('/')
        && !value.contains('\\')
        && !value.contains('\0')
        && value != "."
        && value != ".."
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_defaults_when_empty() {
        let cfg = BootConfig::parse("");
        assert_eq!(cfg, BootConfig::default());
    }

    #[test]
    fn parses_unpack_mode_and_custom_params() {
        let cfg = BootConfig::parse(
            "console=hvc0 quiet local_sandbox.mode=unpack local_sandbox.hostname=sbx-123 \
             local_sandbox.rosetta=0 local_sandbox.rootfs=/dev/vdb \
             local_sandbox.layers_tag=my-layers local_sandbox.unpack_plan=plan.json",
        );
        assert_eq!(cfg.mode, BootMode::Unpack);
        assert_eq!(cfg.hostname, "sbx-123");
        assert!(!cfg.rosetta);
        assert_eq!(cfg.rootfs, "/dev/vdb");
        assert_eq!(cfg.layers_tag, "my-layers");
        assert_eq!(cfg.unpack_plan, "plan.json");
    }

    #[test]
    fn handles_quoted_values_and_rejects_unsafe_values() {
        let cfg = BootConfig::parse(
            r#"local_sandbox.hostname="bad host" local_sandbox.rootfs=/dev/../etc/passwd local_sandbox.unpack_plan=../escape.json local_sandbox.rosetta=true"#,
        );
        assert_eq!(cfg.hostname, DEFAULT_HOSTNAME);
        assert_eq!(cfg.rootfs, DEFAULT_ROOTFS_DEVICE);
        assert_eq!(cfg.unpack_plan, DEFAULT_UNPACK_PLAN);
        assert!(cfg.rosetta);
    }
}
