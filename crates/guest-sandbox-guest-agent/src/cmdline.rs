//! Kernel command-line (`/proc/cmdline`) parsing for PID 1 boot configuration.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::path::Path;

/// Default guest hostname when `guest_sandbox.hostname` is not supplied.
pub const DEFAULT_HOSTNAME: &str = "guest-sandbox";
/// Default root block device path when `guest_sandbox.rootfs` is not supplied.
pub const DEFAULT_ROOTFS_DEVICE: &str = "/dev/vda";
/// Default virtio-fs mount tag carrying OCI layer tarballs in unpacker mode.
pub const DEFAULT_LAYERS_TAG: &str = "oci-layers";
/// Default unpack plan manifest filename inside the mounted `oci-layers` share.
pub const DEFAULT_UNPACK_PLAN: &str = "unpack-plan.json";

/// Execution mode selected by `guest_sandbox.mode=...` on the kernel command line.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BootMode {
    /// Standard sandbox boot (`switch_root` into ext4 rootfs and serve vsock RPCs).
    #[default]
    Normal,
    /// Air-gapped initramfs OCI-to-ext4 unpacker mode (`guest_sandbox.mode=unpack`).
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
    /// Optional host `AF_VSOCK` port carrying L2 Ethernet frames for `eth0`
    /// (`guest_sandbox.net=vsock:<port>`).
    pub net_vsock_port: Option<u32>,
    /// Optional host `AF_VSOCK` port serving OCI unpacker RPCs
    /// (`guest_sandbox.unpack_transport=vsock:<port>`).
    pub unpack_vsock_port: Option<u32>,
    /// Whether `pid1::power_off()` should invoke `LINUX_REBOOT_CMD_RESTART`
    /// before falling back to `LINUX_REBOOT_CMD_POWER_OFF`
    /// (`guest_sandbox.poweroff=reboot`, required for clean Firecracker `x86_64` exit).
    pub poweroff_via_reboot: bool,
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
            net_vsock_port: None,
            unpack_vsock_port: None,
            poweroff_via_reboot: false,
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
                "guest_sandbox.mode" => {
                    if value == "unpack" {
                        config.mode = BootMode::Unpack;
                    } else if value == "normal" {
                        config.mode = BootMode::Normal;
                    }
                }
                "guest_sandbox.hostname" if is_valid_hostname(value) => {
                    config.hostname = value.to_string();
                }
                "guest_sandbox.rosetta" => match value {
                    "0" | "false" | "no" | "off" => config.rosetta = false,
                    "1" | "true" | "yes" | "on" => config.rosetta = true,
                    _ => {}
                },
                "guest_sandbox.rootfs" if is_valid_dev_path(value) => {
                    config.rootfs = value.to_string();
                }
                "guest_sandbox.layers_tag" if is_valid_tag(value) => {
                    config.layers_tag = value.to_string();
                }
                "guest_sandbox.unpack_plan" if is_valid_plan_filename(value) => {
                    config.unpack_plan = value.to_string();
                }
                "guest_sandbox.net" => {
                    if let Some(port) = parse_vsock_port(value) {
                        config.net_vsock_port = Some(port);
                    }
                }
                "guest_sandbox.unpack_transport" => {
                    if let Some(port) = parse_vsock_port(value) {
                        config.unpack_vsock_port = Some(port);
                    }
                }
                "guest_sandbox.poweroff" => match value {
                    "reboot" => config.poweroff_via_reboot = true,
                    "poweroff" | "power_off" => config.poweroff_via_reboot = false,
                    _ => {}
                },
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

/// Parse a `vsock:<port>` transport specifier, rejecting port `0` or malformed values.
fn parse_vsock_port(value: &str) -> Option<u32> {
    let port_str = value.strip_prefix("vsock:")?;
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u32 = port_str.parse().ok()?;
    (port > 0).then_some(port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_defaults_when_empty() {
        let cfg = BootConfig::parse("");
        assert_eq!(cfg, BootConfig::default());
        assert_eq!(cfg.net_vsock_port, None);
        assert_eq!(cfg.unpack_vsock_port, None);
        assert!(!cfg.poweroff_via_reboot);
    }

    #[test]
    fn parses_unpack_mode_and_custom_params() {
        let cfg = BootConfig::parse(
            "console=hvc0 quiet guest_sandbox.mode=unpack guest_sandbox.hostname=sbx-123 \
             guest_sandbox.rosetta=0 guest_sandbox.rootfs=/dev/vdb \
             guest_sandbox.layers_tag=my-layers guest_sandbox.unpack_plan=plan.json",
        );
        assert_eq!(cfg.mode, BootMode::Unpack);
        assert_eq!(cfg.hostname, "sbx-123");
        assert!(!cfg.rosetta);
        assert_eq!(cfg.rootfs, "/dev/vdb");
        assert_eq!(cfg.layers_tag, "my-layers");
        assert_eq!(cfg.unpack_plan, "plan.json");
        assert_eq!(cfg.net_vsock_port, None);
        assert_eq!(cfg.unpack_vsock_port, None);
        assert!(!cfg.poweroff_via_reboot);
    }

    #[test]
    fn parses_firecracker_normal_and_unpack_cmdline_params() {
        let normal = BootConfig::parse(
            "console=ttyS0 8250.nr_uarts=1 reboot=k panic=1 pci=off \
             guest_sandbox.rosetta=0 guest_sandbox.net=vsock:1025 guest_sandbox.poweroff=reboot",
        );
        assert_eq!(normal.mode, BootMode::Normal);
        assert!(!normal.rosetta);
        assert_eq!(normal.net_vsock_port, Some(1025));
        assert_eq!(normal.unpack_vsock_port, None);
        assert!(normal.poweroff_via_reboot);

        let unpack = BootConfig::parse(
            "console=ttyS0 8250.nr_uarts=1 reboot=k panic=1 pci=off \
             guest_sandbox.mode=unpack guest_sandbox.unpack_transport=vsock:1026 \
             guest_sandbox.rosetta=0 guest_sandbox.poweroff=reboot",
        );
        assert_eq!(unpack.mode, BootMode::Unpack);
        assert_eq!(unpack.net_vsock_port, None);
        assert_eq!(unpack.unpack_vsock_port, Some(1026));
        assert!(unpack.poweroff_via_reboot);

        let aarch64 = BootConfig::parse(
            "console=ttyAMA0 panic=1 guest_sandbox.rosetta=0 guest_sandbox.net=vsock:1025",
        );
        assert_eq!(aarch64.net_vsock_port, Some(1025));
        assert!(!aarch64.poweroff_via_reboot);
    }

    #[test]
    fn allows_poweroff_override_and_rejects_invalid_vsock_and_poweroff_values() {
        for bad in [
            "vsock:0",
            "vsock:000",
            "vsock:",
            "vsock:-1",
            "vsock:+1025",
            "vsock:abc",
            "vsock:4294967296",
            "tcp:1025",
            "1025",
            "virtio",
        ] {
            let cfg = BootConfig::parse(&format!(
                "guest_sandbox.net={bad} guest_sandbox.unpack_transport={bad}"
            ));
            assert_eq!(cfg.net_vsock_port, None, "accepted bad net value {bad:?}");
            assert_eq!(
                cfg.unpack_vsock_port, None,
                "accepted bad unpack_transport value {bad:?}"
            );
        }

        let unknown_poweroff = BootConfig::parse("guest_sandbox.poweroff=halt");
        assert!(!unknown_poweroff.poweroff_via_reboot);

        let overridden =
            BootConfig::parse("guest_sandbox.poweroff=reboot guest_sandbox.poweroff=poweroff");
        assert!(!overridden.poweroff_via_reboot);

        let max_port = BootConfig::parse(&format!(
            "guest_sandbox.net=vsock:{} guest_sandbox.unpack_transport=vsock:1",
            u32::MAX
        ));
        assert_eq!(max_port.net_vsock_port, Some(u32::MAX));
        assert_eq!(max_port.unpack_vsock_port, Some(1));
    }

    #[test]
    fn handles_quoted_values_and_rejects_unsafe_values() {
        let cfg = BootConfig::parse(
            r#"guest_sandbox.hostname="bad host" guest_sandbox.rootfs=/dev/../etc/passwd guest_sandbox.unpack_plan=../escape.json guest_sandbox.rosetta=true"#,
        );
        assert_eq!(cfg.hostname, DEFAULT_HOSTNAME);
        assert_eq!(cfg.rootfs, DEFAULT_ROOTFS_DEVICE);
        assert_eq!(cfg.unpack_plan, DEFAULT_UNPACK_PLAN);
        assert!(cfg.rosetta);
    }
}
