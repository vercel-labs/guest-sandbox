//! Linux PID 1 initramfs bootstrap, `switch_root`, virtual filesystems,
//! cgroup v2 delegation, Rosetta `binfmt_misc`, and clean VM poweroff.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::path::Path;

/// Marker file written in `/run/guest-sandbox/switched` before `switch_root`.
pub const SWITCHED_MARKER_PATH: &str = "/run/guest-sandbox/switched";
/// CLI flag passed to the re-executed binary after `switch_root`.
pub const SWITCHED_ARG: &str = "--switched";
/// Target path for the guest agent binary on the ephemeral `/run` tmpfs.
pub const SWITCHED_AGENT_PATH: &str = "/run/guest-sandbox/guest-agent";

/// Rosetta `binfmt_misc` registration rule for `x86_64` ELF binaries (`OCF` flags).
///
/// Note: Linux `fs/binfmt_misc.c` parses ASCII `\xHH` escape sequences in
/// `/proc/sys/fs/binfmt_misc/register`, so this MUST be a raw string literal.
pub const ROSETTA_BINFMT_RULE: &str = r":rosetta:M::\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x3e\x00:\xff\xff\xff\xff\xff\xfe\xfe\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff:/mnt/rosetta/rosetta:OCF";

/// Render `/etc/hosts` ensuring `127.0.0.1 localhost <hostname>` is present while
/// preserving unrelated entries.
#[must_use]
pub fn render_etc_hosts(existing: Option<&str>, hostname: &str) -> String {
    let ipv4_line = if hostname == "localhost" {
        "127.0.0.1 localhost".to_string()
    } else {
        format!("127.0.0.1 localhost {hostname}")
    };

    let mut lines: Vec<String> = Vec::new();
    let mut saw_ipv4_loopback = false;
    let mut saw_ipv6_loopback = false;

    if let Some(content) = existing {
        for raw in content.lines() {
            let trimmed = raw.trim();
            if trimmed.starts_with("127.0.0.1")
                && trimmed
                    .as_bytes()
                    .get("127.0.0.1".len())
                    .is_some_and(u8::is_ascii_whitespace)
            {
                if !saw_ipv4_loopback {
                    lines.push(ipv4_line.clone());
                    saw_ipv4_loopback = true;
                }
                continue;
            }
            if trimmed.starts_with("::1")
                && trimmed
                    .as_bytes()
                    .get("::1".len())
                    .is_some_and(u8::is_ascii_whitespace)
            {
                saw_ipv6_loopback = true;
            }
            lines.push(raw.to_string());
        }
    }

    if !saw_ipv4_loopback {
        lines.insert(0, ipv4_line);
    }
    if !saw_ipv6_loopback {
        lines.push("::1 localhost ip6-localhost ip6-loopback".to_string());
    }

    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// Replace `/etc/resolv.conf` (removing any stale symlink first) with a regular
/// file pointing at `nameserver`.
pub fn write_resolv_conf(path: &Path, nameserver: &str) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_dir() => {
            std::fs::remove_dir_all(path)?;
        }
        Ok(_) => {
            std::fs::remove_file(path)?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    std::fs::write(path, format!("nameserver {nameserver}\n"))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))?;
    Ok(())
}

/// Update `/etc/hosts` (removing any broken symlink first) with `127.0.0.1 localhost <hostname>`.
pub fn write_etc_hosts(path: &Path, hostname: &str) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let existing = std::fs::read_to_string(path).ok();
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            let _ = std::fs::remove_file(path);
        }
    }
    let rendered = render_etc_hosts(existing.as_deref(), hostname);
    std::fs::write(path, rendered)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))?;
    Ok(())
}

/// Whether this process is running as Linux PID 1.
#[must_use]
pub fn is_pid1() -> bool {
    cfg!(target_os = "linux") && std::process::id() == 1
}

#[cfg(target_os = "linux")]
static POWEROFF_VIA_REBOOT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Synchronous PID 1 bootstrap executed BEFORE starting the multi-threaded Tokio runtime.
///
/// - In initramfs unpacker mode (`guest_sandbox.mode=unpack`), formats `/dev/vda`,
///   unpacks OCI layers from virtio-fs or vsock, syncs, unmounts, and powers off (never returns).
/// - In initramfs normal mode, mounts `/dev/vda` + `/run` tmpfs, copies itself
///   into `/run/guest-sandbox/guest-agent`, calls `switch_root`, and `exec`s
///   itself as PID 1 (never returns).
/// - Post-`switch_root`, mounts virtual filesystems, initializes cgroup v2, sets
///   OOM protection, `RLIMIT_NOFILE`, sysctls, optional `eth0` vsock TAP relay +
///   raw `RTNETLINK` networking, hostname, `/etc/resolv.conf`, `/etc/hosts`,
///   optional Rosetta `binfmt_misc`, and guarded `node-openssl.cnf`.
#[cfg(target_os = "linux")]
pub fn bootstrap_before_runtime() {
    if !is_pid1() {
        return;
    }

    // Mount minimal /proc first so /proc/cmdline is readable in all branches.
    let _ = mount_idempotent(
        "proc",
        Path::new("/proc"),
        "proc",
        libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
        None,
    );

    let boot = crate::cmdline::BootConfig::from_proc_cmdline();
    POWEROFF_VIA_REBOOT.store(
        boot.poweroff_via_reboot,
        std::sync::atomic::Ordering::Release,
    );
    let already_switched =
        std::env::args().any(|arg| arg == SWITCHED_ARG) || Path::new(SWITCHED_MARKER_PATH).exists();

    if !already_switched && is_running_on_initramfs() {
        match boot.mode {
            crate::cmdline::BootMode::Unpack => run_unpacker_initramfs(&boot),
            crate::cmdline::BootMode::Normal => {
                if let Err(error) = switch_root_to_ext4(&boot) {
                    eprintln!("guest-sandbox-guest-agent: fatal switch_root failure: {error:#}");
                    power_off();
                }
            }
        }
    }

    init_post_switch_root(&boot);
}

#[cfg(target_os = "linux")]
fn is_running_on_initramfs() -> bool {
    const TMPFS_MAGIC: i64 = 0x0102_1994;
    const RAMFS_MAGIC: i64 = 0x8584_58f6;

    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(c"/".as_ptr(), &raw mut stat) };
    if rc != 0 {
        return false;
    }
    #[allow(clippy::cast_possible_wrap)]
    let fs_type = stat.f_type as i64;
    fs_type == TMPFS_MAGIC || fs_type == RAMFS_MAGIC
}

#[cfg(target_os = "linux")]
fn run_unpacker_initramfs(boot: &crate::cmdline::BootConfig) -> ! {
    use crate::unpacker::{UnpackResult, UNPACK_RESULT_CONSOLE_PREFIX};

    let outcome = (|| -> anyhow::Result<UnpackResult> {
        let _ = mount_idempotent(
            "sysfs",
            Path::new("/sys"),
            "sysfs",
            libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
            None,
        );
        let _ = mount_idempotent(
            "devtmpfs",
            Path::new("/dev"),
            "devtmpfs",
            libc::MS_NOSUID,
            Some("mode=0755"),
        );
        let _ = mount_idempotent(
            "tmpfs",
            Path::new("/run"),
            "tmpfs",
            libc::MS_NOSUID | libc::MS_NODEV,
            Some("mode=0755"),
        );
        let _ = mount_idempotent(
            "tmpfs",
            Path::new("/tmp"),
            "tmpfs",
            libc::MS_NOSUID | libc::MS_NODEV,
            Some("mode=1777"),
        );

        wait_for_device(Path::new(&boot.rootfs), std::time::Duration::from_secs(5))?;

        if let Some(vsock_port) = boot.unpack_vsock_port {
            crate::unpacker::run_unpacker_vsock(&boot.rootfs, vsock_port, Path::new("/mnt/target"))
        } else {
            let layers_dir = Path::new("/mnt/layers");
            mount_idempotent(
                &boot.layers_tag,
                layers_dir,
                "virtiofs",
                libc::MS_RDONLY,
                None,
            )?;

            let result = crate::unpacker::run_unpacker(
                &boot.rootfs,
                layers_dir,
                &boot.unpack_plan,
                Path::new("/mnt/target"),
            );

            let _ = umount_path(layers_dir, libc::MNT_DETACH);
            result
        }
    })();

    let report = match outcome {
        Ok(result) => result,
        Err(error) => {
            let bounded_err = crate::unpacker::bound_report_error(&format!("{error:#}"));
            eprintln!("guest-sandbox-unpacker: error: {bounded_err}");
            UnpackResult {
                schema_version: 1,
                status: "error".to_string(),
                layers_applied: 0,
                entries_extracted: 0,
                xattrs_seen: 0,
                error: Some(bounded_err),
            }
        }
    };
    if let Some(vsock_port) = boot.unpack_vsock_port {
        if let Err(error) = crate::unpacker::report_unpack_result_vsock(vsock_port, &report) {
            eprintln!(
                "guest-sandbox-unpacker: warning: reporting unpack result over vsock failed: {error:#}"
            );
        }
    }
    if let Ok(json) = serde_json::to_string(&report) {
        eprintln!("{UNPACK_RESULT_CONSOLE_PREFIX}{json}");
    }
    power_off()
}

#[cfg(target_os = "linux")]
fn switch_root_to_ext4(boot: &crate::cmdline::BootConfig) -> anyhow::Result<()> {
    use anyhow::Context;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    mount_idempotent(
        "sysfs",
        Path::new("/sys"),
        "sysfs",
        libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
        None,
    )?;
    mount_idempotent(
        "devtmpfs",
        Path::new("/dev"),
        "devtmpfs",
        libc::MS_NOSUID,
        Some("mode=0755"),
    )?;

    wait_for_device(Path::new(&boot.rootfs), std::time::Duration::from_secs(5))?;

    let newroot = Path::new("/newroot");
    std::fs::create_dir_all(newroot)?;
    mount_idempotent(&boot.rootfs, newroot, "ext4", 0, None)
        .with_context(|| format!("failed mounting rootfs {} on /newroot", boot.rootfs))?;

    let new_run = newroot.join("run");
    std::fs::create_dir_all(&new_run)?;
    mount_idempotent(
        "tmpfs",
        &new_run,
        "tmpfs",
        libc::MS_NOSUID | libc::MS_NODEV,
        Some("mode=0755"),
    )?;

    let agent_dir = new_run.join("guest-sandbox");
    std::fs::create_dir_all(&agent_dir)?;
    std::fs::set_permissions(&agent_dir, std::fs::Permissions::from_mode(0o755))?;

    let dst_agent = agent_dir.join("guest-agent");
    let src_exe = if Path::new("/proc/self/exe").exists() {
        Path::new("/proc/self/exe")
    } else {
        Path::new("/init")
    };
    std::fs::copy(src_exe, &dst_agent).with_context(|| {
        format!(
            "failed copying {} to {}",
            src_exe.display(),
            dst_agent.display()
        )
    })?;
    std::fs::set_permissions(&dst_agent, std::fs::Permissions::from_mode(0o755))?;

    let marker = agent_dir.join("switched");
    std::fs::write(&marker, b"1\n")?;
    std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o644))?;

    // Unmount temporary initramfs virtual mounts before freeing initramfs pages.
    let _ = umount_path(Path::new("/dev"), 0)
        .or_else(|_| umount_path(Path::new("/dev"), libc::MNT_DETACH));
    let _ = umount_path(Path::new("/sys"), 0)
        .or_else(|_| umount_path(Path::new("/sys"), libc::MNT_DETACH));
    let _ = umount_path(Path::new("/proc"), 0)
        .or_else(|_| umount_path(Path::new("/proc"), libc::MNT_DETACH));

    // Reclaim initramfs RAM by unlinking entries on the rootfs device only.
    let root_dev = std::fs::symlink_metadata("/")?.dev();
    clear_initramfs_dir(Path::new("/"), root_dev);

    // Move /newroot onto / and chroot into it.
    std::env::set_current_dir(newroot).context("chdir(/newroot) failed")?;
    if unsafe {
        libc::mount(
            c".".as_ptr(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_MOVE,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error()).context("mount(., /, MS_MOVE) failed");
    }
    if unsafe { libc::chroot(c".".as_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error()).context("chroot(.) failed");
    }
    std::env::set_current_dir("/").context("chdir(/) after chroot failed")?;

    let prog = std::ffi::CString::new(SWITCHED_AGENT_PATH)?;
    let switched_flag = std::ffi::CString::new(SWITCHED_ARG)?;
    let argv = [prog.as_ptr(), switched_flag.as_ptr(), std::ptr::null()];
    unsafe {
        libc::execv(prog.as_ptr(), argv.as_ptr());
    }
    Err(std::io::Error::last_os_error())
        .with_context(|| format!("execv({SWITCHED_AGENT_PATH}) failed"))
}

#[cfg(target_os = "linux")]
fn clear_initramfs_dir(dir: &Path, root_dev: u64) {
    use std::os::unix::fs::MetadataExt;

    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if dir == Path::new("/") && entry.file_name() == "newroot" {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.dev() != root_dev {
            continue;
        }
        if meta.file_type().is_dir() {
            clear_initramfs_dir(&path, root_dev);
            let _ = std::fs::remove_dir(&path);
        } else {
            let _ = std::fs::remove_file(&path);
        }
    }
}

#[cfg(target_os = "linux")]
fn init_post_switch_root(boot: &crate::cmdline::BootConfig) {
    use std::os::unix::fs::PermissionsExt;

    // 1. Virtual filesystems.
    let _ = mount_idempotent(
        "proc",
        Path::new("/proc"),
        "proc",
        libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
        None,
    );
    let _ = mount_idempotent(
        "sysfs",
        Path::new("/sys"),
        "sysfs",
        libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
        None,
    );
    let _ = mount_idempotent(
        "cgroup2",
        Path::new(crate::cgroup::CGROUP_ROOT),
        "cgroup2",
        libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
        None,
    );
    let _ = mount_idempotent(
        "devtmpfs",
        Path::new("/dev"),
        "devtmpfs",
        libc::MS_NOSUID,
        Some("mode=0755"),
    );
    if mount_idempotent(
        "devpts",
        Path::new("/dev/pts"),
        "devpts",
        libc::MS_NOSUID | libc::MS_NOEXEC,
        Some("gid=5,mode=0620,ptmxmode=0666"),
    )
    .is_err()
    {
        let _ = mount_idempotent(
            "devpts",
            Path::new("/dev/pts"),
            "devpts",
            libc::MS_NOSUID | libc::MS_NOEXEC,
            Some("mode=0620,ptmxmode=0666"),
        );
    }
    let _ = mount_idempotent(
        "tmpfs",
        Path::new("/dev/shm"),
        "tmpfs",
        libc::MS_NOSUID | libc::MS_NODEV,
        Some("mode=1777"),
    );
    let _ = mount_idempotent(
        "mqueue",
        Path::new("/dev/mqueue"),
        "mqueue",
        libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
        None,
    );
    let _ = mount_idempotent(
        "tmpfs",
        Path::new("/run"),
        "tmpfs",
        libc::MS_NOSUID | libc::MS_NODEV,
        Some("mode=0755"),
    );
    let _ = std::fs::set_permissions("/run", std::fs::Permissions::from_mode(0o755));

    if std::fs::create_dir_all("/tmp").is_ok() {
        let _ = std::fs::set_permissions("/tmp", std::fs::Permissions::from_mode(0o1777));
    }

    ensure_dev_symlinks();

    // 2. Cgroup v2 hierarchy: root -> guest-agent (PID 1) + process-free workloads/.
    if let Err(error) = crate::cgroup::init_hierarchy(Path::new(crate::cgroup::CGROUP_ROOT), 1) {
        eprintln!("guest-sandbox-guest-agent: warning: cgroup v2 setup failed: {error}");
    }

    // 3. OOM score protection for PID 1, RLIMIT_NOFILE, and sysctls.
    if let Err(error) = std::fs::write("/proc/self/oom_score_adj", b"-900\n") {
        eprintln!("guest-sandbox-guest-agent: warning: setting oom_score_adj failed: {error}");
    }
    raise_nofile_limit(1_048_576);
    apply_sysctls();

    // 4. Networking (optional eth0 vsock TAP + raw RTNETLINK), resolv.conf, hostname, /etc/hosts.
    configure_guest_networking(boot);

    // 5. Optional Rosetta binfmt_misc registration.
    if boot.rosetta {
        setup_rosetta_binfmt();
    }

    // 6. Guarded OpenSSL config for images that include OpenSSL or Node.
    let oci_env = crate::oci_config::load_oci_env();
    crate::trust::maybe_install_node_openssl_conf(&oci_env);
}

#[cfg(target_os = "linux")]
fn configure_guest_networking(boot: &crate::cmdline::BootConfig) {
    let eth0_tap = if let Some(net_port) = boot.net_vsock_port {
        match crate::vsock_net::open_eth0_tap() {
            Ok(tap_fd) => Some((tap_fd, net_port)),
            Err(error) => {
                eprintln!(
                    "guest-sandbox-guest-agent: warning: opening /dev/net/tun for eth0 failed: {error}"
                );
                None
            }
        }
    } else {
        None
    };
    if let Err(error) = crate::netlink::configure_guest_network() {
        eprintln!("guest-sandbox-guest-agent: warning: network setup failed: {error}");
    }
    if let Some((tap_fd, net_port)) = eth0_tap {
        let ready_rx = crate::vsock_net::spawn_eth0_vsock_relay(tap_fd, net_port);
        if let Err(error) = ready_rx.recv_timeout(std::time::Duration::from_secs(5)) {
            eprintln!(
                "guest-sandbox-guest-agent: warning: waiting for eth0 vsock relay on port {net_port} failed: {error}"
            );
        }
    }
    if let Err(error) = write_resolv_conf(Path::new("/etc/resolv.conf"), "192.168.64.254") {
        eprintln!("guest-sandbox-guest-agent: warning: writing /etc/resolv.conf failed: {error}");
    }
    set_hostname(&boot.hostname);
    if let Err(error) = write_etc_hosts(Path::new("/etc/hosts"), &boot.hostname) {
        eprintln!("guest-sandbox-guest-agent: warning: writing /etc/hosts failed: {error}");
    }
}

#[cfg(target_os = "linux")]
fn ensure_dev_symlinks() {
    for (link, target) in [
        ("/dev/fd", "/proc/self/fd"),
        ("/dev/stdin", "/proc/self/fd/0"),
        ("/dev/stdout", "/proc/self/fd/1"),
        ("/dev/stderr", "/proc/self/fd/2"),
    ] {
        if std::fs::symlink_metadata(link).is_err() {
            let _ = std::os::unix::fs::symlink(target, link);
        }
    }
    if std::fs::symlink_metadata("/dev/ptmx").is_err() && Path::new("/dev/pts/ptmx").exists() {
        let _ = std::os::unix::fs::symlink("pts/ptmx", "/dev/ptmx");
    }
}

#[cfg(target_os = "linux")]
fn raise_nofile_limit(desired: libc::rlim_t) {
    let mut current: libc::rlimit = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut current) } != 0 {
        return;
    }
    let target = libc::rlimit {
        rlim_cur: desired,
        rlim_max: desired,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const target) } == 0 {
        return;
    }
    // Fallback to raising soft limit to current hard limit.
    let fallback = libc::rlimit {
        rlim_cur: current.rlim_max,
        rlim_max: current.rlim_max,
    };
    let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const fallback) };
}

#[cfg(target_os = "linux")]
fn apply_sysctls() {
    for (path, value) in [
        ("/proc/sys/fs/inotify/max_user_watches", "524288\n"),
        ("/proc/sys/kernel/pid_max", "4194304\n"),
        ("/proc/sys/net/ipv4/ping_group_range", "0 2147483647\n"),
    ] {
        if let Err(error) = std::fs::write(path, value) {
            eprintln!("guest-sandbox-guest-agent: warning: sysctl {path} failed: {error}");
        }
    }
}

#[cfg(target_os = "linux")]
fn set_hostname(hostname: &str) {
    let rc = unsafe { libc::sethostname(hostname.as_ptr().cast::<libc::c_char>(), hostname.len()) };
    if rc != 0 {
        let error = std::io::Error::last_os_error();
        eprintln!("guest-sandbox-guest-agent: warning: sethostname({hostname}) failed: {error}");
    }
}

#[cfg(target_os = "linux")]
fn setup_rosetta_binfmt() {
    let mountpoint = Path::new("/mnt/rosetta");
    if mount_idempotent("vz-rosetta", mountpoint, "virtiofs", libc::MS_RDONLY, None).is_err() {
        return;
    }
    if !mountpoint.join("rosetta").is_file() {
        return;
    }
    let binfmt_dir = Path::new("/proc/sys/fs/binfmt_misc");
    if mount_idempotent(
        "binfmt_misc",
        binfmt_dir,
        "binfmt_misc",
        libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
        None,
    )
    .is_err()
    {
        return;
    }
    if !binfmt_dir.join("rosetta").exists() {
        if let Err(error) = std::fs::write(binfmt_dir.join("register"), ROSETTA_BINFMT_RULE) {
            eprintln!(
                "guest-sandbox-guest-agent: warning: failed registering Rosetta binfmt_misc: {error}"
            );
        }
    }
}

#[cfg(target_os = "linux")]
fn wait_for_device(path: &Path, timeout: std::time::Duration) -> anyhow::Result<()> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if path.exists() {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            anyhow::bail!("timed out waiting for block device {}", path.display());
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[cfg(target_os = "linux")]
fn is_mountpoint(target: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    let Ok(target_meta) = std::fs::symlink_metadata(target) else {
        return false;
    };
    let Some(parent) = target.parent() else {
        return false;
    };
    let Ok(parent_meta) = std::fs::symlink_metadata(parent) else {
        return false;
    };
    target_meta.dev() != parent_meta.dev()
}

#[cfg(target_os = "linux")]
fn mount_idempotent(
    source: &str,
    target: &Path,
    fstype: &str,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> std::io::Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};

    std::fs::create_dir_all(target)?;
    // Linux allows stacking duplicate tmpfs/virtual mounts without returning
    // EBUSY; skip mounting when `target` is already on a different device than
    // its parent (for example `/run` mounted before `switch_root`).
    if is_mountpoint(target) {
        return Ok(());
    }
    let c_src = CString::new(source)?;
    let c_target = CString::new(target.as_os_str().as_bytes())?;
    let c_fstype = CString::new(fstype)?;
    let c_data = data.map(CString::new).transpose()?;
    let data_ptr = c_data
        .as_ref()
        .map_or(std::ptr::null(), |s| s.as_ptr().cast::<libc::c_void>());
    let rc = unsafe {
        libc::mount(
            c_src.as_ptr(),
            c_target.as_ptr(),
            c_fstype.as_ptr(),
            flags,
            data_ptr,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::EBUSY) {
        return Ok(());
    }
    Err(error)
}

#[cfg(target_os = "linux")]
fn umount_path(target: &Path, flags: libc::c_int) -> std::io::Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};

    let c_target = CString::new(target.as_os_str().as_bytes())?;
    if unsafe { libc::umount2(c_target.as_ptr(), flags) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Install `SIGTERM` and `SIGINT` handlers when running as PID 1 so shutdown
/// cleanly terminates and reaps children, syncs filesystems, and calls
/// `reboot(LINUX_REBOOT_CMD_POWER_OFF)`.
#[cfg(target_os = "linux")]
pub fn spawn_pid1_shutdown_task() {
    use tokio::signal::unix::{signal, SignalKind};

    tokio::spawn(async move {
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let mut sigint = signal(SignalKind::interrupt()).ok();

        match (sigterm.as_mut(), sigint.as_mut()) {
            (Some(term), Some(int)) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = int.recv() => {}
                }
            }
            (Some(term), None) => {
                let _ = term.recv().await;
            }
            (None, Some(int)) => {
                let _ = int.recv().await;
            }
            (None, None) => return,
        }

        eprintln!("guest-sandbox-guest-agent: PID 1 received shutdown signal");
        shutdown_and_power_off();
    });
}

/// Gracefully terminate all non-PID-1 processes, reap zombies, sync disks, and
/// power off the VM. Never returns.
#[cfg(target_os = "linux")]
pub fn shutdown_and_power_off() -> ! {
    // Signal all processes except PID 1 with SIGTERM.
    unsafe {
        libc::kill(-1, libc::SIGTERM);
    }

    let term_deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while std::time::Instant::now() < term_deadline {
        if reap_all_during_shutdown() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    unsafe {
        libc::kill(-1, libc::SIGKILL);
    }
    let kill_deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
    while std::time::Instant::now() < kill_deadline {
        if reap_all_during_shutdown() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }

    power_off()
}

/// Reap exited children during final PID 1 shutdown; returns `true` when `ECHILD`
/// indicates no children remain.
#[cfg(target_os = "linux")]
fn reap_all_during_shutdown() -> bool {
    loop {
        let mut status: libc::c_int = 0;
        let rc = unsafe { libc::waitpid(-1, &raw mut status, libc::WNOHANG) };
        if rc > 0 {
            continue;
        }
        if rc == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD) {
            return true;
        }
        return false;
    }
}

/// Sync all filesystems and power off via `reboot(LINUX_REBOOT_CMD_POWER_OFF)`
/// (or `LINUX_REBOOT_CMD_RESTART` first when `guest_sandbox.poweroff=reboot` is
/// configured for clean Firecracker `x86_64` exit). Never returns (returning
/// from `main` as PID 1 panics the Linux kernel).
#[cfg(target_os = "linux")]
pub fn power_off() -> ! {
    use std::io::Write;
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    unsafe {
        libc::sync();
        if POWEROFF_VIA_REBOOT.load(std::sync::atomic::Ordering::Acquire) {
            libc::reboot(libc::LINUX_REBOOT_CMD_RESTART);
        }
        libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
    }
    loop {
        unsafe {
            libc::pause();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rosetta_binfmt_rule_uses_escaped_hex_tokens() {
        assert!(ROSETTA_BINFMT_RULE.starts_with(r":rosetta:M::\x7fELF"));
        assert!(ROSETTA_BINFMT_RULE.ends_with(":/mnt/rosetta/rosetta:OCF"));
        assert!(!ROSETTA_BINFMT_RULE.contains('\0'));
    }

    #[test]
    fn renders_etc_hosts_preserving_custom_entries() {
        let existing = "127.0.0.1 oldhost\n10.0.0.5 api.internal\n";
        let rendered = render_etc_hosts(Some(existing), "sbx-demo");
        assert!(rendered.contains("127.0.0.1 localhost sbx-demo\n"));
        assert!(rendered.contains("10.0.0.5 api.internal\n"));
        assert!(rendered.contains("::1 localhost ip6-localhost ip6-loopback\n"));
        assert!(!rendered.contains("oldhost"));
    }

    #[test]
    fn replaces_stale_resolv_conf_symlink_with_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let resolv = dir.path().join("resolv.conf");
        std::os::unix::fs::symlink("/run/systemd/resolve/stub-resolv.conf", &resolv).unwrap();

        write_resolv_conf(&resolv, "192.168.64.254").unwrap();
        let meta = std::fs::symlink_metadata(&resolv).unwrap();
        assert!(meta.file_type().is_file());
        assert!(!meta.file_type().is_symlink());
        assert_eq!(
            std::fs::read_to_string(&resolv).unwrap(),
            "nameserver 192.168.64.254\n"
        );
    }

    #[test]
    fn writes_etc_hosts_replacing_stale_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let hosts = dir.path().join("hosts");
        std::os::unix::fs::symlink("/nonexistent/hosts", &hosts).unwrap();

        write_etc_hosts(&hosts, "sbx-1").unwrap();
        let meta = std::fs::symlink_metadata(&hosts).unwrap();
        assert!(meta.file_type().is_file());
        let body = std::fs::read_to_string(&hosts).unwrap();
        assert!(body.contains("127.0.0.1 localhost sbx-1\n"));
    }
}
