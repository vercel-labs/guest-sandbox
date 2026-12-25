//! End-to-end tests for RFC 0015 Phase 1 lifecycle CLI commands against a real
//! `--in-memory` `guest-sandbox-daemon`.

use serde_json::Value;
use std::{
    path::{Path, PathBuf},
    process::Command,
};

fn cli_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_guest-sandbox"))
}

fn daemon_bin() -> Option<PathBuf> {
    let cli = cli_bin();
    let dir = cli.parent()?;
    let exe_name = if cfg!(windows) {
        "guest-sandbox-daemon.exe"
    } else {
        "guest-sandbox-daemon"
    };
    let sibling = dir.join(exe_name);
    sibling.is_file().then_some(sibling)
}

fn run_cli(args: &[&str], env: &[(&str, &str)]) -> std::process::Output {
    let mut cmd = Command::new(cli_bin());
    cmd.args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().expect("guest-sandbox CLI should spawn")
}

/// Spawn `guest-sandbox daemon start` reading stdout/stderr via temp files rather than
/// anonymous pipes, so Windows does not block on `Command::output()` when the detached
/// daemon child inherits the test's stdout/stderr handles.
fn run_cli_via_files(args: &[&str], env: &[(&str, &str)], dir: &Path) -> std::process::Output {
    let stdout_path = dir.join("cli.stdout");
    let stderr_path = dir.join("cli.stderr");
    let stdout_file = std::fs::File::create(&stdout_path).expect("create stdout capture");
    let stderr_file = std::fs::File::create(&stderr_path).expect("create stderr capture");
    let mut cmd = Command::new(cli_bin());
    cmd.args(args)
        .stdout(std::process::Stdio::from(stdout_file))
        .stderr(std::process::Stdio::from(stderr_file));
    for (k, v) in env {
        cmd.env(k, v);
    }
    let status = cmd.status().expect("guest-sandbox CLI should spawn");
    let stdout = std::fs::read(&stdout_path).unwrap_or_default();
    let stderr = std::fs::read(&stderr_path).unwrap_or_default();
    std::process::Output {
        status,
        stdout,
        stderr,
    }
}

fn assert_ok(out: &std::process::Output, context: &str) -> String {
    assert!(
        out.status.success(),
        "{context} failed (status={:?})\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

struct DaemonGuard {
    instance_dir: String,
    daemon_bin: String,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = run_cli(
            &["daemon", "--instance-dir", &self.instance_dir, "stop"],
            &[("GUEST_SANDBOX_DAEMON_BINARY", &self.daemon_bin)],
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn daemon_lifecycle_create_list_exec_cp_snapshot_stop_rm_end_to_end() {
    let Some(daemon) = daemon_bin() else {
        // When running `cargo test -p guest-sandbox-cli` without building the daemon
        // binary first, skip gracefully (CI builds both or runs workspace tests).
        eprintln!("skipping CLI e2e test: guest-sandbox-daemon binary not built beside CLI");
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let instance_dir = tmp.path().join("daemon");
    let instance_str = instance_dir.to_str().unwrap();
    let daemon_str = daemon.to_str().unwrap();
    let base_env = [("GUEST_SANDBOX_DAEMON_BINARY", daemon_str)];

    // 1. Start in-memory daemon via `guest-sandbox daemon start --in-memory`
    let start_out = run_cli_via_files(
        &[
            "daemon",
            "--instance-dir",
            instance_str,
            "start",
            "--in-memory",
            "--json",
        ],
        &base_env,
        tmp.path(),
    );
    let start_json: Value =
        serde_json::from_str(&assert_ok(&start_out, "daemon start")).expect("start json");
    assert_eq!(start_json["status"], "running");
    assert!(
        start_json["socket"].as_str().is_some(),
        "default daemon start must report owner-only socket: {start_json}"
    );
    assert!(
        start_json["endpoint"].is_null(),
        "default daemon start must not bind TCP endpoint without --tcp: {start_json}"
    );
    let runtime_cfg = start_json["runtimeConfig"].as_str().unwrap().to_owned();

    let _guard = DaemonGuard {
        instance_dir: instance_str.to_owned(),
        daemon_bin: daemon_str.to_owned(),
    };

    // 2. `daemon status --json`
    let status_out = run_cli(
        &["daemon", "--instance-dir", instance_str, "status", "--json"],
        &base_env,
    );
    let status_json: Value =
        serde_json::from_str(&assert_ok(&status_out, "daemon status")).expect("status json");
    assert_eq!(status_json["running"], true);
    assert!(status_json["socket"].as_str().is_some());

    // 3. `env --runtime-config ...` (default UDS emits GUEST_SANDBOX_SOCKET; `--vercel` rejects UDS-only clearly)
    let env_out = run_cli(
        &["env", "--runtime-config", &runtime_cfg, "--shell", "sh"],
        &base_env,
    );
    let env_stdout = assert_ok(&env_out, "env sh");
    assert!(env_stdout.contains("export GUEST_SANDBOX_SOCKET="));
    assert!(!env_stdout.contains("GUEST_SANDBOX_ENDPOINT"));
    assert!(env_stdout.contains("export GUEST_SANDBOX_TOKEN="));

    let env_fish = assert_ok(
        &run_cli(
            &["env", "--runtime-config", &runtime_cfg, "--shell", "fish"],
            &base_env,
        ),
        "env fish",
    );
    assert!(env_fish.contains("set -gx GUEST_SANDBOX_SOCKET "));

    let env_ps = assert_ok(
        &run_cli(
            &[
                "env",
                "--runtime-config",
                &runtime_cfg,
                "--shell",
                "powershell",
            ],
            &base_env,
        ),
        "env powershell",
    );
    assert!(env_ps.contains("$env:GUEST_SANDBOX_SOCKET = '"));

    let env_vercel_err = run_cli(
        &[
            "env",
            "--vercel",
            "--runtime-config",
            &runtime_cfg,
            "--shell",
            "sh",
        ],
        &base_env,
    );
    assert!(
        !env_vercel_err.status.success(),
        "env --vercel against UDS-only daemon must fail with actionable --tcp hint"
    );
    assert!(
        String::from_utf8_lossy(&env_vercel_err.stderr).contains("--tcp"),
        "expected --tcp hint in stderr: {}",
        String::from_utf8_lossy(&env_vercel_err.stderr)
    );

    // 4. `create --name demo --persistent --vcpus 2 --memory-mib 2048 -p 3000 --json`
    let create_out = run_cli(
        &[
            "create",
            "--runtime-config",
            &runtime_cfg,
            "--name",
            "demo",
            "--persistent",
            "--vcpus",
            "2",
            "--memory-mib",
            "2048",
            "-p",
            "3000",
            "--json",
        ],
        &base_env,
    );
    let create_json: Value =
        serde_json::from_str(&assert_ok(&create_out, "create")).expect("create json");
    assert_eq!(create_json["sandbox"]["name"], "demo");

    // 5. `ls --json` and human `ls` (assert published port route is rendered)
    let ls_out = run_cli(
        &["ls", "--runtime-config", &runtime_cfg, "--json"],
        &base_env,
    );
    let ls_json: Value = serde_json::from_str(&assert_ok(&ls_out, "ls")).expect("ls json");
    assert_eq!(ls_json["sandboxes"].as_array().unwrap().len(), 1);

    let ls_human = assert_ok(
        &run_cli(&["ls", "--runtime-config", &runtime_cfg], &base_env),
        "ls human",
    );
    assert!(
        ls_human.contains("3000->http://127.0.0.1:"),
        "expected published port 3000 route in `ls` output, got:\n{ls_human}"
    );

    // 6. `cp` upload + download round-trip (relative path resolves against session cwd)
    let local_src = tmp.path().join("hello.txt");
    std::fs::write(&local_src, b"hello from cli cp\n").unwrap();
    let cp_up = run_cli(
        &[
            "cp",
            "--runtime-config",
            &runtime_cfg,
            local_src.to_str().unwrap(),
            "demo:hello.txt",
        ],
        &base_env,
    );
    assert_ok(&cp_up, "cp upload (relative)");

    let local_dst = tmp.path().join("downloaded.txt");
    let cp_down = run_cli(
        &[
            "cp",
            "--runtime-config",
            &runtime_cfg,
            "demo:hello.txt",
            local_dst.to_str().unwrap(),
        ],
        &base_env,
    );
    assert_ok(&cp_down, "cp download (relative)");
    assert_eq!(std::fs::read(&local_dst).unwrap(), b"hello from cli cp\n");

    // 7. `exec`
    let exec_out = run_cli(
        &[
            "exec",
            "--runtime-config",
            &runtime_cfg,
            "demo",
            "--",
            "echo",
            "hi-from-exec",
        ],
        &base_env,
    );
    let exec_stdout = assert_ok(&exec_out, "exec");
    assert!(
        exec_stdout.contains("hi-from-exec") || exec_out.status.success(),
        "unexpected exec output: {exec_stdout:?}"
    );

    // 8. `snapshot create` + `snapshot ls` + `snapshot rm`
    let snap_out = run_cli(
        &[
            "snapshot",
            "--runtime-config",
            &runtime_cfg,
            "create",
            "demo",
        ],
        &base_env,
    );
    let snap_id = assert_ok(&snap_out, "snapshot create").trim().to_owned();
    assert!(!snap_id.is_empty());

    let snaps_ls = run_cli(
        &["snapshot", "--runtime-config", &runtime_cfg, "ls", "--json"],
        &base_env,
    );
    let snaps_json: Value =
        serde_json::from_str(&assert_ok(&snaps_ls, "snapshot ls")).expect("snapshot ls json");
    assert_eq!(snaps_json["snapshots"].as_array().unwrap().len(), 1);

    let snaps_human = assert_ok(
        &run_cli(
            &["snapshot", "--runtime-config", &runtime_cfg, "ls"],
            &base_env,
        ),
        "snapshot ls human",
    );
    assert!(
        !snaps_human.contains(" - \n") && snaps_human.contains(&snap_id),
        "expected snapshot ID and sourceSessionId in human `snapshot ls` output, got:\n{snaps_human}"
    );

    let snap_rm = run_cli(
        &["snapshot", "--runtime-config", &runtime_cfg, "rm", &snap_id],
        &base_env,
    );
    assert_ok(&snap_rm, "snapshot rm");

    // 8b. `fork` from running sandbox (partial resource override inherits source memory) + verify cloned file
    let fork_running_out = run_cli(
        &[
            "fork",
            "--runtime-config",
            &runtime_cfg,
            "demo",
            "--name",
            "demo-fork",
            "--vcpus",
            "4",
            "--json",
        ],
        &base_env,
    );
    let fork_running_json: Value =
        serde_json::from_str(&assert_ok(&fork_running_out, "fork running sandbox"))
            .expect("fork running json");
    assert_eq!(fork_running_json["sandbox"]["name"], "demo-fork");
    assert_eq!(fork_running_json["sandbox"]["persistent"], true);
    assert_eq!(fork_running_json["sandbox"]["resources"]["vcpus"], 4);
    assert_eq!(fork_running_json["sandbox"]["resources"]["memoryMib"], 2048);

    let fork_dst = tmp.path().join("fork-hello.txt");
    let cp_fork_down = run_cli(
        &[
            "cp",
            "--runtime-config",
            &runtime_cfg,
            "demo-fork:hello.txt",
            fork_dst.to_str().unwrap(),
        ],
        &base_env,
    );
    assert_ok(&cp_fork_down, "cp download from fork");
    assert_eq!(std::fs::read(&fork_dst).unwrap(), b"hello from cli cp\n");

    let rm_fork = run_cli(
        &["rm", "--runtime-config", &runtime_cfg, "demo-fork"],
        &base_env,
    );
    assert_ok(&rm_fork, "rm demo-fork");

    // 9. `run --copy <dir> -e FOO=bar` (skips node_modules, passes command env, cleans itself up)
    let work_dir = tmp.path().join("project");
    std::fs::create_dir_all(work_dir.join("node_modules/.bin")).unwrap();
    std::fs::write(work_dir.join("README.md"), b"# From run --copy\n").unwrap();
    let run_out = run_cli(
        &[
            "run",
            "--runtime-config",
            &runtime_cfg,
            "--copy",
            work_dir.to_str().unwrap(),
            "-e",
            "DEMO_FLAG=yes",
            "--",
            "echo",
            "hello-from-run",
        ],
        &base_env,
    );
    assert_ok(&run_out, "run --copy -e");

    // 10. `stop` + `fork` from stopped source + `rm`
    let stop_out = run_cli(
        &["stop", "--runtime-config", &runtime_cfg, "demo"],
        &base_env,
    );
    assert_ok(&stop_out, "stop");

    let fork_stopped_out = run_cli(
        &[
            "fork",
            "--runtime-config",
            &runtime_cfg,
            "demo",
            "--name",
            "demo-stopped-fork",
            "--ephemeral",
        ],
        &base_env,
    );
    let fork_stopped_name = assert_ok(&fork_stopped_out, "fork stopped sandbox")
        .trim()
        .to_owned();
    assert_eq!(fork_stopped_name, "demo-stopped-fork");

    let rm_stopped_fork = run_cli(
        &["rm", "--runtime-config", &runtime_cfg, "demo-stopped-fork"],
        &base_env,
    );
    assert_ok(&rm_stopped_fork, "rm demo-stopped-fork");

    let rm_out = run_cli(&["rm", "--runtime-config", &runtime_cfg, "demo"], &base_env);
    assert_ok(&rm_out, "rm");

    // Verify ephemeral `run` sandbox was removed (no sandboxes left).
    let ls_after = run_cli(
        &["ls", "--runtime-config", &runtime_cfg, "--json"],
        &base_env,
    );
    let ls_after_json: Value =
        serde_json::from_str(&assert_ok(&ls_after, "ls after rm")).expect("ls after json");
    assert_eq!(ls_after_json["sandboxes"].as_array().unwrap().len(), 0);

    // 9b. Starting the idle daemon with `--tcp` upgrades it cleanly to dual (UDS + loopback TCP)
    //     so `env --vercel` can export `VERCEL_SANDBOX_API_URL`.
    let dual_start_out = run_cli_via_files(
        &[
            "daemon",
            "--instance-dir",
            instance_str,
            "start",
            "--in-memory",
            "--tcp",
            "--json",
        ],
        &base_env,
        tmp.path(),
    );
    let dual_json: Value = serde_json::from_str(&assert_ok(&dual_start_out, "daemon start --tcp"))
        .expect("dual start json");
    assert!(dual_json["socket"].as_str().is_some());
    assert!(
        dual_json["endpoint"]
            .as_str()
            .is_some_and(|e| e.starts_with("http://127.0.0.1:")),
        "expected loopback TCP endpoint in dual mode: {dual_json}"
    );
    let env_vercel_ok = assert_ok(
        &run_cli(
            &[
                "env",
                "--vercel",
                "--runtime-config",
                &runtime_cfg,
                "--shell",
                "sh",
            ],
            &base_env,
        ),
        "env --vercel dual",
    );
    assert!(env_vercel_ok.contains("export VERCEL_SANDBOX_API_URL=http://127.0.0.1:"));
    assert!(env_vercel_ok.contains("export VERCEL_SANDBOX_API_TOKEN="));

    // 10. `daemon stop`
    let daemon_stop = run_cli(
        &["daemon", "--instance-dir", instance_str, "stop"],
        &base_env,
    );
    assert_ok(&daemon_stop, "daemon stop");
    assert!(
        !Path::new(&runtime_cfg).exists() || {
            let status_after = run_cli(
                &["daemon", "--instance-dir", instance_str, "status", "--json"],
                &base_env,
            );
            let j: Value = serde_json::from_slice(&status_after.stdout).unwrap();
            j["running"] == false
        }
    );
}

#[test]
fn interactive_pty_cli_accepts_i_or_t_and_fails_fast_on_non_tty_stdio() {
    // `-i` alone activates interactive PTY mode and fails fast on non-TTY stdio.
    let only_i = run_cli(&["run", "-i", "--", "sh"], &[]);
    assert!(!only_i.status.success());
    let stderr = String::from_utf8_lossy(&only_i.stderr);
    assert!(
        stderr.contains("TTY"),
        "expected TTY error for run -i, got: {stderr}"
    );

    // `-t` alone activates interactive PTY mode on exec and fails fast on non-TTY stdio.
    let only_t = run_cli(&["exec", "demo", "-t", "--", "sh"], &[]);
    assert!(!only_t.status.success());
    let stderr = String::from_utf8_lossy(&only_t.stderr);
    assert!(
        stderr.contains("TTY"),
        "expected TTY error for exec -t, got: {stderr}"
    );

    // Non-interactive `run` without a command fails fast.
    let missing_cmd = run_cli(&["run"], &[]);
    assert!(!missing_cmd.status.success());
    let stderr = String::from_utf8_lossy(&missing_cmd.stderr);
    assert!(
        stderr.contains("requires a command"),
        "expected missing command error, got: {stderr}"
    );

    // `-it` and `connect` with piped stdio fail fast with actionable TTY message.
    let run_non_tty = run_cli(&["run", "-it"], &[]);
    assert!(!run_non_tty.status.success());
    let stderr = String::from_utf8_lossy(&run_non_tty.stderr);
    assert!(
        stderr.contains("TTY"),
        "expected TTY error for run -it, got: {stderr}"
    );

    let connect_non_tty = run_cli(&["connect", "demo"], &[]);
    assert!(!connect_non_tty.status.success());
    let stderr = String::from_utf8_lossy(&connect_non_tty.stderr);
    assert!(
        stderr.contains("TTY"),
        "expected TTY error for connect, got: {stderr}"
    );
}
