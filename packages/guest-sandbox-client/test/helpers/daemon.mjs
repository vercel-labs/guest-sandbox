import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import path from "node:path";

const ANSI_PATTERN = /\u001b\[[0-9;]*m/g;
const DAEMON_READY_PATTERN =
  /guest-sandbox daemon listening http_addr=([^\s]+)/;

let cachedDaemonBinary;
let daemonBuilt = false;
let daemonBuildPromise;

export async function startDaemonWithFreePorts({
  tempRoot,
  env = {},
  attempts = 5,
}) {
  let lastError;
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    try {
      const daemon = await startDaemon({ tempRoot, env });
      return { daemon };
    } catch (error) {
      lastError = error;
      if (!isAddressInUseError(error)) throw error;
    }
  }
  throw new Error(
    `daemon did not start after retries: ${lastError?.message ?? "unknown error"}`,
  );
}

export async function daemonCompatSkipReason(envName) {
  if (process.env[envName] !== "1") {
    return `set ${envName}=1 to run`;
  }
  if (process.env.GUEST_SANDBOX_DAEMON_BINARY) return false;
  if (await commandExists("cargo")) return false;
  return "requires cargo or GUEST_SANDBOX_DAEMON_BINARY";
}

export async function startDaemon({ tempRoot, env = {} }) {
  const daemonBinary = await daemonBinaryPath();
  const instanceDir = path.join(tempRoot, "instance");
  const child = spawn(
    daemonBinary,
    ["--instance-dir", instanceDir, "--in-memory"],
    {
      cwd: path.resolve(import.meta.dirname, "../../../.."),
      env: {
        ...process.env,
        ...env,
        RUST_LOG: "guest_sandbox_daemon=info",
      },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  let stopping = false;
  let output = "";
  let settled = false;

  const ready = new Promise((resolve, reject) => {
    const timeout = setTimeout(() => {
      if (!settled) {
        settled = true;
        reject(new Error(`daemon did not report readiness:\n${output}`));
      }
    }, 60_000);

    const onData = (chunk) => {
      output += stripAnsi(String(chunk));
      const readyInfo = parseReadyEvent(output);
      if (readyInfo && !settled) {
        settled = true;
        clearTimeout(timeout);
        resolve(readyInfo);
      }
    };

    child.stdout.on("data", onData);
    child.stderr.on("data", onData);
    child.on("error", (error) => {
      if (!settled) {
        settled = true;
        clearTimeout(timeout);
        reject(error);
      }
    });
    child.on("exit", (code, signal) => {
      if (!settled) {
        settled = true;
        clearTimeout(timeout);
        reject(
          new Error(
            `daemon exited before readiness: code=${code} signal=${signal}\n${output}`,
          ),
        );
      }
    });
  });

  let readyInfo;
  try {
    readyInfo = await ready;
    await waitForHealth(readyInfo.url, readyInfo.token);
  } catch (error) {
    await stopChild(
      child,
      () => output,
      () => stopping,
      (value) => {
        stopping = value;
      },
    );
    throw error;
  }

  return {
    url: readyInfo.url,
    endpoint: readyInfo.url,
    token: readyInfo.token,
    async stop() {
      await stopChild(
        child,
        () => output,
        () => stopping,
        (value) => {
          stopping = value;
        },
      );
    },
  };
}

function parseReadyEvent(output) {
  for (const line of output.split(/\r?\n/)) {
    try {
      const event = JSON.parse(line);
      if (event?.event === "guest-sandbox-daemon-ready") {
        const url = event.endpoint ?? event.http_base_url;
        if (typeof url === "string") {
          let token = typeof event.token === "string" ? event.token : undefined;
          if (!token && typeof event.config === "string") {
            const config = JSON.parse(readFileSync(event.config, "utf8"));
            if (typeof config?.token === "string") {
              token = config.token;
            }
          }
          return {
            url,
            token,
          };
        }
      }
    } catch {
      // Non-JSON log lines are expected while waiting for daemon readiness.
    }
  }

  const match = output.match(DAEMON_READY_PATTERN);
  if (match) return { url: `http://${match[1]}`, token: undefined };

  return undefined;
}

async function waitForHealth(endpoint, token) {
  const started = Date.now();
  const headers = token ? { authorization: `Bearer ${token}` } : undefined;
  while (Date.now() - started < 30_000) {
    try {
      const response = await fetch(`${endpoint}/health`, { headers });
      if (response.ok) return;
    } catch {
      // Keep polling until the daemon begins serving `/health`.
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error("daemon health endpoint did not become ready");
}

async function stopChild(child, output, isStopping, setStopping) {
  if (child.exitCode !== null || isStopping()) return;
  setStopping(true);
  child.kill("SIGINT");
  let code;
  let signal;
  try {
    [code, signal] = await onceWithTimeout(child, "exit", 10_000);
  } catch {
    child.kill("SIGKILL");
    [code, signal] = await onceWithTimeout(child, "exit", 10_000);
  }
  assert.equal(
    signal,
    null,
    `daemon should exit cleanly, code=${code} output=${output()}`,
  );
  assert.equal(code, 0, `daemon should exit cleanly, output=${output()}`);
}

async function onceWithTimeout(emitter, event, timeoutMs) {
  let timeout;
  try {
    return await Promise.race([
      once(emitter, event),
      new Promise((_, reject) => {
        timeout = setTimeout(
          () => reject(new Error(`${event} timed out`)),
          timeoutMs,
        );
      }),
    ]);
  } finally {
    clearTimeout(timeout);
  }
}

async function daemonBinaryPath() {
  if (process.env.GUEST_SANDBOX_DAEMON_BINARY) {
    return process.env.GUEST_SANDBOX_DAEMON_BINARY;
  }
  if (cachedDaemonBinary) return cachedDaemonBinary;
  await buildDaemonBinary();
  const targetDir =
    process.env.CARGO_TARGET_DIR ||
    path.resolve(import.meta.dirname, "../../../../target");
  cachedDaemonBinary = path.join(targetDir, "debug", "guest-sandbox-daemon");
  return cachedDaemonBinary;
}

async function buildDaemonBinary() {
  if (daemonBuilt) return;
  if (!daemonBuildPromise) {
    daemonBuildPromise = new Promise((resolve, reject) => {
      const child = spawn("cargo", ["build", "-p", "guest-sandbox-daemon"], {
        cwd: path.resolve(import.meta.dirname, "../../../.."),
        stdio: "inherit",
      });
      child.on("error", reject);
      child.on("exit", (code) => {
        if (code === 0) {
          daemonBuilt = true;
          resolve();
        } else {
          reject(
            new Error(
              `cargo build -p guest-sandbox-daemon exited with ${code}`,
            ),
          );
        }
      });
    }).finally(() => {
      daemonBuildPromise = undefined;
    });
  }
  await daemonBuildPromise;
}

async function commandExists(command) {
  return new Promise((resolve) => {
    const child = spawn(command, ["--version"], { stdio: "ignore" });
    child.on("error", () => resolve(false));
    child.on("exit", (code) => resolve(code === 0));
  });
}

function isAddressInUseError(error) {
  return (
    error instanceof Error &&
    /address already in use|addrinuse|os error 48|os error 98/i.test(
      error.message,
    )
  );
}

function stripAnsi(value) {
  return value.replace(ANSI_PATTERN, "");
}
