import assert from "node:assert/strict";
import { spawn, type ChildProcessByStdio } from "node:child_process";
import { once } from "node:events";
import { existsSync, readFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Readable } from "node:stream";
import {
  createUnixSocketFetch,
  DEFAULT_UDS_SYNTHETIC_ORIGIN,
} from "../../src/uds-transport.ts";

const ANSI_PATTERN = /\u001b\[[0-9;]*m/g;
const DAEMON_READY_PATTERN =
  /guest-sandbox daemon listening http_addr=([^\s]+)/;
const REPO_ROOT = path.resolve(import.meta.dirname, "../../../..");
const DAEMON_BINARY_NAME =
  process.platform === "win32"
    ? "guest-sandbox-daemon.exe"
    : "guest-sandbox-daemon";

export interface RunningDaemon {
  url: string;
  endpoint: string;
  socketPath: string | undefined;
  token: string | undefined;
  runtimeConfigPath: string;
  stop(): Promise<void>;
}

interface ReadyInfo {
  url: string;
  socketPath: string | undefined;
  token: string | undefined;
}

let cachedBuiltDaemonBinary: string | undefined;
let daemonBuildPromise: Promise<string> | undefined;

export async function startDaemonWithFreePorts({
  tempRoot,
  env = {},
  tcp = process.platform === "win32",
  attempts = 5,
}: {
  tempRoot: string;
  env?: Record<string, string | undefined>;
  tcp?: boolean;
  attempts?: number;
}): Promise<{ daemon: RunningDaemon }> {
  let lastError: unknown;
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    try {
      const daemon = await startDaemon({ tempRoot, env, tcp });
      return { daemon };
    } catch (error) {
      lastError = error;
      if (!isAddressInUseError(error)) throw error;
    }
  }
  const message =
    lastError instanceof Error ? lastError.message : "unknown error";
  throw new Error(`daemon did not start after retries: ${message}`);
}

export function isCompatExplicitlyRequested(envName: string): boolean {
  return (
    Boolean(process.env.GUEST_SANDBOX_DAEMON_BINARY) ||
    process.env[envName] === "1" ||
    process.env.npm_lifecycle_event === "test:compat"
  );
}

export async function daemonCompatSkipReason(
  envName: string,
): Promise<string | false> {
  // Never silently skip when compat tests are explicitly requested (e.g. CI or `pnpm test:compat`)
  // or when an explicit daemon binary path is configured.
  if (isCompatExplicitlyRequested(envName)) {
    return false;
  }
  // In plain `pnpm test`, run automatically whenever a prebuilt daemon binary already exists
  // on disk without invoking `cargo` (which could trigger a cold compile or rustup download in
  // pure-TypeScript CI jobs).
  if (findPrebuiltDaemonBinary()) {
    return false;
  }
  return "guest-sandbox-daemon not built; run 'cargo build -p guest-sandbox-daemon' or 'pnpm test:compat'";
}

export async function startDaemon({
  tempRoot,
  env = {},
  tcp = false,
}: {
  tempRoot: string;
  env?: Record<string, string | undefined>;
  tcp?: boolean;
}): Promise<RunningDaemon> {
  const daemonBinary = await daemonBinaryPath();
  const instanceDir = path.join(tempRoot, "instance");
  const args = ["--instance-dir", instanceDir, "--in-memory"];
  if (tcp) {
    args.push("--tcp");
  }
  const child = spawn(daemonBinary, args, {
    cwd: REPO_ROOT,
    env: {
      ...process.env,
      ...env,
      RUST_LOG: "guest_sandbox_daemon=info",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stopping = false;
  let output = "";
  let settled = false;

  const ready = new Promise<ReadyInfo>((resolve, reject) => {
    const timeout = setTimeout(() => {
      if (!settled) {
        settled = true;
        reject(new Error(`daemon did not report readiness:\n${output}`));
      }
    }, 60_000);

    const onData = (chunk: Buffer | string) => {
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

  let readyInfo: ReadyInfo;
  try {
    readyInfo = await ready;
    await waitForHealth(readyInfo.url, readyInfo.socketPath, readyInfo.token);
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
    socketPath: readyInfo.socketPath,
    token: readyInfo.token,
    runtimeConfigPath: path.join(instanceDir, "runtime.json"),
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

function parseReadyEvent(output: string): ReadyInfo | undefined {
  for (const line of output.split(/\r?\n/)) {
    try {
      const event = JSON.parse(line) as Record<string, unknown>;
      if (event?.event === "guest-sandbox-daemon-ready") {
        const rawUrl = event.endpoint ?? event.http_base_url;
        const socketPath =
          typeof event.socket === "string" ? event.socket : undefined;
        if (typeof rawUrl === "string" || socketPath !== undefined) {
          let token = typeof event.token === "string" ? event.token : undefined;
          if (!token && typeof event.config === "string") {
            const config = JSON.parse(
              readFileSync(event.config, "utf8"),
            ) as Record<string, unknown>;
            if (typeof config?.token === "string") {
              token = config.token;
            }
          }
          return {
            url:
              typeof rawUrl === "string"
                ? rawUrl
                : DEFAULT_UDS_SYNTHETIC_ORIGIN,
            socketPath,
            token,
          };
        }
      }
    } catch {
      // Non-JSON log lines are expected while waiting for daemon readiness.
    }
  }

  const match = output.match(DAEMON_READY_PATTERN);
  if (match?.[1]) {
    return {
      url: `http://${match[1]}`,
      socketPath: undefined,
      token: undefined,
    };
  }

  return undefined;
}

async function waitForHealth(
  endpoint: string,
  socketPath: string | undefined,
  token: string | undefined,
): Promise<void> {
  const started = Date.now();
  const headers = token ? { authorization: `Bearer ${token}` } : undefined;
  const fetchImpl =
    socketPath !== undefined && process.platform !== "win32"
      ? createUnixSocketFetch(socketPath)
      : fetch;
  while (Date.now() - started < 30_000) {
    try {
      const response = await fetchImpl(
        `${endpoint}/health`,
        headers ? { headers } : undefined,
      );
      if (response.ok) return;
    } catch {
      // Keep polling until the daemon begins serving `/health`.
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error("daemon health endpoint did not become ready");
}

async function stopChild(
  child: ChildProcessByStdio<null, Readable, Readable>,
  output: () => string,
  isStopping: () => boolean,
  setStopping: (value: boolean) => void,
): Promise<void> {
  if (child.exitCode !== null || isStopping()) return;
  setStopping(true);
  child.kill("SIGINT");
  let code: number | null;
  let signal: NodeJS.Signals | null;
  try {
    [code, signal] = (await onceWithTimeout(child, "exit", 10_000)) as [
      number | null,
      NodeJS.Signals | null,
    ];
  } catch {
    child.kill("SIGKILL");
    [code, signal] = (await onceWithTimeout(child, "exit", 10_000)) as [
      number | null,
      NodeJS.Signals | null,
    ];
  }
  assert.equal(
    signal,
    null,
    `daemon should exit cleanly, code=${code} output=${output()}`,
  );
  assert.equal(code, 0, `daemon should exit cleanly, output=${output()}`);
}

async function onceWithTimeout(
  emitter: ChildProcessByStdio<null, Readable, Readable>,
  event: string,
  timeoutMs: number,
): Promise<unknown[]> {
  let timeout: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      once(emitter, event),
      new Promise<never>((_, reject) => {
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

async function daemonBinaryPath(): Promise<string> {
  if (process.env.GUEST_SANDBOX_DAEMON_BINARY) {
    const explicit = process.env.GUEST_SANDBOX_DAEMON_BINARY;
    if (!existsSync(explicit)) {
      throw new Error(
        `GUEST_SANDBOX_DAEMON_BINARY does not exist: ${explicit}`,
      );
    }
    return explicit;
  }

  // When compat mode was explicitly requested without a pre-supplied binary,
  // build via cargo so tests always run against freshly compiled Rust code.
  if (
    process.env.GUEST_SANDBOX_RUN_SDK_FACADE_COMPAT === "1" ||
    process.env.npm_lifecycle_event === "test:compat"
  ) {
    return buildDaemonBinary();
  }

  const prebuilt = findPrebuiltDaemonBinary();
  if (prebuilt) {
    return prebuilt;
  }
  return buildDaemonBinary();
}

function findPrebuiltDaemonBinary(): string | undefined {
  for (const targetDir of candidateCargoTargetDirs()) {
    const candidate = path.join(targetDir, "debug", DAEMON_BINARY_NAME);
    if (existsSync(candidate)) {
      return candidate;
    }
  }
  return undefined;
}

function candidateCargoTargetDirs(): string[] {
  const dirs: string[] = [];
  if (process.env.CARGO_TARGET_DIR) {
    dirs.push(path.resolve(REPO_ROOT, process.env.CARGO_TARGET_DIR));
  }
  for (const configPath of candidateCargoConfigPaths()) {
    const configured = readCargoTargetDir(configPath);
    if (configured) {
      dirs.push(configured);
    }
  }
  dirs.push(path.join(REPO_ROOT, "target"));
  return [...new Set(dirs)];
}

function candidateCargoConfigPaths(): string[] {
  const cargoHome = process.env.CARGO_HOME || path.join(os.homedir(), ".cargo");
  return [
    path.join(REPO_ROOT, ".cargo", "config.toml"),
    path.join(REPO_ROOT, ".cargo", "config"),
    path.join(cargoHome, "config.toml"),
    path.join(cargoHome, "config"),
  ];
}

function readCargoTargetDir(configPath: string): string | undefined {
  if (!existsSync(configPath)) return undefined;
  try {
    const contents = readFileSync(configPath, "utf8");
    let section = "";
    let raw: string | undefined;
    for (const line of contents.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const headerMatch = trimmed.match(/^\[([^\]]+)\]$/);
      if (headerMatch?.[1]) {
        section = headerMatch[1].trim();
        continue;
      }
      if (section === "build" || section === "") {
        const keyPattern =
          section === "build"
            ? /^target-dir\s*=\s*(?:"([^"]+)"|'([^']+)')\s*(?:#.*)?$/
            : /^build\.target-dir\s*=\s*(?:"([^"]+)"|'([^']+)')\s*(?:#.*)?$/;
        const kvMatch = trimmed.match(keyPattern);
        if (kvMatch) {
          raw = kvMatch[1] ?? kvMatch[2];
          break;
        }
      }
    }
    if (!raw) return undefined;
    if (raw.startsWith("~/")) {
      return path.join(os.homedir(), raw.slice(2));
    }
    return path.isAbsolute(raw)
      ? raw
      : path.resolve(path.dirname(configPath), "..", raw);
  } catch {
    return undefined;
  }
}

async function buildDaemonBinary(): Promise<string> {
  if (cachedBuiltDaemonBinary) return cachedBuiltDaemonBinary;
  if (!daemonBuildPromise) {
    daemonBuildPromise = new Promise<string>((resolve, reject) => {
      const child = spawn(
        "cargo",
        [
          "build",
          "-p",
          "guest-sandbox-daemon",
          "--message-format=json-render-diagnostics",
        ],
        {
          cwd: REPO_ROOT,
          stdio: ["ignore", "pipe", "inherit"],
        },
      );
      let stdout = "";
      child.stdout.on("data", (chunk: Buffer | string) => {
        stdout += String(chunk);
      });
      child.on("error", reject);
      child.on("exit", (code) => {
        if (code !== 0) {
          reject(
            new Error(
              `cargo build -p guest-sandbox-daemon exited with ${code}`,
            ),
          );
          return;
        }
        for (const line of stdout.split(/\r?\n/)) {
          if (!line.trim()) continue;
          try {
            const message = JSON.parse(line) as {
              reason?: string;
              target?: { name?: string; kind?: string[] };
              executable?: string;
            };
            if (
              message?.reason === "compiler-artifact" &&
              message?.target?.name === "guest-sandbox-daemon" &&
              Array.isArray(message?.target?.kind) &&
              message.target.kind.includes("bin") &&
              typeof message?.executable === "string"
            ) {
              cachedBuiltDaemonBinary = message.executable;
              resolve(message.executable);
              return;
            }
          } catch {
            // Ignore non-JSON lines if any.
          }
        }
        const fallback = findPrebuiltDaemonBinary();
        if (fallback) {
          cachedBuiltDaemonBinary = fallback;
          resolve(fallback);
          return;
        }
        reject(
          new Error(
            "cargo build -p guest-sandbox-daemon succeeded but no executable path was reported",
          ),
        );
      });
    }).finally(() => {
      daemonBuildPromise = undefined;
    });
  }
  return daemonBuildPromise;
}

function isAddressInUseError(error: unknown): boolean {
  return (
    error instanceof Error &&
    /address already in use|addrinuse|os error 48|os error 98/i.test(
      error.message,
    )
  );
}

function stripAnsi(value: string): string {
  return value.replace(ANSI_PATTERN, "");
}
