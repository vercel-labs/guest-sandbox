import { existsSync, readFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  createUnixSocketFetch,
  DEFAULT_UDS_SYNTHETIC_ORIGIN,
  getUnixSocketPathForFetch,
} from "./uds-transport.ts";

/**
 * Default placeholder team ID supplied for `@vercel/sandbox@5.4.1` custom
 * `baseUrl` connections until upstream makes scope optional alongside `token`.
 */
export const DEFAULT_LOCAL_TEAM_ID = "local";

/**
 * Default placeholder project ID supplied for `@vercel/sandbox@5.4.1` custom
 * `baseUrl` connections until upstream makes scope optional alongside `token`.
 */
export const DEFAULT_LOCAL_PROJECT_ID = "local";

/**
 * Options for discovering a local `guest-sandbox-daemon` Unix domain socket or
 * loopback HTTP endpoint and bearer token.
 */
export interface LocalDaemonConnectionOptions {
  /** Explicit daemon Unix domain socket path (takes precedence over `endpoint`, env, and `runtime.json`). */
  socketPath?: string;
  /** Explicit daemon HTTP base URL (takes precedence over `baseUrl`, env, and `runtime.json`). */
  endpoint?: string;
  /** Alias for `endpoint`, allowing `{ ...localSandboxOptions() }` to pass through directly. */
  baseUrl?: string;
  /** Explicit daemon bearer token (takes precedence over env and `runtime.json`). */
  token?: string;
  /** Explicit path to a daemon `runtime.json` file. */
  runtimeConfigPath?: string;
  /** Override environment variables (defaults to `process.env`). */
  env?: Readonly<Record<string, string | undefined>>;
  /** Override platform used for default `runtime.json` lookup (defaults to `process.platform`). */
  platform?: NodeJS.Platform;
  /** Override home directory used for default `runtime.json` lookup (defaults to `os.homedir()`). */
  homeDir?: string;
}

/**
 * Resolved local daemon connection details.
 *
 * When `socketPath` is set, callers should dial HTTP/1.1 or WebSocket over the
 * owner-only Unix domain socket (for example via {@link createUnixSocketFetch}
 * or {@link localSandboxOptions}) using `endpoint` as the HTTP URL origin.
 */
export interface ResolvedLocalDaemonConnection {
  readonly endpoint: string;
  readonly socketPath?: string;
  readonly token?: string;
  readonly runtimeConfigPath?: string;
}

/**
 * Options accepted by {@link localSandboxOptions}.
 */
export interface LocalSandboxOptionsInput extends LocalDaemonConnectionOptions {
  /** Override the default placeholder team ID (`"local"`). */
  teamId?: string;
  /** Override the default placeholder project ID (`"local"`). */
  projectId?: string;
  /** Optional custom `fetch` implementation forwarded to `@vercel/sandbox`. */
  fetch?: typeof globalThis.fetch;
}

/**
 * Options object directly consumable by official `@vercel/sandbox` (`5.4.1+`)
 * static entrypoints (`Sandbox.create`, `Sandbox.get`, `Sandbox.list`,
 * `Sandbox.fork`, `Snapshot.get`, `Snapshot.list`, etc.).
 */
export interface LocalSandboxSdkOptions {
  baseUrl: string;
  token: string;
  teamId: string;
  projectId: string;
  socketPath?: string;
  fetch?: typeof globalThis.fetch;
}

interface RawRuntimeConfig {
  socket?: unknown;
  endpoint?: unknown;
  token?: unknown;
}

/**
 * Returns the primary default `runtime.json` path for the current platform,
 * respecting `LOCALAPPDATA` / `USERPROFILE` on Windows and `XDG_CACHE_HOME`
 * or `~/.cache/guest-sandbox/daemon/runtime.json` on Unix.
 */
export function defaultRuntimeConfigPath(
  options?: Pick<LocalDaemonConnectionOptions, "env" | "platform" | "homeDir">,
): string {
  const candidates = candidateRuntimeConfigPaths(options);
  return candidates[0]!;
}

/**
 * Resolves a local `guest-sandbox-daemon` Unix domain socket / HTTP endpoint
 * and bearer token using the same precedence as `guest-sandbox` CLI:
 *
 * 1. Explicit `options.socketPath` or `GUEST_SANDBOX_SOCKET`
 * 2. Explicit `options.endpoint` / `options.baseUrl` or `GUEST_SANDBOX_ENDPOINT`
 * 3. Daemon `runtime.json` (`options.runtimeConfigPath`,
 *    `GUEST_SANDBOX_RUNTIME_CONFIG`, `XDG_CACHE_HOME`, or platform cache dir),
 *    preferring `"socket"` over `"endpoint"` when both are present.
 */
export function resolveLocalDaemonConnection(
  options?: LocalDaemonConnectionOptions & { fetch?: typeof globalThis.fetch },
): ResolvedLocalDaemonConnection {
  const env = options?.env ?? process.env;
  const platform = options?.platform ?? process.platform;
  const nodeSupportsAfUnix = platform !== "win32";
  const explicitSocket = nonEmpty(
    options?.socketPath ??
      getUnixSocketPathForFetch(options?.fetch) ??
      env.GUEST_SANDBOX_SOCKET,
  );
  const explicitEndpoint = nonEmpty(
    options?.endpoint ?? options?.baseUrl ?? env.GUEST_SANDBOX_ENDPOINT,
  );
  const explicitToken = nonEmpty(options?.token ?? env.GUEST_SANDBOX_TOKEN);
  const explicitRuntimePath = nonEmpty(
    options?.runtimeConfigPath ?? env.GUEST_SANDBOX_RUNTIME_CONFIG,
  );

  let runtimePath: string | undefined;
  let runtimeConfig:
    | { socket?: string; endpoint?: string; token?: string }
    | undefined;

  if (explicitRuntimePath !== undefined) {
    runtimePath = explicitRuntimePath;
    runtimeConfig = readRuntimeConfigFile(explicitRuntimePath);
  } else if (explicitSocket === undefined && explicitEndpoint === undefined) {
    const candidates = candidateRuntimeConfigPaths(options);
    const existing = candidates.find((candidate) => existsSync(candidate));
    if (existing !== undefined) {
      runtimePath = existing;
      runtimeConfig = readRuntimeConfigFile(existing);
    } else {
      const checked = candidates.join(", ");
      throw new Error(
        `Could not find local guest-sandbox daemon runtime.json (checked: ${checked}). Start the daemon with \`guest-sandbox daemon start\`, pass \`socketPath\`/\`endpoint\`/\`runtimeConfigPath\`, or set GUEST_SANDBOX_SOCKET / GUEST_SANDBOX_ENDPOINT.`,
      );
    }
  }

  const token = explicitToken ?? runtimeConfig?.token;

  // Node.js on Windows (`win32`) maps `http.request({ socketPath })` to Windows
  // Named Pipes rather than Winsock AF_UNIX filesystem sockets, so prefer the
  // loopback HTTP `endpoint` on Windows and report an actionable `--tcp` error
  // when only an AF_UNIX socket path is available.
  if (!nodeSupportsAfUnix) {
    const httpEndpoint = explicitEndpoint ?? runtimeConfig?.endpoint;
    if (httpEndpoint !== undefined) {
      return {
        endpoint: normalizeHttpEndpoint(httpEndpoint),
        ...(token !== undefined ? { token } : {}),
        ...(runtimePath !== undefined
          ? { runtimeConfigPath: runtimePath }
          : {}),
      };
    }
    const winSocket = explicitSocket ?? runtimeConfig?.socket;
    if (winSocket !== undefined) {
      throw new Error(
        `Node.js on Windows cannot connect to Winsock AF_UNIX socket "${winSocket}" via http.request({ socketPath }). Start the daemon with \`guest-sandbox daemon start --tcp\` (or pass an HTTP \`endpoint\` / set GUEST_SANDBOX_ENDPOINT).`,
      );
    }
  }

  if (explicitSocket !== undefined) {
    const endpoint =
      explicitEndpoint !== undefined
        ? normalizeHttpEndpoint(explicitEndpoint)
        : runtimeConfig?.endpoint !== undefined
          ? normalizeHttpEndpoint(runtimeConfig.endpoint)
          : DEFAULT_UDS_SYNTHETIC_ORIGIN;
    return {
      endpoint,
      socketPath: explicitSocket,
      ...(token !== undefined ? { token } : {}),
      ...(runtimePath !== undefined ? { runtimeConfigPath: runtimePath } : {}),
    };
  }

  if (explicitEndpoint !== undefined) {
    return {
      endpoint: normalizeHttpEndpoint(explicitEndpoint),
      ...(token !== undefined ? { token } : {}),
      ...(runtimePath !== undefined ? { runtimeConfigPath: runtimePath } : {}),
    };
  }

  if (runtimeConfig?.socket !== undefined) {
    const endpoint =
      runtimeConfig.endpoint !== undefined
        ? normalizeHttpEndpoint(runtimeConfig.endpoint)
        : DEFAULT_UDS_SYNTHETIC_ORIGIN;
    return {
      endpoint,
      socketPath: runtimeConfig.socket,
      ...(token !== undefined ? { token } : {}),
      ...(runtimePath !== undefined ? { runtimeConfigPath: runtimePath } : {}),
    };
  }

  const rawEndpoint = runtimeConfig?.endpoint;
  if (rawEndpoint === undefined) {
    const source =
      runtimePath !== undefined
        ? `runtime config ${runtimePath}`
        : "options or environment";
    throw new Error(
      `guest-sandbox daemon socket or endpoint is missing in ${source}; expected a non-empty "socket" path or "endpoint" URL.`,
    );
  }

  return {
    endpoint: normalizeHttpEndpoint(rawEndpoint),
    ...(token !== undefined ? { token } : {}),
    ...(runtimePath !== undefined ? { runtimeConfigPath: runtimePath } : {}),
  };
}

/**
 * Discovers the running local `guest-sandbox-daemon` and returns an options
 * object ready to spread into `@vercel/sandbox@5.4.1+` calls such as
 * `Sandbox.create({ ...localSandboxOptions(), image: "vercel/sandbox/node:24" })`.
 *
 * When the daemon exposes an owner-only Unix domain socket (the default),
 * `localSandboxOptions()` automatically attaches a UDS-backed `fetch`
 * implementation so `@vercel/sandbox` and local helpers talk over UDS without
 * requiring a loopback TCP listener.
 */
export function localSandboxOptions(
  options?: LocalSandboxOptionsInput,
): LocalSandboxSdkOptions {
  const resolved = resolveLocalDaemonConnection(options);
  if (resolved.token === undefined) {
    const source =
      resolved.runtimeConfigPath !== undefined
        ? `runtime config ${resolved.runtimeConfigPath}`
        : "options or GUEST_SANDBOX_TOKEN";
    throw new Error(
      `guest-sandbox daemon bearer token is missing in ${source}. Pass \`token\`, set GUEST_SANDBOX_TOKEN, or start the daemon with \`guest-sandbox daemon start\`.`,
    );
  }

  const teamId = nonEmpty(options?.teamId) ?? DEFAULT_LOCAL_TEAM_ID;
  const projectId = nonEmpty(options?.projectId) ?? DEFAULT_LOCAL_PROJECT_ID;
  const fetchImpl =
    options?.fetch ??
    (resolved.socketPath !== undefined
      ? createUnixSocketFetch(resolved.socketPath)
      : undefined);

  return {
    baseUrl: resolved.endpoint,
    token: resolved.token,
    teamId,
    projectId,
    ...(resolved.socketPath !== undefined
      ? { socketPath: resolved.socketPath }
      : {}),
    ...(fetchImpl !== undefined ? { fetch: fetchImpl } : {}),
  };
}

function candidateRuntimeConfigPaths(
  options?: Pick<LocalDaemonConnectionOptions, "env" | "platform" | "homeDir">,
): string[] {
  const env = options?.env ?? process.env;
  const platform = options?.platform ?? process.platform;
  const homeDir = nonEmpty(options?.homeDir ?? env.HOME) ?? os.homedir();
  const pathApi = platform === "win32" ? path.win32 : path.posix;

  if (platform === "win32") {
    const localAppData = nonEmpty(env.LOCALAPPDATA);
    if (localAppData !== undefined) {
      return [
        pathApi.join(localAppData, "guest-sandbox", "daemon", "runtime.json"),
      ];
    }
    const userProfile = nonEmpty(env.USERPROFILE) ?? homeDir;
    return [
      pathApi.join(
        userProfile,
        ".cache",
        "guest-sandbox",
        "daemon",
        "runtime.json",
      ),
    ];
  }

  const candidates: string[] = [];
  const xdgCacheHome = nonEmpty(env.XDG_CACHE_HOME);
  if (xdgCacheHome !== undefined) {
    candidates.push(
      pathApi.join(xdgCacheHome, "guest-sandbox", "daemon", "runtime.json"),
    );
  }
  const homeCache = pathApi.join(
    homeDir,
    ".cache",
    "guest-sandbox",
    "daemon",
    "runtime.json",
  );
  if (!candidates.includes(homeCache)) {
    candidates.push(homeCache);
  }
  return candidates;
}

function readRuntimeConfigFile(filePath: string): {
  socket?: string;
  endpoint?: string;
  token?: string;
} {
  let rawText: string;
  try {
    rawText = readFileSync(filePath, "utf8");
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(
      `Failed to read guest-sandbox runtime config at ${filePath}: ${message}`,
      { cause: error },
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(
      `Malformed JSON in guest-sandbox runtime config at ${filePath}: ${message}`,
      { cause: error },
    );
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(
      `Invalid guest-sandbox runtime config at ${filePath}: expected a JSON object.`,
    );
  }

  const record = parsed as RawRuntimeConfig;
  if (record.socket !== undefined && typeof record.socket !== "string") {
    throw new Error(
      `Invalid guest-sandbox runtime config at ${filePath}: "socket" must be a string.`,
    );
  }
  if (record.endpoint !== undefined && typeof record.endpoint !== "string") {
    throw new Error(
      `Invalid guest-sandbox runtime config at ${filePath}: "endpoint" must be a string.`,
    );
  }
  if (record.token !== undefined && typeof record.token !== "string") {
    throw new Error(
      `Invalid guest-sandbox runtime config at ${filePath}: "token" must be a string.`,
    );
  }

  const socket = nonEmpty(record.socket);
  const endpoint = nonEmpty(record.endpoint);
  const token = nonEmpty(record.token);
  return {
    ...(socket !== undefined ? { socket } : {}),
    ...(endpoint !== undefined ? { endpoint } : {}),
    ...(token !== undefined ? { token } : {}),
  };
}

function normalizeHttpEndpoint(raw: string): string {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch (error) {
    throw new Error(`Invalid guest-sandbox daemon endpoint URL "${raw}".`, {
      cause: error,
    });
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(
      `Invalid guest-sandbox daemon endpoint protocol "${parsed.protocol}" in "${raw}"; expected http: or https:.`,
    );
  }
  if (parsed.search || parsed.hash) {
    throw new Error(
      `Invalid guest-sandbox daemon endpoint URL "${raw}": query strings and fragments are not allowed.`,
    );
  }
  const normalizedPath = parsed.pathname.replace(/\/+$/, "");
  return `${parsed.origin}${normalizedPath}`;
}

function nonEmpty(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}
