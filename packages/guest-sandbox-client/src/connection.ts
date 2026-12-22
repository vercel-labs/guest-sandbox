import { existsSync, readFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";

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
 * Options for discovering a local `guest-sandbox-daemon` HTTP endpoint and
 * bearer token.
 */
export interface LocalDaemonConnectionOptions {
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
 * Resolved local daemon HTTP connection details.
 */
export interface ResolvedLocalDaemonConnection {
  readonly endpoint: string;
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
  fetch?: typeof globalThis.fetch;
}

interface RawRuntimeConfig {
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
 * Resolves a local `guest-sandbox-daemon` endpoint and bearer token using the
 * same precedence as `guest-sandbox` CLI:
 *
 * 1. Explicit `options.endpoint` / `options.baseUrl` and `options.token`
 * 2. Environment variables `GUEST_SANDBOX_ENDPOINT` and `GUEST_SANDBOX_TOKEN`
 * 3. Daemon `runtime.json` (`options.runtimeConfigPath`,
 *    `GUEST_SANDBOX_RUNTIME_CONFIG`, `XDG_CACHE_HOME`, or platform cache dir)
 */
export function resolveLocalDaemonConnection(
  options?: LocalDaemonConnectionOptions,
): ResolvedLocalDaemonConnection {
  const env = options?.env ?? process.env;
  const explicitEndpoint = nonEmpty(
    options?.endpoint ?? options?.baseUrl ?? env.GUEST_SANDBOX_ENDPOINT,
  );
  const explicitToken = nonEmpty(options?.token ?? env.GUEST_SANDBOX_TOKEN);
  const explicitRuntimePath = nonEmpty(
    options?.runtimeConfigPath ?? env.GUEST_SANDBOX_RUNTIME_CONFIG,
  );

  let runtimePath: string | undefined;
  let runtimeConfig: { endpoint?: string; token?: string } | undefined;

  if (explicitRuntimePath !== undefined) {
    runtimePath = explicitRuntimePath;
    runtimeConfig = readRuntimeConfigFile(explicitRuntimePath);
  } else if (explicitEndpoint === undefined) {
    const candidates = candidateRuntimeConfigPaths(options);
    const existing = candidates.find((candidate) => existsSync(candidate));
    if (existing !== undefined) {
      runtimePath = existing;
      runtimeConfig = readRuntimeConfigFile(existing);
    } else {
      const checked = candidates.join(", ");
      throw new Error(
        `Could not find local guest-sandbox daemon runtime.json (checked: ${checked}). Start the daemon with \`guest-sandbox daemon start\`, pass \`endpoint\`/\`runtimeConfigPath\`, or set GUEST_SANDBOX_ENDPOINT.`,
      );
    }
  }

  const rawEndpoint = explicitEndpoint ?? runtimeConfig?.endpoint;
  if (rawEndpoint === undefined) {
    const source =
      runtimePath !== undefined
        ? `runtime config ${runtimePath}`
        : "options or environment";
    throw new Error(
      `guest-sandbox daemon endpoint is missing in ${source}; expected a non-empty "endpoint" URL.`,
    );
  }

  const endpoint = normalizeHttpEndpoint(rawEndpoint);
  const token = explicitToken ?? runtimeConfig?.token;

  return {
    endpoint,
    ...(token !== undefined ? { token } : {}),
    ...(runtimePath !== undefined ? { runtimeConfigPath: runtimePath } : {}),
  };
}

/**
 * Discovers the running local `guest-sandbox-daemon` and returns an options
 * object ready to spread into `@vercel/sandbox@5.4.1+` calls such as
 * `Sandbox.create({ ...localSandboxOptions(), image: "vercel/sandbox/node:24" })`.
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

  return {
    baseUrl: resolved.endpoint,
    token: resolved.token,
    teamId,
    projectId,
    ...(options?.fetch !== undefined ? { fetch: options.fetch } : {}),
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

  const endpoint = nonEmpty(record.endpoint);
  const token = nonEmpty(record.token);
  return {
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
