import {
  DaemonApiError,
  validatePathSegment,
  type LocalDaemonRequestOptions,
} from "./http.ts";
import { sessionGrants } from "./local.ts";
import type {
  ScbBindSessionOptions,
  ScbBinderFailure,
  ScbBinderMutationResult,
  ScbCapability,
  ScbEndpointDeclaration,
  ScbGrant,
  ScbGrantMode,
  ScbGrantSummary,
  ScbGuestArtifacts,
  ScbGuestFile,
  ScbHttpRule,
  ScbPlacement,
  ScbPrepareOptions,
  ScbPrepareResult,
  ScbRefreshGrantOptions,
  ScbSessionBinder,
  ScbSessionKey,
} from "./scb-types.ts";

const DEFAULT_GUEST_FILE_MODE = 0o600;

const CAPABILITY_ORDER: readonly ScbCapability[] = [
  "scb.core",
  "scb.l7_rules",
  "scb.inject",
  "scb.basic_username",
  "scb.query",
  "scb.path_template",
  "scb.aws_sigv4",
];

/**
 * Default SCB v0.1 capabilities supported by `guest-sandbox-daemon`'s
 * embedded smoltcp MITM egress proxy (`guest_sandbox_scb::SUPPORTED_CAPABILITIES`).
 */
export const LOCAL_SCB_CAPABILITIES: readonly ScbCapability[] = Object.freeze([
  "scb.core",
  "scb.l7_rules",
  "scb.inject",
  "scb.basic_username",
  "scb.query",
]);

/**
 * Options for {@link createLocalScbBinder}.
 */
export interface LocalScbBinderOptions extends LocalDaemonRequestOptions {
  /** Override advertised SCB capabilities (defaults to {@link LOCAL_SCB_CAPABILITIES}). */
  capabilities?: readonly ScbCapability[];
  /** Default policy for grants with `expires_at: null` (defaults to `false`). */
  allowNonExpiring?: boolean;
}

interface TrackedSessionState {
  grants: Map<string, ScbGrant>;
  revokedGrantIds: Set<string>;
  revokedPlaceholders: Set<string>;
}

function asciiCompare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function sortCapabilities(
  caps: Iterable<ScbCapability>,
): readonly ScbCapability[] {
  const unique = new Set(caps);
  return CAPABILITY_ORDER.filter((cap) => unique.has(cap));
}

function computeRequiredCapabilities(grant: ScbGrant): ScbCapability[] {
  const required = new Set<ScbCapability>(["scb.core"]);
  if (grant.mode === "inject") {
    required.add("scb.inject");
  }
  for (const endpoint of grant.profile.endpoints) {
    if (endpoint.rules && endpoint.rules.length > 0) {
      required.add("scb.l7_rules");
    }
  }
  for (const cred of grant.profile.credentials) {
    for (const placement of cred.placements) {
      switch (placement.kind) {
        case "authorization_basic_username":
          required.add("scb.basic_username");
          break;
        case "query":
          required.add("scb.query");
          break;
        case "path_template":
          required.add("scb.path_template");
          break;
        case "aws_sigv4":
          required.add("scb.aws_sigv4");
          break;
        case "authorization":
        case "authorization_basic_password":
        case "header":
          break;
      }
    }
  }
  return [...sortCapabilities(required)];
}

function collectPlaceholders(grant: ScbGrant): string[] {
  const placeholders: string[] = [];
  for (const binding of Object.values(grant.bindings)) {
    if (
      typeof binding.placeholder === "string" &&
      binding.placeholder.length > 0
    ) {
      placeholders.push(binding.placeholder);
    }
  }
  return placeholders;
}

function endpointKey(host: string, port?: number): string {
  return `${host.toLowerCase()}:${port ?? 443}`;
}

function validateGrantBatch(
  grants: readonly ScbGrant[],
  advertised: ReadonlySet<ScbCapability>,
  allowNonExpiring: boolean,
): { readonly ok: true } | ScbBinderFailure {
  if (!Array.isArray(grants)) {
    return {
      ok: false,
      error: "scb_invalid_grant",
      missing_capabilities: [],
      reasons: ["grants must be an array"],
    };
  }

  const invalidReasons: string[] = [];
  const conflictReasons: string[] = [];
  const missingCaps = new Set<ScbCapability>();
  const seenGrantIds = new Set<string>();
  const seenPlaceholders = new Map<string, string>();
  const seenEnv = new Map<string, string>();
  const seenFiles = new Map<string, { content: string; mode: number }>();

  for (let index = 0; index < grants.length; index += 1) {
    const grant = grants[index];
    if (!grant || typeof grant !== "object") {
      invalidReasons.push(`grants[${index}] must be an object`);
      continue;
    }

    const label =
      typeof grant.grant_id === "string" && grant.grant_id.length > 0
        ? `grant "${grant.grant_id}"`
        : `grants[${index}]`;

    if (grant.spec_version !== "0.1") {
      invalidReasons.push(`${label}: spec_version must be "0.1"`);
    }
    if (
      typeof grant.grant_id !== "string" ||
      grant.grant_id.trim().length === 0
    ) {
      invalidReasons.push(`${label}: grant_id must be a non-empty string`);
    } else if (seenGrantIds.has(grant.grant_id)) {
      conflictReasons.push(`duplicate grant_id "${grant.grant_id}" in batch`);
    } else {
      seenGrantIds.add(grant.grant_id);
    }

    const mode: ScbGrantMode = grant.mode ?? "placeholder";
    if (mode !== "placeholder" && mode !== "inject") {
      invalidReasons.push(`${label}: unsupported mode "${String(grant.mode)}"`);
    }

    if (grant.expires_at === null) {
      if (!allowNonExpiring) {
        invalidReasons.push(
          `${label}: expires_at is null but allowNonExpiring is false`,
        );
      }
    } else if (
      typeof grant.expires_at !== "string" ||
      Number.isNaN(Date.parse(grant.expires_at))
    ) {
      invalidReasons.push(
        `${label}: expires_at must be a valid RFC 3339 timestamp or null`,
      );
    }

    const profile = grant.profile;
    if (!profile || typeof profile !== "object") {
      invalidReasons.push(`${label}: profile must be an object`);
      continue;
    }
    if (profile.spec_version !== "0.1") {
      invalidReasons.push(`${label}: profile.spec_version must be "0.1"`);
    }
    if (typeof profile.id !== "string" || profile.id.trim().length === 0) {
      invalidReasons.push(`${label}: profile.id must be a non-empty string`);
    }
    if (
      !Array.isArray(profile.credentials) ||
      profile.credentials.length === 0
    ) {
      invalidReasons.push(
        `${label}: profile.credentials must be a non-empty array`,
      );
    }
    if (!Array.isArray(profile.endpoints) || profile.endpoints.length === 0) {
      invalidReasons.push(
        `${label}: profile.endpoints must be a non-empty array`,
      );
    }
    if (!grant.bindings || typeof grant.bindings !== "object") {
      invalidReasons.push(`${label}: bindings must be an object`);
      continue;
    }

    if (Array.isArray(profile.credentials)) {
      for (const cred of profile.credentials) {
        const binding = grant.bindings[cred.id];
        if (!binding) {
          if (cred.required !== false) {
            invalidReasons.push(
              `${label}: missing binding for required credential "${cred.id}"`,
            );
          }
          continue;
        }
        if (
          !binding.secret ||
          (binding.secret.kind !== "inline" && binding.secret.kind !== "ref")
        ) {
          invalidReasons.push(
            `${label}: binding "${cred.id}" has invalid secret descriptor`,
          );
        } else if (
          binding.secret.kind === "inline" &&
          (typeof binding.secret.value !== "string" ||
            binding.secret.value.length === 0)
        ) {
          invalidReasons.push(
            `${label}: binding "${cred.id}" inline secret value must be a non-empty string`,
          );
        } else if (
          binding.secret.kind === "ref" &&
          (typeof binding.secret.uri !== "string" ||
            binding.secret.uri.length === 0)
        ) {
          invalidReasons.push(
            `${label}: binding "${cred.id}" ref secret uri must be a non-empty string`,
          );
        }

        if (mode === "placeholder") {
          if (
            typeof binding.placeholder !== "string" ||
            binding.placeholder.length === 0
          ) {
            invalidReasons.push(
              `${label}: binding "${cred.id}" requires a non-empty placeholder in placeholder mode`,
            );
          } else {
            const owner = seenPlaceholders.get(binding.placeholder);
            if (owner !== undefined) {
              conflictReasons.push(
                `${label}: placeholder for credential "${cred.id}" collides with ${owner}`,
              );
            } else {
              seenPlaceholders.set(
                binding.placeholder,
                `${grant.grant_id}:${cred.id}`,
              );
            }

            if (cred.env) {
              for (const envName of cred.env) {
                const prev = seenEnv.get(envName);
                if (prev !== undefined && prev !== binding.placeholder) {
                  conflictReasons.push(
                    `${label}: rendered env var "${envName}" conflicts with another grant`,
                  );
                } else {
                  seenEnv.set(envName, binding.placeholder);
                }
              }
            }
            if (cred.files) {
              for (const file of cred.files) {
                const renderedContent = file.content.replaceAll(
                  "{{placeholder}}",
                  () => binding.placeholder!,
                );
                const fileMode = file.mode ?? DEFAULT_GUEST_FILE_MODE;
                const prev = seenFiles.get(file.path);
                if (
                  prev !== undefined &&
                  (prev.content !== renderedContent || prev.mode !== fileMode)
                ) {
                  conflictReasons.push(
                    `${label}: rendered file "${file.path}" conflicts with another grant`,
                  );
                } else {
                  seenFiles.set(file.path, {
                    content: renderedContent,
                    mode: fileMode,
                  });
                }
              }
            }
          }
        }
      }
    }

    if (Array.isArray(profile.endpoints)) {
      for (const ep of profile.endpoints) {
        if (!ep || typeof ep !== "object") {
          invalidReasons.push(`${label}: endpoint entry must be an object`);
          continue;
        }
        if (typeof ep.host !== "string" || ep.host.trim().length === 0) {
          invalidReasons.push(
            `${label}: endpoint.host must be a non-empty string`,
          );
        }
        if (ep.credentials !== undefined) {
          if (
            !Array.isArray(ep.credentials) ||
            ep.credentials.some(
              (cid: unknown) =>
                typeof cid !== "string" || cid.trim().length === 0,
            )
          ) {
            invalidReasons.push(
              `${label}: endpoint "${String(ep.host)}" credentials must be an array of non-empty strings`,
            );
          }
        }
        if (ep.rules !== undefined) {
          if (
            !Array.isArray(ep.rules) ||
            ep.rules.some((rule: unknown) => !rule || typeof rule !== "object")
          ) {
            invalidReasons.push(
              `${label}: endpoint "${String(ep.host)}" rules must be an array of rule objects`,
            );
          }
        }
      }
    }

    if (
      Array.isArray(profile.credentials) &&
      Array.isArray(profile.endpoints)
    ) {
      for (const cap of computeRequiredCapabilities(grant)) {
        if (!advertised.has(cap)) {
          missingCaps.add(cap);
        }
      }
    }
  }

  if (invalidReasons.length > 0) {
    return {
      ok: false,
      error: "scb_invalid_grant",
      missing_capabilities: [],
      reasons: invalidReasons,
    };
  }
  if (conflictReasons.length > 0) {
    return {
      ok: false,
      error: "scb_grant_conflict",
      missing_capabilities: [],
      reasons: conflictReasons,
    };
  }
  if (missingCaps.size > 0) {
    const sortedMissing = sortCapabilities(missingCaps);
    return {
      ok: false,
      error: "scb_unsupported",
      missing_capabilities: sortedMissing,
      reasons: sortedMissing.map(
        (cap) =>
          `required SCB capability "${cap}" is not advertised by this local daemon binder`,
      ),
    };
  }
  return { ok: true };
}

function normalizeHostPattern(host: string): string {
  return host.trim().toLowerCase().replace(/\.$/, "");
}

function hostPatternCovers(broad: string, narrow: string): boolean {
  const b = normalizeHostPattern(broad);
  const n = normalizeHostPattern(narrow);
  if (b === n) {
    return true;
  }
  if (b.startsWith("*.")) {
    const suffix = b.slice(1); // ".example.com"
    if (n.startsWith("*.")) {
      const nSuffix = n.slice(1);
      return nSuffix === suffix || nSuffix.endsWith(suffix);
    }
    return n.endsWith(suffix) && n.length > suffix.length;
  }
  return false;
}

function hostsOverlap(a: string, b: string): boolean {
  return hostPatternCovers(a, b) || hostPatternCovers(b, a);
}

function placementCanonicalKey(p: ScbPlacement): string {
  switch (p.kind) {
    case "authorization":
      return `authorization:${p.scheme.toLowerCase()}`;
    case "authorization_basic_password":
      return "authorization_basic_password";
    case "authorization_basic_username":
      return "authorization_basic_username";
    case "header":
      return `header:${p.name.toLowerCase()}:${p.prefix ?? ""}`;
    case "query":
      return `query:${p.param}`;
    case "path_template":
      return `path_template:${p.pattern}`;
    case "aws_sigv4":
      return `aws_sigv4:${p.service}:${p.region}`;
  }
}

function endpointAuthorizedCredentialIds(
  ep: ScbEndpointDeclaration,
  grant: ScbGrant,
): Set<string> {
  if (Array.isArray(ep.credentials)) {
    return new Set(ep.credentials);
  }
  return new Set(grant.profile.credentials.map((c) => c.id));
}

function canonicalizeRuleKey(rule: ScbHttpRule): string {
  const action = rule.action ?? "allow";
  const methods =
    rule.methods && rule.methods.length > 0
      ? [...new Set(rule.methods.map((m) => m.toUpperCase()))].sort(
          asciiCompare,
        )
      : null;
  const paths =
    rule.paths && rule.paths.length > 0
      ? [...new Set(rule.paths)].sort(asciiCompare)
      : ["/**"];
  return JSON.stringify({ action, methods, paths });
}

function rulesDoNotWiden(
  oldRules: readonly ScbHttpRule[] | undefined,
  nextRules: readonly ScbHttpRule[] | undefined,
): boolean {
  const prev = oldRules ?? [];
  const next = nextRules ?? [];
  // Unrestricted original endpoint allows any narrowing rule set on refresh.
  if (prev.length === 0) {
    return true;
  }
  // Removing all rules on a previously restricted endpoint widens access.
  if (next.length === 0) {
    return false;
  }

  const prevAllows = new Set(
    prev
      .filter((r) => (r.action ?? "allow") === "allow")
      .map(canonicalizeRuleKey),
  );
  const nextAllows = new Set(
    next
      .filter((r) => (r.action ?? "allow") === "allow")
      .map(canonicalizeRuleKey),
  );
  const prevDenies = new Set(
    prev.filter((r) => r.action === "deny").map(canonicalizeRuleKey),
  );
  const nextDenies = new Set(
    next.filter((r) => r.action === "deny").map(canonicalizeRuleKey),
  );

  // Every original deny rule must remain present (adding extra denies is allowed).
  for (const denyKey of prevDenies) {
    if (!nextDenies.has(denyKey)) {
      return false;
    }
  }

  // If original had explicit allow rules, refreshed allow rules must be a
  // non-empty subset of the original allow rules.
  if (prevAllows.size > 0) {
    if (nextAllows.size === 0) {
      return false;
    }
    for (const allowKey of nextAllows) {
      if (!prevAllows.has(allowKey)) {
        return false;
      }
    }
  }

  return true;
}

function validateInPlaceRefresh(
  previous: ScbGrant,
  next: ScbGrant,
): { readonly ok: true } | ScbBinderFailure {
  const reasons: string[] = [];
  const prevMode: ScbGrantMode = previous.mode ?? "placeholder";
  const nextMode: ScbGrantMode = next.mode ?? "placeholder";
  if (prevMode !== nextMode) {
    reasons.push(
      `grant "${next.grant_id}" cannot change mode from "${prevMode}" to "${nextMode}" during in-place refresh`,
    );
  }

  if (prevMode === "placeholder" && nextMode === "placeholder") {
    const prevCredIds = Object.keys(previous.bindings).sort(asciiCompare);
    const nextCredIds = Object.keys(next.bindings).sort(asciiCompare);
    if (
      prevCredIds.length !== nextCredIds.length ||
      prevCredIds.some((id, idx) => id !== nextCredIds[idx])
    ) {
      reasons.push(
        `grant "${next.grant_id}" cannot add or remove bound credentials during in-place refresh`,
      );
    } else {
      for (const credId of prevCredIds) {
        const prevPh = previous.bindings[credId]?.placeholder;
        const nextPh = next.bindings[credId]?.placeholder;
        if (prevPh !== nextPh) {
          reasons.push(
            `grant "${next.grant_id}" credential "${credId}" must keep its placeholder immutable during refresh`,
          );
        }
      }
    }
  } else if (prevMode === "inject" && nextMode === "inject") {
    for (const credId of Object.keys(next.bindings)) {
      if (!(credId in previous.bindings)) {
        reasons.push(
          `grant "${next.grant_id}" cannot bind previously unbound credential "${credId}" during inject-mode refresh`,
        );
      }
    }
  }

  // Credentials and placements must not widen during refresh.
  const prevCredById = new Map(
    previous.profile.credentials.map((c) => [c.id, c]),
  );
  for (const nextCred of next.profile.credentials) {
    const oldCred = prevCredById.get(nextCred.id);
    if (!oldCred) {
      reasons.push(
        `grant "${next.grant_id}" cannot add credential "${nextCred.id}" during in-place refresh`,
      );
      continue;
    }
    const oldPlacements = new Set(
      oldCred.placements.map(placementCanonicalKey),
    );
    for (const placement of nextCred.placements) {
      if (!oldPlacements.has(placementCanonicalKey(placement))) {
        reasons.push(
          `grant "${next.grant_id}" cannot add placement "${placement.kind}" to credential "${nextCred.id}" during in-place refresh`,
        );
      }
    }
  }

  // Endpoints, authorized credentials, and L7 rules must not widen during refresh.
  for (const nextEp of next.profile.endpoints) {
    const nextPort = nextEp.port ?? 443;
    const nextCreds = endpointAuthorizedCredentialIds(nextEp, next);
    for (const credId of nextCreds) {
      const oldEpsForCred = previous.profile.endpoints.filter(
        (oldEp) =>
          (oldEp.port ?? 443) === nextPort &&
          endpointAuthorizedCredentialIds(oldEp, previous).has(credId),
      );
      const covered = oldEpsForCred.some((oldEp) =>
        hostPatternCovers(oldEp.host, nextEp.host),
      );
      if (!covered) {
        reasons.push(
          `grant "${next.grant_id}" cannot widen endpoint scope to "${nextEp.host}:${nextPort}" for credential "${credId}" during in-place refresh`,
        );
        continue;
      }
      const overlappingOld = oldEpsForCred.filter((oldEp) =>
        hostsOverlap(oldEp.host, nextEp.host),
      );
      const rulesSafe = overlappingOld.every((oldEp) =>
        rulesDoNotWiden(oldEp.rules, nextEp.rules),
      );
      if (!rulesSafe) {
        reasons.push(
          `grant "${next.grant_id}" cannot widen L7 rules on "${nextEp.host}:${nextPort}" for credential "${credId}" during in-place refresh`,
        );
      }
    }
  }

  if (reasons.length > 0) {
    return {
      ok: false,
      error: "scb_grant_conflict",
      missing_capabilities: [],
      reasons,
    };
  }
  return { ok: true };
}

function mapDaemonMutationError(error: unknown): ScbBinderFailure | undefined {
  if (!(error instanceof DaemonApiError)) {
    return undefined;
  }
  if (error.status === 400) {
    return {
      ok: false,
      error: "scb_invalid_grant",
      missing_capabilities: [],
      reasons: [error.message],
    };
  }
  if (error.status === 409) {
    return {
      ok: false,
      error: "scb_grant_conflict",
      missing_capabilities: [],
      reasons: [error.message],
    };
  }
  if (error.status === 501) {
    return {
      ok: false,
      error: "scb_unsupported",
      missing_capabilities: [],
      reasons: [error.message],
    };
  }
  return undefined;
}

function resolveSessionId(
  session: ScbSessionKey,
):
  | { readonly ok: true; readonly sessionId: string }
  | { readonly ok: false; readonly reason: string } {
  const sessionId = session?.sessionId;
  if (typeof sessionId !== "string" || sessionId.length === 0) {
    return {
      ok: false,
      reason: "session.sessionId must be a non-empty string",
    };
  }
  try {
    validatePathSegment(sessionId, "sessionId");
    return { ok: true, sessionId };
  } catch (error) {
    return {
      ok: false,
      reason: error instanceof Error ? error.message : String(error),
    };
  }
}

/**
 * Pure, secret-free renderer of guest placeholder env vars, templated files,
 * host list, grant summaries, and earliest expiry timestamp from validated
 * SCB v0.1 grants. Never emits raw secret bytes.
 */
export function renderScbGuestArtifacts(
  grants: readonly ScbGrant[],
  nowMs: number = Date.now(),
): ScbGuestArtifacts {
  const sortedGrants = [...grants].sort((a, b) =>
    asciiCompare(a.grant_id, b.grant_id),
  );
  const envEntries: Array<[string, string]> = [];
  const guestFiles: ScbGuestFile[] = [];
  const summaries: ScbGrantSummary[] = [];
  const allHosts = new Set<string>();
  let nextExpiryMs: number | null = null;

  for (const grant of sortedGrants) {
    const mode: ScbGrantMode = grant.mode ?? "placeholder";
    const expiresAtMs =
      grant.expires_at === null ? null : Date.parse(grant.expires_at);
    const expired = expiresAtMs !== null && nowMs >= expiresAtMs;
    const ttlMs =
      expiresAtMs !== null ? Math.max(0, expiresAtMs - nowMs) : null;
    if (expiresAtMs !== null && !expired) {
      if (nextExpiryMs === null || expiresAtMs < nextExpiryMs) {
        nextExpiryMs = expiresAtMs;
      }
    }

    const hosts = [
      ...new Set(grant.profile.endpoints.map((ep) => ep.host)),
    ].sort(asciiCompare);
    for (const host of hosts) {
      allHosts.add(host);
    }

    summaries.push({
      grantId: grant.grant_id,
      profileId: grant.profile.id,
      mode,
      hosts,
      expiresAt: grant.expires_at,
      expiresAtMs,
      ttlMs,
      expired,
    });

    if (mode !== "placeholder") {
      continue;
    }

    for (const cred of grant.profile.credentials) {
      const binding = grant.bindings[cred.id];
      if (!binding || !binding.placeholder) {
        continue;
      }
      const placeholder = binding.placeholder;
      if (cred.env) {
        for (const envName of cred.env) {
          envEntries.push([envName, placeholder]);
        }
      }
      if (cred.files) {
        for (const file of cred.files) {
          guestFiles.push({
            path: file.path,
            content: file.content.replaceAll(
              "{{placeholder}}",
              () => placeholder,
            ),
            mode: file.mode ?? DEFAULT_GUEST_FILE_MODE,
            grantId: grant.grant_id,
            credentialId: cred.id,
          });
        }
      }
    }
  }

  const guestEnv = Object.fromEntries(
    envEntries.sort((a, b) => asciiCompare(a[0], b[0])),
  );
  guestFiles.sort((a, b) => asciiCompare(a.path, b.path));

  return {
    guestEnv,
    guestFiles,
    grants: summaries,
    hosts: [...allHosts].sort(asciiCompare),
    nextExpiryMs,
  };
}

/**
 * Creates a `"native"` `ScbSessionBinder` backed by a local
 * `guest-sandbox-daemon`'s `/v1/local/sessions/{sessionId}/grants` API and
 * secret-free guest artifact rendering.
 *
 * The returned object is structurally assignable to `@scb/core`'s
 * `ScbSessionBinder` interface without requiring a runtime dependency on
 * `@scb/core`.
 */
export function createLocalScbBinder(
  options?: LocalScbBinderOptions,
): ScbSessionBinder<undefined> {
  const capabilities: readonly ScbCapability[] = Object.freeze([
    ...(options?.capabilities ?? LOCAL_SCB_CAPABILITIES),
  ]);
  const advertised = new Set<ScbCapability>(capabilities);
  const requestOptions: LocalDaemonRequestOptions = {
    ...(options?.socketPath !== undefined
      ? { socketPath: options.socketPath }
      : {}),
    ...(options?.endpoint !== undefined ? { endpoint: options.endpoint } : {}),
    ...(options?.baseUrl !== undefined ? { baseUrl: options.baseUrl } : {}),
    ...(options?.token !== undefined ? { token: options.token } : {}),
    ...(options?.runtimeConfigPath !== undefined
      ? { runtimeConfigPath: options.runtimeConfigPath }
      : {}),
    ...(options?.env !== undefined ? { env: options.env } : {}),
    ...(options?.platform !== undefined ? { platform: options.platform } : {}),
    ...(options?.homeDir !== undefined ? { homeDir: options.homeDir } : {}),
    ...(options?.fetch !== undefined ? { fetch: options.fetch } : {}),
    ...(options?.signal !== undefined ? { signal: options.signal } : {}),
  };

  const sessions = new Map<string, TrackedSessionState>();
  const sessionLocks = new Map<string, Promise<void>>();

  async function withSessionLock<T>(
    sessionId: string,
    fn: () => Promise<T>,
  ): Promise<T> {
    const previous = sessionLocks.get(sessionId) ?? Promise.resolve();
    let release!: () => void;
    const current = new Promise<void>((resolve) => {
      release = resolve;
    });
    const tail = previous.then(() => current);
    sessionLocks.set(sessionId, tail);
    await previous;
    try {
      return await fn();
    } finally {
      release();
      if (sessionLocks.get(sessionId) === tail) {
        sessionLocks.delete(sessionId);
      }
    }
  }

  function getOrCreateSession(sessionId: string): TrackedSessionState {
    let state = sessions.get(sessionId);
    if (!state) {
      state = {
        grants: new Map(),
        revokedGrantIds: new Set(),
        revokedPlaceholders: new Set(),
      };
      sessions.set(sessionId, state);
    }
    return state;
  }

  return {
    substrate: "native",
    capabilities,

    async prepare(
      grants: readonly ScbGrant[],
      prepareOptions?: ScbPrepareOptions,
    ): Promise<ScbPrepareResult<undefined>> {
      const allowNonExpiring =
        prepareOptions?.allowNonExpiring ?? options?.allowNonExpiring ?? false;
      const checked = validateGrantBatch(grants, advertised, allowNonExpiring);
      if (!checked.ok) {
        return checked;
      }
      const artifacts = renderScbGuestArtifacts(grants, prepareOptions?.nowMs);
      return {
        ok: true,
        substrate: "native",
        ...artifacts,
        networkConfig: undefined,
      };
    },

    async replaceGrants(
      session: ScbSessionKey,
      grants: readonly ScbGrant[],
      bindOptions?: ScbBindSessionOptions,
    ): Promise<ScbBinderMutationResult> {
      const resolved = resolveSessionId(session);
      if (!resolved.ok) {
        return {
          ok: false,
          error: "scb_invalid_grant",
          missing_capabilities: [],
          reasons: [resolved.reason],
        };
      }

      return withSessionLock(resolved.sessionId, async () => {
        const allowNonExpiring =
          bindOptions?.allowNonExpiring ?? options?.allowNonExpiring ?? false;
        const checked = validateGrantBatch(
          grants,
          advertised,
          allowNonExpiring,
        );
        if (!checked.ok) {
          return checked;
        }

        const tracked = sessions.get(resolved.sessionId);
        if (tracked) {
          const existingPlaceholderOwner = new Map<string, string>();
          for (const prevGrant of tracked.grants.values()) {
            for (const ph of collectPlaceholders(prevGrant)) {
              existingPlaceholderOwner.set(ph, prevGrant.grant_id);
            }
          }

          for (const grant of grants) {
            const nextPlaceholders = collectPlaceholders(grant);
            for (const ph of nextPlaceholders) {
              if (tracked.revokedPlaceholders.has(ph)) {
                return {
                  ok: false,
                  error: "scb_grant_conflict",
                  missing_capabilities: [],
                  reasons: [
                    `grant "${grant.grant_id}" reuses a previously revoked placeholder`,
                  ],
                };
              }
              const ownerId = existingPlaceholderOwner.get(ph);
              if (ownerId !== undefined && ownerId !== grant.grant_id) {
                return {
                  ok: false,
                  error: "scb_grant_conflict",
                  missing_capabilities: [],
                  reasons: [
                    `grant "${grant.grant_id}" cannot migrate active placeholder from grant "${ownerId}"`,
                  ],
                };
              }
            }

            const prevGrant = tracked.grants.get(grant.grant_id);
            if (prevGrant) {
              const prevPhs = new Set(collectPlaceholders(prevGrant));
              const retainsPlaceholder = nextPlaceholders.some((ph) =>
                prevPhs.has(ph),
              );
              if (retainsPlaceholder) {
                const refreshCheck = validateInPlaceRefresh(prevGrant, grant);
                if (!refreshCheck.ok) {
                  return refreshCheck;
                }
              }
            }
          }
        }

        try {
          await sessionGrants.replace(
            resolved.sessionId,
            grants,
            requestOptions,
          );
        } catch (error) {
          const mapped = mapDaemonMutationError(error);
          if (mapped) {
            return mapped;
          }
          throw error;
        }

        const nextState = getOrCreateSession(resolved.sessionId);
        const nextById = new Map(
          grants.map((grant) => [grant.grant_id, grant]),
        );
        for (const [prevId, prevGrant] of nextState.grants) {
          const nextGrant = nextById.get(prevId);
          if (!nextGrant) {
            nextState.revokedGrantIds.add(prevId);
            for (const ph of collectPlaceholders(prevGrant)) {
              nextState.revokedPlaceholders.add(ph);
            }
          } else {
            const nextPhs = new Set(collectPlaceholders(nextGrant));
            for (const ph of collectPlaceholders(prevGrant)) {
              if (!nextPhs.has(ph)) {
                nextState.revokedPlaceholders.add(ph);
              }
            }
          }
        }
        nextState.grants.clear();
        for (const grant of grants) {
          nextState.revokedGrantIds.delete(grant.grant_id);
          nextState.grants.set(grant.grant_id, structuredClone(grant));
        }

        return { ok: true };
      });
    },

    async refreshGrant(
      session: ScbSessionKey,
      grant: ScbGrant,
      refreshOptions?: ScbRefreshGrantOptions,
    ): Promise<ScbBinderMutationResult> {
      const resolved = resolveSessionId(session);
      if (!resolved.ok) {
        return {
          ok: false,
          error: "scb_invalid_grant",
          missing_capabilities: [],
          reasons: [resolved.reason],
        };
      }

      return withSessionLock(resolved.sessionId, async () => {
        const allowNonExpiring =
          refreshOptions?.allowNonExpiring ??
          options?.allowNonExpiring ??
          false;
        const singleCheck = validateGrantBatch(
          [grant],
          advertised,
          allowNonExpiring,
        );
        if (!singleCheck.ok) {
          return singleCheck;
        }

        const tracked = sessions.get(resolved.sessionId);
        if (tracked?.revokedGrantIds.has(grant.grant_id)) {
          return {
            ok: false,
            error: "scb_grant_conflict",
            missing_capabilities: [],
            reasons: [
              `grant "${grant.grant_id}" was revoked and cannot be resurrected via refreshGrant`,
            ],
          };
        }
        if (tracked) {
          for (const ph of collectPlaceholders(grant)) {
            if (tracked.revokedPlaceholders.has(ph)) {
              return {
                ok: false,
                error: "scb_grant_conflict",
                missing_capabilities: [],
                reasons: [
                  `grant "${grant.grant_id}" reuses a previously revoked placeholder`,
                ],
              };
            }
          }
        }

        const previous = tracked?.grants.get(grant.grant_id);
        if (previous) {
          const refreshCheck = validateInPlaceRefresh(previous, grant);
          if (!refreshCheck.ok) {
            return refreshCheck;
          }
        }

        const merged = new Map<string, ScbGrant>(tracked?.grants ?? []);
        merged.set(grant.grant_id, structuredClone(grant));
        const nextBatch = [...merged.values()];

        const batchCheck = validateGrantBatch(
          nextBatch,
          advertised,
          allowNonExpiring,
        );
        if (!batchCheck.ok) {
          return batchCheck;
        }

        try {
          await sessionGrants.replace(
            resolved.sessionId,
            nextBatch,
            requestOptions,
          );
        } catch (error) {
          const mapped = mapDaemonMutationError(error);
          if (mapped) {
            return mapped;
          }
          throw error;
        }

        const state = getOrCreateSession(resolved.sessionId);
        state.grants = merged;
        return { ok: true };
      });
    },

    async revokeGrant(
      session: ScbSessionKey,
      grantId: string,
    ): Promise<boolean> {
      const resolved = resolveSessionId(session);
      if (!resolved.ok) {
        throw new Error(resolved.reason);
      }
      validatePathSegment(grantId, "grantId");

      return withSessionLock(resolved.sessionId, async () => {
        let revoked = false;
        try {
          const result = await sessionGrants.revoke(
            resolved.sessionId,
            grantId,
            requestOptions,
          );
          revoked = result.revoked;
        } catch (error) {
          if (error instanceof DaemonApiError && error.status === 404) {
            revoked = false;
          } else {
            throw error;
          }
        }

        const state = getOrCreateSession(resolved.sessionId);
        const removed = state.grants.get(grantId);
        if (removed) {
          state.grants.delete(grantId);
          for (const ph of collectPlaceholders(removed)) {
            state.revokedPlaceholders.add(ph);
          }
        }
        if (revoked || removed) {
          state.revokedGrantIds.add(grantId);
        }
        return revoked;
      });
    },

    async unbindSession(session: ScbSessionKey): Promise<boolean> {
      const resolved = resolveSessionId(session);
      if (!resolved.ok) {
        throw new Error(resolved.reason);
      }

      return withSessionLock(resolved.sessionId, async () => {
        let hadRemoteGrants = false;

        try {
          const active = await sessionGrants.list(
            resolved.sessionId,
            requestOptions,
          );
          hadRemoteGrants = active.length > 0;
          if (hadRemoteGrants) {
            await sessionGrants.replace(resolved.sessionId, [], requestOptions);
          }
        } catch (error) {
          if (
            error instanceof DaemonApiError &&
            (error.status === 404 || error.status === 410)
          ) {
            return sessions.delete(resolved.sessionId);
          }
          throw error;
        }

        const hadTracked = sessions.delete(resolved.sessionId);
        return hadTracked || hadRemoteGrants;
      });
    },
  };
}
