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
  ScbGrant,
  ScbGrantMode,
  ScbGrantSummary,
  ScbGuestArtifacts,
  ScbGuestFile,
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

  if (prevMode === "placeholder") {
    for (const [credId, prevBinding] of Object.entries(previous.bindings)) {
      const nextBinding = next.bindings[credId];
      if (
        nextBinding &&
        prevBinding.placeholder !== undefined &&
        nextBinding.placeholder !== prevBinding.placeholder
      ) {
        reasons.push(
          `grant "${next.grant_id}" credential "${credId}" must keep its placeholder immutable during refresh`,
        );
      }
    }
  }

  const prevEndpoints = new Set(
    previous.profile.endpoints.map((ep) => endpointKey(ep.host, ep.port)),
  );
  for (const ep of next.profile.endpoints) {
    const key = endpointKey(ep.host, ep.port);
    if (!prevEndpoints.has(key)) {
      reasons.push(
        `grant "${next.grant_id}" cannot widen endpoint scope to "${ep.host}" during in-place refresh`,
      );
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

      const allowNonExpiring =
        bindOptions?.allowNonExpiring ?? options?.allowNonExpiring ?? false;
      const checked = validateGrantBatch(grants, advertised, allowNonExpiring);
      if (!checked.ok) {
        return checked;
      }

      const tracked = sessions.get(resolved.sessionId);
      if (tracked) {
        for (const grant of grants) {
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
      }

      try {
        await sessionGrants.replace(resolved.sessionId, grants, requestOptions);
      } catch (error) {
        const mapped = mapDaemonMutationError(error);
        if (mapped) {
          return mapped;
        }
        throw error;
      }

      const nextState = getOrCreateSession(resolved.sessionId);
      const nextIds = new Set(grants.map((grant) => grant.grant_id));
      for (const [prevId, prevGrant] of nextState.grants) {
        if (!nextIds.has(prevId)) {
          for (const ph of collectPlaceholders(prevGrant)) {
            nextState.revokedPlaceholders.add(ph);
          }
        }
      }
      nextState.grants.clear();
      for (const grant of grants) {
        nextState.revokedGrantIds.delete(grant.grant_id);
        nextState.grants.set(grant.grant_id, structuredClone(grant));
      }

      return { ok: true };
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

      const allowNonExpiring =
        refreshOptions?.allowNonExpiring ?? options?.allowNonExpiring ?? false;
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
    },

    async unbindSession(session: ScbSessionKey): Promise<boolean> {
      const resolved = resolveSessionId(session);
      if (!resolved.ok) {
        throw new Error(resolved.reason);
      }

      const hadTracked = sessions.delete(resolved.sessionId);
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
          return hadTracked;
        }
        throw error;
      }

      return hadTracked || hadRemoteGrants;
    },
  };
}
