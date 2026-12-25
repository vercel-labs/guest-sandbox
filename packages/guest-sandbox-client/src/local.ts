import {
  daemonRequestJson,
  validatePathSegment,
  type LocalDaemonRequestOptions,
} from "./http.ts";
import type { ScbCapability, ScbGrant, ScbGrantMode } from "./scb-types.ts";

export interface ProviderCapabilities {
  provider: string;
  architectures?: string[];
  runtimes?: string[];
  features?: string[];
  [key: string]: unknown;
}

export interface DaemonCapabilities {
  version?: string;
  imageDigest?: string | null;
  mode?: string;
  provider?: ProviderCapabilities | string;
  defaultResources?: {
    vcpus?: number;
    memoryMiB?: number;
  };
  credentialBroker?: {
    protocolVersion?: number;
    authorizationHeader?: boolean;
    boundedLeases?: boolean;
    leaseExpiryHeader?: string;
    serviceRegistration?: {
      version?: number;
      sessionEndpoint?: string;
      protocols?: string[];
      guestPort?: number;
    };
    sessionTokens?: {
      version?: number;
      sessionEndpoint?: string;
      roles?: SessionTokenRole[] | string[];
    };
    scb?: {
      specVersion?: string;
      endpoint?: string;
      sessionEndpoint?: string;
      capabilities?: ScbCapability[] | string[];
    };
  };
  [key: string]: unknown;
}

/**
 * Secret-free summary returned by `/v1/local/sessions/{sessionId}/grants`.
 */
export interface DaemonGrantSummary {
  grant_id: string;
  profile_id: string;
  mode: ScbGrantMode;
  credential_count: number;
  endpoints: Array<[string, number]>;
  expires_at: string | null;
}

export interface SetSessionGrantsResult {
  grants: DaemonGrantSummary[];
  env: Record<string, string>;
  files: string[];
}

export interface RevokeSessionGrantResult {
  revoked: boolean;
  grant_id: string;
  grants: DaemonGrantSummary[];
}

export interface SandboxServiceRegistrationSpec {
  host: string;
  targetSandbox: string;
  targetPort: number;
  protocol?: "http";
}

export type SessionTokenRole = "owner" | "exec" | "read";

export interface SessionTokenSummary {
  tokenId: string;
  sessionId: string;
  role: SessionTokenRole;
  label?: string;
  createdAt: number;
  expiresAt?: number;
}

export interface CreateSessionTokenInput {
  role: SessionTokenRole;
  expiresInMs?: number;
  label?: string;
}

export interface CreateSessionTokenResult extends SessionTokenSummary {
  token: string;
}

export interface RevokeSessionTokenResult {
  revoked: boolean;
  tokenId: string;
  tokens: SessionTokenSummary[];
}

interface ListSessionTokensEnvelope {
  sessionId: string;
  tokens: SessionTokenSummary[];
}

export interface SandboxServiceBinding {
  host: string;
  targetSandboxId: string;
  targetSandboxName: string;
  targetPort: number;
  protocol: string;
  guestPort: number;
}

interface ListGrantsEnvelope {
  grants: DaemonGrantSummary[];
}

interface SessionServicesEnvelope {
  sessionId: string;
  services: SandboxServiceBinding[];
}

/**
 * Queries `GET /capabilities` on the local `guest-sandbox-daemon`.
 */
export async function getCapabilities(
  options?: LocalDaemonRequestOptions,
): Promise<DaemonCapabilities> {
  return daemonRequestJson<DaemonCapabilities>("/capabilities", {}, options);
}

/**
 * Session-ID-addressed helpers for `/v1/local/sessions/{sessionId}/grants`.
 */
export const sessionGrants = {
  /**
   * Lists active secret-free grant summaries for a running sandbox session.
   */
  async list(
    sessionId: string,
    options?: LocalDaemonRequestOptions,
  ): Promise<DaemonGrantSummary[]> {
    const safeSessionId = encodeURIComponent(
      validatePathSegment(sessionId, "sessionId"),
    );
    const envelope = await daemonRequestJson<ListGrantsEnvelope>(
      `/v1/local/sessions/${safeSessionId}/grants`,
      { method: "GET" },
      options,
    );
    return envelope.grants;
  },

  /**
   * Atomically replaces the active grant set for a running sandbox session via
   * `PUT /v1/local/sessions/{sessionId}/grants`.
   */
  async replace(
    sessionId: string,
    grants: readonly ScbGrant[],
    options?: LocalDaemonRequestOptions,
  ): Promise<SetSessionGrantsResult> {
    const safeSessionId = encodeURIComponent(
      validatePathSegment(sessionId, "sessionId"),
    );
    return daemonRequestJson<SetSessionGrantsResult>(
      `/v1/local/sessions/${safeSessionId}/grants`,
      {
        method: "PUT",
        body: grants,
      },
      options,
    );
  },

  /**
   * Refreshes active grant material on a running sandbox session via
   * `PUT /v1/local/sessions/{sessionId}/grants`.
   *
   * Note: the daemon's `PUT /v1/local/sessions/{sessionId}/grants` endpoint
   * replaces the full active grant set atomically. Pass the complete active
   * grant batch to preserve sibling grants, or use {@link createLocalScbBinder}
   * for stateful single-grant refresh.
   */
  async refresh(
    sessionId: string,
    grants: ScbGrant | readonly ScbGrant[],
    options?: LocalDaemonRequestOptions,
  ): Promise<SetSessionGrantsResult> {
    const batch = Array.isArray(grants) ? grants : [grants];
    return sessionGrants.replace(sessionId, batch, options);
  },

  /**
   * Revokes a single grant on a running sandbox session via
   * `DELETE /v1/local/sessions/{sessionId}/grants/{grantId}`.
   */
  async revoke(
    sessionId: string,
    grantId: string,
    options?: LocalDaemonRequestOptions,
  ): Promise<RevokeSessionGrantResult> {
    const safeSessionId = encodeURIComponent(
      validatePathSegment(sessionId, "sessionId"),
    );
    const safeGrantId = encodeURIComponent(
      validatePathSegment(grantId, "grantId"),
    );
    return daemonRequestJson<RevokeSessionGrantResult>(
      `/v1/local/sessions/${safeSessionId}/grants/${safeGrantId}`,
      { method: "DELETE" },
      options,
    );
  },
} as const;

/**
 * Session-ID-addressed helpers for `/v2/sandboxes/sessions/{sessionId}/services`.
 */
export const sessionServices = {
  /**
   * Lists host-brokered sandbox-to-sandbox service bindings for a session.
   */
  async list(
    sessionId: string,
    options?: LocalDaemonRequestOptions,
  ): Promise<SandboxServiceBinding[]> {
    const safeSessionId = encodeURIComponent(
      validatePathSegment(sessionId, "sessionId"),
    );
    const envelope = await daemonRequestJson<SessionServicesEnvelope>(
      `/v2/sandboxes/sessions/${safeSessionId}/services`,
      { method: "GET" },
      options,
    );
    return envelope.services;
  },

  /**
   * Replaces host-brokered sandbox-to-sandbox service bindings for a session.
   */
  async set(
    sessionId: string,
    services: readonly SandboxServiceRegistrationSpec[],
    options?: LocalDaemonRequestOptions,
  ): Promise<SandboxServiceBinding[]> {
    const safeSessionId = encodeURIComponent(
      validatePathSegment(sessionId, "sessionId"),
    );
    const envelope = await daemonRequestJson<SessionServicesEnvelope>(
      `/v2/sandboxes/sessions/${safeSessionId}/services`,
      {
        method: "POST",
        body: { services },
      },
      options,
    );
    return envelope.services;
  },
} as const;

/**
 * Session-ID-addressed helpers for `/v1/local/sessions/{sessionId}/tokens`
 * (RFC 0017 Phase 2 session-scoped bearer tokens: `owner`, `exec`, `read`).
 */
export const sessionTokens = {
  /**
   * Mints a new session-scoped bearer token (`owner`, `exec`, or `read`).
   * The raw `token` secret is returned once in the response.
   */
  async create(
    sessionId: string,
    input: CreateSessionTokenInput,
    options?: LocalDaemonRequestOptions,
  ): Promise<CreateSessionTokenResult> {
    const safeSessionId = encodeURIComponent(
      validatePathSegment(sessionId, "sessionId"),
    );
    return daemonRequestJson<CreateSessionTokenResult>(
      `/v1/local/sessions/${safeSessionId}/tokens`,
      {
        method: "POST",
        body: {
          role: input.role,
          ...(input.expiresInMs !== undefined
            ? { expiresInMs: input.expiresInMs }
            : {}),
          ...(input.label !== undefined ? { label: input.label } : {}),
        },
      },
      options,
    );
  },

  /**
   * Lists secret-free summaries of active session-scoped tokens for `sessionId`.
   */
  async list(
    sessionId: string,
    options?: LocalDaemonRequestOptions,
  ): Promise<SessionTokenSummary[]> {
    const safeSessionId = encodeURIComponent(
      validatePathSegment(sessionId, "sessionId"),
    );
    const envelope = await daemonRequestJson<ListSessionTokensEnvelope>(
      `/v1/local/sessions/${safeSessionId}/tokens`,
      { method: "GET" },
      options,
    );
    return envelope.tokens;
  },

  /**
   * Revokes a session token immediately (and any attenuated child tokens it delegated).
   */
  async revoke(
    sessionId: string,
    tokenId: string,
    options?: LocalDaemonRequestOptions,
  ): Promise<RevokeSessionTokenResult> {
    const safeSessionId = encodeURIComponent(
      validatePathSegment(sessionId, "sessionId"),
    );
    const safeTokenId = encodeURIComponent(
      validatePathSegment(tokenId, "tokenId"),
    );
    return daemonRequestJson<RevokeSessionTokenResult>(
      `/v1/local/sessions/${safeSessionId}/tokens/${safeTokenId}`,
      { method: "DELETE" },
      options,
    );
  },
} as const;
