// Structurally verbatim Sandbox Credential Binding (SCB) v0.1 data model and
// `ScbSessionBinder` contract matching `@scb/core` without requiring an
// external runtime npm dependency.

export type ScbCapability =
  | "scb.core"
  | "scb.l7_rules"
  | "scb.inject"
  | "scb.basic_username"
  | "scb.query"
  | "scb.path_template"
  | "scb.aws_sigv4";

export type ScbAdmissionErrorCode =
  | "scb_invalid_grant"
  | "scb_unsupported"
  | "scb_grant_conflict";

export type ScbFileTemplate = {
  path: string;
  content: string;
  mode?: number;
  [extension: `x-${string}`]: unknown;
};

export type ScbAuthorizationPlacement = {
  kind: "authorization";
  scheme: string;
  [extension: `x-${string}`]: unknown;
};

export type ScbBasicPasswordPlacement = {
  kind: "authorization_basic_password";
  [extension: `x-${string}`]: unknown;
};

export type ScbHeaderPlacement = {
  kind: "header";
  name: string;
  prefix?: string;
  [extension: `x-${string}`]: unknown;
};

export type ScbBasicUsernamePlacement = {
  kind: "authorization_basic_username";
  [extension: `x-${string}`]: unknown;
};

export type ScbQueryPlacement = {
  kind: "query";
  param: string;
  [extension: `x-${string}`]: unknown;
};

export type ScbPathTemplatePlacement = {
  kind: "path_template";
  pattern: string;
  [extension: `x-${string}`]: unknown;
};

export type ScbAwsSigv4Placement = {
  kind: "aws_sigv4";
  service: string;
  region: string;
  [extension: `x-${string}`]: unknown;
};

export type ScbPlacement =
  | ScbAuthorizationPlacement
  | ScbBasicPasswordPlacement
  | ScbHeaderPlacement
  | ScbBasicUsernamePlacement
  | ScbQueryPlacement
  | ScbPathTemplatePlacement
  | ScbAwsSigv4Placement;

export type ScbHeaderLikePlacement =
  | ScbAuthorizationPlacement
  | ScbHeaderPlacement;

export type ScbCredentialDeclaration = {
  id: string;
  env?: string[];
  placeholder_prefix?: string;
  files?: ScbFileTemplate[];
  placements: ScbPlacement[];
  required?: boolean;
  [extension: `x-${string}`]: unknown;
};

export type ScbHttpRule = {
  action?: "allow" | "deny";
  methods?: string[];
  paths?: string[];
  [extension: `x-${string}`]: unknown;
};

export type ScbEndpointDeclaration = {
  host: string;
  port?: number;
  credentials?: string[];
  rules?: ScbHttpRule[];
  [extension: `x-${string}`]: unknown;
};

export type ScbProfile = {
  spec_version: "0.1";
  id: string;
  display_name?: string;
  description?: string;
  credentials: ScbCredentialDeclaration[];
  endpoints: ScbEndpointDeclaration[];
  [extension: `x-${string}`]: unknown;
};

export type ScbInlineSecret = {
  kind: "inline";
  value: string;
  [extension: `x-${string}`]: unknown;
};

export type ScbRefSecret = {
  kind: "ref";
  uri: string;
  [extension: `x-${string}`]: unknown;
};

export type ScbSecretDescriptor = ScbInlineSecret | ScbRefSecret;

export type ScbBindingEntry = {
  placeholder?: string;
  secret: ScbSecretDescriptor;
  [extension: `x-${string}`]: unknown;
};

export type ScbGrantMode = "placeholder" | "inject";

export type ScbGrant = {
  spec_version: "0.1";
  grant_id: string;
  profile: ScbProfile;
  mode?: ScbGrantMode;
  expires_at: string | null;
  bindings: Record<string, ScbBindingEntry>;
  [extension: `x-${string}`]: unknown;
};

export type ScbSubstrateKind = "native" | "forwarded";

export type ScbSessionKey = {
  readonly sessionId: string;
  readonly teamId?: string;
  readonly projectId?: string;
};

export type ScbGuestFile = {
  readonly path: string;
  readonly content: string;
  readonly mode: number;
  readonly grantId: string;
  readonly credentialId: string;
};

export type ScbGrantSummary = {
  readonly grantId: string;
  readonly profileId: string;
  readonly mode: ScbGrantMode;
  readonly hosts: readonly string[];
  readonly expiresAt: string | null;
  readonly expiresAtMs: number | null;
  readonly ttlMs: number | null;
  readonly expired: boolean;
};

export type ScbGuestArtifacts = {
  readonly guestEnv: Readonly<Record<string, string>>;
  readonly guestFiles: readonly ScbGuestFile[];
  readonly grants: readonly ScbGrantSummary[];
  readonly hosts: readonly string[];
  readonly nextExpiryMs: number | null;
};

export type ScbPrepareOptions = {
  readonly allowNonExpiring?: boolean;
  readonly nowMs?: number;
};

export type ScbPreparedSession<TNetworkConfig = undefined> =
  ScbGuestArtifacts & {
    readonly ok: true;
    readonly substrate: ScbSubstrateKind;
    readonly networkConfig: TNetworkConfig;
  };

export type ScbBinderFailure = {
  readonly ok: false;
  readonly error: ScbAdmissionErrorCode;
  readonly missing_capabilities: readonly ScbCapability[];
  readonly reasons: readonly string[];
};

export type ScbPrepareResult<TNetworkConfig = undefined> =
  | ScbPreparedSession<TNetworkConfig>
  | ScbBinderFailure;

export type ScbBindSessionOptions = {
  readonly allowNonExpiring?: boolean;
  readonly expectedSandboxName?: string;
};

export type ScbRefreshGrantOptions = {
  readonly allowNonExpiring?: boolean;
};

export type ScbBinderMutationResult = { readonly ok: true } | ScbBinderFailure;

/**
 * Runtime-agnostic session binder contract matching `@scb/core`'s
 * `ScbSessionBinder` interface.
 */
export interface ScbSessionBinder<TNetworkConfig = unknown> {
  readonly substrate: ScbSubstrateKind;
  readonly capabilities: readonly ScbCapability[];

  prepare(
    grants: readonly ScbGrant[],
    options?: ScbPrepareOptions,
  ): Promise<ScbPrepareResult<TNetworkConfig>>;

  replaceGrants(
    session: ScbSessionKey,
    grants: readonly ScbGrant[],
    options?: ScbBindSessionOptions,
  ): Promise<ScbBinderMutationResult>;

  refreshGrant(
    session: ScbSessionKey,
    grant: ScbGrant,
    options?: ScbRefreshGrantOptions,
  ): Promise<ScbBinderMutationResult>;

  revokeGrant(session: ScbSessionKey, grantId: string): Promise<boolean>;

  unbindSession(session: ScbSessionKey): Promise<boolean>;
}
