import { gzipSync } from "node:zlib";

const POLL_INTERVAL_MS = 200;
const TAR_BLOCK_SIZE = 512;

export type SandboxStatus =
  | "running"
  | "stopped"
  | "aborted"
  | "failed"
  | "snapshotting"
  | "stopping"
  | "pending";

export interface SandboxRoute {
  port: number;
  subdomain?: string;
  url: string;
  webSocketUrl?: string;
}

export interface SandboxSource {
  type: "snapshot";
  snapshotId: string;
}

export interface SandboxResources {
  vcpus?: number;
  memory?: number;
  memoryMib?: number;
  diskMib?: number;
}

export interface NetworkPolicyRule {
  transform?: unknown[];
  match?: unknown;
  forwardURL?: string;
}

export interface NetworkPolicySubnets {
  allow?: string[];
  deny?: string[];
}

export type NetworkPolicy =
  | "allow-all"
  | "deny-all"
  | {
      mode?: "allow-all" | "deny-all" | "allow-list";
      allow?: string[] | Record<string, NetworkPolicyRule[]>;
      subnets?: NetworkPolicySubnets;
    };

export type SandboxArchitecture = "arm64" | "amd64";

export interface SandboxCreateOptions {
  name?: string;
  persistent?: boolean | "processes";
  ports?: number[];
  timeout?: number;
  runtime?: string;
  image?: string;
  architecture?: SandboxArchitecture;
  source?: SandboxSource;
  resources?: SandboxResources;
  networkPolicy?: NetworkPolicy;
  env?: Record<string, string>;
  tags?: Record<string, string>;
  __userlandSpawning?: boolean;
  signal?: AbortSignal;
}

export interface SandboxUpdateOptions {
  ports?: number[];
  timeout?: number;
  networkPolicy?: NetworkPolicy;
  signal?: AbortSignal;
}

export interface ListSandboxesOptions {
  namePrefix?: string;
  sortBy?: string;
  sortOrder?: string;
  limit?: number;
  cursor?: string;
  signal?: AbortSignal;
}

export interface ListSandboxesResult {
  sandboxes: SandboxRecord[];
  pagination: {
    next: string | null;
  };
}

export interface ListSnapshotsOptions {
  sandboxName?: string;
  limit?: number;
  cursor?: string;
  signal?: AbortSignal;
}

export interface ListSnapshotsResult {
  snapshots: SnapshotResult[];
  pagination: {
    next: string | null;
  };
}

export interface RunCommandOptions {
  cmd: string;
  args?: string[];
  cwd?: string;
  env?: Record<string, string>;
  timeout?: number;
  sudo?: boolean;
  wait?: boolean;
  logs?: boolean;
  signal?: AbortSignal;
  detached?: boolean;
}

export interface VMFile {
  path: string;
  content: BufferSource | string;
  mode?: number;
}

export interface CommandLog {
  stream: "stdout" | "stderr";
  data: string;
}

export type CommandOutputStream = "stdout" | "stderr" | "both";

export interface CommandWaitResult {
  exitCode: number | null;
}

export interface SnapshotResult {
  snapshotId: string;
  sourceSessionId?: string;
  status?: "created" | "deleted" | "failed";
  sizeBytes?: number;
  createdAt?: Date;
  expiresAt?: Date | null;
}

export interface SandboxServiceRegistrationSpec {
  host: string;
  targetSandbox: string;
  targetPort: number;
  protocol?: "http";
}

export interface SandboxServiceBinding {
  host: string;
  targetSandboxId: string;
  targetSandboxName: string;
  targetPort: number;
  protocol: string;
  guestPort: number;
}

export interface DaemonHealth {
  ok: boolean;
}

export interface ProviderCapabilities {
  provider: string;
  architectures?: string[];
  runtimes?: string[];
  features?: string[];
  [key: string]: unknown;
}

export interface DaemonCapabilities {
  runtimeVersion?: string;
  imageDigest?: string;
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
    scb?: {
      specVersion?: string;
      endpoint?: string;
      sessionEndpoint?: string;
      capabilities?: string[];
    };
  };
  [key: string]: unknown;
}

export interface SandboxRecord {
  name: string;
  persistent: boolean;
  persistenceMode?: "processes";
  region?: string;
  vcpus: number;
  memory: number;
  resources?: {
    vcpus?: number;
    memoryMib?: number;
    diskMib?: number | null;
  };
  tags?: Record<string, string>;
  runtime?: string;
  image?: string;
  architecture?: SandboxArchitecture;
  timeout?: number;
  createdAt: number;
  updatedAt?: number;
  currentSessionId: string;
  currentSnapshotId?: string;
  status: SandboxStatus;
  statusUpdatedAt?: number;
  cwd?: string;
}

export interface SessionRecord {
  id: string;
  memory: number;
  vcpus: number;
  region?: string;
  runtime?: string;
  timeout?: number;
  status: SandboxStatus;
  requestedAt?: number;
  startedAt?: number;
  createdAt: number;
  updatedAt?: number;
  stoppedAt?: number;
  cwd?: string;
  sourceSnapshotId?: string;
  snapshottedAt?: number;
}

export interface GuestSandboxClientOptions {
  endpoint?: string;
  daemonUrl?: string;
  token?: string;
  fetch?: typeof fetch;
}

export interface SandboxEnvelope {
  sandbox: SandboxRecord;
  session: SessionRecord;
  routes: SandboxRoute[];
}

export type ScbGrantMode = "placeholder" | "inject";

export interface ScbGrantSummary {
  grant_id: string;
  profile_id: string;
  mode: ScbGrantMode;
  credential_count: number;
  endpoints: [string, number][];
  expires_at: string | null;
}

export type ScbGrantInput = Record<string, unknown>;

export interface ScbSetGrantsResult {
  grants: ScbGrantSummary[];
  env: Record<string, string>;
  files: string[];
}

export interface ScbRevokeGrantResult {
  revoked: boolean;
  grant_id: string;
  grants: ScbGrantSummary[];
}

interface ScbListGrantsEnvelope {
  grants: ScbGrantSummary[];
}

interface SdkSessionEnvelope {
  session: SessionRecord;
  routes?: SandboxRoute[];
}

interface SdkUpdateSandboxEnvelope {
  sandbox: SandboxRecord;
  routes: SandboxRoute[];
}

interface SdkStopEnvelope {
  session: SessionRecord;
  sandbox: SandboxRecord;
}

export interface CommandRecord {
  id: string;
  name: string;
  args: string[];
  cwd: string;
  sessionId: string;
  exitCode: number | null;
  startedAt: number;
}

interface SdkCommandEnvelope {
  command: CommandRecord;
}

interface SdkSnapshotRecord {
  id: string;
  sourceSessionId: string;
  region?: string;
  status: "created" | "deleted" | "failed";
  sizeBytes?: number;
  createdAt: number;
  updatedAt?: number;
}

interface SdkSnapshotEnvelope {
  snapshot: SdkSnapshotRecord;
  session: SessionRecord;
}

interface SdkServicesEnvelope {
  sessionId: string;
  services: SandboxServiceBinding[];
}

interface DaemonErrorBody {
  code?: string;
  message?: string;
}

interface DaemonRequestInit {
  method?: string | undefined;
  body?: unknown;
  rawBody?: Uint8Array | undefined;
  headers?: Record<string, string> | undefined;
  signal?: AbortSignal | undefined;
}

let defaultClient: GuestSandboxClient | undefined;

export function configureGuestSandbox(
  options: GuestSandboxClientOptions,
): void {
  defaultClient = new GuestSandboxClient(options);
}

export class APIError extends Error {
  readonly status: number;
  readonly json?: DaemonErrorBody;
  readonly text?: string;

  static async fromResponse(response: Response): Promise<APIError> {
    const text = await response.text();
    let json: DaemonErrorBody | undefined;
    try {
      json = text ? (JSON.parse(text) as DaemonErrorBody) : undefined;
    } catch {
      // Keep raw text below.
    }
    const message =
      json?.message ?? (text || `Status code ${response.status} is not ok`);
    return new APIError(
      message,
      dropUndefined({ status: response.status, json, text }) as {
        status: number;
        json?: DaemonErrorBody;
        text?: string;
      },
    );
  }

  constructor(
    message: string,
    options: { status: number; json?: DaemonErrorBody; text?: string },
  ) {
    super(message);
    this.name = "APIError";
    this.status = options.status;
    if (options.json !== undefined) this.json = options.json;
    if (options.text !== undefined) this.text = options.text;
  }
}

export class GuestSandboxClient {
  readonly endpoint: string;
  private readonly token: string | undefined;
  private readonly fetchImpl: typeof fetch;

  constructor(options: GuestSandboxClientOptions = {}) {
    const endpoint =
      options.endpoint ??
      options.daemonUrl ??
      process.env.GUEST_SANDBOX_ENDPOINT ??
      process.env.GUEST_SANDBOX_DAEMON_URL;
    if (!endpoint) {
      throw new Error(
        "guest-sandbox endpoint is required; pass endpoint or set GUEST_SANDBOX_ENDPOINT",
      );
    }
    this.endpoint = trimTrailingSlash(endpoint);
    this.token = options.token ?? process.env.GUEST_SANDBOX_TOKEN;
    this.fetchImpl = options.fetch ?? fetch;
  }

  async health(params: { signal?: AbortSignal } = {}): Promise<DaemonHealth> {
    throwIfAborted(params.signal);
    return this.request<DaemonHealth>(
      "/health",
      requestOptions({ signal: params.signal }),
    );
  }

  async capabilities(
    params: { signal?: AbortSignal } = {},
  ): Promise<DaemonCapabilities> {
    throwIfAborted(params.signal);
    return this.request<DaemonCapabilities>(
      "/capabilities",
      requestOptions({ signal: params.signal }),
    );
  }

  async create(options: SandboxCreateOptions = {}): Promise<Sandbox> {
    throwIfAborted(options.signal);
    const ports = options.ports?.map(validatePort);
    const body = {
      name: options.name,
      persistent: options.persistent,
      ports,
      timeout: options.timeout,
      runtime: options.source ? undefined : options.runtime,
      image: options.source ? undefined : options.image,
      architecture: options.architecture,
      source: options.source,
      resources: options.resources
        ? {
            vcpus: options.resources.vcpus,
            memory: options.resources.memory,
            memoryMib: options.resources.memoryMib,
            diskMib: options.resources.diskMib,
          }
        : undefined,
      networkPolicy:
        options.networkPolicy === undefined
          ? undefined
          : serializeNetworkPolicy(options.networkPolicy),
      env: options.env,
      tags: options.tags,
      __userlandSpawning: options.__userlandSpawning,
    };

    const envelope = await this.request<SandboxEnvelope>(
      "/v2/sandboxes",
      requestOptions({
        method: "POST",
        body,
        signal: options.signal,
      }),
    );
    return new Sandbox(this, envelope);
  }

  async get(params: {
    name?: string;
    sandboxId?: string;
    resume?: boolean;
    signal?: AbortSignal;
  }): Promise<Sandbox> {
    throwIfAborted(params.signal);
    const identifier = params.name ?? params.sandboxId;
    if (!identifier) {
      throw new Error("sandbox name or sandboxId is required");
    }
    const query = params.resume ? "?resume=true" : "";
    const envelope = await this.request<SandboxEnvelope>(
      `/v2/sandboxes/${encodeURIComponent(identifier)}${query}`,
      requestOptions({ signal: params.signal }),
    );
    return new Sandbox(this, envelope);
  }

  async list(options: ListSandboxesOptions = {}): Promise<ListSandboxesResult> {
    throwIfAborted(options.signal);
    const search = buildQuery({
      namePrefix: options.namePrefix,
      sortBy: options.sortBy,
      sortOrder: options.sortOrder,
      limit: options.limit,
      cursor: options.cursor,
    });
    return this.request<ListSandboxesResult>(
      `/v2/sandboxes${search}`,
      requestOptions({ signal: options.signal }),
    );
  }

  async delete(params: {
    name?: string;
    sandboxId?: string;
    signal?: AbortSignal;
  }): Promise<SandboxRecord> {
    throwIfAborted(params.signal);
    const identifier = params.name ?? params.sandboxId;
    if (!identifier) {
      throw new Error("sandbox name or sandboxId is required");
    }
    const response = await this.request<{ sandbox: SandboxRecord }>(
      `/v2/sandboxes/${encodeURIComponent(identifier)}`,
      requestOptions({ method: "DELETE", signal: params.signal }),
    );
    return response.sandbox;
  }

  async listSnapshots(
    options: ListSnapshotsOptions = {},
  ): Promise<ListSnapshotsResult> {
    throwIfAborted(options.signal);
    const search = buildQuery({
      sandboxName: options.sandboxName,
      limit: options.limit,
      cursor: options.cursor,
    });
    const response = await this.request<{
      snapshots: SdkSnapshotRecord[];
      pagination: { next: string | null };
    }>(
      `/v2/sandboxes/snapshots${search}`,
      requestOptions({ signal: options.signal }),
    );
    return {
      snapshots: response.snapshots.map(toSnapshotResult),
      pagination: response.pagination,
    };
  }

  async deleteSnapshot(params: {
    snapshotId: string;
    signal?: AbortSignal;
  }): Promise<void> {
    throwIfAborted(params.signal);
    await this.request(
      `/v2/sandboxes/snapshots/${encodeURIComponent(params.snapshotId)}`,
      requestOptions({ method: "DELETE", signal: params.signal }),
    );
  }

  async request<T>(path: string, init: DaemonRequestInit = {}): Promise<T> {
    const response = await this.requestRaw(path, init);
    if (response.status === 204) {
      return undefined as T;
    }
    return (await response.json()) as T;
  }

  async requestRaw(
    path: string,
    init: DaemonRequestInit = {},
  ): Promise<Response> {
    const headers: Record<string, string> = {};
    if (this.token) {
      headers.authorization = `Bearer ${this.token}`;
    }
    if (init.body !== undefined) {
      headers["content-type"] = "application/json";
    }
    if (init.headers) {
      Object.assign(headers, init.headers);
    }

    const requestBody =
      init.rawBody !== undefined
        ? Buffer.from(init.rawBody)
        : init.body !== undefined
          ? JSON.stringify(dropUndefined(init.body))
          : undefined;

    const requestInit: RequestInit = dropUndefined({
      method: init.method ?? "GET",
      headers: Object.keys(headers).length > 0 ? headers : undefined,
      body: requestBody,
      signal: init.signal,
    }) as RequestInit;

    const response = await this.fetchImpl(
      `${this.endpoint}${path}`,
      requestInit,
    );

    if (!response.ok) {
      throw await APIError.fromResponse(response);
    }

    return response;
  }
}

export class Sandbox {
  static create(options?: SandboxCreateOptions): Promise<Sandbox> {
    return getDefaultClient().create(options);
  }

  static get(params: {
    name?: string;
    sandboxId?: string;
    resume?: boolean;
    signal?: AbortSignal;
  }): Promise<Sandbox> {
    return getDefaultClient().get(params);
  }

  static list(options?: ListSandboxesOptions): Promise<ListSandboxesResult> {
    return getDefaultClient().list(options);
  }

  private readonly client: GuestSandboxClient;
  private sandboxRecord: SandboxRecord;
  private sessionRecord: SessionRecord;
  private routeList: SandboxRoute[];

  constructor(client: GuestSandboxClient, envelope: SandboxEnvelope) {
    this.client = client;
    this.sandboxRecord = envelope.sandbox;
    this.sessionRecord = envelope.session;
    this.routeList = envelope.routes;
  }

  get sandboxId(): string {
    return this.sandboxRecord.name;
  }

  get sessionId(): string {
    return this.sessionRecord.id;
  }

  get name(): string {
    return this.sandboxRecord.name;
  }

  get persistent(): boolean {
    return this.sandboxRecord.persistent;
  }

  get image(): string | undefined {
    return this.sandboxRecord.image;
  }

  get architecture(): SandboxArchitecture | undefined {
    return this.sandboxRecord.architecture;
  }

  get cwd(): string | undefined {
    return this.sandboxRecord.cwd;
  }

  get status(): SandboxStatus {
    return this.sessionRecord.status;
  }

  get routes(): SandboxRoute[] {
    return this.routeList.map((route) => ({ ...route }));
  }

  get sandbox(): SandboxRecord {
    return { ...this.sandboxRecord };
  }

  get session(): SessionRecord {
    return { ...this.sessionRecord };
  }

  async refresh(params?: { signal?: AbortSignal }): Promise<this> {
    throwIfAborted(params?.signal);
    const envelope = await this.client.request<SandboxEnvelope>(
      `/v2/sandboxes/${encodeURIComponent(this.name)}`,
      requestOptions({ signal: params?.signal }),
    );
    this.applyEnvelope(envelope);
    return this;
  }

  async resume(params?: { signal?: AbortSignal }): Promise<this> {
    throwIfAborted(params?.signal);
    const envelope = await this.client.request<SandboxEnvelope>(
      `/v2/sandboxes/${encodeURIComponent(this.name)}?resume=true`,
      requestOptions({ signal: params?.signal }),
    );
    this.applyEnvelope(envelope);
    return this;
  }

  async getSession(params?: { signal?: AbortSignal }): Promise<SessionRecord> {
    throwIfAborted(params?.signal);
    const response = await this.client.request<SdkSessionEnvelope>(
      `/v2/sandboxes/sessions/${encodeURIComponent(this.sessionId)}`,
      requestOptions({ signal: params?.signal }),
    );
    this.sessionRecord = response.session;
    if (response.routes) {
      this.routeList = response.routes;
    }
    return this.session;
  }

  async update(options: SandboxUpdateOptions): Promise<this> {
    throwIfAborted(options.signal);
    const response = await this.client.request<SdkUpdateSandboxEnvelope>(
      `/v2/sandboxes/${encodeURIComponent(this.name)}`,
      requestOptions({
        method: "PATCH",
        body: {
          ports: options.ports?.map(validatePort),
          timeout: options.timeout,
          networkPolicy:
            options.networkPolicy === undefined
              ? undefined
              : serializeNetworkPolicy(options.networkPolicy),
        },
        signal: options.signal,
      }),
    );
    this.sandboxRecord = response.sandbox;
    this.routeList = response.routes;
    return this;
  }

  async delete(params?: { signal?: AbortSignal }): Promise<void> {
    throwIfAborted(params?.signal);
    const response = await this.client.request<{ sandbox: SandboxRecord }>(
      `/v2/sandboxes/${encodeURIComponent(this.name)}`,
      requestOptions({ method: "DELETE", signal: params?.signal }),
    );
    this.sandboxRecord = response.sandbox;
    this.sessionRecord = {
      ...this.sessionRecord,
      status: response.sandbox.status,
    };
  }

  async runCommand(options: RunCommandOptions): Promise<Command> {
    throwIfAborted(options.signal);
    const shouldWait =
      options.wait !== undefined ? options.wait : !options.detached;
    const response = await this.client.requestRaw(
      `/v2/sandboxes/sessions/${encodeURIComponent(this.sessionId)}/cmd`,
      requestOptions({
        method: "POST",
        body: {
          command: options.cmd,
          args: options.args,
          cwd: options.cwd,
          env: options.env,
          wait: shouldWait,
          logs: options.logs,
          timeout: options.timeout,
          sudo: options.sudo,
        },
        signal: options.signal,
      }),
    );

    const contentType = response.headers.get("content-type") ?? "";
    if (shouldWait && contentType.includes("ndjson")) {
      const text = await response.text();
      return parseWaitedCommandNdjson(this.client, text);
    }

    const envelope = (await response.json()) as SdkCommandEnvelope;
    return new Command(this.client, envelope.command);
  }

  async getCommand(
    cmdId: string,
    params?: { wait?: boolean; signal?: AbortSignal },
  ): Promise<Command> {
    throwIfAborted(params?.signal);
    const query = params?.wait ? "?wait=true" : "";
    const envelope = await this.client.request<SdkCommandEnvelope>(
      `/v2/sandboxes/sessions/${encodeURIComponent(this.sessionId)}/cmd/${encodeURIComponent(cmdId)}${query}`,
      requestOptions({ signal: params?.signal }),
    );
    return new Command(this.client, envelope.command);
  }

  async readFile(
    filePath: string,
    params?: { cwd?: string; signal?: AbortSignal },
  ): Promise<Uint8Array> {
    throwIfAborted(params?.signal);
    const response = await this.client.requestRaw(
      `/v2/sandboxes/sessions/${encodeURIComponent(this.sessionId)}/fs/read`,
      requestOptions({
        method: "POST",
        body: {
          path: filePath,
          cwd: params?.cwd,
        },
        signal: params?.signal,
      }),
    );
    return new Uint8Array(await response.arrayBuffer());
  }

  async writeFiles(
    files: VMFile[],
    params?: { cwd?: string; signal?: AbortSignal },
  ): Promise<void> {
    throwIfAborted(params?.signal);
    const archive = encodeTarGz(files);
    const headers: Record<string, string> = {
      "content-type": "application/gzip",
    };
    if (params?.cwd !== undefined) {
      headers["x-cwd"] = params.cwd;
    }
    await this.client.request(
      `/v2/sandboxes/sessions/${encodeURIComponent(this.sessionId)}/fs/write`,
      requestOptions({
        method: "POST",
        rawBody: archive,
        headers,
        signal: params?.signal,
      }),
    );
  }

  async extendTimeout(
    duration: number,
    params?: { signal?: AbortSignal },
  ): Promise<void> {
    throwIfAborted(params?.signal);
    const response = await this.client.request<SdkSessionEnvelope>(
      `/v2/sandboxes/sessions/${encodeURIComponent(this.sessionId)}/extend-timeout`,
      requestOptions({
        method: "POST",
        body: { duration },
        signal: params?.signal,
      }),
    );
    this.sessionRecord = response.session;
  }

  async stop(params?: { signal?: AbortSignal }): Promise<void> {
    throwIfAborted(params?.signal);
    const response = await this.client.request<SdkStopEnvelope>(
      `/v2/sandboxes/sessions/${encodeURIComponent(this.sessionId)}/stop`,
      requestOptions({
        method: "POST",
        signal: params?.signal,
      }),
    );
    this.sessionRecord = response.session;
    this.sandboxRecord = response.sandbox;
  }

  async updateNetworkPolicy(
    policy: NetworkPolicy,
    params?: { leaseExpiresAt?: number; signal?: AbortSignal },
  ): Promise<void> {
    throwIfAborted(params?.signal);
    const headers =
      params?.leaseExpiresAt !== undefined
        ? {
            "X-Guest-Sandbox-Lease-Expires-At": String(params.leaseExpiresAt),
          }
        : undefined;
    const response = await this.client.request<SdkSessionEnvelope>(
      `/v2/sandboxes/sessions/${encodeURIComponent(this.sessionId)}/network-policy`,
      requestOptions({
        method: "POST",
        body: serializeNetworkPolicy(policy),
        headers,
        signal: params?.signal,
      }),
    );
    this.sessionRecord = response.session;
  }

  async snapshot(params?: {
    expiration?: number;
    signal?: AbortSignal;
  }): Promise<SnapshotResult> {
    throwIfAborted(params?.signal);
    const response = await this.client.request<SdkSnapshotEnvelope>(
      `/v2/sandboxes/sessions/${encodeURIComponent(this.sessionId)}/snapshot`,
      requestOptions({
        method: "POST",
        body:
          params?.expiration !== undefined
            ? { expiration: params.expiration }
            : {},
        signal: params?.signal,
      }),
    );
    this.sessionRecord = response.session;
    return toSnapshotResult(response.snapshot);
  }

  async getServices(params?: {
    signal?: AbortSignal;
  }): Promise<SandboxServiceBinding[]> {
    throwIfAborted(params?.signal);
    const response = await this.client.request<SdkServicesEnvelope>(
      `/v2/sandboxes/sessions/${encodeURIComponent(this.sessionId)}/services`,
      requestOptions({ signal: params?.signal }),
    );
    return response.services;
  }

  async setGrants(
    grants: ScbGrantInput[],
    params?: { signal?: AbortSignal },
  ): Promise<ScbSetGrantsResult> {
    throwIfAborted(params?.signal);
    return this.client.request<ScbSetGrantsResult>(
      `/v1/local/sessions/${encodeURIComponent(this.sessionId)}/grants`,
      requestOptions({
        method: "PUT",
        body: grants,
        signal: params?.signal,
      }),
    );
  }

  async listGrants(params?: {
    signal?: AbortSignal;
  }): Promise<ScbGrantSummary[]> {
    throwIfAborted(params?.signal);
    const response = await this.client.request<ScbListGrantsEnvelope>(
      `/v1/local/sessions/${encodeURIComponent(this.sessionId)}/grants`,
      requestOptions({ signal: params?.signal }),
    );
    return response.grants;
  }

  async revokeGrant(
    grantId: string,
    params?: { signal?: AbortSignal },
  ): Promise<ScbRevokeGrantResult> {
    throwIfAborted(params?.signal);
    if (
      grantId.length === 0 ||
      grantId === "." ||
      grantId === ".." ||
      grantId.includes("/") ||
      grantId.includes("\\")
    ) {
      throw new Error("grantId must be a valid single path segment");
    }
    return this.client.request<ScbRevokeGrantResult>(
      `/v1/local/sessions/${encodeURIComponent(this.sessionId)}/grants/${encodeURIComponent(grantId)}`,
      requestOptions({
        method: "DELETE",
        signal: params?.signal,
      }),
    );
  }

  async setServices(
    services: SandboxServiceRegistrationSpec[],
    params?: { signal?: AbortSignal },
  ): Promise<SandboxServiceBinding[]> {
    throwIfAborted(params?.signal);
    const response = await this.client.request<SdkServicesEnvelope>(
      `/v2/sandboxes/sessions/${encodeURIComponent(this.sessionId)}/services`,
      requestOptions({
        method: "POST",
        body: { services },
        signal: params?.signal,
      }),
    );
    return response.services;
  }

  private applyEnvelope(envelope: SandboxEnvelope): void {
    this.sandboxRecord = envelope.sandbox;
    this.sessionRecord = envelope.session;
    this.routeList = envelope.routes;
  }
}

export class Command {
  private readonly client: GuestSandboxClient;
  private info: CommandRecord;
  private bufferedLogs: CommandLog[] | undefined;

  constructor(
    client: GuestSandboxClient,
    info: CommandRecord,
    bufferedLogs?: CommandLog[],
  ) {
    this.client = client;
    this.info = info;
    this.bufferedLogs = bufferedLogs;
  }

  get cmdId(): string {
    return this.info.id;
  }

  get sessionId(): string {
    return this.info.sessionId;
  }

  get exitCode(): number | null {
    return this.info.exitCode;
  }

  async *logs(params?: { signal?: AbortSignal }): AsyncIterable<CommandLog> {
    throwIfAborted(params?.signal);
    if (this.bufferedLogs !== undefined) {
      for (const entry of this.bufferedLogs) {
        yield entry;
      }
      return;
    }

    const response = await this.client.requestRaw(
      `/v2/sandboxes/sessions/${encodeURIComponent(this.sessionId)}/cmd/${encodeURIComponent(this.cmdId)}/logs`,
      requestOptions({ signal: params?.signal }),
    );
    const text = await response.text();
    for (const entry of parseLogNdjson(text)) {
      yield entry;
    }
  }

  async output(
    stream: CommandOutputStream = "both",
    params?: { signal?: AbortSignal },
  ): Promise<string> {
    await this.wait(params);
    let stdout = "";
    let stderr = "";
    for await (const chunk of this.logs(params)) {
      if (chunk.stream === "stdout") stdout += chunk.data;
      else stderr += chunk.data;
    }
    if (stream === "stdout") return stdout;
    if (stream === "stderr") return stderr;
    return stdout + stderr;
  }

  stdout(params?: { signal?: AbortSignal }): Promise<string> {
    return this.output("stdout", params);
  }

  stderr(params?: { signal?: AbortSignal }): Promise<string> {
    return this.output("stderr", params);
  }

  async wait(params?: { signal?: AbortSignal }): Promise<CommandWaitResult> {
    while (this.info.exitCode === null) {
      throwIfAborted(params?.signal);
      const envelope = await this.client.request<SdkCommandEnvelope>(
        `/v2/sandboxes/sessions/${encodeURIComponent(this.sessionId)}/cmd/${encodeURIComponent(this.cmdId)}?wait=true`,
        requestOptions({ signal: params?.signal }),
      );
      this.info = envelope.command;
      if (this.info.exitCode === null) {
        await delay(POLL_INTERVAL_MS);
      }
    }
    return { exitCode: this.exitCode };
  }

  async kill(params?: {
    signal?: number | AbortSignal;
    abortSignal?: AbortSignal;
  }): Promise<void> {
    const posixSignal =
      typeof params?.signal === "number" ? params.signal : undefined;
    const abortSignal =
      params?.abortSignal ??
      (typeof params?.signal === "number" ? undefined : params?.signal);
    throwIfAborted(abortSignal);
    const envelope = await this.client.request<SdkCommandEnvelope>(
      `/v2/sandboxes/sessions/${encodeURIComponent(this.sessionId)}/cmd/${encodeURIComponent(this.cmdId)}/kill`,
      requestOptions({
        method: "POST",
        body: posixSignal !== undefined ? { signal: posixSignal } : {},
        signal: abortSignal,
      }),
    );
    this.info = envelope.command;
  }
}

function serializeNetworkPolicy(
  policy: NetworkPolicy,
): Record<string, unknown> {
  if (policy === "allow-all" || policy === "deny-all") {
    return { mode: policy };
  }
  return dropUndefined({
    mode: policy.mode,
    allow: policy.allow,
    subnets: policy.subnets,
  }) as Record<string, unknown>;
}

function toSnapshotResult(snapshot: SdkSnapshotRecord): SnapshotResult {
  return dropUndefined({
    snapshotId: snapshot.id,
    sourceSessionId: snapshot.sourceSessionId,
    status: snapshot.status,
    sizeBytes: snapshot.sizeBytes,
    createdAt: new Date(snapshot.createdAt),
    expiresAt: null,
  }) as SnapshotResult;
}

function parseWaitedCommandNdjson(
  client: GuestSandboxClient,
  text: string,
): Command {
  let command: CommandRecord | undefined;
  const logs: CommandLog[] = [];
  let sawLog = false;

  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const record = JSON.parse(trimmed) as
      | SdkCommandEnvelope
      | { stream: "stdout" | "stderr"; data: string }
      | { stream: "error"; data: { code?: string; message?: string } };
    if ("command" in record) {
      command = record.command;
    } else if ("stream" in record) {
      if (record.stream === "error") {
        throw Object.assign(
          new Error(record.data.message ?? "command log stream error"),
          { code: record.data.code },
        );
      }
      sawLog = true;
      logs.push({ stream: record.stream, data: record.data });
    }
  }

  if (!command) {
    throw new Error("daemon command stream did not include a command record");
  }
  return new Command(client, command, sawLog ? logs : undefined);
}

function parseLogNdjson(text: string): CommandLog[] {
  const logs: CommandLog[] = [];
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const record = JSON.parse(trimmed) as
      | { stream: "stdout" | "stderr"; data: string }
      | { stream: "error"; data: { code?: string; message?: string } };
    if (record.stream === "error") {
      throw Object.assign(
        new Error(record.data.message ?? "command log stream error"),
        { code: record.data.code },
      );
    }
    logs.push({ stream: record.stream, data: record.data });
  }
  return logs;
}

function encodeTarGz(files: VMFile[]): Uint8Array {
  const chunks: Buffer[] = [];
  for (const file of files) {
    const content = toBuffer(file.content);
    const header = buildTarHeader(
      file.path,
      content.length,
      file.mode ?? 0o644,
    );
    chunks.push(header, content);
    const remainder = content.length % TAR_BLOCK_SIZE;
    if (remainder !== 0) {
      chunks.push(Buffer.alloc(TAR_BLOCK_SIZE - remainder));
    }
  }
  chunks.push(Buffer.alloc(TAR_BLOCK_SIZE * 2));
  return gzipSync(Buffer.concat(chunks));
}

function buildTarHeader(filePath: string, size: number, mode: number): Buffer {
  const header = Buffer.alloc(TAR_BLOCK_SIZE);
  const { name, prefix } = splitTarPath(filePath);
  header.write(name, 0, 100, "utf8");
  header.write(
    `${(mode & 0o7777).toString(8).padStart(7, "0")}\0`,
    100,
    8,
    "ascii",
  );
  header.write("0000000\0", 108, 8, "ascii");
  header.write("0000000\0", 116, 8, "ascii");
  header.write(`${size.toString(8).padStart(11, "0")}\0`, 124, 12, "ascii");
  header.write("00000000000\0", 136, 12, "ascii");
  header.fill(0x20, 148, 156);
  header.write("0", 156, 1, "ascii");
  header.write("ustar\0", 257, 6, "ascii");
  header.write("00", 263, 2, "ascii");
  if (prefix) {
    header.write(prefix, 345, 155, "utf8");
  }
  let checksum = 0;
  for (const byte of header) {
    checksum += byte;
  }
  header.write(`${checksum.toString(8).padStart(6, "0")}\0 `, 148, 8, "ascii");
  return header;
}

function splitTarPath(filePath: string): { name: string; prefix: string } {
  const encoded = Buffer.from(filePath, "utf8");
  if (encoded.length <= 100) {
    return { name: filePath, prefix: "" };
  }
  const slashIndex = filePath.lastIndexOf("/", 155);
  if (slashIndex > 0) {
    const prefix = filePath.slice(0, slashIndex);
    const name = filePath.slice(slashIndex + 1);
    if (
      Buffer.byteLength(prefix, "utf8") <= 155 &&
      Buffer.byteLength(name, "utf8") <= 100
    ) {
      return { name, prefix };
    }
  }
  throw new Error(`tar entry path exceeds POSIX ustar limits: ${filePath}`);
}

function toBuffer(content: BufferSource | string): Buffer {
  if (typeof content === "string") {
    return Buffer.from(content, "utf8");
  }
  if (content instanceof ArrayBuffer) {
    return Buffer.from(new Uint8Array(content));
  }
  return Buffer.from(content.buffer, content.byteOffset, content.byteLength);
}

function buildQuery(
  params: Record<string, string | number | undefined>,
): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) {
      search.set(key, String(value));
    }
  }
  const encoded = search.toString();
  return encoded ? `?${encoded}` : "";
}

function trimTrailingSlash(value: string): string {
  return value.replace(/\/+$/, "");
}

function validatePort(port: number): number {
  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    throw new Error(`invalid sandbox port: ${port}`);
  }
  return port;
}

function getDefaultClient(): GuestSandboxClient {
  defaultClient ??= new GuestSandboxClient();
  return defaultClient;
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw signal.reason instanceof Error ? signal.reason : new Error("aborted");
  }
}

function dropUndefined(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(dropUndefined);
  if (
    value &&
    typeof value === "object" &&
    Object.getPrototypeOf(value) === Object.prototype
  ) {
    return Object.fromEntries(
      Object.entries(value)
        .filter(([, entry]) => entry !== undefined)
        .map(([key, entry]) => [key, dropUndefined(entry)]),
    );
  }
  return value;
}

function requestOptions<T extends object>(value: T): T {
  return dropUndefined(value) as T;
}
