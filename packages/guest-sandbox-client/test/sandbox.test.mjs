import assert from "node:assert/strict";
import { test } from "node:test";
import { gunzipSync } from "node:zlib";
import {
  APIError,
  Command,
  GuestSandboxClient,
  Sandbox,
} from "../src/index.ts";

test("GuestSandboxClient requires an explicit endpoint", () => {
  const previousEndpoint = process.env.GUEST_SANDBOX_ENDPOINT;
  const previousDaemonUrl = process.env.GUEST_SANDBOX_DAEMON_URL;
  delete process.env.GUEST_SANDBOX_ENDPOINT;
  delete process.env.GUEST_SANDBOX_DAEMON_URL;
  try {
    assert.throws(
      () => new GuestSandboxClient(),
      /guest-sandbox endpoint is required/,
    );
  } finally {
    if (previousEndpoint === undefined) {
      delete process.env.GUEST_SANDBOX_ENDPOINT;
    } else {
      process.env.GUEST_SANDBOX_ENDPOINT = previousEndpoint;
    }
    if (previousDaemonUrl === undefined) {
      delete process.env.GUEST_SANDBOX_DAEMON_URL;
    } else {
      process.env.GUEST_SANDBOX_DAEMON_URL = previousDaemonUrl;
    }
  }
});

test("GuestSandboxClient sends Bearer token on health and capabilities", async () => {
  const fetch = createMockFetch([
    jsonResponse({ ok: true }),
    jsonResponse({
      runtimeVersion: "0.1.0",
      provider: { provider: "vz", features: ["commands", "network_policy"] },
      credentialBroker: { protocolVersion: 4, boundedLeases: true },
    }),
  ]);
  const client = new GuestSandboxClient({
    endpoint: "http://127.0.0.1:4321/",
    token: "secret-bearer-token",
    fetch,
  });
  const signal = new AbortController().signal;

  const health = await client.health({ signal });
  const capabilities = await client.capabilities({ signal });

  assert.deepEqual(health, { ok: true });
  assert.equal(capabilities.runtimeVersion, "0.1.0");
  assert.equal(capabilities.credentialBroker?.protocolVersion, 4);
  assert.equal(fetch.calls[0].url, "http://127.0.0.1:4321/health");
  assert.equal(
    fetch.calls[0].init.headers.authorization,
    "Bearer secret-bearer-token",
  );
  assert.equal(fetch.calls[0].init.signal, signal);
  assert.equal(fetch.calls[1].url, "http://127.0.0.1:4321/capabilities");
  assert.equal(
    fetch.calls[1].init.headers.authorization,
    "Bearer secret-bearer-token",
  );
});

test("GuestSandboxClient.create posts to /v2/sandboxes", async () => {
  const fetch = createMockFetch([
    jsonResponse(
      sandboxEnvelope({
        name: "demo",
        sessionId: "session-1",
        persistent: true,
        routes: [
          {
            port: 3000,
            url: "http://127.0.0.1:3000",
            subdomain: "127.0.0.1:3000",
          },
        ],
      }),
      201,
    ),
  ]);
  const client = new GuestSandboxClient({
    endpoint: "http://daemon.test",
    fetch,
  });

  const sandbox = await client.create({
    name: "demo",
    persistent: true,
    ports: [3000],
    timeout: 60_000,
    runtime: "node24",
    resources: { vcpus: 4, memoryMib: 4096, diskMib: 32768 },
    networkPolicy: "deny-all",
    tags: { owner: "test" },
    __userlandSpawning: true,
  });

  assert.equal(sandbox.name, "demo");
  assert.equal(sandbox.sandboxId, "demo");
  assert.equal(sandbox.sessionId, "session-1");
  assert.equal(sandbox.persistent, true);
  assert.equal(sandbox.status, "running");
  assert.deepEqual(sandbox.routes, [
    { port: 3000, url: "http://127.0.0.1:3000", subdomain: "127.0.0.1:3000" },
  ]);
  assert.equal(fetch.calls[0].url, "http://daemon.test/v2/sandboxes");
  assert.equal(fetch.calls[0].init.method, "POST");
  assert.deepEqual(JSON.parse(fetch.calls[0].init.body), {
    name: "demo",
    persistent: true,
    ports: [3000],
    timeout: 60_000,
    runtime: "node24",
    resources: { vcpus: 4, memoryMib: 4096, diskMib: 32768 },
    networkPolicy: { mode: "deny-all" },
    tags: { owner: "test" },
    __userlandSpawning: true,
  });
});

test("GuestSandboxClient.create passes snapshot source and omits runtime", async () => {
  const fetch = createMockFetch([
    jsonResponse(
      sandboxEnvelope({ name: "from-snap", sessionId: "session-2" }),
      201,
    ),
  ]);
  const client = new GuestSandboxClient({
    endpoint: "http://daemon.test",
    fetch,
  });

  await client.create({
    source: { type: "snapshot", snapshotId: "snapshot-1" },
    runtime: "node24",
    image: "alpine:3.21",
    architecture: "arm64",
  });

  assert.deepEqual(JSON.parse(fetch.calls[0].init.body), {
    source: { type: "snapshot", snapshotId: "snapshot-1" },
    architecture: "arm64",
  });
});

test("GuestSandboxClient.create passes image and architecture and exposes sandbox metadata", async () => {
  const fetch = createMockFetch([
    jsonResponse(
      sandboxEnvelope({
        name: "caddy-x64",
        sessionId: "session-3",
        image: "caddy:2-alpine",
        architecture: "amd64",
        cwd: "/srv",
      }),
      201,
    ),
  ]);
  const client = new GuestSandboxClient({
    endpoint: "http://daemon.test",
    fetch,
  });

  const sandbox = await client.create({
    image: "caddy:2-alpine",
    architecture: "amd64",
  });

  assert.equal(sandbox.image, "caddy:2-alpine");
  assert.equal(sandbox.architecture, "amd64");
  assert.equal(sandbox.cwd, "/srv");
  assert.deepEqual(JSON.parse(fetch.calls[0].init.body), {
    image: "caddy:2-alpine",
    architecture: "amd64",
  });
});

test("GuestSandboxClient.get, list, resume, update, stop, and delete target /v2/sandboxes", async () => {
  const initial = sandboxEnvelope({
    name: "alpha",
    sessionId: "session-1",
    persistent: true,
    status: "stopped",
  });
  const resumed = sandboxEnvelope({
    name: "alpha",
    sessionId: "session-1",
    persistent: true,
    status: "running",
  });
  const fetch = createMockFetch([
    jsonResponse(initial),
    jsonResponse({
      sandboxes: [initial.sandbox],
      pagination: { next: "cursor-2" },
    }),
    jsonResponse(resumed),
    jsonResponse({
      sandbox: { ...resumed.sandbox, timeout: 90_000 },
      routes: [{ port: 8080, url: "http://127.0.0.1:8080" }],
    }),
    jsonResponse({
      session: { ...resumed.session, status: "stopped" },
      sandbox: { ...resumed.sandbox, status: "stopped" },
    }),
    jsonResponse({
      sandbox: { ...resumed.sandbox, status: "stopped" },
    }),
  ]);
  const client = new GuestSandboxClient({
    endpoint: "http://daemon.test",
    fetch,
  });

  const sandbox = await client.get({ name: "alpha" });
  assert.equal(sandbox.status, "stopped");
  assert.equal(fetch.calls[0].url, "http://daemon.test/v2/sandboxes/alpha");

  const list = await client.list({ namePrefix: "al", limit: 10 });
  assert.equal(list.sandboxes.length, 1);
  assert.equal(list.pagination.next, "cursor-2");
  assert.equal(
    fetch.calls[1].url,
    "http://daemon.test/v2/sandboxes?namePrefix=al&limit=10",
  );

  await sandbox.resume();
  assert.equal(sandbox.status, "running");
  assert.equal(
    fetch.calls[2].url,
    "http://daemon.test/v2/sandboxes/alpha?resume=true",
  );

  await sandbox.update({ ports: [8080], timeout: 90_000 });
  assert.equal(fetch.calls[3].url, "http://daemon.test/v2/sandboxes/alpha");
  assert.equal(fetch.calls[3].init.method, "PATCH");
  assert.deepEqual(JSON.parse(fetch.calls[3].init.body), {
    ports: [8080],
    timeout: 90_000,
  });
  assert.equal(sandbox.routes[0].port, 8080);

  await sandbox.stop();
  assert.equal(sandbox.status, "stopped");
  assert.equal(
    fetch.calls[4].url,
    "http://daemon.test/v2/sandboxes/sessions/session-1/stop",
  );
  assert.equal(fetch.calls[4].init.method, "POST");

  await sandbox.delete();
  assert.equal(fetch.calls[5].url, "http://daemon.test/v2/sandboxes/alpha");
  assert.equal(fetch.calls[5].init.method, "DELETE");
});

test("Sandbox commands, logs, wait, and kill map to /v2/sandboxes/sessions endpoints", async () => {
  const fetch = createMockFetch([
    jsonResponse(
      { command: commandRecord({ id: "cmd-1", exitCode: null }) },
      201,
    ),
    jsonResponse({ command: commandRecord({ id: "cmd-1", exitCode: 0 }) }),
    ndjsonResponse([
      { stream: "stdout", data: "hello\n" },
      { stream: "stderr", data: "warn\n" },
    ]),
    jsonResponse({ command: commandRecord({ id: "cmd-1", exitCode: 137 }) }),
  ]);
  const client = new GuestSandboxClient({
    endpoint: "http://daemon.test",
    fetch,
  });
  const sandbox = new Sandbox(
    client,
    sandboxEnvelope({ name: "box", sessionId: "session-1" }),
  );

  const command = await sandbox.runCommand({
    cmd: "echo",
    args: ["hello"],
    cwd: "/vercel/sandbox",
    env: { A: "B" },
    detached: true,
    timeout: 15_000,
  });
  assert.ok(command instanceof Command);
  assert.equal(command.cmdId, "cmd-1");
  assert.equal(command.exitCode, null);
  assert.equal(
    fetch.calls[0].url,
    "http://daemon.test/v2/sandboxes/sessions/session-1/cmd",
  );
  assert.deepEqual(JSON.parse(fetch.calls[0].init.body), {
    command: "echo",
    args: ["hello"],
    cwd: "/vercel/sandbox",
    env: { A: "B" },
    wait: false,
    timeout: 15_000,
  });

  const waited = await command.wait();
  assert.deepEqual(waited, { exitCode: 0 });
  assert.equal(
    fetch.calls[1].url,
    "http://daemon.test/v2/sandboxes/sessions/session-1/cmd/cmd-1?wait=true",
  );

  const output = await command.output("both");
  assert.equal(output, "hello\nwarn\n");
  assert.equal(
    fetch.calls[2].url,
    "http://daemon.test/v2/sandboxes/sessions/session-1/cmd/cmd-1/logs",
  );

  await command.kill({ signal: 9 });
  assert.equal(
    fetch.calls[3].url,
    "http://daemon.test/v2/sandboxes/sessions/session-1/cmd/cmd-1/kill",
  );
  assert.equal(fetch.calls[3].init.method, "POST");
  assert.deepEqual(JSON.parse(fetch.calls[3].init.body), { signal: 9 });
  assert.equal(command.exitCode, 137);
});

test("Sandbox.runCommand parses waited NDJSON command and log streams", async () => {
  const fetch = createMockFetch([
    ndjsonResponse([
      { command: commandRecord({ id: "cmd-2", exitCode: null }) },
      { stream: "stdout", data: "line 1\n" },
      { stream: "stderr", data: "err 1\n" },
      { command: commandRecord({ id: "cmd-2", exitCode: 0 }) },
    ]),
  ]);
  const client = new GuestSandboxClient({
    endpoint: "http://daemon.test",
    fetch,
  });
  const sandbox = new Sandbox(
    client,
    sandboxEnvelope({ name: "box", sessionId: "session-1" }),
  );

  const command = await sandbox.runCommand({
    cmd: "bash",
    args: ["-c", "echo line 1"],
    logs: true,
  });

  assert.equal(command.exitCode, 0);
  assert.equal(await command.stdout(), "line 1\n");
  assert.equal(await command.stderr(), "err 1\n");
  assert.equal(fetch.calls.length, 1);
});

test("Sandbox.writeFiles encodes a gzipped POSIX tar archive and readFile returns raw bytes", async () => {
  const fetch = createMockFetch([
    jsonResponse({}),
    new Response(Buffer.from("hello 👋", "utf8"), {
      status: 200,
      headers: { "content-type": "application/octet-stream" },
    }),
  ]);
  const client = new GuestSandboxClient({
    endpoint: "http://daemon.test",
    fetch,
  });
  const sandbox = new Sandbox(
    client,
    sandboxEnvelope({ name: "box", sessionId: "session-1" }),
  );

  await sandbox.writeFiles(
    [{ path: "src/index.ts", content: "hello 👋", mode: 0o644 }],
    { cwd: "/vercel/sandbox" },
  );

  assert.equal(
    fetch.calls[0].url,
    "http://daemon.test/v2/sandboxes/sessions/session-1/fs/write",
  );
  assert.equal(fetch.calls[0].init.headers["content-type"], "application/gzip");
  assert.equal(fetch.calls[0].init.headers["x-cwd"], "/vercel/sandbox");

  const tarBytes = gunzipSync(fetch.calls[0].init.body);
  const name = tarBytes.subarray(0, 100).toString("utf8").replace(/\0+$/, "");
  const magic = tarBytes.subarray(257, 263).toString("ascii");
  const size = Number.parseInt(
    tarBytes.subarray(124, 136).toString("ascii").replace(/\0+$/, "").trim(),
    8,
  );
  const content = tarBytes.subarray(512, 512 + size).toString("utf8");
  assert.equal(name, "src/index.ts");
  assert.equal(magic, "ustar\0");
  assert.equal(content, "hello 👋");

  const read = await sandbox.readFile("src/index.ts", {
    cwd: "/vercel/sandbox",
  });
  assert.equal(Buffer.from(read).toString("utf8"), "hello 👋");
  assert.equal(
    fetch.calls[1].url,
    "http://daemon.test/v2/sandboxes/sessions/session-1/fs/read",
  );
  assert.deepEqual(JSON.parse(fetch.calls[1].init.body), {
    path: "src/index.ts",
    cwd: "/vercel/sandbox",
  });
});

test("Sandbox timeout, snapshots, network policy, and services map to /v2/sandboxes", async () => {
  const envelope = sandboxEnvelope({ name: "box", sessionId: "session-1" });
  const fetch = createMockFetch([
    jsonResponse({ session: { ...envelope.session, timeout: 64_000 } }),
    jsonResponse(
      {
        snapshot: {
          id: "snap-1",
          sourceSessionId: "session-1",
          status: "created",
          sizeBytes: 128,
          createdAt: 1234,
        },
        session: envelope.session,
      },
      201,
    ),
    jsonResponse({
      snapshots: [
        {
          id: "snap-1",
          sourceSessionId: "session-1",
          status: "created",
          sizeBytes: 128,
          createdAt: 1234,
        },
      ],
      pagination: { next: null },
    }),
    jsonResponse({}),
    jsonResponse({ session: envelope.session }),
    jsonResponse({
      sessionId: "session-1",
      services: [
        {
          host: "api.example.internal",
          targetSandboxId: "session-2",
          targetSandboxName: "backend",
          targetPort: 4000,
          protocol: "http",
          guestPort: 443,
        },
      ],
    }),
    jsonResponse({
      sessionId: "session-1",
      services: [
        {
          host: "api.example.internal",
          targetSandboxId: "session-2",
          targetSandboxName: "backend",
          targetPort: 4000,
          protocol: "http",
          guestPort: 443,
        },
      ],
    }),
  ]);
  const client = new GuestSandboxClient({
    endpoint: "http://daemon.test",
    fetch,
  });
  const sandbox = new Sandbox(client, envelope);

  await sandbox.extendTimeout(4000);
  assert.equal(
    fetch.calls[0].url,
    "http://daemon.test/v2/sandboxes/sessions/session-1/extend-timeout",
  );
  assert.deepEqual(JSON.parse(fetch.calls[0].init.body), { duration: 4000 });

  const snapshot = await sandbox.snapshot({ expiration: 3600 });
  assert.equal(snapshot.snapshotId, "snap-1");
  assert.equal(snapshot.sourceSessionId, "session-1");
  assert.equal(
    fetch.calls[1].url,
    "http://daemon.test/v2/sandboxes/sessions/session-1/snapshot",
  );
  assert.deepEqual(JSON.parse(fetch.calls[1].init.body), { expiration: 3600 });

  const listedSnapshots = await client.listSnapshots({ sandboxName: "box" });
  assert.equal(listedSnapshots.snapshots[0].snapshotId, "snap-1");
  assert.equal(
    fetch.calls[2].url,
    "http://daemon.test/v2/sandboxes/snapshots?sandboxName=box",
  );

  await client.deleteSnapshot({ snapshotId: "snap-1" });
  assert.equal(
    fetch.calls[3].url,
    "http://daemon.test/v2/sandboxes/snapshots/snap-1",
  );
  assert.equal(fetch.calls[3].init.method, "DELETE");

  await sandbox.updateNetworkPolicy(
    {
      allow: {
        "api.github.com": [
          {
            transform: [{ headers: { authorization: "Bearer lease-token" } }],
            match: { method: ["GET"] },
          },
        ],
      },
      subnets: { deny: ["169.254.0.0/16"] },
    },
    { leaseExpiresAt: 4_000_000_000_000 },
  );
  assert.equal(
    fetch.calls[4].url,
    "http://daemon.test/v2/sandboxes/sessions/session-1/network-policy",
  );
  assert.equal(fetch.calls[4].init.method, "POST");
  assert.equal(
    fetch.calls[4].init.headers["X-Guest-Sandbox-Lease-Expires-At"],
    "4000000000000",
  );
  assert.deepEqual(JSON.parse(fetch.calls[4].init.body), {
    allow: {
      "api.github.com": [
        {
          transform: [{ headers: { authorization: "Bearer lease-token" } }],
          match: { method: ["GET"] },
        },
      ],
    },
    subnets: { deny: ["169.254.0.0/16"] },
  });

  const registered = await sandbox.setServices([
    {
      host: "api.example.internal",
      targetSandbox: "backend",
      targetPort: 4000,
      protocol: "http",
    },
  ]);
  assert.equal(registered[0].guestPort, 443);
  assert.equal(
    fetch.calls[5].url,
    "http://daemon.test/v2/sandboxes/sessions/session-1/services",
  );
  assert.equal(fetch.calls[5].init.method, "POST");

  const fetched = await sandbox.getServices();
  assert.equal(fetched[0].host, "api.example.internal");
  assert.equal(
    fetch.calls[6].url,
    "http://daemon.test/v2/sandboxes/sessions/session-1/services",
  );
  assert.equal(fetch.calls[6].init.method, "GET");
});

test("APIError preserves daemon error status and JSON body", async () => {
  const fetch = createMockFetch([
    jsonResponse(
      { code: "unsupported", message: "unsupported operation: network_policy" },
      501,
    ),
  ]);
  const client = new GuestSandboxClient({
    endpoint: "http://daemon.test",
    fetch,
  });
  const sandbox = new Sandbox(
    client,
    sandboxEnvelope({ name: "box", sessionId: "session-1" }),
  );

  await assert.rejects(sandbox.updateNetworkPolicy("deny-all"), (error) => {
    assert.ok(error instanceof APIError);
    assert.equal(error.status, 501);
    assert.deepEqual(error.json, {
      code: "unsupported",
      message: "unsupported operation: network_policy",
    });
    return true;
  });
});

test("client.create sends persistent: 'processes' and exposes persistenceMode", async () => {
  const envelope = sandboxEnvelope({
    name: "proc-box",
    sessionId: "session-proc",
    persistent: true,
    persistenceMode: "processes",
  });
  const fetch = createMockFetch([jsonResponse(envelope, 201)]);
  const client = new GuestSandboxClient({
    endpoint: "http://daemon.test",
    fetch,
  });

  const sandbox = await client.create({
    name: "proc-box",
    persistent: "processes",
  });

  assert.equal(fetch.calls[0].url, "http://daemon.test/v2/sandboxes");
  assert.deepEqual(JSON.parse(fetch.calls[0].init.body), {
    name: "proc-box",
    persistent: "processes",
  });
  assert.equal(sandbox.sandbox.persistent, true);
  assert.equal(sandbox.sandbox.persistenceMode, "processes");
});

test("Sandbox.sandboxId stays durable across session rotation and works with client.get and client.delete", async () => {
  const s1 = "se_0123456789abcdef0123456789abcdef";
  const s2 = "se_fedcba9876543210fedcba9876543210";
  const created = sandboxEnvelope({
    name: "durable-box",
    sessionId: s1,
    persistent: true,
    status: "running",
  });
  const loaded = sandboxEnvelope({
    name: "durable-box",
    sessionId: s1,
    persistent: true,
    status: "stopped",
  });
  const resumed = sandboxEnvelope({
    name: "durable-box",
    sessionId: s2,
    persistent: true,
    status: "running",
  });
  const fetch = createMockFetch([
    jsonResponse(created, 201),
    jsonResponse(loaded),
    jsonResponse(resumed),
    jsonResponse({ sandbox: { ...resumed.sandbox, status: "stopped" } }),
  ]);
  const client = new GuestSandboxClient({
    endpoint: "http://daemon.test",
    fetch,
  });

  const sandbox = await client.create({
    name: "durable-box",
    persistent: true,
  });
  assert.equal(sandbox.sandboxId, "durable-box");
  assert.equal(sandbox.sessionId, s1);
  assert.notEqual(sandbox.sandboxId, sandbox.sessionId);

  const fetched = await client.get({ sandboxId: sandbox.sandboxId });
  assert.equal(
    fetch.calls[1].url,
    "http://daemon.test/v2/sandboxes/durable-box",
  );
  assert.equal(fetched.sandboxId, "durable-box");
  assert.equal(fetched.sessionId, s1);

  await fetched.resume();
  assert.equal(
    fetch.calls[2].url,
    "http://daemon.test/v2/sandboxes/durable-box?resume=true",
  );
  assert.equal(fetched.sandboxId, "durable-box");
  assert.equal(fetched.sessionId, s2);

  await client.delete({ sandboxId: fetched.sandboxId });
  assert.equal(
    fetch.calls[3].url,
    "http://daemon.test/v2/sandboxes/durable-box",
  );
  assert.equal(fetch.calls[3].init.method, "DELETE");
});

test("Sandbox.setGrants, listGrants, and revokeGrant map to /v1/local/sessions grants endpoints", async () => {
  const summary = {
    grant_id: "gr-gh",
    profile_id: "github",
    mode: "placeholder",
    credential_count: 1,
    endpoints: [["api.github.com", 443]],
    expires_at: null,
  };
  const fetch = createMockFetch([
    jsonResponse({
      grants: [summary],
      env: { GITHUB_TOKEN: "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaaaa" },
      files: [],
    }),
    jsonResponse({ grants: [summary] }),
    jsonResponse({ revoked: true, grant_id: "gr-gh", grants: [] }),
  ]);
  const client = new GuestSandboxClient({
    endpoint: "http://daemon.test",
    fetch,
  });
  const sandbox = new Sandbox(
    client,
    sandboxEnvelope({ name: "box", sessionId: "session-1" }),
  );

  const grantsInput = [{ spec_version: "0.1", grant_id: "gr-gh" }];
  const setResult = await sandbox.setGrants(grantsInput);
  assert.equal(
    fetch.calls[0].url,
    "http://daemon.test/v1/local/sessions/session-1/grants",
  );
  assert.equal(fetch.calls[0].init.method, "PUT");
  assert.deepEqual(JSON.parse(fetch.calls[0].init.body), grantsInput);
  assert.deepEqual(setResult.grants, [summary]);
  assert.equal(
    setResult.env.GITHUB_TOKEN,
    "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaaaa",
  );

  const listed = await sandbox.listGrants();
  assert.equal(
    fetch.calls[1].url,
    "http://daemon.test/v1/local/sessions/session-1/grants",
  );
  assert.equal(fetch.calls[1].init.method, "GET");
  assert.deepEqual(listed, [summary]);

  const revoked = await sandbox.revokeGrant("gr-gh");
  assert.equal(
    fetch.calls[2].url,
    "http://daemon.test/v1/local/sessions/session-1/grants/gr-gh",
  );
  assert.equal(fetch.calls[2].init.method, "DELETE");
  assert.equal(revoked.revoked, true);
  assert.equal(revoked.grant_id, "gr-gh");
  assert.deepEqual(revoked.grants, []);

  for (const badId of ["", ".", "..", "a/b", "a\\b"]) {
    await assert.rejects(
      () => sandbox.revokeGrant(badId),
      /grantId must be a valid single path segment/,
    );
  }
});

function sandboxEnvelope({
  name,
  sessionId,
  persistent = false,
  persistenceMode,
  status = "running",
  routes = [],
  image,
  architecture,
  cwd = "/vercel/sandbox",
}) {
  return {
    sandbox: {
      name,
      persistent,
      ...(persistenceMode !== undefined ? { persistenceMode } : {}),
      region: "local",
      vcpus: 2,
      memory: 4096,
      runtime: "node24",
      ...(image !== undefined ? { image } : {}),
      ...(architecture !== undefined ? { architecture } : {}),
      timeout: 60_000,
      createdAt: 1,
      updatedAt: 1,
      currentSessionId: sessionId,
      status,
      statusUpdatedAt: 1,
      cwd,
    },
    session: {
      id: sessionId,
      memory: 4096,
      vcpus: 2,
      region: "local",
      runtime: "node24",
      timeout: 60_000,
      status,
      createdAt: 1,
      updatedAt: 1,
      cwd,
    },
    routes,
  };
}

function commandRecord({ id, exitCode }) {
  return {
    id,
    name: "echo",
    args: ["hello"],
    cwd: "/vercel/sandbox",
    sessionId: "session-1",
    exitCode,
    startedAt: 1,
  };
}

function createMockFetch(responses) {
  const calls = [];
  const fetch = async (url, init = {}) => {
    calls.push({ url, init });
    const response = responses.shift();
    if (!response) throw new Error(`unexpected fetch: ${url}`);
    return response;
  };
  fetch.calls = calls;
  return fetch;
}

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function ndjsonResponse(records, status = 200) {
  return new Response(
    `${records.map((record) => JSON.stringify(record)).join("\n")}\n`,
    {
      status,
      headers: { "content-type": "application/x-ndjson" },
    },
  );
}
