import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { Sandbox, Snapshot } from "@vercel/sandbox";
import {
  DaemonApiError,
  createLocalScbBinder,
  getCapabilities,
  localSandboxOptions,
  sessionGrants,
  sessionServices,
  sessionTokens,
  type ScbGrant,
} from "../src/index.ts";
import {
  daemonCompatSkipReason,
  startDaemonWithFreePorts,
} from "./helpers/daemon.ts";

const VERCEL_ENV_KEYS = [
  "VERCEL_SANDBOX_API_URL",
  "VERCEL_OIDC_TOKEN",
  "VERCEL_TOKEN",
  "VERCEL_TEAM_ID",
  "VERCEL_ORG_ID",
  "VERCEL_PROJECT_ID",
] as const;

function snapshotVercelEnv(): () => void {
  const saved = new Map<string, string | undefined>();
  for (const key of VERCEL_ENV_KEYS) {
    saved.set(key, process.env[key]);
  }
  return () => {
    for (const [key, value] of saved) {
      if (value === undefined) {
        delete process.env[key];
      } else {
        process.env[key] = value;
      }
    }
  };
}

test(
  "localSandboxOptions() + official @vercel/sandbox 5.4.x + local extension helpers drive the daemon",
  {
    timeout: 90_000,
    skip: await daemonCompatSkipReason("GUEST_SANDBOX_RUN_SDK_FACADE_COMPAT"),
  },
  async () => {
    const restoreEnv = snapshotVercelEnv();
    for (const key of VERCEL_ENV_KEYS) {
      delete process.env[key];
    }

    const tempRoot = await mkdtemp(
      path.join(os.tmpdir(), "guest-sandbox-sdk-facade-"),
    );
    const { daemon } = await startDaemonWithFreePorts({ tempRoot });
    assert.ok(
      daemon.socketPath,
      "default daemon must publish an owner-only UDS socket",
    );
    const sdkOptions = localSandboxOptions({
      runtimeConfigPath: daemon.runtimeConfigPath,
      env: {},
    });
    if (process.platform !== "win32") {
      assert.equal(sdkOptions.socketPath, daemon.socketPath);
      assert.equal(typeof sdkOptions.fetch, "function");
    } else {
      assert.equal(sdkOptions.socketPath, undefined);
    }

    const cleanupSandboxes: Sandbox[] = [];
    const cleanup = async () => {
      for (const sbx of cleanupSandboxes) {
        await sbx.delete().catch(() => {});
      }
      await daemon.stop();
      await rm(tempRoot, { recursive: true, force: true });
      restoreEnv();
    };

    try {
      // Local extension helper: GET /capabilities using the same localSandboxOptions().
      const caps = await getCapabilities(sdkOptions);
      assert.ok(caps.provider);
      assert.equal(caps.credentialBroker?.protocolVersion, 4);
      assert.equal(
        caps.credentialBroker?.scb?.sessionEndpoint,
        "/v1/local/sessions/{sessionId}/grants",
      );
      assert.equal(
        caps.credentialBroker?.sessionTokens?.sessionEndpoint,
        "/v1/local/sessions/{sessionId}/tokens",
      );

      const sandbox = await Sandbox.create({
        ...sdkOptions,
        name: "sdk5-primary",
        persistent: true,
        ports: [3000],
        timeout: 120_000,
        image: "vercel/sandbox/node:24",
        architecture: "arm64",
        resources: { vcpus: 2 },
        tags: { owner: "sdk-facade-contract" },
      });
      cleanupSandboxes.push(sandbox);

      assert.equal(sandbox.name, "sdk5-primary");
      assert.equal(sandbox.status, "running");
      assert.equal(sandbox.persistent, true);
      assert.equal(sandbox.architecture, "arm64");
      assert.equal(sandbox.networkPolicy, "deny-all");
      assert.equal(sandbox.routes.length, 1);
      assert.equal(sandbox.routes[0]?.port, 3000);
      assert.match(sandbox.routes[0]?.url ?? "", /^http:\/\/127\.0\.0\.1:\d+$/);

      const sessionId = sandbox.currentSession().sessionId;

      // Local extension helper: sessionServices.list against /v2/sandboxes/sessions/{sessionId}/services.
      const initialServices = await sessionServices.list(sessionId, sdkOptions);
      assert.deepEqual(initialServices, []);

      // Local extension helper: sessionGrants.list + createLocalScbBinder against
      // /v1/local/sessions/{sessionId}/grants on the live --in-memory daemon.
      const initialGrants = await sessionGrants.list(sessionId, sdkOptions);
      assert.deepEqual(initialGrants, []);

      const binder = createLocalScbBinder(sdkOptions);
      const demoGrant: ScbGrant = {
        spec_version: "0.1",
        grant_id: "compat-github",
        mode: "placeholder",
        expires_at: new Date(Date.now() + 600_000).toISOString(),
        profile: {
          spec_version: "0.1",
          id: "github-compat",
          endpoints: [
            {
              host: "api.github.com",
              port: 443,
              credentials: ["gh_token"],
            },
          ],
          credentials: [
            {
              id: "gh_token",
              env: ["GH_TOKEN"],
              placements: [{ kind: "authorization", scheme: "Bearer" }],
            },
          ],
        },
        bindings: {
          gh_token: {
            placeholder: "scb_ph_v1_compat_github_0000000001",
            secret: {
              kind: "inline",
              value: "ghp_compat_secret_value_01",
            },
          },
        },
      };

      const prepared = await binder.prepare([demoGrant]);
      assert.equal(prepared.ok, true);
      if (prepared.ok) {
        assert.equal(
          prepared.guestEnv.GH_TOKEN,
          "scb_ph_v1_compat_github_0000000001",
        );
      }

      const installed = await binder.replaceGrants({ sessionId }, [demoGrant]);
      assert.deepEqual(installed, { ok: true });

      const activeGrants = await sessionGrants.list(sessionId, sdkOptions);
      assert.deepEqual(
        activeGrants.map((item) => item.grant_id),
        ["compat-github"],
      );

      assert.equal(
        await binder.revokeGrant({ sessionId }, "compat-github"),
        true,
      );
      assert.deepEqual(await sessionGrants.list(sessionId, sdkOptions), []);

      // Sandbox.getOrCreate retrieves an existing named sandbox without firing onCreate.
      let onCreateCalled = false;
      const existing = await Sandbox.getOrCreate({
        ...sdkOptions,
        name: "sdk5-primary",
        onCreate: async () => {
          onCreateCalled = true;
        },
      });
      assert.equal(existing.name, "sdk5-primary");
      assert.equal(onCreateCalled, false);

      // Sandbox.list validates CursorPagination (count + next), tag filters, and sortBy=statusUpdatedAt.
      const listed = await Sandbox.list({
        ...sdkOptions,
        namePrefix: "sdk5-",
        tags: { owner: "sdk-facade-contract" },
        sortBy: "statusUpdatedAt",
        sortOrder: "desc",
      });
      assert.equal(listed.pagination.count, 1);
      assert.equal(listed.pagination.next, null);
      assert.deepEqual(
        listed.sandboxes.map((item) => item.name),
        ["sdk5-primary"],
      );

      // Sandbox.get loads metadata cleanly.
      const loaded = await Sandbox.get({
        ...sdkOptions,
        name: sandbox.name,
        resume: false,
      });
      assert.equal(loaded.name, sandbox.name);
      assert.equal(loaded.status, "running");

      // In @vercel/sandbox 5.x, waited runCommand always sends logs: true and consumes inline NDJSON.
      const waitedCommand = await loaded.runCommand({
        cmd: "echo",
        args: ["sdk-facade-waited"],
        cwd: "/vercel/sandbox",
      });
      assert.equal(waitedCommand.exitCode, 0);
      assert.equal(typeof waitedCommand.durationMs, "number");
      assert.equal(await waitedCommand.stdout(), "");

      // Filesystem operations: mkDir, writeFiles, readFileToBuffer, and sandbox.fs helpers.
      await loaded.mkDir("app/components");
      await loaded.writeFiles([
        {
          path: "app/page.tsx",
          content: "export default function Page() { return null }",
          mode: 0o644,
        },
      ]);
      const readBack = await loaded.readFileToBuffer({ path: "app/page.tsx" });
      assert.equal(
        readBack?.toString("utf8"),
        "export default function Page() { return null }",
      );
      await loaded.fs.writeFile("/vercel/sandbox/app/hello.txt", "hello-5x");
      assert.equal(
        await loaded.fs.readFile("/vercel/sandbox/app/hello.txt", "utf8"),
        "hello-5x",
      );

      // Detached command + wait + logs + kill.
      const command = await loaded.runCommand({
        cmd: "echo",
        args: ["sdk-facade"],
        cwd: "/vercel/sandbox",
        detached: true,
      });
      assert.equal(command.exitCode, null);

      const finished = await command.wait();
      assert.equal(finished.exitCode, 0);
      assert.equal(command.exitCode, null);

      const logs: unknown[] = [];
      for await (const chunk of command.logs()) {
        logs.push(chunk);
      }
      assert.deepEqual(logs, []);
      assert.equal(await command.stdout(), "");

      // Timeout extension + sandbox.update (ports + timeout).
      await loaded.extendTimeout(1000);
      await loaded.update({ ports: [3000, 8080], timeout: 180_000 });
      assert.deepEqual(
        loaded.routes.map((route) => route.port),
        [3000, 8080],
      );

      // Network policy: allow-all succeeds and echoes the applied policy; deny-all returns 501 with daemon message.
      const appliedPolicy = await loaded.updateNetworkPolicy("allow-all");
      assert.equal(appliedPolicy, "allow-all");
      await assert.rejects(
        () => loaded.updateNetworkPolicy("deny-all"),
        (error: unknown) =>
          error instanceof Error &&
          error.message.includes("Status code 501") &&
          error.message.includes("unsupported operation: network_policy"),
      );

      // Sessions listing.
      const sessions = await loaded.listSessions();
      assert.equal(sessions.pagination.count, 1);
      assert.equal(sessions.sessions[0]?.id, loaded.currentSession().sessionId);

      // Snapshot create, Snapshot.get, Snapshot.list, sandbox.listSnapshots, and snapshot.delete.
      const snapshot = await loaded.snapshot();
      assert.equal(snapshot.sourceSessionId, loaded.currentSession().sessionId);
      assert.equal(snapshot.status, "created");

      const fetchedSnapshot = await Snapshot.get({
        ...sdkOptions,
        snapshotId: snapshot.snapshotId,
      });
      assert.equal(fetchedSnapshot.snapshotId, snapshot.snapshotId);

      const listedSnapshots = await Snapshot.list({
        ...sdkOptions,
        name: loaded.name,
        sortOrder: "desc",
      });
      assert.equal(listedSnapshots.pagination.count, 1);
      assert.equal(listedSnapshots.snapshots[0]?.id, snapshot.snapshotId);

      const sandboxSnapshots = await loaded.listSnapshots();
      assert.equal(sandboxSnapshots.pagination.count, 1);

      await fetchedSnapshot.delete();
      assert.equal(fetchedSnapshot.status, "deleted");

      // Persistent sandbox stop -> lazy get -> transparent 410 auto-resume + onResume hook.
      await loaded.stop();
      assert.equal(loaded.status, "stopped");

      let resumedHookCalled = false;
      const stoppedHandle = await Sandbox.get({
        ...sdkOptions,
        name: loaded.name,
        onResume: async () => {
          resumedHookCalled = true;
        },
      });
      assert.equal(stoppedHandle.status, "stopped");
      const resumedCmd = await stoppedHandle.runCommand("echo", [
        "after-resume",
      ]);
      assert.equal(resumedCmd.exitCode, 0);
      assert.equal(resumedHookCalled, true);
      assert.equal(stoppedHandle.status, "running");

      // Unsupported 5.x operations fail closed with HTTP 501.
      await assert.rejects(
        () =>
          Sandbox.create({
            ...sdkOptions,
            image: "my-team/custom-image:v1",
          }),
        (error: unknown) =>
          error instanceof Error && error.message.includes("Status code 501"),
      );
      await assert.rejects(
        () =>
          Sandbox.create({
            ...sdkOptions,
            // Exercise daemon 501 fail-closed handling for `"processes"` persistence mode.
            persistent: "processes" as unknown as boolean,
          }),
        (error: unknown) =>
          error instanceof Error && error.message.includes("Status code 501"),
      );

      // Sandbox.fork() clones the sandbox into an independent running sandbox.
      const forked = await Sandbox.fork({
        ...sdkOptions,
        sourceSandbox: loaded.name,
        name: "sdk-forked-box",
      });
      cleanupSandboxes.push(forked);
      assert.equal(forked.name, "sdk-forked-box");
      assert.equal(forked.status, "running");
      const forkedFile = await forked.readFileToBuffer({
        path: "app/hello.txt",
      });
      assert.equal(forkedFile?.toString("utf8"), "hello-5x");
      await forked.writeFiles([
        { path: "app/hello.txt", content: Buffer.from("mutated in fork\n") },
      ]);
      const sourceFile = await stoppedHandle.readFileToBuffer({
        path: "app/hello.txt",
      });
      assert.equal(sourceFile?.toString("utf8"), "hello-5x");
      await assert.rejects(
        () =>
          Sandbox.fork({
            ...sdkOptions,
            sourceSandbox: loaded.name,
            image: "my-team/custom-image:v1",
          }),
        (error: unknown) =>
          error instanceof Error && error.message.includes("Status code 501"),
      );
      // RFC 0017 Phase 2: mint owner -> delegate exec/read -> verify boundaries & revocation.
      const forkedSid = forked.currentSession().sessionId;
      const ownerMinted = await sessionTokens.create(
        forkedSid,
        { role: "owner", label: "sdk-owner" },
        sdkOptions,
      );
      assert.ok(ownerMinted.token.startsWith("gs_ses_"));
      const ownerOpts = { ...sdkOptions, token: ownerMinted.token };
      const execMinted = await sessionTokens.create(
        forkedSid,
        { role: "exec", label: "sdk-worker" },
        ownerOpts,
      );
      const execOpts = { ...sdkOptions, token: execMinted.token };
      const listedTokens = await sessionTokens.list(forkedSid, ownerOpts);
      assert.equal(listedTokens.length, 2);

      // Exec token can read /capabilities but is forbidden (403) from reading services or minting tokens.
      const execCaps = await getCapabilities(execOpts);
      assert.ok(execCaps.provider);
      await assert.rejects(
        () => sessionServices.list(forkedSid, execOpts),
        (error: unknown) =>
          error instanceof DaemonApiError && error.status === 403,
      );
      const revokedExec = await sessionTokens.revoke(
        forkedSid,
        execMinted.tokenId,
        ownerOpts,
      );
      assert.equal(revokedExec.revoked, true);
      await assert.rejects(
        () => getCapabilities(execOpts),
        (error: unknown) =>
          error instanceof DaemonApiError && error.status === 401,
      );

      await forked.delete();
      cleanupSandboxes.pop();

      await assert.rejects(
        () => stoppedHandle.openInteractive(),
        (error: unknown) =>
          error instanceof Error && error.message.includes("Status code 501"),
      );
      await assert.rejects(
        () =>
          stoppedHandle.runCommand({
            cmd: "cat",
            detached: true,
            stdin: true,
          }),
        (error: unknown) =>
          error instanceof Error && error.message.includes("Status code 501"),
      );
      await assert.rejects(
        () =>
          Snapshot.tree({
            ...sdkOptions,
            snapshotId: snapshot.snapshotId,
          }),
        (error: unknown) =>
          error instanceof Error && error.message.includes("Status code 501"),
      );

      // Sandbox.delete returns UpdateSandboxResponse cleanly.
      await stoppedHandle.delete();
      cleanupSandboxes.length = 0;
    } finally {
      await cleanup();
    }
  },
);

test(
  "real @vercel/sandbox 5.4.x client honors VERCEL_SANDBOX_API_URL without custom fetch",
  {
    timeout: 90_000,
    skip: await daemonCompatSkipReason("GUEST_SANDBOX_RUN_SDK_FACADE_COMPAT"),
  },
  async () => {
    const restoreEnv = snapshotVercelEnv();
    for (const key of VERCEL_ENV_KEYS) {
      delete process.env[key];
    }

    const tempRoot = await mkdtemp(
      path.join(os.tmpdir(), "guest-sandbox-sdk-env-url-"),
    );
    const { daemon } = await startDaemonWithFreePorts({ tempRoot, tcp: true });

    delete process.env.VERCEL_OIDC_TOKEN;
    process.env.VERCEL_SANDBOX_API_URL = daemon.url;
    process.env.VERCEL_TOKEN = daemon.token ?? "sandbox-api-override-token";
    process.env.VERCEL_TEAM_ID = "local";
    process.env.VERCEL_PROJECT_ID = "local";

    let sandbox: Sandbox | undefined;
    try {
      sandbox = await Sandbox.create({
        name: "sdk5-env-url",
        image: "vercel/sandbox/node:24",
      });
      assert.equal(sandbox.name, "sdk5-env-url");
      assert.equal(sandbox.status, "running");

      const listed = await Sandbox.list({ namePrefix: "sdk5-env-" });
      assert.deepEqual(
        listed.sandboxes.map((item) => item.name),
        ["sdk5-env-url"],
      );

      const cmd = await sandbox.runCommand({ cmd: "echo", args: ["ok"] });
      assert.equal(cmd.exitCode, 0);

      await sandbox.delete();
      sandbox = undefined;
    } finally {
      await sandbox?.delete().catch(() => {});
      await daemon.stop();
      await rm(tempRoot, { recursive: true, force: true });
      restoreEnv();
    }
  },
);
