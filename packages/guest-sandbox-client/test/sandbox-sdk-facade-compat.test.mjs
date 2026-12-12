import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { Sandbox, Snapshot } from "@vercel/sandbox";
import {
  daemonCompatSkipReason,
  startDaemonWithFreePorts,
} from "./helpers/daemon.mjs";

const SDK_CREDENTIALS = {
  token: "sandbox-api-override-token",
  teamId: "team_sandbox_api_override",
  projectId: "prj_sandbox_api_override",
};

test(
  "real @vercel/sandbox 5.x client drives the daemon /v3 and /v2 sandboxes API",
  {
    timeout: 90_000,
    skip: await daemonCompatSkipReason("GUEST_SANDBOX_RUN_SDK_FACADE_COMPAT"),
  },
  async () => {
    const tempRoot = await mkdtemp(
      path.join(os.tmpdir(), "guest-sandbox-sdk-facade-"),
    );
    const { daemon } = await startDaemonWithFreePorts({ tempRoot });
    const seenPaths = [];
    const sdkOptions = {
      ...SDK_CREDENTIALS,
      ...(daemon.token ? { token: daemon.token } : {}),
      fetch: createSandboxApiFetch(daemon.url, seenPaths),
    };

    const cleanupSandboxes = [];
    const cleanup = async () => {
      for (const sbx of cleanupSandboxes) {
        await sbx.delete().catch(() => {});
      }
      await daemon.stop();
      await rm(tempRoot, { recursive: true, force: true });
    };

    try {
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

      assert.ok(
        seenPaths.includes("POST /v3/sandboxes"),
        `expected POST /v3/sandboxes in ${JSON.stringify(seenPaths)}`,
      );
      assert.equal(sandbox.name, "sdk5-primary");
      assert.equal(sandbox.status, "running");
      assert.equal(sandbox.persistent, true);
      assert.equal(sandbox.architecture, "arm64");
      assert.equal(sandbox.networkPolicy, "deny-all");
      assert.equal(sandbox.routes.length, 1);
      assert.equal(sandbox.routes[0].port, 3000);
      assert.match(sandbox.routes[0].url, /^http:\/\/127\.0\.0\.1:\d+$/);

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

      const logs = [];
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
        (error) =>
          error instanceof Error &&
          error.message.includes("Status code 501") &&
          error.message.includes("unsupported operation: network_policy"),
      );

      // Sessions listing.
      const sessions = await loaded.listSessions();
      assert.equal(sessions.pagination.count, 1);
      assert.equal(sessions.sessions[0].id, loaded.currentSession().sessionId);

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
      assert.equal(listedSnapshots.snapshots[0].id, snapshot.snapshotId);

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
        (error) =>
          error instanceof Error && error.message.includes("Status code 501"),
      );
      await assert.rejects(
        () =>
          Sandbox.create({
            ...sdkOptions,
            persistent: "processes",
          }),
        (error) =>
          error instanceof Error && error.message.includes("Status code 501"),
      );
      // Sandbox.fork() clones the sandbox into an independent running sandbox.
      const forked = await Sandbox.fork({
        ...sdkOptions,
        sourceSandbox: loaded.name,
        name: "sdk-forked-box",
      });
      assert.equal(forked.name, "sdk-forked-box");
      assert.equal(forked.status, "running");
      const forkedFile = await forked.readFileToBuffer({ path: "hello.txt" });
      assert.equal(forkedFile?.toString("utf8"), "hello from sdk 5.x\n");
      await forked.writeFiles([
        { path: "hello.txt", content: Buffer.from("mutated in fork\n") },
      ]);
      const sourceFile = await stoppedHandle.readFileToBuffer({
        path: "hello.txt",
      });
      assert.equal(sourceFile?.toString("utf8"), "hello from sdk 5.x\n");
      await assert.rejects(
        () =>
          Sandbox.fork({
            ...sdkOptions,
            sourceSandbox: loaded.name,
            image: "my-team/custom-image:v1",
          }),
        (error) =>
          error instanceof Error && error.message.includes("Status code 501"),
      );
      await forked.delete();

      await assert.rejects(
        () => stoppedHandle.openInteractive(),
        (error) =>
          error instanceof Error && error.message.includes("Status code 501"),
      );
      await assert.rejects(
        () =>
          stoppedHandle.runCommand({
            cmd: "cat",
            detached: true,
            stdin: true,
          }),
        (error) =>
          error instanceof Error && error.message.includes("Status code 501"),
      );
      await assert.rejects(
        () =>
          Snapshot.tree({
            ...sdkOptions,
            snapshotId: snapshot.snapshotId,
          }),
        (error) =>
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

function createSandboxApiFetch(sandboxApiUrl, seenPaths) {
  const normalizedSandboxApiUrl = sandboxApiUrl.replace(/\/+$/, "");

  return async (input, init) => {
    const originalUrl = requestUrl(input);
    const rewrittenUrl = rewriteSandboxApiUrl(
      originalUrl,
      normalizedSandboxApiUrl,
    );

    if (!rewrittenUrl) {
      throw new Error(`unexpected SDK fetch ${originalUrl}`);
    }

    const method =
      init?.method ?? (input instanceof Request ? input.method : "GET");
    seenPaths.push(`${method.toUpperCase()} ${new URL(rewrittenUrl).pathname}`);

    return fetch(rewrittenInput(input, rewrittenUrl), init);
  };
}

function rewriteSandboxApiUrl(url, sandboxApiUrl) {
  const parsed = new URL(url);
  if (
    parsed.origin === "https://api.vercel.com" &&
    (parsed.pathname.startsWith("/v2/sandboxes") ||
      parsed.pathname.startsWith("/v3/sandboxes"))
  ) {
    return `${sandboxApiUrl}${parsed.pathname}${parsed.search}`;
  }
  if (
    parsed.origin === "https://vercel.com" &&
    (parsed.pathname.startsWith("/api/v2/sandboxes") ||
      parsed.pathname.startsWith("/api/v3/sandboxes"))
  ) {
    return `${sandboxApiUrl}${parsed.pathname.slice("/api".length)}${parsed.search}`;
  }

  return null;
}

function requestUrl(input) {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.toString();
  return input.url;
}

function rewrittenInput(input, rewrittenUrl) {
  if (typeof input === "string") return rewrittenUrl;
  if (input instanceof URL) return new URL(rewrittenUrl);
  return new Request(rewrittenUrl, input);
}
