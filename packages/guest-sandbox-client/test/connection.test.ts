import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import {
  DEFAULT_LOCAL_PROJECT_ID,
  DEFAULT_LOCAL_TEAM_ID,
  defaultRuntimeConfigPath,
  localSandboxOptions,
  resolveLocalDaemonConnection,
} from "../src/index.ts";

test("defaultRuntimeConfigPath matches Unix, XDG_CACHE_HOME, and Windows cache conventions", () => {
  assert.equal(
    defaultRuntimeConfigPath({
      platform: "darwin",
      homeDir: "/Users/alice",
      env: {},
    }),
    "/Users/alice/.cache/guest-sandbox/daemon/runtime.json",
  );

  assert.equal(
    defaultRuntimeConfigPath({
      platform: "linux",
      homeDir: "/home/alice",
      env: { XDG_CACHE_HOME: "/tmp/xdg-cache" },
    }),
    "/tmp/xdg-cache/guest-sandbox/daemon/runtime.json",
  );

  assert.equal(
    defaultRuntimeConfigPath({
      platform: "win32",
      homeDir: "C:\\Users\\alice",
      env: { LOCALAPPDATA: "C:\\Users\\alice\\AppData\\Local" },
    }),
    "C:\\Users\\alice\\AppData\\Local\\guest-sandbox\\daemon\\runtime.json",
  );

  assert.equal(
    defaultRuntimeConfigPath({
      platform: "win32",
      homeDir: "C:\\Users\\alice",
      env: { USERPROFILE: "C:\\Users\\alice" },
    }),
    "C:\\Users\\alice\\.cache\\guest-sandbox\\daemon\\runtime.json",
  );
});

test("localSandboxOptions discovers GUEST_SANDBOX_ENDPOINT and GUEST_SANDBOX_TOKEN from env", () => {
  const opts = localSandboxOptions({
    env: {
      GUEST_SANDBOX_ENDPOINT: "http://127.0.0.1:4321/",
      GUEST_SANDBOX_TOKEN: "env-token-123",
    },
  });

  assert.deepEqual(opts, {
    baseUrl: "http://127.0.0.1:4321",
    token: "env-token-123",
    teamId: DEFAULT_LOCAL_TEAM_ID,
    projectId: DEFAULT_LOCAL_PROJECT_ID,
  });
});

test("localSandboxOptions discovers runtime.json under XDG_CACHE_HOME and falls back to ~/.cache", async () => {
  const tempRoot = await mkdtemp(
    path.join(os.tmpdir(), "guest-sandbox-conn-test-"),
  );
  try {
    const fakeHome = path.join(tempRoot, "home");
    const xdgCache = path.join(tempRoot, "xdg");

    const homeRuntime = path.join(
      fakeHome,
      ".cache",
      "guest-sandbox",
      "daemon",
      "runtime.json",
    );
    await mkdir(path.dirname(homeRuntime), { recursive: true });
    await writeFile(
      homeRuntime,
      JSON.stringify({
        endpoint: "http://127.0.0.1:5100/",
        token: "home-cache-token",
      }),
    );

    // XDG_CACHE_HOME set, but file does not exist there yet -> falls back to ~/.cache.
    const fallbackOpts = localSandboxOptions({
      platform: "linux",
      homeDir: fakeHome,
      env: { XDG_CACHE_HOME: xdgCache },
    });
    assert.equal(fallbackOpts.baseUrl, "http://127.0.0.1:5100");
    assert.equal(fallbackOpts.token, "home-cache-token");

    // Once XDG_CACHE_HOME runtime.json exists, it takes precedence over ~/.cache.
    const xdgRuntime = path.join(
      xdgCache,
      "guest-sandbox",
      "daemon",
      "runtime.json",
    );
    await mkdir(path.dirname(xdgRuntime), { recursive: true });
    await writeFile(
      xdgRuntime,
      JSON.stringify({
        endpoint: "http://127.0.0.1:5200",
        token: "xdg-cache-token",
      }),
    );

    const xdgOpts = localSandboxOptions({
      platform: "linux",
      homeDir: fakeHome,
      env: { XDG_CACHE_HOME: xdgCache },
    });
    assert.equal(xdgOpts.baseUrl, "http://127.0.0.1:5200");
    assert.equal(xdgOpts.token, "xdg-cache-token");
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("localSandboxOptions honors explicit overrides and runtimeConfigPath precedence", async () => {
  const tempRoot = await mkdtemp(
    path.join(os.tmpdir(), "guest-sandbox-override-test-"),
  );
  try {
    const customRuntime = path.join(tempRoot, "runtime.json");
    await writeFile(
      customRuntime,
      JSON.stringify({
        endpoint: "http://127.0.0.1:6100",
        token: "file-token",
      }),
    );

    const customFetch: typeof globalThis.fetch = async () =>
      new Response("ok", { status: 200 });

    const fromFile = localSandboxOptions({
      runtimeConfigPath: customRuntime,
      teamId: "team_custom",
      projectId: "prj_custom",
      fetch: customFetch,
      env: {},
    });
    assert.equal(fromFile.baseUrl, "http://127.0.0.1:6100");
    assert.equal(fromFile.token, "file-token");
    assert.equal(fromFile.teamId, "team_custom");
    assert.equal(fromFile.projectId, "prj_custom");
    assert.equal(fromFile.fetch, customFetch);

    // Explicit endpoint & token override both env and runtimeConfigPath.
    const overridden = localSandboxOptions({
      endpoint: "http://127.0.0.1:6200/prefix/",
      token: "explicit-token",
      runtimeConfigPath: customRuntime,
      env: {
        GUEST_SANDBOX_ENDPOINT: "http://127.0.0.1:9999",
        GUEST_SANDBOX_TOKEN: "env-token",
      },
    });
    assert.equal(overridden.baseUrl, "http://127.0.0.1:6200/prefix");
    assert.equal(overridden.token, "explicit-token");

    // Passing `baseUrl` directly (e.g. spreading localSandboxOptions()) works seamlessly.
    const roundTripped = resolveLocalDaemonConnection({
      ...overridden,
      env: {},
    });
    assert.equal(roundTripped.endpoint, "http://127.0.0.1:6200/prefix");
    assert.equal(roundTripped.token, "explicit-token");
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("localSandboxOptions reports actionable errors for missing, malformed, or incomplete configs", async () => {
  const tempRoot = await mkdtemp(
    path.join(os.tmpdir(), "guest-sandbox-err-test-"),
  );
  try {
    // Missing runtime.json
    assert.throws(
      () =>
        localSandboxOptions({
          platform: "linux",
          homeDir: tempRoot,
          env: {},
        }),
      /Could not find local guest-sandbox daemon runtime\.json/,
    );

    // Malformed JSON
    const badJson = path.join(tempRoot, "bad.json");
    await writeFile(badJson, "{not-valid-json");
    assert.throws(
      () => localSandboxOptions({ runtimeConfigPath: badJson, env: {} }),
      /Malformed JSON in guest-sandbox runtime config/,
    );

    // Missing endpoint in runtime.json
    const missingEndpoint = path.join(tempRoot, "no-endpoint.json");
    await writeFile(missingEndpoint, JSON.stringify({ token: "tok" }));
    assert.throws(
      () =>
        localSandboxOptions({ runtimeConfigPath: missingEndpoint, env: {} }),
      /daemon socket or endpoint is missing/,
    );

    // Missing token in runtime.json
    const missingToken = path.join(tempRoot, "no-token.json");
    await writeFile(
      missingToken,
      JSON.stringify({ endpoint: "http://127.0.0.1:7000" }),
    );
    assert.throws(
      () => localSandboxOptions({ runtimeConfigPath: missingToken, env: {} }),
      /bearer token is missing/,
    );

    // Non-HTTP protocol rejected
    assert.throws(
      () =>
        localSandboxOptions({
          endpoint: "ftp://127.0.0.1:7000",
          token: "tok",
          env: {},
        }),
      /expected http: or https:/,
    );

    // Query string rejected
    assert.throws(
      () =>
        localSandboxOptions({
          endpoint: "http://127.0.0.1:7000/?bad=1",
          token: "tok",
          env: {},
        }),
      /query strings and fragments are not allowed/,
    );
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test("localSandboxOptions discovers UDS socket from runtime.json and GUEST_SANDBOX_SOCKET and attaches UDS fetch", async () => {
  const tempRoot = await mkdtemp(
    path.join(os.tmpdir(), "guest-sandbox-uds-conn-"),
  );
  try {
    const udsOnlyRuntime = path.join(tempRoot, "uds-runtime.json");
    await writeFile(
      udsOnlyRuntime,
      JSON.stringify({
        socket: "/tmp/gs-test.sock",
        token: "uds-token-1",
      }),
    );

    const udsOpts = localSandboxOptions({
      platform: "darwin",
      runtimeConfigPath: udsOnlyRuntime,
      env: {},
    });
    assert.equal(udsOpts.socketPath, "/tmp/gs-test.sock");
    assert.equal(udsOpts.baseUrl, "http://localhost");
    assert.equal(udsOpts.token, "uds-token-1");
    assert.equal(typeof udsOpts.fetch, "function");

    // Dual runtime.json prefers socket over endpoint while preserving endpoint as baseUrl.
    const dualRuntime = path.join(tempRoot, "dual-runtime.json");
    await writeFile(
      dualRuntime,
      JSON.stringify({
        socket: "/tmp/gs-dual.sock",
        endpoint: "http://127.0.0.1:6543",
        token: "dual-token",
      }),
    );
    const dualOpts = localSandboxOptions({
      platform: "darwin",
      runtimeConfigPath: dualRuntime,
      env: {},
    });
    assert.equal(dualOpts.socketPath, "/tmp/gs-dual.sock");
    assert.equal(dualOpts.baseUrl, "http://127.0.0.1:6543");
    assert.equal(typeof dualOpts.fetch, "function");

    // Spreading localSandboxOptions() into resolveLocalDaemonConnection preserves socketPath.
    const roundTripped = resolveLocalDaemonConnection({
      ...udsOpts,
      platform: "darwin",
      env: {},
    });
    assert.equal(roundTripped.socketPath, "/tmp/gs-test.sock");

    // Explicit GUEST_SANDBOX_SOCKET env var takes precedence over GUEST_SANDBOX_ENDPOINT on Unix.
    const fromEnv = localSandboxOptions({
      platform: "darwin",
      env: {
        GUEST_SANDBOX_SOCKET: "/tmp/gs-env.sock",
        GUEST_SANDBOX_ENDPOINT: "http://127.0.0.1:9999",
        GUEST_SANDBOX_TOKEN: "env-tok",
      },
    });
    assert.equal(fromEnv.socketPath, "/tmp/gs-env.sock");
    assert.equal(fromEnv.baseUrl, "http://127.0.0.1:9999");
    assert.equal(typeof fromEnv.fetch, "function");

    // On Windows (win32), Node.js http.request({ socketPath }) uses Named Pipes rather than
    // Winsock AF_UNIX, so dual runtime.json uses the loopback HTTP endpoint and UDS-only fails
    // with an actionable `--tcp` message.
    const winDualOpts = localSandboxOptions({
      platform: "win32",
      runtimeConfigPath: dualRuntime,
      env: {},
    });
    assert.equal(winDualOpts.socketPath, undefined);
    assert.equal(winDualOpts.fetch, undefined);
    assert.equal(winDualOpts.baseUrl, "http://127.0.0.1:6543");

    assert.throws(
      () =>
        localSandboxOptions({
          platform: "win32",
          runtimeConfigPath: udsOnlyRuntime,
          env: {},
        }),
      /guest-sandbox daemon start --tcp/,
    );
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});
