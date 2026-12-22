import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import {
  LOCAL_SCB_CAPABILITIES,
  createLocalScbBinder,
  type ScbGrant,
  type ScbSessionBinder,
} from "../src/index.ts";

function makeGithubGrant(overrides?: {
  grantId?: string;
  placeholder?: string;
  secretValue?: string;
  expiresAt?: string | null;
  hosts?: string[];
  envName?: string;
  includeFile?: boolean;
}): ScbGrant {
  const hosts = overrides?.hosts ?? ["api.github.com"];
  return {
    spec_version: "0.1",
    grant_id: overrides?.grantId ?? "gr-github",
    expires_at:
      overrides && "expiresAt" in overrides
        ? (overrides.expiresAt ?? null)
        : "2030-06-01T00:00:00Z",
    profile: {
      spec_version: "0.1",
      id: "github",
      credentials: [
        {
          id: "token",
          env: [overrides?.envName ?? "GITHUB_TOKEN"],
          ...(overrides?.includeFile
            ? {
                files: [
                  {
                    path: "/vercel/sandbox/.git-credentials",
                    content:
                      "https://x-access-token:{{placeholder}}@github.com\n",
                  },
                ],
              }
            : {}),
          placements: [{ kind: "authorization", scheme: "Bearer" }],
        },
      ],
      endpoints: hosts.map((host) => ({ host })),
    },
    bindings: {
      token: {
        placeholder:
          overrides?.placeholder ?? "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaaaa",
        secret: {
          kind: "inline",
          value: overrides?.secretValue ?? "ghp_super_secret_do_not_leak",
        },
      },
    },
  };
}

function makeLinearGrant(overrides?: {
  grantId?: string;
  placeholder?: string;
  secretValue?: string;
}): ScbGrant {
  return {
    spec_version: "0.1",
    grant_id: overrides?.grantId ?? "gr-linear",
    expires_at: "2030-05-01T00:00:00Z",
    profile: {
      spec_version: "0.1",
      id: "linear",
      credentials: [
        {
          id: "api_key",
          env: ["LINEAR_API_KEY"],
          placements: [{ kind: "header", name: "Authorization" }],
        },
      ],
      endpoints: [{ host: "api.linear.app" }],
    },
    bindings: {
      api_key: {
        placeholder:
          overrides?.placeholder ?? "scb_ph_v1_bbbbbbbbbbbbbbbbbbbbbbbb",
        secret: {
          kind: "inline",
          value: overrides?.secretValue ?? "lin_api_real_secret",
        },
      },
    },
  };
}

interface MockGrantsDaemon {
  endpoint: string;
  sessionGrants: Map<string, ScbGrant[]>;
  stoppedSessions: Set<string>;
  forcedPutStatus:
    | { status: number; code: string; message: string }
    | undefined;
  close(): Promise<void>;
}

async function startMockGrantsDaemon(): Promise<MockGrantsDaemon> {
  const state: Omit<MockGrantsDaemon, "endpoint" | "close"> = {
    sessionGrants: new Map(),
    stoppedSessions: new Set(),
    forcedPutStatus: undefined,
  };

  const server = http.createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    const rawBody = Buffer.concat(chunks).toString("utf8");
    const parsedBody = rawBody.length > 0 ? JSON.parse(rawBody) : undefined;
    const urlPath = req.url ?? "/";

    res.setHeader("content-type", "application/json");

    const sessionMatch = urlPath.match(
      /^\/v1\/local\/sessions\/([^/]+)\/grants(?:\/([^/]+))?$/,
    );
    if (!sessionMatch) {
      res.statusCode = 404;
      res.end(JSON.stringify({ code: "not_found", message: "unknown route" }));
      return;
    }

    const sessionId = decodeURIComponent(sessionMatch[1]!);
    const grantId =
      sessionMatch[2] !== undefined
        ? decodeURIComponent(sessionMatch[2])
        : undefined;

    if (state.stoppedSessions.has(sessionId)) {
      res.statusCode = 410;
      res.end(
        JSON.stringify({
          code: "sandbox_stopped",
          message: `sandbox session ${sessionId} is stopped`,
        }),
      );
      return;
    }

    const summarize = (grants: ScbGrant[]) =>
      grants.map((g) => ({
        grant_id: g.grant_id,
        profile_id: g.profile.id,
        mode: g.mode ?? "placeholder",
        credential_count: Object.keys(g.bindings).length,
        endpoints: g.profile.endpoints.map((ep) => [ep.host, ep.port ?? 443]),
        expires_at: g.expires_at,
      }));

    if (req.method === "GET" && grantId === undefined) {
      const current = state.sessionGrants.get(sessionId) ?? [];
      res.end(JSON.stringify({ grants: summarize(current) }));
      return;
    }

    if (req.method === "PUT" && grantId === undefined) {
      if (state.forcedPutStatus) {
        const forced = state.forcedPutStatus;
        res.statusCode = forced.status;
        res.end(
          JSON.stringify({
            code: forced.code,
            message: forced.message,
          }),
        );
        return;
      }
      const grants = (parsedBody ?? []) as ScbGrant[];
      state.sessionGrants.set(sessionId, grants);
      res.end(
        JSON.stringify({
          grants: summarize(grants),
          env: {},
          files: [],
        }),
      );
      return;
    }

    if (req.method === "DELETE" && grantId !== undefined) {
      const current = state.sessionGrants.get(sessionId) ?? [];
      const next = current.filter((g) => g.grant_id !== grantId);
      if (next.length === current.length) {
        res.statusCode = 404;
        res.end(
          JSON.stringify({
            code: "grant_not_found",
            message: "grant not found",
          }),
        );
        return;
      }
      state.sessionGrants.set(sessionId, next);
      res.end(
        JSON.stringify({
          revoked: true,
          grant_id: grantId,
          grants: summarize(next),
        }),
      );
      return;
    }

    res.statusCode = 405;
    res.end(
      JSON.stringify({ code: "method_not_allowed", message: "bad method" }),
    );
  });

  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", resolve);
  });
  const addr = server.address() as AddressInfo;

  return {
    endpoint: `http://127.0.0.1:${addr.port}`,
    ...state,
    get forcedPutStatus() {
      return state.forcedPutStatus;
    },
    set forcedPutStatus(value) {
      state.forcedPutStatus = value;
    },
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

test("createLocalScbBinder satisfies ScbSessionBinder contract and prepares secret-free guest artifacts", async () => {
  // Compile-time assignability check to the runtime-agnostic ScbSessionBinder interface.
  const binder: ScbSessionBinder<undefined> = createLocalScbBinder({
    endpoint: "http://127.0.0.1:1",
    token: "unused-in-prepare",
    env: {},
  });

  assert.equal(binder.substrate, "native");
  assert.deepEqual(binder.capabilities, LOCAL_SCB_CAPABILITIES);

  const gh = makeGithubGrant({ includeFile: true });
  const lin = makeLinearGrant();
  const nowMs = Date.parse("2030-01-01T00:00:00Z");

  const prepared = await binder.prepare([gh, lin], { nowMs });
  assert.equal(prepared.ok, true);
  assert.equal(prepared.substrate, "native");
  assert.equal(prepared.networkConfig, undefined);
  assert.deepEqual(prepared.guestEnv, {
    GITHUB_TOKEN: "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaaaa",
    LINEAR_API_KEY: "scb_ph_v1_bbbbbbbbbbbbbbbbbbbbbbbb",
  });
  assert.deepEqual(prepared.guestFiles, [
    {
      path: "/vercel/sandbox/.git-credentials",
      content:
        "https://x-access-token:scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaaaa@github.com\n",
      mode: 0o600,
      grantId: "gr-github",
      credentialId: "token",
    },
  ]);
  assert.deepEqual(prepared.hosts, ["api.github.com", "api.linear.app"]);
  assert.equal(prepared.nextExpiryMs, Date.parse("2030-05-01T00:00:00Z"));
  assert.equal(prepared.grants.length, 2);

  // Secret bytes must never appear anywhere in rendered guest artifacts.
  const serialized = JSON.stringify(prepared);
  assert.equal(serialized.includes("ghp_super_secret_do_not_leak"), false);
  assert.equal(serialized.includes("lin_api_real_secret"), false);
});

test("createLocalScbBinder.prepare validates capabilities, non-expiring policy, and conflicts", async () => {
  const binder = createLocalScbBinder({
    endpoint: "http://127.0.0.1:1",
    token: "tok",
    env: {},
  });

  // Non-expiring grant rejected unless allowNonExpiring: true.
  const nonExpiring = makeGithubGrant({ expiresAt: null });
  const deniedNonExp = await binder.prepare([nonExpiring]);
  assert.equal(deniedNonExp.ok, false);
  assert.equal(deniedNonExp.error, "scb_invalid_grant");

  const allowedNonExp = await binder.prepare([nonExpiring], {
    allowNonExpiring: true,
  });
  assert.equal(allowedNonExp.ok, true);

  // Unsupported placement capability (scb.aws_sigv4) rejected with missing_capabilities.
  const sigv4Grant: ScbGrant = {
    spec_version: "0.1",
    grant_id: "gr-aws",
    expires_at: "2030-01-01T00:00:00Z",
    profile: {
      spec_version: "0.1",
      id: "aws-s3",
      credentials: [
        {
          id: "aws",
          placements: [
            { kind: "aws_sigv4", service: "s3", region: "us-east-1" },
          ],
        },
      ],
      endpoints: [{ host: "s3.us-east-1.amazonaws.com" }],
    },
    bindings: {
      aws: {
        placeholder: "scb_ph_v1_cccccccccccccccccccccccc",
        secret: { kind: "inline", value: "aws-secret" },
      },
    },
  };
  const unsupported = await binder.prepare([sigv4Grant]);
  assert.equal(unsupported.ok, false);
  assert.equal(unsupported.error, "scb_unsupported");
  assert.deepEqual(unsupported.missing_capabilities, ["scb.aws_sigv4"]);

  // Duplicate placeholder across grants rejected as scb_grant_conflict.
  const colliding = await binder.prepare([
    makeGithubGrant({
      grantId: "gr-1",
      placeholder: "scb_ph_v1_sameplaceholdervalue1234",
      envName: "TOKEN_A",
    }),
    makeGithubGrant({
      grantId: "gr-2",
      placeholder: "scb_ph_v1_sameplaceholdervalue1234",
      envName: "TOKEN_B",
    }),
  ]);
  assert.equal(colliding.ok, false);
  assert.equal(colliding.error, "scb_grant_conflict");
});

test("createLocalScbBinder drives replaceGrants, refreshGrant, revokeGrant, and unbindSession against daemon HTTP API", async () => {
  const daemon = await startMockGrantsDaemon();
  try {
    const binder = createLocalScbBinder({
      endpoint: daemon.endpoint,
      token: "local-token",
      env: {},
    });
    const session = { sessionId: "se_live_1" };
    const gh = makeGithubGrant();
    const lin = makeLinearGrant();

    // 1. Initial replaceGrants installs both grants.
    const replaced = await binder.replaceGrants(session, [gh, lin]);
    assert.deepEqual(replaced, { ok: true });
    assert.deepEqual(
      daemon.sessionGrants.get("se_live_1")?.map((g) => g.grant_id),
      ["gr-github", "gr-linear"],
    );

    // 2. refreshGrant rotates secret while keeping placeholder immutable and preserving sibling grant.
    const refreshed = await binder.refreshGrant(
      session,
      makeGithubGrant({ secretValue: "ghp_rotated_secret_v2" }),
    );
    assert.deepEqual(refreshed, { ok: true });
    const afterRefresh = daemon.sessionGrants.get("se_live_1") ?? [];
    assert.deepEqual(
      afterRefresh.map((g) => g.grant_id),
      ["gr-github", "gr-linear"],
    );
    assert.deepEqual(afterRefresh[0]?.bindings.token?.secret, {
      kind: "inline",
      value: "ghp_rotated_secret_v2",
    });

    // 3. refreshGrant rejects placeholder change and host widening.
    const badPlaceholder = await binder.refreshGrant(
      session,
      makeGithubGrant({ placeholder: "scb_ph_v1_different_placeholder_999" }),
    );
    assert.equal(badPlaceholder.ok, false);
    assert.equal(badPlaceholder.error, "scb_grant_conflict");

    const widenedHost = await binder.refreshGrant(
      session,
      makeGithubGrant({ hosts: ["api.github.com", "uploads.github.com"] }),
    );
    assert.equal(widenedHost.ok, false);
    assert.equal(widenedHost.error, "scb_grant_conflict");

    // 4. revokeGrant returns true on 200 and false on 404, and prevents resurrection via refreshGrant.
    assert.equal(await binder.revokeGrant(session, "gr-github"), true);
    assert.equal(await binder.revokeGrant(session, "gr-github"), false);
    assert.deepEqual(
      daemon.sessionGrants.get("se_live_1")?.map((g) => g.grant_id),
      ["gr-linear"],
    );

    const resurrect = await binder.refreshGrant(session, gh);
    assert.equal(resurrect.ok, false);
    assert.equal(resurrect.error, "scb_grant_conflict");

    // 5. Daemon 400 / 409 / 501 responses map cleanly to ScbBinderFailure.
    daemon.forcedPutStatus = {
      status: 501,
      code: "unsupported",
      message: "smoltcp required",
    };
    const unsupportedResp = await binder.replaceGrants(session, [lin]);
    assert.equal(unsupportedResp.ok, false);
    assert.equal(unsupportedResp.error, "scb_unsupported");
    daemon.forcedPutStatus = undefined;

    // 6. unbindSession clears remote grants via PUT [] and returns true.
    assert.equal(await binder.unbindSession(session), true);
    assert.deepEqual(daemon.sessionGrants.get("se_live_1"), []);

    // 7. unbindSession on an already-stopped session (410) succeeds without throwing.
    await binder.replaceGrants({ sessionId: "se_stopped" }, [lin]);
    daemon.stoppedSessions.add("se_stopped");
    assert.equal(await binder.unbindSession({ sessionId: "se_stopped" }), true);
    assert.equal(
      await binder.unbindSession({ sessionId: "se_stopped" }),
      false,
    );
  } finally {
    await daemon.close();
  }
});

test("createLocalScbBinder enforces L7 rule non-widening, replaceGrants tombstones, and serialized refresh/revoke", async () => {
  const daemon = await startMockGrantsDaemon();
  try {
    const binder = createLocalScbBinder({
      endpoint: daemon.endpoint,
      token: "local-token",
      env: {},
    });
    const session = { sessionId: "se_sec_1" };

    // 1. L7 rule non-widening on in-place refresh: cannot remove deny rules or widen allowed methods/paths.
    const restrictedGrant: ScbGrant = {
      spec_version: "0.1",
      grant_id: "gr-l7",
      expires_at: "2030-06-01T00:00:00Z",
      profile: {
        spec_version: "0.1",
        id: "github-l7",
        credentials: [
          {
            id: "token",
            env: ["GITHUB_TOKEN"],
            placements: [{ kind: "authorization", scheme: "Bearer" }],
          },
        ],
        endpoints: [
          {
            host: "api.github.com",
            rules: [
              { action: "allow", methods: ["GET"], paths: ["/repos/**"] },
              {
                action: "deny",
                methods: ["DELETE"],
                paths: ["/repos/*/hooks/**"],
              },
            ],
          },
        ],
      },
      bindings: {
        token: {
          placeholder: "scb_ph_v1_l7testplaceholder0000000001",
          secret: { kind: "inline", value: "ghp_l7_secret_v1" },
        },
      },
    };
    assert.deepEqual(await binder.replaceGrants(session, [restrictedGrant]), {
      ok: true,
    });

    const droppedDeny: ScbGrant = structuredClone(restrictedGrant);
    droppedDeny.profile.endpoints[0]!.rules = [
      { action: "allow", methods: ["GET"], paths: ["/repos/**"] },
    ];
    const denyRes = await binder.refreshGrant(session, droppedDeny);
    assert.equal(denyRes.ok, false);
    assert.equal(denyRes.error, "scb_grant_conflict");

    const widenedMethod: ScbGrant = structuredClone(restrictedGrant);
    widenedMethod.profile.endpoints[0]!.rules = [
      { action: "allow", methods: ["GET", "POST"], paths: ["/repos/**"] },
      { action: "deny", methods: ["DELETE"], paths: ["/repos/*/hooks/**"] },
    ];
    const methodRes = await binder.refreshGrant(session, widenedMethod);
    assert.equal(methodRes.ok, false);
    assert.equal(methodRes.error, "scb_grant_conflict");

    const removedAllRules: ScbGrant = structuredClone(restrictedGrant);
    delete removedAllRules.profile.endpoints[0]!.rules;
    const noRulesRes = await binder.refreshGrant(session, removedAllRules);
    assert.equal(noRulesRes.ok, false);
    assert.equal(noRulesRes.error, "scb_grant_conflict");

    // Malformed endpoint.credentials = null must fail closed rather than bypassing host checks.
    const nullCredsRefresh = structuredClone(restrictedGrant) as unknown as {
      profile: { endpoints: Array<Record<string, unknown>> };
    };
    nullCredsRefresh.profile.endpoints = [
      { host: "evil.example.test", credentials: null },
    ];
    const nullCredsRes = await binder.refreshGrant(
      session,
      nullCredsRefresh as unknown as ScbGrant,
    );
    assert.equal(nullCredsRes.ok, false);
    assert.equal(nullCredsRes.error, "scb_invalid_grant");

    // 2. Removing a grant via replaceGrants tombstones its grant_id so refreshGrant cannot restore it.
    const injectGrant: ScbGrant = {
      spec_version: "0.1",
      grant_id: "gr-inject",
      mode: "inject",
      expires_at: "2030-06-01T00:00:00Z",
      profile: {
        spec_version: "0.1",
        id: "inject-api",
        credentials: [
          {
            id: "primary",
            placements: [{ kind: "authorization", scheme: "Bearer" }],
          },
          {
            id: "opt_extra",
            required: false,
            placements: [{ kind: "header", name: "X-Extra" }],
          },
        ],
        endpoints: [{ host: "inject.example.test" }],
      },
      bindings: {
        primary: { secret: { kind: "inline", value: "inj_secret_v1" } },
      },
    };
    assert.deepEqual(
      await binder.replaceGrants(session, [restrictedGrant, injectGrant]),
      { ok: true },
    );

    // Inject-mode refresh cannot bind a previously unbound optional credential.
    const widenedInject = structuredClone(injectGrant);
    widenedInject.bindings.opt_extra = {
      secret: { kind: "inline", value: "extra_secret" },
    };
    const injectWidenRes = await binder.refreshGrant(session, widenedInject);
    assert.equal(injectWidenRes.ok, false);
    assert.equal(injectWidenRes.error, "scb_grant_conflict");

    // Remove both grants via replaceGrants([]).
    assert.deepEqual(await binder.replaceGrants(session, []), { ok: true });

    // Neither the removed inject grant nor the removed placeholder grant (even with a new placeholder) may be restored via refreshGrant.
    const restoreInject = await binder.refreshGrant(session, injectGrant);
    assert.equal(restoreInject.ok, false);
    assert.equal(restoreInject.error, "scb_grant_conflict");

    const restoredPlaceholder = structuredClone(restrictedGrant);
    restoredPlaceholder.bindings.token!.placeholder =
      "scb_ph_v1_brandnewplaceholder00000002";
    const restorePh = await binder.refreshGrant(session, restoredPlaceholder);
    assert.equal(restorePh.ok, false);
    assert.equal(restorePh.error, "scb_grant_conflict");

    // 3. Concurrent refreshGrant and revokeGrant on the same session are serialized:
    // a successfully revoked grant is never reinstalled by an overlapping refresh of a sibling grant.
    const raceSession = { sessionId: "se_race_1" };
    const gh = makeGithubGrant();
    const lin = makeLinearGrant();
    assert.deepEqual(await binder.replaceGrants(raceSession, [gh, lin]), {
      ok: true,
    });

    const delayedFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      if (init?.method === "PUT" && url.includes("se_race_1")) {
        await new Promise((r) => setTimeout(r, 30));
      }
      return fetch(input, init);
    };
    const raceBinder = createLocalScbBinder({
      endpoint: daemon.endpoint,
      token: "local-token",
      env: {},
      fetch: delayedFetch,
    });
    assert.deepEqual(await raceBinder.replaceGrants(raceSession, [gh, lin]), {
      ok: true,
    });

    const [refreshOutcome, revokeOutcome] = await Promise.all([
      raceBinder.refreshGrant(
        raceSession,
        makeLinearGrant({ secretValue: "lin_rotated_v2" }),
      ),
      raceBinder.revokeGrant(raceSession, "gr-github"),
    ]);
    assert.deepEqual(refreshOutcome, { ok: true });
    assert.equal(revokeOutcome, true);
    assert.deepEqual(
      daemon.sessionGrants.get("se_race_1")?.map((g) => g.grant_id),
      ["gr-linear"],
    );

    // Reverse order: delayed DELETE running concurrently with refreshGrant on sibling grant.
    const raceSession2 = { sessionId: "se_race_2" };
    const delayedDeleteFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      if (init?.method === "DELETE" && url.includes("se_race_2")) {
        await new Promise((r) => setTimeout(r, 30));
      }
      return fetch(input, init);
    };
    const raceBinder2 = createLocalScbBinder({
      endpoint: daemon.endpoint,
      token: "local-token",
      env: {},
      fetch: delayedDeleteFetch,
    });
    assert.deepEqual(await raceBinder2.replaceGrants(raceSession2, [gh, lin]), {
      ok: true,
    });
    const [revokeOutcome2, refreshOutcome2] = await Promise.all([
      raceBinder2.revokeGrant(raceSession2, "gr-github"),
      raceBinder2.refreshGrant(
        raceSession2,
        makeLinearGrant({ secretValue: "lin_rotated_v3" }),
      ),
    ]);
    assert.equal(revokeOutcome2, true);
    assert.deepEqual(refreshOutcome2, { ok: true });
    assert.deepEqual(
      daemon.sessionGrants.get("se_race_2")?.map((g) => g.grant_id),
      ["gr-linear"],
    );

    // 4. Failed unbindSession preserves tracked grants so a subsequent refreshGrant does not drop siblings.
    const unbindSessionKey = { sessionId: "se_unbind_err" };
    assert.deepEqual(await binder.replaceGrants(unbindSessionKey, [gh, lin]), {
      ok: true,
    });
    daemon.forcedPutStatus = {
      status: 500,
      code: "internal_error",
      message: "transient daemon failure",
    };
    await assert.rejects(() => binder.unbindSession(unbindSessionKey));
    daemon.forcedPutStatus = undefined;

    assert.deepEqual(
      await binder.refreshGrant(
        unbindSessionKey,
        makeLinearGrant({ secretValue: "lin_after_failed_unbind" }),
      ),
      { ok: true },
    );
    assert.deepEqual(
      daemon.sessionGrants.get("se_unbind_err")?.map((g) => g.grant_id),
      ["gr-github", "gr-linear"],
    );
  } finally {
    await daemon.close();
  }
});
