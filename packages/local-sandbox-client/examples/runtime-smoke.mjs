// Credential-free real @vercel/sandbox + local-sandbox-daemon VZ smoke test.
// Pass the daemon config JSON emitted alongside the `local-sandbox-daemon-ready` event.
import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { setTimeout as delay } from "node:timers/promises";
import { Sandbox, StreamError } from "@vercel/sandbox";
import { Agent } from "undici";

const [configFile, reportFile] = process.argv.slice(2);
if (!configFile || !reportFile)
  throw new Error("Usage: runtime-smoke.mjs DAEMON_CONFIG REPORT");
const config = JSON.parse(await readFile(configFile, "utf8"));
const endpoint = new URL(config.endpoint);
assert.equal(endpoint.protocol, "http:");
assert.equal(endpoint.hostname, "127.0.0.1");
assert.match(config.token, /^[A-Za-z0-9_-]{16,}$/);
const dispatcher = new Agent({
  headersTimeout: 0,
  bodyTimeout: 0,
  connect: { timeout: 5000 },
});
const signal = AbortSignal.timeout(180_000);
let interruptCommand = false;
let interruptedId;
let interruptedSubmissions = 0;
const localFetch = async (input, init) => {
  const request = new Request(input, init);
  const url = new URL(request.url);
  assert.equal(url.origin, "https://vercel.com");
  assert.match(url.pathname, /^\/api\/v2\/sandboxes(?:\/|$)/);
  try {
    const response = await fetch(
      new Request(
        `${endpoint.origin}${url.pathname.slice(4)}${url.search}`,
        request,
      ),
      {
        dispatcher,
        redirect: "manual",
      },
    );
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(`daemon-http-${response.status}`);
    }
    if (
      interruptCommand &&
      request.method === "POST" &&
      url.pathname.endsWith("/cmd")
    ) {
      interruptedSubmissions += 1;
      // The harness retains the identity; the SDK caller loses the accepted response.
      interruptedId = (await response.json()).command.id;
      throw new Error("Injected loss after command acceptance");
    }
    return response;
  } catch (cause) {
    // Never retry writes or auto-resume an uncertain session.
    throw Object.assign(new Error("Daemon request failed", { cause }), {
      name: "AbortError",
    });
  }
};
const report = {
  evidence: "local-sandbox-daemon-vz-smoke",
  imageDigest: config.imageDigest,
  commands: [],
  cleanup: "unknown",
};
let sandbox;
try {
  const headers = { authorization: `Bearer ${config.token}` };
  const caps = await fetch(`${endpoint.origin}/capabilities`, {
    headers,
    dispatcher,
    signal,
  }).then((r) => r.json());
  if (config.imageDigest) {
    assert.equal(caps.imageDigest, config.imageDigest);
  }
  assert.ok(caps.provider);
  assert.equal(caps.credentialBroker?.protocolVersion, 4);
  assert.equal(
    (await fetch(`${endpoint.origin}/health`, { dispatcher, signal })).status,
    401,
  );
  assert.equal(
    (await fetch(`${endpoint.origin}/profile`, { headers, dispatcher, signal }))
      .status,
    404,
  );
  report.capabilities = caps;
  sandbox = await Sandbox.create({
    token: config.token,
    teamId: "team_local",
    projectId: "prj_local",
    fetch: localFetch,
    persistent: false,
    resources: { vcpus: 2 },
    runtime: "node24",
    timeout: 120_000,
    networkPolicy: "deny-all",
    signal,
  });
  assert.equal(sandbox.persistent, false);
  const session = sandbox.currentSession();
  assert.equal(session.vcpus, 2);
  assert.equal(session.memory, 4096);
  assert.equal(session.networkPolicy, "deny-all");
  report.sandboxId = sandbox.name;
  report.sessionId = session.sessionId;
  async function command(label, spec, expected) {
    const accepted = await sandbox.runCommand({
      ...spec,
      cwd: "/vercel/sandbox",
      detached: true,
      signal,
    });
    let observed = accepted;
    while (observed.exitCode === null) {
      await delay(100, undefined, { signal });
      observed = await sandbox.getCommand(accepted.cmdId, { signal });
    }
    const result = {
      label,
      id: accepted.cmdId,
      exitCode: observed.exitCode,
      stdout: "",
      stderr: "",
      output: "complete",
    };
    const logs = accepted.logs({ signal });
    try {
      for await (const chunk of logs) result[chunk.stream] += chunk.data;
    } catch (error) {
      result.output = "incomplete";
      if (label !== "overflow") throw error;
      assert.ok(error instanceof StreamError);
      assert.equal(error.code, "output_incomplete");
    } finally {
      logs.close();
    }
    report.commands.push(result);
    assert.equal(result.exitCode, expected);
    return result;
  }
  const tools = await command(
    "toolchain",
    {
      cmd: "bash",
      args: [
        "-ceu",
        "uname -m; node --version; git --version; openssl version; id -un; nproc",
      ],
    },
    0,
  );
  assert.match(tools.stdout, /aarch64/);
  assert.match(tools.stdout, /^v\d+\.\d+\.\d+/m);
  assert.match(tools.stdout, /git version /);
  assert.match(tools.stdout, /vercel-sandbox/);
  assert.equal(tools.stdout.trim().split("\n").at(-1), "2");
  const denied = await command(
    "management-unreachable",
    {
      cmd: "bash",
      args: [
        "-c",
        'command -v curl >/dev/null || exit 127; if curl --max-time 2 --silent --output /dev/null "$1"; then exit 1; fi; echo host-management-unreachable',
        "probe",
        `http://192.168.64.1:${endpoint.port}/health`,
      ],
    },
    0,
  );
  assert.match(denied.stdout, /host-management-unreachable/);
  const egress = await command(
    "external-egress-denied",
    {
      cmd: "bash",
      args: [
        "-ceu",
        "command -v curl >/dev/null || exit 127; if curl --connect-timeout 2 --max-time 2 --silent --output /dev/null https://example.com; then exit 1; fi; if curl --connect-timeout 2 --max-time 2 --silent --output /dev/null http://1.1.1.1; then exit 1; fi; echo external-egress-denied",
      ],
    },
    0,
  );
  assert.match(egress.stdout, /external-egress-denied/);
  const nonzero = await command(
    "stdout-stderr-env-nonzero",
    {
      cmd: "bash",
      args: [
        "-c",
        'printf "%s\\n" "$SMOKE_VALUE"; printf "smoke-stderr\\n" >&2; exit 7',
      ],
      env: { SMOKE_VALUE: "smoke-stdout" },
    },
    7,
  );
  assert.equal(nonzero.stdout, "smoke-stdout\n");
  assert.equal(nonzero.stderr, "smoke-stderr\n");
  const deadline = await command(
    "deadline",
    {
      cmd: "bash",
      args: [
        "-c",
        'printf "before-timeout\\n"; sleep 2; touch /tmp/deadline-survived',
      ],
      timeoutMs: 300,
    },
    137,
  );
  assert.equal(deadline.stdout, "before-timeout\n");
  const overflow = await command(
    "overflow",
    { cmd: "node", args: ["-e", 'process.stdout.write("x".repeat(1100000))'] },
    0,
  );
  assert.equal(overflow.output, "incomplete");
  for (const timeoutMs of [undefined, 30_000]) {
    const label = timeoutMs ? "cancel-with-deadline" : "cancel";
    const long = await sandbox.runCommand({
      cmd: "bash",
      args: [
        "-c",
        'printf "before-cancel\\n"; (touch "$2"; sleep 2; touch "$1") & wait',
        "probe",
        `/tmp/${label}-survived`,
        `/tmp/${label}-ready`,
      ],
      timeoutMs,
      detached: true,
      signal,
    });
    // Observe startup before signalling, then verify output and all descendants.
    let ready;
    do {
      await delay(50, undefined, { signal });
      ready = await sandbox.runCommand({
        cmd: "test",
        args: ["-e", `/tmp/${label}-ready`],
        signal,
      });
    } while (ready.exitCode !== 0);
    await long.kill("SIGKILL", { abortSignal: signal });
    let killed = await sandbox.getCommand(long.cmdId, { signal });
    while (killed.exitCode === null) {
      await delay(100, undefined, { signal });
      killed = await sandbox.getCommand(long.cmdId, { signal });
    }
    assert.equal(killed.exitCode, 137);
    const stdout = await killed.stdout({ signal });
    assert.equal(stdout, "before-cancel\n");
    report.commands.push({
      label,
      id: long.cmdId,
      exitCode: killed.exitCode,
      stdout,
    });
  }
  const waited = await sandbox.runCommand({
    cmd: "bash",
    args: ["-c", "sleep 2; echo waited"],
    signal,
  });
  assert.equal(waited.exitCode, 0);
  report.commands.push({
    label: "waited",
    id: waited.cmdId,
    exitCode: waited.exitCode,
    stdout: await waited.stdout({ signal }),
  });
  await command(
    "no-surviving-command-children",
    {
      cmd: "bash",
      args: [
        "-ceu",
        "test ! -e /tmp/deadline-survived; test ! -e /tmp/cancel-survived; test ! -e /tmp/cancel-with-deadline-survived",
      ],
    },
    0,
  );
  interruptCommand = true;
  await assert.rejects(
    sandbox.runCommand({
      cmd: "bash",
      args: [
        "-c",
        'printf "one\\n" >> /tmp/smoke-accepted-count; sleep 2; echo accepted-once',
      ],
      detached: true,
      signal,
    }),
    { name: "AbortError" },
  );
  interruptCommand = false;
  assert.equal(interruptedSubmissions, 1);
  assert.ok(interruptedId);
  let recovered = await sandbox.getCommand(interruptedId, { signal });
  while (recovered.exitCode === null) {
    await delay(100, undefined, { signal });
    recovered = await sandbox.getCommand(interruptedId, { signal });
  }
  assert.equal(recovered.exitCode, 0);
  const count = await command(
    "interrupted-response-count",
    { cmd: "cat", args: ["/tmp/smoke-accepted-count"] },
    0,
  );
  assert.equal(count.stdout, "one\n");
  report.interruptedResponse = {
    id: interruptedId,
    submissions: interruptedSubmissions,
    outcomeRecoveredByHarness: true,
  };
  report.status = "completed";
} finally {
  try {
    if (sandbox) {
      const stopped = await sandbox.stop({
        signal: AbortSignal.timeout(15000),
      });
      assert.equal(stopped.status, "stopped");
      report.cleanup = "stopped";
    }
  } finally {
    await writeFile(reportFile, JSON.stringify(report, null, 2) + "\n", {
      mode: 0o600,
    });
    await dispatcher.close();
  }
}
console.log(
  JSON.stringify({
    status: report.status,
    commands: report.commands.length,
    cleanup: report.cleanup,
  }),
);
