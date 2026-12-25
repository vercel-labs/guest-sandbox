# `@vercel-labs/guest-sandbox-client`

Thin TypeScript connector for driving a local `guest-sandbox-daemon` through the official `@vercel/sandbox` (`5.4.1+`) SDK, plus typed session-ID-addressed local daemon helpers and a native SCB v0.1 `ScbSessionBinder`.

## Quick start with `@vercel/sandbox`

```ts
import { Sandbox } from "@vercel/sandbox";
import {
  getCapabilities,
  localSandboxOptions,
  sessionGrants,
  sessionServices,
  sessionTokens,
} from "@vercel-labs/guest-sandbox-client";

const local = localSandboxOptions();

const sandbox = await Sandbox.create({
  ...local,
  image: "vercel/sandbox/node:24",
  ports: [3000],
});

const result = await sandbox.runCommand({ cmd: "node", args: ["-v"] });
console.log(await result.stdout());

// Local daemon extensions reuse the exact same options object:
const caps = await getCapabilities(local);
const sessionId = sandbox.currentSession().sessionId;
const services = await sessionServices.list(sessionId, local);
const grants = await sessionGrants.list(sessionId, local);
const workerToken = await sessionTokens.create(
  sessionId,
  { role: "exec", label: "worker" },
  local,
);

await sandbox.stop();
```

### Daemon discovery order

`localSandboxOptions()` (and `resolveLocalDaemonConnection()`) discovers the daemon in the same order as `guest-sandbox` CLI:

1. Explicit `socketPath` option or `GUEST_SANDBOX_SOCKET` environment variable (owner-only Unix domain socket).
2. Explicit `endpoint` (or `baseUrl`) option or `GUEST_SANDBOX_ENDPOINT` environment variable (loopback HTTP).
3. Daemon `runtime.json` (`runtimeConfigPath` option, `GUEST_SANDBOX_RUNTIME_CONFIG`, `$XDG_CACHE_HOME/guest-sandbox/daemon/runtime.json`, `~/.cache/guest-sandbox/daemon/runtime.json`, or `%LOCALAPPDATA%\guest-sandbox\daemon\runtime.json` on Windows), preferring `"socket"` over `"endpoint"` when both are present.

When connected over an owner-only Unix domain socket on macOS/Linux (the default), `localSandboxOptions()` automatically attaches a UDS-backed `fetch` implementation so `@vercel/sandbox`, `getCapabilities()`, `sessionGrants`, `sessionServices`, and `connectPty()` all work without opening a loopback TCP port. On Windows, Node.js `http.request({ socketPath })` targets Named Pipes rather than Winsock `AF_UNIX`, so start the daemon with `guest-sandbox daemon start --tcp` when connecting from Node.js.

Placeholder `teamId: "local"` and `projectId: "local"` defaults are included automatically for `@vercel/sandbox@5.4.1` and can be overridden via options.

## Native SCB v0.1 session binder

`createLocalScbBinder()` returns a `"native"` `ScbSessionBinder` structurally compatible with `@scb/core`'s `ScbSessionBinder` interface (with no runtime dependency on `@scb/core`):

```ts
import { Sandbox } from "@vercel/sandbox";
import {
  createLocalScbBinder,
  localSandboxOptions,
} from "@vercel-labs/guest-sandbox-client";

const local = localSandboxOptions();
const binder = createLocalScbBinder(local);

const prepared = await binder.prepare(grants);
if (!prepared.ok) throw new Error(prepared.reasons.join("; "));

const sandbox = await Sandbox.create({
  ...local,
  image: "vercel/sandbox/node:24",
});
const session = { sessionId: sandbox.currentSession().sessionId };

await binder.replaceGrants(session, grants);
await binder.refreshGrant(session, refreshedGrant);
await binder.revokeGrant(session, "gr-github");
await binder.unbindSession(session);
```

## Interactive PTY WebSocket helper

```ts
import {
  connectPty,
  localSandboxOptions,
} from "@vercel-labs/guest-sandbox-client";

const pty = await connectPty(sandbox.currentSession().sessionId, {
  ...localSandboxOptions(),
  cols: 120,
  rows: 40,
});

pty.write("uname -a\n");
pty.resize(132, 43);
for await (const chunk of pty) {
  process.stdout.write(chunk);
}
```
