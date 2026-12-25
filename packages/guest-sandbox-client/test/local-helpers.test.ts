import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import http from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import type { Duplex } from "node:stream";
import { test } from "node:test";
import {
  DaemonApiError,
  PTY_OPCODE_DATA,
  PTY_OPCODE_EXIT,
  PTY_OPCODE_READY,
  PTY_OPCODE_RESIZE,
  connectPty,
  decodePtyFrame,
  encodePtyDataFrame,
  encodePtyResizeFrame,
  getCapabilities,
  localSandboxOptions,
  sessionGrants,
  sessionServices,
  type ScbGrant,
} from "../src/index.ts";

const WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

function sampleGrant(grantId = "gr-gh"): ScbGrant {
  return {
    spec_version: "0.1",
    grant_id: grantId,
    expires_at: "2030-01-01T00:00:00Z",
    profile: {
      spec_version: "0.1",
      id: "github",
      credentials: [
        {
          id: "token",
          env: ["GITHUB_TOKEN"],
          placements: [{ kind: "authorization", scheme: "Bearer" }],
        },
      ],
      endpoints: [{ host: "api.github.com" }],
    },
    bindings: {
      token: {
        placeholder: "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaaaa",
        secret: { kind: "inline", value: "ghp_real_secret_value" },
      },
    },
  };
}

interface RecordedRequest {
  method: string;
  url: string;
  authorization: string | undefined;
  body: unknown;
}

async function startMockHttpDaemon(
  handler: (
    req: RecordedRequest,
    res: http.ServerResponse,
  ) => void | Promise<void>,
): Promise<{
  endpoint: string;
  requests: RecordedRequest[];
  close(): Promise<void>;
}> {
  const requests: RecordedRequest[] = [];
  const server = http.createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    const rawBody = Buffer.concat(chunks).toString("utf8");
    const recorded: RecordedRequest = {
      method: req.method ?? "GET",
      url: req.url ?? "/",
      authorization: req.headers.authorization,
      body: rawBody.length > 0 ? JSON.parse(rawBody) : undefined,
    };
    requests.push(recorded);
    await handler(recorded, res);
  });

  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", resolve);
  });
  const addr = server.address() as AddressInfo;
  return {
    endpoint: `http://127.0.0.1:${addr.port}`,
    requests,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

test("getCapabilities, sessionGrants, and sessionServices talk to canonical session-ID routes with Bearer auth", async () => {
  const summary = {
    grant_id: "gr-gh",
    profile_id: "github",
    mode: "placeholder",
    credential_count: 1,
    endpoints: [["api.github.com", 443]],
    expires_at: "2030-01-01T00:00:00Z",
  };
  const serviceBinding = {
    host: "api.internal",
    targetSandboxId: "se_target",
    targetSandboxName: "backend",
    targetPort: 4000,
    protocol: "http",
    guestPort: 443,
  };

  const mock = await startMockHttpDaemon((req, res) => {
    res.setHeader("content-type", "application/json");
    if (req.method === "GET" && req.url === "/capabilities") {
      res.end(
        JSON.stringify({
          version: "0.2.0",
          provider: {
            provider: "vz",
            features: ["commands", "interactive_pty", "network_policy"],
          },
          credentialBroker: {
            protocolVersion: 4,
            scb: {
              specVersion: "0.1",
              sessionEndpoint: "/v1/local/sessions/{sessionId}/grants",
              capabilities: [
                "scb.core",
                "scb.l7_rules",
                "scb.inject",
                "scb.basic_username",
                "scb.query",
              ],
            },
          },
        }),
      );
      return;
    }
    if (
      req.method === "PUT" &&
      req.url === "/v1/local/sessions/se_123/grants"
    ) {
      res.end(
        JSON.stringify({
          grants: [summary],
          env: { GITHUB_TOKEN: "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaaaa" },
          files: [],
        }),
      );
      return;
    }
    if (
      req.method === "GET" &&
      req.url === "/v1/local/sessions/se_123/grants"
    ) {
      res.end(JSON.stringify({ grants: [summary] }));
      return;
    }
    if (
      req.method === "DELETE" &&
      req.url === "/v1/local/sessions/se_123/grants/gr-gh"
    ) {
      res.end(JSON.stringify({ revoked: true, grant_id: "gr-gh", grants: [] }));
      return;
    }
    if (
      req.method === "POST" &&
      req.url === "/v2/sandboxes/sessions/se_123/services"
    ) {
      res.end(
        JSON.stringify({ sessionId: "se_123", services: [serviceBinding] }),
      );
      return;
    }
    if (
      req.method === "GET" &&
      req.url === "/v2/sandboxes/sessions/se_123/services"
    ) {
      res.end(
        JSON.stringify({ sessionId: "se_123", services: [serviceBinding] }),
      );
      return;
    }
    res.statusCode = 404;
    res.end(
      JSON.stringify({
        code: "not_found",
        message: `unexpected route ${req.method} ${req.url}`,
      }),
    );
  });

  try {
    // localSandboxOptions() spreads cleanly directly into every local extension helper.
    const opts = localSandboxOptions({
      endpoint: mock.endpoint,
      token: "bearer-secret",
      env: {},
    });

    const caps = await getCapabilities(opts);
    assert.equal(caps.version, "0.2.0");
    assert.equal(
      caps.credentialBroker?.scb?.sessionEndpoint,
      "/v1/local/sessions/{sessionId}/grants",
    );

    const grant = sampleGrant();
    const replaced = await sessionGrants.replace("se_123", [grant], opts);
    assert.equal(replaced.grants.length, 1);
    assert.equal(
      replaced.env.GITHUB_TOKEN,
      "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaaaa",
    );

    const refreshed = await sessionGrants.refresh("se_123", grant, opts);
    assert.equal(refreshed.grants.length, 1);

    const listed = await sessionGrants.list("se_123", opts);
    assert.deepEqual(listed, [summary]);

    const revoked = await sessionGrants.revoke("se_123", "gr-gh", opts);
    assert.equal(revoked.revoked, true);
    assert.equal(revoked.grant_id, "gr-gh");

    const setSvc = await sessionServices.set(
      "se_123",
      [
        {
          host: "api.internal",
          targetSandbox: "backend",
          targetPort: 4000,
          protocol: "http",
        },
      ],
      opts,
    );
    assert.deepEqual(setSvc, [serviceBinding]);

    const listSvc = await sessionServices.list("se_123", opts);
    assert.deepEqual(listSvc, [serviceBinding]);

    for (const req of mock.requests) {
      assert.equal(req.authorization, "Bearer bearer-secret");
    }
    assert.deepEqual(
      mock.requests.map((r) => `${r.method} ${r.url}`),
      [
        "GET /capabilities",
        "PUT /v1/local/sessions/se_123/grants",
        "PUT /v1/local/sessions/se_123/grants",
        "GET /v1/local/sessions/se_123/grants",
        "DELETE /v1/local/sessions/se_123/grants/gr-gh",
        "POST /v2/sandboxes/sessions/se_123/services",
        "GET /v2/sandboxes/sessions/se_123/services",
      ],
    );
  } finally {
    await mock.close();
  }
});

test("sessionGrants rejects traversal path segments and throws typed DaemonApiError on non-2xx", async () => {
  const mock = await startMockHttpDaemon((_req, res) => {
    res.statusCode = 409;
    res.setHeader("content-type", "application/json");
    res.end(
      JSON.stringify({
        code: "conflict",
        message: "grant conflict",
        error: { code: "conflict", message: "grant conflict" },
      }),
    );
  });

  try {
    const opts = { endpoint: mock.endpoint, token: "tok", env: {} };
    for (const bad of ["", ".", "..", "a/b", "a\\b"]) {
      await assert.rejects(
        () => sessionGrants.list(bad, opts),
        /sessionId must be a valid single path segment/,
      );
      await assert.rejects(
        () => sessionGrants.revoke("se_1", bad, opts),
        /grantId must be a valid single path segment/,
      );
    }

    await assert.rejects(
      () => sessionGrants.replace("se_1", [sampleGrant()], opts),
      (error: unknown) => {
        assert.ok(error instanceof DaemonApiError);
        assert.equal(error.status, 409);
        assert.equal(error.code, "conflict");
        assert.equal(error.message, "grant conflict");
        return true;
      },
    );
  } finally {
    await mock.close();
  }
});

test("PTY frame encoders/decoders match guest-sandbox-protocol binary wire framing", () => {
  const dataFrame = encodePtyDataFrame(new Uint8Array([0x68, 0x69]));
  assert.deepEqual(dataFrame, new Uint8Array([PTY_OPCODE_DATA, 0x68, 0x69]));
  const decodedData = decodePtyFrame(dataFrame);
  assert.equal(decodedData.kind, "data");
  assert.deepEqual(decodedData.data, new Uint8Array([0x68, 0x69]));

  const resizeFrame = encodePtyResizeFrame(120, 40);
  assert.deepEqual(
    resizeFrame,
    new Uint8Array([PTY_OPCODE_RESIZE, 0, 120, 0, 40]),
  );
  const decodedResize = decodePtyFrame(resizeFrame);
  assert.deepEqual(decodedResize, { kind: "resize", cols: 120, rows: 40 });

  assert.deepEqual(decodePtyFrame(new Uint8Array([PTY_OPCODE_READY])), {
    kind: "ready",
  });

  const exitBytes = new Uint8Array([PTY_OPCODE_EXIT, 0, 0, 0, 42]);
  assert.deepEqual(decodePtyFrame(exitBytes), { kind: "exit", exitCode: 42 });

  assert.throws(() => encodePtyResizeFrame(0, 24), /invalid PTY dimensions/);
  assert.throws(() => encodePtyResizeFrame(513, 24), /invalid PTY dimensions/);
  assert.throws(() => decodePtyFrame(new Uint8Array([])), /empty PTY frame/);
  assert.throws(
    () => decodePtyFrame(new Uint8Array([0x99])),
    /unknown PTY opcode/,
  );
});

test("connectPty negotiates /v1/local/sessions/{sessionId}/pty over WebSocket with Bearer auth and binary frames", async () => {
  let observedPath = "";
  let observedAuth: string | undefined;
  let observedOrigin: string | undefined;
  let observedStartFrame: Record<string, unknown> | undefined;
  const receivedFrames: Uint8Array[] = [];

  const server = http.createServer();
  const sockets = new Set<Duplex>();
  server.on("upgrade", (req, socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    observedPath = req.url ?? "";
    observedAuth = req.headers.authorization;
    observedOrigin = req.headers.origin;
    const key = req.headers["sec-websocket-key"];
    assert.ok(typeof key === "string");
    const accept = createHash("sha1")
      .update(key + WS_MAGIC_GUID)
      .digest("base64");

    socket.write(
      [
        "HTTP/1.1 101 Switching Protocols",
        "Upgrade: websocket",
        "Connection: Upgrade",
        `Sec-WebSocket-Accept: ${accept}`,
        "",
        "",
      ].join("\r\n"),
    );

    let buffer = Buffer.alloc(0);
    socket.on("data", (chunk: Buffer) => {
      buffer = Buffer.concat([buffer, chunk]);
      while (true) {
        const parsed = tryReadClientWsFrame(buffer);
        if (!parsed) break;
        buffer = buffer.subarray(parsed.consumed);

        if (parsed.opcode === 0x01) {
          // Initial JSON text start frame
          observedStartFrame = JSON.parse(
            parsed.payload.toString("utf8"),
          ) as Record<string, unknown>;
          // Reply with binary 0x02 Ready frame
          writeServerWsBinaryFrame(socket, Buffer.from([PTY_OPCODE_READY]));
        } else if (parsed.opcode === 0x02) {
          // Binary PTY frame from client
          receivedFrames.push(new Uint8Array(parsed.payload));
          const frame = decodePtyFrame(new Uint8Array(parsed.payload));
          if (frame.kind === "data") {
            // Echo back as 0x00 Data frame, then emit 0x03 Exit(0) and close
            const reply = encodePtyDataFrame(
              Buffer.concat([Buffer.from("echo:"), Buffer.from(frame.data)]),
            );
            writeServerWsBinaryFrame(socket, Buffer.from(reply));
            const exitBuf = Buffer.alloc(5);
            exitBuf[0] = PTY_OPCODE_EXIT;
            exitBuf.writeInt32BE(0, 1);
            writeServerWsBinaryFrame(socket, exitBuf);
            writeServerWsCloseFrame(socket, 1000);
            socket.end();
          }
        } else if (parsed.opcode === 0x08) {
          socket.end();
        }
      }
    });
  });

  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", resolve);
  });
  const addr = server.address() as AddressInfo;

  try {
    const pty = await connectPty("se_pty_42", {
      endpoint: `http://127.0.0.1:${addr.port}`,
      token: "pty-secret-token",
      cmd: "/bin/sh",
      args: ["-l"],
      cwd: "/vercel/sandbox",
      env: { FOO: "bar" },
      cols: 100,
      rows: 30,
      term: "xterm-256color",
      processEnv: {},
    });

    assert.equal(observedPath, "/v1/local/sessions/se_pty_42/pty");
    assert.equal(observedAuth, "Bearer pty-secret-token");
    assert.equal(observedOrigin, undefined);
    assert.deepEqual(observedStartFrame, {
      cmd: "/bin/sh",
      args: ["-l"],
      cwd: "/vercel/sandbox",
      env: { FOO: "bar" },
      cols: 100,
      rows: 30,
      term: "xterm-256color",
    });

    pty.resize(132, 43);
    pty.write("hello\n");

    const chunks: string[] = [];
    for await (const chunk of pty) {
      chunks.push(Buffer.from(chunk).toString("utf8"));
    }
    assert.equal(chunks.join(""), "echo:hello\n");
    assert.equal(await pty.exited, 0);

    assert.equal(receivedFrames.length, 2);
    assert.deepEqual(decodePtyFrame(receivedFrames[0]!), {
      kind: "resize",
      cols: 132,
      rows: 43,
    });
    const sentData = decodePtyFrame(receivedFrames[1]!);
    assert.equal(sentData.kind, "data");
    assert.equal(Buffer.from(sentData.data).toString("utf8"), "hello\n");
  } finally {
    for (const sock of sockets) {
      sock.destroy();
    }
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  }
});

test("connectPty bounds unread output buffer and skips iterator buffering when onData is attached", async () => {
  type Listener = (event: unknown) => void;
  function createFakeSocket() {
    const listeners = new Map<string, Set<Listener>>();
    const emit = (type: string, event: unknown) => {
      for (const fn of listeners.get(type) ?? []) {
        fn(event);
      }
    };
    return {
      ws: {
        binaryType: "arraybuffer",
        readyState: 1,
        send(data: string | Uint8Array) {
          if (typeof data === "string") {
            queueMicrotask(() => {
              emit("message", {
                data: new Uint8Array([PTY_OPCODE_READY]).buffer,
              });
            });
          }
        },
        close(code = 1000, reason = "") {
          emit("close", { code, reason });
        },
        addEventListener(type: string, listener: Listener) {
          let set = listeners.get(type);
          if (!set) {
            set = new Set();
            listeners.set(type, set);
          }
          set.add(listener);
          if (type === "open") {
            queueMicrotask(() => emit("open", {}));
          }
        },
        removeEventListener(type: string, listener: Listener) {
          listeners.get(type)?.delete(listener);
        },
      },
      emitData(text: string) {
        const frame = encodePtyDataFrame(Buffer.from(text, "utf8"));
        emit("message", { data: frame.buffer });
      },
      emitClose() {
        emit("close", { code: 1000, reason: "" });
      },
    };
  }

  // 1. With onData attached, data is delivered to listeners without queuing in async iterator.
  const fake1 = createFakeSocket();
  const pty1 = await connectPty("se_buf_1", {
    endpoint: "http://127.0.0.1:9999",
    token: "tok",
    processEnv: {},
    createWebSocket: () => fake1.ws,
  });
  const onDataChunks: string[] = [];
  pty1.onData((chunk) => {
    onDataChunks.push(Buffer.from(chunk).toString("utf8"));
  });
  fake1.emitData("alpha");
  fake1.emitData("beta");
  fake1.emitClose();
  assert.deepEqual(onDataChunks, ["alpha", "beta"]);
  const iterChunks1: string[] = [];
  for await (const chunk of pty1) {
    iterChunks1.push(Buffer.from(chunk).toString("utf8"));
  }
  assert.deepEqual(iterChunks1, []);

  // 2. Without onData, unread iterator buffer is capped at maxBufferBytes (evicting oldest).
  const fake2 = createFakeSocket();
  const pty2 = await connectPty("se_buf_2", {
    endpoint: "http://127.0.0.1:9999",
    token: "tok",
    processEnv: {},
    maxBufferBytes: 8,
    createWebSocket: () => fake2.ws,
  });
  fake2.emitData("1111"); // 4 bytes
  fake2.emitData(""); // zero-payload Data frame must not queue empty chunks
  fake2.emitData("");
  fake2.emitData("2222"); // 8 bytes
  fake2.emitData("3333"); // evicts "1111", keeps 8 bytes ("2222", "3333")
  fake2.emitClose();
  const iterChunks2: string[] = [];
  for await (const chunk of pty2) {
    iterChunks2.push(Buffer.from(chunk).toString("utf8"));
  }
  assert.deepEqual(iterChunks2, ["2222", "3333"]);
});

test(
  "getCapabilities and connectPty work over Unix domain socket without TCP",
  { skip: process.platform === "win32" },
  async () => {
    const tempRoot = await mkdtemp(path.join(os.tmpdir(), "gs-uds-client-"));
    const socketPath = path.join(tempRoot, "daemon.sock");
    const sockets = new Set<Duplex>();
    let observedAuth: string | undefined;

    const server = http.createServer((req, res) => {
      observedAuth = req.headers.authorization;
      if (req.url === "/capabilities") {
        res.setHeader("content-type", "application/json");
        res.end(
          JSON.stringify({
            version: "0.1.0",
            provider: { provider: "in-memory", features: ["interactive_pty"] },
          }),
        );
        return;
      }
      res.statusCode = 404;
      res.end();
    });

    server.on("upgrade", (req, socket) => {
      sockets.add(socket);
      const key = req.headers["sec-websocket-key"];
      assert.equal(typeof key, "string");
      assert.equal(req.headers.authorization, "Bearer uds-secret");
      assert.equal(req.headers.origin, undefined);
      const accept = createHash("sha1")
        .update(`${key}${WS_MAGIC_GUID}`)
        .digest("base64");
      socket.write(
        [
          "HTTP/1.1 101 Switching Protocols",
          "Upgrade: websocket",
          "Connection: Upgrade",
          `Sec-WebSocket-Accept: ${accept}`,
          "",
          "",
        ].join("\r\n"),
      );

      let rx = Buffer.alloc(0);
      socket.on("data", (chunk: Buffer) => {
        rx = Buffer.concat([rx, chunk]);
        while (true) {
          const frame = tryReadClientWsFrame(rx);
          if (!frame) break;
          rx = rx.subarray(frame.consumed);
          if (frame.opcode === 0x01) {
            writeServerWsBinaryFrame(socket, Buffer.from([PTY_OPCODE_READY]));
          } else if (frame.opcode === 0x02) {
            const decoded = decodePtyFrame(frame.payload);
            if (decoded.kind === "data") {
              const reply = Buffer.concat([
                Buffer.from("uds:"),
                Buffer.from(decoded.data),
              ]);
              writeServerWsBinaryFrame(
                socket,
                Buffer.from(encodePtyDataFrame(reply)),
              );
              writeServerWsBinaryFrame(
                socket,
                Buffer.from([PTY_OPCODE_EXIT, 0, 0, 0, 0]),
              );
              socket.end();
            }
          }
        }
      });
    });

    await new Promise<void>((resolve) => {
      server.listen(socketPath, resolve);
    });

    try {
      const opts = localSandboxOptions({
        socketPath,
        token: "uds-secret",
        env: {},
      });
      const caps = await getCapabilities(opts);
      assert.equal(caps.version, "0.1.0");
      assert.equal(observedAuth, "Bearer uds-secret");

      const pty = await connectPty("se_uds_1", {
        socketPath,
        token: "uds-secret",
        processEnv: {},
        cols: 80,
        rows: 24,
      });
      pty.write("hi\n");
      const chunks: string[] = [];
      for await (const chunk of pty) {
        chunks.push(Buffer.from(chunk).toString("utf8"));
      }
      assert.equal(chunks.join(""), "uds:hi\n");
      assert.equal(await pty.exited, 0);
    } finally {
      for (const sock of sockets) {
        sock.destroy();
      }
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
      await rm(tempRoot, { recursive: true, force: true });
    }
  },
);

function tryReadClientWsFrame(
  buf: Buffer,
): { opcode: number; payload: Buffer; consumed: number } | undefined {
  if (buf.length < 2) return undefined;
  const first = buf[0]!;
  const second = buf[1]!;
  const opcode = first & 0x0f;
  const masked = (second & 0x80) !== 0;
  let payloadLen = second & 0x7f;
  let offset = 2;

  if (payloadLen === 126) {
    if (buf.length < offset + 2) return undefined;
    payloadLen = buf.readUInt16BE(offset);
    offset += 2;
  } else if (payloadLen === 127) {
    if (buf.length < offset + 8) return undefined;
    payloadLen = Number(buf.readBigUInt64BE(offset));
    offset += 8;
  }

  const maskLen = masked ? 4 : 0;
  if (buf.length < offset + maskLen + payloadLen) return undefined;

  const mask = masked ? buf.subarray(offset, offset + 4) : undefined;
  offset += maskLen;
  const raw = buf.subarray(offset, offset + payloadLen);
  const payload = Buffer.allocUnsafe(payloadLen);
  if (mask) {
    for (let i = 0; i < payloadLen; i += 1) {
      payload[i] = raw[i]! ^ mask[i % 4]!;
    }
  } else {
    raw.copy(payload);
  }
  return { opcode, payload, consumed: offset + payloadLen };
}

function writeServerWsBinaryFrame(socket: Duplex, payload: Buffer): void {
  const header =
    payload.length < 126
      ? Buffer.from([0x82, payload.length])
      : Buffer.from([
          0x82,
          126,
          (payload.length >> 8) & 0xff,
          payload.length & 0xff,
        ]);
  socket.write(Buffer.concat([header, payload]));
}

function writeServerWsCloseFrame(socket: Duplex, code: number): void {
  const payload = Buffer.alloc(2);
  payload.writeUInt16BE(code, 0);
  socket.write(Buffer.concat([Buffer.from([0x88, 2]), payload]));
}
