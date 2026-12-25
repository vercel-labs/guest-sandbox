import { createHash, randomBytes } from "node:crypto";
import http from "node:http";
import type { Duplex } from "node:stream";
import { Readable } from "node:stream";
import type { PtyWebSocketLike } from "./pty.ts";

/**
 * Synthetic HTTP origin paired with {@link createUnixSocketFetch} when the
 * daemon is addressed exclusively over a Unix domain socket.
 */
export const DEFAULT_UDS_SYNTHETIC_ORIGIN = "http://localhost";

const WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const NULL_BODY_STATUSES = new Set([101, 204, 205, 304]);

const udsFetchSockets = new WeakMap<typeof globalThis.fetch, string>();

/**
 * Returns the Unix domain socket path bound to a `fetch` function created by
 * {@link createUnixSocketFetch}, if any.
 */
export function getUnixSocketPathForFetch(
  fetchImpl: typeof globalThis.fetch | undefined,
): string | undefined {
  return fetchImpl !== undefined ? udsFetchSockets.get(fetchImpl) : undefined;
}

/**
 * Creates a standard Fetch API (`typeof globalThis.fetch`) implementation that
 * speaks HTTP/1.1 directly over a local Unix domain socket (macOS, Linux, and
 * Windows `AF_UNIX`) using Node's built-in `node:http`.
 */
export function createUnixSocketFetch(
  socketPath: string,
): typeof globalThis.fetch {
  const udsFetch: typeof globalThis.fetch = async (
    input: string | URL | Request,
    init?: RequestInit,
  ): Promise<Response> => {
    const request =
      input instanceof Request
        ? new Request(input, init)
        : new Request(input, init);
    const parsedUrl = new URL(request.url);
    const requestPath = `${parsedUrl.pathname}${parsedUrl.search}`;

    const headers: Record<string, string | string[]> = {};
    request.headers.forEach((value, key) => {
      const existing = headers[key];
      if (existing === undefined) {
        headers[key] = value;
      } else if (Array.isArray(existing)) {
        existing.push(value);
      } else {
        headers[key] = [existing, value];
      }
    });
    if (headers.host === undefined) {
      headers.host = parsedUrl.host || "localhost";
    }

    const bodyBuffer =
      request.body !== null &&
      request.method !== "GET" &&
      request.method !== "HEAD"
        ? Buffer.from(await request.arrayBuffer())
        : undefined;
    if (bodyBuffer !== undefined && headers["content-length"] === undefined) {
      headers["content-length"] = String(bodyBuffer.byteLength);
    }

    return await new Promise<Response>((resolve, reject) => {
      const signal = request.signal;
      if (signal.aborted) {
        reject(
          signal.reason instanceof Error
            ? signal.reason
            : new DOMException("The operation was aborted.", "AbortError"),
        );
        return;
      }

      const req = http.request(
        {
          socketPath,
          method: request.method,
          path: requestPath,
          headers,
        },
        (res) => {
          cleanupAbort();
          const status = res.statusCode ?? 500;
          const responseHeaders = new Headers();
          for (const [key, rawValue] of Object.entries(res.headers)) {
            if (rawValue === undefined) continue;
            if (Array.isArray(rawValue)) {
              for (const item of rawValue) {
                responseHeaders.append(key, item);
              }
            } else {
              responseHeaders.append(key, rawValue);
            }
          }

          if (NULL_BODY_STATUSES.has(status)) {
            res.resume();
            resolve(
              new Response(null, {
                status,
                statusText: res.statusMessage ?? "",
                headers: responseHeaders,
              }),
            );
            return;
          }

          const onBodyAbort = () => {
            const reason =
              signal.reason instanceof Error
                ? signal.reason
                : new DOMException("The operation was aborted.", "AbortError");
            res.destroy(reason);
          };
          const cleanupBodyAbort = () => {
            signal.removeEventListener("abort", onBodyAbort);
          };
          signal.addEventListener("abort", onBodyAbort, { once: true });
          res.once("end", cleanupBodyAbort);
          res.once("close", cleanupBodyAbort);
          res.once("error", cleanupBodyAbort);

          const webStream = Readable.toWeb(res) as ReadableStream<Uint8Array>;
          resolve(
            new Response(webStream, {
              status,
              statusText: res.statusMessage ?? "",
              headers: responseHeaders,
            }),
          );
        },
      );

      const onAbort = () => {
        const reason =
          signal.reason instanceof Error
            ? signal.reason
            : new DOMException("The operation was aborted.", "AbortError");
        req.destroy(reason);
      };

      const cleanupAbort = () => {
        signal.removeEventListener("abort", onAbort);
      };

      signal.addEventListener("abort", onAbort, { once: true });

      req.on("error", (error) => {
        cleanupAbort();
        reject(error);
      });

      if (bodyBuffer !== undefined && bodyBuffer.byteLength > 0) {
        req.end(bodyBuffer);
      } else {
        req.end();
      }
    });
  };

  udsFetchSockets.set(udsFetch, socketPath);
  return udsFetch;
}

/**
 * Minimal RFC 6455 WebSocket client over a local Unix domain socket,
 * implementing {@link PtyWebSocketLike} for `connectPty()` without external
 * dependencies.
 */
export function createUnixSocketWebSocket(
  socketPath: string,
  wsUrl: string,
  headers: Readonly<Record<string, string>>,
): PtyWebSocketLike {
  const parsed = new URL(wsUrl);
  const requestPath = `${parsed.pathname}${parsed.search}`;
  const wsKey = randomBytes(16).toString("base64");
  const expectedAccept = createHash("sha1")
    .update(`${wsKey}${WS_MAGIC_GUID}`)
    .digest("base64");

  const listeners = new Map<string, Set<(event: unknown) => void>>();
  let readyState = 0; // CONNECTING
  let binaryType = "arraybuffer";
  let socket: Duplex | undefined;
  let closedEmitted = false;
  let rxBuffer: Buffer = Buffer.alloc(0);
  let fragmentedOpcode: number | undefined;
  let fragmentedChunks: Buffer[] = [];

  function dispatch(type: string, event: unknown): void {
    const set = listeners.get(type);
    if (!set) return;
    for (const listener of [...set]) {
      listener(event);
    }
  }

  function emitClose(code: number, reason: string): void {
    if (closedEmitted) return;
    closedEmitted = true;
    readyState = 3; // CLOSED
    dispatch("close", { code, reason });
  }

  function failWithError(message: string, closeCode = 1006): void {
    dispatch("error", { message });
    if (socket && !socket.destroyed) {
      socket.destroy();
    }
    emitClose(closeCode, message);
  }

  function writeClientFrame(opcode: number, payload: Buffer): void {
    if (!socket || socket.destroyed) return;
    const len = payload.byteLength;
    let headerLen = 2 + 4; // 2-byte header + 4-byte mask
    if (len >= 126 && len <= 0xffff) {
      headerLen += 2;
    } else if (len > 0xffff) {
      headerLen += 8;
    }
    const frame = Buffer.allocUnsafe(headerLen + len);
    frame[0] = 0x80 | (opcode & 0x0f);
    let offset = 2;
    if (len < 126) {
      frame[1] = 0x80 | len;
    } else if (len <= 0xffff) {
      frame[1] = 0x80 | 126;
      frame.writeUInt16BE(len, 2);
      offset = 4;
    } else {
      frame[1] = 0x80 | 127;
      frame.writeBigUInt64BE(BigInt(len), 2);
      offset = 10;
    }
    const mask = randomBytes(4);
    mask.copy(frame, offset);
    offset += 4;
    for (let i = 0; i < len; i += 1) {
      frame[offset + i] = payload[i]! ^ mask[i & 3]!;
    }
    socket.write(frame);
  }

  function deliverDataFrame(opcode: number, payload: Buffer): void {
    if (opcode === 0x01) {
      dispatch("message", { data: payload.toString("utf8") });
      return;
    }
    if (binaryType === "arraybuffer") {
      const ab = new ArrayBuffer(payload.byteLength);
      new Uint8Array(ab).set(payload);
      dispatch("message", { data: ab });
    } else {
      dispatch("message", { data: new Uint8Array(payload) });
    }
  }

  function drainFrames(): void {
    while (rxBuffer.byteLength >= 2) {
      const b0 = rxBuffer[0]!;
      const b1 = rxBuffer[1]!;
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let payloadLen = b1 & 0x7f;
      let offset = 2;

      if (payloadLen === 126) {
        if (rxBuffer.byteLength < 4) return;
        payloadLen = rxBuffer.readUInt16BE(2);
        offset = 4;
      } else if (payloadLen === 127) {
        if (rxBuffer.byteLength < 10) return;
        const bigLen = rxBuffer.readBigUInt64BE(2);
        if (bigLen > BigInt(Number.MAX_SAFE_INTEGER)) {
          failWithError("WebSocket frame exceeds safe integer length", 1009);
          return;
        }
        payloadLen = Number(bigLen);
        offset = 10;
      }

      const maskBytes = masked ? 4 : 0;
      const frameEnd = offset + maskBytes + payloadLen;
      if (rxBuffer.byteLength < frameEnd) return;

      let payload = Buffer.from(
        rxBuffer.subarray(offset + maskBytes, frameEnd),
      );
      if (masked) {
        const mask = rxBuffer.subarray(offset, offset + 4);
        for (let i = 0; i < payload.byteLength; i += 1) {
          payload[i] = payload[i]! ^ mask[i & 3]!;
        }
      }
      rxBuffer = rxBuffer.subarray(frameEnd);

      // Control frames (Close=0x8, Ping=0x9, Pong=0xA)
      if (opcode === 0x08) {
        let code = 1000;
        let reason = "";
        if (payload.byteLength >= 2) {
          code = payload.readUInt16BE(0);
          reason = payload.subarray(2).toString("utf8");
        }
        if (readyState === 1) {
          readyState = 2; // CLOSING
          writeClientFrame(
            0x08,
            payload.subarray(0, Math.min(payload.byteLength, 2)),
          );
        }
        socket?.end();
        emitClose(code, reason);
        return;
      }
      if (opcode === 0x09) {
        // Ping -> Pong
        writeClientFrame(0x0a, payload);
        continue;
      }
      if (opcode === 0x0a) {
        // Pong
        continue;
      }

      // Data frames (Continuation=0x0, Text=0x1, Binary=0x2)
      if (opcode === 0x00) {
        if (fragmentedOpcode === undefined) {
          failWithError("unexpected WebSocket continuation frame", 1002);
          return;
        }
        fragmentedChunks.push(payload);
        if (fin) {
          const full = Buffer.concat(fragmentedChunks);
          const op = fragmentedOpcode;
          fragmentedOpcode = undefined;
          fragmentedChunks = [];
          deliverDataFrame(op, full);
        }
      } else if (opcode === 0x01 || opcode === 0x02) {
        if (!fin) {
          fragmentedOpcode = opcode;
          fragmentedChunks = [payload];
        } else {
          deliverDataFrame(opcode, payload);
        }
      } else {
        failWithError(
          `unsupported WebSocket opcode 0x${opcode.toString(16)}`,
          1002,
        );
        return;
      }
    }
  }

  const upgradeHeaders: Record<string, string> = {
    Host: parsed.host || "localhost",
    Connection: "Upgrade",
    Upgrade: "websocket",
    "Sec-WebSocket-Key": wsKey,
    "Sec-WebSocket-Version": "13",
    ...headers,
  };

  const req = http.request({
    socketPath,
    method: "GET",
    path: requestPath,
    headers: upgradeHeaders,
  });

  req.on("upgrade", (res, upgradedSocket, head) => {
    const accept = res.headers["sec-websocket-accept"];
    if (accept !== expectedAccept) {
      upgradedSocket.destroy();
      failWithError("invalid Sec-WebSocket-Accept response header", 1002);
      return;
    }

    socket = upgradedSocket;
    readyState = 1; // OPEN
    dispatch("open", {});

    if (head.byteLength > 0) {
      rxBuffer = Buffer.concat([rxBuffer, head]);
      drainFrames();
    }

    upgradedSocket.on("data", (chunk: Buffer) => {
      rxBuffer =
        rxBuffer.byteLength > 0 ? Buffer.concat([rxBuffer, chunk]) : chunk;
      drainFrames();
    });
    upgradedSocket.on("error", (err) => {
      failWithError(err.message);
    });
    upgradedSocket.on("close", () => {
      emitClose(1006, "");
    });
  });

  req.on("response", (res) => {
    const chunks: Buffer[] = [];
    res.on("data", (chunk: Buffer) => chunks.push(chunk));
    res.on("end", () => {
      const body = Buffer.concat(chunks).toString("utf8").trim();
      const detail = body
        ? `HTTP ${res.statusCode ?? 0}: ${body}`
        : `HTTP ${res.statusCode ?? 0}`;
      failWithError(`WebSocket upgrade rejected (${detail})`, 1006);
    });
  });

  req.on("error", (err) => {
    failWithError(err.message, 1006);
  });

  req.end();

  return {
    get binaryType() {
      return binaryType;
    },
    set binaryType(value: string) {
      binaryType = value;
    },
    get readyState() {
      return readyState;
    },
    send(data: string | Uint8Array): void {
      if (readyState !== 1) return;
      if (typeof data === "string") {
        writeClientFrame(0x01, Buffer.from(data, "utf8"));
      } else {
        writeClientFrame(
          0x02,
          Buffer.from(data.buffer, data.byteOffset, data.byteLength),
        );
      }
    },
    close(code = 1000, reason = ""): void {
      if (readyState === 2 || readyState === 3) return;
      readyState = 2; // CLOSING
      if (socket && !socket.destroyed) {
        const reasonBytes = Buffer.from(reason, "utf8");
        const payload = Buffer.allocUnsafe(2 + reasonBytes.byteLength);
        payload.writeUInt16BE(code, 0);
        reasonBytes.copy(payload, 2);
        writeClientFrame(0x08, payload);
        socket.end();
      } else {
        req.destroy();
      }
      emitClose(code, reason);
    },
    addEventListener(type: string, listener: (event: unknown) => void): void {
      let set = listeners.get(type);
      if (!set) {
        set = new Set();
        listeners.set(type, set);
      }
      set.add(listener);
    },
    removeEventListener(
      type: string,
      listener: (event: unknown) => void,
    ): void {
      listeners.get(type)?.delete(listener);
    },
  };
}
