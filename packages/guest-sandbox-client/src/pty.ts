import {
  resolveLocalDaemonConnection,
  type LocalDaemonConnectionOptions,
} from "./connection.ts";
import { throwIfAborted, validatePathSegment } from "./http.ts";
import { createUnixSocketWebSocket } from "./uds-transport.ts";

export const PTY_OPCODE_DATA = 0x00;
export const PTY_OPCODE_RESIZE = 0x01;
export const PTY_OPCODE_READY = 0x02;
export const PTY_OPCODE_EXIT = 0x03;

export const MIN_PTY_DIMENSION = 1;
export const MAX_PTY_DIMENSION = 512;
export const MAX_PTY_FRAME_PAYLOAD_BYTES = 64 * 1024;
export const DEFAULT_MAX_PTY_BUFFER_BYTES = 4 * 1024 * 1024;

export type DecodedPtyFrame =
  | { readonly kind: "data"; readonly data: Uint8Array }
  | { readonly kind: "resize"; readonly cols: number; readonly rows: number }
  | { readonly kind: "ready" }
  | { readonly kind: "exit"; readonly exitCode: number };

export interface PtyCloseEvent {
  readonly code: number;
  readonly reason: string;
}

/**
 * Minimal WebSocket interface accepted by {@link ConnectPtyOptions.createWebSocket}.
 */
export interface PtyWebSocketLike {
  binaryType: string;
  readonly readyState: number;
  send(data: string | Uint8Array): void;
  close(code?: number, reason?: string): void;
  addEventListener(type: string, listener: (event: unknown) => void): void;
  removeEventListener(type: string, listener: (event: unknown) => void): void;
}

export interface ConnectPtyOptions extends Omit<
  LocalDaemonConnectionOptions,
  "env"
> {
  /** Command to run inside the PTY (defaults to the guest's login shell). */
  cmd?: string;
  /** Command arguments. */
  args?: readonly string[];
  /** Working directory inside the sandbox. */
  cwd?: string;
  /** Extra environment variables passed to the guest PTY process. */
  env?: Readonly<Record<string, string>>;
  /** Override host environment variables used for daemon discovery (defaults to `process.env`). */
  processEnv?: LocalDaemonConnectionOptions["env"];
  /** Initial terminal columns (`1..=512`, defaults to `80`). */
  cols?: number;
  /** Initial terminal rows (`1..=512`, defaults to `24`). */
  rows?: number;
  /** `TERM` value (defaults to `"xterm-256color"`). */
  term?: string;
  /**
   * Maximum unread output bytes retained for async-iterator consumers when no
   * `onData` listener is attached (defaults to {@link DEFAULT_MAX_PTY_BUFFER_BYTES}).
   */
  maxBufferBytes?: number;
  /** Optional `AbortSignal` canceling the initial PTY connect/handshake. */
  signal?: AbortSignal;
  /**
   * Optional custom WebSocket factory (defaults to Node's built-in `WebSocket`
   * with `Authorization: Bearer <token>` and no `Origin` header).
   */
  createWebSocket?: (
    url: string,
    headers: Readonly<Record<string, string>>,
  ) => PtyWebSocketLike;
}

export interface PtySession extends AsyncIterable<Uint8Array> {
  readonly sessionId: string;
  readonly url: string;
  readonly exited: Promise<number | null>;
  write(data: string | Uint8Array): void;
  resize(cols: number, rows: number): void;
  close(code?: number, reason?: string): void;
  onData(listener: (chunk: Uint8Array) => void): () => void;
  onExit(listener: (exitCode: number) => void): () => void;
  onClose(listener: (event: PtyCloseEvent) => void): () => void;
}

export function validatePtyDimensions(cols: number, rows: number): void {
  if (
    !Number.isInteger(cols) ||
    !Number.isInteger(rows) ||
    cols < MIN_PTY_DIMENSION ||
    cols > MAX_PTY_DIMENSION ||
    rows < MIN_PTY_DIMENSION ||
    rows > MAX_PTY_DIMENSION
  ) {
    throw new Error(
      `invalid PTY dimensions: cols=${cols} rows=${rows} (must be integers in ${MIN_PTY_DIMENSION}..=${MAX_PTY_DIMENSION})`,
    );
  }
}

/**
 * Encodes a binary `0x00` Data PTY frame.
 */
export function encodePtyDataFrame(data: Uint8Array): Uint8Array {
  if (data.byteLength > MAX_PTY_FRAME_PAYLOAD_BYTES) {
    throw new Error(
      `PTY frame payload too large: ${data.byteLength} bytes (max ${MAX_PTY_FRAME_PAYLOAD_BYTES})`,
    );
  }
  const frame = new Uint8Array(1 + data.byteLength);
  frame[0] = PTY_OPCODE_DATA;
  frame.set(data, 1);
  return frame;
}

/**
 * Encodes a binary `0x01` Resize PTY frame (`[0x01, colsBE16, rowsBE16]`).
 */
export function encodePtyResizeFrame(cols: number, rows: number): Uint8Array {
  validatePtyDimensions(cols, rows);
  const frame = new Uint8Array(5);
  const view = new DataView(frame.buffer);
  frame[0] = PTY_OPCODE_RESIZE;
  view.setUint16(1, cols, false);
  view.setUint16(3, rows, false);
  return frame;
}

/**
 * Decodes a binary PTY WebSocket frame emitted by `guest-sandbox-daemon`.
 */
export function decodePtyFrame(bytes: Uint8Array): DecodedPtyFrame {
  if (bytes.byteLength === 0) {
    throw new Error("empty PTY frame");
  }
  const opcode = bytes[0]!;
  const payload = bytes.subarray(1);

  switch (opcode) {
    case PTY_OPCODE_DATA:
      if (payload.byteLength > MAX_PTY_FRAME_PAYLOAD_BYTES) {
        throw new Error(
          `PTY frame payload too large: ${payload.byteLength} bytes (max ${MAX_PTY_FRAME_PAYLOAD_BYTES})`,
        );
      }
      return { kind: "data", data: payload };

    case PTY_OPCODE_RESIZE: {
      if (payload.byteLength !== 4) {
        throw new Error(
          `invalid PTY resize frame length: expected 4, got ${payload.byteLength}`,
        );
      }
      const view = new DataView(
        payload.buffer,
        payload.byteOffset,
        payload.byteLength,
      );
      const cols = view.getUint16(0, false);
      const rows = view.getUint16(2, false);
      validatePtyDimensions(cols, rows);
      return { kind: "resize", cols, rows };
    }

    case PTY_OPCODE_READY:
      if (payload.byteLength !== 0) {
        throw new Error(
          `invalid PTY ready frame length: expected 0, got ${payload.byteLength}`,
        );
      }
      return { kind: "ready" };

    case PTY_OPCODE_EXIT: {
      if (payload.byteLength !== 4) {
        throw new Error(
          `invalid PTY exit frame length: expected 4, got ${payload.byteLength}`,
        );
      }
      const view = new DataView(
        payload.buffer,
        payload.byteOffset,
        payload.byteLength,
      );
      return { kind: "exit", exitCode: view.getInt32(0, false) };
    }

    default:
      throw new Error(
        `unknown PTY opcode: 0x${opcode.toString(16).padStart(2, "0")}`,
      );
  }
}

/**
 * Opens an interactive WebSocket PTY session against
 * `GET /v1/local/sessions/{sessionId}/pty`, completes the JSON start handshake,
 * and resolves once the daemon emits the binary `0x02` Ready frame.
 */
export async function connectPty(
  sessionId: string,
  options?: ConnectPtyOptions,
): Promise<PtySession> {
  throwIfAborted(options?.signal);
  const safeSessionId = validatePathSegment(sessionId, "sessionId");
  const cols = options?.cols ?? 80;
  const rows = options?.rows ?? 24;
  validatePtyDimensions(cols, rows);
  const maxBufferBytes =
    options?.maxBufferBytes ?? DEFAULT_MAX_PTY_BUFFER_BYTES;
  if (!Number.isInteger(maxBufferBytes) || maxBufferBytes <= 0) {
    throw new Error(
      `invalid PTY maxBufferBytes: ${maxBufferBytes} (must be a positive integer)`,
    );
  }

  const connection = resolveLocalDaemonConnection({
    ...(options?.socketPath !== undefined
      ? { socketPath: options.socketPath }
      : {}),
    ...(options?.endpoint !== undefined ? { endpoint: options.endpoint } : {}),
    ...(options?.baseUrl !== undefined ? { baseUrl: options.baseUrl } : {}),
    ...(options?.token !== undefined ? { token: options.token } : {}),
    ...(options?.runtimeConfigPath !== undefined
      ? { runtimeConfigPath: options.runtimeConfigPath }
      : {}),
    ...(options?.processEnv !== undefined ? { env: options.processEnv } : {}),
    ...(options?.platform !== undefined ? { platform: options.platform } : {}),
    ...(options?.homeDir !== undefined ? { homeDir: options.homeDir } : {}),
  });
  const wsBaseUrl = toWebSocketBaseUrl(connection.endpoint);
  const url = `${wsBaseUrl}/v1/local/sessions/${encodeURIComponent(safeSessionId)}/pty`;

  const headers: Record<string, string> = {};
  if (connection.token !== undefined) {
    headers.authorization = `Bearer ${connection.token}`;
  }

  const startPayload: Record<string, unknown> = {
    cols,
    rows,
    ...(options?.cmd !== undefined ? { cmd: options.cmd } : {}),
    ...(options?.args !== undefined ? { args: [...options.args] } : {}),
    ...(options?.cwd !== undefined ? { cwd: options.cwd } : {}),
    ...(options?.env !== undefined ? { env: options.env } : {}),
    ...(options?.term !== undefined ? { term: options.term } : {}),
  };

  const ws = options?.createWebSocket
    ? options.createWebSocket(url, headers)
    : connection.socketPath !== undefined
      ? createUnixSocketWebSocket(connection.socketPath, url, headers)
      : createDefaultWebSocket(url, headers);
  ws.binaryType = "arraybuffer";

  const textEncoder = new TextEncoder();
  const dataListeners = new Set<(chunk: Uint8Array) => void>();
  const exitListeners = new Set<(exitCode: number) => void>();
  const closeListeners = new Set<(event: PtyCloseEvent) => void>();

  const bufferedChunks: Uint8Array[] = [];
  let bufferedBytes = 0;
  const pendingReaders: Array<(result: IteratorResult<Uint8Array>) => void> =
    [];
  let closed = false;
  let exitCode: number | null = null;
  let exitResolved = false;
  let resolveExited!: (code: number | null) => void;
  const exited = new Promise<number | null>((resolve) => {
    resolveExited = resolve;
  });

  function emitData(chunk: Uint8Array): void {
    if (chunk.byteLength === 0) {
      return;
    }
    for (const listener of dataListeners) {
      listener(chunk);
    }
    const reader = pendingReaders.shift();
    if (reader) {
      reader({ value: chunk, done: false });
      return;
    }
    // Do not retain duplicate output in the async-iterator buffer when `onData`
    // consumers are already handling output directly.
    if (dataListeners.size > 0) {
      return;
    }
    const retained =
      chunk.byteLength > maxBufferBytes
        ? chunk.subarray(chunk.byteLength - maxBufferBytes)
        : chunk;
    while (
      bufferedBytes + retained.byteLength > maxBufferBytes &&
      bufferedChunks.length > 0
    ) {
      const dropped = bufferedChunks.shift()!;
      bufferedBytes -= dropped.byteLength;
    }
    bufferedChunks.push(retained);
    bufferedBytes += retained.byteLength;
  }

  function finishExit(code: number | null): void {
    if (!exitResolved) {
      exitResolved = true;
      exitCode = code;
      resolveExited(code);
    }
  }

  function handleClose(code: number, reason: string): void {
    if (closed) return;
    closed = true;
    finishExit(exitCode);
    for (const listener of closeListeners) {
      listener({ code, reason });
    }
    while (pendingReaders.length > 0) {
      const reader = pendingReaders.shift()!;
      reader({ value: undefined, done: true });
    }
  }

  await new Promise<void>((resolveReady, rejectReady) => {
    let settled = false;
    const signal = options?.signal;

    const cleanupHandshakeAbort = () => {
      signal?.removeEventListener("abort", onAbort);
    };

    const failHandshake = (error: Error) => {
      if (settled) return;
      settled = true;
      cleanupHandshakeAbort();
      try {
        ws.close(1000, "handshake failed");
      } catch {
        // Ignore close error on failed socket.
      }
      rejectReady(error);
    };

    const onAbort = () => {
      const reason =
        signal?.reason instanceof Error
          ? signal.reason
          : new Error("PTY connection aborted");
      failHandshake(reason);
    };

    if (signal) {
      if (signal.aborted) {
        onAbort();
        return;
      }
      signal.addEventListener("abort", onAbort, { once: true });
    }

    ws.addEventListener("open", () => {
      try {
        ws.send(JSON.stringify(startPayload));
      } catch (error) {
        failHandshake(
          error instanceof Error ? error : new Error(String(error)),
        );
      }
    });

    ws.addEventListener("error", (event: unknown) => {
      const errObj =
        event && typeof event === "object" && "error" in event
          ? (event as { error?: unknown }).error
          : undefined;
      const message =
        errObj instanceof Error
          ? errObj.message
          : event &&
              typeof event === "object" &&
              "message" in event &&
              typeof (event as { message?: unknown }).message === "string"
            ? (event as { message: string }).message
            : "PTY WebSocket error";
      if (!settled) {
        failHandshake(new Error(message));
      }
    });

    ws.addEventListener("close", (event: unknown) => {
      const closeInfo = extractCloseInfo(event);
      if (!settled) {
        const detail = closeInfo.reason
          ? `${closeInfo.code} ${closeInfo.reason}`
          : String(closeInfo.code);
        failHandshake(
          new Error(`PTY WebSocket closed before ready (${detail})`),
        );
      }
      handleClose(closeInfo.code, closeInfo.reason);
    });

    ws.addEventListener("message", (event: unknown) => {
      const bytes = extractBinaryMessageBytes(event);
      if (!bytes) {
        if (!settled) {
          failHandshake(
            new Error("PTY daemon sent unexpected non-binary frame"),
          );
        }
        return;
      }

      let frame: DecodedPtyFrame;
      try {
        frame = decodePtyFrame(bytes);
      } catch (error) {
        if (!settled) {
          failHandshake(
            error instanceof Error ? error : new Error(String(error)),
          );
        }
        return;
      }

      if (!settled) {
        if (frame.kind === "ready") {
          settled = true;
          cleanupHandshakeAbort();
          resolveReady();
        } else {
          failHandshake(
            new Error(
              `expected PTY ready frame (0x02), received "${frame.kind}"`,
            ),
          );
        }
        return;
      }

      if (frame.kind === "data") {
        emitData(frame.data);
      } else if (frame.kind === "exit") {
        exitCode = frame.exitCode;
        for (const listener of exitListeners) {
          listener(frame.exitCode);
        }
        finishExit(frame.exitCode);
      }
    });
  });

  const session: PtySession = {
    sessionId: safeSessionId,
    url,
    exited,

    write(data: string | Uint8Array): void {
      const bytes = typeof data === "string" ? textEncoder.encode(data) : data;
      if (bytes.byteLength === 0) {
        return;
      }
      for (
        let offset = 0;
        offset < bytes.byteLength;
        offset += MAX_PTY_FRAME_PAYLOAD_BYTES
      ) {
        const chunk = bytes.subarray(
          offset,
          Math.min(offset + MAX_PTY_FRAME_PAYLOAD_BYTES, bytes.byteLength),
        );
        ws.send(encodePtyDataFrame(chunk));
      }
    },

    resize(nextCols: number, nextRows: number): void {
      ws.send(encodePtyResizeFrame(nextCols, nextRows));
    },

    close(code?: number, reason?: string): void {
      ws.close(code, reason);
    },

    onData(listener: (chunk: Uint8Array) => void): () => void {
      dataListeners.add(listener);
      return () => {
        dataListeners.delete(listener);
      };
    },

    onExit(listener: (code: number) => void): () => void {
      exitListeners.add(listener);
      return () => {
        exitListeners.delete(listener);
      };
    },

    onClose(listener: (event: PtyCloseEvent) => void): () => void {
      closeListeners.add(listener);
      return () => {
        closeListeners.delete(listener);
      };
    },

    [Symbol.asyncIterator](): AsyncIterableIterator<Uint8Array> {
      const iterator: AsyncIterableIterator<Uint8Array> = {
        next(): Promise<IteratorResult<Uint8Array>> {
          const nextChunk = bufferedChunks.shift();
          if (nextChunk !== undefined) {
            bufferedBytes -= nextChunk.byteLength;
            return Promise.resolve({ value: nextChunk, done: false });
          }
          if (closed) {
            return Promise.resolve({ value: undefined, done: true });
          }
          return new Promise<IteratorResult<Uint8Array>>((resolve) => {
            pendingReaders.push(resolve);
          });
        },
        return(): Promise<IteratorResult<Uint8Array>> {
          return Promise.resolve({ value: undefined, done: true });
        },
        [Symbol.asyncIterator]() {
          return iterator;
        },
      };
      return iterator;
    },
  };

  return session;
}

function toWebSocketBaseUrl(httpBaseUrl: string): string {
  const parsed = new URL(httpBaseUrl);
  parsed.protocol = parsed.protocol === "https:" ? "wss:" : "ws:";
  const normalizedPath = parsed.pathname.replace(/\/+$/, "");
  return `${parsed.origin}${normalizedPath}`;
}

function createDefaultWebSocket(
  url: string,
  headers: Readonly<Record<string, string>>,
): PtyWebSocketLike {
  // Node.js 22+ global WebSocket (powered by undici) accepts `{ headers }`
  // as its second argument and does not send an `Origin` header.
  const NodeWebSocket = globalThis.WebSocket as unknown as new (
    wsUrl: string,
    options?: { headers?: Readonly<Record<string, string>> },
  ) => PtyWebSocketLike;
  if (typeof NodeWebSocket !== "function") {
    throw new Error(
      "Global WebSocket is not available in this runtime; pass options.createWebSocket or use Node.js 22+.",
    );
  }
  return Object.keys(headers).length > 0
    ? new NodeWebSocket(url, { headers })
    : new NodeWebSocket(url);
}

function extractBinaryMessageBytes(event: unknown): Uint8Array | undefined {
  const data =
    event && typeof event === "object" && "data" in event
      ? (event as { data: unknown }).data
      : undefined;
  if (data instanceof Uint8Array) {
    return data;
  }
  if (data instanceof ArrayBuffer) {
    return new Uint8Array(data);
  }
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  return undefined;
}

function extractCloseInfo(event: unknown): PtyCloseEvent {
  if (!event || typeof event !== "object") {
    return { code: 1006, reason: "" };
  }
  const record = event as { code?: unknown; reason?: unknown };
  return {
    code: typeof record.code === "number" ? record.code : 1006,
    reason: typeof record.reason === "string" ? record.reason : "",
  };
}
