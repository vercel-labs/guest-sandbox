import {
  resolveLocalDaemonConnection,
  type LocalDaemonConnectionOptions,
} from "./connection.ts";
import { createUnixSocketFetch } from "./uds-transport.ts";

/**
 * Common options accepted by local daemon extension helpers.
 */
export interface LocalDaemonRequestOptions extends LocalDaemonConnectionOptions {
  /** Optional custom `fetch` implementation (defaults to `globalThis.fetch`). */
  fetch?: typeof globalThis.fetch;
  /** Optional `AbortSignal` to cancel the request. */
  signal?: AbortSignal;
}

/**
 * HTTP error returned by `guest-sandbox-daemon` on non-2xx responses.
 */
export class DaemonApiError extends Error {
  readonly status: number;
  readonly code?: string;
  readonly json?: unknown;
  readonly responseText: string;

  constructor(
    status: number,
    message: string,
    details: {
      code?: string;
      json?: unknown;
      responseText: string;
    },
  ) {
    super(message);
    this.name = "DaemonApiError";
    this.status = status;
    this.responseText = details.responseText;
    if (details.code !== undefined) {
      this.code = details.code;
    }
    if (details.json !== undefined) {
      this.json = details.json;
    }
  }
}

/**
 * Validates that a dynamic URL path segment (such as `sessionId` or `grantId`)
 * cannot traverse or split path segments.
 */
export function validatePathSegment(value: string, label: string): string {
  if (
    value.length === 0 ||
    value === "." ||
    value === ".." ||
    value.includes("/") ||
    value.includes("\\") ||
    /[\u0000-\u001f\u007f]/.test(value)
  ) {
    throw new Error(`${label} must be a valid single path segment`);
  }
  return value;
}

export function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw signal.reason instanceof Error ? signal.reason : new Error("aborted");
  }
}

export async function daemonRequestJson<T>(
  requestPath: string,
  init: {
    method?: string;
    body?: unknown;
  },
  options?: LocalDaemonRequestOptions,
): Promise<T> {
  throwIfAborted(options?.signal);
  const connection = resolveLocalDaemonConnection(options);
  const fetchImpl =
    options?.fetch ??
    (connection.socketPath !== undefined
      ? createUnixSocketFetch(connection.socketPath)
      : globalThis.fetch);

  const headers: Record<string, string> = {};
  if (connection.token !== undefined) {
    headers.authorization = `Bearer ${connection.token}`;
  }
  let body: string | undefined;
  if (init.body !== undefined) {
    headers["content-type"] = "application/json";
    body = JSON.stringify(init.body);
  }

  const requestInit: RequestInit = {
    method: init.method ?? "GET",
    headers,
    ...(body !== undefined ? { body } : {}),
    ...(options?.signal !== undefined ? { signal: options.signal } : {}),
  };

  const response = await fetchImpl(
    `${connection.endpoint}${requestPath}`,
    requestInit,
  );
  const responseText = await response.text();
  const parsed = tryParseJson(responseText);

  if (!response.ok) {
    const errorInfo = extractErrorDetails(parsed);
    const message =
      errorInfo.message ??
      (responseText.trim().length > 0
        ? `daemon request failed (${response.status}): ${responseText.trim()}`
        : `daemon request failed (${response.status})`);
    throw new DaemonApiError(response.status, message, {
      ...(errorInfo.code !== undefined ? { code: errorInfo.code } : {}),
      ...(parsed !== undefined ? { json: parsed } : {}),
      responseText,
    });
  }

  if (responseText.trim().length === 0) {
    return undefined as T;
  }
  if (parsed === undefined) {
    throw new Error(
      `daemon returned non-JSON response (${response.status}) for ${requestPath}`,
    );
  }
  return parsed as T;
}

function tryParseJson(text: string): unknown {
  if (text.trim().length === 0) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

function extractErrorDetails(parsed: unknown): {
  code?: string;
  message?: string;
} {
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return {};
  }
  const obj = parsed as Record<string, unknown>;
  const nested =
    obj.error && typeof obj.error === "object" && !Array.isArray(obj.error)
      ? (obj.error as Record<string, unknown>)
      : undefined;
  const code =
    typeof nested?.code === "string"
      ? nested.code
      : typeof obj.code === "string"
        ? obj.code
        : undefined;
  const message =
    typeof nested?.message === "string"
      ? nested.message
      : typeof obj.message === "string"
        ? obj.message
        : undefined;
  return {
    ...(code !== undefined ? { code } : {}),
    ...(message !== undefined ? { message } : {}),
  };
}
