import { validIntegrationId } from "./crypto.js";

export interface AdapterExecuteOptions {
  readonly signal?: AbortSignal;
  readonly transport?: typeof fetch;
  readonly timeoutMs?: number;
}

export interface IntegrationAdapter<TRequest = unknown, TResponse = unknown> {
  readonly id: string;
  execute(
    request: TRequest,
    credential: string,
    options: AdapterExecuteOptions,
  ): Promise<TResponse>;
}

export interface HttpJsonAdapterConfig {
  readonly id: string;
  /** HTTPS-only base URL without embedded credentials, query string, or fragment. */
  readonly baseUrl: string;
  /** Header carrying the credential (defaults to "Authorization"). */
  readonly authHeader?: string;
  /** Optional auth scheme prefix (defaults to "Bearer" when authHeader is "Authorization"). */
  readonly authScheme?: string | null;
  readonly timeoutMs?: number;
  readonly transport?: typeof fetch;
}

export interface HttpJsonRequest {
  readonly path: string;
  readonly method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  readonly query?: Readonly<Record<string, string>>;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: unknown;
}

export interface HttpJsonResponse<TData = unknown> {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly data: TData;
}

export type HttpAdapterErrorCode =
  | "invalid_config"
  | "invalid_request"
  | "timeout"
  | "network_error"
  | "http_error"
  | "invalid_json";

export class HttpAdapterError extends Error {
  readonly code: HttpAdapterErrorCode;
  readonly status: number | null;

  constructor(code: HttpAdapterErrorCode, message: string, status: number | null = null) {
    super(message);
    this.name = "HttpAdapterError";
    this.code = code;
    this.status = status;
  }
}

export function redactSecret(message: string, secret: string): string {
  if (!secret || secret.length < 4) return message;
  return message.split(secret).join("[REDACTED]");
}

function validateBaseUrl(raw: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new HttpAdapterError("invalid_config", "baseUrl must be a valid URL");
  }
  if (url.protocol !== "https:") {
    throw new HttpAdapterError("invalid_config", "baseUrl must use https:");
  }
  if (url.username !== "" || url.password !== "") {
    throw new HttpAdapterError("invalid_config", "baseUrl must not include credentials");
  }
  if (url.search !== "" || url.hash !== "") {
    throw new HttpAdapterError("invalid_config", "baseUrl must not include query or fragment");
  }
  return url;
}

function resolveRequestUrl(base: URL, request: HttpJsonRequest): URL {
  if (typeof request.path !== "string" || request.path.length === 0) {
    throw new HttpAdapterError("invalid_request", "request.path must be a non-empty string");
  }
  // Reject protocol-relative and absolute URLs before resolution to prevent origin override.
  if (request.path.startsWith("//") || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(request.path)) {
    throw new HttpAdapterError("invalid_request", "request.path must be relative to baseUrl");
  }
  const normalizedBase = base.pathname.endsWith("/") ? base.href : `${base.href}/`;
  const relativePath = request.path.startsWith("/") ? request.path.slice(1) : request.path;
  const resolved = new URL(relativePath, normalizedBase);
  if (resolved.origin !== base.origin) {
    throw new HttpAdapterError("invalid_request", "request.path escapes baseUrl origin");
  }
  if (request.query) {
    for (const [key, value] of Object.entries(request.query)) {
      resolved.searchParams.set(key, value);
    }
  }
  return resolved;
}

/**
 * Creates a generic HTTPS-only JSON integration adapter with late-bound credential injection
 * and secret redaction on error paths.
 */
export function createHttpJsonAdapter<TData = unknown>(
  config: HttpJsonAdapterConfig,
): IntegrationAdapter<HttpJsonRequest, HttpJsonResponse<TData>> {
  if (!validIntegrationId(config.id)) {
    throw new HttpAdapterError("invalid_config", "Invalid integration id");
  }
  const baseUrl = validateBaseUrl(config.baseUrl);
  const authHeader = config.authHeader ?? "Authorization";
  if (authHeader.trim().length === 0 || /[\r\n:]/.test(authHeader)) {
    throw new HttpAdapterError("invalid_config", "Invalid authHeader");
  }
  const defaultScheme = authHeader.toLowerCase() === "authorization" ? "Bearer" : null;
  const authScheme = config.authScheme === undefined ? defaultScheme : config.authScheme;
  const defaultTimeoutMs = config.timeoutMs ?? 10_000;
  if (!Number.isFinite(defaultTimeoutMs) || defaultTimeoutMs <= 0) {
    throw new HttpAdapterError("invalid_config", "timeoutMs must be a positive finite number");
  }

  return {
    id: config.id,
    async execute(
      request: HttpJsonRequest,
      credential: string,
      options: AdapterExecuteOptions,
    ): Promise<HttpJsonResponse<TData>> {
      const targetUrl = resolveRequestUrl(baseUrl, request);
      const transport = options.transport ?? config.transport ?? fetch;
      const timeoutMs = options.timeoutMs ?? defaultTimeoutMs;
      const method = request.method ?? "GET";

      const headers = new Headers();
      headers.set("Accept", "application/json");
      if (request.headers) {
        for (const [key, value] of Object.entries(request.headers)) {
          if (key.toLowerCase() === authHeader.toLowerCase()) continue;
          headers.set(key, value);
        }
      }
      const authValue = authScheme ? `${authScheme} ${credential}` : credential;
      headers.set(authHeader, authValue);

      const hasBody = request.body !== undefined && method !== "GET";
      let body: string | undefined;
      if (hasBody) {
        headers.set("Content-Type", "application/json");
        body = JSON.stringify(request.body);
      }

      const controller = new AbortController();
      let timedOut = false;
      const timer = setTimeout(() => {
        timedOut = true;
        controller.abort();
      }, timeoutMs);

      const onExternalAbort = (): void => {
        controller.abort();
      };
      if (options.signal) {
        if (options.signal.aborted) {
          clearTimeout(timer);
          throw new HttpAdapterError("timeout", "Request aborted before dispatch");
        }
        options.signal.addEventListener("abort", onExternalAbort, { once: true });
      }

      let response: Response;
      try {
        response = await transport(targetUrl.href, {
          method,
          headers,
          ...(body !== undefined ? { body } : {}),
          signal: controller.signal,
          redirect: "error",
        });
      } catch (error: unknown) {
        if (timedOut) {
          throw new HttpAdapterError("timeout", `Request timed out after ${timeoutMs}ms`);
        }
        const rawMessage = error instanceof Error ? error.message : "Network request failed";
        throw new HttpAdapterError("network_error", redactSecret(rawMessage, credential));
      } finally {
        clearTimeout(timer);
        options.signal?.removeEventListener("abort", onExternalAbort);
      }

      if (!response.ok) {
        throw new HttpAdapterError(
          "http_error",
          `Upstream responded with status ${response.status}`,
          response.status,
        );
      }

      let data: TData;
      try {
        data = (await response.json()) as TData;
      } catch (error: unknown) {
        const rawMessage = error instanceof Error ? error.message : "Invalid JSON response";
        throw new HttpAdapterError(
          "invalid_json",
          redactSecret(rawMessage, credential),
          response.status,
        );
      }

      const responseHeaders: Record<string, string> = {};
      response.headers.forEach((value, key) => {
        responseHeaders[key.toLowerCase()] = value;
      });

      return {
        status: response.status,
        headers: responseHeaders,
        data,
      };
    },
  };
}
