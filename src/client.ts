/**
 * Thin HTTP client over the CVEasy AI backend (Hono server on :3001).
 *
 * The MCP server deliberately does NOT touch the SQLite/DuckDB files directly —
 * it speaks to the same REST API the desktop UI uses. That avoids lock
 * contention with the running app, respects the backend's scoring/dedup logic,
 * and survives schema changes.
 */

import type { CveasyConfig } from "./config.js";

export type Json = null | boolean | number | string | Json[] | { [k: string]: Json };

export class CveasyError extends Error {
  constructor(
    message: string,
    readonly status?: number,
    readonly code?: string,
    readonly url?: string,
  ) {
    super(message);
    this.name = "CveasyError";
  }
}

export interface RawResponse {
  status: number;
  contentType: string;
  bytes: Uint8Array;
  text(): string;
}

export class CveasyClient {
  constructor(private readonly cfg: CveasyConfig) {}

  get baseUrl(): string {
    return this.cfg.baseUrl;
  }

  private headers(extra?: Record<string, string>): Record<string, string> {
    const h: Record<string, string> = { Accept: "application/json", ...extra };
    if (this.cfg.sessionToken) h["x-session-token"] = this.cfg.sessionToken;
    if (this.cfg.accessToken) h["x-access-token"] = this.cfg.accessToken;
    return h;
  }

  /**
   * Header set for a request scoped to one MSSP workspace.
   *
   * The backend resolves `X-Tenant-Id` against either the tenant UUID or its
   * slug, then scopes every read to `tenant.slug` — the slug is what the data
   * rows are actually tagged with. Both identifiers work through this header;
   * see the tenancy note in the README for where the UUID does NOT work.
   */
  private tenantHeaders(tenant?: string, extra?: Record<string, string>): Record<string, string> {
    const h = this.headers(extra);
    if (tenant) h["X-Tenant-Id"] = tenant;
    return h;
  }

  /** GET scoped to a workspace. Without `tenant` this is an ordinary GET. */
  async getForTenant<T = Json>(path: string, tenant: string | undefined, query?: Record<string, unknown>): Promise<T> {
    const url = this.url(path, query);
    const res = await this.fetchWithTimeout(url, { method: "GET", headers: this.tenantHeaders(tenant) });
    const ct = res.headers.get("content-type") ?? "";
    const raw = await res.text();
    if (!res.ok) {
      let msg = raw.slice(0, 600);
      let code: string | undefined;
      if (ct.includes("application/json")) {
        try {
          const j = JSON.parse(raw) as { error?: string; code?: string; message?: string };
          msg = j.error || j.message || msg;
          code = j.code;
        } catch {
          /* keep raw */
        }
      }
      throw new CveasyError(`GET ${path} → ${res.status}: ${msg}`, res.status, code, url);
    }
    if (raw.length === 0) return undefined as T;
    if (ct.includes("application/json")) {
      try {
        return JSON.parse(raw) as T;
      } catch (err) {
        throw new CveasyError(`Invalid JSON from ${path}: ${String(err)}`, res.status, "bad_json", url);
      }
    }
    return raw as unknown as T;
  }

  private url(path: string, query?: Record<string, unknown>): string {
    const u = new URL(this.cfg.baseUrl + (path.startsWith("/") ? path : `/${path}`));
    if (query) {
      for (const [k, v] of Object.entries(query)) {
        if (v === undefined || v === null || v === "") continue;
        u.searchParams.set(k, String(v));
      }
    }
    return u.toString();
  }

  private async fetchWithTimeout(url: string, init: RequestInit): Promise<Response> {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), this.cfg.timeoutMs);
    try {
      return await fetch(url, { ...init, signal: ctrl.signal });
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") {
        throw new CveasyError(`Request timed out after ${this.cfg.timeoutMs}ms`, undefined, "timeout", url);
      }
      // Connection refused → the backend (CVEasy AI app) almost certainly isn't running.
      throw new CveasyError(
        `Could not reach CVEasy backend at ${this.cfg.baseUrl}. Is the CVEasy AI app running? (${String(err)})`,
        undefined,
        "unreachable",
        url,
      );
    } finally {
      clearTimeout(timer);
    }
  }

  /** GET/POST/etc. returning parsed JSON. Throws CveasyError on non-2xx. */
  async request<T = Json>(
    method: string,
    path: string,
    opts: { query?: Record<string, unknown>; body?: unknown } = {},
  ): Promise<T> {
    const url = this.url(path, opts.query);
    const init: RequestInit = { method, headers: this.headers() };
    if (opts.body !== undefined) {
      init.body = JSON.stringify(opts.body);
      (init.headers as Record<string, string>)["Content-Type"] = "application/json";
    }
    const res = await this.fetchWithTimeout(url, init);
    const ct = res.headers.get("content-type") ?? "";
    const raw = await res.text();

    if (!res.ok) {
      let msg = raw.slice(0, 600);
      let code: string | undefined;
      if (ct.includes("application/json")) {
        try {
          const j = JSON.parse(raw) as { error?: string; code?: string; message?: string };
          msg = j.error || j.message || msg;
          code = j.code;
        } catch {
          /* keep raw */
        }
      }
      throw new CveasyError(`${method} ${path} → ${res.status}: ${msg}`, res.status, code, url);
    }

    if (raw.length === 0) return undefined as T;
    if (ct.includes("application/json")) {
      try {
        return JSON.parse(raw) as T;
      } catch (err) {
        throw new CveasyError(`Invalid JSON from ${path}: ${String(err)}`, res.status, "bad_json", url);
      }
    }
    // Non-JSON success body (rare for these endpoints) — hand back as a string.
    return raw as unknown as T;
  }

  get<T = Json>(path: string, query?: Record<string, unknown>): Promise<T> {
    return this.request<T>("GET", path, { query });
  }
  post<T = Json>(path: string, body?: unknown, query?: Record<string, unknown>): Promise<T> {
    return this.request<T>("POST", path, { body, query });
  }
  put<T = Json>(path: string, body?: unknown): Promise<T> {
    return this.request<T>("PUT", path, { body });
  }
  patch<T = Json>(path: string, body?: unknown): Promise<T> {
    return this.request<T>("PATCH", path, { body });
  }
  del<T = Json>(path: string, query?: Record<string, unknown>): Promise<T> {
    return this.request<T>("DELETE", path, { query });
  }

  /**
   * POST a raw string body VERBATIM (no JSON.stringify) with an explicit
   * Content-Type, returning parsed JSON. Used for endpoints that expect a raw
   * payload (e.g. CSV upload to /api/scanner/import). Throws CveasyError on non-2xx.
   */
  async postRawBody<T = Json>(
    path: string,
    bodyString: string,
    contentType: string,
    query?: Record<string, unknown>,
  ): Promise<T> {
    const url = this.url(path, query);
    const headers = this.headers({ "Content-Type": contentType });
    const res = await this.fetchWithTimeout(url, { method: "POST", headers, body: bodyString });
    const ct = res.headers.get("content-type") ?? "";
    const raw = await res.text();
    if (!res.ok) {
      let msg = raw.slice(0, 600);
      let code: string | undefined;
      if (ct.includes("application/json")) {
        try {
          const j = JSON.parse(raw) as { error?: string; code?: string; message?: string };
          msg = j.error || j.message || msg;
          code = j.code;
        } catch {
          /* keep raw */
        }
      }
      throw new CveasyError(`POST ${path} → ${res.status}: ${msg}`, res.status, code, url);
    }
    if (raw.length === 0) return undefined as T;
    if (ct.includes("application/json")) {
      try {
        return JSON.parse(raw) as T;
      } catch (err) {
        throw new CveasyError(`Invalid JSON from ${path}: ${String(err)}`, res.status, "bad_json", url);
      }
    }
    return raw as unknown as T;
  }

  /** Fetch a raw (possibly binary, e.g. PDF, or HTML) response body. */
  async requestRaw(
    method: string,
    path: string,
    opts: { query?: Record<string, unknown>; body?: unknown; accept?: string } = {},
  ): Promise<RawResponse> {
    const url = this.url(path, opts.query);
    const headers = this.headers(opts.accept ? { Accept: opts.accept } : undefined);
    const init: RequestInit = { method, headers };
    if (opts.body !== undefined) {
      init.body = JSON.stringify(opts.body);
      headers["Content-Type"] = "application/json";
    }
    const res = await this.fetchWithTimeout(url, init);
    const buf = new Uint8Array(await res.arrayBuffer());
    if (!res.ok) {
      const txt = new TextDecoder().decode(buf).slice(0, 600);
      throw new CveasyError(`${method} ${path} → ${res.status}: ${txt}`, res.status, undefined, url);
    }
    return {
      status: res.status,
      contentType: res.headers.get("content-type") ?? "",
      bytes: buf,
      text: () => new TextDecoder().decode(buf),
    };
  }

  /** Best-effort connectivity probe used by the `posture_health` tool and startup banner. */
  async ping(): Promise<{ ok: boolean; detail: string }> {
    try {
      const h = await this.get<{ status?: string; offline?: boolean }>("/health");
      return { ok: true, detail: `health=${h.status ?? "?"} offline=${h.offline ?? "?"}` };
    } catch (err) {
      return { ok: false, detail: err instanceof Error ? err.message : String(err) };
    }
  }
}
