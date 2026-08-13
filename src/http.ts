/**
 * Stateless Streamable HTTP transport (Bun).
 *
 * This is the remote-deployment transport. It follows the current MCP stateless
 * model: no session id, no server-held connection state, a FRESH McpServer and
 * transport built for every POST and torn down when the response finishes. The
 * SDK's WebStandardStreamableHTTPServerTransport speaks fetch `Request`/`Response`
 * directly, so it drops straight into `Bun.serve` with no Node http shim.
 *
 * Security posture (MCP spec §Security + Anthropic connector guidance):
 *   - Binds to 127.0.0.1 by default; a public bind is opt-in via env.
 *   - Origin validation returns 403 on a disallowed browser Origin (spec MUST);
 *     browsers are denied entirely unless an allowlist is configured, while
 *     native clients (Claude Code, the API connector) send no Origin and pass.
 *   - Host-header (DNS-rebinding) validation via the transport's allowlist.
 *   - Optional bearer auth, checked before any server is built or tool runs.
 *   - GET/DELETE → 405: there is no standalone stream and no session to delete.
 *
 * stdout is irrelevant here (HTTP, not stdio), but all diagnostics still go to
 * stderr via the injected `log` so the two transports behave identically.
 */

import { timingSafeEqual } from "node:crypto";

import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

import type { HttpConfig } from "./config.js";

const JSON_HEADERS = { "content-type": "application/json" } as const;

function jsonRpcError(status: number, code: number, message: string, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify({ jsonrpc: "2.0", error: { code, message }, id: null }), {
    status,
    headers: { ...JSON_HEADERS, ...extraHeaders },
  });
}

/** Constant-time string compare that doesn't leak length via early return. */
function tokenMatches(presented: string, expected: string): boolean {
  const a = Buffer.from(presented, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) {
    // Still do a compare against `b` so the failure path costs the same.
    timingSafeEqual(b, b);
    return false;
  }
  return timingSafeEqual(a, b);
}

export interface HttpServerHandle {
  url: string;
  stop(): void;
}

export interface StartHttpArgs {
  http: HttpConfig;
  /** Builds a fresh, fully-registered server for one request. */
  buildRequestServer: () => McpServer;
  log: (...parts: unknown[]) => void;
}

/**
 * Start the stateless Streamable HTTP server. Returns a handle for shutdown.
 */
export function startHttpServer({ http, buildRequestServer, log }: StartHttpArgs): HttpServerHandle {
  const bun = (globalThis as { Bun?: { serve: (opts: unknown) => { stop: (closeActive?: boolean) => void } } }).Bun;
  if (!bun) {
    throw new Error("The HTTP transport requires the Bun runtime (Bun.serve). Run with `bun`, or use the default stdio transport.");
  }

  const server = bun.serve({
    hostname: http.host,
    port: http.port,
    // Request-scoped streams are short; cap idle so a wedged client can't pin a socket.
    idleTimeout: 120,
    // Bound the in-memory parse per request (default ~128 MB is too generous for
    // a JSON-RPC tool endpoint). Sized to the largest legitimate tool payload.
    maxRequestBodySize: http.maxBodyBytes,
    async fetch(req: Request): Promise<Response> {
      const url = new URL(req.url);

      // Liveness probe for load balancers / orchestrators — never touches MCP.
      // Deliberately minimal: it answers pre-auth, so it advertises nothing
      // beyond "a server is up" (no version fingerprint).
      if (url.pathname === "/health" && req.method === "GET") {
        return Response.json({ ok: true });
      }

      if (url.pathname !== http.path) {
        return jsonRpcError(404, -32601, `Not found. The MCP endpoint is ${http.path}.`);
      }

      // Stateless Streamable HTTP: POST only. No GET stream, no DELETE session.
      if (req.method !== "POST") {
        return jsonRpcError(405, -32000, "Method not allowed. This stateless MCP endpoint accepts POST only.", { Allow: "POST" });
      }

      // Origin validation (spec MUST return 403 on an invalid Origin).
      const origin = req.headers.get("origin");
      if (origin) {
        if (!http.allowedOrigins.length) {
          log(`http: 403 browser Origin ${origin} (no CVEASY_HTTP_ALLOWED_ORIGINS configured)`);
          return jsonRpcError(403, -32000, "Browser Origins are not permitted. Set CVEASY_HTTP_ALLOWED_ORIGINS to allow one.");
        }
        if (!http.allowedOrigins.includes(origin)) {
          log(`http: 403 Origin ${origin} (not in allowlist)`);
          return jsonRpcError(403, -32000, "Origin not allowed.");
        }
      }

      // Bearer auth, before any server is constructed or tool runs. The scheme
      // token is case-insensitive per RFC 6750 §2.1; the credential is not.
      if (http.authToken) {
        const header = req.headers.get("authorization") ?? "";
        const space = header.indexOf(" ");
        const scheme = space > 0 ? header.slice(0, space).toLowerCase() : "";
        const presented = scheme === "bearer" ? header.slice(space + 1).trim() : "";
        if (!presented || !tokenMatches(presented, http.authToken)) {
          return jsonRpcError(401, -32000, "Unauthorized.", { "www-authenticate": 'Bearer realm="cveasy-mcp"' });
        }
      }

      const mcp = buildRequestServer();
      const transport = new WebStandardStreamableHTTPServerTransport({
        sessionIdGenerator: undefined, // stateless
        enableJsonResponse: http.jsonResponse,
        enableDnsRebindingProtection: true,
        allowedHosts: http.allowedHosts,
        ...(http.allowedOrigins.length ? { allowedOrigins: http.allowedOrigins } : {}),
      });

      const teardown = async (): Promise<void> => {
        await transport.close().catch(() => {});
        await mcp.close().catch(() => {});
      };

      try {
        await mcp.connect(transport);
        const res = await transport.handleRequest(req);

        // JSON mode: the response is fully buffered — safe to tear down now.
        // SSE mode: the body streams after this returns, so tie teardown to the
        // stream ending (normal close, consumer cancel, or error).
        if (http.jsonResponse || !res.body) {
          await teardown();
          return res;
        }
        const { readable, writable } = new TransformStream();
        void res.body.pipeTo(writable).then(teardown, teardown);
        return new Response(readable, { status: res.status, statusText: res.statusText, headers: res.headers });
      } catch (err) {
        await teardown();
        log(`http: request failed — ${err instanceof Error ? err.message : String(err)}`);
        return jsonRpcError(500, -32603, "Internal server error.");
      }
    },
  });

  return {
    url: `http://${http.host}:${http.port}${http.path}`,
    stop: () => server.stop(true),
  };
}
