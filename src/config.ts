/**
 * Runtime configuration for the CVEasy MCP server.
 *
 * Everything is driven by environment variables so the server can be wired into
 * any MCP client (Claude Desktop, Claude Code, etc.) without code changes. The
 * defaults match a stock local CVEasy AI install (backend on :3001, RBAC off).
 */

import pkg from "../package.json" with { type: "json" };
import type { PinMode } from "./manifest.js";
import type { ScoreAuthority } from "./scoring.js";

export const SERVER_NAME = "cveasy-mcp-server";
/** Single source of truth: the package version. Never hardcode this. */
export const SERVER_VERSION: string = (pkg as { version: string }).version;

function envFlag(name: string, fallback: boolean): boolean {
  const v = process.env[name];
  if (v == null || v === "") return fallback;
  return v === "1" || v.toLowerCase() === "true" || v.toLowerCase() === "yes";
}

function envInt(name: string, fallback: number): number {
  const v = process.env[name];
  if (v == null || v === "") return fallback;
  const n = Number.parseInt(v, 10);
  return Number.isFinite(n) ? n : fallback;
}

/** Hosts the server may talk to unless the operator widens the allowlist. */
export const DEFAULT_ALLOWED_HOSTS = ["127.0.0.1", "localhost", "[::1]", "::1"];

/** Which MCP transport this process serves. stdio is the local default. */
export type TransportKind = "stdio" | "http";

/**
 * Streamable HTTP transport settings — Secure MCP profile aside, these are the
 * knobs that keep a remote deployment from becoming an open relay: bind to
 * loopback by default, validate Origin (spec MUST), and require a bearer token
 * before any tool runs.
 */
export interface HttpConfig {
  /** Interface to bind. Default 127.0.0.1 (spec SHOULD: do not bind 0.0.0.0). */
  host: string;
  /** TCP port. */
  port: number;
  /** Path that serves the MCP endpoint. */
  path: string;
  /** Required `Authorization: Bearer <token>` when set. Unset = no auth. */
  authToken?: string;
  /**
   * Browser Origins permitted to reach the endpoint (DNS-rebinding defense,
   * spec MUST return 403 on an invalid Origin). Non-browser clients (Claude
   * Code, the API connector) send no Origin and are unaffected.
   */
  allowedOrigins: string[];
  /** Host header values accepted (DNS-rebinding defense). */
  allowedHosts: string[];
  /**
   * Return a single application/json response instead of an SSE stream. Default
   * true: this is a request/response tool server with no server-initiated
   * messages, so JSON keeps the stateless per-request lifecycle clean. Both are
   * spec-valid and accepted by Claude clients.
   */
  jsonResponse: boolean;
  /**
   * Hard cap on request body size (bytes). Bounds the in-memory JSON parse per
   * request; size it to the largest legitimate tool payload (the `scan_import`
   * CSV). Defaults to 16 MiB.
   */
  maxBodyBytes: number;
}

export interface CveasyConfig {
  /** Base URL of the running CVEasy backend (Hono server). */
  baseUrl: string;
  /** Hosts this server is permitted to reach. Secure MCP control (e). */
  allowedHosts: string[];
  /** Optional RBAC session token (only needed when access control is enabled). */
  sessionToken?: string;
  /** Optional access token (only needed when the backend runs in production/deployment mode). */
  accessToken?: string;
  /** Per-request timeout in milliseconds. */
  timeoutMs: number;
  /** Default directory where generated reports are written. */
  reportDir: string;
  /** Roots under which file paths handed to the backend must resolve. */
  allowedPathRoots: string[];
  /** When false, all mutating (write) tools are hidden/blocked. */
  allowWrites: boolean;
  /** When false, tools that can start BAS scans / exploit validation are blocked. */
  allowScans: boolean;
  /** Default MSSP workspace slug sent as X-Tenant-Id. */
  tenant?: string;
  /**
   * Explicit override for which TRIS score path is authoritative. Normally
   * left unset: the authority is derived from whether a workspace is in scope,
   * because only the tenant-scoped contextualized path reflects a real client
   * environment. See resolveAuthority().
   */
  trisAuthority: ScoreAuthority;
  /** Path for the JSONL tool-call audit log. Undefined = stderr. */
  auditLogPath?: string;
  /** Operator-approved tool-manifest digest, if pinned. */
  pinnedManifest?: string;
  pinMode: PinMode;
  /** Which transport to serve. */
  transport: TransportKind;
  /** Streamable HTTP settings (only consulted when transport === "http"). */
  http: HttpConfig;
}

function defaultReportDir(): string {
  const home = process.env.HOME || process.env.USERPROFILE || ".";
  return process.env.CVEASY_REPORT_DIR || `${home}/Downloads`;
}

function parseList(raw: string | undefined): string[] {
  if (!raw) return [];
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function parseAuthority(raw: string | undefined): ScoreAuthority {
  const v = (raw ?? "").trim().toLowerCase();
  if (v === "contextualized" || v === "catalog" || v === "engine-base" || v === "engine-enterprise") return v;
  return "unresolved";
}

/**
 * Decide which score path is authoritative for a given call.
 *
 * The rule is not configurable guesswork: the tenant-scoped contextualized
 * TRIS is the only path computed over a client's actual assets, so whenever a
 * workspace is in scope it IS the authority. Without a workspace there is no
 * client environment to be authoritative about, and the answer is "unresolved"
 * rather than a fallback to the global catalog column — that column is one
 * value per CVE for the whole install and describes no client at all.
 *
 * An explicit CVEASY_TRIS_AUTHORITY still wins, for installs that have a
 * reason to override.
 */
export function resolveAuthority(cfg: CveasyConfig, tenantInScope: string | undefined): ScoreAuthority {
  if (cfg.trisAuthority !== "unresolved") return cfg.trisAuthority;
  return tenantInScope ? "contextualized" : "unresolved";
}

function parsePinMode(raw: string | undefined): PinMode {
  const v = (raw ?? "").trim().toLowerCase();
  if (v === "warn" || v === "off") return v;
  return "enforce";
}

function parseTransport(raw: string | undefined): TransportKind {
  return (raw ?? "").trim().toLowerCase() === "http" ? "http" : "stdio";
}

/**
 * Both authority forms of a host — bare and `host:port` — with IPv6 literals
 * bracketed as an HTTP `Host` header carries them (`[::1]:3399`, not `::1:3399`).
 */
function hostAuthorities(host: string, port: number): string[] {
  const isV6Literal = host.includes(":") && !host.startsWith("[");
  const h = isV6Literal ? `[${host}]` : host;
  return [h, `${h}:${port}`];
}

/**
 * Assemble the HTTP transport config. The default Host allowlist seeds both the
 * bind address and every loopback name (v4 and v6) so a loopback deployment is
 * closed by default without extra configuration; widen it only through the env
 * var. The SDK matches the `Host` header against this list by exact string.
 */
function loadHttpConfig(): HttpConfig {
  const host = (process.env.CVEASY_HTTP_HOST || "127.0.0.1").trim();
  const port = envInt("CVEASY_HTTP_PORT", 3399);
  let path = (process.env.CVEASY_HTTP_PATH || "/mcp").trim();
  if (!path.startsWith("/")) path = `/${path}`;
  const allowedOrigins = parseList(process.env.CVEASY_HTTP_ALLOWED_ORIGINS);
  const allowedHosts = parseList(process.env.CVEASY_HTTP_ALLOWED_HOSTS);
  return {
    host,
    port,
    path,
    authToken: process.env.CVEASY_HTTP_AUTH_TOKEN || undefined,
    allowedOrigins,
    allowedHosts: allowedHosts.length
      ? allowedHosts
      : [
          ...new Set([
            ...hostAuthorities(host, port),
            ...hostAuthorities("localhost", port),
            ...hostAuthorities("127.0.0.1", port),
            ...hostAuthorities("::1", port),
          ]),
        ],
    jsonResponse: envFlag("CVEASY_HTTP_JSON", true),
    maxBodyBytes: envInt("CVEASY_HTTP_MAX_BODY_BYTES", 16 * 1024 * 1024),
  };
}

/**
 * Egress check — Secure MCP profile, control (e).
 *
 * Profile §6.1 frames the control as keeping credentials out of the model
 * context and putting egress policy in a broker rather than in the prompt.
 * This server already satisfied the credential half structurally: tokens are
 * read from the environment and injected as request headers, never rendered
 * into a tool result. What was missing was the policy half — nothing bounded
 * WHERE those credentials could be sent. An allowlist supplies it: the tokens
 * this process holds can now only ever leave to an approved host.
 */
export function assertHostAllowed(baseUrl: string, allowedHosts: string[]): void {
  let host: string;
  try {
    host = new URL(baseUrl).hostname.toLowerCase();
  } catch {
    throw new Error(`CVEASY_BASE_URL is not a valid URL: ${baseUrl}`);
  }
  const normalized = host.replace(/^\[|\]$/g, "");
  const allowed = allowedHosts.map((h) => h.toLowerCase().replace(/^\[|\]$/g, ""));
  if (allowed.includes("*")) return;
  if (allowed.includes(normalized)) return;
  throw new Error(
    `Refusing to start: CVEASY_BASE_URL host "${host}" is not in the egress allowlist [${allowedHosts.join(", ")}]. ` +
      `This server injects your CVEASY_SESSION_TOKEN / CVEASY_ACCESS_TOKEN into every request, so an unbounded base URL is a credential-exfiltration path (Secure MCP profile, control (e)). ` +
      `If the host is genuinely yours, add it: CVEASY_ALLOWED_HOSTS="${allowedHosts.join(",")},${host}".`,
  );
}

export function loadConfig(): CveasyConfig {
  const baseUrl = (process.env.CVEASY_BASE_URL || "http://127.0.0.1:3001").replace(/\/+$/, "");
  const allowedHosts = parseList(process.env.CVEASY_ALLOWED_HOSTS);
  const reportDir = defaultReportDir();
  const home = process.env.HOME || process.env.USERPROFILE || ".";
  const pathRoots = parseList(process.env.CVEASY_ALLOWED_PATH_ROOTS);
  return {
    baseUrl,
    allowedHosts: allowedHosts.length ? allowedHosts : DEFAULT_ALLOWED_HOSTS,
    sessionToken: process.env.CVEASY_SESSION_TOKEN || undefined,
    accessToken: process.env.CVEASY_ACCESS_TOKEN || undefined,
    timeoutMs: envInt("CVEASY_TIMEOUT_MS", 120_000),
    reportDir,
    allowedPathRoots: pathRoots.length ? pathRoots : [...new Set([reportDir, `${home}/Downloads`, `${home}/Documents`])],
    // Writes and scans are powerful; both default ON but can be disabled for a
    // read-only deployment via env (CVEASY_ALLOW_WRITES=0 / CVEASY_ALLOW_SCANS=0).
    allowWrites: envFlag("CVEASY_ALLOW_WRITES", true),
    allowScans: envFlag("CVEASY_ALLOW_SCANS", true),
    tenant: process.env.CVEASY_TENANT || undefined,
    trisAuthority: parseAuthority(process.env.CVEASY_TRIS_AUTHORITY),
    auditLogPath: process.env.CVEASY_AUDIT_LOG || undefined,
    pinnedManifest: process.env.CVEASY_PINNED_MANIFEST || undefined,
    pinMode: parsePinMode(process.env.CVEASY_PIN_MODE),
    transport: parseTransport(process.env.CVEASY_TRANSPORT),
    http: loadHttpConfig(),
  };
}
