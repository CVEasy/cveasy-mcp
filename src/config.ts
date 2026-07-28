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
  };
}
