/**
 * Runtime configuration for the CVEasy MCP server.
 *
 * Everything is driven by environment variables so the server can be wired into
 * any MCP client (Claude Desktop, Claude Code, etc.) without code changes. The
 * defaults match a stock local CVEasy AI install (backend on :3001, RBAC off).
 */

export const SERVER_NAME = "cveasy-mcp-server";
export const SERVER_VERSION = "0.1.0";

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

export interface CveasyConfig {
  /** Base URL of the running CVEasy backend (Hono server). */
  baseUrl: string;
  /** Optional RBAC session token (only needed when access control is enabled). */
  sessionToken?: string;
  /** Optional access token (only needed when the backend runs in production/deployment mode). */
  accessToken?: string;
  /** Per-request timeout in milliseconds. */
  timeoutMs: number;
  /** Default directory where generated reports are written. */
  reportDir: string;
  /** When false, all mutating (write) tools are hidden/blocked. */
  allowWrites: boolean;
  /** When false, tools that can start BAS scans / exploit validation are blocked. */
  allowScans: boolean;
}

function defaultReportDir(): string {
  const home = process.env.HOME || process.env.USERPROFILE || ".";
  return process.env.CVEASY_REPORT_DIR || `${home}/Downloads`;
}

export function loadConfig(): CveasyConfig {
  const baseUrl = (process.env.CVEASY_BASE_URL || "http://127.0.0.1:3001").replace(/\/+$/, "");
  return {
    baseUrl,
    sessionToken: process.env.CVEASY_SESSION_TOKEN || undefined,
    accessToken: process.env.CVEASY_ACCESS_TOKEN || undefined,
    timeoutMs: envInt("CVEASY_TIMEOUT_MS", 120_000),
    reportDir: defaultReportDir(),
    // Writes and scans are powerful; both default ON but can be disabled for a
    // read-only deployment via env (CVEASY_ALLOW_WRITES=0 / CVEASY_ALLOW_SCANS=0).
    allowWrites: envFlag("CVEASY_ALLOW_WRITES", true),
    allowScans: envFlag("CVEASY_ALLOW_SCANS", true),
  };
}
