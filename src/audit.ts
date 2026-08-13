/**
 * Tool-call audit log — Secure MCP profile, control (f).
 *
 * Reference: Boker, C. (2026), "Securing the Model Context Protocol", CC BY 4.0.
 * The profile lists the audit log alongside tool pinning as one of the two
 * controls that are "implementable client-side today against unmodified
 * servers, deliver immediate value against rug pulls and after-the-fact
 * review, and require no protocol change" (§10), and therefore should be done
 * FIRST.
 *
 * Every tool invocation produces exactly one JSONL record. Arguments are
 * recorded as a SHA-256 digest plus the parameter names, never as values: an
 * audit log that copies findings, hostnames, and CVE detail out of a client
 * engagement into a long-lived file on disk would be its own incident. The
 * digest is enough to prove two calls were identical and to correlate a call
 * with a client-side record; the names are enough to see what was exercised.
 *
 * Destination: CVEASY_AUDIT_LOG if set, otherwise stderr. Never stdout —
 * stdout is the JSON-RPC channel.
 */

import { appendFile } from "node:fs/promises";
import { createHash } from "node:crypto";

export interface AuditRecord {
  ts: string;
  event: "tool_call";
  tool: string;
  /** SHA-256 of the canonical JSON of the arguments, first 16 hex chars. */
  argsDigest: string;
  /** Argument names only — never values. */
  argNames: string[];
  durationMs: number;
  ok: boolean;
  /** Bytes of text content returned to the client. */
  resultBytes: number;
  origin: string;
  error?: string;
}

/** Stable stringify so the same arguments always digest identically. */
function canonical(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical(obj[k])}`).join(",")}}`;
}

/** SHA-256 digest of the canonicalized arguments, truncated to 16 hex chars. */
export function digestArgs(args: unknown): string {
  return createHash("sha256").update(canonical(args)).digest("hex").slice(0, 16);
}

export class AuditLog {
  private failedOnce = false;

  constructor(
    private readonly filePath: string | undefined,
    private readonly stderrWrite: (line: string) => void,
  ) {}

  /** Emit one record. Never throws — auditing must not break a tool call. */
  async record(rec: AuditRecord): Promise<void> {
    const line = `${JSON.stringify(rec)}\n`;
    if (!this.filePath) {
      this.stderrWrite(`[cveasy-mcp][audit] ${line.trimEnd()}`);
      return;
    }
    try {
      await appendFile(this.filePath, line, "utf8");
    } catch (err) {
      // Fall back to stderr and warn once, rather than silently losing the trail.
      if (!this.failedOnce) {
        this.failedOnce = true;
        this.stderrWrite(
          `[cveasy-mcp][audit] WARNING: cannot write ${this.filePath} (${err instanceof Error ? err.message : String(err)}); falling back to stderr for the rest of this session.`,
        );
      }
      this.stderrWrite(`[cveasy-mcp][audit] ${line.trimEnd()}`);
    }
  }
}
