/**
 * Helpers for building MCP tool results and registering tools/handlers.
 *
 * Tool results are returned as text blocks containing pretty-printed JSON (plus
 * an optional human-readable summary line). This is the most broadly compatible
 * shape across MCP clients. Errors are returned with `isError: true` and a clear
 * message rather than thrown, so the model can read and react to them.
 *
 * Registration is also the single choke point for three Secure MCP controls:
 *   - control (c): every JSON result gets a `_provenance` envelope
 *   - control (f): every invocation emits one audit record
 *   - control (a): every definition is collected into the pinnable manifest
 * Doing it here rather than per-tool means a new tool cannot forget.
 */

import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { ZodRawShape } from "zod";
import { CveasyError } from "./client.js";
import { AuditLog, digestArgs } from "./audit.js";
import { buildEnvelope, type ToolOrigin } from "./provenance.js";
import { describeZodField, type ManifestToolEntry } from "./manifest.js";

export interface ToolResult {
  content: Array<{ type: "text"; text: string }>;
  isError?: boolean;
  [k: string]: unknown;
}

/**
 * Structured payload stashed on a result so the registration wrapper can inject
 * provenance before serialization. A Symbol key never appears in JSON, so this
 * cannot leak into the wire format.
 */
const PAYLOAD = Symbol("cveasy.payload");

interface StashedPayload {
  payload: unknown;
  summary?: string;
}

export function text(s: string): ToolResult {
  return { content: [{ type: "text", text: s }] };
}

/** Pretty-print a JSON payload, optionally preceded by a one-line summary. */
export function jsonResult(payload: unknown, summary?: string): ToolResult {
  const body = JSON.stringify(payload, null, 2);
  const out = summary ? `${summary}\n\n${body}` : body;
  const res = text(out) as ToolResult & { [PAYLOAD]?: StashedPayload };
  res[PAYLOAD] = { payload, summary };
  return res;
}

export function failResult(message: string): ToolResult {
  return { content: [{ type: "text", text: message }], isError: true };
}

/** Turn any thrown value into a clean, actionable error result. */
export function toErrorResult(err: unknown): ToolResult {
  if (err instanceof CveasyError) {
    const hint =
      err.code === "unreachable"
        ? "\nHint: launch the CVEasy AI desktop app (or start the backend with `bun run backend/src/index.ts`) and confirm it answers on the configured CVEASY_BASE_URL."
        : err.status === 403
          ? "\nHint: this action needs operator privileges. If RBAC is enabled, set CVEASY_SESSION_TOKEN to an operator session token."
          : "";
    return failResult(`CVEasy API error: ${err.message}${hint}`);
  }
  return failResult(`Unexpected error: ${err instanceof Error ? err.message : String(err)}`);
}

/**
 * Cap an array to `max` items and report how many were dropped, so the model is
 * never silently misled into thinking it saw the full set.
 */
export function capArray<T>(arr: T[], max: number): { items: T[]; truncated: boolean; total: number } {
  if (!Array.isArray(arr)) return { items: [], truncated: false, total: 0 };
  if (arr.length <= max) return { items: arr, truncated: false, total: arr.length };
  return { items: arr.slice(0, max), truncated: true, total: arr.length };
}

export type ToolHandler<A> = (args: A) => Promise<ToolResult> | ToolResult;

export interface ToolConfig<Shape extends ZodRawShape> {
  title: string;
  description: string;
  inputSchema?: Shape;
  readOnly?: boolean;
  destructive?: boolean;
  /**
   * Provenance declaration — Secure MCP control (c). Required, so that adding a
   * tool forces an explicit decision about whether it relays open-world content.
   */
  provenance: ToolOrigin;
}

/**
 * Registration context: the audit sink, the manifest collector, and the server
 * identity that goes into every provenance envelope. Created once in index.ts.
 */
export interface RegistrationContext {
  serverName: string;
  serverVersion: string;
  audit: AuditLog;
  manifestEntries: ManifestToolEntry[];
}

let ctx: RegistrationContext | null = null;

export function setRegistrationContext(c: RegistrationContext): void {
  ctx = c;
}

/** Test seam: read back the active context. */
export function getRegistrationContext(): RegistrationContext | null {
  return ctx;
}

export function manifestEntryFor<Shape extends ZodRawShape>(
  name: string,
  config: ToolConfig<Shape>,
): ManifestToolEntry {
  const params = Object.entries(config.inputSchema ?? {}).map(([pname, schema]) => {
    const d = describeZodField(schema);
    return {
      name: pname,
      type: d.type,
      optional: d.optional,
      description: d.description,
      ...(d.constraint ? { constraint: d.constraint } : {}),
    };
  });
  params.sort((a, b) => a.name.localeCompare(b.name));
  return {
    name,
    title: config.title,
    description: config.description,
    params,
    annotations: {
      readOnlyHint: config.readOnly ?? false,
      destructiveHint: config.destructive ?? false,
    },
    origin: config.provenance.origin,
    sources: [...(config.provenance.sources ?? [])].sort(),
  };
}

function byteLength(result: ToolResult): number {
  return result.content.reduce((n, c) => n + Buffer.byteLength(c.text ?? "", "utf8"), 0);
}

/**
 * Wrap a handler with provenance injection and audit logging. Exported so the
 * behaviour can be tested without standing up a full MCP server.
 */
export function instrumentHandler<Shape extends ZodRawShape>(
  name: string,
  config: ToolConfig<Shape>,
  handler: (args: Record<string, unknown>) => Promise<ToolResult> | ToolResult,
): (rawArgs: unknown) => Promise<ToolResult> {
  // Only DECLARED parameters are ever auditable. When a tool has no input
  // schema the SDK hands the handler its internal `extra` object (transport
  // handles, session ids, abort signals); digesting or naming those would put
  // server internals in the audit trail and make the digest unstable.
  const declared = new Set(Object.keys(config.inputSchema ?? {}));

  return async (rawArgs: unknown): Promise<ToolResult> => {
    const args = (rawArgs ?? {}) as Record<string, unknown>;
    const auditable: Record<string, unknown> = {};
    for (const k of Object.keys(args)) if (declared.has(k)) auditable[k] = args[k];
    const started = Date.now();
    let result: ToolResult;
    let threw: string | undefined;
    try {
      result = await handler(args);
    } catch (err) {
      threw = err instanceof Error ? err.message : String(err);
      result = toErrorResult(err);
    }

    // Secure MCP control (c) — attach the provenance envelope.
    const stash = (result as ToolResult & { [PAYLOAD]?: StashedPayload })[PAYLOAD];
    if (stash && !result.isError) {
      const envelope = buildEnvelope({
        server: ctx?.serverName ?? "cveasy-mcp-server",
        serverVersion: ctx?.serverVersion ?? "0.0.0",
        tool: name,
        toolOrigin: config.provenance,
      });
      const enveloped =
        stash.payload !== null && typeof stash.payload === "object" && !Array.isArray(stash.payload)
          ? { ...(stash.payload as Record<string, unknown>), _provenance: envelope }
          : { data: stash.payload, _provenance: envelope };
      const body = JSON.stringify(enveloped, null, 2);
      result = {
        ...result,
        content: [{ type: "text", text: stash.summary ? `${stash.summary}\n\n${body}` : body }],
      };
    }

    // Secure MCP control (f) — one audit record per invocation.
    void ctx?.audit.record({
      ts: new Date(started).toISOString(),
      event: "tool_call",
      tool: name,
      argsDigest: digestArgs(auditable),
      argNames: Object.keys(auditable).sort(),
      durationMs: Date.now() - started,
      ok: !result.isError,
      resultBytes: byteLength(result),
      origin: config.provenance.origin,
      ...(threw ? { error: threw } : {}),
    });

    return result;
  };
}

/**
 * Register a tool with an automatic try/catch that converts thrown errors into
 * `isError` results, a provenance envelope on every JSON payload, and one audit
 * record per invocation.
 */
export function registerTool<Shape extends ZodRawShape>(
  server: McpServer,
  name: string,
  config: ToolConfig<Shape>,
  handler: (args: Record<string, unknown>) => Promise<ToolResult> | ToolResult,
): void {
  if (ctx) ctx.manifestEntries.push(manifestEntryFor(name, config));

  server.registerTool(
    name,
    {
      title: config.title,
      description: config.description,
      inputSchema: config.inputSchema,
      annotations: {
        title: config.title,
        readOnlyHint: config.readOnly ?? false,
        destructiveHint: config.destructive ?? false,
        openWorldHint: true,
      },
    },
    // The SDK passes (args, extra); we only need args. Cast is safe — the SDK has
    // already validated args against inputSchema before calling us.
    instrumentHandler(name, config, handler) as never,
  );
}

export const log = (...parts: unknown[]): void => {
  // stdout is the JSON-RPC channel for stdio transport — diagnostics MUST go to stderr.
  process.stderr.write(`[cveasy-mcp] ${parts.map((p) => (typeof p === "string" ? p : JSON.stringify(p))).join(" ")}\n`);
};

export const writeStderr = (line: string): void => {
  process.stderr.write(`${line}\n`);
};
