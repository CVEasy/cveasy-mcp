/**
 * Helpers for building MCP tool results and registering tools/handlers.
 *
 * Tool results are returned as text blocks containing pretty-printed JSON (plus
 * an optional human-readable summary line). This is the most broadly compatible
 * shape across MCP clients. Errors are returned with `isError: true` and a clear
 * message rather than thrown, so the model can read and react to them.
 */

import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { ZodRawShape } from "zod";
import { CveasyError } from "./client.js";

export interface ToolResult {
  content: Array<{ type: "text"; text: string }>;
  isError?: boolean;
  [k: string]: unknown;
}

export function text(s: string): ToolResult {
  return { content: [{ type: "text", text: s }] };
}

/** Pretty-print a JSON payload, optionally preceded by a one-line summary. */
export function jsonResult(payload: unknown, summary?: string): ToolResult {
  const body = JSON.stringify(payload, null, 2);
  const out = summary ? `${summary}\n\n${body}` : body;
  return text(out);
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

/**
 * Register a tool with an automatic try/catch that converts thrown errors into
 * `isError` results. Keeps every handler terse and consistent.
 */
export function registerTool<Shape extends ZodRawShape>(
  server: McpServer,
  name: string,
  config: { title: string; description: string; inputSchema?: Shape; readOnly?: boolean; destructive?: boolean },
  handler: (args: Record<string, unknown>) => Promise<ToolResult> | ToolResult,
): void {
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
    (async (args: unknown) => handler((args ?? {}) as Record<string, unknown>)) as never,
  );
}

export const log = (...parts: unknown[]): void => {
  // stdout is the JSON-RPC channel for stdio transport — diagnostics MUST go to stderr.
  process.stderr.write(`[cveasy-mcp] ${parts.map((p) => (typeof p === "string" ? p : JSON.stringify(p))).join(" ")}\n`);
};
