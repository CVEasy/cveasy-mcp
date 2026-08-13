/**
 * MCP resources — read-only, addressable snapshots of live CVEasy state.
 * Clients that surface resources (e.g. an "attach context" UI) can pull these
 * directly; they mirror the most report-relevant tool data.
 */

import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CveasyClient } from "./client.js";

function jsonContents(uri: URL, data: unknown) {
  return { contents: [{ uri: uri.href, mimeType: "application/json", text: JSON.stringify(data, null, 2) }] };
}

export function registerResources(server: McpServer, client: CveasyClient): void {
  server.registerResource(
    "report-types",
    "cveasy://reports/types",
    { title: "CVEasy report types", description: "The report types CVEasy can generate.", mimeType: "application/json" },
    async (uri) => jsonContents(uri, await client.get("/api/reports/types")),
  );

  server.registerResource(
    "metrics-summary",
    "cveasy://metrics/summary",
    { title: "Risk metrics summary", description: "Live headline risk metrics + band distribution.", mimeType: "application/json" },
    async (uri) => jsonContents(uri, await client.get("/api/metrics/summary")),
  );

  server.registerResource(
    "posture-status",
    "cveasy://posture/status",
    { title: "CVEasy status", description: "Backend, AI engine, local AI runtime and BASzy service status.", mimeType: "application/json" },
    async (uri) => jsonContents(uri, await client.get("/api/status")),
  );

  server.registerResource(
    "org-profile",
    "cveasy://org/profile",
    { title: "Organization profile", description: "Org name/industry/size used to frame reports.", mimeType: "application/json" },
    async (uri) => jsonContents(uri, await client.get("/api/org-profile")),
  );

  server.registerResource(
    "threat-feed",
    "cveasy://threat/feed",
    { title: "Threat intel feed", description: "Top-exploitable, recent KEV, briefings, IoC stats, headlines.", mimeType: "application/json" },
    async (uri) => jsonContents(uri, await client.get("/api/threat/feed", { limit: 8 })),
  );
}
