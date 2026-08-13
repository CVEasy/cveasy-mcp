/** BAS scan tools (read) — attack simulations, progress, and MITRE coverage. */

import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CveasyClient } from "../client.js";
import { registerTool, jsonResult, toErrorResult } from "../util.js";
import { FIRST_PARTY, SOURCE, thirdParty } from "../provenance.js";

export function registerScanTools(server: McpServer, client: CveasyClient): void {
  registerTool(
    server,
    "bas_scans_list",
    {
      title: "List BAS scans",
      description: "List breach & attack-simulation scans (target, status, progress, finding count, timestamps).",
      inputSchema: {
        limit: z.number().int().min(1).max(200).optional().describe("Max scans (default 50)."),
        offset: z.number().int().min(0).optional(),
      },
      readOnly: true,
    provenance: FIRST_PARTY,
    },
    async (args) => {
      try {
        return jsonResult(await client.get("/api/bas/scans", { limit: args.limit ?? 50, offset: args.offset ?? 0 }));
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "bas_scan_get",
    {
      title: "Get BAS scan status",
      description: "Status and progress of a single scan (running/completed/failed, progress %, finding count). Poll this to watch a scan started via bas_scan_start.",
      inputSchema: { id: z.string().describe("Scan id.") },
      readOnly: true,

    provenance: FIRST_PARTY,
    },
    async (args) => {
      try {
        const id = String(args.id).trim();
        return jsonResult(await client.get(`/api/bas/scans/${encodeURIComponent(id)}`), `Scan ${id}`);
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "bas_scan_findings",
    {
      title: "Get findings for a scan",
      description: "All findings produced by a specific BAS scan.",
      inputSchema: {
        id: z.string().describe("Scan id."),
        limit: z.number().int().min(1).max(1000).optional().describe("Max findings (default 500)."),
        offset: z.number().int().min(0).optional(),
      },
      readOnly: true,

    provenance: thirdParty([SOURCE.BAS_EVIDENCE], "Findings carry evidence and payloads captured from scanned hosts, which is attacker-influenceable content."),
    },
    async (args) => {
      try {
        const id = String(args.id).trim();
        return jsonResult(
          await client.get(`/api/bas/scans/${encodeURIComponent(id)}/findings`, { limit: args.limit ?? 500, offset: args.offset ?? 0 }),
          `Findings for scan ${id}`,
        );
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "bas_stats",
    {
      title: "BAS statistics",
      description: "Aggregate BAS stats: scans run, total findings, severity breakdown, linked-CVE count.",
      readOnly: true,

    provenance: FIRST_PARTY,
    },
    async () => {
      try {
        return jsonResult(await client.get("/api/bas/stats"), "BAS statistics.");
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "bas_mitre_coverage",
    {
      title: "MITRE ATT&CK coverage",
      description: "MITRE ATT&CK coverage matrix derived from BAS runs — tactics/techniques tested and where findings landed. The backbone of the attack-simulation report.",
      readOnly: true,

    provenance: FIRST_PARTY,
    },
    async () => {
      try {
        return jsonResult(await client.get("/api/bas/mitre/coverage"), "MITRE ATT&CK coverage.");
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );
}
