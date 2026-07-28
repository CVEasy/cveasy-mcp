/** Inventory / asset tools — the environment side of a report (what's at risk). */

import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CveasyClient } from "../client.js";
import { registerTool, jsonResult, toErrorResult } from "../util.js";
import { FIRST_PARTY, SOURCE, mixed } from "../provenance.js";

export function registerInventoryTools(server: McpServer, client: CveasyClient): void {
  registerTool(
    server,
    "inventory_list",
    {
      title: "List inventory assets",
      description:
        "List canonical assets (hosts/devices) with criticality, OS, tags and risk. Filter by free-text search and sort by criticality or risk. Use to describe the affected estate in a report.",
      inputSchema: {
        search: z.string().optional().describe("Free-text match on hostname/IP/OS."),
        sort: z.enum(["criticality", "risk", "hostname", "last_seen"]).optional().describe("Sort order (default criticality)."),
        limit: z.number().int().min(1).max(500).optional().describe("Max results (default 50)."),
        offset: z.number().int().min(0).optional(),
      },
      readOnly: true,
    provenance: FIRST_PARTY,
    },
    async (args) => {
      try {
        return jsonResult(
          await client.get("/api/inventory", {
            search: args.search,
            sort: args.sort ?? "criticality",
            limit: args.limit ?? 50,
            offset: args.offset ?? 0,
          }),
        );
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "inventory_stats",
    {
      title: "Inventory statistics",
      description: "Counts of assets by criticality and scan coverage (total/critical/high/medium/low/unscanned).",
      readOnly: true,

    provenance: FIRST_PARTY,
    },
    async () => {
      try {
        return jsonResult(await client.get("/api/inventory/stats"), "Inventory statistics.");
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "inventory_get",
    {
      title: "Get asset detail",
      description: "Full detail for one asset including its CVEs, criticality, tags and scan history.",
      inputSchema: { id: z.string().describe("Asset id (numeric id or fingerprint hash).") },
      readOnly: true,

    provenance: mixed([SOURCE.NVD], "Asset facts are first-party (your own scan data). The attached CVE records carry NVD-authored descriptions."),
    },
    async (args) => {
      try {
        const id = String(args.id).trim();
        const [asset, cves] = await Promise.all([
          client.get(`/api/inventory/${encodeURIComponent(id)}`),
          client.get(`/api/inventory/${encodeURIComponent(id)}/cves`).catch(() => null),
        ]);
        return jsonResult({ asset, cves }, `Asset detail: ${id}`);
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "inventory_affected_by_cve",
    {
      title: "Assets affected by a CVE",
      description: "List the assets in inventory affected by a given CVE (hostname, IP, CVSS, status). Use to quantify blast radius in a report.",
      inputSchema: { cveId: z.string().describe("CVE ID.") },
      readOnly: true,

    provenance: FIRST_PARTY,
    },
    async (args) => {
      try {
        const cveId = String(args.cveId).trim();
        return jsonResult(await client.get(`/api/assets/affected/${encodeURIComponent(cveId)}`), `Assets affected by ${cveId}`);
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "inventory_asset_stats",
    {
      title: "Asset scanner stats",
      description: "Asset-side scanner statistics (total assets/hosts, critical count, discovery rate) from imported scans.",
      readOnly: true,

    provenance: FIRST_PARTY,
    },
    async () => {
      try {
        return jsonResult(await client.get("/api/assets/stats"), "Asset/scanner statistics.");
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );
}
