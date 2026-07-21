/** CVE tools — search, detail, prioritized lists, attack chains, remediation. */

import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CveasyClient } from "../client.js";
import { registerTool, jsonResult, toErrorResult } from "../util.js";

const SEVERITIES = ["ALL", "critical", "high", "medium", "low"] as const;

// The backend's browse/top-risk endpoints sort by the TRIS risk score under the
// wire key "remedio". Map the user-facing "tris" sort onto that wire value.
function toWireSort(sort: unknown): string {
  const s = (sort as string) || "tris";
  return s === "tris" ? "remedio" : s;
}

export function registerCveTools(server: McpServer, client: CveasyClient): void {
  registerTool(
    server,
    "cve_search",
    {
      title: "Search / browse CVEs",
      description:
        "Search and filter the tracked CVE catalog. Supports keyword/product search, severity filter, and sorting by TRIS risk, EPSS, CVSS, or publish date. Returns enriched records (CVSS, EPSS, KEV, TRIS score, exploit signals).",
      inputSchema: {
        q: z.string().optional().describe("Keyword, product name, CVE-ID, or GHSA-ID. Omit to browse all."),
        severity: z.enum(SEVERITIES).optional().describe("Severity filter (default ALL)."),
        sort: z
          .enum(["tris", "epss", "cvss", "published"])
          .optional()
          .describe("Sort order (default tris — highest risk first)."),
        limit: z.number().int().min(1).max(500).optional().describe("Max results (default 50)."),
        offset: z.number().int().min(0).optional().describe("Pagination offset."),
      },
      readOnly: true,
    },
    async (args) => {
      try {
        const data = await client.get("/api/cves/browse", {
          q: args.q,
          severity: args.severity ?? "ALL",
          sort: toWireSort(args.sort),
          limit: args.limit ?? 50,
          offset: args.offset ?? 0,
        });
        return jsonResult(data);
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "cve_get",
    {
      title: "Get CVE detail",
      description:
        "Full enriched detail for one CVE: description, CVSS vector, EPSS, CISA KEV status, TRIS score, exploit signals (public PoC, ransomware, wormable), affected products, and the stored remediation text.",
      inputSchema: { id: z.string().describe("CVE ID, e.g. CVE-2024-3094.") },
      readOnly: true,
    },
    async (args) => {
      try {
        const id = String(args.id).trim();
        return jsonResult(await client.get(`/api/cves/${encodeURIComponent(id)}`), `CVE detail: ${id}`);
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "cve_top_risk",
    {
      title: "Top-risk CVEs",
      description: "The highest-risk CVEs by TRIS score. These are the 'fix-first' items that belong at the top of executive and roadmap reports.",
      inputSchema: { limit: z.number().int().min(1).max(100).optional().describe("How many (default 10).") },
      readOnly: true,
    },
    async (args) => {
      try {
        return jsonResult(await client.get("/api/cves/top-risk", { limit: args.limit ?? 10 }), "Top-risk CVEs (by TRIS).");
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "cve_top_exploitable",
    {
      title: "Top-exploitable CVEs",
      description: "CVEs most likely to be exploited — ranked by EPSS plus KEV/PoC/ransomware signals. Use for the 'imminent threat' framing in reports.",
      inputSchema: { limit: z.number().int().min(1).max(100).optional().describe("How many (default 10).") },
      readOnly: true,
    },
    async (args) => {
      try {
        return jsonResult(await client.get("/api/cves/top-exploitable", { limit: args.limit ?? 10 }), "Top-exploitable CVEs.");
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "cve_priority_board",
    {
      title: "Priority board (P0–P3)",
      description: "CVEs grouped into priority bands (P0/P1/P2/P3) with SLA targets — the structure behind the Remediation Roadmap report.",
      inputSchema: {
        limit: z.number().int().min(1).max(200).optional().describe("Items per band (default 20)."),
        sector: z.string().optional().describe("Industry sector to weight scoring (default uses org profile)."),
      },
      readOnly: true,
    },
    async (args) => {
      try {
        return jsonResult(await client.get("/api/cves/priority-board", { limit: args.limit ?? 20, sector: args.sector }), "Priority board (P0–P3 bands).");
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "cve_recent",
    {
      title: "Recent CVEs",
      description: "The most recently published / ingested CVEs. Useful for 'what's new this period' report sections.",
      readOnly: true,
    },
    async () => {
      try {
        return jsonResult(await client.get("/api/cves/recent"), "Recently published CVEs.");
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "cve_attack_chain",
    {
      title: "CVE attack chain",
      description: "The attack chain (kill-chain steps and optional narrative) for a CVE — how an attacker would exploit it end to end. Great for the technical detail in attack-simulation writeups.",
      inputSchema: {
        id: z.string().describe("CVE ID."),
        refresh: z.boolean().optional().describe("Force-rebuild the chain instead of using the cached one."),
      },
      readOnly: true,
    },
    async (args) => {
      try {
        const id = String(args.id).trim();
        return jsonResult(await client.get(`/api/cves/${encodeURIComponent(id)}/attack-chain`, { refresh: args.refresh ? "true" : undefined }), `Attack chain: ${id}`);
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "cve_remediation",
    {
      title: "Generate/fetch remediation guidance",
      description:
        "Return remediation guidance for a CVE (generated by the local CVEasy model and cached). Use it as a starting point you can then refine. Set force=true to regenerate.",
      inputSchema: {
        id: z.string().describe("CVE ID."),
        mode: z.enum(["fast", "balanced", "quality"]).optional().describe("Generation quality/speed tradeoff (default fast)."),
        force: z.boolean().optional().describe("Regenerate even if a cached version exists."),
      },
      readOnly: false,
    },
    async (args) => {
      try {
        const id = String(args.id).trim();
        const data = await client.post(`/api/cves/${encodeURIComponent(id)}/remediate`, undefined, {
          mode: args.mode ?? "fast",
          force: args.force ? "1" : undefined,
        });
        return jsonResult(data, `Remediation for ${id}`);
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );
}
