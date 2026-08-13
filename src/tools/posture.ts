/** Posture & metrics tools — the KPI/dashboard data that anchors every report. */

import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CveasyClient } from "../client.js";
import { registerTool, jsonResult, toErrorResult } from "../util.js";
import { FIRST_PARTY } from "../provenance.js";

export function registerPostureTools(server: McpServer, client: CveasyClient): void {
  registerTool(
    server,
    "posture_health",
    {
      title: "Health & connectivity",
      description:
        "Check that the CVEasy backend is reachable and report the AI engine, local AI runtime, and BASzy service status. Call this first if other tools fail.",
      readOnly: true,
    provenance: FIRST_PARTY,
    },
    async () => {
      try {
        const [health, status] = await Promise.all([
          client.get("/health"),
          client.get("/api/status").catch(() => null),
        ]);
        return jsonResult({ baseUrl: client.baseUrl, health, status }, "CVEasy backend is reachable.");
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "posture_stats",
    {
      title: "Global stats",
      description:
        "Top-level counts across the whole install: total CVEs tracked, assets in inventory, BAS scans run, etc. Good for a quick 'how big is this environment' read.",
      readOnly: true,

    provenance: FIRST_PARTY,
    },
    async () => {
      try {
        return jsonResult(await client.get("/api/stats"), "Global CVEasy statistics.");
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "posture_metrics_summary",
    {
      title: "Risk metrics summary",
      description:
        "The headline risk metrics used by executive/board reports: total/critical/high/medium/low counts, average TRIS score, SLA compliance rate, average time-to-remediate, and the priority-band distribution. This is the single best source of grounded numbers for narrative prose.",
      readOnly: true,

    provenance: FIRST_PARTY,
    },
    async () => {
      try {
        return jsonResult(await client.get("/api/metrics/summary"), "Risk metrics summary (use these exact numbers in narratives).");
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "posture_metrics_dashboard",
    {
      title: "Dashboard metrics",
      description: "The full dashboard metric bundle (KPIs, trends, band breakdowns) as shown on the CVEasy Command Center.",
      readOnly: true,

    provenance: FIRST_PARTY,
    },
    async () => {
      try {
        return jsonResult(await client.get("/api/metrics/dashboard"), "Dashboard metrics.");
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "posture_burndown",
    {
      title: "Remediation burndown",
      description: "Remediation burndown / velocity over time — how the open-vulnerability backlog is trending. Useful for 'are we getting better?' narrative claims.",
      readOnly: true,

    provenance: FIRST_PARTY,
    },
    async () => {
      try {
        return jsonResult(await client.get("/api/metrics/burndown"), "Remediation burndown / velocity.");
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "posture_compliance",
    {
      title: "Compliance coverage by framework",
      description: "Control coverage for a named compliance framework (e.g. 'pci-dss', 'hipaa', 'nist-csf', 'soc2'). Returns affected controls and coverage rates.",
      inputSchema: {
        framework: z.string().describe("Framework slug, e.g. 'pci-dss', 'hipaa', 'nist-csf', 'soc2', 'iso27001'."),
      },
      readOnly: true,

    provenance: FIRST_PARTY,
    },
    async (args) => {
      try {
        const framework = String(args.framework);
        return jsonResult(await client.get(`/api/metrics/compliance/${encodeURIComponent(framework)}`), `Compliance coverage: ${framework}`);
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );
}
