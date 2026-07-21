#!/usr/bin/env bun
/**
 * CVEasy AI — Model Context Protocol server (stdio).
 *
 * Exposes the live CVEasy backend (scans, findings, CVEs, threat intel, metrics)
 * to MCP clients (Claude Desktop, Claude Code, …) as tools, resources, and
 * report-writing prompts — so an LLM can query real posture and draft/refine
 * reports grounded in actual data.
 *
 * Transport: stdio. stdout is the JSON-RPC channel; ALL logging goes to stderr.
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

import { loadConfig, SERVER_NAME, SERVER_VERSION } from "./config.js";
import { CveasyClient } from "./client.js";
import { log } from "./util.js";

import { registerPostureTools } from "./tools/posture.js";
import { registerCveTools } from "./tools/cves.js";
import { registerTrisTools } from "./tools/tris.js";
import { registerInventoryTools } from "./tools/inventory.js";
import { registerFindingsTools } from "./tools/findings.js";
import { registerScanTools } from "./tools/scans.js";
import { registerThreatTools } from "./tools/threat.js";
import { registerReportTools } from "./tools/reports.js";
import { registerRenderTools } from "./tools/render.js";
import { registerWriteTools } from "./tools/writes.js";
import { registerResources } from "./resources.js";
import { registerPrompts } from "./prompts.js";

async function main(): Promise<void> {
  const cfg = loadConfig();
  const client = new CveasyClient(cfg);

  const server = new McpServer(
    { name: SERVER_NAME, version: SERVER_VERSION },
    {
      capabilities: { tools: {}, resources: {}, prompts: {} },
      instructions:
        "Tools and prompts to query a live CVEasy AI install and draft/refine security reports. " +
        "For any report work, call `report_context` (or the specific posture_*/cve_*/bas_* tools) FIRST and ground every number in the returned data — do not invent figures. " +
        "Use the report-writing prompts (refine_executive_summary, draft_board_narrative, write_remediation_roadmap, attack_sim_writeup, patch_compliance_brief, critique_report) as starting points. " +
        "To produce a polished deliverable: pull data with `report_context`, write the prose, then call `report_render` with structured sections to lay it out as print-ready HTML (the user prints to PDF). " +
        "`report_template_guide` shows the recommended structure per type. `report_generate` is the alternative path that renders the backend's own template (with the local-model narrative).",
    },
  );

  // Read tools (always on)
  registerPostureTools(server, client);
  registerCveTools(server, client);
  registerTrisTools(server, client);
  registerInventoryTools(server, client);
  registerFindingsTools(server, client);
  registerScanTools(server, client);
  registerThreatTools(server, client);
  registerReportTools(server, client, cfg);
  registerRenderTools(server, cfg);

  // Mutating tools (gated by CVEASY_ALLOW_WRITES / CVEASY_ALLOW_SCANS)
  registerWriteTools(server, client, cfg);

  registerResources(server, client);
  registerPrompts(server);

  // Startup banner + connectivity probe — stderr only.
  log(`${SERVER_NAME} v${SERVER_VERSION} → backend ${cfg.baseUrl}`);
  log(`writes=${cfg.allowWrites ? "on" : "off"} scans=${cfg.allowScans ? "on" : "off"} reportDir=${cfg.reportDir}`);
  const ping = await client.ping();
  log(ping.ok ? `backend reachable (${ping.detail})` : `WARNING: backend NOT reachable — ${ping.detail}. Tools will return errors until the CVEasy AI app is running.`);

  const transport = new StdioServerTransport();
  await server.connect(transport);
  log("connected over stdio; awaiting MCP client requests.");
}

main().catch((err) => {
  log(`fatal: ${err instanceof Error ? err.stack || err.message : String(err)}`);
  process.exit(1);
});
