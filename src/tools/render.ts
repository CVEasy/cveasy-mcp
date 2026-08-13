/**
 * report_render — render an author-supplied report into polished, print-ready HTML.
 *
 * The division of labour: `report_context` fetches the data, the model writes the
 * prose and structures it, then `report_render` lays it out using the shared
 * design system and saves the file. This tool performs NO network calls — it
 * renders exactly what it's given, deterministically.
 */

import { z } from "zod";
import { writeFile, mkdir } from "node:fs/promises";
import { dirname } from "node:path";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CveasyConfig } from "../config.js";
import { checkPathWithinRoots } from "../validators.js";
import { registerTool, jsonResult, failResult } from "../util.js";
import { renderReport, type ReportModel, type Section, type Kpi } from "../template/render.js";
import { FIRST_PARTY } from "../provenance.js";

const RENDER_TYPES = ["executive", "board", "roadmap", "attack-simulation", "patch-compliance", "findings", "engagement", "custom"] as const;

const kpiSchema = z.object({
  label: z.string(),
  value: z.string(),
  sub: z.string().optional(),
  tone: z.enum(["neutral", "good", "warn", "bad"]).optional().describe("Colours the value: good=green, warn=amber, bad=red."),
});

const tableSchema = z.object({
  columns: z.array(z.string()),
  rows: z.array(z.array(z.union([z.string(), z.number()]))),
  badgeColumns: z.array(z.number().int()).optional().describe("Column indexes to render as severity/band badges (critical/high/medium/low/info, P0–P3, CONFIRMED_EXPLOITABLE)."),
  monoColumns: z.array(z.number().int()).optional().describe("Column indexes to render in monospace (CVE IDs, hostnames)."),
});

const sectionSchema = z.object({
  heading: z.string().optional(),
  body: z.string().optional().describe("Markdown prose (paragraphs, **bold**, *italic*, `code`, lists, [links](https://…))."),
  bullets: z.array(z.string()).optional(),
  table: tableSchema.optional(),
  kpis: z.array(kpiSchema).optional(),
  callout: z.object({ kind: z.enum(["info", "critical", "warning", "success"]), text: z.string() }).optional(),
  emphasis: z.boolean().optional().describe("Render body in the highlighted 'narrative' style — use for the AI-written executive/board narrative."),
});

function todayStamp(): string {
  return new Date().toISOString().slice(0, 10);
}

export function registerRenderTools(server: McpServer, cfg: CveasyConfig): void {
  registerTool(
    server,
    "report_render",
    {
      title: "Render an authored report → HTML (print-ready)",
      description:
        "Lay out a report you have ALREADY written into a polished, branded HTML document and save it to disk. Pull data with report_context first, write the prose, then pass it here as `sections`. " +
        "The output is print-perfect — the user opens it and chooses Print → Save as PDF for a PDF. " +
        "Tips: put headline numbers in top-level `kpis`; mark the narrative section with emphasis:true; for finding/host tables, set table.badgeColumns on the severity column and monoColumns on CVE/host columns. This tool makes no network calls and renders exactly what you give it.",
      inputSchema: {
        type: z.enum(RENDER_TYPES).describe("Selects default title/subtitle/accent colour."),
        title: z.string().optional().describe("Override the report title."),
        subtitle: z.string().optional(),
        company_name: z.string().optional().describe("Organization name for the header/footer (default 'Your Organization')."),
        date: z.string().optional().describe("Report date (default today)."),
        classification: z.string().optional().describe("e.g. 'Confidential', 'TLP:AMBER'."),
        prepared_by: z.string().optional(),
        accent_color: z.string().optional().describe("Hex like #2563eb to override the type's accent."),
        logo_data_uri: z.string().optional().describe("A data: URI for a logo (kept self-contained/offline)."),
        kpis: z.array(kpiSchema).optional().describe("Top KPI band — the 3–5 headline metrics."),
        sections: z.array(sectionSchema).min(1).describe("Ordered report body. Each section may have a heading, markdown body, bullets, a table, its own KPIs, and a callout."),
        footer_note: z.string().optional(),
        save_path: z.string().optional().describe("Absolute path. Default <CVEASY_REPORT_DIR>/cveasy-<type>-report-<date>.html."),
        return_inline: z.boolean().optional().describe("Also return the HTML inline (capped). Default false."),
      },
      readOnly: false,
      openWorld: false,
    provenance: FIRST_PARTY,
    },
    async (args) => {
      try {
        const type = args.type as ReportModel["type"];
        const sections = (args.sections as Section[] | undefined) ?? [];
        if (!sections.length) return failResult("`sections` must contain at least one section.");

        const model: ReportModel = {
          type,
          title: args.title as string | undefined,
          subtitle: args.subtitle as string | undefined,
          companyName: (args.company_name as string) || "Your Organization",
          date: (args.date as string) || todayStamp(),
          classification: args.classification as string | undefined,
          preparedBy: args.prepared_by as string | undefined,
          accentColor: args.accent_color as string | undefined,
          logoDataUri: args.logo_data_uri as string | undefined,
          kpis: args.kpis as Kpi[] | undefined,
          sections,
          footerNote: args.footer_note as string | undefined,
        };

        const html = renderReport(model);
        const savePath = (args.save_path as string) || `${cfg.reportDir}/cveasy-${type}-report-${todayStamp()}.html`;
        // Rendered deliverables carry client findings. Confine where they land.
        const pathCheck = checkPathWithinRoots(savePath, cfg.allowedPathRoots);
        if (!pathCheck.ok) return failResult(`Refusing to write the report there: ${pathCheck.reason}`);
        await mkdir(dirname(savePath), { recursive: true });
        await writeFile(savePath, html, "utf8");

        const tableCount = sections.filter((s) => s.table).length;
        const out: Record<string, unknown> = {
          savedTo: savePath,
          bytes: Buffer.byteLength(html, "utf8"),
          type,
          sections: sections.length,
          tables: tableCount,
          kpis: (model.kpis ?? []).length,
        };
        if (args.return_inline) out.html = html.length > 24_000 ? `${html.slice(0, 24_000)}\n…[truncated]` : html;
        return jsonResult(
          out,
          `Rendered ${type} report → ${savePath} (${out.bytes} bytes, ${sections.length} sections). Open it and Print → Save as PDF for a PDF, or use system_open_file to reveal it.`,
        );
      } catch (err) {
        return failResult(`Render failed: ${err instanceof Error ? err.message : String(err)}`);
      }
    },
  );

  // Quick reference so the model can discover the expected structure per type.
  registerTool(
    server,
    "report_template_guide",
    {
      title: "Report template structure guide",
      description: "Return the recommended section skeleton for each report type — the headings/tables/KPIs report_render expects. Call this if unsure how to structure a report before writing it.",
      readOnly: true,
      openWorld: false,
      inputSchema: { type: z.enum(RENDER_TYPES).optional().describe("Limit to one type; omit for all.") },
    provenance: FIRST_PARTY,
    },
    async (args) => {
      const wanted = args.type as string | undefined;
      const entries = Object.entries(TEMPLATE_GUIDE).filter(([k]) => !wanted || k === wanted);
      return jsonResult(Object.fromEntries(entries), "Recommended report structures for report_render.");
    },
  );
}

const TEMPLATE_GUIDE: Record<string, unknown> = {
  executive: {
    kpis: ["Total CVEs", "Critical", "SLA compliance", "Avg MTTR (days)"],
    sections: [
      { heading: "Executive Summary", emphasis: true, body: "3 short paragraphs: posture, what matters most, the ask." },
      { heading: "Top Risks", table: { columns: ["CVE", "Title", "Severity", "CVSS", "TRIS", "Exploit"], badgeColumns: [2], monoColumns: [0] } },
      { heading: "Priority Distribution", table: { columns: ["Band", "Count", "% Portfolio", "Avg days to remediate"], badgeColumns: [0] } },
      { heading: "Recommended Actions", bullets: ["action — owner-type — timeframe"] },
    ],
  },
  board: {
    kpis: ["Critical exposure", "Trend vs last period", "SLA compliance", "Confirmed exploitable"],
    sections: [
      { heading: "Where We Stand", emphasis: true, body: "Situation → Complication → Resolution, plain business language." },
      { heading: "Risks That Could Become Incidents", bullets: ["risk in business terms + likely impact"] },
      { heading: "Industry Benchmarking", table: { columns: ["Metric", "Us", "Sector avg"] } },
      { heading: "Decisions Requested", bullets: ["the 1–2 decisions you need from the board"] },
    ],
  },
  roadmap: {
    kpis: ["P0 items", "P1 items", "Open total", "Burndown velocity"],
    sections: [
      { heading: "Now (0–30d)", table: { columns: ["CVE", "Why now", "Owner", "SLA", "Risk cleared"], badgeColumns: [], monoColumns: [0] } },
      { heading: "Next (30–60d)", table: { columns: ["CVE", "Why", "Owner", "SLA"], monoColumns: [0] } },
      { heading: "Later (60–90d)", table: { columns: ["CVE", "Why", "Owner", "SLA"], monoColumns: [0] } },
      { heading: "Sequencing Rationale", body: "Why this order — exploited-in-the-wild first, then blast radius, then SLA pressure." },
    ],
  },
  "attack-simulation": {
    kpis: ["Scans", "Findings", "Confirmed exploitable", "MITRE coverage %"],
    sections: [
      { heading: "What We Tested", body: "Targets, scope, auth level, MITRE tactics exercised." },
      { heading: "What We Proved", table: { columns: ["Finding", "Severity", "CVE", "Evidence", "Verdict"], badgeColumns: [1, 4], monoColumns: [2] } },
      { heading: "Attack Path & Impact", emphasis: true, body: "The realistic chain an adversary could follow and the business consequence." },
      { heading: "Fix & Detect", table: { columns: ["Finding", "Remediation", "Detection"] } },
    ],
  },
  "patch-compliance": {
    kpis: ["Compliance rate", "SLA violations", "Assets", "Avg patch age (days)"],
    sections: [
      { heading: "Posture & Trend", body: "Overall compliance rate and whether it's improving." },
      { heading: "Worst SLA Violations", table: { columns: ["Host", "CVE", "Days overdue", "Severity"], badgeColumns: [3], monoColumns: [0, 1] } },
      { heading: "Top Vulnerable Hosts", table: { columns: ["Host", "OS", "Missing patches", "Priority"], badgeColumns: [3], monoColumns: [0] } },
      { heading: "Actions to Lift Compliance", bullets: ["action tied to a number in the data"] },
    ],
  },
  findings: {
    sections: [{ heading: "Findings", table: { columns: ["CVE", "Title", "Severity", "CVSS", "EPSS", "KEV", "TRIS"], badgeColumns: [2], monoColumns: [0] } }],
  },
  engagement: {
    note: "A customer-deliverable engagement briefing. Set top-level kpis for the headline metrics. Use tris_snapshot for the priority table (band column → badgeColumns) and detection coverage values.",
    kpis: ["CVEs scored", "ACT band", "Detection coverage", "Confirmed exploitable"],
    sections: [
      { heading: "Executive Summary", emphasis: true, body: "Exactly 3 sentences: the posture, the single thing that matters most, the ask. Impersonal senior-analyst voice." },
      { heading: "TRIS Priority Snapshot", table: { columns: ["CVE", "Title", "CVSS", "EPSS", "KEV", "TRIS", "Band"], badgeColumns: [6], monoColumns: [0] } },
      { heading: "Detection Coverage", table: { columns: ["Technique / CVE", "Data source", "Correlation", "Coverage"], badgeColumns: [3], monoColumns: [0] } },
      { heading: "Senior Analyst Notes", bullets: ["each note ends in an objective Recommendation naming real controls/tools"] },
      { heading: "Remediation Roadmap", table: { columns: ["Horizon", "Action", "Owner-type", "Risk cleared"] }, body: "Quick (0–30d) / Mid (30–90d) / Strategic (90d+)." },
      { heading: "References", bullets: ["KEV / vendor advisory / EPSS / AbuseIPDB sources for every actively-exploited claim"] },
    ],
  },
};
