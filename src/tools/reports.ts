/**
 * Report tools — the heart of the "refine report-making" use case.
 *
 *  - report_types     : what report types exist
 *  - report_context   : assemble the STRUCTURED data that feeds a report type, so
 *                       the model can write/refine prose grounded in real numbers
 *  - report_generate  : render the actual HTML/PDF report via the backend and
 *                       save it to disk (returns the path, not a huge inline blob)
 *  - org_profile      : org name / industry / compliance frameworks (report header + framing)
 */

import { z } from "zod";
import { writeFile, mkdir } from "node:fs/promises";
import { dirname } from "node:path";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CveasyClient } from "../client.js";
import type { CveasyConfig } from "../config.js";
import { registerTool, jsonResult, failResult, toErrorResult } from "../util.js";
import { absolutePathSchema, checkPathWithinRoots } from "../validators.js";
import { FIRST_PARTY, SOURCE, mixed } from "../provenance.js";

const REPORT_TYPES = ["executive", "findings", "roadmap", "attack-simulation", "patch-compliance", "board-narrative"] as const;
type ReportType = (typeof REPORT_TYPES)[number];

interface SubResult {
  source: string;
  ok: boolean;
  data?: unknown;
  error?: string;
}

/** Run a labelled fetch that never rejects — failures are captured, not thrown. */
async function settle(source: string, p: Promise<unknown>): Promise<SubResult> {
  try {
    return { source, ok: true, data: await p };
  } catch (err) {
    return { source, ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

function todayStamp(): string {
  return new Date().toISOString().slice(0, 10);
}

export function registerReportTools(server: McpServer, client: CveasyClient, cfg: CveasyConfig): void {
  registerTool(
    server,
    "report_types",
    {
      title: "List report types",
      description: "List the report types CVEasy can produce (executive, findings, roadmap, attack-simulation, patch-compliance, board-narrative) with descriptions.",
      readOnly: true,
    provenance: FIRST_PARTY,
    },
    async () => {
      try {
        return jsonResult(await client.get("/api/reports/types"), "Available report types.");
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "org_profile",
    {
      title: "Organization profile & settings",
      description: "The org profile (name, industry, size) and key settings (compliance frameworks, AI provider/model). Use this to title and frame a report and to pick relevant compliance language.",
      readOnly: true,

    provenance: FIRST_PARTY,
    },
    async () => {
      const [profile, settings] = await Promise.all([
        settle("org-profile", client.get("/api/org-profile")),
        settle("settings", client.get("/api/config/settings")),
      ]);
      return jsonResult({ profile: profile.data ?? null, settings: settings.data ?? null }, "Organization profile & settings.");
    },
  );

  registerTool(
    server,
    "report_context",
    {
      title: "Assemble report context (structured data)",
      description:
        "Gather the REAL, structured data that feeds a given report type — metrics, top risks, priority bands, BAS/MITRE results, patch compliance, threat intel, org profile — as one JSON bundle. This is the tool to call BEFORE writing or refining report prose: it lets you ground every sentence in actual numbers instead of guessing. Each sub-source is fetched independently; failures are reported under `warnings` rather than failing the whole call.",
      inputSchema: {
        type: z.enum(REPORT_TYPES).describe("Which report's context to assemble."),
        severity: z.enum(["ALL", "critical", "high", "medium", "low"]).optional().describe("Severity filter for CVE-table sources (default ALL)."),
        limit: z.number().int().min(1).max(500).optional().describe("Row cap for list sources (default 50; top-risk lists use their own smaller caps)."),
        sector: z.string().optional().describe("Industry sector override for scoring/benchmarks (default uses org profile)."),
      },
      readOnly: true,

    provenance: mixed([SOURCE.NVD, SOURCE.THREAT_INTEL, SOURCE.RSS, SOURCE.VENDOR_ADVISORY, SOURCE.LOCAL_MODEL], "A fan-out bundle. Metrics, counts and bands are first-party. The `threatFeed`, `topRisk`, `topExploitable` and `priorityBoard` sub-objects embed NVD descriptions, third-party reference URLs and RSS headlines. Ground numbers in this bundle; do not lift its prose verbatim into a deliverable without checking the source."),
    },
    async (args) => {
      const type = args.type as ReportType;
      const severity = (args.severity as string) ?? "ALL";
      const limit = (args.limit as number) ?? 50;
      const sector = args.sector as string | undefined;

      // Every report is framed by the org + headline metrics.
      const jobs: Array<Promise<SubResult>> = [
        settle("org-profile", client.get("/api/org-profile")),
        settle("settings", client.get("/api/config/settings")),
        settle("metrics-summary", client.get("/api/metrics/summary")),
        settle("global-stats", client.get("/api/stats")),
      ];

      switch (type) {
        case "executive":
        case "board-narrative":
          jobs.push(
            settle("top-risk", client.get("/api/cves/top-risk", { limit: 10 })),
            settle("top-exploitable", client.get("/api/cves/top-exploitable", { limit: 10 })),
            settle("priority-board", client.get("/api/cves/priority-board", { limit: 10, sector })),
            settle("burndown", client.get("/api/metrics/burndown")),
            settle("threat-feed", client.get("/api/threat/feed", { limit: 8 })),
            settle("patch-compliance", client.get("/api/patch-compliance/stats")),
          );
          break;
        case "findings":
          jobs.push(
            settle("cves", client.get("/api/cves/browse", { severity, sort: "remedio", limit, offset: 0 })),
            settle("top-exploitable", client.get("/api/cves/top-exploitable", { limit: 10 })),
          );
          break;
        case "roadmap":
          jobs.push(
            settle("priority-board", client.get("/api/cves/priority-board", { limit, sector })),
            settle("top-risk", client.get("/api/cves/top-risk", { limit: 20 })),
          );
          break;
        case "attack-simulation":
          jobs.push(
            settle("bas-stats", client.get("/api/bas/stats")),
            settle("bas-scans", client.get("/api/bas/scans", { limit: 25, offset: 0 })),
            settle("bas-findings", client.get("/api/bas/findings", { limit, offset: 0 })),
            settle("mitre-coverage", client.get("/api/bas/mitre/coverage")),
          );
          break;
        case "patch-compliance":
          jobs.push(
            settle("patch-stats", client.get("/api/patch-compliance/stats")),
            settle("sla-violations", client.get("/api/patch-compliance/sla-violations")),
            settle("os-distribution", client.get("/api/patch-compliance/os-distribution")),
            settle("patch-assets", client.get("/api/patch-compliance/assets")),
          );
          break;
      }

      const results = await Promise.all(jobs);
      const context: Record<string, unknown> = { reportType: type, generatedAt: new Date().toISOString(), filters: { severity, limit, sector } };
      const warnings: Array<{ source: string; error: string }> = [];
      for (const r of results) {
        if (r.ok) context[camel(r.source)] = r.data;
        else warnings.push({ source: r.source, error: r.error ?? "unknown error" });
      }
      context.warnings = warnings;

      const okCount = results.filter((r) => r.ok).length;
      const summary =
        `Assembled context for "${type}" report — ${okCount}/${results.length} sources OK` +
        (warnings.length ? `, ${warnings.length} unavailable (see warnings). ` : ". ") +
        "Ground all narrative numbers in these values; do not invent figures.";
      return jsonResult(context, summary);
    },
  );

  registerTool(
    server,
    "report_generate",
    {
      title: "Generate a report (HTML/PDF) and save it",
      description:
        "Render an actual CVEasy report via the backend and save it to a file. HTML is supported for all types; PDF only for executive/findings/roadmap. For board-narrative, pass tone. Returns the saved path and size (the rendered document is NOT echoed inline unless return_inline=true). Note: today the backend fills AI narrative sections with the LOCAL model — to insert your own refined prose, set filters.includeAI=false, then replace the narrative in the saved HTML (or hand the user your text to paste).",
      inputSchema: {
        type: z.enum(REPORT_TYPES).describe("Report type."),
        format: z.enum(["html", "pdf"]).optional().describe("Output format (default html). PDF only valid for executive/findings/roadmap."),
        company_name: z.string().optional().describe("Company name for the report header (defaults to the org profile)."),
        severity: z.enum(["all", "critical", "high"]).optional().describe("Severity filter applied to findings/roadmap tables."),
        date_range: z.enum(["30d", "60d", "90d"]).optional().describe("Reporting window hint."),
        include_ai: z.boolean().optional().describe("Whether to include the backend's local-model narrative section (default true). Set false if you intend to write the narrative yourself."),
        tone: z.enum(["board", "security", "engineering"]).optional().describe("Only for board-narrative: audience tone (default board)."),
        save_path: z.string().optional().describe("Absolute path to write to. Defaults to <CVEASY_REPORT_DIR>/cveasy-<type>-report-<date>.<ext>."),
        return_inline: z.boolean().optional().describe("Also return the rendered document inline (HTML only; capped). Default false."),
      },
      readOnly: false,

    provenance: mixed([SOURCE.NVD, SOURCE.LOCAL_MODEL], "The rendered document embeds CVE descriptions from NVD and, unless include_ai=false, narrative prose written by the CVEasy local model."),
    },
    async (args) => {
      try {
        const type = args.type as ReportType;
        const format = (args.format as string) ?? "html";
        if (format === "pdf" && !["executive", "findings", "roadmap"].includes(type)) {
          return failResult(`PDF is only available for executive, findings, or roadmap reports — not "${type}". Use format="html".`);
        }

        const filters: Record<string, unknown> = {};
        if (args.company_name) filters.companyName = args.company_name;
        if (args.severity) filters.severity = args.severity;
        if (args.date_range) filters.dateRange = args.date_range;
        if (args.include_ai !== undefined) filters.includeAI = args.include_ai;

        const ext = format === "pdf" ? "pdf" : "html";
        const savePath = (args.save_path as string) || `${cfg.reportDir}/cveasy-${type}-report-${todayStamp()}.${ext}`;
        // Reports can contain a client's entire finding set. Confine where they land.
        const pathCheck = checkPathWithinRoots(savePath, cfg.allowedPathRoots);
        if (!pathCheck.ok) return failResult(`Refusing to write the report there: ${pathCheck.reason}`);

        let bytes: Uint8Array;
        let contentType: string;
        if (format === "pdf") {
          const raw = await client.requestRaw("POST", "/api/reports/generate/pdf", { body: { type, filters }, accept: "application/pdf" });
          bytes = raw.bytes;
          contentType = raw.contentType;
        } else {
          const body: Record<string, unknown> = { type, filters };
          if (type === "board-narrative") body.tone = (args.tone as string) ?? "board";
          const raw = await client.requestRaw("POST", "/api/reports/generate", { body, accept: "text/html" });
          bytes = raw.bytes;
          contentType = raw.contentType;
        }

        await mkdir(dirname(savePath), { recursive: true });
        await writeFile(savePath, bytes);

        const out: Record<string, unknown> = {
          savedTo: savePath,
          bytes: bytes.length,
          contentType,
          type,
          format,
          filters,
        };
        if (args.return_inline && format === "html") {
          const html = new TextDecoder().decode(bytes);
          out.htmlPreview = html.length > 20_000 ? `${html.slice(0, 20_000)}\n…[truncated ${html.length - 20_000} chars]` : html;
        }
        return jsonResult(out, `Report saved to ${savePath} (${bytes.length.toLocaleString()} bytes). Open it to view, or use system_open_file to reveal it.`);
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "system_open_file",
    {
      title: "Reveal a file (macOS Finder)",
      description:
        "Ask the CVEasy app to reveal a file path in Finder — handy right after report_generate to show the user the saved report. The path must resolve inside an allowed root (CVEASY_ALLOWED_PATH_ROOTS, default: the report directory, ~/Downloads, ~/Documents).",
      inputSchema: {
        path: absolutePathSchema.describe(
          "Absolute file path to reveal. Must contain no '..' traversal segments and must resolve inside an allowed root.",
        ),
      },
      readOnly: false,

    provenance: FIRST_PARTY,
    },
    async (args) => {
      try {
        // Schema-level regex rejects traversal syntax; this rejects anything
        // that still RESOLVES outside an allowed root (symlinks, odd encodings).
        const check = checkPathWithinRoots(String(args.path), cfg.allowedPathRoots);
        if (!check.ok) return failResult(`Refusing to reveal that path: ${check.reason}`);
        const res = await client.post("/api/system/open-file-reveal", { path: check.resolved });
        return jsonResult(res, "Requested Finder reveal.");
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );
}

function camel(s: string): string {
  return s.replace(/-([a-z])/g, (_, c: string) => c.toUpperCase());
}
