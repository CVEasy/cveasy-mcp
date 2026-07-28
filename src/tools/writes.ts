/**
 * Mutating tools — triage, risk acceptance, business context, enrichment, and
 * BAS scan actions. Centralised here so they can be gated as a group:
 *   - CVEASY_ALLOW_WRITES=0  hides everything in this file
 *   - CVEASY_ALLOW_SCANS=0   hides only the BAS scan-launching tools
 *
 * When RBAC is enabled on the backend these require an operator session token
 * (set CVEASY_SESSION_TOKEN). With RBAC off (the local default) they work as-is.
 */

import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CveasyClient } from "../client.js";
import type { CveasyConfig } from "../config.js";
import { registerTool, jsonResult, toErrorResult, failResult } from "../util.js";
import { targetSchema } from "../validators.js";
import { FIRST_PARTY } from "../provenance.js";

const AUTH_LEVELS = ["low_impact", "medium_impact", "high_impact"] as const;
const TRIAGE_STATES = ["new", "triaged", "assigned", "mitigating", "resolved", "dismissed"] as const;

export function registerWriteTools(server: McpServer, client: CveasyClient, cfg: CveasyConfig): void {
  if (!cfg.allowWrites) return;

  // ── Triage ────────────────────────────────────────────────────────────────
  registerTool(
    server,
    "triage_create",
    {
      title: "Add a CVE to triage",
      description: "Add a CVE to the triage queue (idempotent — returns the existing item if already present). Severity/title are derived from the CVE itself.",
      inputSchema: {
        cveId: z.string().describe("CVE ID (CVE-YYYY-NNNN...)."),
        priorityOverride: z.string().optional().describe("Optional priority band override, e.g. P0/P1/P2/P3."),
        assignee: z.string().optional().describe("Owner to assign."),
        notes: z.string().optional(),
      },
      destructive: false,
    provenance: FIRST_PARTY,
    },
    async (args) => {
      try {
        return jsonResult(
          await client.post("/api/triage", {
            cveId: String(args.cveId),
            priorityOverride: args.priorityOverride,
            assignee: args.assignee,
            notes: args.notes,
          }),
          `Triage item for ${String(args.cveId)} created/ensured.`,
        );
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "triage_update",
    {
      title: "Update a triage item",
      description: "Update a triage item's workflow state, assignee, due date, or notes.",
      inputSchema: {
        id: z.number().int().describe("Numeric triage item id (from triage_list)."),
        state: z.enum(TRIAGE_STATES).optional().describe("Workflow state."),
        priorityOverride: z.string().optional(),
        assignee: z.string().optional(),
        dueDate: z.string().optional().describe("Due date (ISO date/datetime)."),
        notes: z.string().optional(),
        dismissedReason: z.string().optional().describe("Required-ish when state=dismissed: why it's being dismissed."),
      },
      destructive: true,

    provenance: FIRST_PARTY,
    },
    async (args) => {
      try {
        const id = Number(args.id);
        const body: Record<string, unknown> = {};
        for (const k of ["state", "priorityOverride", "assignee", "dueDate", "notes", "dismissedReason"] as const) {
          if (args[k] !== undefined) body[k] = args[k];
        }
        return jsonResult(await client.post(`/api/triage/${id}`, body), `Triage item ${id} updated.`);
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "triage_batch_add",
    {
      title: "Bulk-add CVEs to triage",
      description: "Add many CVEs to triage at once (INSERT OR IGNORE). Useful after deciding a report's 'fix these now' list.",
      inputSchema: { cveIds: z.array(z.string()).min(1).describe("List of CVE IDs.") },
      destructive: false,

    provenance: FIRST_PARTY,
    },
    async (args) => {
      try {
        const cveIds = (args.cveIds as string[]).map(String);
        return jsonResult(await client.post("/api/triage/batch", { cveIds }), `Batch triage add (${cveIds.length} requested).`);
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "triage_delete",
    {
      title: "Delete a triage item",
      description: "Remove a triage item by id.",
      inputSchema: { id: z.number().int().describe("Numeric triage item id.") },
      destructive: true,

    provenance: FIRST_PARTY,
    },
    async (args) => {
      try {
        const id = Number(args.id);
        return jsonResult(await client.del(`/api/triage/${id}`), `Triage item ${id} deleted.`);
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  // ── Risk acceptance ─────────────────────────────────────────────────────────
  registerTool(
    server,
    "risk_accept",
    {
      title: "Submit a risk acceptance",
      description: "File a formal risk acceptance for a CVE (enters a pending-approval workflow). All of cveId, reason, riskOwner and reviewer are required.",
      inputSchema: {
        cveId: z.string().describe("CVE ID."),
        reason: z.string().describe("Business justification for accepting the risk."),
        riskOwner: z.string().describe("Person/role accepting the risk."),
        reviewer: z.string().describe("Reviewer who must approve (required by the approval workflow)."),
        expiryDate: z.string().optional().describe("Optional expiry (ISO date) — when acceptance lapses."),
      },
      destructive: false,
    provenance: FIRST_PARTY,
    },
    async (args) => {
      try {
        return jsonResult(
          await client.post("/api/risk-acceptance", {
            cveId: String(args.cveId),
            reason: String(args.reason),
            riskOwner: String(args.riskOwner),
            reviewer: String(args.reviewer),
            expiryDate: args.expiryDate,
          }),
          `Risk acceptance submitted for ${String(args.cveId)} (pending approval).`,
        );
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "risk_approve",
    {
      title: "Approve a risk acceptance",
      description: "Approve a pending risk acceptance by its numeric id.",
      inputSchema: {
        id: z.number().int().describe("Risk acceptance id."),
        approvedBy: z.string().optional().describe("Who is approving (default 'reviewer')."),
      },
      destructive: true,

    provenance: FIRST_PARTY,
    },
    async (args) => {
      try {
        const id = Number(args.id);
        return jsonResult(await client.patch(`/api/risk-acceptance/${id}/approve`, { approvedBy: args.approvedBy }), `Risk acceptance ${id} approved.`);
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  // ── Business context ─────────────────────────────────────────────────────────
  registerTool(
    server,
    "business_context_set",
    {
      title: "Set business context for a CVE",
      description:
        "Attach business context to a CVE — asset criticality, data classification, internet-facing, business impact, regulatory relevance, and an optional priority override. This sharpens scoring and gives reports real-world framing.",
      inputSchema: {
        cveId: z.string().describe("CVE ID."),
        assetCriticality: z.enum(["critical", "high", "medium", "low"]).optional(),
        assetName: z.string().optional(),
        dataClassification: z.enum(["public", "internal", "confidential", "restricted"]).optional(),
        internetFacing: z.boolean().optional(),
        compensatingControls: z.string().optional(),
        businessImpact: z.enum(["catastrophic", "significant", "moderate", "minimal"]).optional(),
        regulatoryRelevant: z.boolean().optional(),
        regulatoryFrameworks: z.string().optional().describe("Comma-separated frameworks, e.g. 'PCI-DSS,HIPAA'."),
        customNotes: z.string().optional(),
        overridePriority: z.enum(["P0", "P1", "P2", "P3"]).optional(),
        overrideReason: z.string().optional().describe("Required when overridePriority is set."),
      },
      destructive: false,
    provenance: FIRST_PARTY,
    },
    async (args) => {
      try {
        const cveId = String(args.cveId).toUpperCase();
        const body: Record<string, unknown> = {};
        for (const k of [
          "assetCriticality", "assetName", "dataClassification", "internetFacing", "compensatingControls",
          "businessImpact", "regulatoryRelevant", "regulatoryFrameworks", "customNotes", "overridePriority", "overrideReason",
        ] as const) {
          if (args[k] !== undefined) body[k] = args[k];
        }
        return jsonResult(await client.put(`/api/business-context/${encodeURIComponent(cveId)}`, body), `Business context set for ${cveId}.`);
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  // ── Enrichment ───────────────────────────────────────────────────────────────
  registerTool(
    server,
    "enrich_cve",
    {
      title: "Enrich one CVE",
      description: "Run EPSS + CISA KEV + TRIS scoring enrichment for a single CVE so its risk numbers are fresh before reporting.",
      inputSchema: { id: z.string().describe("CVE ID.") },
      destructive: false,
    provenance: FIRST_PARTY,
    },
    async (args) => {
      try {
        const id = String(args.id).toUpperCase();
        return jsonResult(await client.post(`/api/enrich/${encodeURIComponent(id)}`), `Enriched ${id}.`);
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "enrich_batch",
    {
      title: "Enrich all un-enriched CVEs",
      description: "Enrich every CVE that hasn't been scored yet. May take a while on a large catalog.",
      destructive: false,

    provenance: FIRST_PARTY,
    },
    async () => {
      try {
        return jsonResult(await client.post("/api/enrich/batch"), "Batch enrichment triggered.");
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  // ── Scan import (seed the estate for environment-contextualized TRIS) ─────────
  registerTool(
    server,
    "scan_import",
    {
      title: "Import scan findings into the estate",
      description:
        "Seed the estate with a client's scan findings so TRIS enterprise scoring reflects THEIR environment (asset context, exposure). Provide `findings` (array) OR `csv` (raw CSV with header title,severity,cve,hostname,ip,port,cvss). " +
        "WARNING: this MUTATES the SHARED estate/asset inventory of this CVEasy instance. Only use on an isolated, per-client instance — cross-client data would violate engagement isolation. After importing, re-run tris_snapshot to get environment-contextualized scores.",
      inputSchema: {
        findings: z
          .array(
            z.object({
              title: z.string(),
              severity: z.enum(["critical", "high", "medium", "low"]),
              cve: z.string().optional(),
              hostname: z.string().optional(),
              ip: z.string().optional(),
              port: z.number().optional(),
              cvss: z.number().optional(),
            }),
          )
          .min(1)
          .optional()
          .describe("Structured findings; a CSV body is built from these."),
        csv: z.string().optional().describe("Raw CSV with header: title,severity,cve,hostname,ip,port,cvss"),
      },
      destructive: false,
    provenance: FIRST_PARTY,
    },
    async (args) => {
      try {
        const findings = args.findings as
          | Array<{ title: string; severity: string; cve?: string; hostname?: string; ip?: string; port?: number; cvss?: number }>
          | undefined;
        const rawCsv = args.csv as string | undefined;

        let csv: string;
        if (rawCsv && rawCsv.trim()) {
          csv = rawCsv;
        } else if (findings && findings.length) {
          const esc = (v: unknown): string => {
            const s = v === undefined || v === null ? "" : String(v);
            return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
          };
          const header = "title,severity,cve,hostname,ip,port,cvss";
          const lines = findings.map((f) =>
            [f.title, f.severity, f.cve, f.hostname, f.ip, f.port, f.cvss].map(esc).join(","),
          );
          csv = [header, ...lines].join("\n");
        } else {
          return failResult("Provide either `findings` (at least one) or a non-empty `csv` string.");
        }

        const data = await client.postRawBody("/api/scanner/import", csv, "text/csv", { format: "csv" });
        const count =
          data && typeof data === "object" && "totalFindings" in data
            ? (data as { totalFindings: number }).totalFindings
            : (findings?.length ?? "?");
        return jsonResult(data, `Imported ${count} findings into the estate; re-run tris_snapshot to get environment-contextualized scores.`);
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  // ── BAS scan actions (further gated by CVEASY_ALLOW_SCANS) ────────────────────
  if (cfg.allowScans) {
    registerTool(
      server,
      "bas_scan_start",
      {
        title: "Start a BAS scan",
        description:
          "Launch a breach & attack-simulation scan against a target. The target MUST be covered by an active BAS authorization (scope) or the backend returns 403. Returns the scan id — poll bas_scan_get for progress. Powerful: this actively probes a system.",
        inputSchema: {
          target: targetSchema.describe("Hostname, IPv4/IPv6 address, or CIDR to scan. Must be within an active BAS authorization scope on the backend, and must be a bare network location - no scheme, path, list, or shell metacharacters."),
          authLevel: z.enum(AUTH_LEVELS).optional().describe("Impact level (default low_impact)."),
          modules: z.array(z.string()).optional().describe("Specific BAS modules to run (default: all applicable)."),
          dryRun: z.boolean().optional().describe("Simulate without sending payloads."),
        },
        destructive: true,
      provenance: FIRST_PARTY,
      },
      async (args) => {
        try {
          const body: Record<string, unknown> = { target: String(args.target) };
          if (args.authLevel) body.authLevel = args.authLevel;
          if (args.modules) body.modules = args.modules;
          if (args.dryRun !== undefined) body.dryRun = args.dryRun;
          return jsonResult(await client.post("/api/bas/scans", body), `BAS scan started against ${String(args.target)}.`);
        } catch (err) {
          return toErrorResult(err);
        }
      },
    );

    registerTool(
      server,
      "bas_validate_cve",
      {
        title: "Validate a CVE's exploitability (BAS)",
        description:
          "Run a targeted BAS scan to confirm whether a specific CVE is actually exploitable on a target (drives the CONFIRMED_EXPLOITABLE verdict). Target must be within an active authorization scope. Returns a scan id to poll.",
        inputSchema: {
          cveId: z.string().describe("CVE ID to validate."),
          target: targetSchema.describe("Host, IPv4/IPv6 address, or CIDR to validate against. Must be within an active BAS authorization scope, and must be a bare network location."),
          authLevel: z.enum(AUTH_LEVELS).optional().describe("Impact level (default low_impact)."),
        },
        destructive: true,

      provenance: FIRST_PARTY,
      },
      async (args) => {
        try {
          const body: Record<string, unknown> = { cveId: String(args.cveId), target: String(args.target) };
          if (args.authLevel) body.authLevel = args.authLevel;
          return jsonResult(await client.post("/api/bas/validate-cve", body), `Validation scan started for ${String(args.cveId)} on ${String(args.target)}.`);
        } catch (err) {
          return toErrorResult(err);
        }
      },
    );
  }
}
