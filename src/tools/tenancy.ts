/**
 * Tenant-scoped contextualized TRIS — the only score path that is defensible in
 * a client deliverable.
 *
 * Adjudicated against the CVEasy source and a live install. There are THREE
 * score paths, not two, and the two this server exposed before were both wrong
 * for client reporting:
 *
 *  1. GLOBAL catalog column (`cves.remedio_score`)
 *     A per-CVE column with NO tenant_id at all — one row per CVE for the whole
 *     install, so every client sees an identical value. Its formula
 *     (backend/src/services/scoring.ts) takes CVSS + EPSS + KEV + recency +
 *     remediation-readiness + attacker score + exploitability. Zero asset
 *     inputs, zero environment inputs. KEV plus a high EPSS saturates its
 *     `Math.min(95, ...)` cap, which is why unrelated CVEs pile up at exactly
 *     95. It is NULL wherever enrichment could not score a CVE, and NULL rows
 *     silently drop out of any ranking sorted by it.
 *
 *  2. `GET /api/tris/:id` engine view
 *     Dead code in the UI. It hardcodes criticality "medium" and a single
 *     asset. It also carries a real defect: `affectedCount` and `totalAssets`
 *     are initialized to 1 and the canonical-asset lookup that would replace
 *     them is guarded by `if (affectedCount === 0)`, so the guard can never be
 *     true and the lookup never runs.
 *
 *  3. TENANT-SCOPED CONTEXTUALIZED TRIS  ← authoritative
 *     Computed per FINDING (asset x CVE) over that workspace's own
 *     canonical_assets and scanner_findings. Reached at
 *     `/api/tris-prioritize/findings` with an `X-Tenant-Id` header. No NULLs on
 *     this path.
 *
 * The divergence is not cosmetic. Measured on a live install across the CVEs in
 * one workspace, the global column reported 3 ACT and dropped 3 CVEs entirely
 * as NULL, where the contextualized truth was 0 ACT and 3 ATTEND. Every CVE was
 * scored LOWER once the actual environment was taken into account, because the
 * global column has no way to know the assets are internal and low-criticality.
 * Citing the global column inverts a client headline.
 */

import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CveasyClient } from "../client.js";
import type { CveasyConfig } from "../config.js";
import { registerTool, jsonResult, toErrorResult } from "../util.js";
import { FIRST_PARTY, SOURCE, mixed } from "../provenance.js";
import { BAND_THRESHOLDS, SCORE_UNITS_LEGEND, authorityNote, bandForScore, bandRank } from "../scoring.js";

/** A finding row from /api/tris-prioritize/findings. */
export interface UnifiedFinding {
  id: string;
  assetFp: string;
  hostname: string | null;
  ip: string | null;
  criticality: string | null;
  deviceType: string | null;
  cveId: string | null;
  title: string | null;
  product: string | null;
  severity: string | null;
  cvssScore: number | null;
  epssScore: number | null;
  isKev: boolean | null;
  publishedDate: string | null;
  hasPublicPoc: boolean | null;
  wormable: boolean | null;
  ransomwareSignal: boolean | null;
  attackerScore: number | null;
  port: number | null;
  isPublicFacing: boolean | null;
  status: string | null;
  basValidation: string | null;
  trisScore: number;
  trisBand: string;
  trisSlaHours: number | null;
}

interface FindingsResponse {
  findings?: UnifiedFinding[];
  total?: number;
  source?: string;
  sector?: string;
}

interface Tenant {
  id: string;
  name: string;
  slug: string;
  status: string;
}

/** The caveat every contextualized payload carries about the UI dial. */
const UI_DIAL_CAVEAT =
  "PRODUCT BUG, confirmed: the TRIS dial on the CVE detail screen in the CVEasy UI renders the GLOBAL catalog score, which has no tenant scoping and is byte-identical across every workspace. It therefore contradicts the per-workspace findings column in the same app. Do NOT cite the CVE detail dial in a client deliverable, and do not reconcile a report against it — cite trisContextualizedScore_0to100 from this path instead.";

const TENANCY_NOTE =
  "Tenant identity: `canonical_assets.tenant_id` and `scanner_findings.tenant_id` store the workspace SLUG, never the `tenants.id` UUID. Requests through this tool are safe either way because the backend's tenant middleware resolves a UUID or a slug and then scopes on the slug. The hazard is anything querying those tables by UUID directly: it returns zero rows, which looks exactly like a client with no data and is how an agent talks itself into falling back to the global column.";

export function registerTenancyTools(server: McpServer, client: CveasyClient, cfg: CveasyConfig): void {
  registerTool(
    server,
    "tenant_list",
    {
      title: "List workspaces (tenants)",
      description:
        "List the MSSP workspaces on this install with their slug, UUID and status, and report which one this server targets by default (CVEASY_TENANT). Every client-facing score must be read inside a workspace, so this is the first call when building a deliverable for a named client. Note that findings data is tagged with the workspace SLUG; pass the slug wherever a tenant is requested.",
      readOnly: true,
      provenance: FIRST_PARTY,
    },
    async () => {
      try {
        const res = await client.get<{ tenants?: Tenant[] }>("/api/tenants");
        const tenants = (res.tenants ?? []).map((t) => ({
          slug: t.slug,
          uuid: t.id,
          name: t.name,
          status: t.status,
          useThisValue: t.slug,
        }));
        return jsonResult(
          {
            tenants,
            defaultTenant: cfg.tenant ?? null,
            defaultTenantNote: cfg.tenant
              ? `This server sends X-Tenant-Id: ${cfg.tenant} unless a tool call overrides it.`
              : "No default workspace is configured (CVEASY_TENANT is unset), so unscoped requests fall through to the install's default workspace. For a client deliverable, always pass `tenant` explicitly rather than relying on this.",
            tenancyNote: TENANCY_NOTE,
          },
          `${tenants.length} workspace(s): ${tenants.map((t) => t.slug).join(", ")}.`,
        );
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "findings_prioritized",
    {
      title: "Contextualized TRIS findings for one workspace (AUTHORITATIVE)",
      description:
        "The authoritative client-facing risk data: per-finding (asset x CVE) contextualized TRIS, computed over THIS workspace's own assets and scanner findings. This is the number a client deliverable must cite. The global catalog score exposed by cve_search / cve_top_risk / cve_get is NOT tenant-scoped — it is one value per CVE for the entire install, identical for every client, computed with zero asset or environment inputs, and NULL for CVEs enrichment could not score. On a live install the two disagreed on every CVE sampled, and inverted the headline: the global column said 3 ACT with 3 CVEs missing entirely, the contextualized truth was 0 ACT and 3 ATTEND. Returns per-finding rows with the host, its criticality, exposure, and the contextualized score and band, plus a band tally and a per-host rollup.",
      inputSchema: {
        tenant: z
          .string()
          .min(1)
          .max(128)
          .optional()
          .describe(
            "Workspace slug (preferred) or UUID. Defaults to CVEASY_TENANT, then the install's default workspace. ALWAYS pass this explicitly for a client deliverable.",
          ),
        band: z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW", "MONITOR"]).optional().describe("Filter to one backend band label."),
        kev: z.boolean().optional().describe("Filter to CISA KEV findings only."),
        severity: z.enum(["critical", "high", "medium", "low"]).optional().describe("Filter by CVSS severity."),
        minTris: z.number().min(0).max(100).optional().describe("Only findings at or above this contextualized TRIS score."),
        sector: z.string().max(64).optional().describe("Industry sector for scoring context (default technology)."),
        limit: z.number().int().min(1).max(2000).optional().describe("Max findings (default 500)."),
      },
      readOnly: true,
      provenance: mixed(
        [SOURCE.NVD, SOURCE.EPSS, SOURCE.CISA_KEV],
        "Scores, bands, host facts and tallies are first-party and workspace-scoped. Finding titles and product strings originate with NVD or the scanner vendor.",
      ),
    },
    async (args) => {
      try {
        const tenant = (args.tenant as string | undefined) ?? cfg.tenant;
        const res = await client.getForTenant<FindingsResponse>("/api/tris-prioritize/findings", tenant, {
          limit: (args.limit as number) ?? 500,
          band: args.band,
          kev: args.kev === undefined ? undefined : String(args.kev),
          severity: args.severity,
          minTris: args.minTris,
          sector: args.sector,
        });

        const findings = res.findings ?? [];

        if (!findings.length || res.source === "empty") {
          return jsonResult(
            {
              status: "no-data",
              tenant: tenant ?? "(install default)",
              total: 0,
              findings: [],
              guidance:
                "This workspace holds no scanner findings, so there is NO defensible client-facing score to report for it. Do not fall back to the global catalog score (cve_search / cve_top_risk / cve_get): that value is not tenant-scoped and describes the install's CVE catalog, not this client. Confirm the workspace slug with `tenant_list` first — a wrong identifier returns an empty set that is indistinguishable from a client with no findings. Then import a scan.",
              tenancyNote: TENANCY_NOTE,
            },
            `No findings in workspace "${tenant ?? "(install default)"}". There is no defensible client score to report — do NOT substitute the global catalog score.`,
          );
        }

        const rows = findings
          .map((f) => ({
            findingId: f.id,
            cve: f.cveId,
            title: f.title,
            product: f.product,
            hostname: f.hostname,
            ip: f.ip,
            assetCriticality: f.criticality,
            deviceType: f.deviceType,
            isPublicFacing: f.isPublicFacing,
            port: f.port,
            status: f.status,
            basValidation: f.basValidation,
            cvssBase_0to10: f.cvssScore,
            epssProbability_0to1: f.epssScore,
            isKev: f.isKev,
            hasPublicPoc: f.hasPublicPoc,
            wormable: f.wormable,
            ransomwareSignal: f.ransomwareSignal,
            trisContextualizedScore_0to100: f.trisScore,
            contextualizedBand: bandForScore(f.trisScore),
            backendBandLabel: f.trisBand,
            slaHours: f.trisSlaHours,
          }))
          .sort(
            (a, b) =>
              bandRank(a.contextualizedBand) - bandRank(b.contextualizedBand) ||
              b.trisContextualizedScore_0to100 - a.trisContextualizedScore_0to100,
          );

        const bandTally = { ACT: 0, ATTEND: 0, TRACK: 0, MONITOR: 0 };
        for (const r of rows) bandTally[r.contextualizedBand]++;

        // Per-host rollup: which machines carry the exposure, from the same
        // rows the bands came from, so the two can never disagree.
        const byHost = new Map<string, { host: string; findings: number; worstScore: number; kev: number }>();
        for (const r of rows) {
          const key = r.hostname || r.ip || "(unidentified)";
          const cur = byHost.get(key) ?? { host: key, findings: 0, worstScore: 0, kev: 0 };
          cur.findings++;
          cur.worstScore = Math.max(cur.worstScore, r.trisContextualizedScore_0to100);
          if (r.isKev) cur.kev++;
          byHost.set(key, cur);
        }
        const hosts = [...byHost.values()].sort((a, b) => b.findings - a.findings);

        const uniqueCves = new Set(rows.map((r) => r.cve).filter(Boolean));
        const kevCount = rows.filter((r) => r.isKev).length;

        return jsonResult(
          {
            status: "ok",
            tenant: tenant ?? "(install default)",
            sector: res.sector ?? null,
            scoreAuthority: "contextualized",
            scoreAuthorityNote: authorityNote("contextualized"),
            bandThresholds: BAND_THRESHOLDS,
            denominator: {
              findings: rows.length,
              totalMatchingBeforeLimit: res.total ?? rows.length,
              uniqueCves: uniqueCves.size,
              hostsWithFindings: hosts.length,
              note: "Every count and percentage below is over THIS workspace's findings. A finding is one asset x CVE pair, so the finding count exceeds the unique-CVE count whenever a CVE affects several hosts. State which of the two any figure refers to.",
            },
            bandTally,
            kev: {
              count: kevCount,
              denominator: rows.length,
              denominatorMeaning: "findings in this workspace",
            },
            rows,
            hostRollup: hosts,
            caveats: [
              UI_DIAL_CAVEAT,
              "Do not mix this score with the global catalog score in one report. They are different numbers on different axes and disagree materially on the same CVE.",
              TENANCY_NOTE,
            ],
            units: {
              ...SCORE_UNITS_LEGEND,
              trisContextualizedScore_0to100:
                "AUTHORITATIVE per-finding TRIS, 0-100, computed over this workspace's own assets. The number a client deliverable cites.",
            },
          },
          `Workspace "${tenant ?? "(install default)"}": ${rows.length} findings across ${hosts.length} hosts, ${uniqueCves.size} unique CVEs. Bands: ${bandTally.ACT} ACT / ${bandTally.ATTEND} ATTEND / ${bandTally.TRACK} TRACK / ${bandTally.MONITOR} MONITOR. ${kevCount} KEV. These are the authoritative contextualized scores — do not cite the CVE detail dial or the global catalog score alongside them.`,
        );
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );
}

export { UI_DIAL_CAVEAT, TENANCY_NOTE };
