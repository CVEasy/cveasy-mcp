/**
 * Deliverable-oriented tools: the data shapes a report actually needs, in one
 * call each, with every gap stated rather than filled with a plausible zero.
 *
 *  - priority_set             : one ranked set with CVSS, EPSS and all three
 *                               TRIS score paths PAIRED per row, ready to chart
 *  - inventory_concentration  : which hosts carry the exposure
 *  - cve_fix_availability     : whether a fixed version actually exists
 */

import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CveasyClient } from "../client.js";
import { resolveAuthority, type CveasyConfig } from "../config.js";
import { registerTool, jsonResult, toErrorResult } from "../util.js";
import { FIRST_PARTY, SOURCE, mixed } from "../provenance.js";
import { UI_DIAL_CAVEAT, type UnifiedFinding } from "./tenancy.js";
import {
  BAND_THRESHOLDS,
  SCORE_UNITS_LEGEND,
  authorityNote,
  bandForScore,
  bandRank,
  buildScoreRow,
  type CveRecordFacts,
  type ScoreRow,
  type TrisBaseResponse,
  type TrisScore,
} from "../scoring.js";

/** Assets returned by /api/inventory. */
interface InventoryAsset {
  id: string;
  hostname: string | null;
  ipAddress: string | null;
  os: string | null;
  criticality: string | null;
  environment: string | null;
  isPublicFacing: boolean | null;
  cveCount?: number;
  criticalCount?: number;
  highCount?: number;
  mediumCount?: number;
  lowCount?: number;
}

interface Advisory {
  advisoryId?: string;
  vendor?: string;
  title?: string;
  fixType?: string;
  affectedProduct?: string | null;
  affectedVersions?: string[];
  fixedVersion?: string | null;
  url?: string | null;
  releaseDate?: string | null;
  estimatedEffort?: string;
  requiresRestart?: boolean;
  requiresDowntime?: boolean;
}

export function registerPriorityTools(server: McpServer, client: CveasyClient, cfg: CveasyConfig): void {
  registerTool(
    server,
    "priority_set",
    {
      title: "Paired priority set (CVSS + EPSS + all TRIS score paths, one call)",
      description:
        "The ranked working set for a deliverable, with every number a chart needs PAIRED on the same row and named for its unit: cvssBase_0to10, epssProbability_0to1, epssPercentile_0to1, trisCatalogScore_0to100, trisEngineBaseScore_0to100, trisEngineEnterpriseScore_0to100, the deltas between them, the action band, and measured-vs-imputed layer counts. Replaces the old pattern of calling cve_top_risk then cve_tris_score per CVE and reconciling by hand — which produced two different numbers both labelled 'TRIS'. PASS `tenant` to also attach trisContextualizedScore_0to100, the only score path computed over the client's real assets and the only one defensible in a deliverable; without it this tool reports non-contextualized scores and says so. Seed from the top-risk list, the priority board, or an explicit CVE list.",
      inputSchema: {
        source: z
          .enum(["top-risk", "top-exploitable", "priority-board", "explicit"])
          .optional()
          .describe("Where to seed the set from (default top-risk). Use 'explicit' with cveIds."),
        tenant: z
          .string()
          .min(1)
          .max(128)
          .optional()
          .describe(
            "Workspace slug. When supplied, each row also carries the AUTHORITATIVE tenant-scoped contextualized TRIS for that CVE in that workspace, and the payload's scoreAuthority becomes 'contextualized'. Without it no score here is defensible in a client deliverable.",
          ),
        cveIds: z.array(z.string()).max(200).optional().describe("Required when source='explicit'."),
        limit: z.number().int().min(1).max(100).optional().describe("How many CVEs to score (default 15). Each costs up to 3 backend calls."),
        engineMode: z
          .enum(["base", "enterprise", "both"])
          .optional()
          .describe("Which engine score(s) to compute (default both). 'base' is fastest."),
      },
      readOnly: true,
      provenance: mixed(
        [SOURCE.NVD, SOURCE.EPSS, SOURCE.CISA_KEV, SOURCE.THREAT_INTEL],
        "Scores, bands, deltas and tallies are first-party. Row titles originate with NVD.",
      ),
    },
    async (args) => {
      try {
        const source = (args.source as string) ?? "top-risk";
        const limit = (args.limit as number) ?? 15;
        const engineMode = (args.engineMode as string) ?? "both";
        const tenant = (args.tenant as string | undefined) ?? cfg.tenant;
        const authority = resolveAuthority(cfg, tenant);

        // The authoritative path. Pulled once for the whole workspace and
        // indexed by CVE, rather than per-CVE, because it is one query.
        const contextualized = new Map<string, { score: number; findings: number; hosts: string[] }>();
        if (tenant) {
          const res = await client
            .getForTenant<{ findings?: UnifiedFinding[] }>("/api/tris-prioritize/findings", tenant, { limit: 2000 })
            .catch(() => null);
          for (const f of res?.findings ?? []) {
            if (!f.cveId) continue;
            const cur = contextualized.get(f.cveId) ?? { score: 0, findings: 0, hosts: [] };
            cur.score = Math.max(cur.score, f.trisScore);
            cur.findings++;
            const h = f.hostname || f.ip;
            if (h && !cur.hosts.includes(h)) cur.hosts.push(h);
            contextualized.set(f.cveId, cur);
          }
        }

        // ── Seed the set ────────────────────────────────────────────────────
        let seeds: string[] = [];
        let seedNote = "";
        if (source === "explicit") {
          seeds = ((args.cveIds as string[]) ?? []).map((s) => String(s).trim()).filter(Boolean);
          if (!seeds.length) {
            return jsonResult({ error: "source='explicit' requires a non-empty cveIds array." }, "No CVEs supplied.");
          }
          seedNote = "Explicit CVE list supplied by the caller.";
        } else if (source === "priority-board") {
          const board = await client.get<{ items?: Array<{ cve?: { id?: string } }> }>("/api/cves/priority-board", { limit });
          seeds = (board.items ?? []).map((i) => i.cve?.id).filter((s): s is string => Boolean(s));
          seedNote = "Seeded from the Priority Board, which ranks by priorityScore (built on the CATALOG score plus signal bonuses), NOT by the engine score.";
        } else {
          const path = source === "top-exploitable" ? "/api/cves/top-exploitable" : "/api/cves/top-risk";
          const res = await client.get<{ cves?: Array<{ id?: string }> }>(path, { limit });
          seeds = (res.cves ?? []).map((c) => c.id).filter((s): s is string => Boolean(s));
          seedNote =
            source === "top-exploitable"
              ? "Seeded from the top-exploitable list, which ranks by EPSS plus KEV/PoC/ransomware signals."
              : "Seeded from the top-risk list, which ranks by the CATALOG score (wire field remedioScore), NOT by the engine score.";
        }
        seeds = [...new Set(seeds)].slice(0, limit);

        // ── Score them ──────────────────────────────────────────────────────
        const rows: ScoreRow[] = [];
        const notScored: string[] = [];
        const CONCURRENCY = 5;
        for (let i = 0; i < seeds.length; i += CONCURRENCY) {
          const batch = seeds.slice(i, i + CONCURRENCY);
          const settled = await Promise.all(
            batch.map(async (id) => {
              const [record, base, enterprise] = await Promise.all([
                client.get<CveRecordFacts>(`/api/cves/${encodeURIComponent(id)}`).catch(() => null),
                engineMode === "enterprise"
                  ? Promise.resolve(null)
                  : client.get<TrisBaseResponse>(`/api/tris/${encodeURIComponent(id)}`).catch(() => null),
                engineMode === "base"
                  ? Promise.resolve(null)
                  : client
                      .post<TrisScore>(`/api/config/enterprise-score/${encodeURIComponent(id)}`, {})
                      .catch(() => null),
              ]);
              return { id, record, base, enterprise };
            }),
          );
          for (const r of settled) {
            if (!r.base && !r.enterprise && !r.record) {
              notScored.push(r.id);
              continue;
            }
            rows.push(
              buildScoreRow({ cveId: r.id, record: r.record, base: r.base?.tris ?? null, enterprise: r.enterprise }),
            );
          }
        }

        rows.sort((a, b) => {
          const ra = a.engineBand ? bandRank(a.engineBand) : 4;
          const rb = b.engineBand ? bandRank(b.engineBand) : 4;
          if (ra !== rb) return ra - rb;
          return (
            (b.trisEngineEnterpriseScore_0to100 ?? b.trisEngineBaseScore_0to100 ?? b.trisCatalogScore_0to100 ?? 0) -
            (a.trisEngineEnterpriseScore_0to100 ?? a.trisEngineBaseScore_0to100 ?? a.trisCatalogScore_0to100 ?? 0)
          );
        });

        // Attach the authoritative score where the workspace has a finding for it.
        const enriched = rows.map((r) => {
          const ctx = contextualized.get(r.cve);
          return {
            ...r,
            trisContextualizedScore_0to100: ctx ? Math.round(ctx.score * 10) / 10 : null,
            contextualizedBand: ctx ? bandForScore(ctx.score) : null,
            findingsInWorkspace: ctx ? ctx.findings : tenant ? 0 : null,
            affectedHostsInWorkspace: ctx ? ctx.hosts : null,
            contextualizedStatus: !tenant
              ? "no-workspace-in-scope"
              : ctx
                ? "scored"
                : "not-present-in-this-workspace",
          };
        });

        const bandTally = { ACT: 0, ATTEND: 0, TRACK: 0, MONITOR: 0 };
        for (const r of rows) if (r.engineBand) bandTally[r.engineBand]++;

        const ctxTally = { ACT: 0, ATTEND: 0, TRACK: 0, MONITOR: 0 };
        for (const r of enriched) if (r.contextualizedBand) ctxTally[r.contextualizedBand]++;
        const notInWorkspace = enriched.filter((r) => r.contextualizedStatus === "not-present-in-this-workspace").map((r) => r.cve);

        const kevRows = rows.filter((r) => r.isKev === true);
        const noEpss = rows.filter((r) => r.epssStatus === "no-data");
        const disagreeing = rows.filter(
          (r) => r.trisCatalogVsEngineBaseDelta !== null && Math.abs(r.trisCatalogVsEngineBaseDelta) >= 5,
        );

        const caveats: string[] = [];
        caveats.push(seedNote);
        if (!tenant) {
          caveats.push(
            "NO WORKSPACE IN SCOPE, so no score in this set is defensible in a client deliverable. The catalog and engine paths shown here are not contextualized to any client's environment. Re-run with `tenant` (find the slug with `tenant_list`) to attach the authoritative contextualized score.",
          );
        } else {
          caveats.push(UI_DIAL_CAVEAT);
          if (notInWorkspace.length) {
            caveats.push(
              `${notInWorkspace.length} CVE(s) in this set have NO finding in workspace "${tenant}" (${notInWorkspace.join(", ")}). They came from the global catalog ranking, which is not workspace-scoped. They are not evidence of exposure for this client and should not appear in their deliverable.`,
            );
          }
          const divergent = enriched.filter(
            (r) => r.trisContextualizedScore_0to100 !== null && r.trisCatalogScore_0to100 !== null &&
              Math.abs(r.trisCatalogScore_0to100 - r.trisContextualizedScore_0to100) >= 10,
          );
          if (divergent.length) {
            caveats.push(
              `${divergent.length} CVE(s) differ by 10+ points between the global catalog score and the contextualized score: ${divergent.map((r) => `${r.cve} (global ${r.trisCatalogScore_0to100} vs contextualized ${r.trisContextualizedScore_0to100})`).join("; ")}. Cite the contextualized value.`,
            );
          }
        }
        if (disagreeing.length) {
          caveats.push(
            `${disagreeing.length} of ${rows.length} rows have a catalog score and an engine base score differing by 5+ points: ${disagreeing.map((r) => `${r.cve} (${r.trisCatalogScore_0to100} vs ${r.trisEngineBaseScore_0to100})`).join("; ")}.`,
          );
        }
        if (noEpss.length) {
          caveats.push(
            `${noEpss.length} row(s) have no EPSS data (${noEpss.map((r) => r.cve).join(", ")}). Their epssProbability_0to1 is null. Exclude them from an EPSS chart or show them as "no data" — do not plot them at zero.`,
          );
        }

        const totalLayers = rows.reduce((n, r) => n + r.totalLayers, 0);
        const measured = rows.reduce((n, r) => n + r.measuredLayers, 0);

        return jsonResult(
          {
            source,
            requested: seeds.length,
            scored: rows.length,
            notScored,
            engineMode,
            tenant: tenant ?? null,
            scoreAuthority: authority,
            scoreAuthorityNote: authorityNote(authority),
            bandThresholds: BAND_THRESHOLDS,
            rows: enriched,
            bandTally,
            contextualizedBandTally: tenant ? ctxTally : null,
            notPresentInWorkspace: tenant ? notInWorkspace : null,
            kevInSet: { count: kevRows.length, denominator: rows.length, cves: kevRows.map((r) => r.cve) },
            layerCoverage: {
              measuredLayers: measured,
              totalLayers,
              measuredFraction: totalLayers ? Math.round((measured / totalLayers) * 1000) / 1000 : null,
            },
            caveats,
            units: SCORE_UNITS_LEGEND,
          },
          `Priority set: ${rows.length} CVEs scored from '${source}'. Bands: ${bandTally.ACT} ACT / ${bandTally.ATTEND} ATTEND / ${bandTally.TRACK} TRACK / ${bandTally.MONITOR} MONITOR. ${kevRows.length} of ${rows.length} are CISA KEV listed. Read \`caveats\` before charting.`,
        );
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "inventory_concentration",
    {
      title: "Per-host finding concentration",
      description:
        "Which hosts carry the exposure — assets ranked by finding count, with the cumulative share so a report can make the 'these N hosts account for X% of findings' claim defensibly. When NO scanner data has been imported, this returns an explicit unavailable status and an empty ranking rather than a misleading set of zeros: a host list with cveCount 0 everywhere is not evidence that the estate is clean, it is evidence that nothing was scanned.",
      inputSchema: {
        limit: z.number().int().min(1).max(200).optional().describe("How many hosts to rank (default 20)."),
      },
      readOnly: true,
      provenance: FIRST_PARTY,
    },
    async (args) => {
      try {
        const limit = (args.limit as number) ?? 20;
        const [assetStats, inventory] = await Promise.all([
          client
            .get<{ importCount?: number; findingCount?: number; hostCount?: number }>("/api/assets/stats")
            .catch(() => null),
          client.get<{ total?: number; assets?: InventoryAsset[] }>("/api/inventory", {
            sort: "risk",
            limit: Math.max(limit, 200),
            offset: 0,
          }),
        ]);

        const assets = inventory.assets ?? [];
        const totalFindings = assets.reduce((n, a) => n + (a.cveCount ?? 0), 0);
        const importCount = assetStats?.importCount ?? 0;
        const hasScannerData = importCount > 0 || totalFindings > 0;

        if (!hasScannerData) {
          return jsonResult(
            {
              status: "unavailable",
              reason: "no-scanner-data-imported",
              scannerImports: importCount,
              assetsInInventory: assets.length,
              totalFindings: 0,
              ranking: [],
              guidance:
                "No scanner import has been performed on this install, so there is no per-host finding distribution to report. Do NOT interpret this as an estate with zero findings, and do not publish a concentration claim. Import a scan (scan_import, or the app's scanner import) and call this again.",
            },
            "Per-host concentration UNAVAILABLE: no scanner data has been imported. This is not a finding of zero exposure.",
          );
        }

        const ranked = assets
          .filter((a) => (a.cveCount ?? 0) > 0)
          .sort((a, b) => (b.cveCount ?? 0) - (a.cveCount ?? 0) || (b.criticalCount ?? 0) - (a.criticalCount ?? 0));

        let running = 0;
        const rows = ranked.slice(0, limit).map((a, i) => {
          running += a.cveCount ?? 0;
          return {
            rank: i + 1,
            assetId: a.id,
            hostname: a.hostname,
            ipAddress: a.ipAddress,
            os: a.os,
            criticality: a.criticality,
            environment: a.environment,
            isPublicFacing: a.isPublicFacing ?? null,
            findingCount: a.cveCount ?? 0,
            criticalCount: a.criticalCount ?? 0,
            highCount: a.highCount ?? 0,
            shareOfFindings: totalFindings ? Math.round(((a.cveCount ?? 0) / totalFindings) * 1000) / 1000 : null,
            cumulativeShare: totalFindings ? Math.round((running / totalFindings) * 1000) / 1000 : null,
          };
        });

        // How few hosts cover half the findings — the headline concentration stat.
        let half = 0;
        let hostsForHalf = 0;
        for (const a of ranked) {
          if (half >= totalFindings / 2) break;
          half += a.cveCount ?? 0;
          hostsForHalf++;
        }

        return jsonResult(
          {
            status: "ok",
            denominator: {
              totalFindings,
              hostsWithFindings: ranked.length,
              hostsInInventory: inventory.total ?? assets.length,
              note:
                "shareOfFindings and cumulativeShare are fractions of totalFindings, counted across hosts present in the inventory. State this denominator alongside any percentage taken from it.",
            },
            concentration: {
              hostsCoveringHalfOfFindings: hostsForHalf,
              ofHostsWithFindings: ranked.length,
              statement: ranked.length
                ? `${hostsForHalf} of ${ranked.length} hosts with findings account for approximately half of all ${totalFindings} findings.`
                : null,
            },
            ranking: rows,
            truncated: ranked.length > rows.length,
          },
          `Per-host concentration over ${totalFindings} findings across ${ranked.length} hosts. Top ${rows.length} shown.`,
        );
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "cve_fix_availability",
    {
      title: "Fix availability — is there actually a fixed version?",
      description:
        "Whether a documented fixed version exists for a CVE, as an explicit tri-state: 'fixed-version-available' with the version, 'mitigation-only' when the vendor documents a workaround but no patched release, or 'no-fix-documented' when this install holds no advisory at all. The last case is NOT the same as 'no fix exists' and the payload says so. A remediation table that implies a patch exists when none is documented is a serious client-facing error, and nothing else on this server exposes the signal needed to avoid it.",
      inputSchema: {
        cveIds: z.array(z.string()).min(1).max(50).describe("CVE IDs to check."),
      },
      readOnly: true,
      provenance: mixed(
        [SOURCE.VENDOR_ADVISORY],
        "The availability classification is first-party. Advisory titles, URLs, version strings and remediation steps are authored by third-party vendors and relayed verbatim.",
      ),
    },
    async (args) => {
      try {
        const cveIds = [...new Set((args.cveIds as string[]).map((s) => String(s).trim()).filter(Boolean))];
        const results = await Promise.all(
          cveIds.map(async (id) => {
            const res = await client
              .get<{ advisories?: Advisory[] }>(`/api/solutions/cve/${encodeURIComponent(id)}/advisories`)
              .catch(() => null);
            const advisories = res?.advisories ?? [];
            const withFix = advisories.filter((a) => a.fixedVersion && String(a.fixedVersion).trim());

            let status: "fixed-version-available" | "mitigation-only" | "no-fix-documented";
            if (withFix.length) status = "fixed-version-available";
            else if (advisories.length) status = "mitigation-only";
            else status = "no-fix-documented";

            return {
              cve: id,
              fixStatus: status,
              fixedVersions: withFix.map((a) => ({
                version: a.fixedVersion,
                product: a.affectedProduct ?? null,
                vendor: a.vendor ?? null,
                advisoryId: a.advisoryId ?? null,
                url: a.url ?? null,
                releaseDate: a.releaseDate ?? null,
                requiresRestart: a.requiresRestart ?? null,
                requiresDowntime: a.requiresDowntime ?? null,
                estimatedEffort: a.estimatedEffort ?? null,
              })),
              advisoryCount: advisories.length,
              fixTypes: [...new Set(advisories.map((a) => a.fixType).filter(Boolean))],
              interpretation:
                status === "fixed-version-available"
                  ? "A patched release is documented. Safe to state a target version in a remediation plan."
                  : status === "mitigation-only"
                    ? "An advisory exists but documents no patched version. State the mitigation, and do NOT imply an upgrade path exists."
                    : "This install holds no advisory for this CVE. That means UNKNOWN, not 'no fix exists' — the vendor may well have shipped one that has not been ingested here. Verify against the vendor before writing either 'patch available' or 'no patch available'.",
            };
          }),
        );

        const counts = {
          fixedVersionAvailable: results.filter((r) => r.fixStatus === "fixed-version-available").length,
          mitigationOnly: results.filter((r) => r.fixStatus === "mitigation-only").length,
          noFixDocumented: results.filter((r) => r.fixStatus === "no-fix-documented").length,
        };

        return jsonResult(
          {
            requested: cveIds.length,
            results,
            counts,
            caveat:
              "'no-fix-documented' reflects the contents of THIS install's advisory store, not the state of the world. Treat it as a prompt to check the vendor, never as a published finding that no fix exists.",
          },
          `Fix availability for ${cveIds.length} CVE(s): ${counts.fixedVersionAvailable} with a documented fixed version, ${counts.mitigationOnly} mitigation-only, ${counts.noFixDocumented} with no advisory held locally.`,
        );
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );
}
