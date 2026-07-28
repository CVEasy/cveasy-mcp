/**
 * TRIS tools — the CVEasy differentiator. Read-only.
 *
 * TRIS is CVEasy's 12-layer risk score (CVSS + EPSS + KEV/confirmation + threat
 * intel + business/exposure/blast-radius/supply-chain/defense/trajectory + a
 * financial layer in enterprise mode). Two engine views:
 *   - base:       GET  /api/tris/{id}                       → catalog context
 *   - enterprise: POST /api/config/enterprise-score/{id}    → environment-contextualized
 *
 * A THIRD number also exists — the stored catalog score on the CVE record —
 * and it does not agree with either engine view. See src/scoring.ts for the
 * full explanation; every field these tools emit is named for its unit and its
 * score path so the three can never be silently conflated.
 *
 * These tools read STRUCTURED fields. An earlier implementation recovered CVSS,
 * EPSS and KEV by regex-matching English out of each layer's `factors[]` prose
 * ("Raw EPSS: 78.5%", /known exploited|CISA KEV|BOD 22-01/i). That was a silent
 * corruption bug: the fallback path returned the engine's power-transformed
 * scoring input as if it were a probability. Nothing here parses prose.
 */

import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CveasyClient } from "../client.js";
import type { CveasyConfig } from "../config.js";
import { registerTool, jsonResult, toErrorResult } from "../util.js";
import { SOURCE, mixed } from "../provenance.js";
import {
  BAND_THRESHOLDS,
  SCORE_UNITS_LEGEND,
  authorityNote,
  bandRank,
  buildScoreRow,
  type CveRecordFacts,
  type ScoreRow,
  type TrisBaseResponse,
  type TrisLayer,
  type TrisScore,
} from "../scoring.js";

async function fetchBase(client: CveasyClient, id: string): Promise<TrisBaseResponse> {
  return client.get<TrisBaseResponse>(`/api/tris/${encodeURIComponent(id)}`);
}
async function fetchEnterprise(client: CveasyClient, id: string): Promise<TrisScore> {
  return client.post<TrisScore>(`/api/config/enterprise-score/${encodeURIComponent(id)}`, {});
}
/** The catalog record. Absence is meaningful, so a 404 resolves to null. */
async function fetchRecord(client: CveasyClient, id: string): Promise<CveRecordFacts | null> {
  try {
    return await client.get<CveRecordFacts>(`/api/cves/${encodeURIComponent(id)}`);
  } catch {
    return null;
  }
}

export function registerTrisTools(server: McpServer, client: CveasyClient, cfg: CveasyConfig): void {
  registerTool(
    server,
    "cve_tris_score",
    {
      title: "TRIS 12-layer score (one CVE)",
      description:
        "Full 12-layer TRIS risk breakdown for ONE CVE, with every score path reported separately and every number unit-suffixed. Returns the stored catalog score (trisCatalogScore_0to100), the live engine base score, and the live environment-contextualized enterprise score — these DO NOT always agree, and the payload states the delta rather than hiding it. Each layer includes weight, rawScore, weightedScore, and `measured` (false = an imputed default, not an observation of this environment); the payload totals measuredLayers/totalLayers so a report can state how much of the composite is actually measured.",
      inputSchema: {
        id: z.string().describe("CVE ID, e.g. CVE-2019-0708."),
        mode: z
          .enum(["base", "enterprise", "both"])
          .optional()
          .describe("Which engine view(s) to compute (default both). The catalog score is always included when the CVE is in the catalog."),
      },
      readOnly: true,
      provenance: mixed(
        [SOURCE.EPSS, SOURCE.CISA_KEV, SOURCE.THREAT_INTEL],
        "Scores, weights and layer arithmetic are first-party. Layer `factors[]` strings can name third-party threat actors and advisories drawn from intel feeds.",
      ),
    },
    async (args) => {
      try {
        const id = String(args.id).trim();
        const mode = (args.mode as string) ?? "both";

        const [record, base, enterprise] = await Promise.all([
          fetchRecord(client, id),
          mode === "enterprise" ? Promise.resolve(null) : fetchBase(client, id).catch(() => null),
          mode === "base" ? Promise.resolve(null) : fetchEnterprise(client, id).catch(() => null),
        ]);

        if (!base && !enterprise) {
          return jsonResult(
            {
              cveId: id,
              scored: false,
              inCatalog: record !== null,
              reason: "The TRIS engine returned no score for this CVE in the requested mode(s).",
            },
            `No TRIS score available for ${id}.`,
          );
        }

        const row = buildScoreRow({ cveId: id, record, base: base?.tris ?? null, enterprise });
        const layers = (enterprise?.layers ?? base?.tris?.layers ?? []) as TrisLayer[];

        return jsonResult(
          {
            cveId: id,
            title: record?.title ?? base?.title ?? id,
            scoreAuthority: cfg.trisAuthority,
            scoreAuthorityNote: authorityNote(cfg.trisAuthority),
            scores: row,
            bandThresholds: BAND_THRESHOLDS,
            layers,
            units: SCORE_UNITS_LEGEND,
          },
          summarize(row, cfg.trisAuthority),
        );
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "tris_snapshot",
    {
      title: "TRIS priority snapshot (a set of CVEs)",
      description:
        "Score a SET of CVEs and band them into ACT / ATTEND / TRACK / MONITOR — the priority snapshot table behind engagement reports. Every row carries unit-suffixed fields (cvssBase_0to10, epssProbability_0to1, epssPercentile_0to1, the three TRIS score paths and their deltas), measured-vs-imputed layer counts, and an explicit inCatalog flag. CVEs the engine scored WITHOUT a catalog record are flagged rather than presented as authoritative rows. Missing EPSS data is null with epssStatus='no-data' — never zero.",
      inputSchema: {
        cveIds: z.array(z.string()).min(1).max(200).describe("CVE IDs to score and band."),
        mode: z
          .enum(["base", "enterprise"])
          .optional()
          .describe("Which engine view drives the band (default enterprise, falling back to base when the enterprise score is unavailable)."),
        sector: z.string().optional().describe("Industry sector (currently informational — surfaced in the summary)."),
      },
      readOnly: true,
      provenance: mixed(
        [SOURCE.EPSS, SOURCE.CISA_KEV, SOURCE.THREAT_INTEL],
        "Scores, bands and tallies are first-party. Titles originate with NVD and dominant-layer names can reflect third-party intel.",
      ),
    },
    async (args) => {
      try {
        const cveIds = [...new Set((args.cveIds as string[]).map((s) => String(s).trim()).filter(Boolean))];
        const mode = (args.mode as string) ?? "enterprise";
        const sector = args.sector as string | undefined;

        const rows: ScoreRow[] = [];
        const notScored: string[] = [];

        // Small concurrency so a large set stays fast without hammering the backend.
        const CONCURRENCY = 5;
        for (let i = 0; i < cveIds.length; i += CONCURRENCY) {
          const batch = cveIds.slice(i, i + CONCURRENCY);
          const results = await Promise.all(
            batch.map(async (id) => {
              const [record, base, enterprise] = await Promise.all([
                fetchRecord(client, id),
                fetchBase(client, id).catch(() => null),
                mode === "enterprise" ? fetchEnterprise(client, id).catch(() => null) : Promise.resolve(null),
              ]);
              return { id, record, base, enterprise };
            }),
          );
          for (const r of results) {
            if (!r.base && !r.enterprise) {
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
            (b.trisEngineEnterpriseScore_0to100 ?? b.trisEngineBaseScore_0to100 ?? 0) -
            (a.trisEngineEnterpriseScore_0to100 ?? a.trisEngineBaseScore_0to100 ?? 0)
          );
        });

        const bandTally = { ACT: 0, ATTEND: 0, TRACK: 0, MONITOR: 0 };
        for (const r of rows) if (r.engineBand) bandTally[r.engineBand]++;

        const notInCatalog = rows.filter((r) => !r.inCatalog).map((r) => r.cve);
        const noEpss = rows.filter((r) => r.epssStatus === "no-data").map((r) => r.cve);
        const disagreeing = rows
          .filter((r) => r.trisCatalogVsEngineBaseDelta !== null && Math.abs(r.trisCatalogVsEngineBaseDelta) >= 5)
          .map((r) => ({ cve: r.cve, catalog: r.trisCatalogScore_0to100, engineBase: r.trisEngineBaseScore_0to100 }));

        const caveats: string[] = [];
        if (notInCatalog.length) {
          caveats.push(
            `${notInCatalog.length} CVE(s) were scored by the engine but have NO record in the catalog (${notInCatalog.join(", ")}). Their scores rest on defaults, and their CVSS/EPSS/KEV could not be read from a structured record. Do not present them alongside catalog-backed rows without saying so.`,
          );
        }
        if (noEpss.length) {
          caveats.push(
            `${noEpss.length} CVE(s) have no EPSS data (${noEpss.join(", ")}). epssProbability_0to1 is null, NOT zero. Charting them at 0% would assert a measurement that was never made.`,
          );
        }
        if (disagreeing.length) {
          caveats.push(
            `${disagreeing.length} CVE(s) have a catalog score and an engine base score that disagree by 5+ points. Both have historically been called "TRIS". Cite whichever you use by its full field name.`,
          );
        }
        if (notScored.length) {
          caveats.push(`${notScored.length} CVE(s) could not be scored at all: ${notScored.join(", ")}.`);
        }

        const totalLayers = rows.reduce((n, r) => n + r.totalLayers, 0);
        const measured = rows.reduce((n, r) => n + r.measuredLayers, 0);

        return jsonResult(
          {
            mode,
            sector: sector ?? null,
            scoreAuthority: cfg.trisAuthority,
            scoreAuthorityNote: authorityNote(cfg.trisAuthority),
            bandThresholds: BAND_THRESHOLDS,
            rows,
            bandTally,
            requested: cveIds.length,
            scored: rows.length,
            notScored,
            notInCatalog,
            disagreeingScores: disagreeing,
            layerCoverage: {
              measuredLayers: measured,
              totalLayers,
              measuredFraction: totalLayers ? Math.round((measured / totalLayers) * 1000) / 1000 : null,
              note:
                "Fraction of all TRIS layers across all scored rows that were measured observations rather than imputed defaults. A low fraction means these composites largely reflect defaults, not this environment.",
            },
            caveats,
            units: SCORE_UNITS_LEGEND,
          },
          `Scored ${rows.length}/${cveIds.length} CVEs${sector ? ` (sector: ${sector})` : ""}; bands: ${bandTally.ACT} ACT / ${bandTally.ATTEND} ATTEND / ${bandTally.TRACK} TRACK / ${bandTally.MONITOR} MONITOR.` +
            (caveats.length ? ` ${caveats.length} caveat(s) apply — read \`caveats\` before charting any of these numbers.` : ""),
        );
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );
}

function summarize(row: ScoreRow, authority: string): string {
  const parts: string[] = [];
  if (row.trisCatalogScore_0to100 !== null) parts.push(`catalog ${row.trisCatalogScore_0to100}`);
  if (row.trisEngineBaseScore_0to100 !== null) parts.push(`engine base ${row.trisEngineBaseScore_0to100}`);
  if (row.trisEngineEnterpriseScore_0to100 !== null)
    parts.push(`engine enterprise ${row.trisEngineEnterpriseScore_0to100}`);
  const band = row.engineBand ? ` Band ${row.engineBand}.` : "";
  const layers = row.totalLayers ? ` ${row.measuredLayers}/${row.totalLayers} layers measured.` : "";
  const disagreement =
    row.trisCatalogVsEngineBaseDelta !== null && Math.abs(row.trisCatalogVsEngineBaseDelta) >= 5
      ? ` NOTE: the catalog and engine scores disagree by ${Math.abs(row.trisCatalogVsEngineBaseDelta)} points.`
      : "";
  const auth =
    authority === "unresolved" ? " Score authority is UNRESOLVED on this install — name the field you cite." : "";
  return `${row.cve}: ${parts.join(", ")}.${band}${layers}${disagreement}${auth}`;
}
