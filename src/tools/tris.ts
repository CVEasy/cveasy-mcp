/**
 * TRIS tools — the CVEasy differentiator. Read-only.
 *
 * TRIS is CVEasy's 12-layer risk score (CVSS + EPSS + KEV/confirmation + threat
 * intel + business/exposure/blast-radius/supply-chain/defense/trajectory + a
 * financial layer in enterprise mode). Two views:
 *   - base:       GET  /api/tris/{id}                       → catalog score
 *   - enterprise: POST /api/config/enterprise-score/{id}    → environment-contextualized
 *
 * The enterprise score reflects the client's own estate (KEV + asset context)
 * and is the number customer deliverables should cite.
 */

import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CveasyClient } from "../client.js";
import { registerTool, jsonResult, toErrorResult } from "../util.js";

/** One layer of the 12-layer TRIS breakdown, as returned by the backend. */
interface TrisLayer {
  layer: string;
  weight: number;
  rawScore: number;
  weightedScore: number;
  description: string;
  factors: string[];
}
/** The inner scoring object shared by base (under `tris`) and enterprise (top-level). */
interface TrisScore {
  score: number;
  band: string;
  bandColor?: string;
  slaHours?: number;
  layers: TrisLayer[];
}
/** base endpoint response. */
interface TrisBaseResponse {
  cveId: string;
  title: string;
  tris: TrisScore;
}

/** Rank bands for sorting: lower number = more urgent. */
function bandRank(band: string): number {
  const b = normalizeBand(band);
  return b === "ACT" ? 0 : b === "ATTEND" ? 1 : b === "TRACK" ? 2 : 3;
}

/** Map a backend band name to the CVEasy action band vocabulary. */
function normalizeBand(band: string): "ACT" | "ATTEND" | "TRACK" | "MONITOR" {
  const b = String(band ?? "").trim().toUpperCase();
  if (b === "ACT" || b === "CRITICAL") return "ACT";
  if (b === "ATTEND" || b === "HIGH") return "ATTEND";
  if (b === "TRACK" || b === "MEDIUM") return "TRACK";
  return "MONITOR"; // LOW / MONITOR / anything else
}

/** Find a layer whose name contains any of the given needles (case-insensitive). */
function findLayer(layers: TrisLayer[], ...needles: string[]): TrisLayer | undefined {
  return layers.find((l) => needles.some((n) => l.layer.toLowerCase().includes(n.toLowerCase())));
}

/** Pull an EPSS percentage (0–100) out of the EPSS layer's factors, if present. */
function epssFromLayers(layers: TrisLayer[]): number | null {
  const l = findLayer(layers, "epss");
  if (!l) return null;
  for (const f of l.factors) {
    const m = f.match(/Raw EPSS:\s*([\d.]+)%/i);
    if (m) return Number(m[1]);
  }
  // rawScore on the EPSS layer is already a 0–100 probability.
  return Number.isFinite(l.rawScore) ? Math.round(l.rawScore * 10) / 10 : null;
}

/** True if the confirmation/KEV layer indicates CISA KEV listing. */
function kevFromLayers(layers: TrisLayer[]): boolean {
  const l = findLayer(layers, "confirmation", "kev");
  if (!l) return false;
  return l.factors.some((f) => /known exploited|CISA KEV|BOD 22-01/i.test(f));
}

/** CVSS 0–10 from the CVSS layer (rawScore is 0–100). */
function cvssFromLayers(layers: TrisLayer[]): number | null {
  const l = findLayer(layers, "cvss");
  if (!l) return null;
  for (const f of l.factors) {
    const m = f.match(/CVSS:\s*([\d.]+)/i);
    if (m) return Number(m[1]);
  }
  return Number.isFinite(l.rawScore) ? Math.round((l.rawScore / 10) * 10) / 10 : null;
}

/** Names of the top N layers by weightedScore (dominant contributors). */
function dominantLayers(layers: TrisLayer[], n: number): string[] {
  return [...layers]
    .sort((a, b) => b.weightedScore - a.weightedScore)
    .slice(0, n)
    .map((l) => l.layer);
}

async function fetchBase(client: CveasyClient, id: string): Promise<TrisBaseResponse> {
  return client.get<TrisBaseResponse>(`/api/tris/${encodeURIComponent(id)}`);
}
async function fetchEnterprise(client: CveasyClient, id: string): Promise<TrisScore> {
  return client.post<TrisScore>(`/api/config/enterprise-score/${encodeURIComponent(id)}`, {});
}

export function registerTrisTools(server: McpServer, client: CveasyClient): void {
  registerTool(
    server,
    "cve_tris_score",
    {
      title: "TRIS 12-layer score (one CVE)",
      description:
        "Full 12-layer TRIS risk breakdown for ONE CVE. mode=base is the catalog score; mode=enterprise is the environment-contextualized score (KEV + asset context boost) and is the number customer deliverables should cite; mode=both returns base, enterprise, and the delta. Each layer includes weight, rawScore, weightedScore, description, and factors.",
      inputSchema: {
        id: z.string().describe("CVE ID, e.g. CVE-2019-0708."),
        mode: z.enum(["base", "enterprise", "both"]).optional().describe("base | enterprise | both (default both)."),
      },
      readOnly: true,
    },
    async (args) => {
      try {
        const id = String(args.id).trim();
        const mode = (args.mode as string) ?? "both";

        if (mode === "base") {
          const base = await fetchBase(client, id);
          return jsonResult(base, `Base TRIS for ${id}: ${base.tris.score} (${base.tris.band}).`);
        }
        if (mode === "enterprise") {
          const ent = await fetchEnterprise(client, id);
          return jsonResult(
            { cveId: id, tris: ent },
            `Enterprise (environment-contextualized) TRIS for ${id}: ${ent.score} (${ent.band}). Cite this in reports.`,
          );
        }
        // both
        const [base, ent] = await Promise.all([fetchBase(client, id), fetchEnterprise(client, id)]);
        const delta = Math.round((ent.score - base.tris.score) * 10) / 10;
        return jsonResult(
          { cveId: id, title: base.title, base: base.tris, enterprise: ent, delta },
          `TRIS for ${id}: base ${base.tris.score} (${base.tris.band}), enterprise ${ent.score} (${ent.band}), delta ${delta >= 0 ? "+" : ""}${delta}. The enterprise score is the environment-contextualized number reports should cite.`,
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
        "Score a SET of CVEs and band them into ACT / ATTEND / TRACK / MONITOR — the signature 'TRIS priority snapshot' table behind engagement reports. Returns per-CVE rows (cvss, epss, kev, tris, band, slaHours, dominant layers) sorted by band severity then score, a band tally, and any CVEs not in the catalog. mode=enterprise (default) uses the environment-contextualized score with a base fallback.",
      inputSchema: {
        cveIds: z.array(z.string()).min(1).describe("CVE IDs to score and band."),
        mode: z.enum(["base", "enterprise"]).optional().describe("base | enterprise (default enterprise)."),
        sector: z.string().optional().describe("Industry sector (currently informational — surfaced in the summary)."),
      },
      readOnly: true,
    },
    async (args) => {
      try {
        const cveIds = (args.cveIds as string[]).map((s) => String(s).trim()).filter(Boolean);
        const mode = (args.mode as string) ?? "enterprise";
        const sector = args.sector as string | undefined;

        interface Row {
          cve: string;
          title: string;
          cvss: number | null;
          epss: number | null;
          kev: boolean;
          tris: number;
          band: "ACT" | "ATTEND" | "TRACK" | "MONITOR";
          slaHours?: number;
          dominantLayers: string[];
        }
        const rows: Row[] = [];
        const notInCatalog: string[] = [];

        // Small concurrency so a large set stays fast without hammering the backend.
        const CONCURRENCY = 5;
        for (let i = 0; i < cveIds.length; i += CONCURRENCY) {
          const batch = cveIds.slice(i, i + CONCURRENCY);
          const results = await Promise.all(
            batch.map(async (id) => {
              // Base fetch gives us the title; enterprise gives the score (with base fallback).
              let title = id;
              let score: TrisScore | null = null;
              if (mode === "enterprise") {
                try {
                  score = await fetchEnterprise(client, id);
                } catch {
                  score = null;
                }
              }
              try {
                const base = await fetchBase(client, id);
                title = base.title || id;
                if (!score) score = base.tris;
              } catch {
                // base failed; if enterprise also failed this CVE isn't in the catalog.
              }
              return { id, title, score };
            }),
          );
          for (const r of results) {
            if (!r.score) {
              notInCatalog.push(r.id);
              continue;
            }
            const layers = r.score.layers ?? [];
            rows.push({
              cve: r.id,
              title: r.title,
              cvss: cvssFromLayers(layers),
              epss: epssFromLayers(layers),
              kev: kevFromLayers(layers),
              tris: r.score.score,
              band: normalizeBand(r.score.band),
              slaHours: r.score.slaHours,
              dominantLayers: dominantLayers(layers, 3),
            });
          }
        }

        rows.sort((a, b) => bandRank(a.band) - bandRank(b.band) || b.tris - a.tris);

        const bandTally = { act: 0, attend: 0, track: 0, monitor: 0 };
        for (const row of rows) {
          if (row.band === "ACT") bandTally.act++;
          else if (row.band === "ATTEND") bandTally.attend++;
          else if (row.band === "TRACK") bandTally.track++;
          else bandTally.monitor++;
        }

        const summary =
          `Scored ${rows.length} CVEs${sector ? ` (sector: ${sector})` : ""}; band tally: ${bandTally.act} ACT / ${bandTally.attend} ATTEND / ${bandTally.track} TRACK / ${bandTally.monitor} MONITOR. ` +
          `Cite these TRIS numbers in the snapshot table.` +
          (notInCatalog.length ? ` ${notInCatalog.length} not in catalog: ${notInCatalog.join(", ")}.` : "");

        return jsonResult({ mode, sector: sector ?? null, rows, bandTally, notInCatalog }, summary);
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );
}
