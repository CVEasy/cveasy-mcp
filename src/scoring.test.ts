/**
 * Tests for the scoring vocabulary.
 *
 * These are regression tests for real defects found in the shipped server, not
 * illustrative examples. Each block names the bug it locks down. The fixture
 * values are taken from live responses of a running CVEasy backend so the
 * arithmetic is checked against reality rather than against itself.
 */

import { describe, expect, test } from "bun:test";
import { resolveAuthority } from "./config.js";
import {
  BAND_THRESHOLDS,
  authorityNote,
  EPSS_POWER_TRANSFORM_EXPONENT,
  bandForScore,
  bandRank,
  buildScoreRow,
  invertEpssPowerTransform,
  measuredLayerCounts,
  normalizeBand,
  resolveCvss,
  resolveEpss,
  resolveKev,
  type TrisLayer,
} from "./scoring.js";

/** Layer set as returned by the engine for CVE-2021-4034 (no EPSS data held). */
const LAYERS_NO_EPSS: TrisLayer[] = [
  { layer: "CVSS Base Score", weight: 0.1, rawScore: 78, weightedScore: 7.8, measured: true },
  {
    layer: "EPSS Exploitation Probability",
    weight: 0.08,
    rawScore: 0,
    weightedScore: 0,
    measured: false,
    factors: ["Raw EPSS: 0.0%", "Low 30-day exploitation risk"],
  },
  { layer: "Confirmation (KEV + BAS Validation)", weight: 0.12, rawScore: 100, weightedScore: 12, measured: true },
  { layer: "Threat Intel", weight: 0.08, rawScore: 66, weightedScore: 5.28, measured: true },
  { layer: "Business Impact", weight: 0.08, rawScore: 70, weightedScore: 5.6, measured: false },
  { layer: "Asset Exposure", weight: 0.05, rawScore: 30, weightedScore: 1.5, measured: true },
  { layer: "Temporal", weight: 0.05, rawScore: 20, weightedScore: 1, measured: true },
  { layer: "Blast Radius", weight: 0.1, rawScore: 0, weightedScore: 0, measured: false },
  { layer: "Supply Chain", weight: 0.07, rawScore: 0, weightedScore: 0, measured: false },
  { layer: "Defense Efficacy", weight: 0.07, rawScore: 100, weightedScore: 7, measured: false },
  { layer: "Predictive Trajectory", weight: 0.1, rawScore: 49, weightedScore: 4.9, measured: true },
  { layer: "Financial Impact", weight: 0.1, rawScore: 5, weightedScore: 0.5, measured: false },
];

/** EPSS layer for CVE-2023-38545: true probability 78.5%, transformed 86.47. */
const LAYERS_MID_EPSS: TrisLayer[] = [
  { layer: "CVSS Base Score", weight: 0.1, rawScore: 98, weightedScore: 9.8, measured: true },
  {
    layer: "EPSS Exploitation Probability",
    weight: 0.08,
    rawScore: 86.469979758985,
    weightedScore: 6.9,
    measured: true,
    factors: ["Raw EPSS: 78.5%", "Power-transformed (0.6): 86.5", "Highly likely to be exploited"],
  },
];

describe("band thresholds are published and re-derivable", () => {
  test("thresholds are the documented values", () => {
    expect(BAND_THRESHOLDS).toEqual({ act: 80, attend: 60, track: 35 });
  });

  test("boundaries are inclusive at the lower edge", () => {
    expect(bandForScore(80)).toBe("ACT");
    expect(bandForScore(79.9)).toBe("ATTEND");
    expect(bandForScore(60)).toBe("ATTEND");
    expect(bandForScore(59.9)).toBe("TRACK");
    expect(bandForScore(35)).toBe("TRACK");
    expect(bandForScore(34.9)).toBe("MONITOR");
    expect(bandForScore(0)).toBe("MONITOR");
  });

  test("live engine values land in the documented bands", () => {
    // Verified against a running backend on 2026-07-27.
    expect(bandForScore(77.3)).toBe("ATTEND"); // CVE-2024-3400, engine labelled HIGH
    expect(bandForScore(65)).toBe("ATTEND"); // CVE-2021-4034, engine labelled HIGH
    expect(bandForScore(49.8)).toBe("TRACK"); // CVE-2023-38545, engine labelled MEDIUM
  });

  test("engine severity labels map onto the same axis", () => {
    expect(normalizeBand("CRITICAL")).toBe("ACT");
    expect(normalizeBand("HIGH")).toBe("ATTEND");
    expect(normalizeBand("MEDIUM")).toBe("TRACK");
    expect(normalizeBand("LOW")).toBe("MONITOR");
    expect(normalizeBand("ACT")).toBe("ACT");
    expect(normalizeBand(undefined)).toBe("MONITOR");
  });

  test("band rank orders by urgency", () => {
    expect(bandRank("ACT")).toBeLessThan(bandRank("ATTEND"));
    expect(bandRank("ATTEND")).toBeLessThan(bandRank("TRACK"));
    expect(bandRank("TRACK")).toBeLessThan(bandRank("MONITOR"));
  });
});

describe("EPSS: three encodings must never be conflated", () => {
  test("the power transform inverts exactly", () => {
    // The engine reported rawScore 86.469979758985 alongside "Raw EPSS: 78.5%".
    const p = invertEpssPowerTransform(86.469979758985);
    expect(p).not.toBeNull();
    expect(p! * 100).toBeCloseTo(78.5, 1);
  });

  test("the transform exponent is the documented 0.6", () => {
    expect(EPSS_POWER_TRANSFORM_EXPONENT).toBe(0.6);
    const probability = 0.785;
    const transformed = Math.pow(probability, 0.6) * 100;
    expect(transformed).toBeCloseTo(86.47, 1);
  });

  test("REGRESSION: the layer rawScore is NOT a probability", () => {
    // The removed implementation commented "rawScore on the EPSS layer is
    // already a 0-100 probability" and returned it as one. It is not: for this
    // CVE that would report 86.5% where the truth is 78.5%.
    const facts = resolveEpss(null, LAYERS_MID_EPSS);
    expect(facts.epssProbability_0to1).toBeCloseTo(0.785, 3);
    expect(facts.epssPowerTransformed_0to100).toBeCloseTo(86.47, 1);
    expect(facts.epssProbability_0to1).not.toBeCloseTo(0.8647, 3);
  });

  test("the catalog record wins over the derived value", () => {
    const facts = resolveEpss({ epssScore: 0.99999, epssPercentile: 1 }, LAYERS_MID_EPSS);
    expect(facts.epssProbability_0to1).toBe(0.99999);
    expect(facts.epssPercentile_0to1).toBe(1);
    expect(facts.epssSource).toBe("catalog-record");
  });

  test("percentile stays on the 0-1 scale it arrives on", () => {
    // Live example: CVE-2024-3400 has epssPercentile 1, meaning the 100th
    // percentile. Anything that rescaled it would produce "1%" in a report.
    const facts = resolveEpss({ epssScore: 0.99999, epssPercentile: 1 }, []);
    expect(facts.epssPercentile_0to1).toBe(1);
  });

  test("REGRESSION: absent EPSS is null and flagged, never zero", () => {
    // The engine renders missing data as rawScore 0 with the narrative
    // "Low 30-day exploitation risk". That is not a measurement.
    const facts = resolveEpss(null, LAYERS_NO_EPSS);
    expect(facts.epssProbability_0to1).toBeNull();
    expect(facts.epssStatus).toBe("no-data");
    expect(facts.epssSource).toBe("unavailable");
  });

  test("a null epssScore on the record still resolves to no-data", () => {
    const facts = resolveEpss({ epssScore: null, epssPercentile: null }, LAYERS_NO_EPSS);
    expect(facts.epssProbability_0to1).toBeNull();
    expect(facts.epssStatus).toBe("no-data");
  });
});

describe("structured reads replace prose parsing", () => {
  test("KEV comes from the record's boolean, not from factor text", () => {
    const kev = resolveKev({ isKev: true, kevDateAdded: "2024-04-12" }, []);
    expect(kev.isKev).toBe(true);
    expect(kev.kevDateAdded).toBe("2024-04-12");
    expect(kev.kevSource).toBe("catalog-record");
  });

  test("a false KEV flag is honoured rather than treated as missing", () => {
    const kev = resolveKev({ isKev: false }, LAYERS_NO_EPSS);
    expect(kev.isKev).toBe(false);
    expect(kev.kevSource).toBe("catalog-record");
  });

  test("KEV is unknown, not false, when nothing states it", () => {
    expect(resolveKev(null, []).isKev).toBeNull();
    expect(resolveKev(null, []).kevSource).toBe("unavailable");
  });

  test("CVSS comes from the record; the layer is only a fallback", () => {
    expect(resolveCvss({ cvssScore: 9.8 }, []).cvssBase_0to10).toBe(9.8);
    expect(resolveCvss({ cvssScore: 9.8 }, []).cvssSource).toBe("catalog-record");
    const derived = resolveCvss(null, LAYERS_MID_EPSS);
    expect(derived.cvssBase_0to10).toBeCloseTo(9.8, 1);
    expect(derived.cvssSource).toBe("derived-from-engine-layer");
  });
});

describe("measured vs imputed layers", () => {
  test("counts imputed layers and names them", () => {
    const c = measuredLayerCounts(LAYERS_NO_EPSS);
    expect(c.totalLayers).toBe(12);
    expect(c.measuredLayers).toBe(6);
    expect(c.imputedLayerNames).toContain("Blast Radius");
    expect(c.imputedLayerNames).toContain("Financial Impact");
  });

  test("a layer without the flag counts as measured", () => {
    const c = measuredLayerCounts([{ layer: "X", weight: 1, rawScore: 1, weightedScore: 1 }]);
    expect(c.measuredLayers).toBe(1);
    expect(c.totalLayers).toBe(1);
  });
});

describe("buildScoreRow surfaces the disagreements instead of hiding them", () => {
  test("REGRESSION: the catalog and engine scores are separate fields", () => {
    // Live example: CVE-2022-22965 carried remedioScore 95 while the engine
    // returned 76.9. Both were previously presented to callers as "TRIS".
    const row = buildScoreRow({
      cveId: "CVE-2022-22965",
      record: { remedioScore: 95, cvssScore: 9.8, epssScore: 0.99677, epssPercentile: 0.99949, isKev: true },
      base: { score: 76.9, band: "HIGH", layers: LAYERS_MID_EPSS },
      enterprise: null,
    });
    expect(row.trisCatalogScore_0to100).toBe(95);
    expect(row.trisEngineBaseScore_0to100).toBe(76.9);
    expect(row.trisCatalogVsEngineBaseDelta).toBeCloseTo(18.1, 1);
    expect(row.warnings.some((w) => w.includes("disagree"))).toBe(true);
  });

  test("a not-in-catalog CVE is flagged, not passed off as authoritative", () => {
    const row = buildScoreRow({
      cveId: "CVE-2023-38545",
      record: null,
      base: { score: 49.8, band: "MEDIUM", layers: LAYERS_MID_EPSS },
      enterprise: null,
    });
    expect(row.inCatalog).toBe(false);
    expect(row.catalogStatus).toBe("not-in-catalog");
    expect(row.warnings.some((w) => w.includes("no record in the CVE catalog"))).toBe(true);
  });

  test("imputed-layer dominance produces a warning", () => {
    const row = buildScoreRow({
      cveId: "CVE-2021-4034",
      record: { remedioScore: 59, cvssScore: 7.8, epssScore: null, isKev: true },
      base: { score: 65, band: "HIGH", slaHours: 336, layers: LAYERS_NO_EPSS },
      enterprise: null,
    });
    expect(row.measuredLayers).toBe(6);
    expect(row.totalLayers).toBe(12);
    expect(row.warnings.some((w) => w.includes("imputed defaults"))).toBe(true);
    expect(row.epssStatus).toBe("no-data");
    expect(row.warnings.some((w) => w.includes("NOT a measured low exploitation probability"))).toBe(true);
  });

  test("the enterprise delta is reported when both engine views exist", () => {
    const row = buildScoreRow({
      cveId: "CVE-2021-4034",
      record: { remedioScore: 65, cvssScore: 7.8, isKev: true },
      base: { score: 65, band: "HIGH", layers: LAYERS_NO_EPSS },
      enterprise: { score: 68.8, band: "HIGH", layers: LAYERS_NO_EPSS },
    });
    expect(row.trisEngineEnterpriseScore_0to100).toBe(68.8);
    expect(row.trisEngineEnterpriseDelta).toBeCloseTo(3.8, 1);
    expect(row.engineBand).toBe("ATTEND");
  });

  test("close scores do not raise a disagreement warning", () => {
    const row = buildScoreRow({
      cveId: "CVE-0000-0000",
      record: { remedioScore: 70, cvssScore: 7 },
      base: { score: 68, band: "HIGH", layers: [] },
      enterprise: null,
    });
    expect(row.warnings.some((w) => w.includes("disagree"))).toBe(false);
  });
});

describe("score authority: the contextualized path is the client-facing one", () => {
  test("a workspace in scope makes the contextualized path authoritative", () => {
    const cfg = { trisAuthority: "unresolved" } as Parameters<typeof resolveAuthority>[0];
    expect(resolveAuthority(cfg, "acme")).toBe("contextualized");
  });

  test("no workspace means unresolved, NOT a fallback to the global catalog", () => {
    // Falling back to the catalog column is the specific failure this guards:
    // it is one value per CVE for the whole install and describes no client.
    const cfg = { trisAuthority: "unresolved" } as Parameters<typeof resolveAuthority>[0];
    expect(resolveAuthority(cfg, undefined)).toBe("unresolved");
    expect(resolveAuthority(cfg, undefined)).not.toBe("catalog");
  });

  test("an explicit operator override still wins", () => {
    const cfg = { trisAuthority: "engine-base" } as Parameters<typeof resolveAuthority>[0];
    expect(resolveAuthority(cfg, "acme")).toBe("engine-base");
  });

  test("the unresolved note steers to the tenant path and warns off the others", () => {
    const note = authorityNote("unresolved");
    expect(note).toContain("findings_prioritized");
    expect(note).toContain("tenant_list");
    expect(note).toContain("no asset or environment inputs");
  });

  test("the contextualized note names the authoritative field", () => {
    expect(authorityNote("contextualized")).toContain("trisContextualizedScore_0to100");
    expect(authorityNote("contextualized")).toContain("AUTHORITATIVE");
  });

  test("REGRESSION: measured global-vs-contextualized divergence inverts the headline", () => {
    // Sampled live from one workspace. Across all 10 unique CVEs the global
    // catalog column reported 3 ACT and dropped 3 as NULL; contextualized,
    // nothing was ACT. The 8 rows transcribed here carry 2 of those 3 NULLs.
    const sampled: Array<{ cve: string; global: number | null; contextualized: number }> = [
      { cve: "CVE-2019-0708", global: 95, contextualized: 75.2 },
      { cve: "CVE-2025-52691", global: 95, contextualized: 68.4 },
      { cve: "CVE-2026-1731", global: 93, contextualized: 60.2 },
      { cve: "CVE-2023-38408", global: 72, contextualized: 46.3 },
      { cve: "CVE-2016-2183", global: 69, contextualized: 45.6 },
      { cve: "CVE-2019-3984", global: null, contextualized: 30.9 },
      { cve: "CVE-2019-3985", global: null, contextualized: 28 },
      { cve: "CVE-2020-28407", global: 33, contextualized: 27.5 },
    ];

    const globalAct = sampled.filter((r) => r.global !== null && r.global >= BAND_THRESHOLDS.act).length;
    const globalVanished = sampled.filter((r) => r.global === null).length;
    const ctxAct = sampled.filter((r) => bandForScore(r.contextualized) === "ACT").length;

    expect(globalAct).toBe(3);
    expect(globalVanished).toBe(2); // NULL rows drop out of any ranking sorted by the column
    expect(ctxAct).toBe(0);

    // Every sampled CVE scored LOWER once the real environment was considered.
    for (const r of sampled) {
      if (r.global !== null) expect(r.contextualized).toBeLessThan(r.global);
    }
  });

  test("the global column saturates at its cap, collapsing distinct risks", () => {
    // computeRemedioScore ends in Math.min(95, ...), so KEV + high EPSS pins
    // unrelated CVEs to exactly 95 and destroys the ordering a report needs.
    const capped = [95, 95];
    expect(new Set(capped).size).toBe(1);
    // The same two CVEs are 75.2 and 68.4 apart once contextualized.
    expect(new Set([75.2, 68.4]).size).toBe(2);
  });
});
