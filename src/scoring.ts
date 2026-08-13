/**
 * Canonical scoring vocabulary for CVEasy risk numbers.
 *
 * This module exists because the same CVE can carry SEVERAL different numbers
 * that have all, at one time or another, been called "TRIS", and several
 * different encodings of EPSS. A report that mixes them is numerically
 * indefensible. Everything a tool emits about a score should be built here so
 * the units and the provenance of each number are unambiguous.
 *
 * ── The two TRIS score paths ────────────────────────────────────────────────
 *
 * 1. CATALOG score  (`trisCatalogScore_0to100`)
 *    Persisted on the CVE record as the wire field `remedioScore`. This is the
 *    number the backend's list/browse/top-risk endpoints sort by, and the input
 *    to the Priority Board's P0–P3 derivation. It is a stored value, refreshed
 *    by enrichment.
 *
 * 2. ENGINE score   (`trisEngineBaseScore_0to100` / `trisEngineEnterpriseScore_0to100`)
 *    Computed live by the 12-layer TRIS engine — `GET /api/tris/{id}` for the
 *    catalog-context ("base") view and `POST /api/config/enterprise-score/{id}`
 *    for the environment-contextualized ("enterprise") view.
 *
 * These two paths DO NOT AGREE. Verified example, same instant, same install:
 * CVE-2022-22965 → catalog 95, engine base 76.9. Both were previously described
 * to callers as "TRIS".
 *
 * This module deliberately does NOT decide which one is authoritative. Which
 * score the CVEasy UI presents to a client is under active investigation and
 * has been observed to differ between tenants. The authority is therefore a
 * DOCUMENTED, CONFIGURABLE FIELD (`scoreAuthority`, see CVEASY_TRIS_AUTHORITY)
 * that defaults to "unresolved", not a hardcoded assumption. Every payload
 * carries all available scores as first-class, separately-named fields so a
 * consumer can chart the right one once the question is settled — and can see
 * the disagreement in the meantime.
 *
 * ── EPSS encodings ──────────────────────────────────────────────────────────
 *
 * Three different numbers, all previously exposed as bare "epss":
 *   - epssProbability_0to1       CVE record `epssScore`. 0–1 probability of
 *                                exploitation in the next 30 days.
 *   - epssPercentile_0to1        CVE record `epssPercentile`. 0–1, NOT 0–100.
 *                                A value of 1 means the 100th percentile.
 *   - epssPowerTransformed_0to100 The TRIS EPSS layer's `rawScore`. This is
 *                                probability ** 0.6 * 100, a scoring input —
 *                                NOT a probability and NOT a percentile.
 *
 * Naming carries the range so a caller cannot mistake one for another.
 */

/** Exponent the TRIS engine applies to EPSS probability before scaling to 0–100. */
export const EPSS_POWER_TRANSFORM_EXPONENT = 0.6;

/**
 * TRIS action-band thresholds, applied to a 0–100 TRIS score.
 * Published so a client can independently re-derive any band this server states.
 */
export const BAND_THRESHOLDS = { act: 80, attend: 60, track: 35 } as const;

export type ActionBand = "ACT" | "ATTEND" | "TRACK" | "MONITOR";

/** Derive the action band for a 0–100 TRIS score. The published rule. */
export function bandForScore(score: number): ActionBand {
  if (score >= BAND_THRESHOLDS.act) return "ACT";
  if (score >= BAND_THRESHOLDS.attend) return "ATTEND";
  if (score >= BAND_THRESHOLDS.track) return "TRACK";
  return "MONITOR";
}

/** Sort rank for a band: lower is more urgent. */
export function bandRank(band: ActionBand): number {
  return band === "ACT" ? 0 : band === "ATTEND" ? 1 : band === "TRACK" ? 2 : 3;
}

/**
 * Map a band label from any of the vocabularies in play onto the TRIS action
 * band. The TRIS engine returns CRITICAL/HIGH/MEDIUM/LOW; reports use
 * ACT/ATTEND/TRACK/MONITOR. These are the SAME thresholds under two names.
 */
export function normalizeBand(band: unknown): ActionBand {
  const b = String(band ?? "").trim().toUpperCase();
  if (b === "ACT" || b === "CRITICAL") return "ACT";
  if (b === "ATTEND" || b === "HIGH") return "ATTEND";
  if (b === "TRACK" || b === "MEDIUM") return "TRACK";
  return "MONITOR";
}

/**
 * The published band crosswalk. Three banding vocabularies are live in CVEasy
 * simultaneously and two of them are NOT the same axis. Stating this is what
 * lets a client re-derive a band instead of trusting one.
 */
export const BAND_CROSSWALK = {
  note:
    "Three banding vocabularies are in play. The TRIS action bands and the TRIS engine severity labels are the SAME axis under two names. The Priority Board's P0-P3 is a DIFFERENT axis: it is derived from the CATALOG score plus additive signal bonuses, not from the 12-layer engine score, so a CVE can be P0 and ATTEND at the same time without either being wrong.",
  trisActionBands: [
    { band: "ACT", scoreRange: ">= 80", engineSeverityLabel: "CRITICAL" },
    { band: "ATTEND", scoreRange: "60 - 79.9", engineSeverityLabel: "HIGH" },
    { band: "TRACK", scoreRange: "35 - 59.9", engineSeverityLabel: "MEDIUM" },
    { band: "MONITOR", scoreRange: "< 35", engineSeverityLabel: "LOW" },
  ],
  priorityBoardBands: {
    axis: "priorityScore",
    derivation:
      "priorityScore = (trisCatalogScore_0to100, or cvssBase_0to10 * 10 when the catalog score is absent, else 50) + 20 if CISA KEV + 8 if public PoC + 10 if wormable + 8 if ransomware signal + min(10, attackerScore * 0.4) + min(15, round(log10(affectedAssetCount + 1) * 10)); clamped to 0-100.",
    bands: [
      { band: "P0", scoreRange: ">= 90", targetSlaDays: 3 },
      { band: "P1", scoreRange: "75 - 89", targetSlaDays: 7 },
      { band: "P2", scoreRange: "60 - 74", targetSlaDays: 14 },
      { band: "P3", scoreRange: "< 60", targetSlaDays: 30 },
    ],
    slaOverride: "A CISA KEV listing overrides the band SLA to 1 day.",
    warning:
      "Because priorityScore is built on the CATALOG score, the Priority Board and any engine-score view can disagree sharply on the same CVE. Do not present P0-P3 and ACT/ATTEND/TRACK/MONITOR as the same statement in one report without saying which axis each came from.",
  },
  severityLabels: {
    axis: "CVSS base severity as published by NVD",
    note:
      "cve_search / cve_get / posture_metrics_summary also carry a CRITICAL/HIGH/MEDIUM/LOW `severity` that is the NVD CVSS severity of the CVE itself. It is NOT a TRIS band and NOT a priority band. Three fields can all say 'HIGH' and mean three different things.",
  },
} as const;

/** Which score path a payload treats as authoritative. */
export type ScoreAuthority =
  | "unresolved"
  | "contextualized"
  | "catalog"
  | "engine-base"
  | "engine-enterprise";

/**
 * Human-readable statement of the authority setting, embedded in payloads so a
 * report author can see WHY a number was or was not designated authoritative.
 */
export function authorityNote(authority: ScoreAuthority): string {
  switch (authority) {
    case "contextualized":
      return "AUTHORITATIVE: the tenant-scoped contextualized TRIS (trisContextualizedScore_0to100), computed per finding (asset x CVE) over this workspace's own canonical_assets and scanner_findings. This is the only score path that reflects the client's actual environment, and it is the number a client deliverable must cite. Read it with `findings_prioritized`, or with `priority_set` given a `tenant`.";
    case "catalog":
      return "Configured authority: the CATALOG score (trisCatalogScore_0to100) is the number to cite. Set via CVEASY_TRIS_AUTHORITY.";
    case "engine-base":
      return "Configured authority: the ENGINE BASE score (trisEngineBaseScore_0to100) is the number to cite. Set via CVEASY_TRIS_AUTHORITY.";
    case "engine-enterprise":
      return "Configured authority: the ENGINE ENTERPRISE score (trisEngineEnterpriseScore_0to100) is the number to cite. Set via CVEASY_TRIS_AUTHORITY.";
    default:
      return "UNRESOLVED because no workspace is in scope. NONE of the scores in this payload is defensible in a client deliverable: the catalog score is a single global value per CVE for the entire install with no asset or environment inputs, and the engine views hardcode a single medium-criticality asset. The authoritative number is the tenant-scoped contextualized TRIS - call `findings_prioritized` with a `tenant`, or pass `tenant` to `priority_set`. Use `tenant_list` to find the workspace slug. If you report anything from this payload anyway, name the exact field and state that it is not environment-contextualized.";
  }
}

// ── TRIS engine layer reads (structured, never prose-parsed) ────────────────

/**
 * One layer of the 12-layer TRIS breakdown as returned by the backend.
 *
 * `measured` is the load-bearing field: false means the layer contributed an
 * IMPUTED DEFAULT rather than an observation. A composite score whose layers
 * are mostly unmeasured is not a measurement of this environment, and a
 * defensible report has to be able to say so.
 */
export interface TrisLayer {
  layer: string;
  weight: number;
  rawScore: number;
  weightedScore: number;
  /** false = imputed default, not an observation of this environment. */
  measured?: boolean;
  description?: string;
  factors?: string[];
}

/** The scoring object shared by the base and enterprise engine endpoints. */
export interface TrisScore {
  score: number;
  band: string;
  bandColor?: string;
  slaHours?: number;
  layers?: TrisLayer[];
}

/** Response shape of `GET /api/tris/{id}`. */
export interface TrisBaseResponse {
  cveId: string;
  title: string;
  tris: TrisScore;
}

/**
 * The CVE catalog record fields this module reads. These are STRUCTURED fields
 * on the record — reading them is what replaced the previous implementation's
 * regex-scraping of English out of `layers[].factors`.
 */
export interface CveRecordFacts {
  cvssScore?: number | null;
  epssScore?: number | null;
  epssPercentile?: number | null;
  isKev?: boolean | null;
  kevDateAdded?: string | null;
  remedioScore?: number | null;
  severity?: string | null;
  title?: string | null;
  hasPublicPoc?: boolean | null;
  wormable?: boolean | null;
  ransomwareSignal?: boolean | null;
}

/** Find a layer by case-insensitive substring match on its name. */
export function findLayer(layers: TrisLayer[], ...needles: string[]): TrisLayer | undefined {
  return layers.find((l) => needles.some((n) => String(l.layer ?? "").toLowerCase().includes(n.toLowerCase())));
}

/** Count how many layers are measured observations vs imputed defaults. */
export function measuredLayerCounts(layers: TrisLayer[]): {
  measuredLayers: number;
  totalLayers: number;
  imputedLayerNames: string[];
} {
  const imputed = layers.filter((l) => l.measured === false).map((l) => l.layer);
  return {
    measuredLayers: layers.filter((l) => l.measured !== false).length,
    totalLayers: layers.length,
    imputedLayerNames: imputed,
  };
}

/** Names of the top N layers by weighted contribution to the composite. */
export function dominantLayers(layers: TrisLayer[], n: number): string[] {
  return [...layers]
    .filter((l) => Number.isFinite(l.weightedScore))
    .sort((a, b) => b.weightedScore - a.weightedScore)
    .slice(0, n)
    .map((l) => l.layer);
}

/**
 * Invert the TRIS engine's EPSS power transform to recover the underlying
 * probability: rawScore = (p ** 0.6) * 100, so p = (rawScore / 100) ** (1/0.6).
 *
 * Used ONLY as a documented fallback when the CVE catalog record is unavailable
 * (e.g. the engine scored a CVE that is not in the catalog). It is exact —
 * verified against the engine's own reported value — but it is a derivation,
 * and any payload built from it says so via `epssSource`.
 */
export function invertEpssPowerTransform(rawScore0to100: number): number | null {
  if (!Number.isFinite(rawScore0to100) || rawScore0to100 < 0) return null;
  const p = Math.pow(rawScore0to100 / 100, 1 / EPSS_POWER_TRANSFORM_EXPONENT);
  if (!Number.isFinite(p)) return null;
  return Math.min(1, Math.max(0, p));
}

/** Where a resolved EPSS figure came from. */
export type EpssSource = "catalog-record" | "derived-from-engine-layer" | "unavailable";

export interface EpssFacts {
  /** 0–1 probability of exploitation in the next 30 days. null when unknown. */
  epssProbability_0to1: number | null;
  /** 0–1 percentile rank. NOT 0–100. null when unknown. */
  epssPercentile_0to1: number | null;
  /** The engine's scoring input: probability ** 0.6 * 100. Not a probability. */
  epssPowerTransformed_0to100: number | null;
  /** Provenance of the probability figure. */
  epssSource: EpssSource;
  /**
   * "measured" | "no-data". The engine emits rawScore 0 with a "Low 30-day
   * exploitation risk" narrative when EPSS data is simply ABSENT. That is not a
   * measured finding of low risk and must never be charted as one.
   */
  epssStatus: "measured" | "no-data";
}

/**
 * Resolve EPSS into unambiguous, unit-suffixed fields.
 *
 * Precedence: the structured catalog record first, the inverted engine layer
 * second, "no data" last. Absent data is reported as null + "no-data" — never
 * as zero.
 */
export function resolveEpss(record: CveRecordFacts | null, layers: TrisLayer[]): EpssFacts {
  const epssLayer = findLayer(layers, "epss");
  const transformed =
    epssLayer && Number.isFinite(epssLayer.rawScore) ? Math.round(epssLayer.rawScore * 1e6) / 1e6 : null;

  // The engine flags an unmeasured EPSS layer explicitly. Trust that over the
  // rawScore, which is 0 for both "no data" and a genuine floor.
  const layerSaysNoData = epssLayer?.measured === false;

  const recProb = record?.epssScore;
  if (typeof recProb === "number" && Number.isFinite(recProb)) {
    const recPct = record?.epssPercentile;
    return {
      epssProbability_0to1: recProb,
      epssPercentile_0to1: typeof recPct === "number" && Number.isFinite(recPct) ? recPct : null,
      epssPowerTransformed_0to100: transformed,
      epssSource: "catalog-record",
      epssStatus: "measured",
    };
  }

  if (!layerSaysNoData && transformed !== null && transformed > 0) {
    return {
      epssProbability_0to1: invertEpssPowerTransform(transformed),
      epssPercentile_0to1: null,
      epssPowerTransformed_0to100: transformed,
      epssSource: "derived-from-engine-layer",
      epssStatus: "measured",
    };
  }

  return {
    epssProbability_0to1: null,
    epssPercentile_0to1: null,
    epssPowerTransformed_0to100: transformed,
    epssSource: "unavailable",
    epssStatus: "no-data",
  };
}

/** Where a resolved KEV flag came from. */
export type KevSource = "catalog-record" | "engine-layer" | "unavailable";

export interface KevFacts {
  isKev: boolean | null;
  kevDateAdded: string | null;
  kevSource: KevSource;
}

/**
 * Resolve CISA KEV listing from structured fields.
 *
 * The previous implementation matched /known exploited|CISA KEV|BOD 22-01/i
 * against the layer's English `factors` strings. This reads `isKev` off the
 * record, and falls back to the confirmation layer's `measured`/`rawScore`
 * only when there is no record at all.
 */
export function resolveKev(record: CveRecordFacts | null, layers: TrisLayer[]): KevFacts {
  if (record && typeof record.isKev === "boolean") {
    return {
      isKev: record.isKev,
      kevDateAdded: record.kevDateAdded ?? null,
      kevSource: "catalog-record",
    };
  }
  const conf = findLayer(layers, "confirmation", "kev");
  if (conf && conf.measured !== false && Number.isFinite(conf.rawScore)) {
    // The confirmation layer saturates at 100 when the CVE is KEV-listed or
    // BAS-confirmed. It cannot distinguish the two, so this is only ever used
    // as a last resort and is marked as such.
    return { isKev: conf.rawScore >= 100, kevDateAdded: null, kevSource: "engine-layer" };
  }
  return { isKev: null, kevDateAdded: null, kevSource: "unavailable" };
}

/** Resolve the CVSS base score (0–10) from structured fields. */
export function resolveCvss(record: CveRecordFacts | null, layers: TrisLayer[]): {
  cvssBase_0to10: number | null;
  cvssSource: "catalog-record" | "derived-from-engine-layer" | "unavailable";
} {
  if (record && typeof record.cvssScore === "number" && Number.isFinite(record.cvssScore)) {
    return { cvssBase_0to10: record.cvssScore, cvssSource: "catalog-record" };
  }
  const l = findLayer(layers, "cvss");
  if (l && l.measured !== false && Number.isFinite(l.rawScore)) {
    // The CVSS layer's rawScore is the base score scaled to 0–100.
    return { cvssBase_0to10: Math.round((l.rawScore / 10) * 10) / 10, cvssSource: "derived-from-engine-layer" };
  }
  return { cvssBase_0to10: null, cvssSource: "unavailable" };
}

/** A fully-specified, unit-unambiguous score row for one CVE. */
export interface ScoreRow {
  cve: string;
  title: string;
  /** false = the engine produced a score for a CVE with no catalog record. */
  inCatalog: boolean;
  catalogStatus: string;

  cvssBase_0to10: number | null;
  cvssSource: string;

  epssProbability_0to1: number | null;
  epssPercentile_0to1: number | null;
  epssPowerTransformed_0to100: number | null;
  epssSource: EpssSource;
  epssStatus: "measured" | "no-data";

  isKev: boolean | null;
  kevDateAdded: string | null;
  kevSource: KevSource;

  trisCatalogScore_0to100: number | null;
  trisEngineBaseScore_0to100: number | null;
  trisEngineEnterpriseScore_0to100: number | null;
  /** enterprise - base, when both are present. */
  trisEngineEnterpriseDelta: number | null;
  /** catalog - engine base, when both are present. The disagreement, stated. */
  trisCatalogVsEngineBaseDelta: number | null;

  /** Band derived from the engine score under the published thresholds. */
  engineBand: ActionBand | null;
  /** Band the backend itself labelled the engine score with. */
  engineBandLabel: string | null;
  slaHours: number | null;

  measuredLayers: number;
  totalLayers: number;
  imputedLayerNames: string[];
  dominantLayers: string[];

  warnings: string[];
}

export interface BuildScoreRowInput {
  cveId: string;
  record: CveRecordFacts | null;
  base: TrisScore | null;
  enterprise: TrisScore | null;
}

/**
 * Assemble a ScoreRow from whatever sources resolved, with every number named
 * for its unit and every gap stated rather than filled with a plausible zero.
 */
export function buildScoreRow(input: BuildScoreRowInput): ScoreRow {
  const { cveId, record, base, enterprise } = input;
  // Prefer the enterprise layer set when present: it is the environment-aware view.
  const layers = (enterprise?.layers ?? base?.layers ?? []) as TrisLayer[];
  const counts = measuredLayerCounts(layers);
  const epss = resolveEpss(record, layers);
  const kev = resolveKev(record, layers);
  const cvss = resolveCvss(record, layers);

  const catalogScore = typeof record?.remedioScore === "number" ? record.remedioScore : null;
  const baseScore = typeof base?.score === "number" ? base.score : null;
  const entScore = typeof enterprise?.score === "number" ? enterprise.score : null;
  const engineScore = entScore ?? baseScore;

  const round1 = (n: number): number => Math.round(n * 10) / 10;

  const warnings: string[] = [];
  if (!record) {
    warnings.push(
      `${cveId} has no record in the CVE catalog. Any score shown was produced by the TRIS engine from defaults, and CVSS/EPSS/KEV could not be read from a structured record.`,
    );
  }
  if (epss.epssStatus === "no-data") {
    warnings.push(
      `${cveId} has no EPSS data. This is NOT a measured low exploitation probability — the field is null, not zero. Do not chart it as 0%.`,
    );
  }
  if (counts.totalLayers > 0 && counts.measuredLayers < counts.totalLayers) {
    warnings.push(
      `${cveId}: ${counts.totalLayers - counts.measuredLayers} of ${counts.totalLayers} TRIS layers are imputed defaults rather than measurements of this environment (${counts.imputedLayerNames.join(", ")}). The composite is not fully environment-derived.`,
    );
  }
  if (catalogScore !== null && baseScore !== null && Math.abs(catalogScore - baseScore) >= 5) {
    warnings.push(
      `${cveId}: the catalog score (${catalogScore}) and the engine base score (${round1(baseScore)}) disagree by ${round1(Math.abs(catalogScore - baseScore))} points. Both have historically been called "TRIS". State which one you are citing by its full field name.`,
    );
  }

  return {
    cve: cveId,
    title: record?.title || base?.band ? (record?.title ?? cveId) : cveId,
    inCatalog: record !== null,
    catalogStatus: record !== null ? "in-catalog" : "not-in-catalog",

    cvssBase_0to10: cvss.cvssBase_0to10,
    cvssSource: cvss.cvssSource,

    epssProbability_0to1: epss.epssProbability_0to1,
    epssPercentile_0to1: epss.epssPercentile_0to1,
    epssPowerTransformed_0to100: epss.epssPowerTransformed_0to100,
    epssSource: epss.epssSource,
    epssStatus: epss.epssStatus,

    isKev: kev.isKev,
    kevDateAdded: kev.kevDateAdded,
    kevSource: kev.kevSource,

    trisCatalogScore_0to100: catalogScore,
    trisEngineBaseScore_0to100: baseScore === null ? null : round1(baseScore),
    trisEngineEnterpriseScore_0to100: entScore === null ? null : round1(entScore),
    trisEngineEnterpriseDelta: entScore !== null && baseScore !== null ? round1(entScore - baseScore) : null,
    trisCatalogVsEngineBaseDelta:
      catalogScore !== null && baseScore !== null ? round1(catalogScore - baseScore) : null,

    engineBand: engineScore === null ? null : bandForScore(engineScore),
    engineBandLabel: (enterprise?.band ?? base?.band ?? null) as string | null,
    slaHours: (enterprise?.slaHours ?? base?.slaHours ?? null) as number | null,

    measuredLayers: counts.measuredLayers,
    totalLayers: counts.totalLayers,
    imputedLayerNames: counts.imputedLayerNames,
    dominantLayers: dominantLayers(layers, 3),

    warnings,
  };
}

/** The units legend embedded in every scoring payload. */
export const SCORE_UNITS_LEGEND = {
  cvssBase_0to10: "CVSS v3.x base score, 0-10, as published by NVD.",
  epssProbability_0to1: "EPSS probability of exploitation in the next 30 days, 0-1. Multiply by 100 for a percentage.",
  epssPercentile_0to1:
    "EPSS percentile rank, 0-1 (NOT 0-100). A value of 1 is the 100th percentile. Multiply by 100 to state a percentile.",
  epssPowerTransformed_0to100:
    "The TRIS engine's internal EPSS scoring input: (probability ** 0.6) * 100. This is NEITHER a probability NOR a percentile. Never present it to a client as either.",
  trisCatalogScore_0to100:
    "Stored catalog risk score (wire field `remedioScore`). What the backend's browse/top-risk endpoints sort by and what the Priority Board is built from.",
  trisEngineBaseScore_0to100: "Live 12-layer TRIS engine score in catalog context, 0-100.",
  trisEngineEnterpriseScore_0to100:
    "Live 12-layer TRIS engine score contextualized to this environment's assets, 0-100.",
  measuredLayers:
    "How many of the 12 TRIS layers were measured observations. The remainder are imputed defaults; a composite built mostly from defaults is not a measurement of this environment.",
} as const;
