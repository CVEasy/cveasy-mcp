/**
 * Reference tools — the definitions a client needs in order to re-derive a
 * number this server states, plus the pinnable tool manifest.
 *
 * A report is "numerically defensible" only if someone else can reproduce its
 * figures. That requires publishing the rules, not just the outputs: what a
 * band threshold is, which denominator a count was taken over, and which
 * vocabulary a label belongs to.
 */

import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CveasyClient } from "../client.js";
import type { CveasyConfig } from "../config.js";
import { registerTool, jsonResult, toErrorResult } from "../util.js";
import { FIRST_PARTY } from "../provenance.js";
import { BAND_CROSSWALK, BAND_THRESHOLDS, EPSS_POWER_TRANSFORM_EXPONENT, SCORE_UNITS_LEGEND, authorityNote } from "../scoring.js";
import { buildManifest, evaluatePin, type ManifestToolEntry } from "../manifest.js";

export function registerReferenceTools(
  server: McpServer,
  client: CveasyClient,
  cfg: CveasyConfig,
  manifestEntries: ManifestToolEntry[],
  serverName: string,
  serverVersion: string,
): void {
  registerTool(
    server,
    "band_reference",
    {
      title: "Band thresholds, crosswalk, and score units",
      description:
        "The published rules behind every band and every number this server states, so a client can independently re-derive them. Returns the TRIS action-band thresholds (ACT >= 80, ATTEND 60-79, TRACK 35-59, MONITOR < 35), the crosswalk between the THREE banding vocabularies that are live simultaneously (TRIS action bands, the Priority Board's P0-P3, and NVD CVSS severity labels) including the exact Priority Board scoring formula, the EPSS unit definitions, and which TRIS score path this install treats as authoritative. Call this before putting any band or score in a deliverable. Makes no backend request.",
      readOnly: true,
      openWorld: false,
      provenance: FIRST_PARTY,
    },
    () =>
      jsonResult(
        {
          bandThresholds: BAND_THRESHOLDS,
          crosswalk: BAND_CROSSWALK,
          epss: {
            powerTransformExponent: EPSS_POWER_TRANSFORM_EXPONENT,
            note:
              "The TRIS engine's EPSS layer rawScore is (probability ** 0.6) * 100. It is a scoring input, not a probability and not a percentile. To recover the probability: (rawScore / 100) ** (1 / 0.6).",
          },
          scoreAuthority: cfg.trisAuthority,
          scoreAuthorityNote: authorityNote(cfg.trisAuthority),
          units: SCORE_UNITS_LEGEND,
        },
        "Band thresholds, the three-vocabulary crosswalk, and score unit definitions. Every band this server reports can be re-derived from these rules.",
      ),
  );

  registerTool(
    server,
    "kev_context",
    {
      title: "CISA KEV counts, each with its denominator",
      description:
        "KEV counts with the denominator each one is taken over. Two different KEV numbers are reachable from this backend and they legitimately differ: the number of entries in the CISA KEV feed the install has loaded, and the number of CVEs in the LOCAL CATALOG flagged as KEV-listed. A report that says 'N KEV vulnerabilities' without naming which population N was counted over is not defensible. Also reports whether any estate (scanner-imported asset) data exists to normalize against — when none has been imported, the estate figure is explicitly unavailable rather than zero.",
      readOnly: true,
      provenance: FIRST_PARTY,
    },
    async () => {
      try {
        const [status, stats, assetStats, inventoryStats] = await Promise.all([
          client.get<{ kev?: { size?: number } }>("/api/status").catch(() => null),
          client.get<{ total?: number; kevCount?: number }>("/api/stats").catch(() => null),
          client.get<{ importCount?: number; findingCount?: number; hostCount?: number; cveCount?: number }>("/api/assets/stats").catch(() => null),
          client.get<{ totalAssets?: number }>("/api/inventory/stats").catch(() => null),
        ]);

        const feedEntries = status?.kev?.size ?? null;
        const catalogKev = stats?.kevCount ?? null;
        const catalogTotal = stats?.total ?? null;
        const importCount = assetStats?.importCount ?? 0;
        const hasEstateData = importCount > 0;

        const populations = [
          {
            population: "cisa-kev-feed",
            count: feedEntries,
            denominator: "All entries in the CISA Known Exploited Vulnerabilities catalog as loaded by this install.",
            source: "GET /api/status → kev.size",
            useFor: "Statements about the KEV catalog itself. NOT a statement about this client.",
          },
          {
            population: "local-cve-catalog",
            count: catalogKev,
            denominator:
              catalogTotal === null
                ? "CVEs tracked in this install's catalog."
                : `CVEs tracked in this install's catalog (${catalogTotal.toLocaleString()} total).`,
            source: "GET /api/stats → kevCount, out of → total",
            useFor:
              "Statements about how much of the tracked catalog is KEV-listed. NOT a statement about the client's estate unless the catalog was scoped to their scan.",
          },
          {
            population: "client-estate",
            count: hasEstateData ? null : null,
            denominator: hasEstateData
              ? "Assets and findings imported from this client's scanner data."
              : "UNAVAILABLE - no scanner import has been performed on this install.",
            source: "GET /api/assets/stats",
            useFor:
              "The only population that supports a claim of the form 'N of YOUR findings are KEV-listed'. Requires a scanner import.",
          },
        ];

        const warnings: string[] = [];
        if (feedEntries !== null && catalogKev !== null && feedEntries !== catalogKev) {
          warnings.push(
            `The two KEV counts differ (${feedEntries} feed entries vs ${catalogKev} catalog CVEs flagged KEV) and BOTH are correct — they count different populations. Never present one as the other.`,
          );
        }
        if (!hasEstateData) {
          warnings.push(
            "NO SCANNER DATA HAS BEEN IMPORTED into this install. There is no client estate to normalize KEV counts against, so any 'N of your assets' or 'N of your findings' claim is unsupported. Import a scan first, or scope the claim to the catalog and say so.",
          );
        }

        return jsonResult(
          {
            populations,
            estate: {
              scannerImports: importCount,
              hostsFromScans: assetStats?.hostCount ?? 0,
              findingsFromScans: assetStats?.findingCount ?? 0,
              assetsInInventory: inventoryStats?.totalAssets ?? 0,
              hasScannerData: hasEstateData,
            },
            warnings,
          },
          hasEstateData
            ? "KEV counts with explicit denominators."
            : "KEV counts with explicit denominators. NOTE: no scanner data imported — no client-estate KEV figure is available.",
        );
      } catch (err) {
        return toErrorResult(err);
      }
    },
  );

  registerTool(
    server,
    "tool_manifest",
    {
      title: "Tool manifest and pin status (Secure MCP control (a))",
      description:
        "The canonical manifest of every tool this server advertises — name, title, description, parameter shape, safety annotations, and declared data origin — with a SHA-256 digest per tool and one over the whole manifest. Pin `manifestDigest` via CVEASY_PINNED_MANIFEST; if the server later offers different definitions the pin fails, mutating tools are withheld by default, and this tool shows which per-tool digests changed so consent can be re-sought. Descriptions are inside the digest deliberately: a poisoned tool description is an attack carried entirely in text. Pinning detects CHANGE; it does not certify that the pinned definition was ever benign. Makes no backend request.",
      readOnly: true,
      openWorld: false,
      provenance: FIRST_PARTY,
    },
    () => {
      const manifest = buildManifest({ server: serverName, serverVersion, entries: manifestEntries });
      const pin = evaluatePin(manifest.manifestDigest, cfg.pinnedManifest, cfg.pinMode);
      return jsonResult(
        { ...manifest, pin },
        pin.match
          ? `Manifest for ${manifest.toolCount} tools. Digest ${manifest.manifestDigest}. ${pin.message}`
          : `MANIFEST PIN MISMATCH — ${pin.message}`,
      );
    },
  );
}
