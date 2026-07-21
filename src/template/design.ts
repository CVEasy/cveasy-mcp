/**
 * Shared report design system — a single self-contained stylesheet (no external
 * fonts/network) used by every report template. Print-tuned (@page + page-break
 * rules) so "Open → Cmd/Ctrl+P → Save as PDF" yields a clean PDF.
 *
 * The accent colour is injected as a CSS variable per report so each type has
 * its own identity while sharing one layout.
 */

export type ReportType = "executive" | "board" | "roadmap" | "attack-simulation" | "patch-compliance" | "findings" | "engagement" | "custom";

export interface TypePreset {
  title: string;
  subtitle: string;
  accent: string; // hex
}

export const TYPE_PRESETS: Record<ReportType, TypePreset> = {
  executive: { title: "Executive Security Report", subtitle: "Risk posture & priorities", accent: "#2563eb" },
  board: { title: "Board Risk Briefing", subtitle: "Cyber risk for the board of directors", accent: "#7c3aed" },
  roadmap: { title: "Remediation Roadmap", subtitle: "Phased plan to reduce exposure", accent: "#0891b2" },
  "attack-simulation": { title: "Attack Simulation Report", subtitle: "Breach & attack simulation results", accent: "#dc2626" },
  "patch-compliance": { title: "Patch Compliance Report", subtitle: "Patch posture & SLA adherence", accent: "#059669" },
  findings: { title: "Technical Findings", subtitle: "Vulnerability detail", accent: "#475569" },
  engagement: { title: "Engagement Briefing", subtitle: "Exploitable Exposure and Detection Posture", accent: "#C74B28" },
  custom: { title: "Security Report", subtitle: "", accent: "#2563eb" },
};

/** Return the report stylesheet. */
export function cssFor(): string {
  return BASE_CSS;
}

/** Map a free-text severity/band/verdict to a CSS class for badge styling. */
export function severityClass(raw: unknown): string | null {
  const s = String(raw ?? "").trim().toLowerCase();
  if (!s) return null;
  if (s === "critical" || s === "p0" || s === "confirmed_exploitable") return "sev sev-critical";
  if (s === "high" || s === "p1") return "sev sev-high";
  if (s === "medium" || s === "p2") return "sev sev-medium";
  if (s === "low" || s === "p3") return "sev sev-low";
  if (s === "info" || s === "informational") return "sev sev-info";
  if (s === "blocked_by_control" || s === "not_reachable" || s === "does_not_apply") return "sev sev-muted";
  return null;
}

export const BASE_CSS = `
:root {
  --accent: #2563eb;
  --accent-soft: color-mix(in srgb, var(--accent) 12%, white);
  --ink: #0f172a;
  --muted: #64748b;
  --line: #e2e8f0;
  --bg: #f8fafc;
  --card: #ffffff;
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; }
body {
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  color: var(--ink); background: var(--bg); line-height: 1.55;
  font-size: 14px; -webkit-print-color-adjust: exact; print-color-adjust: exact;
}
.page { max-width: 920px; margin: 0 auto; padding: 0 28px 64px; }

/* Header */
.report-header {
  background: linear-gradient(135deg, var(--accent), color-mix(in srgb, var(--accent) 60%, #0f172a));
  color: #fff; border-radius: 0 0 18px 18px; padding: 30px 36px 26px; margin: 0 -28px 28px;
}
.report-header .brandline { display: flex; align-items: center; gap: 14px; margin-bottom: 14px; }
.report-header .logo { height: 38px; width: auto; border-radius: 6px; background: #fff; padding: 4px; }
.report-header .wordmark { font-weight: 700; letter-spacing: .3px; opacity: .95; font-size: 15px; }
.report-header h1 { margin: 0; font-size: 27px; font-weight: 750; letter-spacing: -.4px; }
.report-header .subtitle { margin: 4px 0 0; font-size: 14px; opacity: .9; }
.report-header .meta { display: flex; flex-wrap: wrap; gap: 18px; margin-top: 16px; font-size: 12.5px; opacity: .92; }
.report-header .meta b { font-weight: 650; }
.report-header .classification {
  display: inline-block; margin-top: 14px; padding: 3px 10px; border: 1px solid rgba(255,255,255,.5);
  border-radius: 999px; font-size: 11px; letter-spacing: .8px; text-transform: uppercase; font-weight: 600;
}

/* KPI band */
.kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 14px; margin: 0 0 26px; }
.kpi { background: var(--card); border: 1px solid var(--line); border-radius: 12px; padding: 16px 18px; border-top: 3px solid var(--accent); }
.kpi .label { font-size: 11.5px; text-transform: uppercase; letter-spacing: .6px; color: var(--muted); font-weight: 600; }
.kpi .value { font-size: 28px; font-weight: 760; line-height: 1.1; margin-top: 4px; letter-spacing: -.5px; }
.kpi .sub { font-size: 12px; color: var(--muted); margin-top: 2px; }
.kpi.good .value { color: #059669; } .kpi.warn .value { color: #d97706; } .kpi.bad .value { color: #dc2626; }

/* Sections */
section.block { background: var(--card); border: 1px solid var(--line); border-radius: 14px; padding: 22px 24px; margin: 0 0 20px; }
section.block > h2 { margin: 0 0 12px; font-size: 17px; font-weight: 720; letter-spacing: -.2px; display: flex; align-items: center; gap: 9px; }
section.block > h2::before { content: ""; width: 5px; height: 18px; background: var(--accent); border-radius: 3px; display: inline-block; }
.prose { font-size: 14px; }
.prose p { margin: 0 0 10px; } .prose p:last-child { margin-bottom: 0; }
.prose ul, .prose ol { margin: 8px 0; padding-left: 22px; } .prose li { margin: 3px 0; }
.prose h3 { font-size: 15px; margin: 14px 0 6px; } .prose h4 { font-size: 13.5px; margin: 12px 0 4px; color: var(--muted); }
.prose code { background: #f1f5f9; border-radius: 4px; padding: 1px 5px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; }
.prose a { color: var(--accent); text-decoration: none; }

/* AI / narrative emphasis */
.narrative { background: var(--accent-soft); border: 1px solid color-mix(in srgb, var(--accent) 30%, white); border-left: 4px solid var(--accent); border-radius: 10px; padding: 16px 18px; }

/* Callouts */
.callout { border-radius: 10px; padding: 13px 16px; margin: 12px 0; border: 1px solid; font-size: 13.5px; }
.callout.info { background: #eff6ff; border-color: #bfdbfe; }
.callout.critical { background: #fef2f2; border-color: #fecaca; }
.callout.warning { background: #fffbeb; border-color: #fde68a; }
.callout.success { background: #ecfdf5; border-color: #a7f3d0; }
.callout b { font-weight: 700; }

/* Tables */
table { width: 100%; border-collapse: collapse; margin: 10px 0 2px; font-size: 13px; }
thead th { text-align: left; background: #f1f5f9; color: #334155; font-weight: 650; padding: 9px 11px; border-bottom: 2px solid var(--line); font-size: 11.5px; text-transform: uppercase; letter-spacing: .4px; }
tbody td { padding: 9px 11px; border-bottom: 1px solid var(--line); vertical-align: top; }
tbody tr:nth-child(even) { background: #fbfdff; }
td.mono, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; }

/* Severity badges */
.sev { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 11px; font-weight: 700; letter-spacing: .3px; text-transform: uppercase; }
.sev-critical { background: #fee2e2; color: #991b1b; }
.sev-high { background: #ffedd5; color: #9a3412; }
.sev-medium { background: #fef9c3; color: #854d0e; }
.sev-low { background: #dcfce7; color: #166534; }
.sev-info { background: #e0f2fe; color: #075985; }
.sev-muted { background: #e2e8f0; color: #475569; }

/* Footer */
.report-footer { margin-top: 30px; padding-top: 16px; border-top: 1px solid var(--line); color: var(--muted); font-size: 11.5px; display: flex; justify-content: space-between; gap: 14px; flex-wrap: wrap; }

@media print {
  body { background: #fff; }
  .page { max-width: none; padding: 0 6px 0; }
  .report-header { margin: 0 0 18px; border-radius: 0; }
  section.block, .kpi { break-inside: avoid; box-shadow: none; }
  thead { display: table-header-group; }
  tr { break-inside: avoid; }
  @page { margin: 14mm 12mm; }
}
`;
