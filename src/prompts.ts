/**
 * MCP prompts — reusable, data-grounded report-writing workflows.
 *
 * Each prompt expands into an instruction that (a) tells the model to pull the
 * real CVEasy data via the tools first, and (b) encodes house style for that
 * report type (structure, grounding rules, tone). This is the main lever for
 * "refining report-making": improve the prose here and every report improves.
 *
 * MCP prompt arguments are always strings, so optional/typed values are passed
 * as strings and described in-line.
 */

import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

interface PromptMessage {
  role: "user" | "assistant";
  content: { type: "text"; text: string };
}
function user(text: string): PromptMessage {
  return { role: "user", content: { type: "text", text } };
}

const GROUNDING = `
Grounding rules (non-negotiable):
- Call the data tool(s) FIRST and base every number on the returned values. Never invent or round-trip figures from memory.
- If a figure isn't in the data, say so plainly rather than guessing.
- Quote CVE IDs, host names, CVSS/EPSS/Remedio scores, KEV status and counts exactly as returned.
- Prefer CONFIRMED_EXPLOITABLE / BAS-validated findings when ranking risk — proven beats theoretical.
- Keep it audience-appropriate: no jargon the stated reader wouldn't use.`;

const RENDER_STEP = `
Finally, produce the deliverable: call \`report_render\` with the structured content — top \`kpis\` for the headline numbers, the narrative as a section with emphasis:true, and tables for any finding/host/band lists (set badgeColumns on severity/band columns, monoColumns on CVE/host columns). It saves a print-ready HTML file the user can Print → Save as PDF. (If unsure of the structure, call \`report_template_guide\` first.)`;

export function registerPrompts(server: McpServer): void {
  server.registerPrompt(
    "refine_executive_summary",
    {
      title: "Refine: Executive summary",
      description: "Draft or rewrite a tight executive risk summary, grounded in live CVEasy metrics.",
      argsSchema: {
        company_name: z.string().optional().describe("Organization name for the header/framing."),
        focus: z.string().optional().describe("Optional emphasis, e.g. 'ransomware exposure' or 'internet-facing assets'."),
      },
    },
    (args) => ({
      messages: [
        user(
          `Write an **executive risk summary** for ${args.company_name || "the organization"}.

Steps:
1. Call \`report_context\` with type="executive" to load metrics, top risks, priority bands, patch compliance, and threat-feed context. Also call \`org_profile\` if you need the company name/industry.
2. Write 3 short paragraphs for a non-technical executive reader:
   - **Posture** — the headline numbers (total/critical/high, SLA compliance, avg time-to-remediate) and whether the trend is improving (use burndown).
   - **What matters most** — the 2–4 highest-risk items in business terms (what could happen, to what), favoring KEV/exploitable CVEs${args.focus ? ` with emphasis on: ${args.focus}` : ""}.
   - **The ask** — the specific decision or resourcing you want from leadership, and the expected risk reduction.
3. End with a 3–5 bullet "Recommended actions" list, each with an owner-type and rough timeframe.
${GROUNDING}

Keep the narrative under ~400 words.${RENDER_STEP}`,
        ),
      ],
    }),
  );

  server.registerPrompt(
    "draft_board_narrative",
    {
      title: "Refine: Board narrative",
      description: "Produce a board-level risk narrative in a chosen tone, grounded in live data and industry benchmarks.",
      argsSchema: {
        tone: z.string().optional().describe("board | security | engineering (default board)."),
        company_name: z.string().optional(),
      },
    },
    (args) => ({
      messages: [
        user(
          `Produce a **board narrative** in "${args.tone || "board"}" tone for ${args.company_name || "the organization"}.

Steps:
1. Call \`report_context\` with type="board-narrative" (metrics, top risks, threat feed, burndown, org profile/industry).
2. Structure it as: Situation → Complication → Resolution.
   - Lead with where we stand vs. our own prior period and vs. our industry where the data supports it.
   - Name the few risks that could become board-level incidents, in plain business language and likely dollar/▽operational impact.
   - State what's being done, what's on track, and the one or two decisions you need from the board.
3. ${args.tone === "engineering" ? "Engineering tone: cite CVE IDs, affected versions, and concrete patch/mitigation steps." : args.tone === "security" ? "Security tone: include TRIS/Remedio bands, KEV/EPSS signals, and MITRE framing." : "Board tone: zero jargon; translate every technical fact into business risk and cost."}
${GROUNDING}

~350–500 words, ending with a short "Decisions requested" section.${RENDER_STEP}`,
        ),
      ],
    }),
  );

  server.registerPrompt(
    "write_remediation_roadmap",
    {
      title: "Refine: Remediation roadmap",
      description: "Turn the priority board into a phased, owner-and-SLA remediation plan.",
      argsSchema: {
        horizon: z.string().optional().describe("Planning horizon, e.g. '30/60/90 days' or 'this quarter'."),
      },
    },
    () => ({
      messages: [
        user(
          `Build a **remediation roadmap**.

Steps:
1. Call \`report_context\` with type="roadmap" to load the P0–P3 priority bands and top-risk CVEs.
2. Produce a phased plan (e.g. Now / Next / Later, or 30/60/90 day) where each phase lists:
   - the CVEs/findings to address (ID + one-line what & why-now, KEV/exploitable flagged),
   - a suggested owner-type (e.g. platform, endpoint, appsec),
   - the SLA target from the band,
   - the expected risk reduction (which band/count it clears).
3. Add a short "Sequencing rationale" paragraph: why this order (exploited-in-the-wild first, then blast radius, then SLA pressure).
${GROUNDING}

Use one table per phase. Flag anything where the data is thin (e.g. owners are "Unassigned" in the source — recommend assigning them).${RENDER_STEP}`,
        ),
      ],
    }),
  );

  server.registerPrompt(
    "attack_sim_writeup",
    {
      title: "Refine: Attack-simulation writeup",
      description: "Narrate BAS results and MITRE coverage into a credible attack-simulation report section.",
      argsSchema: {
        scan_id: z.string().optional().describe("Optional: focus on a single scan id."),
      },
    },
    (args) => ({
      messages: [
        user(
          `Write the narrative for an **attack-simulation report**${args.scan_id ? ` focused on scan ${args.scan_id}` : ""}.

Steps:
1. Load data: \`report_context\` type="attack-simulation" (BAS stats, scans, findings, MITRE coverage).${args.scan_id ? ` Also call \`bas_scan_get\` and \`bas_scan_findings\` for scan ${args.scan_id}.` : ""}
2. Write:
   - **What we tested** — targets, scope, auth level, and MITRE tactics/techniques exercised (cite coverage %).
   - **What we proved** — the CONFIRMED_EXPLOITABLE findings first, with evidence summarized and the linked CVE. Be precise and non-sensational.
   - **What it means** — the realistic attack path(s) an adversary could chain, and the business consequence.
   - **Fix & detect** — for each proven finding, the remediation and (if present) the detection rule reference.
${GROUNDING}

Use defensive, factual language suitable for a security stakeholder.${RENDER_STEP}`,
        ),
      ],
    }),
  );

  server.registerPrompt(
    "patch_compliance_brief",
    {
      title: "Refine: Patch-compliance brief",
      description: "Summarize patch-compliance posture, SLA violations, and the worst hosts.",
      argsSchema: {},
    },
    () => ({
      messages: [
        user(
          `Write a **patch-compliance brief**.

Steps:
1. Call \`report_context\` with type="patch-compliance" (compliance rate, SLA violations, OS distribution, top hosts).
2. Cover: overall compliance rate and trend, the most overdue SLA violations (host + days overdue + CVE), the OS/segment distribution of risk, and the top vulnerable hosts.
3. Close with 3 concrete actions to lift compliance, each tied to a number in the data.
${GROUNDING}

Concise, with a short table of the worst SLA violations.${RENDER_STEP}`,
        ),
      ],
    }),
  );

  server.registerPrompt(
    "critique_report",
    {
      title: "Critique & improve a report",
      description: "Adversarially review an existing report against the live data and best practices, then propose concrete fixes.",
      argsSchema: {
        report_type: z.string().describe("executive | findings | roadmap | attack-simulation | patch-compliance | board-narrative."),
        report_text: z.string().optional().describe("Paste the report's prose/HTML here, or omit and reference a saved file."),
      },
    },
    (args) => ({
      messages: [
        user(
          `Critique and improve a **${args.report_type}** report.

Steps:
1. Call \`report_context\` with type="${args.report_type}" to get the ground-truth data.
2. ${args.report_text ? "Compare the report below against that data." : "Ask me for the report text or the saved file path, then compare it against that data."}
3. Produce:
   - **Factual accuracy** — every claim/number that disagrees with the data (quote both).
   - **Gaps** — material findings/risks the report omits (e.g. a CONFIRMED_EXPLOITABLE CVE not mentioned).
   - **Clarity & audience fit** — jargon, burying the lede, missing "so what".
   - **Rewrite** — a corrected version of the weakest 1–2 sections.
${GROUNDING}

Be specific and unsparing; cite the data for each point.${args.report_text ? `\n\n--- REPORT UNDER REVIEW ---\n${args.report_text}` : ""}`,
        ),
      ],
    }),
  );
}
