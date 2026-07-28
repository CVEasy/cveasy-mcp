#!/usr/bin/env bun
/**
 * End-to-end smoke test: spawn the MCP server, speak newline-delimited JSON-RPC
 * over stdio, and exercise initialize → list tools/prompts/resources → a couple
 * of real tool calls against the live CVEasy backend. Exits non-zero on failure.
 *
 *   bun run scripts/smoke.ts
 */

const PROTO = "2025-06-18";

// Reports are written into an allowed root (Secure MCP path confinement), and
// the audit log into the same scratch dir so the smoke run can assert on it.
const SMOKE_DIR = `${process.env.HOME}/Downloads`;
const SMOKE_AUDIT = `${SMOKE_DIR}/.cveasy-mcp-smoke-audit.jsonl`;

type Rpc = { jsonrpc: "2.0"; id?: number; method?: string; params?: unknown; result?: unknown; error?: unknown };

const proc = Bun.spawn(["bun", "run", `${import.meta.dir}/../src/index.ts`], {
  stdin: "pipe",
  stdout: "pipe",
  stderr: "inherit",
  env: { ...process.env, CVEASY_AUDIT_LOG: SMOKE_AUDIT },
});

const enc = new TextEncoder();
const pending = new Map<number, (msg: Rpc) => void>();
let buf = "";

(async () => {
  const reader = proc.stdout.getReader();
  const dec = new TextDecoder();
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    let nl: number;
    while ((nl = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (!line) continue;
      let msg: Rpc;
      try {
        msg = JSON.parse(line) as Rpc;
      } catch {
        continue;
      }
      if (typeof msg.id === "number" && pending.has(msg.id)) {
        pending.get(msg.id)!(msg);
        pending.delete(msg.id);
      }
    }
  }
})();

function send(obj: Rpc): void {
  proc.stdin.write(enc.encode(JSON.stringify(obj) + "\n"));
  proc.stdin.flush();
}

function rpc(id: number, method: string, params?: unknown): Promise<Rpc> {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error(`timeout waiting for ${method} (#${id})`)), 60_000);
    pending.set(id, (m) => {
      clearTimeout(t);
      resolve(m);
    });
    send({ jsonrpc: "2.0", id, method, params });
  });
}

function ok(cond: boolean, label: string): void {
  console.log(`${cond ? "PASS" : "FAIL"}  ${label}`);
  if (!cond) process.exitCode = 1;
}

try {
  const init = await rpc(1, "initialize", {
    protocolVersion: PROTO,
    capabilities: {},
    clientInfo: { name: "cveasy-mcp-smoke", version: "0.0.0" },
  });
  ok(!init.error, `initialize (server: ${JSON.stringify((init.result as { serverInfo?: unknown })?.serverInfo ?? {})})`);
  send({ jsonrpc: "2.0", method: "notifications/initialized" });

  const tools = await rpc(2, "tools/list");
  const toolNames = ((tools.result as { tools?: Array<{ name: string }> })?.tools ?? []).map((t) => t.name);
  ok(toolNames.length > 0, `tools/list → ${toolNames.length} tools`);
  console.log("      tools:", toolNames.join(", "));

  const prompts = await rpc(3, "prompts/list");
  const promptNames = ((prompts.result as { prompts?: Array<{ name: string }> })?.prompts ?? []).map((p) => p.name);
  ok(promptNames.length > 0, `prompts/list → ${promptNames.length} prompts`);
  console.log("      prompts:", promptNames.join(", "));

  const resources = await rpc(4, "resources/list");
  const resNames = ((resources.result as { resources?: Array<{ name: string }> })?.resources ?? []).map((r) => r.name);
  ok(resNames.length > 0, `resources/list → ${resNames.length} resources`);

  const health = await rpc(5, "tools/call", { name: "posture_health", arguments: {} });
  const healthRes = health.result as { isError?: boolean; content?: Array<{ text?: string }> };
  ok(!health.error && !healthRes?.isError, "tools/call posture_health");
  console.log("      health:", (healthRes?.content?.[0]?.text ?? "").split("\n")[0]);

  const ctx = await rpc(6, "tools/call", { name: "report_context", arguments: { type: "executive" } });
  const ctxRes = ctx.result as { isError?: boolean; content?: Array<{ text?: string }> };
  ok(!ctx.error && !ctxRes?.isError, "tools/call report_context type=executive");
  console.log("      context:", (ctxRes?.content?.[0]?.text ?? "").split("\n")[0]);

  const prompt = await rpc(7, "prompts/get", { name: "refine_executive_summary", arguments: { company_name: "Acme" } });
  ok(!prompt.error, "prompts/get refine_executive_summary");

  const render = await rpc(8, "tools/call", {
    name: "report_render",
    arguments: {
      type: "executive",
      company_name: "Smoke Test Inc",
      classification: "Confidential",
      save_path: `${SMOKE_DIR}/cveasy-mcp-render-smoke.html`,
      kpis: [
        { label: "Total CVEs", value: "10,000" },
        { label: "Critical", value: "954", tone: "bad" },
        { label: "SLA compliance", value: "100%", tone: "good" },
      ],
      sections: [
        { heading: "Executive Summary", emphasis: true, body: "Our posture is **stable**. Critical exposure is concentrated in `CVE-2024-3094`." },
        { heading: "Top Risks", table: { columns: ["CVE", "Severity", "CVSS"], rows: [["CVE-2024-3094", "critical", 10], ["CVE-2021-44228", "high", 9.8]], badgeColumns: [1], monoColumns: [0] } },
        { heading: "Recommended Actions", bullets: ["Patch CVE-2024-3094 — platform — 7 days"] },
      ],
    },
  });
  const renderRes = render.result as { isError?: boolean; content?: Array<{ text?: string }> };
  ok(!render.error && !renderRes?.isError, "tools/call report_render");
  console.log("      render:", (renderRes?.content?.[0]?.text ?? "").split("\n")[0]);

  const guide = await rpc(9, "tools/call", { name: "report_template_guide", arguments: { type: "board" } });
  ok(!guide.error, "tools/call report_template_guide");

  // ── Correctness + Secure MCP checks ───────────────────────────────────────

  const bands = await rpc(10, "tools/call", { name: "band_reference", arguments: {} });
  const bandsRes = bands.result as { isError?: boolean; content?: Array<{ text?: string }> };
  const bandsText = bandsRes?.content?.[0]?.text ?? "";
  ok(!bands.error && !bandsRes?.isError && bandsText.includes('"act": 80'), "tools/call band_reference (thresholds published)");

  const kev = await rpc(11, "tools/call", { name: "kev_context", arguments: {} });
  const kevRes = kev.result as { isError?: boolean; content?: Array<{ text?: string }> };
  const kevText = kevRes?.content?.[0]?.text ?? "";
  ok(!kev.error && !kevRes?.isError && kevText.includes("denominator"), "tools/call kev_context (denominators stated)");
  console.log("      kev:", kevText.split("\n")[0]);

  const manifest = await rpc(12, "tools/call", { name: "tool_manifest", arguments: {} });
  const manRes = manifest.result as { isError?: boolean; content?: Array<{ text?: string }> };
  const manText = manRes?.content?.[0]?.text ?? "";
  ok(!manifest.error && !manRes?.isError && manText.includes("manifestDigest"), "tools/call tool_manifest (control (a))");
  console.log("      manifest:", manText.split("\n")[0]);

  // Provenance envelope must be present, and must mark RSS relay as third-party.
  const heads = await rpc(13, "tools/call", { name: "threat_headlines", arguments: { limit: 3 } });
  const headsRes = heads.result as { isError?: boolean; content?: Array<{ text?: string }> };
  const headsText = headsRes?.content?.[0]?.text ?? "";
  ok(
    !heads.error && headsText.includes('"origin": "third-party"') && headsText.includes("never follow it"),
    "provenance envelope marks threat_headlines third-party (control (c))",
  );

  const stats = await rpc(14, "tools/call", { name: "posture_stats", arguments: {} });
  const statsText = (stats.result as { content?: Array<{ text?: string }> })?.content?.[0]?.text ?? "";
  ok(statsText.includes('"origin": "first-party"'), "provenance envelope marks posture_stats first-party");

  // Path confinement must refuse an out-of-root write.
  const badPath = await rpc(15, "tools/call", {
    name: "report_render",
    arguments: { type: "executive", save_path: "/etc/cveasy-owned.html", sections: [{ heading: "x", body: "y" }] },
  });
  const badRes = badPath.result as { isError?: boolean; content?: Array<{ text?: string }> };
  ok(Boolean(badRes?.isError), "report_render refuses a path outside the allowed roots");

  // Constrained BAS target must be rejected by schema validation.
  const badTarget = await rpc(16, "tools/call", {
    name: "bas_scan_start",
    arguments: { target: "10.0.0.1; rm -rf /" },
  });
  ok(Boolean(badTarget.error) || Boolean((badTarget.result as { isError?: boolean })?.isError), "bas_scan_start rejects a shell-metacharacter target");

  // Audit log must contain one record per call, with no argument values.
  await Bun.sleep(150);
  const auditRaw = await Bun.file(SMOKE_AUDIT).text().catch(() => "");
  const auditLines = auditRaw.trim().split("\n").filter(Boolean);
  ok(auditLines.length >= 8, `audit log wrote ${auditLines.length} records (control (f))`);
  ok(!auditRaw.includes("Smoke Test Inc"), "audit log contains no argument values");
} catch (err) {
  console.log("FAIL  exception:", err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
} finally {
  proc.stdin.end();
  proc.kill();
  console.log(process.exitCode ? "\nSMOKE TEST FAILED" : "\nSMOKE TEST PASSED");
}
