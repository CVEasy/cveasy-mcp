#!/usr/bin/env bun
/**
 * CVEasy AI — Model Context Protocol server.
 *
 * Exposes the live CVEasy backend (scans, findings, CVEs, threat intel, metrics)
 * to MCP clients (Claude Desktop, Claude Code, the Claude API MCP connector, …)
 * as tools, resources, and report-writing prompts — so an LLM can query real
 * posture and draft/refine reports grounded in actual data.
 *
 * Two transports, one tool surface (built by src/server.ts):
 *   - stdio (default): local use. stdout is the JSON-RPC channel; ALL logging
 *     goes to stderr.
 *   - Streamable HTTP (CVEASY_TRANSPORT=http): stateless remote deployment. A
 *     fresh server is built per request; nothing is shared across requests.
 *
 * Secure MCP profile controls implemented here and in src/util.ts:
 *   (a) tool manifest + pin        src/manifest.ts, `tool_manifest`
 *   (c) per-result provenance      src/provenance.ts, injected on registration
 *   (e) egress allowlist           src/config.ts assertHostAllowed
 *   (f) tool-call audit log        src/audit.ts, emitted on every invocation
 * Reference: Boker, C. (2026), "Securing the Model Context Protocol", CC BY 4.0.
 */

import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

import { loadConfig, assertHostAllowed, SERVER_NAME, SERVER_VERSION } from "./config.js";
import { CveasyClient } from "./client.js";
import { log, writeStderr } from "./util.js";
import { AuditLog } from "./audit.js";
import { buildServer, computeManifestPin } from "./server.js";
import { startHttpServer } from "./http.js";

async function main(): Promise<void> {
  const cfg = loadConfig();

  // Secure MCP control (e): refuse to start pointed at a host outside the
  // allowlist. This process injects credentials into every outbound request,
  // so an unbounded base URL is an exfiltration path, not a convenience.
  assertHostAllowed(cfg.baseUrl, cfg.allowedHosts);

  const client = new CveasyClient(cfg);
  const audit = new AuditLog(cfg.auditLogPath, writeStderr);

  // Secure MCP control (a): evaluate the manifest pin ONCE at startup, over the
  // full tool surface the current config would expose. The resulting
  // withhold-writes decision is a process-level policy handed to every serving
  // build (see src/server.ts for why the digest covers the full surface).
  const { manifest, pin, fullEntries, readCount } = computeManifestPin(cfg, client, audit);
  if (pin.withholdWrites) log(`SECURITY: ${pin.message}`);
  const fullWriteEntries = fullEntries.slice(readCount);

  const buildRequestServer = () => buildServer({ cfg, client, audit, withholdWrites: pin.withholdWrites, fullWriteEntries });

  // Startup banner + connectivity probe — stderr only.
  log(`${SERVER_NAME} v${SERVER_VERSION} → backend ${cfg.baseUrl}`);
  log(
    `writes=${pin.withholdWrites ? "WITHHELD (manifest pin mismatch)" : cfg.allowWrites ? "on" : "off"} ` +
      `scans=${cfg.allowScans ? "on" : "off"} reportDir=${cfg.reportDir}`,
  );
  log(`egress allowlist: ${cfg.allowedHosts.join(", ")}`);
  log(`audit log: ${cfg.auditLogPath ?? "stderr"}`);
  log(`workspace (tenant): ${cfg.tenant ?? "(install default) — pass `tenant` per call for client work"}`);
  log(`TRIS score authority: ${cfg.trisAuthority === "unresolved" ? "derived per call (contextualized when a workspace is in scope)" : cfg.trisAuthority}`);
  log(`tool manifest digest: ${manifest.manifestDigest} (${pin.match ? "pin ok" : "PIN MISMATCH"}, ${manifest.toolCount} tools)`);
  const ping = await client.ping();
  log(
    ping.ok
      ? `backend reachable (${ping.detail})`
      : `WARNING: backend NOT reachable — ${ping.detail}. Tools will return errors until the CVEasy AI app is running.`,
  );

  if (cfg.transport === "http") {
    const handle = startHttpServer({ http: cfg.http, buildRequestServer, log });
    log(`connected over stateless Streamable HTTP at ${handle.url} (json=${cfg.http.jsonResponse ? "on" : "off — SSE"}, auth=${cfg.http.authToken ? "bearer" : "none"})`);
    if (cfg.http.host !== "127.0.0.1" && cfg.http.host !== "localhost" && !cfg.http.authToken) {
      log("WARNING: bound to a non-loopback host with no CVEASY_HTTP_AUTH_TOKEN. Anyone who can reach this port can call every tool. Set a bearer token before exposing this endpoint.");
    }
    // Bun.serve keeps the process alive; nothing further to await.
    return;
  }

  const transport = new StdioServerTransport();
  await buildRequestServer().connect(transport);
  log("connected over stdio; awaiting MCP client requests.");
}

main().catch((err) => {
  log(`fatal: ${err instanceof Error ? err.stack || err.message : String(err)}`);
  process.exit(1);
});
