# Security Policy

## What this server does

`cveasy-mcp` is a **thin, read-mostly client** that connects an MCP client (Claude Desktop, Claude Code) to a CVEasy AI backend you already run. It makes HTTP calls to that backend (default `http://127.0.0.1:3001`) and nothing else. It has no telemetry and phones home to no one.

## The Secure MCP profile

This server implements the hardened profile described in Boker, C. (2026),
*"Securing the Model Context Protocol: A Hardened Profile for Tool Trust,
Provenance, and Data/Instruction Isolation"*, BlueTeamAutomation / CVEasy AI
(CC BY 4.0). See the README for the per-control table and the full explanation.

Summary of what is and is not delivered, so nothing here is overclaimed:

- **(a) Tool manifest pinning** — implemented (`tool_manifest`,
  `CVEASY_PINNED_MANIFEST`). Detects a changed tool definition and withholds
  mutating tools until consent is re-sought. It proves *stability*, not
  *benignity*: a tool poisoned at authoring time is pinned and still malicious.
- **(b) Signed server identity** — the release workflow attaches Sigstore build
  provenance to release artifacts, verifiable with `gh attestation verify` once a
  release is cut. This is build-time provenance, not live mutual authentication
  of a running server across a session. **Status:** the workflow is ready in
  `.github/workflows-pending/release.yml`; no release has been published yet, so
  there is nothing to verify until the first tagged release (see
  `.github/workflows-pending/README.md`).
- **(c) Per-result provenance** — implemented. Every JSON result carries a
  `_provenance` envelope declaring first-party / third-party / mixed origin and
  the named upstreams. The envelope is **asserted by the server, not
  cryptographically signed**; signing needs a key-distribution story that does
  not exist for a locally-launched stdio server. Absence of an envelope should
  be treated as untrusted origin.
- **(d) Data/instruction separation** — **partial by nature.** A server cannot
  quarantine content inside a context window it does not own; enforcement is a
  host control. What this server does is classify origin honestly and instruct
  authors, via the prompt grounding rules, to treat third-party content as data.
  Treat it as defense in depth, not a guarantee.
- **(e) Egress and secret isolation** — credentials are read from the
  environment and injected as request headers; they never appear in a tool
  result. `CVEASY_ALLOWED_HOSTS` bounds where they can be sent and the server
  refuses to start outside it.
- **(f) Tool-call audit log** — one JSONL record per invocation. Argument
  **values are never recorded** — only names and a SHA-256 digest — because an
  audit file that copied client hostnames and findings out of an engagement
  would be its own incident.

## Continuous self-audit

The CI workflow gates the advertised tool surface against
[`mcp-probes`](https://github.com/CVEasy/cveasy-forge) with `--fail-on high`.
Last recorded posture: **68/100, 0 critical, 0 high, 4 medium**. The remaining
medium findings are structural — parameters legitimately named `q`, `path` and
`target` are always flagged by shape — and each is constrained in the advertised
JSON Schema and validated server-side. **Status:** the workflow is ready in
`.github/workflows-pending/ci.yml` and activates once moved to
`.github/workflows/` (blocked only on the account's `workflow` OAuth scope — see
`.github/workflows-pending/README.md`).

## Running it safely

- **Point it only at a CVEasy backend you control.** `CVEASY_BASE_URL` should be your own local or private install.
- **Writes and scans are gated.** Mutating tools and scan-triggering tools default on but can be disabled for a read-only deployment:
  - `CVEASY_ALLOW_WRITES=0` hides every tool that changes state.
  - `CVEASY_ALLOW_SCANS=0` hides every tool that can start a BAS scan or exploit validation.
  Set both to `0` if you want a strictly read-only bridge.
- **Egress is bounded.** `CVEASY_ALLOWED_HOSTS` defaults to loopback only. The
  server refuses to start pointed anywhere else. Widen it deliberately; `*`
  disables the check entirely and is not recommended.
- **File writes are confined.** Rendered reports and `system_open_file` paths
  must resolve inside `CVEASY_ALLOWED_PATH_ROOTS` (default: the report
  directory, `~/Downloads`, `~/Documents`). Containment is checked after path
  resolution, not from the input string.
- **Enable the audit log.** Set `CVEASY_AUDIT_LOG` to a file path for a durable
  record of every tool invocation.
- **Pin the tool manifest.** Set `CVEASY_PINNED_MANIFEST` to the digest reported
  by `tool_manifest` so a later change to any tool definition is caught.
- **Keep tokens in the environment.** If your backend enforces access control, pass `CVEASY_SESSION_TOKEN` / `CVEASY_ACCESS_TOKEN` via env vars or your MCP client's secret store — never commit them.
- **Reports are written to disk** (default `~/Downloads`, override with `CVEASY_REPORT_DIR`). They can contain sensitive findings; treat the output directory accordingly.

## Reporting a vulnerability in this server

Email `security@cveasyai.com`. Please do not file a public GitHub issue for a security report. We aim to acknowledge within 72 hours and ship a fix within 30 days for confirmed issues.

## Disclaimer

Provided AS-IS, without warranty of any kind. You are responsible for ensuring your deployment and its access controls are appropriate for your environment.
