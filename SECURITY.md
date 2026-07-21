# Security Policy

## What this server does

`cveasy-mcp` is a **thin, read-mostly client** that connects an MCP client (Claude Desktop, Claude Code) to a CVEasy AI backend you already run. It makes HTTP calls to that backend (default `http://127.0.0.1:3001`) and nothing else. It has no telemetry and phones home to no one.

## Running it safely

- **Point it only at a CVEasy backend you control.** `CVEASY_BASE_URL` should be your own local or private install.
- **Writes and scans are gated.** Mutating tools and scan-triggering tools default on but can be disabled for a read-only deployment:
  - `CVEASY_ALLOW_WRITES=0` hides every tool that changes state.
  - `CVEASY_ALLOW_SCANS=0` hides every tool that can start a BAS scan or exploit validation.
  Set both to `0` if you want a strictly read-only bridge.
- **Keep tokens in the environment.** If your backend enforces access control, pass `CVEASY_SESSION_TOKEN` / `CVEASY_ACCESS_TOKEN` via env vars or your MCP client's secret store — never commit them.
- **Reports are written to disk** (default `~/Downloads`, override with `CVEASY_REPORT_DIR`). They can contain sensitive findings; treat the output directory accordingly.

## Reporting a vulnerability in this server

Email `security@cveasyai.com`. Please do not file a public GitHub issue for a security report. We aim to acknowledge within 72 hours and ship a fix within 30 days for confirmed issues.

## Disclaimer

Provided AS-IS, without warranty of any kind. You are responsible for ensuring your deployment and its access controls are appropriate for your environment.
