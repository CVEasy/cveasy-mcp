# Changelog

All notable changes to `cveasy-mcp` are recorded here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-08-13

First tagged release. CI and the release workflow are active; the release
binary carries a Sigstore build attestation (`gh attestation verify`), `main`
is protected against force-push and deletion, and Dependabot is enabled.

### Added — stateless Streamable HTTP transport

Brought the server up to the current MCP transport standard. It now serves two
transports from one tool surface (`src/server.ts` factory):

- **stdio** (default, unchanged) for local use.
- **Streamable HTTP** (`CVEASY_TRANSPORT=http`) for remote deployment, built on
  the SDK's `WebStandardStreamableHTTPServerTransport` (fetch-native, runs on
  `Bun.serve` with no Node shim). It is **stateless**: `sessionIdGenerator`
  undefined, a fresh server built and torn down per request, nothing shared
  between requests — so the endpoint scales horizontally with no session
  affinity, matching where the MCP spec is heading.

Security gates on every HTTP request: loopback bind by default; `POST`-only
(`GET`/`DELETE` → 405); Origin validation (disallowed browser Origin → 403, spec
MUST); `Host`-header / DNS-rebinding validation; optional bearer auth (→ 401),
checked before any server is built. `GET /health` for liveness. New env:
`CVEASY_TRANSPORT`, `CVEASY_HTTP_HOST`/`PORT`/`PATH`, `CVEASY_HTTP_AUTH_TOKEN`,
`CVEASY_HTTP_ALLOWED_ORIGINS`/`ALLOWED_HOSTS`, `CVEASY_HTTP_JSON`.

The manifest pin (Secure MCP control (a)) is evaluated **once at startup** and
its withhold-writes decision is threaded through the per-request factory, so the
tool surface is identical and deterministic across every stateless request.

### Changed

- Upgraded `@modelcontextprotocol/sdk` `^1.12.0` → `^1.30.0`.
- Tool annotations are now accurate on the wire: `idempotentHint` (true for
  reads) and `openWorldHint` set per tool — the four no-backend tools
  (`band_reference`, `tool_manifest`, `report_template_guide`, `report_render`)
  are marked closed-world instead of the previous blanket `openWorldHint: true`.
- The registration context is resolved per server (not a module global) so
  concurrent per-request builds under HTTP cannot cross-wire their manifest
  collectors or audit identity.

### Security — public-repo hardening

- Removed a literal NUL byte from `src/secure-mcp.test.ts` that made git treat
  the security test as **binary**, hiding its diffs from review — a tamper-review
  gap in the one file that must stay reviewable. Replaced with a `\u0000` escape;
  behavior identical.
- Pinned every GitHub Action to a full commit SHA, and pinned the `cveasy-forge`
  clone in CI to a commit (was `--depth 1` at floating HEAD).
- Fixed the release workflow's `workflow_dispatch` path to check out the named
  tag instead of default-branch HEAD.
- `.gitignore` now covers `.env*` and `*.jsonl` (audit logs).
- Activated the CI and release workflows (moved out of `.github/workflows-pending/`)
  and cut this first Sigstore-attested release; enabled branch protection on
  `main` (force-push and deletion blocked) and Dependabot security updates. The
  docs now describe these controls as live because they are.
- Dropped "Ollama" from the public tool/resource/README text (local inference
  runtime not named).

### Fixed — the client-facing score was not exposed at all

**The biggest finding in this PR.** There are three TRIS score paths, and the
two this server exposed were both wrong for client reporting.

- `cves.remedio_score` (the "catalog" path) is a **global** per-CVE column with
  no `tenant_id` — one row per CVE for the whole install, identical for every
  client. Its formula takes CVSS + EPSS + KEV + recency + attacker signals and
  **zero asset or environment inputs**. It saturates at `Math.min(95, ...)`, so
  KEV plus a high EPSS pins unrelated CVEs to exactly 95. It is `NULL` wherever
  enrichment could not score a CVE, and those rows silently vanish from any
  ranking sorted by it.
- `GET /api/tris/:id` (the "engine" path) is dead code in the UI, hardcodes
  criticality `medium` and a single asset, and carries a live defect: its
  `affectedCount` / `totalAssets` fallback is guarded by `if (affectedCount === 0)`
  against variables initialized to `1`, so the canonical-asset lookup can never
  run.
- The authoritative number is the **tenant-scoped contextualized TRIS**,
  computed per finding (asset × CVE) over the workspace's own
  `canonical_assets` and `scanner_findings`. No NULLs on this path.

Measured live on one workspace: the global column reported **3 ACT with 3 CVEs
missing entirely**; contextualized, the truth was **0 ACT**. Every CVE scored
lower once the real environment was considered. Separately, seeding
`priority_set` from the global top-risk list returned five cap-pinned CVEs
**none of which existed in the workspace being reported on**.

Added:

- `findings_prioritized` — the authoritative path, with an explicit `tenant`,
  returning per-finding contextualized scores, a band tally, and a per-host
  rollup derived from the same rows so the two cannot disagree. An empty
  workspace returns `status: "no-data"` with explicit guidance **not** to
  substitute the global score.
- `tenant_list` — workspaces with both identifiers, marking the slug as the
  value to pass.
- `priority_set` gains `tenant`, attaching `trisContextualizedScore_0to100` per
  row plus a `notPresentInWorkspace` list and a divergence caveat.
- `scoreAuthority` is now resolved per call: `contextualized` when a workspace
  is in scope, `unresolved` otherwise. **It never falls back to catalog.**
- `CVEASY_TENANT` sets a default workspace; `CveasyClient.getForTenant` sends
  `X-Tenant-Id`.

Documented as product issues for the app team:

- **The CVE detail dial in the CVEasy UI renders the GLOBAL score** and is
  byte-identical across tenants, contradicting the per-workspace findings
  column in the same application. Every payload on the contextualized path
  carries a caveat telling report authors not to cite it.
- **`canonical_assets.tenant_id` and `scanner_findings.tenant_id` store the
  workspace SLUG, never the `tenants.id` UUID.** Requests through this server
  are safe either way because the tenant middleware resolves both and scopes on
  the slug, but any direct query keyed on the UUID returns zero rows — which
  looks exactly like a client with no data, and is how an agent talks itself
  into falling back to the global column.

### Fixed — scoring correctness

These were corrupting reports built on this server. Each is covered by a
regression test in `src/scoring.test.ts`.

- **Two different numbers were both called "TRIS".** The stored catalog score
  (wire field `remedioScore`, what `cve_search` / `cve_top_risk` /
  `cve_priority_board` sort by) and the live 12-layer engine score
  (`/api/tris/{id}`) disagree — verified live at up to 22 points apart on the
  same CVE at the same instant — and both were described to callers as TRIS.
  They are now separate, unit-suffixed, separately-documented fields:
  `trisCatalogScore_0to100`, `trisEngineBaseScore_0to100`,
  `trisEngineEnterpriseScore_0to100`, plus `trisCatalogVsEngineBaseDelta` and
  `trisEngineEnterpriseDelta`. A payload whose paths disagree by 5 or more
  points now says so in `warnings`.
- **Which score path is authoritative is now a documented field, not an
  assumption.** `scoreAuthority` defaults to `"unresolved"` and is set with
  `CVEASY_TRIS_AUTHORITY`. While unresolved, payloads and prompts instruct
  authors to cite a score by its full field name rather than as a bare "TRIS
  score".
- **EPSS was exposed in three incompatible encodings under one name.** Now
  distinguished by unit-bearing field names: `epssProbability_0to1` (0–1
  probability), `epssPercentile_0to1` (0–1, *not* 0–100 — a value of `1` is the
  100th percentile), and `epssPowerTransformed_0to100` (the engine's internal
  `probability ** 0.6 * 100` scoring input, which is neither).
- **`tris_snapshot` recovered report-critical numbers by regex-parsing English.**
  CVSS, EPSS and KEV were scraped out of each layer's prose `factors[]` array
  (`/Raw EPSS: ([\d.]+)%/`, `/known exploited|CISA KEV|BOD 22-01/i`). All three
  now read structured fields off the CVE record. The removed fallback claimed
  "rawScore on the EPSS layer is already a 0–100 probability" and returned it as
  one; it is the power-transformed value, so that path reported 86.5% where the
  truth was 78.5%.
- **Absent EPSS data was rendered as a measured zero.** The engine emits
  `rawScore: 0` with the narrative "Low 30-day exploitation risk" when it simply
  holds no EPSS data. Missing data is now `null` with `epssStatus: "no-data"`,
  and a caveat warns against charting it at 0%.
- **The per-layer `measured` flag was dropped.** The backend marks each TRIS
  layer as a measured observation or an imputed default; on one live CVE 6 of 12
  layers were imputed. That flag is now surfaced per layer, with
  `measuredLayers` / `totalLayers` / `imputedLayerNames` on every scoring
  payload and an aggregate `layerCoverage.measuredFraction` on set-level tools.
- **`tris_snapshot` silently scored CVEs absent from the catalog.** Such rows
  looked identical to catalog-backed ones. They now carry `inCatalog: false`,
  are listed under `notInCatalog`, and raise a caveat.
- **The audit log recorded MCP SDK internals as tool arguments.** For tools
  without an input schema the SDK passes its internal `extra` object; only
  declared parameters are digested and named now.

### Added — deliverable support

- `priority_set` — one ranked working set with CVSS, EPSS and all three TRIS
  score paths **paired on the same row**, ready to chart. Replaces the
  call-`cve_top_risk`-then-`cve_tris_score`-per-CVE pattern that produced two
  different numbers both labelled TRIS.
- `band_reference` — the published band thresholds (ACT ≥ 80, ATTEND 60–79,
  TRACK 35–59, MONITOR < 35) and the crosswalk between the **three** banding
  vocabularies that are live simultaneously, including the exact Priority Board
  `priorityScore` formula. The Priority Board is a different axis from the TRIS
  action bands — it is built on the catalog score plus additive signal bonuses —
  so a CVE can legitimately be P0 and ATTEND at once. Makes no backend request.
- `kev_context` — KEV counts each with its stated denominator. Two different KEV
  numbers are reachable from the backend (CISA feed entries vs catalog CVEs
  flagged KEV) and both are correct because they count different populations.
- `inventory_concentration` — per-host finding concentration with cumulative
  share. When no scanner data has been imported it returns an explicit
  `status: "unavailable"` rather than a list of zeros, because a host list
  reading zero everywhere is not evidence of a clean estate.
- `cve_fix_availability` — whether a documented fixed version actually exists,
  as `fixed-version-available` / `mitigation-only` / `no-fix-documented`. The
  last is explicitly "unknown", not "no fix exists".
- `tool_manifest` — the pinnable manifest of every advertised tool definition.

### Added — Secure MCP profile

Implements controls from Boker, C. (2026), *"Securing the Model Context
Protocol: A Hardened Profile for Tool Trust, Provenance, and Data/Instruction
Isolation"* (CC BY 4.0). Profile §9 notes controls (c)–(e) "require design and
reference implementation before they can be called solved"; this is that
reference implementation.

- **(a) Signed, version-pinned tool manifests.** SHA-256 over every advertised
  tool definition — name, title, description, parameter shape, annotations,
  declared origin — with per-tool digests. Descriptions are inside the digest
  deliberately: tool poisoning is an attack carried entirely in description
  text. Pin with `CVEASY_PINNED_MANIFEST`; on mismatch, mutating tools are
  withheld (`CVEASY_PIN_MODE=enforce`, the default) because a definition the
  operator never approved does not inherit standing consent. The digest covers
  the full potential surface including write tools, and excludes the server
  version so a version bump alone does not force re-consent.
- **(b) Signed server identity.** Release artifacts are attested with Sigstore
  via `actions/attest-build-provenance`; verify with `gh attestation verify`.
  Per profile §5.2 this is build provenance, not live mutual authentication of a
  running server.
- **(c) Per-result provenance envelopes.** Every JSON result carries
  `_provenance` with the server, tool, timestamp, `origin`
  (`first-party` / `third-party` / `mixed`), named upstream sources, and
  handling guidance. Declared per tool at registration so a new tool cannot omit
  it. `threat_headlines`, `threat_feed`, `threat_briefings`, `threat_actors`,
  `cve_attack_chain`, `cve_remediation`, `bas_findings_search` and
  `bas_scan_findings` are third-party; `cve_get` and the other CVE tools are
  mixed, with the note naming `description` and `references[]` specifically. The
  envelope states that it is asserted rather than cryptographically signed.
- **(d) Data/instruction separation, to the extent a server can.** A server
  cannot quarantine content in a context window it does not own, so this is the
  honest half: the `GROUNDING` prompt block no longer tells authors to reproduce
  *all* returned content verbatim. Exact quotation now applies to first-party
  numerics; third-party prose is to be attributed, verified and never followed,
  and content that reads like a directive is to be reported as an injection
  attempt. The boundary is documented rather than overclaimed.
- **(e) Egress and secret isolation.** The credential half was already
  structural (tokens are injected as headers and never rendered into a result).
  The policy half is new: `CVEASY_ALLOWED_HOSTS` bounds where those credentials
  can be sent, defaulting to loopback, and the server refuses to start pointed
  anywhere else.
- **(f) Tool-call audit log.** One JSONL record per invocation — timestamp,
  tool, argument digest, argument *names*, duration, result size, origin,
  outcome. Argument **values** are never written: an audit file that copied
  client hostnames and findings out of an engagement would be its own incident.
  `CVEASY_AUDIT_LOG` to a file, otherwise stderr.

### Fixed — advertised surface hardening

`cveasy-mcp` scored **0/100 with 6 high findings** against
[`cveasy-forge/ai-redteam/mcp-probes`](https://github.com/CVEasy/cveasy-forge),
the MCP security auditor published by the same shop, and would have failed that
tool's own documented `--fail-on high` CI gate. Now **68/100 with 0 critical and
0 high**; the gate passes and runs on every PR.

- `bas_scan_start.target` and `bas_validate_cve.target` are constrained to a
  bare hostname / IPv4 / IPv6 / CIDR — no scheme, path, list, or shell
  metacharacters.
- `system_open_file.path` is constrained to an absolute path with no traversal
  segments, **and** verified after resolution to land inside an allowed root
  (`CVEASY_ALLOWED_PATH_ROOTS`), because a regex cannot decide containment.
  `report_render` and `report_generate` save paths get the same containment
  check — rendered deliverables carry client findings.
- `cve_search.q` is bounded and rejects control characters.
- `cve_attack_chain` was annotated `readOnly: true` while accepting a `refresh`
  parameter documented as "Force-rebuild the chain" — it invalidates and
  regenerates a server-side cache. Now correctly annotated as state-changing, so
  clients gate it.
- Two descriptions tripped the auditor's side-effect heuristic on incidental
  wording ("publish date", "kill-chain steps"); both were genuinely read-only
  phrasings and were reworded rather than annotated away.

### Changed

- `SERVER_VERSION` is read from `package.json` instead of being hardcoded, so
  the two can no longer drift.
- Server `instructions` now direct callers to `band_reference` before stating
  any band, to `priority_set` for paired charting data, and explain how to treat
  a third-party `_provenance` origin.

### Added — repository hygiene

- Test suite (`bun test`) — 53 tests, previously zero.
- CI (`.github/workflows/ci.yml`): typecheck, tests, and the mcp-probes gate.
- Release workflow with Sigstore build attestation.
- This changelog, and `CONTRIBUTING.md`.
- README corrected: it advertised "Tools (50)" when there were 53; there are now
  59.
