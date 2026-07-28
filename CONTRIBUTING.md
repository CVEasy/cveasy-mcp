# Contributing to cveasy-mcp

Thanks for looking. This server feeds numbers into client-facing security
reports, so the bar for a change is a little different from a typical utility:
**a wrong number here becomes a wrong number in a document someone signs.**

## Getting set up

```bash
git clone https://github.com/CVEasy/cveasy-mcp && cd cveasy-mcp
bun install
bun test          # unit tests, no backend needed
bun run typecheck # tsc --noEmit, strict
bun run smoke     # end-to-end over stdio; needs the CVEasy app running on :3001
```

## Before you open a PR

```bash
bun run typecheck
bun test
bun run smoke     # if your change touches anything that talks to the backend
```

CI additionally runs the security gate described below. Run it locally if you
touched a tool definition:

```bash
git clone --depth 1 https://github.com/CVEasy/cveasy-forge /tmp/forge
python3 /tmp/forge/ai-redteam/mcp-probes/mcp_probes.py \
  --stdio "bun run src/index.ts" --format text --fail-on high
```

## The four rules that are not negotiable

### 1. Every number carries its unit in its name

This server has been bitten by exactly this. EPSS arrived in three encodings —
a 0–1 probability, a 0–1 percentile, and a `probability ** 0.6 * 100` scoring
input — all previously surfaced as `epss`. Two different risk scores were both
called "TRIS" and disagreed by up to 22 points.

So: `epssProbability_0to1`, `cvssBase_0to10`, `trisEngineBaseScore_0to100`. Not
`epss`, not `cvss`, not `score`. If you add a numeric field, put its range in
its name and add it to `SCORE_UNITS_LEGEND` in `src/scoring.ts`.

### 2. Missing data is `null`, never `0`

A CVE with no EPSS data is not a CVE with a 0% exploitation probability. A host
list reading zero findings everywhere is not a clean estate — it usually means
nothing was scanned. Return `null` plus an explicit status field
(`epssStatus: "no-data"`, `status: "unavailable"`), and say in the payload why.

A plausible zero is worse than an obvious gap, because a plausible zero gets
charted.

### 3. Never parse prose to recover a number

`tris_snapshot` used to recover CVSS, EPSS and KEV by regex-matching English out
of a `factors[]` array. It silently returned the wrong EPSS value whenever the
narrative wording did not match. Read structured fields. If the only available
source is prose, return `null` and say so.

### 4. Every tool declares its provenance

`registerTool` requires a `provenance` field — that is deliberate, so adding a
tool forces a decision. Ask: *can any byte in this response have been authored
outside CVEasy?*

- `FIRST_PARTY` — counts, scores, config that CVEasy computed itself.
- `mixed([...], "note")` — CVEasy values plus relayed open-world content. Name
  the specific fields in the note.
- `thirdParty([...], "note")` — predominantly relayed content: NVD or CNA
  descriptions, vendor advisory titles and URLs, RSS headlines, threat-actor
  attribution, evidence captured from scanned hosts, local-model prose.

When in doubt, classify **up**. Over-marking costs a caveat; under-marking hands
an agent attacker-authored text with a first-party stamp on it.

## Adding a tool

1. Add `registerTool(...)` in the relevant `src/tools/*.ts` module.
2. Set `readOnly` / `destructive` **honestly**. A tool that invalidates a cache
   is not read-only — `cve_attack_chain` was mis-annotated this way and clients
   were consequently not gating a call that had an effect.
3. Constrain any parameter shaped like a URL, host, path, or query. Use the
   schemas in `src/validators.ts`. The constraint must be in the advertised JSON
   Schema, not only in your handler — clients and scanners reason about what the
   server *says* it accepts. For paths, also verify containment after
   resolution with `checkPathWithinRoots`; a regex cannot decide whether a
   symlink escapes a root.
4. Declare `provenance`.
5. Add a test.
6. Re-run mcp-probes. Any new high finding blocks the PR.

Note that adding or editing a tool **changes the manifest digest**, which is
correct and expected: operators who pinned the old digest will be prompted to
re-consent. Mention the new digest in your PR description — CI prints it.

## Security controls

`src/manifest.ts`, `src/provenance.ts`, `src/audit.ts`, the allowlists in
`src/config.ts`, and the constraints in `src/validators.ts` implement the Secure
MCP profile (Boker, C., 2026, CC BY 4.0 — see `SECURITY.md`). If you change one,
say which control you are affecting and do not let a doc comment overclaim what
it delivers. The envelope is asserted, not signed; pinning detects change, not
malice; the server cannot enforce quarantine host-side. Those limits are stated
in the code on purpose — keep them accurate rather than aspirational.

## Style

- Match the surrounding code. TypeScript strict, no unused locals.
- Comments explain **why**, not what. The existing comments record real defects
  and real design constraints; that is the standard.
- Tool descriptions are read by a model deciding whether to call the tool, and
  they are inside the manifest digest. Make them precise and keep them stable.

## Reporting a vulnerability

Do not open a public issue. See `SECURITY.md`.
