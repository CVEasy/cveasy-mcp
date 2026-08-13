# Pending workflows — one command to activate

These two workflows are finished and reviewable, but they are parked in
`workflows-pending/` rather than `workflows/` because the token used to open the
PR that added them lacked the GitHub `workflow` OAuth scope, and GitHub refuses
to accept a push that creates or edits anything under `.github/workflows/`
without it.

Nothing is wrong with the files. To turn them on:

```bash
# grant the scope once (opens a browser)
gh auth refresh -h github.com -s workflow

# activate
git mv .github/workflows-pending/ci.yml      .github/workflows/ci.yml
git mv .github/workflows-pending/release.yml .github/workflows/release.yml
git rm .github/workflows-pending/README.md
git commit -m "Activate CI and release workflows"
git push
```

## What they do

**`ci.yml`** — runs on every push to `main` and every PR:

| Job | What it enforces |
|---|---|
| `build` | `bun run typecheck` and `bun test` (61 tests) |
| `security-audit` | Clones `CVEasy/cveasy-forge` and runs `mcp-probes` against this server's advertised tool surface with `--fail-on high`. Any high or critical finding fails the build. Static mode reads only the advertised schemas, so no CVEasy backend is required. |
| `manifest` | Prints the tool manifest digest, so an unintended tool-definition change is visible in the CI log of the PR that caused it (Secure MCP control (a)). |

**`release.yml`** — runs on a `v*` tag. Typechecks and tests, builds the bundle
and the standalone binary, attests build provenance with Sigstore via
`actions/attest-build-provenance` (Secure MCP control (b)), and publishes a
release whose notes carry the tool manifest digest for operators to pin.

It needs `id-token: write` and `attestations: write` permissions, which are
declared in the file.
