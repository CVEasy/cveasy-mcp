/**
 * Input constraints for the parameters an MCP auditor (and an attacker) will
 * look at first: anything shaped like a URL, a host, or a filesystem path.
 *
 * Two reasons these live in one module rather than inline:
 *
 *  1. The constraint has to appear IN THE ADVERTISED JSON SCHEMA, not only in
 *     the handler. A client, a policy layer, or a scanner reasons about what a
 *     server says it accepts; a check that only exists at runtime is invisible
 *     to all three. Zod `.regex()` and `.max()` surface as `pattern` and
 *     `maxLength` in the schema the SDK publishes.
 *  2. Schema validation alone is not sufficient for paths. A regex cannot
 *     decide whether `/Users/me/Downloads/../../../etc/passwd` is inside an
 *     allowed root — that needs resolution against the filesystem semantics.
 *     So paths get both: a schema constraint AND a server-side containment
 *     check after normalization.
 */

import { z } from "zod";
import { resolve, sep } from "node:path";

/**
 * Hostname, IPv4, IPv6, or CIDR. Deliberately does NOT accept a URL, a
 * comma-separated list, or shell metacharacters — a BAS target is one network
 * location, and anything else reaching the scan launcher is a bug or an attack.
 */
export const TARGET_PATTERN =
  /^(?:(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*|(?:\d{1,3}\.){3}\d{1,3}|\[?[0-9A-Fa-f:]+\]?)(?:\/\d{1,3})?$/;

export const targetSchema = z
  .string()
  .min(1)
  .max(255)
  .regex(
    TARGET_PATTERN,
    "Must be a single hostname, IPv4 address, IPv6 address, or CIDR range — no scheme, no path, no list, no shell metacharacters.",
  );

/** Absolute POSIX-style path with no traversal segment and no NUL byte. */
export const ABSOLUTE_PATH_PATTERN = /^(?:\/(?!\.\.(?:\/|$))[^/\u0000]+)+$/;

export const absolutePathSchema = z
  .string()
  .min(1)
  .max(4096)
  .regex(
    ABSOLUTE_PATH_PATTERN,
    "Must be an absolute path with no '..' traversal segments and no NUL bytes.",
  );

/**
 * Free-text search term. Bounded and stripped of control characters so it
 * cannot smuggle a newline, a NUL, or an ANSI escape into a downstream query,
 * a log line, or a terminal rendering the result.
 */
export const searchTermSchema = z
  .string()
  .min(1)
  .max(256)
  .regex(/^[^\u0000-\u001f\u007f]+$/, "Must not contain control characters.");

/** Result of a path containment check. */
export type PathCheck = { ok: true; resolved: string } | { ok: false; reason: string };

/**
 * Resolve a path and confirm it lands inside one of the allowed roots.
 *
 * The regex above rejects a literal `..` segment, but a symlink or an odd
 * encoding can still produce an escape, so containment is verified after
 * `resolve()` rather than trusted from the input string. Comparison appends a
 * separator so `/Users/me/Downloads-secret` cannot pass as being inside
 * `/Users/me/Downloads`.
 */
export function checkPathWithinRoots(candidate: string, roots: string[]): PathCheck {
  if (candidate.includes("\0")) return { ok: false, reason: "path contains a NUL byte" };
  let resolved: string;
  try {
    resolved = resolve(candidate);
  } catch (err) {
    return { ok: false, reason: `path could not be resolved: ${err instanceof Error ? err.message : String(err)}` };
  }
  for (const root of roots) {
    let resolvedRoot: string;
    try {
      resolvedRoot = resolve(root);
    } catch {
      continue;
    }
    if (resolved === resolvedRoot) return { ok: true, resolved };
    const prefix = resolvedRoot.endsWith(sep) ? resolvedRoot : resolvedRoot + sep;
    if (resolved.startsWith(prefix)) return { ok: true, resolved };
  }
  return {
    ok: false,
    reason: `resolved path ${resolved} is outside every allowed root [${roots.join(", ")}]. Widen with CVEASY_ALLOWED_PATH_ROOTS if this location is intended.`,
  };
}
