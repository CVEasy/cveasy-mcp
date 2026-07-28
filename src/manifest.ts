/**
 * Signed-and-pinned tool manifest — Secure MCP profile, control (a).
 *
 * Reference: Boker, C. (2026), "Securing the Model Context Protocol", CC BY 4.0.
 * Profile §7 control (a): "Signed, version-pinned tool manifests, with consent
 * re-prompted on change." Addresses rug pulls and tampering. Status in the
 * profile: Adopt (ETDI / MCP-Scan pinning). Profile §10 puts it in the FIRST
 * adoption step because it needs no protocol change.
 *
 * The threat, per profile §4.2: "A tool's definition changes AFTER the user
 * approved it. Approval is generally a one-time event bound to a tool name,
 * not to the exact bytes of its definition, so yesterday's trusted tool can
 * ship today's malicious behavior with no re-consent."
 *
 * What this gives an operator:
 *   1. A stable digest over every advertised tool definition — name, title,
 *      description, parameter shape, safety annotations, declared origin.
 *      Descriptions are included deliberately: profile §4.1 (tool poisoning)
 *      is an attack carried entirely in the description text, so a manifest
 *      that ignored descriptions would miss it.
 *   2. Per-tool digests, so a change can be localised rather than just detected.
 *   3. A re-consent path: pin the digest via CVEASY_PINNED_MANIFEST. On
 *      mismatch the server, by default, refuses to expose any mutating tool
 *      and reports loudly — the definition the operator approved is not the
 *      definition being offered, so standing consent no longer applies.
 *
 * Honest limits (profile §5.1): "These techniques prove authenticity and
 * stability... They do not prove benignity. A tool poisoned at authoring time
 * is signed, pinned, and malicious." Pinning here detects CHANGE. It does not
 * certify that the pinned definition was ever safe. Build-artifact signing
 * (control (b)) is handled at release time by the CI provenance attestation,
 * not by this module.
 */

import { createHash } from "node:crypto";

/** A tool definition reduced to the fields that constitute its identity. */
export interface ManifestToolEntry {
  name: string;
  title: string;
  description: string;
  params: Array<{ name: string; type: string; optional: boolean; description: string; constraint?: string }>;
  annotations: { readOnlyHint: boolean; destructiveHint: boolean };
  origin: string;
  sources: string[];
}

export interface ToolManifest {
  manifestVersion: 1;
  server: string;
  serverVersion: string;
  toolCount: number;
  /** SHA-256 over the canonical manifest. Pin this. */
  manifestDigest: string;
  tools: Array<ManifestToolEntry & { digest: string }>;
  profile: string;
  guidance: string;
}

/** Stable stringify — key order must not affect the digest. */
function canonical(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  const obj = value as Record<string, unknown>;
  return `{${Object.keys(obj)
    .sort()
    .map((k) => `${JSON.stringify(k)}:${canonical(obj[k])}`)
    .join(",")}}`;
}

function sha256(s: string): string {
  return createHash("sha256").update(s).digest("hex");
}

/** Describe one zod schema field without pulling in a JSON-schema dependency. */
export function describeZodField(schema: unknown): {
  type: string;
  optional: boolean;
  description: string;
  constraint?: string;
} {
  let node = schema as { _def?: Record<string, unknown>; description?: string } | undefined;
  let optional = false;
  let description = node?.description ?? "";
  let constraint: string | undefined;

  // Unwrap ZodOptional / ZodDefault / ZodNullable to reach the inner type.
  for (let i = 0; i < 8 && node?._def; i++) {
    const typeName = String(node._def.typeName ?? "");
    if (typeName === "ZodOptional" || typeName === "ZodDefault" || typeName === "ZodNullable") {
      if (typeName !== "ZodNullable") optional = true;
      const inner = node._def.innerType as typeof node | undefined;
      if (!inner) break;
      if (!description && inner.description) description = inner.description;
      node = inner;
      continue;
    }
    break;
  }

  const def = node?._def as Record<string, unknown> | undefined;
  const typeName = String(def?.typeName ?? "unknown").replace(/^Zod/, "").toLowerCase();

  if (Array.isArray(def?.values)) constraint = `enum:${(def.values as unknown[]).map(String).sort().join("|")}`;
  const checks = def?.checks as Array<Record<string, unknown>> | undefined;
  if (Array.isArray(checks) && checks.length) {
    const parts = checks
      .map((c) => {
        const kind = String(c.kind ?? "");
        if (kind === "regex") return `regex:${String(c.regex ?? "")}`;
        if ("value" in c) return `${kind}:${String(c.value)}`;
        return kind;
      })
      .filter(Boolean)
      .sort();
    if (parts.length) constraint = [constraint, parts.join(",")].filter(Boolean).join(";");
  }

  return { type: typeName, optional, description: description ?? "", constraint };
}

/** Compute the manifest and its digest from collected tool entries. */
export function buildManifest(args: {
  server: string;
  serverVersion: string;
  entries: ManifestToolEntry[];
}): ToolManifest {
  const tools = [...args.entries]
    .sort((a, b) => a.name.localeCompare(b.name))
    .map((e) => ({ ...e, digest: sha256(canonical(e)).slice(0, 32) }));

  // The server version is deliberately EXCLUDED from the digest: a version bump
  // that does not change any tool definition must not force re-consent, and a
  // definition change must not be maskable by leaving the version alone.
  const manifestDigest = sha256(
    canonical({ server: args.server, tools: tools.map(({ digest, ...rest }) => rest) }),
  );

  return {
    manifestVersion: 1,
    server: args.server,
    serverVersion: args.serverVersion,
    toolCount: tools.length,
    manifestDigest,
    tools,
    profile:
      "Secure MCP profile control (a), signed version-pinned tool manifests. Boker, C. (2026), 'Securing the Model Context Protocol', CC BY 4.0.",
    guidance:
      "Pin `manifestDigest` by setting CVEASY_PINNED_MANIFEST to its value. On any later mismatch the server refuses to expose mutating tools (CVEASY_PIN_MODE=enforce, the default) and reports which per-tool digests changed, so consent can be re-sought against the new definition. Pinning detects CHANGE; it does not certify that the pinned definition was ever benign.",
  };
}

export type PinMode = "enforce" | "warn" | "off";

export interface PinResult {
  pinned: string | undefined;
  actual: string;
  mode: PinMode;
  match: boolean;
  /** True when mutating tools must be withheld because consent no longer applies. */
  withholdWrites: boolean;
  message: string;
}

/** Evaluate the pin, if one is configured. */
export function evaluatePin(manifestDigest: string, pinned: string | undefined, mode: PinMode): PinResult {
  if (!pinned || mode === "off") {
    return {
      pinned,
      actual: manifestDigest,
      mode,
      match: true,
      withholdWrites: false,
      message: pinned
        ? "Manifest pinning is disabled (CVEASY_PIN_MODE=off)."
        : `No manifest pin configured. Current digest ${manifestDigest}. Set CVEASY_PINNED_MANIFEST to this value to detect later tool-definition changes (Secure MCP control (a)).`,
    };
  }
  const match = pinned.trim().toLowerCase() === manifestDigest.toLowerCase();
  if (match) {
    return {
      pinned,
      actual: manifestDigest,
      mode,
      match: true,
      withholdWrites: false,
      message: `Manifest pin OK (${manifestDigest}).`,
    };
  }
  return {
    pinned,
    actual: manifestDigest,
    mode,
    match: false,
    withholdWrites: mode === "enforce",
    message:
      `MANIFEST PIN MISMATCH. Approved ${pinned}, serving ${manifestDigest}. The tool definitions offered are not the ones that were approved, so standing consent does not apply to them. ` +
      (mode === "enforce"
        ? "Mutating tools are being WITHHELD. Review the change with `tool_manifest`, then re-pin CVEASY_PINNED_MANIFEST to the new digest to restore them."
        : "CVEASY_PIN_MODE=warn, so tools are still being served. Review the change with `tool_manifest`."),
  };
}
