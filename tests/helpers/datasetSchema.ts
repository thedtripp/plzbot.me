import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Checks crawler-harvest output against the public dataset's own rules, without depending on it:
 * the identity.tls / identity.headers subschemas copied from agent-fingerprints
 * (tests/fixtures/agent-fingerprints-identity.schema.json), and the rule its tools/validate.py
 * applies to TLS captures (check 8). Only the JSON Schema keywords those subschemas use are
 * implemented; an unknown keyword fails loudly rather than passing silently.
 */

type Schema = Record<string, any>;

const here = path.dirname(fileURLToPath(import.meta.url));
export const DATASET_SCHEMA: Schema = JSON.parse(fs.readFileSync(path.join(here, "..", "fixtures", "agent-fingerprints-identity.schema.json"), "utf8"));

const KNOWN = new Set(["type", "properties", "required", "items", "anyOf", "$ref", "pattern", "minLength", "minItems", "additionalProperties", "description", "format"]);

function typeOf(v: unknown): string {
  if (v === null) return "null";
  if (Array.isArray(v)) return "array";
  if (Number.isInteger(v)) return "integer";
  return typeof v;
}

export function validate(schema: Schema, value: unknown, at = "$"): string[] {
  for (const k of Object.keys(schema)) if (!KNOWN.has(k)) return [`${at}: schema keyword ${k} is not implemented in this test helper`];
  if (schema.$ref) {
    const name = String(schema.$ref).replace("#/$defs/", "");
    return validate(DATASET_SCHEMA.$defs[name], value, at);
  }
  const errors: string[] = [];
  if (schema.anyOf) {
    const ok = (schema.anyOf as Schema[]).some((s) => validate(s, value, at).length === 0);
    if (!ok) errors.push(`${at}: matches none of anyOf`);
  }
  if (schema.type) {
    const types: string[] = Array.isArray(schema.type) ? schema.type : [schema.type];
    const t = typeOf(value);
    if (!types.includes(t) && !(t === "integer" && types.includes("number"))) return [`${at}: is ${t}, expected ${types.join("|")}`];
  }
  if (typeof value === "string") {
    if (schema.minLength !== undefined && value.length < schema.minLength) errors.push(`${at}: shorter than ${schema.minLength}`);
    if (schema.pattern && !new RegExp(schema.pattern).test(value)) errors.push(`${at}: does not match ${schema.pattern}`);
  }
  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) errors.push(`${at}: fewer than ${schema.minItems} items`);
    if (schema.items) value.forEach((v, i) => errors.push(...validate(schema.items, v, `${at}[${i}]`)));
  }
  if (value && typeof value === "object" && !Array.isArray(value)) {
    const obj = value as Record<string, unknown>;
    for (const r of schema.required ?? []) if (!(r in obj)) errors.push(`${at}: missing ${r}`);
    for (const [k, v] of Object.entries(obj)) {
      const sub = schema.properties?.[k];
      if (sub) errors.push(...validate(sub, v, `${at}.${k}`));
      else if (schema.additionalProperties === false) errors.push(`${at}: unexpected property ${k}`);
    }
  }
  return errors;
}

/** tools/validate.py check 8: "captured" only with a JA4 or HTTP/2 fingerprint, and a JA4 means "captured". */
export function tlsCaptureStatusErrors(tls: Record<string, unknown> | null): string[] {
  if (!tls) return [];
  const errors: string[] = [];
  const has = Boolean(tls.ja4 || tls.http2_fingerprint);
  if (tls.capture_status === "captured" && !has) errors.push("tls.capture_status is captured but no JA4 or HTTP/2 fingerprint");
  if (tls.ja4 && tls.capture_status !== "captured") errors.push("has a JA4 but tls.capture_status is not captured");
  return errors;
}
