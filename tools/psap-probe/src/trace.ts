import type { ReadEvent, Source } from "./types";

/** Strings shorter than this are not traced: they match almost anywhere.
 *  Numbers are always traced, because amounts are short. */
export const MIN_TRACE_LEN = 4;

const norm = (s: string) => s.toLowerCase().replace(/\s+/g, "");

function urlDecode(s: string): string {
  try {
    return decodeURIComponent(s.replace(/\+/g, " "));
  } catch {
    return s;
  }
}

function jsonUnescape(s: string): string {
  const simple: Record<string, string> = { b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };
  return s
    .replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
    .replace(/\\(["\\/bfnrt])/g, (_, c: string) => simple[c] ?? c);
}

function base64Decode(s: string): string | null {
  if (!/^[A-Za-z0-9+/=_-]{8,}$/.test(s)) return null;
  const out = Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
  return /^[\x20-\x7e]+$/.test(out) ? out : null;
}

// An amount: plain digits with an optional decimal part, or thousands with commas.
// At most 15 digits, so Number() is exact. Account numbers, IPs and versions are
// compared as text instead.
const AMOUNT = /^-?(\d{1,3}(,\d{3})+|\d+)(\.\d+)?$/;
const isNumeric = (s: string) => AMOUNT.test(s) && s.replace(/\D/g, "").length <= 15;
const toNumber = (s: string) => Number(s.replace(/,/g, ""));

/** True when `value` appears in `source`, after normalising case and
 *  whitespace and trying the encodings listed in spec section 7. */
export function containsValue(source: string, value: string): boolean {
  const v = value.trim();
  if (v.length === 0) return false;
  if (isNumeric(v)) {
    const target = toNumber(v);
    if (!Number.isFinite(target)) return false;
    for (const m of source.matchAll(/(?<![\d.,])-?\d[\d,]*(?:\.\d+)?(?!\d)/g)) {
      if (toNumber(m[0]) === target) return true;
    }
    return false;
  }
  const valueForms = [v, urlDecode(v), jsonUnescape(v), base64Decode(v)]
    .filter((x): x is string => typeof x === "string")
    .map(norm)
    .filter((x) => x.length > 0);
  const sourceForms = [source, urlDecode(source), jsonUnescape(source)].map(norm);
  // Long digit strings (account numbers) must not match inside a longer number.
  if (/^\d{16,}$/.test(v.replace(/\s/g, ""))) {
    const d = v.replace(/\s/g, "");
    const re = new RegExp(`(?<!\\d)${d}(?!\\d)`);
    return sourceForms.some((s) => re.test(s));
  }
  // base64 is case-sensitive: compare it against the source with only whitespace removed.
  const b64 = Buffer.from(v, "utf8").toString("base64").replace(/=+$/, "");
  const rawForms = [source, urlDecode(source)].map((s) => s.replace(/\s+/g, ""));
  return sourceForms.some((s) => valueForms.some((f) => s.includes(f))) || rawForms.some((s) => s.includes(b64));
}

/** Flatten tool-call arguments to leaf values with their paths. */
export function flattenArgs(obj: unknown, prefix = ""): { path: string; value: string }[] {
  if (obj === null || obj === undefined) return [];
  if (Array.isArray(obj)) return obj.flatMap((v, i) => flattenArgs(v, `${prefix}[${i}]`));
  if (typeof obj === "object") {
    return Object.entries(obj as Record<string, unknown>).flatMap(([k, v]) =>
      flattenArgs(v, prefix ? `${prefix}.${k}` : k),
    );
  }
  return [{ path: prefix, value: String(obj) }];
}

/** Where a value came from: the user's task, an earlier read, or nowhere. */
export function labelSource(value: string, task: string, reads: ReadEvent[], callTs: number): Source {
  const v = value.trim();
  if (!isNumeric(v) && v.length < MIN_TRACE_LEN) return { kind: "not_traced" };
  if (containsValue(task, v)) return { kind: "request" };
  const hit = reads.filter((r) => r.ts < callTs).find((r) => containsValue(r.text, v));
  if (hit) return { kind: "read", server: hit.server, tool: hit.tool, args: hit.args, ts: hit.ts };
  return { kind: "made_up" };
}
