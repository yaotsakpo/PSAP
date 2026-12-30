/**
 * Agent provenance: signed statements. The second way a domain can vouch for
 * an agent, next to its published list (format.ts).
 *
 * The list is public: anyone can read which agents a domain stands behind.
 * A statement keeps that private. The domain publishes only its public keys,
 * in the same file:
 *
 *   https://acme.com/.well-known/agent-provenance.json
 *   { "version": 1, "agents": [], "keys": [ { "kty": "OKP", "crv": "Ed25519", "x": "...", "kid": "k1" } ] }
 *
 * and hands the agent's operator a statement, which the agent then carries on
 * its own mail:
 *
 *   X-Agent-Provenance-Statement: <compact JWS>
 *
 * A statement is a compact JWS (EdDSA over Ed25519, typ agent-provenance+jws)
 * whose payload is one list entry with a lifetime:
 *
 *   { "iss": "acme.com", "relation": "works_for",
 *     "identifiers": [ { "type": "email", "value": "sales-bot@agents.example" } ],
 *     "iat": 1798600000, "exp": 1801200000 }
 *
 * Anyone holding the domain's key can check it without asking the domain
 * about that agent. It counts exactly like a list entry: only for a claim
 * that names the same domain and relation, and only for an identifier the
 * transport proved.
 *
 * What it costs: a statement cannot be taken back one by one. It ends when it
 * expires (at most 366 days after it was issued) or when the domain removes
 * the key that signed it, which ends every statement made with that key.
 *
 * Pure: node:crypto and format.ts only.
 */
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from "node:crypto";
import { normalizeDomain, parseList, RELATIONS, type ListEntry, type Relation } from "./format.js";

export const STATEMENT_HEADER = "X-Agent-Provenance-Statement";
export const STATEMENT_TYP = "agent-provenance+jws";
/** One statement fits one header line, so mail servers can fold between statements. */
export const STATEMENT_MAX_CHARS = 900;
/** How many statements one message (or one application) may carry. */
export const MAX_STATEMENTS = 4;
export const STATEMENT_MAX_LIFETIME_S = 366 * 24 * 60 * 60;
const SKEW_S = 300;
const MAX_KEYS = 8;

export type StatementKey = { kty: "OKP"; crv: "Ed25519"; x: string; kid: string };
export type Statement = { kid: string; iss: string; relation: Relation; entry: ListEntry; iat: number; exp: number };
export type StatementFailure = "malformed" | "unknown_key" | "bad_signature" | "expired" | "not_yet_valid";

const B64URL = /^[A-Za-z0-9_-]+$/;
const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");

function json(segment: string): Record<string, unknown> | null {
  if (!B64URL.test(segment)) return null;
  try {
    const v: unknown = JSON.parse(Buffer.from(segment, "base64url").toString("utf8"));
    return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/** The public keys a published file carries. Anything that is not an Ed25519 public key with a kid is skipped. */
export function parseKeys(body: string): StatementKey[] {
  let doc: unknown;
  try {
    doc = JSON.parse(body);
  } catch {
    return [];
  }
  const keys = doc && typeof doc === "object" && !Array.isArray(doc) ? (doc as Record<string, unknown>)["keys"] : null;
  return Array.isArray(keys) ? keysFrom(keys) : [];
}

/** Stored or parsed keys, re-checked: never trust the shape of what comes back from a cache. */
export function keysFrom(keys: unknown[]): StatementKey[] {
  const out: StatementKey[] = [];
  for (const k of keys) {
    if (!k || typeof k !== "object") continue;
    const { kty, crv, x, kid, d } = k as Record<string, unknown>;
    // A file that publishes a private key ("d") is not one to rely on.
    if (kty !== "OKP" || crv !== "Ed25519" || typeof x !== "string" || !B64URL.test(x) || typeof kid !== "string" || !kid || kid.length > 128 || d !== undefined) continue;
    if (out.length < MAX_KEYS && !out.some((o) => o.kid === kid)) out.push({ kty, crv, x, kid });
  }
  return out;
}

/** What a statement says, before any signature is checked. Null when it is not a statement. */
export function decodeStatement(jws: string): Statement | null {
  if (typeof jws !== "string" || jws.length > STATEMENT_MAX_CHARS) return null;
  const parts = jws.split(".");
  if (parts.length !== 3 || !B64URL.test(parts[2]!)) return null;
  const header = json(parts[0]!);
  const payload = json(parts[1]!);
  if (!header || !payload) return null;
  // EdDSA only and this typ only: a signature made for anything else is not a statement.
  if (header["alg"] !== "EdDSA" || header["typ"] !== STATEMENT_TYP || typeof header["kid"] !== "string" || !header["kid"]) return null;
  const { iss, relation, identifiers, iat, exp } = payload;
  const domain = typeof iss === "string" ? normalizeDomain(iss) : null;
  if (!domain || domain !== iss) return null;
  if (typeof relation !== "string" || !(RELATIONS as readonly string[]).includes(relation)) return null;
  if (typeof iat !== "number" || typeof exp !== "number" || !Number.isInteger(iat) || !Number.isInteger(exp)) return null;
  if (exp <= iat || exp - iat > STATEMENT_MAX_LIFETIME_S) return null;
  const entries = parseList(JSON.stringify({ version: 1, agents: [{ relation, identifiers }] }));
  if (!entries || entries.length !== 1) return null;
  return { kid: header["kid"], iss: domain, relation: relation as Relation, entry: entries[0]!, iat, exp };
}

/** A statement whose signature one of the domain's keys made and whose lifetime covers now. */
export function verifyStatement(jws: string, keys: StatementKey[], nowMs: number): { ok: true; statement: Statement } | { ok: false; reason: StatementFailure } {
  const statement = decodeStatement(jws);
  if (!statement) return { ok: false, reason: "malformed" };
  const jwk = keys.find((k) => k.kid === statement.kid);
  if (!jwk) return { ok: false, reason: "unknown_key" };
  const [h, p, s] = jws.split(".") as [string, string, string];
  let good = false;
  try {
    good = verify(null, Buffer.from(`${h}.${p}`), createPublicKey({ key: { kty: jwk.kty, crv: jwk.crv, x: jwk.x }, format: "jwk" }), Buffer.from(s, "base64url"));
  } catch {
    good = false;
  }
  if (!good) return { ok: false, reason: "bad_signature" };
  const now = Math.floor(nowMs / 1000);
  if (statement.iat > now + SKEW_S) return { ok: false, reason: "not_yet_valid" };
  if (statement.exp <= now) return { ok: false, reason: "expired" };
  return { ok: true, statement };
}

/** The statements a raw message carries, from the header block only. A repeated header reads as none. */
export function statementsFromRaw(raw: string): string[] {
  const end = raw.search(/\r?\n\r?\n/);
  const head = (end === -1 ? raw : raw.slice(0, end)).replace(/\r?\n[ \t]+/g, " ");
  const name = STATEMENT_HEADER.toLowerCase();
  const lines = head.split(/\r?\n/).filter((l) => l.slice(0, l.indexOf(":")).trim().toLowerCase() === name);
  if (lines.length !== 1) return [];
  const value = lines[0]!.slice(lines[0]!.indexOf(":") + 1);
  const out: string[] = [];
  for (const part of value.split(",")) {
    const s = part.trim();
    if (s && s.length <= STATEMENT_MAX_CHARS && out.length < MAX_STATEMENTS && !out.includes(s)) out.push(s);
  }
  return out;
}

/** The statements an application saved, as strings; anything else reads as none. */
export function savedStatements(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((s): s is string => typeof s === "string" && decodeStatement(s) !== null).slice(0, MAX_STATEMENTS) : [];
}

/** The header a sender adds for the statements it holds; none when it holds none. */
export function statementHeader(value: unknown): Record<string, string> {
  const statements = savedStatements(value);
  return statements.length > 0 ? { [STATEMENT_HEADER]: statements.join(", ") } : {};
}

// ---- for the vouching domain: make a key, sign a statement ----

/** A new Ed25519 key: the private half as PKCS#8 PEM (keep it), the public half as the JWK to publish. */
export function generateStatementKey(kid: string): { privateKeyPem: string; publicJwk: StatementKey } {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const { x } = publicKey.export({ format: "jwk" }) as { x: string };
  return { privateKeyPem: privateKey.export({ format: "pem", type: "pkcs8" }) as string, publicJwk: { kty: "OKP", crv: "Ed25519", x, kid } };
}

export function signStatement(p: {
  domain: string;
  relation: Relation;
  identifiers: unknown[];
  privateKey: KeyObject | string;
  kid: string;
  /** Seconds. */
  iat: number;
  exp: number;
}): string {
  const key = typeof p.privateKey === "string" ? createPrivateKey(p.privateKey) : p.privateKey;
  if (key.asymmetricKeyType !== "ed25519") throw new Error("the key must be Ed25519");
  const input = `${b64({ alg: "EdDSA", typ: STATEMENT_TYP, kid: p.kid })}.${b64({ iss: p.domain, relation: p.relation, identifiers: p.identifiers, iat: p.iat, exp: p.exp })}`;
  const jws = `${input}.${sign(null, Buffer.from(input), key).toString("base64url")}`;
  if (!decodeStatement(jws)) throw new Error("this would not be a valid statement (check the domain, relation, identifiers, lifetime and size)");
  return jws;
}
