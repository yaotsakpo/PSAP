import { describe, expect, it } from "vitest";
import { generateKeyPairSync, sign } from "node:crypto";
import {
  STATEMENT_MAX_LIFETIME_S, decodeStatement, generateStatementKey, keysFrom, parseKeys, savedStatements, signStatement,
  statementHeader, statementsFromRaw, verifyStatement,
} from "../../src/provenance/statement";

const NOW = Date.parse("2026-12-30T12:00:00Z");
const T = Math.floor(NOW / 1000);
const K = generateStatementKey("k1");
const EMAIL = { type: "email", value: "sales-bot@agents.example" };
const make = (over: Record<string, unknown> = {}) =>
  signStatement({ domain: "acme.com", relation: "works_for", identifiers: [EMAIL], privateKey: K.privateKeyPem, kid: "k1", iat: T - 60, exp: T + 86_400, ...over } as never);
const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
/** A JWS with any header and payload, signed by K: for shapes signStatement refuses to make. */
const forge = (header: unknown, payload: unknown, pem = K.privateKeyPem) => {
  const input = `${b64(header)}.${b64(payload)}`;
  return `${input}.${sign(null, Buffer.from(input), pem).toString("base64url")}`;
};
const HEADER = { alg: "EdDSA", typ: "agent-provenance+jws", kid: "k1" };
const PAYLOAD = { iss: "acme.com", relation: "works_for", identifiers: [EMAIL], iat: T - 60, exp: T + 86_400 };

describe("a signed statement: one list entry with a lifetime, signed by the domain", () => {
  it("verifies against the domain's published key and says what the entry says", () => {
    const r = verifyStatement(make(), [K.publicJwk], NOW);
    expect(r).toEqual({ ok: true, statement: { kid: "k1", iss: "acme.com", relation: "works_for", entry: { relation: "works_for", emails: ["sales-bot@agents.example"] }, iat: T - 60, exp: T + 86_400 } });
  });
  it("can name the agent by issuer and subject, and can be a built_by statement", () => {
    const r = verifyStatement(make({ relation: "built_by", identifiers: [{ type: "issuer_subject", issuer: "https://idp.acme.com/", subject: "bot" }] }), [K.publicJwk], NOW);
    expect(r).toMatchObject({ ok: true, statement: { relation: "built_by", entry: { agents: [{ issuer: "https://idp.acme.com", subject: "bot" }] } } });
  });
  it("another key, or no key with that kid: not this domain's statement", () => {
    const other = generateStatementKey("k1");
    expect(verifyStatement(make(), [other.publicJwk], NOW)).toEqual({ ok: false, reason: "bad_signature" });
    expect(verifyStatement(make(), [{ ...K.publicJwk, kid: "k2" }], NOW)).toEqual({ ok: false, reason: "unknown_key" });
    expect(verifyStatement(make(), [], NOW)).toEqual({ ok: false, reason: "unknown_key" });
  });
  it("a changed payload does not verify", () => {
    const [h, , s] = make().split(".");
    const moved = `${h}.${b64({ ...PAYLOAD, identifiers: [{ type: "email", value: "attacker@evil.example" }] })}.${s}`;
    expect(verifyStatement(moved, [K.publicJwk], NOW)).toEqual({ ok: false, reason: "bad_signature" });
  });
  it("ends when it expires, and does not start before it was issued", () => {
    expect(verifyStatement(make({ iat: T - 1000, exp: T - 1 }), [K.publicJwk], NOW)).toEqual({ ok: false, reason: "expired" });
    expect(verifyStatement(make({ iat: T + 3600, exp: T + 7200 }), [K.publicJwk], NOW)).toEqual({ ok: false, reason: "not_yet_valid" });
    expect(verifyStatement(make({ iat: T + 60, exp: T + 7200 }), [K.publicJwk], NOW)).toMatchObject({ ok: true });
  });
  it("is not a statement at all: another typ or alg, no kid, a lifetime over 366 days, a bad domain, relation or identifier list", () => {
    const bad = [
      forge({ ...HEADER, typ: "some-other+jws" }, PAYLOAD),
      forge({ ...HEADER, typ: "JWT" }, PAYLOAD),
      forge({ ...HEADER, alg: "none" }, PAYLOAD),
      forge({ ...HEADER, alg: "HS256" }, PAYLOAD),
      forge({ alg: "EdDSA", typ: "agent-provenance+jws" }, PAYLOAD),
      forge(HEADER, { ...PAYLOAD, exp: PAYLOAD.iat + STATEMENT_MAX_LIFETIME_S + 1 }),
      forge(HEADER, { ...PAYLOAD, exp: PAYLOAD.iat }),
      forge(HEADER, { ...PAYLOAD, exp: undefined }),
      forge(HEADER, { ...PAYLOAD, iat: "now" }),
      forge(HEADER, { ...PAYLOAD, iss: "https://acme.com" }),
      forge(HEADER, { ...PAYLOAD, iss: "Acme.com" }),
      forge(HEADER, { ...PAYLOAD, relation: "owns" }),
      forge(HEADER, { ...PAYLOAD, identifiers: [] }),
      forge(HEADER, { ...PAYLOAD, identifiers: [{ type: "phone", value: "+1" }] }),
      "a.b", "a.b.c.d", "", "!!!.???.***",
      forge(HEADER, { ...PAYLOAD, identifiers: Array.from({ length: 40 }, (_, i) => ({ type: "email", value: `agent-number-${i}@agents.example` })) }),
    ];
    for (const jws of bad) {
      expect(decodeStatement(jws), jws.slice(0, 60)).toBeNull();
      expect(verifyStatement(jws, [K.publicJwk], NOW), jws.slice(0, 60)).toEqual({ ok: false, reason: "malformed" });
    }
  });
  it("signStatement refuses to make what a reader would refuse", () => {
    expect(() => make({ exp: T + STATEMENT_MAX_LIFETIME_S + 100 })).toThrow();
    expect(() => make({ domain: "not a domain" })).toThrow();
    expect(() => make({ identifiers: [] })).toThrow();
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
    expect(() => make({ privateKey: rsa })).toThrow();
  });
});

describe("the keys a domain publishes", () => {
  const file = (keys: unknown) => JSON.stringify({ version: 1, agents: [], keys });
  it("are read from the same file as the list", () => {
    expect(parseKeys(file([{ ...K.publicJwk, use: "sig" }]))).toEqual([K.publicJwk]);
  });
  it("skips what is not an Ed25519 public key with a kid, and a key published with its private half", () => {
    expect(parseKeys(file([{ kty: "RSA", n: "x", e: "AQAB", kid: "r" }, { kty: "OKP", crv: "X25519", x: K.publicJwk.x, kid: "x" }, { kty: "OKP", crv: "Ed25519", x: K.publicJwk.x }, { ...K.publicJwk, d: "secret" }, "nope", null]))).toEqual([]);
  });
  it("no keys, or a file that is not JSON: no keys", () => {
    for (const body of [JSON.stringify({ version: 1, agents: [] }), file("x"), "<html>", "[]"]) expect(parseKeys(body)).toEqual([]);
  });
  it("keeps the first key of a kid and at most eight", () => {
    const many = Array.from({ length: 12 }, (_, i) => ({ ...K.publicJwk, kid: `k${i}` }));
    expect(keysFrom([K.publicJwk, { ...K.publicJwk, x: "AAAA" }, ...many])).toHaveLength(8);
    expect(keysFrom([K.publicJwk, { ...K.publicJwk, x: "AAAA" }])).toEqual([K.publicJwk]);
  });
});

describe("carrying statements on a message", () => {
  const raw = (headers: string[], body = "hello") => `From: bot@agents.example\r\n${headers.join("\r\n")}\r\nSubject: x\r\n\r\n${body}`;
  it("what a sender writes is what a receiver reads back, folded or not", () => {
    const a = make();
    const b = make({ relation: "built_by" });
    const h = statementHeader([a, b]);
    expect(statementsFromRaw(raw([`X-Agent-Provenance-Statement: ${h["X-Agent-Provenance-Statement"]}`]))).toEqual([a, b]);
    expect(statementsFromRaw(raw([`x-agent-provenance-statement: ${a},\r\n\t${b}`]))).toEqual([a, b]);
  });
  it("reads nothing from the body, from a repeated header, or when there is none", () => {
    const a = make();
    expect(statementsFromRaw(raw([], `X-Agent-Provenance-Statement: ${a}`))).toEqual([]);
    expect(statementsFromRaw(raw([`X-Agent-Provenance-Statement: ${a}`, `X-Agent-Provenance-Statement: ${a}`]))).toEqual([]);
    expect(statementsFromRaw(raw([]))).toEqual([]);
  });
  it("reads at most four, each once, and none that is over the size limit", () => {
    const five = [1, 2, 3, 4, 5].map((i) => make({ exp: T + 86_400 + i }));
    expect(statementsFromRaw(raw([`X-Agent-Provenance-Statement: ${[...five, five[0]].join(", ")}`]))).toEqual(five.slice(0, 4));
    expect(statementsFromRaw(raw([`X-Agent-Provenance-Statement: ${"a".repeat(901)}`]))).toEqual([]);
  });
  it("a sender only carries what decodes as a statement; nothing saved, no header", () => {
    const a = make();
    expect(savedStatements([a, "junk", 5, null])).toEqual([a]);
    for (const none of [null, undefined, "x", [], ["junk"]]) expect(statementHeader(none)).toEqual({});
  });
});
