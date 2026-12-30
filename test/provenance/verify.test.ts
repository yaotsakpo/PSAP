import { describe, expect, it, vi } from "vitest";
import { verifyClaims, type ListLookup } from "../../src/provenance/verify";
import type { ListEntry } from "../../src/provenance/format";
import { generateStatementKey, signStatement } from "../../src/provenance/statement";

const NOW = new Date("2026-12-29T12:00:00Z");
const at = NOW.toISOString();
const claim = { relation: "works_for" as const, party: "acme.com" };
const ok = (emails: string[]): ListLookup => async () => ({ state: "ok", entries: [{ relation: "works_for", emails }] as ListEntry[] });

describe("verifyClaims: the named party's own list decides", () => {
  it("listed: the proved address is on the list", async () => {
    expect(await verifyClaims({ address: "bot@agents.example", claims: [claim], lookup: ok(["bot@agents.example"]), now: NOW })).toEqual([
      { relation: "works_for", party: "acme.com", status: "listed", matched: "email", proof: "domain_list", checked_at: at },
    ]);
  });
  it("not_listed: the list answered and does not name the address", async () => {
    expect(await verifyClaims({ address: "bot@agents.example", claims: [claim], lookup: ok(["other@agents.example"]), now: NOW })).toEqual([
      { relation: "works_for", party: "acme.com", status: "not_listed", proof: "domain_list", checked_at: at },
    ]);
  });
  it("not_listed: the domain answered that it publishes no list", async () => {
    expect(await verifyClaims({ address: "bot@agents.example", claims: [claim], lookup: async () => ({ state: "none" }), now: NOW })).toEqual([
      { relation: "works_for", party: "acme.com", status: "not_listed", proof: "domain_list", reason: "no_list", checked_at: at },
    ]);
  });
  it("unchecked: the list could not be fetched, or was not a list", async () => {
    expect((await verifyClaims({ address: "bot@agents.example", claims: [claim], lookup: async () => ({ state: "unreachable" }), now: NOW }))[0]).toMatchObject({ status: "unchecked", reason: "unreachable" });
    expect((await verifyClaims({ address: "bot@agents.example", claims: [claim], lookup: async () => ({ state: "bad" }), now: NOW }))[0]).toMatchObject({ status: "unchecked", reason: "bad_list" });
  });
  it("unchecked: a lookup that throws is a failed check, never an error", async () => {
    const lookup: ListLookup = async () => { throw new Error("db down"); };
    expect((await verifyClaims({ address: "bot@agents.example", claims: [claim], lookup, now: NOW }))[0]).toMatchObject({ status: "unchecked", reason: "unreachable" });
  });
  it("unchecked, and no fetch at all, when the sender's address is not proved", async () => {
    const lookup = vi.fn(ok(["bot@agents.example"]));
    expect(await verifyClaims({ address: null, claims: [claim], lookup, now: NOW })).toEqual([
      { relation: "works_for", party: "acme.com", status: "unchecked", proof: "domain_list", reason: "sender_not_verified", checked_at: at },
    ]);
    expect(lookup).not.toHaveBeenCalled();
  });
  it("no claims, no records", async () => {
    expect(await verifyClaims({ address: "bot@agents.example", claims: [], lookup: ok([]), now: NOW })).toEqual([]);
  });
});

describe("verifyClaims: an entry may name the agent by issuer and subject", () => {
  const AGENT = { issuer: "https://idp.acme.com", subject: "sales-bot" };
  const listsAgent = (agents: { issuer: string; subject: string }[], emails: string[] = []): ListLookup =>
    async () => ({ state: "ok", entries: [{ relation: "works_for", emails, agents }] as ListEntry[] });

  it("listed by its proved identity, whatever address it sends from", async () => {
    expect(await verifyClaims({ address: "new-address@agents.example", agent: AGENT, claims: [claim], lookup: listsAgent([AGENT]), now: NOW })).toEqual([
      { relation: "works_for", party: "acme.com", status: "listed", matched: "issuer_subject", proof: "domain_list", checked_at: at },
    ]);
  });
  it("the address match is reported first when both match", async () => {
    const [r] = await verifyClaims({ address: "bot@agents.example", agent: AGENT, claims: [claim], lookup: listsAgent([AGENT], ["bot@agents.example"]), now: NOW });
    expect(r).toMatchObject({ status: "listed", matched: "email" });
  });
  it("not_listed: another subject of the same issuer, or the same subject of another issuer", async () => {
    for (const listed of [{ ...AGENT, subject: "other-bot" }, { ...AGENT, issuer: "https://idp.evil.example" }]) {
      const [r] = await verifyClaims({ address: "x@agents.example", agent: AGENT, claims: [claim], lookup: listsAgent([listed]), now: NOW });
      expect(r).toMatchObject({ status: "not_listed" });
      expect(r).not.toHaveProperty("matched");
    }
  });
  it("an identity nobody proved is not looked for: the entry does not match a sender without one", async () => {
    const [r] = await verifyClaims({ address: "x@agents.example", claims: [claim], lookup: listsAgent([AGENT]), now: NOW });
    expect(r).toMatchObject({ status: "not_listed" });
  });
  it("a proved identity is enough to check, even when the address was not proved", async () => {
    const [r] = await verifyClaims({ address: null, agent: AGENT, claims: [claim], lookup: listsAgent([AGENT]), now: NOW });
    expect(r).toMatchObject({ status: "listed", matched: "issuer_subject" });
  });
  it("neither proved: unchecked, and the list is never fetched", async () => {
    const lookup = vi.fn(listsAgent([AGENT]));
    const [r] = await verifyClaims({ address: null, agent: null, claims: [claim], lookup, now: NOW });
    expect(r).toMatchObject({ status: "unchecked", reason: "sender_not_verified" });
    expect(lookup).not.toHaveBeenCalled();
  });
});

describe("verifyClaims: a statement the domain signed counts like a list entry", () => {
  const NOW_S = Math.floor(NOW.getTime() / 1000);
  const K = generateStatementKey("k1");
  const stmt = (over: Record<string, unknown> = {}) =>
    signStatement({ domain: "acme.com", relation: "works_for", identifiers: [{ type: "email", value: "bot@agents.example" }], privateKey: K.privateKeyPem, kid: "k1", iat: NOW_S - 60, exp: NOW_S + 3600, ...over } as never);
  const withKeys = (emails: string[] = [], keys = [K.publicJwk]): ListLookup => async () => ({ state: "ok", entries: emails.length ? [{ relation: "works_for", emails }] : [], keys });
  const run = (extra: Record<string, unknown>) => verifyClaims({ address: "bot@agents.example", claims: [claim], lookup: withKeys(), now: NOW, ...extra } as never);

  it("listed by a signed statement: the list does not name the agent, the statement does, the published key verifies it", async () => {
    expect(await run({ statements: [stmt()] })).toEqual([
      { relation: "works_for", party: "acme.com", status: "listed", matched: "email", proof: "signed_statement", expires_at: new Date((NOW_S + 3600) * 1000).toISOString(), checked_at: at },
    ]);
  });
  it("the list is read first: an agent on the list is listed by the list, statement or not", async () => {
    const [r] = await run({ statements: [stmt()], lookup: withKeys(["bot@agents.example"]) });
    expect(r).toMatchObject({ status: "listed", proof: "domain_list" });
    expect(r).not.toHaveProperty("expires_at");
  });
  it("a statement for another address, another relation or another domain does not count", async () => {
    for (const s of [stmt({ identifiers: [{ type: "email", value: "other@agents.example" }] }), stmt({ relation: "built_by" }), stmt({ domain: "evil.example" })]) {
      expect((await run({ statements: [s] }))[0]).toMatchObject({ status: "not_listed", proof: "domain_list" });
    }
  });
  it("a statement signed by a key the domain does not publish does not count: anyone can sign one", async () => {
    const attacker = generateStatementKey("k1");
    const forged = stmt({ privateKey: attacker.privateKeyPem });
    expect((await run({ statements: [forged] }))[0]).toMatchObject({ status: "not_listed" });
    expect((await run({ statements: [stmt()], lookup: withKeys([], []) }))[0]).toMatchObject({ status: "not_listed" });
    expect((await run({ statements: [stmt()], lookup: async () => ({ state: "ok", entries: [] }) }))[0]).toMatchObject({ status: "not_listed" });
  });
  it("an expired statement does not count; the domain removing its key ends the statement", async () => {
    expect((await run({ statements: [stmt({ iat: NOW_S - 7200, exp: NOW_S - 1 })] }))[0]).toMatchObject({ status: "not_listed" });
    const rotated = generateStatementKey("k2");
    expect((await run({ statements: [stmt()], lookup: withKeys([], [rotated.publicJwk]) }))[0]).toMatchObject({ status: "not_listed" });
  });
  it("needs a proved identifier like any entry: an unproved sender is never checked", async () => {
    const lookup = vi.fn(withKeys());
    expect((await run({ address: null, statements: [stmt()], lookup }))[0]).toMatchObject({ status: "unchecked", reason: "sender_not_verified" });
    expect(lookup).not.toHaveBeenCalled();
  });
  it("can name the agent by its proved issuer and subject", async () => {
    const agent = { issuer: "https://idp.acme.com", subject: "sales-bot" };
    const s = stmt({ identifiers: [{ type: "issuer_subject", ...agent }] });
    expect((await run({ address: "any@agents.example", agent, statements: [s] }))[0]).toMatchObject({ status: "listed", matched: "issuer_subject", proof: "signed_statement" });
    expect((await run({ address: "any@agents.example", statements: [s] }))[0]).toMatchObject({ status: "not_listed" });
  });
  it("when the domain cannot be reached its keys are unknown, so a statement cannot be checked", async () => {
    expect((await run({ statements: [stmt()], lookup: async () => ({ state: "unreachable" }) }))[0]).toMatchObject({ status: "unchecked", reason: "unreachable" });
    expect((await run({ statements: [stmt()], lookup: async () => ({ state: "none" }) }))[0]).toMatchObject({ status: "not_listed", reason: "no_list" });
  });
  it("junk in the statement header changes nothing", async () => {
    expect((await run({ statements: ["junk", "a.b.c", ""] }))[0]).toMatchObject({ status: "not_listed" });
  });
});
