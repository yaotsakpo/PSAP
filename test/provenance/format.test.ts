import { describe, expect, it } from "vitest";
import { PROVENANCE_HEADER, claimHeader, claimsFromRaw, isListed, isListedAgent, listUrl, normalizeDomain, normalizeIssuer, parseList } from "../../src/provenance/format";

const raw = (headers: string[], body = "hello") => `From: bot@agents.example\r\n${headers.join("\r\n")}\r\nSubject: x\r\n\r\n${body}`;

describe("the domain a claim names", () => {
  it("is a lowercase public host name, nothing else", () => {
    expect(normalizeDomain(" Acme.COM ")).toBe("acme.com");
    expect(normalizeDomain("acme.com.")).toBe("acme.com");
    for (const bad of ["", "localhost", "10.0.0.1", "[::1]", "acme.com/path", "https://acme.com", "acme.com:8443", "a b.com", "user@acme.com", "-acme.com", "acme..com", `${"a".repeat(64)}.com`]) {
      expect(normalizeDomain(bad), bad).toBeNull();
    }
  });
  it("gives one fixed https URL per domain", () => {
    expect(listUrl("acme.com")).toBe("https://acme.com/.well-known/agent-provenance.json");
  });
});

describe("the claim header", () => {
  it("is read from the header block only, never from the body", () => {
    expect(claimsFromRaw(raw([`${PROVENANCE_HEADER}: works_for=acme.com`]))).toEqual([{ relation: "works_for", party: "acme.com" }]);
    expect(claimsFromRaw(raw([], `${PROVENANCE_HEADER}: works_for=acme.com`))).toEqual([]);
  });
  it("is case-insensitive, unfolded, and normalises the domain", () => {
    expect(claimsFromRaw(raw([`x-agent-provenance:\r\n\tworks_for = Acme.COM`]))).toEqual([{ relation: "works_for", party: "acme.com" }]);
  });
  it("skips relations it does not know and domains that are not domains", () => {
    expect(claimsFromRaw(raw([`${PROVENANCE_HEADER}: built=x.dev, works_for=acme.com, works_for=10.0.0.1, junk`]))).toEqual([{ relation: "works_for", party: "acme.com" }]);
  });
  it("keeps one claim per relation (the first), so a message cannot make the reader fetch many hosts", () => {
    expect(claimsFromRaw(raw([`${PROVENANCE_HEADER}: works_for=a.com, works_for=b.com`]))).toEqual([{ relation: "works_for", party: "a.com" }]);
  });
  it("reads nothing when the header is repeated: which one counts is ambiguous", () => {
    expect(claimsFromRaw(raw([`${PROVENANCE_HEADER}: works_for=a.com`, `${PROVENANCE_HEADER}: works_for=b.com`]))).toEqual([]);
  });
  it("what a sender writes is what a receiver reads back; no domain, no header", () => {
    const h = claimHeader("Acme.COM");
    expect(h).toEqual({ "X-Agent-Provenance": "works_for=acme.com" });
    expect(claimsFromRaw(raw([`X-Agent-Provenance: ${h["X-Agent-Provenance"]}`]))).toEqual([{ relation: "works_for", party: "acme.com" }]);
    for (const none of [null, undefined, "", "not a domain"]) expect(claimHeader(none)).toEqual({});
  });
  it("reads nothing when there is no header", () => {
    expect(claimsFromRaw(raw([]))).toEqual([]);
  });
});

describe("the list a domain publishes", () => {
  const file = (agents: unknown, version: unknown = 1) => JSON.stringify({ version, agents });
  it("parses entries: a relation and the agent's identifiers", () => {
    const entries = parseList(file([{ relation: "works_for", identifiers: [{ type: "email", value: "Sales-Bot@agents.example" }] }]));
    expect(entries).toEqual([{ relation: "works_for", emails: ["sales-bot@agents.example"] }]);
  });
  it("skips what it does not know (later relations and identifier types), without failing the file", () => {
    const entries = parseList(
      file([
        { relation: "built", identifiers: [{ type: "email", value: "a@b.co" }] },
        { relation: "works_for", identifiers: [{ type: "oidc", issuer: "https://idp.example", subject: "bot-7" }, { type: "email", value: "a@b.co" }], note: "extra" },
        "not an entry",
        { relation: "works_for" },
      ]),
    );
    expect(entries).toEqual([{ relation: "works_for", emails: ["a@b.co"] }]);
  });
  it("an empty list is a valid list", () => {
    expect(parseList(file([]))).toEqual([]);
  });
  it("is null (a bad file) when it is not JSON, not this shape, or not version 1", () => {
    for (const bad of ["<html>", "[]", "null", JSON.stringify({ agents: [] }), file([], 2), file("x"), JSON.stringify({ version: 1 })]) {
      expect(parseList(bad), bad).toBeNull();
    }
  });
  it("matches an address exactly, case-insensitively, on the claimed relation only", () => {
    const entries = parseList(file([{ relation: "works_for", identifiers: [{ type: "email", value: "bot@agents.example" }] }]))!;
    expect(isListed(entries, "works_for", "BOT@agents.example")).toBe(true);
    expect(isListed(entries, "works_for", "bot2@agents.example")).toBe(false);
    expect(isListed(entries, "works_for", "bot@sub.agents.example")).toBe(false);
    expect(isListed([], "works_for", "bot@agents.example")).toBe(false);
  });
});

describe("built_by: a second relation, read the same way", () => {
  it("a message can claim both, one domain each, in either order", () => {
    expect(claimsFromRaw(raw([`${PROVENANCE_HEADER}: built_by=vendor.example, works_for=acme.com, built_by=other.example`]))).toEqual([
      { relation: "built_by", party: "vendor.example" },
      { relation: "works_for", party: "acme.com" },
    ]);
  });
  it("the sender's header names each domain that is set, and reads back the same", () => {
    expect(claimHeader("acme.com", "Vendor.Example")).toEqual({ "X-Agent-Provenance": "works_for=acme.com, built_by=vendor.example" });
    expect(claimHeader(null, "vendor.example")).toEqual({ "X-Agent-Provenance": "built_by=vendor.example" });
    expect(claimHeader("acme.com", "not a domain")).toEqual({ "X-Agent-Provenance": "works_for=acme.com" });
    expect(claimHeader(null, null)).toEqual({});
    expect(claimsFromRaw(raw([`X-Agent-Provenance: ${claimHeader("acme.com", "vendor.example")["X-Agent-Provenance"]}`]))).toHaveLength(2);
  });
  it("a list entry counts for its own relation only: built by X is not works for X", () => {
    const entries = parseList(JSON.stringify({ version: 1, agents: [{ relation: "built_by", identifiers: [{ type: "email", value: "bot@agents.example" }] }] }))!;
    expect(entries).toEqual([{ relation: "built_by", emails: ["bot@agents.example"] }]);
    expect(isListed(entries, "built_by", "bot@agents.example")).toBe(true);
    expect(isListed(entries, "works_for", "bot@agents.example")).toBe(false);
  });
});

describe("an entry that names the agent by issuer and subject", () => {
  const file = (identifiers: unknown[]) => JSON.stringify({ version: 1, agents: [{ relation: "works_for", identifiers }] });
  const ID = { type: "issuer_subject", issuer: "https://idp.acme.com", subject: "sales-bot" };

  it("an issuer is an https URL, compared without a trailing slash and with a lowercase host", () => {
    expect(normalizeIssuer("https://IDP.Acme.com/")).toBe("https://idp.acme.com");
    expect(normalizeIssuer("https://idp.acme.com/realms/Agents/")).toBe("https://idp.acme.com/realms/Agents");
    for (const bad of ["http://idp.acme.com", "idp.acme.com", "", "https://", "https://idp.acme.com/?x=1", "https://idp.acme.com/#f", "https://user@idp.acme.com"]) {
      expect(normalizeIssuer(bad), bad).toBeNull();
    }
  });
  it("is parsed next to addresses, in the same entry or alone", () => {
    expect(parseList(file([ID]))).toEqual([{ relation: "works_for", emails: [], agents: [{ issuer: "https://idp.acme.com", subject: "sales-bot" }] }]);
    expect(parseList(file([{ type: "email", value: "a@b.co" }, { ...ID, issuer: "https://idp.acme.com/" }]))).toEqual([
      { relation: "works_for", emails: ["a@b.co"], agents: [{ issuer: "https://idp.acme.com", subject: "sales-bot" }] },
    ]);
  });
  it("skips a pair that is not an https issuer and a non-empty subject", () => {
    expect(parseList(file([{ ...ID, issuer: "http://idp.acme.com" }, { ...ID, subject: "" }, { ...ID, subject: 7 }, { type: "issuer_subject", issuer: ID.issuer }]))).toEqual([]);
  });
  it("matches the exact issuer and the exact subject (case matters in a subject), on the claimed relation", () => {
    const entries = parseList(file([ID]))!;
    expect(isListedAgent(entries, "works_for", { issuer: "https://idp.acme.com/", subject: "sales-bot" })).toBe(true);
    expect(isListedAgent(entries, "works_for", { issuer: "https://idp.acme.com", subject: "Sales-Bot" })).toBe(false);
    expect(isListedAgent(entries, "works_for", { issuer: "https://idp.acme.com.evil.example", subject: "sales-bot" })).toBe(false);
    expect(isListedAgent(entries, "works_for", { issuer: "idp.acme.com", subject: "sales-bot" })).toBe(false);
    expect(isListedAgent([{ relation: "works_for", emails: ["a@b.co"] }], "works_for", { issuer: ID.issuer, subject: ID.subject })).toBe(false);
  });
});
