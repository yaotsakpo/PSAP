import { describe, expect, it } from "vitest";
import { emptyStore, mint, type Capability, type Assertion } from "../../src/authority";
import { channelFor } from "../../src/channel";
import { listedBinding, listedChannelFor, listedDomainOf, listedPrincipal } from "../../src/provenance/channel";
import type { ProvenanceRecord } from "../../src/provenance/verify";

const TD = "td:receiver";
const NOW = new Date("2026-12-30T12:00:00Z");
const ID = "id.acme.example:billing-agent";
const rec = (over: Partial<ProvenanceRecord> = {}): ProvenanceRecord => ({ relation: "works_for", party: "acme.example", status: "listed", proof: "domain_list", checked_at: NOW.toISOString(), ...over });
const grant = (over: Partial<Capability> = {}): Capability => ({
  capabilityId: "cap_listed_acme",
  issuer: "owner",
  trustDomain: TD,
  principalId: listedPrincipal("acme.example"),
  authorityClass: "ESTABLISHING",
  predicateScope: ["payout.account"],
  subjectScope: { match: "prefix", value: "vendor:acme" },
  channelBinding: [listedBinding("tool", "acme.example")],
  notBefore: new Date("2026-01-01T00:00:00Z"),
  notAfter: new Date("2027-12-31T00:00:00Z"),
  revokedAt: null,
  policyVersion: "listed-grant-v1",
  ...over,
});
const base = (over: Record<string, unknown> = {}) => ({ kind: "tool", records: [rec()], identifier: ID, verified: true, trustDomain: TD, ...over });
const classOf = (ctx: ReturnType<typeof listedChannelFor>, caps: Capability[], predicate = "payout.account", subject = "vendor:acme") => {
  const store = emptyStore();
  store.capabilities.push(...caps);
  return (mint(store, { subject, predicate, object: "x" }, ctx!, NOW) as Assertion).authority.class;
};

describe("the listed channel", () => {
  it("names the vouching domain as the principal, then the domain, then the proved identifier", () => {
    expect(listedChannelFor(base())).toEqual({ principalId: "principal:domain/acme.example", channelId: `chan:tool-listed/acme.example/${ID}`, trustDomain: TD });
  });
  it("opens only for a listed works_for record and an identifier the transport verified for this write", () => {
    expect(listedChannelFor(base({ records: [rec({ status: "not_listed" })] }))).toBeNull();
    expect(listedChannelFor(base({ records: [rec({ status: "unchecked", reason: "unreachable" })] }))).toBeNull();
    expect(listedChannelFor(base({ records: [] }))).toBeNull();
    expect(listedChannelFor(base({ records: null }))).toBeNull();
    expect(listedChannelFor(base({ verified: false }))).toBeNull();
    expect(listedChannelFor(base({ identifier: "" }))).toBeNull();
    expect(listedChannelFor(base({ records: [rec({ party: "not a domain" })] }))).toBeNull();
  });
  it("built by is not works for: a listed built_by record never opens it", () => {
    expect(listedChannelFor(base({ records: [rec({ relation: "built_by" })] }))).toBeNull();
    expect(listedDomainOf([rec({ relation: "built_by" }), rec({ party: "other.example" })])).toBe("other.example");
  });
  it("a signed statement opens it the same way a list entry does", () => {
    expect(listedChannelFor(base({ records: [rec({ proof: "signed_statement", expires_at: "2027-06-30T00:00:00.000Z" })] }))).not.toBeNull();
  });
});

describe("through mint(): a grant to the agents a domain lists does what it says and no more", () => {
  it("a listed agent earns the granted class, whichever listed identifier it is", () => {
    expect(classOf(listedChannelFor(base()), [grant()])).toBe("ESTABLISHING");
    expect(classOf(listedChannelFor(base({ identifier: "id.acme.example:another-agent" })), [grant()])).toBe("ESTABLISHING");
  });
  it("no grant, nothing: being listed is not a permission", () => {
    expect(classOf(listedChannelFor(base()), [])).toBe("PROPOSING");
  });
  it("the same caller on its own verified channel, without the listing, stays PROPOSING", () => {
    expect(classOf(channelFor({ kind: "tool", principal: ID, verified: true, trustDomain: TD }), [grant()])).toBe("PROPOSING");
  });
  it("another domain's listing, or a look-alike domain, stays PROPOSING", () => {
    for (const party of ["other.example", "acme.example.evil.test", "xacme.example"]) {
      expect(classOf(listedChannelFor(base({ records: [rec({ party })] })), [grant()]), party).toBe("PROPOSING");
    }
  });
  it("another kind of transport is another family: an email grant does not cover tool calls", () => {
    expect(classOf(listedChannelFor(base()), [grant({ channelBinding: [listedBinding("email", "acme.example")] })])).toBe("PROPOSING");
  });
  it("a predicate or subject outside the grant, or a revoked grant, stays PROPOSING", () => {
    expect(classOf(listedChannelFor(base()), [grant()], "payout.limit")).toBe("PROPOSING");
    expect(classOf(listedChannelFor(base()), [grant()], "payout.account", "vendor:other")).toBe("PROPOSING");
    expect(classOf(listedChannelFor(base()), [grant({ revokedAt: new Date(NOW.getTime() - 1) })])).toBe("PROPOSING");
  });
});
