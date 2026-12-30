/**
 * The listed channel: how a checked provenance claim reaches the authority
 * core without the core changing.
 *
 * A domain says which agents work for it (format.ts, verify.ts). When a
 * write arrives from an agent the domain lists, proved by an identifier the
 * transport authenticated, the write can speak AS THAT DOMAIN, on a channel
 * family of its own:
 *
 *   chan:<kind>-listed/<domain>/<identifier>     principal:domain/<domain>
 *
 * Being listed grants nothing. No capability binds this family unless the
 * receiving owner issues one for the domain ("agents acme.example lists may
 * establish these predicates"), bound to listedBinding(kind, domain). It is
 * an ordinary Capability row: mint() and operative() are unmodified, and the
 * whole decision is which channel a write arrives on.
 *
 * Only a "works_for" record opens it. An agent built by a company does not
 * speak for that company, so "built_by" is information and nothing more.
 *
 * The domain comes before the identifier, so a binding
 * "chan:tool-listed/acme.example/*" cannot match another domain: a normalised
 * domain has no "/", and "acme.example.evil.test/" does not start with
 * "acme.example/".
 */
import type { ChannelContext } from "../authority.js";
import { normalizeDomain } from "./format.js";
import type { ProvenanceRecord } from "./verify.js";

export function listedPrincipal(domain: string): string {
  return `principal:domain/${domain}`;
}

/** The channel binding of a grant to "the agents this domain lists", for one kind of transport. */
export function listedBinding(kind: string, domain: string): string {
  return `chan:${kind}-listed/${domain}/*`;
}

/** The domain whose list (or signed statement) names the sender under works_for, or null. */
export function listedDomainOf(records: readonly ProvenanceRecord[] | null | undefined): string | null {
  for (const r of records ?? []) {
    if (r.relation !== "works_for" || r.status !== "listed") continue;
    const d = normalizeDomain(r.party);
    if (d && d === r.party) return d;
  }
  return null;
}

/**
 * The channel a write arrives on when its sender is listed, else null (the
 * caller then uses the sender's own channel, as before).
 *
 * `identifier` is the proved identifier, as the transport names it (an
 * address, or an issuer and subject joined by the caller). `verified` is the
 * transport's own verdict that it authenticated that identifier for THIS
 * write: a stored "listed" record without it opens nothing.
 */
export function listedChannelFor(p: {
  kind: string;
  records: readonly ProvenanceRecord[] | null | undefined;
  identifier: string;
  verified: boolean;
  trustDomain: string;
}): ChannelContext | null {
  const domain = listedDomainOf(p.records);
  if (!domain || !p.verified || !p.identifier) return null;
  return { principalId: listedPrincipal(domain), channelId: `chan:${p.kind}-listed/${domain}/${p.identifier}`, trustDomain: p.trustDomain };
}
