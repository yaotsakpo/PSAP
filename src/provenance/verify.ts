/**
 * Agent provenance: the check. Pure: the caller hands in the identifier the
 * transport proved and a way to look a domain's list up, and gets one record
 * per claim back. Two identifiers can be proved: the sender's address, and
 * the agent's issuer and subject. Either one being named is enough.
 *
 *   listed      the named domain's own list names the proved address
 *   not_listed  the domain answered, and does not name it (or publishes no list)
 *   unchecked   no answer to rely on: no identifier of the sender was proved, the
 *               list could not be fetched, or it was not a list
 *
 * A domain can vouch in two ways: its published list names the identifier
 * (proof "domain_list"), or a statement it signed, carried on the message,
 * names it (proof "signed_statement", statement.ts). The list is read first.
 * A statement counts only when the domain's published keys verify it, it
 * names the same domain and relation as the claim, and it has not expired.
 *
 * A record is information. It grants nothing, and neither not_listed nor
 * unchecked is a reason to hold a message: a missing or unreachable file is an
 * absence, and whoever can take a file down must not be able to get honest
 * agents held (commission versus omission).
 */
import { isListed, isListedAgent, type AgentId, type Claim, type ListEntry, type Relation } from "./format.js";
import { verifyStatement, type StatementKey } from "./statement.js";

export type ListLookupResult =
  | { state: "ok"; entries: ListEntry[]; /** The domain's public keys for signed statements, when it publishes any. */ keys?: StatementKey[] }
  /** The domain answered 404 or 410: it publishes no list. */
  | { state: "none" }
  /** It answered, but not with a version 1 list. */
  | { state: "bad" }
  | { state: "unreachable" };
export type ListLookup = (domain: string) => Promise<ListLookupResult>;

export type ProvenanceRecord = {
  relation: Relation;
  /** The domain the claim names. */
  party: string;
  status: "listed" | "not_listed" | "unchecked";
  /** On listed: which proved identifier the list names. Records written before 2026-12-30 have none (they matched by email). */
  matched?: "email" | "issuer_subject";
  /** How it was checked. "domain_list": the party's own published list, fetched live.
   *  "signed_statement": a statement the message carried, signed with a key the party publishes. */
  proof: "domain_list" | "signed_statement";
  /** On a signed statement: when it stops counting. */
  expires_at?: string;
  reason?: "no_list" | "sender_not_verified" | "unreachable" | "bad_list";
  checked_at: string;
};

export async function verifyClaims(p: {
  /** The sender's address, only when the transport proved it (DMARC pass on the header From); else null. */
  address: string | null;
  /** The sending agent's issuer and subject, only when the transport proved them; else null. */
  agent?: AgentId | null;
  claims: Claim[];
  /** The statements the message carried (compact JWS strings), unverified. */
  statements?: string[];
  lookup: ListLookup;
  now?: Date;
}): Promise<ProvenanceRecord[]> {
  const now = p.now ?? new Date();
  const checked_at = now.toISOString();
  const out: ProvenanceRecord[] = [];
  for (const { relation, party } of p.claims) {
    const rec = (status: ProvenanceRecord["status"], reason?: ProvenanceRecord["reason"], matched?: ProvenanceRecord["matched"]): ProvenanceRecord => ({
      relation,
      party,
      status,
      ...(matched ? { matched } : {}),
      proof: "domain_list",
      ...(reason ? { reason } : {}),
      checked_at,
    });
    // Nothing proved, nothing looked up: anyone can write a From line.
    if (!p.address && !p.agent) {
      out.push(rec("unchecked", "sender_not_verified"));
      continue;
    }
    let list: ListLookupResult;
    try {
      list = await p.lookup(party);
    } catch {
      list = { state: "unreachable" };
    }
    if (list.state === "ok") {
      const match = (entries: ListEntry[]) =>
        p.address && isListed(entries, relation, p.address) ? "email" : p.agent && isListedAgent(entries, relation, p.agent) ? "issuer_subject" : undefined;
      const matched = match(list.entries);
      if (matched) {
        out.push(rec("listed", undefined, matched));
        continue;
      }
      // Not on the list: a statement the domain signed for this agent counts the same.
      let signed: ProvenanceRecord | null = null;
      for (const jws of list.keys?.length ? (p.statements ?? []) : []) {
        const v = verifyStatement(jws, list.keys!, now.getTime());
        if (!v.ok || v.statement.iss !== party || v.statement.relation !== relation) continue;
        const by = match([v.statement.entry]);
        if (!by) continue;
        signed = { ...rec("listed", undefined, by), proof: "signed_statement", expires_at: new Date(v.statement.exp * 1000).toISOString() };
        break;
      }
      out.push(signed ?? rec("not_listed"));
    } else if (list.state === "none") out.push(rec("not_listed", "no_list"));
    else out.push(rec("unchecked", list.state === "bad" ? "bad_list" : "unreachable"));
  }
  return out;
}
