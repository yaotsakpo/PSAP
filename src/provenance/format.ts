/**
 * Agent provenance: the format. Where an agent came from, said by the party
 * it names and by nobody else.
 *
 * A message carries a CLAIM, a pointer and nothing more:
 *
 *   X-Agent-Provenance: works_for=acme.com, built_by=vendor.example
 *
 * The named domain publishes a LIST of the agents it stands behind, at one
 * fixed path:
 *
 *   https://acme.com/.well-known/agent-provenance.json
 *   { "version": 1,
 *     "agents": [ { "relation": "works_for",
 *                   "identifiers": [ { "type": "email", "value": "sales-bot@agents.example" } ] } ] }
 *
 * The claim counts only when the domain's own list names an identifier the
 * transport already proved (for email: the DMARC-verified From address). The
 * header alone proves nothing, and no third party vouches for anything: anyone can fetch
 * the same file and reach the same answer. Taking an entry out of the list is
 * how the domain withdraws it.
 *
 * Built to grow without breaking: an entry has a relation and a list of typed
 * identifiers, and a reader skips the relations and identifier types it does
 * not know. This version reads two relations: "works_for" (the party the
 * agent acts for) and "built_by" (the party that made it). An agent built by
 * X does not speak for X, so "built_by" is information only: it never picks a
 * channel (channel.ts reads "works_for" alone). Two
 * identifier types:
 *
 *   { "type": "email", "value": "sales-bot@agents.example" }
 *   { "type": "issuer_subject", "issuer": "https://idp.acme.com", "subject": "sales-bot" }
 *
 * The second names the agent by the identity its owner's issuer gives it, so
 * the entry holds when the agent's address changes. An entry matches when any
 * one of its identifiers is one the transport proved.
 *
 * This file is pure: no network, no storage, no dependency on the authority
 * core. The transport-specific parts (which identifier was proved, how a list
 * is fetched and cached) belong to the deployment.
 */

export const PROVENANCE_HEADER = "X-Agent-Provenance";
export const PROVENANCE_PATH = "/.well-known/agent-provenance.json";
/** A list larger than this should not be read by whoever fetches it. */
export const PROVENANCE_LIST_MAX_BYTES = 64 * 1024;

export const RELATIONS = ["works_for", "built_by"] as const;
export type Relation = (typeof RELATIONS)[number];
export type Claim = { relation: Relation; party: string };
export type AgentId = { issuer: string; subject: string };
export type ListEntry = { relation: Relation; emails: string[]; agents?: AgentId[] };

const isRelation = (s: string): s is Relation => (RELATIONS as readonly string[]).includes(s);
const LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

/** A lowercase public host name (no scheme, port, path or address literal), or null. */
export function normalizeDomain(input: string): string | null {
  const d = input.trim().toLowerCase().replace(/\.$/, "");
  if (d.length === 0 || d.length > 253) return null;
  const labels = d.split(".");
  if (labels.length < 2 || !labels.every((l) => LABEL.test(l))) return null;
  // The last label has a letter: rules out an IPv4 literal.
  if (!/[a-z]/.test(labels[labels.length - 1]!)) return null;
  return d;
}

export function listUrl(domain: string): string {
  return `https://${domain}${PROVENANCE_PATH}`;
}

/**
 * The claims a raw message makes, from the header block only. One claim per
 * relation (the first), so a message cannot make the reader fetch many hosts.
 * A repeated header reads as no claim: which one counts would be a guess.
 */
export function claimsFromRaw(raw: string): Claim[] {
  const end = raw.search(/\r?\n\r?\n/);
  const head = (end === -1 ? raw : raw.slice(0, end)).replace(/\r?\n[ \t]+/g, " ");
  const name = PROVENANCE_HEADER.toLowerCase();
  const lines = head.split(/\r?\n/).filter((l) => l.slice(0, l.indexOf(":")).trim().toLowerCase() === name);
  if (lines.length !== 1) return [];
  const value = lines[0]!.slice(lines[0]!.indexOf(":") + 1);
  const claims: Claim[] = [];
  for (const part of value.split(",")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const relation = part.slice(0, eq).trim().toLowerCase();
    const party = normalizeDomain(part.slice(eq + 1));
    if (!isRelation(relation) || !party || claims.some((c) => c.relation === relation)) continue;
    claims.push({ relation, party });
  }
  return claims;
}

/** The header a sender adds for the domains its agent works for and was built by; none when no valid domain is set. */
export function claimHeader(worksForDomain: string | null | undefined, builtByDomain?: string | null): Record<string, string> {
  const parts: string[] = [];
  for (const [relation, input] of [["works_for", worksForDomain], ["built_by", builtByDomain]] as const) {
    const party = typeof input === "string" ? normalizeDomain(input) : null;
    if (party) parts.push(`${relation}=${party}`);
  }
  return parts.length > 0 ? { [PROVENANCE_HEADER]: parts.join(", ") } : {};
}

const EMAIL = /^[^\s@]+@[^\s@]+$/;
const SUBJECT_MAX = 256;

/** An issuer as compared: an https URL with no query, fragment or credentials, no trailing slash. Else null. */
export function normalizeIssuer(input: string): string | null {
  let u: URL;
  try {
    u = new URL(input.trim());
  } catch {
    return null;
  }
  if (u.protocol !== "https:" || !u.hostname || u.search || u.hash || u.username || u.password || /[?#]/.test(input)) return null;
  return `${u.origin}${u.pathname.replace(/\/+$/, "")}`;
}

/** The entries of a published list, or null when the body is not a version 1 list. */
export function parseList(body: string): ListEntry[] | null {
  let doc: unknown;
  try {
    doc = JSON.parse(body);
  } catch {
    return null;
  }
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) return null;
  const { version, agents } = doc as Record<string, unknown>;
  if (version !== 1 || !Array.isArray(agents)) return null;
  const entries: ListEntry[] = [];
  for (const a of agents) {
    if (!a || typeof a !== "object" || Array.isArray(a)) continue;
    const { relation, identifiers } = a as Record<string, unknown>;
    if (typeof relation !== "string" || !isRelation(relation) || !Array.isArray(identifiers)) continue;
    const emails: string[] = [];
    const agents: AgentId[] = [];
    for (const id of identifiers) {
      if (!id || typeof id !== "object") continue;
      const { type, value, issuer, subject } = id as Record<string, unknown>;
      if (type === "email" && typeof value === "string") {
        const email = value.trim().toLowerCase();
        if (EMAIL.test(email)) emails.push(email);
      } else if (type === "issuer_subject" && typeof issuer === "string" && typeof subject === "string") {
        const iss = normalizeIssuer(issuer);
        if (iss && subject.length > 0 && subject.length <= SUBJECT_MAX) agents.push({ issuer: iss, subject });
      }
    }
    if (emails.length > 0 || agents.length > 0) entries.push({ relation, emails, ...(agents.length > 0 ? { agents } : {}) });
  }
  return entries;
}

/** True when the list names this exact address under this relation. */
export function isListed(entries: ListEntry[], relation: Relation, address: string): boolean {
  const a = address.trim().toLowerCase();
  return entries.some((e) => e.relation === relation && e.emails.includes(a));
}

/** True when the list names this exact issuer and subject under this relation. */
export function isListedAgent(entries: ListEntry[], relation: Relation, agent: AgentId): boolean {
  const iss = normalizeIssuer(agent.issuer);
  if (!iss || !agent.subject) return false;
  return entries.some((e) => e.relation === relation && (e.agents ?? []).some((a) => a.issuer === iss && a.subject === agent.subject));
}
