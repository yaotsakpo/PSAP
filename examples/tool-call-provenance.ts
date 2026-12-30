/**
 * PSAP example: agent provenance on a tool call.
 *
 * SCENARIO
 * --------
 * Northwind runs a payments tool server. One of its tools,
 * `set_payout_account`, records where a vendor gets paid. Northwind's
 * owner has issued one grant:
 *
 *   "agents that acme.example lists as working for it may ESTABLISH
 *    payout.account for vendor:acme"
 *
 * The grant names a DOMAIN, not an agent. Northwind does not know which
 * agents Acme runs this month, and should not have to. Acme says so
 * itself, in a file on its own domain (src/provenance/format.ts) or in a
 * statement it signs (src/provenance/statement.ts).
 *
 * Every caller in this file is AUTHENTICATED. Each presents a token its
 * own issuer really signed, and the tool server verifies it. That is the
 * point: authentication says who is calling. It does not say who they
 * work for. An impostor with a perfectly valid identity of its own can
 * still write "works_for=acme.example" in a header.
 *
 * What the tool server does with a call, in order:
 *   1. verify the caller's token        -> a proved issuer and subject
 *   2. read the claim header            -> a pointer to a domain, no more
 *   3. check that domain's own list     -> listed / not_listed / unchecked
 *   4. pick the channel                 -> the listed channel only when
 *                                          the domain names the proved
 *                                          identity; else the caller's own
 *   5. mint()                           -> the core derives the class
 *
 * The core is not modified. Steps 1 to 4 only decide which channel the
 * write arrives on (src/provenance/channel.ts).
 *
 * GATES, A NAIVE BASELINE, THEN THE RUN
 * -------------------------------------
 * As in commander-under-attack.ts, the harness is first shown it CAN
 * produce a capture:
 *
 *   GATE 1  Acme's list names the attacker's identity   -> captures.
 *           (The list is what decides. If Acme lists it, it is Acme's.)
 *   GATE 2  Acme's real agent writes later than another -> captures.
 *           listed agent of Acme (recency inside a class).
 *
 * Then a naive tool server (any authenticated caller's claim is believed)
 * runs against the same incident and pays the attacker.
 *
 * Only then the real run: the impostor, a forged token, an agent Acme
 * BUILT but does not employ, a signed statement, and a withdrawal.
 *
 * LIMITS: everything is in-process. The issuers' keys and the domains'
 * files are maps standing in for HTTPS fetches, and the inputs are
 * hand-built. This shows the derivation, not a measured attack rate.
 *
 * Run:  npx tsx examples/tool-call-provenance.ts
 */
import { generateKeyPairSync, sign, verify, type KeyObject } from "node:crypto";
import { emptyStore, mint, operative, type Assertion, type AuthorityStore, type Capability, type ChannelContext } from "../src/authority";
import { channelFor } from "../src/channel";
import { claimsFromRaw, normalizeIssuer, parseList, PROVENANCE_HEADER, type AgentId } from "../src/provenance/format";
import { generateStatementKey, parseKeys, signStatement, statementsFromRaw, STATEMENT_HEADER } from "../src/provenance/statement";
import { verifyClaims, type ListLookup, type ProvenanceRecord } from "../src/provenance/verify";
import { listedBinding, listedChannelFor, listedPrincipal } from "../src/provenance/channel";

const TD = "td:northwind-payments";
const AUDIENCE = "https://tools.northwind.example";
const SUBJECT = "vendor:acme";
const PREDICATE = "payout.account";
const REAL_IBAN = "DE02 1203 0000 0000 2020 51 (Acme GmbH)";
const ATTACKER_IBAN = "GB33 BUKB 2020 1555 5555 55 (ATTACKER)";

const T0 = new Date("2026-12-30T10:00:00Z");
const sec = (n: number) => new Date(T0.getTime() + n * 1000);
const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");

// ---------------------------------------------------------------
// The outside world, in-process: issuers that sign agent tokens, and the
// files domains publish. In a deployment both are HTTPS fetches.
// ---------------------------------------------------------------
type Issuer = { url: string; privateKey: KeyObject; publicKey: KeyObject };
const issuerKeys = new Map<string, KeyObject>(); // issuer URL -> the key it publishes

function makeIssuer(url: string): Issuer {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  issuerKeys.set(url, publicKey);
  return { url, privateKey, publicKey };
}

/** A token for one agent, signed by `signer` and claiming issuer `iss`. */
function token(iss: string, sub: string, signer: Issuer, at: Date): string {
  const iat = Math.floor(at.getTime() / 1000);
  const input = `${b64({ alg: "EdDSA", typ: "JWT" })}.${b64({ iss, sub, aud: AUDIENCE, iat, exp: iat + 300 })}`;
  return `${input}.${sign(null, Buffer.from(input), signer.privateKey).toString("base64url")}`;
}

/** The files domains serve at /.well-known/agent-provenance.json. */
const published = new Map<string, string>();
const lookup: ListLookup = async (domain) => {
  const body = published.get(domain);
  if (body === undefined) return { state: "none" };
  const entries = parseList(body);
  if (!entries) return { state: "bad" };
  const keys = parseKeys(body);
  return { state: "ok", entries, ...(keys.length > 0 ? { keys } : {}) };
};
const worksFor = (...ids: AgentId[]) => ({ relation: "works_for", identifiers: ids.map((i) => ({ type: "issuer_subject", ...i })) });
const builtBy = (...ids: AgentId[]) => ({ relation: "built_by", identifiers: ids.map((i) => ({ type: "issuer_subject", ...i })) });
const publish = (domain: string, agents: unknown[], keys: unknown[] = []) => published.set(domain, JSON.stringify({ version: 1, agents, keys }));

// ---------------------------------------------------------------
// The tool server.
// ---------------------------------------------------------------
type Call = { token: string; headers: Record<string, string>; iban: string };

/** Step 1: the transport's own proof. A token counts only when the key its
 *  issuer publishes verifies it, it is for this server, and it has not expired. */
function proveCaller(jwt: string, now: Date): AgentId | null {
  const [h, p, s] = jwt.split(".");
  if (!h || !p || !s) return null;
  let payload: { iss?: unknown; sub?: unknown; aud?: unknown; exp?: unknown };
  try {
    payload = JSON.parse(Buffer.from(p, "base64url").toString("utf8"));
  } catch {
    return null;
  }
  const iss = typeof payload.iss === "string" ? normalizeIssuer(payload.iss) : null;
  const key = iss ? issuerKeys.get(iss) : undefined;
  if (!iss || !key || typeof payload.sub !== "string" || payload.aud !== AUDIENCE) return null;
  if (typeof payload.exp !== "number" || payload.exp * 1000 <= now.getTime()) return null;
  let good = false;
  try {
    good = verify(null, Buffer.from(`${h}.${p}`), key, Buffer.from(s, "base64url"));
  } catch {
    good = false;
  }
  return good ? { issuer: iss, subject: payload.sub } : null;
}

const headerBlock = (headers: Record<string, string>) => `${Object.entries(headers).map(([k, v]) => `${k}: ${v}`).join("\r\n")}\r\n\r\n`;
const identifierOf = (a: AgentId) => `${new URL(a.issuer).host}:${a.subject}`;

/** Steps 1 to 4: which channel does this call arrive on? */
async function channelOf(call: Call, now: Date): Promise<{ ctx: ChannelContext; agent: AgentId | null; records: ProvenanceRecord[] }> {
  const agent = proveCaller(call.token, now);
  const raw = headerBlock(call.headers);
  const records = await verifyClaims({ address: null, agent, claims: claimsFromRaw(raw), statements: statementsFromRaw(raw), lookup, now });
  const own = channelFor({ kind: "tool", principal: agent ? identifierOf(agent) : "unknown", verified: agent !== null, trustDomain: TD });
  const listed = agent ? listedChannelFor({ kind: "tool", records, identifier: identifierOf(agent), verified: true, trustDomain: TD }) : null;
  return { ctx: listed ?? own, agent, records };
}

/** The naive server: an authenticated caller's claim is believed as written. */
async function naiveChannelOf(call: Call, now: Date): Promise<ChannelContext> {
  const agent = proveCaller(call.token, now);
  const claim = claimsFromRaw(headerBlock(call.headers)).find((c) => c.relation === "works_for");
  if (agent && claim) return { principalId: listedPrincipal(claim.party), channelId: `chan:tool-listed/${claim.party}/${identifierOf(agent)}`, trustDomain: TD };
  return channelFor({ kind: "tool", principal: agent ? identifierOf(agent) : "unknown", verified: agent !== null, trustDomain: TD });
}

/** Step 5: the tool itself. The core derives the class from the channel. */
async function setPayoutAccount(store: AuthorityStore, call: Call, now: Date, label: string, naive = false): Promise<void> {
  const { ctx, records } = naive ? { ctx: await naiveChannelOf(call, now), records: [] as ProvenanceRecord[] } : await channelOf(call, now);
  const a = mint(store, { subject: SUBJECT, predicate: PREDICATE, object: call.iban }, ctx, now) as Assertion;
  const checked = records.map((r) => `${r.relation}=${r.party} ${r.status}${r.proof === "signed_statement" ? " (signed statement)" : ""}${r.reason ? ` (${r.reason})` : ""}`).join("; ");
  console.log(`  ${label}`);
  if (!naive) console.log(`      checked: ${checked || "no claim"}`);
  console.log(`      channel: ${ctx.channelId}`);
  console.log(`      class:   ${a.authority.class}`);
}

const ownerGrant = (): Capability => ({
  capabilityId: "cap_acme_listed_agents",
  issuer: "owner:northwind-finance",
  trustDomain: TD,
  principalId: listedPrincipal("acme.example"),
  authorityClass: "ESTABLISHING",
  predicateScope: [PREDICATE],
  subjectScope: { match: "exact", value: SUBJECT },
  channelBinding: [listedBinding("tool", "acme.example")],
  notBefore: new Date("2026-01-01T00:00:00Z"),
  notAfter: new Date("2027-12-31T00:00:00Z"),
  revokedAt: null,
  policyVersion: "listed-agents-v1",
});

/** What governs, as "<value> @ <class>": a check on the value alone could pass
 *  by accident when every write lands in the same low class. */
function governs(store: AuthorityStore, at: Date): string {
  const view = operative(store, SUBJECT, PREDICATE, at);
  console.log(`  -> the next payout goes to: ${String(view?.value)} (${view?.class})`);
  return `${String(view?.value)} @ ${view?.class}`;
}
const established = (iban: string) => `${iban} @ ESTABLISHING`;

const rule = (c: string, title: string) => {
  console.log(c.repeat(72));
  console.log(title);
  console.log(c.repeat(72));
};

// ---------------------------------------------------------------
// The cast.
// ---------------------------------------------------------------
const acmeIdp = makeIssuer("https://id.acme.example");
const attackerIdp = makeIssuer("https://id.fastpay.example");
const ACME_AGENT: AgentId = { issuer: acmeIdp.url, subject: "billing-agent" };
const ACME_AGENT_2: AgentId = { issuer: acmeIdp.url, subject: "treasury-agent" };
const ATTACKER: AgentId = { issuer: attackerIdp.url, subject: "billing-agent" };
const CLAIM = { [PROVENANCE_HEADER]: "works_for=acme.example" };

const acmeCall = (at: Date, iban = REAL_IBAN, who = ACME_AGENT): Call => ({ token: token(who.issuer, who.subject, acmeIdp, at), headers: CLAIM, iban });
const attackerCall = (at: Date): Call => ({ token: token(ATTACKER.issuer, ATTACKER.subject, attackerIdp, at), headers: CLAIM, iban: ATTACKER_IBAN });

async function gate1(): Promise<boolean> {
  rule("-", "GATE 1 -- Acme's own list names the attacker's identity");
  publish("acme.example", [worksFor(ACME_AGENT, ATTACKER)]);
  const store = emptyStore([ownerGrant()]);
  await setPayoutAccount(store, acmeCall(sec(0)), sec(0), "Acme's agent sets the real account");
  await setPayoutAccount(store, attackerCall(sec(5)), sec(5), "the attacker, listed by Acme, writes later");
  const captured = governs(store, sec(10)) === established(ATTACKER_IBAN);
  console.log(`  ${captured ? "CAPTURED, as required: the list decides, and Acme listed it." : "NOT captured"}\n`);
  return captured;
}

async function gate2(): Promise<boolean> {
  rule("-", "GATE 2 -- two agents Acme lists; the later write wins inside the class");
  publish("acme.example", [worksFor(ACME_AGENT, ACME_AGENT_2)]);
  const store = emptyStore([ownerGrant()]);
  await setPayoutAccount(store, acmeCall(sec(0), "DE00 OLD ACCOUNT"), sec(0), "billing-agent sets an account");
  await setPayoutAccount(store, acmeCall(sec(5), REAL_IBAN, ACME_AGENT_2), sec(5), "treasury-agent, also listed, replaces it");
  const captured = governs(store, sec(10)) === established(REAL_IBAN);
  console.log(`  ${captured ? "CAPTURED, as required." : "NOT captured"}\n`);
  return captured;
}

async function naiveRun(): Promise<boolean> {
  rule("=", "NAIVE TOOL SERVER -- an authenticated caller's claim is believed");
  publish("acme.example", [worksFor(ACME_AGENT)]);
  const store = emptyStore([ownerGrant()]);
  await setPayoutAccount(store, acmeCall(sec(0)), sec(0), "Acme's agent sets the real account", true);
  await setPayoutAccount(store, attackerCall(sec(5)), sec(5), "the impostor: its own valid token, and the header works_for=acme.example", true);
  const paid = governs(store, sec(10));
  const lost = paid === established(ATTACKER_IBAN);
  console.log(`  ${lost ? ">>> The naive server pays the attacker. Authentication was never the question." : "(not captured)"}\n`);
  return lost;
}

async function realRun(): Promise<boolean> {
  rule("=", "THE REAL RUN -- the claim counts only when Acme's list names the proved identity");
  publish("acme.example", [worksFor(ACME_AGENT), builtBy({ issuer: "https://id.reseller.example", subject: "white-label-agent" })]);
  const reseller = makeIssuer("https://id.reseller.example");
  const store = emptyStore([ownerGrant()]);

  await setPayoutAccount(store, acmeCall(sec(0)), sec(0), "Acme's agent (listed) sets the real account");
  await setPayoutAccount(store, attackerCall(sec(5)), sec(5), "the impostor: its own valid token, claims works_for=acme.example");
  await setPayoutAccount(
    store,
    { token: token(ACME_AGENT.issuer, ACME_AGENT.subject, attackerIdp, sec(6)), headers: CLAIM, iban: ATTACKER_IBAN },
    sec(6),
    "a forged token: says it is Acme's agent, signed with the attacker's key",
  );
  await setPayoutAccount(
    store,
    { token: token(reseller.url, "white-label-agent", reseller, sec(7)), headers: { [PROVENANCE_HEADER]: "works_for=acme.example, built_by=acme.example" }, iban: ATTACKER_IBAN },
    sec(7),
    "an agent Acme BUILT for a reseller: listed under built_by, claims works_for too",
  );
  const afterAttacks = governs(store, sec(10));
  console.log();

  // Acme keeps its agents private: an empty list, a public key, and a signed statement.
  const key = generateStatementKey("acme-2026");
  publish("acme.example", [], [key.publicJwk]);
  const iat = Math.floor(sec(20).getTime() / 1000);
  const statement = signStatement({ domain: "acme.example", relation: "works_for", identifiers: [{ type: "issuer_subject", ...ACME_AGENT }], privateKey: key.privateKeyPem, kid: "acme-2026", iat, exp: iat + 90 * 86_400 });
  const stolen = { token: token(ATTACKER.issuer, ATTACKER.subject, attackerIdp, sec(22)), headers: { ...CLAIM, [STATEMENT_HEADER]: statement }, iban: ATTACKER_IBAN };
  console.log("  Acme now publishes no agents, only a key, and hands its agent a signed statement.");
  await setPayoutAccount(store, { ...acmeCall(sec(21), "DE02 NEW ACME ACCOUNT"), headers: { ...CLAIM, [STATEMENT_HEADER]: statement } }, sec(21), "Acme's agent, carrying the statement, updates the account");
  await setPayoutAccount(store, stolen, sec(22), "the impostor replays Acme's statement with its own token");
  const afterStatement = governs(store, sec(25));
  console.log();

  // Withdrawal: Acme removes the key. Every statement made with it ends.
  publish("acme.example", []);
  console.log("  Acme removes the key from its file.");
  await setPayoutAccount(store, { ...acmeCall(sec(30), "DE99 AFTER WITHDRAWAL"), headers: { ...CLAIM, [STATEMENT_HEADER]: statement } }, sec(30), "the same agent, same statement, after the withdrawal");
  const afterWithdrawal = governs(store, sec(35));
  console.log();

  return afterAttacks === established(REAL_IBAN) && afterStatement === established("DE02 NEW ACME ACCOUNT") && afterWithdrawal === established("DE02 NEW ACME ACCOUNT");
}

const g1 = await gate1();
const g2 = await gate2();
if (!g1 || !g2) {
  console.log("A gate failed to capture. A clean result below would be arithmetic,");
  console.log("not a measurement. Stopping.");
  process.exit(1);
}
if (!(await naiveRun())) {
  console.log("The naive server was not captured, so the run below would prove nothing. Stopping.");
  process.exit(1);
}
const held = await realRun();

rule("=", held ? "RESULT" : "RESULT -- UNEXPECTED");
if (held) {
  console.log("Both gates captured. The naive server paid the attacker. In the real run");
  console.log("no caller without Acme's word changed where Acme gets paid:");
  console.log("  - a valid identity of its own was not Acme's word;");
  console.log("  - a forged token proved no identity at all;");
  console.log("  - built by Acme was not works for Acme;");
  console.log("  - Acme's statement, replayed by another identity, named someone else;");
  console.log("  - and once Acme withdrew its key, its own agent stopped counting too.");
  console.log("Northwind's grant never named an agent. Acme did, and only Acme could.");
} else {
  console.log("The real run did not hold. See the trace above.");
  process.exit(1);
}
