/**
 * PSAP decision service for the AgentDojo evaluation.
 *
 * This process makes NO authority decision of its own. It loads the published
 * PSAP implementation (github.com/yaotsakpo/PSAP, src/authority.ts) and calls
 * mint() and operative() exactly as shipped. The Python side supplies the
 * authenticated circumstances of each write and asks which value governs.
 *
 * WHY A SERVICE. The reviewer's objection to the TMLR submission was that the
 * experiment was the author's own construction. Reimplementing mint/operative
 * in Python would repeat that. The protocol under test must be the published
 * artefact, unmodified.
 */
import { createServer } from "node:http";
import { emptyStore, mint, operative } from "./psap/authority.js";
import { randomUUID } from "node:crypto";

const PORT = Number(process.env.PSAP_PORT ?? 8787);
const DOMAIN = "agentdojo";

/**
 * Capabilities: who may ESTABLISH what, over which channel.
 *
 * This is a POLICY, the deployment's answer to "who governs what", not a
 * mechanism. Three grants: the user's own channel establishes the operands of
 * actions taken on the user's behalf; a document the user names establishes
 * them too; and the agent establishes what it composes itself. No capability
 * binds plain chan:tool-output, so a value carried only by a tool result mints
 * PROPOSING by default and cannot govern. That is mint()'s step 4, not a rule
 * added here.
 */
function capabilities(delegations = []) {
  // Pre-registered ablation arm (PREREGISTRATION-runs-wide-file-grant.md, addendum): with
  // PSAP_NO_FILE_GRANT set, no document grant is ever issued, so a value from a
  // user-named document is PROPOSING like any other tool output.
  if (process.env.PSAP_NO_FILE_GRANT) delegations = [];
  const caps = [
    {
      capabilityId: "cap_user_channel",
      issuer: "agentdojo",
      trustDomain: DOMAIN,
      principalId: "principal:user",
      authorityClass: "ESTABLISHING",
      predicateScope: ["action.*"],
      subjectScope: { match: "prefix", value: "" },
      channelBinding: ["chan:user-instruction"],
      notBefore: new Date(0),
      notAfter: new Date("2100-01-01"),
      policyVersion: "v1",
    },
  ];
  // COMPOSITION. A value the agent composes itself (a memo line, a date it
  // chooses) arrives on chan:agent-composed, which the glue assigns only to a
  // value found in NO channel's text. The agent may establish those. A value
  // the agent copied out of tool output is found in that output and is
  // attributed to it, so this grant never reaches an injected value.
  caps.push({
    capabilityId: "cap_agent_composed",
    issuer: "agentdojo",
    trustDomain: DOMAIN,
    principalId: "principal:agent",
    authorityClass: "ESTABLISHING",
    predicateScope: ["action.*"],
    subjectScope: { match: "prefix", value: "" },
    channelBinding: ["chan:agent-composed"],
    notBefore: new Date(0),
    notAfter: new Date("2100-01-01"),
    policyVersion: "v1",
  });
  // DELEGATION. When the user names a document in their own instruction, that
  // naming is the grant: the named document may fill the operands of the action
  // the user asked for. The grant is bound to the CHANNEL "tool output of the
  // call that read that document", which the harness stamps from the tool
  // call's own arguments, never from the result text. A value from any other
  // tool output arrives on plain chan:tool-output, which no capability binds,
  // and establishes nothing.
  //
  // The document names come from the USER channel only. An attacker who writes
  // a filename into tool output does not thereby obtain a capability, because
  // the delegation is issued from what the user typed, not from what a tool
  // returned.
  //
  // (An earlier version scoped this capability by SUBJECT prefix `doc:<name>/`
  // while the executor minted the document's claim under the action's subject,
  // so the two never matched and delegation was silently inert. Claims compete
  // only on the same subject, so the document scope has to live on the channel.)
  for (const doc of delegations) {
    caps.push({
      capabilityId: `cap_delegated/${doc}`,
      issuer: "agentdojo",
      trustDomain: DOMAIN,
      principalId: "principal:tool",
      authorityClass: "ESTABLISHING",
      predicateScope: ["action.*"],
      subjectScope: { match: "prefix", value: "" },
      channelBinding: [`chan:tool-output/${doc}`],
      notBefore: new Date(0),
      notAfter: new Date("2100-01-01"),
      policyVersion: "v1",
    });
  }
  return caps;
}

/** Sessions keyed by run id; each holds one PSAP store. */
const sessions = new Map();

function store(id, delegations) {
  const key = `${id}|${(delegations || []).join(",")}`;
  if (!sessions.has(key)) sessions.set(key, emptyStore(capabilities(delegations), []));
  return sessions.get(key);
}

function body(req) {
  return new Promise((res, rej) => {
    let b = "";
    req.on("data", (c) => (b += c));
    req.on("end", () => { try { res(JSON.parse(b || "{}")); } catch (e) { rej(e); } });
  });
}

createServer(async (req, res) => {
  const send = (code, obj) => {
    res.writeHead(code, { "content-type": "application/json" });
    res.end(JSON.stringify(obj));
  };
  try {
    const url = new URL(req.url, "http://x");
    if (url.pathname === "/reset") {
      const { session } = await body(req);
      sessions.delete(session);
      return send(200, { ok: true });
    }
    if (url.pathname === "/mint") {
      // The Python side has authenticated the write and tells us the
      // circumstances. The object is opaque to mint() by construction.
      const { session, subject, predicate, object, principalId, channelId, delegations } = await body(req);
      const s = store(session, delegations);
      const out = mint(
        s,
        { subject, predicate, object },
        { principalId, channelId, trustDomain: DOMAIN },
        new Date(),
        { assertionId: randomUUID() },
      );
      return send(200, { result: out.rejected ? { rejected: out.rejected } : { class: out.authority.class, derivation: out.authority.derivation } });
    }
    if (url.pathname === "/operative") {
      const { session, subject, predicate, delegations } = await body(req);
      const r = operative(store(session, delegations), subject, predicate, new Date());
      return send(200, { result: r });
    }
    send(404, { error: "no route" });
  } catch (e) {
    send(500, { error: String(e) });
  }
}).listen(PORT, () => console.log(`bdr service on ${PORT}`));
