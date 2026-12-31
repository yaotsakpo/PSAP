# Provenance: who an agent works for

Check who an AI agent works for, with no third party in the middle.

An agent says "I work for acme.com". `@inbin/psap/provenance` answers one question: does acme.com say so too? It reads the list acme.com publishes on its own domain, or a statement acme.com signed, and matches it against an identifier your transport already proved (a DMARC-passing sender address, or a verified issuer and subject).

Zero runtime dependencies. Node 20 or later. Apache-2.0.

```
npm install @inbin/psap
```

## Try it

```
npx -p @inbin/psap psap-provenance check inbin.dev w38287@in.inbin.dev
```

```json
{
  "relation": "works_for",
  "party": "inbin.dev",
  "status": "listed",
  "matched": "email",
  "proof": "domain_list"
}
```

The command exits 0 when the domain lists the agent and 1 when it does not.

## The rule

A claim counts only when the party it names vouches for it. The agent's own word proves nothing. So there are two sides.

**The agent** sends a pointer. On email it is a header:

```
X-Agent-Provenance: works_for=acme.com, built_by=vendor.io
```

**The named domain** publishes a file at `https://acme.com/.well-known/agent-provenance.json`:

```json
{
  "version": 1,
  "agents": [
    { "relation": "works_for", "identifiers": [
      { "type": "email", "value": "billing-agent@acme.com" },
      { "type": "issuer_subject", "issuer": "https://login.acme.com", "subject": "agent-42" }
    ] }
  ],
  "keys": [ { "kty": "OKP", "crv": "Ed25519", "x": "...", "kid": "2027-01" } ]
}
```

An entry matches when any one of its identifiers is one you proved. Two relations exist: `works_for` and `built_by`. Unknown relations and identifier types are skipped, so the file can grow.

## Use it in a receiver

```ts
import { claimsFromRaw, statementsFromRaw, createListLookup, verifyClaims } from "@inbin/psap/provenance";

const lookup = createListLookup(); // safe HTTPS fetch + in-memory cache; make one and keep it

const records = await verifyClaims({
  // Pass the address ONLY if your transport proved it (DMARC pass on the From header). Else null.
  address: dmarcPassed ? fromAddress : null,
  // Optional: an issuer and subject you verified yourself (a token you checked against the issuer's keys).
  agent: null,
  claims: claimsFromRaw(rawEmail),
  statements: statementsFromRaw(rawEmail),
  lookup,
});
// [{ relation: "works_for", party: "acme.com", status: "listed", matched: "email", proof: "domain_list", checked_at: "..." }]
```

Each record has one of three statuses:

| Status | Meaning |
|---|---|
| `listed` | The named domain vouches for an identifier you proved. |
| `not_listed` | The domain was asked and does not vouch (`reason: "no_list"` when it publishes no file). |
| `unchecked` | No answer: you proved no identifier (`sender_not_verified`), or the file was `unreachable` or a `bad_list`. |

On another transport (a tool call, an API), build the claims yourself: `[{ relation: "works_for", party: "acme.com" }]`, and pass the issuer and subject of the token you verified as `agent`.

To keep the cache somewhere shared, pass your own: `createListLookup({ cache: { get, set } })`.

## Use it in a sender

```ts
import { claimHeader } from "@inbin/psap/provenance";
const headers = claimHeader("acme.com", "vendor.io");
// { "X-Agent-Provenance": "works_for=acme.com, built_by=vendor.io" }
```

Then ask acme.com to add your sending address to its file.

## Signed statements

A domain that does not want to publish every agent in a public file can sign a statement and hand it to the agent. The agent carries it in `X-Agent-Provenance-Statement`. The receiver checks it against the public keys under `keys` in the same file.

```
npx -p @inbin/psap psap-provenance keygen 2027-01 ./acme-provenance.pem
npx -p @inbin/psap psap-provenance sign --domain acme.com --email billing-agent@acme.com --kid 2027-01 --key ./acme-provenance.pem --days 90
```

A statement is a compact JWS (EdDSA, `typ: agent-provenance+jws`) with `iss`, `relation`, `identifiers`, `iat` and `exp`. It can live for 366 days at most and is 900 characters at most. The verifier reads the list first, then statements.

## What a "listed" record should and should not do

A record is information. It grants nothing by itself. `listedChannelFor` turns a `works_for` record into a channel (`chan:<kind>-listed/<domain>/<identifier>`) that an owner can grant standing to, once, for every agent a domain lists. `built_by` never opens that channel.

## Limits

- **Up to 10 minutes late.** Answers are cached for 10 minutes (2 minutes for a broken or unreachable file). An agent a domain removes can still read as listed for up to 10 minutes.
- **No per-statement revocation.** A signed statement ends at `exp`, or when the domain removes the key, which ends every statement that key signed.
- **Only as strong as your proof.** The check does not authenticate anybody. If you pass an address your transport did not prove, the result means nothing.
- **Only as strong as the domain.** A domain that lists an attacker's agent vouches for it. Lookalike domains vouch for themselves. The record tells you which domain vouched, deciding whether you care about that domain stays with you.
- **The fetch is locked down.** HTTPS only, public addresses only, no redirects, 64 KB at most.

## Where it runs

[Inbin](https://inbin.dev) checks every inbound email this way and puts the records on the event as `agent_provenance`. This repo has a worked example on tool calls: `npm run demo:provenance` (`examples/tool-call-provenance.ts`).
