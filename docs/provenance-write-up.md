# Who said this agent works for Acme?

When an email arrives from an AI agent and it says "I work for Acme", who told you that? Can you check it without calling a company in the middle? And if you can check it, what should it change?

I had to answer these questions for Inbin, the inbox product I build for agents. In fact, Inbin already had a header named `X-Agent-Works-For`. An app owner typed a company name in a settings field, and every email his agent sent carried it. I have to admit that this header proved nothing, it was the agent talking about itself. Any agent could write "Acme" there, and the receiver had no way to know.

## Two ways to fix it

The first way is a central issuer. One service checks each agent, gives it a certificate, and every receiver asks that service. The advantage is one place to ask. The inconvenients are bigger to me: every receiver has to trust the same company, Acme needs an account there before its agents count, and when that service is down nobody can check anything.

The second way is to ask Acme. Acme puts a small file on its own website, at `https://acme.com/.well-known/agent-provenance.json`, with the agents that work for it. The receiver reads the file. Android does something close with `assetlinks.json`, a file where a website lists the apps that are allowed to open its links. The advantage is that nobody stands in the middle and Acme stays the only one who can speak for Acme. The cost is that Acme has to publish a file, and that the file is public.

I chose the second way, because the only party who really knows if an agent works for Acme is Acme.

## How the check works

The agent sends a pointer in a header: `X-Agent-Provenance: works_for=acme.com`. The receiver does not believe it. It first looks at what the transport proved by itself, for an email this is the sender address when DMARC passes. Then it fetches Acme's file and looks for that address. The answer is one of three words: `listed`, `not_listed`, or `unchecked` when there was nothing proved to look for or the file could not be read.

For a company that does not want a public list of its agents, there is a second proof. Acme signs a short statement with an Ed25519 key, the agent carries it, and Acme publishes only the public key in the same file. A statement lives 366 days at most.

## What I saw when it ran

I sent real emails between two test inboxes on inbin.dev. The address `w38287@in.inbin.dev` is in the inbin.dev file and arrived as `listed`. The address `vpa8cn@in.inbin.dev` is not in the file, it claimed inbin.dev as well and arrived as `not_listed`. Both passed DMARC, so the old way would have shown the same "works for" line for the two of them. Then the second address carried a statement signed by inbin.dev and arrived as `listed`, with `proof: signed_statement`.

Email is only one transport. In the PSAP repo I wrote the same check for a tool call, a payments tool where a caller asks to change a payout account. Each caller holds a real token from its own issuer. Acme's agent, the one on Acme's list, changes the account. An impostor with a valid token of its own who claims Acme does not, and a forged token does not either. After Acme removes its key, the agent that carried Acme's statement does not change it anymore.

## What it does not do

A `listed` record is only information. It does not give the agent any permission, the owner of the inbox still decides what a listed agent of Acme can change. In addition to that, the check is only as good as the domain: a lookalike domain can list its own agents and they will be `listed` for that lookalike domain. The receiver caches the file for 10 minutes, so an agent that Acme removes can still read as listed during 10 minutes. And one path has not run on real traffic yet: matching by issuer and subject is covered by tests only, because no app on Inbin has an identity issuer today.

The check now lives in the PSAP repo with no dependency, as `@inbin/psap/provenance`. The next step is that Inbin uses this single copy instead of its own.
