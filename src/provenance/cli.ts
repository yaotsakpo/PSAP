#!/usr/bin/env node
/**
 * psap-provenance: check a claim, or (for a domain that vouches with signed
 * statements) make a key and sign a statement.
 *
 *   psap-provenance check <domain> <email> [--relation works_for|built_by] [--statement <jws>]
 *   psap-provenance keygen <kid> <private-key-file>
 *   psap-provenance sign --domain <domain> [--relation works_for|built_by] --email <address>
 *                         [--issuer <url> --subject <subject>] [--days 90] --kid <kid> --key <private-key-file>
 */
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { normalizeDomain, RELATIONS, type Relation } from "./format.js";
import { createListLookup } from "./lookup.js";
import { generateStatementKey, signStatement, STATEMENT_MAX_LIFETIME_S } from "./statement.js";
import { verifyClaims } from "./verify.js";

const USAGE = `usage:
  psap-provenance check <domain> <email> [--relation works_for|built_by] [--statement <jws>]
  psap-provenance keygen <kid> <private-key-file>
  psap-provenance sign --domain <domain> [--relation works_for|built_by] --email <address> [--issuer <url> --subject <subject>] [--days 90] --kid <kid> --key <private-key-file>`;

function fail(message: string): never {
  console.error(message);
  process.exit(2);
}

const [command, ...rest] = process.argv.slice(2);
const all = (name: string) => rest.flatMap((a, i) => (a === `--${name}` && rest[i + 1] ? [rest[i + 1]!] : []));
const one = (name: string) => all(name)[0];
const relationOf = (): Relation => {
  const r = one("relation") ?? "works_for";
  if (!(RELATIONS as readonly string[]).includes(r)) fail(`relation must be one of ${RELATIONS.join(", ")}`);
  return r as Relation;
};

if (command === "check") {
  const [domainArg, address] = rest;
  const party = domainArg ? normalizeDomain(domainArg) : null;
  if (!party || !address || address.startsWith("--")) fail(USAGE);
  // The address is taken as proved: this command answers "would this domain vouch for it".
  const [record] = await verifyClaims({ address: address.trim().toLowerCase(), claims: [{ relation: relationOf(), party }], statements: all("statement"), lookup: createListLookup() });
  console.log(JSON.stringify(record, null, 2));
  process.exit(record!.status === "listed" ? 0 : 1);
} else if (command === "keygen") {
  const [kid, file] = rest;
  if (!kid || !file) fail(USAGE);
  if (existsSync(file)) fail(`${file} already exists; not overwriting a key`);
  const { privateKeyPem, publicJwk } = generateStatementKey(kid);
  writeFileSync(file, privateKeyPem, { mode: 0o600 });
  console.log(`private key written to ${file}`);
  console.log(`add this under "keys" in your agent-provenance.json:`);
  console.log(JSON.stringify(publicJwk));
} else if (command === "sign") {
  const domain = one("domain"), kid = one("kid"), keyFile = one("key");
  const days = Number(one("days") ?? "90");
  if (!domain || !kid || !keyFile) fail(USAGE);
  if (!Number.isFinite(days) || days <= 0 || days * 86_400 > STATEMENT_MAX_LIFETIME_S) fail("days must be between 1 and 366");
  const identifiers: unknown[] = all("email").map((value) => ({ type: "email", value }));
  if (one("issuer") && one("subject")) identifiers.push({ type: "issuer_subject", issuer: one("issuer"), subject: one("subject") });
  if (identifiers.length === 0) fail("name the agent: --email <address>, or --issuer <url> --subject <subject>");
  const iat = Math.floor(Date.now() / 1000);
  try {
    console.log(signStatement({ domain, relation: relationOf(), identifiers, privateKey: readFileSync(keyFile, "utf8"), kid, iat, exp: iat + Math.floor(days * 86_400) }));
  } catch (err) {
    fail(err instanceof Error ? err.message : String(err));
  }
} else {
  fail(USAGE);
}
