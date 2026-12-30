/**
 * Looking a domain's file up over HTTPS, with a small cache.
 *
 * The host is chosen by whoever sent the claim, so the fetch goes through
 * fetch.ts (https only, public addresses only, no redirects, a timeout and a
 * size limit), and every answer, failures included, is cached per domain: one
 * claim costs at most one fetch, and many claims naming the same domain cost
 * one fetch per window.
 *
 * What the URL must serve:
 *   200 with a version 1 file   -> the list (and the keys, if any)
 *   404 or 410                  -> this domain publishes no list
 *   200 with anything else,
 *   or a body over the limit    -> a bad list
 *   anything else               -> unreachable (other codes, redirects,
 *                                  timeouts, addresses that must not be fetched)
 *
 * The window is also how long a withdrawal takes to be seen: a domain that
 * removes an agent or a key stops vouching once the cached answer expires.
 *
 * The default cache lives in memory, in this process. A deployment with many
 * processes passes its own (a database row per domain works).
 */
import { safeGet, type SafeGetResult } from "./fetch.js";
import { listUrl, parseList, PROVENANCE_LIST_MAX_BYTES } from "./format.js";
import { parseKeys } from "./statement.js";
import type { ListLookup, ListLookupResult } from "./verify.js";

/** How long each kind of answer is reused, in milliseconds. */
export const LIST_TTL_MS = { ok: 10 * 60_000, none: 10 * 60_000, bad: 2 * 60_000, unreachable: 2 * 60_000 } as const;

export function classifyListResponse(r: SafeGetResult): ListLookupResult {
  if (!r.ok) return r.reason === "too_large" ? { state: "bad" } : { state: "unreachable" };
  if (r.status === 404 || r.status === 410) return { state: "none" };
  if (r.status !== 200) return { state: "unreachable" };
  const entries = parseList(r.body);
  if (!entries) return { state: "bad" };
  const keys = parseKeys(r.body);
  return { state: "ok", entries, ...(keys.length > 0 ? { keys } : {}) };
}

export type ListCache = {
  get(domain: string): Promise<{ result: ListLookupResult; fetchedAt: number } | undefined> | { result: ListLookupResult; fetchedAt: number } | undefined;
  set(domain: string, entry: { result: ListLookupResult; fetchedAt: number }): unknown;
};

/** A lookup to hand to verifyClaims: fetches safely, caches every answer. */
export function createListLookup(opts: { cache?: ListCache; fetcher?: (url: string) => Promise<SafeGetResult>; now?: () => number } = {}): ListLookup {
  const cache: ListCache = opts.cache ?? new Map<string, { result: ListLookupResult; fetchedAt: number }>();
  const fetcher = opts.fetcher ?? ((u: string) => safeGet(u, { maxBytes: PROVENANCE_LIST_MAX_BYTES }));
  const now = opts.now ?? (() => Date.now());
  return async (domain) => {
    const t = now();
    try {
      const hit = await cache.get(domain);
      if (hit && t - hit.fetchedAt <= LIST_TTL_MS[hit.result.state]) return hit.result;
    } catch {
      // A cache that cannot be read does not stop the check.
    }
    const result = classifyListResponse(await fetcher(listUrl(domain)));
    try {
      await cache.set(domain, { result, fetchedAt: t });
    } catch {
      // Nor does one that cannot be written.
    }
    return result;
  };
}
