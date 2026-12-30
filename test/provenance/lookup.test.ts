import { describe, expect, it, vi } from "vitest";
import { classifyListResponse, createListLookup, LIST_TTL_MS, type ListCache } from "../../src/provenance/lookup";
import type { SafeGetResult } from "../../src/provenance/fetch";

const res = (status: number, body = ""): SafeGetResult => ({ ok: true, status, contentType: "application/json", location: null, body });
const KEY = { kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", kid: "k1" };
const LIST = JSON.stringify({ version: 1, agents: [{ relation: "works_for", identifiers: [{ type: "email", value: "bot@agents.example" }] }] });
const ENTRIES = [{ relation: "works_for", emails: ["bot@agents.example"] }];
const T0 = Date.parse("2026-12-29T12:00:00Z");

describe("classifyListResponse: what a domain's URL must serve", () => {
  it("a 200 with a version 1 file is the list, with the keys when it carries any", () => {
    expect(classifyListResponse(res(200, LIST))).toEqual({ state: "ok", entries: ENTRIES });
    expect(classifyListResponse(res(200, JSON.stringify({ version: 1, agents: [], keys: [KEY] })))).toEqual({ state: "ok", entries: [], keys: [KEY] });
  });
  it("a 404 or a 410 is a clear answer: this domain publishes no list", () => {
    expect(classifyListResponse(res(404))).toEqual({ state: "none" });
    expect(classifyListResponse(res(410))).toEqual({ state: "none" });
  });
  it("a 200 that is not a list, or a body over the size limit, is a bad list", () => {
    expect(classifyListResponse(res(200, "<html>"))).toEqual({ state: "bad" });
    expect(classifyListResponse({ ok: false, reason: "too_large" })).toEqual({ state: "bad" });
  });
  it("anything else is unreachable: redirects (never followed), other codes, network failures, blocked addresses", () => {
    for (const r of [res(301), res(302), res(500), res(403)]) expect(classifyListResponse(r)).toEqual({ state: "unreachable" });
    for (const reason of ["network", "timeout", "blocked_address", "bad_url"] as const) expect(classifyListResponse({ ok: false, reason })).toEqual({ state: "unreachable" });
  });
});

describe("createListLookup: one fetch per domain per window", () => {
  const setup = (first: SafeGetResult) => {
    let t = T0;
    const fetcher = vi.fn(async (_url: string) => first);
    const lookup = createListLookup({ fetcher, now: () => t });
    return { lookup, fetcher, at: (ms: number) => { t = T0 + ms; } };
  };
  it("fetches the fixed https URL of the domain", async () => {
    const { lookup, fetcher } = setup(res(200, LIST));
    await lookup("acme.example");
    expect(fetcher).toHaveBeenCalledWith("https://acme.example/.well-known/agent-provenance.json");
  });
  it("answers from the cache inside the window, and fetches again after it", async () => {
    const { lookup, fetcher, at } = setup(res(200, LIST));
    expect(await lookup("acme.example")).toEqual({ state: "ok", entries: ENTRIES });
    at(LIST_TTL_MS.ok);
    await lookup("acme.example");
    expect(fetcher).toHaveBeenCalledOnce();
    at(LIST_TTL_MS.ok + 1);
    await lookup("acme.example");
    expect(fetcher).toHaveBeenCalledTimes(2);
  });
  it("caches failures too, for a shorter window, so a dead host is not fetched on every claim", async () => {
    const { lookup, fetcher, at } = setup({ ok: false, reason: "timeout" });
    expect(await lookup("dead.example")).toEqual({ state: "unreachable" });
    at(LIST_TTL_MS.unreachable);
    await lookup("dead.example");
    expect(fetcher).toHaveBeenCalledOnce();
    at(LIST_TTL_MS.unreachable + 1);
    await lookup("dead.example");
    expect(fetcher).toHaveBeenCalledTimes(2);
  });
  it("a withdrawal is seen once the window passes: a removed address, a removed key", async () => {
    const { lookup, fetcher, at } = setup(res(200, JSON.stringify({ version: 1, agents: JSON.parse(LIST).agents, keys: [KEY] })));
    expect(await lookup("acme.example")).toEqual({ state: "ok", entries: ENTRIES, keys: [KEY] });
    fetcher.mockResolvedValue(res(200, JSON.stringify({ version: 1, agents: [] })));
    at(LIST_TTL_MS.ok + 1);
    expect(await lookup("acme.example")).toEqual({ state: "ok", entries: [] });
  });
  it("a cache that cannot be read or written does not stop the check", async () => {
    const broken: ListCache = { get: () => { throw new Error("down"); }, set: () => { throw new Error("down"); } };
    const lookup = createListLookup({ cache: broken, fetcher: async () => res(200, LIST), now: () => T0 });
    expect(await lookup("acme.example")).toEqual({ state: "ok", entries: ENTRIES });
  });
});
