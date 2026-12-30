import { describe, it, expect, afterAll } from "vitest";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { isPublicAddress, safeGet } from "../../src/provenance/fetch";

describe("isPublicAddress", () => {
  it("refuses every internal, special-purpose or metadata range", () => {
    for (const ip of [
      "127.0.0.1", "127.5.6.7", "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1",
      "169.254.169.254", "100.64.0.1", "0.0.0.0", "198.18.0.1", "224.0.0.1", "255.255.255.255",
      "::1", "::", "fe80::1", "fc00::1", "fd12:3456::1", "ff02::1",
      "::ffff:127.0.0.1", "::ffff:10.1.2.3", "::ffff:169.254.169.254", "64:ff9b::a00:1", "2002:7f00:1::1",
    ]) expect(isPublicAddress(ip), ip).toBe(false);
  });
  it("allows ordinary public addresses", () => {
    for (const ip of ["93.184.216.34", "8.8.8.8", "172.32.0.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"]) expect(isPublicAddress(ip), ip).toBe(true);
  });
  it("refuses what is not an IP at all", () => {
    expect(isPublicAddress("not-an-ip")).toBe(false);
  });
});

describe("safeGet refuses before connecting", () => {
  const neverLookup = async () => { throw new Error("lookup must not be reached"); };
  it("only https on port 443, no credentials in the URL", async () => {
    for (const url of ["http://example.com/r", "https://example.com:8443/r", "https://u:p@example.com/r", "ftp://example.com/r", "not a url"]) {
      expect(await safeGet(url, { lookup: neverLookup }), url).toEqual({ ok: false, reason: "bad_url" });
    }
  });
  it("an IP literal in the URL is checked like a resolved address", async () => {
    for (const url of ["https://127.0.0.1/r", "https://[::1]/r", "https://169.254.169.254/latest/meta-data", "https://10.0.0.5/r"]) {
      expect(await safeGet(url, { lookup: neverLookup }), url).toEqual({ ok: false, reason: "blocked_address" });
    }
  });
  it("a name that resolves to any internal address is refused (localhost, split DNS, rebinding)", async () => {
    expect(await safeGet("https://localhost/r", { lookup: async () => [{ address: "127.0.0.1", family: 4 }] })).toEqual({ ok: false, reason: "blocked_address" });
    expect(await safeGet("https://mixed.example/r", { lookup: async () => [{ address: "93.184.216.34", family: 4 }, { address: "10.0.0.7", family: 4 }] })).toEqual({ ok: false, reason: "blocked_address" });
  });
  it("a name that does not resolve is a network failure", async () => {
    expect(await safeGet("https://nx.example/r", { lookup: async () => { throw new Error("ENOTFOUND"); } })).toEqual({ ok: false, reason: "network" });
  });
});

// Behaviour once connected, against a local server. The transport and the
// address guard are injected so the test can reach 127.0.0.1; the guard itself
// is tested above.
describe("safeGet once connected", () => {
  let hits: string[] = [];
  const server = http.createServer((req, res) => {
    hits.push(req.url ?? "");
    if (req.url === "/token") {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ method: req.method, type: req.headers["content-type"], body })); });
      return;
    }
    if (req.url === "/redirect-to-localhost") { res.writeHead(302, { location: "http://localhost/internal" }); res.end(); return; }
    if (req.url === "/big") { res.writeHead(200, { "content-type": "application/json" }); res.end("x".repeat(10_000)); return; }
    if (req.url === "/slow") { setTimeout(() => { res.writeHead(200); res.end("{}"); }, 2_000); return; }
    res.writeHead(200, { "content-type": "application/json" }); res.end('{"status":"active"}');
  });
  const ready = new Promise<number>((resolve) => server.listen(0, "127.0.0.1", () => resolve((server.address() as AddressInfo).port)));
  afterAll(() => server.close());
  const opts = async (extra: object = {}) => ({
    lookup: async () => [{ address: "127.0.0.1", family: 4 }],
    allowAddress: () => true,
    transport: http,
    port: await ready,
    ...extra,
  });

  it("returns status, content type and body", async () => {
    const r = await safeGet("https://status.example/ok", await opts());
    expect(r).toMatchObject({ ok: true, status: 200, contentType: "application/json", body: '{"status":"active"}' });
  });
  it("never follows a redirect: a 302 to localhost is returned as a 302, and localhost is never requested", async () => {
    hits = [];
    const r = await safeGet("https://status.example/redirect-to-localhost", await opts());
    expect(r).toMatchObject({ ok: true, status: 302 });
    expect(hits).toEqual(["/redirect-to-localhost"]);
  });
  it("a body over the size limit is refused", async () => {
    expect(await safeGet("https://status.example/big", await opts({ maxBytes: 4096 }))).toEqual({ ok: false, reason: "too_large" });
  });
  it("a slow server hits the hard timeout", async () => {
    expect(await safeGet("https://status.example/slow", await opts({ timeoutMs: 200 }))).toEqual({ ok: false, reason: "timeout" });
  });
});
