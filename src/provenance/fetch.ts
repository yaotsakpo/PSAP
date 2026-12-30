/**
 * Fetch a URL that someone else chose (the domain a claim names), without
 * becoming a way into the fetcher's own network (SSRF).
 *
 *   - https only, default port only, no credentials in the URL;
 *   - every address the name resolves to must be public, and the connection is
 *     pinned to the address that was checked, so a DNS answer cannot change
 *     between the check and the connect (rebinding);
 *   - redirects are never followed: a 3xx is returned as a response, so a
 *     public URL cannot bounce the request to an internal one;
 *   - a hard timeout and a size limit on the body.
 */
import https from "node:https";
import type http from "node:http";
import dns from "node:dns/promises";
import net from "node:net";

export type SafeGetResult =
  | { ok: true; status: number; contentType: string | null; location: string | null; body: string }
  | { ok: false; reason: "bad_url" | "blocked_address" | "timeout" | "too_large" | "network" };

type Resolved = { address: string; family: number };
export type SafeGetOptions = {
  maxBytes?: number;
  timeoutMs?: number;
  lookup?: (host: string) => Promise<Resolved[]>;
  /** Tests only: the address guard and the transport. */
  allowAddress?: (ip: string) => boolean;
  transport?: typeof http | typeof https;
  port?: number;
};

const blocked = new net.BlockList();
for (const [n, p] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16],
  ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16],
  ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
] as const) blocked.addSubnet(n, p, "ipv4");
for (const [n, p] of [
  ["::", 128], ["::1", 128], ["64:ff9b::", 96], ["100::", 64], ["2001::", 23], ["2001:db8::", 32],
  ["2002::", 16], ["fc00::", 7], ["fe80::", 10], ["ff00::", 8],
] as const) blocked.addSubnet(n, p, "ipv6");

/** True only for an ordinary, routable public address. */
export function isPublicAddress(ip: string): boolean {
  const v = net.isIP(ip);
  if (v === 4) return !blocked.check(ip, "ipv4");
  if (v !== 6) return false;
  // An IPv4-mapped address is judged as the IPv4 address it carries.
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip);
  if (mapped) return isPublicAddress(mapped[1]!);
  if (/^::ffff:[0-9a-f]{1,4}:[0-9a-f]{1,4}$/i.test(ip)) return false;
  return !blocked.check(ip, "ipv6");
}

const defaultLookup = async (host: string): Promise<Resolved[]> =>
  (await dns.lookup(host, { all: true, verbatim: true })).map((a) => ({ address: a.address, family: a.family }));

export async function safeGet(rawUrl: string, opts: SafeGetOptions = {}): Promise<SafeGetResult> {
  let u: URL;
  try {
    u = new URL(rawUrl);
  } catch {
    return { ok: false, reason: "bad_url" };
  }
  if (u.protocol !== "https:" || u.username || u.password || (u.port && u.port !== "443")) return { ok: false, reason: "bad_url" };
  const host = u.hostname.replace(/^\[|\]$/g, "");
  if (!host) return { ok: false, reason: "bad_url" };
  const allow = opts.allowAddress ?? isPublicAddress;

  let addresses: Resolved[];
  if (net.isIP(host)) {
    if (!allow(host)) return { ok: false, reason: "blocked_address" };
    addresses = [{ address: host, family: net.isIP(host) }];
  } else {
    try {
      addresses = await (opts.lookup ?? defaultLookup)(host);
    } catch {
      return { ok: false, reason: "network" };
    }
    if (addresses.length === 0) return { ok: false, reason: "network" };
    // Any internal answer refuses the whole name: one private record is how
    // split-horizon and rebinding attacks get in.
    if (addresses.some((a) => !allow(a.address))) return { ok: false, reason: "blocked_address" };
  }
  const pinned = addresses[0]!;
  const maxBytes = opts.maxBytes ?? 4096;
  const timeoutMs = opts.timeoutMs ?? 3000;
  const transport = opts.transport ?? https;

  return new Promise<SafeGetResult>((resolve) => {
    let settled = false;
    const finish = (r: SafeGetResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      req.destroy();
      resolve(r);
    };
    const timer = setTimeout(() => finish({ ok: false, reason: "timeout" }), timeoutMs);
    // Connect to the checked address; the TLS name check and SNI still use the hostname.
    const req = transport.request(
      {
        host: pinned.address,
        port: opts.port ?? 443,
        path: `${u.pathname}${u.search}`,
        method: "GET",
        servername: net.isIP(host) ? undefined : host,
        headers: {
          host: u.host,
          accept: "application/json",
          "user-agent": "psap-provenance/0.1",
        },
      } as https.RequestOptions,
      (res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (c: Buffer) => {
          size += c.length;
          if (size > maxBytes) return finish({ ok: false, reason: "too_large" });
          chunks.push(c);
        });
        res.on("end", () =>
          finish({
            ok: true,
            status: res.statusCode ?? 0,
            contentType: typeof res.headers["content-type"] === "string" ? res.headers["content-type"].split(";")[0]!.trim().toLowerCase() : null,
            location: typeof res.headers.location === "string" ? res.headers.location : null,
            body: Buffer.concat(chunks).toString("utf8"),
          }),
        );
        res.on("error", () => finish({ ok: false, reason: "network" }));
      },
    );
    req.on("error", () => finish({ ok: false, reason: "network" }));
    req.end();
  });
}
