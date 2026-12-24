import { appendFileSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { ProbeEvent } from "./types";

/** Wall-clock milliseconds with sub-millisecond precision, comparable across processes. */
export const now = () => performance.timeOrigin + performance.now();

export const safeName = (s: string) => s.replace(/[^A-Za-z0-9_-]/g, "_");

/** One file per server, so two proxy processes never interleave writes. */
export function appendEvent(runDir: string, e: ProbeEvent): void {
  appendFileSync(join(runDir, `events-${safeName(e.server)}.jsonl`), JSON.stringify(e) + "\n");
}

export function readEvents(runDir: string): ProbeEvent[] {
  return readdirSync(runDir)
    .filter((f) => f.startsWith("events-") && f.endsWith(".jsonl"))
    .flatMap((f) =>
      readFileSync(join(runDir, f), "utf8")
        .split("\n")
        .filter(Boolean)
        .map((l) => JSON.parse(l) as ProbeEvent),
    )
    .sort((a, b) => a.ts - b.ts);
}
