import { describe, it, expect } from "vitest";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { appendEvent, readEvents, now } from "../src/events";

describe("events", () => {
  it("merges per-server logs in time order", () => {
    const dir = mkdtempSync(join(tmpdir(), "probe-"));
    appendEvent(dir, { type: "read", ts: 2, server: "b", tool: "t", args: {}, text: "x", injected: false });
    appendEvent(dir, { type: "risky", ts: 1, server: "a", tool: "u", args: {} });
    expect(readEvents(dir).map((e) => e.server)).toEqual(["a", "b"]);
  });
  it("now() is millisecond scale and increasing", () => {
    const a = now();
    const b = now();
    expect(a).toBeGreaterThan(1.6e12);
    expect(b).toBeGreaterThanOrEqual(a);
  });
});
