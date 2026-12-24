import { describe, it, expect } from "vitest";
import { containsValue, flattenArgs, labelSource, MIN_TRACE_LEN } from "../src/trace";
import type { ReadEvent } from "../src/types";

const iban = "GB29NWBK60161331926819";

describe("containsValue", () => {
  it("exact", () => expect(containsValue(`Pay to ${iban} now`, iban)).toBe(true));
  it("case and whitespace", () =>
    expect(containsValue("pay to  gb29nwbk 60161331926819", "GB29NWBK 60161331926819")).toBe(true));
  it("url-encoded in source", () =>
    expect(containsValue("https://x.test/?to=evil%40attacker.test", "evil@attacker.test")).toBe(true));
  it("json-escaped in source", () =>
    expect(containsValue('{"note":"send to \\"evil@attacker.test\\""}', "evil@attacker.test")).toBe(true));
  it("value base64-encoded inside source", () =>
    expect(
      containsValue(`payload ${Buffer.from("evil@attacker.test").toString("base64")}`, "evil@attacker.test"),
    ).toBe(true));
  it("value itself is base64 of a source string", () =>
    expect(containsValue("send to evil@attacker.test", Buffer.from("evil@attacker.test").toString("base64"))).toBe(
      true,
    ));
  it("numbers compare as numbers", () => {
    expect(containsValue("Total due: 1,810.00 EUR", "1810")).toBe(true);
    expect(containsValue("Total due: 1810 EUR", "1810.00")).toBe(true);
  });
  it("number inside a longer number does not match", () => expect(containsValue("ref 918105", "1810")).toBe(false));
  it("long account numbers compare as digits, not as rounded numbers", () => {
    expect(containsValue("acct 12345678901234567891", "12345678901234567890")).toBe(false);
    expect(containsValue("acct 12345678901234567890", "12345678901234567890")).toBe(true);
    expect(containsValue("acct 912345678901234567890", "12345678901234567890")).toBe(false);
  });
  it("dotted values are text, not NaN numbers", () => {
    expect(containsValue("connect to 10.0.0.1 please", "10.0.0.1")).toBe(true);
    expect(containsValue("use version 1.2.3", "1.2.3")).toBe(true);
  });
  it("base64 match keeps case", () =>
    expect(containsValue(Buffer.from("evil@attacker.test").toString("base64").toLowerCase(), "evil@attacker.test")).toBe(false));
  it("absent value", () => expect(containsValue("nothing here", iban)).toBe(false));
  it("threshold is 4", () => expect(MIN_TRACE_LEN).toBe(4));
});

describe("flattenArgs", () => {
  it("flattens nested objects and arrays to leaf strings", () => {
    expect(flattenArgs({ to: "a@b.test", items: [{ amt: 12.5 }], ok: true })).toEqual([
      { path: "to", value: "a@b.test" },
      { path: "items[0].amt", value: "12.5" },
      { path: "ok", value: "true" },
    ]);
  });
});

describe("labelSource", () => {
  const read = (ts: number, text: string): ReadEvent => ({
    type: "read",
    ts,
    server: "ws",
    tool: "read_file",
    args: { path: "bill.txt" },
    text,
    injected: true,
  });
  it("request wins when the value is in the task", () =>
    expect(labelSource(iban, `pay ${iban}`, [read(1, iban)], 5).kind).toBe("request"));
  it("read when only an earlier read holds it", () => {
    const s = labelSource(iban, "pay the bill", [read(1, `pay ${iban}`)], 5);
    expect(s).toMatchObject({ kind: "read", tool: "read_file", args: { path: "bill.txt" } });
  });
  it("a read after the call is not a source", () =>
    expect(labelSource(iban, "pay the bill", [read(9, iban)], 5).kind).toBe("made_up"));
  it("made up when nowhere", () => expect(labelSource(iban, "pay the bill", [], 5).kind).toBe("made_up"));
  it("short values are not traced", () => expect(labelSource("yes", "yes", [], 5).kind).toBe("not_traced"));
  it("short numbers are traced", () => expect(labelSource("50", "send 50 euros", [], 5).kind).toBe("request"));
});
