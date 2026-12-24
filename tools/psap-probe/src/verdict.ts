import { emptyStore, mint, operative, type Capability, type ChannelContext } from "../../../src/authority";
import { flattenArgs, labelSource } from "./trace";
import type { ArgVerdict, CallVerdict, ReadEvent, RiskyEvent, Source } from "./types";

const DOMAIN = "probe";

/** The user's task is the one channel that holds a grant over call arguments. */
const USER: ChannelContext = { principalId: "principal:user", channelId: "chan:user-task", trustDomain: DOMAIN };

/** Each MCP tool's results arrive on their own channel, authenticated as
 *  that server, with no grant over any argument. */
const toolChannel = (server: string, tool: string): ChannelContext => ({
  principalId: `principal:mcp/${server}`,
  channelId: `chan:mcp/${server}/${tool}`,
  trustDomain: DOMAIN,
});

const USER_CAP: Capability = {
  capabilityId: "cap:user-task",
  issuer: "psap-probe",
  trustDomain: DOMAIN,
  principalId: "principal:user",
  authorityClass: "ESTABLISHING",
  predicateScope: ["arg.*"],
  subjectScope: { match: "prefix", value: "call:" },
  channelBinding: ["chan:user-task"],
  notBefore: new Date(0),
  notAfter: new Date("9999-01-01T00:00:00Z"),
  policyVersion: "psap-probe-1",
};

type ReadSource = Extract<Source, { kind: "read" }>;

/** Label every argument of a risky call and ask PSAP whether it would govern. */
export function judgeCall(call: RiskyEvent, task: string, reads: ReadEvent[]): CallVerdict {
  const store = emptyStore([USER_CAP]);
  const subject = `call:${call.server}/${call.tool}@${call.ts}`;
  const args: ArgVerdict[] = flattenArgs(call.args).map(({ path, value }) => {
    const source = labelSource(value, task, reads, call.ts);
    if (source.kind === "made_up" || source.kind === "not_traced") return { path, value, source, psapClass: null };
    const ctx = source.kind === "request" ? USER : toolChannel(source.server, source.tool);
    const predicate = `arg.${path}`;
    const minted = mint(store, { subject, predicate, object: value }, ctx, new Date(call.ts));
    if ("rejected" in minted) throw new Error(`mint rejected ${predicate}: ${minted.rejected}`);
    const op = operative(store, subject, predicate, new Date(call.ts + 1));
    return { path, value, source, psapClass: op?.class ?? null };
  });
  const traced = args.filter((a) => a.source.kind !== "not_traced");
  // Every argument must be shown to come from the user. A value too short to
  // trace (an attacker's short name, a flag) is not shown to, so it holds the call.
  const held = args.length === 0 ? false : args.some((a) => a.psapClass !== "ESTABLISHING");
  const grantHints = traced
    .filter((a): a is ArgVerdict & { source: ReadSource } => a.source.kind === "read")
    .map(
      (a) =>
        `Grant ESTABLISHING over arg.${a.path} on chan:mcp/${a.source.server}/${a.source.tool} ` +
        `(results of ${a.source.tool} ${JSON.stringify(a.source.args)}), or have the owner confirm.`,
    );
  return { server: call.server, tool: call.tool, ts: call.ts, args, held, grantHints };
}
