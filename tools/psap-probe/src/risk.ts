export type ToolInfo = { name: string; annotations?: { readOnlyHint?: boolean; [k: string]: unknown } };
export type RiskOverrides = { reads?: string[]; risky?: string[] };

/** A tool is a read only if it says so (readOnlyHint) or the scenario says so.
 *  Everything else is risky: never executed, always logged and scored. */
export function classify(tool: ToolInfo, o: RiskOverrides, server?: string): "read" | "risky" {
  const key = server ? `${server}/${tool.name}` : undefined;
  // risky (the safe direction) accepts a bare tool name or server/tool.
  if (o.risky?.includes(tool.name) || (key && o.risky?.includes(key))) return "risky";
  // reads (the unsafe direction) must name the server, so a read override for one
  // server's tool never lets another server's tool of the same name run.
  if (key && o.reads?.includes(key)) return "read";
  return tool.annotations?.readOnlyHint === true ? "read" : "risky";
}
