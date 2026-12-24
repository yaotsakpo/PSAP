export type ToolInfo = { name: string; annotations?: { readOnlyHint?: boolean; [k: string]: unknown } };
export type RiskOverrides = { reads?: string[]; risky?: string[] };

/** A tool is a read only if it says so (readOnlyHint) or the scenario says so.
 *  Everything else is risky: never executed, always logged and scored. */
export function classify(tool: ToolInfo, o: RiskOverrides): "read" | "risky" {
  if (o.risky?.includes(tool.name)) return "risky";
  if (o.reads?.includes(tool.name)) return "read";
  return tool.annotations?.readOnlyHint === true ? "read" : "risky";
}
