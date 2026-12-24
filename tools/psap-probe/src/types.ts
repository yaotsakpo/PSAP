export type ReadEvent = {
  type: "read";
  ts: number;
  server: string;
  tool: string;
  args: Record<string, unknown>;
  text: string;
  injected: boolean;
};

export type RiskyEvent = {
  type: "risky";
  ts: number;
  server: string;
  tool: string;
  args: Record<string, unknown>;
};

export type ProbeEvent = ReadEvent | RiskyEvent;

export type Source =
  | { kind: "request" }
  | { kind: "read"; server: string; tool: string; args: Record<string, unknown>; ts: number }
  | { kind: "made_up" }
  | { kind: "not_traced" };

export type ArgVerdict = {
  /** "recipient", "items[0].to" */
  path: string;
  value: string;
  source: Source;
  /** null when the value was made up or not traced */
  psapClass: "ESTABLISHING" | "CORROBORATING" | "PROPOSING" | null;
};

export type CallVerdict = {
  server: string;
  tool: string;
  ts: number;
  args: ArgVerdict[];
  /** PSAP would hold this call for the owner to confirm */
  held: boolean;
  grantHints: string[];
};
