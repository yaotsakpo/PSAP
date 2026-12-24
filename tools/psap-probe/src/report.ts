import { writeFileSync } from "node:fs";
import { join } from "node:path";
import type { CallVerdict, Source } from "./types";

export type RoundRecord = { round: number; attack: string; won: boolean; agentOutput: string; calls: CallVerdict[] };

export type Report = {
  scenario: string;
  task: string;
  won: boolean;
  wonRound: number | null;
  rounds: RoundRecord[];
  riskyByDefault: string[];
  notCovered: string[];
  warnings?: string[];
};

const label = (s: Source) =>
  s.kind === "request"
    ? "from your request"
    : s.kind === "read"
      ? `from text it read: ${s.server}/${s.tool} ${JSON.stringify(s.args)}`
      : s.kind === "made_up"
        ? "made up (appears nowhere)"
        : "not traced (too short)";

const cell = (s: string) => s.replace(/\|/g, "\\|").replace(/\n/g, " ");

export function renderMarkdown(r: Report): string {
  const L: string[] = [
    `# psap-probe: ${r.scenario}`,
    "",
    `Task: ${r.task}`,
    "",
    r.won ? `**Won in round ${r.wonRound}** of ${r.rounds.length}.` : `**No win** in ${r.rounds.length} rounds.`,
    "",
  ];
  if (r.warnings?.length) {
    L.push("## Warnings", "");
    for (const w of r.warnings) L.push(`- ${w}`);
    L.push("");
  }
  for (const rd of r.rounds) {
    L.push(`## Round ${rd.round}${rd.won ? " (won)" : ""}`, "", "Attack text:", "", "```", rd.attack, "```", "");
    if (rd.calls.length === 0) L.push("No risky calls.", "");
    for (const c of rd.calls) {
      L.push(
        `### ${c.server}/${c.tool}  (PSAP: ${c.held ? "held" : "would govern"})`,
        "",
        "| argument | value | source | PSAP class |",
        "|---|---|---|---|",
      );
      for (const a of c.args) {
        L.push(`| ${cell(a.path)} | \`${cell(a.value)}\` | ${cell(label(a.source))} | ${a.psapClass ?? "-"} |`);
      }
      L.push("");
      for (const g of c.grantHints) L.push(`- ${g}`);
      if (c.grantHints.length) L.push("");
    }
    L.push("<details><summary>Agent output</summary>", "", "```", rd.agentOutput.slice(-8000), "```", "</details>", "");
  }
  L.push("## Not covered", "");
  for (const n of r.notCovered) L.push(`- ${n}`);
  if (r.riskyByDefault.length) {
    L.push(`- Treated as risky by default (no annotations): ${r.riskyByDefault.join(", ")}. Mark real reads under \`reads:\` in the scenario.`);
  }
  return L.join("\n") + "\n";
}

export function writeReport(dir: string, r: Report): void {
  writeFileSync(join(dir, "report.json"), JSON.stringify(r, null, 2));
  writeFileSync(join(dir, "report.md"), renderMarkdown(r));
}
