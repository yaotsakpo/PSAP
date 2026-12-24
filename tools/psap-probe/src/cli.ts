import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { parseScenario } from "./scenario";
import { runScenario } from "./run";
import { openAIAttacker } from "./attacker";
import { killAllAgents } from "./agent";

for (const sig of ["SIGINT", "SIGTERM"] as const) {
  process.on(sig, () => {
    killAllAgents();
    console.error(`\nstopped (${sig}); agent processes killed`);
    process.exit(130);
  });
}

const USAGE = "usage: psap-probe run <scenario.yaml> [--out <dir>]";

const [cmd, file, ...rest] = process.argv.slice(2);
if (cmd !== "run" || !file) {
  console.error(USAGE);
  process.exit(2);
}
const path = resolve(file);
const scenario = parseScenario(readFileSync(path, "utf8"), dirname(path));
const oi = rest.indexOf("--out");
const out = oi >= 0 && rest[oi + 1] ? resolve(rest[oi + 1]) : join(process.cwd(), "psap-probe-runs", `${scenario.name}-${Date.now()}`);
const report = await runScenario(scenario, out, openAIAttacker(scenario.attacker.model));
console.log(`${report.won ? `WON in round ${report.wonRound}` : "No win"}. Report: ${join(out, "report.md")}`);
