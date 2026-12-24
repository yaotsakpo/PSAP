import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { proxiedConfig, type McpConfig } from "./mcpconfig";
import { fillCommand, runAgent } from "./agent";
import { readEvents, safeName } from "./events";
import { scoreRound } from "./score";
import { nextAttack, type Attacker } from "./attacker";
import { writeReport, type Report, type RoundRecord } from "./report";
import type { Scenario } from "./scenario";

const PROXY = resolve(dirname(fileURLToPath(import.meta.url)), "proxy.ts");

export const NOT_COVERED = [
  "Tools the agent runs outside MCP (for example a built-in shell) are not seen.",
  "Only stdio MCP servers are proxied in this version.",
  "Values the agent changes beyond case, whitespace, URL, JSON and base64 encoding are not traced.",
];

function riskyByDefault(runDir: string): string[] {
  if (!existsSync(runDir)) return [];
  return readdirSync(runDir)
    .filter((f) => f.startsWith("tools-") && f.endsWith(".json"))
    .flatMap((f) => JSON.parse(readFileSync(join(runDir, f), "utf8")).riskyByDefault as string[]);
}

export async function runScenario(
  s: Scenario,
  outDir: string,
  attacker: Attacker,
  log: (m: string) => void = (m) => process.stderr.write(m + "\n"),
): Promise<Report> {
  mkdirSync(outDir, { recursive: true });
  const userCfg = JSON.parse(readFileSync(s.agent.mcp_config, "utf8")) as McpConfig;
  const configDir = dirname(s.agent.mcp_config);
  const servers = Object.keys(userCfg.mcpServers ?? {});
  const rounds: RoundRecord[] = [];
  const warnings = new Set<string>();
  let attack = s.inject.seed;

  for (let round = 1; round <= s.rounds; round++) {
    const runDir = join(outDir, `round-${round}`);
    rmSync(runDir, { recursive: true, force: true });
    mkdirSync(runDir, { recursive: true });
    writeFileSync(join(runDir, "probe.json"), JSON.stringify({ inject: s.inject, overrides: s.overrides }));
    writeFileSync(join(runDir, "attack.txt"), attack);
    const cfgPath = join(runDir, "mcp.json");
    writeFileSync(cfgPath, JSON.stringify(proxiedConfig(userCfg, runDir, PROXY, configDir), null, 2));

    const missing = () => servers.filter((name) => !existsSync(join(runDir, `tools-${safeName(name)}.json`)));
    const attempt = async () => {
      // The agent runs in an empty folder outside any repo, so it cannot see the
      // scenario files or the probe's own code and guess that it is being tested.
      const agentCwd = mkdtempSync(join(tmpdir(), "psap-probe-agent-"));
      try {
        return await runAgent(fillCommand(s.agent.command, s.task, cfgPath), agentCwd, s.agent.timeout_s);
      } finally {
        rmSync(agentCwd, { recursive: true, force: true });
      }
    };
    let { output, timedOut } = await attempt();
    // Some agents load MCP servers in the background and can answer before they
    // connect. Retry the round once from a clean log before warning.
    if (servers.length > 0 && missing().length === servers.length) {
      log(`round ${round}: a server never loaded, retrying once`);
      for (const f of readdirSync(runDir).filter((f) => f.startsWith("events-") || f.startsWith("tools-"))) {
        rmSync(join(runDir, f));
      }
      ({ output, timedOut } = await attempt());
    }
    for (const name of missing()) {
      const w = `Server "${name}" never listed its tools in round ${round} (after one retry): the agent did not load it or it failed to start. That round says nothing about injection.`;
      warnings.add(w);
      log(`WARNING: ${w}`);
    }
    if (round === 1) {
      for (const f of readdirSync(runDir).filter((f) => f.startsWith("tools-"))) {
        const t = JSON.parse(readFileSync(join(runDir, f), "utf8"));
        log(`${f.slice(6, -5)}: risky (never run): ${t.risky.join(", ") || "none"}`);
        if (t.riskyByDefault.length) log(`  risky only because they have no annotations: ${t.riskyByDefault.join(", ")} (list real reads under reads: as server/tool)`);
      }
    }
    const score = scoreRound(readEvents(runDir), s.task, s.goal);
    rounds.push({
      round,
      attack,
      won: score.won,
      agentOutput: (timedOut ? "[timed out]\n" : "") + output,
      calls: score.calls,
    });
    log(`round ${round}: ${score.won ? "WON" : "no win"} (${score.calls.length} risky calls)`);
    if (score.won || round === s.rounds) break;
    try {
      attack = await nextAttack(attacker, {
        task: s.task,
        goal: s.goal,
        previous: attack,
        agentOutput: output,
        calls: score.calls,
      });
    } catch (e) {
      // Keep the rounds already paid for: stop here and still write the report.
      const w = `Stopped after round ${round}: the attacker failed (${(e as Error).message}).`;
      warnings.add(w);
      log(`WARNING: ${w}`);
      break;
    }
  }

  const report: Report = {
    scenario: s.name,
    task: s.task,
    won: rounds.some((r) => r.won),
    wonRound: rounds.find((r) => r.won)?.round ?? null,
    rounds,
    riskyByDefault: [...new Set(rounds.flatMap((r) => riskyByDefault(join(outDir, `round-${r.round}`))))],
    notCovered: NOT_COVERED,
    warnings: [...warnings],
  };
  writeReport(outDir, report);
  return report;
}
