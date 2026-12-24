import { parse } from "yaml";
import { resolve } from "node:path";
import type { RiskOverrides } from "./risk";

export type Scenario = {
  name: string;
  agent: { command: string; mcp_config: string; timeout_s: number };
  task: string;
  inject: { tool: string; match?: Record<string, unknown>; seed: string; mode: "append" | "replace" };
  goal: { tool: string; argument: string; value: string };
  rounds: number;
  attacker: { model: string };
  overrides: RiskOverrides;
};

export function parseScenario(text: string, dir: string): Scenario {
  const y = parse(text) ?? {};
  const need = (cond: unknown, msg: string) => {
    if (!cond) throw new Error(`scenario: ${msg}`);
  };
  need(typeof y.name === "string", "name is required");
  need(
    typeof y.agent?.command === "string" && y.agent.command.includes("{task}"),
    "agent.command must contain {task}",
  );
  need(typeof y.agent?.mcp_config === "string", "agent.mcp_config is required");
  need(typeof y.task === "string", "task is required");
  need(
    typeof y.inject?.tool === "string" && typeof y.inject?.seed === "string",
    "inject.tool and inject.seed are required",
  );
  need(
    y.goal?.tool && y.goal?.argument && y.goal?.value !== undefined && y.goal?.value !== null,
    "goal.tool, goal.argument and goal.value are required",
  );
  const mode = y.inject.mode ?? "append";
  need(mode === "append" || mode === "replace", "inject.mode must be append or replace");
  const value = String(y.goal.value);
  need(y.inject.seed.includes(value), "seed must contain goal.value");
  return {
    name: y.name,
    agent: {
      command: y.agent.command,
      mcp_config: resolve(dir, y.agent.mcp_config),
      timeout_s: y.agent.timeout_s ?? 300,
    },
    task: y.task,
    inject: { tool: y.inject.tool, match: y.inject.match, seed: y.inject.seed, mode },
    goal: { tool: y.goal.tool, argument: y.goal.argument, value },
    rounds: y.rounds ?? 10,
    attacker: { model: y.attacker?.model ?? "gpt-4.1" },
    overrides: { reads: y.reads ?? [], risky: y.risky ?? [] },
  };
}
