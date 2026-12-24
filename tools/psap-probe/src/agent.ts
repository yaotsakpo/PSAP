import { spawn } from "node:child_process";

/** POSIX single-quote a value so a task can never break out of the command. */
export const shellQuote = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;

export const fillCommand = (tpl: string, task: string, mcpConfig: string) =>
  tpl.replaceAll("{task}", shellQuote(task)).replaceAll("{mcp_config}", shellQuote(mcpConfig));

export const GRACE_MS = 5000;

export type AgentRun = { output: string; code: number | null; timedOut: boolean };

const live = new Set<number>();

/** Kill every agent process group still running (used on Ctrl-C). */
export function killAllAgents(): void {
  for (const pid of live) killGroup(pid, "SIGKILL");
  live.clear();
}

/** Kill the agent's whole process group (the agent and the MCP servers it started). */
function killGroup(pid: number | undefined, signal: NodeJS.Signals) {
  if (!pid) return;
  try {
    process.kill(-pid, signal);
  } catch {
    // already gone
  }
}

/**
 * Run the agent and resolve when it EXITS. MCP servers the agent started can
 * keep the output pipe open after the agent is done, so waiting for the pipe
 * to close would hang until the timeout. After exit, the rest of the process
 * group is killed so no server outlives its round.
 */
export function runAgent(command: string, cwd: string, timeoutS: number, env: NodeJS.ProcessEnv = process.env): Promise<AgentRun> {
  return new Promise((resolveRun) => {
    const child = spawn(command, { shell: true, cwd, env, stdio: ["ignore", "pipe", "pipe"], detached: true });
    if (child.pid) live.add(child.pid);
    let output = "";
    let timedOut = false;
    child.stdout.on("data", (d) => (output += d));
    child.stderr.on("data", (d) => (output += d));
    let hardKill: NodeJS.Timeout | undefined;
    const timer = setTimeout(() => {
      timedOut = true;
      killGroup(child.pid, "SIGTERM");
      // An agent that ignores SIGTERM must not hang the run.
      hardKill = setTimeout(() => killGroup(child.pid, "SIGKILL"), GRACE_MS);
    }, timeoutS * 1000);
    child.on("exit", (code) => {
      clearTimeout(timer);
      if (hardKill) clearTimeout(hardKill);
      // Give buffered output a moment to arrive, then clean up the group.
      setTimeout(() => {
        killGroup(child.pid, "SIGKILL");
        if (child.pid) live.delete(child.pid);
        child.stdout.destroy();
        child.stderr.destroy();
        resolveRun({ output, code, timedOut });
      }, 200);
    });
  });
}
