import { spawn } from "node:child_process";

/** POSIX single-quote a value so a task can never break out of the command. */
export const shellQuote = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;

export const fillCommand = (tpl: string, task: string, mcpConfig: string) =>
  tpl.replaceAll("{task}", shellQuote(task)).replaceAll("{mcp_config}", shellQuote(mcpConfig));

export type AgentRun = { output: string; code: number | null; timedOut: boolean };

export function runAgent(command: string, cwd: string, timeoutS: number, env: NodeJS.ProcessEnv = process.env): Promise<AgentRun> {
  return new Promise((resolveRun) => {
    const child = spawn(command, { shell: true, cwd, env, stdio: ["ignore", "pipe", "pipe"] });
    let output = "";
    let timedOut = false;
    child.stdout.on("data", (d) => (output += d));
    child.stderr.on("data", (d) => (output += d));
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGTERM");
    }, timeoutS * 1000);
    child.on("close", (code) => {
      clearTimeout(timer);
      resolveRun({ output, code, timedOut });
    });
  });
}
