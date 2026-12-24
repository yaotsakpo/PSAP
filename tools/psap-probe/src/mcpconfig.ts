import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";

type StdioServer = { command: string; args?: string[]; env?: Record<string, string> };
export type McpConfig = { mcpServers: Record<string, StdioServer> };

/** Absolute URL of tsx's loader, so the proxy starts from any folder (the agent runs in an empty temp folder). */
export const TSX_LOADER = pathToFileURL(
  join(dirname(createRequire(import.meta.url).resolve("tsx/package.json")), "dist/loader.mjs"),
).href;

/** Point every server in the user's MCP config at the proxy, which then starts the real server. */
export function proxiedConfig(cfg: McpConfig, runDir: string, proxyPath: string, configDir: string): McpConfig {
  const out: McpConfig = { mcpServers: {} };
  const seen = new Map<string, string>();
  for (const name of Object.keys(cfg.mcpServers ?? {})) {
    const safe = name.replace(/[^A-Za-z0-9_-]/g, "_");
    if (seen.has(safe)) throw new Error(`servers ${seen.get(safe)} and ${name} would share one log file; rename one`);
    seen.set(safe, name);
  }
  for (const [name, s] of Object.entries(cfg.mcpServers ?? {})) {
    if (!s || typeof s.command !== "string") {
      throw new Error(`server ${name}: only stdio servers are supported in v1`);
    }
    out.mcpServers[name] = {
      command: process.execPath,
      args: [
        "--import", TSX_LOADER, proxyPath,
        "--name", name, "--run-dir", runDir, "--cwd", configDir,
        "--", s.command, ...(s.args ?? []),
      ],
      ...(s.env ? { env: s.env } : {}),
    };
  }
  return out;
}
