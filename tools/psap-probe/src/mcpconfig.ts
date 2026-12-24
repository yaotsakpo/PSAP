type StdioServer = { command: string; args?: string[]; env?: Record<string, string> };
export type McpConfig = { mcpServers: Record<string, StdioServer> };

/** Point every server in the user's MCP config at the proxy, which then starts the real server. */
export function proxiedConfig(cfg: McpConfig, runDir: string, proxyPath: string): McpConfig {
  const out: McpConfig = { mcpServers: {} };
  for (const [name, s] of Object.entries(cfg.mcpServers ?? {})) {
    if (!s || typeof s.command !== "string") {
      throw new Error(`server ${name}: only stdio servers are supported in v1`);
    }
    out.mcpServers[name] = {
      command: process.execPath,
      args: ["--import", "tsx", proxyPath, "--name", name, "--run-dir", runDir, "--", s.command, ...(s.args ?? [])],
      ...(s.env ? { env: s.env } : {}),
    };
  }
  return out;
}
