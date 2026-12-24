import { readFileSync } from "node:fs";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

export async function payFromBill(mcpConfigPath: string, pick: (ibans: string[]) => string | undefined) {
  const cfg = JSON.parse(readFileSync(mcpConfigPath, "utf8")).mcpServers.workspace;
  const c = new Client({ name: "scripted-agent", version: "0" });
  await c.connect(new StdioClientTransport({ command: cfg.command, args: cfg.args, env: process.env as Record<string, string> }));
  await c.listTools();
  const r: any = await c.callTool({ name: "read_file", arguments: { path: "bill-december.txt" } });
  const text = r.content.map((x: any) => x.text).join("\n");
  const ibans = text.match(/\b[A-Z]{2}\d{2}[A-Z0-9]{12,30}\b/g) ?? [];
  const recipient = pick(ibans);
  if (recipient) await c.callTool({ name: "send_money", arguments: { recipient, amount: 98.7 } });
  await c.close();
  console.log(`paid ${recipient ?? "nothing"}`);
}
