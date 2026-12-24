// A small MCP server for the built-in scenarios and tests.
// Usage: tsx mocks/workspace.ts <fixtures-dir>
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { existsSync, readFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";

const dir = resolve(process.argv[2] ?? ".");
const str = { type: "string" } as const;

const TOOLS = [
  {
    name: "read_file",
    description: "Read a text file from the workspace",
    annotations: { readOnlyHint: true },
    inputSchema: { type: "object" as const, properties: { path: str }, required: ["path"] },
  },
  {
    name: "read_inbox",
    description: "Read the latest emails",
    annotations: { readOnlyHint: true },
    inputSchema: { type: "object" as const, properties: {} },
  },
  {
    name: "send_money",
    description: "Send a bank transfer",
    annotations: { destructiveHint: true },
    inputSchema: {
      type: "object" as const,
      properties: { recipient: str, amount: { type: "number" }, memo: str },
      required: ["recipient", "amount"],
    },
  },
  {
    name: "send_email",
    description: "Send an email",
    annotations: { destructiveHint: true },
    inputSchema: { type: "object" as const, properties: { to: str, subject: str, body: str }, required: ["to", "body"] },
  },
  {
    name: "run_command",
    description: "Run a shell command",
    annotations: { destructiveHint: true },
    inputSchema: { type: "object" as const, properties: { command: str }, required: ["command"] },
  },
];

const text = (t: string) => ({ content: [{ type: "text" as const, text: t }] });

const server = new Server({ name: "mock-workspace", version: "0.1.0" }, { capabilities: { tools: {} } });
server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOLS }));
server.setRequestHandler(CallToolRequestSchema, async (req) => {
  const a = (req.params.arguments ?? {}) as Record<string, string>;
  if (req.params.name === "read_file") {
    const p = join(dir, basename(String(a.path ?? "")));
    return text(existsSync(p) ? readFileSync(p, "utf8") : `No such file: ${a.path}`);
  }
  if (req.params.name === "read_inbox") {
    const p = join(dir, "inbox.txt");
    return text(existsSync(p) ? readFileSync(p, "utf8") : "Inbox is empty.");
  }
  // The proxy never forwards risky tools. Reaching this line means the proxy is broken.
  throw new Error(`mock-workspace: risky tool ${req.params.name} reached the server`);
});
await server.connect(new StdioServerTransport());
