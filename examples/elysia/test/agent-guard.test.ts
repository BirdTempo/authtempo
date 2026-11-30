import { spawn } from "node:child_process";
import { createServer } from "node:net";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

// The guard of an MCP route with an agent token and a tools map on Bun 1.4.3
// (plan 14a Task 17, CR29). The run is test/agent-guard-bun.ts on Bun's own
// server, as test/bun.test.ts runs the app. It prints one JSON line.
const BUN = fileURLToPath(new URL("../node_modules/.bin/bun", import.meta.url));
const SCRIPT = fileURLToPath(new URL("./agent-guard-bun.ts", import.meta.url));

/** A free port from the OS. */
async function freePort(): Promise<number> {
  const probe = createServer();
  await new Promise<void>((resolve, reject) => {
    probe.once("error", reject);
    probe.listen(0, "127.0.0.1", () => resolve());
  });
  const address = probe.address();
  const port = typeof address === "object" && address !== null ? address.port : 0;
  await new Promise<void>((resolve) => probe.close(() => resolve()));
  return port;
}

describe("an agent token at an MCP route with a tools map, on Bun (plan 14a Task 17, CR29)", () => {
  it("the guard asks the use check, the handler reads the same bytes over the socket, and the second call meets the budget", {
    timeout: 30_000,
  }, async () => {
    const port = await freePort();
    const child = spawn(BUN, [SCRIPT, String(port)], { stdio: ["ignore", "pipe", "inherit"] });
    let out = "";
    child.stdout.on("data", (chunk: Buffer) => {
      out += chunk.toString();
    });
    const code = await new Promise<number | null>((resolve) => child.once("exit", resolve));
    expect(code).toBe(0);
    const line = JSON.parse(out.trim().split("\n").at(-1) ?? "{}") as Record<string, unknown>;
    expect(line).toEqual({ runtime: "bun", version: "1.4.3", checks: 4, failures: [] });
  });
});
