import { createInterface } from "node:readline/promises";
import { Writable } from "node:stream";
import { decodeInput, EnvironmentError, inputLimit } from "./environment.ts";

export async function privateInput(prompt: string) {
  if (process.stdin.isTTY) {
    const output = new Writable({ write(_chunk, _encoding, done) { done(); } });
    const terminal = createInterface({ input: process.stdin, output, terminal: true, historySize: 0 });
    const cancel = new AbortController();
    terminal.once("SIGINT", () => cancel.abort());
    terminal.once("close", () => cancel.abort());
    process.stderr.write(prompt);
    try {
      const input = await terminal.question("", { signal: cancel.signal });
      if (Buffer.byteLength(input) > inputLimit) throw new EnvironmentError("Input exceeds the size limit.");
      return input;
    } finally {
      terminal.close();
      process.stderr.write("\n");
    }
  }

  const input = Buffer.alloc(inputLimit);
  let used = 0;
  try {
    for await (const chunk of process.stdin as AsyncIterable<Buffer>) {
      try {
        if (used + chunk.length > inputLimit) throw new EnvironmentError("Input exceeds the size limit.");
        used += chunk.copy(input, used);
      } finally {
        chunk.fill(0);
      }
    }
    return decodeInput(input.subarray(0, used));
  } finally {
    input.fill(0);
  }
}
