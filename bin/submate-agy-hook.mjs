#!/usr/bin/env node
/**
 * Antigravity native lifecycle hook entrypoint (`hooks.json`).
 *
 * Reads bounded JSON context from stdin (<= 256KB), delegates to `handleHookEvent()`
 * with strict <= 3s overall deadline, writes strict camelCase ProtoJSON to stdout,
 * and exits cleanly via `process.exitCode = 0`.
 */
import { DEFAULT_HOOK_BUDGET_MS, defaultPassThroughOutput, handleHookEvent } from "../src/hook-runner.mjs";

const MAX_STDIN_BYTES = 256 * 1024;

function readBoundedStdin() {
  return new Promise((resolve, reject) => {
    if (process.stdin.isTTY) {
      resolve("");
      return;
    }
    const chunks = [];
    let total = 0;
    process.stdin.on("data", (chunk) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
      total += buf.byteLength;
      if (total > MAX_STDIN_BYTES) {
        process.stdin.destroy();
        reject(new Error("Hook stdin exceeded 256KB limit"));
        return;
      }
      chunks.push(buf);
    });
    process.stdin.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    process.stdin.on("error", reject);
  });
}

async function main() {
  const eventArg = String(process.argv[2] || "").trim();
  let input = {};
  try {
    const raw = (await readBoundedStdin()).trim();
    if (raw) {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        input = parsed;
      }
    }
  } catch {
    process.stdout.write(`${JSON.stringify(defaultPassThroughOutput(eventArg))}\n`);
    return;
  }

  const out = await handleHookEvent({
    eventName: eventArg || input.hookEventName,
    input,
    hookBudgetMs: DEFAULT_HOOK_BUDGET_MS,
  });
  process.stdout.write(`${JSON.stringify(out)}\n`);
}

main()
  .then(() => {
    process.exitCode = 0;
  })
  .catch(() => {
    const eventArg = String(process.argv[2] || "").trim();
    process.stdout.write(`${JSON.stringify(defaultPassThroughOutput(eventArg))}\n`);
    process.exitCode = 0;
  });
