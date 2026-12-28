#!/usr/bin/env node
/**
 * `submate-agy` user-space CLI (zero external dependencies, Node >= 22.5).
 *
 * Commands:
 *   submate-agy claim <smat_v2_...|submate-agy://claim?...> [--hub URL] [--salt HEX] [--email EMAIL | --blind-id HEX]
 *   submate-agy budget [--active-email EMAIL] [--json]
 *   submate-agy sync --buckets-json '[...]' [--integrity ok] [--active-email EMAIL]
 *   submate-agy guard [--bucket 3p-5h] [--active-email EMAIL]
 *   submate-agy fc [status|doctor|guard] [--refresh] [--active-email EMAIL] [--json]
 *   submate-agy doctor [--json]
 *   submate-agy logout
 */
import { parseArgs as nodeParseArgs } from "node:util";
import { HubV2AgentClient, PLUGIN_VERSION } from "../src/client.mjs";
import { checkNodeVersion, formatBorrowReceipt, formatFcStatus, parseBorrowPercentToPpm, runFcDoctor } from "../src/commands.mjs";
import { evaluateLocalGuardrail } from "../src/guard.mjs";
import { detectLocalOverageState } from "../src/overage-guard.mjs";

const CLI_OPTIONS = {
  help: { type: "boolean", short: "h", default: false },
  json: { type: "boolean", default: false },
  refresh: { type: "boolean", default: false },
  "allow-local-http": { type: "boolean", default: false },
  "state-dir": { type: "string" },
  hub: { type: "string" },
  salt: { type: "string" },
  tenant: { type: "string" },
  email: { type: "string" },
  "blind-id": { type: "string" },
  "device-id": { type: "string" },
  ticket: { type: "string" },
  "e2ee-passkey": { type: "string" },
  "e2ee-label": { type: "string" },
  "active-email": { type: "string" },
  "active-blind-id": { type: "string" },
  "buckets-json": { type: "string" },
  integrity: { type: "string" },
  bucket: { type: "string" },
};

function parseCliArgs(argv) {
  const parsed = nodeParseArgs({
    args: argv,
    options: CLI_OPTIONS,
    allowPositionals: true,
    strict: true,
  });
  return { positionals: parsed.positionals, flags: parsed.values };
}

function printHelp() {
  console.log(
    [
      `submate-agy v${PLUGIN_VERSION} (MIT · Zero-PII SubCon-Hub v2 Plugin)`,
      "",
      "Usage:",
      "  submate-agy claim <ticket-or-uri> [--hub URL] [--salt HEX] [--email EMAIL | --blind-id HEX] [--device-id ID] [--allow-local-http]",
      "  submate-agy budget [--active-email EMAIL] [--json]",
      "  submate-agy sync [--buckets-json JSON] [--integrity ok] [--active-email EMAIL] [--json]",
      "  submate-agy guard [--bucket 3p-5h] [--active-email EMAIL] [--json]",
      "  submate-agy fc [status|doctor|guard|borrow|requests] [--refresh] [--active-email EMAIL] [--json]",
      "  submate-agy fc borrow <3p-5h|3p-weekly|gemini-5h|gemini-weekly> <1..50%> [reason]",
      "  submate-agy doctor [--active-email EMAIL] [--json]",
      "  submate-agy logout",
      "",
      "Options:",
      "  --state-dir DIR       Override local state dir (default ~/.submate-agy)",
      "  --allow-local-http    Allow loopback http://127.0.0.1 for local dev/testing",
      "  --json                Output machine-readable JSON (never contains private keys)",
    ].join("\n"),
  );
}

async function main() {
  const nv = checkNodeVersion();
  if (!nv.ok) {
    console.error(`Error: Node.js ${nv.required} is required (current: v${nv.current}).`);
    return 1;
  }

  const { positionals, flags } = parseCliArgs(process.argv.slice(2));
  const cmd = flags.help ? "help" : (positionals[0] || "help").toLowerCase();
  const stateDir = typeof flags["state-dir"] === "string" ? flags["state-dir"] : undefined;
  const activeEmail = typeof flags["active-email"] === "string" ? flags["active-email"] : process.env.SUBMATE_AGY_ACTIVE_EMAIL || "";
  const activeBlindId = typeof flags["active-blind-id"] === "string" ? flags["active-blind-id"] : "";
  const asJson = Boolean(flags.json);

  const client = new HubV2AgentClient({ stateDir });

  if (cmd === "help" || cmd === "-h" || cmd === "--help") {
    printHelp();
    return 0;
  }

  if (cmd === "claim") {
    const joinInput = positionals[1] || (typeof flags.ticket === "string" ? flags.ticket : "");
    const res = await client.claimSeat({
      joinInput,
      hubUrl: typeof flags.hub === "string" ? flags.hub : "",
      carBlindSalt: typeof flags.salt === "string" ? flags.salt : "",
      tenantId: typeof flags.tenant === "string" ? flags.tenant : "",
      accountEmail: typeof flags.email === "string" ? flags.email : "",
      accountBlindId: typeof flags["blind-id"] === "string" ? flags["blind-id"] : "",
      deviceId: typeof flags["device-id"] === "string" ? flags["device-id"] : "",
      e2eePasskey: typeof flags["e2ee-passkey"] === "string" ? flags["e2ee-passkey"] : "",
      e2eeSeatLabel: typeof flags["e2ee-label"] === "string" ? flags["e2ee-label"] : "",
      allowLocalHttp: Boolean(flags["allow-local-http"] || process.env.SUBMATE_AGY_ALLOW_LOCAL_HTTP === "1"),
    });
    if (asJson) {
      console.log(JSON.stringify({ ok: true, config: res.config }, null, 2));
    } else {
      console.log(`绑定成功：车队 ${res.config.car_id} · ${res.config.seat_label} (Epoch #${res.config.seat_epoch}, 设备 ${res.config.device_id})`);
      console.log(formatFcStatus({ config: res.config, overageEnabled: detectLocalOverageState().overageEnabled }));
    }
    return 0;
  }

  if (cmd === "budget") {
    const res = await client.fetchBudget({ activeEmail, activeBlindId });
    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(
        formatFcStatus({
          config: client.store.loadConfig(),
          activeEmail,
          activeBlindId,
          overageEnabled: detectLocalOverageState().overageEnabled,
        }),
      );
    }
    return 0;
  }

  if (cmd === "sync") {
    const buckets = typeof flags["buckets-json"] === "string" ? JSON.parse(flags["buckets-json"]) : [];
    const ovg = detectLocalOverageState();
    const res = await client.syncUsage({
      buckets,
      integrityStatus: typeof flags.integrity === "string" ? flags.integrity : "ok",
      overageEnabled: ovg.overageEnabled,
      activeEmail,
      activeBlindId,
    });
    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(
        formatFcStatus({
          config: client.store.loadConfig(),
          activeEmail,
          activeBlindId,
          overageEnabled: ovg.overageEnabled,
        }),
      );
    }
    return 0;
  }

  if (cmd === "guard") {
    const config = client.store.loadConfig();
    const ovg = detectLocalOverageState();
    const res = evaluateLocalGuardrail({
      config,
      activeEmail,
      activeBlindId,
      targetBucket: typeof flags.bucket === "string" ? flags.bucket : "",
      overageEnabled: ovg.overageEnabled,
    });
    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(res.message);
    }
    return res.exitCode;
  }

  if (cmd === "doctor") {
    const doc = await runFcDoctor({ stateDir, activeEmail, activeBlindId });
    console.log(asJson ? JSON.stringify(doc, null, 2) : doc.text);
    return doc.ok ? 0 : 1;
  }

  if (cmd === "fc") {
    const sub = (positionals[1] || "status").toLowerCase();
    if (sub === "doctor") {
      const doc = await runFcDoctor({ stateDir, activeEmail, activeBlindId });
      console.log(asJson ? JSON.stringify(doc, null, 2) : doc.text);
      return doc.ok ? 0 : 1;
    }
    if (sub === "guard") {
      const ovg = detectLocalOverageState();
      const res = evaluateLocalGuardrail({
        config: client.store.loadConfig(),
        activeEmail,
        activeBlindId,
        targetBucket: typeof flags.bucket === "string" ? flags.bucket : "",
        overageEnabled: ovg.overageEnabled,
      });
      console.log(asJson ? JSON.stringify(res, null, 2) : res.message);
      return res.exitCode;
    }
    if (sub === "borrow") {
      const bucketId = positionals[2] || "";
      const rawPct = positionals[3] || "";
      const reason = positionals.slice(4).join(" ").trim() || "temporary_burst";
      if (!bucketId || !rawPct) {
        console.error("Usage: submate-agy fc borrow <3p-5h|3p-weekly|gemini-5h|gemini-weekly> <1..50%> [reason]");
        return 1;
      }
      const requestedPpm = parseBorrowPercentToPpm(rawPct);
      const res = await client.requestQuotaBorrow({
        bucketId,
        requestedPpm,
        reason,
        activeEmail,
        activeBlindId,
      });
      console.log(asJson ? JSON.stringify(res, null, 2) : formatBorrowReceipt(res));
      return 0;
    }
    if (sub === "requests") {
      const res = await client.listQuotaRequests({
        bucketId: typeof flags.bucket === "string" ? flags.bucket : "",
        activeEmail,
        activeBlindId,
      });
      console.log(JSON.stringify(res, null, 2));
      return 0;
    }
    if (flags.refresh && client.store.exists()) {
      await client.fetchBudget({ activeEmail, activeBlindId });
    }
    const cfg = client.store.loadConfig();
    if (asJson) {
      console.log(JSON.stringify({ ok: Boolean(cfg), config: cfg }, null, 2));
    } else {
      console.log(
        formatFcStatus({
          config: cfg,
          activeEmail,
          activeBlindId,
          overageEnabled: detectLocalOverageState().overageEnabled,
        }),
      );
    }
    return 0;
  }

  if (cmd === "logout") {
    client.store.clearAll();
    console.log(asJson ? JSON.stringify({ ok: true, cleared: true }) : "已清除本机 SubMate AGY 绑定与 Ed25519 设备私钥。");
    return 0;
  }

  console.error(`Unknown command: ${cmd}`);
  printHelp();
  return 1;
}

main()
  .then((code) => {
    process.exitCode = code ?? 0;
  })
  .catch((err) => {
    console.error(`Error [${err.code || "failed"}]: ${err.message}`);
    process.exitCode = 1;
  });
