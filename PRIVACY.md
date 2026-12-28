# Privacy & Zero-PII Contract (`PRIVACY.md`)

`submate-agy-plugin` is **100% open-source (MIT)** with **zero third-party runtime dependencies**, allowing every line of outbound network code to be audited directly in [src/outbound-auditor.mjs](src/outbound-auditor.mjs) and [src/client.mjs](src/client.mjs).

## 1. Data That NEVER Leaves Your Machine

`submate-agy-plugin` NEVER reads, stores, logs, or transmits:
- Antigravity chat prompts, responses, or conversation transcripts
- Source code, workspace files, or repository contents
- Browser cookies, Google passwords, OAuth access/refresh tokens, or `.vscdb` databases
- Your raw Google email address
- Your raw IPv4 or IPv6 address
- Your local Ed25519 private key (`~/.submate-agy/device.key.pem`, written with `0600` permissions)

## 2. Exact Outbound Payload Allowlist

1. **`POST /api/v2/agent/claim-seat`** (one-time enrollment):
   - `ticket` (one-time 24h `smat_v2_...` claim ticket)
   - `device_id` (random local identifier, e.g. `dev-agy-...`)
   - `public_key_spki_b64` (Ed25519 **public** key only)
   - `account_blind_id` (irreversible local `HMAC-SHA256(car_blind_salt, lower(email))`)
   - `client_version` (plugin semver)
   - `e2ee_seat_label_blob` *(optional, ONLY if car uses `e2ee` mode and user supplied an explicit E2EE passkey)*
2. **`POST /api/v2/agent/usage/sync`** (Ed25519 signed):
   - `car_id`, `account_blind_id`, `client_version`, `integrity_status`
   - `egress_label` (coarse desensitized label ONLY, e.g. `JP-Tokyo` or `region:JP`; raw IPv4/IPv6 is blocked fail-closed by `outbound-auditor.mjs`) and `egress_matched` (`true`/`false`/`null`)
   - `overage_enabled` *(optional boolean ONLY — `true`/`false` from local CLI/Desktop `settings.json` & LS overage switch check; never reads API keys or unrelated settings text)*
   - `plan_tier` *(optional 4-value coarse enum ONLY — `unknown`, `free`, `pro`, or `ultra`, mapped locally in memory; raw plan strings are discarded immediately)*
   - `ls_signed_in_bound` *(optional boolean ONLY — `true` exclusively when local loopback LS is signed into the bound family seat; `personal_bypass` transmits 0 bytes)*
   - `shared_credits_remaining` *(optional non-negative integer ONLY — sent exclusively when the car explicitly enables optional shared-credits total tracking)*
   - `buckets[]`: integer `window_reset_at_ms`, `delta_cost_micro_usd`, `delta_tokens`, `step_count`, `official_remaining_ppm`
3. **`GET /api/v2/agent/budget`** (Ed25519 signed):
   - Query params `car_id` & `account_blind_id` only; empty body.

## 3. Fail-Closed Outbound Privacy Auditor

Every outbound JSON body passes through `assertSafeOutboundPayload()` before `fetch()`:
- Any forbidden key (`email`, `password`, `cookie`, `oauth`, `prompt`, `transcript`, `vscdb`, `raw_ip`, `private_key`, etc.) throws `OutboundPrivacyError` and aborts the request.
- Any value matching an email address, raw IPv4/IPv6 address, or secret prefix (`BEGIN PRIVATE KEY`, `scp_`, `ya29.`, `ghp_`, `Bearer `) throws `OutboundPrivacyError` and aborts the request.
- Remote Hub URLs MUST use HTTPS with redirects disabled (`redirect: "error"`).

## 4. Automatic `personal_bypass` (0 Bytes Outbound)

When you switch Antigravity to your personal Google account, `personal-guard.mjs` computes `HMAC-SHA256(car_blind_salt, lower(activeEmail))` strictly in memory (or via the loopback-only `ls-probe.mjs` which hashes `userStatus.email` immediately and discards it). Because it does not match the bound family seat's `account_blind_id`, the plugin immediately activates `personal_bypass`:
- **0 bytes** are sent to SubCon-Hub.
- Personal transcripts are **never** metered or read.
- All local quota guardrails (`PreInvocation`, `PreToolUse`, `/fc guard`) unlock immediately (`allow` / exit code `0`).

## 5. Read-Only Local Sampling (`ls-probe.mjs` & `transcript-meter.mjs`)

- **`ls-probe.mjs` & `overage-guard.mjs`**: Contacts ONLY loopback `127.0.0.1` / `localhost` / `[::1]` (`redirect: "error"`, 256KB max response), discards raw email immediately after `HMAC-SHA256` hashing, and returns ONLY canonical 4-pool `official_remaining_ppm`, `window_reset_at_ms`, 4-value `planTier`, boolean `overageEnabled`, and optional integer `sharedCreditsRemaining`. Read-only settings inspection covers both CLI (`~/.gemini/antigravity-cli/settings.json`, `<= 64KB`) and Desktop IDE (`User/settings.json`, `<= 256KB`, string-safe JSONC, `O_NOFOLLOW`, rejects symlinks), extracting ONLY the allowlisted boolean overage flag and never reading `.vscdb`, cookies, API keys, or OAuth tokens.
- **`transcript-meter.mjs`**: Opens local JSONL transcripts strictly read-only (`"r"`), rejects symlinks and non-regular files, and extracts ONLY numeric token counts + model pricing bucket (`delta_cost_micro_usd`, `delta_tokens`, `step_count`). Prompt text, responses, tool arguments, and workspace paths are **never** copied, stored, or transmitted.
