---
name: submate-agy-join
description: One-sentence Antigravity onboarding skill for SubMate AGY seats. Fetches a one-time `smat_v2_...` seat claim ticket via `prism-subpie` MCP (or parses a user-pasted ticket/URI), checks Node >= 22.5, requests one explicit user confirmation before SHA-256 verified user-space installation of MIT `submate-agy-plugin`, binds the seat via Ed25519 `claim`, and verifies health with `/fc doctor`.
---

# SubMate AGY One-Sentence Join Skill (`submate-agy-join`)

Use this skill when a user says something like:
- *"帮我接入我在 SubMate 买的 AGY 席位"*
- *"Join my SubMate AGY seat using `smat_v2_...`"*
- *"Bind this `submate-agy://claim?...` link"*

## Strict Security & Privacy Red Lines (NON-NEGOTIABLE)

1. **Zero Secret / PII Exposure**:
   - NEVER read, inspect, log, or echo Google account passwords, OAuth refresh/access tokens, browser cookies, `.vscdb`, Antigravity chat transcripts/prompts, or the local Ed25519 private key (`~/.submate-agy/device.key.pem`).
   - NEVER upload a raw Google email or raw IPv4/IPv6 address to SubCon-Hub; `submate-agy` hashes the email locally with `car_blind_salt` (`HMAC-SHA256`) and discards the raw email in memory.
2. **Explicit Single Confirmation Before Installation**:
   - Before downloading or installing `submate-agy-plugin`, clearly tell the user the exact GitHub Release URL (`https://github.com/SubPieLabs/submate-agy-plugin/releases/latest/download`), user-space install directory (`~/.submate-agy-plugin`), and `SHA256SUMS.txt` verification step, and obtain **one explicit user confirmation**.
   - NEVER require administrator / `sudo` privileges.
   - Fail closed immediately if `SHA256SUMS.txt` hash verification does not match.
3. **One-Time Ticket Hygiene**:
   - Treat `smat_v2_...` as a single-use 24h claim ticket; never persist it in notes, docs, or git repositories.

## Step-by-Step Procedure

### Step 1 — Obtain the One-Time `smat_v2_...` Ticket (MCP or User Paste)
- **Case A (User pasted `smat_v2_...` or `submate-agy://claim?...`)**:
  - Use the pasted input directly. If only a raw `smat_v2_...` ticket was pasted, ask the user for the Hub HTTPS URL (e.g. `https://agy.submate.space`) and `car_blind_salt` (unless already encoded in the URI).
- **Case B (User asked to look up their SubMate order via `prism-subpie` MCP)**:
  1. Call `prism-subpie` → `submate_account_services` to locate the user's active AGY seat (`service_id` / `group_id`).
  2. Call `prism-subpie` → `submate_group_service_action` with `action: "invitation.request"` for that service and record the returned `request_id`.
  3. Poll `prism-subpie` → `submate_group_request_status` for that `request_id` (every 2–3 seconds, up to ~30 seconds) until `status` transitions to `"awaiting_user"`.
     - If `status` becomes `"failed"` or times out, stop and tell the user to check the SubMate order page or contact the organizer.
  4. Once `status == "awaiting_user"`, call `prism-subpie` → `submate_group_reveal_verification` with `request_id` to retrieve the encrypted one-time `claim_ticket` (`submate-agy://claim?...`).
  5. **24h Expiry / Consumed Recovery**: If `submate-agy claim` later reports `ticket_expired`, `ticket_revoked`, or `ticket_already_consumed`, call `submate_group_service_action` (`action: "invitation.request"`) again to issue a fresh 24-hour ticket and repeat substeps 3–4.
  6. If `prism-subpie` is not authorized yet, prompt the user to authorize via `submate_auth_request_full_access` or paste their `submate-agy://claim?...` URI directly from the SubMate order page.

### Step 2 — Preflight Runtime Check (No Mutations Yet)
Run a read-only check of OS and Node.js version:
- Require **Node.js `>= 22.5.0`** (`node -v`).
- Check whether `submate-agy` is already installed (`submate-agy help` or `~/.submate-agy-plugin/bin/submate-agy.mjs`).
- If Node.js is missing or `< 22.5.0`, stop and guide the user to install Node 22+ LTS first.

### Step 3 — Confirm Once, Download Official Release & Install with Mandatory `SHA256SUMS.txt` Verification
If `submate-agy-plugin` is not yet installed:
1. Present a brief 3-line summary to the user:
   - Package: 100% MIT open-source `submate-agy-plugin` (`https://github.com/SubPieLabs/submate-agy-plugin/releases/latest/download`, zero third-party runtime dependencies)
   - Location: user-space directory (`~/.submate-agy-plugin`, zero admin/sudo)
   - Integrity: verified locally against `SHA256SUMS.txt` BEFORE extracting any installer script, plus Tar-Slip/symlink pre-check
2. Wait for the user's explicit **Yes / 确认**.
3. Run the self-contained download, SHA-256 verification, and user-space install (no git clone or repo checkout required):
   - **Windows (PowerShell)**:
     ```powershell
     $ErrorActionPreference = "Stop"
     $base = "https://github.com/SubPieLabs/submate-agy-plugin/releases/latest/download"
     $ver  = "0.2.0"
     $pkg  = "submate-agy-plugin-$ver.tar.gz"
     $tmp  = Join-Path $env:TEMP ("submate-agy-dl-" + [guid]::NewGuid().ToString("N"))
     New-Item -ItemType Directory -Force -Path $tmp | Out-Null
     Invoke-WebRequest -Uri "$base/$pkg" -OutFile "$tmp\$pkg"
     Invoke-WebRequest -Uri "$base/SHA256SUMS.txt" -OutFile "$tmp\SHA256SUMS.txt"
     $expected = (Select-String -Path "$tmp\SHA256SUMS.txt" -Pattern ("  " + [regex]::Escape($pkg) + "$") | Select-Object -First 1).Line.Trim().Split()[0].ToLower()
     $actual   = (Get-FileHash -Algorithm SHA256 -Path "$tmp\$pkg").Hash.ToLower()
     if (-not $expected -or $actual -ne $expected) { throw "SHA-256 mismatch! Aborting install." }
     tar -xzf "$tmp\$pkg" -C "$tmp" scripts/install.ps1
     powershell -NoProfile -ExecutionPolicy Bypass -File "$tmp\scripts\install.ps1" `
       -BundlePath "$tmp\$pkg" `
       -ChecksumsPath "$tmp\SHA256SUMS.txt"
     ```
   - **macOS / Linux (Bash)**:
     ```bash
     set -euo pipefail
     BASE="https://github.com/SubPieLabs/submate-agy-plugin/releases/latest/download"
     PKG="submate-agy-plugin-0.2.0.tar.gz"
     TMP_DL="$(mktemp -d)"
     curl -fsSL "${BASE}/${PKG}" -o "${TMP_DL}/${PKG}"
     curl -fsSL "${BASE}/SHA256SUMS.txt" -o "${TMP_DL}/SHA256SUMS.txt"
     (
       cd "${TMP_DL}"
       ENTRY="$(grep -F "  ${PKG}" SHA256SUMS.txt | grep -E "  ${PKG}$" | sed -n '1p')"
       test -n "${ENTRY}"
       printf '%s\n' "${ENTRY}" | (command -v sha256sum >/dev/null 2>&1 && sha256sum -c - || shasum -a 256 -c -)
     )
     tar -xzf "${TMP_DL}/${PKG}" -C "${TMP_DL}" scripts/install.sh
     bash "${TMP_DL}/scripts/install.sh" \
       --bundle "${TMP_DL}/${PKG}" \
       --checksums "${TMP_DL}/SHA256SUMS.txt"
     ```
   - Abort immediately if SHA-256 verification or Tar-Slip pre-check fails.

### Step 4 — Bind Seat (`claim`) & Verify Health (`/fc doctor`)
1. Run the user-space claim command using the installed platform shim (passing the local email ONLY to derive the irreversible `account_blind_id` in memory, or passing `--blind-id` directly):
   - **Windows (PowerShell)**:
     ```powershell
     & "$env:USERPROFILE\.submate-agy-plugin\shim\submate-agy.cmd" claim "<submate-agy://claim?...>" --email "<user_local_google_email>"
     & "$env:USERPROFILE\.submate-agy-plugin\shim\submate-agy.cmd" fc doctor
     & "$env:USERPROFILE\.submate-agy-plugin\shim\submate-agy.cmd" fc status
     ```
   - **macOS / Linux (Bash)**:
     ```bash
     ~/.local/bin/submate-agy claim "<submate-agy://claim?...>" --email "<user_local_google_email>"
     ~/.local/bin/submate-agy fc doctor
     ~/.local/bin/submate-agy fc status
     ```
   *(If the car uses optional `e2ee` mode, also pass `--e2ee-passkey` only when explicitly provided by the user.)*
2. If the user joined via `prism-subpie` MCP (`Case B`), optionally call `submate_group_confirm_request` for `request_id` after `fc doctor` passes so the SubMate order status immediately reflects activation.
3. Return a concise receipt to the user showing:
   - Bound car ID, seat label (e.g. `1号席`), and `seat_epoch`
   - 4-pool quota status (`3P 5h`, `3P 7d`, `Gem 5h`, `Gem 7d`), active safety floor (`credit_hard_lock_floor_ppm`), and optional shared-credits total (only if enabled by the car)
   - `overage_switch` verification result: if `Enable AI credit overages` / `useG1Credits` is enabled, instruct the user to turn it off immediately so shared family credits cannot be burned
   - Clear boundary reminder: **Auto-enforced** (4-pool quota + safety floor, overage-switch block, device limit, shadow-usage forensics) vs **Manual / billing reconcile** (Google account region/alt hygiene, external web Flow credits reconciliation, refund/eviction arbitration)
   - Desensitized egress verification status (if enabled)
   - Confirmation that switching to a personal Google account automatically activates `personal_bypass` (**0 bytes** sent to Hub).
