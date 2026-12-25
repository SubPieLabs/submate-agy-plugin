# SubMate AGY Plugin (`submate-agy-plugin`)

> **100% MIT Open-Source · Zero Third-Party Runtime Dependencies · Strict Zero-PII · Node.js ≥ 22.5**

轻量、透明、逐行可审计的 Antigravity 家庭组配额护栏与统一出口核验客户端插件（对接 `SubCon-Hub v2`）。无需管理员权限，支持 **单码一键入组（`smat_v2_...`）**、**Antigravity MCP 一句话接入**、**切个人号自动 0 字节 `personal_bypass`** 与 **0-Token `/fc` 快捷查询**。

An ultra-thin, 100% MIT open-source, zero-dependency Antigravity family-quota guardrail & desensitized egress plugin for `SubCon-Hub v2`. Requires Node.js ≥ 22.5 and user-space permissions only (no admin/sudo).

---

## Key Features / 核心特性

- **One-Ticket Auto-Provisioning (`claim-seat`)**: Paste a single 24h `smat_v2_...` ticket (or `submate-agy://claim?...` URI) — automatically generates a local Ed25519 keypair and provisions your seat without the organizer typing emails manually.
- **Byte-Exact Ed25519 + Nonce Signing (`subcon-v2-sig-v1`)**: Private key stays strictly in `~/.submate-agy/device.key.pem` (`0600`), never transmitted or printed.
- **Zero-PII Hard Gate ([PRIVACY.md](PRIVACY.md))**: Built-in fail-closed `outbound-auditor.mjs` blocks emails, raw IPs, prompts, cookies, OAuth tokens, `.vscdb`, and private keys before any HTTP call.
- **Automatic `personal_bypass`**: Switching to your personal Google account transmits **0 bytes** to the Hub and unlocks all local guardrails.
- **Single-Plugin Egress Convergence**: Optional desensitized egress check (`egress_label` + `egress_matched`, zero raw IP uploaded) built right in — no second probe binary needed.
- **Zero-Token `/fc` Commands & MCP One-Sentence Join**: Instant `/fc status`, `/fc doctor`, `/fc guard`, plus built-in [skills/submate-agy-join/SKILL.md](skills/submate-agy-join/SKILL.md).
- **Native Antigravity Plugin (`plugin.json` + `hooks.json`)**: Auto-mounts `SessionStart`, `PreInvocation`, `PreToolUse`, and `Stop` hooks with read-only loopback `language_server` 4-pool quota sampling (`src/ls-probe.mjs`) and read-only numeric-only incremental transcript cost metering (`src/transcript-meter.mjs`).

---

## Quickstart / 60 秒上手

### Option A · Antigravity MCP 一句话加入
在 Antigravity 对话中加载 [skills/submate-agy-join/SKILL.md](skills/submate-agy-join/SKILL.md) 后，直接说：
> *“帮我接入我在 SubMate 买的 AGY 席位”*（或直接粘贴订单页的 `smat_v2_...` / `submate-agy://claim?...`）

### Option B · CLI 命令手动接入

```bash
# 1. 一键凭单码入组（本地哈希邮箱，绝不上传明文邮箱）
node bin/submate-agy.mjs claim "submate-agy://claim?hub=https://agy.submate.space&ticket=smat_v2_...&salt=..." --email "you@gmail.com"

# 2. 0-Token 查看 4 池额度与 12 月冷却状态
node bin/submate-agy.mjs fc status

# 3. 健康体检（Node 版本 / Ed25519 密钥 / 隐私审计器 / 签名握手）
node bin/submate-agy.mjs fc doctor

# 4. 本地护栏评估（允许返回 0，受限/硬锁返回 2；切个人号自动 personal_bypass 返回 0）
node bin/submate-agy.mjs fc guard --active-email "personal@gmail.com"
```

---

## Reproducible Release & SHA-256 Verified User-Space Install

```bash
# Build deterministic tarball + dist/SHA256SUMS.txt
npm run build:release

# Windows user-space install (NO admin required; fails closed on SHA-256 mismatch)
powershell -ExecutionPolicy Bypass -File scripts/install.ps1 `
  -BundlePath dist/submate-agy-plugin-0.2.0.tar.gz `
  -ChecksumsPath dist/SHA256SUMS.txt

# macOS / Linux user-space install (NO sudo required; fails closed on SHA-256 mismatch)
bash scripts/install.sh \
  --bundle dist/submate-agy-plugin-0.2.0.tar.gz \
  --checksums dist/SHA256SUMS.txt
```

## Testing / 测试

```bash
npm test          # Pure Node unit tests (crypto, privacy auditor, personal_bypass, egress, guardrail, reproducible SHA256)
npm run test:e2e  # Real cross-language Node plugin <-> Python SubCon-Hub v2 FastAPI HTTP E2E tests
```

## License

MIT — see [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
