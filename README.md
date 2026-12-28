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
- **Zero-Token `/fc` Commands, Elastic Burst & Quota Borrow**:
  - Instant `/fc status` (displays 4-pool quota, 3-tier elastic burst/freeze/tail-window release, and any active temporary `approved_extra_ppm`), `/fc doctor`, `/fc guard`, plus built-in [skills/submate-agy-join/SKILL.md](skills/submate-agy-join/SKILL.md).
  - **Active Temporary Borrow (`/fc borrow <bucket> <pct> [reason]`)**: Need a short burst beyond automatic 3-tier elastic headroom? Submit a zero-PII borrow request (`1%..50%`); Hub calculates an integer reference cost anchor `(ppm * full_pool_micro_usd) // 1_000_000` for organizer free approval or SubMate paid add-on settlement (`external_order_ref`). Approved extra quota automatically resets to `0` at window rollover.
- **Native Antigravity Plugin (`plugin.json` + `hooks.json`)**: Auto-mounts `SessionStart`, `PreInvocation`, `PreToolUse`, and `Stop` hooks with read-only loopback `language_server` 4-pool quota sampling (`src/ls-probe.mjs`) and read-only numeric-only incremental transcript cost metering (`src/transcript-meter.mjs`).

---

## Prerequisites / 上车前提（使用前必读）

1. **先接受 Google 家庭组邀请 / Accept the Google Family Group Invite First**
   - 使用本插件前，你必须先接受团长发送的 **Google 家庭组（Google Family Group）** 官方邀请并确认已生效。
   - **⚠️ Google Play 12 个月换组冷却提示**：Google 规定每个账号每 **12 个月仅允许切换一次家庭组**，请务必先确认当前 Google 账号未处于冷却期再接受邀请。
   - *Before claiming a seat, you must first accept your organizer's official **Google Family Group** invite. Note Google Play's **12-month family switch cooldown** (each Google account can only switch family groups once every 12 months).*
2. **本插件不替代家庭组 / Guardrail Layer Only (Does NOT Replace Google Family Group)**
   - 本插件运行在 Google 家庭组之上，**不替代也不绕过家庭组邀请**，且严禁读取密码、Cookie、OAuth 令牌、`.vscdb` 或聊天记录。
   - 它只提供 **4 池 `/fc` 实时配额查询（`3P 5h` / `3P 7d` / `Gem 5h` / `Gem 7d`）**、**超额软护栏**、**可选脱敏出口一致性核验（仅上报标签与布尔值，绝不上传原始 IP）**，以及**切回个人号自动 0 字节 `personal_bypass`**。
   - *This plugin sits on top of your Google Family Group—it does not replace or bypass Google invites. It only provides 4-pool `/fc` quota status, local quota guardrails, optional desensitized egress verification (zero raw IP), and automatic 0-byte `personal_bypass` whenever you switch to a personal Google account.*
3. **能力边界：自动拦截 vs 人工 / 账单对账（Guardrail Boundary）**
   - **✅ 插件 + Hub 自动检测与拦截（Auto-Enforced）**：
     - 4 池个人配额上限、三段弹性与周尾窗放开（如最后 24h 放开 + 留应急底线）；
     - 可配置防烧积分硬锁安全垫（如官方池余量 `<= 3%–5%` 即本地硬锁）；
     - 本机超额扣积分开关强检（同时覆盖 CLI `settings.json`、Desktop IDE `User/settings.json` JSONC 与本机 LS 探测，检测到 `useG1Credits: true` / `Enable AI credit overages` 开启时本地直接拦截，防止误烧全家共享积分）；
     - 进组前「先装插件见看板，再发家庭组邀请」预检握手（`probe_ready`）与入组后连续掉权益/疑似封号感知（`entitlement.missing`，仅上报 4 值零 PII 枚举 `plan_tier`）；
     - 单席设备数上限（Ed25519 绑定防转租）、脱敏出口一致性校验（可选）与影子消耗暗耗取证（抓绕过插件/反代掉血）；
     - Google 家庭组 12 个月冷却期倒计时提醒与 L1 软停权保护。
   - **🧾 需人工 / 账单对账（Manual / Billing Reconcile）**：
     - Google 账号地区与干净小号筛选（进家庭组时由 Google 官方强校，插件遵守 Zero-PII 原则不读账号账单区或扫描进程）；
     - 外部网页共享积分（如 Flow 月度 25,000 积分）的逐人明细——Hub 可选展示**共享总池参考余量**，具体逐人消耗需成员自律并按账单对账；
     - 翻车按天比例退款或严重违规清退不退费等结算裁决（由团长/平台结合取证记录人工执行）。
4. **运行环境 / Runtime**
   - 仅需 **Node.js ≥ 22.5** 与普通用户目录权限（零管理员权限 / 零 `sudo`）。

---

## Quickstart / 60 秒上手

### Option A · Antigravity MCP 一句话加入
在 Antigravity 对话中加载 [skills/submate-agy-join/SKILL.md](skills/submate-agy-join/SKILL.md) 后，直接说：
> *“帮我接入我在 SubMate 买的 AGY 席位”*（或直接粘贴订单页/团长发来的 `smat_v2_...` / `submate-agy://claim?...`）

### Option B · CLI 命令手动接入

> 所有 SubMate 托管车队统一使用单域名 **`https://agy.submate.space`**（自部署团长请替换为团长提供的单个自有 HTTPS 域名，如 `https://agy.your-domain.com`）。

```bash
# 1. 一键凭单码入组（本地哈希邮箱，绝不上传明文邮箱）
node bin/submate-agy.mjs claim "submate-agy://claim?hub=https://agy.submate.space&ticket=smat_v2_...&salt=..." --email "you@gmail.com"

# 2. 0-Token 查看 4 池额度（含 3 段弹性、当窗临额 approved_extra_ppm 与 12 月冷却状态）
node bin/submate-agy.mjs fc status

# 3. 临时超额时向团长申请当窗借额（1~50%，过零 PII 审计器，换窗自动清零）
node bin/submate-agy.mjs fc borrow 3p-5h 10 "sprint release"

# 4. 健康体检（Node 版本 / Ed25519 密钥 / 隐私审计器 / 签名握手）
node bin/submate-agy.mjs fc doctor

# 5. 本地护栏评估（允许返回 0，受限/硬锁返回 2；切个人号自动 personal_bypass 返回 0）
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
