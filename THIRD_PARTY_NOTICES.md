# Third-Party Notices

`submate-agy-plugin` is a clean-room, zero-dependency Node.js (>= 22.5) ESM implementation licensed under the MIT License.

## Upstream Protocol & Architecture Attributions (MIT License)

1. **agy-family-control** (`Cunningham520/agy-family-control`, `v0.8.6`, MIT License)
   - Scope of inspiration: 4-pool integer `1,000,000 ppm` quota model, zero-PII `account_blind_id` hashing pattern, Ed25519 canonical request signing, `/fc` zero-token UX, optional E2EE privacy tier, Antigravity native `plugin.json` / `hooks.json` lifecycle integration pattern, and loopback read-only `language_server` quota sampling concepts.
   - Copyright: Original `agy-family-control` contributors.

2. **CC Switch** (`farion1231/cc-switch`, MIT License)
   - Scope of inspiration: Read-only local incremental token accounting principles referenced by upstream `agy-family-control`, re-implemented cleanly from scratch in zero-dependency Node.js ESM (`src/transcript-meter.mjs`).

No closed-source binaries or proprietary code are bundled in this repository.
