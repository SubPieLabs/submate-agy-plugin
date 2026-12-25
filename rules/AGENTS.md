# SubMate AGY Plugin Guardrails (`submate-agy-plugin`)

- **Strict Zero-PII & Credential Isolation**: Never read, print, or transmit `~/.submate-agy/device.key.pem`, Google passwords, OAuth access/refresh tokens, browser cookies, `.vscdb` files, or raw user emails.
- **Automatic `personal_bypass`**: When switched to a personal Google account, the plugin transmits **0 bytes** to SubCon-Hub and leaves local usage unrestricted.
- **Zero-Token `/fc` Shortcuts**: Users can type `/fc`, `/fc status`, or `/fc doctor` to inspect 4-pool quota health and local guardrail status without spending model tokens.
