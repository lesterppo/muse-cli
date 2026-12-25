# muse-cli — agent contract
- Stdout is one JSON object; errors are `{"ok":false,"error":CODE,...}` with
  the exit-code table in README.md. Never print cookie or token values.
- Auth order: `--cookies-file` / `MUSE_COOKIES_FILE` (authoritative, never
  merged) > `~/.muse-web-cli/auth.json` (mode 600).
- Noise_XX gateway: `wss://hatch.metaaivm.com/v1/noise` (`daemon=0`,
  `sentinel=1`, `vault=2`, `authd=3`). `msg1` carries a 32-byte protobuf
  freshness nonce (field 1); `msg3` is empty `b""`.
- Destructive ops (`call`/`call-path`/`gateway-call` with DELETE/PUT/PATCH,
  and `chats --delete`) refuse without `--yes` (exit 18).
- Primary/main chat deletion is always refused (exit 15).
- `vm-sleeping` (exit 23): gateway returned 502 `fail_ip_registry_not_found`;
  run `muse-cli wake` and retry.
- `missing-dep` (exit 24): install `cryptography` for Noise commands.
- `egress-blocked` (exit 22): this network policy-blocks `muse.ai`.
- Never resend a timed-out `chat` send.
