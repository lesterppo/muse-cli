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
- `chat` settle: interim commentary persists as an assistant message while
  the turn runs; settled = candidate reply + `GET /api/session/list/{id}`
  status != `running` (`completed` after; health `active_turn_count` does
  not reflect side-chat turns). Status route unavailable -> candidate text
  stable for `--settle-seconds` (default 8; `0` = legacy first-text).
  Timeout with a candidate returns it with `settled:false`.
- `list --limit N` truncates after primary-first ordering; `count` is the
  returned rows, `total` is all chats.
- Argparse errors are JSON `bad-arg` exit 19 (`--help` prints help, exit 0).
- HTTP mapping: 400/405/409/422 `bad-arg`, 410 `not-found`, 5xx `network`,
  other unmapped statuses `http-error` exit 25.
- `upload --append`: `sha256`/`bytes` are the resulting whole file (read
  back); the appended chunk hash is `chunk_sha256`.
- `doctor` exit 0 only when authenticated; otherwise 22/20/session code.
