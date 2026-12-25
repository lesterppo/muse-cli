# muse-cli

Single-file Python 3.10+ CLI to communicate with a Muse agent (`muse.ai`).
Stdout is always JSON; cookie/token values are never printed; the imported jar
is stored mode-600 in `~/.muse-web-cli/` (`MUSE_WEB_API_HOME` overrides).

HTTP/auth/catalog commands are stdlib-only. Noise_XX gateway commands
(`health`, `pending`, `upcoming`, `activity`, `memory`, `list`, `read`, `chat`,
`chats`, `gateway-call`, `ls`, `stat`, `mkdir`, `upload`, `download`, `mv`,
`rm`, `library`, `fs-search`, `search`, `memory-search`, `goals`, `task-runs`)
lazily import `cryptography` (`X25519` + `AESGCM`).

## Install (fresh VM)
```bash
./install.sh            # copies muse_web_api.py to ~/.local/bin/muse-cli
muse-cli doctor
```

## Auth (your own session only)
```bash
muse-cli --import-cookies JARFILE --delete-source
muse-cli doctor         # guest GREEN? authenticated? (exit 0 only if authenticated)
muse-cli session --live # redacted session summary (keys + routing)
muse-cli wake           # wake the Muse VM before Noise gateway commands
muse-cli health         # Noise_XX daemon GET /health check
```

## Commands
- **Auth & discovery**: `doctor · session [--live] · me · consent · token · wake · map [--out F]`
- **Noise_XX gateway**:
  - `health [--full]` (`daemon GET /health`)
  - `pending` (`sentinel GET /approvals`)
  - `upcoming` (`daemon GET /tasks`)
  - `activity [--limit N]` (`daemon GET /activity`)
  - `memory` (`daemon POST /fs/read` for `MEMORY.md`, chunked)
  - `list [--limit N]` (`daemon GET /api/session/list`; `count` = returned, `total` = all)
  - `read CID [--limit N]` (`daemon GET /chat/history`)
  - `chat "prompt" [--cid ID] [--no-wait] [-t TIMEOUT] [--settle-seconds S] [-o FILE]` (`daemon POST /chat/stream`, waits for settled reply: candidate + session status leaves `running` via `GET /api/session/list/{id}`, reply-stability fallback `--settle-seconds` default 8, `0` = legacy first-text; timeout with a candidate returns it `settled:false`; never resends)
  - `chats [--limit N | --create TITLE | --rename ID TITLE | --delete ID --yes]`
  - `gateway-call SERVICE METHOD PATH [--query k=v] [--body JSON|@file] [--yes]`
- **Files & search (live-verified 2026-12-25)**:
  - `ls [PATH]` (`daemon POST /fs/list`) · `stat PATH` (`daemon POST /fs/stat`)
  - `mkdir PATH` (`daemon POST /fs/mkdir`, `recursive: true`)
  - `upload LOCAL REMOTE [--append] [--no-overwrite]` (`daemon POST /fs/write`; `sha256`/`bytes` describe the resulting file — append reads it back, chunk hash in `chunk_sha256`)
  - `download REMOTE LOCAL [--raw]` (chunked `POST /fs/read` or binary `GET /fs/raw/{path}`, returns SHA-256)
  - `mv SRC DST` (`daemon POST /fs/rename`) · `rm PATH [--recursive] --yes` (`daemon POST /fs/delete`, exit `18` without `--yes`)
  - `library [--preset recents|artifacts|media]` (`daemon POST /fs/library`)
  - `fs-search CONTAINS` (`daemon POST /fs/search`)
  - `search QUERY [--limit N]` (`daemon GET /chat/search?query=...`; brand-new chats may lag indexing)
  - `memory-search QUERY [--limit N]` (`daemon POST /memory/search`)
  - `goals` (`daemon GET /goals`) · `task-runs` (`daemon GET /tasks/runs`)
- **Catalog**: `actions [--search T] [--method M] [--class C] · call FRAGMENT [...] · call-path METHOD PATH [...] · openapi [-o F]`

Global: `--cookies-file FILE` (authoritative, never merged), `--json` (no-op), `--raw`.

Exit codes: `0` ok · `10` auth-expired · `11` challenge-required ·
`12` unusual-activity · `13` bot-blocked · `14` rate-limited · `15` forbidden ·
`16` not-found · `17` network · `18` needs-yes · `19` bad-arg · `20` no-auth ·
`21` backend-unmapped · `22` egress-blocked · `23` vm-sleeping · `24` missing-dep ·
`25` http-error. HTTP 400/405/409/422 map to `bad-arg`, 410 to `not-found`,
5xx to `network`. Argparse errors are JSON `bad-arg` (exit 19), `--help` excepted.
`doctor` exits 0 only when authenticated (22 egress-blocked, 20 no cookies,
otherwise the session error's code).

## Key findings (2026-12-25)
- **Noise_XX transport**: `wss://hatch.metaaivm.com/v1/noise` uses
  `Noise_XX_25519_AESGCM_SHA256` with empty prologue (`mix_hash(b"")`) and
  big-endian 12-byte AES-GCM nonces. `msg1` carries a protobuf freshness nonce
  (`field 1 = 32 random bytes`); `msg3` is empty (`b""`).
- **Sleeping VM**: `endpoint_url` (`wss://<uuid>.metaaivm.com/`) is not directly
  DNS-resolvable. `wss://hatch.metaaivm.com/v1/noise` returns `HTTP 502` with
  `x-hatch-resolution-status: fail_ip_registry_not_found` when the VM is asleep;
  the CLI classifies this as `vm-sleeping` (exit `23`).
- **Never commit jars or tokens.**
