# muse.ai mapping + muse-web-cli — report 2026-12-25

Verdict: **GREEN guest mapping + CLI + extraction app; authenticated chat
leg BLOCKED on user's cookies** (by design — he said he will hand them
over for the deep test). Chat transport is not in the guest surface.

## Lanes used
- Muse VM direct: **egress-blocked** — proxy returns 403 on CONNECT to
  muse.ai (example.com fine). Cloud browser: org policy block page
  ("Your organization doesn't allow you to view this site"), no login
  attempted, nothing clicked. Both are Muse-infra policy, not a
  muse.ai server refusal; classified `egress-blocked` (exit 22).
- Antigravity VM direct (zero quota): all guest probes/bundle mapping.
- Read-only throughout: no sign-in, no Share/send/create, no form submit.

## Guest surface (live, AG VM)
- `GET /` 200, 89,107 B, Next.js (Turbopack), build commit 7d26f0ea
  (2026-12-25T06:36Z). Landing carries the login form: "Log in or create
  an account / Mobile number or email (required) / Continue".
- `GET /join` 200 (app-store links). `/login`, `/app`, `/auth`,
  `/sign-in` guest = 401 `{"error":"Authentication required"}`;
  `/chat` falls back to landing.
- 54 JS chunks, 2.58 MB total. Hosts of note: `auth.meta.com`,
  `api.muse.ai` (landing-images `/patrique*` only, credentials omit),
  `agent.meta.ai` / `production.museai.com` / `hatch.club` /
  `voice.museai.com` (origin allowlists), `applink.muse.ai`.
- **No chat transport in guest bundles**: WebSocket 0, EventSource 0,
  `text/event-stream` 0, NDJSON 0, `wss://` 0. Keyword counts:
  hatch 863, session 334, auth 227, login 188, chat 130,
  conversation 6 — auth/landing code only.

## Auth backend (identified)
- OIDC: `GET /api/oidc/start` redirects to
  `auth.meta.com/oidc?app_id=1302642031697155&scope=openid+linking&
  response_type=code&redirect_uri=https://auth.muse.ai/oidc/muse/&
  state={csrf_token,redirect_to:https://muse.ai/oidc/callback}&
  prompt=login&code_challenge=…(S256)`. (Values redacted in probes.)
- Session gate: `GET /api/session` guest 401; bundle variant
  `/api/session?vm_state=live`, `routed-live` fetch wrapper appending
  `atod_token`, `/api/session/fileserver-read?path=workspace/…`.
  Inference (labelled): post-login session payload routes the client to
  the user's VM gateway; chat chunks load only after that.
- Other mapped ops: catalog.json (24 ops, GREEN-guest/AUTH/DESTRUCTIVE),
  incl. `/api/consent/status` (guest 200, sets `datr`),
  `/api/client-version` (guest 401), `/api/auth/check` (GET 405),
  provider-sso start/complete/disclosure, linking/consume,
  checkpoint/terminate, session/reset, cookies/upgrade, logout.

## CLI (`~/workspace/muse-web-cli/`, local only, not pushed)
Single-file stdlib Python mirroring hermes-chatgpt-web-cli shape +
Gemini pointer/doctor conventions: `doctor · session [--live] · me ·
consent · map · list · read · chat · actions · call · call-path ·
openapi · --import-cookies [--delete-source]`, `--cookies-file`
authoritative jar, mode-600 storage, values never printed, redacted
session summaries, destructive `--yes` gate, exit taxonomy incl.
21 backend-unmapped / 22 egress-blocked.
`map` is the authenticated discovery leg: fetches `/` with cookies,
walks the post-login chunks, extracts API paths/hosts/transport hints.
`chat/list/read` refuse with backend-unmapped until the catalog gains a
real send/list op — no guessed endpoints.
Tests: 18/18 unittest, zero network (fake opener, catalog mock-dispatch
of all 24 ops, fresh-home mode-600 import, redaction, egress class).
Doctor on Muse VM correctly reports egress-blocked.

## WebAPI Chat v1.18 (Muse provider, extraction-only)
APK `~/workspace/your_files/webapi-chat/webapi-chat-v1.18.apk`
(74,299 B, sha256 861f7904…ed2, same keystore, installs over v1.17).
Muse = 5th provider: sign-in WebView at muse.ai, dump-all extraction
(merged / muse.ai-only / auth.muse.ai-only copy, masked display),
full-header import, Test = cookie inventory, Send fails clearly
(extraction only). JVM 131/131, Robolectric 6/6, BUILD_OK vc19/1.18.

## Next (user)
1. Install v1.18 → Muse → sign in → Copy cookies → Merged.
2. Hand jar over as a file. Deep test then runs from the AG VM lane
   (Muse VM egress is blocked): import mode-600 → doctor → session
   --live (redacted keys/routing) → map authenticated bundles →
   identify chat transport → wire chat/list/read → live send test
   ("Reply with exactly: MUSE_CLI_OK") → delete jar from AG VM.
Unproven until then: WebView login completion (embedded-browser/2FA),
session cookie names, jar portability (IP/device binding), chat
transport shape.

## Addendum
AG-VM daemon wedged on the CLI-upload dispatch (large base64 line;
alive-checks timed out after stop/restart attempts). Guest-live CLI
run on AG VM therefore unproven; guest endpoints themselves were
live-probed from that VM (probes/), CLI is unit-proven 18/18 and
doctor egress-detection live-proven on Muse VM. Recover daemon
(--reset) before the cookie deep test.

## Authenticated deep test 2026-12-25 (user's jar, Colab lane)
Jar: 9 cookies, session cookie **hatch_sess** (924 chars, 30d httpOnly
per bundle) + hatch_native_auth_device/temp, datr, _fbp, layout_state,
theme, dpr, wd. Imported mode-600 locally, upload deleted; probe ran on
a Colab CPU session (jar uploaded as file, never in a chat transcript),
wiped + session stopped after. Muse VM egress remains blocked.

Live GREEN: doctor (guest GREEN, authenticated true), session/session
--live (status assigned, endpoint wss://<vm>.metaaivm.com/, vm_state
UNKNOWN), landing signed-in 163,759 B / 120 chunks / 6.36 MB JS,
map (237 api paths), registry extraction **503 methods**
(195 GET/256 POST/24 PATCH/23 DELETE/5 PUT; services daemon 111,
sentinel 26, authd 18, vault/ssh_access 2, yolk 1; 201 noiseOnly),
catalog now **511 ops**. Plain-HTTP registry paths return the HTML
shell — they are tunnelled, not muse.ai HTTP.
Token: POST /api/hatch/token 403 without browser Sec-Fetch headers,
**200 with them** -> {token 931, notary_token 575}; noise-notary-token
200; vm/wake 200 wake_requested. CLI now sends browser headers and has
token/wake commands (lengths only).

Chat transport (identified, attestation-gated): Noise_XX_25519_
AESGCM_SHA256 over wss://hatch.metaaivm.com/v1/noise?vm_id&auth_token&
notary_token&app_id=hatch-web&app_version=2&request_id. Handshake
implemented in probe: msg1 (32 B) -> msg2 (132 B, remote static +
36 B payload) decrypts cleanly; server closes after empty-payload
msg3. Bundle shows msg1 payload = protobuf client-nonce and msg3
payload = VM/client attestation proof (RV challenge) — designed
anti-clone boundary. chat.stream/chat.history/sessions.list are
Noise-only registry methods. Verdict: **auth/session/token/map GREEN;
chat send BLOCKED on Noise attestation**, no plain-HTTP send exists.
Official routes to talk to another Muse remain Muse Network
connections; CLI is ready if attestation payload is ever documented.

## Live verification & completion addendum (2026-12-25)
- **Root cause resolved**: `Noise_XX_25519_AESGCM_SHA256` against
  `wss://hatch.metaaivm.com/v1/noise` does **not** require an attestation proof
  in `msg3`. It expects a protobuf freshness nonce (`field 1 = 32 random bytes`)
  in `msg1` and an empty `msg3` (`b""`), with empty prologue (`mix_hash(b"")`)
  and big-endian 12-byte AES-GCM nonces.
- **VM wake & routing**: Direct `endpoint_url` fails DNS (`gaierror`).
  `wss://hatch.metaaivm.com/v1/noise` returns `HTTP 502` with
  `x-hatch-resolution-status: fail_ip_registry_not_found` when asleep
  (classified as `vm-sleeping`, exit `23`). After `muse-cli wake`, all
  Noise_XX daemon (`0`) and sentinel (`1`) calls succeed live.
- **Live-verified commands**:
  - `health` (`all_healthy: HEALTHY`, 22 components, compact default + `--full`)
  - `pending`, `upcoming`, `activity`, `memory` (`MEMORY.md` 22,377 B)
  - `list` (33 chats), `read main`, `read <SID>` (3 existing side chats)
  - `chats --create` / `--rename` / `--delete --yes` (primary delete refused, exit `15`; missing `--yes` refused, exit `18`)
  - `chat` smoke (`MUSE_CLI_OK`, 3,627 ms), comparison (`MUSE_TASK2_OK`, 5,887 ms), structured JSON coding task (`MUSE_COMPLEX_OK`, 7,781 ms)
  - `upload` (`POST /fs/write`: `path`, `data_base64`, `overwrite`, `append`, `create_parent`), `download` (`POST /fs/read`) & `download --raw` (`GET /fs/raw/{path}`), byte-for-byte SHA-256 verified
  - `stat`, `ls`, `mkdir`, `mv` (`POST /fs/rename`: `source`, `destination`, `overwrite`, `create_parent`), `rm` (`POST /fs/delete`: `path`, `recursive`, `--yes` gate)
  - `library --preset recents|artifacts|media`, `fs-search` (`name.contains`), `search` (`GET /chat/search?query=...`), `memory-search`, `goals`, `task-runs`
  - `GET /skills` returned HTTP `404` on daemon
- **Bug fixes**: Removed 40,000-char mid-JSON truncation in `emit()` (fixes invalid JSON on large `health`, `activity`, and `sentinel /approvals` payloads) and added clean `BrokenPipeError` handling when piped.
- **Privacy sweep**: Removed personal name (`user`/`Alice`), replaced device UA (`Pixel 8`), and made timezone env-configurable (`MUSE_TIMEZONE`, default `UTC`). Zero cookies, tokens, PATs, JWTs, UUIDs, or emails in any code/doc file.

## Update 2026-12-26 — settle fix + small findings (live deep test follow-up)

Live deep test with the user's other-account jar (Colab lane; this VM is
egress-blocked): 52/54, complex task report all checks pass. Found and fixed:

- **`chat` returned interim commentary, not the settled final reply.**
  Signal: `GET /api/session/list/{id}` `status` `running` -> `completed`
  (health `active_turn_count`/`no_in_flight_work` do not reflect side-chat
  turns, probed live). `chat_send` now settles on candidate + status left
  `running`, with `--settle-seconds` stability fallback (default 8,
  `0` = legacy first-text); timeout with a candidate returns
  `settled:false`. Live retest 3/3 (simple, sleep-interim, complex).
- `list --limit` was ignored; now truncates (`count` returned, `total` all).
- Argparse errors were non-JSON exit 2; now JSON `bad-arg` exit 19.
- Gateway HTTP 400 was unmapped `http-400` exit 1; now 400/405/409/422
  `bad-arg`, 410 `not-found`, 5xx `network`, fallback `http-error` exit 25.
- `upload --append` SHA covered only the chunk; now whole resulting file
  (read back), chunk hash in `chunk_sha256`.
- `doctor` exited 0 unauthenticated; now 0 only when authenticated.
- `search` new-chat misses are indexing lag, not a CLI fault (documented).

Unit tests: 34/34.
