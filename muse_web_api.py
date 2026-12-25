#!/usr/bin/env python3
"""Muse (muse.ai) web API + Hatch Noise_XX gateway client.

Single-file Python 3.10+ CLI. Stdlib-only for HTTP/auth/catalog commands;
Noise_XX_25519_AESGCM_SHA256 gateway commands (health, list, read, chat,
chats, pending, upcoming, activity, memory, gateway-call) lazily import
`cryptography` for X25519 + AES-GCM.

Auth is your own exported session jar only (--import-cookies or
--cookies-file / MUSE_COOKIES_FILE). Values are stored mode-600 in
~/.muse-web-cli/auth.json (MUSE_WEB_API_HOME overrides) and never printed.

Noise_XX transport (verified 2026-12-25):
  Endpoint: wss://hatch.metaaivm.com/v1/noise
  Protocol: Noise_XX_25519_AESGCM_SHA256, empty prologue mix_hash(b""),
            big-endian 12-byte AES-GCM nonces.
  msg1 payload: protobuf field 1 = 32-byte random freshness nonce.
  msg3 payload: empty bytes b"" (no attestation proof required).
  Services: daemon=0, sentinel=1, vault=2, authd=3.
  If the VM is asleep, the gateway returns HTTP 502 with header
  `x-hatch-resolution-status: fail_ip_registry_not_found`; run
  `muse-cli wake` (or pass --wake to retry after waking).

CLI:
  muse_web_api.py doctor
  muse_web_api.py session [--live] | me | consent | token | wake
  muse_web_api.py map [--out catalog.json]
  muse_web_api.py health | pending | upcoming | activity [--limit N] | memory
  muse_web_api.py list [--limit N]
  muse_web_api.py read CID [--limit N]
  muse_web_api.py chat "prompt" [--cid ID] [--no-wait] [-t TIMEOUT] [--settle-seconds S] [-o FILE]
  muse_web_api.py chats [--create TITLE | --rename ID TITLE | --delete ID --yes]
  muse_web_api.py gateway-call SERVICE METHOD PATH [--query k=v] [--body JSON|@file] [--yes]
  muse_web_api.py actions [--search TEXT] [--method GET] [--class AUTH]
  muse_web_api.py call PATH_FRAGMENT [--param k=v] [--query k=v] [--body JSON|@file] [--yes]
  muse_web_api.py call-path METHOD PATH [...] [--yes]
  muse_web_api.py --import-cookies JARFILE [--delete-source]
  muse_web_api.py openapi [-o openapi.json]
Global: --cookies-file FILE (authoritative jar, never merged), --json
(no-op; stdout is always JSON), --raw (zero stderr).

Exit codes (machine-readable; JSON error object on stdout):
  0 ok · 10 auth-expired · 11 challenge-required · 12 unusual-activity
  13 bot-blocked · 14 rate-limited · 15 forbidden · 16 not-found
  17 network · 18 needs-yes · 19 bad-arg/ambiguous/unknown · 20 no-auth
  21 backend-unmapped · 22 egress-blocked · 23 vm-sleeping · 24 missing-dep ·
  25 http-error (unmapped HTTP status; 400/405/409/422 = bad-arg, 5xx = network)
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import socket
import ssl
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

BASE = "https://muse.ai"
GATEWAY_BASE = "wss://hatch.metaaivm.com"
NOISE_APP_ID = "hatch-web"
NOISE_PROTOCOL = b"Noise_XX_25519_AESGCM_SHA256"
_EMPTY = b""
DAEMON = "daemon"
SENTINEL = "sentinel"
_SERVICE = {DAEMON: 0, SENTINEL: 1, "vault": 2, "authd": 3}
_MAX_FRAME = 4 * 1024 * 1024
_GATEWAY_NODE = "muse-web-cli"
_GATEWAY_CAPS = [
    "chat_cancel",
    "delta_stream",
    "custom_reactions",
    "custom_reactions_facebook_thumbs_up_v1",
]
_SNAPSHOT_WINDOW = 20
_POLL_WINDOW = 50

UA = ("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36")
# Live-proven 2026-12-25: POST /api/hatch/token 403s without browser
# Sec-Fetch headers; with them it returns token+notary_token.
BROWSER_HEADERS = {
    "Sec-Fetch-Dest": "empty",
    "Sec-Fetch-Mode": "cors",
    "Sec-Fetch-Site": "same-origin",
    "X-Hatch-Client-Timezone": os.environ.get("MUSE_TIMEZONE", "UTC"),
}
SESSION_COOKIE = "hatch_sess"  # 30d httpOnly, live-verified
HERE = Path(__file__).resolve().parent
EXIT = {
    "auth-expired": 10,
    "challenge-required": 11,
    "unusual-activity": 12,
    "bot-blocked": 13,
    "rate-limited": 14,
    "forbidden": 15,
    "not-found": 16,
    "network": 17,
    "needs-yes": 18,
    "bad-arg": 19,
    "ambiguous": 19,
    "unknown-action": 19,
    "missing-param": 19,
    "no-auth": 20,
    "no-catalog": 19,
    "backend-unmapped": 21,
    "egress-blocked": 22,
    "vm-sleeping": 23,
    "missing-dep": 24,
    "http-error": 25,
}
SECRET_KEY = re.compile(
    r"(token|secret|cookie|password|passwd|authorization|csrf|datr|atod|"
    r"api[_-]?key|session[_-]?key|private)", re.I)
WALL_MARKERS = (
    "captcha", "are you a robot", "just a moment",
    "access denied", "bot detection", "sign in to continue",
    "login required", "authentication required",
)


def state_dir():
    return Path(os.environ.get("MUSE_WEB_API_HOME",
                               Path.home() / ".muse-web-cli"))


class ApiError(Exception):
    def __init__(self, code, msg="", status=None, detail=None):
        super().__init__(msg or code)
        self.code, self.msg, self.status, self.detail = code, msg, status, detail

    @property
    def exit_code(self):
        return EXIT.get(self.code, 1)


def classify_http_error(status, text=""):
    low = (text or "").lower()
    if "unusual activity" in low:
        return "unusual-activity"
    if status == 401:
        return "auth-expired"
    if status == 403 and any(w in low for w in
                             ("cloudflare", "challenge", "just a moment",
                              "captcha", "turnstile")):
        return "bot-blocked"
    if status == 403:
        return "forbidden"
    if status == 404:
        return "not-found"
    if status == 429:
        return "rate-limited"
    if "checkpoint" in low or "two_factor" in low or "two-factor" in low:
        return "challenge-required"
    if status in (400, 405, 409, 422):
        return "bad-arg"
    if status == 410:
        return "not-found"
    if status >= 500:
        return "network"
    return "http-error"


def classify_wall(status, text=""):
    """har2api vocabulary for doctor/report. Markers only count in small
    non-JSON bodies — a marker inside large JSON is content, not a wall."""
    body = text or ""
    low = body.lower()
    if status == 429:
        return "BLOCKED:rate-limit"
    if status == 401:
        return "BLOCKED:http401"
    if len(body) < 20000 and not low.lstrip().startswith(("{", "[")):
        if "captcha" in low or "are you a robot" in low:
            return "BLOCKED:captcha"
        if "just a moment" in low:
            return "BLOCKED:cloudflare"
        if "access denied" in low or "bot detection" in low:
            return "BLOCKED:bot-wall"
        if "sign in to continue" in low or "login required" in low:
            return "BLOCKED:login"
    if status == 403:
        return "BLOCKED:http403"
    return "open"


def redact(obj, _depth=0):
    """Recursive redaction: secret-ish keys and long opaque strings become
    length-only markers. Safe to print session/me payloads through this."""
    if _depth > 8:
        return "<deep>"
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if SECRET_KEY.search(str(k)) and isinstance(v, (str, int)):
                out[k] = "<redacted len=%d>" % len(str(v))
            else:
                out[k] = redact(v, _depth + 1)
        return out
    if isinstance(obj, list):
        return [redact(v, _depth + 1) for v in obj[:50]]
    if isinstance(obj, str) and re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
            obj):
        return "<uuid>"
    if isinstance(obj, str) and "metaaivm.com" in obj:
        return re.sub(r"[0-9a-f]{8}-[0-9a-f-]{27,}", "<uuid>", obj)
    if isinstance(obj, str) and len(obj) > 120 and " " not in obj:
        return "<opaque len=%d>" % len(obj)
    return obj


# --- cookies / auth ---------------------------------------------------------
def parse_cookie_jar(text):
    """Netscape cookies.txt, JSON {name:value} / [{name,value}], or a raw
    Cookie header string. Domain-filtered to muse.ai/auth.meta.com when a
    domain is present. Values are never printed by any caller."""
    cookies, text = {}, (text or "").strip()
    if not text:
        return cookies
    if text[0] in "{[":
        try:
            data = json.loads(text)
            if isinstance(data, dict) and isinstance(data.get("cookies"), dict):
                data = data["cookies"]
            items = data.items() if isinstance(data, dict) else (
                (c.get("name"), c.get("value")) for c in data
                if isinstance(c, dict))
            for k, v in items:
                if k and v is not None:
                    cookies[str(k)] = str(v)
            return cookies
        except Exception:
            pass
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("#HttpOnly_"):
            line = line[len("#HttpOnly_"):]
        elif line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) >= 7:
            domain, name, value = parts[0], parts[5], parts[6]
            if "muse.ai" in domain or "meta.com" in domain:
                cookies[name] = value
            continue
        if line.lower().startswith("cookie:"):
            line = line.split(":", 1)[1]
        for pair in line.split(";"):
            if "=" in pair:
                k, v = pair.split("=", 1)
                k = k.strip()
                if k:
                    cookies[k] = v.strip()
    return cookies


def auth_file():
    return state_dir() / "auth.json"


def save_auth(cookies):
    d = state_dir()
    d.mkdir(parents=True, exist_ok=True)
    try:
        d.chmod(0o700)
    except Exception:
        pass
    f = auth_file()
    fd = os.open(str(f), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(json.dumps({"cookies": cookies}))
    try:
        f.chmod(0o600)
    except Exception:
        pass
    return f


def load_auth(cookies_file=None):
    """--cookies-file / MUSE_COOKIES_FILE is authoritative and never merged
    with the cached jar (jar-consistency lesson from hermes-gem-cli)."""
    jar = cookies_file or os.environ.get("MUSE_COOKIES_FILE")
    if jar:
        p = Path(jar)
        if not p.exists():
            raise ApiError("no-auth", "cookies file not found: %s" % jar)
        return {"cookies": parse_cookie_jar(p.read_text()), "source": str(p)}
    f = auth_file()
    if f.exists():
        try:
            data = json.loads(f.read_text())
            data.setdefault("source", str(f))
            return data
        except Exception:
            pass
    return {"cookies": {}, "source": None}


# --- Noise_XX gateway transport ---------------------------------------------
class NoiseError(Exception):
    def __init__(self, message, status=None, resolution_status=None):
        super().__init__(message)
        self.status = status
        self.resolution_status = resolution_status


def _load_crypto():
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import (
            X25519PrivateKey, X25519PublicKey)
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return serialization, X25519PrivateKey, X25519PublicKey, AESGCM
    except ImportError as exc:
        hint = "Noise gateway commands require `cryptography` (pip install cryptography)"
        if os.environ.get("PYTHONNOUSERSITE"):
            hint += ("; PYTHONNOUSERSITE is set, so a user-site install is "
                     "invisible — unset it or install system-wide")
        raise ApiError("missing-dep", hint) from exc


def _hmac_sha256(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def _hkdf(ck, ikm, count):
    temp = _hmac_sha256(ck, ikm)
    out = []
    prev = b""
    for index in range(1, count + 1):
        prev = _hmac_sha256(temp, prev + bytes([index]))
        out.append(prev)
    return out


def _noise_nonce(counter):
    return b"\x00\x00\x00\x00" + struct.pack(
        ">II", (counter >> 32) & 0xFFFFFFFF, counter & 0xFFFFFFFF)


class _Cipher:
    def __init__(self):
        self._key = None
        self._n = 0

    def initialize(self, key):
        self._key = key
        self._n = 0

    def encrypt(self, ad, plaintext):
        if self._key is None:
            return plaintext
        if self._n >= 2**53:
            raise NoiseError("nonce exhausted")
        _, _, _, AESGCM = _load_crypto()
        out = AESGCM(self._key).encrypt(_noise_nonce(self._n), plaintext, ad)
        self._n += 1
        return out

    def decrypt(self, ad, ciphertext):
        if self._key is None:
            return ciphertext
        if self._n >= 2**53:
            raise NoiseError("nonce exhausted")
        _, _, _, AESGCM = _load_crypto()
        out = AESGCM(self._key).decrypt(_noise_nonce(self._n), ciphertext, ad)
        self._n += 1
        return out


class _Symmetric:
    def __init__(self):
        name = NOISE_PROTOCOL
        if len(name) > 32:
            raise NoiseError("protocol name too long")
        self.h = name + bytes(32 - len(name))
        self.ck = self.h
        self.cipher = _Cipher()

    def mix_hash(self, data):
        self.h = hashlib.sha256(self.h + data).digest()

    def mix_key(self, ikm):
        self.ck, key = _hkdf(self.ck, ikm, 2)
        self.cipher = _Cipher()
        self.cipher.initialize(key)

    def encrypt_and_hash(self, plaintext):
        out = self.cipher.encrypt(self.h, plaintext)
        self.mix_hash(out)
        return out

    def decrypt_and_hash(self, ciphertext):
        out = self.cipher.decrypt(self.h, ciphertext)
        self.mix_hash(ciphertext)
        return out

    def split(self):
        first, second = _hkdf(self.ck, _EMPTY, 2)
        send, recv = _Cipher(), _Cipher()
        send.initialize(first)
        recv.initialize(second)
        return send, recv


def _x25519_pub(private):
    serialization, _, _, _ = _load_crypto()
    return private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _x25519_dh(private, public):
    if len(public) != 32:
        raise NoiseError("invalid x25519 public key length")
    _, _, X25519PublicKey, _ = _load_crypto()
    shared = private.exchange(X25519PublicKey.from_public_bytes(public))
    if shared == bytes(32):
        raise NoiseError("degenerate x25519 shared secret")
    return shared


def _varint(value):
    value &= (1 << 64) - 1
    out = bytearray()
    while True:
        piece = value & 0x7F
        value >>= 7
        if value:
            out.append(piece | 0x80)
        else:
            out.append(piece)
            return bytes(out)


def _read_varint(data, index):
    value = 0
    shift = 0
    while index < len(data):
        byte = data[index]
        index += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, index
        shift += 7
        if shift > 63:
            raise NoiseError("varint overflow")
    raise NoiseError("truncated varint")


def _pb_bytes(field, payload):
    return _varint((field << 3) | 2) + _varint(len(payload)) + payload


def _pb_str(field, text):
    return _pb_bytes(field, text.encode("utf-8"))


def _pb_varint(field, value):
    return _varint((field << 3) | 0) + _varint(value)


def _pb_decode(data):
    index = 0
    found = []
    while index < len(data):
        key, index = _read_varint(data, index)
        field, wire = key >> 3, key & 7
        if wire == 0:
            value, index = _read_varint(data, index)
            found.append((field, value))
        elif wire == 2:
            length, index = _read_varint(data, index)
            end = index + length
            if end > len(data):
                raise NoiseError("truncated protobuf field")
            found.append((field, data[index:end]))
            index = end
        else:
            raise NoiseError("unsupported protobuf wire type")
    return found


def _pb_bool(fields, number):
    for field, value in fields:
        if field == number and isinstance(value, int):
            return bool(value)
    return False


def _pb_get_bytes(fields, number):
    for field, value in fields:
        if field == number and isinstance(value, bytes):
            return value
    return b""


def _pb_get_int(fields, number, default=0):
    for field, value in fields:
        if field == number and isinstance(value, int):
            return value
    return default


def _freshness_payload(nonce=None):
    return _pb_bytes(1, os.urandom(32) if nonce is None else nonce)


def _pb_request(verb, path, headers, body):
    out = _pb_str(1, verb) + _pb_str(2, path)
    for k, v in headers:
        out += _pb_bytes(3, _pb_str(1, k) + _pb_str(2, v))
    if body:
        out += _pb_bytes(4, body)
    out += _pb_varint(5, 1)
    return out


def _pb_service_request(service, stream_id, request):
    frame = _pb_varint(1, stream_id) + _pb_bytes(2, request)
    code = _SERVICE[service]
    out = _pb_varint(1, code) if code else b""
    return out + _pb_bytes(2, frame)


def _pb_transport_frame(chunk_id, payload, index=0, total=1):
    return (_pb_varint(1, chunk_id) + _pb_varint(2, index)
            + _pb_varint(3, total) + _pb_bytes(4, payload))


class _Assembler:
    def __init__(self):
        self._pending = {}

    def push(self, frame):
        fields = _pb_decode(frame)
        chunk_id = _pb_get_int(fields, 1)
        index = _pb_get_int(fields, 2)
        total = _pb_get_int(fields, 3, 1) or 1
        payload = _pb_get_bytes(fields, 4)
        if total < 1 or total > 256 or index >= total:
            raise NoiseError("invalid chunk header")
        bucket = self._pending.setdefault(chunk_id, {})
        bucket[index] = payload
        if len(bucket) < total:
            return None
        self._pending.pop(chunk_id, None)
        return b"".join(bucket[i] for i in range(total))


class _Transport:
    def __init__(self, send, recv):
        self._send = send
        self._recv = recv
        self._assembly = _Assembler()
        self._stream = 0

    def encrypt_request(self, service, verb, path, headers, body):
        if service not in _SERVICE:
            raise NoiseError("unknown service: %s" % service)
        self._stream += 1
        req = _pb_request(verb, path, headers, body)
        wrapped = _pb_service_request(service, self._stream, req)
        chunk_id = int.from_bytes(os.urandom(8), "big") & ((1 << 63) - 1)
        outer = _pb_transport_frame(chunk_id, wrapped)
        return [self._send.encrypt(_EMPTY, outer)]

    def decrypt(self, frame):
        outer = self._recv.decrypt(_EMPTY, frame)
        assembled = self._assembly.push(outer)
        if assembled is None:
            return None
        service = _pb_decode(assembled)
        payload = _pb_get_bytes(service, 1) or _pb_get_bytes(service, 2)
        if not payload:
            raise NoiseError("empty service response")
        inner = _pb_decode(payload)
        kind = 0
        payload = b""
        for field, value in inner:
            if field in {2, 3, 4, 5} and isinstance(value, bytes):
                kind = field
                payload = value
        stream_id = _pb_get_int(inner, 1)
        if kind == 3:
            fields = _pb_decode(payload)
            return {
                "case": "response",
                "stream_id": stream_id,
                "status": _pb_get_int(fields, 1, 200),
                "body": _pb_get_bytes(fields, 3),
                "end_body": _pb_bool(fields, 4),
            }
        if kind == 4:
            fields = _pb_decode(payload)
            return {
                "case": "body",
                "stream_id": stream_id,
                "body": _pb_get_bytes(fields, 1),
                "end_body": _pb_bool(fields, 2),
            }
        if kind == 5:
            return {"case": "reset", "stream_id": stream_id}
        if kind == 2:
            fields = _pb_decode(payload)
            return {
                "case": "request",
                "stream_id": stream_id,
                "verb": _pb_get_bytes(fields, 1).decode("utf-8", "replace"),
                "path": _pb_get_bytes(fields, 2).decode("utf-8", "replace"),
            }
        return None

    def encrypt_response(self, *, stream_id, status, body, end_body=True):
        app = _pb_varint(1, status)
        if body:
            app += _pb_bytes(3, body)
        if end_body:
            app += _pb_varint(4, 1)
        frame = _pb_varint(1, stream_id) + _pb_bytes(3, app)
        wrapped = _pb_bytes(1, frame)
        chunk_id = int.from_bytes(os.urandom(8), "big") & ((1 << 63) - 1)
        outer = _pb_transport_frame(chunk_id, wrapped)
        return self._send.encrypt(_EMPTY, outer)


class _Handshake:
    """Noise_XX initiator matching hatch.metaaivm.com/v1/noise."""

    def __init__(self):
        self._sym = _Symmetric()
        self._phase = 0
        self._ephemeral = None
        self._remote_ephemeral = b""
        self._static = None

    def start(self):
        self._sym.mix_hash(_EMPTY)
        self._phase = 1

    def write_message1(self, payload=None):
        if self._phase != 1:
            raise NoiseError("invalid state for message1")
        _, X25519PrivateKey, _, _ = _load_crypto()
        private = X25519PrivateKey.generate()
        public = _x25519_pub(private)
        self._ephemeral = private
        self._sym.mix_hash(public)
        body = payload if payload is not None else _freshness_payload()
        boxed = self._sym.encrypt_and_hash(body)
        self._phase = 2
        return public + boxed

    def read_message2(self, message):
        if self._phase != 2 or self._ephemeral is None or len(message) < 96:
            raise NoiseError("invalid message2")
        remote_e = message[:32]
        self._sym.mix_hash(remote_e)
        self._sym.mix_key(_x25519_dh(self._ephemeral, remote_e))
        remote_static = self._sym.decrypt_and_hash(message[32:80])
        self._sym.mix_key(_x25519_dh(self._ephemeral, remote_static))
        payload = self._sym.decrypt_and_hash(message[80:])
        self._remote_ephemeral = remote_e
        self._phase = 3
        return payload

    def write_message3(self, payload=b""):
        if self._phase != 3:
            raise NoiseError("invalid state for message3")
        _, X25519PrivateKey, _, _ = _load_crypto()
        private = X25519PrivateKey.generate()
        public = _x25519_pub(private)
        self._static = private
        encrypted_static = self._sym.encrypt_and_hash(public)
        self._sym.mix_key(_x25519_dh(private, self._remote_ephemeral))
        encrypted_payload = self._sym.encrypt_and_hash(payload)
        self._phase = 4
        return encrypted_static + encrypted_payload

    def split(self):
        if self._phase != 4:
            raise NoiseError("invalid state for split")
        send, recv = self._sym.split()
        self._phase = 5
        return _Transport(send, recv)


class _Responder:
    """Noise_XX responder for zero-network loopback unit tests."""

    def __init__(self):
        self._sym = _Symmetric()
        self._ephemeral = None
        self._static = None
        self._remote_ephemeral = b""
        self._phase = 0

    def start(self):
        self._sym.mix_hash(_EMPTY)
        self._phase = 1

    def read_message1(self, message):
        if self._phase != 1 or len(message) < 32:
            raise NoiseError("invalid message1")
        self._remote_ephemeral = message[:32]
        self._sym.mix_hash(self._remote_ephemeral)
        payload = self._sym.decrypt_and_hash(message[32:])
        self._phase = 2
        return payload

    def write_message2(self, payload=b""):
        if self._phase != 2:
            raise NoiseError("invalid state for message2")
        _, X25519PrivateKey, _, _ = _load_crypto()
        ephemeral = X25519PrivateKey.generate()
        static = X25519PrivateKey.generate()
        self._ephemeral = ephemeral
        self._static = static
        e_pub = _x25519_pub(ephemeral)
        s_pub = _x25519_pub(static)
        self._sym.mix_hash(e_pub)
        self._sym.mix_key(_x25519_dh(ephemeral, self._remote_ephemeral))
        encrypted_static = self._sym.encrypt_and_hash(s_pub)
        self._sym.mix_key(_x25519_dh(static, self._remote_ephemeral))
        encrypted_payload = self._sym.encrypt_and_hash(payload)
        self._phase = 3
        return e_pub + encrypted_static + encrypted_payload

    def read_message3(self, message):
        if self._phase != 3 or self._ephemeral is None or len(message) < 48:
            raise NoiseError("invalid message3")
        remote_static = self._sym.decrypt_and_hash(message[:48])
        self._sym.mix_key(_x25519_dh(self._ephemeral, remote_static))
        payload = self._sym.decrypt_and_hash(message[48:])
        self._phase = 4
        return payload

    def split(self):
        if self._phase != 4:
            raise NoiseError("invalid state for split")
        send, recv = self._sym.split()
        self._phase = 5
        return _Transport(recv, send)


def build_noise_url(base_url, *, vm_id, token, app_id=NOISE_APP_ID,
                    notary_token=None, app_version=None):
    parts = urllib.parse.urlsplit(base_url.strip())
    scheme = parts.scheme.lower()
    if scheme not in {"https", "wss"}:
        raise NoiseError("base_url must be https or wss")
    host = parts.hostname or ""
    if not host or parts.username or parts.password:
        raise NoiseError("invalid base_url host")
    path = parts.path or "/v1/noise"
    if path in {"", "/"}:
        path = "/v1/noise"
    port = ":%d" % parts.port if parts.port else ""
    q = [
        ("vm_id", vm_id),
        ("auth_token", token),
    ]
    if notary_token:
        q.append(("notary_token", notary_token))
    q.append(("app_id", app_id))
    if app_version:
        q.append(("app_version", str(app_version)))
    q.append(("request_id", str(uuid.uuid4())))
    qs = urllib.parse.urlencode(q, quote_via=urllib.parse.quote)
    return "wss://%s%s%s?%s" % (host, port, path, qs)


class _WsSocket:
    def __init__(self, raw):
        self._sock = raw
        self._buf = b""

    def send(self, payload):
        header = bytearray([0x82])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        mask = os.urandom(4)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self._sock.sendall(bytes(header) + mask + masked)

    def recv(self):
        chunks = []
        while True:
            opcode, fin, payload = self._read_frame()
            if opcode == 0x0:
                if not chunks:
                    raise NoiseError("unexpected continuation frame")
                chunks.append(payload)
                if fin:
                    return b"".join(chunks)
                continue
            if chunks:
                raise NoiseError("expected continuation frame")
            if opcode == 0x2:
                if fin:
                    return payload
                chunks.append(payload)
                continue
            if opcode == 0x9:
                self._send_control(0xA, payload)
                continue
            if opcode == 0x8:
                raise NoiseError("websocket closed")
            if opcode == 0x1:
                raise NoiseError("unexpected text frame")
            raise NoiseError("unsupported websocket opcode")

    def close(self):
        try:
            self._send_control(0x8, b"")
        except OSError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass

    def _send_control(self, opcode, payload):
        mask = os.urandom(4)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self._sock.sendall(bytes([0x80 | opcode, 0x80 | len(payload)]) + mask + masked)

    def _read_exact(self, count):
        while len(self._buf) < count:
            chunk = self._sock.recv(65536)
            if not chunk:
                raise NoiseError("websocket closed")
            self._buf += chunk
        out, self._buf = self._buf[:count], self._buf[count:]
        return out

    def _read_frame(self):
        first = self._read_exact(2)
        fin = bool(first[0] & 0x80)
        opcode = first[0] & 0x0F
        masked = bool(first[1] & 0x80)
        length = first[1] & 0x7F
        if length == 126:
            length = struct.unpack("!H", self._read_exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self._read_exact(8))[0]
        if length > _MAX_FRAME:
            raise NoiseError("websocket frame too large")
        mask = self._read_exact(4) if masked else b""
        payload = self._read_exact(length)
        if mask:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        return opcode, fin, payload


def parse_ws_upgrade_response(head_bytes):
    """Parse HTTP upgrade status line and headers without leaking URL/token."""
    lines = head_bytes.decode("latin1", "replace").split("\r\n")
    status_line = lines[0] if lines else ""
    m = re.match(r"HTTP/\d\.\d\s+(\d{3})", status_line)
    status = int(m.group(1)) if m else 0
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status, headers


def open_noise_socket(url, timeout=30.0):
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or ""
    port = parts.port or (443 if parts.scheme == "wss" else 80)
    raw = socket.create_connection((host, port), timeout=timeout)
    raw.settimeout(timeout)
    if parts.scheme == "wss":
        raw = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    target = parts.path or "/"
    if parts.query:
        target = "%s?%s" % (target, parts.query)
    host_header = host if not parts.port else "%s:%d" % (host, parts.port)
    request = (
        "GET %s HTTP/1.1\r\n"
        "Host: %s\r\n"
        "Origin: %s\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: %s\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "\r\n"
    ) % (target, host_header, BASE, key)
    raw.sendall(request.encode("ascii"))
    data = b""
    while b"\r\n\r\n" not in data:
        piece = raw.recv(4096)
        if not piece:
            raw.close()
            raise NoiseError("websocket closed during upgrade")
        data += piece
        if len(data) > 65536:
            raw.close()
            raise NoiseError("websocket upgrade response too large")
    head, _, rest = data.partition(b"\r\n\r\n")
    status, headers = parse_ws_upgrade_response(head)
    if status != 101:
        raw.close()
        res_status = headers.get("x-hatch-resolution-status")
        raise NoiseError(
            "websocket upgrade rejected (HTTP %d)" % status,
            status=status,
            resolution_status=res_status,
        )
    sock = _WsSocket(raw)
    sock._buf = rest
    return sock


class NoiseSession:
    def __init__(self, base_url=GATEWAY_BASE, *, vm_id, token,
                 app_id=NOISE_APP_ID, notary_token=None, timeout=30.0):
        self._url = build_noise_url(
            base_url, vm_id=vm_id, token=token, app_id=app_id,
            notary_token=notary_token)
        self._app_id = app_id
        self._timeout = timeout
        self._sock = None
        self._transport = None
        self._open_stream = None

    def __repr__(self):
        return "NoiseSession(hatch-gateway)"

    def call(self, service, verb, path, *, body=b"", accept_first=False):
        self._ensure()
        self._drain_open()
        headers = [
            ("x-request-id", str(uuid.uuid4())),
            ("x-app-id", self._app_id),
            ("Accept-Language", "en-US,en;q=0.9"),
        ]
        if body:
            headers.insert(0, ("Content-Type", "application/json"))
        frames = self._transport.encrypt_request(service, verb, path, headers, body)
        stream_id = self._transport._stream
        for frame in frames:
            self._sock.send(frame)
        collected = bytearray()
        status = 200
        while True:
            incoming = self._next_frame()
            if incoming.get("stream_id") != stream_id:
                continue
            if incoming["case"] == "reset":
                self._open_stream = None
                raise NoiseError("stream reset by gateway")
            if incoming["case"] == "request":
                raise NoiseError("unexpected server-initiated request")
            collected.extend(incoming.get("body") or b"")
            ended = bool(incoming.get("end_body"))
            if incoming["case"] == "response":
                status = int(incoming["status"] or 200)
            if ended:
                self._open_stream = None
                break
            if accept_first and incoming["case"] == "response":
                self._open_stream = stream_id
                break
        return status, bytes(collected)

    def _next_frame(self):
        while True:
            incoming = self._transport.decrypt(self._sock.recv())
            if incoming is not None:
                return incoming

    def _drain_open(self):
        open_id = self._open_stream
        if not open_id:
            return
        while True:
            incoming = self._next_frame()
            if incoming.get("stream_id") != open_id:
                continue
            if incoming.get("case") == "reset" or incoming.get("end_body"):
                self._open_stream = None
                return

    def close(self):
        self._open_stream = None
        if self._sock is not None:
            self._sock.close()
            self._sock = None

    def _ensure(self):
        if self._transport is not None:
            return
        sock = open_noise_socket(self._url, self._timeout)
        try:
            initiator = _Handshake()
            initiator.start()
            sock.send(initiator.write_message1())
            initiator.read_message2(sock.recv())
            sock.send(initiator.write_message3(b""))
            self._transport = initiator.split()
            self._sock = sock
        except Exception:
            sock.close()
            raise


# --- Gateway response mappers -----------------------------------------------
def _norm_text(text):
    return " ".join((text or "").split())


def _msg_role(value):
    text = str(value or "").lower()
    if text in {"user", "human"}:
        return "user"
    if text in {"assistant", "bot", "model"}:
        return "assistant"
    return None


def _event_role(value):
    text = str(value or "")
    if text.endswith(".user"):
        return "user"
    if text.endswith(".assistant"):
        return "assistant"
    return None


def _extract_text(value):
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        parts = []
        for item in value:
            if isinstance(item, dict):
                parts.append(str(item.get("text") or item.get("content") or ""))
            else:
                parts.append(str(item))
        return "".join(parts)
    if isinstance(value, dict):
        return str(value.get("text") or value.get("content") or "")
    return ""


def _event_text(row):
    for key in ("text", "display_text", "content", "body"):
        if row.get(key) is not None:
            txt = _extract_text(row.get(key))
            if txt:
                return txt
    payload = row.get("payload")
    if isinstance(payload, dict):
        for key in ("display_text", "text", "content", "body"):
            if payload.get(key) is not None:
                txt = _extract_text(payload.get(key))
                if txt:
                    return txt
    return ""


def _message_rows(data):
    if isinstance(data.get("chat_events"), list):
        return [r for r in data["chat_events"] if isinstance(r, dict)]
    if isinstance(data.get("messages"), list):
        return [r for r in data["messages"] if isinstance(r, dict)]
    by_id = data.get("messages_by_id") or data.get("messagesById")
    if isinstance(by_id, dict):
        order = data.get("message_ids") or data.get("messageIds") or list(by_id)
        return [by_id[k] for k in order if isinstance(k, str) and isinstance(by_id.get(k), dict)]
    for key in ("items", "history"):
        if isinstance(data.get(key), list):
            return [r for r in data[key] if isinstance(r, dict)]
    return []


def map_messages(data):
    out = []
    for row in _message_rows(data):
        role = _msg_role(row.get("role")) or _event_role(row.get("event_name"))
        if role is None:
            continue
        out.append({
            "role": role,
            "text": _event_text(row),
            "presentation": bool(row.get("presentation") or row.get("card")),
        })
    return out


def _fresh_start(prior, rows):
    if not prior:
        return 0
    for size in range(len(prior), 0, -1):
        tail = prior[-size:]
        starts = range(len(rows) - size + 1) if size == len(prior) else range(1)
        for start in starts:
            window = rows[start:start + size]
            if len(window) != size:
                continue
            ok = True
            for i, (old, new) in enumerate(zip(tail, window)):
                if old["role"] != new["role"]:
                    ok = False
                    break
                ot, nt = _norm_text(old["text"]), _norm_text(new["text"])
                if i == size - 1:
                    if not nt.startswith(ot):
                        ok = False
                        break
                elif nt != ot:
                    ok = False
                    break
            if ok:
                return start + size
    return None


def _new_reply(prior, rows, prompt):
    start = _fresh_start(prior, rows)
    if start is None:
        return None
    fresh = rows[start:]
    norm_prompt = _norm_text(prompt)
    user_idx = None
    for idx, msg in enumerate(fresh):
        if msg["role"] == "user" and _norm_text(msg["text"]) == norm_prompt:
            user_idx = idx
    tail = fresh[user_idx + 1:] if user_idx is not None else fresh
    assistants = [m for m in tail if m["role"] == "assistant" and _norm_text(m["text"])]
    if not assistants:
        return None
    text = "\n\n".join(m["text"] for m in assistants if m["text"].strip())
    is_card = any(m["presentation"] for m in assistants)
    return text, is_card, len(assistants)


def _chat_rows(data):
    rows = data.get("sessions") if isinstance(data.get("sessions"), list) else data.get("chats")
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


def _chat_id(row):
    for key in ("session_id", "id", "chat_id"):
        v = row.get(key)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return None


def _title(row):
    for key in ("title", "name", "display_name"):
        v = row.get(key)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return ""


def map_chats(data):
    rows = _chat_rows(data)
    primary = next((r for r in rows if r.get("is_primary") or r.get("kind") == "main"), None)
    ordered = ([primary] if primary is not None else []) + [r for r in rows if r is not primary]
    out = []
    for r in ordered:
        sid = _chat_id(r)
        kind = "main" if r is primary or r.get("kind") == "main" or r.get("is_primary") else "side"
        if r.get("is_thread") is True:
            kind = "side"
        entry = {"title": _title(r) or ("Main" if kind == "main" else "Side chat"), "kind": kind}
        if sid:
            entry["session_id"] = sid
        out.append(entry)
    return out


class MuseGateway:
    """High-level Muse Hatch gateway client over Noise_XX."""

    def __init__(self, session):
        self._session = session

    def close(self):
        self._session.close()

    def _call_json(self, service, verb, path, *, body=None, query=None,
                   accept_first=False):
        if query:
            path = "%s?%s" % (path, urllib.parse.urlencode(query))
        raw = b"" if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8")
        try:
            status, payload = self._session.call(
                service, verb, path, body=raw, accept_first=accept_first)
        except NoiseError as exc:
            if exc.resolution_status == "fail_ip_registry_not_found":
                raise ApiError(
                    "vm-sleeping",
                    "Muse VM is asleep (HTTP 502 fail_ip_registry_not_found); "
                    "run `muse-cli wake` and retry",
                    status=exc.status,
                    detail={"resolution_status": exc.resolution_status},
                ) from exc
            if exc.status in (401, 403):
                raise ApiError(
                    "auth-expired",
                    "gateway rejected handshake (HTTP %s); re-import cookies" % exc.status,
                    status=exc.status,
                ) from exc
            raise ApiError("network", "gateway error: %s" % exc,
                           status=exc.status) from exc
        except (TimeoutError, socket.timeout) as exc:
            raise ApiError("network", "gateway timeout (never resends)") from exc
        except OSError as exc:
            raise ApiError("network", "gateway socket error: %s" % exc) from exc

        if status in (401, 403):
            raise ApiError("auth-expired",
                           "gateway returned HTTP %d; re-import cookies" % status,
                           status=status)
        if status >= 400:
            raise ApiError(classify_http_error(status),
                           "gateway %s %s -> HTTP %d" % (verb, path, status),
                           status=status)
        if not payload:
            return {}
        try:
            parsed = json.loads(payload.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError):
            if path.split("?", 1)[0] == "/chat/stream":
                return {}
            raise ApiError("bad-arg", "gateway did not return JSON", status=status)
        if isinstance(parsed, dict) and parsed.get("ok") is False:
            raise ApiError("forbidden", "gateway rejected %s %s" % (verb, path),
                           detail=redact(parsed))
        if isinstance(parsed, dict) and parsed.get("ok") is True and isinstance(parsed.get("result"), dict):
            return parsed["result"]
        return parsed if isinstance(parsed, dict) else {"data": parsed}

    def health(self):
        return self._call_json(DAEMON, "GET", "/health")

    def pending(self):
        data = self._call_json(SENTINEL, "GET", "/approvals")
        raw = data.get("pending_approvals")
        if not isinstance(raw, list):
            raw = data.get("items") or data.get("approvals") or data.get("pending") or []
        return {"ok": True, "count": len(raw), "items": redact(raw)}

    def upcoming(self):
        data = self._call_json(DAEMON, "GET", "/tasks")
        raw = data.get("schedules") or data.get("tasks") or data.get("items") or []
        return {"ok": True, "count": len(raw), "items": redact(raw)}

    def activity(self, limit=30):
        data = self._call_json(
            DAEMON, "GET", "/activity",
            query={"limit": str(limit), "capabilities": "ACTIVITY_FEED_GOALS"})
        return {"ok": True, "data": redact(data)}

    def memory(self):
        offset = 0
        chunks = []
        limit = 1024 * 1024
        while offset < limit:
            size = min(262144, limit - offset)
            data = self._call_json(
                DAEMON, "POST", "/fs/read",
                body={"path": "MEMORY.md", "offset": offset, "len": size})
            raw = data.get("data_base64") if isinstance(data.get("data_base64"), str) else ""
            if raw:
                piece = base64.b64decode(raw, validate=False)
            else:
                txt = next((data[k] for k in ("text", "content", "memory", "markdown", "body")
                            if isinstance(data.get(k), str)), "")
                piece = txt.encode("utf-8")
            chunks.append(piece)
            got = data.get("len") if isinstance(data.get("len"), int) and data.get("len") >= 0 else len(piece)
            if got < size or not piece:
                break
            offset += got
        text = b"".join(chunks).decode("utf-8", "replace")
        return {"ok": True, "path": "MEMORY.md", "bytes": len(text.encode("utf-8")), "text": text}

    def chats(self, limit=None):
        if limit is not None and limit < 1:
            raise ApiError("bad-arg", "limit must be >= 1")
        data = self._call_json(DAEMON, "GET", "/api/session/list")
        chats = map_chats(data)
        total = len(chats)
        if limit is not None:
            chats = chats[:limit]
        return {"ok": True, "count": len(chats), "total": total,
                "limit": limit, "chats": chats}

    def chat_create(self, title=None):
        created = self._call_json(DAEMON, "POST", "/api/chats/start", body={})
        sid = _chat_id(created)
        if not sid:
            raise ApiError("bad-arg", "gateway did not return a new session_id")
        if title:
            self._call_json(DAEMON, "POST", "/session/rename",
                            body={"session_id": sid, "title": title})
        return {"ok": True, "created": sid, "title": title or ""}

    def chat_rename(self, session_id, title):
        self._call_json(DAEMON, "POST", "/session/rename",
                        body={"session_id": session_id, "title": title})
        return {"ok": True, "session_id": session_id, "title": title}

    def chat_delete(self, session_id, yes=False):
        if not yes:
            raise ApiError("needs-yes", "deleting chat %s requires --yes" % session_id)
        data = self._call_json(DAEMON, "GET", "/api/session/list")
        rows = _chat_rows(data)
        primary = next((r for r in rows if r.get("is_primary") or r.get("kind") == "main"), None)
        if session_id == "main" or (primary is not None and _chat_id(primary) == session_id):
            raise ApiError("forbidden", "refusing to delete the primary chat")
        known = {_chat_id(r) for r in rows} - {None}
        if session_id not in known:
            raise ApiError("not-found", "chat not found: %s" % session_id)
        self._call_json(DAEMON, "POST", "/session/delete",
                        body={"method": "/api/session/delete", "session_id": session_id})
        return {"ok": True, "deleted": session_id}

    def messages(self, limit=20, session_id=None):
        q = {"limit": str(min(max(1, limit), 100)), "transcript_mode": "messages"}
        if session_id and session_id != "main":
            q["session_id"] = session_id
        data = self._call_json(DAEMON, "GET", "/chat/history", query=q)
        msgs = map_messages(data)
        return {"ok": True, "count": len(msgs), "messages": msgs}

    def session_status(self, session_id=None):
        """Turn status for a chat: "running" while its agent turn is in
        flight, "completed" after (live-verified 2026-12-26). Returns None
        when the status route is unavailable, so callers can fall back to
        reply-stability settling. Health active_turn_count does NOT reflect
        side-chat turns and must not be used for this."""
        sid = session_id
        if sid in (None, "", "main"):
            try:
                rows = _chat_rows(self._call_json(DAEMON, "GET", "/api/session/list"))
            except ApiError:
                return None
            primary = next((r for r in rows
                            if r.get("is_primary") or r.get("kind") == "main"), None)
            sid = _chat_id(primary) if primary is not None else None
            if not sid:
                return None
        try:
            data = self._call_json(DAEMON, "GET", "/api/session/list/" + sid)
        except ApiError:
            return None
        status = data.get("status") if isinstance(data, dict) else None
        return status if isinstance(status, str) and status else None

    def chat_send(self, prompt, session_id=None, wait=True, timeout=120,
                  sleep=None, settle_seconds=8.0, clock=None):
        """Send a prompt and wait for the SETTLED reply.

        Interim commentary is persisted as an assistant message while a
        tool-using turn is still running, so returning on first assistant
        text (the old behaviour) yields the interim, not the final reply.
        Settled = a candidate reply exists AND the chat's session status
        has left "running". When the status route is unavailable, settled
        = candidate text unchanged for settle_seconds. settle_seconds=0
        restores legacy first-text return. On timeout with a candidate
        already present, returns it with settled=False instead of raising;
        never resends."""
        sleep_fn = sleep or time.sleep
        now_fn = clock or time.monotonic
        sid = None if session_id in (None, "", "main") else session_id
        started = now_fn()
        prior = []
        if wait:
            prior = self.messages(limit=_SNAPSHOT_WINDOW, session_id=sid)["messages"]
        body = {
            "items": [{"type": "text", "text": prompt}],
            "node_id": _GATEWAY_NODE,
            "capabilities": _GATEWAY_CAPS,
        }
        if sid:
            body["session_id"] = sid
        self._call_json(DAEMON, "POST", "/chat/stream", body=body, accept_first=True)
        out = {
            "ok": True,
            "attempted": True,
            "sent": True,
            "prompt": prompt,
            "session_id": sid or "main",
        }
        if not wait:
            return out
        gap = 0.25
        candidate = None        # (reply, is_card, assistant_count)
        candidate_since = None  # clock time candidate text last changed
        last_status = None
        while now_fn() - started < timeout:
            rows = self.messages(limit=_POLL_WINDOW, session_id=sid)["messages"]
            ready = _new_reply(prior, rows, prompt)
            if ready:
                if candidate is None or ready[0] != candidate[0]:
                    candidate_since = now_fn()
                candidate = ready
                if settle_seconds <= 0:
                    last_status = self.session_status(sid)
                    break
                last_status = self.session_status(sid)
                if last_status is not None and last_status != "running":
                    break
                if last_status is None and \
                        now_fn() - candidate_since >= settle_seconds:
                    break
            remaining = timeout - (now_fn() - started)
            if remaining <= 0:
                break
            sleep_fn(min(gap, remaining))
            gap = min(gap * 2, 2.0)
        if candidate is not None:
            reply, is_card, n_assistant = candidate
            out["reply"] = reply
            out["presentation"] = is_card
            out["assistant_messages"] = n_assistant
            out["status"] = last_status
            out["settled"] = bool(
                settle_seconds <= 0
                or (last_status is not None and last_status != "running")
                or (last_status is None and candidate_since is not None
                    and now_fn() - candidate_since >= settle_seconds))
            out["elapsed_ms"] = int((now_fn() - started) * 1000)
            return out
        raise ApiError("network", "reply wait timed out (message was sent; not resent)",
                       detail={"attempted": True, "sent": True})

    def fs_list(self, path="."):
        return self._call_json(DAEMON, "POST", "/fs/list", body={"path": path or "."})

    def fs_stat(self, path):
        return self._call_json(DAEMON, "POST", "/fs/stat", body={"path": path})

    def fs_mkdir(self, path, recursive=True):
        return self._call_json(DAEMON, "POST", "/fs/mkdir",
                               body={"path": path, "recursive": bool(recursive)})

    def _fs_read_bytes(self, remote_path):
        offset = 0
        chunks = []
        while True:
            res = self._call_json(
                DAEMON, "POST", "/fs/read",
                body={"path": remote_path, "offset": offset, "len": 262144})
            b64 = res.get("data_base64") if isinstance(res.get("data_base64"), str) else ""
            if b64:
                piece = base64.b64decode(b64, validate=False)
            else:
                txt = next((res[k] for k in ("text", "content", "body")
                            if isinstance(res.get(k), str)), "")
                piece = txt.encode("utf-8")
            chunks.append(piece)
            got = res.get("len") if isinstance(res.get("len"), int) and res.get("len") >= 0 else len(piece)
            if got < 262144 or not piece:
                break
            offset += got
        return b"".join(chunks)

    def fs_upload(self, local_path, remote_path, overwrite=True, append=False):
        data = Path(local_path).read_bytes()
        b64 = base64.b64encode(data).decode("ascii")
        res = self._call_json(
            DAEMON, "POST", "/fs/write",
            body={
                "path": remote_path,
                "data_base64": b64,
                "overwrite": bool(overwrite),
                "append": bool(append),
                "create_parent": True,
            },
        )
        out = {
            "ok": True,
            "path": res.get("path", remote_path),
            "append": bool(append),
            "bytes_written": res.get("bytes_written", len(data)),
            "chunk_sha256": hashlib.sha256(data).hexdigest(),
        }
        if append:
            # sha256 must describe the resulting file, not just the chunk;
            # read it back. A read-back failure does not fail the upload.
            try:
                whole = self._fs_read_bytes(remote_path)
                out["bytes"] = len(whole)
                out["sha256"] = hashlib.sha256(whole).hexdigest()
            except ApiError as e:
                out["bytes"] = None
                out["sha256"] = None
                out["sha256_error"] = e.code
        else:
            out["bytes"] = len(data)
            out["sha256"] = out["chunk_sha256"]
        return out

    def fs_download(self, remote_path, local_path, raw=False):
        if raw:
            status, data = self._session.call(
                DAEMON, "GET", "/fs/raw/" + remote_path.lstrip("/"), body=b"")
            if status >= 400:
                raise ApiError(classify_http_error(status),
                               "gateway GET /fs/raw -> HTTP %d" % status,
                               status=status)
        else:
            data = self._fs_read_bytes(remote_path)
        out = Path(local_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)
        return {
            "ok": True,
            "remote": remote_path,
            "local": str(out),
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }

    def fs_rename(self, source, destination, overwrite=True):
        return self._call_json(
            DAEMON, "POST", "/fs/rename",
            body={
                "source": source,
                "destination": destination,
                "overwrite": bool(overwrite),
                "create_parent": True,
            },
        )

    def fs_delete(self, path, recursive=False, yes=False):
        if not yes:
            raise ApiError("needs-yes", "deleting %s requires --yes" % path)
        return self._call_json(
            DAEMON, "POST", "/fs/delete",
            body={"path": path, "recursive": bool(recursive)})

    def fs_library(self, preset="recents"):
        if preset not in ("recents", "artifacts", "media"):
            raise ApiError("bad-arg", "preset must be recents, artifacts, or media")
        return self._call_json(DAEMON, "POST", "/fs/library", body={"preset": preset})

    def fs_search(self, contains):
        return self._call_json(DAEMON, "POST", "/fs/search",
                               body={"name": {"contains": contains}})

    def chat_search(self, query, limit=20):
        return self._call_json(DAEMON, "GET", "/chat/search",
                               query={"query": query, "limit": str(limit)})

    def memory_search(self, query, limit=10):
        return self._call_json(DAEMON, "POST", "/memory/search",
                               body={"query": query, "limit": int(limit)})

    def goals(self):
        return self._call_json(DAEMON, "GET", "/goals")

    def task_runs(self):
        return self._call_json(DAEMON, "GET", "/tasks/runs")

    def raw_call(self, service, method, path, query=None, body=None, yes=False):
        if service not in _SERVICE:
            raise ApiError("bad-arg", "service must be one of: %s" % ", ".join(sorted(_SERVICE)))
        m = method.upper()
        if m in ("DELETE", "PUT", "PATCH") and not yes:
            raise ApiError("needs-yes", "%s %s on %s is destructive; pass --yes" % (m, path, service))
        data = self._call_json(service, m, path, body=body, query=query)
        return {"ok": True, "service": service, "method": m, "path": path, "data": redact(data)}


# --- HTTP client ------------------------------------------------------------
class MuseWebAPI:
    def __init__(self, auth=None, opener=None, base=BASE, cookies_file=None):
        self.auth = auth if auth is not None else load_auth(cookies_file)
        self.cookies = self.auth.get("cookies", {})
        self._opener = opener or urllib.request.urlopen
        self.base = base.rstrip("/")

    def _headers(self, extra=None):
        h = {
            "User-Agent": UA,
            "Accept": "*/*",
            "Origin": self.base,
            "Referer": self.base + "/",
            **BROWSER_HEADERS,
        }
        if self.cookies:
            h["Cookie"] = "; ".join("%s=%s" % kv for kv in self.cookies.items())
        if extra:
            h.update(extra)
        return h

    def request(self, method, path, body=None, query=None, headers=None,
                timeout=30):
        url = path if path.startswith("http") else self.base + path
        if query:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(query)
        data = None
        hdrs = self._headers(headers)
        if body is not None:
            data = body if isinstance(body, (bytes, str)) else json.dumps(body)
            if isinstance(data, str):
                data = data.encode()
            hdrs.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        last = None
        for attempt in (0, 1):
            try:
                with self._opener(req, timeout=timeout) as r:
                    text = r.read().decode("utf-8", "replace")
                    return r.status, r.geturl(), text, r.headers
            except urllib.error.HTTPError as e:
                text = e.read().decode("utf-8", "replace")
                raise ApiError(
                    classify_http_error(e.code, text),
                    "%s %s -> HTTP %s" % (method, path, e.code),
                    status=e.code,
                    detail={"wall": classify_wall(e.code, text),
                            "body": redact(text[:500])},
                )
            except (urllib.error.URLError, OSError) as e:
                last = e
                msg = str(getattr(e, "reason", e))
                if "403" in msg and ("tunnel" in msg.lower() or "proxy" in msg.lower()):
                    raise ApiError(
                        "egress-blocked",
                        "egress proxy refuses muse.ai (403 CONNECT). Muse's "
                        "own VM/browser policy-block this host; run muse-cli "
                        "from another machine/VM.",
                        detail=msg,
                    )
                if attempt == 0:
                    time.sleep(0.5)
                    continue
        raise ApiError("network", "network error: %s" % last)

    def request_json(self, method, path, **kw):
        status, final, text, _ = self.request(method, path, **kw)
        try:
            return status, json.loads(text)
        except Exception:
            raise ApiError(
                "bad-arg",
                "%s %s did not return JSON (HTTP %s)" % (method, path, status),
                status=status,
                detail=text[:300],
            )

    def consent(self):
        _, data = self.request_json("GET", "/api/consent/status")
        return redact(data)

    def session(self, live=False):
        path = "/api/session?vm_state=live" if live else "/api/session"
        _, data = self.request_json("GET", path)
        return data

    def session_summary(self, live=False):
        data = self.session(live=live)
        keys = sorted(data.keys()) if isinstance(data, dict) else []
        return {"ok": True, "live": live, "keys": keys, "session": redact(data)}

    def gateway_token(self, sess=None):
        """POST /api/hatch/token -> {token, notary_token} (lengths only in CLI)."""
        sess = sess or self.session()
        host = re.sub(r"^wss://", "", sess.get("endpoint_url") or "").rstrip("/")
        _, data = self.request_json(
            "POST", "/api/hatch/token",
            body={"vmAddress": host, "vmName": sess.get("vm_name")},
        )
        return data

    def wake(self, sess=None):
        sess = sess or self.session()
        _, data = self.request_json(
            "POST", "/api/hatch/vm/wake",
            body={"vm_id": sess.get("vm_id"), "retry_count": 0,
                  "wake_trigger": "muse_cli"},
        )
        return data

    def open_gateway(self, timeout=30.0, gateway_base=GATEWAY_BASE):
        if not self.cookies:
            raise ApiError("no-auth", "no cookies imported; run --import-cookies")
        sess = self.session()
        vm_id = sess.get("vm_id")
        if not vm_id:
            raise ApiError("bad-arg", "session missing vm_id")
        tok = self.gateway_token(sess=sess)
        token = tok.get("token")
        if not token:
            raise ApiError("auth-expired", "token endpoint did not return token")
        ns = NoiseSession(
            gateway_base,
            vm_id=vm_id,
            token=token,
            app_id=NOISE_APP_ID,
            notary_token=tok.get("notary_token"),
            timeout=timeout,
        )
        return MuseGateway(ns)

    def landing(self):
        status, final, text, _ = self.request("GET", "/")
        return status, final, text

    def map_surface(self):
        status, final, html = self.landing()
        signed_in_hint = "Log in or create an account" not in html
        chunks = sorted(set(re.findall(r"/_next/static/[^\"']+\.js", html)))
        apis, hosts, transports = {}, {}, {}
        for c in chunks:
            try:
                _, _, js, _ = self.request("GET", c)
            except ApiError:
                continue
            for a in re.findall(r"[\"'`](/api/[A-Za-z0-9/_.\-\[\]]+)", js):
                apis[a] = apis.get(a, 0) + 1
            for a in re.findall(r"`(/api/[^`]{0,100})`", js):
                apis[a] = apis.get(a, 0) + 1
            for h in re.findall(r"https?://([a-z0-9.-]+\.[a-z]{2,})", js):
                hosts[h] = hosts.get(h, 0) + 1
            for t in ("WebSocket", "EventSource", "text/event-stream",
                      "application/x-ndjson", "wss://"):
                n = js.count(t)
                if n:
                    transports[t] = transports.get(t, 0) + n
        return {
            "ok": True,
            "status": status,
            "final_url": final,
            "signed_in_hint": signed_in_hint,
            "has_cookies": bool(self.cookies),
            "cookie_names": sorted(self.cookies),
            "chunks": len(chunks),
            "api_paths": dict(sorted(apis.items())),
            "hosts": dict(sorted(hosts.items(), key=lambda kv: -kv[1])[:40]),
            "transport_hints": transports,
        }


# --- catalog ----------------------------------------------------------------
def catalog_path():
    env = os.environ.get("MUSE_CATALOG")
    return Path(env) if env else HERE / "catalog.json"


def load_catalog():
    p = catalog_path()
    if not p.exists():
        raise ApiError("no-catalog", "catalog not found: %s" % p)
    return json.loads(p.read_text())


def find_operation(catalog, fragment, method=None):
    ops = catalog.get("operations", [])
    frag = fragment.strip()
    exact = [o for o in ops if o["path"] == frag
             and (not method or o["method"] == method)]
    if len(exact) == 1:
        return exact[0]
    hits = [o for o in ops if frag in o["path"]
            and (not method or o["method"] == method)]
    if len(hits) == 1:
        return hits[0]
    if not hits:
        raise ApiError("unknown-action", "no operation matches %r" % frag)
    raise ApiError("ambiguous", "%r matches %d operations" % (frag, len(hits)),
                   detail=["%s %s" % (o["method"], o["path"]) for o in hits[:20]])


def is_destructive(op):
    if op.get("classification") == "DESTRUCTIVE":
        return True
    if op["method"] in ("DELETE", "PUT", "PATCH"):
        return True
    return bool(re.search(r"(delete|remove|revoke|archive|logout|reset|"
                          r"terminate|disconnect)", op["path"], re.I))


def build_path(op, params):
    path = op["path"]
    for name in re.findall(r"\{([A-Za-z0-9_]+)\}", path):
        if name not in params:
            raise ApiError("missing-param", "missing --param %s=..." % name)
        path = path.replace("{%s}" % name,
                            urllib.parse.quote(str(params[name]), safe=""))
    return path


def call_entry(client, op, params=None, query=None, body=None, yes=False):
    if is_destructive(op) and not yes:
        raise ApiError("needs-yes",
                       "%s %s is destructive; pass --yes"
                       % (op["method"], op["path"]))
    path = build_path(op, params or {})
    status, final, text, _ = client.request(op["method"], path, body=body,
                                            query=query)
    try:
        data = json.loads(text)
    except Exception:
        data = text[:4000]
    return {
        "ok": True,
        "method": op["method"],
        "path": path,
        "status": status,
        "final_url": final,
        "data": redact(data),
    }


def to_openapi(catalog):
    paths = {}
    for op in catalog.get("operations", []):
        paths.setdefault(op["path"], {})[op["method"].lower()] = {
            "summary": op.get("summary", ""),
            "x-classification": op.get("classification", ""),
            "responses": {"200": {"description": "ok"}},
        }
    return {
        "openapi": "3.1.0",
        "info": {"title": "muse.ai web API (reverse-engineered)",
                 "version": catalog.get("mapped", "unknown")},
        "servers": [{"url": BASE}],
        "paths": paths,
    }


def backend_op(catalog, kinds, method=None):
    for op in catalog.get("operations", []):
        if method and op["method"] != method:
            continue
        low = (op["path"] + " " + op.get("name", "")).lower()
        if any(k in low for k in kinds) and \
                op.get("classification") in ("AUTH", "GREEN-guest", "NOISE"):
            return op
    return None


# --- CLI --------------------------------------------------------------------
def emit(obj):
    text = json.dumps(obj, ensure_ascii=False)
    try:
        sys.stdout.write(text + "\n")
        sys.stdout.flush()
    except BrokenPipeError:
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except OSError:
            pass


def parse_kv(items):
    out = {}
    for it in items or []:
        if "=" not in it:
            raise ApiError("bad-arg", "expected k=v, got %r" % it)
        k, v = it.split("=", 1)
        out[k] = v
    return out


def parse_body(raw):
    if raw is None:
        return None
    if raw.startswith("@"):
        raw = Path(raw[1:]).read_text()
    try:
        return json.loads(raw)
    except Exception:
        return raw


def summarize_health(data):
    comps = {}
    for c in data.get("components") or []:
        if isinstance(c, dict) and c.get("name"):
            comps[c["name"]] = c.get("healthy")
    build = data.get("build") if isinstance(data.get("build"), dict) else {}
    return {
        "all_healthy": data.get("all_healthy"),
        "active_turn_count": data.get("active_turn_count"),
        "active_subagent_count": data.get("active_subagent_count"),
        "active_scheduled_run_count": data.get("active_scheduled_run_count"),
        "build_version": build.get("version"),
        "build_sha": build.get("git_sha"),
        "build_time": build.get("build_time"),
        "component_count": len(comps),
        "components": comps,
    }


def doctor(client):
    out = {
        "ok": True,
        "base": client.base,
        "gateway_base": GATEWAY_BASE,
        "state_dir": str(state_dir()),
        "auth_source": client.auth.get("source"),
        "cookie_names": sorted(client.cookies),
        "has_cookies": bool(client.cookies),
        "has_session_cookie": SESSION_COOKIE in client.cookies,
    }
    try:
        out["consent"] = client.consent()
        out["guest"] = "GREEN"
    except ApiError as e:
        out["guest"] = e.code
        out["guest_err"] = e.msg
    try:
        s = client.session_summary()
        out["authenticated"] = True
        out["session_keys"] = s["keys"]
    except ApiError as e:
        out["authenticated"] = False
        out["session_err"] = e.code
        out["wall"] = (e.detail or {}).get("wall") if isinstance(e.detail, dict) else None
    if not out["has_cookies"]:
        out["hint"] = ("no cookies: extract via WebAPI Chat (Muse provider) "
                       "then muse-cli --import-cookies JARFILE")
    elif not out["authenticated"]:
        out["hint"] = ("cookies present but session rejected: re-extract, "
                       "or run from a non-blocked network (see egress)")
    else:
        out["hint"] = ("authenticated: run `muse-cli health` (or `muse-cli wake` "
                       "if VM sleeps) for Noise_XX gateway commands")
    return out


def doctor_exit(out):
    """Doctor exit code: 0 only when authenticated. Egress/no-auth/session
    failures map onto the shared taxonomy so scripts can branch on $?."""
    if out.get("authenticated"):
        return 0
    if out.get("guest") == "egress-blocked":
        return EXIT["egress-blocked"]
    if not out.get("has_cookies"):
        return EXIT["no-auth"]
    return EXIT.get(out.get("session_err"), EXIT["auth-expired"])


class _JsonArgumentParser(argparse.ArgumentParser):
    """Argparse errors as one JSON object on stdout (exit 19), keeping the
    stdout-always-JSON contract. --help still prints help and exits 0."""

    def error(self, message):
        emit({"ok": False, "error": "bad-arg", "msg": message,
              "status": None, "detail": None})
        raise SystemExit(EXIT["bad-arg"])


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "--import-cookies":
        argv[0] = "import-cookies"
    ap = _JsonArgumentParser(prog="muse-cli")
    ap.add_argument("--cookies-file")
    ap.add_argument("--json", action="store_true", help="no-op; always JSON")
    ap.add_argument("--raw", action="store_true", help="zero stderr")
    sub = ap.add_subparsers(dest="cmd", parser_class=_JsonArgumentParser)

    p = sub.add_parser("import-cookies")
    p.add_argument("jarfile")
    p.add_argument("--delete-source", action="store_true")
    sub.add_parser("doctor")
    p = sub.add_parser("session")
    p.add_argument("--live", action="store_true")
    sub.add_parser("me")
    sub.add_parser("consent")
    sub.add_parser("token")
    sub.add_parser("wake")
    p = sub.add_parser("health")
    p.add_argument("--full", action="store_true")
    sub.add_parser("pending")
    sub.add_parser("upcoming")
    p = sub.add_parser("activity")
    p.add_argument("--limit", type=int, default=30)
    sub.add_parser("memory")
    sub.add_parser("goals")
    sub.add_parser("task-runs")
    p = sub.add_parser("search")
    p.add_argument("query")
    p.add_argument("--limit", type=int, default=20)
    p = sub.add_parser("memory-search")
    p.add_argument("query")
    p.add_argument("--limit", type=int, default=10)
    p = sub.add_parser("ls")
    p.add_argument("path", nargs="?", default=".")
    p = sub.add_parser("stat")
    p.add_argument("path")
    p = sub.add_parser("mkdir")
    p.add_argument("path")
    p = sub.add_parser("upload")
    p.add_argument("local")
    p.add_argument("remote")
    p.add_argument("--append", action="store_true")
    p.add_argument("--no-overwrite", action="store_true")
    p = sub.add_parser("download")
    p.add_argument("remote")
    p.add_argument("local")
    p.add_argument("--raw", action="store_true")
    p = sub.add_parser("mv")
    p.add_argument("source")
    p.add_argument("destination")
    p = sub.add_parser("rm")
    p.add_argument("path")
    p.add_argument("--recursive", action="store_true")
    p.add_argument("--yes", action="store_true")
    p = sub.add_parser("library")
    p.add_argument("--preset", default="recents", choices=["recents", "artifacts", "media"])
    p = sub.add_parser("fs-search")
    p.add_argument("contains")
    p = sub.add_parser("map")
    p.add_argument("--out")
    p = sub.add_parser("list")
    p.add_argument("--limit", type=int, default=20)
    p = sub.add_parser("read")
    p.add_argument("cid")
    p.add_argument("--limit", type=int, default=20)
    p = sub.add_parser("chat")
    p.add_argument("prompt", nargs="?")
    p.add_argument("-p", "--prompt-opt", dest="prompt_opt")
    p.add_argument("--cid")
    p.add_argument("--no-wait", action="store_true")
    p.add_argument("-o", "--out")
    p.add_argument("-t", "--timeout", type=int, default=120)
    p.add_argument("--settle-seconds", type=float, default=8.0,
                   help="reply-stability fallback when session status is "
                        "unavailable; 0 = legacy first-text return")
    p = sub.add_parser("chats")
    p.add_argument("--create")
    p.add_argument("--rename", nargs=2, metavar=("ID", "TITLE"))
    p.add_argument("--delete")
    p.add_argument("--yes", action="store_true")
    p.add_argument("--limit", type=int)
    p = sub.add_parser("gateway-call")
    p.add_argument("service", choices=sorted(_SERVICE))
    p.add_argument("method")
    p.add_argument("path")
    p.add_argument("--query", action="append")
    p.add_argument("--body")
    p.add_argument("--yes", action="store_true")
    p = sub.add_parser("actions")
    p.add_argument("--search")
    p.add_argument("--method")
    p.add_argument("--class", dest="cls")
    for name in ("call", "call-path"):
        p = sub.add_parser(name)
        if name == "call-path":
            p.add_argument("method")
        p.add_argument("path")
        p.add_argument("--param", action="append")
        p.add_argument("--query", action="append")
        p.add_argument("--body")
        p.add_argument("--yes", action="store_true")
    p = sub.add_parser("openapi")
    p.add_argument("-o", "--out")

    args = ap.parse_args(argv)
    if not args.cmd:
        emit({"ok": False, "error": "bad-arg",
              "msg": "no command given (see --help)",
              "status": None, "detail": None})
        return EXIT["bad-arg"]
    try:
        if args.cmd == "import-cookies":
            src = Path(args.jarfile)
            if not src.exists():
                raise ApiError("no-auth", "jar file not found: %s" % src)
            cookies = parse_cookie_jar(src.read_text())
            if not cookies:
                raise ApiError("no-auth", "no cookies parsed from %s" % src)
            f = save_auth(cookies)
            if args.delete_source:
                src.unlink()
            emit({
                "ok": True,
                "imported": len(cookies),
                "cookie_names": sorted(cookies),
                "stored": str(f),
                "mode": "600",
                "next": "muse-cli doctor && muse-cli health",
            })
            return 0

        client = MuseWebAPI(cookies_file=args.cookies_file)

        if args.cmd == "doctor":
            out = doctor(client)
            out["ok"] = bool(out.get("authenticated"))
            emit(out)
            return doctor_exit(out)
        if args.cmd == "token":
            if not client.cookies:
                raise ApiError("no-auth", "no cookies imported")
            data = client.gateway_token()
            emit({
                "ok": True,
                "keys": sorted(data),
                "lengths": {k: len(v) for k, v in data.items() if isinstance(v, str)},
            })
            return 0
        if args.cmd == "wake":
            if not client.cookies:
                raise ApiError("no-auth", "no cookies imported")
            emit({"ok": True, "wake": redact(client.wake())})
            return 0
        if args.cmd == "consent":
            emit({"ok": True, "consent": client.consent()})
            return 0
        if args.cmd in ("session", "me"):
            if not client.cookies:
                raise ApiError("no-auth", "no cookies imported; run --import-cookies")
            emit(client.session_summary(live=getattr(args, "live", False)))
            return 0
        if args.cmd == "map":
            result = client.map_surface()
            if args.out:
                Path(args.out).write_text(json.dumps(result, indent=2))
                result = dict(result, written=args.out)
            emit(result)
            return 0
        if args.cmd == "actions":
            cat = load_catalog()
            ops = cat.get("operations", [])
            if args.search:
                ops = [o for o in ops if args.search in o["path"] or args.search in o.get("name", "")]
            if args.method:
                ops = [o for o in ops if o["method"] == args.method]
            if args.cls:
                ops = [o for o in ops if o.get("classification") == args.cls]
            emit({"ok": True, "count": len(ops), "operations": ops})
            return 0
        if args.cmd == "openapi":
            spec = to_openapi(load_catalog())
            if args.out:
                Path(args.out).write_text(json.dumps(spec, indent=2))
                emit({"ok": True, "written": args.out, "paths": len(spec["paths"])})
            else:
                emit(spec)
            return 0
        if args.cmd in ("call", "call-path"):
            body = parse_body(args.body)
            query = parse_kv(args.query) or None
            if args.cmd == "call":
                op = find_operation(load_catalog(), args.path)
                emit(call_entry(client, op, parse_kv(args.param), query,
                                body, yes=args.yes))
            else:
                op = {"method": args.method.upper(), "path": args.path,
                      "classification": "AUTH"}
                emit(call_entry(client, op, parse_kv(args.param), query,
                                body, yes=args.yes))
            return 0

        # Noise_XX gateway commands
        if args.cmd in ("health", "pending", "upcoming", "activity", "memory",
                        "goals", "task-runs", "search", "memory-search",
                        "ls", "stat", "mkdir", "upload", "download", "mv", "rm",
                        "library", "fs-search",
                        "list", "read", "chat", "chats", "gateway-call"):
            if not client.cookies:
                raise ApiError("no-auth", "no cookies imported; run --import-cookies")
            if args.cmd == "chat":
                prompt = args.prompt_opt or args.prompt
                if not prompt and not sys.stdin.isatty():
                    prompt = sys.stdin.read().strip()
                if not prompt:
                    raise ApiError("bad-arg", "chat needs a prompt")
            gw = client.open_gateway(timeout=float(getattr(args, "timeout", 30) or 30))
            try:
                if args.cmd == "health":
                    h = redact(gw.health())
                    emit({"ok": True, "health": h if args.full else summarize_health(h)})
                elif args.cmd == "pending":
                    emit(gw.pending())
                elif args.cmd == "upcoming":
                    emit(gw.upcoming())
                elif args.cmd == "activity":
                    emit(gw.activity(limit=args.limit))
                elif args.cmd == "memory":
                    emit(gw.memory())
                elif args.cmd == "goals":
                    emit({"ok": True, "data": redact(gw.goals())})
                elif args.cmd == "task-runs":
                    emit({"ok": True, "data": redact(gw.task_runs())})
                elif args.cmd == "search":
                    emit({"ok": True, "data": redact(gw.chat_search(args.query, limit=args.limit))})
                elif args.cmd == "memory-search":
                    emit({"ok": True, "data": redact(gw.memory_search(args.query, limit=args.limit))})
                elif args.cmd == "ls":
                    emit({"ok": True, "data": gw.fs_list(args.path)})
                elif args.cmd == "stat":
                    emit({"ok": True, "data": gw.fs_stat(args.path)})
                elif args.cmd == "mkdir":
                    emit({"ok": True, "data": gw.fs_mkdir(args.path)})
                elif args.cmd == "upload":
                    emit(gw.fs_upload(args.local, args.remote,
                                      overwrite=not args.no_overwrite,
                                      append=args.append))
                elif args.cmd == "download":
                    emit(gw.fs_download(args.remote, args.local, raw=args.raw))
                elif args.cmd == "mv":
                    emit({"ok": True, "data": gw.fs_rename(args.source, args.destination)})
                elif args.cmd == "rm":
                    emit({"ok": True, "data": gw.fs_delete(args.path, recursive=args.recursive, yes=args.yes)})
                elif args.cmd == "library":
                    emit({"ok": True, "data": redact(gw.fs_library(args.preset))})
                elif args.cmd == "fs-search":
                    emit({"ok": True, "data": redact(gw.fs_search(args.contains))})
                elif args.cmd == "list":
                    emit(gw.chats(limit=args.limit))
                elif args.cmd == "read":
                    emit(gw.messages(limit=args.limit, session_id=args.cid))
                elif args.cmd == "chats":
                    if args.create:
                        emit(gw.chat_create(title=args.create))
                    elif args.rename:
                        emit(gw.chat_rename(args.rename[0], args.rename[1]))
                    elif args.delete:
                        emit(gw.chat_delete(args.delete, yes=args.yes))
                    else:
                        emit(gw.chats(limit=getattr(args, "limit", None)))
                elif args.cmd == "chat":
                    res = gw.chat_send(
                        prompt,
                        session_id=args.cid,
                        wait=not args.no_wait,
                        timeout=args.timeout,
                        settle_seconds=args.settle_seconds,
                    )
                    if args.out:
                        Path(args.out).write_text(json.dumps(res, indent=2))
                        emit({"ok": True, "f": args.out,
                              "s": Path(args.out).stat().st_size,
                              "cid": res.get("session_id"),
                              "settled": res.get("settled"),
                              "status": res.get("status")})
                    else:
                        emit(res)
                elif args.cmd == "gateway-call":
                    emit(gw.raw_call(
                        args.service,
                        args.method,
                        args.path,
                        query=parse_kv(args.query) or None,
                        body=parse_body(args.body),
                        yes=args.yes,
                    ))
            finally:
                gw.close()
            return 0

        raise ApiError("bad-arg", "unknown command %r" % args.cmd)
    except ApiError as e:
        emit({"ok": False, "error": e.code, "msg": e.msg,
              "status": e.status, "detail": e.detail})
        return e.exit_code


if __name__ == "__main__":
    sys.exit(main())
