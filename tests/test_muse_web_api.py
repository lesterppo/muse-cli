import base64
import io
import json
import os
import re
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import muse_web_api as m


class FakeResp:
    def __init__(self, body, status=200, url="https://muse.ai/"):
        self._b = body.encode() if isinstance(body, str) else body
        self.status, self._url, self.headers = status, url, {}

    def read(self):
        return self._b

    def geturl(self):
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def http_error(code, body):
    return urllib.error.HTTPError("https://muse.ai/x", code, "e", {},
                                  io.BytesIO(body.encode()))


class FakeNoiseSession:
    def __init__(self, handler):
        self.handler = handler
        self.calls = []
        self.closed = False

    def call(self, service, verb, path, *, body=b"", accept_first=False):
        self.calls.append((service, verb, path, body, accept_first))
        return self.handler(service, verb, path, body, accept_first)

    def close(self):
        self.closed = True


class TestCookies(unittest.TestCase):
    def test_header(self):
        c = m.parse_cookie_jar("datr=abc; hatch_sess=xyz; theme=dark")
        self.assertEqual(c["hatch_sess"], "xyz")
        self.assertEqual(len(c), 3)

    def test_json_and_wrapped(self):
        self.assertEqual(m.parse_cookie_jar('{"a":"1"}'), {"a": "1"})
        self.assertEqual(m.parse_cookie_jar('{"cookies":{"a":"1"}}'), {"a": "1"})
        self.assertEqual(m.parse_cookie_jar('[{"name":"a","value":"1"}]'),
                         {"a": "1"})

    def test_netscape_domain_filter(self):
        jar = (".muse.ai\tTRUE\t/\tTRUE\t0\tsess\tv1\n"
               ".example.com\tTRUE\t/\tTRUE\t0\tother\tv2\n"
               "#HttpOnly_.auth.muse.ai\tTRUE\t/\tTRUE\t0\tauthc\tv3\n")
        c = m.parse_cookie_jar(jar)
        self.assertEqual(c, {"sess": "v1", "authc": "v3"})

    def test_fresh_home_import_mode600(self):
        with tempfile.TemporaryDirectory() as d:
            os.environ["MUSE_WEB_API_HOME"] = d
            try:
                jar = Path(d) / "jar.txt"
                jar.write_text("hatch_sess=secretvalue")
                self.assertEqual(m.main(["--import-cookies", str(jar)]), 0)
                mode = oct((Path(d) / "auth.json").stat().st_mode)[-3:]
                self.assertEqual(mode, "600")
                auth = m.load_auth()
                self.assertEqual(auth["cookies"], {"hatch_sess": "secretvalue"})
            finally:
                del os.environ["MUSE_WEB_API_HOME"]


class TestClassifyRedact(unittest.TestCase):
    def test_table(self):
        cases = [
            (401, "", "auth-expired", 10),
            (403, "Just a moment... cloudflare", "bot-blocked", 13),
            (403, "nope", "forbidden", 15),
            (404, "", "not-found", 16),
            (429, "", "rate-limited", 14),
            (400, "checkpoint required", "challenge-required", 11),
            (400, "bad query param", "bad-arg", 19),
            (405, "", "bad-arg", 19),
            (409, "", "bad-arg", 19),
            (422, "", "bad-arg", 19),
            (410, "", "not-found", 16),
            (500, "", "network", 17),
            (503, "", "network", 17),
            (418, "", "http-error", 25),
        ]
        for status, body, code, exit_code in cases:
            self.assertEqual(m.classify_http_error(status, body), code)
            self.assertEqual(m.ApiError(code).exit_code, exit_code)

    def test_wall_marker_in_large_json_is_content(self):
        big = json.dumps({"text": "captcha " * 4000})
        self.assertEqual(m.classify_wall(200, big), "open")
        self.assertEqual(m.classify_wall(403, "<html>captcha</html>"),
                         "BLOCKED:captcha")
        self.assertEqual(m.classify_wall(401, '{"error":"x"}'),
                         "BLOCKED:http401")

    def test_redact(self):
        out = m.redact({
            "atod_token": "abc123",
            "datr": "xyz",
            "name": "Alice",
            "nested": {"csrf_token": "q"},
            "blob": "x" * 200,
        })
        s = json.dumps(out)
        for secret in ("abc123", "xyz", "x" * 50):
            self.assertNotIn(secret, s)
        self.assertEqual(out["name"], "Alice")


class TestClient(unittest.TestCase):
    def client(self, opener, cookies=None):
        return m.MuseWebAPI(auth={"cookies": cookies or {}}, opener=opener)

    def test_session_401(self):
        def op(req, timeout=0):
            raise http_error(401, '{"error":"Authentication required"}')

        with self.assertRaises(m.ApiError) as cm:
            self.client(op, {"s": "v"}).session()
        self.assertEqual(cm.exception.code, "auth-expired")
        self.assertEqual(cm.exception.exit_code, 10)

    def test_session_summary_redacts(self):
        def op(req, timeout=0):
            return FakeResp(json.dumps({
                "user": {"name": "P"},
                "atod_token": "tok123",
                "vm": {"state": "live"},
            }))

        s = self.client(op, {"s": "v"}).session_summary(live=True)
        self.assertTrue(s["ok"])
        self.assertIn("atod_token", s["keys"])
        self.assertNotIn("tok123", json.dumps(s))

    def test_cookie_header_sent(self):
        seen = {}

        def op(req, timeout=0):
            seen["cookie"] = req.headers.get("Cookie")
            return FakeResp('{"needs_cookie_consent":false}')

        self.client(op, {"a": "1", "b": "2"}).consent()
        self.assertEqual(seen["cookie"], "a=1; b=2")

    def test_egress_blocked(self):
        def op(req, timeout=0):
            raise urllib.error.URLError("Tunnel connection failed: 403 Forbidden")

        with self.assertRaises(m.ApiError) as cm:
            self.client(op).consent()
        self.assertEqual(cm.exception.code, "egress-blocked")
        self.assertEqual(cm.exception.exit_code, 22)

    def test_map_guest(self):
        html = ('<html>Log in or create an account'
                '<script src="/_next/static/chunks/a.js"></script></html>')
        js = 'fetch("/api/session"); new WebSocket("wss://x.muse.ai/ws")'

        def op(req, timeout=0):
            return FakeResp(js if req.full_url.endswith("a.js") else html)

        r = self.client(op).map_surface()
        self.assertFalse(r["signed_in_hint"])
        self.assertIn("/api/session", r["api_paths"])
        self.assertEqual(r["transport_hints"].get("WebSocket"), 1)


class TestCatalog(unittest.TestCase):
    def test_catalog_integrity_and_dispatch(self):
        cat = m.load_catalog()
        self.assertGreaterEqual(len(cat["operations"]), 20)
        classes = {o["classification"] for o in cat["operations"]}
        self.assertTrue(classes <= {"GREEN-guest", "AUTH", "DESTRUCTIVE", "NOISE"})
        self.assertTrue(any(o["path"] == "/api/session"
                            for o in cat["operations"]))

        def op(req, timeout=0):
            assert "{" not in req.full_url
            return FakeResp('{"ok":true}', url=req.full_url)

        client = m.MuseWebAPI(auth={"cookies": {"s": "v"}}, opener=op)
        for o in cat["operations"]:
            if "{*" in o["path"]:
                continue
            params = {n: "x" for n in re.findall(r"\{([A-Za-z0-9_]+)\}", o["path"])}
            r = m.call_entry(client, o, params=params, yes=True)
            self.assertTrue(r["ok"], o)

    def test_destructive_gate(self):
        cat = m.load_catalog()
        op = m.find_operation(cat, "/api/logout")
        client = m.MuseWebAPI(auth={"cookies": {}}, opener=lambda r, timeout=0: FakeResp("{}"))
        with self.assertRaises(m.ApiError) as cm:
            m.call_entry(client, op)
        self.assertEqual(cm.exception.code, "needs-yes")

    def test_ambiguous_unknown(self):
        cat = m.load_catalog()
        with self.assertRaises(m.ApiError):
            m.find_operation(cat, "/api/auth/")
        with self.assertRaises(m.ApiError) as cm:
            m.find_operation(cat, "/nope")
        self.assertEqual(cm.exception.code, "unknown-action")

    def test_openapi(self):
        spec = m.to_openapi(m.load_catalog())
        self.assertEqual(spec["openapi"], "3.1.0")
        self.assertIn("/api/session", spec["paths"])

    def test_chat_is_noise_only(self):
        op = m.backend_op(m.load_catalog(), ("chat.stream",), method="POST")
        self.assertIsNotNone(op)
        self.assertEqual(op["classification"], "NOISE")
        self.assertEqual(op["path"], "/chat/stream")

    def test_chat_no_auth_exit20(self):
        with tempfile.TemporaryDirectory() as d:
            os.environ["MUSE_WEB_API_HOME"] = d
            try:
                self.assertEqual(m.main(["chat", "hi"]), 20)
            finally:
                del os.environ["MUSE_WEB_API_HOME"]


class TestNoiseProtocol(unittest.TestCase):
    def test_loopback_handshake_and_transport(self):
        init = m._Handshake()
        resp = m._Responder()
        init.start()
        resp.start()

        msg1 = init.write_message1()
        p1 = resp.read_message1(msg1)
        fields1 = m._pb_decode(p1)
        nonce = m._pb_get_bytes(fields1, 1)
        self.assertEqual(len(nonce), 32)

        msg2 = resp.write_message2(b"server-meta")
        p2 = init.read_message2(msg2)
        self.assertEqual(p2, b"server-meta")

        msg3 = init.write_message3(b"")
        p3 = resp.read_message3(msg3)
        self.assertEqual(p3, b"")

        tx = init.split()
        rx = resp.split()
        frames = tx.encrypt_request(m.DAEMON, "GET", "/health", [("x-app-id", "hatch-web")], b"")
        self.assertEqual(len(frames), 1)
        dec = rx.decrypt(frames[0])
        self.assertEqual(dec["case"], "request")
        self.assertEqual(dec["verb"], "GET")
        self.assertEqual(dec["path"], "/health")

        reply_frame = rx.encrypt_response(
            stream_id=dec["stream_id"], status=200, body=b'{"ok":true}', end_body=True)
        out = tx.decrypt(reply_frame)
        self.assertEqual(out["case"], "response")
        self.assertEqual(out["status"], 200)
        self.assertEqual(out["body"], b'{"ok":true}')
        self.assertTrue(out["end_body"])

    def test_chunk_reassembly(self):
        asm = m._Assembler()
        self.assertIsNone(asm.push(m._pb_transport_frame(7, b"hel", index=0, total=2)))
        full = asm.push(m._pb_transport_frame(7, b"lo", index=1, total=2))
        self.assertEqual(full, b"hello")

    def test_noise_url_builder(self):
        url = m.build_noise_url(
            "https://hatch.metaaivm.com",
            vm_id="vm-1",
            token="tok+1/2",
            notary_token="ntok",
            app_version="2",
        )
        self.assertTrue(url.startswith("wss://hatch.metaaivm.com/v1/noise?"))
        self.assertIn("vm_id=vm-1", url)
        self.assertIn("auth_token=tok%2B1%2F2", url)
        self.assertIn("notary_token=ntok", url)
        self.assertIn("app_version=2", url)

    def test_upgrade_response_parser(self):
        head = (b"HTTP/1.1 502 Bad Gateway\r\n"
                b"x-hatch-resolution-status: fail_ip_registry_not_found\r\n"
                b"content-type: text/html")
        status, headers = m.parse_ws_upgrade_response(head)
        self.assertEqual(status, 502)
        self.assertEqual(headers["x-hatch-resolution-status"], "fail_ip_registry_not_found")


class TestMuseGateway(unittest.TestCase):
    def test_vm_sleeping_exit23(self):
        def h(service, verb, path, body, accept_first):
            raise m.NoiseError("rejected", status=502,
                               resolution_status="fail_ip_registry_not_found")

        gw = m.MuseGateway(FakeNoiseSession(h))
        with self.assertRaises(m.ApiError) as cm:
            gw.health()
        self.assertEqual(cm.exception.code, "vm-sleeping")
        self.assertEqual(cm.exception.exit_code, 23)

    def test_read_endpoints_and_memory(self):
        mem_b64 = base64.b64encode(b"# Memory\nfact 1\n").decode("ascii")

        def h(service, verb, path, body, accept_first):
            if path == "/health":
                return 200, b'{"status":"ok"}'
            if service == m.SENTINEL and path == "/approvals":
                return 200, b'{"pending_approvals":[{"title":"run cmd"}]}'
            if path == "/tasks":
                return 200, b'{"schedules":[{"title":"daily"}]}'
            if path.startswith("/activity"):
                return 200, b'{"items":[{"title":"ran"}]}'
            if path == "/fs/read":
                return 200, json.dumps({"data_base64": mem_b64, "len": 16}).encode()
            if path == "/api/session/list":
                return 200, json.dumps({
                    "sessions": [
                        {"session_id": "s-side", "title": "Side"},
                        {"session_id": "s-main", "title": "Main", "is_primary": True},
                    ]
                }).encode()
            return 404, b""

        gw = m.MuseGateway(FakeNoiseSession(h))
        self.assertEqual(gw.health()["status"], "ok")
        self.assertEqual(gw.pending()["count"], 1)
        self.assertEqual(gw.upcoming()["count"], 1)
        self.assertTrue(gw.activity()["ok"])
        self.assertIn("fact 1", gw.memory()["text"])
        chats = gw.chats()
        self.assertEqual(chats["chats"][0]["kind"], "main")
        self.assertEqual(chats["chats"][0]["session_id"], "s-main")

    def test_chat_delete_guards(self):
        def h(service, verb, path, body, accept_first):
            if path == "/api/session/list":
                return 200, json.dumps({
                    "sessions": [
                        {"session_id": "s-main", "is_primary": True},
                        {"session_id": "s-side", "title": "Side"},
                    ]
                }).encode()
            return 200, b'{"ok":true}'

        gw = m.MuseGateway(FakeNoiseSession(h))
        with self.assertRaises(m.ApiError) as cm:
            gw.chat_delete("s-side", yes=False)
        self.assertEqual(cm.exception.code, "needs-yes")
        with self.assertRaises(m.ApiError) as cm:
            gw.chat_delete("s-main", yes=True)
        self.assertEqual(cm.exception.code, "forbidden")
        self.assertTrue(gw.chat_delete("s-side", yes=True)["ok"])

    def test_chat_send_waits_for_new_reply_and_never_resends(self):
        history_calls = {"n": 0}
        send_calls = {"n": 0}

        def h(service, verb, path, body, accept_first):
            if path == "/chat/stream":
                send_calls["n"] += 1
                self.assertTrue(accept_first)
                return 200, b""
            if path.startswith("/chat/history"):
                history_calls["n"] += 1
                if history_calls["n"] == 1:
                    return 200, json.dumps({"chat_events": [
                        {"role": "user", "text": "old"},
                        {"role": "assistant", "text": "old reply"},
                    ]}).encode()
                return 200, json.dumps({"chat_events": [
                    {"role": "user", "text": "old"},
                    {"role": "assistant", "text": "old reply"},
                    {"role": "user", "text": "ping"},
                    {"role": "assistant", "text": "pong"},
                ]}).encode()
            return 404, b""

        gw = m.MuseGateway(FakeNoiseSession(h))
        res = gw.chat_send("ping", wait=True, timeout=5, sleep=lambda _: None,
                           settle_seconds=0)
        self.assertTrue(res["ok"])
        self.assertEqual(res["reply"], "pong")
        self.assertEqual(send_calls["n"], 1)

    def _settle_gateway(self, history_seq, status_seq, send_calls):
        """history_seq/status_seq: lists consumed one per poll (last repeats)."""
        state = {"h": 0, "s": 0}

        def h(service, verb, path, body, accept_first):
            if path == "/chat/stream":
                send_calls["n"] += 1
                return 200, b""
            if path.startswith("/chat/history"):
                i = min(state["h"], len(history_seq) - 1)
                state["h"] += 1
                return 200, json.dumps({"chat_events": history_seq[i]}).encode()
            if path.startswith("/api/session/list/"):
                i = min(state["s"], len(status_seq) - 1)
                state["s"] += 1
                if status_seq[i] is None:
                    return 404, b""
                return 200, json.dumps({"status": status_seq[i]}).encode()
            return 404, b""

        return m.MuseGateway(FakeNoiseSession(h))

    def test_chat_send_waits_past_interim_until_status_completed(self):
        # Regression (live 2026-12-26): interim commentary is persisted as an
        # assistant message while status is still "running"; returning on
        # first assistant text yields the interim, not the final reply.
        base = [{"role": "user", "text": "task"}]
        interim = base + [{"role": "assistant", "text": "Working on it."}]
        final = interim + [{"role": "assistant", "text": "FINAL_OK"}]
        send_calls = {"n": 0}
        gw = self._settle_gateway(
            [base, interim, interim, final],
            ["running", "running", "completed"], send_calls)
        clock = {"t": 0.0}
        res = gw.chat_send("task", session_id="s-side", wait=True, timeout=60,
                           sleep=lambda s: clock.__setitem__("t", clock["t"] + s),
                           clock=lambda: clock["t"])
        self.assertIn("FINAL_OK", res["reply"])
        self.assertTrue(res["settled"])
        self.assertEqual(res["status"], "completed")
        self.assertEqual(res["assistant_messages"], 2)
        self.assertEqual(send_calls["n"], 1)

    def test_chat_send_stability_fallback_without_status_route(self):
        base = [{"role": "user", "text": "task"}]
        interim = base + [{"role": "assistant", "text": "Working on it."}]
        final = interim + [{"role": "assistant", "text": "FINAL_OK"}]
        send_calls = {"n": 0}
        gw = self._settle_gateway([base, interim, interim, final, final],
                                  [None], send_calls)
        clock = {"t": 0.0}
        res = gw.chat_send("task", session_id="s-side", wait=True, timeout=120,
                           settle_seconds=8.0,
                           sleep=lambda s: clock.__setitem__("t", clock["t"] + s),
                           clock=lambda: clock["t"])
        self.assertIn("FINAL_OK", res["reply"])
        self.assertTrue(res["settled"])
        self.assertIsNone(res["status"])
        self.assertEqual(send_calls["n"], 1)

    def test_chat_send_timeout_with_candidate_returns_unsettled(self):
        base = [{"role": "user", "text": "task"}]
        interim = base + [{"role": "assistant", "text": "Working on it."}]
        send_calls = {"n": 0}
        gw = self._settle_gateway([base, interim], ["running"], send_calls)
        clock = {"t": 0.0}
        res = gw.chat_send("task", session_id="s-side", wait=True, timeout=10,
                           sleep=lambda s: clock.__setitem__("t", clock["t"] + s),
                           clock=lambda: clock["t"])
        self.assertEqual(res["reply"], "Working on it.")
        self.assertFalse(res["settled"])
        self.assertEqual(res["status"], "running")
        self.assertEqual(send_calls["n"], 1)

    def test_raw_call_destructive_gate(self):
        gw = m.MuseGateway(FakeNoiseSession(lambda *a: (200, b'{"ok":true}')))
        with self.assertRaises(m.ApiError) as cm:
            gw.raw_call(m.DAEMON, "DELETE", "/x")
        self.assertEqual(cm.exception.code, "needs-yes")
        self.assertTrue(gw.raw_call(m.DAEMON, "DELETE", "/x", yes=True)["ok"])


class TestSmallFindings(unittest.TestCase):
    def test_chats_limit_and_total(self):
        def h(service, verb, path, body, accept_first):
            return 200, json.dumps({"sessions": [
                {"session_id": "s-main", "title": "Main", "is_primary": True},
                {"session_id": "s-1", "title": "One"},
                {"session_id": "s-2", "title": "Two"},
            ]}).encode()
        gw = m.MuseGateway(FakeNoiseSession(h))
        out = gw.chats(limit=2)
        self.assertEqual(out["count"], 2)
        self.assertEqual(out["total"], 3)
        self.assertEqual(out["chats"][0]["kind"], "main")
        self.assertEqual(gw.chats()["count"], 3)
        with self.assertRaises(m.ApiError) as cm:
            gw.chats(limit=0)
        self.assertEqual(cm.exception.code, "bad-arg")

    def test_argparse_errors_are_json_exit19(self):
        import contextlib
        for argv in (["bogus"], ["chat", "--timeout", "abc"], []):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                try:
                    rc = m.main(argv)
                except SystemExit as e:
                    rc = e.code
            self.assertEqual(rc, 19, argv)
            obj = json.loads(buf.getvalue())
            self.assertFalse(obj["ok"])
            self.assertEqual(obj["error"], "bad-arg")

    def test_doctor_exit_codes(self):
        self.assertEqual(m.doctor_exit({"authenticated": True}), 0)
        self.assertEqual(m.doctor_exit(
            {"authenticated": False, "guest": "egress-blocked",
             "has_cookies": True}), 22)
        self.assertEqual(m.doctor_exit(
            {"authenticated": False, "guest": "GREEN",
             "has_cookies": False}), 20)
        self.assertEqual(m.doctor_exit(
            {"authenticated": False, "guest": "GREEN", "has_cookies": True,
             "session_err": "auth-expired"}), 10)

    def test_upload_append_sha_is_whole_file(self):
        import hashlib
        store = {"data": b"hello "}

        def h(service, verb, path, body, accept_first):
            if path == "/fs/write":
                req = json.loads(body)
                chunk = base64.b64decode(req["data_base64"])
                store["data"] = store["data"] + chunk if req["append"] else chunk
                return 200, json.dumps(
                    {"path": req["path"], "bytes_written": len(chunk)}).encode()
            if path == "/fs/read":
                return 200, json.dumps({
                    "data_base64": base64.b64encode(store["data"]).decode(),
                    "len": len(store["data"])}).encode()
            return 404, b""

        gw = m.MuseGateway(FakeNoiseSession(h))
        with tempfile.TemporaryDirectory() as d:
            local = Path(d) / "chunk.txt"
            local.write_bytes(b"world")
            out = gw.fs_upload(str(local), "workspace/x.txt", append=True)
        self.assertEqual(out["bytes"], 11)
        self.assertEqual(out["sha256"],
                         hashlib.sha256(b"hello world").hexdigest())
        self.assertEqual(out["chunk_sha256"],
                         hashlib.sha256(b"world").hexdigest())
        self.assertNotEqual(out["sha256"], out["chunk_sha256"])


if __name__ == "__main__":
    unittest.main()
