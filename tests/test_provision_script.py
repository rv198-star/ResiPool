"""Unit & mock end-to-end tests for scripts/provision_urnetwork_account.py."""

from __future__ import annotations

import http.server
import importlib.util
import json
import os
import pathlib
import stat
import tempfile
import threading
import unittest

SCRIPT_PATH = pathlib.Path(__file__).resolve().parent.parent / "scripts" / "provision_urnetwork_account.py"
SPEC = importlib.util.spec_from_file_location("provision_urnetwork_account", SCRIPT_PATH)
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class _MockState:
    def __init__(self) -> None:
        self.created_email = ""
        self.verified_code = ""


def _start_server(handler_cls):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}"


class ProvisionScriptTests(unittest.TestCase):
    def test_mailtm_provider_e2e_flow(self) -> None:
        state = _MockState()

        class MailTmHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send(self, code: int, body: dict) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                if self.path == "/domains":
                    self._send(200, {"hydra:member": [{"domain": "anon.test", "isActive": True}]})
                elif self.path == "/messages":
                    self._send(
                        200,
                        {"hydra:member": [{"id": "m1", "subject": "URnetwork verification", "intro": ""}]},
                    )
                elif self.path == "/messages/m1":
                    self._send(
                        200,
                        {"id": "m1", "subject": "Code", "text": "AB12CD34 is your URnetwork verification code"},
                    )
                else:
                    self._send(404, {})

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
                if self.path == "/accounts":
                    state.created_email = payload["address"]
                    self._send(201, {"id": "acc1", "address": payload["address"]})
                elif self.path == "/token":
                    self._send(200, {"token": "mailtm_tok_123"})
                else:
                    self._send(404, {})

        class UrHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send(self, code: int, body: dict) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                if self.path == "/network/proxies":
                    self._send(200, {"clients": []})
                else:
                    self._send(404, {})

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
                if self.path == "/auth/network-create":
                    self._send(200, {"verification_required": True})
                elif self.path == "/auth/verify":
                    state.verified_code = payload["verify_code"]
                    self._send(200, {"network": {"by_jwt": "fake_jwt_value"}})
                elif self.path == "/account/api-key":
                    self._send(200, {"api_key": "urn_mock_generated_key_001"})
                else:
                    self._send(404, {})

        mail_srv, mail_base = _start_server(MailTmHandler)
        ur_srv, ur_base = _start_server(UrHandler)
        try:
            with tempfile.TemporaryDirectory() as td:
                rc = MOD.main(
                    [
                        "--lane-id",
                        "lane-test",
                        "--out-dir",
                        td,
                        "--mail-provider",
                        "mailtm",
                        "--mail-api-base",
                        mail_base,
                        "--api-base",
                        ur_base,
                        "--wait-timeout-secs",
                        "10",
                        "--poll-interval-secs",
                        "0.1",
                    ]
                )
                self.assertEqual(rc, 0)
                self.assertEqual(state.verified_code, "AB12CD34")
                self.assertTrue(state.created_email.endswith("@anon.test"))
                lane_file = pathlib.Path(td) / "lane-test.json"
                self.assertTrue(lane_file.exists())
                self.assertEqual(stat.S_IMODE(os.stat(lane_file).st_mode), 0o600)
                saved = json.loads(lane_file.read_text(encoding="utf-8"))
                self.assertEqual(saved["api_key"], "urn_mock_generated_key_001")
        finally:
            mail_srv.shutdown()
            mail_srv.server_close()
            ur_srv.shutdown()
            ur_srv.server_close()

    def test_generic_http_api_provider(self) -> None:
        class CustomMailHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send(self, code: int, body: dict) -> None:
                raw = json.dumps(body).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
                self._send(
                    200,
                    {
                        "data": {
                            "address": f"{payload['name']}@{payload['domain']}",
                            "token": "custom_tok",
                        }
                    },
                )

            def do_GET(self) -> None:
                if self.path.startswith("/inbox"):
                    self._send(200, {"messages": [{"id": "42", "subject": "Verify"}]})
                elif self.path == "/msg/42":
                    self._send(200, {"subject": "Verify", "body": "verification code: Z9Y8X7"})
                else:
                    self._send(404, {})

        srv, base = _start_server(CustomMailHandler)
        try:
            cfg = {
                "provider": "http_api",
                "domain": "custom.test",
                "create": {
                    "method": "POST",
                    "url": f"{base}/create",
                    "body": {"name": "{local_part}", "domain": "{domain}"},
                    "address_path": "data.address",
                    "token_path": "data.token",
                },
                "list": {
                    "method": "GET",
                    "url": f"{base}/inbox?addr={{address_url}}",
                    "headers": {"Authorization": "Bearer {token}"},
                    "items_path": "messages",
                },
                "read": {
                    "method": "GET",
                    "url": f"{base}/msg/{{id}}",
                    "text_path": "body",
                },
            }
            prov = MOD.GenericHttpMailProvider(cfg)
            addr = prov.create_mailbox("node1234")
            self.assertEqual(addr, "node1234@custom.test")
            code = prov.wait_for_verification_code(timeout_secs=5, poll_interval_secs=0.05)
            self.assertEqual(code, "Z9Y8X7")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
