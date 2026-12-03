"""Offline tests for the stock root chain; no device is contacted."""
import json
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

from xg2010g_flashkit.bootstrap import (SAFE_PASSWORD, StockRootClient, WebAPI,
                                        _decode_value, inspect_runtime)
from xg2010g_flashkit.errors import SafetyError, TransportError


class FakeDevice:
    """In-memory stand-in for the TR-181 surface used by the chain."""

    def __init__(self):
        self.password = "correct-horse"
        self.users = {"Enable": "0", "Password": "", "Username": "a_maint"}
        self.cli = {"SSHServerEnable": "0", "LocalAccessEnable": "0",
                    "Users": "Device.Users.User.2.,Device.Users.User.5."}
        self.maint_password = "h749SttbLny6XA=="
        self.set_calls = []
        self.drop_writes = False

    def get(self, obj):
        if obj == "Device.Users.User.5.":
            return dict(self.users)
        if obj == "Device.X_AXON_CLI.":
            return dict(self.cli)
        return {}

    def set(self, body):
        self.set_calls.append(body)
        if self.drop_writes:
            return {"Objects": []}
        fields, target = {}, None
        for part in body.split("&"):
            key, _, value = part.partition("=")
            if key == "Object":
                target = value
            elif key != "Operation":
                fields[key] = value
        if target == "Device.Users.User.5.":
            self.users.update(fields)
        elif target == "Device.X_AXON_CLI":
            self.cli.update(fields)
            self.users["Enable"] = "1" if "SSHServerEnable" in fields else self.users["Enable"]
        return {"Objects": [{"Param": [{"ParamName": "Success", "ParamValue": "Success"}]}]}


class MockWeb:
    def __init__(self, device):
        self.device = device
        handler = self._handler(device)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @staticmethod
    def _handler(device):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _reply(self, status, payload, cookie=None):
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                if cookie:
                    self.send_header("Set-Cookie", cookie)
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(length).decode()
                if self.path.startswith("/cgi/cgi_action"):
                    supplied = body.partition("password=")[2]
                    if supplied != device.password:
                        self._reply(444, {"Objects": []})
                        return
                    self._reply(200, {"Objects": []}, "Session-Id=42; Path=/; Secure")
                    return
                if self.path.startswith("/cgi/cgi_set"):
                    self._reply(200, device.set(body))
                    return
                self._reply(404, {})

            def do_GET(self):
                if "Session-Id=42" not in (self.headers.get("Cookie") or ""):
                    self._reply(444, {"Objects": []})
                    return
                target = self.path.partition("Object=")[2]
                params = [{"ParamName": k, "ParamValue": v}
                          for k, v in device.get(target).items()]
                self._reply(200, {"Objects": [{"ObjName": target, "Param": params}]})

        return Handler

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *args):
        self.server.shutdown()
        self.server.server_close()


class FakeSSH:
    def __init__(self, outputs):
        self.outputs, self.commands, self.input = outputs, [], []

    def run(self, command, input_data=None):
        self.commands.append(command)
        if input_data is not None:
            self.input.append(input_data)
            return b""
        for needle, value in self.outputs.items():
            if needle in command:
                return value
        return b""

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class WebAPITests(unittest.TestCase):
    def test_login_rejects_wrong_password(self):
        device = FakeDevice()
        with MockWeb(device) as mock:
            api = WebAPI("127.0.0.1", "wrong", port=mock.port, scheme="http")
            with self.assertRaises(SafetyError) as caught:
                api.login()
            self.assertIn("444", str(caught.exception))

    def test_login_stores_session_cookie(self):
        device = FakeDevice()
        with MockWeb(device) as mock:
            api = WebAPI("127.0.0.1", device.password, port=mock.port, scheme="http").login()
            self.assertEqual(api.cookie, "Session-Id=42")

    def test_set_encodes_booleans_as_digits(self):
        device = FakeDevice()
        with MockWeb(device) as mock:
            api = WebAPI("127.0.0.1", device.password, port=mock.port, scheme="http").login()
            api.set("Device.Users.User.5.", Enable=True)
        self.assertIn("Enable=1", device.set_calls[-1])
        self.assertNotIn("true", device.set_calls[-1].lower())

    def test_set_surfaces_empty_result(self):
        device = FakeDevice()
        device.drop_writes = True
        with MockWeb(device) as mock:
            api = WebAPI("127.0.0.1", device.password, port=mock.port, scheme="http").login()
            with self.assertRaises(SafetyError) as caught:
                api.set("Device.X_AXON_CLI", SSHServerEnable=1)
            self.assertIn("empty result", str(caught.exception))

    def test_get_parses_parameter_map(self):
        device = FakeDevice()
        with MockWeb(device) as mock:
            api = WebAPI("127.0.0.1", device.password, port=mock.port, scheme="http").login()
            self.assertEqual(api.get("Device.Users.User.5.")["Enable"], "0")

    def test_unreachable_host_reports_transport_error(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            closed = probe.getsockname()[1]
        api = WebAPI("127.0.0.1", "x", port=closed, timeout=2, scheme="http")
        with self.assertRaises(TransportError):
            api.login()


class PasswordPolicyTests(unittest.TestCase):
    def test_rejects_percent(self):
        self.assertIsNone(SAFE_PASSWORD.match("Example%Web%42#"))

    def test_rejects_hash(self):
        self.assertIsNone(SAFE_PASSWORD.match("Xg2010#Root"))

    def test_accepts_multiple_safe_shapes(self):
        for candidate in ("ExampleRoot2042", "root.pass-1", "Aa1!@^*()+-_~", "A" * 64):
            self.assertIsNotNone(SAFE_PASSWORD.match(candidate), candidate)

    def test_rejects_short(self):
        self.assertIsNone(SAFE_PASSWORD.match("short1"))


class ValueStoreTests(unittest.TestCase):
    def test_extracts_cleartext_password(self):
        output = ("vs result:\n\tsequence no: 1\n\tstatus     : success\n"
                  "\t(A) system.user.users.5.password: h749SttbLny6XA==\n"
                  "\t(A) system.user.users.5.enable: 1\n")
        self.assertEqual(_decode_value(output, "system.user.users.5.password"),
                         "h749SttbLny6XA==")

    def test_missing_value_returns_empty(self):
        self.assertEqual(_decode_value("status: success\n", "system.user.users.5.password"), "")


class RootChainTests(unittest.TestCase):
    def test_root_password_set_through_maintenance_then_verified_as_root(self):
        maintenance = FakeSSH({"id -u": b"0\n"})
        root = FakeSSH({"id -u": b"0\n", "grep ' / '": b"overlayfs:/overlay / overlay rw,noatime 0 0\n"})
        calls = []
        new_password = "ExampleRoot2042"
        maintenance_password = "synthetic-maintenance-only"

        def factory(**credentials):
            calls.append(credentials)
            if credentials == {"username": "a_maint", "password": maintenance_password}:
                return maintenance
            if credentials == {"username": "root", "password": new_password}:
                return root
            self.fail("Unexpected SSH credentials or attempted passwordless root login")

        client = StockRootClient(None, factory, progress=lambda *_: None)
        client.maint_password = maintenance_password
        self.assertTrue(client.set_root_password(new_password))
        self.assertEqual([c["username"] for c in calls], ["a_maint", "root"])
        self.assertEqual(maintenance.commands, ["id -u", "chpasswd"])
        self.assertEqual(maintenance.input, [("root:" + new_password + "\n").encode()])
        self.assertFalse(root.input)
        self.assertFalse(any(new_password in command for command in maintenance.commands + root.commands))

    def test_password_set_requires_uid_zero_in_current_maintenance_session(self):
        maintenance = FakeSSH({"id -u": b"10003\n"})
        client = StockRootClient(None, lambda **credentials: maintenance, progress=lambda *_: None)
        client.maint_password = "synthetic-maintenance-only"
        with self.assertRaisesRegex(SafetyError, "not uid 0"):
            client.set_root_password("ExampleRoot2042")
        self.assertFalse(maintenance.input)

    def test_password_set_reports_restricted_root_after_change(self):
        maintenance = FakeSSH({"id -u": b"0\n"})
        root = FakeSSH({"id -u": b"0\n", "grep ' / '": b"none / tmpfs rw,size=8m 0 0\n"})
        client = StockRootClient(None, lambda **c: maintenance if c["username"] == "a_maint" else root,
                                 progress=lambda *_: None)
        client.maint_password = "synthetic-maintenance-only"
        with self.assertRaisesRegex(SafetyError, "password was set"):
            client.set_root_password("ExampleRoot2042")
        self.assertEqual(len(maintenance.input), 1)

    def test_password_newline_never_reaches_chpasswd(self):
        client = StockRootClient(None, lambda **c: self.fail("SSH must not be called"))
        with self.assertRaises(SafetyError):
            client.set_root_password("ExampleRoot2042\n")

    def test_enable_then_read_then_claim(self):
        device = FakeDevice()
        ssh = FakeSSH({"aec_cli": b"(A) system.user.users.5.password: h749SttbLny6XA==\n",
                       "id -u": b"0\n", "chpasswd": b""})
        with MockWeb(device) as mock:
            api = WebAPI("127.0.0.1", device.password, port=mock.port, scheme="http").login()
            client = StockRootClient(api, lambda **kw: ssh, progress=lambda *_: None)
            client.enable_maintenance()
            self.assertEqual(device.users["Enable"], "1")
            self.assertEqual(client.read_maintenance_password(), "h749SttbLny6XA==")
            client.claim_root()
        # The workload must never rewrite the CLI user list.
        self.assertFalse(any("Users=" in call for call in device.set_calls))

    def test_reading_password_fails_loudly_when_absent(self):
        device = FakeDevice()
        ssh = FakeSSH({"aec_cli": b"status: success\n"})
        with MockWeb(device) as mock:
            api = WebAPI("127.0.0.1", device.password, port=mock.port, scheme="http").login()
            client = StockRootClient(api, lambda **kw: ssh, progress=lambda *_: None)
            with self.assertRaises(SafetyError) as caught:
                client.read_maintenance_password()
            self.assertIn("chroot", str(caught.exception))

    def test_claim_rejects_non_zero_account(self):
        device = FakeDevice()
        ssh = FakeSSH({"id -u": b"10003\n"})
        with MockWeb(device) as mock:
            api = WebAPI("127.0.0.1", device.password, port=mock.port, scheme="http").login()
            client = StockRootClient(api, lambda **kw: ssh, progress=lambda *_: None)
            client.maint_password = "x"
            with self.assertRaises(SafetyError):
                client.claim_root()

    def test_enable_raises_when_flag_keeps_reverting(self):
        class Reverting(FakeDevice):
            def set(self, body):
                super().set(body)
                self.users["Enable"] = "0"
                return {"Objects": [{"Param": [{"ParamName": "Success", "ParamValue": "Success"}]}]}

        reverting = Reverting()
        with MockWeb(reverting) as mock:
            api = WebAPI("127.0.0.1", reverting.password, port=mock.port, scheme="http").login()
            client = StockRootClient(api, lambda **kw: FakeSSH({}), progress=lambda *_: None,
                                     enable_wait=0.3)
            with self.assertRaises(SafetyError) as caught:
                client.enable_maintenance()
            self.assertIn("reverting", str(caught.exception))


class RuntimeInspectionTests(unittest.TestCase):
    def test_detects_tmpfs_without_specific_size_spelling(self):
        for mounts in [b"none / tmpfs rw,size=8m 0 0\n", b"none / tmpfs rw 0 0\n"]:
            with self.subTest(mounts=mounts):
                ssh = FakeSSH({"grep ' / '": mounts, "cat /etc/passwd": b"admin:x:10003:10000:SSH user:/:/bin/sh\n"})
                result = inspect_runtime(lambda: ssh)
                self.assertTrue(result["in_chroot"])
                self.assertFalse(result["real_root_verified"])

    def test_only_admin_without_aec_detects_restricted_runtime(self):
        ssh = FakeSSH({"grep ' / '": b"", "cat /etc/passwd": b"admin:x:10003:10000:SSH user:/:/bin/sh\n"})
        self.assertTrue(inspect_runtime(lambda: ssh)["in_chroot"])

    def test_unknown_runtime_is_not_claimed_verified_real_root(self):
        result = inspect_runtime(lambda: FakeSSH({}))
        self.assertFalse(result["real_root_verified"])

    def test_detects_chroot_tmpfs(self):
        ssh = FakeSSH({
            "grep ' / '": b"none / tmpfs rw,noatime,size=8192k 0 0\n",
            "cat /etc/passwd": b"admin:x:10003:10000:SSH user:/:/bin/sh\n",
            "ls /usr/bin/aec_cli": b"",
            "/proc/uptime": b"170.00 1145.00\n",
        })
        result = inspect_runtime(lambda **kw: ssh)
        self.assertTrue(result["in_chroot"])
        self.assertFalse(result["has_aec_cli"])
        self.assertEqual(result["uptime_seconds"], 170)

    def test_detects_real_root_with_uid_zero_account(self):
        ssh = FakeSSH({
            "grep ' / '": b"overlayfs:/overlay / overlay rw,noatime\n",
            "cat /etc/passwd": b"root:x:0:0:root:/root:/bin/ash\n"
                               b"a_maint:x:0:0:root:/root:/bin/ash\n",
            "ls /usr/bin/aec_cli": b"/usr/bin/aec_cli\n",
            "/proc/uptime": b"390.00 1145.00\n",
        })
        result = inspect_runtime(lambda **kw: ssh)
        self.assertFalse(result["in_chroot"])
        self.assertTrue(result["real_root_verified"])
        self.assertTrue(result["has_aec_cli"])
        self.assertTrue(result["has_uid_zero_account"])
        self.assertEqual(result["uptime_seconds"], 390)


if __name__ == "__main__":
    unittest.main()


class ClaimRetryBudgetTests(unittest.TestCase):
    """Dropbear allows four failures, so a blind retry can lock the device out."""

    def _run(self, failure):
        from unittest.mock import patch
        from xg2010g_flashkit import cli
        from xg2010g_flashkit.errors import TransportError

        device = FakeDevice()
        calls = {"claim": 0, "read": 0}

        with MockWeb(device) as mock:
            api = WebAPI("127.0.0.1", device.password, port=mock.port, scheme="http").login()

            class Client(StockRootClient):
                def read_maintenance_password(self):
                    calls["read"] += 1
                    self.maint_password = "fresh"
                    return "fresh"

                def claim_root(self, username="a_maint", password=None):
                    calls["claim"] += 1
                    raise failure

            args = SimpleNamespace(host="127.0.0.1", work="", timeout=5, web_password=device.password,
                                   known_hosts=None, accept_host_key=None, root_password="SafeRoot2042")
            with patch.object(cli, "Workspace") as workspace, \
                 patch.object(cli, "_open_web", return_value=api), \
                 patch.object(cli, "_stock_ssh", return_value=lambda **kw: FakeSSH({})), \
                 patch.object(cli, "StockRootClient", Client), \
                 patch.object(cli, "_progress", lambda *_: None):
                workspace.return_value.__enter__.return_value.data = {}
                workspace.return_value.__enter__.return_value.path = Path("work")
                with self.assertRaises(Exception):
                    cli.command_root(args)
        return calls

    def test_authentication_failure_rereads_once(self):
        from xg2010g_flashkit.errors import TransportError
        calls = self._run(TransportError("SSH authentication failed. Check the account"))
        self.assertEqual(calls["read"], 2)   # initial read plus one refresh
        self.assertEqual(calls["claim"], 2)

    def test_transport_fault_does_not_burn_another_attempt(self):
        from xg2010g_flashkit.errors import TransportError
        calls = self._run(TransportError("SSH transport disconnected"))
        self.assertEqual(calls["read"], 1)
        self.assertEqual(calls["claim"], 1)

    def test_logic_error_does_not_burn_another_attempt(self):
        from xg2010g_flashkit.errors import SafetyError
        calls = self._run(SafetyError("The a_maint account is not uid 0 on this firmware"))
        self.assertEqual(calls["read"], 1)
        self.assertEqual(calls["claim"], 1)
