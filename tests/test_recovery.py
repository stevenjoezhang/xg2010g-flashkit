"""Protocol tests against a local mock server; no router is contacted."""
import hashlib
import json
import socket
import tempfile
import threading
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from xg2010g_flashkit.errors import PendingOperation, SafetyError, TransportError
from xg2010g_flashkit.recovery import RecoveryClient, StockInstallerClient


DEVICE = {"model": "Gemtek XG2010G", "ram_bytes": 1073741824,
          "flash_bytes": 536870912, "version": "U-Boot 2026.10-ga4bdf508863e (test)",
          "ubi": True, "rebuild": True,
          "board_data": [{"kind": "ubi", "target": "factory", "size": 2097152}]}


class MockState:
    def __init__(self):
        self.device = dict(DEVICE)
        self.task = {"id": 10, "upload_id": 20, "state": "idle", "busy": False,
                     "phase": "idle", "code": 0, "download_id": 0, "download_size": 0, "output": ""}
        self.payload = b"fixture-data-" * 100
        self.upload = b""
        self.posts = []
        self.drop_task_reply = False
        self.drop_stock_reply = False
        self.fail_polls = 0
        self.truncate_download = False
        self.task_id_after_post = None
        self.stock_error = False


@contextmanager
def server(state):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def reply(self, value, code=200):
            payload = json.dumps(value).encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Content-Type", "application/json")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)
            self.close_connection = True

        def disconnect(self):
            self.close_connection = True
            self.connection.shutdown(socket.SHUT_RDWR)
            self.connection.close()

        def do_GET(self):
            if self.path == "/api/device":
                self.reply(state.device)
            elif self.path == "/api/storage":
                self.reply({"targets": [{"kind": "mtd", "name": "spi-nand0", "size": 536870912, "whole": True}]})
            elif self.path == "/api/task":
                if state.posts and state.fail_polls:
                    state.fail_polls -= 1
                    self.reply({"error": "temporary outage"}, 503)
                    return
                if state.task_id_after_post is not None and state.posts:
                    state.task["id"] = state.task_id_after_post
                self.reply(state.task)
            elif self.path.startswith("/api/download/") or self.path.startswith("/backup/"):
                if self.path.startswith("/backup/"):
                    data = state.payload
                else:
                    _, _, _, ident, offset, length = self.path.split("/")
                    if int(ident) != state.task["download_id"]:
                        self.reply({"error": "invalid download"}, 400)
                        return
                    offset, length = int(offset), int(length)
                    data = state.payload[offset:offset + length]
                    if offset + length == len(state.payload):
                        state.task.update(busy=False, phase="done", download_id=0)
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                self.end_headers()
                if state.truncate_download:
                    state.truncate_download = False
                    state.task.update(busy=False, phase="error", code=-5)
                    self.wfile.write(data[:-2])
                else:
                    self.wfile.write(data)
                self.close_connection = True
            else:
                self.reply({"error": "not found"}, 404)

        def do_POST(self):
            data = self.rfile.read(int(self.headers["Content-Length"]))
            if self.path == "/api/upload":
                if self.headers["Content-Type"] != "application/octet-stream":
                    self.reply({"error": "raw body required"}, 400)
                    return
                state.upload = data
                state.task.update(upload_id=state.task["upload_id"] + 1, state="idle", phase="ready", busy=False)
                self.reply(state.task)
            elif self.path == "/api/flash":
                state.posts.append("stock-install")
                if not self.headers["Content-Type"].startswith("multipart/form-data;"):
                    self.reply({"message": "multipart required"}, 400)
                elif state.drop_stock_reply:
                    self.disconnect()
                elif state.stock_error:
                    self.reply({"message": "readback failed after BL2 write"}, 400)
                else:
                    self.reply({"message": "BL2 written to /dev/mtdblock0; bootstrap UBI at 0x20000..0xe0000; readback verified; rebooting"})
            elif self.path == "/api/task":
                request = json.loads(data)
                operation = request["operation"]
                state.posts.append(operation)
                task_id = state.task["id"] + 1
                output = {"ubi-rebuild": "UBI rebuilt with empty base volumes. Write FIP, board data and system firmware before reboot.",
                          "flash-uboot": f"FIP written and verified ({len(state.upload)} bytes).",
                          "flash-board-data": f"Wrote and verified {len(state.upload)} bytes in UBI volume 'factory' (CRC abcdef01).",
                          "flash": f"Firmware FIT verified for gemtek,xg2010g-ubi ({len(state.upload)} bytes).\nFirmware written to UBI volume 'fit'; readback CRC abcdef01."}.get(operation, "")
                state.task.update(id=task_id, state="done", busy=False, phase="done", code=0, output=output)
                if operation == "backup":
                    state.task.update(busy=True, phase="backup-ready", download_id=task_id, download_size=len(state.payload))
                if state.drop_task_reply:
                    state.drop_task_reply = False
                    self.disconnect()
                    return
                accepted = dict(state.task, state="queued", phase="queued", busy=True)
                self.reply(accepted)
            else:
                self.reply({"error": "not found"}, 404)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        yield httpd.server_port
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=2)


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def client(self, port):
        client = RecoveryClient("127.0.0.1", port=port, timeout=0.3, progress=None)
        client.poll_interval = 0.005
        return client

    def test_device_profile_is_strict(self):
        state = MockState()
        state.device["ram_bytes"] *= 2
        with server(state) as port:
            with self.assertRaises(SafetyError):
                self.client(port).execute("ubi-rebuild", journal=self.root / "rebuild.json")
        self.assertEqual(state.posts, [])

    def test_mutating_task_success_and_existing_journal_never_replays(self):
        state = MockState()
        with server(state) as port:
            client = self.client(port)
            journal = self.root / "rebuild.json"
            first = client.execute("ubi-rebuild", journal=journal)
            again = client.execute("ubi-rebuild", journal=journal)
            self.assertEqual(first, again)
        self.assertEqual(state.posts, ["ubi-rebuild"])

    def test_status_get_transient_failure_does_not_repeat_post(self):
        state = MockState()
        state.fail_polls = 2
        with server(state) as port:
            result = self.client(port).execute("ubi-rebuild", journal=self.root / "rebuild.json", timeout=2)
        self.assertEqual(result["code"], 0)
        self.assertEqual(state.posts, ["ubi-rebuild"])

    def test_lost_post_reply_is_reconciled_from_same_completed_task(self):
        state = MockState()
        state.drop_task_reply = True
        with server(state) as port:
            client = self.client(port)
            journal = self.root / "rebuild.json"
            with self.assertRaises(PendingOperation):
                client.execute("ubi-rebuild", journal=journal)
            result = client.execute("ubi-rebuild", journal=journal)
            self.assertEqual(result["code"], 0)
        self.assertEqual(state.posts, ["ubi-rebuild"])
        self.assertTrue(json.loads(journal.read_text())["reconciled_from_output"])

    def test_lost_reply_with_unrelated_task_is_not_reconciled(self):
        state = MockState()
        state.drop_task_reply = True
        with server(state) as port:
            client = self.client(port)
            journal = self.root / "rebuild.json"
            with self.assertRaises(PendingOperation):
                client.execute("ubi-rebuild", journal=journal)
            state.task["output"] = "Another operation completed"
            with self.assertRaises(PendingOperation):
                client.execute("ubi-rebuild", journal=journal)
        self.assertEqual(state.posts, ["ubi-rebuild"])

    def test_task_id_change_blocks_progress(self):
        state = MockState()
        state.task_id_after_post = 99
        with server(state) as port:
            with self.assertRaises(PendingOperation):
                self.client(port).execute("ubi-rebuild", journal=self.root / "rebuild.json", timeout=1)
        self.assertEqual(state.posts, ["ubi-rebuild"])

    def test_upload_hash_mismatch_prevents_any_mutation(self):
        state = MockState()
        file = self.root / "test.fip"
        file.write_bytes(b"test file")
        with server(state) as port:
            with self.assertRaises(SafetyError):
                self.client(port).execute("flash-uboot", upload=file, expected_sha256="0" * 64, journal=self.root / "write.json")
        self.assertEqual(state.upload, b"")
        self.assertEqual(state.posts, [])

    def test_raw_upload_and_lost_reply_reconciliation(self):
        state = MockState()
        file = self.root / "固件 空格.fip"
        file.write_bytes(b"test raw FIP bytes")
        state.drop_task_reply = True
        journal = self.root / "write.json"
        with server(state) as port:
            client = self.client(port)
            kwargs = {"upload": file, "expected_sha256": hashlib.sha256(file.read_bytes()).hexdigest(), "journal": journal}
            with self.assertRaises(PendingOperation):
                client.execute("flash-uboot", **kwargs)
            client.execute("flash-uboot", **kwargs)
        self.assertEqual(state.upload, file.read_bytes())
        self.assertEqual(state.posts, ["flash-uboot"])

    def test_backup_streams_multiple_chunks_and_reuses_verified_file(self):
        state = MockState()
        state.payload = bytes(range(256)) * (4 * 1024 * 1024 // 256 + 7)
        destination = self.root / "snapshot.bin"
        with server(state) as port:
            client = self.client(port)
            result = client.backup("spi-nand0", "mtd", len(state.payload), destination)
            again = client.backup("spi-nand0", "mtd", len(state.payload), destination)
        self.assertEqual(result, again)
        self.assertEqual(result["sha256"], hashlib.sha256(state.payload).hexdigest())
        self.assertEqual(destination.read_bytes(), state.payload)
        self.assertEqual(state.posts, ["backup"])

    def test_truncated_backup_preserves_partial_and_can_restart_read(self):
        state = MockState()
        state.truncate_download = True
        destination = self.root / "snapshot.bin"
        with server(state) as port:
            client = self.client(port)
            with self.assertRaises(TransportError):
                client.backup("factory", "ubi", len(state.payload), destination)
            self.assertFalse(destination.exists())
            result = client.backup("factory", "ubi", len(state.payload), destination)
        self.assertEqual(result["sha256"], hashlib.sha256(state.payload).hexdigest())
        self.assertEqual(state.posts, ["backup", "backup"])
        self.assertEqual(len(list(self.root.glob("*.abandoned-*"))), 1)

    def test_boot_accepted_is_not_replayed(self):
        state = MockState()
        with server(state) as port:
            client = self.client(port)
            journal = self.root / "boot.json"
            client.execute("boot-production", journal=journal)
            client.execute("boot-production", journal=journal)
        self.assertEqual(state.posts, ["boot-production"])

    def test_stock_first_stage_and_partition_verification(self):
        state = MockState()
        bl2, fip = self.root / "bl2.bin", self.root / "uboot.fip"
        bl2.write_bytes(b"BL2 fixture")
        fip.write_bytes(b"FIP fixture")
        journal = self.root / "first.json"
        with server(state) as port:
            client = StockInstallerClient("127.0.0.1", port=port, progress=None)
            client.verify_partition(2, size=len(state.payload), sha256=hashlib.sha256(state.payload).hexdigest())
            result = client.install(bl2, fip, journal=journal)
            self.assertIn("readback verified", result["message"])
            client.install(bl2, fip, journal=journal)
        self.assertEqual(state.posts, ["stock-install"])

    def test_stock_error_after_possible_write_never_retries(self):
        state = MockState()
        state.stock_error = True
        bl2, fip = self.root / "bl2.bin", self.root / "uboot.fip"
        bl2.write_bytes(b"BL2 fixture")
        fip.write_bytes(b"FIP fixture")
        with server(state) as port:
            client = StockInstallerClient("127.0.0.1", port=port, progress=None)
            for _ in range(2):
                with self.assertRaises(PendingOperation):
                    client.install(bl2, fip, journal=self.root / "first.json")
        self.assertEqual(state.posts, ["stock-install"])

    def test_stock_lost_reply_is_durable_and_never_replayed(self):
        state = MockState()
        state.drop_stock_reply = True
        bl2, fip = self.root / "bl2.bin", self.root / "uboot.fip"
        bl2.write_bytes(b"BL2 fixture")
        fip.write_bytes(b"FIP fixture")
        journal = self.root / "first.json"
        with server(state) as port:
            client = StockInstallerClient("127.0.0.1", port=port, progress=None)
            with self.assertRaises(PendingOperation):
                client.install(bl2, fip, journal=journal)
            self.assertEqual(json.loads(journal.read_text())["state"], "uncertain")
            with self.assertRaises(PendingOperation):
                client.install(bl2, fip, journal=journal)
        self.assertEqual(state.posts, ["stock-install"])


if __name__ == "__main__":
    unittest.main()
