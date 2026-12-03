"""Synthetic backup fixtures and loopback SSH tests; no router access or private data."""
import hashlib
import io
import importlib.util
import json
import shlex
import socket
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from xg2010g_flashkit import stock
from xg2010g_flashkit.errors import SafetyError, TransportError, UnknownHostKey
from xg2010g_flashkit.ssh import SSHSession, fingerprint


def digest(data):
    return hashlib.sha256(data).hexdigest()


def sysfs_text(parts, ecc=0, bad=0):
    rows = []
    for p in parts:
        rows += [f"/sys/class/mtd/mtd{p['index']}", f"name={p['name']}", f"size={p['bytes']}",
                 f"offset={p['offset']}", "erasesize=131072", "writesize=2048", "oobsize=128",
                 f"ecc_failures={ecc}", f"bad_blocks={bad}"]
    return "\n".join(rows) + "\n"


class PreflightSSH:
    host_key_fingerprint = "SHA256:synthetic-test-key"

    def __init__(self, changes=None):
        self.responses = {
            "id -u": "0", "uname -m": "aarch64", "uname -r": "5.4.55",
            "cat /etc/version": "XG2010G_fw_1.0.0.13", "cat /proc/meminfo": "MemTotal: 894948 kB\n",
            "cat /proc/mtd": "\n".join(f'mtd{p["index"]}: {p["bytes"]:08x} 00020000 "{p["name"]}"' for p in stock.PARTITIONS),
            stock.MTD_SNAPSHOT: sysfs_text(stock.PARTITIONS),
            "dmesg": "_SPI_NAND_DEVICE_ID_W25N04K, Flash Size=0x20000000\nnand: 512 MiB, SLC, erase size: 128 KiB, page size: 2048, OOB size: 128\n",
            stock.REQUIRED_TOOLS: "",
            "sha256sum /dev/mtd0ro": "a" * 64 + "  /dev/mtd0ro\n",
            "sha256sum /dev/mtd2ro": "b" * 64 + "  /dev/mtd2ro\n",
        }
        self.responses.update(changes or {})

    def run(self, command, **kwargs):
        return self.responses[command].encode()


class PreflightTests(unittest.TestCase):
    def test_tested_profile_records_identity_without_credentials(self):
        result = stock.preflight(PreflightSSH())
        self.assertEqual(result["nand_bytes"], 512 * 1024 * 1024)
        self.assertEqual(result["identity"]["dsd_sha256"], "b" * 64)
        self.assertNotIn("password", json.dumps(result))

    def test_nonroot_chroot_fails_before_device_reads(self):
        with self.assertRaisesRegex(SafetyError, "root"):
            stock.preflight(PreflightSSH({"id -u": "10003"}))

    def test_privileged_maintenance_account_is_not_flash_entry(self):
        ssh = PreflightSSH()
        ssh.username = "a_maint"
        with self.assertRaisesRegex(SafetyError, "root SSH account"):
            stock.preflight(ssh)

    def test_wrong_kernel_and_memory_are_rejected(self):
        for changes in [{"uname -r": "6.18.60"}, {"cat /proc/meminfo": "MemTotal: 1900000 kB\n"}]:
            with self.subTest(changes=changes), self.assertRaises(SafetyError):
                stock.preflight(PreflightSSH(changes))

    def test_exact_partition_offset_is_required(self):
        text = sysfs_text(stock.PARTITIONS).replace("offset=4194304", "offset=4196352")
        with self.assertRaisesRegex(SafetyError, "geometry"):
            stock.preflight(PreflightSSH({stock.MTD_SNAPSHOT: text}))

    def test_bad_block_and_ecc_failures_are_rejected(self):
        for ecc, bad in [(1, 0), (0, 1)]:
            with self.subTest(ecc=ecc, bad=bad), self.assertRaises(SafetyError):
                stock.preflight(PreflightSSH({stock.MTD_SNAPSHOT: sysfs_text(stock.PARTITIONS, ecc, bad)}))


class TinyBackupSSH:
    """Uses short synthetic partitions to test orchestration without creating GiB fixtures."""
    def __init__(self, parts):
        self.parts = parts
        self.calls = []
        self.fail_once = None
        self.data = {}
        for p in parts:
            prefix = b"fsan=TEST\nserial_number=EXAMPLE\nwan_mac=EXAMPLE\nlan_mac=EXAMPLE\n"
            self.data[p["index"]] = (prefix + bytes([p["index"] + 17]) * p["bytes"])[:p["bytes"]]
        self.info = {"profile": stock.PROFILE, "identity": {"host_key_sha256": "SHA256:synthetic",
                     "bootloader_sha256": digest(self.data[0]), "dsd_sha256": digest(self.data[2])}}
        self.config = {"etc/shadow": b"root:!:0:0:99999:7:::\n", "etc/config/network": b"config xpon_auth\n",
                       "tmp/dsd.env": b"fsan=EXAMPLE\n"}
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w:gz") as tar:
            for name, content in self.config.items():
                member = tarfile.TarInfo(name)
                member.size = len(content)
                tar.addfile(member, io.BytesIO(content))
        self.tar = archive.getvalue()

    def content(self, command):
        if command.startswith("sha256sum /dev/mtd"):
            index = int(command.split("mtd")[1].split("ro")[0])
            return (digest(self.data[index]) + "  synthetic\n").encode()
        if command.startswith("dd if=/dev/mtd"):
            index = int(command.split("mtd")[1].split("ro")[0])
            return self.data[index]
        if command.startswith("nanddump"):
            index = int(command.rsplit("mtd", 1)[1])
            data = self.data[index]
            return b"".join(data[i:i + 2048] + b"\xff" * 128 for i in range(0, len(data), 2048))
        if command == stock.UBI_SNAPSHOT:
            return "".join(f"/sys/class/ubi/ubi0_{i}\nname={name}\ndata_bytes=64\nreserved_ebs=1\nusable_eb_size=64\n"
                           for i, name in enumerate(["rootfs_data", "config", "log"])).encode()
        if command.startswith("dd if=/dev/ubi"):
            return b"u" * 64
        if command.startswith("tar -C"):
            return self.tar
        if command == stock.CONFIG_HASHES:
            return "".join(digest(data) + "  /" + name + "\n" for name, data in self.config.items()).encode()
        if command == stock.MTD_SNAPSHOT:
            return sysfs_text(self.parts).encode()
        return b"synthetic metadata\n"

    def run(self, command, **kwargs):
        return self.content(command)

    def stream(self, command, path, **kwargs):
        self.calls.append(str(path))
        if self.fail_once and str(path).endswith(self.fail_once):
            self.fail_once = None
            raise TransportError("synthetic interrupted transfer")
        data = self.content(command)
        expected = kwargs.get("expected_size")
        if expected is not None:
            assert len(data) == expected
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return {"bytes": len(data), "sha256": digest(data), "exit_status": 0, "stderr": ""}


class BackupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.parts = [dict(p, bytes=4096) for p in stock.PARTITIONS]
        self.ssh = TinyBackupSSH(self.parts)
        self.patch_parts = patch.object(stock, "PARTITIONS", self.parts)
        self.patch_preflight = patch.object(stock, "preflight", side_effect=lambda ssh: ssh.info)
        self.patch_parts.start()
        self.patch_preflight.start()

    def tearDown(self):
        self.patch_preflight.stop()
        self.patch_parts.stop()
        self.temp.cleanup()

    def test_backup_and_offline_verify(self):
        result = stock.backup_stock(self.ssh, self.root)
        self.assertTrue(result["complete"])
        check = stock.verify_stock_backup(self.root)
        self.assertEqual(check["unread_bytes"], 66 * 1024 * 1024)
        self.assertFalse(check["whole_chip_backup_complete"])
        self.assertTrue(all(check["configuration_after_read_hash_matches"].values()))

    def test_resume_preserves_completed_captures(self):
        self.ssh.fail_once = "partitions/dsd.bin"
        with self.assertRaises(TransportError):
            stock.backup_stock(self.ssh, self.root)
        boot_count = sum(p.endswith("partitions/bootloader.bin") for p in self.ssh.calls)
        result = stock.backup_stock(self.ssh, self.root)
        self.assertTrue(result["complete"])
        self.assertEqual(sum(p.endswith("partitions/bootloader.bin") for p in self.ssh.calls), boot_count)

    def test_resume_rejects_another_device(self):
        stock.backup_stock(self.ssh, self.root)
        self.ssh.info["identity"]["dsd_sha256"] = "0" * 64
        with self.assertRaisesRegex(SafetyError, "another device"):
            stock.backup_stock(self.ssh, self.root)

    def test_tampered_backup_blocks_resume(self):
        stock.backup_stock(self.ssh, self.root)
        path = self.root / "stock/partitions/dsd.bin"
        path.write_bytes(b"changed")
        with self.assertRaises(SafetyError):
            stock.backup_stock(self.ssh, self.root)

    def test_manifest_path_traversal_rejected(self):
        stock.backup_stock(self.ssh, self.root)
        path = self.root / "stock/manifest.json"
        record = json.loads(path.read_text())
        record["captures"][0]["path"] = "../outside"
        path.write_text(json.dumps(record))
        with self.assertRaisesRegex(SafetyError, "manifest path"):
            stock.verify_stock_backup(self.root)

    def test_missing_oob_capture_blocks_flash_gate(self):
        stock.backup_stock(self.ssh, self.root)
        path = self.root / "stock/manifest.json"
        record = json.loads(path.read_text())
        record["captures"] = [e for e in record["captures"] if e["path"] != "data-oob/dsd.data-oob.bin"]
        path.write_text(json.dumps(record))
        with self.assertRaisesRegex(SafetyError, "main/OOB"):
            stock.verify_stock_backup(self.root)

    def test_truncated_page_is_rejected(self):
        path = self.root / "truncated.bin"
        path.write_bytes(b"x" * 2175)
        with self.assertRaisesRegex(SafetyError, "Truncated"):
            stock._oob_digest(path, 2048)

    def test_stable_oob_mismatch_blocks_completion(self):
        original = self.ssh.content
        def corrupted(command):
            data = original(command)
            return bytes([data[0] ^ 1]) + data[1:] if command.startswith("nanddump") and command.endswith("mtd2") else data
        self.ssh.content = corrupted
        with self.assertRaisesRegex(SafetyError, "OOB data view"):
            stock.backup_stock(self.ssh, self.root)
        self.assertFalse(json.loads((self.root / "stock/manifest.json").read_text())["complete"])

    def test_online_system_divergence_is_explicit_not_called_atomic(self):
        original = self.ssh.content
        self.ssh.content = lambda command: (b"f" * 64 + b"  synthetic\n") if command == "sha256sum /dev/mtd9ro" else original(command)
        stock.backup_stock(self.ssh, self.root)
        report = stock.verify_stock_backup(self.root)
        self.assertFalse(report["atomic_snapshot"])
        self.assertTrue(any("differed" in warning for warning in report["warnings"]))


class InstallerLaunchTests(unittest.TestCase):
    def test_detached_start_requires_unlock_and_listening(self):
        session = SSHSession("example.invalid", known_hosts="unused")
        with patch.object(session, "run", side_effect=[b"", b"123\n", b"MTD write protection cleared\nAN758x Stock2UBI listening on http://0.0.0.0:3333\n", b""]) as run:
            result = session.start_installer()
        self.assertTrue(result["detached"])
        self.assertEqual(result["pid"], 123)
        launch = run.call_args_list[1].args[0]
        self.assertIn("trap '' HUP", launch)
        self.assertIn("2>&1 </dev/null", launch)

    def test_listening_does_not_hide_unlock_failure(self):
        session = SSHSession("example.invalid", known_hosts="unused")
        with patch.object(session, "run", side_effect=[b"", b"123\n", b"MTD unlock failed: example\nAN758x Stock2UBI listening\n"]), self.assertRaises(SafetyError):
            session.start_installer()

    def test_existing_server_is_not_restarted(self):
        session = SSHSession("example.invalid", known_hosts="unused")
        with patch.object(session, "run", return_value=b"123\n") as run, self.assertRaises(SafetyError):
            session.start_installer()
        self.assertEqual(run.call_count, 1)

    def test_upload_does_not_allow_escaping_tmp(self):
        session = SSHSession("example.invalid", known_hosts="unused")
        with self.assertRaises(SafetyError):
            session.upload("unused", "/tmp/../etc/shadow")


class LoopbackSSH:
    def __init__(self, allow_none=False, username="root"):
        import paramiko
        self.paramiko = paramiko
        self.key = paramiko.RSAKey.generate(2048)
        self.allow_none = allow_none
        self.username = username
        self.auth_attempts = []
        self.uploaded = b""
        self.download = bytes(range(256)) * 12288
        self.stop = threading.Event()
        self.transports = []
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.listener.listen()
        self.listener.settimeout(0.2)
        self.thread = threading.Thread(target=self.serve, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def serve(self):
        owner, p = self, self.paramiko

        class Server(p.ServerInterface):
            def get_allowed_auths(self, username):
                return "password"

            def check_auth_none(self, username):
                owner.auth_attempts.append("none")
                return p.AUTH_SUCCESSFUL if owner.allow_none and username == owner.username else p.AUTH_FAILED

            def check_auth_password(self, username, password):
                owner.auth_attempts.append("password")
                return p.AUTH_SUCCESSFUL if (username, password) == (owner.username, "test-only-password") else p.AUTH_FAILED

            def check_channel_request(self, kind, chanid):
                return p.OPEN_SUCCEEDED if kind == "session" else p.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

            def check_channel_exec_request(self, channel, command):
                threading.Thread(target=owner.execute, args=(channel, command.decode()), daemon=True).start()
                return True

        while not self.stop.is_set():
            try:
                sock, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            transport = p.Transport(sock)
            self.transports.append(transport)
            transport.add_server_key(self.key)
            try:
                transport.start_server(server=Server())
            except (EOFError, OSError, p.SSHException):
                transport.close()

    def execute(self, channel, command):
        try:
            # Let the server send CHANNEL_SUCCESS before a tiny command closes its channel.
            time.sleep(0.01)
            if command == "download":
                channel.sendall_stderr(b"diagnostic\n" * 250000)
                channel.sendall(self.download)
            elif command == "short":
                channel.sendall(b"short")
            elif command.startswith("umask 077; cat > ") or command == "chpasswd":
                data = bytearray()
                while True:
                    block = channel.recv(65536)
                    if not block:
                        break
                    data.extend(block)
                self.uploaded = bytes(data)
            elif command.startswith("sha256sum "):
                channel.sendall((digest(self.uploaded) + "  uploaded\n").encode())
            else:
                channel.sendall(b"ok\n")
            channel.send_exit_status(0)
        except (OSError, EOFError):
            pass
        finally:
            channel.close()

    def __exit__(self, *args):
        self.stop.set()
        self.listener.close()
        for transport in self.transports:
            transport.close()
        self.thread.join(timeout=3)


@unittest.skipUnless(importlib.util.find_spec("paramiko"), "Paramiko is required for loopback transport tests")
class SSHTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def session(self, server, **kwargs):
        options = dict(port=server.port, known_hosts=self.root / "known_hosts",
                       password="test-only-password", accept_host_key=fingerprint(server.key))
        options.update(kwargs)
        return SSHSession("127.0.0.1", **options)

    def test_unknown_host_key_rejected_before_authentication(self):
        with LoopbackSSH() as server:
            with self.assertRaises(UnknownHostKey):
                self.session(server, accept_host_key=None).connect()
            self.assertEqual(server.auth_attempts, [])
            self.assertFalse((self.root / "known_hosts").exists())

    def test_binary_stream_drains_large_stderr_and_upload_without_sftp(self):
        with LoopbackSSH() as server, self.session(server) as ssh:
            target = self.root / "备份 Unicode.bin"
            result = ssh.stream("download", target, expected_size=len(server.download))
            self.assertEqual(result["sha256"], digest(server.download))
            self.assertEqual(target.read_bytes(), server.download)
            self.assertEqual(len(result["stderr"]), 65536)
            upload = self.root / "输入.bin"
            upload.write_bytes(b"\x00\xff\r\n" * 100000)
            result = ssh.upload(upload, "/tmp/installer with space")
            self.assertEqual(server.uploaded, upload.read_bytes())
            self.assertEqual(result["sha256"], digest(server.uploaded))

    def test_short_stream_removes_partial(self):
        with LoopbackSSH() as server, self.session(server) as ssh:
            target = self.root / "short.bin"
            with self.assertRaises(TransportError):
                ssh.stream("short", target, expected_size=20)
            self.assertFalse(target.exists())
            self.assertFalse(target.with_suffix(".bin.partial").exists())

    def test_explicit_none_auth_and_stdin_bytes(self):
        with LoopbackSSH(allow_none=True) as server, self.session(server, password=None, allow_none_auth=True) as ssh:
            data = b"root:test-only-secret\n"
            ssh.run("chpasswd", input_data=data)
            self.assertEqual(server.uploaded, data)
            self.assertEqual(server.auth_attempts, ["none"])

    def test_none_auth_not_implicitly_used_for_stock(self):
        with LoopbackSSH(allow_none=True) as server:
            with self.assertRaises(TransportError):
                self.session(server, password=None).connect()
            self.assertEqual(server.auth_attempts, [])

    def test_changed_host_key_rejected_even_with_accept_flag(self):
        import paramiko
        with LoopbackSSH() as server:
            keys = paramiko.HostKeys()
            keys.add(f"[127.0.0.1]:{server.port}", "ssh-rsa", paramiko.RSAKey.generate(2048))
            keys.save(str(self.root / "known_hosts"))
            with self.assertRaisesRegex(SafetyError, "host key changed"):
                self.session(server).connect()
            self.assertEqual(server.auth_attempts, [])

    def test_generic_transport_supports_bootstrap_admin_account(self):
        with LoopbackSSH(username="admin") as server, self.session(server, username="admin") as ssh:
            self.assertEqual(ssh.run("echo"), b"ok\n")
            self.assertEqual(server.auth_attempts, ["password"])


if __name__ == "__main__":
    unittest.main()
