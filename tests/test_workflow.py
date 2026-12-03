"""Workflow guards and crash recovery, using synthetic files and fake devices."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from xg2010g_flashkit.errors import PendingOperation, SafetyError
from xg2010g_flashkit.profiles import PROFILE
from xg2010g_flashkit.state import Workspace
from xg2010g_flashkit.util import atomic_json, sha256_file
from xg2010g_flashkit.workflow import Workflow, check_snapshot, validate_production


def options(**changes):
    values = dict(host="192.0.2.1", production_host="192.0.2.2", ssh_port=22,
                  production_ssh_port=22, port=22, bind_address=None,
                  production_bind_address=None, http_timeout=0.1, wait_timeout=0.1,
                  operation_timeout=1, offline=True, stop_after="install",
                  preserve_password=False, stock_password=None)
    values.update(changes)
    return SimpleNamespace(**values)


def completed_task(ident, output=""):
    return {"id": ident, "state": "done", "busy": False, "phase": "done",
            "code": 0, "upload_id": 10, "output": output}


class FakeRecovery:
    """A task counter and durable read journals; no sockets or router commands."""
    def __init__(self, root, task_id=20):
        self.root, self.task_id = root, task_id
        self.endpoint = {"host": "192.0.2.1", "port": 80}
        self.sources = {}
        self.backup_calls, self.new_reads, self.mutations = [], [], []
        self.wrong_fip = False

    def get_task(self):
        return completed_task(self.task_id)

    def get_storage(self):
        return {"targets": [{"name": "spi-nand0", "kind": "mtd", "whole": True,
                              "size": PROFILE["flash_bytes"]}]}

    def validate_device(self):
        return {"model": PROFILE["model"]}

    def backup(self, target, kind, size, destination, *, journal=None, **kwargs):
        self.backup_calls.append(target)
        destination, journal = Path(destination), Path(journal)
        if journal.exists():
            record = json.loads(journal.read_text())
            if record.get("state") == "complete":
                return record["result"]
        self.new_reads.append(target)
        before = self.task_id
        self.task_id += 1
        destination.parent.mkdir(parents=True, exist_ok=True)
        source = self.sources.get(target)
        if source is not None and Path(source) != destination:
            destination.write_bytes(Path(source).read_bytes())
        if not destination.exists():
            destination.write_bytes(b"unexpected fixture bytes")
        digest = sha256_file(destination)
        if target == "fip" and self.wrong_fip:
            digest = "0" * 64
        result = {"path": str(destination), "bytes": size, "sha256": digest,
                  "task": self.get_task()}
        atomic_json(journal, {"schema": 1, "kind": "recovery-backup", "state": "complete",
                             "identity": {"endpoint": self.endpoint, "target": target, "kind": kind, "bytes": size},
                             "before": completed_task(before), "accepted": completed_task(self.task_id),
                             "result": result})
        return result


class FakeMutations(FakeRecovery):
    def __init__(self, root, task_id=20):
        super().__init__(root, task_id)
        self.interrupt_fip_once = True

    def execute(self, operation, *, journal, upload=None, target=None, expected_sha256=None, **kwargs):
        file_info = None if upload is None else {"bytes": Path(upload).stat().st_size, "sha256": expected_sha256}
        identity = {"endpoint": self.endpoint, "operation": operation, "target": target, "file": file_info}
        journal = Path(journal)
        if journal.exists():
            record = json.loads(journal.read_text())
            if record["identity"] != identity:
                raise SafetyError("Mismatched synthetic operation identity")
            return record["result"]
        before = self.get_task()
        self.task_id += 1
        self.mutations.append(operation)
        result = self.get_task()
        atomic_json(journal, {"schema": 1, "kind": "recovery-operation", "identity": identity,
                             "request": {"operation": operation}, "state": "complete", "before": before,
                             "accepted": result, "result": result})
        if operation == "flash-uboot" and self.interrupt_fip_once:
            self.interrupt_fip_once = False
            raise PendingOperation("Simulated interruption after result journal, before workflow checkpoint")
        return result


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.ws = Workspace(self.root / "private-run")
        self.ws.__enter__()
        self.addCleanup(self.ws.__exit__, None, None, None)
        self.workflow = Workflow(self.ws, options(), mock.Mock(side_effect=AssertionError("SSH must be mocked")), progress=lambda _: None)

    def synthetic_snapshot(self):
        directory = self.root / "fixture-stock"
        directory.mkdir(exist_ok=True)
        stock = {}
        for name, byte in (("bootloader", b"B"), ("uenv", b"U"), ("dsd", b"D")):
            path = directory / (name + ".bin")
            path.write_bytes(byte * 0x200000)
            stock[name + "_path"] = str(path)
        preloader = directory / "preloader.bin"
        preloader.write_bytes(b"synthetic preloader" * 1024)
        prefix = Path(stock["bootloader_path"]).read_bytes()[:0x800] + preloader.read_bytes()
        prefix += b"\xff" * (0x20000 - len(prefix))
        snapshot = self.ws.path / "recovery" / "post-bootstrap-main.bin"
        snapshot.parent.mkdir(exist_ok=True)
        with snapshot.open("wb") as file:
            file.truncate(PROFILE["flash_bytes"])
            file.seek(0)
            file.write(prefix)
            for name, offset in (("uenv", 0x200000), ("dsd", 0x400000)):
                file.seek(offset)
                file.write(Path(stock[name + "_path"]).read_bytes())
        return snapshot, stock, preloader

    def readback_fixtures(self, count=3):
        paths, stock = {}, {}
        targets = (("fip", b"synthetic FIP"), ("factory", b"synthetic board data"),
                   ("fit", b"synthetic system image"))
        for index, (target, content) in enumerate(targets):
            source = self.root / (target + "-source.bin")
            source.write_bytes(content)
            if target == "factory":
                stock["dsd_path"] = str(source)
            else:
                paths["firmware" if target == "fit" else target] = source
            if index < count:
                destination = self.ws.path / "readback" / (target + ".bin")
                destination.parent.mkdir(exist_ok=True)
                destination.write_bytes(content)
                task = completed_task(31 + index)
                result = {"path": str(destination), "bytes": len(content),
                          "sha256": hashlib.sha256(content).hexdigest(), "task": task}
                atomic_json(self.ws.journal("readback-" + target), {
                    "schema": 1, "kind": "recovery-backup", "state": "complete",
                    "identity": {"endpoint": {"host": "192.0.2.1", "port": 80},
                                 "target": target, "kind": "ubi", "bytes": len(content)},
                    "before": completed_task(30 + index), "accepted": task, "result": result})
        return paths, stock

    def test_workspace_refuses_changed_host(self):
        with self.assertRaises(SafetyError):
            Workflow(self.ws, options(host="192.0.2.9"), mock.Mock(), progress=lambda _: None)

    def test_workspace_refuses_changed_production_host(self):
        with self.assertRaises(SafetyError):
            Workflow(self.ws, options(production_host="192.0.2.9"), mock.Mock(), progress=lambda _: None)

    def test_snapshot_validates_own_dsd_uenv_and_original_header_preloader(self):
        snapshot, stock, bl2 = self.synthetic_snapshot()
        result = check_snapshot(snapshot, stock, bl2)
        self.assertEqual(result["original_partitions"]["dsd"], sha256_file(stock["dsd_path"]))
        for label, offset in (("dsd", 0x400000), ("uenv", 0x200000), ("BL2", 0x800)):
            with self.subTest(part=label):
                with snapshot.open("r+b") as file:
                    file.seek(offset)
                    previous = file.read(1)
                    file.seek(offset)
                    file.write(bytes([previous[0] ^ 0xff]))
                with self.assertRaises(SafetyError):
                    check_snapshot(snapshot, stock, bl2)
                with snapshot.open("r+b") as file:
                    file.seek(offset)
                    file.write(previous)

    def test_truncated_snapshot_is_rejected_before_reading_inputs(self):
        snapshot = self.root / "short.bin"
        snapshot.write_bytes(b"short")
        with self.assertRaises(SafetyError):
            check_snapshot(snapshot, {}, self.root / "missing-preloader")

    def test_wrong_bootstrap_fip_blocks_snapshot_checkpoint(self):
        snapshot, stock, bl2 = self.synthetic_snapshot()
        fip = self.root / "fip.bin"
        fip.write_bytes(b"expected FIP fixture")
        recovery = FakeRecovery(self.ws.path)
        recovery.sources = {"spi-nand0": snapshot, "fip": fip}
        recovery.wrong_fip = True
        self.workflow.recovery = recovery
        with self.assertRaises(SafetyError):
            self.workflow._snapshot({"bl2": bl2, "fip": fip}, stock)
        self.assertIn("fip", recovery.backup_calls)
        self.assertFalse(self.ws.completed("snapshot"))
        self.assertEqual(recovery.mutations, [])

    def _completed_write(self, *, wrong_identity=False):
        file = self.root / "fip.bin"
        file.write_bytes(b"test FIP")
        digest = sha256_file(file)
        identity = {"endpoint": self.workflow.recovery.endpoint, "operation": "flash-uboot",
                    "target": None, "file": {"bytes": file.stat().st_size, "sha256": digest}}
        if wrong_identity:
            identity["endpoint"] = {"host": "192.0.2.99", "port": 80}
        task = completed_task(12)
        atomic_json(self.ws.journal("fip"), {"schema": 1, "kind": "recovery-operation",
                    "identity": identity, "state": "complete", "result": task})
        self.ws.data["recovery_task_id"] = 33
        self.ws.checkpoint("fip", {"task_id": 12})
        return file, digest

    def test_completed_write_validates_cached_identity_and_does_not_rewind_anchor(self):
        file, digest = self._completed_write()
        with mock.patch.object(self.workflow.recovery, "_json", side_effect=AssertionError("No network for a cached write")):
            self.workflow._write("fip", "flash-uboot", file, digest=digest)
        self.assertEqual(self.ws.data["recovery_task_id"], 33)

    def test_completed_write_wrong_journal_identity_is_rejected(self):
        file, digest = self._completed_write(wrong_identity=True)
        with mock.patch.object(self.workflow.recovery, "_json", side_effect=AssertionError("No network")):
            with self.assertRaises(SafetyError):
                self.workflow._write("fip", "flash-uboot", file, digest=digest)
        self.assertEqual(self.ws.data["recovery_task_id"], 33)

    def test_cached_readbacks_do_not_adopt_an_unrelated_recovery_session(self):
        paths, stock = self.readback_fixtures()
        recovery = FakeRecovery(self.ws.path, task_id=99)
        self.workflow.recovery = recovery
        self.ws.data["recovery_task_id"] = 33
        self.ws.save()
        with self.assertRaises(PendingOperation):
            self.workflow._readback(paths, stock)
        self.assertEqual(self.ws.data["recovery_task_id"], 33)
        self.assertEqual(recovery.new_reads, [])

    def test_cached_readbacks_preserve_latest_known_task(self):
        paths, stock = self.readback_fixtures()
        recovery = FakeRecovery(self.ws.path, task_id=33)
        self.workflow.recovery = recovery
        self.ws.data["recovery_task_id"] = 33
        self.ws.save()
        self.workflow._readback(paths, stock)
        self.assertEqual(self.ws.data["recovery_task_id"], 33)
        self.assertTrue(self.ws.completed("installed-readback"))
        self.assertEqual(recovery.new_reads, [])

    def test_readback_can_recover_known_completed_task_after_state_file_lag(self):
        paths, stock = self.readback_fixtures(count=2)
        recovery = FakeRecovery(self.ws.path, task_id=32)
        recovery.sources["fit"] = paths["firmware"]
        self.workflow.recovery = recovery
        self.ws.data["recovery_task_id"] = 31
        self.ws.save()
        self.workflow._readback(paths, stock)
        self.assertEqual(self.ws.data["recovery_task_id"], 33)
        self.assertEqual(recovery.new_reads, ["fit"])
        self.assertTrue(self.ws.completed("installed-readback"))

    def test_production_validation_requires_version_layout_and_own_factory(self):
        board = {"model": PROFILE["model"], "board_name": PROFILE["board_name"],
                 "release": {"version": PROFILE["firmware_version"]}}
        mtd = 'mtd0: 00020000 00020000 "bl2"\nmtd1: 1ffe0000 00020000 "ubi"\n'
        validate_production(board, mtd, "test-own-hash", "test-own-hash")
        with self.assertRaises(SafetyError):
            validate_production(board, mtd, "other-device-hash", "test-own-hash")
        with self.assertRaises(SafetyError):
            validate_production(board, 'mtd0: 00200000 00020000 "bootloader"', "test-own-hash", "test-own-hash")
        board["release"]["version"] = "different-version"
        with self.assertRaises(SafetyError):
            validate_production(board, mtd, "test-own-hash", "test-own-hash")

    def test_resume_after_fip_result_does_not_repeat_rebuild_or_fip(self):
        paths = {}
        for role in ("installer", "bl2", "fip", "firmware"):
            paths[role] = self.root / (role + ".bin")
            paths[role].write_bytes(("synthetic " + role).encode())
        dsd = self.root / "dsd.bin"
        dsd.write_bytes(b"synthetic local device identity")
        stock = {"dsd_path": str(dsd), "identity": {"dsd_sha256": sha256_file(dsd)}}
        self.ws.data["identity"] = stock["identity"]
        self.ws.data["recovery_task_id"] = 20
        self.ws.checkpoint("stock-backup", {"complete": True})
        self.ws.checkpoint("snapshot", {"complete": True})
        atomic_json(self.ws.journal("bootstrap"), {"schema": 1, "state": "complete"})
        recovery = FakeMutations(self.ws.path)
        self.workflow.recovery = recovery
        with mock.patch.object(self.workflow, "prepare", return_value=paths), \
             mock.patch.object(self.workflow, "_wait_recovery"), \
             mock.patch.object(self.workflow, "_snapshot"), \
             mock.patch.object(self.workflow, "_readback") as readback, \
             mock.patch("xg2010g_flashkit.workflow.verify_stock_backup", return_value=stock):
            with self.assertRaises(PendingOperation):
                self.workflow.flash(resume=True)
            self.assertTrue(self.ws.completed("rebuild"))
            self.assertFalse(self.ws.completed("fip"))
            self.workflow.flash(resume=True)
            readback.assert_called_once()
        self.assertEqual(recovery.mutations, ["ubi-rebuild", "flash-uboot", "flash-board-data", "flash"])
        self.assertTrue(self.ws.completed("system"))


if __name__ == "__main__":
    unittest.main()
