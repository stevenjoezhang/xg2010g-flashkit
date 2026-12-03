"""Pinned Stock2UBI/U-Boot HTTP protocols, with durable non-replay journals.

All connections are direct: system proxy settings and HTTP redirects are ignored.
This module never retries an upload or a mutating task POST. Only status GETs are
retried. A process may resume an accepted task by its ID without submitting it again.
"""
from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import os
import re
import time
import uuid
from pathlib import Path

from .errors import PendingOperation, SafetyError, TransportError
from .util import atomic_json, sha256_file

CHUNK_SIZE = 4 * 1024 * 1024
VERSION = "U-Boot 2026.10-ga4bdf508863e"
OPERATIONS = {"ubi-rebuild", "flash-uboot", "flash-board-data", "flash", "boot-production"}
UPLOAD_OPERATIONS = {"flash-uboot", "flash-board-data", "flash"}


class _HTTP:
    def __init__(self, host, *, port, source_address=None, timeout=10, progress=print):
        if not isinstance(host, str) or not host or any(c.isspace() for c in host):
            raise SafetyError("Invalid HTTP host")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if not re.fullmatch(r"[A-Za-z0-9_.-]+", host):
                raise SafetyError("Pass a hostname or IP address, not a URL") from None
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise SafetyError("Invalid HTTP port")
        self.host, self.port = host, port
        self.source_address = source_address
        self.timeout, self.progress = timeout, progress or (lambda _: None)
        self.poll_interval = 0.7

    @property
    def endpoint(self):
        return {"host": self.host, "port": self.port}

    def _connection(self, timeout=None):
        source = (self.source_address, 0) if self.source_address else None
        return http.client.HTTPConnection(self.host, self.port,
            timeout=self.timeout if timeout is None else timeout, source_address=source)

    def _json(self, path, body=None, *, binary=None, timeout=None):
        headers = {"Connection": "close"}
        method, data = "GET", None
        if body is not None:
            method, data = "POST", json.dumps(body, separators=(",", ":")).encode("utf-8")
            headers.update({"Content-Type": "application/json", "Content-Length": str(len(data))})
        file = None
        if binary is not None:
            method = "POST"
            file = Path(binary).open("rb")
            data = file
            headers.update({"Content-Type": "application/octet-stream",
                            "Content-Length": str(os.fstat(file.fileno()).st_size)})
        conn = self._connection(timeout)
        try:
            conn.request(method, path, body=data, headers=headers)
            response = conn.getresponse()
            raw = response.read(1024 * 1024 + 1)
            if len(raw) > 1024 * 1024:
                raise TransportError("Oversized HTTP JSON response")
            if response.status != 200:
                raise TransportError(f"{method} {path}: HTTP {response.status}")
            value = json.loads(raw)
            if not isinstance(value, dict):
                raise TransportError(f"{path}: expected a JSON object")
            return value
        except (OSError, http.client.HTTPException, ValueError) as exc:
            raise TransportError(f"{method} {path}: {exc}") from exc
        finally:
            if file:
                file.close()
            conn.close()

    def _download(self, path, size, output=None, digest=None, timeout=None):
        """Stream exactly size bytes; never accept redirect, chunked or short data."""
        conn = self._connection(timeout)
        count = 0
        try:
            conn.request("GET", path, headers={"Connection": "close"})
            response = conn.getresponse()
            if response.status != 200 or response.getheader("Content-Length") != str(size):
                raise TransportError(f"Invalid download response for {path}: HTTP {response.status}, length {response.getheader('Content-Length')}")
            while count < size:
                data = response.read(min(262144, size - count))
                if not data:
                    raise TransportError(f"Truncated download: {count}/{size} bytes")
                count += len(data)
                if output is not None:
                    output.write(data)
                if digest is not None:
                    digest.update(data)
            return count
        except (OSError, http.client.HTTPException) as exc:
            raise TransportError(f"Download {path}: {exc}") from exc
        finally:
            conn.close()


def _read_journal(path):
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SafetyError(f"Cannot read operation journal {path}: {exc}") from exc
    if not isinstance(value, dict) or value.get("schema") != 1:
        raise SafetyError(f"Unsupported operation journal: {path}")
    return value


class StockInstallerClient(_HTTP):
    def __init__(self, host="192.168.0.1", *, port=3333, **kwargs):
        super().__init__(host, port=port, **kwargs)

    def verify_partition(self, index, *, size, sha256):
        if not isinstance(index, int) or index < 0 or size <= 0:
            raise SafetyError("Invalid stock partition verification request")
        digest = hashlib.sha256()
        self._download(f"/backup/{index}", size, digest=digest, timeout=120)
        actual = digest.hexdigest()
        if actual != sha256:
            raise SafetyError(f"Stock2UBI mtd{index} differs from the SSH backup")
        return {"bytes": size, "sha256": actual}

    def install(self, preloader, fip, *, journal):
        """One-shot request. An uncertain response can only be resolved elsewhere."""
        journal, preloader, fip = Path(journal), Path(preloader), Path(fip)
        identity = {"endpoint": self.endpoint, "preloader_sha256": sha256_file(preloader),
                    "fip_sha256": sha256_file(fip)}
        if journal.exists():
            old = _read_journal(journal)
            if old.get("identity") != identity:
                raise SafetyError("First-stage journal belongs to different inputs or host")
            if old.get("state") == "complete":
                return old["result"]
            raise PendingOperation("First-stage POST was already attempted. Do not replay it. Check for the pinned recovery bootloader and validate the bootstrap snapshot.")
        boundary = "flashkit-" + uuid.uuid4().hex
        parts = []
        for name, path in (("bl2", preloader), ("fip", fip)):
            if not 0 < path.stat().st_size < CHUNK_SIZE:
                raise SafetyError("Invalid bootstrap artifact size")
            parts.extend([f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"; filename="{name}.bin"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode(), path.read_bytes(), b"\r\n"])
        parts.append(f"--{boundary}--\r\n".encode())
        data = b"".join(parts)
        if len(data) > CHUNK_SIZE:
            raise SafetyError("Stock2UBI request exceeds the 4 MiB limit")
        record = {"schema": 1, "kind": "stock-install", "identity": identity, "state": "intent"}
        atomic_json(journal, record)
        conn = self._connection(300)
        try:
            conn.request("POST", "/api/flash", body=data,
                         headers={"Content-Type": f"multipart/form-data; boundary={boundary}",
                                  "Content-Length": str(len(data)), "Connection": "close"})
            response = conn.getresponse()
            raw = response.read(65537)
            if response.status != 200 or len(raw) > 65536:
                raise TransportError(f"Stock2UBI returned HTTP {response.status}; writes may already have started")
            result = json.loads(raw)
            message = result.get("message", "") if isinstance(result, dict) else ""
            match = re.fullmatch(r"BL2 written to /dev/mtdblock0; bootstrap UBI at (0x[0-9a-f]+)\.\.(0x[0-9a-f]+); readback verified; rebooting", message)
            if not match or not 0x20000 <= int(match[1], 16) < int(match[2], 16) <= 0x200000:
                raise TransportError("Unexpected Stock2UBI success response; inspect device before continuing")
            record.update(state="complete", result=result)
            atomic_json(journal, record)
            return result
        except (OSError, http.client.HTTPException, ValueError, TransportError) as exc:
            record.update(state="uncertain", error=str(exc))
            atomic_json(journal, record)
            raise PendingOperation(f"First-stage outcome uncertain; POST will not be repeated: {exc}") from exc
        finally:
            conn.close()


class RecoveryClient(_HTTP):
    def __init__(self, host="192.168.0.1", *, port=80, **kwargs):
        super().__init__(host, port=port, **kwargs)

    def get_device(self):
        return self._json("/api/device")

    def get_storage(self):
        return self._json("/api/storage")

    def get_task(self):
        return self._json("/api/task")

    def validate_device(self):
        device = self.get_device()
        board = device.get("board_data", [])
        if (device.get("model") != "Gemtek XG2010G" or device.get("ram_bytes") != 1073741824
                or device.get("flash_bytes") != 536870912 or not device.get("ubi") or not device.get("rebuild")
                or not str(device.get("version", "")).startswith(VERSION + " ")
                or not any(x.get("kind") == "ubi" and x.get("target") == "factory" and x.get("size") == 2097152
                           for x in board if isinstance(x, dict))):
            raise SafetyError("Recovery model, memory, NAND, board-data schema or U-Boot version does not match the pinned profile")
        return device

    def _poll(self, task_id, deadline, *, initial=None, boot=False):
        task, phase = initial, None
        last_error = None
        while time.monotonic() < deadline:
            if task is None:
                try:
                    task = self.get_task()
                except TransportError as exc:
                    last_error = exc
                    time.sleep(min(self.poll_interval, max(0, deadline - time.monotonic())))
                    continue
            if task.get("id") != task_id:
                raise PendingOperation("Recovery task ID changed. Do not repeat the operation; inspect the device and journal.")
            if task.get("phase") != phase:
                phase = task.get("phase")
                self.progress(f"Recovery task {task_id}: {phase}")
            if boot:
                return task
            if task.get("state") == "done":
                return task
            time.sleep(min(self.poll_interval, max(0, deadline - time.monotonic())))
            task = None
        raise PendingOperation(f"Task {task_id} status remains uncertain; only GETs were retried. Resume using the same journal. {last_error or ''}")

    @staticmethod
    def _matches_output(record, task):
        output = task.get("output", "")
        operation = record["request"]["operation"]
        size = (record.get("file") or {}).get("bytes")
        phrases = {"ubi-rebuild": "UBI rebuilt with empty base volumes.",
                   "flash-uboot": f"FIP written and verified ({size} bytes).",
                   "flash-board-data": f"Wrote and verified {size} bytes in UBI volume 'factory'",
                   "flash": "Firmware written to UBI volume 'fit'; readback CRC"}
        return operation in phrases and phrases[operation] in output and (
            operation != "flash" or f"Firmware FIT verified for gemtek,xg2010g-ubi ({size} bytes)." in output)

    def _resume(self, record, journal, deadline):
        if record.get("state") in {"complete", "boot-accepted"}:
            return record["result"]
        task_id = record.get("accepted", {}).get("id")
        if task_id is None:
            try:
                task = self.get_task()
            except TransportError as exc:
                raise PendingOperation("Lost task POST reply. Reconnect and resume this journal; do not repeat the write.") from exc
            expected_id = (record["before"]["id"] + 1) & 0xffffffff
            expected_upload = record["request"].get("upload_id", record["before"].get("upload_id"))
            if (task.get("id") != expected_id or task.get("upload_id") != expected_upload
                    or task.get("state") != "done" or task.get("code") != 0
                    or not self._matches_output(record, task)):
                raise PendingOperation("Lost task POST reply cannot be uniquely reconciled from the current task. No POST was repeated; inspect the recorded intent and actual contents.")
            record["accepted"] = task
            record["reconciled_from_output"] = True
            atomic_json(journal, record)
        else:
            task = self._poll(task_id, deadline, boot=record["request"]["operation"] == "boot-production")
        return self._finish(record, journal, task)

    def _finish(self, record, journal, task):
        if record["request"]["operation"] == "boot-production":
            record.update(state="boot-accepted", result=task)
            atomic_json(journal, record)
            if task.get("state") == "done" and task.get("code") != 0:
                raise SafetyError(f"Boot task failed: {task.get('output', '')}")
            return task
        if task.get("state") != "done":
            raise PendingOperation("Recovery operation is not complete")
        record.update(state="complete" if task.get("code") == 0 else "failed", result=task)
        atomic_json(journal, record)
        if task.get("code") != 0:
            raise SafetyError(f"Recovery task failed. Do not retry automatically: {task.get('output', '')}")
        return task

    def execute(self, operation, *, journal, upload=None, target=None, expected_sha256=None, timeout=600):
        if operation not in OPERATIONS:
            raise SafetyError("Unsupported recovery operation")
        if operation in UPLOAD_OPERATIONS and (upload is None or expected_sha256 is None):
            raise SafetyError("Write operations require a file and its expected SHA256")
        if operation not in UPLOAD_OPERATIONS and upload is not None:
            raise SafetyError("Unexpected upload for this operation")
        if target is not None and (operation != "flash-board-data" or target != "factory"):
            raise SafetyError("Only the factory board-data target is supported")
        if operation == "flash-board-data" and target != "factory":
            raise SafetyError("Board-data writes must explicitly target factory")
        file_info = None
        if upload is not None:
            upload = Path(upload)
            if sha256_file(upload) != expected_sha256:
                raise SafetyError("Upload SHA256 does not match the expected artifact")
            size = upload.stat().st_size
            if size <= 0 or (operation == "flash-board-data" and size != 2097152):
                raise SafetyError("Invalid upload size")
            file_info = {"bytes": size, "sha256": expected_sha256}
        journal = Path(journal)
        identity = {"endpoint": self.endpoint, "operation": operation, "target": target, "file": file_info}
        deadline = time.monotonic() + timeout
        if journal.exists():
            record = _read_journal(journal)
            if record.get("identity") != identity:
                raise SafetyError("Operation journal does not match these arguments")
            if record.get("state") == "failed":
                raise SafetyError("A previous operation failed; inspect its journal rather than repeat it")
            return self._resume(record, journal, deadline)
        self.validate_device()
        before = self.get_task()
        if before.get("busy"):
            raise SafetyError("Recovery is busy; do not overlap operations")
        body = {"operation": operation}
        if target:
            body["target"] = target
        if upload is not None:
            received = self._json("/api/upload", binary=upload, timeout=120)
            if not isinstance(received.get("upload_id"), int) or received["upload_id"] <= 0:
                raise TransportError("Invalid upload acknowledgement; no write task was submitted")
            body["upload_id"] = received["upload_id"]
            before = self.get_task()
            if before.get("busy") or before.get("upload_id") != received["upload_id"]:
                raise SafetyError("Upload state changed before the write; no task submitted")
        record = {"schema": 1, "kind": "recovery-operation", "identity": identity,
                  "state": "intent", "before": before, "request": body, "file": file_info}
        atomic_json(journal, record)
        try:
            accepted = self._json("/api/task", body)
            if accepted.get("id") != ((before["id"] + 1) & 0xffffffff):
                raise TransportError("Unexpected accepted task ID")
            if accepted.get("upload_id") != before.get("upload_id"):
                raise TransportError("Upload ID changed during task submission")
        except TransportError as exc:
            record.update(state="uncertain", error=str(exc))
            atomic_json(journal, record)
            raise PendingOperation("Task POST outcome uncertain. Resume the same journal; never repeat the POST.") from exc
        record.update(state="accepted", accepted=accepted)
        atomic_json(journal, record)
        task = self._poll(accepted["id"], deadline, initial=accepted, boot=operation == "boot-production")
        return self._finish(record, journal, task)

    def backup(self, target, kind, size, destination, *, journal=None, timeout=120):
        if kind not in {"mtd", "ubi"} or not re.fullmatch(r"[A-Za-z0-9_.-]+", target or "") or not isinstance(size, int) or size <= 0:
            raise SafetyError("Invalid backup request")
        destination = Path(destination)
        journal = Path(journal) if journal else destination.with_name(destination.name + ".json")
        partial = destination.with_name(destination.name + ".partial")
        identity = {"endpoint": self.endpoint, "target": target, "kind": kind, "bytes": size}
        old = _read_journal(journal) if journal.exists() else None
        if old is not None and old.get("identity") != identity:
            raise SafetyError("Backup journal belongs to different inputs")
        if destination.exists():
            if old and old.get("state") == "complete" and destination.stat().st_size == size and sha256_file(destination) == old["result"]["sha256"]:
                return old["result"]
            raise SafetyError("Existing backup destination is not verified; it will not be overwritten")
        if partial.exists():
            if old is None:
                raise SafetyError("Untracked partial backup; move it aside before retrying")
            partial.replace(partial.with_name(partial.name + ".abandoned-" + uuid.uuid4().hex))
        self.validate_device()
        # A prior read-only backup may still be waiting for its 30-second expiry.
        wait_until = time.monotonic() + 35
        before = self.get_task()
        while before.get("busy"):
            previous_id = (old or {}).get("accepted", {}).get("id")
            if previous_id is None and old and "before" in old:
                # A lost reply to a read-only backup may have created the next
                # session. Waiting for its expiry does not resubmit or cancel it.
                previous_id = (old["before"]["id"] + 1) & 0xffffffff
            if before.get("id") != previous_id or before.get("phase") != "backup-ready" or time.monotonic() >= wait_until:
                raise SafetyError("Recovery is busy with another or unexpired operation")
            time.sleep(self.poll_interval)
            before = self.get_task()
        destination.parent.mkdir(parents=True, exist_ok=True)
        record = {"schema": 1, "kind": "recovery-backup", "identity": identity, "state": "intent", "before": before}
        atomic_json(journal, record)
        try:
            task = self._json("/api/task", {"operation": "backup", "kind": kind, "target": target, "size": size})
            record.update(state="accepted", accepted=task)
            atomic_json(journal, record)
            task = self._poll(task["id"], time.monotonic() + timeout, initial=task)
            if task.get("code") != 0 or task.get("phase") != "backup-ready" or task.get("download_size") != size or not task.get("download_id"):
                raise TransportError(f"Backup not ready: {task}")
            record.update(state="downloading", ready=task)
            atomic_json(journal, record)
            digest = hashlib.sha256()
            with partial.open("xb") as output:
                for offset in range(0, size, CHUNK_SIZE):
                    length = min(CHUNK_SIZE, size - offset)
                    self._download(f"/api/download/{task['download_id']}/{offset}/{length}", length,
                                   output=output, digest=digest, timeout=60)
                    self.progress(f"{target}: {offset + length}/{size} bytes")
                output.flush()
                os.fsync(output.fileno())
            final_task = self.get_task()
            if final_task.get("id") != task["id"] or final_task.get("code") != 0 or final_task.get("busy"):
                raise TransportError("Backup session ended with an error or changed task")
            if partial.stat().st_size != size:
                raise TransportError("Backup file has the wrong final size")
            result = {"path": str(destination), "bytes": size, "sha256": digest.hexdigest(), "task": final_task}
            # A crash between rename and journal commit leaves an unverified file;
            # a subsequent run stops instead of silently trusting or overwriting it.
            partial.replace(destination)
            record.update(state="complete", result=result)
            atomic_json(journal, record)
            return result
        except (TransportError, PendingOperation, OSError, KeyError) as exc:
            record.update(state="interrupted", error=str(exc))
            atomic_json(journal, record)
            raise TransportError(f"Read-only backup interrupted. Resume may restart this backup, never a flash operation: {exc}") from exc
