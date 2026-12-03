"""Durable checkpoints and a process lock on Windows, Linux and macOS."""
import os
from pathlib import Path

from .errors import SafetyError
from .util import atomic_json, private_dir, read_json, utcnow


class Workspace:
    def __init__(self, path):
        self.path = Path(path).expanduser().resolve()
        for parent in (self.path, *self.path.parents):
            if (parent / ".git").exists():
                raise SafetyError("Use a work directory outside any Git repository: backups contain device credentials")
        private_dir(self.path)
        self.state_path = self.path / "state.json"
        self.lockfile = None
        self.data = {}

    def __enter__(self):
        self.lockfile = (self.path / ".lock").open("a+b")
        try:
            self.lockfile.seek(0, os.SEEK_END)
            if self.lockfile.tell() == 0:
                self.lockfile.write(b"\0")
                self.lockfile.flush()
            self.lockfile.seek(0)
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(self.lockfile.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.lockfile.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            self.lockfile.close()
            self.lockfile = None
            raise SafetyError("Another process holds this workspace lock") from exc
        try:
            if self.state_path.exists():
                self.data = read_json(self.state_path)
                if self.data.get("schema") != 1:
                    raise SafetyError("Unsupported workspace schema")
            else:
                self.data = {"schema": 1, "created_at": utcnow(), "checkpoints": {}}
                self.save()
        except Exception:
            self.__exit__(None, None, None)
            raise
        return self

    def __exit__(self, *_):
        if self.lockfile is not None:
            if os.name == "nt":
                import msvcrt
                self.lockfile.seek(0)
                msvcrt.locking(self.lockfile.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.lockfile.fileno(), fcntl.LOCK_UN)
            self.lockfile.close()
            self.lockfile = None

    def save(self):
        self.data["updated_at"] = utcnow()
        atomic_json(self.state_path, self.data)

    def checkpoint(self, name, details=None):
        self.data["checkpoints"][name] = {"at": utcnow(), "details": details or {}}
        self.save()

    def completed(self, name):
        return name in self.data.get("checkpoints", {})

    def journal(self, name):
        return self.path / "operations" / (name + ".json")
