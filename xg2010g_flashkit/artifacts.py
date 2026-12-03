"""Download fixed release assets and verify every byte before use.

Only release metadata is distributed with this package. Downloaded upstream
executables and images retain their own licenses and stay in the work directory.
"""
from __future__ import annotations

import hashlib
import http.client
import os
from pathlib import Path
import re
import tempfile
from urllib.error import URLError
from urllib.parse import urlsplit
import urllib.request

from .errors import SafetyError, TransportError
from .profiles import PROFILE
from .util import sha256_file

_ROLES = {"installer", "bl2", "fip", "firmware"}
_RESERVED = {"CON", "PRN", "AUX", "NUL"} | {
    f"{prefix}{i}" for prefix in ("COM", "LPT") for i in range(1, 10)
}


def _secure_url(url: str) -> str:
    if not isinstance(url, str):
        raise SafetyError("Artifact URLs must be HTTPS strings")
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.fragment or "\r" in url or "\n" in url):
        raise SafetyError("Artifact downloads and redirects must use HTTPS without credentials")
    return url


class _HTTPSRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _secure_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _entries(profile):
    assets = profile.get("artifacts")
    if not isinstance(assets, dict) or set(assets) != _ROLES:
        raise SafetyError("The profile must specify installer, bl2, fip and firmware")
    names = set()
    for role, item in assets.items():
        name = item.get("filename", "")
        if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name)
                or name.endswith(".") or name.split(".")[0].upper() in _RESERVED):
            raise SafetyError(f"Unsafe artifact filename for {role}")
        if name.casefold() in names:
            raise SafetyError("Artifact filenames collide on a case-insensitive filesystem")
        names.add(name.casefold())
        size = item.get("size")
        digest = item.get("sha256", "")
        if type(size) is not int or size <= 0:
            raise SafetyError(f"Invalid artifact size for {role}")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise SafetyError(f"Invalid SHA256 for {role}")
        _secure_url(item.get("url"))
    return assets


def _verify(path: Path, item, role: str):
    if path.is_symlink() or not path.is_file():
        raise SafetyError(f"Missing or unsafe {role} artifact: {path.name}")
    if path.stat().st_size != item["size"]:
        raise SafetyError(f"Wrong size for {role}: {path.name}; existing file was preserved")
    if sha256_file(path) != item["sha256"]:
        raise SafetyError(f"SHA256 mismatch for {role}: {path.name}; existing file was preserved")


def verify_artifacts(directory: Path, *, profile=PROFILE) -> dict[str, Path]:
    """Verify an offline asset directory. Never modifies its contents."""
    directory = Path(directory).resolve()
    result = {}
    for role, item in _entries(profile).items():
        path = directory / item["filename"]
        _verify(path, item, role)
        result[role] = path
    return result


def download_artifacts(directory: Path, *, profile=PROFILE, progress=print) -> dict[str, Path]:
    """Fetch missing files; refuse to replace any existing invalid artifact.

    Downloads are streamed into private temporary files on the destination
    filesystem. A final filename only appears after the exact length and SHA256
    have both matched the pinned profile. Incomplete temporary files are removed;
    a later invocation may safely restart the read-only download.
    """
    entries = _entries(profile)
    directory = Path(directory).resolve()
    directory.mkdir(parents=True, exist_ok=True)
    opener = urllib.request.build_opener(_HTTPSRedirect())
    result = {}
    for role, item in entries.items():
        path = directory / item["filename"]
        if path.exists() or path.is_symlink():
            _verify(path, item, role)
            result[role] = path
            progress(f"Verified cached {role}: {path.name}")
            continue
        partial = None
        try:
            progress(f"Downloading {role}: {path.name}")
            request = urllib.request.Request(item["url"], headers={"User-Agent": "xg2010g-flashkit/0.1"})
            with opener.open(request, timeout=30) as response:
                _secure_url(response.geturl())
                if response.status != 200:
                    raise TransportError(f"Unexpected HTTP status downloading {role}")
                declared = response.headers.get("Content-Length")
                if declared is not None and declared != str(item["size"]):
                    raise SafetyError(f"Unexpected Content-Length downloading {role}")
                with tempfile.NamedTemporaryFile(mode="wb", prefix="." + path.name + ".",
                                                 suffix=".partial", dir=directory, delete=False) as output:
                    partial = Path(output.name)
                    total = 0
                    digest = hashlib.sha256()
                    while True:
                        chunk = response.read(min(1024 * 1024, item["size"] - total + 1))
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > item["size"]:
                            raise SafetyError(f"Download exceeds pinned size for {role}")
                        output.write(chunk)
                        digest.update(chunk)
                    output.flush()
                    os.fsync(output.fileno())
            if total != item["size"] or digest.hexdigest() != item["sha256"]:
                raise SafetyError(f"Downloaded size or SHA256 mismatch for {role}")
            # Also avoid replacing a file created by another process meanwhile.
            if path.exists() or path.is_symlink():
                _verify(path, item, role)
            else:
                partial.replace(path)
                partial = None
            result[role] = path
            progress(f"Verified downloaded {role}: {path.name}")
        except (OSError, URLError, http.client.HTTPException) as error:
            raise TransportError(f"Unable to download {role}: {type(error).__name__}") from error
        finally:
            if partial is not None:
                partial.unlink(missing_ok=True)
    return result
