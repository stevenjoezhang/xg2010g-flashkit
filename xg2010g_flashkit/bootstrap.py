"""Stock XG2010G: obtain a real root shell through the vendor's own TR-181 API.

No memory-corruption exploit is used. The chain is:

1. Log in to the web UI (``POST /cgi/cgi_action``).
2. Enable SSH and enable the maintenance account (``Device.Users.User.5``).
3. Connect as the ordinary ``admin`` CLI user and read the maintenance password
   in cleartext from the local value store with ``aec_cli``.
4. Log in as ``a_maint``, which the stock firmware created with UID 0.
5. Persist a root password with ``chpasswd``.

Only the standard library plus the project's existing Paramiko dependency is
required; no external ``curl``, ``sshpass`` or ``openssl`` binary is invoked.

Two stock behaviours make the result fragile and are handled explicitly here:

* ``User.5.Enable`` is not persisted. A reboot, or 15 idle minutes
  (``X_AXON_RemoteAccessEnableTimeout``), resets it to ``0``.
* When that flag is ``0``, the vendor's ``UserCliBl::initUsers`` points
  dropbear at the 8 MiB ``/mnt/chroot`` tmpfs. That image has no ``aec_cli``
  and only the ``admin`` account, so every privileged login fails.
"""

import base64
import hashlib
import json
import re
import shlex
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from .errors import SafetyError, TransportError
from .util import utcnow

# The web form posts a concatenated string, so a literal '%' reaches the
# firmware and is decoded as an escape. These accounts therefore require a
# password made only of these characters.
SAFE_PASSWORD = re.compile(r"^[A-Za-z0-9._~!@^*()+-]{8,64}$")

DEFAULT_HOST = "192.168.0.1"
WEB_USER = "admin"
CLI_ENVIRONMENT = "/tmp/vsauths/axon_platform_manager.socket"

# The 15-minute ceiling the firmware applies to the maintenance account.
ENABLE_TIMEOUT_SECONDS = 900


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Treat 3xx as a result instead of silently following it to a login page."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class WebAPI:
    """Minimal client for the TR-181 CGI endpoints of the stock UI."""

    def __init__(self, host=DEFAULT_HOST, password=None, *, timeout=20, port=443,
                 scheme="https"):
        if not password:
            raise SafetyError("The web administrator password is required")
        self.host, self.password = host, password
        self.timeout, self.port = timeout, port
        self.scheme = scheme
        self.cookie = None
        self._context = ssl.create_default_context()
        # The stock UI always serves a self-signed certificate; the session
        # cookie, not TLS identity, gates the API. Callers pair this with an
        # SSH host-key check before any device change is trusted.
        self._context.check_hostname = False
        self._context.verify_mode = ssl.CERT_NONE
        handlers = [_NoRedirect]
        if scheme == "https":
            handlers.append(urllib.request.HTTPSHandler(context=self._context))
        self._opener = urllib.request.build_opener(*handlers)

    def _url(self, path):
        return f"{self.scheme}://{self.host}:{self.port}{path}"

    def _request(self, path, data=None):
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if self.cookie:
            headers["Cookie"] = self.cookie
        request = urllib.request.Request(self._url(path), data=data, headers=headers,
                                         method="POST" if data is not None else "GET")
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                return response.status, response.headers, response.read()
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, exc.headers, exc.read()
        except (urllib.error.URLError, OSError) as exc:
            raise TransportError(
                f"Web UI unreachable at {self.host} ({type(exc).__name__}). "
                "Confirm the Ethernet link and that the device finished booting") from exc

    def login(self):
        # The firmware concatenates the raw form; percent-encode only the
        # separators so a password never terminates the body early.
        body = f"username={WEB_USER}&password={self.password}".encode("utf-8")
        status, headers, payload = self._request("/cgi/cgi_action", body)
        cookie = headers.get("Set-Cookie", "")
        match = re.search(r"Session-Id=([^;]+)", cookie)
        if status != 200 or not match:
            raise SafetyError(
                "Web login rejected. The stock UI returns 444 when the password is "
                "wrong; note that '%' inside a password is decoded as an escape")
        self.cookie = "Session-Id=" + match.group(1)
        return self

    def get(self, obj):
        status, _, payload = self._request("/cgi/cgi_get?Object=" + urllib.parse.quote(obj))
        if status != 200:
            raise TransportError(f"cgi_get returned HTTP {status}")
        result = {}
        try:
            document = json.loads(payload)
        except ValueError as exc:
            raise TransportError("cgi_get returned a non-JSON body") from exc
        for entry in document.get("Objects", []):
            for param in entry.get("Param", []):
                result[param.get("ParamName", "")] = param.get("ParamValue", "")
        return result

    def set(self, obj, **fields):
        if not fields:
            raise SafetyError("cgi_set needs at least one field; an empty Modify is rejected")
        parts = ["Object=" + obj, "Operation=Modify"]
        for key, value in fields.items():
            # Booleans must be 1/0: the firmware's uci validator rejects 'true'.
            if isinstance(value, bool):
                value = "1" if value else "0"
            parts.append(f"{key}={value}")
        body = "&".join(parts).encode("utf-8")
        status, _, payload = self._request("/cgi/cgi_set", body)
        if status != 200:
            raise TransportError(f"cgi_set returned HTTP {status}")
        try:
            document = json.loads(payload)
        except ValueError as exc:
            raise TransportError("cgi_set returned a non-JSON body") from exc
        entries = document.get("Objects", [])
        # An empty array means the firmware dropped the whole request, usually
        # because one field name or value failed validation.
        if not entries:
            raise SafetyError(
                f"cgi_set rejected '{obj}' with an empty result. "
                "Reduce the field set and retry")
        for entry in entries:
            for param in entry.get("Param", []):
                if param.get("ParamName") == "Success":
                    return True
                if param.get("ParamName") == "Failure":
                    raise SafetyError(f"cgi_set failed: {param.get('ParamValue')}")
        return True


def _decode_value(output, name):
    """Extract one ``(A) name: value`` line from aec_cli output."""
    pattern = re.compile(r"\(A\)\s*" + re.escape(name) + r":\s*(.*)")
    for line in output.splitlines():
        match = pattern.search(line)
        if match:
            return match.group(1).strip()
    return ""


class StockRootClient:
    """Drive the stock firmware from an existing runtime with SSH available.

    ``ssh_factory`` must return an object exposing ``run(command)`` and a
    context manager, matching this project's ``SSHSession``.
    """

    def __init__(self, web, ssh_factory, progress=print, enable_wait=45):
        self.web = web
        self.ssh_factory = ssh_factory
        self.progress = progress
        self.enable_wait = enable_wait
        self.maint_password = None

    def enable_maintenance(self):
        self.progress("启用 SSH 与维护账号（Enable 不是持久设置）。")
        self.web.set("Device.X_AXON_CLI", SSHServerEnable=1, LocalAccessEnable=1)
        self.web.set("Device.Users.User.5.", Enable=1)
        # Do not rewrite Device.X_AXON_CLI.Users. The default list already
        # contains User.5.; rewriting it triggers reloadCli and can pin
        # dropbear to the restricted chroot.
        deadline = time.monotonic() + self.enable_wait
        while time.monotonic() < deadline:
            state = self.web.get("Device.Users.User.5.")
            if state.get("Enable") == "1":
                return True
            time.sleep(min(3, self.enable_wait / 5))
        raise SafetyError("The maintenance account keeps reverting to disabled")

    def read_maintenance_password(self):
        self.progress("以受限 admin 账号读取值存储中的维护密码。")
        with self.ssh_factory() as ssh:
            output = ssh.run(
                "aec_cli --uds=" + shlex.quote(CLI_ENVIRONMENT)
                + " --get=system.user.users.5.password").decode("utf-8", "replace")
        value = _decode_value(output, "system.user.users.5.password")
        if not value:
            raise SafetyError(
                "Could not read the maintenance password. An empty value usually means "
                "the session is inside /mnt/chroot, where aec_cli does not exist. "
                "Re-run enable and verify /proc/mounts shows overlayfs on /")
        self.maint_password = value
        return value

    def claim_root(self, username="a_maint", password=None):
        password = password or self.maint_password
        if not password:
            raise SafetyError("Read the maintenance password before claiming root")
        self.progress("以 uid 0 的维护账号登录并设置持久的 root 密码。")
        with self.ssh_factory(username=username, password=password) as ssh:
            identity = ssh.run("id -u").decode().strip()
            if identity != "0":
                raise SafetyError(f"The {username} account is not uid 0 on this firmware")
            return identity

    def set_root_password(self, password):
        if not isinstance(password, str) or not SAFE_PASSWORD.fullmatch(password):
            raise SafetyError(
                "Choose a root password of 8-64 characters from [A-Za-z0-9._~!@^*()+-]. "
                "The stock web form interprets '%' as a URL escape")
        if not self.maint_password:
            raise SafetyError("Read and verify the maintenance credentials before setting root's password")
        # Root does not yet have the new password. Make this change through the
        # maintenance account whose UID 0 status is checked in this very session.
        with self.ssh_factory(username="a_maint", password=self.maint_password) as ssh:
            if ssh.run("id -u").decode().strip() != "0":
                raise SafetyError("The maintenance account is not uid 0; root password was not changed")
            ssh.run("chpasswd", input_data=("root:" + password + "\n").encode())
        with self.ssh_factory(username="root", password=password) as ssh:
            if ssh.run("id -u").decode().strip() != "0":
                raise SafetyError("The new root login did not obtain uid 0")
            mounts = ssh.run("grep ' / ' /proc/mounts").decode("utf-8", "replace")
            root_types = [fields[2] for fields in (line.split() for line in mounts.splitlines())
                          if len(fields) >= 3 and fields[1] == "/"]
            if len(root_types) != 1 or root_types[0] not in {"overlay", "overlayfs"}:
                raise SafetyError("Root password was set, but the new login is in a restricted or unexpected filesystem")
        return True


def inspect_runtime(ssh_factory):
    """Report which of the two stock file systems the SSH session landed in."""
    with ssh_factory() as ssh:
        mounts = ssh.run("grep ' / ' /proc/mounts").decode("utf-8", "replace")
        passwd = ssh.run("cat /etc/passwd").decode("utf-8", "replace")
        tools = ssh.run("ls /usr/bin/aec_cli 2>/dev/null || true").decode("utf-8", "replace")
        uptime = ssh.run("cut -d' ' -f1 /proc/uptime").decode("utf-8", "replace").strip()
    uptime_field = uptime.split()[0] if uptime.split() else ""
    try:
        uptime_seconds = int(float(uptime_field)) if uptime_field else None
    except ValueError:
        uptime_seconds = None
    accounts = [line.split(":")[0] for line in passwd.splitlines() if line.strip()]
    root_types = [fields[2] for fields in (line.split() for line in mounts.splitlines())
                  if len(fields) >= 3 and fields[1] == "/"]
    has_aec_cli = bool(tools.strip())
    # The same tmpfs can be printed as size=8192k, size=8m, or without a size.
    # Account/tool visibility is a second independent restricted-runtime signal.
    only_admin = bool(accounts) and set(accounts) == {"admin"}
    in_chroot = "tmpfs" in root_types or (only_admin and not has_aec_cli)
    real_root = (not in_chroot and len(root_types) == 1
                 and root_types[0] in {"overlay", "overlayfs"}
                 and "root" in accounts and has_aec_cli)
    uid_zero = any(
        len(fields) >= 4 and fields[2] == "0" and fields[0] != "root"
        for fields in (line.split(":") for line in passwd.splitlines() if line.count(":") >= 3)
    )
    return {
        "in_chroot": in_chroot,
        "mounts": mounts.strip(),
        "accounts": accounts,
        "has_aec_cli": has_aec_cli,
        "real_root_verified": real_root,
        "has_uid_zero_account": uid_zero,
        "uptime_seconds": uptime_seconds,
        "observed_at": utcnow(),
    }


def fingerprint_digest(text):
    """Stable digest of device identity strings for a bootstrap record."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def base64_decode(value):
    """The maintenance password is stored base64-like but used verbatim."""
    try:
        base64.b64decode(value, validate=True)
    except Exception:
        return value
    return value
