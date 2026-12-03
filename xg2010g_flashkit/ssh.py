"""Portable SSH transport. Credentials stay in memory; binary reads use no PTY."""
import base64
import hashlib
import io
import os
import shlex
import socket
import time
import uuid
from pathlib import Path, PurePosixPath

from .errors import SafetyError, TransportError, UnknownHostKey
from .util import private_dir, sha256_file


def fingerprint(key):
    return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")


class SSHSession:
    def __init__(self, host, *, port=22, username="root", password=None,
                 key_filename=None, known_hosts, accept_host_key=None,
                 source_address=None, timeout=15, allow_none_auth=False):
        self.host, self.port, self.username = host, port, username
        self.password = password
        self.key_filename = None if key_filename is None else str(key_filename)
        self.known_hosts = Path(known_hosts)
        self.accept_host_key = accept_host_key
        self.source_address, self.timeout = source_address, timeout
        self.allow_none_auth = allow_none_auth
        self.client = None
        self.host_key_fingerprint = None
        self._background_channels = []

    def connect(self):
        if (not isinstance(self.username, str) or not self.username
                or any(c in self.username for c in "\n\r\x00")):
            raise SafetyError("SSH username must be a nonempty account name")
        try:
            import paramiko
        except ImportError as exc:
            raise TransportError("SSH requires the Python package Paramiko; install this project's dependencies") from exc
        if self.client is not None:
            return self
        owner = self

        class PinnedPolicy(paramiko.MissingHostKeyPolicy):
            def missing_host_key(self, client, hostname, key):
                actual = fingerprint(key)
                if owner.accept_host_key != actual:
                    raise UnknownHostKey(
                        f"Untrusted SSH host key for {hostname}: {actual}. Verify it before accepting.", actual)
                client.get_host_keys().add(hostname, key.get_name(), key)

        client = paramiko.SSHClient()
        private_dir(self.known_hosts.parent)
        if self.known_hosts.is_symlink():
            raise SafetyError("The workspace known_hosts file must not be a symlink")
        if self.known_hosts.exists():
            client.load_host_keys(str(self.known_hosts))
        client.set_missing_host_key_policy(PinnedPolicy())
        sock = None
        try:
            source = (self.source_address, 0) if self.source_address else None
            sock = socket.create_connection((self.host, self.port), self.timeout, source_address=source)
            extra = {}
            if self.allow_none_auth and self.password is None and self.key_filename is None:
                from paramiko.auth_strategy import AuthStrategy, NoneAuth

                class ExplicitNoneAuth(AuthStrategy):
                    def get_sources(strategy_self):
                        yield NoneAuth(username=owner.username)

                extra["auth_strategy"] = ExplicitNoneAuth(ssh_config=None)
            client.connect(self.host, port=self.port, username=self.username,
                           password=self.password, key_filename=self.key_filename,
                           look_for_keys=False, allow_agent=False, sock=sock,
                           timeout=self.timeout, banner_timeout=self.timeout,
                           auth_timeout=self.timeout, channel_timeout=self.timeout, **extra)
            transport = client.get_transport()
            if transport is None or not transport.is_authenticated():
                raise TransportError("SSH did not establish an authenticated transport")
            self.host_key_fingerprint = fingerprint(transport.get_remote_server_key())
            # Save an explicitly accepted key only after authentication succeeds.
            client.save_host_keys(str(self.known_hosts))
            if os.name != "nt":
                self.known_hosts.chmod(0o600)
            transport.set_keepalive(15)
            self.client = client
            return self
        except (UnknownHostKey, SafetyError, TransportError):
            client.close()
            if sock is not None:
                sock.close()
            raise
        except paramiko.BadHostKeyException as exc:
            client.close()
            raise SafetyError("SSH host key changed; refusing to send credentials to this host") from exc
        except paramiko.AuthenticationException as exc:
            client.close()
            raise TransportError("SSH authentication failed. Check the account and whether stock SSH is in its restricted chroot") from exc
        except (OSError, paramiko.SSHException) as exc:
            client.close()
            raise TransportError(f"SSH connection failed ({type(exc).__name__})") from exc

    def close(self):
        for channel in self._background_channels:
            channel.close()
        self._background_channels.clear()
        if self.client is not None:
            self.client.close()
            self.client = None

    def __enter__(self):
        return self.connect()

    def __exit__(self, *args):
        self.close()

    def _channel(self, command):
        if self.client is None:
            raise TransportError("SSH session is not connected")
        transport = self.client.get_transport()
        if transport is None or not transport.is_active():
            raise TransportError("SSH transport disconnected")
        try:
            channel = transport.open_session(timeout=self.timeout)
            channel.settimeout(1)
            channel.exec_command(command)
            return channel
        except Exception as exc:
            raise TransportError(f"Could not start remote command ({type(exc).__name__})") from exc

    def _pump(self, channel, output, *, timeout, input_stream=None, output_limit=None):
        """Drain both SSH windows while optionally feeding stdin; no local select/fd assumptions."""
        count, digest, errors = 0, hashlib.sha256(), bytearray()
        last_activity = time.monotonic()
        pending = b""
        input_done = input_stream is None
        if input_done:
            channel.shutdown_write()
        try:
            while True:
                progressed = False
                if not input_done and channel.send_ready():
                    if not pending:
                        pending = input_stream.read(32768)
                    if pending:
                        sent = channel.send(pending)
                        if sent == 0:
                            raise TransportError("SSH closed during upload")
                        pending = pending[sent:]
                        progressed = True
                    else:
                        channel.shutdown_write()
                        input_done = True
                # Bound each drain pass so stderr and upload are never starved.
                for _ in range(16):
                    if not channel.recv_ready():
                        break
                    chunk = channel.recv(65536)
                    if not chunk:
                        break
                    count += len(chunk)
                    if output_limit is not None and count > output_limit:
                        raise TransportError("Remote command exceeded its output limit")
                    output.write(chunk)
                    digest.update(chunk)
                    progressed = True
                for _ in range(16):
                    if not channel.recv_stderr_ready():
                        break
                    chunk = channel.recv_stderr(65536)
                    if not chunk:
                        break
                    # Keep draining beyond the diagnostic limit to avoid deadlock.
                    if len(errors) < 65536:
                        errors.extend(chunk[:65536 - len(errors)])
                    progressed = True
                if progressed:
                    last_activity = time.monotonic()
                if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                    status = channel.recv_exit_status()
                    if status != 0 or not input_done:
                        raise TransportError(f"Remote command failed (exit {status}); no output was accepted as complete")
                    return {"bytes": count, "sha256": digest.hexdigest(),
                            "stderr": errors.decode("utf-8", errors="replace"), "exit_status": status}
                if time.monotonic() - last_activity > timeout:
                    raise TransportError(f"SSH transfer made no progress for {timeout} seconds")
                if not progressed:
                    time.sleep(0.01)
        except (OSError, EOFError) as exc:
            raise TransportError(f"SSH transfer interrupted ({type(exc).__name__})") from exc
        finally:
            channel.close()

    def run(self, command, timeout=60, input_data=None):
        output = io.BytesIO()
        self._pump(self._channel(command), output, timeout=timeout,
                   input_stream=None if input_data is None else io.BytesIO(input_data),
                   output_limit=16 * 1024 * 1024)
        return output.getvalue()

    def stream(self, command, destination, timeout=120, expected_size=None):
        destination = Path(destination)
        private_dir(destination.parent)
        partial = destination.with_name(destination.name + ".partial")
        if destination.exists() or destination.is_symlink() or partial.is_symlink():
            raise SafetyError("Refusing to overwrite an existing or symlinked backup file")
        if partial.exists():
            partial.unlink()  # Only this command's incomplete temporary file is replaced.
        try:
            with partial.open("xb") as output:
                if os.name != "nt":
                    partial.chmod(0o600)
                result = self._pump(self._channel(command), output, timeout=timeout,
                                    output_limit=expected_size)
                if expected_size is not None and result["bytes"] != expected_size:
                    raise TransportError(f"Short backup: expected {expected_size}, received {result['bytes']}")
                output.flush()
                os.fsync(output.fileno())
            partial.replace(destination)
            return result
        except BaseException:
            if partial.exists() and not partial.is_symlink():
                partial.unlink()
            raise

    def upload(self, local, remote):
        local = Path(local)
        if (not remote.startswith("/tmp/") or ".." in PurePosixPath(remote).parts
                or any(c in remote for c in "\n\r\x00")):
            raise SafetyError("Uploads are restricted to the device's /tmp directory")
        command = "umask 077; cat > " + shlex.quote(remote)
        with local.open("rb") as source:
            self._pump(self._channel(command), io.BytesIO(), timeout=120,
                       input_stream=source, output_limit=1024)
        actual = self.run("sha256sum " + shlex.quote(remote)).decode().split()[0]
        expected = sha256_file(local)
        if actual != expected:
            raise SafetyError("Uploaded installer checksum mismatch")
        return {"bytes": local.stat().st_size, "sha256": expected, "remote": remote}

    def start_installer(self, remote="/tmp/an758x-stock2ubi"):
        """Explicit mutation: starts the tool which loads its MTD write-unlock module."""
        if (not remote.startswith("/tmp/") or ".." in PurePosixPath(remote).parts
                or any(c in remote for c in "\n\r\x00")):
            raise SafetyError("Installer path must be inside /tmp")
        # A lost SSH connection must never terminate a potentially active NAND write.
        # Ignoring HUP survives exec; stdio is disconnected from the SSH channel.
        logfile = "/tmp/xg2010g-stock2ubi-" + uuid.uuid4().hex + ".log"
        if self.run("pidof an758x-stock2ubi 2>/dev/null || true").strip():
            raise SafetyError("Stock2UBI is already running; inspect its state instead of starting a second instance")
        # Keep the PID print in the outer shell and group the background command explicitly.
        command = ("umask 077; chmod 700 " + shlex.quote(remote) + " || exit; "
                   ": >" + shlex.quote(logfile) + " || exit; "
                   "(trap '' HUP; exec " + shlex.quote(remote) + " >" + shlex.quote(logfile) +
                   " 2>&1 </dev/null) & printf '%s\\n' \"$!\"")
        pid = self.run(command).decode().strip()
        if not pid.isdigit():
            raise TransportError("Installer launch did not return a process ID")
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            combined = self.run("cat " + shlex.quote(logfile))
            if b"MTD unlock failed" in combined:
                raise SafetyError("Installer could not unlock MTD writes; do not submit boot images")
            if b"MTD write protection cleared" in combined and b"Stock2UBI listening" in combined:
                self.run("kill -0 " + pid)
                return {"pid": int(pid), "log": logfile, "detached": True}
            if len(combined) > 65536:
                raise TransportError("Unexpectedly large installer startup output")
            self.run("kill -0 " + pid)
            time.sleep(0.2)
        raise TransportError("Installer startup did not confirm both MTD unlock and listening")
