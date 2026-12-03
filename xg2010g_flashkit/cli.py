"""Command line entry point.

The ``root`` subcommand performs stock privilege escalation only; it never
writes firmware. The migration subcommands are layered on top of the same
workspace so a later flash step can reuse the extracted root credentials.
"""
import argparse
import getpass
import json
import sys

from . import __version__
from .bootstrap import (DEFAULT_HOST, ENABLE_TIMEOUT_SECONDS, SAFE_PASSWORD,
                        StockRootClient, WebAPI, inspect_runtime)
from .errors import FlashkitError, SafetyError, TransportError
from .state import Workspace
from .util import atomic_json


def _progress(message):
    print(message, flush=True)


def _ask_password(prompt, confirm=False):
    if not sys.stdin.isatty():
        raise SafetyError("Run interactively to enter the password, or pass it using the documented option")
    first = getpass.getpass(prompt)
    if not first:
        raise SafetyError("No password supplied")
    if confirm and getpass.getpass("Again: ") != first:
        raise SafetyError("Passwords did not match")
    return first


def _ssh_factory(host, *, username=None, password=None, known_hosts=None,
                 accept_host_key=None):
    """Bind this project's Paramiko transport to the bootstrap module."""
    from .ssh import SSHSession

    def factory(**overrides):
        return SSHSession(
            host,
            username=overrides.get("username", username),
            password=overrides.get("password", password),
            known_hosts=known_hosts,
            accept_host_key=accept_host_key,
        )

    return factory


def _stock_ssh(host, web_password, workspace, *, known_hosts=None, accept=None):
    known_hosts = known_hosts or str(workspace.path / "known_hosts")
    return _ssh_factory(host, username="admin", password=web_password,
                        known_hosts=known_hosts, accept_host_key=accept)


def _open_web(args, password):
    api = WebAPI(args.host, password, timeout=args.timeout)
    return api.login()


def command_status(args):
    with Workspace(args.work) as ws:
        data = ws.data
        record = data.get("bootstrap") or {}
        if not record:
            _progress("工作目录里还没有 root 获取记录。")
            return 0
        _progress(json.dumps(record, indent=2, ensure_ascii=False))
        _progress("")
        _progress(f"维护账号 15 分钟超时：{ENABLE_TIMEOUT_SECONDS} 秒，重启后同样失效。")
        _progress("如果 SSH 掉回受限环境，重新执行 enable 即可，不需要重启设备。")
    return 0


def command_inspect(args):
    password = args.web_password or _ask_password("Web 管理员密码: ")
    with Workspace(args.work) as ws:
        _open_web(args, password)
        probe = inspect_runtime(_stock_ssh(args.host, password, ws,
                                           known_hosts=args.known_hosts,
                                           accept=args.accept_host_key))
        _progress(json.dumps(probe, indent=2, ensure_ascii=False))
        ws.data["runtime-probe"] = probe
        ws.save()
    if not probe.get("real_root_verified", False):
        _progress("当前 SSH 处于 8 MiB chroot；请先运行 enable，再重新确认。")
        return 2
    return 0


def command_enable(args):
    password = args.web_password or _ask_password("Web 管理员密码: ")
    with Workspace(args.work) as ws:
        api = _open_web(args, password)
        client = StockRootClient(api, _stock_ssh(args.host, password, ws,
                                                 known_hosts=args.known_hosts,
                                                 accept=args.accept_host_key),
                                 progress=_progress)
        client.enable_maintenance()
        probe = inspect_runtime(_stock_ssh(args.host, password, ws,
                                           known_hosts=args.known_hosts,
                                           accept=args.accept_host_key))
        if not probe.get("real_root_verified", False):
            raise SafetyError(
                "维护账号已启用，但 SSH 仍在 chroot。检查 Device.X_AXON_CLI.Users "
                "是否被改成含 User.3. 的非默认值")
        value = client.read_maintenance_password()
        ws.data["bootstrap"] = {
            "stage": "maintenance-enabled",
            "maintenance_password_read": True,
            "runtime": probe,
            "expires_in_seconds": ENABLE_TIMEOUT_SECONDS,
        }
        ws.save()
        _progress("维护账号已启用，密码已读取。请在 15 分钟内执行 root 子命令。")
    return 0


def command_root(args):
    password = args.web_password or _ask_password("Web 管理员密码: ")
    with Workspace(args.work) as ws:
        record = ws.data.get("bootstrap") or {}
        api = _open_web(args, password)
        ssh = _stock_ssh(args.host, password, ws, known_hosts=args.known_hosts,
                         accept=args.accept_host_key)
        client = StockRootClient(api, ssh, progress=_progress)

        # Re-enable unconditionally: the flag may have expired since a previous
        # run, and re-enabling is idempotent on this firmware.
        client.enable_maintenance()
        value = client.read_maintenance_password()
        client.maint_password = value

        root_password = args.root_password or _ask_password("新的 root 密码: ", confirm=True)
        if not SAFE_PASSWORD.match(root_password):
            raise SafetyError(
                "root 密码只能用 [A-Za-z0-9._~!@^*()+-]，8-64 位；'%' 会被固件当作转义")
        try:
            client.claim_root(password=value)
        except TransportError as exc:
            # Only an authentication rejection justifies re-reading the value
            # store: the stock firmware rotates this password whenever the user
            # object changes. Reusing this retry for transport faults or logic
            # errors would spend another of dropbear's four allowed attempts
            # without changing the outcome, so every other error propagates.
            if "authentication failed" not in str(exc).lower():
                raise
            _progress("维护密码可能已被固件轮换，重新读取一次。")
            value = client.read_maintenance_password()
            client.maint_password = value
            client.claim_root(password=value)
            client.claim_root(password=value)
        client.set_root_password(root_password)

        probe = inspect_runtime(_stock_ssh(args.host, password, ws,
                                           known_hosts=args.known_hosts,
                                           accept=args.accept_host_key))
        record = {
            "stage": "root",
            "runtime": probe,
            "root_password_set": True,
            "maintenance_password_read": True,
            "host": args.host,
            "expires_in_seconds": ENABLE_TIMEOUT_SECONDS,
            "note": "User.5.Enable is not persistent; a reboot or 15 idle minutes reverts to chroot",
        }
        ws.data["bootstrap"] = record
        atomic_json(ws.path / "root-status.json", record)
        ws.checkpoint("root", {"host": args.host})
        _progress("root 已完成。状态保存在 root-status.json，维护密码和 root 密码不会写入记录。")
        _progress("提醒：重启或闲置 15 分钟后 Enable 归零，SSH 会退回受限环境；重跑 root 即可恢复。")
    return 0


def command_verify(args):
    password = args.root_password or _ask_password("root 密码: ")
    with Workspace(args.work) as ws:
        ssh = _ssh_factory(args.host, username="root", password=password,
                           known_hosts=args.known_hosts or str(ws.path / "known_hosts"),
                           accept_host_key=args.accept_host_key)
        probe = inspect_runtime(ssh)
        _progress(json.dumps(probe, indent=2, ensure_ascii=False))
        if not probe.get("real_root_verified", False):
            _progress("root 登录失败：当前处于 chroot，root 账号不存在。请重跑 root 子命令。")
            return 2
        ws.data["verified-root"] = probe
        ws.save()
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="xg2010g-flash",
        description="XG2010G stock root acquisition and firmware migration")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    def common(target):
        target.add_argument("--host", default=DEFAULT_HOST)
        target.add_argument("--work", "--work-dir", dest="work", default="work")
        target.add_argument("--timeout", type=int, default=20)
        target.add_argument("--web-password")
        target.add_argument("--known-hosts")
        target.add_argument("--accept-host-key",
                            help="Exact SHA256 fingerprint to trust on first contact")

    status = sub.add_parser("status", help="Show the recorded bootstrap state")
    status.add_argument("--work", "--work-dir", dest="work", default="work")
    status.set_defaults(func=command_status)

    inspect_cmd = sub.add_parser("inspect", help="Report whether SSH is in chroot or a real root")
    common(inspect_cmd)
    inspect_cmd.set_defaults(func=command_inspect)

    enable = sub.add_parser("enable", help="Enable SSH and the maintenance account")
    common(enable)
    enable.set_defaults(func=command_enable)

    root = sub.add_parser("root", help="Obtain root and persist a root password")
    common(root)
    root.add_argument("--root-password")
    root.set_defaults(func=command_root)

    verify = sub.add_parser("verify", help="Confirm root login reaches a real root")
    common(verify)
    verify.add_argument("--root-password")
    verify.set_defaults(func=command_verify)

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except FlashkitError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
