"""Portable backup/migration CLI; credentials stay in memory."""
import argparse
import getpass
import json
import math
import os
from pathlib import Path
import sys
import time

from . import __version__
from .errors import FlashkitError, SafetyError, TransportError, UnknownHostKey
from .profiles import PROFILE
from .ssh import SSHSession
from .state import Workspace
from .stock import verify_stock_backup
from .util import read_json, sha256_file
from .workflow import Workflow


def parser():
    p = argparse.ArgumentParser(prog="xg2010g-flash", description="XG2010G 原厂备份与 naoki66 20261129 首刷")
    p.add_argument("--version", action="version", version=__version__)
    commands = p.add_subparsers(dest="command", required=True)
    for name in ("prepare", "backup", "flash", "resume", "status", "verify"):
        sub = commands.add_parser(name)
        sub.add_argument("--work-dir", type=Path, required=True, help="设备数据目录，必须在 Git 仓库之外")
        sub.add_argument("--host", default="192.168.0.1", help="原厂和 U-Boot 恢复地址")
        sub.add_argument("--ssh-port", type=int, default=22)
        sub.add_argument("--key-file", type=Path, help="原厂 root SSH 私钥")
        sub.add_argument("--password-env", help="存放原厂密码的环境变量名称")
        sub.add_argument("--accept-host-key", help="事先核验的原厂 SSH SHA256 指纹")
        sub.add_argument("--bind-address", help="原厂/恢复阶段本机 IPv4 地址")
        sub.add_argument("--production-host", default="192.168.1.1")
        sub.add_argument("--production-bind-address", help="新系统阶段本机 IPv4 地址")
        sub.add_argument("--production-host-key", help="事先核验的新系统 SSH SHA256 指纹")
        sub.add_argument("--production-password-env", help="新系统已设密码时，存放其密码的环境变量名称")
        sub.add_argument("--offline", action="store_true", help="只使用工作目录内已校验的刷机文件")
        sub.add_argument("--http-timeout", type=float, default=10)
        sub.add_argument("--wait-timeout", type=float, default=180)
        sub.add_argument("--operation-timeout", type=float, default=600)
        sub.add_argument("--stop-after", choices=["snapshot", "install", "boot"], default="boot")
        sub.add_argument("--yes", action="store_true", help="确认改写引导及系统，不跳过身份/备份检查")
        sub.add_argument("--preserve-password", action="store_true", help="新系统身份验证后沿用本次提供的原厂 root 密码")
        sub.set_defaults(stock_password=None)
    return p


def _valid_secret(value):
    if any(character in value for character in "\r\n\0"):
        raise SafetyError("Password must not contain newline or NUL")
    return value


def _env_secret(name):
    if not name:
        return None
    if name not in os.environ:
        raise SafetyError("The named password environment variable is not set")
    return _valid_secret(os.environ[name])


class Connections:
    def __init__(self, workspace, options):
        self.ws, self.options = workspace, options
        self.password = _env_secret(options.password_env)
        self.production_password = _env_secret(options.production_password_env)
        if options.preserve_password and options.command in {"flash", "resume"} and self.password is None:
            if not sys.stdin.isatty():
                raise SafetyError("--preserve-password requires --password-env in noninteractive mode")
            self.password = _valid_secret(getpass.getpass("需沿用的原厂 root 密码（不保存）: "))
        if options.preserve_password and self.password == "":
            raise SafetyError("A preserved password must not be empty")
        options.stock_password = self.password

    def __call__(self, production):
        o = self.options
        if not production and self.password is None and o.key_file is None:
            if not sys.stdin.isatty():
                raise SafetyError("Noninteractive SSH requires --password-env or --key-file")
            self.password = _valid_secret(getpass.getpass("原厂 root SSH 密码（不保存）: "))
            o.stock_password = self.password
        host = o.production_host if production else o.host
        accepted = o.production_host_key if production else o.accept_host_key
        deadline = time.monotonic() + (o.wait_timeout if production else 15)
        announced = False
        while True:
            session = SSHSession(host, port=22 if production else o.ssh_port,
                password=self.production_password if production else self.password,
                key_filename=None if production else (str(o.key_file) if o.key_file else None),
                known_hosts=self.ws.path / ("production-known_hosts" if production else "stock-known_hosts"),
                accept_host_key=accepted, allow_none_auth=production and self.production_password is None,
                source_address=o.production_bind_address if production else o.bind_address,
                timeout=min(10, max(1, deadline - time.monotonic())))
            try:
                return session.connect()
            except UnknownHostKey as error:
                session.close()
                if not sys.stdin.isatty():
                    raise
                print(f"{host} 的 SSH 主机指纹：{error.fingerprint}")
                if input("请核对直连设备，输入 yes 接受此指纹: ").strip() != "yes":
                    raise SafetyError("SSH host key was not accepted") from error
                accepted = error.fingerprint
            except TransportError as error:
                session.close()
                if not production or "authentication" in str(error).lower() or time.monotonic() >= deadline:
                    raise
                if not announced:
                    print("等待新系统 SSH；需要切换网卡地址。超时后可用相同 --work-dir 运行 resume。")
                    announced = True
                time.sleep(2)


def offline_verify(ws):
    report = verify_stock_backup(ws.path)
    result = {"stock_backup": {key: report[key] for key in ("complete", "covered_bytes", "unread_bytes", "warnings")}}
    snapshot = ws.path / "recovery/snapshot-verified.json"
    if snapshot.exists():
        record = read_json(snapshot)
        data = ws.path / "recovery/post-bootstrap-main.bin"
        if data.stat().st_size != PROFILE["flash_bytes"] or sha256_file(data) != record["sha256"]:
            raise SafetyError("Saved snapshot differs from its recorded hash")
        result["snapshot_verified"] = True
    readback = ws.path / "readback-verified.json"
    if readback.exists():
        records = read_json(readback)
        if len(records) != 3 or {entry["target"] for entry in records} != {"fip", "factory", "fit"}:
            raise SafetyError("Installed readback record must contain exactly the three expected volumes")
        for entry in records:
            data = ws.path / "readback" / (entry["target"] + ".bin")
            if data.stat().st_size != entry["bytes"] or sha256_file(data) != entry["sha256"]:
                raise SafetyError("Saved installed readback differs from its recorded hash")
        result["installed_readbacks_verified"] = True
    print(json.dumps(result, ensure_ascii=False, indent=2))


def main(argv=None):
    options = parser().parse_args(argv)
    try:
        if any(not math.isfinite(getattr(options, name)) or getattr(options, name) <= 0
               for name in ("http_timeout", "wait_timeout", "operation_timeout")):
            raise SafetyError("Timeouts must be positive finite numbers")
        if not 1 <= options.ssh_port <= 65535:
            raise SafetyError("SSH port must be between 1 and 65535")
        with Workspace(options.work_dir) as ws:
            if options.command == "status":
                operations = []
                for path in sorted((ws.path / "operations").glob("*.json")):
                    record = read_json(path)
                    operations.append({"file": path.name, "state": record.get("status", record.get("state"))})
                print(json.dumps({"profile": ws.data.get("profile"),
                                  "checkpoints": list(ws.data.get("checkpoints", {})),
                                  "operations": operations}, ensure_ascii=False, indent=2))
                return 0
            if options.command == "verify":
                offline_verify(ws)
                return 0
            if options.command in {"flash", "resume"} and ws.data.get("write_consent") != PROFILE["id"]:
                print("目标：Gemtek XG2010G 1 GiB / 512 MiB → naoki66 20261129。")
                print("将修改 BL2，并重建 UBI 清除原厂系统。需要匹配的 DC 电源和稳定有线连接。")
                if not options.yes:
                    if not sys.stdin.isatty() or input("输入 FLASH 确认: ").strip() != "FLASH":
                        raise SafetyError("Flash operation was not confirmed")
                ws.data["write_consent"] = PROFILE["id"]
                ws.save()
            workflow = Workflow(ws, options, Connections(ws, options))
            if options.command == "prepare":
                workflow.prepare()
            elif options.command == "backup":
                workflow.backup()
            else:
                workflow.flash(resume=options.command == "resume")
        return 0
    except (FlashkitError, OSError, ValueError, KeyError) as error:
        print("停止：" + str(error), file=sys.stderr)
        print("保留当前工作目录；查看 status 与操作记录。不要删除记录后重试写入。", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\n操作被中断。设备端写入可能仍在进行；保持供电，用相同工作目录运行 resume。", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
