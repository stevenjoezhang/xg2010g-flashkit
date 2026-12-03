"""Shared command dispatcher for optional root acquisition and migration."""
import argparse
import sys

from . import __version__

MIGRATION_COMMANDS = {"prepare", "backup", "flash", "resume", "status", "verify"}
ROOT_COMMANDS = {"root": "root", "enable": "enable", "inspect": "inspect",
                 "root-status": "status", "verify-root": "verify"}


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(prog="xg2010g-flash", description="XG2010G 原厂 root 与备份/刷机统一入口")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command")
    descriptions = {
        "prepare": "下载并校验固定刷机文件", "backup": "只读备份原厂设备",
        "flash": "备份后首刷", "resume": "恢复同一工作目录中的迁移流程",
        "status": "离线查看迁移检查点", "verify": "离线验证备份与回读",
        "inspect": "检查原厂 SSH 是否处于受限环境", "enable": "启用原厂 SSH/维护账户",
        "root": "执行原厂 root 获取流程", "root-status": "查看 root 获取记录",
        "verify-root": "在线验证原厂 root 登录",
    }
    for name, description in descriptions.items():
        sub.add_parser(name, help=description, add_help=False)
    if not args or args[0] in {"-h", "--help", "--version"}:
        if args == ["--version"]:
            print(__version__)
        else:
            parser.print_help()
        return 0
    if args[0] in MIGRATION_COMMANDS:
        from .migration_cli import main as migration_main
        return migration_main(args)
    if args[0] in ROOT_COMMANDS:
        from .cli import main as root_main
        return root_main([ROOT_COMMANDS[args[0]], *args[1:]])
    parser.error("unknown command: " + args[0])
