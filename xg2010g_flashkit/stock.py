"""Read-only stock inspection and resumable, device-bound backup acquisition."""
import hashlib
import logging
import re
import shlex
import tarfile
from pathlib import Path

from .errors import SafetyError
from .util import atomic_json, contained_path, private_dir, read_json, sha256_file, utcnow

LOG = logging.getLogger(__name__)
PROFILE = "xg2010g-stock-1.0.0.13"
NAND_BYTES = 0x20000000
PARTITIONS = [
    {"index": 0, "name": "bootloader", "offset": 0, "bytes": 0x200000},
    {"index": 1, "name": "uenv", "offset": 0x200000, "bytes": 0x200000},
    {"index": 2, "name": "dsd", "offset": 0x400000, "bytes": 0x200000},
    {"index": 5, "name": "tclinux", "offset": 0x600000, "bytes": 0x4000000},
    {"index": 8, "name": "tclinux_slave", "offset": 0x4600000, "bytes": 0x4000000},
    {"index": 9, "name": "system", "offset": 0x8600000, "bytes": 0x13800000},
]
MTD_SNAPSHOT = """for d in /sys/class/mtd/mtd[0-9]*; do
 case "$d" in *ro) continue;; esac
 [ -r "$d/name" ] || continue
 echo "$d"
 for f in name size offset erasesize writesize oobsize bad_blocks bbt_blocks ecc_failures corrected_bits; do
  if [ -r "$d/$f" ]; then printf '%s=' "$f"; cat "$d/$f"; fi
 done
done"""
UBI_SNAPSHOT = """for d in /sys/class/ubi/ubi[0-9]*_[0-9]*; do
 [ -r "$d/name" ] || continue
 echo "$d"
 for f in name data_bytes reserved_ebs usable_eb_size; do
  if [ -r "$d/$f" ]; then printf '%s=' "$f"; cat "$d/$f"; fi
 done
done"""
CONFIG_HASHES = """for p in /etc/config/network /etc/config/system /etc/config/dropbear /etc/shadow /tmp/dsd.env; do
 [ ! -f "$p" ] || sha256sum "$p"
done"""
REQUIRED_TOOLS = 'for tool in dd sha256sum nanddump tar ubinfo; do command -v "$tool" >/dev/null || exit 1; done'


def _text(ssh, command, timeout=60):
    return ssh.run(command, timeout=timeout).decode("utf-8", errors="replace")


def _hash(ssh, path):
    value = _text(ssh, "sha256sum " + shlex.quote(path), timeout=600).split()
    if not value or not re.fullmatch(r"[a-fA-F0-9]{64}", value[0]):
        raise SafetyError("Device returned an invalid SHA-256 result")
    return value[0].lower()


def _parse_sysfs(text, prefix):
    records, current = {}, None
    for line in text.splitlines():
        if line.startswith(prefix):
            name = line.rsplit("/", 1)[-1]
            if name in records:
                raise SafetyError("Duplicate sysfs device record")
            current = records[name] = {}
        elif current is not None and "=" in line:
            key, value = line.split("=", 1)
            current[key] = value
    return records


def preflight(ssh):
    """Require the tested stock profile and real uid 0; never change root or reboot."""
    if getattr(ssh, "username", "root") != "root":
        raise SafetyError("Stock backup and migration require the root SSH account")
    if _text(ssh, "id -u").strip() != "0":
        raise SafetyError("A real root shell is required; stock SSH may be in its restricted chroot")
    architecture = _text(ssh, "uname -m").strip()
    kernel = _text(ssh, "uname -r").strip()
    firmware = _text(ssh, "cat /etc/version").strip()
    if (architecture, kernel, firmware) != ("aarch64", "5.4.55", "XG2010G_fw_1.0.0.13"):
        raise SafetyError("Device is not the tested XG2010G stock aarch64 / 5.4.55 / 1.0.0.13 profile")
    meminfo = _text(ssh, "cat /proc/meminfo")
    match = re.search(r"^MemTotal:\s+(\d+)\s+kB$", meminfo, re.M)
    memory_kib = int(match[1]) if match else 0
    if not 768 * 1024 <= memory_kib < 1024 * 1024:
        raise SafetyError("Stock memory report does not match the tested 1 GiB model")
    proc_mtd = _text(ssh, "cat /proc/mtd")
    sysfs = _text(ssh, MTD_SNAPSHOT)
    dmesg = _text(ssh, "dmesg")
    if not ("_SPI_NAND_DEVICE_ID_W25N04K" in dmesg and
            "Flash Size=0x20000000" in dmesg and
            "erase size: 128 KiB, page size: 2048, OOB size: 128" in dmesg):
        raise SafetyError("NAND identification/geometry is not the tested Winbond 512 MiB device")
    records = _parse_sysfs(sysfs, "/sys/class/mtd/")
    for part in PARTITIONS:
        index, name = part["index"], part["name"]
        match = re.search(rf'^mtd{index}: ([0-9a-fA-F]+) ([0-9a-fA-F]+) "([^"]+)"$', proc_mtd, re.M)
        record = records.get(f"mtd{index}", {})
        expected = {"name": name, "size": str(part["bytes"]), "offset": str(part["offset"]),
                    "erasesize": "131072", "writesize": "2048", "oobsize": "128"}
        if (not match or int(match[1], 16) != part["bytes"] or int(match[2], 16) != 131072
                or match[3] != name or any(record.get(k) != v for k, v in expected.items())):
            raise SafetyError(f"Unexpected geometry for stock partition {name}")
        if int(record.get("ecc_failures", "-1")) != 0:
            raise SafetyError(f"Stock partition {name} reports ECC failures or has no ECC counter")
    if records["mtd0"].get("bad_blocks") != "0":
        raise SafetyError("Stock bootloader partition reports bad blocks; the first-block write is not approved")
    _text(ssh, REQUIRED_TOOLS)
    host_key = getattr(ssh, "host_key_fingerprint", None)
    if not isinstance(host_key, str) or not host_key.startswith("SHA256:"):
        raise SafetyError("SSH host identity was not pinned")
    identity = {"host_key_sha256": host_key, "bootloader_sha256": _hash(ssh, "/dev/mtd0ro"),
                "dsd_sha256": _hash(ssh, "/dev/mtd2ro")}
    return {"profile": PROFILE, "model": "Gemtek XG2010G", "architecture": architecture,
            "kernel": kernel, "firmware": firmware, "memory_kib": memory_kib,
            "nand_bytes": NAND_BYTES, "page_bytes": 2048, "oob_bytes": 128,
            "erase_bytes": 131072, "partitions": [dict(p) for p in PARTITIONS], "identity": identity,
            "metadata": {"proc_mtd": proc_mtd, "mtd_sysfs": sysfs, "dmesg": dmesg, "meminfo": meminfo}}


def _backup_root(workdir):
    path = Path(workdir)
    return path if path.name == "stock" and (path / "manifest.json").exists() else path / "stock"


def _entry_path(root, relative):
    if (not isinstance(relative, str) or "\\" in relative or Path(relative).is_absolute()
            or re.match(r"^[A-Za-z]:", relative) or ".." in relative.split("/")):
        raise SafetyError("Invalid backup manifest path")
    raw = root
    for part in relative.split("/"):
        raw = raw / part
        if raw.is_symlink():
            raise SafetyError("Backup paths must not traverse symlinks")
    return contained_path(root, relative)


def _file_valid(root, entry):
    path = _entry_path(root, entry["path"])
    if not path.is_file() or path.stat().st_size != entry.get("bytes"):
        raise SafetyError(f"Backup file is missing or has the wrong size: {entry['path']}")
    if sha256_file(path) != entry.get("sha256"):
        raise SafetyError(f"Backup checksum mismatch: {entry['path']}")
    return path


def _oob_digest(path, expected_size):
    digest, count = hashlib.sha256(), 0
    with path.open("rb") as source:
        while True:
            page = source.read(2176)
            if not page:
                break
            if len(page) != 2176:
                raise SafetyError("Truncated NAND page/OOB capture")
            digest.update(page[:2048])
            count += 2048
    if count != expected_size:
        raise SafetyError("NAND page/OOB capture has the wrong number of pages")
    return digest.hexdigest()


def _discover_volumes(ssh):
    records = _parse_sysfs(_text(ssh, UBI_SNAPSHOT), "/sys/class/ubi/")
    volumes = []
    for device, record in sorted(records.items()):
        if not re.fullmatch(r"ubi\d+_\d+", device) or not re.fullmatch(r"[A-Za-z0-9_.-]+", record.get("name", "")):
            raise SafetyError("Unexpected UBI device or volume name")
        try:
            size = int(record["data_bytes"])
            capacity = int(record["reserved_ebs"]) * int(record["usable_eb_size"])
        except (KeyError, ValueError) as exc:
            raise SafetyError("UBI sysfs does not expose reliable volume lengths") from exc
        if not 0 < size <= capacity <= NAND_BYTES:
            raise SafetyError("Invalid UBI volume size")
        volumes.append({"device": device, "name": record["name"], "bytes": size})
    if not {"rootfs_data", "config", "log"}.issubset({v["name"] for v in volumes}):
        raise SafetyError("Required stock UBI volumes were not discovered")
    return volumes


def backup_stock(ssh, workdir):
    """Resume complete files only after rechecking their hashes and the device identity."""
    device = preflight(ssh)
    root = private_dir(Path(workdir) / "stock")
    manifest_path = root / "manifest.json"
    if manifest_path.exists():
        manifest = read_json(manifest_path)
        if manifest.get("schema") != 1 or manifest.get("profile") != PROFILE or manifest.get("identity") != device["identity"]:
            raise SafetyError("Existing backup belongs to another device or schema")
        if manifest.get("complete"):
            verify_stock_backup(workdir)
            return manifest
    else:
        manifest = {"schema": 1, "profile": PROFILE, "identity": device["identity"],
                    "started_at": utcnow(), "complete": False, "atomic_snapshot": False,
                    "whole_chip_backup_complete": False, "covered_interval": [0, 0x1BE00000],
                    "unread_interval": [0x1BE00000, NAND_BYTES], "device": device,
                    "captures": [], "warnings": ["Stock NAND/OOB is mediated by the vendor driver and BMT mapping.",
                        "System, UBI and configuration are online captures, not a point-in-time filesystem snapshot."]}
        atomic_json(manifest_path, manifest)

    def save():
        atomic_json(manifest_path, manifest)

    def capture(relative, command, size=None):
        matches = [e for e in manifest["captures"] if e["path"] == relative]
        if len(matches) > 1:
            raise SafetyError("Duplicate capture entries in backup manifest")
        if matches and matches[0].get("complete"):
            entry = matches[0]
            if entry.get("command") != command or entry.get("expected_bytes") != size:
                raise SafetyError("Existing capture parameters differ from this backup plan")
            _file_valid(root, entry)
            return entry
        target = _entry_path(root, relative)
        if target.exists():
            raise SafetyError(f"Uncommitted backup file exists: {relative}; preserve it separately before resuming")
        entry = matches[0] if matches else {"path": relative}
        entry.update(command=command, expected_bytes=size, started_at=utcnow(), complete=False)
        if not matches:
            manifest["captures"].append(entry)
        save()
        LOG.info("Backing up %s", relative)
        result = ssh.stream(command, target, timeout=180, expected_size=size)
        entry.update(result, complete=True, ended_at=utcnow())
        # stderr is private diagnostic data in this private workspace, never console output.
        save()
        return entry

    capture("metadata/proc-mtd.txt", "cat /proc/mtd")
    capture("metadata/mtd-before.txt", MTD_SNAPSHOT)
    capture("metadata/dmesg-before.txt", "dmesg")
    capture("metadata/ubinfo-before.txt", "ubinfo -a")
    capture("metadata/mounts.txt", "cat /proc/mounts")
    capture("metadata/config-hashes-before.txt", CONFIG_HASHES)
    for part in PARTITIONS:
        index, name, size = part["index"], part["name"], part["bytes"]
        entry = capture(f"partitions/{name}.bin", f"dd if=/dev/mtd{index}ro bs=131072", size)
        entry["offset"] = part["offset"]
        source_hash = _hash(ssh, f"/dev/mtd{index}ro")
        entry.update(source_sha256=source_hash, source_hash_matches=source_hash == entry["sha256"])
        save()
        if not entry["source_hash_matches"]:
            if name != "system":
                raise SafetyError(f"Stable partition {name} changed between reads; do not flash")
            warning = "Online system partition differed on the independent source read; the complete captured file is retained."
            if warning not in manifest["warnings"]:
                manifest["warnings"].append(warning)
        if name in {"bootloader", "dsd"} and entry["sha256"] != device["identity"][name + "_sha256"]:
            raise SafetyError("Device identity changed during backup")
    for part in PARTITIONS:
        index, name, size = part["index"], part["name"], part["bytes"]
        entry = capture(f"data-oob/{name}.data-oob.bin",
                        f"nanddump --bb=dumpbad --oob --length={size} /dev/mtd{index}", size // 2048 * 2176)
        entry["main_data_sha256"] = _oob_digest(root / entry["path"], size)
        original = next(e for e in manifest["captures"] if e["path"] == f"partitions/{name}.bin")
        entry["main_data_matches"] = entry["main_data_sha256"] == original["sha256"]
        save()
        if not entry["main_data_matches"]:
            if name != "system":
                raise SafetyError(f"OOB data view disagrees with stable partition {name}; do not flash")
            warning = "Online system OOB/main data differs from the earlier logical main-area capture."
            if warning not in manifest["warnings"]:
                manifest["warnings"].append(warning)
    volumes = _discover_volumes(ssh)
    if manifest.get("ubi_volumes") not in (None, volumes):
        raise SafetyError("Stock UBI geometry changed while resuming backup")
    manifest["ubi_volumes"] = volumes
    save()
    for volume in volumes:
        capture(f"ubi-volumes/{volume['device']}-{volume['name']}.bin",
                f"dd if=/dev/{volume['device']} bs=126976", volume["bytes"])
    capture("configuration/live-config.tar.gz", "tar -C / -czf - etc overlay/upper mnt/config tmp/dsd.env")
    capture("metadata/config-hashes-after.txt", CONFIG_HASHES)
    capture("metadata/mtd-after.txt", MTD_SNAPSHOT)
    capture("metadata/dmesg-after.txt", "dmesg")
    capture("metadata/ubinfo-after.txt", "ubinfo -a")
    manifest["complete"] = True
    manifest["ended_at"] = utcnow()
    save()
    try:
        verify_stock_backup(workdir)
    except Exception:
        manifest["complete"] = False
        save()
        raise
    return manifest


def verify_stock_backup(workdir):
    root = _backup_root(workdir)
    manifest = read_json(root / "manifest.json")
    if manifest.get("schema") != 1 or manifest.get("profile") != PROFILE or not manifest.get("complete"):
        raise SafetyError("Stock backup manifest is incompatible or incomplete")
    if manifest.get("whole_chip_backup_complete") is not False or manifest.get("covered_interval") != [0, 0x1BE00000]:
        raise SafetyError("Unexpected backup coverage claim")
    captures = manifest.get("captures", [])
    entries = {e["path"]: e for e in captures}
    if len(entries) != len(captures) or not captures:
        raise SafetyError("Backup manifest has duplicate or missing captures")
    for entry in captures:
        if not entry.get("complete"):
            raise SafetyError("A backup capture is incomplete")
        _file_valid(root, entry)
    for relative in ("metadata/proc-mtd.txt", "metadata/mtd-before.txt", "metadata/mtd-after.txt",
                     "metadata/dmesg-before.txt", "metadata/dmesg-after.txt", "metadata/ubinfo-before.txt",
                     "metadata/ubinfo-after.txt", "metadata/mounts.txt", "metadata/config-hashes-before.txt",
                     "metadata/config-hashes-after.txt"):
        if relative not in entries:
            raise SafetyError("Required stock metadata capture is missing")
    before = _parse_sysfs((root / "metadata/mtd-before.txt").read_text(encoding="utf-8"), "/sys/class/mtd/")
    after = _parse_sysfs((root / "metadata/mtd-after.txt").read_text(encoding="utf-8"), "/sys/class/mtd/")
    for part in PARTITIONS:
        key = f"mtd{part['index']}"
        if after.get(key, {}).get("ecc_failures") != "0":
            raise SafetyError("NAND driver reported ECC failures during backup")
        if after.get(key, {}).get("bad_blocks") != before.get(key, {}).get("bad_blocks"):
            raise SafetyError("NAND driver bad-block report changed during backup")
    for part in PARTITIONS:
        name, size = part["name"], part["bytes"]
        entry = entries.get(f"partitions/{name}.bin", {})
        oob = entries.get(f"data-oob/{name}.data-oob.bin", {})
        if entry.get("bytes") != size or entry.get("offset") != part["offset"] or oob.get("bytes") != size // 2048 * 2176:
            raise SafetyError(f"Backup is missing complete {name} main/OOB data")
        actual_oob = _oob_digest(root / oob["path"], size)
        if name != "system" and (not entry.get("source_hash_matches") or
                                 entry.get("source_sha256") != entry["sha256"] or actual_oob != entry["sha256"]):
            raise SafetyError(f"Stable partition {name} failed independent read/OOB verification")
        if name in {"bootloader", "dsd"} and entry["sha256"] != manifest.get("identity", {}).get(name + "_sha256"):
            raise SafetyError("Backup data does not match its device identity")
    volume_names = set()
    for volume in manifest.get("ubi_volumes", []):
        relative = f"ubi-volumes/{volume['device']}-{volume['name']}.bin"
        if relative not in entries or entries[relative]["bytes"] != volume["bytes"]:
            raise SafetyError("A stock UBI volume backup is missing")
        volume_names.add(volume["name"])
    if not {"rootfs_data", "config", "log"}.issubset(volume_names):
        raise SafetyError("Required stock UBI volume backups are missing")
    config = entries.get("configuration/live-config.tar.gz")
    if not config:
        raise SafetyError("Configuration archive is missing")
    config_checks = {}
    with tarfile.open(root / config["path"], "r:gz") as archive:
        members = {(m.name[2:] if m.name.startswith("./") else m.name): m for m in archive.getmembers()}
        if not {"etc/shadow", "etc/config/network", "tmp/dsd.env"}.issubset(members):
            raise SafetyError("Configuration archive does not contain required identity/authentication files")
        lines = (root / "metadata/config-hashes-after.txt").read_text(encoding="utf-8").splitlines()
        for line in lines:
            match = re.fullmatch(r"([a-fA-F0-9]{64})\s+\*?(/.+)", line)
            if not match:
                raise SafetyError("Invalid post-archive configuration hash record")
            name = match[2].lstrip("/")
            member = members.get(name)
            if member is None or not member.isfile() or member.size > 2 * 1024 * 1024:
                raise SafetyError("A configuration hash target is absent or not a bounded regular file in the archive")
            archived = archive.extractfile(member)
            if archived is None:
                raise SafetyError("Cannot read a configuration archive member")
            with archived:
                actual = hashlib.sha256(archived.read()).hexdigest()
            config_checks[name] = actual == match[1].lower()
    if not {"etc/shadow", "etc/config/network", "tmp/dsd.env"}.issubset(config_checks):
        raise SafetyError("Required post-archive configuration hashes are missing")
    dsd = (root / "partitions/dsd.bin").read_bytes()
    calibration = dsd[0x12000:0x13000]
    if not dsd or dsd == b"\xff" * len(dsd) or dsd == b"\0" * len(dsd):
        raise SafetyError("DSD backup is blank")
    report = {"complete": True, "identity": manifest["identity"], "manifest": str(root / "manifest.json"),
              "dsd_path": str(root / "partitions/dsd.bin"), "uenv_path": str(root / "partitions/uenv.bin"),
              "bootloader_path": str(root / "partitions/bootloader.bin"), "covered_bytes": 0x1BE00000,
              "unread_bytes": NAND_BYTES - 0x1BE00000, "whole_chip_backup_complete": False,
              "atomic_snapshot": False, "warnings": manifest.get("warnings", []),
              "configuration_after_read_hash_matches": config_checks,
              "pon_fields_present": {key: key.encode() in dsd for key in ["fsan", "serial_number", "wan_mac", "lan_mac"]},
              "calibration_region_nonblank": len(calibration) == 4096 and calibration not in (b"\0" * 4096, b"\xff" * 4096)}
    if not all(config_checks.values()):
        report["warnings"] = list(report["warnings"]) + ["Some online configuration changed between archive capture and the later hash read."]
    atomic_json(root / "verification.json", report)
    return report
