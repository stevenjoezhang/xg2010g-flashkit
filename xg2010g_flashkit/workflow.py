"""Orchestration: every destructive step has prerequisites and a durable journal."""
import hashlib
import json
import time
from pathlib import Path

from .artifacts import download_artifacts, verify_artifacts
from .errors import FlashkitError, PendingOperation, SafetyError, TransportError
from .profiles import PROFILE
from .recovery import RecoveryClient, StockInstallerClient
from .stock import backup_stock, preflight, verify_stock_backup
from .util import atomic_json, read_json, sha256_file


def check_snapshot(snapshot, stock, preloader):
    """Bind the recovery device to this machine's original DSD, uenv and BL2."""
    snapshot = Path(snapshot)
    if snapshot.stat().st_size != PROFILE['flash_bytes']:
        raise SafetyError('Main-area snapshot is not exactly 512 MiB')
    original_boot = Path(stock['bootloader_path']).read_bytes()
    bl2 = Path(preloader).read_bytes()
    expected = original_boot[:0x800] + bl2
    if len(expected) > 0x20000:
        raise SafetyError('Preloader does not fit the first eraseblock')
    expected += b'\xff' * (0x20000 - len(expected))
    checks = {}
    with snapshot.open('rb') as stream:
        if stream.read(0x20000) != expected:
            raise SafetyError('Recovery BL2 differs from the planned original-header + preloader layout')
        for name, offset in [('uenv', 0x200000), ('dsd', 0x400000)]:
            stream.seek(offset)
            data = stream.read(0x200000)
            original = Path(stock[name + '_path']).read_bytes()
            if len(original) != 0x200000 or data != original:
                raise SafetyError(f'{name} does not match this device backup. UBI rebuild is blocked')
            checks[name] = hashlib.sha256(data).hexdigest()
    return {'original_partitions': checks, 'bl2_sha256': hashlib.sha256(expected).hexdigest()}


def validate_production(board, mtd, factory_hash, expected_factory):
    if (board.get('model') != PROFILE['model'] or board.get('board_name') != PROFILE['board_name']
            or board.get('release', {}).get('version') != PROFILE['firmware_version']):
        raise SafetyError('Production model or version does not match the selected target')
    if '00020000 00020000 "bl2"' not in mtd or '1ffe0000 00020000 "ubi"' not in mtd:
        raise SafetyError('Production MTD layout is not the expected BL2 + whole UBI layout')
    if factory_hash != expected_factory:
        raise SafetyError('Production factory hash does not match this machine original DSD')


class Workflow:
    def __init__(self, workspace, options, open_ssh, progress=print):
        self.ws = workspace
        self.options = options
        self.open_ssh = open_ssh
        self.progress = progress
        old_profile = self.ws.data.get('profile')
        if old_profile not in (None, PROFILE['id']):
            raise SafetyError('Workspace belongs to another target profile')
        self.ws.data['profile'] = PROFILE['id']
        endpoints = {'stock_host': options.host, 'stock_ssh_port': options.ssh_port,
                     'production_host': options.production_host}
        if self.ws.data.get('endpoints', endpoints) != endpoints:
            raise SafetyError('Workspace is bound to different device endpoints')
        self.ws.data['endpoints'] = endpoints
        self.ws.save()
        self.recovery = RecoveryClient(options.host, source_address=options.bind_address,
                                       timeout=options.http_timeout, progress=progress)

    def prepare(self):
        directory = self.ws.path / 'artifacts'
        if self.options.offline:
            paths = verify_artifacts(directory)
        else:
            paths = download_artifacts(directory, progress=self.progress)
        self.ws.checkpoint('artifacts', {'profile': PROFILE['id']})
        return paths

    def backup(self):
        if self.ws.journal('bootstrap').exists():
            raise SafetyError('Migration was already requested; stock backup cannot be overwritten. Use resume')
        with self.open_ssh(False) as ssh:
            backup_stock(ssh, self.ws.path)
        result = verify_stock_backup(self.ws.path)
        self.ws.data['identity'] = result['identity']
        self.ws.checkpoint('stock-backup', {'complete': True})
        return result

    def _anchor(self, expected_id):
        task = self.recovery.get_task()
        if task.get('busy') or task.get('id') != expected_id:
            raise PendingOperation('Recovery session changed. Inspect status; do not submit another write')
        self.ws.data['recovery_task_id'] = task['id']

    def _guard_anchor(self):
        task = self.recovery.get_task()
        if task.get('busy') or task.get('id') != self.ws.data.get('recovery_task_id'):
            raise PendingOperation('Recovery session changed or another task ran. Automatic mutation is blocked')

    def _wait_recovery(self):
        deadline = time.monotonic() + self.options.wait_timeout
        announced = False
        while time.monotonic() < deadline:
            try:
                return self.recovery.validate_device()
            except TransportError:
                if not announced:
                    self.progress('等待恢复页；主机网卡需要与 192.168.0.1 同网段。')
                    announced = True
                time.sleep(2)
        raise PendingOperation('Recovery not reachable; check Ethernet/IP and use resume. Bootstrap will NOT be resent')

    def _bootstrap(self, paths, stock):
        journal = self.ws.journal('bootstrap')
        if not journal.exists():
            with self.open_ssh(False) as ssh:
                live = preflight(ssh)
                if live['identity'] != stock['identity']:
                    raise SafetyError('Stock device identity changed since backup')
                uenv_hash = ssh.run('sha256sum /dev/mtd1ro').decode().split()[0]
                if uenv_hash != sha256_file(stock['uenv_path']):
                    raise SafetyError('uenv changed after backup; create a new workspace and backup before migration')
                ssh.upload(paths['installer'], '/tmp/an758x-stock2ubi')
                self.progress('启动 Stock2UBI 并确认 MTD 解锁。')
                started = ssh.start_installer()
                atomic_json(self.ws.path / 'installer-start.json', started)
                installer = StockInstallerClient(self.options.host, source_address=self.options.bind_address,
                                                  timeout=self.options.http_timeout, progress=self.progress)
                installer.verify_partition(2, size=0x200000, sha256=stock['identity']['dsd_sha256'])
                self.progress('提交 BL2/FIP；此操作会修改引导并自动重启。')
                try:
                    installer.install(paths['bl2'], paths['fip'], journal=journal)
                except PendingOperation:
                    self.progress('首阶段响应不确定，尝试识别恢复页；不会重发写入。')
        device = self._wait_recovery()
        atomic_json(self.ws.path / 'recovery-device.json', device)

    def _snapshot(self, paths, stock):
        destination = self.ws.path / 'recovery' / 'post-bootstrap-main.bin'
        verification = self.ws.path / 'recovery' / 'snapshot-verified.json'
        if self.ws.completed('snapshot'):
            info = read_json(verification)
            if sha256_file(destination) != info['sha256']:
                raise SafetyError('Saved main-area snapshot changed')
            if info.get('bootstrap_fip_sha256') != PROFILE['artifacts']['fip']['sha256']:
                raise SafetyError('Missing verified bootstrap FIP checkpoint')
            return check_snapshot(destination, stock, paths['bl2'])
        targets = self.recovery.get_storage().get('targets', [])
        whole = [t for t in targets if t.get('kind') == 'mtd' and t.get('whole')
                 and t.get('size') == PROFILE['flash_bytes']]
        if len(whole) != 1:
            raise SafetyError('Recovery did not expose exactly one 512 MiB whole NAND target')
        self.progress('保存重建前整片 512 MiB 主区快照，并核对本机数据。')
        result = self.recovery.backup(whole[0]['name'], 'mtd', PROFILE['flash_bytes'], destination,
                                      journal=self.ws.journal('snapshot-read'))
        result.update(check_snapshot(destination, stock, paths['bl2']))
        result.update(pristine_stock=False, includes_oob=False)
        fip_journal = self.ws.journal('bootstrap-fip-read')
        if not fip_journal.exists():
            self._anchor(result['task']['id'])
        fip = self.recovery.backup('fip', 'ubi', paths['fip'].stat().st_size,
            self.ws.path / 'recovery/bootstrap-fip.bin', journal=fip_journal)
        if fip['sha256'] != PROFILE['artifacts']['fip']['sha256']:
            raise SafetyError('Bootstrap FIP readback differs; UBI rebuild is blocked')
        result['bootstrap_fip_sha256'] = fip['sha256']
        self._anchor(fip['task']['id'])
        atomic_json(verification, result)
        self.ws.checkpoint('snapshot', {'sha256': result['sha256']})
        return result

    def _write(self, step, operation, upload=None, target=None, digest=None):
        if self.ws.completed(step):
            record = read_json(self.ws.journal(step))
            if record.get('state') != 'complete':
                raise SafetyError(f'{step} checkpoint conflicts with its operation journal')
            self.recovery.execute(operation, journal=self.ws.journal(step), upload=upload,
                                   target=target, expected_sha256=digest)
            return
        journal = self.ws.journal(step)
        if not journal.exists():
            self._guard_anchor()
        self.progress('执行阶段：' + step)
        task = self.recovery.execute(operation, journal=journal, upload=upload, target=target,
                                     expected_sha256=digest, timeout=self.options.operation_timeout)
        self.ws.data['recovery_task_id'] = task['id']
        self.ws.checkpoint(step, {'task_id': task['id']})

    def _readback(self, paths, stock):
        expected = [('fip', paths['fip']), ('factory', Path(stock['dsd_path'])), ('fit', paths['firmware'])]
        if self.ws.completed('installed-readback'):
            self._guard_anchor()
            for target, source in expected:
                data = self.ws.path / 'readback' / (target + '.bin')
                if data.stat().st_size != source.stat().st_size or sha256_file(data) != sha256_file(source):
                    raise SafetyError('Cached installed readback changed')
            return
        verified = []
        for target, source in expected:
            current = self.recovery.get_task()
            allowed_ids = {self.ws.data.get('recovery_task_id')}
            for name, _ in expected:
                p = self.ws.journal('readback-' + name)
                if p.exists():
                    entry = read_json(p)
                    for key in ['accepted', 'ready']:
                        allowed_ids.add(entry.get(key, {}).get('id'))
                    allowed_ids.add(entry.get('result', {}).get('task', {}).get('id'))
                    if entry.get('state') == 'interrupted' and 'accepted' not in entry and 'before' in entry:
                        allowed_ids.add((entry['before']['id'] + 1) & 0xffffffff)
            if current.get('id') not in allowed_ids:
                raise PendingOperation('Unexpected recovery session before readback; refusing to adopt its task id')
            result = self.recovery.backup(target, 'ubi', source.stat().st_size,
                self.ws.path / 'readback' / (target + '.bin'), journal=self.ws.journal('readback-' + target))
            if result['sha256'] != sha256_file(source):
                raise SafetyError(f'{target} independent readback differs from the source. Boot is blocked')
            verified.append({'target': target, 'bytes': result['bytes'], 'sha256': result['sha256']})
            self.progress(target + ' 独立 SHA-256 回读一致')
            live = self.recovery.get_task()
            if live.get('id') == result['task']['id'] and not live.get('busy'):
                self.ws.data['recovery_task_id'] = live['id']
                self.ws.save()
        atomic_json(self.ws.path / 'readback-verified.json', verified)
        final = read_json(self.ws.journal('readback-fit'))['result']['task']['id']
        self._anchor(final)
        self.ws.checkpoint('installed-readback', {'volumes': verified})

    def flash(self, *, resume=False):
        paths = self.prepare()
        if self.ws.completed('production-verified'):
            self.progress('该工作目录记录已完成安装。使用 status 查看结果，不会重复刷写。')
            return
        if self.ws.journal('boot').exists():
            # A boot POST may have succeeded even if the response was lost.
            return self.verify_production()
        if resume and not self.ws.journal('bootstrap').exists():
            raise SafetyError('No bootstrap request exists; use flash to begin after backup')
        if not self.ws.completed('stock-backup'):
            if resume:
                raise SafetyError('Missing verified stock backup checkpoint')
            stock = self.backup()
        else:
            stock = verify_stock_backup(self.ws.path)
        if stock['identity'] != self.ws.data.get('identity'):
            raise SafetyError('Backup identity disagrees with workspace state')
        if not self.ws.completed('snapshot'):
            self._bootstrap(paths, stock)
            self._snapshot(paths, stock)
        else:
            self._wait_recovery()
            self._snapshot(paths, stock)
        if self.options.stop_after == 'snapshot':
            self.progress('已到达整片快照检查点。运行 resume 继续。')
            return
        self._write('rebuild', 'ubi-rebuild')
        self._write('fip', 'flash-uboot', paths['fip'], digest=PROFILE['artifacts']['fip']['sha256'])
        self._write('factory', 'flash-board-data', Path(stock['dsd_path']), 'factory',
                    stock['identity']['dsd_sha256'])
        self._write('system', 'flash', paths['firmware'], digest=PROFILE['artifacts']['firmware']['sha256'])
        self._readback(paths, stock)
        if self.options.stop_after == 'install':
            self.progress('写入及独立回读已完成；保留在恢复页。运行 resume 启动。')
            return
        self._guard_anchor()
        try:
            self.recovery.execute('boot-production', journal=self.ws.journal('boot'), timeout=30)
        except PendingOperation:
            self.progress('启动请求响应不确定，转为核对生产系统，不重复请求启动。')
        self.ws.checkpoint('boot-requested')
        self.verify_production()

    def verify_production(self):
        self.progress('核对新系统。请将网卡设为 192.168.1.x/24 或 DHCP 后连接 192.168.1.1；可稍后运行 resume。')
        stock = verify_stock_backup(self.ws.path)
        if stock['identity'] != self.ws.data.get('identity'):
            raise SafetyError('Production verification backup identity differs from workspace')
        with self.open_ssh(True) as ssh:
            board = json.loads(ssh.run('ubus call system board').decode())
            mtd = ssh.run('cat /proc/mtd').decode()
            # Locate by name instead of assuming a UBI volume id.
            factory = ssh.run("for d in /sys/class/ubi/ubi0_[0-9]*; do [ \"$(cat \"$d/name\")\" = factory ] && echo /dev/${d##*/}; done").decode().strip()
            import re
            if not re.fullmatch(r'/dev/ubi0_[0-9]+', factory):
                raise SafetyError('Could not identify exactly one factory UBI volume')
            digest = ssh.run('sha256sum ' + factory).decode().split()[0]
            validate_production(board, mtd, digest, stock['identity']['dsd_sha256'])
            diagnostic = ssh.run('dmesg; ip -br link', timeout=60)
            (self.ws.path / 'production-diagnostics.txt').write_bytes(diagnostic)
            result = {'board': board, 'mtd': mtd, 'factory_sha256': digest, 'identity_matches': True,
                      'registration_tested': False, 'cold_boot_tested': False,
                      'high_speed_phy_errors': b'Load firmware failed' in diagnostic or b'could not attach PHY' in diagnostic}
            # The credential may be reused only after model, version and this device's DSD match.
            if self.options.preserve_password:
                password = self.options.stock_password
                if not password or any(c in password for c in '\r\n\0'):
                    raise SafetyError('No reusable stock password is available; set a password manually')
                ssh.run('chpasswd', input_data=('root:' + password + '\n').encode())
                result['root_password_preserved'] = True
            atomic_json(self.ws.path / 'production-verified.json', result)
        self.ws.checkpoint('production-verified', {'version': PROFILE['firmware_version']})
        self.progress('目标系统、布局和本机 factory 验证通过。')
        if result['high_speed_phy_errors']:
            self.progress('发现高速 PHY 初始化报错；检查是否使用匹配的圆口 DC 电源。详见 production-diagnostics.txt。')
