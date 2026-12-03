# XG2010G Flashkit

备份 Gemtek/Brightspeed XG2010G，迁移引导和分区布局，再安装 **naoki66 20261129-98f6bc3a** 的统一 Python 命令行工具。

如果你手上只有原厂 Web 管理员密码、还没有 root，本工具可以先把 root 拿到手：它走的是厂商自带的 TR-181 接口和系统内的 `aec_cli`，不需要串口、不用拆机、也不依赖任何内存破坏漏洞。拿不到 root 时刷机无法进行，所以这一段被做成了正式入口，而不是附加脚本。

宿主机只需 Python、pip 及通过 pip 安装的 Python 依赖；运行时不调用系统 `ssh`、`scp`、`curl`、`tar`，不需要 Git。SSH 使用 Paramiko，HTTP、下载、校验和状态管理使用 Python 标准库。

整体是两段，**都可以按需只用其中一段**：

```
原厂 Web 密码 ──(root 模块)──► 原厂 root SSH ──(刷机模块)──► 新系统
                                    ▲
                        已自行具备 root 可直接从这里开始
```

两段互不隐式调用：`flash` 不会顺带跑 `enable` 或 `root`，root 模块也不会自动刷固件。

当前版本为 **Alpha**：两段的实机验证程度不同，请分别看：

- **root 段**：底层操作已在一台对应型号上完成，从 Web 密码取得 uid 0、设置 root 密码并在重启后验证；重新封装的 root 入口尚未完整实机验收。维护账号超时和重启后的行为见下文。
- **刷机段**：底层分步流程已在一台对应型号上完成刷机、回读和重启验证；重新封装的统一入口目前只跑了本地/模拟测试，**尚未再次在实机执行完整刷写**。

Windows/Linux/macOS CI 已配置，不能据此宣称三个平台均已实机通过。首次使用请采用下面的分段流程，并保留原始工作目录。

## 支持范围

| 项目 | 当前固定配置 |
|---|---|
| 设备 | Gemtek/Brightspeed XG2010G，1 GiB RAM、512 MiB NAND |
| 原厂固件 | `XG2010G_fw_1.0.0.13` |
| 原厂内核 | `5.4.55` |
| NAND 几何 | 128 KiB 擦除块、2048 字节页、128 字节 OOB |
| 迁移器 | pbs05 Stock2UBI `v0.1.14` |
| BL2 / FIP | naoki U-Boot `v2026.10.23`，普通 `xg2010g` 版本 |
| 目标系统 | naoki66 `20261129-98f6bc3a`，`gemtek_xg2010g-ubi` |

四份下载文件的 URL、大小、SHA-256 和来源固定在 [profiles.py](xg2010g_flashkit/profiles.py)。不会自动选择最新固件；2 GiB 改装版、其他原厂版本及其他型号没有列入支持范围。型号、几何、备份或哈希不符合条件时会停止。

最终 NAND 布局为：

```text
0x00000000 .. 0x0001ffff   BL2，128 KiB
0x00020000 .. 0x1fffffff   UBI
                          fip / ubootenv / ubootenv2 / factory / fit / rootfs_data
```

## 安装

需要 **Python 3.10 或更新版本**及 pip。进入本仓库源码目录；下载 ZIP 并解压也可以，不要求安装 Git。以下命令不需要激活虚拟环境。

macOS / Linux：

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install --only-binary=:all: .
.venv/bin/python -m xg2010g_flashkit --help
```

Windows PowerShell：

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install --only-binary=:all: .
.\.venv\Scripts\python.exe -m xg2010g_flashkit --help
```

Windows 没有 `py` 启动器时，可用已经安装的 Python 3.10+ 的 `python` 命令创建虚拟环境。先升级 pip，可避免旧版 pip 对现代打包和 editable 安装的兼容问题。

`--only-binary=:all:` 要求依赖使用预编译 wheel，避免宿主机额外安装 C/Rust 编译器。常见 Windows、macOS 和 Linux 平台可以由 pip 安装 Paramiko 及其依赖；如果某个 CPU/系统/Python 组合没有相应 wheel，安装会明确失败，不能把该组合视为已支持。开发时可以把最后的安装参数 `.` 换成 `-e .`。

后面的命令以 macOS/Linux 为例。Windows 将开头的 `.venv/bin/python` 换成 `.\.venv\Scripts\python.exe`；所有子命令、选项和数据格式相同。

## 第一段：从 Web 密码获取原厂 root

只有原厂 Web 管理员密码时从这里开始。已具备可用的原厂 root SSH 可跳过本节，直接去看「第二段：备份与刷机」。

### 这条路能拿到什么、又会在什么时候丢

值得先了解，因为这些行为来自固件本身，不是工具的缺陷：

- 拿到的是 `uid=0` 的真实根文件系统，`/` 挂载为 overlayfs，工具齐全。
- 原厂固件另有一个 8 MiB 的 `/mnt/chroot` tmpfs，只有 23 个 busybox applet 和 `admin` 一个账号。**这台机器上存在两个完全不同的 `/`**，登录后落在哪个取决于维护账户是否启用。
- 维护账户的启用标志 `User.5.Enable` **不持久化**。**设备重启**或**闲置 15 分钟**（`X_AXON_RemoteAccessEnableTimeout=900`）都会让它回到 `0`，dropbear 随之退回 chroot，届时 root 和 a_maint 都登不上。
- **root 密码本身不会丢**，它写在 overlay 的 `/etc/shadow`，重启后依然有效；丢的只是「能登进去」这个条件。

发现登不上时，可先尝试重新运行 `root`。如果 SSH 仍处于受限环境或原厂配置接口返回异常，应停止并排查；此前实机遇到此情况时需要重启才能恢复。细节见 [原厂 root 模块说明](docs/ROOT_BOOTSTRAP.md)。

### 命令

| 命令 | 作用 | 是否改动设备 |
|---|---|---|
| `inspect` | 判断 SSH 落在真实根还是 chroot，并给出判定依据 | 只读 |
| `enable` | 启用 SSH 与维护账户，并读出维护密码 | 改原厂配置 |
| `root` | 取得 uid 0 并设置持久的 root 密码 | 改原厂配置 |
| `root-status` | 查看本地记录的获取状态 | 只读 |
| `verify-root` | 在线检查 root 登录是否到达真实根 | 只读 |

```sh
.venv/bin/python -m xg2010g_flashkit inspect --work-dir ../xg2010g-data/sample
.venv/bin/python -m xg2010g_flashkit root    --work-dir ../xg2010g-data/sample
.venv/bin/python -m xg2010g_flashkit verify-root --work-dir ../xg2010g-data/sample
```

`inspect` 需要原厂 SSH 已启用；如果只有 Web 密码且 SSH 未启用，可先运行 `root`，它会尝试启用 SSH。省略密码选项时会交互询问所需密码，不回显也不写入记录。
首次连到未知 SSH 指纹时工具会停下来显示指纹，核对后用 `--accept-host-key SHA256:...` 明确接受；`inspect` 阶段就会碰到这一步。

> `status` 和 `verify` 是**刷机模块**的离线检查命令。root 模块用 `root-status` 和 `verify-root`，这两个名字是刻意的，避免两段混淆。

### 密码规则

新 root 密码只能用 `[A-Za-z0-9._~!@^*()+-]`，8–64 位。这是当前工具采用的保守限制；新密码通过 SSH stdin 传给 `chpasswd`。此前原厂 Web 配置接口对特殊字符的处理异常，不能据此推断 `chpasswd` 有相同问题。

Web 管理密码、维护密码和新 root 密码都不会以明文写入状态文件；省略密码选项时交互输入。

## 第二段：备份与刷机

这一段从可用的原厂 root SSH 出发。

### 连接和工作目录

1. 使用原装或与机身额定规格匹配的**圆口 DC 电源**，宿主机通过网线直连。Type-C 供电下曾出现只有 1G LAN4 工作、10G/2.5G PHY 初始化失败的匹配案例，参见 [上游问题 #13](https://github.com/pbs05/ponwrt/issues/13)。本工具不尝试通过改 GPIO 或驱动补偿供电问题。
2. 原厂系统与 U-Boot 恢复阶段默认使用 `192.168.0.1`；将宿主机网卡设为 `192.168.0.2/24`。原厂 root 必须能访问真实文件系统和 `/dev/mtd*`，仅能登录受限 admin/chroot 不够。
3. 刷入后新系统默认使用 `192.168.1.1`。收到启动提示后，把网卡切换到 `192.168.1.2/24`，或使用新系统的 DHCP。工具不会修改 Windows/Linux/macOS 的网络配置，也不要求宿主机管理员权限。
4. 为每台设备使用独立数据目录，建议至少留出 4 GiB 空间。**数据目录必须在 Git 仓库之外**，例如 `../xg2010g-data/sample`。该限制由程序检查。

以下统一使用 `--work-dir ../xg2010g-data/sample`。它包含本机 PON 身份、校准、配置和可能的认证信息，请像设备凭据一样保存；不要上传到公共仓库或作为 issue 附件。

### 分段执行

#### 1. 准备公共文件

```sh
.venv/bin/python -m xg2010g_flashkit prepare --work-dir ../xg2010g-data/sample
```

只下载并验证四份固定发布物，不连接光猫。已有文件必须大小和 SHA-256 一致；不会覆盖已有错误文件。离线使用时，把匹配的四份发布物放入工作目录的 `artifacts/`，后续命令加 `--offline`。

#### 2. 只做原厂备份

```sh
.venv/bin/python -m xg2010g_flashkit backup --work-dir ../xg2010g-data/sample --bind-address 192.168.0.2
.venv/bin/python -m xg2010g_flashkit verify --work-dir ../xg2010g-data/sample
```

首次 SSH 连接会要求核对设备主机指纹，并交互输入 root 密码。备份阶段只读分区、OOB、UBI 卷和配置，不启动迁移器，不加载解锁模块、不刷写或重启。

#### 3. 迁移引导，停在整片快照检查点

```sh
.venv/bin/python -m xg2010g_flashkit flash --work-dir ../xg2010g-data/sample --bind-address 192.168.0.2 --stop-after snapshot
```

首次写入前需要输入 `FLASH` 确认。若没有有效原厂备份，`flash` 会先执行备份；已有备份将重新验证并与当前设备绑定。

**这个命令会修改引导。** 工具上传并启动 Stock2UBI，确认 MTD 解锁成功，提交 BL2/FIP，等待重启进入 U-Boot，然后下载 512 MiB 主区快照，核对本机 DSD、uenv 和预期 BL2。成功后停在恢复页，尚未重建最终 UBI。

#### 4. 安装系统，停在启动前

```sh
.venv/bin/python -m xg2010g_flashkit resume --work-dir ../xg2010g-data/sample --bind-address 192.168.0.2 --stop-after install
```

顺序为：**重建 UBI → 再写 FIP → 恢复本机 DSD 到 factory → 写目标系统 → 独立回读三个卷并核对 SHA-256**。重建 UBI 会清除原厂系统、原 uenv/DSD 和临时 FIP，因此中间不能主动断电或重启。

#### 5. 启动并验证目标系统

```sh
.venv/bin/python -m xg2010g_flashkit resume --work-dir ../xg2010g-data/sample --bind-address 192.168.0.2 --production-bind-address 192.168.1.2
```

先保持网卡为 `192.168.0.2`，让启动请求到达恢复页。看到切换网卡提示后改为 `192.168.1.2/24`。程序等待目标系统，并核对版本、板型、BL2/UBI 布局和本机 factory 哈希；新系统生成新的 SSH 主机密钥，需要单独核对指纹。

如果没赶上等待时间，保持设备供电，完成网卡切换后用**同一工作目录**再次运行 `resume`。已经记录启动请求时，工具会检查目标系统，不会重新刷写。

希望连续执行时，可以从 `flash` 命令中省略 `--stop-after`，默认运行至启动验证；仍需完成 SSH 指纹确认和宿主机网卡切换，不能当成完全无人值守的一键刷机。

## 密码与 SSH 指纹

- 原厂密码默认通过 `getpass` 交互输入，不回显、不写入工作记录；也可通过 `--key-file` 使用已有 SSH 私钥。
- 非交互运行可用 `--password-env XG_STOCK_PASSWORD` 从已设置的环境变量读取密码。工具没有接收明文密码的 `--password` 参数。
- 原厂和新系统分别使用 `stock-known_hosts`、`production-known_hosts`。可通过 `--accept-host-key SHA256:...`、`--production-host-key SHA256:...` 传入事先核验的指纹；`--yes` 不会跳过 SSH 指纹或设备身份检查。
- 默认不替用户设置新系统密码；完成后应在 LuCI 中设置。需要沿用本次提供的原厂 root 密码时，加 `--preserve-password`，工具会在新系统身份验证通过后设置。
- 分段运行后，密码不会跨进程保存。若继续时使用 `--preserve-password`，交互模式会重新询问要沿用的原厂密码，非交互模式需要通过 `--password-env` 再次提供；新系统已经设置密码时，另用 `--production-password-env XG_NEW_PASSWORD`。只提供原厂私钥不能推导出原厂密码。

不要把真实密码直接写进共享脚本、README 或命令历史。环境变量名称可以公开，变量内容仍是秘密。

## 状态、中断与常用选项

```sh
.venv/bin/python -m xg2010g_flashkit status --work-dir ../xg2010g-data/sample
.venv/bin/python -m xg2010g_flashkit verify --work-dir ../xg2010g-data/sample
.venv/bin/python -m xg2010g_flashkit resume --help
```

`status` 离线显示检查点和操作记录；`verify` 离线重新核验原厂备份及已保存的快照、回读文件。它们不能代替当前设备在线状态检查。

| 选项 | 作用 |
|---|---|
| `--offline` | 使用工作目录内已校验的公共文件，不联网下载 |
| `--bind-address` | 绑定原厂/恢复阶段的本机 IPv4 地址，避免多网卡路由误选 |
| `--production-bind-address` | 绑定新系统阶段的本机 IPv4 地址；不会自动配置此地址 |
| `--host` / `--production-host` | 原厂及恢复服务地址 / 目标系统地址；默认分别为 `.0.1` 和 `.1.1` |
| `--wait-timeout` | 等待设备或网卡切换的秒数，默认 180 |
| `--operation-timeout` | 单个恢复页任务等待上限，默认 600 秒 |
| `--stop-after snapshot/install/boot` | 分段停靠点，默认 `boot` |
| `--yes` | 明确确认改写引导和系统，不跳过备份、型号及哈希检查 |

选项应写在子命令之后；再次运行时需重新给出必要的网络绑定和密码来源选项。当前 `--host` 共用于原厂和恢复阶段；U-Boot 默认恢复地址仍是 `192.168.0.1`，不能仅改变此选项就让引导程序改地址。

写入意图会先落盘，之后才提交 HTTP 请求。网络超时不会自动重发刷写请求；`resume` 尝试根据原任务及设备状态继续。无法确定操作是否已执行时会停止，保留日志供核对。**不要通过删除状态或另建空工作目录来“解除”这种停止。** Ctrl-C 也不保证设备端写入已经停止，应维持供电。

## 备份和恢复的边界

原厂六个主要分区总计 **446 MiB**；原厂驱动没有暴露末尾 **66 MiB**。只有引导迁移后才能通过恢复页保存整片 512 MiB 主区；那时前面的引导已改变，因此该文件叫“迁移后的主区快照”，不是真正未修改的原厂整片镜像。

原厂数据/OOB 经过厂商驱动和坏块映射；新恢复页的主区读取不含 OOB，并以 FF 填充坏块位置。两种视图不能直接拼接后假定可回原厂。在线 UBI/配置备份也不是原子快照。**本项目没有实机验证的自动回原厂功能。**

正常引导仍可进入 Web 恢复页时，可以处理系统镜像问题；FIP 或 BL2 损坏可能需要 TTL/XMODEM 或更底层恢复。免拆机首刷成功，不意味着所有断电时机都能免拆救砖。

本机 DSD 原样恢复至 `factory`，保存 PON 身份与校准；运营商认证、VLAN、拨号等配置仍需另行设置和验证。工具不会把原厂配置压缩包直接导入新系统，也不以“factory 哈希一致”代替 OLT 注册或上网测试。

详见 [协议与检查点](docs/PROTOCOL.md)。

## 代码结构与测试

| 模块 | 职责 |
|---|---|
| `entrypoint.py` | 统一命令分发和 root 命令别名 |
| `cli.py` / `bootstrap.py` | 原厂 root 获取：TR-181 接口、值存储读取、环境判定 |
| `migration_cli.py` | 备份/刷机交互、密码来源、SSH 指纹确认 |
| `ssh.py` / `stock.py` | 原生 Python SSH、原厂预检、备份及离线核验 |
| `profiles.py` / `artifacts.py` | 固定发布元数据、下载及哈希校验 |
| `recovery.py` | 两套 HTTP 协议、任务跟踪及分段回读 |
| `state.py` / `workflow.py` | 工作目录锁、检查点、流程与恢复逻辑 |
| `tests/` | 合成数据及模拟服务；不连接真实光猫 |

```sh
.venv/bin/python -m unittest discover -s tests -v
```

CI 配置在 [.github/workflows/tests.yml](.github/workflows/tests.yml)，覆盖三种 OS 和 Python 3.10/3.12/3.14 的安装与离线测试。新增目标、更新底层工具或改变写入顺序后，应重新做硬件验收。发布前检查见 [RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md)。

## 来源与许可证

本仓库的 Python 编排代码按 [MIT](LICENSE) 发布。下载的上游二进制没有包含在仓库或 Python 包中，各自遵循原项目及组件许可证：

- [pbs05/an758x-stock2ubi v0.1.14](https://github.com/pbs05/an758x-stock2ubi/tree/v0.1.14)：GPL-2.0-only。
- [naoki66/uboot-an758x v2026.10.23](https://github.com/naoki66/uboot-an758x/tree/v2026.10.23)：U-Boot、TF-A 及其组件许可证分别适用。
- [naoki66 固件 20261129](https://github.com/naoki66/ImmortalWrt-for-Gemtek-brightspeed/releases/tag/20261129)：ImmortalWrt 及所含软件包的许可证分别适用。
- [Paramiko](https://www.paramiko.org/) 通过 pip 安装，使用其自身许可证。
