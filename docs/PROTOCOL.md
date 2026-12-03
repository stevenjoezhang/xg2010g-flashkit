# 固定版本协议与迁移边界

本文记录工具依赖的协议，供实现审查和故障定位使用。固定版本为 Stock2UBI **v0.1.14**、naoki U-Boot **v2026.10.23**、XG2010G 固件 **20261129-98f6bc3a**。升级任何一个组件时，都需要重新核对接口和文件哈希；不能只替换下载 URL。

协议来源：[Stock2UBI main.rs](https://github.com/pbs05/an758x-stock2ubi/blob/v0.1.14/src/main.rs)、[安装实现](https://github.com/pbs05/an758x-stock2ubi/blob/v0.1.14/src/install.rs)、[U-Boot HTTP 后端](https://github.com/naoki66/uboot-an758x/blob/v2026.10.23/net/lwip/httpd.c)、[U-Boot 页面客户端](https://github.com/naoki66/uboot-an758x/blob/v2026.10.23/net/lwip/httpd-page.html)。

## 两套不同的 HTTP 接口

### 原厂 Linux 中运行的 Stock2UBI

默认地址为 `http://192.168.0.1:3333`。程序需要已有 root 权限；启动时加载内嵌 MTD 解锁模块。端口开放不代表模块成功，必须确认启动日志中的解锁结果。

| 请求 | 内容与结果 |
|---|---|
| `GET /` | HTML 页面和原厂 MTD 分区下载入口 |
| `GET /backup/{index}` | 原厂驱动返回的分区主数据，不含 OOB |
| `POST /api/flash` | **multipart/form-data**；字段为 `bl2` 和 `fip`，请求体总上限 4 MiB |

`/api/flash` 同时上传并开始写入，没有独立校验、dry-run、任务状态接口。成功返回 HTTP 200 和 `message`，随后约 800 ms 执行同步与重启。HTTP 400 也可能发生在部分写入之后；断线或错误响应均不能触发自动重发。

本工具交付原始 `preloader.bin`。迁移器自行保留原首块前 `0x800` 字节，将 preloader 放到 `+0x800`，然后构造仅含 FIP 的临时 UBI。BL2 首块先写，临时 UBI 后写，各块读回校验，但两部分之间没有事务回滚。[BL2 准备逻辑](https://github.com/pbs05/an758x-stock2ubi/blob/v0.1.14/src/fip.rs)、[临时 UBI 构造](https://github.com/pbs05/an758x-stock2ubi/blob/v0.1.14/src/ubi.rs)。

在 128 KiB 擦除块、334,848 字节 FIP、最前面候选块可用时，首阶段修改 `[0, 0xe0000)`；坏块扫描可能改变临时 UBI 的选址。实际安装响应必须保存。不要假定所有设备都具有相同的坏块分布。

### 新 U-Boot 的恢复服务

默认地址为 `http://192.168.0.1`。文件上传与写入任务分离：

| 请求 | 内容与结果 |
|---|---|
| `GET /api/device` | 型号、RAM/NAND 容量、U-Boot 版本、板级数据要求 |
| `GET /api/storage` | 存储目标；整片 NAND 目标标记 `whole: true` |
| `GET /api/task` | 当前任务 ID、状态、阶段、返回码及日志 |
| `POST /api/upload` | **原始二进制 body**，正确的 `Content-Length`；返回 `upload_id` |
| `POST /api/task` | JSON 请求；后端请求缓冲区限制为 2048 字节 |
| `GET /api/download/{id}/{offset}/{length}` | 顺序读取备份片段，每片最多 4 MiB |

不能向 `/api/upload` 发送 multipart。每次新上传会替换当前缓冲区；上传后应立即提交对应任务。任务提交 HTTP 200 只代表受理，写入成功必须观察到**同一个任务 ID** 的 `state: done` 和 `code: 0`。

写入请求的准确操作名：

```json
{"operation":"ubi-rebuild"}
{"operation":"flash-uboot","upload_id":123}
{"operation":"flash-board-data","target":"factory","upload_id":124}
{"operation":"flash","upload_id":125}
{"operation":"boot-production"}
```

`upload_id` 是设备返回的临时编号，示例数字不能照抄。`boot-production` 成功时连接通常会消失，应通过目标系统的版本和身份核验启动结果。

## 必须保留的检查点

1. **原厂备份完成并通过校验。** 读取 bootloader、uenv、dsd、tclinux、tclinux_slave、system、OOB、逻辑卷及配置，并记录本机身份。备份失败时不启动迁移器。
2. **首阶段引导迁移完成。** 检查迁移器返回的写入范围和读回结果，等待新恢复页，核对型号、容量和引导版本。
3. **重建 UBI 前取得整片主区快照。** 本目标原厂六个主要分区只覆盖 `[0, 0x1be00000)`，共 446 MiB；末尾 66 MiB 原厂分区接口没有暴露。新恢复页应能读取完整 512 MiB 主区，并对快照中原 uenv `[0x200000, 0x400000)`、DSD `[0x400000, 0x600000)` 与本机备份比较。
4. **重建 UBI → 再写 FIP → 写本机 factory → 写系统。** 重建会清除 `[0x20000, 0x20000000)`，包括临时 FIP、原 uenv、原 DSD 和原厂系统。即使第一阶段已写过 FIP，也必须重新写入；这些步骤完成前不能主动重启。[官方顺序](https://github.com/naoki66/uboot-an758x/blob/v2026.10.23/README.md)。
5. **三个卷独立回读哈希一致后启动。** factory 上传原始 2 MiB DSD，不使用 OOB 文件、配置压缩包、`dsd.env` 或其他设备的 DSD。[factory 定义](https://github.com/naoki66/uboot-an758x/blob/v2026.10.23/arch/arm/dts/an7581-gemtek-xg2010g-u-boot.dtsi)。

最终布局为 128 KiB BL2 加其余 NAND 的 UBI；UBI 包含 `fip`、`ubootenv`、`ubootenv2`、`factory`、`fit`，启动时再创建 `rootfs_data`。

## 备份下载和精确回读

创建任务示例：

```json
{"operation":"backup","kind":"mtd","target":"从 storage 取得的整片目标名"}
{"operation":"backup","kind":"ubi","target":"fit","size":48325806}
```

等待 `backup-ready`，校验 `download_size` 和非零 `download_id`，随后连续、顺序读取片段；每片核验状态码、Content-Length 与实际长度。备份就绪时 `busy: true` 是正常状态。片段之间超过 30 秒可能失效，普通状态查询不延长此期限；最后一片下载完成后会话失效。中断时可重新创建**只读备份任务**，但不能把此重试规则用于写入请求。

| 卷 | 精确比较长度 |
|---|---:|
| `fip` | 334,848 字节 |
| `factory` | 2,097,152 字节 |
| `fit` | 48,325,806 字节 |

动态 `fit` 卷容量会向 LEB 大小取整，回读应指定源文件长度。这个版本的 ITB 尾部还包含 1,198 字节元数据；后端原样保存整个上传文件，SHA-256 比较也必须包含尾部，不能只读取 FIT 外置数据范围。

## 恢复能力的实际边界

- 整片快照属于**首阶段迁移后的主区快照**，不是未修改的原厂整片镜像。它不含 OOB，坏块位置以 FF 占位。
- 原厂 OOB/数据备份经过原厂驱动及 BMT 映射，不能视为编程器直接读出的物理 NAND。把原厂分区与新驱动快照简单拼接，并不能证明能恢复原厂。
- 在线原厂 UBI/配置备份不是原子文件系统快照；哈希一致只证明被读取内容一致。
- BL2/FIP 完好时，恢复页可处理系统镜像问题。FIP 损坏可能需要 TTL/XMODEM；BL2 损坏需要更底层恢复。新引导页面中的整片写回功能不等于本工具已经验证回原厂。
- Windows、Linux、macOS 的自动化测试主要验证客户端协议和状态机；重新封装后的入口仍需独立的硬件验收，不能把之前分步脚本的实测直接标注为所有平台已实机通过。
