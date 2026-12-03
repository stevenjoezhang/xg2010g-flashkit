# 发布前检查

此清单针对本仓库当前功能。它不授权自动发布到 GitHub，也不应包含任何真实光猫备份。

## 软件与平台

- 在 Windows、Linux、macOS 上跑通 CI 的 Python 3.10、3.12、3.14 矩阵：安装、`--help`、离线测试。仓库提供了该工作流，**提供配置不代表这些远程任务已经执行成功**。
- 在干净 Python 环境通过 `pip install --only-binary=:all: .` 安装，并确认运行时不需要本机 `ssh`、`scp`、`curl`、`tar` 或编译器。若某个 OS/CPU/Python 组合没有依赖 wheel，明确列为尚未覆盖，而不是悄悄要求额外构建工具。
- 从构建出的 wheel/sdist 安装后再执行 CLI 和测试入口，检查包包含公共 profile 和必需模块。不要把 `.venv`、运行日志、下载的二进制或测试输出收入发布包。

## 协议与断点恢复

- 用模拟服务验证：错误文件哈希/型号拒绝、上传后连接中断、POST 已受理但响应丢失、轮询暂时超时、任务 ID 改变、备份短读与超长响应、恢复旧工作目录。中断不能导致自动重复刷写。
- 核对四份公共发布物的版本、大小、SHA-256、来源 URL；profile 不能指向 `latest`。本机 DSD 的哈希应来自运行时备份，不可写入公共 profile。
- 新硬件验收逐项记录：原厂 root 与几何检查、原厂备份、首阶段迁移、512 MiB 快照及 DSD/uenv 比较、四个安装步骤、三个卷独立回读、实际启动及版本检查。标明宿主 OS/Python 版本和使用的正式 DC 电源。
- 保留“原厂只暴露 446 MiB”“整片主区快照在首阶段之后”“回原厂未验证”的限定。没有实测的 2 GiB 硬件、其他原厂版本及其他固件不要标为支持。

## 可公开内容

- 查看 `git status`、`git diff --cached` 和构建包清单。只提交源码、合成测试数据和文档；不要提交工作目录、MTD/UBI/DSD/OOB、配置 tar、SSH 私钥、密码、主机密钥记录、真实序列号/LOID/PLOAM/MAC、带认证信息的日志。
- `.gitignore` 和打包排除规则是辅助措施；不能替代检查已经跟踪的文件，也不能清除曾经提交进 Git 历史的秘密。
- 项目自身代码的许可证与上游下载物分开标注：Stock2UBI 为 GPL-2.0-only；U-Boot/FIP、TF-A、ImmortalWrt 镜像各自包含其上游及组件许可证。当前仓库只存公开发布元数据，不再分发这些二进制。[Stock2UBI](https://github.com/pbs05/an758x-stock2ubi/blob/v0.1.14/Cargo.toml)、[U-Boot](https://github.com/naoki66/uboot-an758x/blob/v2026.10.23/Licenses/README)、[TF-A](https://github.com/naoki66/uboot-an758x/blob/v2026.10.23/tf-a/docs/license.rst)、[ImmortalWrt](https://github.com/naoki66/ImmortalWrt-for-Gemtek-brightspeed/blob/20261129/COPYING)。
- Paramiko 及其依赖通过 pip 安装，遵循各自许可证。[Paramiko 项目与依赖说明](https://pypi.org/project/paramiko/)。
