# 获取 XG2010G root 权限

从原厂固件的 Web 管理员密码出发，拿到可用的 root shell。整个过程不使用内存破坏漏洞，走的是厂商自己的 TR-181 接口和系统自带的本地 CLI 工具。

```
xg2010g-flash inspect      # 判断 SSH 落在真实根还是 chroot
xg2010g-flash enable       # 开 SSH + 启用维护账号，读出维护密码
xg2010g-flash root         # 拿到 uid 0 并设置持久的 root 密码
xg2010g-flash verify-root  # 确认 root 能登录到真实根
```

> 注意命令名字：`verify` / `status` 属于**刷机模块**（离线核验备份、查看检查点），
> root 模块用 `verify-root` / `root-status`，不要混用。

## ⚠️ 先说清楚：这个 root 是会掉的

`User.5.Enable` 只是数据模型里的一个瞬时状态，**不写进持久配置**。两种情况会让它回到 `0`：

| 触发条件 | 说明 |
|---|---|
| **设备重启** | 重启后回到默认值 `0` |
| **闲置 15 分钟** | `X_AXON_RemoteAccessEnableTimeout = 900` |

一旦归零，原厂固件的 `UserCliBl::initUsers` 会把 dropbear 指向 8 MiB 的 `/mnt/chroot` tmpfs。那个镜像里没有 `aec_cli`，`/etc/passwd` 只有 `admin` 一行，于是**所有特权登录都会失败**。

好消息是 **root 密码本身不会丢**——它在 `/etc/shadow`（overlay 层），重启后依然有效。丢的只是"能登进去"这个条件。

**恢复：重新跑一次 `xg2010g-flash root` 即可，不需要重启设备。**

> `inspect` 的输出里 `in_chroot: true` 就是掉回去了。此时 `/proc/mounts` 显示 `none / tmpfs rw,noatime,size=8192k`。

想减轻这个问题，可以在设备上有 root 时加一个 cron 定期把 `Enable` 拉回 1，代价是最坏有 3 分钟空窗：

```sh
cat > /etc/crontabs/root << "EOF"
*/3 * * * * /usr/bin/aec_cli --uds=/tmp/vsauths/axon_platform_manager.socket --set=system.user.users.5.enable=1 >/dev/null 2>&1
EOF
/etc/init.d/cron restart
```

注意用 `aec_cli`，`avec_cli` 没有 `--set`。

## 原理

```
Web admin 登录
      ↓
Device.Users.User.5.Enable = 1      ← 维护账号 a_maint，UID 0
      ↓
admin 通过 SSH 执行 aec_cli，读出维护密码明文
      ↓
a_maint 登录 → uid=0(root)
      ↓
chpasswd 设置持久 root 密码
```

关键点在两处厂商设计：

1. 维护账号 `a_maint` 被 `useradd -g 0 -u 0 -o` 建成了 **UID 0**
2. 它的密码（`openssl rand -base64 10` 生成的随机值）以**明文**存在本地 value store 里，任何能上 SSH 的普通用户都能用 `aec_cli` 读到

## 用法

### 依赖

只需要 Python ≥ 3.10 和本项目已有的 Paramiko。**不依赖宿主机的 `curl`、`sshpass`、`openssl` 等外部命令**，按 Windows / Linux / macOS 设计；三平台验证状态见主 README。

```sh
pip install -e .
```

### 完整流程

```sh
# 第一次接触设备，先核对 SSH 主机密钥指纹
xg2010g-flash inspect --work-dir ../xg2010g-data/sample

# 启用并读出维护密码
xg2010g-flash enable --work-dir ../xg2010g-data/sample

# 拿到 root；root 密码会交互式询问
xg2010g-flash root --work-dir ../xg2010g-data/sample

# 验证
xg2010g-flash verify-root --work-dir ../xg2010g-data/sample
```

密码在终端中交互输入。首次遇到未知 SSH 指纹时，先核对直连设备，再给相同命令加上 `--accept-host-key SHA256:...`。工作目录必须在 Git 仓库外；`--work` 是 `--work-dir` 的旧别名。`root-status.json` 和 `state.json` 只保存状态，不保存管理密码、维护密码或新 root 密码。

### 密码规则

root 密码只能用 `[A-Za-z0-9._~!@^*()+-]`，8–64 位。

这是当前 root 子命令采用的保守字符范围，不是 SSH 协议本身的限制。Web 管理密码按原值输入，不手工做 URL 编码；新 root 密码经 SSH stdin 传给 `chpasswd`。

### 不要做的事

**不要往 `Device.X_AXON_CLI.Users` 里加 `Device.Users.User.3.`**。

这个字段的默认值 `Device.Users.User.2.,Device.Users.User.5.` 已经包含维护账号；重写它只会触发 `reloadCli()` 重启 dropbear，把环境搅乱。`root` 用户在这版固件上根本不会被建号（它的 shadow hash 始终来自 DSD 分区），加了也没用。

代码里刻意**不碰**这个字段，测试里也有断言守着。

## 跨平台说明

- 所有 HTTP 走标准库 `urllib`，TLS 用 `ssl`，无外部进程
- 文件锁、路径处理走仓库已有的 `util.py` / `state.py`（`msvcrt` / `fcntl` 分支）
- 交互式密码输入用 `getpass`，非 TTY 环境下会明确报错而不是挂住
- 已配置 Ubuntu / macOS / Windows × Python 3.10 / 3.12 / 3.14 的 CI，远端矩阵尚未实际运行

## 测试

```sh
python -m unittest discover -s tests -v
```

`tests/test_bootstrap.py` 用本地 mock HTTP 服务和假 SSH 对象，**不接触真机**，覆盖：

- Web 登录成功/失败、`cgi_set` 空数组处理、bool 编码为 `1`/`0`
- 密码策略（拒绝 `%`、`#`）
- value store 明文密码解析
- 完整链路（enable → read → claim）且断言不改 `Users`
- chroot / 真实根的环境判定

## 已知限制

| 限制 | 说明 |
|---|---|
| 重启丢 root 登录 | `Enable` 不持久，见上文 |
| 15 分钟超时 | 同上 |
| `enableTimeout` 改不持久 | `aec_cli --set=...enableTimeout=0` 能改成 0，但不在 `/etc/config` 里，重启回到 900，且改动时 dropbear 会重启 |
| 维护密码会变 | `updateDefaultCliAmaint()` 每次用户对象变更都重新随机生成，代码里遇到失败会重读一次 |

## 与刷机流程的衔接

`root` 完成后，可以继续使用同一工作目录；刷机模块会重新核对 root 身份和设备参数：

```sh
xg2010g-flash backup --work-dir ../xg2010g-data/sample
xg2010g-flash flash --work-dir ../xg2010g-data/sample --stop-after snapshot
```

跨进程不会自动传递密码；后续命令再次交互输入，或使用迁移模块的 `--password-env`。`root-status` 查看 root 状态，`status` 查看刷机检查点；`verify-root` 在线核对 root，`verify` 离线核验备份。
