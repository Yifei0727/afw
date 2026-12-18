# afw — Auto Firewall

根据进程绑定的端口，动态开关 Linux 防火墙。指定 PID、进程名或 systemd 服务，自动在
nftables（首选）或 iptables/ip6tables 里放行其绑定的 TCP/UDP 端口；进程解绑或退出后
自动撤销。默认纯 `/proc` 轮询（不依赖 eBPF，老内核通用）；同时在同一静态单二进制内嵌了
基于 [Aya](https://aya-rs.dev) 的 eBPF 事件驱动加速，高版本内核可加 `--ebpf` 开启毫秒级响应，
不支持的环境自动平滑回退 `/proc` 模式。

## 原理

- 读 `/proc/<pid>/fd/*` 拿到进程持有的 socket inode
- 与 `/proc/net/{tcp,tcp6,udp,udp6}` 按 inode 匹配，解析本地 IP 与端口：
  - 仅绑定回环地址（`127.0.0.0/8`、`::1`、`::ffff:127.0.0.0/104`）的端口不对外开放；显式绑定 `0.0.0.0`、`::` 或非回环网卡地址时开放对应 4 层端口
  - 按地址族区分 IPv4 / IPv6（`::` 在 `net.ipv6.bindv6only=0` 下按双栈放行 IPv4+IPv6）
- TCP 只认 LISTEN；UDP 认绑定的非临时端口（读
  `/proc/sys/net/ipv4/ip_local_port_range` 过滤客户端随机源端口，不会误放行）
- 每次变化才原子更新本单元独立的防火墙子链（`afw_<单元名>`），
  并挂载到现有 `input` 过滤链头部，不碰系统已有规则、多单元互不干扰
- 可选 `--ebpf` 模式（Linux ≥ 5.8）：通过内嵌 Aya eBPF 程序挂载 `inet_sock_set_state`、
  `sys_exit_bind`、`sched_process_{fork,exec,exit}` 及可选 `cgroup/sock_release`，
  以 RingBuf 毫秒级唤醒并配合低频 `/proc` 保底对账；无需内核 BTF（`/sys/kernel/btf/vmlinux`）
- 收到 SIGINT/SIGTERM、或 PID 模式下进程退出 → 自动清空本单元全部 afw 规则

## 用法

```sh
sudo ./afw -n nginx                  # 按进程名监视（可匹配多个实例）
sudo ./afw -n nginx --with-fork      # 同时递归跟踪 fork 出的子孙进程
sudo ./afw -p 12345                  # 按 PID 监视
sudo ./afw -p 12345 --with-fork      # 按 PID 监视并跟踪其 fork 子孙进程
sudo ./afw -s nginx                  # 监视 systemd 服务 cgroup 内全部进程（含子 cgroup）
sudo ./afw -s nginx --ebpf           # 启用 eBPF 加速（内核/权限不支持时自动回退 /proc）
sudo ./afw -s nginx --ebpf=require   # 强制要求 eBPF（不支持时报错退出）
sudo ./afw -s user@1000.service      # --user 服务也支持（自动 systemctl 定位 cgroup）
sudo ./afw -n dnsmasq -i 0.5         # 0.5 秒轮询（支持小数，最低 0.1）
sudo ./afw -n myapp -b iptables      # 强制用 iptables/ip6tables 后端
sudo ./afw -n myapp --dry-run        # 只打印将执行的命令，不动防火墙
sudo ./afw -n myapp --once           # 应用一次就退出（配合 cron/外部编排）
sudo ./afw --self-update             # 自包含 HTTPS 在线更新（自动校验 SHA-256 与架构）
./afw --self-update --check          # 仅检查是否有新版本，不修改文件
sudo ./afw --self-update=v0.5.0      # 安装或切换到指定版本
```

需要 root（默认 `/proc` 模式仅需 `CAP_NET_ADMIN`；`--ebpf` 额外需要 `CAP_BPF` + `CAP_PERFMON` 或 root）。
进程名匹配 `/proc/*/comm`、`/proc/*/exe` 可执行文件名或 `argv[0]` 文件名，精确匹配；
`-p`/`-n` 默认仅监视目标进程本身，加 `--with-fork` 可递归跟踪其 fork 出来的子孙进程。
`--self-update` 内置纯 Rust HTTPS（`ureq` + `rustls` + `ring` + Mozilla WebPKI 根证书），
无需宿主机 `curl`/`wget`/OpenSSL，支持 `HTTPS_PROXY`/`HTTP_PROXY` 及自定义镜像
（`--update-url` 或 `AFW_UPDATE_URL`）；更新 `/usr/local/bin/afw` 后会自动重启运行中的
`afw@*.service` 实例。

## 构建

```sh
# 1. 默认构建（单二进制内嵌 Aya eBPF + 自包含 --self-update，需 nightly + rust-src + bpf-linker）
cargo build --release --target x86_64-unknown-linux-musl
# 产物: target/x86_64-unknown-linux-musl/release/afw （全静态链接，任意 x86_64 Linux 可跑）

# 2. 纯 /proc 极简构建（零第三方依赖、无需 nightly / bpf-linker）
cargo build --release --no-default-features --target x86_64-unknown-linux-musl
```

不打 tag 的 push/PR 会在 CI 里做双架构（x86_64 / aarch64）musl 构建校验；
推 `v*` tag 自动构建静态二进制并附到 GitHub Release，直接下载即可用，无需本地装工具链。

## 适应性（单二进制双模式：`/proc` 兜底 + 可选 `--ebpf`）

同一个静态 musl 二进制同时兼顾极限兼容性与高版本内核低延迟：

- **默认 `/proc` 模式没有内核下限**：`/proc/net/{tcp,udp}` 的文本格式几十年未变，
  3.10（CentOS 7）、2.6 老内核都能跑；Secure Boot lockdown 禁用 eBPF 时完全不受影响
- **高版本内核可选 `--ebpf`（Linux ≥ 5.8）**：基于纯 Rust Aya 框架编译嵌入同一二进制，
  仅依赖稳定 tracepoint / cgroup hook，**不依赖 `/sys/kernel/btf/vmlinux`（无需 CO-RE）**；
  若内核过老、缺少权限或无可读 tracefs，`--ebpf`（等价 `--ebpf=auto`）会自动打印原因并平滑回退 `/proc` 模式
- **发行版无关**：musl 全静态链接、零运行时依赖（无 libbpf/libelf/glibc 依赖），
  Alpine、Debian/Ubuntu、RHEL/Rocky、Arch、busybox/嵌入式 Linux 直接扔进去就能跑
- **防火墙后端自适应**：有 nft 用 nft（单原子事务），没有则回退 iptables/ip6tables
  （legacy 和 nft 后端都支持）
- **init 系统可选**：`-n`/`-p` 模式完全不依赖 systemd（sysvinit、busybox init、
  裸容器都行）；`-s`/`--install`/`--gen` 是 systemd 增强功能，没有 systemd 的
  环境可以用 `--once` + cron / rc.local 达到同样效果
- **cgroup v1 / v2 都支持**（`--service` 模式递归读 cgroup.procs）
- **双架构**：CI 产出 x86_64 与 aarch64 两个静态二进制
- **权限按需最小化**：默认 `/proc` 模式只需 `CAP_NET_ADMIN`；仅在启用 `--ebpf` 时才请求 `CAP_BPF` + `CAP_PERFMON`

## 配置文件

配置文件放 `/etc/afw.d/<名字>.conf`，三选一指定目标：

```ini
# /etc/afw.d/nginx.conf  （afw -s nginx --gen 自动生成）
service = nginx        # 三选一：service（systemd 服务 cgroup 内全部进程）
                       #         name（按进程名，可多实例）/ pid（单个 PID）
interval = 1           # 轮询间隔（秒，支持小数如 0.5），检测延迟 = 该值
backend = nft          # nft | iptables | auto
udp_mode = server      # server = 过滤临时端口范围内的 UDP 绑定（默认）
                       # all    = 放行全部 UDP 绑定
with_fork = false      # 是否递归跟踪 fork 子孙进程（pid/name 模式生效）
ebpf = off             # off（默认，纯 /proc）| auto（不支持自动回退）| require
```

**为什么有些 UDP 端口"看不见"**：`/proc` 无法区分"服务端 bind"和"客户端出站
socket"——后者也绑随机 UDP 端口。afw 默认（`udp_mode = server`）把落在
`ip_local_port_range`（默认 32768-60999，启动日志会打印实际范围）内的 UDP
绑定当作客户端 socket 过滤掉，防止单个客户端查询就把防火墙打开。要让进程绑
定的所有 UDP 端口都放行，设 `udp_mode = all`（注意：客户端 socket 频繁增减
时规则会跟着抖动）。另外两个天然限制：

- 活不过一个轮询周期的短命 socket 采不到（延迟 = interval）
- 容器内进程（非 host 网络）的 socket 在容器 netns 里，宿主上的 afw 看不到；
  能看到的只有 docker-proxy 在宿主侧绑定的发布端口——那正是入站流量实际走的口

按配置运行：`sudo afw -c /etc/afw.d/nginx.conf`

## 装成 systemd 服务（跟随目标服务启停）

```sh
sudo afw -s nginx --gen          # 只生成 /etc/afw.d/nginx.conf
sudo afw -s nginx --install      # 生成配置 + 安装并启用 afw@nginx
sudo afw -s nginx --uninstall    # 停用并删除该单元
sudo afw --list                  # 列出所有单元及运行状态
```

`--install` 会做四件事：

1. 二进制装到 `/usr/local/bin/afw`
2. 生成 `/etc/afw.d/<name>.conf`
3. 写 systemd 模板 `/etc/systemd/system/afw@.service`（`ExecStart=afw -c /etc/afw.d/%i.conf`）
4. 写两处 drop-in，实现与目标服务同步启停：
   - `afw@<name>.service.d/dep.conf`：`After/BindsTo/PartOf=<目标服务>`
     → 目标停止/重启时 afw 一起停（停止前 SIGINT 触发规则清理）
   - `<目标服务>.d/afw.conf`：`Wants=afw@<name>.service`
     → 目标启动时把 afw 一并拉起来

再 `systemctl enable --now afw@<name>.service`，开机自启 + 跟随目标服务。

查看状态：`systemctl status afw@nginx.service`

## 效率与延迟

- 检测延迟 = 轮询间隔（默认 1s），进程 bind 后最迟约 1s 放行；`-i 0.5` 之类可调低
- 单次轮询开销：读 `/proc/<pid>/fd` + 4 个 `/proc/net/*` 文件，纯文本解析。
  以 200 个进程、每进程 50 fd 计，一轮约 1 万次系统调用，实测 CPU 占用 <0.1%
- 规则变更才调用一次 `nft`（单个原子事务，毫秒级）；端口无变化时零内核操作
- 对比 eBPF 方案：eBPF 在 bind 系统调用上挂 hook，延迟趋近 0、无轮询开销，
  但需要内核 ≥4.x 配合、BTF/编译链支持，复杂度高一个量级。对于"一秒内放行"
  的场景，轮询方案完全够用且可移植性最好

## --service 的工作方式

1. `systemctl show <unit> -p ControlGroup` 拿服务 cgroup 路径（--user 服务、
   非 system.slice 单元都能定位）；systemctl 不可用时按 `system.slice/<unit>` 兜底
2. 递归读取该 cgroup（含子 cgroup）下所有 `cgroup.procs` 得到进程列表，
   兼容 cgroup v2 与 v1
3. 对这些 PID 做与 -n 模式相同的端口检测；服务停止 → cgroup 消失 → 规则清空，
   服务重启 → 自动重新定位（限流为每 5s 重试一次）

## 已知边界

- 只管 INPUT 方向的放行，不做拒绝/限速/转发
- nftables 后端对 iptables-legacy 规则不生效（系统是 iptables-nft 或纯 nftables 时没问题）
- UDP 服务端绑定到临时端口范围内的端口会被过滤掉（默认 32768-60999）
- `--install` 会往目标服务的 `.d/` 目录写 `Wants=afw@*.service` drop-in（跟随启动所需）；
  `--uninstall` 会把它删掉
- 多单元各自独立：每个 conf 对应一个 `afw@<name>` 实例，互不干扰
