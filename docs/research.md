# 官方组件与路由验证

这里保留能解释当前实现的证据。正式安装的构建号来自官网分发页，须与安装产物目录一致。原版运行、静态分析和 Linux 联测分别标注。复测方法见[验证与交接](verification.md)。

## Windows 构建 5267

官网安装包 `UU-6.27.0.exe`，文件版本 `6.27.0.107`。Kali Wine 11.0 在临时、断网的安装环境中返回 9，已核对构建目录和产物。

| 文件 | SHA-256 |
| --- | --- |
| 安装包 | `f1a3b051e337a3a9298874794f62389052150809719d839267babe01c8751069` |
| `uu.exe` | `ed56f149810fcf60e9e048c384167d3fcbd843696c3e9a69880344ad45fb9d86` |
| `tun2proxy.dll` | `46cf4488077844eaa32fa091d4de47b7e0abcbbdb65cf7ffb9e00db26b16d68e` |
| `local_proxy.dll` | `05601bf277efd985d63a9d02470ac7f5c755e74613e0fbd5645177152ec6d33c` |
| `tcp_proxy.dll` | `cfb057bf04e83e395572ff207cae5951d675d53a20132ae5e67c5b724fa2b520` |

**路由联测。** 在 Kali 的嵌套网络命名空间中，使用已保存会话和 Steam 商店智能匹配。商店与社区在同一次授权中均通过域名映射、实际加速路由、HTTPS 2xx、证书和 TUN 回包检查。预先启动的 Chromium 访问社区期间回注 1554 个 IP 包，全程 2664 个。无关域名走普通出口，停止后 DNS、路由和临时防火墙规则检查通过。

**滚动更新。** 用临时组件目录复测。旧控制端保留了未通过检查的 5267 下载副本，5265 仍启用。新控制端拒绝加载旧 DLL，网页仍可操作。点击「下载 / 更新客户端」后复用 5267 原目录，未再次下载安装包。空目录从网页首装、重启恢复均通过。另用 5267 路由引擎和 5265 进程引擎组合，只有进程检测报告不兼容，路由仍可用。未在 Arch 或 Debian 上复测本构建。

## 游戏分流研究

### Steam 商店与社区的 DNS 映射

在 Kali 上用 5264、Steam 商店智能匹配和宿主接入对照。提交 `056fccd` 的控制端把商店、帮助与社区域名都交给引擎。社区取得合成地址并经 TUN 返回 HTTPS 200。商店和帮助的引擎查询 4 秒无应答，hostd 在约 2.5 秒时回退到原解析器。商店经物理网卡直连，本次也返回 HTTPS 200。必须分别核对每个域名的路由和回包。

- Windows 5256 的 `uu.exe` 在 `0x8c7b33` 读取节点 `sni_ip`，在 `0x8c7cb0` 写入节点对象的 `+0xe0`。取得节点后，`0x890514` 从该字段复制到路由配置的 `+0x144`。
- 5264 的 `tun2proxy.dll` 在 `0x100eccfc–0x100ecd35` 把 `+0x144` 的默认 SNI 地址与 `+0x12c` 的域名规则一起传给 `load_dns_map`。未单列目标的规则使用默认地址。普通 SNI 规则在地址无效或为零时跳过注册（`0x100e7200`）。`!` 标记的规则进入独立的 `update_sni` 分支。
- 断网对照使用 Wine 11.0、5264 DLL 和五条合成规则。仅改变默认 SNI 地址，留空时两条无独立目标的普通规则没有映射，填入测试地址后五条都取得映射。两次引擎均正常启停。此对照只验证 DNS 映射。

补传所选节点的默认中继并将它纳入隔离出口后，Kali Wine 11.0、5264 同一次智能匹配会话内，商店和社区均取得合成地址并经宿主加速路由访问。两次网页诊断分别得到 HTTPS 200，证书校验通过，回注 1036 和 51 个 IP 包。帮助域名也取得映射，仅验证了 DNS 和路由。无关域名仍走物理网卡。停止后商店恢复原解析，DNS 配置、IPv4 路由、策略规则和网卡清单恢复。

用户在 Arch 桌面使用临时包 `uu-linux-hybrid-bin 20261219.1-2` 复测。加速期间，Steam 客户端和浏览器均能访问商店与社区，游戏下载和云存档同步正常。下载和同步仅验证功能可用，未测量实际分流路径。

### 动态 UDP 对端与 P2P

**5264 静态分析。** `uu.exe` 读取游戏的 `p2p` 标志（`0x928b76`），Rust 路由登录已按该标志发送 `is_p2p_game`。`tun2proxy.dll` 读取 `p2p_port_ranges`、`p2p_multipath`，选通道时有 P2P 分支（`0x100ff8eb`）。另有收包后尝试添加单地址路由的路径（`0x10100e94` 至 `0x10100ebb`），触发条件及真实节点下的行为尚未验证。

**断网对照。** 在 Kali 上临时扩展 `--check-route-bridge` 夹具，使用 5264 路由 DLL 和同一个未连接的 IPv4 UDP 套接字。依次访问 A、A 的另一端口、B、A。首次发给 A 后，让 B 先向 A 观察到的引擎出口发包。按 TUN 双向包标记、对端看到的来源和应用收到的源地址核对路径。

| 测试路由 | A 换端口和切回 | B 主动来包 | 应用发往 B |
| --- | --- | --- | --- |
| 同时覆盖 A、B 的 /24 | 经 TUN | 经 TUN | 经 TUN |
| 仅覆盖 A 的 /32 | 经 TUN | 经 TUN | 直连 |

两次无关地址均直连。当时只启用 DNS 分流，hostd 仅为命中的 IPv4 地址添加 /32 路由。匹配服务直接下发的 IP 可能缺少出站路由，即便收到了对端来包。此实验未经过公网 NAT 或真实 UU 节点。

**Linux 分流对照。** 在独立网络命名空间内设置两个模拟出口。对指定 cgroup v2 的 UDP 套接字用 nftables 在 output 路由链打标，再按标记选择路由表。规则生效前已创建的套接字向两个测试 IP 发包，启用后均切换出口，撤销后恢复直连。同 UID 另一 scope 访问相同目标仍直连。该对照独立于 hostd。

**Arch 桌面实测。** 《杀戮尖塔 2》运行时，用户的 systemd 实例显示独立的 `app-steam-app2868840-*.scope`，`ss -uapn --cgroup` 在该组下列出 30 个 UDP 套接字。5264 目录中该游戏的 PC 条目同时提供 `launcher_gids.Steam.launcher_gid` 和 `path`（`steam://rungameid/2868840`），均与 scope 的 AppID 一致。用户另在强制 Proton 启动时确认 scope 下有 Proton、wineserver 和游戏进程。后续使用临时包 `20261221.2-1` 时，用户观察到游戏出站和 TUN 均有流量，全球排名可以刷新。未单独核实排名请求路径或多人对局。

**Steam 分组路径。** 同一台 Arch 桌面先后观察到 `app.slice/app-steam-app2868840-*.scope` 和 `app.slice/app-app2868840.slice/app-steam-app2868840-*.scope`。后一次 5267 目录和当前会话都给出 AppID 2868840，但只枚举 `app.slice` 的测试包 `20261227.1-1` 一直等待匹配。Kali 隔离测试复现了漏匹配，增加同 AppID 子目录后两种布局可同时命中，嵌套目录中相似 AppID 仍直连。用户升级到 `20261227.2-1` 后确认《杀戮尖塔 2》恢复自动匹配并有游戏流量。尚未确认是什么触发了桌面布局变化。

**联合验证。** Kali 断网环境中临时扩展 5264 桥接夹具，按 cgroup 标记，经 veth、TUN 和官方 DLL 访问两个 UDP 对端和一个 TCP 服务，原 HTTP 与 UDP 自检同时通过。重选路由时源 IP 仍可能是原网卡地址，需要在工作进程为 TUN 回包提供返回宿主的路径。将这条规则置于本地投递之前会导致 HTTP 自检超时。

[宿主夹具](verification.md#隔离网络回归)使用合成引擎验证动态 UDP 与 DNS 共存及异常回滚。[双出口对照](verification.md#steam-游戏分流)在 Kali 上使用 Arch 测试包 `20261220.1-1` 的控制端。同一用户访问相同地址和端口时，目标游戏进入游戏出口，普通程序、局域网目标和已有标记的包仍直连。游戏启动和重开时首包均进入游戏出口，不保证所有调度条件下都能赶上首包。先运行游戏时，两种 UDP 套接字均可随会话启停切换出口。未经过真实游戏节点，未验证未经请求的公网入站包或 P2P 打洞。

**策略路由对照。** Kali 隔离测试中，nftables 按套接字 UID 和 cgroup 打标后，按标记查表可命中游戏出口。在同一条策略路由上再限定 `uidrange`，已绑定游戏的 UDP 包仍从直连出口发出。撤销该条件后恢复正常。保留 nftables 对 UID 的检查。

### 游戏身份与进程规则

**离线目录。** 5267 的 `cache.data`（SHA-256 前缀 `28f9c0324f56ba18`）含 7,150 个 PC 条目。按[目录读取逻辑](../crates/controld/src/catalog.rs)排除 `forbid_search` 后，对 7,112 个可见条目核对 Steam AppID。以下按条目计，不能推算实际启动平台或流量覆盖率。

| 目录依据 | 条目数 |
| --- | ---: |
| `launcher_gids.Steam.launcher_gid` 有效，且与启动路径无冲突 | 5,582 |
| 仅能从 `path` 的 `steam://rungameid/<数字>` 取值 | 114 |
| 两处有效但冲突 | 8 |
| 两处均无有效值 | 1,408 |

5,696 个条目对应 5,669 个 AppID，其中 27 个 AppID 各被两个条目共用。先固定用户选中的游戏和区服，再查本机实例。其余 1,416 个条目中，17 个在 `launch_platform` 或 `multi_launch_platform` 内带 Steam 启动链接，其中两个各有两个不同的链接。57 个带其他平台的 `launcher_gid`，包括 Epic 28 个、Xbox 9 个，平台之间有重叠。未验证这些 ID 和 Linux 分组的对应关系。

5267 的 PC 条目顶层没有进程名、发布者或进程白名单。可见条目中有 11 个带 `launch_reminder_conf[].proc_name`，35 条提醒的 `gid` 全部指向其他条目。此字段和动态配置中的 `killlist[].proc_name` 都不能当作本游戏的进程清单。

**搜索别名能否定位应用？** 对没有可用 Steam AppID 的 1,416 个条目，将 `search_key` 按分号拆分，保留含英文字母的纯 ASCII 词项。用目录的 `normalize` 归一化，在全部可见 PC 条目的名称、副标题、`search_key` 和 `search_string` 中按完整词项比较，以游戏 ID 去重。

- 650 个条目有这类词项，其中 458 个至少有一个独占词项，另 192 个只有与其他条目共用的词项。包含 `launcher` 的独占词项仅涉及 25 个条目。这些数量不代表能识别本机程序。
- 「我的世界Java版」只列 Xbox ID，启动路径为空。`Minecraft Launcher`、`Badlion Client` 和 `Lunar Client` 均只指向它。`Minecraft` 命中 3 个条目，`MC` 命中 4 个，`Prism Launcher` 没有命中。
- 目录中唯一的词也会撞上其他软件。Kali 的 `xdg-desktop-portal-gtk.desktop` 显示名为 `Portal`，恰好只命中《分裂之门：竞技场战争》的 `search_string`。别名可用于缩小手动选择范围，单凭它无法确认应用归属。

**5264 主程序静态分析。** `uu.exe` 在 `0x92db9f` 取应答的 `game`，于 `0x92dbda` 调用 `0x925a50`。以下地址均为此解析函数中的虚拟地址。5256、5263 也能找到这些进程名和流量字段的读取点，未逐版本验证执行语义。

| `game` 内的字段 | 5264 读取位置和观察 |
| --- | --- |
| `proc_name`、`publisher` | `0x92604b`、`0x9260dd`，分别保存进程名与发布者 |
| `proc_name_whitelist` | `0x9261a7` 起，值非 `null` 时按分号拆分两份名单，从白名单移除未出现在 `proc_name` 中的项，再拼回单独字段。原 `proc_name` 仍保留 |
| `fuzzy_publisher`、`fuzzy_proc_name`、`overlap_proc_name` | `0x927c4a`、`0x927cca`、`0x927f0e` 分开读取。尚未确认模糊匹配算法或优先级 |
| `tproxy_config`、`process_domain_restriction`、`main_traffic_rules` | `0x9270e9`、`0x9273ed`、`0x927a1d`。流量限制与进程名分开解析，各模式的生效条件待验证 |

**运行样本与边界。** [PR #1 作者的智能匹配记录](https://github.com/InklingYoshi584/uu-linux-hybrid/blob/0c38e527c9318a2d7b63fc30c14547eec9b3ae05/docs/process-mode-research.md#profile-facts-我的世界java版-智能匹配)列出了 Java 进程及代理节点端口限制。本项目的 [5265 单次查询](#进程与端口规则)也观察到 `java.exe` 和 `javaw.exe`，发布者和进程白名单均非空。按当前 [routing_targets](../crates/controld/src/acceleration.rs) 逻辑，发布者条件会阻止自动提取进程名，仍允许手动选择。即使只有这两个进程名，[exact_name](../crates/hostd/src/protocol.rs) 也会排除通用 Java 运行时。未查询 5267 的在线配置。

[控制端](../crates/controld/src/control.rs)按游戏和区服查询配置，启动时可能重新查询并复核所选节点。进程线索取自本次启动最终采用的 [Profile](../crates/controld/src/acceleration.rs) 中的 `game`，避免复用详情页旧值。`array[].type` 只描述节点类型。路由链路将节点 ACL 交给官方 DLL。Linux 端单独用进程名定位现有分组。尚无足够运行样本统计动态字段覆盖率。

### Linux 游戏实例与套接字归属

**隔离实验。** Kali，Linux 7.2.15，systemd 262，nftables 1.1.7。用临时用户 scope、自编程序和独立网络命名空间，未使用真实游戏、账号或节点。要分别确认哪个进程属于所选游戏，以及匹配该进程所在的 cgroup 会覆盖哪些套接字。

| 样本 | 观察 | 识别边界 |
| --- | --- | --- |
| 原生 ELF | 两个文件名的前 15 字节相同，[`comm`](https://man7.org/linux/man-pages/man5/proc_pid_comm.5.html) 相同，`/proc/<pid>/exe` 可区分。另一个程序也能使用相同的 [`argv[0]`](https://man7.org/linux/man-pages/man5/proc_pid_cmdline.5.html) | 优先核对可执行文件。不能从 Windows 文件名去掉 `.exe` 就认定是对应的 Linux 版本 |
| Wine 11.0 | 在同一新前缀、两个独立 scope 中分别启动 32、64 位 PE，交换顺序复测。两者 `exe` 均指向 Wine，`comm` 被截成相同前缀。测试进程的 `argv[0]` 和文件映射能区分两个 PE，映射中带文件名的段未必有执行权限 | 32 位样本的启动 PID 属于 `start.exe`。两次均由先启动一方的 scope 承载 wineserver 和多个服务。不能按启动 PID、共享前缀或 wineserver 归并实例 |
| OpenJDK 25 | 用空测试类模拟普通客户端、[Prism](https://github.com/PrismLauncher/PrismLauncher/blob/develop/launcher/minecraft/launch/LauncherPartLaunch.cpp#L97-L119)、[Fabric](https://github.com/FabricMC/fabric-loader/blob/master/src/main/java/net/fabricmc/loader/impl/launch/knot/KnotClient.java) 的入口。`exe` 和 `comm` 都是 java。长类路径使主类名出现在距开头 18,025 字节处，`-jar` 和 `@参数文件` 均未露出主类，普通应用也能把游戏类名作为参数 | 主类位置明确时可辅助识别。不能搜索整条命令行命中任意字符串就绑定，也不应读取参数文件或记录原始命令行 |

**多实例。** 复用[双出口夹具](../scripts/check-steam-routing)的模拟对端，在独立实验中将同一 AppID 的两个 scope 路径放入一条 `socket cgroupv2 level N { "路径一", "路径二" }` 规则，共用一个计数器。两实例的 TCP、已连接和未连接 UDP 均走游戏出口。AppID 末尾多一位的第三个 scope、局域网目标、已有标记的包仍直连。移除一个匹配项后仅另一个实例走游戏出口，撤销后全部直连。另用回环 UDP 验证，同名 scope 重建后 inode 改变，旧规则未命中新实例，重新装载后恢复。两个不同应用共用同一个 scope 时，两者都命中按组设置的规则。

**移动 PID。** 在 `Delegate=yes` 的临时 scope 内，依次在父组、子组、移回父组后创建 UDP 套接字，每次向回环发送并用 `ss --cgroup` 和子组 nftables 计数交叉核对。最终三个套接字分别属于父、子、父组，只有第二个命中。移动进程不会迁移已打开的这些套接字。已有独立 scope 时直接匹配原组可保留旧套接字的归属。

**从 PID 定位现有分组。** 在同一 Kali 环境用临时用户服务模拟启动器，分别让测试进程继承服务分组、由 systemd 放入嵌套 slice 下的两个独立 scope。用隔离网络内的回环 UDP 和 nftables 计数器验证。实验只覆盖分组布局，未测试具体启动器。

- 从宿主视角读取 [`/proc/<pid>/cgroup` 的 `0::` 行](https://docs.kernel.org/admin-guide/cgroup-v2.html)，按路径实际深度匹配。两个 scope 可独立命中，选父 slice 则两者都命中。无需解析启动器名称，也不应向上扩大匹配范围。
- 测试进程使用独立 cgroup 命名空间时，自身看到 `/`，外部仍能读到完整路径。另一个进程与启动器同组但使用独立网络命名空间，其本地发包未命中启动器所在网络的 output 规则。PID、分组和网络归属需要由宿主侧核对。
- 游戏与启动器共用一个服务分组时，规则同时覆盖启动器和后加入的同组进程。游戏退出后组仍然存在，其他进程继续命中。仅凭 `.scope`、`.service` 后缀或一次进程计数无法证明分组专用。自动匹配仍需检查成员，手动确认整组后按分组生命周期管理。

**Minecraft Java 版实机分组。** Arch KDE 上有 `minecraft-launcher.desktop`，启动器映像名为 `minecraft-launcher`，所在叶子组为 `app-minecraft\x2dlauncher@….service`。取出单元名中的应用名并还原转义后，三者均与 5267 目录别名 `Minecraft Launcher` 归一化为 `minecraftlauncher`。

- 两次进入游戏都看到一个 Java 进程，父进程名为 `minecraft-launcher`。两者同组，与采集脚本共用网络命名空间。只打开启动器时没有 Java，但分组和启动器已存在。
- 关闭窗口后游戏仍在原组，启动器进程从 11 个减为 10 个，两个 bwrap 进程消失。全部退出后原组已无可见进程，重开时分组路径与 inode 的组合发生变化。单元名样式相同，不能沿用旧绑定。
- 该样本能定位启动器，无法仅靠名称判断游戏是否已启动。组内还有未分类成员，未在实机上同时运行多个实例或无关 JVM。此前使用临时 Arch 包 `20261221.3-1` 时，两次手动绑定均有游戏出站计数，计数覆盖整组，未单独确认 Java 与多人服务器之间的往返流量。

### 启动器与共享分组

Kali、Linux 7.3.7、systemd 262。在独立网络命名空间中用临时用户单元、模拟启动器和 OpenJDK 25 空测试类调用现有 [Discovery](../crates/hostd/src/discovery.rs)。只验证分组发现和选择，未运行真实 Minecraft 或连接节点。

| 对照 | 观察 |
| --- | --- |
| 相同的桌面入口，文件名不同 | 用 `systemd-xdg-autostart-generator` 生成的服务名跟随文件名，`minecraft-launcher.desktop` 对应 `app-minecraft\x2dlauncher@autostart.service`。在 Xvfb 和私有会话总线下用 `gio launch`、`gtk-launch` 打开同一入口，进程均继承调用者分组。不能假定存在独立单元 |
| 两组独立的 `minecraft-launcher`，人为给定精确映像名 | 起初自动命中两组。一组加入 Java 和辅助进程后，只命中另一组。手动搜索 `Minecraft Launcher` 返回零组，搜索 `minecraft-launcher` 可找到两组。手动搜索按映像名或 PID，不查目录别名 |
| 同组分别启动模拟游戏和无关 Java 类 | 两者的映像名、启动器与分组相同。启动器和 Java 同时存在也无法确定运行了哪款游戏。按 Java PID 手动确认整组后，成员变化不解除绑定 |
| 关闭启动器 | `ExitType=cgroup` 下只剩 Java，原组和手动绑定保留。`ExitType=main` 下该服务的 Java 随主进程退出，分组消失。销毁后重建同名单元，inode 改变，旧绑定不继承 |
| Bubblewrap 0.13.1 模拟 Flatpak 风格的 scope | 独立 PID 和 cgroup 命名空间内看到 `/`，外部按 PID 仍可预览包含 bwrap 的整组。再隔离网络命名空间后，预览返回空。未安装 Flatpak，未验证实际打包应用 |
| Wine 11.0，两个服务共用前缀，运行相同的测试 PE | 两个 PID 均能预览出 PE 名称，自动匹配只接受包含 wineserver 的那组 |

Arch 测试包 `20261227.1-1` 在「绑定应用」中为 Minecraft Java 版推荐了一个正确分组，用户确认后观察到游戏出站。5267 目录中也有 DoFus 和 WAKFU 共用 `Ankama Launcher` 的情况，所以[启动器自动匹配](project.md#游戏分流)排除多游戏共用的别名。Kali 隔离测试已验证启动器子进程、双实例撤销与恢复、整组重建，以及相同映像位于其他单元或无关父进程下时保持直连。用户随后在 Arch 上用测试包 `20261227.3-1` 确认 Minecraft Java 版可自动匹配。目前只实测了这一款非 Steam 游戏，其他启动器可按[分组核对步骤](verification.md#启动器分组核对)验证。

### 游戏分流的会话与权限边界

**离线对照。** 在上述 Kali 环境复用当前控制端的隔离夹具，另用临时用户分组验证规则。未连接官方节点或宿主服务。

| 实验 | 结果 |
| --- | --- |
| 同 UID 的测试进程，从普通用户环境和 `unshare -UrC` 内分别查看 | 后者能读 `stat` 和 `comm`，但 `exe`、`ns/net`、`maps` 返回 EACCES，cgroup 路径相对化。只模拟命名空间差异，未覆盖实际容器 |
| 第 5、6 层共三个分组，按层匹配后用 `goto` 进入同一计数链 | 三个 UDP 包合计 87 字节，同层无关组未命中。含不存在路径的替换事务失败，旧规则仍命中。成功重建后移除的组不再命中，计数归零 |

**会话与多实例回归。** Kali 使用临时 Arch 包 `20261221.3-1` 解出的控制端，按[双出口夹具](verification.md#steam-游戏分流)验证同一 AppID 的多组同时分流、原生进程识别、手动多选与过期预览。自动识别跳过共享组。模拟启动器的用户服务经手动绑定后，新启动的游戏使用游戏出口。通过游戏 PID 重新选中整组后，游戏退出并再次启动不重置计数，同名新服务保持直连。启动和运行阶段分别发送不完整的消息后结束工作进程，均能回收网络。夹具复用 hostd 的租约代码，未启动系统服务。

**Wine 套接字归属。** 在同一隔离网络用 Wine 11 和自行编译的 32 位、64 位 UDP 程序对照。程序和 wineserver 位于同一独立 scope 时，按进程名绑定前、绑定后、停止后，原套接字依次走直连、游戏、直连出口。预先在组外启动 wineserver 时，两种程序均保持等待和直连。因此 [自动进程匹配](project.md#游戏分流)不追踪组外的 wineserver。这组结果未覆盖实际启动器、Proton 对局或真实加速节点。

### 双容器的宿主接入与异常回滚

**实验范围。** 在断网 QEMU 中运行 Linux 7.3.7、cgroup v2、Docker Engine 28.5.2、Compose 2.40.3、nftables 1.1.7。一个 rootful Compose 项目启动两个容器。用 `219c9c3` 的 `hostd serve` 和 `controld --host-link-peer` 验证真实网络操作。临时监听器模拟 systemd 接收连接并在子进程退出后执行 `hostd cleanup`，测试客户端驱动会话。另启动完整控制端，网页自检的 hostd 项通过。未验证完整镜像、Wine、真实节点及桌面安全策略。后续独立监听器和双容器实测见下文。

#### 权限与通信

两端共用宿主网络、PID 和用户命名空间，根文件系统只读，启用 `no-new-privileges`，先移除全部 capabilities。控制端放宽 seccomp 和系统路径保护，使用普通用户和可读写的 `/dev/net/tun`。以下是通过测试的组合，未证明是所有机器的最小权限。

| 实验条件 | 观察结果 |
| --- | --- |
| hostd 以 root 运行，只加 `NET_ADMIN` | ping 通过，接入隔离工作进程时返回 EACCES。再加 `SYS_PTRACE` 后通过，未加 `SYS_ADMIN` 或 `privileged`。共享宿主 PID 时，`SYS_PTRACE` 也扩大了对其他进程的访问权限 |
| hostd 使用私有 cgroup 命名空间 | DNS 可用，游戏分流为 `unsupported`。切换 `cgroup: host` 后，模拟的嵌套 Steam scope 和 Minecraft 启动器 service 均可命中，UDP 经 veth、TUN 收到回包 |
| Docker 默认保护 `/proc/sys` | 初期实验无法设置新 veth 的 `rp_filter`。[当前 hostd](../crates/hostd/src/routes.rs)保留保护，仅把 `/proc/sys/net/ipv4/conf` 另挂到 `/run/uu-linux-hybrid-netconf` |
| 只读挂载宿主 `/etc/resolv.conf`，使用模拟的 `127.0.0.53` | 测试域名平时返回 `127.0.0.2`，加速时返回 `198.51.100.17`。两者用于区分原解析器和模拟引擎 |

Podman 5.8.10 和 podman-compose 1.6.0 的 dry-run 未将 `cgroup: host` 转为 `--cgroupns=host`。显式传递 `--podman-run-args=--cgroupns=host` 后，实测监听器与宿主 PID 1 的 cgroup 命名空间一致。

#### 强制退出与恢复

每次先确认 DNS 映射和游戏 UDP 回包，再检查 DNS、两张 nft 表、两条策略规则、veth 和租约。分别终止会话进程与整个容器，才能区分监听器代为清理和内核自动回收。

| 操作 | 结果 |
| --- | --- |
| 正常停止，或分别强杀控制端容器、隔离工作进程、`hostd serve` 子进程 | 监听器仍在，网络资源和租约均清理，原解析器恢复 |
| 强杀整个 hostd 容器 | 工作进程退出后 veth 消失，两张 nft 表和两条策略规则仍在，DNS 超时。只重启监听器仍超时。用保留的租约执行清理后恢复 |
| 用常驻的 libnftables 上下文为两张表加 `flags owner`，再强杀整个容器 | 内核撤销两张表，新建和复用的 UDP 套接字均恢复原 DNS。优先级 15999 和 16000 的策略规则仍在 |
| 同上，先用 SIGSTOP 暂停客户端和工作进程，保留 veth | 普通游戏目标恢复直连，但原 DNS 目标的 `/32` 仍被 15999 的 UID 规则送往停滞的工作进程 |

**独立双出口对照。** 复用[双出口夹具](verification.md#steam-游戏分流)的回包端，把 DNS 目标放进带 `owner` 的 nft 地址集合。只给指定 UID、尚未打标且命中集合的 IPv4 包打标，按 `fwmark` 选路。保留两个出口和策略规则，强杀持有 nft 套接字的进程。普通 UDP、已连接 UDP 和新 TCP 连接均按「直连 → 游戏 → 直连」切换，其他地址始终直连。本机库和镜像中的 libnftables 1.1.3、libnftnl 1.2.9 均通过。未验证已建立的 TCP 连接迁移。

#### 统一出口后的 hostd 回归

[当前实现](../crates/hostd/src/routes.rs)用一个 libnftables 上下文维护 DNS 和游戏链。短命的 `nft` 命令退出时会立即撤销自己创建的 `owner` 表。其他进程可以读取计数器，但无法写表。Kali 的库默认创建可继承的套接字，hostd 在启动子进程前设置了执行时关闭标志。

- 在 Kali 7.3.7 的隔离网络用[真实 hostd 入口](verification.md#隔离网络回归)重测。强杀后保留 veth、工作进程和优先级 16000 的策略规则，DNS、普通 UDP、已连接 UDP 和新建 TCP 均恢复直连。工作进程退出后，下次建链清除了旧规则。同名表冲突导致激活失败，清理保留了原表。
- [游戏双出口](verification.md#steam-游戏分流)中，额外在 `ip rule` 加 `uidrange` 会使已打标的流量走直连。保留 nft 的 `meta skuid` 检查，仅按标记选路后通过。分组重建保留 DNS 目标。映射地址不计入游戏出站，未映射的游戏地址仍按组计数。
- 两项测试均使用本机库及镜像提取的 libnftables 1.1.3、libnftnl 1.2.9 复测。后者只替换这两个动态库，未运行完整双容器或官方游戏。

#### 独立监听器

Kali 7.3.7 的[多用户隔离回归](verification.md#独立监听回归)中，监听器为 `0:1000`，仅保留 NET_ADMIN 和 SYS_PTRACE。UID 1000 可建链，同组 UID 1001 被拒绝。另一挂载命名空间使用不同的 `/run` 启动 `serve`，仍无法占用已有网络租约。监听器被强杀时会话子进程一并退出，DNS 和双出口测试恢复直连。工作进程仍存活时重启监听器，可以按租约别名回收旧网卡。

另用普通 UID 1000 运行 Release 控制端，将监听目录只读绑定到控制端的系统套接字目录。监听器重启前后，`/api/service` 都报告已授权，`/api/probe` 的 hostd 项均通过。

#### 双容器实测

同一断网 QEMU 环境用[双容器配置](../compose/README.md)启动本地 Release 控制端和独立 hostd。测试镜像仅含程序、入口和实验依赖。Docker Compose 启用 docker profile，Podman 分别使用 rootful 和 rootless 的镜像库。两种部署中，控制端的有效能力为空，hostd 仅有 NET_ADMIN 和 SYS_PTRACE。网页离线自检的隔离 TUN 和 hostd 项均通过。没有安装 Wine 和官方组件，未验证整套自检、桌面安全策略或真实节点。

- 两端使用 UID 1000 和主组 1000 的测试账号。两种部署都拒绝了同组 UID 1001。Podman 控制端看到目录属主 65534、套接字 65534:1000。用 UID 1001 提供相同可见属主、属组和权限的临时测试套接字，控制端拒绝连接，对端收到 0 字节。仅检查文件权限的服务状态仍为可访问，实际身份检查由 Ping 和 Open 执行。
- 在各自控制端容器内启动[模拟出口](../scripts/check-steam-routing)，经真实监听器 Open、Activate，DNS 返回 198.51.100.91，UDP 收到游戏出口回包。另从宿主发起同类会话，确认新 veth 的 `rp_filter` 为 2。正常结束后无残留分流规则。
- Docker 活动会话中停止 hostd 收到 `host_stopped`，表和策略规则均撤销。Podman 强杀整个 hostd 容器后，nft 表消失，优先级 16000 的空策略规则仍在，重启时按租约清除。两端均可在不重启控制端的情况下重新通过 Ping。

#### Kali 双容器联测

Kali Linux 7.3.7、Docker 28.5.2、Compose 2.40.3。使用本地缓存的 GHCR 运行环境，覆盖本次工作区的 Release 程序和部署文件，Wine 10.0、libnftables 1.1.3。官方组件 5267 从本地安装目录导入临时数据卷。未使用宿主安装器。

| 实验条件 | 结果 |
| --- | --- |
| 普通用户控制端用 Docker 默认 AppArmor 策略，保留 Compose 的 seccomp 和系统路径设置 | 两个引擎离线检测失败。`unshare -U true` 返回权限错误，内核记录 `docker-default` 拒绝 `userns_create` |
| 仅测试控制端解除 AppArmor 限制 | 组件通过，Wine 引擎与 TUN 的本地 HTTP 和 UDP 往返正常。hostd Ping 通过，但 Open 失败。内核记录 `docker-default` 拒绝对 `unconfined` 工作进程的 `ptrace read` |
| 临时测试 hostd 也解除 AppArmor 限制，保留原有两项能力 | Open 和 Stop 通过，网络快照恢复。复用已保存登录，在同一配置下进行一次真实节点联测 |

Steam 商店智能匹配后，社区 HTTPS 200，证书有效，目标在本次 DNS 映射中，检测期间 TUN 回注 51 个 IP 包。宿主 curl 关闭显式代理访问商店同样返回 HTTPS 200，未单独验证该请求的选路。停止后 DNS 配置、IPv4 策略和路由、网卡、nftables 表清单与启动前一致，临时租约已撤销。

**Podman 对照。** 同机 Podman 5.8.10、podman-compose 1.6.0，复用同一对程序和 5267。Rootless 控制端实际标签为 `unconfined`，有效能力为空，断网 HTTP 和 UDP 回环通过。Rootful hostd 实际标签为 `containers-default-0.67.3`。Ping 通过，Open 被拒，内核记录对 `unconfined` 的 `ptrace read` 拒绝。不能用普通用户的 `podman info` 推断 root 容器的策略。

仅给 hostd 加载[具名策略](../packaging/apparmor/uu-linux-hybrid-hostd)，保留 enforce、NoNewPrivs 和原有两项能力。允许对未受限进程的 `ptrace read` 后，内核另报告打开 `/` 缺少读权限。增加非递归的 `/ r,` 后 Open、Activate、Stop 均通过。策略按对端标签授权，不能单靠标签区分桌面用户，hostd 仍需检查 UID 与进程归属。

复用登录进行一次 Steam 商店智能匹配。社区 HTTPS 200、证书校验通过，命中 DNS 映射并回注 51 个 IP 包。宿主商店 HTTPS 200。停止后 IPv4 规则、路由、网卡和 DNS 配置恢复。该测试没有验证受其他 AppArmor 策略约束的游戏进程、真实对局或 Docker 控制端专用策略。

**双容器权限组合复测。** [双容器配置](../compose/README.md)给 hostd 和 Docker 控制端设置 `apparmor=unconfined`。Podman 控制端保持 rootless 和默认安全策略。两种组合均使用缓存的 GHCR 运行环境、本地 Release 程序和组件 5267。离线自检及 Open、Stop 通过。复用登录，各做一次 Steam 商店智能匹配，社区均返回 HTTPS 200，证书有效，Docker 和 Podman 分别回注 51 和 49 个 IP 包。停止后 IPv4 规则、路由、网卡和 DNS 配置均与启动前一致。完整 Dockerfile 另行构建并通过镜像和存储测试。

**DNS 刷新。** 宿主原子替换解析文件后，单文件绑定挂载仍引用旧文件。容器 hostd 改为每次建链从 PID 1 的根目录解析 `/etc/resolv.conf`。隔离测试中故意给容器设置错误的 DNS，分别替换宿主绝对符号链接的目标和链接本身，下一会话均读取新配置。进行中的会话不热更新。可选 AppArmor 策略在这项改动后仅验证语法。

#### 部署权限与重启

- 同一 Kali 环境的内核启用了 AppArmor，但 `apparmor.service` 为 disabled、inactive。容器运行时能加载自己的默认策略，不能由此推断系统开机时会加载项目的策略。临时加载的策略在重启后需要重新加载。检查时区分服务状态、容器进程的实际标签和内核拒绝记录。
- 按[路由工作进程](../crates/controld/src/route.rs)和[隔离 DNS](../crates/controld/src/host_link.rs)的调用方式在独立命名空间复测，观察到创建用户、网络和挂载命名空间、将挂载传播设为递归私有、绑定临时解析文件到 `/etc/resolv.conf`。Docker 控制端还需核对 seccomp 和系统路径保护。AppArmor parser 5.0.2 能在一份文件里解析两个独立命名的策略及上述挂载规则，未加载或实测 Docker 控制端策略。
- Rootless Podman 5.8.10 断网测试中，默认保护和仅指定 `unmask=/proc/sys/net` 均能创建 TUN、绑定 DNS 文件，但写入隔离 TUN 的 `rp_filter` 时返回只读文件系统。现有 `unmask=/proc/sys` 可在独立网络中设置 `rp_filter` 和 `ip_forward`。未修改宿主网络参数。
- 用 `setpriv` 将 [serve 和 cleanup 的隔离回归](../scripts/check-host-recovery)限制到 NET_ADMIN、SYS_PTRACE 并禁止提权，标记冲突、激活失败、强杀和租约恢复均通过。添加相同 `CapabilityBoundingSet` 的临时单元通过 systemd 262 静态检查。实际系统单元尚未设置这一限制，需再验证桌面进程识别和 systemd 停机清理。

### Arch 纯 WoW64 的 DNS 捕获故障

使用 `uu-linux-hybrid-bin 20261218.1-2`、组件 5264、Steam 商店智能匹配。下列结果均来自同一台 Kali VM，使用已保存会话，未并发连接。

| 环境 | 引擎事件 | 宿主机结果 |
| --- | --- | --- |
| Kali Wine 11.0，混合架构，沿用已有 hostd | `dns_capture=ready`、`dns_rule=matched` | 出现目标 /32 路由，Steam 社区 HTTPS 200 |
| 隔离 Arch 用户空间，Wine 11.23，libpcap 1.11.1，包内 systemd 单元，systemd-resolved 未运行 | `netask=connected`、`dns_capture=failed` | 未出现目标 /32 路由，curl 28，TUN 发 1 包 48 字节、回 0 包。停止后网络恢复 |

离线复现无需账号。新建仅含回环和一对 veth 的网络命名空间，在全新前缀运行同一份 i686 程序。用 Wine 系统 wpcap.dll 的 `pcap_findalldevs_ex("rpcap://", ...)` 枚举设备，逐个 `pcap_open`（快照长度 65535、标志 0、超时 100 ms），成功后立即关闭。两边均列出三个设备。Kali 三个均能打开，Arch 均报 `can't allocate oneshot buffer: Cannot allocate memory`。Arch 原生 libpcap 的 `pcap_open_live` 可打开隔离回环接口。

现有 `pcap_read=1` 来自 uu_fp.dll 读取样本文件，离线路由桥接也没有启用实时 DNS 捕获。两项通过均无法排除此故障。复测时先验证设备打开，再验证域名映射和真实回包。

#### 低地址分配对照

在同一 Kali 内核、独立网络命名空间内，仅启用回环接口。用同一份 i686 程序测试 64 和 65535 字节快照，另编译 x86_64 对照。两边都是 libpcap 1.11.1。用 `strace -f -e trace=mmap,mmap2` 核对申请参数。

| Wine 环境 | Windows 程序 | 缓冲区分配 |
| --- | --- | --- |
| Kali 11.0，win32 前缀 | 32 位 | `mmap2` 成功 |
| Kali 11.0，默认及显式 wow64 | 32 位 | `MAP_32BIT` 成功，返回 `0x68000000` |
| Arch 11.23，纯 WoW64 | 32 位 | 两种大小的 `MAP_32BIT` 均返回 `ENOMEM` |
| Arch 11.23 | 64 位 | 普通 `mmap` 成功 |

[Wine 11.0](https://github.com/wine-mirror/wine/blob/wine-11.0/loader/preloader.c) 的低地址连续预留止于 `0x68000000`。[Wine 11.23](https://github.com/wine-mirror/wine/blob/wine-11.23/loader/preloader.c#L110-L117) 将预留扩大到低 8 GiB，实测从 `0x110000` 到 `0x200000000` 为 `PROT_NONE` 初始映射。[wpcap 初始化](https://github.com/wine-mirror/wine/blob/wine-11.23/dlls/wpcap/wpcap.c#L1479-L1491) 在 WoW64 下请求 `PCAP_MMAP_32BIT`，[libpcap](https://github.com/the-tcpdump-group/libpcap/blob/libpcap-1.11.1/pcap-linux.c#L2835-L2843) 因而向内核申请低 2 GiB 内的映射。该范围已被预留。

单变量实验仅对隔离测试进程模拟 libpcap 不支持 `PCAP_MMAP_32BIT`，其余初始化照常。Arch 11.23 下两种大小均可打开回环，65535 字节申请返回高地址，32 位调用方通过 `pcap_next_ex` 成功校验自发 UDP 样本。[Wine 的高地址复制路径](https://github.com/wine-mirror/wine/blob/wine-11.23/dlls/wpcap/unixlib.c#L337-L361) 可解释这一结果。

### 实时捕获兼容策略

路由自检和首次启动授权前，`engine/capture.c` 在仅启用回环的独立网络命名空间中，使用 Wine 系统 wpcap 打开设备并读回合成 UDP 数据报。仅当 WoW64 返回上述 oneshot 分配错误时，才对探测进程加载 `engine/pcap_compat.c` 重试一次。每次探测都在原命名空间以同一 UID 关闭 wineserver，否则重试可能复用旧网络中的套接字。

成功结果只缓存在控制进程内。手动自检、清理 Wine 缓存或实际 DNS 捕获失败会使缓存失效。仅复制路径的实时路由引擎加载该兼容库，安装器、账号和其他应用不受影响。引擎报告 DNS 捕获失败时，中止会话并走既有宿主回滚流程。

组件 5264 复测。Kali Wine 11.0、Debian 13 Wine 10.0 使用默认路径，Arch Wine 11.23 使用高地址复制，三者均通过回环捕获和本地 HTTP、UDP 经 TUN 往返。

在同一 Kali VM 的隔离 Arch systemd 环境安装 `uu-linux-hybrid-bin 20261218.1-3`，保持 systemd-resolved 停用。复用登录会话，Steam 商店智能匹配单次联测记录到 `dns_capture=ready`、`dns_rule=matched` 和 `tcp_route=proxy`。Steam 社区 HTTPS 200，证书校验通过，检测期间回注 51 个 IP 包。停止后 DNS、IPv4 规则与路由、网卡及 nftables 表清单恢复。用户随后在独立 Arch 桌面复测，反馈运行正常。

## Windows 构建 5263

官方 `uu.exe` 文件版本为 `6.25.5.94`。样本 SHA-256 如下。

| 文件 | SHA-256 |
| --- | --- |
| `uu.exe` | `3ce58d758e08d65f5f06bede3f756807260fa5311f98464ff0146670676f4d04` |
| `tun2proxy.dll` | `e2135afc7017441b4481265d6f5c5fbcc935368bd488c8179349194ed31f6427` |
| `local_proxy.dll` | `95d7db7a8f607c1d49fbb7347378628fd36670f8fb2777fe5f31c09e65f4bec6` |

无桌面环境已从官网安装包提取组件。该样本的安装器返回过 9，但安装目录和引擎自检可用。这个观察不能推广到其他版本。启用条件见 [组件管理器](../crates/controld/src/components.rs) 和 [Wine 加载器](../crates/controld/src/wine.rs)。

### 官方控制流程

5263 主程序静态定位，映像基址为 `0x400000`。地址只用于同一样本对照。更换构建后重新定位。

| 操作 | 位置 |
| --- | --- |
| 控制发送、启动授权、路由 ACL | `0x8645b0`、`0x7aeba7`、`0x8c2954` |
| 路由建连、节点请求序列化完成 | `0x8bc6bc`、`0x88c797` |
| 读取节点结果与错误码 | `0x88df82`、`0x88e518` |
| 调用路由 DLL 与返回 | `0x8b2f09`、`0x8b2f0b` |

原版与 Rust 的运行对照定位到节点登录名前缀差异。原版在 `0x925fa8` 读取账号应答的 `channel`，在 `0x926ca1` 保存，路由启动在 `0x8adc94–0x8adc9b` 读取，在 `0x8adcda` 组合登录名。恢复账号时用 `uid` 核对身份，节点登录名用本次应答的 `channel@login_id`。回环测试特意让两个字段不同。修正后真实节点接受登录。

### Linux 实测链路

1. 用户主动请求短信。访客初始化、发码和提交验证码复用同一控制连接及收发状态。登录成功后只向网页提供账号状态。重启可用保存的会话恢复，无需再次发码。
2. 从本地 `cache.data` 浏览游戏。查询区服和配置，选择路由节点。使用该次配置取得启动授权与 ACL。TCP 建连可以与 ACL 请求并行，收到成功应答后才提交节点登录。节点密码来自本次授权的 `code`，不持久化。
3. 节点返回会话参数后，独立 Wine 进程加载 `tun2proxy.dll`。项目的 [WinTun 适配器](../engine/wintun.c) 与 Rust 交换三层 IP 包。Rust 在隔离网络内管理 Linux TUN，宿主辅助服务按官方规则和当前用户分流。隔离测试已验证本地 HTTP 和 UDP 往返。
4. 在 Linux 虚拟机使用 rootless Podman，从「Steam商店」启动路由加速。宿主 Chromium 通过系统 DNS 打开 Steam 社区，主文档 HTTPS 200。探针验证 TLS 并观察到 TUN 回包。停止容器后 DNS、策略路由和临时网卡恢复。使用新版辅助程序的隔离测试还验证了预先启动的 Chromium 和无关域名解析。

原生 systemd 用户凭据及容器文件密钥均验证过会话恢复。跨容器迁移时，错误密钥无法恢复，原密文保持不变，换回原密钥后恢复成功。

## Wine 兼容层基准

只维护最新样本的一套布局。以下为 5267 与 5265 的离线对照，地址为各自 DLL 内的 RVA。复核流程见[新版适配](verification.md#新版适配)。

| 5267 引擎 | 必需导出 / 导入 | Kali Wine 11.0 验证 |
| --- | --- | --- |
| `tun2proxy.dll` | 4 / 14 | 冷态、捕获、空配置拒绝（30017 / -1）、HTTP 和 UDP 经 TUN 往返、显式与默认 SNI 映射、正常停止 |
| `local_proxy.dll` | 2 / 5 | 冷态、启动返回 1111、TCP 和 UDP 回环、进程与端口分流、停止返回 0。未联测本构建的真实进程节点 |

**路由布局。** 494 个导入项保持一致，适配所用的 14 个槽位均移动了 `0xb000`。[路由适配](../engine/route.c)现按库名和函数名查找。核对了构造、析构、窄字符串赋值和宽字符串追加的调用与字段访问。新 RVA 依次为 `0xd25b0`、`0xd3110`、`0x54710`、`0x21e00`。构造函数仍写入标记 `0x8630`，新增 `+0x4e0` 字节初始化，旧字节移至 `+0x4e1`。已写入的字段偏移与 `0x4f0` 缓冲区仍适用。

**进程布局。** 472 个导入项一致，启动和停止导出仍在。启动入口 `0x8b640` 调用 `0x815e0` 初始化。对比直接成员访问，新增 `+0x40c` 字节读取，后续观察到的成员后移 4 字节。[离线夹具](../engine/process.c)写入的字段均在该位置之前。进程名、ACL 解析和进程查询函数的指令序列在去除地址差异后保持一致。此结论不覆盖所有间接访问。

[Rust 预检](../crates/controld/src/wine/abi.rs)只排除 COFF 时间戳、PE 校验和、尾部证书及其长度、调试时间戳和 CodeView GUID。指纹变化需要复核，不能仅凭导出一致推定内部调用安全。指纹也不验证数字签名。

## 引擎与字段边界

Windows 5256 的静态分析用于解释仍在使用的分派和字段。以下地址不能直接用于 5263。

- `0x8c72cc` 读取节点类型，`0x9c8650` 转换模式。4 和 5 交给 `local_proxy.dll`，8 交给 `tun2proxy.dll`。配置来自具体游戏和区服。页面能列出节点不代表已接入相应模式。
- `0x8c7a0b–0x8c7a6d` 读取可选的 `online`、`total`。原版列表百分比来自丢包率。拥挤度根据在线数和容量估算，`line` 与运营商的映射未确认。原版还使用权重，本项目的自动排序是简化策略。
- `uu_fp.dll` 的合成 PCAP 自检覆盖以太网帧读取。进程模式的实时流量接管、Steam 子进程与 Proton 尚未验收。独立 HTTPS helper 的本地测试也不能证明某个游戏使用该路径。
- 原版在 Wine 下可能已获节点成功应答，随后才在本地适配器阶段报 30017。判断授权结果应看节点应答和调用顺序。关于再次启动的 30015，见 [EA 模式回退](#ea-模式回退)。

### 本地代理引擎

**节点类型与流量入口。** 5263 的 `uu.exe` 在 `0xa30fd0` 将 `socks5`、`proxy`、`tun2proxy` 分别映射到 4、5、8。在 `0x8af069` 和 `0x8af075`，4、5 进入同一分支。启动函数 `0x8a6d90` 可以提前返回成功。实际调用 `start_local_proxy` 时，主程序在 `0x8a70da` 区分两种节点名称，在 `0x8a9df7` 调用同一入口。仅凭节点名不能判断本机是否提供标准 SOCKS5 或 HTTP 代理端口。

**驱动依赖。** 5263、5264 的 `local_proxy.dll` 都读取 `is_nf_driver_acc` 和 `is_nf_dns_hijack`。任一开启都会进入网络重定向初始化。5263 在 `0x100897a4` 判断，5264 在 `0x10089d24` 判断。初始化失败且开启驱动加速时返回 `-13`。5263 主程序在 `0x8af3e7` 检查该值，先设置 40014，随后可能按安装错误改为 40015 或 40017。这是静态分析，不能据此断定某次 40014 的根因，也不能推断关闭驱动后流量仍会进入 DLL。

**配置对象对照。** 三个 x86 主程序都传入配置和错误对象两个指针，调用后由调用方回收 8 字节参数。下表是 `uu.exe` 中的静态虚拟地址。成员变化以同版主程序的构造、析构和 DLL 读取三处交叉确认。

| 构建 | 配置构造 / 析构 | 调用 `start_local_proxy` | 相对上一样本的变化 |
| --- | --- | --- | --- |
| 5256 | `0x87acf0` / `0x889d60` | `0x889ab2` | 基线，最后一个已确认的四字节默认值位于 `+0x41c` |
| 5263 | `0x897060` / `0x8aa0a0` | `0x8a9df7` | 末尾增加 `+0x420`、`+0x438` 两个成员，启动时用于局域网 IPv4、IPv6 配置 |
| 5264 | `0x89dbc0` / `0x8b0c90` | `0x8b09e4` | 中间增加 `+0x2f4`、`+0x30c` 两个成员，原局域网成员移至 `+0x450`、`+0x468` |

复核时对比 DLL 启动入口及其配置初始化函数中从第一参数直接取成员的偏移和访问宽度。排除新增访问、将 5264 中 `+0x324` 起的偏移减去 `0x30` 后，抽取的访问序列与前一版分别吻合。此方法不覆盖间接访问、回调语义和对象生命周期。5256 的 `0x420` 字节空配置夹具不能用于新布局，单纯扩大缓冲区也无法修复中间插入导致的错位。

**EA 配置实测。** Kali 上的 Rust 控制端使用 5264 和已保存会话查询 PC 条目 `EA`（`5f6c415304c215ad3143cea8`）的智能匹配区服。`profile.node_modes` 同时包含 `tun2proxy` 和 `proxy`。原版 5264 的两处模式文案分派表（`0x85dee8`、`0xa38560`）将 4、5 都显示为「进程模式」，8 显示为「路由模式」。网页只列路由候选。

### 本地流量入口与进程识别

**5264 静态分析。** `local_proxy.dll` 中的 `0x100c5b50` 先创建 TCP 和 UDP 监听。启动函数随后才在 `0x10089d24` 检查是否初始化网络重定向。监听端口短暂出现不能证明引擎启动成功。

- TCP 接受连接后，`0x100c61b0` 尝试匹配已有通道。另有读回调 `0x100de690`，收到足够数据后经 `0x100c7290` 新建通道，`0x100cd870` 读取本地连接头中的目标 IPv4 和端口，后续数据单独处理。
- UDP 在 `0x100f95a0` 查找或创建通道，交给 `0x100f47b0` 分离本地数据报头与负载。5256、5263、5264 的 TCP 首部与 UDP 每包首部均为 22 字节，目标地址和端口的读取位置一致。5265 的真实回包见[进程节点联测](#进程节点联测)。
- 两条路径都会调用 `0x100af330` 查询进程信息。缓存未命中时可能进入 `0x100ada80`，通过 Windows 进程句柄查询映像路径。引擎中还有进程名和签名匹配分支。具体游戏是否要求匹配，需要原版运行对照。

**断网对照。** Kali Wine 11.0 下，在前缀 A 启动自建的 64 位测试程序，32 位查询程序用 `OpenProcess` 和 `QueryFullProcessImageNameW` 核对其 Windows PID。按 A、B、A 顺序运行查询程序，同一 PID 两次在 A 中匹配，独立前缀 B 中查询成功却指向另一个程序。此实验只验证 Wine 的进程可见性。独立引擎不能直接将其他 Wine 前缀的 PID 当作本前缀进程身份。

**原版观测。** 5264 原版在 Kali Wine 的未登录主界面已加载 `tun2proxy.dll`、`local_proxy.dll` 和 `tcp_proxy.dll`。判断实际模式需要观察启动调用与结果，单看模块列表不足以区分。

### 进程引擎回环验证

**研究来源。** [InklingYoshi584 的 PR #1](https://github.com/Scarecrow928/uu-linux-hybrid/pull/1) 提供了 5265 配置对象初始化、TCP 入口、节点心跳和 Minecraft 实测记录。作者在[研究笔记](https://github.com/InklingYoshi584/uu-linux-hybrid/blob/0c38e527c9318a2d7b63fc30c14547eec9b3ae05/docs/process-mode-research.md)中报告通过授权 `proxy` 节点取得服务器状态响应。其 [hostd](https://github.com/InklingYoshi584/uu-linux-hybrid/blob/0c38e527c9318a2d7b63fc30c14547eec9b3ae05/crates/hostd/src/process.rs) 接管 IPv4 TCP，迁移 PID 并单独管理租约。主线已按[现有应用分组](project.md#游戏分流)管理流量，后续保留这套机制。

**ABI 对照。** 本机 5265 的 `local_proxy.dll` SHA-256 为 `3970274c575284ddf4d6d3000c1a750bdfce320cd87f71bc2728b3df75089830`，与 PR 样本一致。5256、5263、5264、5265 的 15 个导出名称和 472 个导入项一致。用[主线的归一化函数](../crates/controld/src/wine/abi.rs)独立计算，前两版的指纹分别以 `dafcf0d86d5d`、`92c184b9549d` 开头，后两版均以 `75a843f74bc0` 开头。另逐字节比较，后两版归一化后无差异。这两份旧样本可共用一套实验布局。新指纹仍需复核对象布局和生命周期，不能仅凭导出或缓冲区容量推定兼容。

**独立实验。** Kali Wine 11.0，临时前缀，32 位测试程序，独立用户与网络命名空间，仅启用回环。使用合成配置和测试程序自身的 Windows PID，未登录、未连接 UU 节点。5264 和 5265 结果相同，均未改动产品的 ABI 检查。

| 条件 | 观察 |
| --- | --- |
| 空配置 | 启动返回 -3，停止返回 -1 |
| 无有效 capabilities，隔离网络的 `ping_group_range` 不含当前组 | 曾绑定本地端口，ICMP 原始套接字和数据报套接字均失败，启动返回 -9 |
| 仅在隔离网络内允许当前组使用 ICMP 数据报 | 原始套接字仍失败，数据报成功。启动返回 1111，TCP 监听 1111，UDP 绑定 1111、1112 |
| 预先占用 TCP 1111 | 启动返回 1112，TCP 和 UDP 入口随之移动。以上两种成功场景停止均返回 0，监听释放 |
| 向返回端口发本地回显请求 | TCP 收回原始 10 字节。UDP 同一套接字分别访问同 IP 不同端口、不同 IP 同端口，20 字节回包能核对目标和原始负载。向相邻 UDP 端口发送同类请求未收到回显 |

**控制端复测。** Kali Wine 11.0 上使用 5265 的临时副本，控制端启动恢复和网页重新检测均通过两种引擎的离线检查。另用 5256 的 `local_proxy.dll` 构造不兼容样本，进程引擎显示不兼容，路由检测仍通过，控制端可选路由节点。5264 和 5265 的 `--check-engine-start 5` 均返回本地端口并正常停止。缺少公共依赖和指纹变化时拒绝运行，模拟 Wine 异常退出后可再次完成检测。未使用账号或访问真实节点。

**接入边界。** [PR 的就绪检测](https://github.com/InklingYoshi584/uu-linux-hybrid/blob/0c38e527c9318a2d7b63fc30c14547eec9b3ae05/crates/controld/src/wine.rs#L537-L560)和转发固定使用 1111。后续以本次 DLL 启动结果为准，确认入口归属后再接入流量。回环可在没有节点的情况下成功，验收必须区分直连和节点转发。

PR 取得了节点规则，但[进程引擎参数](https://github.com/InklingYoshi584/uu-linux-hybrid/blob/0c38e527c9318a2d7b63fc30c14547eec9b3ae05/crates/controld/src/wine.rs#L832-L881)没有传递完整的进程及端口 ACL。共享分组内的启动器和游戏可能适用不同规则。接入前需对照官方行为，验证允许与不匹配的流量各走哪条路径，无法确认规则时保持该模式不可选。`proxy` 的验证结果不适用于 `socks5`。

### 进程与端口规则

**样本选择。** 5267 安装包内的 `cache.data` 有 12,937 个条目，其中 7,150 个为 `client`，排除禁止搜索的条目后网页可查到 7,112 个 PC 游戏。目录的 `type` 表示平台，未发现候选节点类型字段。[区服配置](../crates/controld/src/account/games.rs)在进入游戏详情时查询，节点列表仅在内存缓存。核对当次配置摘要的 `node_modes` 才能区分原始候选类型。

**5267 配置对照。** 以下取自同一实例的区服缓存、智能匹配结果和诊断记录。区服数包括智能匹配，路由数只统计智能匹配。样本按问题选取，不能据此估计全库覆盖率。可选数量也不能证明账号有权限或游戏实测成功。

| PC 游戏 | 区服数 | 原始记录数 | 当次核实的原始类型 | 可选路由数 |
| --- | ---: | ---: | --- | ---: |
| 酒鬼女神的酒诡 | 1 | 2,971 | `proxy`、`tproxy` | 0 |
| 蟹蟹寻宝奇遇 | 1 | 2,971 | `proxy`、`tproxy` | 0 |
| 我的世界Java版 | 4 | 3,002 | `tun2proxy`、`proxy`、`tproxy` | 758 |
| 收获日2 | 2 | 2,957 | 未留存完整类型 | 783 |
| The Finals | 6 | 2,777 | 未留存完整类型 | 741 |

前三款游戏均有 `tun2proxy_sni_host2`，该字段不能证明存在路由候选。前两款当时只有一个区服，无法通过切换区服使用路由加速。遇到同类反馈时，先区分查询失败、组件不可用、官方返回空列表，以及有记录但不含支持的主节点类型。优先复用当次查询结果。

**官方配置。** 5265 的「我的世界Java版」（`5e9e696304c21577a4a62d37`）智能匹配单次查询返回 1148 个 `proxy`、1094 个 `tproxy`、758 个 `tun2proxy`，未见 `socks5`。`proc_name` 包含 `java.exe`、`javaw.exe`，发布者和进程白名单字段均非空。`tproxy_config` 内 TCP 白名单含 10000–25599 和排除地址。该字段与启动后取得的进程 ACL 来源不同，不能据此决定 `proxy` 的端口范围。目录标记收费，查询配置成功不代表有启动权限。

**5265 DLL。** `0x1007f440` 初始化时将配置的 `+0x154` 交给 `0x100ae640` 拆分进程名，`+0x184` 和 `+0x1b4` 分别用于发布者和进程白名单。`+0x1cc` 另交给 `0x100acdc0` 解析按进程区分的地址和端口规则。TCP 与 UDP 都经 `0x100af330` 查询进程。直接把带端口的规则放进进程名字段，在合成测试中会导致直连。

**隔离对照。** Kali Wine 11.0，控制端在无外网的命名空间运行 [DLL 规则测试](verification.md#进程引擎分流回归)。模拟节点和目标分别监听，测试程序使用自己的 Wine PID。目标地址选用本地绑定的文档地址，单用 127.0.0.1 作目标会命中本地直连。

| 合成条件 | TCP、UDP 观察 |
| --- | --- |
| 进程名不匹配，端口在白名单内 | 目标收到请求并回显，模拟节点无流量 |
| 进程名匹配，端口在白名单外 | 同样直连 |
| 进程名与白名单端口均匹配 | 模拟节点收到数据，目标没有收到直连请求 |
| 另以黑名单排除目标端口，再改为排除其他端口 | 前者直连，后者走模拟节点 |

另在相同隔离环境检查正常停止和强制结束引擎，清理 Wine 服务后均无遗留监听。占用 TCP 1111 后重启返回 1112，测试通过。模拟节点只验证出站选择，不提供官方协议回包。发布者、进程白名单及驱动对真实 Minecraft 的共同约束仍需原版对照。不能用一个 Wine PID 代表整个 Linux 分组。

**控制端边界。** 对比 [PR #1 的控制代码](https://github.com/InklingYoshi584/uu-linux-hybrid/blob/0c38e527c9318a2d7b63fc30c14547eec9b3ae05/crates/controld/src/control.rs) 与其基线，主要变化是接收更多节点类型并标记进程模式。隔离源码副本将现有控制回环测试的候选改为 `proxy`、下发合成的多进程规则，规则原样保留，ACL 返回 403 时停止。主线路由入口仍只接受 `tun2proxy`。

### 进程节点联测

**条件。** Kali、Wine 11.0、5265 组件。临时 Rust 实验程序复用已登录的会员会话，每次只取一个智能匹配的 `proxy` 候选，按正常流程取得授权、ACL 并登录节点。将官方进程规则和本次 ACL 原样传给 `local_proxy.dll`。同一 Wine 前缀的 Windows Java 17 测试程序使用自身 PID 和 DLL 返回的端口查询游戏状态。只统计套接字方向和长度，核对游戏响应，排除 DLL 直连目标。

| 测试 | 结果 |
| --- | --- |
| [Geyser 测试服](https://geysermc.org/wiki/other/test-server/) Java TCP 25565 | 直连和经节点均收到含版本、玩家和描述的状态响应。DLL 与节点建立 TCP 连接并收到数据 |
| 同服 UDP 19132 | 直连也超时，不作判断 |
| [CubeCraft](https://help.cubecraft.net/en-au/article/how-to-join-cubecraft-zhfyzb/) UDP 19132 | 固定同一目标地址，直连成功。复用路由登录参数时节点只见出站。改用进程协商后，DLL 向节点发出 45 字节、收到 143 字节。Java 校验回包源地址、端口、请求时间戳和 Bedrock 状态标识通过 |

**协商差异。** 对照 5263、5267 的 `uu.exe`，`ProxySocket::SendLogin` 声明 `udp_encrypt_on`（分别在 `0x884b7c`、`0x8917bc` 引用），`udp_header_extend_size` 属于 `Tun2ProxySocket` 分支。5265 进程 DLL 的 `+0x58` 和 `+0x20e` 分别对应本地开关和节点支持。实验先用合成应答核对 Rust 字段和断网发包，再按进程分支请求并确认节点支持，由官方 DLL 处理数据。多次智能匹配未固定同一节点，不能把首次超时归因于某个单独字段。

**边界。** TCP 和 UDP 在不同授权会话分别通过。UDP 使用跨版本服务器的 Bedrock 状态查询，未测 Java Query 或实际对局。控制连接跨过 60 秒心跳写入，未验证心跳应答和长时重连。正常停止返回 0，退出后无残留监听。实验未接入宿主流量，未解决 Linux 原生进程或其他 Proton 前缀与 DLL 进程身份的对应关系。

### tproxy 与主节点

**5267 静态证据。** 在已核对的 Windows 加速路径里，`tproxy` 是引擎可选的辅助线路。原始记录数包含这类记录，不能当成用户可选的主节点数。Linux 的 TPROXY 是透明收包机制，与该类型无关。

1. `uu.exe` 在 `0xa41d55` 将 `tproxy` 映射为 9。解析 `array` 和 `domestic_server` 后，`0x935592`、`0x935762` 将类型 9 交给 `0x9a3040` 写入独立集合（对象偏移 `+0x3ac`），其他记录交给 `0x9a2e10`（`+0x39c`）。`0x9a31b0` 读取前一集合。
2. `0x8bc149`、`0x8bc155` 将 4、5 分到本地代理路径，`0x8bcdf7` 将 8 分到 TUN 路径。游戏配置分别解析 `tproxy` 和 `tun_tproxy` 开关（`0x92d6d2`、`0x92d70a`）。两条路径按条件读取同一辅助集合（`0x8b45f0`、`0x8be157`），在启动各自 DLL 前加入线路。未发现以类型 9 单独启动这两个引擎的分支。
3. `local_proxy.dll` 在 `0x10081fc6` 同时检查开关和非空线路集合。普通 TCP 先查询进程（`0x100d18bc`），再经 `0x100d1a8a` 进入含选线调用的处理函数（`0x100d4bf4`）。TCP SYN 和 UDP 也分别先查询进程（`0x100d8f60`、`0x100f896d`），后调用选线函数（`0x100d9c58`、`0x100f9aa7`）。TCP、UDP 选线函数均读取同一 `use_tproxy` 标志。

**兼容决策。** 以主节点类型和 ID 匹配刷新结果。同 ID 的 `tproxy` 不能替代撤回的主节点，也不作为独立引擎向用户展示。现有桥接未实现辅助线路配置，未验证官方客户端实际何时选中该线路。它不能解决下述跨前缀进程归属问题。

### 两个引擎是否共享可调用的传输库

**5267 结论。** `local_proxy.dll` 同时处理进程规则、选线和节点通信。现有证据支持两套引擎复用了传输代码。未找到一个能独立接收已分类 TCP、UDP 流量，且保留官方授权及规则的导出接口。

**组件边界。** 核对安装目录的 PE 导入、延迟导入、导出和运行时加载记录。两个引擎都直接导入 Winsock 的连接、收发接口。两者各有 `ProxyPacket`、`proxy_common::KCPBridge`、`tproxy_common::DualEntryBridge` 的 C++ 类型记录，关联虚函数表的函数地址分别落在各自 DLL 的代码段。实现类分别包含 `ProxyKCPBridgeImpl` 和 `Tun2proxyKCPBridgeImpl`。这些类型没有作为独立接口导出，类型同名也不能证明布局相同。

| 组件 | 可复核的职责与边界 |
| --- | --- |
| `uu_fp.dll`、`uu_dp.dll` | 两个引擎共同导入的随包网络库是 `uu_fp`，它再导入 `uu_dp`。包含 WinPcap、Packet Driver 标识，[自检](../engine/compat.c)通过该接口打开 PCAP 并读取合成帧 |
| `ping.dll`、`quiche.dll` | 两个引擎都引用 `DoPingGame`、`GetPingableIp` 及相同的 37 个 QUIC 函数名。`quiche.dll` 的 166 个导出均以 `quiche_` 开头，未见 UU 游戏会话或规则接口 |
| `tcp_proxy.dll`、`lanplay_tun*.dll` | 前者对应特定域名的 TCP 处理，后者提供加入、退出、切换房间等入口。未找到通用进程节点收包接口 |
| `openvpn.dll`、`uu_vpn.dll`、`lsp*.dll`、`ws2detour*.dll` | 分别提供 OpenVPN、Windows RAS、Winsock 服务提供程序和系统接管相关入口。未见以 `proxy` 授权独立转发 TCP、UDP 的契约 |

安装包内 `netease-uu-booster.7z` 的 `reference/commands.md` 列出环境检测、游戏查询、启动、停止和状态查询。`start --node` 用于指定节点，文档未提供流量提交命令。

**断网对照。** Kali、Wine 11.0。在各自的[最小运行目录](../crates/controld/src/wine/runtime.rs)中测试，再同时补入同版 `ping.dll` 和 `quiche.dll`，用 Wine 的 `loaddll` 核对加载情况。两组进程规则测试的 TCP、UDP 均按预期抵达模拟节点或直连目标。两组路由桥接测试均通过本地 HTTP 和 UDP 往返。补入后仅进程测试加载了 `ping.dll`，两条测试路径均未加载 `quiche.dll`。此结果不覆盖真实节点的 QUIC 协商、测速及辅助线路。

**维护边界。** 对比 5256 和 5267，路由 DLL 保留全部 18 个导出名称，进程 DLL 保留原有 15 个并新增测速和崩溃范围收集。两者所有同名导出的 RVA 都有变化。按名称查找可解决入口搬移，配置对象仍需[独立验证 ABI](#wine-兼容层基准)。不把内部 C++ 类作为跨版本接口。

### Linux 透明入口与进程身份

**模拟授权与官方 DLL 联合验证。** 5267、Kali、Wine 11.0，断网运行[进程引擎分流回归](verification.md#进程引擎分流回归)。模拟控制端刷新配置后同时返回同 ID 的 `proxy`、`tun2proxy` 和 `tproxy`。Rust 按类型和 ID 继续授权，核对新规则、ACL、节点协商与传给测试程序的字段顺序。测试入口只接收 `proxy`，缺少进程名、ACL 或协商结果不支持时停止。未验证的规则格式不下发。

**5267 入口核对。** `uu.exe` 在 `0xa41ccb–0xa41d8e` 把 `tun2proxy`、`socks5`、`proxy`、`tproxy` 分别映射到 8、4、5、9。

| 候选入口 | 5267 静态证据 | 结论 |
| --- | --- | --- |
| `local_proxy.dll` | 17 个导出。普通 TCP、TCP SYN、UDP 分别在 `0x100d18bc`、`0x100d8f60`、`0x100f896d` 调用同一个进程查询函数。进程 ACL 解析函数为 `0x100b0e30` | 已确认的 TCP、UDP 入口都消费进程身份。未找到直接接收 Linux 分类结果的导出接口 |
| `add_tcp_payload_callback` | `0x1008e7e0` 检查回调、网段和端口范围。`tun2proxy.dll` 也导出同名函数 | 能注册 TCP 回调，不足以证明可提交出站连接或 UDP 数据报 |
| `tcp_proxy.dll` | 仅有启动和停止两个导出。`uu.exe` 在 `0x8d0391` 附近检查 `local_tcp_sni_hosts`，DLL 内可见 SNI 和域名配置 | 现有证据指向特定域名的 TCP 处理，不能推断它适配通用游戏节点 |
| `tun2proxy.dll` | 18 个导出。两种节点的 UDP 协商字段不同，见[进程节点联测](#进程节点联测) | 未发现官方把 `proxy` 候选直接交给路由引擎的证据 |

**进程信息来源（5267 静态分析）。** `local_proxy.dll` 的 `0x100b33a0` 调用 `0x100b1af0`，用 `OpenProcess` 获取真实句柄，再用动态解析的 `QueryFullProcessImageNameW` 取得路径并提取文件名。日志中的内核回退路径调用 `DeviceIoControl`（`0x1004e9a0`）。还存在读取 Windows 包发布者（`GetPackageId`，`0x100b21e0`）和文件签名证书名称（`0x100b2350`）的分支。各游戏是否要求这些字段需单独核对。已检查的导出中未找到接收外部进程信息的接口。

**进程归属对照。** Kali、Wine 11.0、32 位测试程序。在同一断网网络命名空间内运行两个独立 Wine 前缀。每个前缀各启动一个不同名的程序，连接同一回环 TCP 服务并发送 UDP。分别在两边调用 [隔离测试的 `socket_owner`](../engine/tests/ingress.c)，核对 TCP 四元组或 UDP 本地地址与端口，再单独用已知 PID 查询映像。测试不加载官方 DLL。

| 流量来源 | Linux 套接字持有者 | 查询端的 Wine 归属结果 |
| --- | --- | --- |
| 本前缀程序 | TCP 首发前仅见 wineserver，首发后程序也持有描述符。UDP 首发后两者均持有 | TCP 首发前已匹配，UDP 通配地址绑定也能匹配 |
| 另一前缀程序 | 两个前缀共用 Linux 网络，程序的 `/proc/<pid>/exe` 指向 Wine | TCP、UDP 均未匹配，首发后复查 TCP 仍未匹配 |
| 原生 OpenJDK 25 IPv4 回环程序 | TCP 首发前后和 UDP 均能定位到 Java | TCP、UDP 均未匹配 |

一次实验中两个前缀同时分配了 PID 300。分别查询得到各自的程序名，第一方退出后第二方仍可按同号查到自己。重跑时 PID 不同，跨前缀查询失败。仅传 PID 可能误认其他程序。当前 Wine 的 32 位 `kernel32.dll` 能查询本前缀映像路径，未导出 `GetPackageId`。该结果只适用于本机样本，未实测 Steam Proton。

**透明收发。** 模拟游戏和启动器在一个临时前缀内运行，普通 Winsock 连接没有显式代理参数。隔离网络内的 nftables TPROXY 把不同端口送到同一 Linux 入口。TCP 用已接收套接字的本地地址，UDP 用 `IP_RECVORIGDSTADDR` 还原目标。游戏与白名单端口都匹配时，TCP、UDP 均抵达模拟节点。启动器或其他端口命中直连，游戏收到完整回显。模拟节点只检查出站，不生成官方回包。

**同组双进程对照。** 另在临时测试副本中将同一份测试程序复制为两个文件。合成配置同时列出 `game.exe` 和 `launcher.exe`，分别允许访问 `192.0.2.2` 的 25565 和 25566 端口。两者依次运行，共用前缀、分组、Linux 入口和授权会话。每次检查模拟节点与直连目标两端，TCP、UDP 结果一致。

| 发起程序 | 25565 | 25566 |
| --- | --- | --- |
| game.exe | 模拟节点 | 直连 |
| launcher.exe | 直连 | 模拟节点 |

这说明即使两个程序都属于同一游戏，按组统一交给一个代表 PID 也会丢掉进程与端口的对应关系。[PR #1](https://github.com/Scarecrow928/uu-linux-hybrid/pull/1) 验证了 TCP 中继，使用加载器自身的进程身份。该实验不能证明原样传入官方游戏规则后仍有相同行为。

**收发和回收。**

- 基础自检的 UDP 回包头是 10 字节。启用进程协商对应的两个 UDP 选项后，直连回包头为 12 字节。使用以 `ff ff` 开头的合成负载核对过边界。不根据负载猜测长度，真实节点回包还需核验。
- UDP 回注套接字使用 `connect` 时，第二个请求未到达 TPROXY 入口。改为未连接的 `send_to` 后，同一流的第二包到达。
- 占用 1111 后，DLL 按启动返回值收发。正常停止、强制结束、重启后再停止，独立网络内的 TCP 监听与 UDP 绑定均恢复到启动前的集合。

**宿主边界。** 另用两个断网命名空间对照。先在 A 启动 wineserver，再在 B 使用同一前缀运行 Winsock 测试程序，监听只出现在 A。复用现有 Proton 前缀会破坏当前工作进程的网络隔离。独立前缀又不能直接使用其他前缀的 PID，cgroup 也无法证明是哪一个成员发起连接。当前尚未将此入口交给 hostd，不能用同前缀结果推断原生 Java 或 Steam Proton 已能使用进程节点。

**兼容方案取舍。** 保留 Linux 的应用分组、DNS 选流、租约和回滚。路由沿用 TUN。进程节点只保留独立 Wine 引擎和透明 TCP/UDP 入口的隔离验证，不复用游戏前缀，不按组指定代表 PID。DNS 命中只能确认目标入选，不能确定发起进程。没有证据支持把 `proxy` 交给路由引擎，或把 `tproxy` 作为替代入口。

**接入条件。** 独立引擎须能核实真实发起程序，或有官方支持的等价流量入口。先在不同前缀下复现上表，再单独验证原生 Linux 应用。每种环境都要排除进程退出、标识复用或归属不明时的误匹配。通过后再接 hostd，验证官方授权、节点双向收发与退出回收。当前网页仅开放已验证的路由路径。

### EA 模式回退

**原版运行。** 5264 在 Kali Wine 11.0 的同一进程内先尝试自动和路由加速。用户再选进程模式时看到系统不支持所选节点、将自动换节点的提示，最后报 30015。对 `uu.exe` 的监听采样未见 TCP 监听，未取得逐次启动返回值或两个驱动开关，无法判定第一次失败的确切分支。

**提示来源。** `skin.dll` 的文案 1691 表示自动换节点。5264 的 `uu.exe` 在 `0x7bf725` 至 `0x7bf771` 检查 40010 或 40014 和可重选条件后使用该文案。40010 可来自 UU 驱动服务安装失败（`0x8b64f5`、`0x8b6561`），40014 可来自本地代理返回 -13（`0x8b6067`、`0x8b6086`）。单凭提示不能确定新节点类型。

**30015 断网复现。** 5264 的 `tun2proxy.dll` 在 `start_tun2proxy` 入口检查全局状态（`0x100ebe10`），非空时返回 30015。使用只启用回环的网络命名空间和不带网卡桥接的路由启动夹具，首次启动返回 30017。同进程立即再启动返回 30015，中间调用停止（返回 -1）再启动也返回 30015。换新进程恢复为 30017。此实验不需要账号或节点。对照原版时应记录新进程第一次启动的结果，避免将重试错误归给最初选择的模式。

## 微信扫码与 UU 会话

Windows 5263 的 `uu.exe` 中有 UTF-16LE 文案“微信  扫码登录”（文件偏移 `0xe0e352`）和“已扫码”（`0xe10bc6`）。这能确认原版有扫码界面，无法据此判断第三方能否完成登录，也不能从“绑定手机号”推断扫码必经手机验证。

`d960390` 的 `crates/controld/src/qr.rs` 只解析扫码阶段，确认后删除扫码记录，没有建立 UU 会话。当前已移除取码和轮询入口，保留手机验证码登录。

[微信网站应用登录](https://developers.weixin.qq.com/doc/oplatform/Website_App/WeChat_Login/Wechat_Login.html)需要网站应用及登录权限通过审核，授权对象是该应用。未在 [UU 官网](https://uu.163.com/)和[帮助中心](https://uu.163.com/help/)找到允许独立客户端据此建立 UU 会话的接入说明。第三方接入条件仍需[网易确认](https://uu.baike.163.com/gonglue/176.html)。本次未发起扫码，未验证真实会话。

[UU 官网《使用许可及服务协议》](https://uu.163.com/license/20221221/38387_1058618.html)第四条第 2 款涉及第三方工具接入和逆向工程，原则上要求事先书面同意。第七条第 2 款第 1 项明确限制通过未经提供方开发、授权或认可的第三方兼容软件登录。第六条认可合作方账号，不等于认可独立客户端。现有材料无法证明本项目已取得上述许可。需向服务提供方确认 Linux 客户端接入范围、小程序扫码授权方式、账号绑定条件及开源分发许可。上述限制也涉及短信登录。
