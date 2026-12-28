# 验证与交接

从项目根目录以普通用户运行。先按[源码构建](manual-install.md)准备依赖。`--offline` 只限制 Cargo 下载依赖，不能阻止程序联网。

## 本地回归

根据改动选择检查。浏览器夹具使用模拟接口。没有系统 Chromium 时，可用 `npm --prefix web exec -- playwright install chromium` 安装，再去掉下面的浏览器路径变量。

```sh
cargo test --workspace --locked --offline
cargo build --locked --offline -p uu-linux-hybrid-hostd
cargo build --locked --offline -p uu-linux-hybrid-controld
scripts/check-product-baseline
scripts/check-host-recovery
scripts/check-host-listener
scripts/check-steam-routing
npm --prefix web run typecheck
PLAYWRIGHT_CHROMIUM_PATH=/usr/bin/chromium npm --prefix web test -- --workers=1
```

- 基线脚本检查首装、损坏组件恢复、管理接口访问保护、设置页字段白名单与配置覆盖、局域网账号限制、SSE、下载中断和停机。配置异常时检查报错只显示行号和提示，不能回显原文。凭据与配置、密钥或最近游戏记录共用路径时，启动应失败。组件测试还应覆盖同版本修复、校验失败保留原版、更新时活动会话固定旧版本、未使用版本的安全回收。
- 用 `cargo test --locked --offline --bin uu-linux-hybrid-controld components::` 验证副本排序、手动启用后重启、同构建替换、删除回退、保留上限、租约释放和启动互斥。锁测试用重复的文件描述符模拟子进程继承，检查删除失败后能立即恢复原副本，同时仍保护正在使用的副本。只使用临时目录及合成文件。
- 网页夹具覆盖双窗口 SSE 刷新、最近游戏布局与移除、缓存清理确认、主题切换与构建信息复制、手机端副本管理、清除后保留账号、首装、账号菜单、会话恢复与退出确认、匿名搜索、登录及启停进度。首次读取账号遇到 409 时，登录按钮应禁用，状态恢复后自动开放。组件或账号查询失败时仍应能停止已有会话。检查未勾选协议时发码不会产生请求、节点换序后仍标记当前线路、分组展开可见原名、切换分组不沿用旧计数，网页加速不显示游戏命中。桌面与手机截图见 `web/test-results`。
- 支持用户凭据的 systemd 环境另跑 `cargo test --locked --offline credential_survives_reopen_without_plaintext_on_disk -- --ignored`。容器用临时目录验证重建、迁移和错误密钥保留密文。禁止拿用户唯一的数据卷做破坏性测试。

### 隔离网络回归

`scripts/check-steam-routing` 最后会执行宿主链路检查，也可单独运行 `target/debug/uu-linux-hybrid-controld --check-host-link`。需要支持用户命名空间的 Linux、可读写的 `/dev/net/tun`、unshare、iproute2 和 nftables。无需登录、安装 hostd 或连接官方节点。

[测试入口](../crates/controld/src/host_link.rs) 自动创建隔离网络、本地 DNS 和合成引擎。激活后检查 `route.example` 解析到 `198.51.100.17`，并通过 TUN 收发 UDP 42000 回显。带 EDNS 填充的 4140 字节查询和应答应完整转发。`retry.example` 的首选解析器返回 SERVFAIL，必须由备用解析器返回 127.0.0.3。辅助进程被杀后，先检查旧网卡仍在时 DNS 已恢复且网卡和租约仍保留，再检查完整清理。启动中断在激活前测试。模拟同名网卡替换时，清理程序应保留替代网卡和租约，待替代网卡移除后再完成清理。其余场景覆盖正常停止、控制连接断开、引擎退出和辅助进程被杀。退出码为 0 表示全部通过。

[强杀恢复检查](../scripts/check-host-recovery) 用普通用户运行 `scripts/check-host-recovery [hostd 路径]`。默认使用 debug 构建。在独立用户、挂载和网络命名空间中，用临时 `/run`、`/etc` 和 Unix 套接字对驱动真实的 `hostd serve`。分别在接入网段内设置 /32 路由、占用整段网络标记，确认 hostd 在写入租约前拒绝接入。再制造同名表冲突，确认激活失败后原表仍在。双出口测试中，先确认已打标的 DNS 请求仍由原解析器应答。强杀 hostd 时保留工作进程和策略规则，复用原 DNS、普通 UDP 和已连接 UDP 套接字，并新建 TCP 连接。都应恢复直连。跳过停机清理，退出工作进程，下一次建链应先收回旧租约。最后与初始网络状态对比。真实套接字授权和 systemd 的 `ExecStopPost` 需[单独验收](#systemd-授权与回滚)。

### 独立监听回归

普通用户构建后运行 `scripts/check-host-listener [hostd 路径]`，默认使用 debug 构建。需支持 `unshare --map-auto`，为当前用户分配了从属 UID/GID，并安装了 newuidmap、newgidmap 和 setpriv。脚本在独立的用户、PID、挂载和网络命名空间中创建临时运行目录，无需 sudo 或已安装的系统服务。

以独立挂载模拟过期 DNS，替换宿主解析文件和符号链接后重新建链。检查不安全目录、套接字替换、异常租约、重复启动及同组不同 UID。加速期间并发 ping 应成功，第二次接入及从另一挂载命名空间发起的 `serve` 应被拒绝。分别测试停止、断连、子进程退出、监听器强杀重启和 SIGTERM。最后暂停会话子进程，确认停机宽限期结束后仍能恢复直连并收回租约。

### Steam 游戏分流

在有用户 systemd 和 cgroup v2 的桌面上，用 Python 3 运行[离线分流检查](../scripts/check-steam-routing)。无需 sudo、Steam、网易账号或会员。脚本用临时用户 scope 和 service 模拟游戏与启动器，借助 `unshare` 和 `nsenter` 隔离网络，不连接正在运行的 hostd。下面两种方式选一种。

```sh
# 使用本地调试构建
scripts/check-steam-routing

# 使用原生包中的控制端
python3 scripts/check-steam-routing /usr/bin/uu-linux-hybrid-controld
```

两个模拟出口在相同的 IP 和端口返回不同标记。检查 Steam 直属与按 AppID 嵌套的 scope、两种布局并存、同一 slice 内相似 AppID 隔离、游戏先启动和后启动、已有 UDP 套接字与新建 TCP 连接。首包直连会提示，绑定后的路径不符才算失败。检查多组共用计数、重新绑定归零，以及局域网、已有标记和无关进程保持直连。

分组变化前登记 DNS 地址，确认变化后仍能命中、跳过已有标记且不重复计入游戏流量。原生进程用临时可执行文件测试。对照精确名称和归一化名称、同名映像的不同单元、共享时撤销和恢复。手动匹配检查同组聚合、多选、过期及重复编号、恢复自动和半条消息期间引擎退出。用带转义字符的用户服务模拟启动器。独占别名检查自动匹配、游戏子进程、第二组出现与退出、同名重建和无关父进程。仅推荐时检查确认前直连、先绑定再启动、按游戏 PID 找到整组、退出重启后计数连续和组销毁后解绑。最后运行 `--check-host-link` 检查动态 UDP、DNS、TUN 和异常回滚。脚本使用控制端内置的 hostd 夹具与合成对端，未加载官方 DLL。

真实桌面验收需同步更新 hostd 和控制端。选有路由节点的游戏，从网页启动并进入实际对局。分别检查 Steam / Proton 自动匹配、非 Steam 独立分组匹配和手动恢复自动。用 `ss -uapn --cgroup` 在本地确认套接字归属，对照诊断页的匹配来源、分组数、游戏出站和 TUN 收发。若测试 Minecraft Java 版，先只打开原生启动器，观察是否自动匹配。进入游戏后核对 Java 是否同组及出站计数。全部退出后应恢复等待，再次启动应识别新组。检查无关应用不受影响。停止加速后检查网络回滚。请勿上传包含玩家地址的原始输出。

### 启动器分组核对

从系统监视器找到启动器和游戏的 PID，替换示例中的数字。无需登录 UU 或启用加速。

```sh
for pid in 12345 12346; do
  group=$(sed -n 's|^0::/|/|p' "/proc/$pid/cgroup")
  [ -n "$group" ] && [ "$group" != / ] || continue
  image=$(readlink "/proc/$pid/exe") || continue
  inode=$(stat -c '%i' "/sys/fs/cgroup$group") || continue
  printf '%s  %s  %s\n' "${image##*/}" "${group##*/}" "$inode"
done
```

以 Minecraft Java 版为例，分别观察只开启动器、进入游戏、关闭启动器窗口和退出游戏时，哪些进程还在、是否同组。重开后核对 inode 是否改变。有多个实例或无关 Java 应用时，检查它们能否区分。只需反馈文件名、单元名样式和分组是否相同，省略随机实例号、完整路径、命令行和环境变量。

### 应用匹配验收用例

对照[游戏分流规则](project.md#游戏分流)，先用合成目录、Profile 和临时用户分组验证，再到真实桌面复测。下表是预期结果。

| 输入或操作 | 验收条件 |
| --- | --- |
| 允许的进程名 `Moon Racer.exe`，原生文件 `moon-racer`，单元 `app-moon\x2dracer@a.service` | 专用组自动命中。改变单元应用名、增加无关成员或加上发布者限制后均不能靠归一化自动命中 |
| 相同映像名出现在两个合格组和一个共享组中 | 只接入两个合格组。无关 JVM、其他用户、异网进程、父 slice 和组外 wineserver 不被跟随 |
| 只有目录别名 `Minecraft Launcher`，Profile 含通用 Java 进程名 | 单个符合条件的启动器组自动接入，组内新建的 Java 进程命中。出现第二个候选组时回到等待，可手动选择。单独的 `java`、`launcher`、单词命中和多个游戏共用的别名都不能触发自动接入 |
| 两个窗口先后查找、确认前 Steam 组出现、PID 复用或分组同名重建 | 旧确认均被拒绝，不替换已有规则。成员变化不重置已确认组的计数 |
| 纯网页条目带别名，或推荐为空、超限 | 网页条目不启用进程扫描。推荐问题不影响会话、手动搜索、DNS 和停止回滚。检查 32 KiB 消息上限及窄屏操作 |

## 安装布局

准备网页依赖后执行 `make build` 和 `scripts/check-install-layout`。脚本在临时根目录比对手动安装、发行版和自定义前缀的文件、权限及单元路径，测试仅安装宿主程序、重复安装及卸载。它会拦截构建、服务管理和系统用户管理命令，检查卸载后保留的用户数据和自定义单元配置。旧安装清单或自定义服务单元存在时，确认默认前缀的安装和卸载都不会改动共享的 hostd 文件。

以普通用户执行 `scripts/check-native-cli`。脚本在临时目录模拟用户组、systemd、sudo 和清理命令，覆盖首次授权、旧会话、拒绝确认、操作失败、状态竞争、单元缺失、多人授权和清理顺序。另用 `scripts/check-native-purge` 验证控制端的实际数据清理。

### Arch 包验收

普通用户构建后运行 `scripts/check-native-purge`，检查预览、符号链接、自定义目录、未知文件和重复清理。Arch 的卸载钩子以 hostd 文件的 Remove 事件为准，使用 PreTransaction 和 AbortOnFail。分别测同名升级、同事务双向换包与实际删除，只有最后一种应撤销授权。卸载时在独立环境建立活跃的 hostd 租约，核对 DNS、策略路由、网卡和 nftables 表清单恢复，用户进程退出。

按[构建两个 Arch 包](manual-install.md#构建两个-arch-包)生成同一版本的源码包与二进制包。比较包内 `usr/` 的文件名、模式和摘要，尤其是两个守护程序。包内不得出现网易组件。用隔离系统测试以下路径。

1. 首装时确认 sysusers 创建专属组，安装程序没有添加成员或启用服务。按[原生授权步骤](manual-install.md#arch-linux-本地包)启动，确认网页发行版本和宿主接入配置。
   用普通用户检查 `uu-linux-hybrid` 的状态和帮助。验证 `enable`、`disable` 的拒绝确认、失败重试、重复执行及其他成员仍在组时的行为。重新登录生效后用 `stop`、`start`、`restart` 检查启停，确认授权和套接字保持不变。撤权后旧会话的 `start` 应被拒绝。
2. 运行网页离线自检，查看 `systemctl show uu-linux-hybrid-hostd.socket -p NAccepted` 的增量和网页授权结果。用空前缀验证安装和本地路由桥接。
3. 停止用户服务，重装或升级软件包，检查系统套接字、用户服务按组自启、已选组件和游戏目录。正常卸载后检查套接字、二进制和单元均已移除，用户数据仍在。对另一包重复安装检查。

在真实 Arch 桌面验收时，确认注销后组权限、登录恢复、Steam 实际流量和停止后 DNS 与路由回滚。隔离容器的 socket 自检只验证授权通信。

### Debian 13 包验收

在启用 systemd 的隔离 amd64 环境中启用 i386，用 APT 安装本地包。检查 sysusers 创建专属组，普通用户首次执行 `uu-linux-hybrid enable` 后重新登录，验证按组启动、重复安装、版本升级和离线引擎自检。保持已有授权，检查升级不会触发移除逻辑。

只在授权的测试环境使用已保存会话。启动 Steam 商店路由，验证一次社区 HTTPS，再在加速中移除软件包。检查主进程退出、hostd 的回滚结果、网络快照和组成员，随后执行 dpkg purge，确认个人数据保留。无 systemd 的镜像安装测试只覆盖依赖与维护脚本的离线路径。

## 原生发布

按[原生发布](release.md)验证两套构建和工作流语法。检查同日序号跨越 9 后仍按数字递增。用本地模拟的 gh 验证标签冲突、同名草稿、查询失败和附件损坏均不能公开发布。AUR 测试用两个本地裸 Git 仓库，覆盖取消、拒绝降级、重复发布和第二次推送失败后重试。真实发布由维护者操作。

## GHCR 发布

[镜像工作流](../.github/workflows/image.yml) 复用根目录 Dockerfile。提交前用 `actionlint .github/workflows/image.yml` 检查语法。在 Linux amd64 上可运行以下离线冒烟检查，构建步骤仍需下载依赖。

```sh
podman build --platform linux/amd64 -t localhost/uu-linux-hybrid:check .
CONTAINER_ENGINE=podman scripts/check-image localhost/uu-linux-hybrid:check
```

推送到 `main` 时，若改动仅涉及 `docs/` 或 Markdown 文件，跳过镜像构建。其他推送自动构建，冒烟测试通过后只发布 `ghcr.io/scarecrow928/uu-linux-hybrid:latest`。发布任务串行执行，避免中断正在进行的清理。手动运行 Container image 只构建和测试。检查包含架构、默认入口、本地健康检查、hostd 可执行文件、Compose 文件和已知网易组件文件名。Wine 自带的系统 DLL 属于运行依赖。

工作流使用内置 GITHUB_TOKEN，权限为 contents 只读、packages 可写。仅构建 amd64，关闭 provenance 和 SBOM。推送后匿名拉取并校验提交号，确认远端为单镜像清单且包中唯一标签为对应的 latest，再清理无标签版本。清理失败时保留新镜像，检查包设置中 Manage Actions access 是否授予本仓库 Admin。

在未登录 GHCR 的干净环境执行下列命令，核对镜像摘要和对应 Actions 运行的提交号。

```sh
image=ghcr.io/scarecrow928/uu-linux-hybrid:latest
podman pull "$image" &&
podman image inspect --format '{{.Digest}} {{index .Labels "org.opencontainers.image.revision"}}' "$image"
```

## Compose

运行 `scripts/check-compose 本地镜像名 [测试端口]`，默认端口为 38765。脚本从镜像导出 Podman 控制端配置，使用空通信目录和临时数据，验证 TOML 监听、环境变量覆盖、健康检查、重建、目录归属、缓存保留、密钥复用、独立密钥、禁用持久化和异常输入。不会接入宿主或登录。

`scripts/check-image` 核对镜像内三份 Compose 文件和两个模板。使用 Docker，或本机另装了 Docker Compose 插件时，还会渲染配置，验证 Docker 同时启动两个服务、Podman 各自只启动一个服务、两份 hostd 配置一致，并检查身份映射、能力、设备、安全选项和只读通信目录。只解析配置，不在 CI 启动宿主网络服务。

在隔离虚拟机按[双容器部署](../compose/README.md)分别启动两种组合。不要同时启动。验收顺序如下。

1. 检查 hostd 与宿主 PID 1 的 cgroup 命名空间相同、有效能力为 `81000`（十六进制），控制端为零。控制端只能读通信目录，不能访问 `.state`。两端 `NoNewPrivs` 都是 1。启用 AppArmor 时核对实际标签，默认 hostd 和 Docker 控制端应为 `unconfined`，rootless Podman 控制端沿用运行时设置。
2. 在网页运行离线自检，确认 hostd 项通过。Ping 只检查身份和应答，仍须对实际隔离工作进程验证 Open 和 Stop。遇到权限拒绝时对照[Kali 的两处 AppArmor 检查](research.md#kali-双容器联测)。用同组不同 UID 连接，不能收到 Pong。Podman 再按[身份对照](research.md#双容器实测)检查未映射用户不能冒充监听器。
3. 从控制端容器内以普通用户在独立网络启动模拟出口，按[监听器夹具](../scripts/check-host-listener)发送 Open、Activate，检查测试 DNS 和 UDP 回包。记录 `ip rule`、`ip link`、`nft list tables`。分别停止会话、结束工作进程、停止和强杀 hostd。强杀后表应自动消失，重启后再核对规则、网卡和租约全部恢复，原控制端自检重新通过。
4. 桌面实测单独核对系统 DNS、应用组识别和真实游戏，并在停止后对比网络快照。模拟出口不覆盖 Wine 或节点通信。

## systemd 授权与回滚

在可重启的隔离虚拟机中使用真实系统单元和两个普通用户。开发机上安装或卸载宿主服务须先确认。不要自动结束用户会话。

1. 用 `getent group uu-linux-hybrid` 查组号。加组前后分别在登录终端运行 `id -G` 和 `systemd-run --user --quiet --wait --pipe --collect id -G`。前者对应手动运行，后者对应用户服务。两处已有目标组即可继续。
2. 普通用户注销全部会话，等用户管理器退出再登录。用 `loginctl show-user "$USER" -p Linger` 检查驻留设置。启用 linger 时重新登录可能只刷新终端的组，若用户服务仍缺组，保存工作后重启再查。
3. 检查系统套接字为 root 拥有、专属组可读写、权限 0660。非组员应无法连接。组员提交其他 UID 的工作进程应被拒绝。第二个同 UID 会话也不能抢占首个会话，原会话仍应能收发数据。
4. 在断网虚拟机中，通过真实 hostd 套接字建立合成会话。建链前、激活后、退出后分别记录 `ip -4 rule`、`ip -4 route show table all`、`nft list tables`、`ip -o link` 和 `/etc/resolv.conf`。按[隔离网络回归](#隔离网络回归)的各场景核对 DNS、UDP 回显和资源恢复。强制退出时检查对应 hostd 实例的 journal，确认 systemd 执行了清理，随后重新查询原 DNS。

仓库尚未提供通过真实系统单元驱动合成会话的脚本。`--host-link-peer` 是内部子进程，需要隔离网络和控制管道。复现第 3、4 步的会话测试时，可参考 [fixture_exchange](../crates/controld/src/host_link.rs) 的握手顺序，用 `HostHelper::start` 连接实际服务并要求 `UU_HOST_INGRESS=1`。缺少驱动时将这些场景标为未验证。

## 本地官方组件

用 `UU_ENGINE_DIR` 指定只读样本，另设独立的 `UU_CACHE_DIR` 和 `UU_STATE_DIR`。要验证托管安装，使用临时 `UU_COMPONENTS_DIR` 和 `target/debug/uu-linux-hybrid-controld --install-components /绝对路径/5267`。导入要求完整 DLL 和可读的 `cache.data`。

| 参数 | 核对内容 |
| --- | --- |
| `--check-engine-mode 8` | 检查 PE、路由 ABI 指纹、冷态调用和隔离回环 UDP 实时捕获。模式 4、5 检查本地进程 DLL 的接口、指纹和冷态加载 |
| `--check-engine-start 8` | 路由空配置拒绝路径，预期 30017 和 -1 |
| `--check-route-bridge` | 本地 HTTP、UDP 经官方 DLL 和 Linux TUN 往返 |
| `--check-engine-start 5` | 进程引擎隔离启停，必须通过 TCP 和 UDP 回显，启动返回实际端口，停止返回 0 |
| `--check-https-engine` | x64 Wine 下的 HTTPS helper 配置、证书校验与停止 |

改动 SNI 配置或 Wine 启动参数时，指定本机组件目录后运行下面的测试。它需要可用的 Wine、`dig`、用户命名空间和 TUN，在断网环境用真实 DLL 检查显式中继和默认中继两类域名。测试单独创建临时 Wine 缓存，无需登录。

```sh
cargo test --locked --offline --bin uu-linux-hybrid-controld tun::sni_tests::sni_dns_mapping -- --ignored --exact
```

网页「诊断」的离线自检不访问官方节点。启用宿主接入时，手动自检会经现有套接字向 hostd 发送 `ping`，收到 `pong` 后退出，不创建网络租约。路由桥接需单独展开执行。切换组件或重置 Wine 后，确认引擎和桥接旧结果失效、操作日志仍保留。

日志仅在内存中保留最近 80 次操作，每页 20 条。「复制日志」覆盖筛选后的所有页。「复制诊断信息」和日志复制保留固定项目名、结果、耗时及可识别的状态码，忽略自由文本。截图或补充原始错误时另行检查隐私。

展开「Tun2Proxy」运行「检测路由引擎」，核对必需导入导出数量及 ABI 检测结果。「回环 UDP 实时捕获」应显示 Wine 默认路径或 WoW64 高地址复制。手动检测会重新探测，不使用进程缓存。冷态通过不代表启动通过。已验证组合及预期结果见[兼容层基准](research.md#wine-兼容层基准)。

检查概览监控时，先验证空闲收发为零，采样中断显示缺口。固定长度 IPv4 UDP 回显在无其他流量、无分片和 IP 选项时，每包应计入负载长度加 28 字节。关闭网页再打开应保留本次历史，停止后 `/api/acceleration/metrics` 返回 `null`。真实会话可复用一次 Steam 社区检测，确认收发计数增加，避免循环请求。

验证拒绝路径时只使用样本副本和空运行目录。分别移走引擎、截断副本、改变必需符号名称、在文件末尾追加一个字节。执行对应的 `--check-engine-mode`，应分别报告读取失败、PE 格式错误、缺少对应接口、指纹不匹配，且不启动 Wine。

用独立目录和不可用的 Wine 路径模拟环境失败。恢复 Wine 后启动服务，确认网页可在检测期间打开、进度依次更新、只有选中的副本显示检测结果。点其他副本的「启用」，检查复测失败不替换原副本。对选中副本点「重新检测」，检查能力刷新且清单内容不变。

进程回环使用独立用户和网络命名空间，只开启回环接口。检测程序在新命名空间内将 `ping_group_range` 限定为当前组，启动 Wine 前放弃命名空间能力。若环境禁止设置该项，应报告进程检测失败并保留可用的路由引擎。不要修改宿主机 sysctl。

真实首装需要联网。用空数据目录从网页启动一次下载，核对版本、安装、提取、验证和启用。重启后应能离线读取目录。

### 新版适配

1. 用独立数据目录从官网下载，核对分发页构建号和安装目录。即使启用失败，也可将 `UU_ENGINE_DIR` 指向保留下来的完整副本。先只读检查两个 DLL，不启动 Wine。

   ```sh
   UU_ENGINE_DIR=/绝对路径/5267 cargo test --locked --offline -p uu-linux-hybrid-controld --lib wine::abi::tests::check_sample_abi -- --ignored --exact --nocapture
   ```

2. 指纹变化时该测试会失败并打印两份结果。与[兼容层基准](research.md#wine-兼容层基准)对照导入导出、调用约定和配置对象的成员偏移、访问宽度、构造与析构。路由核对四个内部函数及导入名称，进程核对启动入口和规则解析。只改已确认的布局和对应指纹。各引擎独立验证，未确认的引擎保持不可用。
3. 重新构建控制端，按上表检查冷态、启动、桥接和停止，再跑 SNI 与[进程分流测试](#进程引擎分流回归)。用旧副本做反例。更新失败应保留原选择，升级程序后网页可复用已下载副本。再用空目录验证首装和重启。
4. 离线通过后，按下方[在线验收](#在线验收)在同一次授权里检查商店与社区。记录样本、首个差异、验证环境和未覆盖的路径。

### 进程引擎分流回归

以下测试无需登录、hostd 或外网。第一项只需用户及网络命名空间和 iproute2。后两项需要 Wine 和本地组件，将示例路径换成实际目录。

```sh
cargo test --locked --offline -p uu-linux-hybrid-controld --lib control::tests::refreshed_process_candidate_keeps_mode_and_new_rules -- --ignored --exact
UU_ENGINE_DIR=/绝对路径/5267 cargo test --locked --offline --bin uu-linux-hybrid-controld wine::tests::process_rules_distinguish_direct_and_node_traffic -- --ignored --exact
UU_ENGINE_DIR=/绝对路径/5267 cargo test --locked --offline -p uu-linux-hybrid-controld --lib control::tests::ingress::transparent_process_ingress -- --ignored --exact
```

1. 模拟控制连接与节点，核对刷新后的节点类型、授权、ACL 和加载器参数。同 ID 的 `tproxy` 排在前面时，仍应选中原类型的主节点。主节点撤回后，保留的同 ID 辅助线路不能继续启动。
2. DLL 分流回归使用测试程序自身的 Wine PID，对比进程名和端口命中、未命中。白名单只含 25565，25566 为直连对照。
3. [透明入口测试](../crates/controld/src/control/tests/ingress.rs)另需 MinGW、nftables、setpriv 和内核 TPROXY 支持。测试把[独立加载器和流量程序](../engine/tests/)编译到临时目录，在同一 Wine 前缀验证 TCP 首发前的归属、UDP 连续收包、原生套接字拒绝、端口冲突、控制中断及退出回收。网络操作在新命名空间内完成，运行 Wine 前放弃能力。正式 `compat.exe` 对进程引擎仅提供离线自检。

[断网结果](research.md#linux-透明入口与进程身份)只覆盖同一 Wine 前缀。真实验收还需确认宿主分流、官方授权、原始规则、节点收发、游戏响应和退出清理。

## 官方运行基准

1. 写明待验证假设，先查[已有证据](research.md)。匹配官方与本地的构建号、游戏 ID、区服、模式和节点端点。不同查询的节点 ID 可能变化。
2. 优先复用现有运行记录。缺少证据时，由测试者在原版窗口正常操作一次。Wine 无法走到待测阶段时，使用原生 Windows 或 Windows VM。缺少环境或操作时报告阻塞。
3. 只记录时序、字段名称与类型、结果码和脱敏摘要。找到首个可复现的差异后，再用静态分析解释，先加入合成样本或回环测试。未经证实的猜测不写入协议逻辑。
4. 仅在需要验证修正时做一次授权联测。检查同一次运行的账号恢复、配置、启动授权、ACL、节点登录、引擎启动、分流和回包。即使请求失败也要停止并验证回滚。

## 在线验收

以下入口会访问真实服务，按问题选一个。复用已有登录，避免与运行中的加速实例并发。

- 控制连接可按需选 `--check-login-connection`、`--check-login-hello`、`--check-login-heartbeat` 或 `--check-login-guest`，分别验证连接、握手、心跳或访客初始化。均无需发码。
- `--check-steam-route` 在独立网络中验证路由。追加 `chromium` 可用无头浏览器，需版本匹配的 Chromium 和 ChromeDriver。
- `--check-steam-host-ingress` 在嵌套网络中验收系统 DNS、预先启动的 Chromium 和停止回滚。同一次检查商店和社区可用 `--check-game-host-ingress 59531699e3a8b26643f1c001 store.steampowered.com steamcommunity.com`。其他游戏替换游戏 ID 和域名。
- 真实桌面还要从网页启动，核对实际浏览器和 Steam。选择「Steam 商店」时分别检查 `store.steampowered.com` 和 `steamcommunity.com`。检查目标分流、证书有效的 HTTPS 响应、本次 TUN 回包和无关域名解析。仅有 HTTP 200 不足以证明流量进入引擎。停止后对比解析配置、路由、临时网卡和防火墙规则。

## 安装验收与交接

在干净环境按[容器部署](../compose/README.md)拉取镜像、启动并验证授权，启动后更新组件。用测试卷验证容器重建后的登录恢复。经授权后复用会话完成一次 Steam 社区桌面验收，最后停用容器，检查网络恢复和数据保留。记录镜像摘要、controld 和 hostd 的构建来源及官方组件版本。

交接时注明样本与实际运行构建、测试环境、最后通过的阶段、首个失败阶段、网络恢复结果及下一项可区分原因的检查。

## DNS 与回滚排查

宿主分流只接收当前用户发往已登记解析器的 53 端口请求。应用自带 DoH、已有缓存及通过独立服务解析的请求可能不经过该路径。用系统解析结果对照浏览器实际连接的 IP。打标发生在初次路由查询之后，单独运行 `ip route get` 无法判断分流。网页联测会核对实际 HTTPS 对端是否在宿主租约的 DNS 映射中，同时检查 HTTP 状态、证书和 TUN 回包。相同域名的并发引擎查询会合并，繁忙时返回 SERVFAIL。系统 DNS 返回 SERVFAIL 或 REFUSED 时尝试备用解析器，NXDOMAIN 直接返回。

若停止后网络异常，对照 `ip -4 rule`、`ip -o link` 和 `sudo nft list tables`。原生版检查 `journalctl -b -u 'uu-linux-hybrid-hostd@*.service'` 和 `/run/uu-linux-hybrid-host-*/lease`。容器版检查 hostd 日志，保留 `/run/uu-linux-hybrid-listener/.state`，按原配置重启 hostd 让它恢复。勿直接删除租约或清空整张路由表。真实 systemd 验收还需在一次性环境模拟清理失败，确认租约留存、卸载中止及恢复后重试成功。
