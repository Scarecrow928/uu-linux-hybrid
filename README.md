# uu-linux-hybrid 引擎原型

uu-linux-hybrid 是非官方的网易 UU Linux 客户端原型，采用原生 Rust 控制端和独立的 Wine x86 引擎进程。Rust 提供网页、账号会话和启停管理，Wine 中的轻量加载器直接调用本机的官方网络 DLL。引擎异常退出时，网页和账号会话仍由 Rust 进程维持。首个加速验收目标是让测试浏览器通过官方引擎访问 Steam 社区。

运行 `cargo run`，打开 [本地调试页](http://localhost:8787/#debug)。「运行离线自检」检查本机环境、隔离 TUN、本地凭据和两个官方引擎。每个引擎单独报告 DLL 装载、启停导出、冷态停止和合成 PCAP 帧读取。「检测路由桥接」可单独验证本地 HTTP 流量经 Linux TUN 和 Wine 路由引擎往返。Steam 社区直连需要手动触发。最近操作支持按类型和失败结果筛选，展开可查看发生时间、耗时和脱敏原因。网页保留本次运行的最近 80 条操作，服务运行在 systemd 下时可通过 `journalctl --user -u <服务名>` 查阅服务日志。

如果运行在远程主机，在浏览器所在电脑执行 `ssh -N -L 8787:127.0.0.1:8787 scarecrow@服务器地址`。保持 SSH 窗口打开，再访问本机 `http://localhost:8787/`。如果本机 8787 已占用，改用 `-L 18787:127.0.0.1:8787` 和 `http://localhost:18787/`。

构建需要 Rust 和 `i686-w64-mingw32-gcc`。诊断需要支持 32 位 Windows 模块的 Wine、curl、timeout，以及可用的 Linux 用户和网络命名空间。目录读取需要带 legacy provider 的 OpenSSL 命令行工具。从项目目录运行时，官方 DLL 和目录默认取自 `../UU/5256`。可用 `UU_ENGINE_DIR` 指定其他样本路径。探针和运行副本位于 `.uulinux/engine`。

项目和命令行程序名均为 `uu-linux-hybrid`。已有安装继续使用 `uulinux-host.socket`、原 Wine 工作目录和原加密凭据路径，升级名称无需重装辅助服务或重新登录。

已验证网页短信登录、加密会话恢复、Steam 商店配置读取，以及官方路由 DLL 的本地 IP 包转发与启停。早期宿主机接入测试中，curl 和无头 Chromium 通过 UU 节点访问 Steam 社区并获得 HTTPS 200。测试账号完成实名认证后，Steam 的启动授权与 ACL 请求已通过，所选节点在独立控制握手阶段返回结果 1、节点错误码 1。完整授权后的 HTTPS 仍待验证。 [研究与实施计划](RESEARCH.md)

登录后打开游戏详情，页面自动查询智能匹配区服的节点。切换区服会刷新该区服，左侧「刷新节点」可重查当前区服。翻页和打开节点详情使用本次配置。点击节点可以查看字段并复制脱敏 JSON。运行 `cargo run --offline -- --check-engine-mode 4` 可离线核对已选模式 4 的引擎分支，模式 5 和 8 同样可查。自检会装载对应 DLL、解析启停导出、测试冷态停止并读取合成 PCAP。

「自动加速」按延迟、拥挤度选择路由节点。网易确认加速授权和路由规则后，网页启动持续运行的隔离路由会话。若网易返回 419，请用同一账号在官方 UU 客户端完成实名认证，再回来启动加速。调试页可检测当前 Steam 会话，也可以输入域名检测当前游戏的官方路由规则。选中目标并完成有效的 HTTPS 请求后，结果会记录 HTTP 状态、证书校验和本次回注的 IP 包数。安装系统辅助服务并启用宿主机接入后，网页启动会话时会接管当前 Linux 用户发往系统解析器的 DNS 请求。官方引擎返回的合成地址通过会话路由送入 TUN，其他 DNS 请求由原解析器回答。

概览及当前游戏详情可以停止活动会话。切换游戏或区服配置时先回收上一会话。调试页的「加速控制」和服务日志会显示节点拒绝授权时的结果码、运行中节点连接中断的原因，以及辅助服务是否确认撤销本次 DNS 分流、策略路由和虚拟网卡。离线启停检查可用 `cargo run --offline -- --check-engine-start 5` 和 `cargo run --offline -- --check-engine-start 8` 分别运行。宿主机接入开发使用 `cargo run --offline -- --check-host-link` 在两层隔离网络中验证 veth、目的路由、TUN 转发和自动清理。

### 启用宿主机接入

从项目目录构建后，管理员执行一次 `sudo packaging/install-host-helper`，授权当前 Linux 用户使用系统辅助服务。安装仅启动本地 Unix 授权套接字。使用 `UU_SMS_TEST=1 cargo run --offline` 启动网页服务，再按游戏条目点击「自动加速」。当前用户有授权套接字时会启用宿主机接入，可用 `UU_HOST_INGRESS=0` 运行隔离会话。管理员安装与网页启停均支持无图形环境。普通浏览器使用系统 DNS 时，在已打开的浏览器中刷新目标页即可触发新连接。

系统辅助服务使用管理员权限创建临时 veth 和当前 Linux 用户的 DNS 分流、目的路由。网页、登录会话和 Wine 引擎以普通用户运行，日常启停直接在网页完成。

`cargo run --offline -- --check-steam-host-ingress` 在嵌套的测试网络中用真实节点验收原有 DNS、宿主机分流、无头 Chromium 和停止回滚。需要当前账户已加密保存登录，且安装了 Chromium 和 ChromeDriver。浏览器自带加密 DNS、已缓存的解析结果和 IPv6 直连需要分别核对。

`cargo run --offline -- --check-game-host-ingress <游戏ID> <域名或域名/路径> [更多目标...]` 使用同一个节点会话依次验证多个目标。输出列出每个目标的 DNS、HTTPS 和 TUN 收发结果，并检查停止后的回滚。

运行 `cargo run --offline -- --check-route-bridge` 可在隔离网络中验证 Linux TUN 经 Wine 接入官方路由 DLL、curl 请求本地源站、回包注入及停止。

`cargo run --offline -- --check-steam-route` 从项目目录运行一次 Steam 社区在线联测。它复用现有的加密登录会话，需要 `dig`、`nft`、`slirp4netns` 和 Wine 可用的 `libpcap`。测试在独立网络命名空间运行，公网出口限于网易配置提供的 UU 节点及 Steam SNI 中继。通过时显示 Steam 的 2xx 状态、证书校验结果和 TUN 回包数量，并正常停止引擎。

`cargo run --offline -- --check-steam-route chromium` 通过 ChromeDriver 启动无头 Chromium，验证 Steam 社区首页的 HTTPS 状态和渲染结果。需要版本匹配的 `chromium` 和 `chromedriver`。命令为这次联测单独启动浏览器，启用浏览器沙箱和证书验证，且只映射 `steamcommunity.com`。结束后自动关闭浏览器和引擎。

并行验证时可用 `UU_LOCAL_PORT=8788` 将新版绑定到另一个回环端口。

运行 `cargo run --offline -- --check-https-engine` 可在隔离网络中自检官方 HTTPS helper 的配置交接、TLS 域名验证、源站转发和停止。需要 Windows x64 兼容的 Wine 和可用的 Linux 用户及网络命名空间。

运行 `cargo run --offline -- --check-login-connection` 可单独检查国内控制节点发现和 TCP 连接。该命令在连接建立后退出，不需要手机号。短信发码依赖后续应用层握手。

运行 `cargo run --offline -- --check-login-hello` 可对国内控制节点做一次无账号握手检查。诊断只输出解密后正文的长度，随即关闭连接。首次构建需要获取 Cargo 依赖并编译随附的 OpenSSL。

运行 `cargo run --offline -- --check-login-heartbeat` 可在同一个登录前连接上验证两次网易会话心跳。该诊断不需要手机号。

短信发码诊断可用 `UU_SMS_TEST=1 cargo run --offline` 启动。打开本机控制页后，由使用者单击「获取验证码」。该模式在局域网监听开启时自动禁用。发码与验证码提交走同一条 5256 旧式控制连接。

控制页默认打开概览。游戏列表可匿名浏览，支持搜索官方名称、别名和拼音，并可按平台或免费状态筛选。Rust 从本地官方 `cache.data` 读取可搜索条目并分页。右上角「登录」打开手机号和微信扫码选项。

短信发码会先在同一控制连接上初始化访客会话。Linux 通过 `ip` 与 sysfs 识别出站网卡，使用该网卡地址和本应用派生的设备标识。可用 `cargo run --offline -- --check-login-guest` 单独验证这一步，命令无需手机号。

启用本机短信登录后，新登录的账号会话使用 `systemd-creds --user` 加密保存。需要支持用户凭据加密的 systemd 256 或更新版本。文件位于 `$XDG_STATE_HOME/uulinux/account.cred`，默认目录是 `~/.local/state`。程序重启时向网易验证保存的会话一次。遇到临时错误时可在网页手动恢复，或者使用短信登录。「退出本机登录」会清除本地会话和加密文件。加密失败时登录仅保留在当前进程内。
