# 配置与数据位置

[手动构建安装](manual-install.md) · [容器部署](../compose/README.md)

同一项设置按 **显式环境变量 → TOML → 默认值** 的顺序取值。大多数设置只需改 TOML，重启控制端即可。

- 原生版读取 `$XDG_CONFIG_HOME/uu-linux-hybrid/config.toml`，未设置 XDG 配置目录时使用 `~/.config`。下表列出原生版默认值。
- 容器版默认读取 `./data/config.toml`，可以从[示例](../compose/config.toml.example)开始。Compose 的 `.env` 用来指定镜像、桌面账号 UID/GID 和宿主数据目录。只有显式填写的 `UU_LISTEN` 会传给控制端覆盖 TOML，留空或注释掉即可恢复 TOML 设置。其他程序环境变量如需覆盖，请写在控制端的 `environment` 中。

可以用环境变量 `UU_CONFIG` 指定其他文件。TOML 中的数据相对路径以配置文件所在目录为基准，环境变量的相对路径以启动目录为基准。Wine 命令名可通过 PATH 查找。

配置文件、账号凭据、登录密钥和网页密码请分别存放。状态目录中的 `recent.json` 和 `.recent.tmp` 留给最近游戏记录。启动时发现这些文件重名或指向同一文件，控制端会拒绝启动，避免保存或退出登录时覆盖其他数据。

默认在本机开放手机号登录、会话恢复、加速和组件更新。非回环监听或开启局域网测试模式时，这些功能均不可用。远程管理建议通过 SSH 转发访问本机控制页。

网页「设置」显示当前服务实际使用的配置。修改 TOML 后重启服务，修改 Compose 环境变量后重建容器。网页主题保存在浏览器中，可立即切换。「流量接入策略」展示启动配置，当前能否接入请看「诊断」。

「关于」中的提交号和构建时间属于本项目控制端，网易组件版本请在「客户端组件」查看。反馈问题时可点「复制构建信息」，其中不包含本机目录和账号信息。

| TOML 项 | 环境变量 | 默认 |
| --- | --- | --- |
| `listen` | `UU_LISTEN` | `127.0.0.1:8787` |
| `components_dir` | `UU_COMPONENTS_DIR` | `$XDG_DATA_HOME/uu-linux-hybrid/components` |
| `state_dir` | `UU_STATE_DIR` | `$XDG_STATE_HOME/uu-linux-hybrid`，保存最近游戏和默认凭据 |
| `cache_dir` | `UU_CACHE_DIR` | `$XDG_CACHE_HOME/uu-linux-hybrid` |
| `install_temp_dir` | `UU_INSTALL_TEMP_DIR` | 系统临时目录下的 `uu-linux-hybrid-<UID>` |
| `wine`、`wineserver` | `UU_WINE`、`UU_WINESERVER` | PATH 中的命令。指定 Wine 路径时默认使用同目录的 wineserver |
| `engine_dir`、`engine_build` | `UU_ENGINE_DIR`、`UU_ENGINE_BUILD` | 默认使用托管组件。手动目录优先读清单，缺少清单时使用构建号目录名或显式配置，两者并存时须一致 |
| `credential_path` | `UU_CREDENTIAL_PATH` | 状态目录下的 `account.cred`，文件后端默认用同目录的 `account.file.cred` |
| `credential_backend` | `UU_CREDENTIAL_BACKEND` | `systemd`，也可用 `file` 或 `disabled` |
| `credential_key_path` | `UU_CREDENTIAL_KEY_PATH` | `file` 后端需要独立密钥文件，由运行用户持有且仅该用户可访问。可用 `(umask 077; set -C; openssl rand 32 > /path/to/key)` 生成 |
| `web_password_file` | `UU_WEB_PASSWORD_FILE` | 常规回环监听可选，非回环监听或局域网测试模式必填。文件由运行用户持有且仅该用户可访问 |
| `lan_test` | `UU_LAN_TEST` | 默认关闭。设为 `true`（环境变量用 `1`） 仅用于局域网测试，默认监听 `0.0.0.0:8787`。即使显式绑定回环地址，仍要求网页密码，并禁用账号、加速和网页组件更新接口 |
| `host_ingress` | `UU_HOST_INGRESS` | `"auto"` 自动检测，`"required"` 要求宿主接入，`"disabled"` 仅使用隔离网络。环境变量用 `1` 要求接入、`0` 禁用。直接运行默认自动检测，容器默认要求接入，原生用户单元显式设置 `UU_HOST_INGRESS=1` |
| `host_gid` | `UU_HOST_GID` | 可选的套接字 GID。原生版按 `uu-linux-hybrid` 组名查询，容器使用控制端进程的有效 GID，Podman keep-id 下为 1000。一般无需填写 |

## 最近加速与缓存

概览最多显示八个成功启动的游戏。记录保存在本机状态目录的 `recent.json`，同一实例的浏览器和账号共享。移除卡片不影响当前加速。退出登录、更新或清空组件不会删除记录，当前游戏目录没有的条目暂时隐藏。

「设置 → 缓存管理」提供两项独立操作。

- **清理缓存**只移除 `cache_dir/images` 里的游戏图片。浏览游戏时按需下载，上限 256 MiB，超出时清理最早写入的文件。
- **重置环境**清理 `cache_dir/wine` 中本项目创建的引擎运行文件和 Wine prefix。请先停止加速，等待更新和自检结束。下次启动或自检会重新初始化。重置保留组件、登录和最近游戏。

使用专用缓存目录。安装包、安装器和新组件验证使用 `install_temp_dir` 下的临时目录，正常退出后清理。

## 客户端组件

在网页「客户端组件」中选择保留 1、2、3、5、10 份或不限，默认 3 份。同一构建重复安装也会占用名额。降低上限会清理较早的空闲副本。正在加速时请先手动停止，再切换、清除或调整上限。

启动服务、启用副本和安装更新时，控制端会依次检查文件、路由引擎和进程引擎。检测期间可以打开网页查看进度，保存的账号会在初始化完成后恢复。检测结果仅在本次运行中有效。未启用的副本只列文件信息，点「启用」会重新检测。

- **暂不兼容**　当前兼容层不支持该引擎。更新镜像或原生程序后，服务重启会自动复测选中的副本，无需重新下载。
- **检测失败**　检查 Wine、网络命名空间和对应的错误提示，修复后点「重新检测」。路由检测需要 TUN，进程检测需要隔离网络允许 ICMP 数据报。
- **文件异常**　使用「重新下载并修复」。普通更新会优先复用本地同构建的完整副本。

程序只维护官网最新组件的兼容性。若升级程序后旧组件显示不兼容，点「下载 / 更新客户端」。已下载的同构建副本会重新检测。

目前只有路由节点可用于加速。进程引擎检测通过表示本地 TCP 和 UDP 回环正常。进程引擎不可用时仍可使用路由节点。若新副本只能通过进程检测，自动更新会保留已有的可用路由副本。已启用的副本和最新下载可能暂时超过保留上限。

手动指定目录中的引擎或目录文件变更后，请重启控制端重新检测。

托管目录的 `active` 记录启用的副本，`retention` 记录保留数量（0 表示不限），`versions/` 下每份副本都有独立的 `manifest.json`。容器中显示的是容器内路径。已安装组件受损时，可重新点击更新恢复同一个构建，正在使用的版本目录会保留。组件工作目录须由运行用户持有，并且禁止其他用户写入。清理缓存时保留托管目录与凭据目录。网页更新需要回环监听，远程管理可使用 SSH 转发。

## 网页访问和账号

网页管理密码与网易登录独立。启用时，浏览器使用用户名 `admin`，密码取文件中的一行 16–512 字节可见 ASCII 字符，不含空格。可用 `(umask 077 && openssl rand -hex 24 > /path/to/admin-password)` 创建。远程管理继续通过 SSH 转发，网页管理认证本身使用 HTTP Basic，凭据应通过加密连接传输。

原生默认用 `systemd-creds --user` 保存会话，需要 systemd 256 或更高版本。未设置 XDG 变量时，数据、状态和缓存分别位于 `~/.local/share`、`~/.local/state`、`~/.cache` 下的 `uu-linux-hybrid` 目录。加密失败时本次登录只在内存中有效。选择 `disabled` 不保存登录。请将账号凭据、加密密钥和网页管理密码分别存放在独立文件中。

## 容器数据

[容器部署](../compose/README.md)默认将 `./data` 挂到 `/var/lib/uu-linux-hybrid`。其中 `components/` 保存组件，`cache/` 保存 Wine 前缀和图片，`state/` 保存最近游戏及加密登录信息。镜像默认使用文件凭据，首次启动生成 `data/account.key`。已有登录密文但密钥丢失时，请恢复原密钥。

要单独保管密钥，先停用容器，将已有的 `account.key` 移到 Compose 文件所在目录，确保它归桌面用户持有、权限为 0600、长度为 32 字节。取消控制端 YAML 中密钥挂载的注释，在 `data/config.toml` 中设置 `credential_key_path = "/run/secrets/uu-linux-hybrid-key"`，再重建控制端。
