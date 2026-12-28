# 手动构建安装

在仓库根目录执行构建。镜像自带两个服务，原生安装由 systemd 管理。两种方式不要同时启用。

原生构建自动读取当前 Git 提交。镜像构建通过 `UU_BUILD_COMMIT` 传入完整提交号。源码包没有 Git 信息时显示「未知」，不影响使用。构建时间默认取编译时刻，支持 `SOURCE_DATE_EPOCH`。

## 只构建镜像

准备 Podman 和 podman-compose。构建工具运行在镜像内。用普通用户执行以下命令，导出到独立目录，避免覆盖源码。

```sh
export UU_CONTAINER_IMAGE=localhost/uu-linux-hybrid:local
podman build --build-arg UU_BUILD_COMMIT="$(git rev-parse HEAD 2>/dev/null || true)" -t "$UU_CONTAINER_IMAGE" . &&
mkdir -m 700 -p .uu-linux-hybrid/install &&
cd .uu-linux-hybrid/install &&
cid=$(podman create "$UU_CONTAINER_IMAGE") &&
podman cp "$cid":/opt/uu-linux-hybrid/. . &&
podman rm "$cid"
```

Podman 的 root 和普通用户各有一套镜像库。用 `podman save "$UU_CONTAINER_IMAGE" | sudo podman load` 复制同一构建，再按[容器部署](../compose/README.md)准备目录，在复制的 `.env` 中设置 `UU_CONTAINER_IMAGE=localhost/uu-linux-hybrid:local`。本地更新时重新构建并复制镜像，跳过拉取步骤。

## 原生安装

在 x86_64 Linux 上准备 GNU Make、Rust、Node.js 24、npm、C 编译工具、Perl、`i686-w64-mingw32-gcc` 和 `libnftables.so.1`（Debian 安装 `libnftables1`，Arch 安装 `nftables`）。Vite 在构建时打包网页，Rust 嵌入静态资源和 Wine 加载器。运行时需要支持 32 位 Windows 程序的 Wine、与 Wine 匹配的 libpcap、curl、7z、timeout、带 legacy provider 的 OpenSSL、iproute2、支持 `owner` 的 nftables 和内核、dig、slirp4netns、TUN 和用户、网络、挂载命名空间。Arch 官方 Wine 使用纯 WoW64，安装 x86_64 的 libpcap 即可。Debian 13 的传统 Wine 需要启用 i386 并安装 `wine32:i386` 和 `libpcap0.8t64:i386`。系统可以同时安装 wine64。程序自行设置独立的 Wine 前缀，由 Wine 选择架构。

### 构建并复制文件

普通用户构建完成后，用 sudo 安装已有产物。默认前缀为 `/usr/local`。

```sh
npm --prefix web ci
make build
sudo make install
```

只需要宿主程序时，改用 `make build-host` 和 `sudo make install-host`。需 Rust 工具链、链接器、Make 和 `libnftables.so.1`。

### 授权与启动

手动安装后先创建专属组并刷新单元。Arch 和 Debian 的原生软件包会自动完成这一步。

```sh
sudo systemd-sysusers /usr/local/lib/sysusers.d/uu-linux-hybrid.conf
sudo systemctl daemon-reload
systemctl --user daemon-reload
uu-linux-hybrid enable
```

[原生命令行](../packaging/native-cli) 需要 Bash、sudo、shadow、util-linux 和 systemd。用普通用户运行 `uu-linux-hybrid` 查看状态和用法。`-h` 和 `--help` 只显示帮助。

| 命令 | 作用 |
| --- | --- |
| `enable` | 加入授权组，启用宿主套接字。当前会话已有权限时立即启动控制端 |
| `start`、`stop`、`restart` | 只操作当前用户的控制端，无需 sudo。停止和重启会中断当前加速，保留登录自启 |
| `status` | 查看当前授权、会话权限和两个单元的状态 |
| `disable`、`purge` | 撤销授权，个人数据处理见[停止与卸载](#停止与卸载) |

授权、撤权和清理会先列出操作，确认后按需调用 sudo。启用和停用可重复执行。用户服务由软件包的 `default.target.wants` 链接拉起，`ConditionGroup` 只允许授权组成员启动，无需另行执行 `systemctl --user enable`。手动屏蔽的单元会保留屏蔽设置。

首次授权后，注销全部会话并重新登录。如果 `status` 仍提示需要重新登录，可能是 linger 让用户管理器一直保持运行。可保存工作后重启电脑。

只安装 hostd 时没有原生命令行。创建组并刷新系统单元后，手动执行 `sudo usermod -aG uu-linux-hybrid "$(id -un)"` 和 `sudo systemctl enable --now uu-linux-hybrid-hostd.socket`。

打开 [本机控制页](http://127.0.0.1:8787/)。监听地址和数据目录见 [原生配置](configuration.md)。

### 停止与卸载

手动安装的用户在卸载前先运行 `uu-linux-hybrid disable`。它会停止当前用户的控制端，撤销当前用户的组授权，保留个人数据。还有其他授权用户时会保留系统套接字，此时请保留共享安装。旧会话的组权限在注销后失效。

如需删除个人数据，在移除程序前用普通用户运行 `uu-linux-hybrid purge`，核对路径和占用后确认。它同时撤销授权，清除默认 XDG 位置的托管组件、图片、整个项目 Wine 前缀、最近游戏、登录凭据和配置文件。外部密钥、未知组件文件及部分锁文件会保留。自定义目录请手动处理。

手动安装且无人使用时，从源码根目录执行以下命令。系统组、配置、组件和账号数据会保留。

```sh
sudo make uninstall
sudo systemctl daemon-reload
systemctl --user daemon-reload
```

只安装 hostd 时，确认无人使用后执行 `sudo systemctl disable --now uu-linux-hybrid-hostd.socket`、`sudo gpasswd -d "$(id -un)" uu-linux-hybrid` 和 `sudo make uninstall-host`，再刷新系统单元。

## Arch Linux 本地包

两个包二选一。`uu-linux-hybrid` 从源码构建，`uu-linux-hybrid-bin` 使用预编译程序。AUR 的发布步骤见[原生发布](release.md)。

在只含一个版本的构建目录运行以下命令。源码包的文件名去掉 `-bin`。Release 中的 Arch 归档供 AUR 打包，不能直接交给 pacman。

```sh
sudo pacman -U ./uu-linux-hybrid-bin-[0-9]*-x86_64.pkg.tar.zst
uu-linux-hybrid enable
```

按提示注销再登录，到 [本机控制页](http://127.0.0.1:8787/) 运行离线自检。检查授权用 `uu-linux-hybrid status`。

升级前执行 `uu-linux-hybrid stop`。升级后运行 `uu-linux-hybrid start`。

直接用 `sudo pacman -Rns uu-linux-hybrid-bin` 或 `sudo pacman -Rns uu-linux-hybrid` 卸载。卸载会停止本机所有使用该包的会话、回滚网络、禁用系统套接字并移除专属组的本地成员。保留系统组和个人数据。仅取消当前用户授权时使用 `uu-linux-hybrid disable`。清除个人数据见[停止与卸载](#停止与卸载)。

## Debian 13

支持 amd64，安装前启用 i386 并更新 APT 索引，见 [README](../README.md#原生软件包)。包依赖系统 Wine、wine32 和 i386 libpcap。安装不会自动授权，用普通用户运行 `uu-linux-hybrid enable`，按提示注销再登录。

升级前执行 `uu-linux-hybrid stop`，用 `sudo apt install ./新版文件名.deb` 安装，再运行 `uu-linux-hybrid start`。本地安装不添加软件源。

卸载用 `sudo apt remove uu-linux-hybrid`。会停止使用该包的加速服务并撤销组成员资格。即使用 `apt purge` 也保留个人数据、系统组和 i386 架构。需要删除个人数据时，卸载前运行 `uu-linux-hybrid purge`。

## 发行版打包

用普通用户完成构建，指定 `PREFIX=/usr` 和包管理器的临时根目录。安装规则只复制文件。创建组、刷新单元和卸载由目标发行版管理，使用者按需运行 `uu-linux-hybrid enable` 授权。下表是 Makefile 的通用布局。两种原生包另带 `libexec/uu-linux-hybrid-remove`，由 Arch 的 ALPM 钩子或 Debian 的 prerm 在移除程序前执行。

```sh
make DESTDIR="${pkgdir:?请指定包暂存目录}" PREFIX=/usr install
```

| 相对于 PREFIX 的路径 | 安装内容 |
| --- | --- |
| `bin/` | `uu-linux-hybrid-controld`、`uu-linux-hybrid` |
| `lib/systemd/user/` | `uu-linux-hybrid.service` 和 `default.target.wants/` 下的相对链接 |
| `libexec/` | `uu-linux-hybrid-hostd` |
| `lib/systemd/system/` | `uu-linux-hybrid-hostd.socket` 和 `uu-linux-hybrid-hostd@.service` |
| `lib/sysusers.d/` | `uu-linux-hybrid.conf` |

`install-host` 安装表中后三项。可用 `SYSTEM_UNIT_DIR`、`USER_UNIT_DIR`、`SYSUSERS_DIR` 指定目标系统的绝对搜索路径。单元中的运行路径只使用 `PREFIX`。设置非默认 Cargo 输出路径时可指定 `RELEASE_DIR`。卸载时沿用安装时的前缀和目录选项。

### 构建两个 Arch 包

在装有 base-devel 的 Arch x86_64 环境中以普通用户操作。先安装 [运行依赖](../packaging/arch/PKGBUILD.in) 和 [构建依赖](../packaging/arch/source.in)。按上海日期和当天序号填版本号。以下命令打包 HEAD 的源码，使用工作目录中的打包脚本。先确认脚本与 HEAD 一致。makepkg 在独立目录中运行，不安装或发布。

```sh
version=20261219.1
out=$(mktemp -d)
git archive --prefix="uu-linux-hybrid-$version/" --format=tar.gz \
  -o "$out/uu-linux-hybrid-$version.tar.gz" HEAD \
  Cargo.lock Cargo.toml LICENSE Makefile web crates engine packaging
script="$PWD/packaging/arch/build"
(cd "$out" && "$script" "$version")
ls -l "$out"
```

脚本从源码构建，抽取安装目录生成 Arch 二进制归档，再独立构建 `-bin` 包并比较两份安装内容。中间包只供本地测试。AUR 使用实际下载的 GitHub 标签归档计算校验值，不要直接提交本地测试的 PKGBUILD。详见[原生发布](release.md)。
