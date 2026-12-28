# UU Linux Hybrid

<!-- toc -->

- [叠甲](#%E5%8F%A0%E7%94%B2)
- [为什么叫 hybrid](#%E4%B8%BA%E4%BB%80%E4%B9%88%E5%8F%AB-hybrid)
- [安装](#%E5%AE%89%E8%A3%85)
  - [容器](#%E5%AE%B9%E5%99%A8)
  - [原生软件包](#%E5%8E%9F%E7%94%9F%E8%BD%AF%E4%BB%B6%E5%8C%85)
    - [AUR](#aur)
    - [DEB](#deb)
  - [开始使用](#%E5%BC%80%E5%A7%8B%E4%BD%BF%E7%94%A8)
    - [启停](#%E5%90%AF%E5%81%9C)
    - [进入页面](#%E8%BF%9B%E5%85%A5%E9%A1%B5%E9%9D%A2)
- [Build from Source](#build-from-source)
  - [Dependencies](#dependencies)
  - [Build](#build)
  - [Run](#run)

<!-- tocstop -->

## 叠甲

本项目是网易 UU 加速器的非官方 Linux 移植。 设计原则之一是兼容Windows 官方客户端行为，复用官方加速引擎，遵循原有账号、会员及加速授权机制。

本项目与网易及网易 UU 加速器官方无关联，不随软件分发官方闭源组件。用户需在管理面板手动下载更新客户端，仅与UU官方交互。

如果本项目涉及侵权或其他法律问题可直接 email 作者，包括必要时删除相关内容或停止项目维护。

本项目代码采用 [MIT 许可证](LICENSE)，不包含网易官方组件的授权。

使用此第三方客户端可能因用户自身行为造成风险，请遵守[网易 UU 加速器使用许可及服务协议](https://uu.163.com/license/20221221/38387_1058618.html)。

## 为什么叫 hybrid

本项目采用混合架构，将 Windows 客户端的控制逻辑适配到 Linux，网络协议则复用网易官方的二进制库。

- **Web UI**（Vue）提供浏览器管理界面，支持 PC 和手机访问。
- **controld**（Rust）负责账号登录、游戏列表、节点选择、组件更新和加速会话管理。
- **hostd**（Rust）利用 Linux 原生的 cgroup、DNS 和策略路由识别并接管游戏流量。
- **Wine** 在独立进程中加载官方 DLL，运行网易的加速协议。

![UU Linux Hybrid 架构图](docs/images/uu-linux-hybrid-arch.svg)

## 安装

### 容器

支持 Docker 和 Podman： [容器说明](compose/)。

### 原生软件包

提供arch和deb系列的原生软件包。此方法可同步更新hostd服务。从容器版切换过来，先[停掉容器](compose/README.md#更新和卸载)。

#### AUR

提供构建包和bin包。

安装bin包：
```bash
yay -S uu-linux-hybrid-bin
```

或从源码构建：
```bash
yay -S uu-linux-hybrid
```

#### DEB

建议使用Debian 13或更新的发行版系统。从 [Releases](https://github.com/Scarecrow928/uu-linux-hybrid/releases) 下载 `.deb`。Wine 需要 32 位依赖，在下载目录运行：

```bash
sudo dpkg --add-architecture i386
sudo apt update
sudo apt install ./uu-linux-hybrid_*_amd64.deb
```

### 开始使用

#### 启停

容器版用 [Compose](compose/) 管理，跳过这一步。

原生包安装后，用普通用户执行：

```bash
uu-linux-hybrid enable
```

确认后会把当前用户加入 `uu-linux-hybrid` 组。第一次授权需要注销再登录。

直接运行 `uu-linux-hybrid`，可以看到当前状态和用法。

```bash
uu-linux-hybrid stop     # 停止服务，保留授权
uu-linux-hybrid start    # 启动服务
uu-linux-hybrid restart  # 修改配置后重启
uu-linux-hybrid status   # 查看状态
```

取消授权，运行 `uu-linux-hybrid disable`。清理组件、缓存、配置和登录信息，卸载前运行 `uu-linux-hybrid purge`。

#### 进入页面

安装并启动服务后，在浏览器中打开：[http://127.0.0.1:8787](http://127.0.0.1:8787)

首次使用时，在网页中安装官方客户端组件，登录 UU 账号，选择游戏即可开始加速。

## Build from Source

### Dependencies

- 编译用 GNU Make、Rust、Node.js 24、npm、C 编译器、Perl 和 MinGW-w64（`i686-w64-mingw32-gcc`）。
- 运行需要支持 32 位程序的 Wine、与 Wine 匹配的 libpcap、systemd、TUN、iproute2 和 nftables 等。[完整依赖](docs/manual-install.md#原生安装)

### Build

默认安装到 `/usr/local`。如果用旧版容器在宿主机上装过 hostd，先按[旧版迁移说明](compose/README.md)清理，避免两套服务冲突。

```bash
git clone https://github.com/Scarecrow928/uu-linux-hybrid.git
cd uu-linux-hybrid
npm --prefix web ci
make build
sudo make install
```

### Run

手动安装后，先让 systemd 读取新配置，再用普通用户启用服务。

```bash
sudo systemd-sysusers /usr/local/lib/sysusers.d/uu-linux-hybrid.conf
sudo systemctl daemon-reload
systemctl --user daemon-reload
uu-linux-hybrid enable
```

[手动构建安装](docs/manual-install.md) · [原生配置](docs/configuration.md) · [项目架构](docs/project.md)
