# 容器部署

支持 [Docker](#docker) 和 [Podman](#podman)。两种方式都用同一份镜像，启动两个容器。

- `hostd` 以 root 运行，负责识别进程和配置宿主机路由。
- `controld` 以普通用户运行，提供 Web 界面并管理 Wine。

部分发行版的 AppArmor 默认策略会拦截进程检查或网络隔离。Compose 对 `hostd` 和 Docker 下的 `controld` 设置了 `apparmor=unconfined`，只对相应容器生效。

<details>
<summary>旧版迁移 · 手动清理宿主机上的 hostd</summary>

旧版用 `helper install` 在宿主机上安装了服务。如果旧镜像已经删除，可以按下面的步骤手动清理。**仅删除旧版 helper 创建的文件和组授权。** 原生安装可能共用其中部分文件。

停止加速和旧容器，保留 `data/`。用原安装用户停用旧服务。

```sh
systemctl --user disable --now uu-linux-hybrid-hostd-relay.socket
systemctl --user stop uu-linux-hybrid-hostd-relay.service
sudo systemctl disable --now uu-linux-hybrid-hostd.socket
sudo systemctl stop 'uu-linux-hybrid-hostd@*.service'
```

确认网络已恢复，再检查安装清单和组成员。

```sh
sudo cat /usr/local/lib/uu-linux-hybrid/hostd.state
getent group uu-linux-hybrid
```

- 清单中有 `member added`，执行 `sudo gpasswd -d "$USER" uu-linux-hybrid`。
- 清单中有 `group created` 且组已无人使用，执行 `sudo groupdel uu-linux-hybrid`。

组权限在下次登录时刷新。

确认以下文件都由旧版 helper 创建后，删除它们并刷新 systemd。

```sh
units="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
rm -f "$units/uu-linux-hybrid-hostd-relay.socket" \
      "$units/uu-linux-hybrid-hostd-relay.service" \
      "$units/.uu-linux-hybrid-hostd-relay.state"
sudo rm -f /etc/systemd/system/uu-linux-hybrid-hostd.socket \
           /etc/systemd/system/uu-linux-hybrid-hostd@.service \
           /usr/local/libexec/uu-linux-hybrid-hostd \
           /usr/local/lib/sysusers.d/uu-linux-hybrid.conf \
           /usr/local/lib/uu-linux-hybrid/hostd.state
systemctl --user daemon-reload
sudo systemctl daemon-reload
```

</details>

## 准备

将 [.env.example](.env.example) 和对应的 Compose 文件保存到同一目录。

| 运行方式 | Compose 文件 |
| --- | --- |
| Docker | [compose.docker.yaml](compose.docker.yaml) |
| Podman | [compose.podman.rootful.yaml](compose.podman.rootful.yaml)、[compose.podman.yaml](compose.podman.yaml) |

```sh
mkdir -m 700 data
cp -n .env.example .env
```

`.env` 中的 `UU_CONTAINER_UID` 和 `UU_CONTAINER_GID` 默认都是 `1000`。如果与当前用户的 `id -u`、`id -g` 不同，启动前按实际值修改。

## Docker

使用 Docker Engine（rootful）和 Compose v2。

```sh
sudo docker compose -f compose.docker.yaml up -d
```

## Podman

使用 `podman-compose`。先启动 `hostd`，再以普通用户启动 `controld`。

```sh
sudo podman-compose --podman-run-args=--cgroupns=host -f compose.podman.rootful.yaml up -d
podman-compose -f compose.podman.yaml up -d
```

## 开始使用

打开 [127.0.0.1:8787](http://127.0.0.1:8787/)，下载客户端组件并登录。

应用设置放在 `data/config.toml`，修改后重启控制端。比如改用 8788 端口，只需写入以下内容。

```toml
listen = "127.0.0.1:8788"
```

`.env` 用于配置容器。这里显式设置的 `UU_LISTEN` 会覆盖 TOML 中的 `listen`。修改 `.env` 后重新执行启动命令。

[配置示例](config.toml.example) · [完整配置说明](../docs/configuration.md)

## 更新和卸载

先在网页停止加速。卸载时执行 `down`，保留 `data/`。更新时再执行 `pull`，然后按上面的步骤启动。

**Docker**

```sh
sudo docker compose -f compose.docker.yaml down
# 仅更新时执行
sudo docker compose -f compose.docker.yaml pull
```

**Podman**

```sh
podman-compose -f compose.podman.yaml down
sudo podman-compose -f compose.podman.rootful.yaml down
# 仅更新时执行
sudo podman-compose -f compose.podman.rootful.yaml pull
podman-compose -f compose.podman.yaml pull
```
