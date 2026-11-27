# Peerstride

**让个人网络，也拥有生产级基础设施的清晰与掌控。**

[English](README.md) · [下载发布包](https://github.com/mabzhang/peerstride/releases) · [架构与验证](docs/architecture.md)

Peerstride 是面向小型 Linux 服务器的自托管 WireGuard 网关和控制台。你可以给每台设备发独立的密钥，看见设备何时接入、用了多少流量，并在需要时撤销权限。传输由 Linux 内核处理，配置和看板由独立的本机管理服务负责。

我们想把个人网络做成一套真正可以掌控的基础设施。速度来自精简的传输路径，信任来自可审阅的代码，而设备、访问和数据始终由部署者管理。

管理台预览，图中使用示例数据。

![Peerstride 管理台，显示隧道速率、服务器资源、设备在线状态和导出入口](docs/console.png)

## 能做什么

| 能力 | 使用方式 |
| --- | --- |
| 新增与撤销 | 每台设备使用独立密钥。撤销直接更新 WireGuard 内核接口，保留该设备的历史流量。 |
| 分享与导出 | 复制或下载面向 Shadowrocket 的 WireGuard 链接，也可下载标准 WireGuard 配置。 |
| 逐设备看板 | 查看近期握手、上传和下载字节数，按名称、地址或状态筛选设备。 |
| 服务器看板 | 查看隧道速率、运行时长、CPU、内存、存储和系统负载。 |
| 管理台访问 | 支持通过服务器公网 IP 或域名的 HTTPS 入口直接访问，也支持默认的 SSH 隧道。浏览器界面无需加载外部资源，也不发送遥测。 |

## 安装

使用独立的 x86-64 或 ARM64 Linux VPS，需要 systemd、内核 WireGuard 和 nftables。在服务商防火墙放行 WireGuard 的 **UDP** 端口，并保留管理员的 SSH 入口。Debian 或 Ubuntu 安装依赖：

```sh
sudo apt-get update
sudo apt-get install --no-install-recommends wireguard-tools nftables python3 iproute2 procps util-linux
```

下载发布包和校验文件，验证后解包。从解包目录运行安装程序，把 `vpn.example.net` 换成客户端可访问的服务器地址。

```sh
sha256sum -c SHA256SUMS
tar -xzf peerstride-v0.1.0-linux.tar.gz
cd peerstride-v0.1.0
sudo ./install.sh --check --endpoint vpn.example.net
sudo ./install.sh --endpoint vpn.example.net
```

把安装时显示的管理令牌保存到密码管理器。也可以使用仍获得安全更新的 Go 工具链执行 `make build` 从源码构建，再运行同一个安装程序。发布包用 Go 1.27.4 构建。若要装在现有路由或共享主机上，先读[运维说明](docs/architecture.md)。

## 打开服务器管理台

**用公网 IP 或域名直接访问。** 在 VPS 上配置受信任的 HTTPS 反向代理后，在电脑或手机浏览器打开 `https://服务器公网IP/` 或你的管理域名。这种方式无需保持 SSH 会话，你的电脑关机后，服务器仍可独立提供管理台。部署步骤见 [HTTPS 访问指南](docs/https.md)。

**用 SSH 隧道访问。** 默认安装后，可在电脑上运行下方命令，再访问 [http://127.0.0.1:18888](http://127.0.0.1:18888)。保持 SSH 会话打开，浏览器的请求会转发到 VPS 上的管理台。

```sh
ssh -N -L 127.0.0.1:18888:127.0.0.1:18888 admin@vpn.example.net
```

使用管理令牌登录，选择「新增链接」并为设备命名。链接和配置都含设备私钥，请只交给该设备使用者。

## 性能与兼容性

加密和转发在 Linux 内核完成。控制台每 10 秒采样，用不可变快照读取指标，并批量保存流量计数。浏览器标签页不可见时暂停轮询。实际吞吐受客户端网络、路由、UDP 质量、MTU 和服务器规格影响。

0.1 版提供 IPv4 隧道出口，服务端可用 IPv4 或 IPv6 地址承载 WireGuard。标准配置已在公网 Debian 13 VPS 上完成端到端验证。Shadowrocket 链接的实体 iPhone 导入仍待验证，若对应版本的导入行为有差异，可在 WireGuard 客户端导入标准配置。

## 开源参考

数据面和密码实现沿用 WireGuard。设备管理参考了 3x-ui 的客户端生命周期与订阅流程，导出和部署检查参考了 sing-box-v2 的实现。Peerstride 独立实现管理台、设备存储和服务集成。

[WireGuard](https://www.wireguard.com/) · [3x-ui](https://github.com/MHSanaei/3x-ui) · [sing-box-v2](https://github.com/skylink9119/sing-box-v2)

欢迎贡献兼容性验证、可复现的实测和操作体验改进。源码以 [MIT 许可证](LICENSE) 发布。
