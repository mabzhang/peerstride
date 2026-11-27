# Peerstride

**Give private networks the clarity and control of production infrastructure.**

[简体中文](README.zh-CN.md) · [Releases](https://github.com/mabzhang/peerstride/releases) · [Architecture and validation](docs/architecture.md)

Peerstride is a self-hosted WireGuard gateway and console for small Linux servers. Give every device its own key, see which peers have recently connected, and know how much traffic each device has carried. A single Linux kernel WireGuard interface forwards packets while a separate, local console handles configuration and telemetry.

The ambition is simple. A personal network should be as easy to operate as it is fast, with the tools to understand it and the authority to change it entirely in your hands.

Console preview with sample data.

![Peerstride console showing peer status, tunnel rates, server resources and device exports](docs/console.png)

## What you can do

| Capability | How it works |
| --- | --- |
| Create and revoke | Issue one peer and key per device. Revocation updates the running WireGuard interface and preserves traffic history. |
| Export | Copy or download a Shadowrocket-targeted WireGuard URI, or download a standard WireGuard configuration. |
| Observe peers | See recent handshakes, upload and download byte totals, and filter devices by name, address or state. |
| Observe the server | Follow tunnel rates, uptime, CPU, memory, disk usage and load from a single console. |
| Open the dashboard | Connect directly over HTTPS to the VPS public IP or hostname, or use the default SSH forward. The browser UI has no external assets or telemetry. |

## Quick start

Use a dedicated Linux VPS with systemd, kernel WireGuard and nftables, on x86-64 or ARM64. Allow the WireGuard **UDP** port in your provider firewall. Keep your existing SSH port available to administrators. For Debian or Ubuntu, install the runtime tools:

```sh
sudo apt-get update
sudo apt-get install --no-install-recommends wireguard-tools nftables python3 iproute2 procps util-linux
```

Download the release archive and its checksum file. Verify them and run the installer from the unpacked archive. Replace `vpn.example.net` with your reachable endpoint.

```sh
sha256sum -c SHA256SUMS
tar -xzf peerstride-v0.1.0-linux.tar.gz
cd peerstride-v0.1.0
sudo ./install.sh --check --endpoint vpn.example.net
sudo ./install.sh --endpoint vpn.example.net
```

Save the displayed admin token in a password manager. To build from source, use a security-supported Go toolchain, run `make build` and run the same installer. The release uses Go 1.27.4. See [operator notes](docs/architecture.md) before installing on an existing router or shared host.

## Open the server dashboard

**Direct HTTPS with a public IP or hostname.** Set up a trusted HTTPS reverse proxy on the VPS, then open `https://<server-public-ip>/` or your management hostname from a phone or computer. The VPS serves the dashboard independently of your workstation and SSH session. Follow the [HTTPS access guide](docs/https.md).

**SSH forwarding.** With the default installation, run the command below on your workstation and open [http://127.0.0.1:18888](http://127.0.0.1:18888). Keep the SSH session open while using this address. It forwards browser requests to the dashboard on the VPS.

```sh
ssh -N -L 127.0.0.1:18888:127.0.0.1:18888 admin@vpn.example.net
```

Sign in with the admin token, choose **新增链接** (Add device) and name the device. Each export contains the device private key and should be shared only with that device's user.

## Performance and compatibility

WireGuard encrypts and forwards traffic in the Linux kernel. Peerstride samples every 10 seconds, batches traffic persistence and serves the dashboard from immutable snapshots. Browser polling pauses when the tab is hidden. These choices reduce management overhead. Sustained throughput still depends on the access network, routing, UDP quality, MTU and server plan.

Version 0.1 offers IPv4 tunnel egress. A server endpoint can use an IPv4 or IPv6 transport address. The standard configuration was exercised end to end through a public Debian 13 VPS. Shadowrocket URI import on a physical iPhone remains a compatibility check. If your app version handles the URL differently, import the standard file in a WireGuard client.

## Built on open ideas

WireGuard provides the data plane and cryptography. The project uses its existing kernel interface and tools. The device workflow drew on 3x-ui's client lifecycle and subscription model. The export and deployment checks drew on the examples in sing-box-v2. Peerstride implements its own console, device store and service integration.

[WireGuard](https://www.wireguard.com/) · [3x-ui](https://github.com/MHSanaei/3x-ui) · [sing-box-v2](https://github.com/skylink9119/sing-box-v2)

Contributions that improve compatibility, reproducibility, or the operator experience are welcome. Peerstride is released under the [MIT License](LICENSE).
