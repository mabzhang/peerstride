# Architecture and operator notes

## Runtime

```text
WireGuard client ── UDP ──> Linux WireGuard ── nftables IPv4 egress ── Internet

Browser ── local SSH forward ──> unprivileged panel
                                      │ Unix socket
                                      ▼
                           device and sampling service
                              │                    │
                         wg / netlink        encrypted device store
```

The Linux kernel owns forwarding and WireGuard crypto. The management binary runs as two systemd users. The panel binds only to IPv4 loopback and accesses the device service through a group-restricted Unix socket. The device service needs `CAP_NET_ADMIN` to apply peers. It can access the encrypted device store. Keep SSH and the server's operating system up to date because they control access to both services. The panel validates the browser Host and Origin, rate limits failed logins by client source, keeps admin sessions in memory, and does not cache API responses.

A peer has an independent random X25519 device key. The device store seals each private key with AES-GCM and binds it to the device ID. The server key and sealing key are root-protected systemd inputs. Administrators can export live devices' plain credentials by design. A revoked key is erased from the current device record; previously exported credentials and backups may still contain copies.

The kernel reports packet byte counts and handshake timestamps. The online count covers peers with a handshake in the last 180 seconds. Samples run every ten seconds. Traffic is saved at most once per thirty-second sampling window and flushed on a normal service stop. A sudden host failure can lose unsaved counters. The 10-minute rate chart is an in-memory view. Device mutations use atomic file replacement and publish a new read snapshot without restarting WireGuard. Revoked records reserve their addresses and continue counting toward capacity. A default /24 holds 253 device records.

## Deployment details

- For direct HTTPS management, follow the [reverse proxy configuration](https.md).
- Open your chosen WireGuard UDP port and keep your existing SSH rules. The console TCP port stays loopback-only. Some provider firewalls require their own UDP rule.
- Installer preflight checks the selected pool against local routes, conflicts with the reserved service names and paths, UDP/TCP listeners and nftables syntax. It creates no VPN keys or services. Preflight is a point-in-time check.
- Choose an unused RFC 1918 pool (/16–/28), a public IPv4 DNS resolver and the correct IPv4 egress interface. The default MTU is 1420; the supported range is 1280–1420.
- Peers may reach public IPv4 through the selected egress interface. The dedicated nftables table blocks access to services on the host, other peers and known private or metadata ranges. When IPv4 forwarding was originally disabled, the installer adds an IPv4 forward guard for unrelated traffic. Existing firewall chains can still block the tunnel.
- IPv6 may be used as the outer WireGuard transport. Client IPv6 traffic is outside the IPv4-only export and follows the client app's policy. Verify your client's DNS and IPv6 behavior for your use case.
- To rotate the management token, run `sudo /usr/local/lib/zxvpn/reset-admin`. Rotation restarts the panel and ends its browser sessions.
- Back up `/etc/zxvpn`, `/etc/wireguard/zxwg0.conf` and `/var/lib/zxvpn` together with root-only access. For a consistent elective backup, stop the device service first to flush counters and restart it after copying. Preserve permissions. The tunnel can continue with peers already loaded in the kernel during this brief management outage.
- To inspect the services, run `sudo systemctl status wg-quick@zxwg0 zxvpn-firewall zxvpn-device zxvpn-panel`. When upgrading within the same configuration schema, back up the package and service state. Replace the management binary atomically and restart the device and panel services; check their readiness before removing the saved binary. Run the fresh installer on an unused host.

## Reproducing development checks

Run `make check build` with Go, Python 3, Bash and Node.js installed. It runs Go's race-enabled tests and vet, checks script syntax, and builds both Linux binaries. A regression test deliberately stalls the kernel sampler and checks that the latest dashboard view is readable, the handshake timer expires and stale data is distinguished from live data. Source and built binaries can be checked with the official [Go vulnerability scanner](https://go.dev/doc/security/vuln/).

For a full runtime check, install the release onto a clean Linux system. Add a test client in the dashboard, import its standard configuration into an independent WireGuard client, and make one IPv4 HTTPS request. Verify the exit IP, recent handshake, both transfer counters and online count. Revoke the test peer and confirm the same tunnel and its export are disabled. For throughput, run iperf3 against a controlled host from the client's intended network, repeat both directions, and log MTU, retransmissions and CPU. Tests over a single host or a virtual link establish local processing capacity. Public tests describe the specific client path and test interval.

## First release validation

- Debian 13, Linux 6.12, x86-64, 1 virtual CPU and about 1 GB RAM. An external Linux client established a public WireGuard session, used the server's IPv4 egress, and passed live accounting, repeated request and revocation checks.
- The same VPS delivered about 951 Mbps down and 990 Mbps up across an internal WireGuard test. Four-second public-path samples on one access route ranged from 0.79 to 5.24 Mbps down and 0.98 to 5.07 Mbps up. These are point measurements under different path conditions.
- A separate Hysteria 2 comparison on the same access route gave 3.59 and 11.33 Mbps down, and 1.04 and 4.33 Mbps up, in four-second native test streams. Those streams used a different test workload from iperf3. The comparison was exploratory. Peerstride ships WireGuard.
- The dashboard was tested in Chromium over SSH at desktop and phone widths. The release screenshots use sample data. Native Shadowrocket URI import on a physical iPhone remains unverified.
