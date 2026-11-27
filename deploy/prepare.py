import hashlib
import ipaddress
import json
import pathlib
import re
import secrets
import subprocess
import sys


def call(*args, input=None):
    return subprocess.check_output(args, input=input, text=True)


def network_setup(stage, endpoint, port, pool, dns, mtu, wan, check):
    try:
        address = ipaddress.ip_address(endpoint)
    except ValueError:
        labels = endpoint.split(".")
        if len(endpoint) > 253 or len(labels) < 2 or any(
            not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
            for label in labels
        ):
            raise ValueError("endpoint must be a literal IP or DNS hostname") from None
    else:
        if address.is_multicast or address.is_unspecified or "%" in endpoint:
            raise ValueError("invalid literal endpoint")
    if not port.isascii() or not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise ValueError("port must be between 1 and 65535")
    if not mtu.isascii() or not mtu.isdecimal() or not 1280 <= int(mtu) <= 1420:
        raise ValueError("MTU must be between 1280 and 1420")
    network = ipaddress.IPv4Network(pool)
    private = [ipaddress.IPv4Network(s) for s in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
    if not any(network.subnet_of(p) for p in private) or not 16 <= network.prefixlen <= 28:
        raise ValueError("choose an RFC1918 IPv4 pool with prefix /16–/28")
    resolver = ipaddress.IPv4Address(dns)
    if not resolver.is_global or resolver.is_multicast:
        raise ValueError("DNS must be a public IPv4 resolver")
    routes = json.loads(call("ip", "-j", "-4", "route", "show", "table", "all"))
    for route in routes:
        dest = route.get("dst")
        if dest not in (None, "default") and network.overlaps(ipaddress.IPv4Network(dest, strict=False)):
            raise ValueError("VPN pool overlaps an existing route: " + dest)
    if not wan:
        wan = json.loads(call("ip", "-j", "-4", "route", "get", str(resolver)))[0].get("dev", "")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", wan) or wan in ("zxwg0", "lo") or not (pathlib.Path("/sys/class/net") / wan).exists():
        raise ValueError("valid IPv4 egress interface required, or supply --wan")
    if int(port) == 18888:
        # TCP management is separate, but this reserve avoids confusing the two services.
        raise ValueError("choose a UDP port other than the management port 18888")
    if call("ss", "-H", "-lun", "sport", "=", ":" + str(int(port))).strip():
        raise ValueError("VPN UDP port is already in use")
    if call("ss", "-H", "-ltn", "sport", "=", ":18888").strip():
        raise ValueError("management TCP port 18888 is already in use")

    config = {
        "firewall.nft": f"""add table inet zxvpn
flush table inet zxvpn
table inet zxvpn {{
    set restricted4 {{
        type ipv4_addr
        flags interval
        elements = {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16,
            172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.168.0.0/16, 198.18.0.0/15,
            198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4, 168.63.129.16 }}
    }}

    chain host_input {{
        type filter hook input priority -10; policy accept;
        iifname "zxwg0" drop
    }}

    chain forward {{
        type filter hook forward priority -10; policy accept;
        iifname "zxwg0" ip daddr @restricted4 drop
        iifname "zxwg0" oifname "{wan}" ip saddr {network} ct state {{ new, established, related }} accept
        iifname "{wan}" oifname "zxwg0" ip daddr {network} ct state {{ established, related }} accept
        iifname "zxwg0" drop
        oifname "zxwg0" drop
    }}

    chain egress {{
        type nat hook postrouting priority srcnat; policy accept;
        iifname "zxwg0" oifname "{wan}" ip saddr {network} masquerade
    }}
}}
""",
        "forward-guard.nft": "add rule inet zxvpn forward meta nfproto ipv4 drop\n",
    }
    if check == "0":
        secret = call("/usr/bin/wg", "genkey").strip()
        public = call("/usr/bin/wg", "pubkey", input=secret + "\n").strip()
        token = secrets.token_hex(32)
        settings = {"endpoint": endpoint, "port": int(port), "pool": str(network), "dns": str(resolver), "mtu": int(mtu), "server_key": public}
        config.update({
            "settings.json": json.dumps(settings) + "\n",
            "store.key": secrets.token_hex(32) + "\n",
            "admin.sha256": hashlib.sha256(token.encode()).hexdigest() + "\n",
            "admin.token": token + "\n",
            "zxwg0.conf": f"[Interface]\nAddress = {network.network_address + 1}/{network.prefixlen}\n"
                          f"MTU = {int(mtu)}\nListenPort = {int(port)}\nPrivateKey = {secret}\n",
        })
    for name, value in config.items():
        (stage / name).write_text(value)
    print(f"WireGuard UDP {port}, IPv4 pool {network}, MTU {mtu}, egress {wan}")


try:
    network_setup(pathlib.Path(sys.argv[1]), *sys.argv[2:])
except (ValueError, IndexError, subprocess.CalledProcessError) as error:
    sys.exit(f"VPN preflight: {error}")
