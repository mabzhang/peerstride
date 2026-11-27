#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

usage() {
    echo "Usage: sudo ./install.sh [--check] --endpoint HOST [--port 51820] [--wan IFACE] [--pool 10.73.88.0/24] [--dns 1.1.1.1] [--mtu 1420]"
}
endpoint= wan= port=51820 pool=10.73.88.0/24 dns=1.1.1.1 mtu=1420 check=0
while (($#)); do
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --check) check=1; shift ;;
        --endpoint|--port|--wan|--pool|--dns|--mtu)
            if (($# < 2)); then usage >&2; exit 2; fi
            name=${1#--}
            printf -v "$name" '%s' "$2"
            shift 2 ;;
        *) usage >&2; exit 2 ;;
    esac
done
[[ $EUID == 0 && -n "$endpoint" ]] || { usage >&2; exit 2; }
[[ $(uname -s) == Linux && -d /run/systemd/system ]] || { echo "Requires Linux with systemd." >&2; exit 1; }
root=$(cd -- "$(dirname -- "$0")" && pwd -P)
case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) echo "CPU architecture is unsupported by this package." >&2; exit 1 ;;
esac
binary="$root/bin/zxvpn-linux-$arch"
[[ -x "$binary" ]] || { echo "Missing release binary for $arch." >&2; exit 1; }
for program in ip ss wg wg-quick nft python3 sysctl flock systemctl useradd groupadd runuser; do
    command -v "$program" >/dev/null || { echo "Missing dependency: $program" >&2; exit 1; }
done
if (( ! check )); then
    exec 9>/run/lock/zxvpn-install.lock
    flock -n 9 || { echo "Another VPN installation is active." >&2; exit 1; }
fi

units=(zxvpn-firewall.service wg-quick@zxwg0.service zxvpn-device.service zxvpn-panel.service)
etc=/etc/zxvpn
lib=/usr/local/lib/zxvpn
unitsdir=/etc/systemd/system
drop="$unitsdir/wg-quick@zxwg0.service.d"
wgconf=/etc/wireguard/zxwg0.conf
for dest in "$etc" "$lib" "$drop" "$wgconf" /var/lib/zxvpn /run/zxvpn /run/zxvpn-firewall; do
    [[ ! -e "$dest" && ! -L "$dest" ]] || { echo "Existing path $dest. Installation aborted." >&2; exit 1; }
done
for service in "${units[@]}"; do
    fragment=$(systemctl show "$service" --property=FragmentPath --value)
    if [[ "$service" != wg-quick@zxwg0.service && -n "$fragment" ]] || systemctl is-active --quiet "$service"; then
        echo "Existing service $service. Installation aborted." >&2; exit 1
    fi
done
if getent group zxvpn >/dev/null || getent passwd zxvpn-device >/dev/null || getent passwd zxvpn-panel >/dev/null ||
    ip link show dev zxwg0 >/dev/null 2>&1 || nft list table inet zxvpn >/dev/null 2>&1; then
    echo "Existing group, account, interface or firewall table. Installation aborted." >&2
    exit 1
fi

stage=$(mktemp -d)
new_group=0 new_device=0 new_panel=0 committed=0 installed=0
cleanup() {
    result=$?
    set +e
    if (( ! committed && installed )); then
        systemctl stop zxvpn-panel.service zxvpn-device.service wg-quick@zxwg0.service zxvpn-firewall.service >/dev/null 2>&1
        systemctl disable "${units[@]}" >/dev/null 2>&1
        rm -f -- "$unitsdir/zxvpn-panel.service" "$unitsdir/zxvpn-device.service" "$unitsdir/zxvpn-firewall.service" "$wgconf"
        rm -rf -- "$etc" "$lib" "$drop" /var/lib/zxvpn
        systemctl daemon-reload
    fi
    if (( ! committed )); then
        if (( new_panel )); then userdel zxvpn-panel; fi
        if (( new_device )); then userdel zxvpn-device; fi
        if (( new_group )); then groupdel zxvpn; fi
    fi
    rm -rf -- "$stage"
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

python3 "$root/deploy/prepare.py" "$stage" "$endpoint" "$port" "$pool" "$dns" "$mtu" "$wan" "$check"
cat "$stage/firewall.nft" "$stage/forward-guard.nft" | nft -c -f -
if (( check )); then
    echo "Preflight passed. No VPN settings, credentials or services installed."
    exit 0
fi
groupadd --system zxvpn
new_group=1
useradd --system --no-create-home --gid zxvpn --shell /usr/sbin/nologin zxvpn-device
new_device=1
useradd --system --no-create-home --gid zxvpn --shell /usr/sbin/nologin zxvpn-panel
new_panel=1
installed=1
install -d -m 0755 "$etc" "$lib" "$drop"
[[ -d /etc/wireguard ]] || install -d -m 0700 /etc/wireguard
install -m 0644 "$stage/settings.json" "$etc/"
install -m 0600 "$stage/store.key" "$stage/admin.sha256" "$stage/firewall.nft" "$stage/forward-guard.nft" "$etc/"
install -m 0600 "$stage/zxwg0.conf" "$wgconf"
install -m 0755 "$binary" "$lib/zxvpn"
install -m 0755 "$root/deploy/firewall" "$lib/"
install -m 0755 "$root/reset-admin.sh" "$lib/reset-admin"
install -m 0644 "$root/deploy/"zxvpn-{firewall,device,panel}.service "$unitsdir/"
install -m 0644 "$root/deploy/wg-order.conf" "$drop/10-zxvpn-firewall.conf"
systemctl daemon-reload
systemctl enable --now "${units[@]}"
for service in "${units[@]}"; do systemctl is-active --quiet "$service"; done
ready=0
for ((attempt=0; attempt<12; attempt++)); do
    if runuser -u zxvpn-panel -- python3 - <<'PY'
import json
import socket
import http.client

with socket.socket(socket.AF_UNIX) as s:
    s.settimeout(1)
    s.connect("/run/zxvpn/worker.sock")
    s.sendall(b"GET /api/overview HTTP/1.0\r\nHost: worker\r\n\r\n")
    r = http.client.HTTPResponse(s)
    r.begin()
    assert r.status == 200
    assert json.load(r)["status"] == "ready"
s = http.client.HTTPConnection("127.0.0.1", 18888, timeout=1)
try:
    s.request("GET", "/api/session")
    assert s.getresponse().status == 200
finally:
    s.close()
PY
    then ready=1; break; fi
    sleep 1
done
(( ready == 1 )) || { echo "Device service or panel readiness check failed." >&2; exit 1; }
committed=1
printf '\nManagement URL via SSH: http://127.0.0.1:18888\n'
printf 'Admin token (shown once): '
cat "$stage/admin.token"
