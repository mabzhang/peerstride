#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID == 0 && -f /etc/zxvpn/admin.sha256 ]] || { echo "Run as root on an installed host." >&2; exit 1; }
exec 9>/run/lock/zxvpn-install.lock
flock -n 9
token=$(python3 - <<'PY'
import hashlib
import os
import secrets
import tempfile

token = secrets.token_hex(32)
with tempfile.NamedTemporaryFile(mode="w", dir="/etc/zxvpn", delete=False) as f:
    f.write(hashlib.sha256(token.encode()).hexdigest() + "\n")
    f.flush()
    os.fsync(f.fileno())
os.replace(f.name, "/etc/zxvpn/admin.sha256")
fd = os.open("/etc/zxvpn", os.O_DIRECTORY)
try:
    os.fsync(fd)
finally:
    os.close(fd)
print(token)
PY
)
systemctl restart zxvpn-panel.service
printf 'New admin token (shown once): %s\n' "$token"
