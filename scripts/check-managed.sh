#!/usr/bin/env bash
# Validate unit wiring without installing services or modifying the host.
set -euo pipefail
units="$(cd "$(dirname "$0")"/../deploy/systemd && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
for unit in "$units"/denyxd*; do
    # The installed paths need not exist on a developer machine.
    sed -E 's#^ExecStart=/usr/local/bin/denyx(-mcp)? #ExecStart=/bin/true #' "$unit" >"$tmp/${unit##*/}"
done
grep -qx 'ExecStart=/usr/local/bin/denyx-mcp --managed' "$units/denyxd@.service"
grep -qx 'SocketMode=0660' "$units/denyxd.socket"
grep -qx 'Accept=yes' "$units/denyxd.socket"
for unit in "$units"/*.service; do
    grep -qx 'User=denyxd' "$unit"
    grep -qx 'NoNewPrivileges=yes' "$unit"
done
systemd-analyze verify "$tmp"/denyxd*
