#!/bin/bash
# The ports a machine with the mesh app opens on the VPN, loaded by its real unit (kn-vpn-ports.service) under SELinux: what
# systemd starts runs in another domain than a shell over ssh, and nft may read less there. Each start has a network of its own.
#
#   tests/netns/vpn-ports-unit.sh VM        (VM: root@ADDRESS with SELinux enforcing, as for on-vm.sh; not through on-vm.sh)
set -euo pipefail
cd "$(dirname "$0")/../.."
if [ "${1:-}" != here ]; then
    [ $# = 1 ] || { sed -n '2,5p' "$0"; exit 2; }
    read -ra ssh <<<"${NETNS_SSH:-ssh -o BatchMode=yes}"
    tar --exclude=./.git --exclude=__pycache__ -cz . | "${ssh[@]}" "$1" 'd=$(mktemp -d /var/tmp/netns.XXXXXX) || exit 1; trap "rm -rf \"$d\"" EXIT
        tar -xz --no-same-owner -C "$d" && bash "$d/tests/netns/vpn-ports-unit.sh" here < /dev/null'
    exit
fi
[ "$(getenforce)" = Enforcing ] || { echo "SELinux is not enforcing here: this drill would show nothing" >&2; exit 2; }
D=$(mktemp -d /var/lib/kiwi-drill-ports.XXXXXX) U=kiwi-drill-ports.service fails=0
trap 'set +e; systemctl stop $U 2>/dev/null; systemctl reset-failed $U 2>/dev/null; rm -rf /run/systemd/system/$U /run/systemd/system/$U.d "$D"; systemctl daemon-reload' EXIT
mkdir -p "$D/n/secrets" "$D/last" "$D/stack" /run/systemd/system/$U.d
head -c 32 /dev/zero | base64 > "$D/n/secrets/seed"
printf '[Interface]\nPrivateKey = %s\nAddress = 10.8.0.5/24\n[Peer]\nPublicKey = %s\nEndpoint = 192.0.2.1:51820\n' "$(wg genkey)" "$(wg genkey | wg pubkey)" > "$D/n/secrets/m.home.conf"
printf 'name: m\ndomain: home\nrole: node\ntarget: fedora\nmaster_ip: 10.8.0.1\nseed: secrets/seed\nnode:\n  docker_dir: %s/stack\n  modules: [mesh, reverse-proxy, vault]\n' "$D" > "$D/n/m.yaml"
echo '  mesh: { vpn_ports: [8088/tcp] }' >> "$D/n/m.yaml"
# Keep even a slow firewalld out of the way of the early unit. Never ask the VM's own daemon.
printf '#!/bin/sh\necho called >> %s/calls\nsleep 30\n' "$D" > "$D/firewall-cmd"
chmod 755 "$D/firewall-cmd"
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=lib python3 -m kiwimodules render "$D/n/m.yaml" -o "$D/out" > "$D/log" 2>&1 || { cat "$D/log"; exit 1; }
cp -r "$D/out/kiwi" "$D/stack/"; restorecon -R "$D"
cp "$D/out/host-units/kn-vpn-ports.service" /run/systemd/system/$U
starts() { # WORDS RESULT PORT:open|closed... [-- LINE-FOR-THE-UNIT...]
    local what=$1 want=$2 got p rows=(); shift 2
    while [ $# -gt 0 ] && [ "$1" != -- ]; do rows+=("$1"); shift; done
    [ $# = 0 ] || shift
    printf '%s\n' '[Service]' PrivateNetwork=yes "Environment=PATH=$D:/usr/sbin:/usr/bin" "BindPaths=$D/last:/var/lib/kiwi-mesh" "ExecStopPost=/bin/bash -c 'id -Z > $D/domain; nft list table inet kiwi_vpn_ports 2>/dev/null | cat > $D/table'" "$@" > /run/systemd/system/$U.d/drill.conf
    systemctl daemon-reload; rm -f "$D/table"; got=0
    systemctl start $U 2>/dev/null || got=failed
    systemctl stop $U; systemctl reset-failed $U 2>/dev/null || true
    if [ "$got" = "$want" ]; then echo "ok    $what: $got"; else echo "FAIL  $what: $got, not $want"; journalctl -u $U -n 5 -o cat --no-pager; fails=$((fails + 1)); fi
    for p in "${rows[@]}"; do
        got=closed; if grep -E 'dport' "$D/table" | grep -qE "[{ ]${p%:*}[, ]"; then got=open; fi
        if [ -s "$D/table" ] && [ "$got" = "${p#*:}" ]; then echo "ok    $what: ${p%:*} $got"; else echo "FAIL  $what: ${p%:*} $got, table: $(wc -l < "$D/table") lines"; fails=$((fails + 1)); fi
    done
}
starts "a first load without waiting for firewalld" 0 22:open 443:open 8088:open 8099:closed -- TimeoutStartSec=3
if [ -e "$D/calls" ] || systemctl show "$U" -p After --value | grep -qw firewalld.service; then echo "FAIL  the early unit waits for firewalld"; fails=$((fails + 1)); fi
echo "      as $(cut -d: -f3 "$D/domain")"
mv "$D/stack/kiwi" "$D/away"
starts "at boot, the stack's folder not there yet" 0 22:open 443:open
mv "$D/away" "$D/stack/kiwi"
starts "nothing can be written" 0 22:open 443:open -- "ReadOnlyPaths=/tmp /run /var/tmp /etc"
sed -i '0,/established,related accept/s//established,related accpt/' "$D/stack/kiwi/vpn-ports.sh"
starts "rules that do not load, good ones before" failed 22:open 443:open
rm -f "$D"/last/*
starts "rules that do not load, none before" failed 22:open 443:closed
[ $fails = 0 ]
