#!/bin/bash
# A machine leaves the mesh app for the VPN client (an app that runs in the client's network is enough), with the kernel's
# WireGuard in network namespaces. The client has the machine's WireGuard key then, and one key has one end: nothing of the mesh
# app is left, not after a restart either. (With both, the client loses its connection for seconds at a time, every few minutes.)
#
#   tests/netns/on-vm.sh VM tests/netns/leave-mesh.sh        (root, namespaces of its own: see on-vm.sh)
set -euo pipefail
cd "$(dirname "$0")/../.."
T=$(mktemp -d); fails=0; trap 'rm -rf "$T"' EXIT
is() { if [ "$1" = "$2" ]; then echo "ok    $3: ${1:-none}"; else echo "FAIL  $3: ${1:-none}, not ${2:-none}"; fails=$((fails + 1)); fi; }
mkdir -p "$T/n/secrets" "$T/bin" /etc/systemd/network /var/lib/kiwi-mesh
mount -t tmpfs none /etc/systemd/network; mount -t tmpfs none /var/lib/kiwi-mesh
head -c 32 /dev/zero | base64 > "$T/n/secrets/seed"
KEY=$(wg genkey) MASTER=$(wg genkey); MPUB=$(wg pubkey <<<"$MASTER")
printf '[Interface]\nPrivateKey = %s\nAddress = 10.8.0.5/24\n[Peer]\nPublicKey = %s\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\n' "$KEY" "$MPUB" > "$T/n/secrets/m.home.conf"
render() { # DIR MODULES
    printf 'name: m\ndomain: home\nrole: node\ntarget: debian\nmaster_ip: 10.8.0.1\nseed: secrets/seed\nnode:\n  docker_dir: %s/stack\n  modules: [%s]\n' "$T" "$2" > "$T/n/m.yaml"
    if [ "$1" = "$T/mesh" ]; then echo '  mesh: { vpn_ports: [8088/tcp] }' >> "$T/n/m.yaml"; fi
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=lib python3 -m kiwimodules render "$T/n/m.yaml" -o "$1" > "$T/log" 2>&1 || { cat "$T/log"; exit 1; }
}
render "$T/mesh" "mesh, reverse-proxy, vault"; render "$T/client" "mesh, reverse-proxy, vault, onion"
key_in() { sed -n 's/^PrivateKey *= *//p' "$1"; }
is "$([ "$(key_in "$T/client/kn-vpn-client/wg0.conf")" = "$(key_in "$T/mesh/kiwi/mesh/a.conf")" ] && echo yes)" yes "the client has the key the mesh app had"
# a switch with the master, the machine m and the VPN client's container g
for n in net master m g; do ip netns add $n; ip -n $n link set lo up; done
ip -n net link add sw type bridge; ip -n net link set sw up; i=1
for n in master m g; do
    ip link add v$n netns net type veth peer name e0 netns $n; ip -n net link set v$n master sw up
    ip -n $n addr add 192.0.2.$i/24 dev e0; ip -n $n link set e0 up; i=$((i + 1))
done
ip -n master link add wg0 type wireguard
ip netns exec master wg set wg0 listen-port 51820 private-key <(echo "$MASTER") peer "$(wg pubkey <<<"$KEY")" allowed-ips 10.8.0.5/32
ip -n master addr add 10.8.0.1/24 dev wg0; ip -n master link set wg0 up
# systemd-networkd's part: each interface that has files, made when it is not there
cat > "$T/bin/networkctl" <<'N'
#!/bin/bash
v() { sed -n "s/^$1=//p" "$2" | head -n 1; }
for f in /etc/systemd/network/50-*.netdev; do
    [ -f "$f" ] || continue; w=${f%.netdev}.network; i=${f##*/50-}; i=${i%.netdev}; ip link show "$i" >/dev/null 2>&1 && continue
    ip link add "$i" type wireguard; wg set "$i" private-key "$(v PrivateKeyFile "$f")" peer "$(v PublicKey "$f")" endpoint 192.0.2.1:51820 allowed-ips "$(v AllowedIPs "$f")" persistent-keepalive 25
    ip addr add "$(v Address "$w")" dev "$i"; ip link set "$i" up; ip route replace 10.8.0.0/16 dev "$i"
done
N
cat > "$T/bin/firewall-cmd" <<'F'
#!/bin/bash
case $1 in --state) [ ! -e /run/stopped ] || exit 252; exit 0 ;; --get-default-zone) echo public; exit 0 ;; esac
list=/run/runtime
if [ "$1" = --permanent ]; then list=/run/permanent; shift; fi
case $2 in --query-*) test -e "$list" ;; --add-*) echo "$2" > "$list" ;; --remove-*) rm -f "$list" ;; *) exit 2 ;; esac
F
printf '#!/bin/sh\nexit 0\n' > "$T/bin/systemctl"
printf '#!/bin/sh\necho yes\n' > "$T/bin/timedatectl"; chmod 0755 "$T"/bin/*
m() { ip netns exec m env PATH="$T/bin:$PATH" "$@"; }
mkdir -p "$T/stack"; cp -r "$T/mesh/kiwi" "$T/stack/"
m bash "$T/stack/kiwi/vpn-ports.sh"; m bash "$T/stack/kiwi/mesh.sh" > "$T/log" 2>&1 || { cat "$T/log"; exit 1; }
gets() { ip netns exec "$1" ping -c "${2:-3}" -i 0.2 -W 1 10.8.0.1 2>/dev/null | sed -n 's/.* \([0-9]*\)% packet loss.*/\1/p'; }
is "$(gets m)" 0 "the mesh app: % of the pings lost"
# the apply that has no mesh app any more: what each unit does at its stop, and what it says goes for good (kiwi-stack)
for u in "$T"/mesh/host-units/kn-mesh.service "$T"/mesh/host-units/kn-mesh-watch.service "$T"/mesh/host-units/kn-vpn-firewalld.service; do
    is "$(ls "$T/client/host-units/${u##*/}" 2>/dev/null)" "" "with onion in the list, ${u##*/}"
    while read -r c; do m bash -c "$c" </dev/null >/dev/null 2>&1 || true; done < <(sed -n 's/^ExecStop\(Post\)\{0,1\}=-\{0,1\}//p; s/^Gone=//p' "$u")
done
# kn-vpn-ports belongs to the client now. Its first try finds firewalld stopped, the next one closes the last port.
test -s "$T/client/host-units/kn-vpn-ports.service"
touch /run/stopped; m bash "$T/client/kiwi/vpn-ports.sh"
is "$([ -s /run/permanent ] && echo yes)" yes "the permanent rule waits for firewalld"
rm /run/stopped; cp /run/permanent /run/runtime; m bash "$T/client/kiwi/vpn-ports.sh"
is "$(cat /run/runtime /run/permanent 2>/dev/null || true)" "" "the VPN client closed the mesh app's last port"
left() { ip -n m -o link show type wireguard | awk -F': ' '{print $2}'; m nft list tables; find /etc/systemd/network -name '*kiwi-mesh*'; ls /var/lib/kiwi-mesh/vpn-ports.nft 2>/dev/null || true; m ip rule | grep -E '^15[12]:' || true; }
is "$(left)" "" "left of the mesh app"
m networkctl reload; is "$(left)" "" "left after a restart of the machine"
ip -n g link add wg0 type wireguard; ip netns exec g wg set wg0 private-key <(echo "$KEY") peer "$MPUB" endpoint 192.0.2.1:51820 allowed-ips 0.0.0.0/0 persistent-keepalive 25
ip -n g addr add 10.8.0.5/24 dev wg0; ip -n g link set wg0 up
is "$(gets g 25)" 0 "the VPN client: % of the pings lost"
[ $fails = 0 ]
