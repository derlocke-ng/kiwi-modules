#!/bin/bash
# A device in several VPN groups and one in none, with the kernel's WireGuard and iptables in network namespaces. The master runs the
# start.sh, run.sh and groups.rules this repository renders. As root on a VM, or in the VPN server's image with python3, jinja2 and PyYAML:
#
#   tests/netns/on-vm.sh VM tests/netns/device-groups.sh
#
# m is the master (203.0.113.1), c the control node, x a machine, adm an admin's device. One has the group guests alone (x's port 8000).
# two is in the range of guests, and in staff (x whole, its port 22 blocked by another group: blocked wins). up is in that range too and in
# devices, so an admin; down has an address of devices and is in guests only. new is in no group; old is from before, outside every group.
set -u
[ "$(id -u)" = 0 ] && [ -z "$(ip -o link show | grep -v -e ': lo:' -e '@NONE:')" ] || { sed -n '2,11p' "$0"; exit 2; }
SRC=$(cd "$(dirname "$0")/../.." && pwd)
W=$(mktemp -d /tmp/device-groups.XXXXXX); bad=0
is() { if [ "$1" = "$2" ]; then echo "ok    $3: $1"; else echo "FAIL  $3: $1 (expected $2)"; bad=1; fi; }
at() { local n=$1; shift; nsenter --net="/run/netns/$n" "$@"; }
mkdir -p /run/netns; ip link set lo up; ip link add inet type bridge; ip link set inet up
declare -A K P VPN=([c]=10.8.0.25 [x]=10.8.0.5 [adm]=10.8.3.7 [one]=10.8.1.8 [two]=10.8.1.9 [up]=10.8.1.10 [down]=10.8.3.9 [new]=10.8.239.7 [old]=10.8.0.60)
all="c x adm one two up down new old"; i=1
for n in m $all; do
    ip netns add $n; at $n ip link set lo up; ip link add to-$n type veth peer name eth0 netns $n; ip link set to-$n master inet up
    at $n ip link set eth0 up; at $n ip addr add 203.0.113.$i/24 dev eth0; i=$((i + 1)); K[$n]=$(wg genkey); P[$n]=$(wg pubkey <<<"${K[$n]}")
done
at m sysctl -qw net.ipv4.ip_forward=1
mkdir -p "$W/secrets/wg-easy"; head -c 32 /dev/urandom | base64 > "$W/secrets/seed"
{ printf '[Interface]\nPrivateKey = %s\nAddress = 10.8.0.1/24\nListenPort = 51820\nPostUp = bash /etc/wireguard/start.sh\nPostDown = true\n' "${K[m]}"
  for n in $all; do printf '\n# %s (id-%s)\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n' "$n" "$n" "${P[$n]}" "${VPN[$n]}"; done; } > "$W/secrets/wg-easy/gate.conf"
render() {      # MEMBERS OUT
    cat > "$W/m.yaml" <<Y
name: gate
domain: home
role: master
seed: secrets/seed
dns_records: [[10.8.0.1, gate.home], [10.8.0.25, c.home], [10.8.0.25, control.c.home], [10.8.0.5, x.home]]
master:
  modules: [vpn-server, dns, reverse-proxy]
  dns: { network_mode: vpn-server }
  reverse-proxy: { network_mode: vpn-server }
  docker_dir: $2
  mesh_subnet: 10.8.0.0/16
  vpn-server:
    wg_host: 203.0.113.1
    groups:
      guests: { subnet: 10.8.1.0/24, reach: ["x:8000"], peers: false, internet: false }
      staff: { subnet: 10.8.2.0/24, reach: [x], peers: false }
      careful: { subnet: 10.8.4.0/24, reach: [], peers: false, block: ["x:22"] }
      devices: { subnet: 10.8.3.0/24, reach: [all], admin: true }
    no_group_subnet: 10.8.239.0/24
    member_of: { $1 }
    device_ips: { two: 10.8.1.9, up: 10.8.1.10, down: 10.8.3.9 }
Y
    ( cd "$W" && PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$SRC/lib" KIWI_MODULES_HOME="$SRC/modules" python3 -m kiwimodules render m.yaml -o "$2" >/dev/null ) \
        || { echo "FAIL  the VPN server did not render"; exit 1; }
}
rest="up: [guests, devices], down: [guests]"
render "two: [guests, staff, careful], $rest" "$W/out"; C=$W/out/km-vpn-server; cp -r "$C" "$W/good"
render "two: [guests, careful], $rest" "$W/out2"; L=$W/out2/km-vpn-server
at m unshare -m --propagation private bash -c 'mkdir -p /etc/wireguard; mount --bind "$1" /etc/wireguard; mount -t tmpfs none /run; mount -t tmpfs none /dev/shm
    echo $$ > "$2/pid"; exec sleep 100000' _ "$C" "$W" & sleep 1
in_m() { nsenter --target "$(cat "$W/pid")" --mount --net "$@"; }
if command -v kiwi-iptables >/dev/null; then in_m kiwi-iptables; fi
for n in $all; do
    at $n ip link add wg0 type wireguard; at $n wg set wg0 private-key <(echo "${K[$n]}") peer "${P[m]}" endpoint 203.0.113.1:51820 allowed-ips 10.8.0.0/16 persistent-keepalive 1
    at $n ip addr add ${VPN[$n]}/32 dev wg0; at $n ip link set wg0 up mtu 1380; at $n ip route add 10.8.0.0/16 dev wg0
done
for w in "c 443" "x 22" "x 8000" "x 9000" "m 53"; do set -- $w; at $1 python3 -c 'import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", int(sys.argv[1]))); s.listen(500)
while True: s.accept()[0].close()' "$2" & done
reach() { at $1 python3 -c 'import socket, sys
try: socket.create_connection((sys.argv[1], int(sys.argv[2])), 1).close(); print("yes")
except OSError: print("no")' "$2" "$3"; }
has() {         # DEVICE: x's ports 8000, 9000 and 22, the control node, the names
    echo "$(reach $1 10.8.0.5 8000) $(reach $1 10.8.0.5 9000) $(reach $1 10.8.0.5 22) $(reach $1 10.8.0.25 443) $(reach $1 10.8.0.1 53)"; }
word() { in_m cat /run/kiwi-firewall 2>/dev/null | cut -d' ' -f 1,3-; }
put_in() { local f; for f in groups.rules groups.spare groups.minimum; do cp "$1/$f" "$C/$f.new"; mv "$C/$f.new" "$C/$f"; done; }
everybody() {   # WORDS TWO
    is "$(has one)" "yes no no no yes" "$1: in guests alone"
    is "$(has two)" "$2" "$1: in guests and more, x's port 22 blocked by one"
    is "$(has up)" "yes yes yes yes yes" "$1: in guests and devices"
    is "$(has down)" "yes no no no yes" "$1: an address of devices, in guests only"
    is "$(has new)" "no no no no yes" "$1: new, in no group"
    is "$(has old)" "yes yes yes yes yes" "$1: from before, in no group"; }
echo "== the rules"
in_m wg-quick up /etc/wireguard/wg0.conf > "$W/up.log" 2>&1
for _ in $(seq 60); do [ "$(in_m wg show wg0 latest-handshakes | awk '$2 > 0' | wc -l)" -lt 9 ] || break; sleep 0.3; done
is "$(word)" open "how it stands"; everybody "open" "yes yes no no yes"
echo "== staff is taken away from two: other rules, and the same start.sh"
is "$(sed "s|$W/out2|$W/out|g" "$L/start.sh" | cmp -s - "$C/start.sh"; echo $?)" 0 "start.sh differs"
put_in "$L"; sleep 7; is "$(word)" open "7 s later"; everybody "without staff" "yes no no no yes"
echo "== the kernel refuses a rule of two's own entry: it is closed, and never has what its range has"
put_in "$W/good"
for f in groups.rules groups.spare; do
    awk '{print} /^-A KIWI_GROUPS_FWD -s 10.8.1.9\/32 / && !n++ {print "-A KIWI_GROUPS_FWD -s 10.8.1.9/32 -m cgroup --path no-such/group -j DROP"}' "$C/$f" > "$W/f"; cp "$W/f" "$C/$f"
    sum=$(awk '$1 == "-A" && $3 == "-s" && $4 == "10.8.1.9/32"' "$C/$f" | sha256sum); sed -i "s|^# sum 10.8.1.9/32 .*|# sum 10.8.1.9/32 ${sum%% *}|" "$C/$f"
done
# A retry can be publishing its status just as we look.
for _ in $(seq 50); do status=$(word); [ "$status" = "open groups=device.two" ] && break; sleep 0.2; done
is "$status" "open groups=device.two" "how it stands"; everybody "two refused" "no no no no yes"
echo "== no good file at all: the names for everyone; the control node and SSH for those who are admins"
for f in groups.rules groups.spare groups.minimum; do : > "$C/$f"; done
in_m bash /etc/wireguard/start.sh > "$W/start.log" 2>&1; is "$(word)" "open groups=all" "how it stands"
is "$(has one) / $(has two) / $(has new)" "no no no no yes / no no no no yes / no no no no yes" "a guest, two, new"
is "$(has adm)" "no no yes yes yes" "an admin"; is "$(has up)" "no no yes yes yes" "in guests and devices"; is "$(has down)" "no no no no yes" "an address of devices, in guests only"
echo "== a good file again"
put_in "$W/good"; sleep 7; is "$(word)" open "7 s later"; everybody "at the end" "yes yes no no yes"
echo "== closed with valid rules, before the next start"
in_m bash /etc/wireguard/start.sh closed
is "$(has up)" "no no yes yes yes" "an admin inside guests"
is "$(has down)" "no no no no yes" "a guest inside devices"
kill $(jobs -p) 2>/dev/null
[ $bad = 0 ] && echo "PASSED" || { echo "FAILED"; tail -n 5 "$W"/*.log; }
exit $bad
