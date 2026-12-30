#!/bin/bash
# Two linked networks, one's range inside the other's, the wider one seen here under another range (translated): who on the VPN
# reaches which, proven with the kernel's WireGuard and iptables in network namespaces. The master runs the start.sh and
# groups.rules this repository renders for it as wg0's PostUp. As root on a VM:
#
#   tests/netns/on-vm.sh VM tests/netns/nested-links.sh
#
# Devices on the VPN: all (10.8.3.9, its group reaches everything), narrow (10.8.6.9: the linked network narrow), wide
# (10.8.7.9: the linked network wide), kids (10.8.9.9: the machine 10.8.0.5 here and nothing else), quiet
# (10.8.10.9: everything, its Internet off), shut (10.8.11.9: the same, wide blocked). A stand-in for a machine in
# each linked network answers with that network's name on port 443, so an answer says who was reached.
set -u
[ "$(id -u)" = 0 ] && [ -z "$(ip -o link show | grep -v -e ': lo:' -e '@NONE:')" ] || { sed -n '2,11p' "$0"; exit 2; }
SRC=$(cd "$(dirname "$0")/../.." && pwd)
W=$(mktemp -d /tmp/nested-links.XXXXXX)
bad=0
at() { local n=$1; shift; nsenter --net="/run/netns/$n" "$@"; }
declare -A PUB=([m]=203.0.113.1 [W]=203.0.113.21 [N]=203.0.113.22 [all]=203.0.113.3 [narrow]=203.0.113.6 [wide]=203.0.113.7 [kids]=203.0.113.9 [quiet]=203.0.113.10 [shut]=203.0.113.11 [net]=203.0.113.50)
declare -A VPN=([all]=10.8.3.9 [narrow]=10.8.6.9 [wide]=10.8.7.9 [kids]=10.8.9.9 [quiet]=10.8.10.9 [shut]=10.8.11.9) K P
ip link add inet type bridge; ip link set inet up
t() {       # WHO ADDRESS wide|narrow|- WORDS: which linked network answers WHO there
    local got; got=$(at "$1" timeout 2 bash -c "exec 3<>/dev/tcp/$2/443; cat <&3" 2>/dev/null); got=${got:--}
    if [ "$got" = "$3" ]; then echo "ok    $1 to $4: $got"; else echo "FAIL  $1 to $4: $got (expected $3)"; bad=1; fi; }
network() { # NAME WIDE-MESH WIDE-SEEN WIDE-MACHINE NARROW-MESH NARROW-SEEN|- NARROW-MACHINE
    local n d=$W/$1 seen endpoint=203.0.113.22 dial
    if [ "$1" = one ]; then endpoint=narrow.example.org; fi
    for n in "${!PUB[@]}"; do
        ip netns add $n; at $n ip link set lo up; ip link add v$n type veth peer name eth0 netns $n; ip link set v$n master inet up
        at $n ip link set eth0 up; at $n ip addr add ${PUB[$n]}/24 dev eth0; K[$n]=$(wg genkey); P[$n]=$(wg pubkey <<<"${K[$n]}")
    done
    at m sysctl -qw net.ipv4.ip_forward=1; at m ip route add default via 203.0.113.254      # (a master has one: the loose reverse-path check wants a route)
    mkdir -p "$d/secrets/wg-easy"; head -c 32 /dev/urandom | base64 > "$d/secrets/seed"
    { printf '[Interface]\nPrivateKey = %s\nAddress = 10.8.0.1/24\nListenPort = 51820\nPostUp = sh /etc/wireguard/start.sh\nPostDown = true\n' "${K[m]}"
      for n in "${!VPN[@]}"; do printf '\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n' "${P[$n]}" "${VPN[$n]}"; done; } > "$d/secrets/wg-easy/gate.conf"
    seen=; [ "$6" = - ] || seen=", seen_as: { mesh: $6, domain: narrow.home, dns: ${6%.*}.1, link: 10.8.255.253 }"
    cat > "$d/m.yaml" <<Y
name: gate
domain: home
role: master
seed: secrets/seed
dns_records: [[10.8.0.1, gate.home], [10.8.0.5, x.home]]
master:
  modules: [vpn-server, dns]
  dns: { network_mode: vpn-server }
  docker_dir: $d/out
  mesh_subnet: 10.8.0.0/16
  vpn-server:
    wg_host: 203.0.113.1
    federation:
      narrow: { endpoint: $endpoint, public_key: "${P[N]}", mesh: $5, domain: narrow, dns: ${5%.*}.1$seen }
      wide: { endpoint: 203.0.113.21, public_key: "${P[W]}", mesh: $2, domain: wide, dns: ${2%.*}.1, seen_as: { mesh: $3, domain: wide.home, dns: ${3%.*}.1, link: 10.8.255.254 } }
    groups:
      all: { subnet: 10.8.3.0/24, reach: [all] }
      narrow: { subnet: 10.8.6.0/24, reach: [narrow] }
      wide: { subnet: 10.8.7.0/24, reach: [wide] }
      kids: { subnet: 10.8.9.0/24, reach: [x] }
      quiet: { subnet: 10.8.10.0/24, reach: [all], internet: false }
      shut: { subnet: 10.8.11.0/24, reach: [all], internet: false, block: [wide] }
Y
    ( cd "$d" && PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$SRC/lib" KIWI_MODULES_HOME="$SRC/modules" python3 -m kiwimodules render m.yaml -o out >/dev/null ) \
        || { echo "FAIL  $1: the VPN server did not render"; exit 1; }
    echo "203.0.113.99 narrow.example.org" > "$d/hosts"
    at m unshare -m --propagation private bash -c 'mkdir -p /etc/wireguard; mount --bind "$1" /etc/wireguard; mount -t tmpfs none /run
        mount --bind "$2" /etc/hosts && wg-quick up /etc/wireguard/wg0.conf' _ "$d/out/km-vpn-server" "$d/hosts" > "$d/up.log" 2>&1 || { echo "FAIL  $1: wg0 did not come up: $(tail -n 3 "$d/up.log")"; exit 1; }
    for n in "${!VPN[@]}"; do
        at $n ip link add wg0 type wireguard; at $n wg set wg0 private-key <(echo "${K[$n]}") peer "${P[m]}" endpoint 203.0.113.1:51820 allowed-ips 0.0.0.0/0 persistent-keepalive 5
        at $n ip addr add ${VPN[$n]}/32 dev wg0; at $n ip link set wg0 up mtu 1380; at $n ip route add 10.0.0.0/8 dev wg0; at $n ip route add 198.51.100.0/24 dev wg0
    done
    for n in "W $4 wide" "N $7 narrow"; do      # a linked network's master, with a machine's address on it
        set -- "$1" $n
        dial=(endpoint 203.0.113.1:51822)
        if [ "$1:$2" = one:N ]; then dial=(); fi     # the master has to find narrow by name
        at $2 ip link add wg0 type wireguard; at $2 wg set wg0 listen-port 51822 private-key <(echo "${K[$2]}") \
            peer "$(wg pubkey < "$d/out/km-vpn-server/wg-fed.key")" "${dial[@]}" allowed-ips 0.0.0.0/0 persistent-keepalive 5
        at $2 ip addr add $3/32 dev lo; at $2 ip link set wg0 up mtu 1380; at $2 ip route add 10.0.0.0/8 dev wg0
        at $2 python3 -c 'import socket, sys
s = socket.create_server(("0.0.0.0", 443))
while True:
    c, _ = s.accept(); c.sendall(sys.argv[1].encode()); c.close()' $4 &
    done
    at net ip addr add 198.51.100.7/32 dev lo           # the Internet, behind the master
    at m ip route replace default via ${PUB[net]}
    at net python3 -c 'import socket
s = socket.create_server(("0.0.0.0", 443))
while True:
    c, _ = s.accept(); c.sendall(b"net"); c.close()' &
    sleep 3
}
# quiet has everything without the Internet, so also both links; shut blocks one of them
alone() { t quiet "$1" wide "wide's machine, its Internet off"; t quiet "$2" narrow "narrow's machine, its Internet off"; t shut "$1" - "wide's machine, blocked"
    t shut "$2" narrow "narrow's machine"; t all 198.51.100.7 net "the Internet"; t quiet 198.51.100.7 - "the Internet"; t shut 198.51.100.7 - "the Internet"; }
# (start.sh's watches go on in the master's namespace: its links go by name)
gone() { kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; local n; for n in "${!PUB[@]}"; do ip link del v$n; ip netns del $n; done; }

echo "== ranges that are not ours; narrow under its own"
network one 10.20.0.0/16 10.201.0.0/16 10.20.0.7 10.20.5.0/24 - 10.20.5.7
if ! at m wg show wg-fed endpoints | grep -F "${P[N]}" | grep -qF 203.0.113.99:51822; then echo "FAIL  the first lookup did not set the old address"; bad=1; fi
t all 10.201.0.7 wide "wide while narrow has an old address"
t all 10.20.5.7 - "narrow before the name is right"
echo "203.0.113.22 narrow.example.org" > "$W/one/hosts"
for _ in {1..75}; do
    at m wg show wg-fed latest-handshakes | awk -v key="${P[N]}" '$1 == key && $2 {ok=1} END {exit !ok}' && break
    sleep 1
done
t all 10.201.0.7 wide "wide's machine"; t all 10.20.5.7 narrow "narrow's machine"
t narrow 10.20.5.7 narrow "narrow's machine"; t narrow 10.201.0.7 - "wide's machine"
t wide 10.201.0.7 wide "wide's machine"; t wide 10.20.5.7 - "narrow's machine"
t kids 10.201.0.7 - "wide's machine"; t kids 10.20.5.7 - "narrow's machine"; alone 10.201.0.7 10.20.5.7; gone
echo "== the same, narrow translated too"
network two 10.20.0.0/16 10.201.0.0/16 10.20.0.7 10.20.5.0/24 10.202.5.0/24 10.20.5.7
t all 10.201.0.7 wide "wide's machine"; t all 10.202.5.7 narrow "narrow's machine"
t narrow 10.202.5.7 narrow "narrow's machine"; t narrow 10.201.0.7 - "wide's machine"
t wide 10.201.0.7 wide "wide's machine"; t wide 10.202.5.7 - "narrow's machine"
t kids 10.201.0.7 - "wide's machine"; t kids 10.202.5.7 - "narrow's machine"; alone 10.201.0.7 10.202.5.7; gone
echo "== both ranges are ours as well: wide has a machine at the address that kids reaches here"
network three 10.8.0.0/16 10.201.0.0/16 10.8.0.5 10.8.40.0/24 10.202.40.0/24 10.8.40.7
t all 10.201.0.5 wide "wide's machine"; t all 10.202.40.7 narrow "narrow's machine"
t narrow 10.202.40.7 narrow "narrow's machine"; t narrow 10.201.0.5 - "wide's machine"
t kids 10.201.0.5 - "wide's machine at the address of ours"; t kids 10.202.40.7 - "narrow's machine"; alone 10.201.0.5 10.202.40.7; gone
[ $bad = 0 ] && echo "PASSED" || echo "FAILED"
exit $bad
