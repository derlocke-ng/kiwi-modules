#!/bin/bash
# A machine with the mesh app between its LAN and the VPN, in network namespaces: who gets into the VPN through it, and who
# reaches it at its VPN address (modules/mesh/vpn-ports.sh.j2).
#
#   tests/netns/on-vm.sh VM tests/netns/vpn-lan.sh        (root, namespaces of its own: see on-vm.sh)
set -euo pipefail
cd "$(dirname "$0")/../.."
T=$(mktemp -d); fails=0
ok() { echo "ok    $*"; }
bad() { echo "FAIL  $*"; fails=$((fails + 1)); }
mkdir -p "$T/n/secrets" "$T/sys"; head -c 32 /dev/zero | base64 > "$T/n/secrets/seed"
printf '[Interface]\nPrivateKey = %s\nAddress = 10.8.0.5/24\n[Peer]\nPublicKey = %s\nEndpoint = 192.0.2.1:51820\n' "$(wg genkey)" "$(wg genkey | wg pubkey)" > "$T/n/secrets/m.home.conf"
render() { # DIR MODULES
    cat > "$T/n/m.yaml" <<Y
name: m
domain: home
role: node
target: debian
admin: { ssh_port: 2222 }
master_ip: 10.8.0.1
seed: secrets/seed
node:
  modules: [$2]
  docker_dir: /root/stack
  runtime: podman
  pub_iface: lan0
Y
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=lib python3 -m kiwimodules render "$T/n/m.yaml" -o "$1" > "$T/render.log" 2>&1 || { cat "$T/render.log"; exit 1; }
}
render "$T/b" "mesh, reverse-proxy"
P=$T/b/kiwi/vpn-ports.sh
export KIWI_VPN_PORTS_LAST=$T/last/vpn-ports.nft KIWI_MESH_SYS=$T/sys

# ---- m: two masters and a neighbour on the VPN; its LANs on a card, a bridge, a VLAN and a bond; a VM and a container behind it
for n in m a b s lan bridge vlan bond vm own; do ip netns add $n; ip -n $n link set lo up; done
m() { ip netns exec m "$@"; }
wire() { # NAMESPACE INTERFACE-IN-M
    ip link add "$2" netns m type veth peer name e0 netns "$1"; ip -n m link set "$2" up; ip -n "$1" link set e0 up
}
wire a kiwi-mesh-a; wire b kiwi-mesh-b; wire s kiwi-mesh-site; wire lan lan0; wire bridge lan1; wire bond lan2; wire vm vnet0; wire own veth0
ip -n m link add br0 type bridge; ip -n m link set lan1 master br0
ip -n m link add virbr0 type bridge; ip -n m link set vnet0 master virbr0
ip -n m link add mynet type bridge; ip -n m link set veth0 master mynet
ip link add e0 netns vlan type veth peer name t0 netns lan          # (the VLAN's computer is behind the LAN's switch)
ip -n vlan link set e0 up; ip -n lan link set t0 up
ip -n lan link add sw type bridge; for x in e0 t0; do ip -n lan link set $x master sw; done; ip -n lan link set sw up
ip -n m link add link lan0 name lan0.20 type vlan id 20; ip -n vlan link add link e0 name v0 type vlan id 20
cards="lan0 lan1" lans="lan bridge vlan"
if ip -n m link add bond0 type bond mode active-backup 2>/dev/null; then
    ip -n m link set lan2 down; ip -n m link set lan2 master bond0; cards+=" lan2" lans+=" bond"
else echo "      (no bonding in this kernel: left out)"; fi
declare -A N=()
at() { # NAMESPACE ITS-INTERFACE INTERFACE-IN-M NUMBER: 192.168.N.20 and fd00:N::20 there, .5 and ::5 here
    ip -n m link set "$3" up; ip -n "$1" link set "$2" up
    ip -n m addr add "192.168.$4.5/24" dev "$3"; ip -n "$1" addr add "192.168.$4.20/24" dev "$2"; ip -n "$1" route add default via "192.168.$4.5"
    ip -n m -6 addr add "fd00:$4::5/64" dev "$3" nodad; ip -n "$1" -6 addr add "fd00:$4::20/64" dev "$2" nodad; ip -n "$1" -6 route add default via "fd00:$4::5"
    N[$1]=$4
}
at lan sw lan0 7; at bridge e0 br0 8; at vlan v0 lan0.20 9; at vm e0 virbr0 122; at own e0 mynet 90
[ "${lans% bond}" = "$lans" ] || at bond e0 bond0 10
for x in "a 10.8.0.1 a" "b 10.8.0.2 b" "s 10.8.0.7 site"; do
    read -r n ip i <<<"$x"; i=kiwi-mesh-$i
    ip -n m addr add 10.8.0.5/32 dev "$i"; ip -n m route add "$ip" dev "$i" src 10.8.0.5
    ip -n "$n" addr add "$ip/32" dev e0; ip -n "$n" route add 10.8.0.5 dev e0; ip -n "$n" route add default via 10.8.0.5 dev e0 onlink
    ip -n m -6 addr add "fd08:${ip##*.}::5/64" dev "$i" nodad; ip -n "$n" -6 addr add "fd08:${ip##*.}::1/64" dev e0 nodad
done
for i in all kiwi-mesh-a kiwi-mesh-b kiwi-mesh-site; do m sysctl -qw "net.ipv4.conf.$i.rp_filter=0"; done
m sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
# what the kernel's files say of these: the LANs' wires are cards here, and the rest is as it is
files() {
    local x n
    rm -rf "${T:?}/sys"; mkdir "$T/sys"
    for n in $(m ls /sys/class/net); do
        mkdir -p "$T/sys/$n"; m cat "/sys/class/net/$n/uevent" > "$T/sys/$n/uevent" 2>/dev/null || true
        for x in $(m ls "/sys/class/net/$n" | grep '^upper_' || true); do mkdir -p "$T/sys/$n/$x"; done
    done
    for n in $cards; do mkdir "$T/sys/$n/device"; done
}
files
# as mesh.sh and podman have it: what goes into the VPN has the machine's address, and its web server is a container
m nft -f - <<N
table inet others {
    chain pre { type nat hook prerouting priority -100; fib daddr type local tcp dport 443 dnat ip to 192.168.90.20; fib daddr type local tcp dport 8081 dnat ip to 10.8.0.1:443; }
    chain post { type nat hook postrouting priority 100; oifname "kiwi-mesh-*" masquerade; ip saddr 192.168.90.20 ip daddr 192.168.90.20 masquerade; }
}
N
cat > "$T/serve.py" <<'Y'
import selectors, socket, sys
sel = selectors.DefaultSelector()
for w in sys.argv[1:]:
    proto, port = w.split("/")
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind(("::", int(port)))
    if proto == "tcp": s.listen(20)
    sel.register(s, selectors.EVENT_READ, proto)
while True:
    for k, _ in sel.select():
        if k.data == "udp":
            d, a = k.fileobj.recvfrom(100); k.fileobj.sendto(d, a)
        elif k.data == "tcp":
            c, _a = k.fileobj.accept(); sel.register(c, selectors.EVENT_READ, "conn")
        else:
            try: d = k.fileobj.recv(100)
            except OSError: d = b""
            if d: k.fileobj.sendall(d)
            else: sel.unregister(k.fileobj); k.fileobj.close()
Y
cat > "$T/ask.py" <<'Y'
import socket, sys
dst, proto, port = sys.argv[1:4]
s = socket.socket(socket.AF_INET6 if ":" in dst else socket.AF_INET, socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
s.settimeout(0.7)
try: s.connect((dst, int(port))); s.sendall(b"x"); got = s.recv(9)
except OSError: got = b""
print("open" if got == b"x" else "closed")
Y
pids=''
for n in m a b s own $lans vm; do ip netns exec "$n" python3 "$T/serve.py" tcp/443 udp/53 tcp/2222 & pids+=" $!"; done
# shellcheck disable=SC2064
trap "kill $pids 2>/dev/null; rm -rf '${T:?}'" EXIT
sleep 1.5
row() { # open|closed NAMESPACE TO PROTO PORT WORDS
    local is; is=$(ip netns exec "$2" python3 "$T/ask.py" "$3" "$4" "$5")
    if [ "$is" = "$1" ]; then ok "$6: $3 $4 $5 from $2 $is"; else bad "$6: $3 $4 $5 from $2 is $is, not $1"; fi
}
pings() { # open|closed NAMESPACE TO WORDS
    local is=closed; if ip netns exec "$2" ping -c 1 -W 0.7 "$3" >/dev/null 2>&1; then is=open; fi
    if [ "$is" = "$1" ]; then ok "$4: ping $3 from $2 $is"; else bad "$4: ping $3 from $2 is $is, not $1"; fi
}
into() { # open|closed NAMESPACE WORDS: the VPN through this machine, and its VPN address
    local x
    for x in 10.8.0.1 10.8.0.7 fd08:1::1 fd08:7::1; do row "$1" "$2" $x tcp 443 "$3, into the VPN"; done
    row "$1" "$2" 10.8.0.2 udp 53 "$3, into the VPN"; pings "$1" "$2" 10.8.0.1 "$3, into the VPN"
    for x in "tcp 443" "tcp 2222"; do row "$1" "$2" 10.8.0.5 ${x} "$3, the VPN address"; done; pings "$1" "$2" 10.8.0.5 "$3, the VPN address"
}
same() { # WORDS: what the LAN's rules leave alone
    local n x
    for n in vm own; do into open $n "$1"; done
    for x in 10.8.0.1 10.8.0.2 10.8.0.7 fd08:1::1; do row open m $x tcp 443 "$1, the machine asks the VPN"; done; row open m 10.8.0.5 tcp 2222 "$1, the machine asks itself"
    for n in $lans; do
        row open "$n" "192.168.${N[$n]}.5" tcp 443 "$1, its LAN address"; row open "$n" "192.168.${N[$n]}.5" udp 53 "$1, its LAN address"
        row open "$n" "fd00:${N[$n]}::5" tcp 2222 "$1, its LAN address"; row open "$n" "192.168.${N[$n]}.5" tcp 8081 "$1, a port forwarded into the VPN on purpose"
        row open m "192.168.${N[$n]}.20" tcp 443 "$1, the machine asks its LAN"; row open vm "192.168.${N[$n]}.20" tcp 443 "$1, a VM asks the LAN"
    done
    for x in a b s; do row open $x 10.8.0.5 tcp 2222 "$1, SSH over the VPN"; done
}
for n in $lans; do row open "$n" 10.8.0.1 tcp 443 "before the rules (so that a closed row below says something)"; row open "$n" 10.8.0.5 tcp 443 "before the rules"; done
ip netns exec lan python3 - > "$T/held" 2>&1 <<'Y' & held=$!
import socket, time
s = socket.create_connection(("10.8.0.1", 443), 2); s.settimeout(1); s.sendall(b"x"); s.recv(1); time.sleep(4); s.sendall(b"x")
try: print("open" if s.recv(1) else "closed")
except OSError: print("closed")
Y
sleep 1
if m bash "$P"; then ok "the rules load"; else bad "the rules do not load"; fi
for n in $lans; do into closed "$n" "its LAN"; done
same "with the rules"
wait $held || true; if [ "$(cat "$T/held")" = closed ]; then ok "a connection from the LAN that was open ends"; else bad "a connection from the LAN that was open: $(cat "$T/held")"; fi

echo "--- a bridge that gets a card later, and one that loses it"
others() { m nft -s list table inet kiwi_vpn_ports | sed '/elements = {/,/}/d; s/packets.*//'; }
before=$(others)
ip -n m link set lan1 nomaster; ip -n m link set lan1 master virbr0; files; m bash "$P" cards
into closed vm "a VM on a bridge with a card"
if [ "$before" = "$(others)" ]; then ok "the other rules stay"; else bad "other rules changed"; fi
if grep -q '"virbr0"' "$KIWI_VPN_PORTS_LAST" && ! grep -q '"br0"' "$KIWI_VPN_PORTS_LAST"; then ok "kept for the next start"; else bad "not kept for the next start"; fi
ip -n m link set lan1 nomaster; ip -n m link set lan1 master br0; files; m bash "$P" cards
same "the cards as they were"

echo "--- a start of the machine, its cards not there yet"
mv "$T/sys" "$T/later"; mkdir "$T/sys"; m nft delete table inet kiwi_vpn_ports
m bash "$P" nft; for n in $lans; do into closed "$n" "its LAN, by the names of the last time"; done
m nft delete table inet kiwi_vpn_ports; m nft -f - < "$KIWI_VPN_PORTS_LAST"; into closed bridge "its LAN, the last rules alone"
rmdir "$T/sys"; mv "$T/later" "$T/sys"; m bash "$P" cards; same "after the start"

echo "--- rules that do not load, none before"
m nft delete table inet kiwi_vpn_ports; rm -rf "${T:?}/last"
sed '0,/established,related accept/s//established,related accpt/' "$P" > "$T/broken.sh"
if m bash "$T/broken.sh" 2> "$T/err"; then bad "no error"; else ok "an error: $(tail -n 1 "$T/err")"; fi
for n in $lans; do into closed "$n" "its LAN, the emergency rules"; done
for n in vm own; do row open $n 10.8.0.1 tcp 443 "the emergency rules"; done

echo "--- with the gateway app the LAN has its way into the VPN (who may what: lan-groups.sh, pc-at-home.sh)"
render "$T/g" "mesh, reverse-proxy, gateway"
if grep -qE 'set cards|chain way|cards_look' "$T/g/kiwi/vpn-ports.sh" "$T/g/kiwi/mesh.sh"; then bad "a gateway node has these rules"; else ok "a gateway node has none of it"; fi
m bash "$T/g/kiwi/vpn-ports.sh"; into open lan "a gateway's LAN"
echo "-- $( [ $fails = 0 ] && echo "all as it should be" || echo "$fails wrong")"
[ $fails = 0 ]
