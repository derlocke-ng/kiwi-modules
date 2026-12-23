#!/bin/bash
# One address per machine (kiwi-server's docs/design/one-address.md), proven with the kernel's WireGuard in network
# namespaces and the mesh app's own script: every machine runs the mesh.sh this repository renders for it, with a
# stand-in for systemd-networkd that makes its .netdev and .network files real. It needs root and the kernel's WireGuard:
# on a Linux VM (on-vm.sh says what it has, and NETNS_SSH), never on a computer's own network:
#
#   tests/netns/one-address.sh root@ADDRESS        or NETNS_VM=root@ADDRESS
#
# Two masters a and b, each with every machine as a peer at its one address. A site behind a router that masquerades,
# with the machines x, y and z on its LAN and a stranger h there. x has a container (cx) behind its stack network; z is
# the site's gateway, with the gateway app's own script, and p a LAN client that sends everything to it. A machine d
# elsewhere. 20 ms there and back on each line to the Internet. The control node's part (who is whose neighbour) is
# written here as kiwi-server's agent writes it.
set -u
[ -z "${1:-${NETNS_VM:-}}" ] || exec "$(dirname "$0")/on-vm.sh" "${1:-$NETNS_VM}" "$0"
# (without a VM named: this is it, in the namespaces on-vm.sh made)
[ "$(id -u)" = 0 ] && [ -z "$(ip -o link show | grep -v -e ': lo:' -e '@NONE:')" ] || { sed -n '2,8p' "$0"; exit 2; }
SRC=$(cd "$(dirname "$0")/../.." && pwd)
W=$(mktemp -d /tmp/one-address.XXXXXX)
mkdir -p /var/lib/kiwi-mesh; mount -t tmpfs none /var/lib/kiwi-mesh        # (no good rules of an earlier run)
bad=0
ok() { echo "ok    $*"; }
no() { echo "FAIL  $*"; bad=1; }
is() { if [ "$1" = "$2" ]; then ok "$3: $1"; else no "$3: $1 (expected $2)"; fi; }
under() { if awk -v a="$1" -v b="$2" 'BEGIN {exit !(a + 0 < b + 0)}'; then ok "$3: $1"; else no "$3: $1 (expected under $2)"; fi; }
at() {      # NAMESPACE COMMAND...: with that namespace's own /sys (ip netns exec cannot mount one in a container)
    local n=$1; shift
    nsenter --net="/run/netns/$n" unshare -m --propagation private bash -c 'mount -t sysfs none /sys 2>/dev/null; exec "$@"' _ "$@"
}
N="net a b r x y z d h cx p"
for n in $N; do ip netns add "$n"; at "$n" ip link set lo up; done
for s in inet lan; do at net ip link add "$s" type bridge; at net ip link set "$s" up; done
plug() {    # NAMESPACE BRIDGE ADDRESS
    ip link add "v$1$2" type veth peer name "$2" netns "$1"; ip link set "v$1$2" netns net
    at net ip link set "v$1$2" master "$2" up; at "$1" ip link set "$2" up; at "$1" ip addr add "$3" dev "$2"
}
plug a inet 203.0.113.1/24; plug b inet 203.0.113.2/24; plug d inet 203.0.113.50/24; plug r inet 203.0.113.9/24; plug r lan 192.168.1.1/24
plug x lan 192.168.1.20/24; plug y lan 192.168.1.21/24; plug z lan 192.168.1.22/24; plug h lan 192.168.1.66/24
plug p lan 192.168.1.50/24
for n in a b d r; do at $n tc qdisc add dev inet root netem delay 10ms; done
for n in x y z h; do at $n ip route add default via 192.168.1.1; done
at p ip route add default via 192.168.1.22                         # the LAN client: everything to the site's gateway, z
# a machine's stack network, as podman and docker make it: a bridge, and what leaves it for elsewhere is masqueraded
stack() {   # MACHINE
    at $1 ip link add kb0 type bridge; at $1 ip addr add 172.128.0.1/24 dev kb0; at $1 ip link set kb0 up
    at $1 sysctl -qw net.ipv4.ip_forward=1
    at $1 iptables-nft -t nat -A POSTROUTING -s 172.128.0.0/24 ! -o kb0 -j MASQUERADE
}
stack x; stack z
ip link add vcx netns x type veth peer name eth0 netns cx
at x ip link set vcx master kb0 up; at cx ip link set eth0 up; at cx ip addr add 172.128.0.10/24 dev eth0; at cx ip route add default via 172.128.0.1
for n in a b r; do at $n sysctl -qw net.ipv4.ip_forward=1; done
at r iptables-nft -t nat -A POSTROUTING -o inet -j MASQUERADE
SUBNET=10.8.0.0/16
declare -A K P VPN=([x]=10.8.0.5 [y]=10.8.0.6 [z]=10.8.0.7 [d]=10.8.0.9) AT=([a]=10.8.0.1 [b]=10.8.0.2) PUB=([a]=203.0.113.1 [b]=203.0.113.2)
for n in a b x y z d h; do K[$n]=$(wg genkey); P[$n]=$(wg pubkey <<<"${K[$n]}"); done
for m in a b; do    # the masters: a peer for every machine, at its one address; what they forward is counted
    at $m ip link add wg0 type wireguard; at $m wg set wg0 private-key <(echo "${K[$m]}") listen-port 51820
    for n in x y z d; do at $m wg set wg0 peer "${P[$n]}" allowed-ips "${VPN[$n]}/32"; done
    at $m ip addr add "${AT[$m]}/16" dev wg0; at $m ip link set wg0 up mtu 1380
    at $m iptables-nft -A FORWARD -i wg0 -o wg0 -j ACCEPT
done
forwarded() { echo $(( $(at a iptables-nft -nvxL FORWARD | awk '/wg0/ {print $1; exit}') + $(at b iptables-nft -nvxL FORWARD | awk '/wg0/ {print $1; exit}') )); }

# ---- the stand-in for systemd-networkd, and for what a container has not -------------------------------------------------
mkdir -p "$W/bin"
cat > "$W/bin/networkctl" <<'S'
#!/bin/bash
# reload: every interface that has files, as systemd-networkd makes the ones that are new; reconfigure IFC: that one
if [ "${1:-}" = reload ]; then
    for f in "$KIWI_MESH_NETWORKD"/50-*.netdev; do [ -f "$f" ] || continue; f=${f##*/50-}; "$0" reconfigure "${f%.netdev}"; done
    exit 0
fi
[ "${1:-}" = reconfigure ] || exit 0
ifc=$2; nd=$KIWI_MESH_NETWORKD/50-$ifc.netdev; nw=$KIWI_MESH_NETWORKD/50-$ifc.network
[ -f "$nd" ] && [ -f "$nw" ] || { ip link delete "$ifc" 2>/dev/null; exit 0; }
v() { sed -n "s/^$1=//p" "$2" | head -n 1; }
ip link show "$ifc" >/dev/null 2>&1 || ip link add "$ifc" type wireguard || exit 1
psk=$(v PresharedKeyFile "$nd"); ep=$(v Endpoint "$nd")
wg set "$ifc" private-key "$(v PrivateKeyFile "$nd")" peer "$(v PublicKey "$nd")" ${psk:+preshared-key "$psk"} \
    ${ep:+endpoint "$ep"} allowed-ips "$(v AllowedIPs "$nd")" persistent-keepalive "$(v PersistentKeepalive "$nd")" || exit 1
ip addr replace "$(v Address "$nw")" dev "$ifc"; ip link set "$ifc" mtu "$(v MTUBytes "$nw")" up
awk 'function out() { if (d != "") print d, s, m, t }
     /^\[/ { out(); d = ""; s = m = t = "-"; r = ($0 == "[Route]"); next }
     r && /^Destination=/ { d = substr($0, 13) } r && /^PreferredSource=/ { s = substr($0, 17) }
     r && /^Metric=/ { m = substr($0, 8) } r && /^Table=/ { t = substr($0, 7) } END { out() }' "$nw" |
while read -r dst src metric table; do
    ip route replace "$dst" dev "$ifc" proto static $( [ "$src" = - ] || echo "src $src" ) $( [ "$metric" = - ] || echo "metric $metric" ) \
        $( [ "$table" = - ] || echo "table $table" )
done
S
printf '#!/bin/bash\ncase "$*" in *firewalld*) exit 1 ;; list-jobs*) echo "7 kn-mesh.service ${JOB:-stop} running" ;; esac\nexit 0\n' > "$W/bin/systemctl"
cat > "$W/bin/install" <<'S'
#!/bin/bash
a=(); while [ $# -gt 0 ]; do case $1 in -o|-g) shift 2 ;; *) a+=("$1"); shift ;; esac; done
exec /usr/bin/install "${a[@]}"
S
printf '#!/bin/bash\necho yes\n' > "$W/bin/timedatectl"        # (the clock is right)
chmod 0755 "$W"/bin/*
head -c 32 /dev/urandom | base64 > "$W/seed"

machine() { # NAME [gateway]: its machine file, the configs both masters issued (one key, one address), its rendered mesh.sh
    local n=$1 m mods=mesh
    if [ "${2:-}" = gateway ]; then mods="mesh, gateway"; fi
    mkdir -p "$W/$n/secrets" "$W/$n/network"; cp "$W/seed" "$W/$n/secrets/seed"
    for m in a b; do
        printf '[Interface]\nPrivateKey = %s\nAddress = %s/24\nDNS = %s\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = %s:51820\n' \
            "${K[$n]}" "${VPN[$n]}" "${AT[$m]}" "${P[$m]}" "${PUB[$m]}" > "$W/$n/secrets/$n.home$([ $m = a ] || echo @b).conf"
    done
    cat > "$W/$n/$n.yaml" <<Y
name: $n
domain: home
role: node
master_ip: ${AT[a]}
seed: secrets/seed
node:
  modules: [$mods]
  docker_dir: $W/$n/out
  pub_iface: lan
  wg_mtu: 1380
  mesh:
    vpn_ports: [8000-8001/tcp, 9000/udp]      # (a program of the machine is closed on the VPN: a person opens the port, as here)
    config_b: secrets/$n.home@b.conf
    master_b: ${AT[b]}
    mesh_b: 10.9.0.0/16
Y
    ( cd "$W/$n" && PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$SRC/lib" KIWI_MODULES_HOME="$SRC/modules" python3 -m kiwimodules render "$n.yaml" -o out >/dev/null ) \
        || { no "$n: its mesh app did not render"; exit 1; }
}
run() {     # NAME COMMAND...: on that machine, as its units run mesh.sh
    local n=$1; shift
    at "$n" env PATH="$W/bin:$PATH" KIWI_MESH_NETWORKD="$W/$n/network" KIWI_MESH_NEAR="$W/$n/peers" KIWI_MESH_STATE="$W/$n/state" \
        KIWI_MESH_AT="$W/$n/standby" KIWI_MESH_CLOCK="$W/$n/clock" "$@"
}
boot() {    # NAME: systemd-networkd with the files it has, kn-mesh.service, then kn-mesh-watch.service
    run "$1" networkctl reload
    run "$1" bash "$W/$1/out/kiwi/mesh.sh" > "$W/$1/mesh.log" 2>&1 || no "$1: mesh.sh failed: $(tail -n 2 "$W/$1/mesh.log")"
    run "$1" bash "$W/$1/out/kiwi/mesh.sh" watch >> "$W/$1/watch.log" 2>&1 &
    echo $! > "$W/$1/watch.pid"
}
declare -A PSK LAN=([x]=192.168.1.20 [y]=192.168.1.21 [z]=192.168.1.22)
for k in "x y" "x z" "y z"; do PSK[$k]=$(wg genpsk); done         # each pair's pre-shared key, as the control node gives it to both
pair() { local k; k=$(printf '%s\n%s\n' "$1" "$2" | sort | tr '\n' ' '); echo "${PSK[${k% }]}"; }
neighbours() {  # NAME OTHER...: the file kiwi-server's agent keeps, written beside it and moved over it
    local n=$1 o; shift
    for o in "$@"; do echo "$o ${P[$o]} $(pair "$n" "$o") ${VPN[$o]} ${LAN[$o]}:51830"; done > "$W/$n/peers.new"
    chmod 0600 "$W/$n/peers.new"; mv -f "$W/$n/peers.new" "$W/$n/peers"
}
dev_to() { at "$1" ip -o route get "$2" | sed -n 's/.* dev \([^ ]*\).*/\1/p'; }
rtt() { at "$1" ping -c 5 -i 0.2 -q "$2" | awk -F/ '/^rtt/ {printf "%.1f", $5}'; }
until_dev() { # NAME ADDRESS DEVICE SECONDS: how long until the route is there, in tenths of a second; "never" after SECONDS
    local i
    for i in $(seq 0 $(( $4 * 10 ))); do [ "$(dev_to "$1" "$2")" = "$3" ] && { echo "$(( i / 10 )).$(( i % 10 ))"; return 0; }; sleep 0.1; done
    echo never
}
cat > "$W/serve.py" <<'P'
import socket, sys, threading, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", int(sys.argv[1]))); s.listen(8)
def one(c, who):
    n = 0
    open(sys.argv[2], "a").write(who[0] + "\n")
    try:
        while True: c.sendall(b"%08d" % n); n += 1; time.sleep(0.05)
    except OSError: pass
while True: threading.Thread(target=one, args=s.accept(), daemon=True).start()
P
cat > "$W/get.py" <<'P'
import socket, sys, time
# ADDRESS PORT SECONDS: reads the numbered pieces of one connection; says how many came, in order, and the longest silence
try:
    c = socket.create_connection((sys.argv[1], int(sys.argv[2])), 5)
except OSError as e:
    print("refused 0 0.0 %s" % e); sys.exit(0)
c.settimeout(20); end = time.time() + float(sys.argv[3]); last = time.time(); gap = 0.0; want = 0; buf = b""; said = "same"
try:
    while time.time() < end:
        d = c.recv(4096)
        if not d: said = "closed"; break
        now = time.time(); gap = max(gap, now - last); last = now; buf += d
        while len(buf) >= 8:
            if int(buf[:8]) != want: said = "out-of-order"
            want += 1; buf = buf[8:]
except OSError as e:
    said = "stalled"
print("%s %d %.1f" % (said, want, gap))
P
serve() { at "$1" python3 "$W/serve.py" "$2" "$W/$1/seen.$2" & }
get() { at "$1" python3 "$W/get.py" "$2" "$3" "$4"; }

for n in x y d; do machine $n; done; machine z gateway
for n in x y z d; do boot $n; done
sleep 4
run z bash "$W/z/out/kiwi/gw.sh" start > "$W/z/gw.log" 2>&1 || no "z: the gateway app's script failed: $(tail -n 3 "$W/z/gw.log")"
echo "== 1 one address, on both masters' interfaces"
for n in x d; do
    is "$(at $n ip -4 -o addr show | awk '$2 ~ /^kiwi-mesh-[ab]$/ {print $2 "=" $4}' | tr '\n' ' ')" "kiwi-mesh-a=${VPN[$n]}/32 kiwi-mesh-b=${VPN[$n]}/32 " "$n"
done
is "$(dev_to x 10.8.0.9)" kiwi-mesh-a "x reaches d through the first master"
is "$(dev_to x 10.8.0.2)" kiwi-mesh-b "x reaches the second master through its own tunnel"
at x ping -c 2 -q 10.8.0.6 >/dev/null 2>&1
through=$(rtt x 10.8.0.6)
under 30 "$through" "x to y with no neighbours named: through a master, ms more than"

echo "== 2 machines at one site are each other's peers at their LAN addresses"
neighbours x y z; neighbours y x z; neighbours z x y
is "$(until_dev x 10.8.0.6 kiwi-mesh-site 6 | grep -c never)" 0 "x has y directly within 6 s (0: yes)"
sleep 2
for p in "x 10.8.0.6" "x 10.8.0.7" "y 10.8.0.5" "y 10.8.0.7" "z 10.8.0.5" "z 10.8.0.6"; do set -- $p; is "$(dev_to "$1" "$2")" kiwi-mesh-site "$1 to $2"; done
was=$(forwarded); direct=$(rtt x 10.8.0.6); at y ping -c 3 -q 10.8.0.7 >/dev/null
under "$direct" 5 "x to y directly, ms"
is "$(( $(forwarded) - was ))" 0 "packets the masters forwarded meanwhile"
is "$(dev_to x 10.8.0.9)" kiwi-mesh-a "a machine elsewhere still through a master"
is "$(sort "$W/x/state" | tr '\n' ' ')" "port 51830 y direct z direct " "what x says for its report"
serve x 8000; serve y 8000; sleep 0.5
get y 10.8.0.5 8000 1 >/dev/null
is "$(tail -n 1 "$W/x/seen.8000")" 10.8.0.6 "x sees y come from its one address on the direct connection"

echo "== 2b what a machine's container and a gateway's LAN send to a neighbour leaves from the machine's VPN address"
is "$(at x ip -4 -o addr show dev kiwi-mesh-site | awk '{print $4}')" 10.8.0.5/32 "kiwi-mesh-site carries x's VPN address"
is "$(get cx 10.8.0.6 8000 1 | cut -d' ' -f1)" same "a container on x reads from y, its neighbour"
is "$(tail -n 1 "$W/y/seen.8000")" 10.8.0.5 "y sees x's VPN address"
is "$(dev_to x 10.8.0.6)" kiwi-mesh-site "directly"
is "$(get p 10.8.0.6 8000 1 | cut -d' ' -f1)" same "a LAN client behind the gateway z reads from y"
is "$(tail -n 1 "$W/y/seen.8000")" 10.8.0.7 "y sees the gateway's VPN address"
is "$(at z ip route show table 128 10.8.0.6 | grep -c kiwi-mesh-site)" 1 "the gateway's table for its LAN has y directly"
serve d 8001; sleep 0.3
is "$(get p 10.8.0.9 8001 1 | cut -d' ' -f1)" same "and a machine elsewhere, through a master"
is "$(get cx 10.8.0.9 8001 1 | cut -d' ' -f1)" same "the container too"

echo "== 3 the node's own rules hold on the direct connection, and nothing is direct without the control node's word"
at x iptables-nft -A INPUT -s 10.8.0.7 -p tcp --dport 8000 -j REJECT
is "$(get z 10.8.0.5 8000 1 | cut -d' ' -f1)" refused "z, which x's rule refuses by its VPN address, on the direct connection"
is "$(get y 10.8.0.5 8000 1 | cut -d' ' -f1)" same "y, which the rule does not name"
at x iptables-nft -D INPUT -s 10.8.0.7 -p tcp --dport 8000 -j REJECT
neighbours x y; neighbours z y            # the access rules forbid x and z each other: the control node names neither to the other
is "$(until_dev x 10.8.0.7 kiwi-mesh-a 5 | grep -c never)" 0 "x and z go through a master again within 5 s (0: yes)"
is "$(at x wg show kiwi-mesh-site peers | grep -c "${P[z]}")" 0 "z is no peer of x any more"
neighbours x y z; neighbours z x y; sleep 3

echo "== 4 a stranger on the LAN"
at h ip link add wg0 type wireguard
at h wg set wg0 private-key <(echo "${K[h]}") peer "${P[x]}" preshared-key <(pair x y) endpoint 192.168.1.20:51830 allowed-ips 10.8.0.5/32,fe80::a08:5/128
at h ip addr add 10.8.0.6/32 dev wg0; at h ip -6 addr add fe80::a08:6/64 dev wg0 nodad; at h ip link set wg0 up; at h ip route add 10.8.0.5/32 dev wg0 src 10.8.0.6
is "$(get h 10.8.0.5 8000 1 | cut -d' ' -f1)" refused "with y's addresses and pre-shared key but another key: a connection to x"
is "$(at h wg show wg0 latest-handshakes | awk '{print $2}')" 0 "its handshakes with x"
at h ip link delete wg0
# without WireGuard, as y's VPN address, straight to x's card: nothing from the VPN subnet is taken off the LAN
at h ip addr add 10.8.0.6/32 dev lan; at h ip route add 10.8.0.5/32 via 192.168.1.20 src 10.8.0.6
at x python3 -c 'import socket, sys; s = socket.socket(type=socket.SOCK_DGRAM); s.bind(("0.0.0.0", 9000)); s.settimeout(3)
try: print(s.recvfrom(64)[1][0])
except OSError: print("nothing")' > "$W/x/udp" & sleep 0.5
at h python3 -c 'import socket; s = socket.socket(type=socket.SOCK_DGRAM); s.bind(("10.8.0.6", 0)); s.sendto(b"x", ("10.8.0.5", 9000))'
wait $!; is "$(cat "$W/x/udp")" nothing "a packet with y's VPN address as its source, sent over the LAN without WireGuard: what x's service got"
at h ip addr del 10.8.0.6/32 dev lan
is "$(dev_to x 10.8.0.6)" kiwi-mesh-site "x still reaches y directly"

echo "== 5 a machine gets another LAN address (DHCP) during a transfer"
( sleep 2; at y ip addr add 192.168.1.77/24 dev lan; at y ip addr del 192.168.1.21/24 dev lan; at y ip route replace default via 192.168.1.1 ) &
got=$(get x 10.8.0.6 8000 6); wait $!
is "${got%% *}" same "the connection x reads from y"; under "${got##* }" 1.5 "its longest silence, s"
is "$(at x wg show kiwi-mesh-site endpoints | awk -v k="${P[y]}" '$1 == k {print $2}')" 192.168.1.77:51830 "x follows y to its new address"
LAN[y]=192.168.1.77; neighbours x y z; neighbours z x y; sleep 2      # (its next report: the control node names the new one)
is "$(dev_to x 10.8.0.6)" kiwi-mesh-site "and still directly after the control node named it"

echo "== 6 the LAN stops passing the direct connection during a transfer, and passes it again"
lan_cut() { for n in x y; do at $n iptables-nft -$1 INPUT -p udp --dport 51830 -j DROP; done; }
( sleep 2; lan_cut I; echo "$(until_dev x 10.8.0.6 kiwi-mesh-a 8)" > "$W/fell" ) &
got=$(get x 10.8.0.6 8000 9); wait $!
is "${got%% *}" same "the connection x reads from y"
under "$(cat "$W/fell")" 3.0 "x's route to y is through a master after, s"
under "${got##* }" 4.5 "the connection's longest silence (its next retransmission after the route moved), s"
under 30 "$(rtt x 10.8.0.6)" "now through a master, ms more than"
lan_cut D; back=$(until_dev x 10.8.0.6 kiwi-mesh-site 10)
under "$back" 4 "directly again after, s"; sleep 1; under "$(rtt x 10.8.0.6)" 5 "ms"

echo "== 6b the LAN carries small packets only (a stretch with a smaller MTU): the check is as big as a transfer's packets"
big() { for n in x y; do at $n iptables-nft -$1 INPUT -p udp --dport 51830 -m length --length 1200:65535 -j DROP; done; }
( sleep 2; big I; echo "$(until_dev x 10.8.0.6 kiwi-mesh-a 8)" > "$W/fell" ) &
got=$(get x 10.8.0.6 8000 9); wait $!
is "${got%% *}" same "the connection x reads from y"
under "$(cat "$W/fell")" 3.0 "x's route to y is through a master after, s"
is "$(at x ping -6 -c 1 -W 1 -I kiwi-mesh-site fe80::a08:6 >/dev/null 2>&1 && echo answers)" answers "a small packet still passes the LAN"
big D; back=$(until_dev x 10.8.0.6 kiwi-mesh-site 10); under "$back" 4 "directly again after, s"

echo "== 7 a transfer between two machines survives the loss of either master"
( sleep 3; at a ip link set inet down; echo "$(until_dev x 10.8.0.9 kiwi-mesh-b 8)" > "$W/moved" ) &
got=$(get x 10.8.0.9 8001 12); wait $!
is "${got%% *}" same "x reads from d while the first master goes away"
under "$(cat "$W/moved")" 3.5 "x's route is through the second master after, s"; under "${got##* }" 7 "the connection's longest silence, s"
( sleep 2; at a ip link set inet up; echo "$(until_dev x 10.8.0.9 kiwi-mesh-a 10)" > "$W/moved" ) &
got=$(get x 10.8.0.9 8001 14); wait $!
is "${got%% *}" same "the same connection while the first master comes back"; under "${got##* }" 3.5 "its longest silence, s"
under "$(cat "$W/moved")" 8 "x's route is through the first master again after, s"
sleep 4
( sleep 2; at b ip link set inet down ) &
got=$(get x 10.8.0.9 8001 7); wait $!
is "${got%% *}" same "x reads from d while the second master goes away"; under "${got##* }" 1.0 "its longest silence, s"
at b ip link set inet up
( sleep 2; at a ip link set inet down; at b ip link set inet down ) &
get x 10.8.0.6 8000 6 > "$W/both"; wait $!
is "$(cut -d' ' -f1 "$W/both")" same "x reads from y at its site while both masters are away"; under "$(cut -d' ' -f3 "$W/both")" 1.0 "its longest silence, s"
is "$(at x ip route show 10.8.0.0/16 | grep -c kiwi-mesh)" 2 "with no master answering x keeps both routes (it never cuts itself off)"
at a ip link set inet up; at b ip link set inet up; sleep 6

echo "== 7b the open connections of a container and of a LAN client behind the gateway go on when the way changes"
both() {    # ADDRESS PORT SECONDS: cx (the container on x) and p (behind z) read at once
    get cx "$1" "$2" "$3" > "$W/cx.got" & local one=$!; get p "$1" "$2" "$3" > "$W/p.got" & wait $one $!
}
for n in x z; do is "$(at $n nft list table ip kiwi_mesh_src | grep -c "snat to ${VPN[$n]}")" 1 "$n: what goes into the VPN leaves from its address (rules)"; done
is "$(until_dev x 10.8.0.6 kiwi-mesh-site 15 | grep -c never)$(until_dev z 10.8.0.6 kiwi-mesh-site 15 | grep -c never)" 00 "x and z have y directly (00: yes)"
gone() { for n in x y z; do at $n iptables-nft -$1 INPUT -p udp --dport 51830 -j DROP; done; }
( sleep 3; gone I; sleep 6; gone D ) & cut=$!
both 10.8.0.6 8000 18; wait $cut
for n in cx p; do is "$(cut -d' ' -f1 "$W/$n.got")" same "$n reads from y while the LAN stops passing the direct connection, and passes it again"; under "$(cut -d' ' -f3 "$W/$n.got")" 7 "its longest silence, s"; done
( sleep 3; at a ip link set inet down; sleep 8; at a ip link set inet up ) & cut=$!
both 10.8.0.9 8001 24; wait $cut
for n in cx p; do is "$(cut -d' ' -f1 "$W/$n.got")" same "$n reads from d while the first master goes away and comes back"; under "$(cut -d' ' -f3 "$W/$n.got")" 7 "its longest silence, s"; done
is "$(tail -n 2 "$W/d/seen.8001" | sort | tr '\n' ' ')" "10.8.0.5 10.8.0.7 " "d sees x's and z's VPN addresses"
sleep 3

echo "== 8 a question is answered through the master it came through"
# d reaches the second master only (its line to the first one is cut both ways); x reaches both and prefers the first
at d iptables-nft -A OUTPUT -d 203.0.113.1 -j DROP; at d iptables-nft -A INPUT -s 203.0.113.1 -j DROP
is "$(until_dev d 10.8.0.5 kiwi-mesh-b 8 | grep -c never)" 0 "d, cut off from the first master, goes through the second within 8 s (0: yes)"
is "$(dev_to x 10.8.0.9)" kiwi-mesh-a "x still prefers the first master"
got=$(get d 10.8.0.5 8000 3)
is "${got%% *}" same "d reads from x: x answers through the second master, where the question came from"
at d iptables-nft -D OUTPUT -d 203.0.113.1 -j DROP; at d iptables-nft -D INPUT -s 203.0.113.1 -j DROP
is "$(until_dev d 10.8.0.5 kiwi-mesh-a 10 | grep -c never)" 0 "d has the first master back (0: yes)"
# a transfer that fell back to a master is direct again when the LAN passes it again: the masters forward nothing of it then
get x 10.8.0.6 8000 13 > "$W/back" &
sleep 2; lan_cut I; sleep 4; lan_cut D; sleep 4; was=$(forwarded); sleep 2; now=$(forwarded); wait $!
is "$(cut -d' ' -f1 "$W/back")" same "x reads from y while the LAN stops passing the direct connection, and passes it again"
under "$(( now - was ))" 6 "packets the masters forwarded in 2 s of that transfer, 4 s after the LAN passed it again"

echo "== 8b kn-mesh.service starts anew in the middle of an apply (kiwi-stack: before the containers), the watch after it"
again() {   # NAME: systemctl restart kn-mesh.service
    at "$1" env JOB=restart PATH="$W/bin:$PATH" bash -c "$(sed -n "s/^ExecStop=-//p" "$W/$1/out/host-units/kn-mesh.service")"
    [ -z "${2:-}" ] || "${@:2}"
    run "$1" bash "$W/$1/out/kiwi/mesh.sh" >> "$W/$1/mesh.log" 2>&1 || no "$1: mesh.sh failed when it started again"
}
between() { get cx 10.8.0.6 8000 15 > "$W/ap.window" & jobs_ap+=" $!"; sleep 0.2; }     # a container's connection that begins while the unit is stopped
get x 10.8.0.6 8000 20 > "$W/ap.direct" & jobs_ap="$!"
get x 10.8.0.9 8001 20 > "$W/ap.master" & jobs_ap+=" $!"
get d 10.8.0.5 8000 20 > "$W/ap.asked" & jobs_ap+=" $!"
get cx 10.8.0.6 8000 20 > "$W/ap.cdirect" & jobs_ap+=" $!"
get cx 10.8.0.9 8001 20 > "$W/ap.cmaster" & jobs_ap+=" $!"
sleep 3; again x between; sleep 7
kill "$(cat "$W/x/watch.pid")"; pkill -f "$W/x/out/kiwi/mesh.sh watch" 2>/dev/null
while pgrep -f "$W/x/out/kiwi/mesh.sh watch" >/dev/null; do sleep 0.1; done       # (systemd waits for it too)
run x bash "$W/x/out/kiwi/mesh.sh" watch >> "$W/x/watch.log" 2>&1 & echo $! > "$W/x/watch.pid"
wait $jobs_ap; sleep 1
for c in "direct x reads from its neighbour y" "master x reads from d, through a master" "asked d reads from x" \
         "cdirect a container reads from y" "cmaster a container reads from d" "window a container's connection that began meanwhile"; do
    read -r said n gap < "$W/ap.${c%% *}"; is "$said" same "${c#* }"; under "$gap" 2.5 "its longest silence, s"
done
is "$(until_dev x 10.8.0.6 kiwi-mesh-site 15 | grep -c never)" 0 "x has y directly again (0: yes)"

echo "== 9 the watch ends, the machine restarts, the file is torn"
kill -9 "$(cat "$W/x/watch.pid")"; pkill -9 -f "$W/x/out/kiwi/mesh.sh watch" 2>/dev/null
# (systemd runs the unit's ExecStopPost however it ended)
eval "at x $(sed -n "s/^ExecStopPost=-//p" "$W/x/out/host-units/kn-mesh-watch.service")"
is "$(dev_to x 10.8.0.6)" kiwi-mesh-a "the watch killed: x reaches y through a master"
is "$(get x 10.8.0.6 8000 1 | cut -d' ' -f1)" same "and reads from it"
for i in a b; do at x ip link delete kiwi-mesh-$i; done                      # a power cut: nothing of the interfaces is left
boot x
is "$(until_dev x 10.8.0.6 kiwi-mesh-site 8 | grep -c never)" 0 "started again, x has y directly from the file on its disk (0: yes)"
# x gets a new WireGuard key (the same address): the masters and its neighbours are told, its config has it, an apply runs mesh.sh
old=${P[x]}; K[x]=$(wg genkey); P[x]=$(wg pubkey <<<"${K[x]}")
for m in a b; do
    at $m wg set wg0 peer "$old" remove; at $m wg set wg0 peer "${P[x]}" allowed-ips "${VPN[x]}/32"
    sed -i "s|^PrivateKey = .*|PrivateKey = ${K[x]}|" "$W/x/out/kiwi/mesh/$m.conf"
done
neighbours y x z; neighbours z x y
run x bash "$W/x/out/kiwi/mesh.sh" >> "$W/x/mesh.log" 2>&1 || no "x: mesh.sh failed with its new key: $(tail -n 2 "$W/x/mesh.log")"
for i in $(seq 1 25); do [ "$(at x wg show kiwi-mesh-site public-key 2>/dev/null)" = "${P[x]}" ] && break; sleep 1; done
under "$i" 13 "its new key is on the direct connection after, s"
is "$(until_dev x 10.8.0.6 kiwi-mesh-site 15 | grep -c never)$(until_dev y 10.8.0.5 kiwi-mesh-site 15 | grep -c never)" 00 "x and y are direct again (00: yes)"
is "$(get y 10.8.0.5 8000 1 | cut -d' ' -f1)" same "y reads from x"
printf 'y %s\nz %s %s 10.8.0.7 192.168.1.22:51830\nq not-a-key x 10.8.0.99 1.2.3.4:5\n' "${P[y]}" "${P[z]}" "$(pair x z)" > "$W/x/peers"
sleep 3
is "$(dev_to x 10.8.0.7)" kiwi-mesh-site "a file with a torn line and a wrong one: the whole lines still count (z)"
is "$(dev_to x 10.8.0.6)" kiwi-mesh-a "and the torn one's machine goes through a master (y)"
is "$(kill -0 "$(cat "$W/x/watch.pid")" 2>/dev/null && echo runs)" runs "the watch"
rm -f "$W/x/peers"; sleep 3
is "$(at x ip link show kiwi-mesh-site 2>/dev/null | grep -c .)" 0 "no file: kiwi-mesh-site is gone (lines)"
for n in x y z d; do grep -H "FAIL\|line [0-9]*:\|unbound\|command not found" "$W/$n/watch.log" "$W/$n/mesh.log" 2>/dev/null && no "$n: its mesh.sh said something it should not"; done
[ -z "${KEEP:-}" ] || { echo "kept: $W"; for n in x y; do echo "--- $n"; cat "$W/$n/watch.log"; done; }
kill $(jobs -p) 2>/dev/null; pkill -f "$W/" 2>/dev/null
exit $bad
