#!/bin/bash
# The guard of a LAN gateway (modules/gateway, guard()) with the real kernel: what a LAN client reaches through the machine while it
# stands. As root on a VM:   tests/netns/on-vm.sh VM tests/netns/gateway-guard.sh
#
# l is a client of the LAN, g the gateway with one card there (gl), c a container behind g's bridge, r the LAN's router with
# "the Internet" (198.51.100.1) behind it. Once with nftables, once with iptables (nft there, but the kernel does not take it).
set -u
[ "$(id -u)" = 0 ] || { sed -n '2,6p' "$0"; exit 2; }
SRC=$(cd "$(dirname "$0")/../.." && pwd); W=$(mktemp -d /tmp/guard.XXXXXX); bad=0
at() { local n=$1; shift; nsenter --net="/run/netns/$n" "$@"; }
ip link add lan type bridge; ip link set lan up
for n in l g r; do ip netns add $n; at $n ip link set lo up; ip link add v$n type veth peer name ${n}l netns $n; ip link set v$n master lan up; at $n ip link set ${n}l up; done
ip netns add c; at c ip link set lo up; at g ip link add kn type veth peer name c0 netns c; at g ip link set kn up; at c ip link set c0 up
at l ip addr add 192.0.2.10/24 dev ll; at g ip addr add 192.0.2.2/24 dev gl; at r ip addr add 192.0.2.1/24 dev rl; at r ip addr add 198.51.100.1/32 dev lo
at g ip addr add 172.30.0.1/24 dev kn; at c ip addr add 172.30.0.5/24 dev c0; at c ip route add default via 172.30.0.1
at l ip route add default via 192.0.2.2; at g ip route add default via 192.0.2.1
at g sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.gl.send_redirects=0
at g iptables -t nat -A PREROUTING -i gl -d 192.0.2.2 -p tcp --dport 53 -j DNAT --to-destination 172.30.0.5:53      # a published port
cat > $W/serve.py <<'PY'
import selectors, socket, sys
s = selectors.DefaultSelector()
for a in sys.argv[1:]:
    kind, port = a.split(":"); x = socket.socket(socket.AF_INET, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
    x.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); x.bind(("", int(port))); kind == "tcp" and x.listen(8); s.register(x, 1, kind)
while True:
    for k, _ in s.select():
        if k.data == "tcp": k.fileobj.accept()[0].close()
        else: m, a = k.fileobj.recvfrom(99); k.fileobj.sendto(m, a)
PY
at c python3 $W/serve.py tcp:53 tcp:8080 & at r python3 $W/serve.py tcp:80 udp:51820 udp:53 &
sleep 1
tcp() { at l timeout 2 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null && echo yes || echo no; }
udp() { at l python3 -c 'import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1.5); s.sendto(b"x", (sys.argv[1], int(sys.argv[2])))
try: s.recv(9); print("yes")
except OSError: print("no")' "$1" "$2"; }
t() { if [ "$1" = "$2" ]; then echo "ok    $3: $1"; else echo "FAIL  $3: $1, not $2"; bad=1; fi; }
mkdir -p $W/bin
# the guard as the module has it, with nothing around it
python3 -c 'import sys, yaml; print(yaml.safe_load(open(sys.argv[1]))["derived"]["guard_rules"])' "$SRC/modules/gateway/module.yaml" > $W/rules || { echo "FAIL  the module's guard"; exit 1; }
{ echo 'PUB_IFACE=gl DOCKER_SUBNET=172.30.0.0/24'; cat $W/rules; echo 'guard "${1:-}"'; } > $W/guard.sh
look() {
    t "$(tcp 192.0.2.2 53)" yes "$1: a client reaches a published port (DNAT into the stack)"
    t "$(tcp 172.30.0.5 8080)" "$2" "$1: a client at a container's own address"
    t "$(tcp 198.51.100.1 80)" "$2" "$1: a client beside the VPN, through the LAN's router"
    t "$(udp 198.51.100.1 51820)" yes "$1: a client's own tunnel to the master"
    t "$(udp 198.51.100.1 53)" "$2" "$1: another UDP port there"
}
look "no guard" yes
at g bash $W/guard.sh "198.51.100.1 51820"; t $? 0 "nftables takes the guard"; t "$(at g nft list tables | grep -c kiwi_gateway)" 1 "it is a table of its own"
look nftables no
at g bash $W/guard.sh "198.51.100.1 51820"; look "nftables, once more" no
at g nft delete table inet kiwi_gateway; look "guard gone" yes
printf '#!/bin/sh\nexit 1\n' > $W/bin/nft; chmod 755 $W/bin/nft
at g env PATH=$W/bin:$PATH bash $W/guard.sh "198.51.100.1 51820"; t $? 0 "iptables takes the guard where nft does not work"
look iptables no
kill %1 %2 2>/dev/null; rm -rf $W; [ $bad = 0 ] && echo "all ok" || { echo FAILED; exit 1; }
