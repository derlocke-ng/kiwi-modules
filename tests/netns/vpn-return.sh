#!/bin/bash
# How long until a master hears a peer again whose packets came before the VPN server's container ran: with the kernel's own
# conntrack and nftables, in network namespaces. Needs no root and none of this computer's network:
#
#   tests/netns/vpn-return.sh UNIT-FILE       kn-wg-conntrack.service as rendered; "none": how it is without the unit
#
# peer - host - box: the peer sends a packet from one port to UDP 51820 of the host every 0.2 s, as a machine on the VPN does. The
# host tracks connections; after 2 s it forwards the port to the box, as podman and Docker do at a container's start. The box
# answers. Prints how long after the forward the first answer came, and whether another port's flow stayed as it was.
set -u
unit=$(realpath "${1:?the unit file, or none}" 2>/dev/null)
[ "${IN_NS:-}" = 1 ] || { IN_NS=1 exec unshare -rUnm --propagation private bash "$0" "$@"; }
mount -t tmpfs none /run; mkdir -p /run/netns; ip link set lo up
for n in peer box; do ip netns add $n || exit 3; ip -n $n link set lo up; done
ip link add to-peer type veth peer name eth0 netns peer; ip link add to-box type veth peer name eth0 netns box
ip addr add 192.0.2.1/24 dev to-peer; ip addr add 172.20.0.1/24 dev to-box; ip link set to-peer up; ip link set to-box up
ip -n peer addr add 192.0.2.9/24 dev eth0; ip -n peer link set eth0 up; ip -n box addr add 172.20.0.3/24 dev eth0; ip -n box link set eth0 up
ip -n box route add default via 172.20.0.1; echo 1 > /proc/sys/net/ipv4/ip_forward
# the host's own firewall, as kiwi-server's: it tracks, and lets the port in
nft 'table inet kiwi { chain input { type filter hook input priority 0; policy drop; ct state established,related accept; udp dport { 51820, 9999 } accept; }; }' || exit 3
[ "$1" = none ] || { load=$(sed -n 's/^ExecStart=.bin.bash -c "\(.*\)"$/\1/p' "$unit"); [ -n "$load" ] && bash -c "$load" && bash -c "$load" || { echo "the unit's rule does not load"; exit 3; }; }     # (twice: a restart of it)
cat > /run/udp.py <<'PY'
import socket, sys, time
s, what, port = socket.socket(socket.AF_INET, socket.SOCK_DGRAM), sys.argv[1], int(sys.argv[2])
if what == "echo":
    s.bind(("0.0.0.0", port))
    while True:
        s.sendto(*s.recvfrom(99))
s.bind(("192.0.2.9", 40000 + port % 1000))
s.settimeout(0.2)
end = time.time() + float(sys.argv[3])
while time.time() < end:
    try:
        s.sendto(b"x", ("192.0.2.1", port))
        s.recvfrom(99)
    except OSError:
        time.sleep(0.01)
        continue
    print("%.2f" % time.time(), flush=True)
    if what == "once":
        break
    time.sleep(0.2)
PY
ip netns exec box python3 /run/udp.py echo 51820 & python3 /run/udp.py echo 9999 &
ip netns exec peer python3 /run/udp.py all 9999 5 > /run/other & o=$!; ip netns exec peer python3 /run/udp.py once 51820 9 > /run/back & w=$!
sleep 2; [ ! -s /run/back ] || { echo "answered before the forward"; exit 3; }
at=$(date +%s.%N); nft 'table ip box { chain pre { type nat hook prerouting priority -100; fib daddr type local udp dport 51820 dnat to 172.20.0.3:51820; }; }' || exit 3
wait $w $o; kill %1 %2 2>/dev/null
other=$(wc -l < /run/other)
awk -v a="$at" -v o="$other" '{printf "back after %.1f s; ", $1 - a} END {if (!NR) printf "not back after 7 s; "; print "the other port was answered " (o > 15 ? "all the time" : "only " o " times")}' /run/back
[ -s /run/back ] && [ "$other" -gt 15 ]
