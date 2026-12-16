#!/bin/bash
# The VPN server's groups.rules with the real kernel, in network namespaces of their own (no root, no network of this computer):
#
#   tests/netns/groups-rules.sh GROUPS.RULES [CONTROL_IP]
#
# GROUPS.RULES: the rendered file of a master whose VPN is 10.8.0.0/16, with a group `pentest` 10.8.2.0/24 that reaches nothing.
# Four computers: the master, the control node (10.8.0.25), another machine (10.8.0.31) and a peer of that group (10.8.2.9), as a
# machine's one-time way onto the VPN is. Expected: the control node reaches the peer, and nothing else gets through, in no direction.
set -eu
rules=$(realpath "$1"); control=${2:-10.8.0.25}
[ "${IN_NS:-}" = 1 ] || { w=$(mktemp -d /tmp/groups-rules.XXXXXX); trap 'rm -rf "$w"' EXIT; cp "$rules" "$w/rules"; cp "$0" "$w/run.sh"
    IN_NS=1 unshare -rUnm --propagation private bash "$w/run.sh" "$w/rules" "$control"; exit; }
set +e
mount -t tmpfs none /run; mkdir -p /run/netns
for n in master control peer other; do ip netns add $n; ip -n $n link set lo up; done
put() { ip link add m$1 type veth peer name e$1; ip link set m$1 netns master; ip link set e$1 netns $1
        ip -n $1 addr add $2/32 dev e$1; ip -n $1 link set e$1 up; ip -n master addr add 10.8.0.1/32 dev m$1; ip -n master link set m$1 up
        ip -n master route add $2/32 dev m$1; ip -n $1 route add 10.8.0.1/32 dev e$1; ip -n $1 route add 10.8.0.0/16 via 10.8.0.1 dev e$1 onlink; }
put control "$control"; put peer 10.8.2.9; put other 10.8.0.31
ip netns exec master sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
serve() { ip netns exec $1 python3 -m http.server --bind 0.0.0.0 $2 >/dev/null 2>&1 & }
serve peer 22; serve control 443; serve other 443; sleep 2
bad=0
t() { # FROM TO PORT yes|no WORDS
    if ip netns exec $1 timeout 3 python3 -c "import socket; socket.create_connection(('$2',$3),2).close()" 2>/dev/null; then got=yes; else got=no; fi
    [ $got = $4 ] && echo "ok    $5: $got" || { echo "FAIL  $5: $got"; bad=1; }; }
all() { t control 10.8.2.9 22 $1 "the control node reaches the peer"; t peer "$control" 443 $2 "the peer reaches the control node"
        t peer 10.8.0.31 443 $2 "the peer reaches another machine"; t other 10.8.2.9 22 $2 "another machine reaches the peer"; }
echo "== no rules: everything gets through"; all yes yes
ip netns exec master iptables-nft-restore --noflush < "$rules" || { echo "FAIL  the rules do not load"; bad=1; }
ip netns exec master iptables-nft -A FORWARD -j KIWI_GROUPS_FWD
echo "== with the rules"; all yes no
kill $(jobs -p) 2>/dev/null
exit $bad
