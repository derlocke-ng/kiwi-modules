#!/bin/bash
# A master at home behind the line's router, which forwards its WireGuard port (kiwi-server docs/design/master-at-home.md),
# with the kernel's WireGuard in network namespaces: the mesh app of a machine at the same site dials it at its LAN address
# (the site file's line `@master`), goes back to its public endpoint after two misses there, tries the LAN address again
# after a wait that doubles, and a try without an answer moves no route to the other master. A try never costs the tunnel
# that works: silent in the middle of one, also with the master's name not to be looked up and with the watch started again
# in it, the tunnel is back at the address it had, and the master answers. It needs root: on a Linux VM
# (on-vm.sh says what it has, and NETNS_SSH):
#
#   tests/netns/lan-endpoint.sh root@ADDRESS        or NETNS_VM=root@ADDRESS
#
# The router r (203.0.113.8 outside, 192.168.1.1 in the LAN) forwards UDP 51820 to the master a (192.168.1.2) and sends its own
# address back into the LAN only when told to. The master b is outside (203.0.113.2). n (192.168.1.20) is at the same site.
set -u
[ -z "${1:-${NETNS_VM:-}}" ] || exec "$(dirname "$0")/on-vm.sh" "${1:-$NETNS_VM}" "$0"
[ "$(id -u)" = 0 ] && [ -z "$(ip -o link show | grep -v -e ': lo:' -e '@NONE:')" ] || { sed -n '2,8p' "$0"; exit 2; }
SRC=$(cd "$(dirname "$0")/../.." && pwd)
W=$(mktemp -d /tmp/lan-endpoint.XXXXXX)
mkdir -p /var/lib/kiwi-mesh; mount -t tmpfs none /var/lib/kiwi-mesh
bad=0
ok() { echo "ok    $*"; }
no() { echo "FAIL  $*"; bad=1; }
is() { if [ "$1" = "$2" ]; then ok "$3: $1"; else no "$3: $1 (expected $2)"; fi; }
under() { if awk -v a="$1" -v b="$2" 'BEGIN {exit !(a ~ /^[0-9]/ && a + 0 < b + 0)}'; then ok "$3: $1"; else no "$3: $1 (expected under $2)"; fi; }
at() { local n=$1; shift; nsenter --net="/run/netns/$n" unshare -m --propagation private bash -c 'mount -t sysfs none /sys 2>/dev/null; exec "$@"' _ "$@"; }
for n in net r a b n; do ip netns add $n; at $n ip link set lo up; done
at net ip link add inet type bridge; at net ip link add home type bridge; at net ip link set inet up; at net ip link set home up
plug() { ip link add "v$1$3" type veth peer name "$3" netns "$1"; ip link set "v$1$3" netns net; at net ip link set "v$1$3" master "$2" up; at "$1" ip link set "$3" up; }
plug r inet inet; plug r home lan; plug b inet inet; plug a home lan; plug n home lan
at r ip addr add 203.0.113.8/24 dev inet; at r ip addr add 192.168.1.1/24 dev lan; at r sysctl -qw net.ipv4.ip_forward=1
at r iptables-nft -t nat -A POSTROUTING -o inet -j MASQUERADE
at r iptables-nft -t nat -A PREROUTING -i inet -p udp --dport 51820 -j DNAT --to-destination 192.168.1.2
# what the router would send back into the LAN for its public address; without it (the DROP) nothing comes back. (Translated
# from the start: a connection the router has seen keeps what it was, and a rule added later would not count for it)
at r iptables-nft -t nat -A PREROUTING -i lan -d 203.0.113.8 -p udp --dport 51820 -j DNAT --to-destination 192.168.1.2
at r iptables-nft -t nat -A POSTROUTING -o lan -s 192.168.1.0/24 -d 192.168.1.2 -p udp --dport 51820 -j MASQUERADE
at r iptables-nft -A FORWARD -i lan -o lan -j DROP
hairpin() { at r iptables-nft -D FORWARD -i lan -o lan -j DROP; }      # the router sends its public address back into the LAN
at a ip addr add 192.168.1.2/24 dev lan; at a ip route add default via 192.168.1.1
at n ip addr add 192.168.1.20/24 dev lan; at n ip route add default via 192.168.1.1
at b ip addr add 203.0.113.2/24 dev inet
KEY=$(wg genkey); BKEY=$(wg genkey); NKEY=$(wg genkey)
for i in "a $KEY 10.8.0.1" "b $BKEY 10.8.0.2"; do
    read -r m k vpn <<<"$i"
    at $m ip link add wg0 type wireguard; at $m wg set wg0 private-key <(echo "$k") listen-port 51820 peer "$(wg pubkey <<<"$NKEY")" allowed-ips 10.8.0.5/32
    at $m ip addr add "$vpn/16" dev wg0; at $m ip link set wg0 up mtu 1380
done
mkdir -p "$W/bin" "$W/secrets" "$W/network"
cat > "$W/bin/networkctl" <<'S'
#!/bin/bash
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
printf '#!/bin/bash\ncase "$*" in *firewalld*) exit 1 ;; esac\nexit 0\n' > "$W/bin/systemctl"
printf '#!/bin/bash\necho yes\n' > "$W/bin/timedatectl"
printf '#!/bin/bash\n[ "$1" = vpn.example.org ] && echo "203.0.113.8 STREAM"\n' > "$W/bin/resolve"
cat > "$W/bin/install" <<'S'
#!/bin/bash
a=(); while [ $# -gt 0 ]; do case $1 in -o|-g) shift 2 ;; *) a+=("$1"); shift ;; esac; done
exec /usr/bin/install "${a[@]}"
S
chmod 0755 "$W"/bin/*
head -c 32 /dev/urandom | base64 > "$W/secrets/seed"
for i in "$KEY vpn.example.org 10.8.0.1 " "$BKEY 203.0.113.2 10.8.0.2 @b"; do
    read -r k end dns suffix <<<"$i"
    printf '[Interface]\nPrivateKey = %s\nAddress = 10.8.0.5/24\nDNS = %s\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = %s:51820\n' \
        "$NKEY" "$dns" "$(wg pubkey <<<"$k")" "$end" > "$W/secrets/n.home$suffix.conf"
done
cat > "$W/n.yaml" <<Y
name: n
domain: home
role: node
master_ip: 10.8.0.1
seed: secrets/seed
node:
  modules: [mesh]
  docker_dir: $W/out
  wg_mtu: 1380
  mesh:
    config_b: secrets/n.home@b.conf
    master_b: 10.8.0.2
    mesh_b: 10.9.0.0/16
Y
( cd "$W" && PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$SRC/lib" KIWI_MODULES_HOME="$SRC/modules" python3 -m kiwimodules render n.yaml -o out >/dev/null ) \
    || { no "the mesh app did not render"; exit 1; }
mesh() { at n env PATH="$W/bin:$PATH" KIWI_MESH_NETWORKD="$W/network" KIWI_MESH_NEAR="$W/peers" KIWI_MESH_STATE="$W/state" KIWI_MESH_AT="$W/standby" \
    KIWI_MESH_CLOCK="$W/clock" KIWI_MESH_RESOLVER="$W/bin/resolve" KIWI_MESH_LAN_WAIT=4 KIWI_MESH_STEADY=60 bash "$W/out/kiwi/mesh.sh" "$@"; }
goes() { at n wg show kiwi-mesh-a endpoints 2>/dev/null | cut -f2; }
until_goes() { # ADDRESS:PORT SECONDS: how long until the first master's tunnel goes there
    local i; for i in $(seq 0 $(( $2 * 5 ))); do [ "$(goes)" = "$1" ] && { awk -v i="$i" 'BEGIN {printf "%.1f", i / 5}'; return 0; }; sleep 0.2; done; echo never
}
answers() { at n ping -c 1 -W 2 -I kiwi-mesh-a 10.8.0.1 >/dev/null 2>&1 && echo yes || echo no; }
moved() { grep -c "the master 10.8.0.1 did not answer twice: the VPN goes through" "$W/watch.log"; }
echo "@master 10.8.0.1 192.168.1.2:51820" > "$W/peers"; chmod 0600 "$W/peers"

echo "== 1 the router does not send its public address back into the LAN"
mesh > "$W/mesh.log" 2>&1 || no "mesh.sh failed: $(tail -n 2 "$W/mesh.log")"
is "$(goes)" 203.0.113.8:51820 "the main run connects the first master's tunnel to its public endpoint"
mesh watch >> "$W/watch.log" 2>&1 &
under "$(until_goes 192.168.1.2:51820 5)" 3 "the watch dials the master at its LAN address after, s"
is "$(answers)" yes "the master answers there"
mesh >> "$W/mesh.log" 2>&1
is "$(goes)" 192.168.1.2:51820 "a main run again (an apply) leaves it there"
is "$(answers)" yes "and the master answers"

echo "== 2 the LAN address goes silent, the router sends the public one back"
hairpin; at a iptables-nft -I INPUT -i lan -s 192.168.1.20 -p udp --dport 51820 -j DROP
under "$(until_goes 203.0.113.8:51820 8)" 5 "two misses at the LAN address: at the public endpoint after, s"
sleep 2; is "$(answers)" yes "the master answers there"
sleep 5; before=$(moved)
grep -q "does not answer at 192.168.1.2:51820 in the LAN" <(sleep 12; cat "$W/watch.log") && ok "the LAN address was tried again, and got no answer" || no "no try of the LAN address"
is "$(moved)" "$before" "the tries moved no route to the second master"
is "$(goes)" 203.0.113.8:51820 "the tunnel is at the public endpoint between the tries"

echo "== 3 the LAN address answers again"
at a iptables-nft -D INPUT -i lan -s 192.168.1.20 -p udp --dport 51820 -j DROP
under "$(until_goes 192.168.1.2:51820 40)" 35 "dialled at the LAN address again after, s"
sleep 2; is "$(answers)" yes "the master answers there"

echo "== 4 the line is not in the site file any more (the control node did not hear the master for a while)"
: > "$W/peers"
sleep 12; is "$(goes)" 192.168.1.2:51820 "the tunnel that works at the LAN address stays there"
is "$(answers)" yes "the master answers there"
at a iptables-nft -I INPUT -i lan -s 192.168.1.20 -p udp --dport 51820 -j DROP
under "$(until_goes 203.0.113.8:51820 8)" 5 "silent there: at the public endpoint after, s"
sleep 2; is "$(answers)" yes "the master answers there"
at a iptables-nft -D INPUT -i lan -s 192.168.1.20 -p udp --dport 51820 -j DROP
sleep 12; is "$(goes)" 203.0.113.8:51820 "and nothing is tried at the LAN address any more"

echo "== 5 a line that is not a master's LAN address"
for l in "@master 10.8.0.1 203.0.113.8:51820" "@master 10.8.0.1 10.8.0.9:51820" "@master 10.8.0.1 192.168.1.2:0" "@master 10.8.0.1 192.168.1.2" "@master 10.8.0.1 192.168.1.2:51820 x"; do
    echo "$l" > "$W/peers"; sleep 11
    is "$(goes)" 203.0.113.8:51820 "$l: the tunnel stays"
done
is "$(grep -c "is no master's LAN address: left out" "$W/watch.log")" 5 "each said once"
echo "== 6 a try that gets no answer, and the master's name cannot be looked up (no DNS, or DNS only through the VPN)"
pkill -f "$W/out/kiwi/mesh.sh watch"; sleep 1
printf '#!/bin/bash\nexit 2\n' > "$W/bin/resolve"
at a iptables-nft -I INPUT -i lan -s 192.168.1.20 -p udp --dport 51820 -j DROP
echo "@master 10.8.0.1 192.168.1.2:51820" > "$W/peers"
is "$(goes)" 203.0.113.8:51820 "the tunnel is at the public endpoint"
is "$(answers)" yes "and the master answers there"
# a ping every 0.2 s through the tunnel all the while: the longest run without an answer
at n bash -c 'while :; do ping -c 1 -W 0.2 -I kiwi-mesh-a 10.8.0.1 >/dev/null 2>&1 && echo y || echo n; sleep 0.2; done' > "$W/gap.log" 2>&1 &
gap=$!
mesh watch >> "$W/watch.log" 2>&1 &
under "$(until_goes 192.168.1.2:51820 5)" 3 "the watch tries the LAN address after, s"
under "$(until_goes 203.0.113.8:51820 8)" 5 "no answer: back at the address it had after, s"
sleep 2; is "$(answers)" yes "the master answers there"
grep -q "is tried at its LAN address: the VPN goes through 10.8.0.2 meanwhile" "$W/watch.log" && ok "the VPN through the second master during the try" \
    || no "the VPN stayed with the first master during the try"

echo "== 7 the watch ends in the middle of a try and starts again, the name still unknown"
under "$(until_goes 192.168.1.2:51820 15)" 12 "the next try after, s"
pkill -f "$W/out/kiwi/mesh.sh watch"
is "$(goes)" 192.168.1.2:51820 "the watch ended with the tunnel at the LAN address"
mesh watch >> "$W/watch.log" 2>&1 &
under "$(until_goes 203.0.113.8:51820 8)" 5 "the new watch: back at the address it had after, s"
sleep 2; is "$(answers)" yes "the master answers there"
kill "$gap" 2>/dev/null; wait "$gap" 2>/dev/null
longest=$(awk '$1 == "n" {r++; if (r > m) m = r; next} {r = 0} END {printf "%.1f", m * 0.4}' "$W/gap.log")
under "$longest" 4 "the longest time without an answer through the tunnel in 6 and 7, s"
at a iptables-nft -D INPUT -i lan -s 192.168.1.20 -p udp --dport 51820 -j DROP
grep -H "line [0-9]*:\|unbound\|command not found\|syntax error" "$W/watch.log" "$W/mesh.log" && no "mesh.sh said something it should not"
echo "      what the watch said:"; sed 's/^/      /' "$W/watch.log"
kill $(jobs -p) 2>/dev/null; pkill -f "$W/" 2>/dev/null
exit $bad
