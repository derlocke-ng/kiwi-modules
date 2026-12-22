#!/bin/bash
# One address per machine, the masters' side (kiwi-server's docs/design/one-address.md), proven with the kernel's WireGuard
# in network namespaces: each master runs the start.sh and groups.rules this repository renders for it, as wg0's PostUp,
# from a wg0.conf as kiwi-server writes it. As root in a container that is thrown away:
#
#   podman run --rm --privileged --network none -v "$PWD":/src:ro,z IMAGE bash /src/tests/netns/one-address-master.sh
#
# IMAGE has python3 with jinja2 and PyYAML, iproute, wireguard-tools, iptables-nft, iputils, dnsmasq and dig.
#
# Two masters a (10.8.0.1) and b (10.8.0.2, with 10.9.0.0/16 as its range for phones), each behind its host as a container
# is. The machines x, y and the control node c have one address on both; so have the phones with the plain WireGuard app:
# pf (group family: reaches x), pg (guests: x's port 8000), pa (devices: everything, admin) and q (quarantine: nothing).
set -u
SRC=$(cd "$(dirname "$0")/../.." && pwd)
W=$(mktemp -d /tmp/one-address-master.XXXXXX)
bad=0
ok() { echo "ok    $*"; }
no() { echo "FAIL  $*"; bad=1; }
is() { if [ "$1" = "$2" ]; then ok "$3: $1"; else no "$3: $1 (expected $2)"; fi; }
under() { if awk -v a="$1" -v b="$2" 'BEGIN {exit !(a + 0 < b + 0)}'; then ok "$3: $1"; else no "$3: $1 (expected under $2)"; fi; }
at() {      # NAMESPACE COMMAND...: with that namespace's own /sys (ip netns exec cannot mount one in a container)
    local n=$1; shift
    nsenter --net="/run/netns/$n" unshare -m --propagation private bash -c 'mount -t sysfs none /sys 2>/dev/null; exec "$@"' _ "$@"
}
N="net ha hb a b x y c pf pg pa q"
for n in $N; do ip netns add "$n"; at "$n" ip link set lo up; done
at net ip link add inet type bridge; at net ip link set inet up
plug() {    # NAMESPACE ADDRESS: onto the Internet
    ip link add "v$1" type veth peer name inet netns "$1"; ip link set "v$1" netns net
    at net ip link set "v$1" master inet up; at "$1" ip link set inet up; at "$1" ip addr add "$2" dev inet
}
declare -A PUB=([a]=203.0.113.1 [b]=203.0.113.2) AT=([a]=10.8.0.1 [b]=10.8.0.2) NAME=([a]=gate [b]=gateb) K P
declare -A VPN=([x]=10.8.0.5 [y]=10.8.0.6 [c]=10.8.0.25 [pf]=10.8.5.4 [pg]=10.8.1.9 [pa]=10.8.3.7 [q]=10.8.2.9)
plug ha 203.0.113.1/24; plug hb 203.0.113.2/24
i=10; for n in x y c pf pg pa q; do i=$((i + 1)); plug $n 203.0.113.$i/24; done
for n in a b x y c pf pg pa q; do K[$n]=$(wg genkey); P[$n]=$(wg pubkey <<<"${K[$n]}"); done
head -c 32 /dev/urandom | base64 > "$W/seed"

# ---- a master: its machine file, the wg0.conf kiwi-server renders from the network's peers, its rendered VPN server ---------
master() {  # LETTER
    local m=$1 n
    mkdir -p "$W/$m/secrets/wg-easy"; cp "$W/seed" "$W/$m/secrets/seed"
    {
        printf '[Interface]\nPrivateKey = %s\nAddress = %s/24\nListenPort = 51820\nPostUp = bash /etc/wireguard/start.sh\nPostDown = true\n' "${K[$m]}" "${AT[$m]}"
        for n in x y c pf pg pa q; do printf '\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n' "${P[$n]}" "${VPN[$n]}"; done
    } > "$W/$m/secrets/wg-easy/${NAME[$m]}.conf"
    cat > "$W/$m/m.yaml" <<Y
name: ${NAME[$m]}
domain: home
role: master
seed: secrets/seed
dns_records: [[10.8.0.1, gate.home], [10.8.0.2, gateb.home], [10.8.0.5, x.home], [10.8.0.6, y.home], [10.8.0.25, c.home], [10.8.0.25, control.c.home]]
master:
  modules: [vpn-server, dns]
  dns: { network_mode: vpn-server }
  docker_dir: $W/$m/out
  mesh_subnet: 10.8.0.0/16
  vpn-server:
    wg_easy: false
    wg_host: ${PUB[$m]}
    server_ip: ${AT[$m]}
    phones_subnet: "$([ $m = b ] && echo 10.9.0.0/16)"
    unlock_tunnels: [61005, 61006]
    admin_from_mesh: false
    groups:
      family: { subnet: 10.8.5.0/24, reach: [x] }
      guests: { subnet: 10.8.1.0/24, reach: ["x:8000"] }
      devices: { subnet: 10.8.3.0/24, reach: [all], admin: true }
      quarantine: { subnet: 10.8.2.0/24, reach: [] }
Y
    ( cd "$W/$m" && PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$SRC/lib" KIWI_MODULES_HOME="$SRC/modules" python3 -m kiwimodules render m.yaml -o out >/dev/null ) \
        || { no "${NAME[$m]}: its VPN server did not render"; exit 1; }
    local dir=$W/$m/out/km-vpn-server
    local own gw
    own=$(sed -n 's/.*--to-source \([0-9.]*\)$/\1/p' "$dir/start.sh" | head -n 1)        # its address on the stack network
    gw=$(sed -n 's/.*--to-destination \([0-9.]*\):61005$/\1/p' "$dir/start.sh" | head -n 1) # the host's there
    [ -n "$own" ] && [ -n "$gw" ] || { no "${NAME[$m]}: its start.sh names no stack network"; exit 1; }
    GW[$m]=$gw
    ip link add "s$m" netns "h$m" type veth peer name eth0 netns "$m"
    at "h$m" ip addr add "$gw/24" dev "s$m"; at "h$m" ip link set "s$m" up
    at "$m" ip addr add "$own/24" dev eth0; at "$m" ip link set eth0 up; at "$m" ip route add default via "$gw"
    for n in "h$m" "$m"; do at $n sysctl -qw net.ipv4.ip_forward=1; done
    at "h$m" iptables-nft -t nat -A PREROUTING -i inet -p udp --dport 51820 -j DNAT --to-destination "$own"
    at "h$m" iptables-nft -t nat -A POSTROUTING -o inet -j MASQUERADE
    # the container: its own /etc/wireguard and /run; wg0's PostUp is the rendered start.sh
    nsenter --net="/run/netns/$m" unshare -m --propagation private bash -c '
        mount -t sysfs none /sys 2>/dev/null; mkdir -p /etc/wireguard; mount --bind "$1" /etc/wireguard; mount -t tmpfs none /run
        wg-quick up /etc/wireguard/wg0.conf' _ "$dir" > "$W/$m/up.log" 2>&1 || no "${NAME[$m]}: wg0 did not come up: $(tail -n 3 "$W/$m/up.log")"
}
declare -A GW
master a; master b

join() {    # NAME: a machine: one address on an interface per master, the first master's route first, as the mesh app has it
    local n=$1 m
    for m in a b; do
        at $n ip link add mesh-$m type wireguard
        at $n wg set mesh-$m private-key <(echo "${K[$n]}") peer "${P[$m]}" endpoint "${PUB[$m]}:51820" persistent-keepalive 25 \
            allowed-ips "10.8.0.0/16$([ $m = b ] && echo ,10.9.0.0/16)"
        at $n ip addr add "${VPN[$n]}/32" dev mesh-$m; at $n ip link set mesh-$m up mtu 1380
        at $n ip route add 10.8.0.0/16 dev mesh-$m src "${VPN[$n]}" metric $([ $m = a ] && echo 10 || echo 20)
        at $n ip route add "${AT[$m]}/32" dev mesh-$m src "${VPN[$n]}"
    done
    at $n ip route add 10.9.0.0/16 dev mesh-b src "${VPN[$n]}"
    at $n sysctl -qw net.ipv4.conf.all.rp_filter=2
}
phone() {   # NAME: the plain WireGuard app: one interface, one address, a peer per master with that master's range
    local n=$1
    at $n ip link add wg0 type wireguard
    at $n wg set wg0 private-key <(echo "${K[$n]}") peer "${P[a]}" endpoint "${PUB[a]}:51820" allowed-ips 10.8.0.0/16 persistent-keepalive 25 \
        peer "${P[b]}" endpoint "${PUB[b]}:51820" allowed-ips 10.9.0.0/16 persistent-keepalive 25
    at $n ip addr add "${VPN[$n]}/32" dev wg0; at $n ip link set wg0 up mtu 1380
    at $n ip route add 10.8.0.0/16 dev wg0 src "${VPN[$n]}"; at $n ip route add 10.9.0.0/16 dev wg0 src "${VPN[$n]}"
}
through() { # NAME a|b|both: what the mesh app's watch does when a master does not answer
    at "$1" ip route del 10.8.0.0/16 dev mesh-a 2>/dev/null; at "$1" ip route del 10.8.0.0/16 dev mesh-b 2>/dev/null
    case $2 in a|both) at "$1" ip route add 10.8.0.0/16 dev mesh-a src "${VPN[$1]}" metric 10 ;; esac
    case $2 in b|both) at "$1" ip route add 10.8.0.0/16 dev mesh-b src "${VPN[$1]}" metric 20 ;; esac
}
for n in x y c q; do join $n; done              # (q is a machine in a group that reaches nothing, as a new one is before its first apply)
for n in pf pg pa; do phone $n; done
cat > "$W/serve.py" <<'P'
import socket, sys, threading, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((sys.argv[3] if len(sys.argv) > 3 else "0.0.0.0", int(sys.argv[1]))); s.listen(8)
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
    c = socket.create_connection((sys.argv[1], int(sys.argv[2])), 3)
except OSError as e:
    print("refused 0 0.0 %s" % e); sys.exit(0)
c.settimeout(float(sys.argv[4]) if len(sys.argv) > 4 else 20); end = time.time() + float(sys.argv[3]); last = time.time(); gap = 0.0; want = 0; buf = b""; said = "same"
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
serve() { mkdir -p "$W/$1"; at "$1" python3 "$W/serve.py" "$2" "$W/$1/seen.$2" ${3:-} & }
get() { at "$1" python3 "$W/get.py" "$2" "$3" "${4:-1}" ${5:-}; }
word() { get "$@" | cut -d' ' -f1; }
for n in x y; do serve $n 8000; serve $n 8001; done; serve q 8000; serve c 8000
for m in a b; do serve "h$m" 61005 "${GW[$m]}"; done        # x waits at boot: its boot system's tunnel on each master's host
for n in x y c q; do at $n ping -c 1 -W 3 -I mesh-a 10.8.0.1 >/dev/null; at $n ping -c 1 -W 3 -I mesh-b 10.8.0.2 >/dev/null; done
sleep 1

echo "== 1 one address through either master"
is "$(word c 10.8.0.5 8000)" same "the control node reads from x through the first master"
through c b; through x b
is "$(word c 10.8.0.5 8000)" same "and through the second, at the same address"
is "$(tail -n 1 "$W/x/seen.8000")" 10.8.0.25 "x sees it come from its one address"
through c both; through x both

echo "== 2 a phone with the plain WireGuard app: the second master translates its range"
is "$(word pf 10.8.0.5 8000)" same "through the first master, at x's address"
is "$(tail -n 1 "$W/x/seen.8000")" 10.8.5.4 "x sees the phone's one address"
is "$(word pf 10.9.0.5 8000)" same "through the second master, at x's place in its range for phones"
is "$(tail -n 1 "$W/x/seen.8000")" 10.9.5.4 "x sees the phone at its place in that range (and answers through the second master)"
at ha ip link set inet down; sleep 1
is "$(word pf 10.9.0.5 8000)" same "with the first master gone"
at ha ip link set inet up; sleep 1

echo "== 3 the access rules hold on every path"
for t in "10.8.0.6 the first master" "10.9.0.6 the second master"; do set -- $t
    is "$(word pf $1 8000)" refused "family reaches x only: y through $2 $3 $4"; done
for t in "10.8.0.5 the first master" "10.9.0.5 the second master"; do set -- $t
    is "$(word pg $1 8000)" same "guests reach x's port 8000 through $2 $3 $4"
    is "$(word pg $1 8001)" refused "and not its port 8001"; done
is "$(word pa 10.9.0.6 8001)" same "devices reach everything, through the second master too"
is "$(word q 10.8.0.5 8000)" refused "quarantine reaches nothing"
is "$(word q 10.8.0.25 8000)" refused "not the control node either: it cannot open a connection to it"
is "$(word c 10.8.2.9 8000)" same "the control node reaches a machine in quarantine"

echo "== 4 names at the second master: the address of the range a question came in on"
mkdir -p "$W/b/names"; printf '10.8.0.5 x.home\n10.9.0.5 x.home\n10.8.0.6 y.home\n10.9.0.6 y.home\n' > "$W/b/names/zone.hosts"
at b dnsmasq --conf-file=/dev/null --no-daemon --no-resolv --no-hosts --hostsdir="$W/b/names" --localise-queries --txt-record=who.home,second --local-ttl=30 --user=root >"$W/b/dns.log" 2>&1 &
sleep 1
is "$(at b ip -4 -o addr show dev wg0 | awk '{print $4}' | sort | tr '\n' ' ')" "10.8.0.2/16 10.8.254.53/16 10.9.0.2/16 " "wg0's addresses there"
is "$(at c dig +short +time=2 +tries=1 @10.8.0.2 x.home | tr '\n' ' ')" "10.8.0.5 " "a machine asks at 10.8.0.2"
is "$(at pf dig +short +time=2 +tries=1 @10.9.0.2 x.home | tr '\n' ' ')" "10.9.0.5 " "a phone asks at 10.9.0.2"
is "$(at pg dig +short +time=2 +tries=1 +tcp @10.9.0.2 y.home | tr '\n' ' ')" "10.9.0.6 " "and over TCP"
# what the master asks itself: its host and its containers at its stack address, what runs beside the VPN server at
# 127.0.0.1. Each time the one address, never the one in the range for phones, which leads nowhere from the master
own=$(sed -n 's/.*--to-source \([0-9.]*\)$/\1/p' "$W/b/out/km-vpn-server/start.sh" | head -n 1)
for i in 1 2 3 4; do
    is "$(at hb dig +short +time=2 +tries=1 @"$own" x.home | tr '\n' ' ')" "10.8.0.5 " "the second master's host asks at the stack address ($i)"
done
for i in 1 2 3 4; do
    is "$(at b dig +short +time=2 +tries=1 @127.0.0.1 x.home | tr '\n' ' ')" "10.8.0.5 " "beside its VPN server, at 127.0.0.1 ($i)"
done
is "$(at hb dig +short +time=2 +tries=1 +tcp @"$own" y.home | tr '\n' ' ')" "10.8.0.6 " "and over TCP"

echo "== 4b one address for the DNS server, the same on both masters"
mkdir -p "$W/a/names"; printf '10.8.0.5 x.home\n10.8.0.6 y.home\n' > "$W/a/names/zone.hosts"
at a dnsmasq --conf-file=/dev/null --no-daemon --no-resolv --no-hosts --hostsdir="$W/a/names" --txt-record=who.home,first --local-ttl=30 --user=root >"$W/a/dns.log" 2>&1 &
sleep 1
ask() { at "$1" dig +short +time=2 +tries=1 "${@:3}" @10.8.254.53 "$2" | tr '\n' ' '; }
for w in b both; do through c $w; [ $w = b ] && m=second || m=first
    is "$(ask c x.home)" "10.8.0.5 " "a machine asks at 10.8.254.53 through the $m master: one answer"
    is "$(ask c y.home +tcp)" "10.8.0.6 " "and over TCP"
    is "$(ask c who.home -t TXT)" "\"$m\" " "it was the $m master"
done
is "$(ask pg x.home)" "10.8.0.5 " "a phone of a group that reaches one port only"
is "$(ask q x.home)" "10.8.0.5 " "a machine in quarantine, as at the master's own address"
is "$(at pf dig +short +time=2 +tries=1 @10.9.254.53 x.home | tr '\n' ' ')" "10.8.0.5 " "at its place in the range for phones it answers too, with the VPN subnet's address"
serve a 8090; serve a 9443; sleep 0.5
is "$(word pa 10.8.0.1 8090)" same "an admin phone reaches another port of the first master at 10.8.0.1"
is "$(word pa 10.8.254.53 8090)" refused "and not at 10.8.254.53"
is "$(at pa ping -c 1 -W 2 10.8.254.53 >/dev/null 2>&1 && echo yes)" yes "which answers a ping"
is "$(at a ip -o route get 10.8.0.25 | sed -n 's/.* src \([^ ]*\).*/\1/p')$(at b ip -o route get 10.8.0.25 | sed -n 's/.* src \([^ ]*\).*/ \1/p')" "10.8.0.1 10.8.0.2" "what a master sends itself leaves from its own address"
echo "== 5 NAME-boot: an address of its own on both masters, port 22, for who may unlock and while the machine waits"
is "$(word c 10.8.240.5 22)" same "the control node reaches x-boot (10.8.240.5) through the first master"
through c b
is "$(word c 10.8.240.5 22)" same "and through the second"
through c both
is "$(word pa 10.8.240.5 22)" same "a phone of an admin group, through the first master"
is "$(word pa 10.9.240.5 22)" same "and through the second, at its place in the range for phones"
is "$(word pg 10.8.240.5 22)" refused "a phone of another group"
is "$(word pg 10.9.240.5 22)" refused "and through the second master"
is "$(word x 10.8.240.5 22)" refused "another machine"
is "$(word c 10.8.240.6 22)" refused "y-boot while y does not wait"
is "$(word c 10.8.240.7 22)" refused "an address nobody was given"
is "$(word c 10.8.240.5 8000)" refused "another port of x-boot"
is "$(word c 10.8.0.1 61005)" refused "the port at the master's own address, as it was before"

echo "== 6 answers to the control node go on through the other master, which never saw the connection start"
( sleep 2; at ha ip link set inet down; through c b; through q b ) &
got=$(get c 10.8.2.9 8000 9 8); wait $!
is "${got%% *}" same "the control node reads from a machine in quarantine while the first master goes away"; under "${got##* }" 7 "its longest silence, s"
at ha ip link set inet up; through c both; through q both; sleep 2
# without the rule: the same, and the transfer stops (why the rule is there)
at b iptables-nft -D KIWI_GROUPS_FWD -d 10.8.0.25 -p tcp ! --syn -j ACCEPT
( sleep 2; at ha ip link set inet down; through c b; through q b ) &
got=$(get c 10.8.2.9 8000 9 6); wait $!
is "${got%% *}" stalled "the same without the rule"
at ha ip link set inet up
grep -h "FAIL\|rror\|not found" "$W"/[ab]/up.log 2>/dev/null && no "a master's start.sh said something it should not"
[ -z "${KEEP:-}" ] || { echo "kept: $W"; cat "$W/b/dns.log"; for m in a b; do echo "--- $m"; cat "$W/$m/up.log"; at $m iptables-nft -t nat -S; at $m iptables-nft -S FORWARD; done; }
kill $(jobs -p) 2>/dev/null; pkill -f "$W/" 2>/dev/null; pkill dnsmasq 2>/dev/null
exit $bad
