#!/bin/bash
# A PC at home (kiwi-server's docs/design/pc-at-home.md), the masters' side, proven with the kernel's WireGuard in network namespaces:
# each master runs the start.sh, run.sh, groups.rules, masters.sh and home.sh this repository renders for it. Needs no root (in namespaces
# of its own) and none of this computer's network:
#
#   tests/netns/home-ticket.sh [show]         show: at the end the rules, routes and logs of both masters
#
# It needs python3 with jinja2 and PyYAML, iproute, wireguard-tools, iptables-nft and iputils.
#
# Two masters a (10.8.0.1) and b (10.8.0.2, 10.9.0.0/16 as its range for phones), each behind its host as a container is. Nodes on both:
# g and h, the gateway nodes of one site (here a plain WireGuard each, that passes on what comes from the PC), and o and q elsewhere. The PC p
# (10.8.3.4) has a connection to each master, as a desktop has, and a WireGuard peer for each gateway node.
set -u
SRC=$(cd "$(dirname "$0")/../.." && pwd)
[ "${IN_NS:-}" = 1 ] || { IN_NS=1 exec unshare -rUnm --propagation private bash "$0" "$@"; }
mount -t tmpfs none /run; mkdir -p /run/netns; ip link set lo up 2>/dev/null
W=$(mktemp -d /tmp/home-ticket.XXXXXX)
trap 'rm -rf "$W"' EXIT
bad=0
ok() { echo "ok    $*"; }
no() { echo "FAIL  $*"; bad=1; }
is() { if [ "$1" = "$2" ]; then ok "$3: $1"; else no "$3: $1 (expected $2)"; fi; }
under() { if awk -v a="$1" -v b="$2" 'BEGIN {exit !(a ~ /^[0-9.]+$/ && a + 0 < b + 0)}'; then ok "$3: $1"; else no "$3: $1 (expected under $2)"; fi; }
at() { local n=$1; shift; nsenter --net="/run/netns/$n" "$@"; }
up_s() { local u; read -r u _ < /proc/uptime; echo "$u"; }
until_ok() {    # SECONDS COMMAND...: how long until the command succeeds, or "never"
    local most=$1 t0 t; shift; t0=$(up_s)
    while :; do
        if "$@" >/dev/null 2>&1; then t=$(up_s); awk -v a="$t0" -v b="$t" 'BEGIN {printf "%.1f\n", b - a}'; return 0; fi
        t=$(up_s); if awk -v a="$t0" -v b="$t" -v m="$most" 'BEGIN {exit !(b - a > m)}'; then echo never; return 1; fi
        sleep 0.3
    done
}
# the VPN server's image has busybox; without one here, a stand-in for `busybox nc -lk -p PORT -s ADDRESS -e COMMAND...`
if [[ $(busybox nc --help 2>&1) == *'-e PROG'* ]]; then echo "nc: busybox"
else mkdir -p "$W/bin"; PATH=$W/bin:$PATH; cat > "$W/bin/busybox" <<'P'
#!/usr/bin/env python3
import socket, subprocess, sys
a = sys.argv[2:]; s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((a[a.index("-s") + 1], int(a[a.index("-p") + 1]))); s.listen(8)
while True:
    c, _ = s.accept(); subprocess.run(a[a.index("-e") + 1:], stdin=c, stdout=c); c.close()
P
    chmod +x "$W/bin/busybox"; echo "nc: a stand-in (no busybox here)"
fi


N="net ha hb a b g h o q p"
for n in $N; do ip netns add "$n" || exit 1; at "$n" ip link set lo up; done
at net ip link add inet type bridge; at net ip link set inet up
plug() {    # NAMESPACE ADDRESS: onto the Internet
    ip link add "v$1" type veth peer name inet netns "$1"; ip link set "v$1" netns net
    at net ip link set "v$1" master inet up; at "$1" ip link set inet up; at "$1" ip addr add "$2" dev inet
}
declare -A PUB=([a]=203.0.113.1 [b]=203.0.113.2 [g]=203.0.113.11 [h]=203.0.113.12 [o]=203.0.113.13 [q]=203.0.113.15 [p]=203.0.113.14)
declare -A AT=([a]=10.8.0.1 [b]=10.8.0.2) ASK=([a]=10.8.0.1 [b]=10.9.0.2) NAME=([a]=gate [b]=gateb) K P GW TICKET_KEY
declare -A VPN=([g]=10.8.0.5 [h]=10.8.0.6 [o]=10.8.0.4 [q]=10.8.0.7 [p]=10.8.3.4)
PEERS="g h o q p"
plug ha 203.0.113.1/24; plug hb 203.0.113.2/24
for n in $PEERS; do plug "$n" "${PUB[$n]}/24"; done
for n in a b $PEERS x; do K[$n]=$(wg genkey); P[$n]=$(wg pubkey <<<"${K[$n]}"); done
for m in a b; do TICKET_KEY[$m]=$(head -c 32 /dev/urandom | sha256sum | cut -c1-64); done
PSK=$(wg genpsk)
head -c 32 /dev/urandom | base64 > "$W/seed"

render() {  # LETTER: its machine file and its VPN server, rendered
    local m=$1 o=b; [ "$m" = a ] || o=a
    cat > "$W/$m/m.yaml" <<Y
name: ${NAME[$m]}
domain: home
role: master
seed: secrets/seed
dns_records: [[10.8.0.1, gate.home], [10.8.0.2, gateb.home], [10.8.0.4, o.home], [10.8.0.5, g.home], [10.8.0.6, h.home], [10.8.0.7, q.home]]
master:
  modules: [vpn-server, dns]
  dns: { network_mode: vpn-server }
  docker_dir: $W/$m/out
  mesh_subnet: 10.8.0.0/16
  vpn-server:
    wg_host: ${PUB[$m]}
    server_ip: ${AT[$m]}
    phones_subnet: "$([ "$m" = b ] && echo 10.9.0.0/16)"
    unlock_tunnels: [61005]
    admin_from_mesh: false
    home_key: "${TICKET_KEY[$m]}"
    other_master: { name: ${NAME[$o]}, address: ${AT[$o]}, endpoint: "${PUB[$o]}:51823", public_key: "${P[$o]}" }
    other_master_psk: "$PSK"
    groups:
      web: { subnet: 10.8.3.0/24, reach: ["o:8000", "q"], peers: false }
Y
    ( cd "$W/$m" && rm -rf out && PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$SRC/lib" KIWI_MODULES_HOME="$SRC/modules" python3 -m kiwimodules render m.yaml -o out >/dev/null ) \
        || { no "${NAME[$m]}: its VPN server did not render"; exit 1; }
}
master() {  # LETTER: its container, with wg0 up; wg0's PostUp is the rendered start.sh
    local m=$1 n own gw
    mkdir -p "$W/$m/secrets/wg-easy" "$W/$m/wg"; cp "$W/seed" "$W/$m/secrets/seed"
    {
        printf '[Interface]\nPrivateKey = %s\nAddress = %s/24\nListenPort = 51820\nPostUp = bash /etc/wireguard/start.sh\nPostDown = true\n' "${K[$m]}" "${AT[$m]}"
        for n in $PEERS; do printf '\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n' "${P[$n]}" "${VPN[$n]}"; done
    } > "$W/$m/secrets/wg-easy/${NAME[$m]}.conf"
    render "$m"
    cp "$W/$m/out/km-vpn-server/"* "$W/$m/wg/" 2>/dev/null
    own=$(sed -n 's/.*--to-source \([0-9.]*\)$/\1/p' "$W/$m/wg/start.sh" | head -n 1)        # its address on the stack network
    gw=$(sed -n 's/.*--to-destination \([0-9.]*\):61005$/\1/p' "$W/$m/wg/start.sh" | head -n 1) # the host's there
    [ -n "$own" ] && [ -n "$gw" ] || { no "${NAME[$m]}: its start.sh names no stack network"; exit 1; }
    GW[$m]=$gw
    ip link add "s$m" netns "h$m" type veth peer name eth0 netns "$m"
    at "h$m" ip addr add "$gw/24" dev "s$m"; at "h$m" ip link set "s$m" up
    at "$m" ip addr add "$own/24" dev eth0; at "$m" ip link set eth0 up; at "$m" ip route add default via "$gw"
    for n in "h$m" "$m"; do at "$n" sysctl -qw net.ipv4.ip_forward=1; done
    grep -q 'net.ipv4.conf.all.rp_filter=2' "$W/$m/out/docker-compose.yml" || no "${NAME[$m]}: the compose file does not set rp_filter"
    at "$m" sysctl -qw net.ipv4.conf.default.rp_filter=1; at "$m" sysctl -qw net.ipv4.conf.all.rp_filter=2     # (a host with strict ones)
    for i in 51820 51823; do at "h$m" iptables-nft -t nat -A PREROUTING -i inet -p udp --dport $i -j DNAT --to-destination "$own"; done
    at "h$m" iptables-nft -t nat -A POSTROUTING -o inet -j MASQUERADE
    start "$m"
}
start() {   # LETTER: its container's own run.sh, which brings wg0 up and loads a changed wg0.conf (its own /etc/wireguard, /run and /dev/shm)
    nsenter --net="/run/netns/$1" unshare -m --propagation private bash -c '
        mkdir -p /etc/wireguard /dev/shm; mount --bind "$1" /etc/wireguard; mount -t tmpfs none /run; mount -t tmpfs none /dev/shm
        exec bash /etc/wireguard/run.sh' _ "$W/$1/wg" > "$W/$1/up.log" 2>&1 &
    until_ok 20 grep -q 'wg0 is up' "$W/$1/up.log" >/dev/null || no "${NAME[$1]}: wg0 did not come up: $(tail -n 3 "$W/$1/up.log")"
}
stop() {    # LETTER: its container is gone, and what ran in it
    local p; for p in $(ip netns pids "$1"); do kill -9 "$p" 2>/dev/null; done
    at "$1" ip link del wg0; at "$1" ip link del wg-masters 2>/dev/null; at "$1" iptables-nft -F; at "$1" iptables-nft -X; at "$1" iptables-nft -t nat -F
    at "$1" iptables-nft -t nat -X; at "$1" iptables-nft -t mangle -F; while at "$1" ip rule del pref 80 2>/dev/null; do :; done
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
t = time.time()
try:
    c = socket.create_connection((sys.argv[1], int(sys.argv[2])), 4)
except OSError as e:
    print("refused %.1f" % (time.time() - t)); sys.exit(1)
c.settimeout(20); end = time.time() + float(sys.argv[3]); last = time.time(); gap = 0.0; want = 0; buf = b""; said = "same"
try:
    while time.time() < end:
        d = c.recv(4096)
        if not d: said = "closed"; break
        now = time.time(); gap = max(gap, now - last); last = now; buf += d
        while len(buf) >= 8:
            if int(buf[:8]) != want: said = "out-of-order"
            want += 1; buf = buf[8:]
except OSError:
    said = "stalled"
print("%s %d %.1f" % (said, want, gap))
sys.exit(0 if want else 1)
P
serve() { mkdir -p "$W/$1"; at "$1" python3 "$W/serve.py" "$2" "$W/$1/seen.$2" & }
get() { at "$1" python3 "$W/get.py" "$2" "$3" "${4:-0.5}"; }
word() { get "$@" | cut -d' ' -f1; }

# ---- the nodes and the PC ---------------------------------------------------------------------------------------------------------------
node() {    # NAME: one address on an interface per master. g and h take the PC on `site` as well, and pass its packets on as they are
    local n=$1 m
    at "$n" sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
    for m in a b; do
        at "$n" ip link add mesh-$m type wireguard
        at "$n" wg set mesh-$m private-key <(echo "${K[$n]}") peer "${P[$m]}" endpoint "${PUB[$m]}:51820" persistent-keepalive 25 \
            allowed-ips "10.8.0.0/16$([ $m = b ] && echo ,10.9.0.0/16)"
        at "$n" ip addr add "${VPN[$n]}/32" dev mesh-$m; at "$n" ip link set mesh-$m up mtu 1380
        at "$n" ip route add 10.8.0.0/16 dev mesh-$m src "${VPN[$n]}" metric $([ $m = a ] && echo 10 || echo 20)
        at "$n" ip route add "${AT[$m]}/32" dev mesh-$m src "${VPN[$n]}"
        at "$n" ping -q -i 1 -I mesh-$m "${AT[$m]}" >/dev/null 2>&1 &
    done
    at "$n" ip route add 10.9.0.0/16 dev mesh-b src "${VPN[$n]}"
    case $n in g|h) ;; *) return 0 ;; esac
    at "$n" ip link add site type wireguard
    at "$n" wg set site private-key <(echo "${K[$n]}") listen-port 51830 peer "${P[p]}" allowed-ips 10.8.3.4/32
    at "$n" ip addr add "${VPN[$n]}/32" dev site; at "$n" ip link set site up mtu 1380; at "$n" ip route add 10.8.3.4/32 dev site
}
declare -A RANGE=([a]=10.8.0.0/16 [b]=10.9.0.0/16)
pc() {      # its connection to each master, and one peer more for a node: all with its one key and address
    local m
    for m in a b; do
        at p ip link add vpn-$m type wireguard; at p wg set vpn-$m private-key <(echo "${K[p]}")
        at p ip addr add 10.8.3.4/32 dev vpn-$m; at p ip link set vpn-$m up mtu 1380; at p ip route add "${RANGE[$m]}" dev vpn-$m src 10.8.3.4
    done
}
own_tunnel() {  # the masters' peers made anew, with their ranges: the PC's own tunnels
    local m; for m in ${1:-a b}; do
        for n in g h; do at p wg set vpn-$m peer "${P[$n]}" remove; done
        at p wg set vpn-$m peer "${P[$m]}" remove peer "${P[$m]}" endpoint "${PUB[$m]}:51820" persistent-keepalive 25 allowed-ips "${RANGE[$m]}"
    done
}
to() {          # g|h: that node carries the ranges, and the masters' peers have none and no session
    local m; for m in a b; do
        at p wg set vpn-$m peer "${P[$m]}" remove peer "${P[$m]}" endpoint "${PUB[$m]}:51820" allowed-ips ""
        # (one session at the node for the PC's key: the second connection's packets go through the first one here)
        at p ip route replace "${RANGE[$m]}" dev vpn-a src 10.8.3.4
    done
    at p wg set vpn-a peer "${P[$1]}" endpoint "${PUB[$1]}:51830" persistent-keepalive 25 allowed-ips 10.8.0.0/16,10.9.0.0/16
}
away() { at p ip route replace "${RANGE[b]}" dev vpn-b src 10.8.3.4; own_tunnel; }
sign() {        # MASTER PC UNTIL NODES [KEY-OF]: the signature, as the control node makes it (another implementation than home.sh's)
    python3 -c 'import hashlib, hmac, sys
print(hmac.new(sys.argv[1].encode(), "\n".join(["kiwi-home"] + sys.argv[2:]).encode(), hashlib.sha256).hexdigest())' "${TICKET_KEY[${5:-$1}]}" "${AT[$1]}" "$2" "$3" "$4"
}
ticket() {      # MASTER [SECONDS] [NODES]
    local u=$(( EPOCHSECONDS + ${2:-3600} )) n=${3:-10.8.0.5,10.8.0.6}
    echo "10.8.3.4 $u $n $(sign "$1" 10.8.3.4 "$u" "$n")"
}
say() {         # NAMESPACE MASTER LINE: the answer, or "none"
    at "$1" timeout 4 bash -c 'exec 3<>"/dev/tcp/$1/51826" && printf "%s\n" "$2" >&3 && head -n 1 <&3' _ "${ASK[$2]}" "$3" 2>/dev/null | grep . || echo none
}
hand() { say p "$1" "${VPN[$2]} $(ticket "$1" "${3:-3600}")"; }     # MASTER g|h [SECONDS]
home() {        # g|h: the ticket to both masters, then the change
    A=$(hand a "$1"); B=$(hand b "$1"); to "$1"
}
who() { at "$1" wg show wg0 allowed-ips | awk -v a=10.8.3.4/32 '{for (i = 2; i <= NF; i++) if ($i == a) print $1}' | while read -r k; do for n in $PEERS x; do [ "${P[$n]}" != "$k" ] || printf %s "$n"; done; done; echo; }
at_peer() { [ "$(who "$1")" = "$2" ]; }
others() { at "$1" wg show wg0 allowed-ips | grep -vF "${P[p]}" | sed 's# *10.8.3.4/32##; s/(none)//' | tr -d ' \t' | sort; }

for n in g h o q; do node $n; done; pc
for n in g h o; do serve $n 8000; serve $n 8001; done; serve p 8000
master a; master b; away
echo "== 1 away: the PC's own tunnels"
under "$(until_ok 30 at p ping -c 1 -W 1 10.8.0.1)" 15 "the first master answers after, s"
under "$(until_ok 30 at p ping -c 1 -W 1 10.9.0.2)" 15 "the second one, s"
under "$(until_ok 30 get p 10.8.0.4 8000)" 15 "o's port 8000, which the group is given, after, s"
is "$(word p 10.8.0.4 8001)" refused "not its port 8001"
is "$(who a)$(who b)" pp "both masters have the address at the PC's own peer"
OA=$(others a); OB=$(others b)
echo "== 2 tickets that count for nothing"
t=$(ticket a)
is "$(say p a "hello")" "no form" "a line that is none"
is "$(say p a "10.8.0.5 ${t%?}$(case $t in *0) echo 1 ;; *) echo 0 ;; esac)")" "no signature" "another signature"
is "$(say p a "10.8.0.5 $(ticket b)")" "no signature" "the second master's ticket at the first"
u=$((EPOCHSECONDS + 3600)); is "$(say p a "10.8.0.5 10.8.3.4 $((u + 1)) 10.8.0.5 $(sign a 10.8.3.4 $u 10.8.0.5)")" "no signature" "a longer time than was signed"
is "$(say p a "10.8.0.6 10.8.3.4 $u 10.8.0.5,10.8.0.6 $(sign a 10.8.3.4 $u 10.8.0.5)")" "no signature" "a node added"
is "$(say p a "10.8.0.5 $(ticket a -5)")" "no old" "one whose hour is over"
is "$(say p a "10.8.0.4 $(ticket a)")" "no node" "a node that is not in it"
is "$(say p a "10.8.0.99 $(ticket a 3600 10.8.0.99)")" "no node" "a node nobody has"
is "$(say g a "10.8.0.5 $(ticket a)")" "no address" "the PC's good ticket, sent by the node"
is "$(say o a "10.8.0.5 10.8.3.4 $u 10.8.0.5 $(sign a 10.8.3.4 $u 10.8.0.5)")" "no address" "and by another machine"
sleep 2; is "$(who a)$(who b)" pp "the address did not move"
echo "== 3 coming home, with connections open"
( get p 10.8.0.4 8000 25 > "$W/open" ) & open=$!; ( get q 10.8.3.4 8000 25 > "$W/open2" ) & open2=$!
sleep 3; home g
is "${A%% *} ${B%% *}" "ok ok" "both masters take the ticket ($A, $B)"
under "$(until_ok 5 at_peer a g)" 1.5 "the first one has the address at the node after, s"
under "$(until_ok 5 at_peer b g)" 1.5 "the second one, s"
under "$(until_ok 5 at p ping -c 1 -W 1 10.8.0.1)" 2 "the first master answers through the node after, s"
is "$(at p ping -c 1 -W 1 10.9.0.2 >/dev/null 2>&1 && echo yes || echo no)" yes "the second one does"
is "$(word p 10.8.0.4 8001)$(word p 10.8.0.4 8000)" refusedsame "the masters' rules hold for the PC as before"
is "$(tail -n 1 "$W/o/seen.8000")" 10.8.3.4 "o sees the PC's own address"
is "$(word q 10.8.3.4 8000)" same "q, which the group is given whole, reaches the PC at it"
is "$(others a)" "$OA" "nothing else changed at the first master"; is "$(others b)" "$OB" "nor at the second"
sleep 6; is "$(at p wg show vpn-a transfer | awk -v k="${P[a]}" '$1 == k {print $3}')" 0 "bytes the PC sent to the first master itself"
is "$(who a)$(who b)" gg "the address stays there"
echo "== 4 a newer ticket, through the node"
is "$(hand a g | cut -d' ' -f1)" ok "it counts"
is "$(hand a h)" "no elsewhere" "for the other gateway node of the ticket it does not"
is "$(say g a "10.8.0.5 $(ticket a)")" "no address" "nor from the node's own address"
echo "== 5 leaving, without a word"
away; under "$(until_ok 5 at_peer a p)" 1.2 "the first master has the address at the PC's own peer after, s"
under "$(until_ok 5 at_peer b p)" 1.2 "the second one, s"
under "$(until_ok 5 at p ping -c 1 -W 1 10.8.0.1)" 2 "the first master answers after, s"
wait $open $open2
got=$(cat "$W/open"); is "${got%% *}" same "the connection to o, open all the time"; under "${got##* }" 3 "its longest silence, s"
got=$(cat "$W/open2"); is "${got%% *}" same "the one from q to the PC"; under "${got##* }" 3 "its longest silence, s"
echo "== 6 a ticket counts from the PC's own address only, and that is its own peer's again"
at g ip addr add 10.8.3.4/32 dev lo; at g ip route del 10.8.3.4/32 dev site 2>/dev/null
t=$(ticket a); is "$(at g timeout 4 python3 -c 'import socket, sys
c = socket.socket(); c.settimeout(3); c.bind(("10.8.3.4", 0)); c.connect(("10.8.0.1", 51826)); c.sendall(sys.argv[1].encode() + b"\n"); print(c.recv(99).decode())' "10.8.0.5 $t" 2>/dev/null | grep . || echo none)" none "from the PC's address, which is not its own any more"
at g ip addr del 10.8.3.4/32 dev lo; at g ip route add 10.8.3.4/32 dev site; is "$(who a)" p "the address stays at the PC"
echo "== 7 the node dies: the PC goes to its own tunnels when it notices"
home g; until_ok 5 at p ping -c 1 -W 1 10.8.0.1 >/dev/null
( get p 10.8.0.4 8000 14 > "$W/open" ) & open=$!; sleep 2; at g ip link set inet down; sleep 1; away
under "$(until_ok 5 at p ping -c 1 -W 1 10.8.0.1)" 2 "the first master answers after, s"
is "$(hand a h | cut -d' ' -f1) $(hand b h | cut -d' ' -f1)" "ok ok" "the other gateway node, from the PC's own tunnels"; to h
under "$(until_ok 5 at p ping -c 1 -W 1 10.8.0.1)" 2 "through it after, s"
wait $open; got=$(cat "$W/open"); is "${got%% *}" same "the connection to o"; under "${got##* }" 4 "its longest silence, s (the PC took 1)"
is "$(who a)$(who b)" hh "the address is at the other node"; at g ip link set inet up; away; until_ok 5 at p ping -c 1 -W 1 10.8.0.1 >/dev/null
echo "== 8 a master that starts again knows no ticket"
home g; until_ok 5 at p ping -c 1 -W 1 10.8.0.1 >/dev/null; stop a; start a
until_ok 30 at o ping -c 1 -W 1 10.8.0.1 >/dev/null
is "$(at p ping -c 2 -W 1 10.8.0.1 >/dev/null 2>&1 && echo yes || echo no)$(who a)" nop "it does not answer the PC through the node"
is "$(at p ping -c 2 -W 1 10.9.0.2 >/dev/null 2>&1 && echo yes || echo no)$(who b)" yesg "the other one does"
at p ip route add 10.8.0.1/32 dev vpn-b src 10.8.3.4          # (that master's peer with its own address alone, for the ticket: the PC stays at home)
at p wg set vpn-b peer "${P[a]}" endpoint "${PUB[a]}:51820" allowed-ips 10.8.0.1/32; A=$(hand a g)
at p wg set vpn-b peer "${P[a]}" remove; at p ip route del 10.8.0.1/32 dev vpn-b
is "${A%% *}" ok "the PC hands it a ticket without leaving the node"
under "$(until_ok 5 at p ping -c 1 -W 1 10.8.0.1)" 2 "and is answered through the node after, s"
echo "== 9 wg0.conf is loaded anew, the PC is cut off, its hour is over"
echo "# (another peer came)" >> "$W/a/wg/wg0.conf"; printf '\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.8.0.77/32\n' "${P[x]}" >> "$W/a/wg/wg0.conf"
under "$(until_ok 15 bash -c "nsenter --net=/run/netns/a wg show wg0 peers | grep -qF '${P[x]}'")" 13 "a new peer is loaded after, s"; sleep 1
is "$(who a)" g "the address is at the node again"
away; until_ok 5 at_peer b p >/dev/null
is "$(hand a g 4 | cut -d' ' -f1)" ok "a ticket for 4 seconds"; to g; sleep 2; is "$(who a)" g "the address is at the node"
under "$(until_ok 8 at_peer a p)" 5 "and back at the PC's peer when it is over, after, s"
away; until_ok 5 at p ping -c 1 -W 1 10.8.0.1 >/dev/null; home g; until_ok 5 at_peer a g >/dev/null
at a wg set wg0 peer "${P[p]}" remove; until_ok 3 at_peer a "" >/dev/null; is "$(who a)" "" "the PC is cut off at the first master: nobody has its address"
is "$(others a | grep -c .)" "$(at a wg show wg0 peers | grep -c .)" "the others are peers as before"
conf_of() {     # MASTER [NEXT-NODE NEXT-PC]: wg0.conf as kiwi-server writes it, with the next keys of g and of the PC while they are rotated
    local n; printf '[Interface]\nPrivateKey = %s\nAddress = %s/24\nListenPort = 51820\nPostUp = bash /etc/wireguard/start.sh\nPostDown = true\n' "${K[$1]}" "${AT[$1]}"
    for n in $PEERS; do
        printf '\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n' "${P[$n]}" "${VPN[$n]}"
        case $n in g) [ -z "${2:-}" ] || printf '\n# Next = %s %s %s/32\n[Peer]\nPublicKey = %s\n' "${P[g]}" "$2" "${VPN[g]}" "$2" ;; p) [ -z "${3:-}" ] || printf '\n# Next = %s %s %s/32\n[Peer]\nPublicKey = %s\n' "${P[p]}" "$3" "${VPN[p]}" "$3" ;; esac
    done
}
echo "== 10 keys are rotated while the PC is at home"
for m in a b; do conf_of $m > "$W/$m/wg/new" && mv "$W/$m/wg/new" "$W/$m/wg/wg0.conf"; done; sleep 12
away; until_ok 10 at p ping -c 1 -W 1 10.8.0.1 >/dev/null; until_ok 10 at p ping -c 1 -W 1 10.9.0.2 >/dev/null; home g; until_ok 5 at_peer a g >/dev/null
nk=$(wg genkey); np=$(wg pubkey <<<"$nk"); pk=$(wg genkey); pp=$(wg pubkey <<<"$pk")
for m in a b; do conf_of $m "$np" "$pp" > "$W/$m/wg/new" && mv "$W/$m/wg/new" "$W/$m/wg/wg0.conf"; done
under "$(until_ok 15 bash -c "nsenter --net=/run/netns/a wg show wg0 peers | grep -qF '$np'")" 13 "the next keys are known after, s"; sleep 3
is "$(who a) $(at p ping -c 1 -W 1 10.8.0.1 >/dev/null 2>&1 && echo yes || echo no)" "g yes" "the address stays at the node"
for m in a b; do at g wg set mesh-$m private-key <(echo "$nk"); done; P[g]=$np
under "$(until_ok 20 at_peer a g)" 12 "the node takes its next key: the PC's address follows it after, s"
under "$(until_ok 20 at p ping -c 1 -W 1 10.8.0.1)" 3 "and the PC is answered through it, s"
for m in a b; do at p wg set vpn-$m private-key <(echo "$pk"); done; P[p]=$pp; away
under "$(until_ok 10 at p ping -c 1 -W 1 10.8.0.1)" 5 "the PC leaves with its next key: its own tunnel after, s"; is "$(who a)" p "its address is at that key"
echo "== 11 the PC leaves for a place that reaches the first master only"
at g wg set site private-key <(echo "$nk") peer "$pp" allowed-ips 10.8.3.4/32; until_ok 15 at p ping -c 1 -W 1 10.9.0.2 >/dev/null
until_ok 15 at_peer b p >/dev/null      # (the second one looks every 2 s which key is used: a PC that goes home before that look is at its first key there)
home g; under "$(until_ok 5 at p ping -c 1 -W 1 10.9.0.2)" 3 "at home again, s"; until_ok 5 at_peer b g >/dev/null
at p iptables-nft -I OUTPUT 1 -d "${PUB[b]}" -j DROP; away; until_ok 5 at p ping -c 1 -W 1 10.8.0.1 >/dev/null
at p ping -q -i 1 10.8.0.1 >/dev/null 2>&1 & S=$!     # (it sends, as a PC does: a silent one goes over the link only after 60 s, masters.sh)
under "$(until_ok 20 at_peer b p)" 12 "the second one hears it from the first, and has the address back at the PC's own peer after, s"
under "$(until_ok 40 at b ping -c 1 -W 1 10.8.3.4)" 25 "it reaches the PC through the first one after, s"
kill $S; at p iptables-nft -D OUTPUT -d "${PUB[b]}" -j DROP
echo "== 11b it leaves and comes home again at once, six times"
lost=''; for i in 1 2 3 4 5 6; do
    until_ok 10 at p ping -c 1 -W 1 10.9.0.2 >/dev/null; home g; sleep 6; away; until_ok 5 at_peer b p >/dev/null; until_ok 5 at_peer a p >/dev/null; home g; sleep 5
    [ "$(who a)$(who b)" = gg ] || lost="$lost $i:$(who a)$(who b)"; away
done
is "${lost:-none}" none "times it lost the address it had just taken home"
echo "== 12 the service is killed"
loop() { local p; for p in $(ip netns pids a); do if tr '\0' ' ' < /proc/$p/cmdline 2>/dev/null | grep -q '^bash /etc/wireguard/home.sh $'; then echo "$p"; return; fi; done; }
until_ok 20 at p ping -c 1 -W 1 10.9.0.2 >/dev/null; home g; until_ok 5 at_peer a g >/dev/null; kill -9 "$(loop)"; sleep 7
is "$(who a) $(hand a g | cut -d' ' -f1)" "g ok" "the address stays at the node, and it takes a newer ticket"
away; under "$(until_ok 5 at_peer a p)" 1.5 "it runs again: the PC leaves, and has its address after, s"
[ "${1:-}" != show ] || for m in a b; do echo "---- $m"; at $m wg show wg0 allowed-ips; at $m ip route; cat "$W/$m/up.log" | tail -n 30; done
[ "$bad" = 0 ] && echo "all as expected" || echo "NOT as expected"
exit $bad
