#!/bin/bash
# A PC at home, whole (kiwi-server's docs/design/pc-at-home.md), proven with the kernel's WireGuard in network namespaces: the masters run
# the VPN server's own scripts, the nodes the mesh app's and the gateway app's, as this repository renders them, with a stand-in for
# systemd-networkd. It needs root and the kernel's WireGuard: on a Linux VM (on-vm.sh says what it has, and NETNS_SSH):
#
#   tests/netns/pc-at-home.sh root@ADDRESS        or NETNS_VM=root@ADDRESS
#
# Two masters a and b, each behind its host as a container is. Home: a LAN behind the router r, with the gateway nodes g and h, the node l
# and a television t that g translates. o is a node elsewhere, i a server on the Internet. The PC p (group web: port 8000 of l and o, and
# the Internet) comes and goes; the PC w (group inside: every node, no Internet) is at home. 20 ms there and back on each line to the Internet.
# The phone m (group web) comes and goes too, with a fresh tunnel each time. The masters have a DNS server, and of the gateway nodes g alone (d).
# z is a thief's computer with a node's key (9).
# What the PC's agent, the phone's app and the control node do is written here. NETD=no: the nodes have no systemd-networkd, as Fedora CoreOS and uCore.
set -u
case ${1:-} in netd=*) NETD=${1#netd=}; shift; unset NETNS_VM ;; esac
[ -z "${1:-${NETNS_VM:-}}" ] || exec "$(dirname "$0")/on-vm.sh" "${1:-$NETNS_VM}" "$0" "netd=${NETD:-yes}"
[ "$(id -u)" = 0 ] && [ -z "$(ip -o link show | grep -v -e ': lo:' -e '@NONE:')" ] || { sed -n '2,8p' "$0"; exit 2; }
SRC=$(cd "$(dirname "$0")/../.." && pwd)
W=$(mktemp -d /tmp/pc-at-home.XXXXXX)
mkdir -p /var/lib/kiwi-mesh; mount -t tmpfs none /var/lib/kiwi-mesh
bad=0
ok() { echo "ok    $*"; }
no() { echo "FAIL  $*"; bad=1; }
is() { if [ "$1" = "$2" ]; then ok "$3: $1"; else no "$3: $1 (expected $2)"; fi; }
under() { if awk -v a="$1" -v b="$2" 'BEGIN {exit !(a ~ /^[0-9.]+$/ && a + 0 < b + 0)}'; then ok "$3: $1"; else no "$3: $1 (expected under $2)"; fi; }
at() {      # NAMESPACE COMMAND...: with that namespace's own /sys (ip netns exec cannot mount one in a container)
    local n=$1; shift
    nsenter --net="/run/netns/$n" unshare -m --propagation private bash -c 'mount -t sysfs none /sys 2>/dev/null; exec "$@"' _ "$@"
}
up_s() { local u; read -r u _ < /proc/uptime; echo "$u"; }
until_ok() {    # SECONDS COMMAND...: how long until the command succeeds, or "never"
    local most=$1 t0 t; shift; t0=$(up_s)
    while :; do
        if "$@" >/dev/null 2>&1; then t=$(up_s); awk -v a="$t0" -v b="$t" 'BEGIN {printf "%.1f\n", b - a}'; return 0; fi
        t=$(up_s); if awk -v a="$t0" -v b="$t" -v m="$most" 'BEGIN {exit !(b - a > m)}'; then echo never; return 1; fi
        sleep 0.3
    done
}
ends() {    # NAMESPACE WORDS [SIGNAL]: the programs there with these words in their command line. ($! after `at ... &` is the shell around the
    # program: a signal to it leaves the program running, and the DNS server that "stopped" went on answering)
    local p; for p in $(ip netns pids "$1"); do case $(tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null) in *"$2"*) kill "-${3:-TERM}" "$p" 2>/dev/null ;; esac; done
}
# the VPN server's image has busybox; without one here, a stand-in for `busybox nc -lk -p PORT -s ADDRESS -e COMMAND...`
# Debian's has -e too but takes -ll to listen again and has no -s.
help=$(busybox nc --help 2>&1)
if [[ $help == *'-e PROG'* && $help == *'-k'* && $help == *'-s '* ]]; then echo "nc: busybox"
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


N="net ha hb a b r e g h l o p w t i m d z"
for n in $N; do ip netns add "$n" || exit 1; at "$n" ip link set lo up; done
for s in inet lan away; do at net ip link add "$s" type bridge; at net ip link set "$s" up; done
plug() {    # NAMESPACE BRIDGE ADDRESS
    ip link add "v$1$2" type veth peer name "$2" netns "$1"; ip link set "v$1$2" netns net
    at net ip link set "v$1$2" master "$2" up; at "$1" ip link set "$2" up; at "$1" ip addr add "$3" dev "$2"
}
declare -A PUB=([a]=203.0.113.1 [b]=203.0.113.2)
declare -A AT=([a]=10.8.0.1 [b]=10.8.0.2) ASK=([a]=10.8.0.1 [b]=10.9.0.2) NAME=([a]=gate [b]=gateb) K P GW TICKET_KEY
declare -A VPN=([g]=10.8.0.5 [h]=10.8.0.6 [l]=10.8.0.7 [o]=10.8.0.9 [p]=10.8.3.4 [w]=10.8.2.4 [m]=10.8.3.5) LAN=([g]=192.168.1.2 [h]=192.168.1.3 [l]=192.168.1.20)
PEERS="g h l o p w m"; INTERNET=198.51.100.9
plug ha inet 203.0.113.1/24; plug hb inet 203.0.113.2/24; plug o inet 203.0.113.50/24; plug i inet 203.0.113.99/24; at i ip addr add $INTERNET/32 dev lo
plug r inet 203.0.113.9/24; plug r lan 192.168.1.1/24; plug e inet 203.0.113.10/24; plug e away 10.50.0.1/24
for n in g h l; do plug $n lan "${LAN[$n]}/24"; at $n ip route add default via 192.168.1.1; done
plug z inet 203.0.113.70/24; plug w lan 192.168.1.51/24; at w ip route add default via 192.168.1.1; plug t lan 192.168.1.60/24; at t ip route add default via 192.168.1.2
for n in ha hb o r e; do at $n tc qdisc add dev inet root netem delay 10ms; at $n ip route replace $INTERNET via 203.0.113.99 2>/dev/null; done
for n in r e; do at $n sysctl -qw net.ipv4.ip_forward=1; at $n iptables-nft -t nat -A POSTROUTING -o inet -j MASQUERADE; done
for n in p m; do ip link add v$n type veth peer name lan netns $n; ip link set v$n netns net; at net ip link set v$n up; done
stack() {   # MACHINE: a machine's stack network, as podman and docker make it, and its packets pass
    at $1 ip link add kb0 type bridge; at $1 ip addr add 172.128.0.1/24 dev kb0; at $1 ip link set kb0 up
    at $1 sysctl -qw net.ipv4.ip_forward=1; at $1 iptables-nft -P FORWARD DROP
    at $1 iptables-nft -t nat -A POSTROUTING -s 172.128.0.0/24 ! -o kb0 -j MASQUERADE
}
stack g; stack h
for n in a b $PEERS; do K[$n]=$(wg genkey); P[$n]=$(wg pubkey <<<"${K[$n]}"); done
for m in a b; do TICKET_KEY[$m]=$(head -c 32 /dev/urandom | sha256sum | cut -c1-64); done
PSK_M=$(wg genpsk)
head -c 32 /dev/urandom | base64 > "$W/seed"

render() {  # LETTER: its machine file and its VPN server, rendered
    local m=$1 o=b; [ "$m" = a ] || o=a
    cat > "$W/$m/m.yaml" <<Y
name: ${NAME[$m]}
domain: home
role: master
seed: secrets/seed
dns_records: [[10.8.0.1, gate.home], [10.8.0.2, gateb.home], [10.8.0.5, g.home], [10.8.0.6, h.home], [10.8.0.7, l.home], [10.8.0.9, o.home]]
master:
  modules: [vpn-server, dns]
  dns: { network_mode: vpn-server }
  docker_dir: $W/$m/out
  mesh_subnet: 10.8.0.0/16
  vpn-server:
    wg_easy: false
    wg_host: ${PUB[$m]}
    server_ip: ${AT[$m]}
    phones_subnet: "$([ "$m" = b ] && echo 10.9.0.0/16)"
    unlock_tunnels: [61005]
    home_key: "${TICKET_KEY[$m]}"
    other_master: { name: ${NAME[$o]}, address: ${AT[$o]}, endpoint: "${PUB[$o]}:51823", public_key: "${P[$o]}" }
    other_master_psk: "$PSK_M"
    groups:
      web: { subnet: 10.8.3.0/24, reach: ["o:8000", "l:8000"], peers: false }
      inside: { subnet: 10.8.2.0/24, reach: [nodes], peers: true, internet: false }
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

machine() { # NAME [gateway]: its machine file, the configs both masters issued (one key, one address), its rendered mesh.sh
    local n=$1 m mods=mesh
    if [ "${2:-}" = gateway ]; then mods="mesh, gateway${3:-}"; fi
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
    vpn_ports: [8000-8001/tcp]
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
# (NETD=no: mesh.sh makes the interfaces itself)
if [ "${NETD:-yes}" = no ]; then rm "$W/bin/networkctl"; for d in /usr/bin/networkctl /bin/networkctl; do [ -e "$d" ] && mount --bind /dev/null "$d"; done; fi
boot() {    # NAME: systemd-networkd with the files it has, kn-mesh.service, then kn-mesh-watch.service
    [ "${NETD:-yes}" = no ] || run "$1" networkctl reload
    run "$1" bash "$W/$1/out/kiwi/mesh.sh" > "$W/$1/mesh.log" 2>&1 || no "$1: mesh.sh failed: $(tail -n 2 "$W/$1/mesh.log")"
    run "$1" bash "$W/$1/out/kiwi/mesh.sh" watch >> "$W/$1/watch.log" 2>&1 &
}
sign() {        # MASTER PC UNTIL NODES [KEY-OF]: the signature, as the control node makes it (another implementation than home.sh's)
    python3 -c 'import hashlib, hmac, sys
print(hmac.new(sys.argv[1].encode(), "\n".join(["kiwi-home"] + sys.argv[2:]).encode(), hashlib.sha256).hexdigest())' "${TICKET_KEY[${5:-$1}]}" "${AT[$1]}" "$2" "$3" "$4"
}
ticket() {      # MASTER [SECONDS] [NODES] [PC]
    local u=$(( EPOCHSECONDS + ${2:-3600} )) n=${3:-10.8.0.5,10.8.0.6} pc=${VPN[${4:-p}]}
    echo "$pc $u $n $(sign "$1" "$pc" "$u" "$n")"
}
say() {         # NAMESPACE MASTER LINE: the answer, or "none"
    at "$1" timeout 4 bash -c 'exec 3<>"/dev/tcp/$1/51826" && printf "%s\n" "$2" >&3 && head -n 1 <&3' _ "${ASK[$2]}" "$3" 2>/dev/null | grep . || echo none
}

declare -A PSK
for k in "g h" "g l" "h l" "g p" "h p" "g w" "h w" "l w" "g m" "h m"; do PSK[$k]=$(wg genpsk); done
pair() { local k; k=$(printf '%s\n%s\n' "$1" "$2" | sort | tr '\n' ' '); echo "${PSK[${k% }]}"; }
rules() {   # NODE: what the control node takes from the first master's groups.rules, and what stands before it
    printf -- '-A -d %s -p udp --dport 53 -j RETURN\n-A -d %s -p tcp --dport 53 -j RETURN\n-A -d %s -p icmp --icmp-type echo-request -j RETURN\n' "${VPN[$1]}" "${VPN[$1]}" "${VPN[$1]}"
    printf -- '-A -d %s -j RETURN\n' 10.8.0.1 10.8.0.2 10.9.0.0/16
    sed -n '/^-A KIWI_GROUPS_FWD /{/-o eth0/d; s/^-A KIWI_GROUPS_FWD /-A /; s/-j ACCEPT$/-j RETURN/; p}' "$W/a/wg/groups.rules"
}
peers() {   # NODE LINES...: the file kiwi-server's agent keeps: the nodes at home, then what is said besides
    local n=$1 o; shift
    { for o in g h l; do [ "$o" = "$n" ] || echo "$o ${P[$o]} $(pair "$n" "$o") ${VPN[$o]} ${LAN[$o]}:51830$( [ "$n $o" != "l g" ] || [ -n "${ALONE:-}" ] || echo " ${VPN[p]},${VPN[m]}")"; done
      for o in "$@"; do echo "$o"; done; } > "$W/$n/peers.new"
    chmod 0600 "$W/$n/peers.new"; mv -f "$W/$n/peers.new" "$W/$n/peers"
}
line() { echo "$2 ${P[$2]} $(pair "$1" "$2") ${VPN[$2]} - $3 ${4:--}"; }          # NODE PC full|split [NODES]
declare -A RANGE=([a]=10.8.0.0/16,$INTERNET/32 [b]=10.9.0.0/16)
pc() {      # PC: its connection to each master, and one peer more for a node: all with its one key and address
    local n=$1 m r
    for m in a b; do
        at $n ip link add vpn-$m type wireguard; at $n wg set vpn-$m private-key <(echo "${K[$n]}") fwmark 0x4b57
        at $n ip addr add "${VPN[$n]}/32" dev vpn-$m; at $n ip link set vpn-$m up mtu 1380
        for r in ${RANGE[$m]//,/ }; do at $n ip route add "$r" dev vpn-$m src "${VPN[$n]}"; done
    done
}
own_tunnel() {  # PC: the masters' peers made anew, with their ranges
    local m x
    for m in a b; do
        for x in g h; do at $1 wg set vpn-a peer "${P[$x]}" remove; done
        at $1 wg set vpn-$m peer "${P[$m]}" remove peer "${P[$m]}" endpoint "${PUB[$m]}:51820" persistent-keepalive 25 allowed-ips "${RANGE[$m]}"
    done
    at $1 ip route replace 10.9.0.0/16 dev vpn-b src "${VPN[$1]}"
}
to() {          # PC g|h: that node carries the ranges, and the masters' peers have none and no session
    local m; for m in a b; do at $1 wg set vpn-$m peer "${P[$m]}" remove peer "${P[$m]}" endpoint "${PUB[$m]}:51820" allowed-ips ""; done
    at $1 ip route replace 10.9.0.0/16 dev vpn-a src "${VPN[$1]}"
    at $1 wg set vpn-a peer "${P[$2]}" preshared-key <(pair "$1" "$2") endpoint "${LAN[$2]}:51830" persistent-keepalive 25 allowed-ips "10.8.0.0/16,10.9.0.0/16,$INTERNET/32,172.128.0.0/24,192.168.77.0/24"
}
hand() { say "$3" "$1" "${VPN[$2]} $(ticket "$1" "${4:-3600}" "" "$3")"; }     # MASTER g|h PC [SECONDS]
home() { A=$(hand a "$2" "$1"); B=$(hand b "$2" "$1" "${3:-}"); to "$1" "$2"; }           # PC g|h [SECONDS, the second master's]
card() {    # home|away [m]: the PC's card is on that LAN, or the phone's
    local n=${2:-p} last=0; [ "${2:-p}" = p ] || last=2
    at net ip link set v$n down; at net ip link set v$n nomaster; at $n ip addr flush dev lan; at $n ip link set lan up
    if [ "$1" = home ]; then at net ip link set v$n master lan; else at net ip link set v$n master away; fi; at net ip link set v$n up
    if [ "$1" = home ]; then at $n ip addr add 192.168.1.5$last/24 dev lan; at $n ip route replace default via 192.168.1.1
    else at $n ip addr add 10.50.0.$(( 9 + last ))/24 dev lan; at $n ip route replace default via 10.50.0.1; fi
}
tun='' made=0 ph=m          # (ph: the phone these are about)
fresh() {   # masters [g|h]|g|h: the phone's tunnel started anew, as Android does it: another interface with its one key and address and no session
    # of before, then the last one goes. Its peers: the two masters (and a gateway node that is tried, for its own address), or that gateway node alone
    local was=$tun x; made=$(( made + 1 )); tun=tun$made
    at "$ph" ip link add $tun type wireguard; at "$ph" wg set $tun private-key <(echo "${K[$ph]}") fwmark 0x4b57
    if [ "$1" = masters ]; then
        at "$ph" wg set $tun peer "${P[a]}" endpoint "${PUB[a]}:51820" persistent-keepalive 25 allowed-ips "${RANGE[a]}" \
            peer "${P[b]}" endpoint "${PUB[b]}:51820" persistent-keepalive 25 allowed-ips "${RANGE[b]},${AT[b]}/32"
        [ -z "${2:-}" ] || at "$ph" wg set $tun peer "${P[$2]}" preshared-key <(pair "$ph" "$2") endpoint "${LAN[$2]}:51830" allowed-ips "${VPN[$2]}/32"
    else at "$ph" wg set $tun peer "${P[$1]}" preshared-key <(pair "$ph" "$1") endpoint "${LAN[$1]}:51830" persistent-keepalive 25 allowed-ips 0.0.0.0/0; fi
    at "$ph" ip addr add "${VPN[$ph]}/32" dev $tun; at "$ph" ip link set $tun up mtu 1380
    for x in 10.8.0.0/16 10.9.0.0/16 $INTERNET/32; do at "$ph" ip route replace "$x" dev $tun src "${VPN[$ph]}"; done
    [ -z "$was" ] || at "$ph" ip link del "$was"
}
phone_home() {  # g|h [SECONDS]: the node answers a full-size ping while the masters carry all; a ticket to each master at its own address, through the
    # phone's own tunnel, to the one in use last; then the fresh tunnel. SECONDS: how long the second master's ticket holds
    local x; A='' B='' TRIED=no; fresh masters "$1"
    until_ok 5 at "$ph" ping -c 1 -W 1 -M do -s 1352 "${VPN[$1]}" >/dev/null && TRIED=yes; until_ok 5 echo_of m 10.8.0.2 >/dev/null
    for x in b a; do
        printf -v "${x^}" '%s' "$(at "$ph" timeout 4 bash -c 'exec 3<>"/dev/tcp/$1/51826" && printf "%s\n" "$2" >&3 && head -n 1 <&3' _ "${AT[$x]}" "${VPN[$1]} $(ticket $x "$( [ $x = a ] && echo 3600 || echo "${2:-3600}" )" "" "$ph")" 2>/dev/null)"
    done
    fresh "$1"
}
cat > "$W/dns.py" <<'P'
import socket, sys, threading
# WORD ADDRESS: a DNS server's stand-in, which answers everything with its WORD; "ask" ADDRESS: what is answered there by UDP and by TCP
word, at = sys.argv[1].encode(), (sys.argv[2], 53)
if word == b"ask":
    for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
        s = socket.socket(socket.AF_INET, kind); s.settimeout(2)
        try: s.connect(at); s.send(b"?"); print(s.recv(9).decode(), end=" ")
        except OSError: print("none", end=" ")
    sys.exit(0)
t = socket.socket(); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); t.bind(at); t.listen(8)
def tcp():
    while True:
        c, _ = t.accept()
        try: c.recv(9) and c.sendall(word)
        except OSError: pass
        c.close()
threading.Thread(target=tcp, daemon=True).start()
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(at)
while True: _, who = u.recvfrom(99); u.sendto(word, who)
P
names() { at "$1" python3 "$W/dns.py" ask "${2:-10.8.254.53}"; }       # NAMESPACE [ADDRESS]: who answers there, by UDP and by TCP
named() { [ "$(names "$1")" = "$2 $2 " ]; }
echo_of() { at "$1" ping -c 1 -W 1 "$2"; }
yes() { if "$@" >/dev/null 2>&1; then echo yes; else echo no; fi; }
rtt() { at "$1" ping -c 5 -i 0.2 -q "$2" | awk -F/ '/^rtt/ {printf "%.1f", $5}'; }
count() { at "$1" wg show "$2" transfer | awk -v k="${P[$3]}" '$1 == k {print $2 + $4; f = 1; exit} END {if (!f) print 0}'; }

for n in l o; do machine $n; done; machine g gateway ", dns"; machine h gateway
for n in l o g h; do boot $n; done
master a; master b; pc p; pc w
for n in l o g h; do serve $n 8000; serve $n 8001; done; serve i 8000; serve p 8000; serve w 8000; serve r 8000
until_ok 40 echo_of l 10.8.0.1 >/dev/null; until_ok 20 echo_of g 10.8.0.2 >/dev/null
for n in g h; do run $n bash "$W/$n/out/kiwi/gw.sh" start > "$W/$n/gw.log" 2>&1 || no "$n: the gateway app's script failed: $(tail -n 3 "$W/$n/gw.log")"; done
peers g "$(line g p full 10.8.0.7)" "$(line g w split)" "$(rules g)"; peers h "$(line h p full)" "$(line h w split)" "$(rules h)"; peers l
card away; own_tunnel p; own_tunnel w
under "$(until_ok 20 echo_of p 10.8.0.1)" 15 "away: the PC has its own tunnel after, s"
under "$(until_ok 20 echo_of p 10.9.0.2)" 15 "to the second master too, s"
under "$(until_ok 20 at g nft get element inet kiwi_mesh_pc pcs "{ 10.8.3.4 }")" 15 "the gateway node knows the PC after, s"
under "$(until_ok 20 at h nft get element inet kiwi_mesh_pc pcs "{ 10.8.3.4 }")" 15 "the other one too, s"
is "$(word p 10.8.0.9 8000)$(word p 10.8.0.9 8001)$(word p 10.8.0.7 8000)$(word p 10.8.0.7 8001)$(word p $INTERNET 8000)" samerefusedsamerefusedsame "its group, by the masters: o and l at port 8000, not 8001; the Internet"
from_away=$(rtt p 10.8.0.1)
echo "== 1 coming home, with connections open to a node elsewhere, one at home and the Internet"
( get p 10.8.0.9 8000 40 > "$W/open1" ) & O1=$!; ( get p 10.8.0.7 8000 40 > "$W/open2" ) & O2=$!; ( get p $INTERNET 8000 40 > "$W/open3" ) & O3=$!
sleep 3; card home; under "$(until_ok 10 echo_of p 10.8.0.1)" 5 "on the LAN at home, its own tunnel after, s"
home p g; is "${A%% *} ${B%% *}" "ok ok" "both masters take the ticket"
under "$(until_ok 5 echo_of p 10.8.0.1)" 2 "the first master through the node after, s"
under "$(until_ok 5 echo_of p 10.9.0.2)" 2 "the second, s"
lt=$EPOCHSECONDS; la=$(count l kiwi-mesh-a a); lb=$(count l kiwi-mesh-b b)
is "$(word p 10.8.0.9 8000)$(word p 10.8.0.9 8001)$(word p 10.8.0.7 8000)$(word p 10.8.0.7 8001)$(word p $INTERNET 8000)" samerefusedsamerefusedsame "its group through the node: the same"
at r ip addr add 192.168.77.1/32 dev lo; at g ip route add 192.168.77.1/32 via 192.168.1.1; for x in 172.128.0.0/24 192.168.77.0/24; do at p ip route add $x dev vpn-a src 10.8.3.4; done
is "$(word p 10.8.0.5 8001)$(word p 10.8.0.6 8000)$(word p 172.128.0.1 8000)$(word p 192.168.77.1 8000)" refusedrefusedrefusedrefused "not the gateway nodes' ports, not a stack network, not the LAN behind it"
is "$(yes echo_of p 10.8.0.5)" yes "the gateway node itself answers the PC's echo"
is "$(tail -n 1 "$W/o/seen.8000") $(tail -n 1 "$W/l/seen.8000")" "10.8.3.4 10.8.3.4" "the node elsewhere and the one at home see the PC's own address"
is "$(word p 10.9.0.9 8000)" same "a connection by the second master's range, through the node"
is "$(tail -n 1 "$W/i/seen.8000")" 203.0.113.1 "the Internet sees the first master"
is "$(tail -n 1 <(at g conntrack -L -s 10.8.3.4 2>/dev/null | grep -v 'dst=10.8.0.5 ' | grep -c .))" 0 "connections of the PC the gateway node keeps"
under "$(rtt p 10.8.0.5)" 5 "to the gateway node, ms (away: $from_away to the master)"
get p 10.8.0.7 8000 4 > "$W/x"; under "$(( ($(count l kiwi-mesh-a a) + $(count l kiwi-mesh-b b) - la - lb) / (EPOCHSECONDS - lt) ))" 1000 "bytes a second between the node at home and the masters meanwhile (its watch asks them; the open connections would be 2000 more)"
is "$(word o 10.8.3.4 8000)$(word l 10.8.3.4 8000)" refusedrefused "another machine to the PC: the group's rules refuse the answer, as at the masters"
echo "== 2 a PC in another group, at home too"
home w g; is "${A%% *} ${B%% *}" "ok ok" "both masters take its ticket"
under "$(until_ok 5 echo_of w 10.8.0.1)" 2 "the first master through the node after, s"
is "$(word w 10.8.0.9 8001)$(word w 10.8.0.5 8001)$(word w 10.8.0.7 8001)$(word w $INTERNET 8000)" samesamesamerefused "every node, no Internet"
is "$(word o 10.8.2.4 8000)" same "a node elsewhere reaches this PC at home"
is "$(tail -n 1 "$W/w/seen.8000")" 10.8.0.9 "which sees that node's own address"
is "$(word l 10.8.2.4 8000)" same "so does the node at home"
is "$(word p 10.8.2.4 8000)" refused "the first PC does not (peers: off)"
echo "== 3 the television, as before"
is "$(word t $INTERNET 8000)" same "through the gateway node to the Internet"; is "$(tail -n 1 "$W/i/seen.8000")" 203.0.113.1 "by the first master"
is "$(word t 10.8.0.9 8000)" same "to a node elsewhere"; is "$(tail -n 1 "$W/o/seen.8000")" 10.8.0.5 "which sees the gateway node"
echo "== 4 leaving without a word"
card away; own_tunnel p; under "$(until_ok 10 echo_of p 10.8.0.1)" 5 "its own tunnel after, s"
wait $O1 $O2 $O3
for x in "1 the node elsewhere" "2 the node at home" "3 the Internet"; do got=$(cat "$W/open${x%% *}"); is "${got%% *}" same "the connection to ${x#* }, open all the time"; under "${got##* }" 6 "its longest silence, s"; done
is "$(word p 10.8.0.9 8000)$(word p 10.8.0.7 8000)$(word p $INTERNET 8000)" samesamesame "away again, all three"
echo "== 5 the gateway node goes off; the PC takes its own tunnel after 6 s, then the other gateway node"
card home; until_ok 10 echo_of p 10.8.0.1 >/dev/null; home p g; until_ok 5 echo_of p 10.8.0.1 >/dev/null
( get p 10.8.0.9 8000 25 > "$W/open1" ) & O1=$!; ( get p $INTERNET 8000 25 > "$W/open3" ) & O3=$!; ( get p 10.8.0.7 8000 25 > "$W/open2" ) & O2=$!
sleep 3; at net ip link set vglan down; sleep 6; own_tunnel p
under "$(until_ok 10 echo_of p 10.8.0.1)" 2 "its own tunnel after, s"; sleep 5
home p h; is "${A%% *} ${B%% *}" "ok ok" "both masters take the ticket for the other node"; under "$(until_ok 5 echo_of p 10.8.0.1)" 2 "through it after, s"
is "$(word p 10.8.0.9 8000)$(word p 10.8.0.7 8000)$(word p 10.8.0.7 8001)$(word p $INTERNET 8000)" samesamerefusedsame "the group through the other node"
wait $O1 $O2 $O3
for x in "1 the node elsewhere" "2 the node at home" "3 the Internet"; do got=$(cat "$W/open${x%% *}"); is "${got%% *}" same "the connection to ${x#* }"; under "${got##* }" 11 "its longest silence, s (6 of them until the PC notices)"; done
at net ip link set vglan up; own_tunnel p; until_ok 20 echo_of g 10.8.0.1 >/dev/null
echo "== 6 what the node may not do"
home p g; until_ok 5 echo_of p 10.8.0.1 >/dev/null
peers g "$(line g p split 10.8.0.7)" "$(rules g)"; sleep 3
is "$(word p $INTERNET 8000)$(word p 10.8.0.9 8000)" refusedsame "split tunnel: the node passes nothing on to the Internet, the VPN as before"
peers g "$(line g p full 10.8.0.7)"; sleep 3
is "$(word p 10.8.0.9 8000)" refused "without the groups' rules it carries no PC"
peers g "$(line g p full 10.8.0.7)" "$(rules g)"; under "$(until_ok 40 echo_of p 10.8.0.1)" 25 "with them it does again (WireGuard's own retry), after, s"
at g iptables-nft -t mangle -F KIWI_HOME; at g iptables-nft -t mangle -D PREROUTING -i kiwi-mesh-site -j KIWI_HOME; sleep 14
is "$(word p 10.8.0.7 8001)$(word p 10.8.0.7 8000)" refusedsame "somebody took them away: the watch sets them again"
if [ "${NETD:-yes}" = no ]; then
    at g ip link set kiwi-mesh-b down; at g ip link set kiwi-mesh-b up
    under "$(until_ok 20 bash -c "nsenter --net=/run/netns/g ip route show table 154 | grep -q '^10.9.0.0/16 dev kiwi-mesh-b'")" 15 "the second master's interface was down for a moment: the way to its range for the PCs again after, s"
fi
# the group's rules name VPN addresses: the node's others (its LAN's, its stack's, broadcasts) are no way around them
cat > "$W/udp.py" <<'P'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
if sys.argv[1] == "in":
    s.bind(("0.0.0.0", 8053))
    while True: d, _ = s.recvfrom(99); open(sys.argv[2], "a").write(d.decode() + "\n")
if sys.argv[2] != "-": s.setsockopt(socket.SOL_SOCKET, 25, sys.argv[2].encode()); s.bind((sys.argv[3], 0))
for a in sys.argv[4:]: s.sendto((sys.argv[2] + ":" + a).encode(), (a, 8053))
P
: > "$W/udp.seen"; at g python3 "$W/udp.py" in "$W/udp.seen" & U=$!; sleep 0.5
lan=$(at g ip -4 -o addr show dev lan | awk '{print $4; exit}'); lan=${lan%/*}
# (the PC sends them into its tunnel: it is on that LAN itself, where they would go past the node's rules)
ips=$(at p wg show vpn-a allowed-ips | awk -v k="${P[g]}" '$1 == k {$1 = ""; gsub(/ /, ","); print substr($0, 2)}')
at p wg set vpn-a peer "${P[g]}" allowed-ips "$ips,${lan%.*}.0/24"
at t python3 "$W/udp.py" out - - "$lan"; at p python3 "$W/udp.py" out vpn-a "${VPN[p]}" "$lan" "${lan%.*}.255" "${VPN[g]}"; sleep 1; ends g udp.py; wait $U 2>/dev/null
is "$(tr '\n' ' ' < "$W/udp.seen")" "-:$lan " "UDP to the node's LAN address, its broadcast and its VPN address: the television's alone arrives"
echo "== 6b the gateway node's watch is killed, and its interface does not go"
printf '#!/bin/bash\n[ "$*" != "link delete kiwi-mesh-site" ] || [ ! -e "%s/stays" ] || exit 2\n[ ! -e "%s/norule" ] || case $* in "rule add "*) exit 2 ;; esac\nexec %s "$@"\n' "$W" "$W" "$(command -v ip)" > "$W/bin/ip"
printf '#!/bin/bash\n[ ! -e "%s/keeps" ] || case $* in *" remove") exit 1 ;; esac\nexec %s "$@"\n' "$W" "$(command -v wg)" > "$W/bin/wg"
printf '#!/bin/bash\n[ "$*" = "-f -" ] || exec %s "$@"\nx=$(cat); [ ! -e "%s/nosets" ] || case $x in *"flush set inet kiwi_mesh_pc pcs"*) exit 1 ;; esac\nexec %s -f - <<<"$x"\n' \
    "$(command -v nft)" "$W" "$(command -v nft)" > "$W/bin/nft"; chmod 0755 "$W/bin/ip" "$W/bin/wg" "$W/bin/nft"
stopped() {     # what its unit does once the watch ended, however it ended
    local c; while read -r c; do run g bash -c "$c" < /dev/null > /dev/null 2>&1; done < <(sed -n 's/^ExecStopPost=-//p' "$W/g/out/host-units/kn-mesh-watch.service" | sed 's/\$\$/$/g')
}
stands() { echo "$(at g iptables-nft -t mangle -S PREROUTING | grep -c KIWI_HOME) $(at g nft list tables | grep -c 'inet kiwi_mesh_pc$') $(at g ip rule | grep -cE '^15[345]:')"; }
: > "$W/stays"; ends g "mesh.sh watch" KILL; sleep 1; stopped
is "$(yes at g ip link show kiwi-mesh-site): $(stands)" "yes: 1 1 3" "it is there, and so are the PCs' rules: the groups' chain, the table, the ways"
is "$(at g wg show kiwi-mesh-site peers | grep -c .)" 0 "nobody is a peer on it any more"
rm "$W/stays"; stopped; is "$(yes at g ip link show kiwi-mesh-site): $(stands)" "no: 0 0 0" "it goes, and its rules after it"
run g bash "$W/g/out/kiwi/mesh.sh" watch >> "$W/g/watch.log" 2>&1 &
under "$(until_ok 60 echo_of p 10.8.0.1)" 40 "the watch starts anew: the PC through the node again after, s"
is "$(word p 10.8.0.7 8001)$(word p 10.8.0.7 8000)" refusedsame "with its group's rules"
echo "== 6c the PCs' sets do not load, and nobody can be taken off the interface; then it does not go, and the PCs' table is away"
pcs_on() { at g wg show kiwi-mesh-site peers | grep -cxF -e "${P[p]}" -e "${P[w]}"; }
all_off() { [ "$(pcs_on) $(stands)" = "0 0 0 0" ]; }
: > "$W/nosets"; : > "$W/keeps"; peers g "$(line g p full 10.8.0.7)" "$(line g w split)" "$(rules g)"        # (one PC more: other sets)
under "$(until_ok 20 grep -q 'could not be taken off kiwi-mesh-site' "$W/g/watch.log")" 15 "a PC is said to stay after, s"
is "$(pcs_on): $(stands)" "2: 1 1 3" "the PCs are peers still, and the rules for them are there"
is "$(word p 10.8.0.7 8001)" refused "what the PC's group may not open stays closed"
sleep 13; is "$(pcs_on): $(stands)" "2: 1 1 3" "and after another slow look"
rm "$W/keeps"; under "$(until_ok 30 all_off)" 15 "they can be taken off: the PCs go, and the rules after them, s"
rm "$W/nosets"; under "$(until_ok 60 echo_of p 10.8.0.1)" 40 "the sets load: the PC through the node again after, s"
is "$(word p 10.8.0.7 8001)$(word p 10.8.0.7 8000) $(pcs_on)" "refusedsame 2" "with its group's rules"
: > "$W/stays"; mv "$W/g/peers" "$W/g/peers.off"; under "$(until_ok 20 grep -q 'no peer on it any more' "$W/g/watch.log")" 5 "the interface does not go, s"; sleep 1
at g nft delete table inet kiwi_mesh_pc; : > "$W/norule"; sleep 13
is "$(yes at g ip link show kiwi-mesh-site): $(stands)" "yes: 1 0 3" "somebody took the PCs' table away, and it cannot be made: the groups' chain and the ways stay with the interface"
rm "$W/stays" "$W/norule"; under "$(until_ok 30 all_off)" 15 "it goes, and its rules after it, s"
mv "$W/g/peers.off" "$W/g/peers"; under "$(until_ok 60 echo_of p 10.8.0.1)" 40 "the PC through the node again after, s"
# (WireGuard on a PC that was taken off meanwhile notices after 15 s of its own packets that its session is gone)
under "$(until_ok 60 echo_of w 10.8.0.1)" 40 "and the one in the wide group after, s"
is "$(word p 10.8.0.7 8001)$(word p 10.8.0.7 8000)" refusedsame "with its group's rules"
echo "== 7 a phone: a fresh tunnel at every change, at home with the gateway node as its one peer"
for n in g h; do peers $n "$(line $n p full $( [ $n = h ] || echo 10.8.0.7 ))" "$(line $n m full $( [ $n = h ] || echo 10.8.0.7 ))" "$(line $n w split)" "$(rules $n)"; done
at p ip link del vpn-a; at p ip link del vpn-b; card away m; fresh masters
under "$(until_ok 20 echo_of m 10.8.0.1)" 15 "away: its own tunnel after, s"; until_ok 20 echo_of m 10.8.0.2 >/dev/null
under "$(until_ok 20 at g nft get element inet kiwi_mesh_pc pcs "{ 10.8.3.5 }")" 15 "the gateway node knows it after, s"; until_ok 20 at h nft get element inet kiwi_mesh_pc pcs "{ 10.8.3.5 }" >/dev/null
( get m 10.8.0.9 8000 35 > "$W/open1" ) & O1=$!; ( get m 10.8.0.7 8000 35 > "$W/open2" ) & O2=$!; ( get m $INTERNET 8000 35 > "$W/open3" ) & O3=$!
sleep 3; card home m; under "$(until_ok 10 echo_of m 10.8.0.1)" 5 "on the LAN at home, its own tunnel after, s"
phone_home g; is "$TRIED" yes "the node answers it while the masters still carry it"; is "${A%% *} ${B%% *}" "ok ok" "both masters take its ticket, each at its own address"
under "$(until_ok 5 echo_of m 10.8.0.1)" 2 "the first master through the node after, s"; under "$(until_ok 5 echo_of m 10.8.0.2)" 2 "the second, s"
is "$(at m wg show $tun peers)" "${P[g]}" "its one peer is the gateway node"
is "$(word m 10.8.0.9 8000)$(word m 10.8.0.9 8001)$(word m 10.8.0.7 8000)$(word m 10.8.0.7 8001)$(word m $INTERNET 8000)" samerefusedsamerefusedsame "its group through the node: o and l at port 8000, not 8001; the Internet"
is "$(tail -n 1 "$W/o/seen.8000") $(tail -n 1 "$W/l/seen.8000")" "10.8.3.5 10.8.3.5" "the node elsewhere and the one at home see its own address"
sleep 16; under "$(until_ok 5 echo_of m 10.8.0.1)" 1 "still through the node, later than WireGuard's own retry, s"
is "$(at a wg show wg0 allowed-ips | awk -v k="${P[g]}" '$1 == k' | grep -c '10.8.3.5/32')$(at b wg show wg0 allowed-ips | awk -v k="${P[g]}" '$1 == k' | grep -c '10.8.3.5/32')" 11 "its address is at the node's peer on both masters"
card away m; fresh masters; under "$(until_ok 10 echo_of m 10.8.0.1)" 5 "it leaves: the masters again after, s"; under "$(until_ok 10 echo_of m 10.8.0.2)" 5 "the second one too, s"
wait $O1 $O2 $O3
for x in "1 the node elsewhere" "2 the node at home" "3 the Internet"; do got=$(cat "$W/open${x%% *}"); is "${got%% *}" same "the connection to ${x#* }, open all the time"; under "${got##* }" 6 "its longest silence, s"; done
echo "== 8 the one address for names: at the gateway node with a DNS server, at a master through the one without"
own=$(awk '/^  [^ ].*pihole:$/ {f = 1} f && /ipv4_address:/ {print $2; exit}' "$W/g/out/docker-compose.yml"); [ -n "$own" ] || no "g: its compose file names no address for its DNS server"
ip link add vd netns g type veth peer name eth0 netns d; at g ip link set vd master kb0 up; at d ip addr add "$own/24" dev eth0; at d ip link set eth0 up; at d ip route add default via 172.128.0.1
for x in udp tcp; do        # (its published port, as podman and docker open one)
    at g iptables-nft -t nat -A PREROUTING -m addrtype --dst-type LOCAL -p $x --dport 53 -j DNAT --to-destination "$own"; at g iptables-nft -A FORWARD -o kb0 -d "$own" -p $x --dport 53 -j ACCEPT
done
at g iptables-nft -A FORWARD -i kb0 -j ACCEPT
for n in a b; do at $n python3 "$W/dns.py" $n 10.8.254.53 & done; at d python3 "$W/dns.py" node 0.0.0.0 & D=$!
under "$(until_ok 10 named m a)" 5 "away, the first master answers it after (this test's DNS servers just start), s"
card home m; until_ok 10 echo_of m 10.8.0.1 >/dev/null; phone_home g; until_ok 5 echo_of m 10.8.0.1 >/dev/null; home w g; until_ok 5 echo_of w 10.8.0.1 >/dev/null
under "$(until_ok 20 named m node)" 14 "the node's own DNS server answers the phone in its narrow group, by UDP and TCP, after, s"
is "$(names w)" "node node " "and the PC in the wide one"
is "$(names w 10.8.0.5)" "node node " "at the node's own address as before"; is "$(names t)" "a a " "the television's question goes to a master as before"
ends d dns.py; wait $D 2>/dev/null; under "$(until_ok 20 named m a)" 14 "that DNS server stops: a master answers the phone after, s"; is "$(names w)" "a a " "and the PC"
at d python3 "$W/dns.py" node 0.0.0.0 & D=$!; under "$(until_ok 20 named m node)" 14 "it is back after, s"
card away m; fresh masters; until_ok 10 echo_of m 10.8.0.1 >/dev/null; card home m; until_ok 10 echo_of m 10.8.0.1 >/dev/null; until_ok 10 echo_of m 10.8.0.2 >/dev/null
phone_home h; is "${A%% *} ${B%% *}" "ok ok" "both masters take the ticket for the other node"; until_ok 5 echo_of m 10.8.0.1 >/dev/null
own_tunnel w; until_ok 10 echo_of w 10.8.0.1 >/dev/null; home w h; until_ok 5 echo_of w 10.8.0.1 >/dev/null
is "$(names m)" "a a " "through the node without a DNS server a master answers, in the narrow group"; is "$(names w)" "a a " "and in the wide one"
at net ip link set vhainet down; under "$(until_ok 20 named m b)" 10 "the first master is away: the second one answers after, s"; is "$(names w)" "b b " "and the PC"; at net ip link set vhainet up
ends d dns.py
echo "== 9 newer tickets, from home to both masters"
newer() {       # NAMESPACE MASTER ADDRESS: a newer ticket to that master, asked at this address, the way everything goes; the answer's first word
    local x; x=$(at "$1" timeout 4 bash -c 'exec 3<>"/dev/tcp/$1/51826" && printf "%s\n" "$2" >&3 && head -n 1 <&3' _ "$3" "${VPN[g]} $(ticket "$2" 3600 "" "$1")" 2>/dev/null)
    x=${x:-none}; case $x in ok*) echo ok ;; *) echo "$x" ;; esac
}
at_node() { at "$1" wg show wg0 allowed-ips | awk -v k="${P[g]}" '$1 == k' | grep -c "[ 	]${VPN[$2]}/32"; }     # MASTER PC: 1: that master has its address at g
look() {        # PC: what its agent does at home (kiwi-server's home_stays): each master is asked for an echo at its own VPN address, through the node,
    # and one that answers gets the newer ticket the same way. One that does not would get it by the PC's own tunnel: the way each took
    local x said=
    for x in a b; do if at $1 ping -n -q -c 3 -i 0.2 -W 1 -I vpn-a "${AT[$x]}" >/dev/null 2>&1; then said+="$(newer $1 $x "${AT[$x]}") "; else said+="own-tunnel "; fi; done; echo "$said"
}
by() { at g ip route get "$1" | grep -q "dev kiwi-mesh-$2 "; }          # MASTER'S-ADDRESS LETTER: the gateway node reaches it through that tunnel
shut() { at "${4:-r}" iptables-nft "$1" FORWARD -s "$2" -d "${PUB[$3]}" -p udp -j DROP; }     # -I|-D WHO MASTER [ROUTER]: that one's own tunnel to a master
cat > "$W/ask.py" <<'P'
import socket, sys, threading, time
# SOURCE ADDRESS PORT [LINE [SECONDS]]: the answer to one line, from that source address, or to one again and again for so long; "many" ADDRESS
# PORT N: how many of N connections at once are taken
def one(at, src=None, most=3.0):
    s = socket.socket(); s.settimeout(most)
    if src: s.bind((src, 0))
    s.connect(at); return s
if sys.argv[1] == "many":
    got = []
    def go():
        try: one((sys.argv[2], int(sys.argv[3])), None, 0.8).close(); got.append(1)
        except OSError: pass
    t = [threading.Thread(target=go) for _ in range(int(sys.argv[4]))]; [x.start() for x in t]; [x.join() for x in t]; print(len(got)); sys.exit(0)
end = time.time() + float(sys.argv[5] if len(sys.argv) > 5 else 0)
while True:
    try:
        s = one((sys.argv[2], int(sys.argv[3])), None if sys.argv[1] == "-" else sys.argv[1], 3.0 if len(sys.argv) < 6 else 0.8)
        if len(sys.argv) < 5: print("open"); break
        s.sendall(sys.argv[4].encode() + b"\n"); print(s.recv(99).decode().strip() or "none", flush=True); s.close()
    except OSError: print("none", flush=True)
    if time.time() > end: break
    time.sleep(0.4)
P
ask() { at "$1" python3 "$W/ask.py" "${@:2}"; }
at net ip link set vhainet up; until_ok 20 by 10.8.0.1 a >/dev/null; pc p; for n in p w; do own_tunnel $n; until_ok 10 echo_of $n 10.8.0.1 >/dev/null; until_ok 10 echo_of $n 10.9.0.2 >/dev/null; home $n g; done; phone_home g
until_ok 10 echo_of m 10.8.0.2 >/dev/null
is "$(look p)" "ok ok " "a PC in the narrow group, at both masters"; is "$(look w)" "ok ok " "a PC in the wide one"
is "$(newer m a 10.8.0.1) $(newer m b 10.8.0.2)" "ok ok" "a phone in the narrow group"
shut -I 192.168.1.2 b; under "$(until_ok 20 by 10.8.0.2 a)" 10 "the gateway node reaches the second master through the first one alone after, s"
under "$(until_ok 20 echo_of w 10.8.0.2)" 15 "and the second master answers that way after, s"
is "$(look p)" "ok ok " "a PC in the narrow group, at both masters"; is "$(look w)" "ok ok " "a PC in the wide one"
is "$(newer m a 10.8.0.1) $(newer m b 10.8.0.2)" "ok ok" "a phone in the narrow group"; is "$(yes echo_of m 10.8.0.1) $(yes echo_of m 10.8.0.2)" "yes yes" "and its ping, by which the app tells that both are there"
sleep 8; is "$(look p)$(look w)" "ok ok ok ok " "the PCs' next look"; is "$(at_node a p)$(at_node a w)$(at_node a m) $(at_node b p)$(at_node b w)$(at_node b m)" "111 111" "both masters have all three at the node, all the time"
echo "== 9b the second master's tickets run out meanwhile"
for n in p w; do own_tunnel $n; until_ok 10 echo_of $n 10.8.0.1 >/dev/null; until_ok 10 echo_of $n 10.9.0.2 >/dev/null; home $n g 6; done; phone_home g 6; is "${A%% *} ${B%% *}" "ok ok" "home again, with six seconds at the second master"
sleep 9; is "$(at_node b p)$(at_node b w)$(at_node b m) $(at_node a p)$(at_node a w)$(at_node a m)" "000 111" "it has forgotten the PCs and the phone, the first one has not"
is "$(newer p b 10.8.0.2) $(newer w b 10.8.0.2) $(newer m b 10.8.0.2)" "ok ok ok" "it takes a new one from each"; sleep 3
is "$(at_node b p)$(at_node b w)$(at_node b m)" 111 "and has their addresses at the node again"
is "$(newer p b 10.8.0.2) $(newer w b 10.8.0.2) $(newer m b 10.8.0.2)" "ok ok ok" "and the one after that"
own_tunnel w; at w ip link del vpn-a; at w ip link del vpn-b; keep=$tun; tun='' ph=w; phone_home g 6; is "${A%% *} ${B%% *}" "ok ok" "a phone in the wide group comes home, with six seconds at the second master"
sleep 9; is "$(at_node b w) $(newer w a 10.8.0.1) $(newer w b 10.8.0.2)" "0 ok ok" "forgotten there, it renews at both"; sleep 3; is "$(at_node b w)" 1 "and is at the node again"; tun=$keep ph=m
echo "== 9c nothing else comes with it"
at b python3 "$W/serve.py" 8000 "$W/b/seen" & at b python3 "$W/serve.py" 443 "$W/b/seen" & sleep 1
said=; for n in m p; do for x in 53 443 8000 51825 51827; do said+="$(ask $n - 10.8.0.2 $x) "; done; done
is "$said" "none none none none none none none none none none " "the narrow group at the second master: names, a page, a program, the masters' list, the link's own port"
is "$(yes echo_of m 10.8.0.9) $(yes echo_of p 10.8.0.9)" "no no" "nor a ping to another machine"
is "$(ask w - 10.8.0.2 51825) $(ask w - 10.8.0.2 51827) $(ask w - 10.8.0.1 51827)" "none none none" "nor the wide one at the masters' own ports"
ask m many 10.8.0.2 51826 60 > "$W/many" & MANY=$!; sleep 0.4; is "$(ask p many 10.8.0.2 51826 5)" 5 "while the phone opens 60 connections at once the second master takes all of the PC's 5"
wait $MANY; x=$(cat "$W/many"); under "$x" 40 "and of the phone's"; [ "$x" -ge 20 ] || no "too few: $x"
echo "== 9d the other way round: the gateway node reaches the first master through the second one"
shut -D 192.168.1.2 b; until_ok 20 by 10.8.0.2 b >/dev/null; shut -I 192.168.1.2 a; under "$(until_ok 20 by 10.8.0.1 b)" 10 "after, s"; until_ok 20 echo_of w 10.8.0.1 >/dev/null
is "$(look p)$(newer w a 10.8.0.1) $(yes echo_of w 10.8.0.1)" "ok ok ok yes" "the PC in the narrow group and the phone in the wide one"; shut -D 192.168.1.2 a; until_ok 20 by 10.8.0.1 a >/dev/null
echo "== 9e nodes that lie: with a ticket they saw, from an address that is not theirs"
thief() {       # NODE MASTER ADDRESS...: z with this node's key, at that master alone, and these addresses beside the node's
    local n=$1 m=$2 x; shift 2
    ends "$n" "mesh.sh watch"; for x in a b; do at $n ip link del kiwi-mesh-$x 2>/dev/null; done; at z ip link del lie 2>/dev/null
    at z ip link add lie type wireguard; at z wg set lie private-key <(echo "${K[$n]}") peer "${P[$m]}" endpoint "${PUB[$m]}:51820" persistent-keepalive 5 allowed-ips 10.8.0.0/16
    for x in "${VPN[$n]}" "$@"; do at z ip addr add "$x/32" dev lie; done; at z ip link set lie up mtu 1380; at z ip route add 10.8.0.0/16 dev lie src "${VPN[$n]}"
}
thief o a 10.8.3.5; until_ok 20 echo_of z 10.8.0.2 >/dev/null
ta="10.8.0.5 $(ticket a 3600 "" m)" tb="10.8.0.5 $(ticket b 3600 "" m)"
is "$(ask z 10.8.0.9 10.8.0.1 51826 "$ta"), $(ask z 10.8.0.9 10.8.0.2 51826 "$tb")" "no address, no address" "a node elsewhere, from its own address: both masters hear it"
is "$(ask z 10.8.3.5 10.8.0.1 51826 "$ta"), $(ask z 10.8.3.5 10.8.0.2 51826 "$tb")" "none, none" "as the phone: nothing of it arrives, at the first master nor over the link"
thief g a 10.8.3.4; until_ok 20 echo_of z 10.8.0.2 >/dev/null
ta="10.8.0.5 $(ticket a 3600 "" p)" tb="10.8.0.5 $(ticket b 3600 "" p)"
is "$(ask z 10.8.3.4 10.8.0.1 51826 "$ta" | cut -c1-2) $(at_node a p)$(at_node b p)" "ok 11" "the gateway node that carries the PC can send as the PC: the tickets hold it there"
( while :; do ask z 10.8.3.4 10.8.0.1 51826 "$ta"; sleep 1.1; done > "$W/lies" 2>&1 ) & LIES=$!
# (the first master hears three seconds late that the PC left: until then the PC is at the node there, and the second one has to know better)
word_of() { local x; for x in $(ip netns pids a); do case $(tr '\0' ' ' < "/proc/$x/cmdline" 2>/dev/null) in "bash /etc/wireguard/masters.sh "*) kill "-$1" "$x" ;; esac; done; }
card away; shut -I 10.50.0.9 a e; word_of STOP; ( sleep 3; word_of CONT ) & ask z 10.8.3.4 10.8.0.2 51826 "$tb" 5 > "$W/lies2" & LIES2=$!
own_tunnel p; under "$(until_ok 10 echo_of p 10.9.0.2)" 5 "the PC leaves for a place that reaches the second master alone: its own tunnel there after, s"
( get p 10.9.0.7 8000 24 > "$W/open1" ) & O1=$!; wait $LIES2; said=$(sed 's/^ok .*/ok/' "$W/lies2" | uniq | tr '\n' ','); case $said in *elsewhere*) ;; *) no "no lie came in time to show anything" ;; esac
case ${said#*elsewhere} in *ok*) no "the node gets the PC's address there again, over the link: $said" ;; *) ok "the node, over the link: $said" ;; esac
is "$(at_node b p)" 0 "the second master has it at the PC"
gone() { [ "$(at_node a p)" = 0 ]; }; under "$(until_ok 20 gone)" 12 "the first master takes it back though the node goes on handing over its ticket, after, s"
sleep 3; is "$(at_node a p)$(at_node b p)" 00 "and it stays with the PC at both"; kill $LIES 2>/dev/null
wait $O1; got=$(cat "$W/open1"); is "${got%% *}" same "the PC's connection through the second master meanwhile"; under "${got##* }" 3 "its longest silence, s"
[ "$bad" = 0 ] && echo "all as expected" || { echo "NOT as expected"; for n in g h l; do echo "---- $n"; tail -n 12 "$W/$n/watch.log" "$W/$n/mesh.log" "$W/$n/gw.log" 2>/dev/null; done; at g nft list table inet kiwi_mesh_pc; at g ip rule; at g ip route show table 154; at g wg show kiwi-mesh-site allowed-ips; at g iptables-nft -t mangle -S KIWI_HOME; }
exit $bad
