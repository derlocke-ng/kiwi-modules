#!/bin/bash
# The link between two masters in use (kiwi-server's docs/design/two-masters.md), proven with the kernel's WireGuard in network
# namespaces: each master runs the start.sh, groups.rules and masters.sh this repository renders for it, as wg0's PostUp, from a
# wg0.conf as kiwi-server writes it. Needs no root (in namespaces of its own) and none of this computer's network:
#
#   tests/netns/masters-link.sh [show]        show: at the end the rules, routes and logs of both masters
#
# It needs python3 with jinja2 and PyYAML, iproute, wireguard-tools, iptables-nft and iputils.
#
# Two masters a (10.8.0.1) and b (10.8.0.2, with 10.9.0.0/16 as its range for phones), each behind its host as a container is.
# Machines: y and the control node c on both; x and q (its group reaches nothing) reach b only, z reaches a only. Phones with
# the plain WireGuard app: pa (devices: everything, admin), pg (guests: x's port 8000), pf (family: reaches y) on both masters,
# and pl (in no group), which reaches a only.
set -u
SRC=$(cd "$(dirname "$0")/../.." && pwd)
[ "${IN_NS:-}" = 1 ] || { IN_NS=1 exec unshare -rUnm --propagation private bash "$0" "$@"; }
mount -t tmpfs none /run; mkdir -p /run/netns; ip link set lo up 2>/dev/null
W=$(mktemp -d /tmp/masters-link.XXXXXX)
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

N="net ha hb a b x y z c q pa pg pf pl"
for n in $N; do ip netns add "$n" || exit 1; at "$n" ip link set lo up; done
at net ip link add inet type bridge; at net ip link set inet up
plug() {    # NAMESPACE ADDRESS: onto the Internet
    ip link add "v$1" type veth peer name inet netns "$1"; ip link set "v$1" netns net
    at net ip link set "v$1" master inet up; at "$1" ip link set inet up; at "$1" ip addr add "$2" dev inet
}
declare -A PUB=([a]=203.0.113.1 [b]=203.0.113.2) AT=([a]=10.8.0.1 [b]=10.8.0.2) NAME=([a]=gate [b]=gateb) K P GW
declare -A VPN=([x]=10.8.0.5 [y]=10.8.0.6 [z]=10.8.0.7 [c]=10.8.0.25 [q]=10.8.2.9 [pa]=10.8.3.7 [pg]=10.8.1.9 [pf]=10.8.5.4 [pl]=10.8.0.60)
PEERS="x y z c q pa pg pf pl"
plug ha 203.0.113.1/24; plug hb 203.0.113.2/24
i=10; for n in $PEERS; do i=$((i + 1)); plug "$n" 203.0.113.$i/24; done
for n in a b $PEERS; do K[$n]=$(wg genkey); P[$n]=$(wg pubkey <<<"${K[$n]}"); done
PSK=$(wg genpsk)
head -c 32 /dev/urandom | base64 > "$W/seed"

render() {  # LETTER [NEXT-KEY]: its machine file and its VPN server, rendered
    local m=$1 o=b; [ "$m" = a ] || o=a
    cat > "$W/$m/m.yaml" <<Y
name: ${NAME[$m]}
domain: home
role: master
seed: secrets/seed
dns_records: [[10.8.0.1, gate.home], [10.8.0.2, gateb.home], [10.8.0.5, x.home], [10.8.0.6, y.home], [10.8.0.7, z.home], [10.8.0.25, c.home], [10.8.0.25, control.c.home]]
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
    other_master: { name: ${NAME[$o]}, address: ${AT[$o]}, endpoint: "${PUB[$o]}:51823", public_key: "${P[$o]}", next_key: "${2:-}" }
    other_master_psk: "$PSK"
    groups:
      family: { subnet: 10.8.5.0/24, reach: [y] }
      guests: { subnet: 10.8.1.0/24, reach: ["x:8000"] }
      devices: { subnet: 10.8.3.0/24, reach: [all], admin: true }
      quarantine: { subnet: 10.8.2.0/24, reach: [] }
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
start() {   # LETTER: wg0 up in its container (its own /etc/wireguard, /run and /dev/shm)
    nsenter --net="/run/netns/$1" unshare -m --propagation private bash -c '
        mkdir -p /etc/wireguard /dev/shm; mount --bind "$1" /etc/wireguard; mount -t tmpfs none /run; mount -t tmpfs none /dev/shm
        wg-quick up /etc/wireguard/wg0.conf' _ "$W/$1/wg" > "$W/$1/up.log" 2>&1 || no "${NAME[$1]}: wg0 did not come up: $(tail -n 3 "$W/$1/up.log")"
}
stop() {    # LETTER: its container is gone, and what ran in it
    local p; for p in $(ip netns pids "$1"); do kill -9 "$p" 2>/dev/null; done
    at "$1" ip link del wg0; at "$1" ip link del wg-masters 2>/dev/null; at "$1" iptables-nft -F; at "$1" iptables-nft -X; at "$1" iptables-nft -t nat -F
    at "$1" iptables-nft -t nat -X; at "$1" iptables-nft -t mangle -F; while at "$1" ip rule del pref 80 2>/dev/null; do :; done
}
cut_off() { at "$1" iptables-nft -I OUTPUT 1 -d "${PUB[$2]}" -j DROP; at "$1" iptables-nft -I INPUT 1 -s "${PUB[$2]}" -j DROP; }    # NAME a|b: its line does not reach that master
back_on() { at "$1" iptables-nft -D OUTPUT -d "${PUB[$2]}" -j DROP; at "$1" iptables-nft -D INPUT -s "${PUB[$2]}" -j DROP; }
machine() { # NAME: one address on an interface per master, the first master's route first, and the packet a second to each, as the mesh app has it
    local n=$1 m
    for m in a b; do
        at "$n" ip link add mesh-$m type wireguard
        at "$n" wg set mesh-$m private-key <(echo "${K[$n]}") peer "${P[$m]}" endpoint "${PUB[$m]}:51820" persistent-keepalive 25 \
            allowed-ips "10.8.0.0/16$([ $m = b ] && echo ,10.9.0.0/16)"
        at "$n" ip addr add "${VPN[$n]}/32" dev mesh-$m; at "$n" ip link set mesh-$m up mtu 1380
        at "$n" ip route add 10.8.0.0/16 dev mesh-$m src "${VPN[$n]}" metric $([ $m = a ] && echo 10 || echo 20)
        at "$n" ip route add "${AT[$m]}/32" dev mesh-$m src "${VPN[$n]}"
        # what came through a master is answered through it
        at "$n" iptables-nft -t mangle -A PREROUTING -i mesh-$m -j CONNMARK --set-mark $([ $m = a ] && echo 1 || echo 2)
        at "$n" ip rule add pref 15$([ $m = a ] && echo 1 || echo 2) fwmark $([ $m = a ] && echo 1 || echo 2) table 15$([ $m = a ] && echo 1 || echo 2)
        at "$n" ip route add 10.8.0.0/16 dev mesh-$m src "${VPN[$n]}" table 15$([ $m = a ] && echo 1 || echo 2)
        at "$n" ping -q -i 1 -I mesh-$m "${AT[$m]}" >/dev/null 2>&1 &
    done
    at "$n" iptables-nft -t mangle -A OUTPUT -j CONNMARK --restore-mark
    at "$n" ip route add 10.9.0.0/16 dev mesh-b src "${VPN[$n]}"
    at "$n" sysctl -qw net.ipv4.conf.all.rp_filter=2
}
through() { # NAME a|b|both: what the mesh app's watch does when a master does not answer
    at "$1" ip route del 10.8.0.0/16 dev mesh-a 2>/dev/null; at "$1" ip route del 10.8.0.0/16 dev mesh-b 2>/dev/null
    at "$1" ip route flush table 151; at "$1" ip route flush table 152
    case $2 in a|both) at "$1" ip route add 10.8.0.0/16 dev mesh-a src "${VPN[$1]}" metric 10; at "$1" ip route add 10.8.0.0/16 dev mesh-a src "${VPN[$1]}" table 151 ;; esac
    case $2 in b|both) at "$1" ip route add 10.8.0.0/16 dev mesh-b src "${VPN[$1]}" metric 20; at "$1" ip route add 10.8.0.0/16 dev mesh-b src "${VPN[$1]}" table 152 ;; esac
}
phone() {   # NAME: the plain WireGuard app: one interface, one address, a peer per master with that master's range
    local n=$1
    at "$n" ip link add wg0 type wireguard
    at "$n" wg set wg0 private-key <(echo "${K[$n]}") peer "${P[a]}" endpoint "${PUB[a]}:51820" allowed-ips 10.8.0.0/16 persistent-keepalive 25 \
        peer "${P[b]}" endpoint "${PUB[b]}:51820" allowed-ips 10.9.0.0/16 persistent-keepalive 25
    at "$n" ip addr add "${VPN[$n]}/32" dev wg0; at "$n" ip link set wg0 up mtu 1380
    at "$n" ip route add 10.8.0.0/16 dev wg0 src "${VPN[$n]}"; at "$n" ip route add 10.9.0.0/16 dev wg0 src "${VPN[$n]}"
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
said() { at "$1" ip route show dev wg-masters 2>/dev/null | awk '{print $1}' | sort | tr '\n' ' '; }     # what goes over the link there

for n in x y z c q; do machine $n; done; for n in pa pg pf pl; do phone $n; done
for n in x q; do cut_off $n a; through $n b; done; cut_off z b; through z a; cut_off pl b
for n in x y z c q; do serve $n 8000; serve $n 8001; done; serve pl 8000
master a; master b
own_ports() { serve "$1" 80; serve "$1" 8090; }
own_ports a; own_ports b

echo "== 1 the link"
under "$(until_ok 30 at a ping -c 1 -W 1 10.8.0.2)" 15 "the first master reaches the second one's own address after, s"
under "$(until_ok 30 at b ping -c 1 -W 1 10.8.0.1)" 15 "and the second one the first's, s"
is "$(word pa 10.8.0.2 8090)" same "a phone whose tunnel ends at the first master opens a port of the second"
is "$(tail -n 1 "$W/b/seen.8090")" 10.8.3.7 "which sees the phone's own address"
echo "== 2 a machine that one master hears only"
under "$(until_ok 40 get pa 10.8.0.5 8000)" 25 "x (at the second master only) from a phone at the first after, s"
is "$(tail -n 1 "$W/x/seen.8000")" 10.8.3.7 "x sees the phone's own address"
is "$(word c 10.8.0.5 8000)" same "from the control node, whose first way is the first master"
is "$(word pl 10.8.0.5 8000)" same "from a phone that the second master does not hear"
is "$(word a 10.8.0.5 8000)" same "from the first master itself"
is "$(word ha 10.8.0.5 8000 2>/dev/null)" refused "(its host has no route into the VPN: as before)"
is "$(word x 10.8.0.60 8000)" same "x opens a connection to that phone"
is "$(word x 10.8.0.7 8000)" same "and to z, which the first master hears only"
is "$(tail -n 1 "$W/z/seen.8000")" 10.8.0.5 "z sees x's own address"
is "$(word pa 10.9.0.7 8000)" same "z through the second master, at its place in the range for phones"
is "$(said a)" "10.8.0.2 10.8.0.5 10.8.2.9 " "over the link from the first master: the other one, x and q"
# This check ran 9.0 seconds after step 1 began. B finished its third look and removed the extra routes at 10.1 seconds.
second_routes() { said b | sed 's/10.8.3.7 //'; }
expected_b="10.8.0.1 10.8.0.60 10.8.0.7 "
for _ in 1 2 3; do [ "$(second_routes)" = "$expected_b" ] && break; sleep 2; done
is "$(second_routes)" "$expected_b" "from the second: the other one, the phone and z (and the other phone, once it asked nothing here for a minute)"
echo "== 3 the access rules, over the link too"
is "$(word pg 10.8.0.5 8000)" same "guests reach x's port 8000"
is "$(word pg 10.8.0.5 8001)" refused "not its port 8001"
is "$(word pf 10.8.0.5 8000)" refused "family reaches y only: not x"
is "$(word pf 10.8.0.2 8090)" refused "nor a port of the second master"
is "$(word pg 10.8.0.2 80)" refused "guests do not open the second master's admin page"
is "$(word pa 10.8.0.2 80)" same "an admin phone does"
is "$(word pl 10.8.0.2 80)" refused "a phone in no group does not (admin_from_mesh is off)"
is "$(word pl 10.8.0.2 8090)" same "it opens the second master's other port"
is "$(word q 10.8.0.7 8000)" refused "a machine in quarantine does not reach z"
is "$(word q 10.8.0.1 8090)" refused "nor a port of the first master"
is "$(word c 10.8.2.9 8000)" same "the control node reads from it through the first master"
is "$(word a 10.8.2.9 8000)" same "and the first master itself"
echo "== 4 nothing else goes over the link"
is "$(word pa 10.8.0.2 51825)$(word x 10.8.0.2 51825)$(word x 10.8.0.1 51825)" refusedrefusedrefused "who hears whom is told to nobody on the VPN"
at b ip route add 10.8.0.5 dev wg-masters; at b iptables-nft -Z KIWI_MASTERS; at pa ping -c 3 -W 1 10.8.0.5 >/dev/null 2>&1
is "$(at b iptables-nft -nvxL KIWI_MASTERS | awk '/DROP/ && / wg-masters +!wg0 / {print $1}')" 3 "an address that each believes the other to hear: 3 packets sent, dropped at the second master"
at b ip route del 10.8.0.5 dev wg-masters
at a ip route add 10.8.0.99 dev wg-masters; at b iptables-nft -Z KIWI_MASTERS; at pa ping -c 3 -W 1 10.8.0.99 >/dev/null 2>&1
is "$(at b iptables-nft -nvxL KIWI_MASTERS | awk '/ wg-masters / {n += $1} END {print n + 0}')" 0 "an address nobody has: nothing arrives at the second master"
at a ip route del 10.8.0.99 dev wg-masters
at a ip route add 10.8.240.5 dev wg-masters; at b iptables-nft -Z KIWI_MASTERS
is "$(word a 10.8.240.5 22)" refused "a boot name"; at a ip route del 10.8.240.5 dev wg-masters
at a ip route add 198.51.100.9 dev wg-masters; is "$(at a ping -c 1 -W 1 198.51.100.9 >/dev/null 2>&1 && echo yes || echo no)" no "an address of the Internet"
at a ip route del 198.51.100.9 dev wg-masters
is "$(at a wg show wg-masters allowed-ips | cut -f2 | tr ' ' '\n' | sort | tr '\n' ' ')" "$( (echo 10.8.0.2/32; at a wg show wg0 allowed-ips | cut -f2 | tr ' ' '\n' | grep '/32$') | sort -u | tr '\n' ' ')" \
    "the peer carries the other master and this one's own machines and devices"
echo "== 4b a device cut off at one master, not yet at the other; one that only the other one has"
is "$(word pa 10.9.0.1 8090)$(word pa 10.9.0.7 8000)" samesame "through the second master: the first one's port, and z"
at a wg set wg0 peer "${P[pa]}" remove; sleep 6
is "$(word pa 10.9.0.1 8090)$(word pa 10.9.0.1 80)$(word pa 10.9.0.7 8000)" refusedrefusedrefused "cut at the first one: its port, its admin page, z"
at a wg set wg0 peer "${P[pa]}" allowed-ips "${VPN[pa]}/32"; under "$(until_ok 60 get pa 10.8.0.5 8000)" 45 "a peer again: x is reached after, s"
at b wg set wg0 peer "${P[pl]}" allowed-ips 10.8.3.99/32; at pl ip addr add 10.8.3.99/32 dev wg0
back_on pl b; at pl ip route add 10.9.0.1 dev wg0 src 10.8.3.99; sleep 3
is "$(word pl 10.9.0.1 80)" refused "an address in the admins' range that the first master has given to nobody: its admin page"
at pl ip route del 10.9.0.1; at pl ip addr del 10.8.3.99/32 dev wg0; cut_off pl b; at b wg set wg0 peer "${P[pl]}" allowed-ips "${VPN[pl]}/32"
echo "== 4c the loop of the link is killed"
loop() { local p; for p in $(ip netns pids "$1"); do if tr '\0' ' ' < /proc/$p/cmdline 2>/dev/null | grep -q '^bash /etc/wireguard/masters.sh'; then echo "$p"; return; fi; done; }
before=$(loop a); kill -9 "$before"; sleep 14; after=$(loop a)
is "$([ -n "$after" ] && [ "$after" != "$before" ] && echo yes || echo no)" yes "it runs again"
under "$(until_ok 40 get pa 10.8.0.5 8000)" 30 "x is reached over the link after, s"
# (a phone that sends every 25 s goes over the link until it is heard once, as at a start)
for _ in $(seq 20); do if [ "$(said a)" = "10.8.0.2 10.8.0.5 10.8.2.9 " ]; then break; fi; sleep 2; done
is "$(said a)" "10.8.0.2 10.8.0.5 10.8.2.9 " "its routes are made anew"
own=$(sed -n 's/.*--to-source \([0-9.]*\)$/\1/p' "$W/a/wg/start.sh" | head -n 1)
at ha ip addr add 10.8.3.7/32 dev lo; at ha ip route add 10.8.0.6 via "$own" src 10.8.3.7; at ha ping -c 2 -W 1 10.8.0.6 >/dev/null 2>&1
is "$(at a iptables-nft -nvxL KIWI_FORWARD | awk '$3 == "DROP" && $6 == "eth0" && $8 == "10.8.0.0/16" {print $1}')" 2 "an address of the VPN as the source on the stack network: 2 packets sent, dropped"
at ha ip route del 10.8.0.6; at ha ip addr del 10.8.3.7/32 dev lo
echo "== 5 an open connection goes on when the machine comes to the first master, and leaves it again"
( get pa 10.8.0.5 8000 40 > "$W/open" ) & open=$!
sleep 3; back_on x a; ( sleep 3; through x both ) &
under "$(until_ok 40 bash -c "! nsenter --net=/run/netns/a ip route show dev wg-masters | grep -q '^10.8.0.5 '")" 25 "x is heard at the first master: its route over the link goes after, s"
is "$(word pa 10.8.0.5 8000)" same "x is reached directly"
cut_off x a; ( sleep 2; through x b ) &
under "$(until_ok 40 bash -c "nsenter --net=/run/netns/a ip route show dev wg-masters | grep -q '^10.8.0.5 '")" 15 "it is lost there: over the link again after, s"
wait $open; got=$(cat "$W/open")
is "${got%% *}" same "the connection opened before"; under "${got##* }" 15 "its longest silence, s"
is "$(said a)" "10.8.0.2 10.8.0.5 10.8.2.9 " "the machines both hear have no route over the link"
echo "== 5b who moves between the masters every few seconds"
at a ip monitor route > "$W/changes" & watch=$!
failed=0
for i in $(seq 1 12); do        # a phone that asks through the first master and through the second in turn, nothing else sent
    [ "$(word pa 10.8.0.6 8000 0.2)" = same ] || failed=$((failed + 1)); [ "$(word pa 10.8.0.2 8090 0.2)" = same ] || failed=$((failed + 1)); sleep 1
    [ "$(word pa 10.9.0.6 8000 0.2)" = same ] || failed=$((failed + 1)); [ "$(word pa 10.9.0.7 8000 0.2)" = same ] || failed=$((failed + 1)); sleep 1
done
is "$failed" 0 "a phone that uses both masters in turn, of 48 questions without an answer"
is "$(grep -c '10.8.3.7 .*wg-masters' "$W/changes")" 0 "changes of its route at the first master"
: > "$W/changes"
for i in 1 2 3 4 5; do back_on y a 2>/dev/null; cut_off y b; sleep 4; back_on y b; cut_off y a; sleep 4; done; back_on y a
n=$(grep -c '10.8.0.6 .*wg-masters' "$W/changes")
under "$n" 6 "a machine whose line changes from one master to the other every 4 s, 9 times: changes of its route there"
kill $watch 2>/dev/null; sleep 9
is "$(said a)$(second_routes)" "10.8.0.2 10.8.0.5 10.8.2.9 $expected_b" "and then both masters have the routes from before"
is "$(word pa 10.8.0.6 8000)$(word pa 10.9.0.6 8000)" samesame "it is reached through both"
echo "== 6 the second master goes away and comes back"
at hb ip link set inet down
under "$(until_ok 30 bash -c '[ -z "$(nsenter --net=/run/netns/a ip route show dev wg-masters)" ]')" 12 "nothing goes over the link after, s"
got=$(get pa 10.8.0.2 8090); is "${got%% *}" refused "its own address is refused"; under "${got##* }" 4.5 "which takes, s"
is "$(word pa 10.8.0.6 8000)" same "y is reached through the first master meanwhile"
at hb ip link set inet up
under "$(until_ok 60 get pa 10.8.0.5 8000)" 40 "x is reached again after, s"
echo "== 7 the first master's VPN server is stopped and started"
stop a; sleep 6
is "$(at b ip route show dev wg-masters | wc -l)" 0 "the second one has no route over the link"
start a; own_ports a
under "$(until_ok 60 get pa 10.8.0.5 8000)" 45 "x is reached through it again after, s"
is "$(word pg 10.8.0.5 8001)$(word pf 10.8.0.5 8000)" refusedrefused "and the access rules hold"
echo "== 7a the first master starts with a broken groups.rules: the admins' ways over the link work all the same"
at x python3 -m http.server 22 --bind 10.8.0.5 >/dev/null 2>&1 & ssh_=$!
opens() { if at "$1" timeout 3 bash -c "exec 3<>/dev/tcp/$2/$3" 2>/dev/null; then echo yes; else echo no; fi; }
stop a; sleep 1; cp "$W/a/wg/groups.rules" "$W/groups.good"; : > "$W/a/wg/groups.rules"; start a; own_ports a
under "$(until_ok 60 at pa timeout 3 bash -c 'exec 3<>/dev/tcp/10.8.0.5/22' 2>/dev/null)" 45 "an admin's SSH to x, which only the second master hears, after, s"
under "$(until_ok 60 at c timeout 3 bash -c 'exec 3<>/dev/tcp/10.8.0.5/22' 2>/dev/null)" 45 "the control node's too, after, s"
is "$(opens pg 10.8.0.5 22) $(opens pg 10.8.0.5 8000) $(opens pa 10.8.0.5 8000) $(opens pa 10.8.0.5 22)" "no no no yes" "a guest's not, nor what else a group reaches, while the admin's SSH goes on"
cp "$W/groups.good" "$W/a/wg/groups.rules"; sleep 7
is "$(word pg 10.8.0.5 8000) $(word pa 10.8.0.5 8000)" "same same" "7 s after a good file: the groups as before"
kill $ssh_ 2>/dev/null
echo "== 7b a firewall in front of the second master has the link's port closed"
at hb iptables-nft -t mangle -A PREROUTING -i inet -p udp --dport 51823 -m conntrack --ctstate NEW -j DROP; stop b; sleep 5; start b; own_ports b
under "$(until_ok 60 get pa 10.8.0.5 8000)" 45 "it dials out itself: x is reached again after, s"
is "$(cut -d' ' -f1,3,4 "$W/a/wg/masters.state")" "up 51823 gateb" "the first master notes for kiwi-server"
for n in ha hb; do at $n iptables-nft -t mangle -F PREROUTING; at $n iptables-nft -t mangle -A PREROUTING -i inet -p udp --dport 51823 -j DROP; done
sleep 12
is "$(cut -d' ' -f1,3,4 "$W/a/wg/masters.state") $(cut -d' ' -f1,3,4 "$W/b/wg/masters.state")" "down 51823 gateb down 51823 gate" "closed at both: each notes that the link is down"
is "$(at a ip route show dev wg-masters | wc -l)$(at b ip route show dev wg-masters | wc -l)" 00 "and has no route over it"
is "$(word pa 10.8.0.6 8000)" same "closed at both: y is reached as before"
for n in ha hb; do at $n iptables-nft -t mangle -F PREROUTING; done
under "$(until_ok 60 get pa 10.8.0.5 8000)" 45 "open again: x is reached after, s"
# (the first master started anew in 7: a phone that only sends its keepalive shakes hands again after up to two minutes)
under "$(until_ok 60 get pl 10.8.0.5 8000)" 45 "a phone at the first master alone reaches x again after, s"
echo "== 8 the second master's key is rotated"
new=$(wg genkey); old=${P[b]}
renew() { cp "$W/a/out/km-vpn-server/masters.conf" "$W/a/wg/masters.conf.new" && mv "$W/a/wg/masters.conf.new" "$W/a/wg/masters.conf"; }
render a "$(wg pubkey <<<"$new")"; renew; sleep 5
is "$(word pa 10.8.0.5 8000)" same "the first master knows the next key too: x is reached"
( get pl 10.8.0.5 8000 20 > "$W/open" ) & open=$!
sleep 2; at b wg set wg0 private-key <(echo "$new"); P[b]=$(wg pubkey <<<"$new")
for n in x y c q; do        # (its machines know both keys too, and take the new one)
    at $n wg set mesh-b peer "$old" remove peer "${P[b]}" endpoint "${PUB[b]}:51820" persistent-keepalive 25 allowed-ips 10.8.0.0/16,10.9.0.0/16
done
wait $open; got=$(cat "$W/open")
is "$(at b wg show wg-masters public-key)" "$(wg pubkey <<<"$new")" "the second master's link has its new key"
is "${got%% *}" same "a connection over the link meanwhile"; under "${got##* }" 16 "its longest silence, s"
render a; renew; sleep 5
is "$(at a wg show wg-masters peers)" "${P[b]}" "the rotation is over: the first master knows the new key alone"
is "$(word pl 10.8.0.5 8000)" same "and x is reached"
is "$([ "$old" != "${P[b]}" ] && at a iptables-nft-save | grep -c "$PSK")$(cat "$W"/[ab]/up.log | grep -c -e "$PSK" -e "$new")" 00 "no key in a rule or the log"
echo "== 9 no other master any more"
rm "$W/a/wg/masters.conf"; sleep 5
is "$(at a ip -o link show wg-masters 2>/dev/null | wc -l)" 0 "the interface is gone"
is "$(word pa 10.8.0.6 8000)" same "y is reached as before"
if [ "${1:-}" = show ]; then for m in a b; do echo "--- $m"; cat "$W/$m/up.log"; at $m iptables-nft -S; at $m iptables-nft -t mangle -S; at $m ip rule; at $m ip route; at $m wg show wg-masters latest-handshakes; done; fi
kill $(jobs -p) 2>/dev/null
exit $bad
