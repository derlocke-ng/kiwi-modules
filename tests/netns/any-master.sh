#!/bin/bash
# Where the mesh app's tunnels go (mesh.sh, no address of a master in systemd-networkd's files), with the kernel's WireGuard
# in network namespaces: connected once the clock is right, after a master that is named got another address, and to a
# standby master while the master is away. It needs root: on a Linux VM (on-vm.sh says what it has, and NETNS_SSH):
#
#   tests/netns/any-master.sh root@ADDRESS        or NETNS_VM=root@ADDRESS
#
# A master a, its standby master s (the same WireGuard key and VPN address on another machine) and a machine n that has
# the mesh.sh this repository renders for it. Its times are short here: 12 s until the standby, 9 s until it goes back.
set -u
[ -z "${1:-${NETNS_VM:-}}" ] || exec "$(dirname "$0")/on-vm.sh" "${1:-$NETNS_VM}" "$0"
[ "$(id -u)" = 0 ] && [ -z "$(ip -o link show | grep -v -e ': lo:' -e '@NONE:')" ] || { sed -n '2,7p' "$0"; exit 2; }
SRC=$(cd "$(dirname "$0")/../.." && pwd)
W=$(mktemp -d /tmp/any-master.XXXXXX)
bad=0
ok() { echo "ok    $*"; }
no() { echo "FAIL  $*"; bad=1; }
is() { if [ "$1" = "$2" ]; then ok "$3: $1"; else no "$3: $1 (expected $2)"; fi; }
under() { if awk -v a="$1" -v b="$2" 'BEGIN {exit !(a ~ /^[0-9]/ && a + 0 < b + 0)}'; then ok "$3: $1"; else no "$3: $1 (expected under $2)"; fi; }
at() { local n=$1; shift; nsenter --net="/run/netns/$n" unshare -m --propagation private bash -c 'mount -t sysfs none /sys 2>/dev/null; exec "$@"' _ "$@"; }
for n in net a s n; do ip netns add $n; at $n ip link set lo up; done
at net ip link add inet type bridge; at net ip link set inet up
for n in a s n; do
    ip link add v$n type veth peer name inet netns $n; ip link set v$n netns net
    at net ip link set v$n master inet up; at $n ip link set inet up
done
at a ip addr add 203.0.113.1/24 dev inet; at s ip addr add 203.0.113.3/24 dev inet; at n ip addr add 203.0.113.50/24 dev inet
KEY=$(wg genkey); NKEY=$(wg genkey); PSK=$(wg genpsk)
for m in a s; do    # the same key and address; the standby master's VPN server runs too
    at $m ip link add wg0 type wireguard; at $m wg set wg0 private-key <(echo "$KEY") listen-port 51820 peer "$(wg pubkey <<<"$NKEY")" preshared-key <(echo "$PSK") allowed-ips 10.8.0.5/32
    at $m ip addr add 10.8.0.1/16 dev wg0; at $m ip link set wg0 up mtu 1380
done
mkdir -p "$W/bin" "$W/secrets" "$W/network"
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
printf '#!/bin/bash\ncase "$*" in *firewalld*) exit 1 ;; esac\nexit 0\n' > "$W/bin/systemctl"
printf '#!/bin/bash\n[ -e "%s/synchronized" ] && echo yes || echo no\n' "$W" > "$W/bin/timedatectl"
printf '#!/bin/bash\nawk -v n="$1" '"'"'$2 == n {print $1, "STREAM"}'"'"' "%s/names"\n' "$W" > "$W/bin/resolve"
cat > "$W/bin/install" <<'S'
#!/bin/bash
a=(); while [ $# -gt 0 ]; do case $1 in -o|-g) shift 2 ;; *) a+=("$1"); shift ;; esac; done
exec /usr/bin/install "${a[@]}"
S
chmod 0755 "$W"/bin/*
echo "203.0.113.1 vpn.example.org" > "$W/names"
head -c 32 /dev/urandom | base64 > "$W/secrets/seed"
printf '[Interface]\nPrivateKey = %s\nAddress = 10.8.0.5/24\nDNS = 10.8.0.1\n\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.org:51820\n' \
    "$NKEY" "$(wg pubkey <<<"$KEY")" "$PSK" > "$W/secrets/n.home.conf"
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
    standby_endpoints: ["vpn.example.org:51820:2222", "203.0.113.3:51820:2222"]
Y
( cd "$W" && PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$SRC/lib" KIWI_MODULES_HOME="$SRC/modules" python3 -m kiwimodules render n.yaml -o out >/dev/null ) \
    || { no "the mesh app did not render"; exit 1; }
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
sshd() { at a python3 -c 'import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 2222)); s.listen(8)
while True: c = s.accept()[0]; c.sendall(b"SSH-2.0-stand-in\r\n"); c.close()' & }
mesh() { at n env PATH="$W/bin:$PATH" KIWI_MESH_NETWORKD="$W/network" KIWI_MESH_NEAR="$W/none" KIWI_MESH_STATE="$W/state" KIWI_MESH_AT="$W/kept/standby" \
    KIWI_MESH_CLOCK="$W/clock" KIWI_MESH_RESOLVER="$W/bin/resolve" KIWI_MESH_DOWN=12 KIWI_MESH_BACK=9 KIWI_MESH_PROBE=3 bash "$W/out/kiwi/mesh.sh" "$@"; }
goes() { at n wg show kiwi-mesh-a endpoints 2>/dev/null | cut -f2; }
met() { at "$1" wg show wg0 latest-handshakes | cut -f2; }                  # MASTER: when n last shook hands with it (0: never)
until_goes() { # ADDRESS SECONDS: how long until the tunnel goes there
    local i; for i in $(seq 0 $(( $2 * 5 ))); do [ "$(goes)" = "$1:51820" ] && { awk -v i="$i" 'BEGIN {printf "%.1f", i / 5}'; return 0; }; sleep 0.2; done; echo never
}
until_answers() { # SECONDS: how long until 10.8.0.1 answers. (at most a ping a second)
    local t0=${EPOCHREALTIME/[.,]/} i; for i in $(seq 1 "$1"); do at n ping -c 1 -W 1 10.8.0.1 >/dev/null 2>&1 && { awk -v t=$(( ${EPOCHREALTIME/[.,]/} - t0 )) 'BEGIN {printf "%.1f", t / 1000000}'; return 0; }; done; echo never
}
answers() { at n ping -c 1 -W 2 10.8.0.1 >/dev/null 2>&1 && echo yes || echo no; }
watch() { mesh watch >> "$W/watch.log" 2>&1 & }
stop() { pkill -f "$W/out/kiwi/mesh.sh watch"; sleep 0.5; }
for m in a s; do at $m python3 "$W/serve.py" 8000 "$W/$m.seen" & done

echo "== 1 the tunnel is connected once the clock is right"
mesh > "$W/mesh.log" 2>&1 & main=$!
sleep 4
is "$(goes)" "(none)" "the clock is not synchronized: the tunnel goes to"
is "$(at n ip -o route get 10.8.0.9 | sed -n 's/.* dev \([^ ]*\).*/\1/p')$(met a)" kiwi-mesh-a0 "its interface and route are there; handshakes at the master"
touch "$W/synchronized"
under "$(until_goes 203.0.113.1 5)" 3 "synchronized: connected to the master's name after, s"
wait $main || no "mesh.sh failed: $(tail -n 2 "$W/mesh.log")"
under "$(until_answers 12)" 3 "the master answers after, s"
rm "$W/synchronized"; t0=$SECONDS; mesh >> "$W/mesh.log" 2>&1
under "$(( SECONDS - t0 ))" 5 "an apply later does not wait for the clock again, s"
watch; sleep 2

echo "== 2 a tunnel that goes nowhere"
at n wg set kiwi-mesh-a peer "$(wg pubkey <<<"$KEY")" remove                # (what systemd-networkd leaves when it is started again)
at n wg set kiwi-mesh-a peer "$(wg pubkey <<<"$KEY")" preshared-key <(echo "$PSK") allowed-ips 10.8.0.0/16 persistent-keepalive 25
is "$(goes)" "(none)" "systemd-networkd forgot it"
under "$(until_goes 203.0.113.1 5)" 3 "connected again after, s"
under "$(until_answers 12)" 3 "the master answers after, s"

echo "== 3 the master's name gets another address"
at n python3 "$W/get.py" 10.8.0.1 8000 25 > "$W/got" & got=$!
sleep 2
at a ip addr del 203.0.113.1/24 dev inet; at a ip addr add 203.0.113.11/24 dev inet; echo "203.0.113.11 vpn.example.org" > "$W/names"
under "$(until_goes 203.0.113.11 20)" 14 "the master's line got another address: the tunnel goes there after, s"
wait $got
is "$(cut -d' ' -f1 "$W/got")" same "a connection to the master goes on"; under "$(cut -d' ' -f3 "$W/got")" 20 "its longest silence, s"
at a ip addr add 203.0.113.12/24 dev inet; echo "203.0.113.12 vpn.example.org" > "$W/names"
under "$(until_goes 203.0.113.12 70)" 63 "both answer, the name says the new one: the tunnel goes there after, s"
: > "$W/names"; sleep 3
is "$(goes) $(answers)" "203.0.113.12:51820 yes" "the name has no answer: the tunnel stays"
echo "203.0.113.12 vpn.example.org" > "$W/names"

echo "== 4 the master goes away: its standby master, and back"
at a ip link set inet down
under "$(until_goes 203.0.113.3 30)" 18 "the tunnel goes to the standby master after, s"
under "$(until_answers 12)" 3 "10.8.0.1 answers there after, s"
stop; at n ip link delete kiwi-mesh-a; touch "$W/synchronized"; rm "$W/clock"       # a power cut while the master is away
at n env KIWI_MESH_NETWORKD="$W/network" "$W/bin/networkctl" reload              # (systemd-networkd makes the interface at boot)
mesh >> "$W/mesh.log" 2>&1; is "$(goes)" 203.0.113.3:51820 "the machine started again meanwhile: its tunnel goes to"
under "$(until_answers 12)" 3 "which answers after, s"
watch
at a ip link set inet up; sleep 12
is "$(goes)" 203.0.113.3:51820 "the master's machine is there and its sshd does not answer: the tunnel stays with"
sshd
under "$(until_goes 203.0.113.12 30)" 18 "it answers: back to the master after, s"
under "$(until_answers 12)" 3 "the master answers after, s"

echo "== 5 a master whose machine answers and whose VPN does not"
at a ip link set wg0 down
under "$(until_goes 203.0.113.3 30)" 18 "the tunnel goes to the standby master after, s"
is "$(grep -c "the next return to the master waits" "$W/watch.log")" 1 "it came back too soon: the next return waits longer (said)"
sleep 14; is "$(goes)" 203.0.113.3:51820 "after the first wait it is still with"
at a ip link set wg0 up
under "$(until_goes 203.0.113.12 30)" 15 "and back after the longer one, s"
grep -H "line [0-9]*:\|unbound\|command not found" "$W/watch.log" "$W/mesh.log" | grep -v Terminated && no "mesh.sh said something it should not"
sed 's/^/      /' "$W/watch.log"
kill $(jobs -p) 2>/dev/null; pkill -f "$W/" 2>/dev/null
exit $bad
