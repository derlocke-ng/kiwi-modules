#!/bin/bash
# Where the mesh app's tunnels go (mesh.sh, no address of a master in systemd-networkd's files), with the kernel's WireGuard
# in network namespaces: connected once the clock is right, after a master that is named got another address, and to a
# standby master while the master is away, and with a second master in use every order in which the three go and come
# back (6, about nine minutes). It needs root: on a Linux VM (on-vm.sh says what it has, and NETNS_SSH):
#
#   tests/netns/any-master.sh root@ADDRESS        or NETNS_VM=root@ADDRESS
#
# A master a, its standby master s (the same WireGuard key and VPN address on another machine) and a machine n that has
# the mesh.sh this repository renders for it. Its times are short here: 12 s until the standby, 9 s until it goes back.
# NETD=no: n has no systemd-networkd, as Fedora CoreOS and uCore.
set -u
case ${1:-} in netd=*) NETD=${1#netd=}; shift; unset NETNS_VM ;; esac
[ -z "${1:-${NETNS_VM:-}}" ] || exec "$(dirname "$0")/on-vm.sh" "${1:-$NETNS_VM}" "$0" "netd=${NETD:-yes}"
[ "$(id -u)" = 0 ] && [ -z "$(ip -o link show | grep -v -e ': lo:' -e '@NONE:')" ] || { sed -n '2,7p' "$0"; exit 2; }
SRC=$(cd "$(dirname "$0")/../.." && pwd)
W=$(mktemp -d /tmp/any-master.XXXXXX)
mkdir -p /var/lib/kiwi-mesh; mount -t tmpfs none /var/lib/kiwi-mesh        # (no good rules of an earlier run)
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
# (NETD=no: mesh.sh makes the interfaces itself)
if [ "${NETD:-yes}" = no ]; then for d in /usr/bin/networkctl /bin/networkctl; do [ -e "$d" ] && mount --bind /dev/null "$d"; done; fi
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
[ "${NETD:-yes}" = yes ] || rm "$W/bin/networkctl"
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
    vpn_ports: [8000/tcp]      # (a program of the machine is closed on the VPN: a person opens the port, as here)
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
sleep 65
is "$(goes) $(answers)" "203.0.113.11:51820 yes" "both answer, the tunnel stays where it works"
at a ip addr del 203.0.113.11/24 dev inet
under "$(until_goes 203.0.113.12 20)" 14 "only the new address answers: the tunnel goes there after, s"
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
under "$(until_goes 203.0.113.12 15)" 12 "after the longer one it tries the master again, s"
under "$(until_goes 203.0.113.3 20)" 6 "whose VPN still does not answer: at the standby master again after, s"
under "$(until_answers 12)" 3 "which answers after, s"
at a ip link set wg0 up
under "$(until_goes 203.0.113.12 50)" 45 "and back once the master's VPN is there, s"
under "$(until_answers 12)" 3 "it answers after, s"
grep -H "line [0-9]*:\|unbound\|command not found" "$W/watch.log" "$W/mesh.log" | grep -v Terminated && no "mesh.sh said something it should not"
sed 's/^/      /' "$W/watch.log"
echo "== 6 two masters in use and a standby of the first: who answers, where the subnet lies, who is reached"
# The machine n, and m at another place, both on the masters a and b and with a's standby s. Each row is what happened since
# the one before; then: which masters n can reach at all, the interface of n's VPN subnet and where n's first tunnel goes,
# and whether n opens a connection to m, and m to n. "cut": n's own way to that master is gone, m's is not.
stop; for i in $(at n ip -o link show type wireguard | awk -F': ' '{print $2}'); do at n ip link delete "$i"; done
at n nft flush ruleset; rm -rf "$W/network" "$W/kept" "$W/clock"; mkdir -p "$W/network"; touch "$W/synchronized"
at a ip addr flush dev inet; at a ip addr add 203.0.113.1/24 dev inet
for x in b m; do
    ip netns add $x; at $x ip link set lo up; ip link add v$x type veth peer name inet netns $x; ip link set v$x netns net
    at net ip link set v$x master inet up; at $x ip link set inet up
done
at b ip addr add 203.0.113.2/24 dev inet; at m ip addr add 203.0.113.51/24 dev inet
MKEY=$(wg genkey); BKEY=$(wg genkey)
at b ip link add wg0 type wireguard; at b wg set wg0 private-key <(echo "$BKEY") listen-port 51820
at b ip addr add 10.8.0.2/16 dev wg0; at b ip link set wg0 up mtu 1380
for x in a s b; do
    for p in "$NKEY 10.8.0.5" "$MKEY 10.8.0.6"; do at $x wg set wg0 peer "$(wg pubkey <<<"${p% *}")" preshared-key /dev/null allowed-ips "${p#* }/32"; done
    at $x sysctl -qw net.ipv4.ip_forward=1
done
declare -A PLACE=([a]=203.0.113.1 [s]=203.0.113.3 [b]=203.0.113.2) KEY_OF=([n]=$NKEY [m]=$MKEY) VPN=([n]=10.8.0.5 [m]=10.8.0.6)
for x in n m; do
    mkdir -p "$W/$x/secrets" "$W/$x/network"; cp "$W/secrets/seed" "$W/$x/secrets/seed"
    for i in "$KEY a 10.8.0.1 " "$BKEY b 10.8.0.2 @b"; do
        read -r k at_ dns suffix <<<"$i"
        printf '[Interface]\nPrivateKey = %s\nAddress = %s/24\nDNS = %s\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = %s:51820\n' \
            "${KEY_OF[$x]}" "${VPN[$x]}" "$dns" "$(wg pubkey <<<"$k")" "${PLACE[$at_]}" > "$W/$x/secrets/$x.home$suffix.conf"
    done
    cat > "$W/$x/$x.yaml" <<Y
name: $x
domain: home
role: node
master_ip: 10.8.0.1
seed: secrets/seed
node:
  modules: [mesh]
  docker_dir: $W/$x/out
  wg_mtu: 1380
  mesh:
    config_b: secrets/$x.home@b.conf
    master_b: 10.8.0.2
    mesh_b: 10.9.0.0/16
    vpn_ports: [8000/tcp]      # (a program of the machine is closed on the VPN: a person opens the port, as here)
    standby_endpoints: ["203.0.113.1:51820:2222", "203.0.113.3:51820:2222"]
Y
    ( cd "$W/$x" && PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$SRC/lib" KIWI_MODULES_HOME="$SRC/modules" python3 -m kiwimodules render $x.yaml -o out >/dev/null ) \
        || { no "$x: the mesh app did not render"; exit 1; }
done
app() { local x=$1; shift; at "$x" env PATH="$W/bin:$PATH" KIWI_MESH_NETWORKD="$W/$x/network" KIWI_MESH_NEAR="$W/none" KIWI_MESH_STATE="$W/$x/state" \
    KIWI_MESH_AT="$W/$x/standby" KIWI_MESH_CLOCK="$W/$x/clock" KIWI_MESH_DOWN=6 KIWI_MESH_BACK=4 KIWI_MESH_PROBE=2 KIWI_MESH_STEADY=8 bash "$W/$x/out/kiwi/mesh.sh" "$@"; }
for x in n m; do
    app $x > "$W/$x/mesh.log" 2>&1 || no "$x: mesh.sh failed: $(tail -n 2 "$W/$x/mesh.log")"
    app $x watch >> "$W/$x/watch.log" 2>&1 &
    at $x python3 "$W/serve.py" 8000 "$W/$x.seen" &
done
way() { at n iptables-nft -"$2" OUTPUT -d "${PLACE[$1]}" -j DROP; at n iptables-nft -"$2" INPUT -s "${PLACE[$1]}" -j DROP; }     # MASTER I|D: n's own
runs() { at "$1" ip link set inet "$2"; }                                                                                         # MASTER up|down: for everybody
reach() { local g; g=$(at "$1" python3 "$W/get.py" "$2" 8000 1); [ "${g%% *}" = same ] && echo yes || echo no; }
row() {     # SECONDS (at most, until it is as expected) WHAT-HAPPENED | EXPECTED: masters, subnet's interface, first tunnel's place, n to m, m to n
    local got here i p end=$(( SECONDS + $1 ))
    sleep 4
    while :; do
    here=''; for i in a s b; do at n ping -c 1 -W 1 "${PLACE[$i]}" >/dev/null 2>&1 && here+=$i; done
    p=$(at n wg show kiwi-mesh-a endpoints | cut -f2); p=${p%:*}; for i in a s; do [ "$p" = "${PLACE[$i]}" ] && p=$i; done
    got="${here:--} $(at n ip -4 route show 10.8.0.0/16 | sort -t' ' -k8n | sed -n 's/.* dev kiwi-mesh-\([ab]\).*/\1/p' | head -n 1) $p"
    [ "$got" != "${3% * *}" ] && [ "$SECONDS" -lt "$end" ] || break; sleep 1
    done
    got+=" $(reach n 10.8.0.6 & reach m 10.8.0.5 > "$W/back"; wait $!) $(cat "$W/back")"
    if [ "$got" = "$3" ]; then printf 'ok    %-52s %s\n' "$2" "$got"; else printf 'FAIL  %-52s %s (expected %s)\n' "$2" "$got" "$3"; bad=1; fi
}
printf '      %-52s %s\n' "what happened" "answers, subnet, first tunnel, n to m, m to n"
row 12 "all there" "asb a a yes yes"
at n python3 "$W/get.py" 10.8.0.6 8000 18 > "$W/long.n" & at m python3 "$W/get.py" 10.8.0.5 8000 18 > "$W/long.m" & sleep 1
way a I;   row 12  "a cut" "sb b a yes yes"
           row 20 "  and its tunnel moved to the standby" "sb b s yes yes"
way s I;   row 12  "s cut too" "b b s yes yes"
way s D;   row 80 "s there again" "sb b s yes yes"
way b I;   row 12  "b cut too: at the standby, where nobody else is" "s a s no no"
way b D;   row 12  "b there again" "sb b s yes yes"
way a D;   row 80 "a there again" "asb a a yes yes"
way b I;   row 12  "b cut" "as a a yes yes"
way b D;   row 12  "b there again" "asb a a yes yes"
way a I; way b I; row 80 "a and b cut at once: at the standby" "s a s no no"
way a D;   row 80 "a there again" "as a a yes yes"
way b D;   row 12  "b there again" "asb a a yes yes"
runs a down; row 12  "a down for all" "sb b a yes yes"
           row 20 "  and their tunnels moved to the standby" "sb b s yes yes"
runs b down; row 12  "b down too: all at the standby" "s a s yes yes"
runs b up;   row 12  "b up again" "sb b s yes yes"
runs s down; row 12  "s down" "b b s yes yes"
runs s up;   row 80 "s up again" "sb b s yes yes"
runs a up;   row 80 "a up again" "asb a a yes yes"
runs b down; row 12  "b down for all" "as a a yes yes"
runs a down; row 80 "a down too: all at the standby" "s a s yes yes"
runs a up;   row 80 "a up again" "as a a yes yes"
runs b up;   row 12  "b up again" "asb a a yes yes"
runs a down; runs s down; row 80 "a and s down" "b b s yes yes"
runs s up; runs a up; row 80 "both up again" "asb a a yes yes"
echo "== 7 how long a new connection takes"
opens() { # FROM ADDRESS: seconds until it is open, or what it says
    at "$1" python3 -c 'import socket, sys, time
t = time.time()
try: socket.create_connection((sys.argv[1], 8000), 8); print("%.1f" % (time.time() - t))
except OSError as e: print("no: %s" % e)' "$2"
}
way a I; row 40 "a cut, n's tunnel at the standby" "sb b s yes yes"
opens m 10.8.0.5 > "$W/first"; sleep 2; under "$(opens m 10.8.0.5)" 0.5 "m to n, whose own way to a is cut: the first after $(cat "$W/first") s, the next after, s"
sleep 2; under "$(opens m 10.8.0.5)" 0.5 "and the one after that, s"
way a D; row 80 "a there again" "asb a a yes yes"
opens m 10.8.0.5 >/dev/null; sleep 1; is "$(at m nft list set ip kiwi_mesh_try beside | grep -c elements)" 0 "n answers m the usual way again: remembered by m"
# m at the first master only: b does not know where it is, and says so when it is asked for the lost first packet
at m iptables-nft -I OUTPUT -d 203.0.113.2 -j DROP; at m iptables-nft -I INPUT -s 203.0.113.2 -j DROP
MPUB=$(wg pubkey <<<"$MKEY"); at b wg set wg0 peer "$MPUB" remove; at b wg set wg0 peer "$MPUB" preshared-key /dev/null allowed-ips 10.8.0.6/32
for x in a b; do at $x tc qdisc add dev inet root netem delay 15ms || no "no delay on $x's link"; done; sleep 2
for i in 1 2 3; do
    at m nft -f - <<<'table inet lose { chain i { type filter hook prerouting priority -500; tcp dport 8000 tcp flags & (syn | ack) == syn drop; }; }'
    ( sleep 0.5; at m nft delete table inet lose ) &
    under "$(opens n 10.8.0.6)" 2.5 "the first packet lost, the other master does not know the target: open after, s"
done
at m iptables-nft -D OUTPUT -d 203.0.113.2 -j DROP; at m iptables-nft -D INPUT -s 203.0.113.2 -j DROP
for i in $(seq 60); do at m ping -c 1 -W 1 10.8.0.2 >/dev/null 2>&1 && break; done; [ "$i" -lt 60 ] || no "b does not get m back"     # (a new handshake)
# the other way round: m's own way to a is cut, and a's VPN server was started again since
lost() { at m iptables-nft -I OUTPUT -d "${PLACE[$1]}" -j DROP; at m iptables-nft -I INPUT -s "${PLACE[$1]}" -j DROP
         at "$1" wg set wg0 peer "$MPUB" remove; at "$1" wg set wg0 peer "$MPUB" preshared-key /dev/null allowed-ips 10.8.0.6/32; }      # MASTER
lost a; sleep 4
under "$(opens n 10.8.0.6)" 2.5 "the first master itself does not know the target, the other one does: open after, s"
sleep 2; under "$(opens n 10.8.0.6)" 0.5 "and the next one after, s"
lost b; sleep 1; t0=${EPOCHREALTIME/[.,]/}; said=$(opens n 10.8.0.6)
is "$(echo "${said##*] }" | sed 's/^Host is unreachable$/No route to host/')" "No route to host" "neither master knows the target: n is told"
under "$(awk -v t=$(( ${EPOCHREALTIME/[.,]/} - t0 )) 'BEGIN {printf "%.1f", t / 1000000}')" 2.5 "after, s"
for i in a b; do at m iptables-nft -D OUTPUT -d "${PLACE[$i]}" -j DROP; at m iptables-nft -D INPUT -s "${PLACE[$i]}" -j DROP; done
for x in a b; do at $x tc qdisc del dev inet root; done
echo "== 8 the standby master is the first master now, and the network has no other"
runs a down; pkill -f "$W/n/out/kiwi/mesh.sh watch"; sleep 0.5
is "$(at n nft list table inet kiwi_mesh_left | grep -q "ip saddr 203.0.113.3 " && echo yes)" yes "what comes from the standby is dropped while n is at the first master"
sed -i '/standby_endpoints/d' "$W/n/n.yaml"; sed -i 's/^Endpoint = .*/Endpoint = 203.0.113.3:51820/' "$W/n/secrets/n.home.conf"; rm -rf "$W/n/out"
( cd "$W/n" && PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$SRC/lib" KIWI_MODULES_HOME="$SRC/modules" python3 -m kiwimodules render n.yaml -o out >/dev/null ) || no "it did not render"
app n >> "$W/n/mesh.log" 2>&1; app n watch >> "$W/n/watch.log" 2>&1 &
sleep 3; under "$(until_answers 12)" 5 "10.8.0.1 answers there after, s"
is "$(at n nft list table inet kiwi_mesh_left 2>/dev/null | wc -l)" 0 "lines left of the rules that dropped it"
for x in n m; do read -r said _ gap < "$W/long.$x"; is "$said" same "a connection $x opened before a was cut goes on, also when the tunnel moves"; under "$gap" 8 "its longest silence, s"; done
grep -H "line [0-9]*:\|unbound\|command not found" "$W"/[nm]/watch.log "$W"/[nm]/mesh.log | grep -v Terminated && no "mesh.sh said something it should not"
echo "      what n's watch said:"; sed 's/^/      /' "$W/n/watch.log"
kill $(jobs -p) 2>/dev/null; pkill -f "$W/" 2>/dev/null
exit $bad
