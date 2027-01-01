#!/bin/bash
# The gate in front of the Tang servers (KIWI_RELAY), proven with the kernel's WireGuard and iptables in network namespaces: a
# master runs the start.sh this repository renders for it as wg0's PostUp. As root on a VM:
#
#   tests/netns/on-vm.sh VM tests/netns/tang-gate.sh
#
# m is the master (203.0.113.1), t the Tang server's machine on the VPN (10.8.0.25), x an enrolled machine, h a home whose dynamic
# name opens the gate, s nobody. Each asks the master's public port 7500, and s the one of a public Tang server too (7700). The rendered start.sh is changed in its times (a look
# every 2 s, an address that nobody gives any more kept for 12 s) and asks this drill's files whether wg0 can be read (nowg) and
# whether iptables takes a load (norestore).
set -u
[ "$(id -u)" = 0 ] && [ -z "$(ip -o link show | grep -v -e ': lo:' -e '@NONE:')" ] || { sed -n '2,10p' "$0"; exit 2; }
SRC=$(cd "$(dirname "$0")/../.." && pwd)
W=$(mktemp -d /tmp/tang-gate.XXXXXX)
bad=0
at() { local n=$1; shift; nsenter --net="/run/netns/$n" "$@"; }
asks() { if at "$1" timeout 1 bash -c 'exec 3<>/dev/tcp/203.0.113.1/$0' "${2:-7500}" 2>/dev/null; then echo yes; else echo no; fi; }
t() {       # WHO yes|no WORDS [PORT]
    local got
    got=$(asks "$1" "${4:-}")
    if [ "$got" = "$2" ]; then echo "ok    $got    $3"
    else echo "FAIL  $got    $3"; bad=1; fi
}
ip link add inet type bridge; ip link set inet up
declare -A AT=([m]=203.0.113.1 [t]=203.0.113.11 [x]=203.0.113.12 [h]=203.0.113.13 [s]=203.0.113.14) VPN=([t]=10.8.0.25 [x]=10.8.0.5) K P
for n in m t x h s; do
    ip netns add $n; at $n ip link set lo up; ip link add v$n type veth peer name eth0 netns $n; ip link set v$n master inet up
    at $n ip link set eth0 up; at $n ip addr add ${AT[$n]}/24 dev eth0; K[$n]=$(wg genkey); P[$n]=$(wg pubkey <<<"${K[$n]}")
done
at m sysctl -qw net.ipv4.ip_forward=1
mkdir -p "$W/secrets/wg-easy" "$W/bin"; head -c 32 /dev/urandom | base64 > "$W/secrets/seed"
{ printf '[Interface]\nPrivateKey = %s\nAddress = 10.8.0.1/24\nListenPort = 51820\nPostUp = sh /etc/wireguard/start.sh\nPostDown = true\n' "${K[m]}"
  for n in t x; do printf '\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n' "${P[$n]}" "${VPN[$n]}"; done; } > "$W/secrets/wg-easy/gate.conf"
cat > "$W/m.yaml" <<Y
name: gate
domain: home
role: master
seed: secrets/seed
dns_records: [[10.8.0.1, gate.home], [10.8.0.25, t.home], [10.8.0.5, x.home]]
master:
  modules: [vpn-server, dns]
  dns: { network_mode: vpn-server }
  docker_dir: $W/out
  mesh_subnet: 10.8.0.0/16
  vpn-server: { wg_host: 203.0.113.1, unlock_relay: {"7500": "10.8.0.25:7500"}, unlock_public: {"7700": "10.8.0.25:7590"}, relay_names: [home.example.dyndns] }
Y
( cd "$W" && PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$SRC/lib" KIWI_MODULES_HOME="$SRC/modules" python3 -m kiwimodules render m.yaml -o out >/dev/null ) \
    || { echo "FAIL  the VPN server did not render"; exit 1; }
C=$W/out/km-vpn-server; S=$C/start.sh
printf '#!/bin/sh\n[ -s %s/name-"$2" ] || exit 2\necho "$(cat %s/name-"$2") STREAM x"\n' "$W" "$W" > "$W/bin/getent"; chmod +x "$W/bin/getent"
sed -i -e "1a wg() { if [ -e $W/nowg ] \&\& [ \"\$*\" = 'show wg0 endpoints' ]; then return 1; fi; command wg \"\$@\"; }" \
    -e "s|^restore() {.*|&\n    [ ! -e $W/norestore ] \|\| { cat > /dev/null; return 1; }|" \
    -e 's/while sleep 5 \&\& current/while sleep 2 \&\& current/; s/n % 6))/n % 1))/' -e 's/now - \$3 < 300/now - $3 < 12/' \
    -e 's/--hashlimit-upto 30\/min --hashlimit-burst 30/--hashlimit-upto 1000\/sec --hashlimit-burst 1000/' "$S"
grep -q 'while sleep 2 && current' "$S" && grep -q 'n % 1)).*relay_gate' "$S" && grep -q nowg "$S" && grep -q norestore "$S" || { echo "FAIL  start.sh is not as this drill knows it"; exit 1; }
# the container: its own /etc/wireguard and /run, and one mount namespace for both starts
at m unshare -m --propagation private bash -c 'mkdir -p /etc/wireguard; mount --bind "$1" /etc/wireguard; mount --bind "$2/bin/getent" /usr/bin/getent
    mount -t tmpfs none /run; echo $$ > "$2/pid"; exec sleep 100000' _ "$C" "$W" & sleep 1
in_m() { nsenter --target "$(cat "$W/pid")" --mount --net "$@"; }
in_m wg-quick up /etc/wireguard/wg0.conf > "$W/up.log" 2>&1 || { echo "FAIL  wg0 did not come up: $(tail -n 3 "$W/up.log")"; exit 1; }
for n in t x; do
    at $n ip link add wg0 type wireguard; at $n wg set wg0 private-key <(echo "${K[$n]}") peer "${P[m]}" endpoint 203.0.113.1:51820 allowed-ips 10.8.0.0/16 persistent-keepalive 1
    at $n ip addr add ${VPN[$n]}/32 dev wg0; at $n ip link set wg0 up mtu 1380; at $n ip route add 10.8.0.0/16 dev wg0
done
at t python3 -m http.server --bind 0.0.0.0 7500 >/dev/null 2>&1 &
at t python3 -m http.server --bind 0.0.0.0 7590 >/dev/null 2>&1 &
sleep 5
echo "== a first start"
t x yes "an enrolled machine's address"; t s no "an address of nobody"; t h no "a home whose name gives no address"
echo "== a public Tang server"
t s yes "an address of nobody at the public one" 7700; t s no "...at the machines' one"
: > "$C/public.ports"; sleep 4; t s no "its port taken out of the file" 7700; t x yes "an enrolled machine at the machines' one"
echo 7700 > "$C/public.ports"; sleep 4; t s yes "back in the file" 7700
arrivals() {
    in_m iptables-nft -t nat -nvxL KIWI_PREROUTING | awk '$3 == "DNAT" && /dpt:7700 / {print $1}'
}
before=$(arrivals) began=$(date +%s)
at s timeout 10 python3 - <<'PY' &
import errno, socket, time

# Keep accepted connections open while the gate drops excess attempts.
sockets = [socket.socket() for _ in range(400)]
for sock in sockets:
    sock.setblocking(False)
    if sock.connect_ex(("203.0.113.1", 7700)) not in (0, errno.EINPROGRESS):
        raise SystemExit("The public connection generator failed.")
time.sleep(6)
PY
load=$!
sleep 2
after=$(arrivals)
if ! [[ $before =~ ^[0-9]+$ && $after =~ ^[0-9]+$ ]] || (( after - before < 400 )); then
    echo "FAIL  The master saw fewer than 400 public connection attempts."
    bad=1
fi
loaded() {      # (its limit lets 20 through at once and 5 a second after that: never more, and no fewer than half of the first ones)
    local connections n
    connections=$(at t ss -Htn state established 'sport = :7590') && n=$(grep -c . <<< "$connections") || return 1
    [ "$n" -le $((20 + 5 * ($(date +%s) - began + 1))) ] || { echo "FAIL  $n public connections stand $(($(date +%s) - began)) s after the first: its limit lets too many through."; bad=1; }
    [ "$n" -ge 10 ] && kill -0 "$load" 2>/dev/null
}
loaded || { echo "FAIL  The public load did not reach the Tang host."; bad=1; }
t x yes "The enrolled machine reaches its home ring under load."
t h yes "A second address reaches the public port under load." 7700
loaded || { echo "FAIL  The public load ended before both checks finished."; bad=1; }
wait "$load" || { echo "FAIL  The public connection generator failed."; bad=1; }
t s yes "The public port answers again after the load." 7700
t x yes "The home ring answers after the load."
echo "== a home's name"
echo 203.0.113.13 > "$W/name-home.example.dyndns"; sleep 4; t h yes "its address"
rm "$W/name-home.example.dyndns"; sleep 5; t h yes "without an answer for 5 s"
sleep 12; t h no "without an answer for 17 s, the memory being 12 s"
t x yes "the enrolled machine meanwhile"
echo "== wg0 cannot be read"
touch "$W/nowg"; sleep 5; t x yes "an enrolled machine after 5 s"; sleep 12; t x no "after 17 s"
rm "$W/nowg"; sleep 4; t x yes "read again"
echo "== iptables refuses the load"
touch "$W/norestore"; sleep 4; t x no "an enrolled machine"; rm "$W/norestore"; sleep 4; t x yes "taken again"

# (`again`: as run.sh asks for a start that did not come to its end)
# a second start in the same container, after the home's name left the settings: h was let through until then
second() {  # FILES WORDS: what is broken, h asking all the while
    local f from last=0 n=0
    sed -i 's/other\.example/home.example/g' "$S"; echo 203.0.113.13 > "$W/name-home.example.dyndns"; in_m sh /etc/wireguard/start.sh > "$W/again.log" 2>&1; sleep 4
    [ "$(asks h)" = yes ] || { echo "FAIL  $2: the home did not get through before"; bad=1; }
    sed -i 's/home\.example/other.example/g' "$S"; for f in $1; do touch "$W/$f"; done
    from=$(date +%s%N); in_m sh /etc/wireguard/start.sh > "$W/again.log" 2>&1 & local start=$!
    while [ $(( $(date +%s%N) - from )) -lt 9000000000 ]; do
        if [ "$(asks h)" = yes ]; then n=$((n + 1)); last=$(( ($(date +%s%N) - from) / 1000000 )); fi; sleep 0.1
    done
    wait $start
    echo "      let through $n times, the last one $last ms after the start began (it took $(grep -c . "$W/again.log") lines of output)"
    if [ $last -lt 4000 ]; then echo "ok    $2: closed for the address of before"; else echo "FAIL  $2: the address of before still gets through"; bad=1; fi
    if [ -z "$1" ]; then t x yes "$2: the enrolled machine"; fi
    for f in $1; do rm "$W/$f"; done; in_m sh /etc/wireguard/start.sh again >> "$W/again.log" 2>&1; sleep 4; t x yes "$2: the enrolled machine, once all works"; t h no "$2: the home that left"
}
echo "== a second start"
second "" "all works"
second "nowg" "wg0 cannot be read"
second "norestore" "iptables refuses the load"
kill $(jobs -p) 2>/dev/null
[ $bad = 0 ] && echo "PASSED" || echo "FAILED"
exit $bad
