#!/bin/bash
# A device in several VPN groups and one in none, with the kernel's WireGuard and iptables in network namespaces. The master runs run.sh,
# start.sh and groups.rules as this repository renders them. As root on a VM, or in the VPN server's image with python3, jinja2 and PyYAML:
#
#   tests/netns/on-vm.sh VM tests/netns/device-groups.sh [nft|legacy]
#
# m is the master (203.0.113.1), c the control node, x a machine, adm an admin's device. One has the group guests alone (x's port 8000).
# two is in the range of guests, and in staff (x whole, its port 22 blocked by another group: blocked wins). up is in that range too and in
# devices, so an admin; down has an address of devices and is in guests only. new is in no group; old is from before, outside every group.
# bl is in wary, admins with x's port 19132 blocked; up is in it too. off is in offline, admins without the Internet. Whatever happens, each asks all the time for what it may not have,
# and what arrives is counted at x and c. old asks for the same and may: so the counting is known to work.
set -u
[ "$(id -u)" = 0 ] && [ -z "$(ip -o link show | grep -v -e ': lo:' -e '@NONE:')" ] || { sed -n '2,14p' "$0"; exit 2; }
if [ $# = 0 ]; then
    bad=0
    for tool in nft legacy; do
        echo "==== iptables-$tool"
        unshare --net --mount --pid --fork --mount-proc --propagation private bash -c 'mount -t tmpfs none /run; mount -t sysfs none /sys; exec bash "$@"' _ "$0" $tool || bad=1
    done
    exit $bad
fi
SRC=$(cd "$(dirname "$0")/../.." && pwd) tool=$1
W=$(mktemp -d /tmp/device-groups.XXXXXX); bad=0
is() { if [ "$1" = "$2" ]; then echo "ok    $3: $1"; else echo "FAIL  $3: $1 (expected $2)"; bad=1; fi; }
at() { local n=$1; shift; nsenter --net="/run/netns/$n" "$@"; }
mkdir -p /run/netns; ip link set lo up; ip link add inet type bridge; ip link set inet up
declare -A K P VPN=([c]=10.8.0.25 [x]=10.8.0.5 [adm]=10.8.3.7 [one]=10.8.1.8 [two]=10.8.1.9 [up]=10.8.1.10 [down]=10.8.3.9 [bl]=10.8.5.7 [off]=10.8.6.7 [new]=10.8.239.7 [old]=10.8.0.60)
all="c x adm one two up down bl off new old"; i=1
for n in m $all; do
    ip netns add $n; at $n ip link set lo up; ip link add to-$n type veth peer name eth0 netns $n; ip link set to-$n master inet up
    at $n ip link set eth0 up; at $n ip addr add 203.0.113.$i/24 dev eth0; i=$((i + 1)); K[$n]=$(wg genkey); P[$n]=$(wg pubkey <<<"${K[$n]}")
done
at m sysctl -qw net.ipv4.ip_forward=1
mkdir -p "$W/secrets/wg-easy" "$W/bin"; head -c 32 /dev/urandom | base64 > "$W/secrets/seed"
{ printf '[Interface]\nPrivateKey = %s\nAddress = 10.8.0.1/24\nListenPort = 51820\nPostUp = bash /etc/wireguard/start.sh\nPostDown = true\n' "${K[m]}"
  for n in $all; do printf '\n# %s (id-%s)\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n' "$n" "$n" "${P[$n]}" "${VPN[$n]}"; done; } > "$W/secrets/wg-easy/gate.conf"
render() {      # MEMBERS WHAT-WARY-BLOCKS OUT
    cat > "$W/m.yaml" <<Y
name: gate
domain: home
role: master
seed: secrets/seed
dns_records: [[10.8.0.1, gate.home], [10.8.0.25, c.home], [10.8.0.25, control.c.home], [10.8.0.5, x.home]]
master:
  modules: [vpn-server, dns, reverse-proxy]
  dns: { network_mode: vpn-server }
  reverse-proxy: { network_mode: vpn-server }
  docker_dir: $W/out
  mesh_subnet: 10.8.0.0/16
  vpn-server:
    wg_host: 203.0.113.1
    groups:
      guests: { subnet: 10.8.1.0/24, reach: ["x:8000"], peers: false, internet: false }
      staff: { subnet: 10.8.2.0/24, reach: [x], peers: false }
      careful: { subnet: 10.8.4.0/24, reach: [], peers: false, block: ["x:22"] }
      devices: { subnet: 10.8.3.0/24, reach: [all], admin: true }
      wary: { subnet: 10.8.5.0/24, reach: [all], admin: true, block: [$2] }
      offline: { subnet: 10.8.6.0/24, reach: [all], admin: true, block: [internet] }
    no_group_subnet: 10.8.239.0/24
    member_of: { $1, up: [guests, devices, wary], down: [guests] }
    device_ips: { two: 10.8.1.9, up: 10.8.1.10, down: 10.8.3.9 }
Y
    rm -rf "$W/out"
    ( cd "$W" && PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$SRC/lib" KIWI_MODULES_HOME="$SRC/modules" python3 -m kiwimodules render m.yaml -o out >/dev/null ) \
        || { echo "FAIL  the VPN server did not render"; exit 1; }
    cp -r "$W/out/km-vpn-server" "$W/$3"
}
render "two: [guests, careful]" '"x:19132"' less
render "two: [guests, staff, careful]" '"x:19132", "x:9000"' more
render "two: [guests, staff, careful]" '"x:19132"' good; C=$W/out/km-vpn-server
# iptables as our image has it, on the one or the other backend; and a rule that a line of $W/refuse fits is one that the kernel refuses
: > "$W/refuse"; printf '#!/bin/sh\n' > "$W/bin/kiwi-iptables"
for n in iptables ip6tables; do printf '#!/bin/sh\nexec %s-%s "$@"\n' $n "$tool" > "$W/bin/$n"; done
cat > "$W/bin/iptables-restore" <<Y
#!/bin/sh
try=\$(cat; echo .); try=\${try%.}
if [ -s $W/refuse ] && printf '%s' "\$try" | grep -qEf $W/refuse; then exit 1; fi
printf '%s' "\$try" | iptables-$tool-restore "\$@"
Y
chmod +x "$W"/bin/*
at m unshare -m --propagation private bash -c 'mkdir -p /etc/wireguard; mount --bind "$1" /etc/wireguard; mount -t tmpfs none /run; mount -t tmpfs none /dev/shm
    echo $$ > "$2/pid"; exec sleep 100000' _ "$C" "$W" & sleep 1
in_m() { nsenter --target "$(cat "$W/pid")" --mount --net env PATH="$W/bin:$PATH" "$@"; }
for n in $all; do
    at $n ip link add wg0 type wireguard; at $n wg set wg0 private-key <(echo "${K[$n]}")
    at $n ip addr add ${VPN[$n]}/32 dev wg0; at $n ip link set wg0 up mtu 1380; at $n ip route add 10.8.0.0/16 dev wg0
done
for w in "c 443" "x 22" "x 8000" "x 9000" "m 53"; do set -- $w; at $1 python3 -c 'import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", int(sys.argv[1]))); s.listen(500)
while True: s.accept()[0].close()' "$2" & done
T="python3 $SRC/tests/netns/traffic.py"
for n in x c; do nsenter --net=/run/netns/$n $T sink "$W/got-$n" & done
until [ -e "$W/got-x" ] && [ -e "$W/got-c" ]; do sleep 0.1; done
for n in one two down new old; do at $n $T send 10.8.0.5/tcp/22 10.8.0.25/tcp/443 $([ $n = two ] || echo 10.8.0.5/udp/9101) & done
for n in up bl old; do at $n $T send 10.8.0.5/udp/19132 10.8.0.5/tcp/19132 & done
at adm $T send 10.8.0.5/tcp/22 10.8.0.25/tcp/443 &
reach() { at $1 $T reach "$2" "$3"; }
has() {         # DEVICE: x's ports 8000, 9000 and 22, the control node, the names
    echo "$(reach $1 10.8.0.5 8000) $(reach $1 10.8.0.5 9000) $(reach $1 10.8.0.5 22) $(reach $1 10.8.0.25 443) $(reach $1 10.8.0.1 53)"; }
word() { in_m cat /run/kiwi-firewall 2>/dev/null | cut -d' ' -f 1,3-; }
soon() { local s; for _ in $(seq 60); do s=$(word); [ "$s" = "$1" ] && break; sleep 0.2; done; is "$s" "$1" "$2"; }      # (a retry can be publishing its state just as we look)
put_in() { local f; for f in groups.known groups.rules groups.spare groups.minimum ${2:-}; do cp "$W/$1/$f" "$C/$f.new"; mv "$C/$f.new" "$C/$f"; done; }
passed() { awk -v old=${VPN[old]} -v adm=${VPN[adm]} '$1 != old && $1 != adm && ($3 == 19132 || $1 !~ /^10\.8\.(1\.10|5\.7|6\.7)$/ && ($3 == 22 || $3 == 443 || $3 == 9101)) {n += $4} END {print n + 0}' "$W/got-x" "$W/got-c"; }
seen() { awk -v ip="${VPN[$1]}" -v f=${3:-4} '$1 == ip && $3 == p {print $f}' p="$2" "$W/got-x" "$W/got-c"; }
quiet() {       # WORDS COMMAND...: nothing arrives meanwhile that should not, from its first moment to its last
    local words=$1 a; shift; a=$(passed); "$@"; sleep 0.3; is $(($(passed) - a)) 0 "$words: packets that should not pass"; }
steady() {      # WORDS COMMAND...: as quiet, and an admin has SSH and the control node all the time
    local ssh page; : > "$W/got-x.reset"; : > "$W/got-c.reset"; sleep 0.3; ssh=$(seen adm 22) page=$(seen adm 443); quiet "$@"
    ssh=$(($(seen adm 22) - ssh)) page=$(($(seen adm 443) - page))
    if [ $ssh -gt 50 ] && [ $page -gt 50 ] && [ "$(seen adm 22 5)" -lt 1000 ] && [ "$(seen adm 443 5)" -lt 1000 ]; then echo "ok    $1: an admin's longest pause $(seen adm 22 5) ms"
    else echo "FAIL  $1: an admin's SSH and page: $ssh and $page packets, paused for $(seen adm 22 5) and $(seen adm 443 5) ms"; bad=1; fi; }
container() {   # a new one: nothing of the firewall or /run is left, and run.sh is its first process
    [ -z "${run:-}" ] || { in_m pkill -f '^bash /etc/wireguard/run.sh'; wait "$run" 2>/dev/null; }
    in_m sh -c 'for t in filter nat mangle; do iptables -t $t -F; iptables -t $t -X; done; rm -rf /run/* /etc/wireguard/firewall.state' >/dev/null 2>&1
    in_m bash /etc/wireguard/run.sh > "$W/run.log" 2>&1 & run=$!
    for _ in $(seq 100); do at m ip link show wg0 >/dev/null 2>&1 && break; sleep 0.1; done
    for n in $all; do at $n wg set wg0 peer "${P[m]}" remove; at $n wg set wg0 peer "${P[m]}" endpoint 203.0.113.1:51820 allowed-ips 10.8.0.0/16 persistent-keepalive 1; done
    for _ in $(seq 60); do [ "$(at m wg show wg0 latest-handshakes 2>/dev/null | awk '$2 > 0' | wc -l)" -lt 11 ] || break; sleep 0.3; done; }
others() {      # WORDS: those whom nothing below concerns
    is "$(has one)" "yes no no no yes" "$1: in guests alone"
    is "$(has adm)" "yes yes yes yes yes" "$1: an admin"
    is "$(has down)" "yes no no no yes" "$1: an address of devices, in guests only"
    is "$(has new)" "no no no no yes" "$1: new, in no group"
    is "$(has old)" "yes yes yes yes yes" "$1: from before, in no group"; }
everybody() {   # WORDS TWO
    others "$1"
    is "$(has two)" "$2" "$1: in guests and more, x's port 22 blocked by one"
    is "$(has up)" "yes yes yes yes yes" "$1: in guests, devices and wary"
    is "$(has bl)" "yes yes yes yes yes" "$1: an admin with a blocked port"
    is "$(has off)" "yes yes yes yes yes" "$1: an admin without the Internet"; }
stop() { kill $(jobs -p) 2>/dev/null; [ $bad = 0 ] && echo "PASSED" || { echo "FAILED"; tail -n 5 "$W"/*.log; }; exit $bad; }
echo "== the container starts, three times"
for _ in 1 2 3; do quiet "a first start" container; done
soon open "how it stands"; everybody "open" "yes yes no no yes"
[ "$bad" = 0 ] || stop
echo "== staff is taken away from two: other rules, and the same start.sh"
cmp -s "$W/less/start.sh" "$C/start.sh"; is $? 0 "start.sh differs"
steady "the change" eval 'put_in less; sleep 7'; soon open "7 s later"; everybody "without staff" "yes no no no yes"
echo "== the kernel refuses a rule of two's own entry: it is closed, and never has what its range has"
put_in good; echo "-s 10.8.1.9/32 -d 10.8.0.5 -j ACCEPT" > "$W/refuse"
quiet "a start with it" container; soon "open groups=device.two" "how it stands"; others "two refused"; is "$(has two)" "no no no no yes" "two"
echo "== and the block of an admin group: x is closed for it, not its SSH elsewhere, and the VPN is up"
echo "-p udp --dport 19132 " > "$W/refuse"
quiet "a start with it" container; soon "open groups=device.up,wary" "how it stands"; others "a refused block"
is "$(has up)" "no no no yes yes" "in guests, devices and wary"; is "$(has bl)" "no no no yes yes" "an admin with the refused block"
steady "retries with it" sleep 11
: > "$W/refuse"; steady "the kernel takes it" sleep 7; soon open "7 s later"; everybody "taken" "yes yes no no yes"
steady "the block comes back refused while it runs" eval 'echo "-p udp --dport 19132 " > "$W/refuse"; put_in more; sleep 7'
soon "open groups=device.up,wary" "how it stands"; is "$(has bl)" "no no no yes yes" "an admin with the refused block"; : > "$W/refuse"; put_in good
echo "== a damaged checksum of wary, and the spare is good"
sed -i 's|^# sum 10.8.5.0/24 ....|&0000|' "$C/groups.rules"; quiet "a start with it" container; soon open "how it stands"; everybody "a damaged checksum" "yes yes no no yes"
echo "== wary gets one more block while it runs, and the container starts again: with the start.sh from before, then with its own"
steady "the change" eval 'put_in more; sleep 7'; soon open "7 s later"; is "$(has bl)" "yes no yes yes yes" "an admin with two blocked ports"
quiet "a start with the start.sh from before" container; soon "open groups=device.up,wary" "how it stands"; others "from before"
is "$(has bl)" "no no yes yes yes" "an admin with two blocked ports: SSH and the control node"
put_in more start.sh; quiet "a start with its own" container; soon open "how it stands"; others "its own"
is "$(has bl)" "yes no yes yes yes" "an admin with two blocked ports"; is "$(has up)" "yes no yes yes yes" "in guests, devices and wary"
echo "== no good file at all: the names for everyone; the control node and SSH for those who are admins"
put_in good start.sh; for f in groups.rules groups.spare groups.minimum; do : > "$C/$f"; done
quiet "a start without one" container; soon "open groups=all" "how it stands"
is "$(has one) / $(has two) / $(has new)" "no no no no yes / no no no no yes / no no no no yes" "a guest, two, new"
is "$(has adm) / $(has bl)" "no no yes yes yes / no no yes yes yes" "an admin, one with a block"; is "$(has up)" "no no yes yes yes" "in guests, devices and wary"; is "$(has down)" "no no no no yes" "an address of devices, in guests only"
echo "== and no good checksums: an admin whose block is not port 22 keeps SSH and the control node"
: > "$C/groups.known"; quiet "a start without them" container; soon "open groups=all" "how it stands"
is "$(has adm) / $(has bl) / $(has off)" "no no yes yes yes / no no yes yes yes / no no yes yes yes" "an admin, one with a block, one without the Internet"
echo "== good rules without the checksums: only what needs them is closed"
for f in groups.rules groups.spare groups.minimum; do cp "$W/good/$f" "$C/$f"; done
quiet "a start with them" container; soon "open groups=device.up,careful,wary,offline,-none-" "how it stands"; others "no checksums"
is "$(has two) / $(has bl) / $(has off)" "yes yes no no yes / no no yes yes yes / no no yes yes yes" "two, an admin with a block, one without the Internet"
steady "the checksums come" eval 'put_in good; sleep 7'; soon open "7 s later"; everybody "with the checksums" "yes yes no no yes"
echo "== a good file again"
for f in groups.rules groups.spare groups.minimum; do : > "$C/$f"; done; quiet "a start without one" container
steady "a good file" eval 'put_in good; sleep 7'; soon open "7 s later"; everybody "at the end" "yes yes no no yes"
echo "== closed with valid rules, before the next start"
steady "closing" eval 'in_m bash /etc/wireguard/start.sh closed; sleep 1'
is "$(has up)" "no no yes yes yes" "an admin inside guests"
is "$(has down)" "no no no no yes" "a guest inside devices"
for w in "22" "443" "9101" "19132"; do [ "$(seen old $w | awk '{n += $1} END {print n + 0}')" -gt 100 ] || { echo "FAIL  the counting did not see port $w"; bad=1; }; done
is "$(passed)" 0 "packets that should not pass, from the beginning"
stop
