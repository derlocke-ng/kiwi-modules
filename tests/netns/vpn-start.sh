#!/bin/bash
# The start of the VPN server's firewall, with the kernel's WireGuard and iptables in network namespaces: whatever happens to a start,
# nothing passes that the rules do not give, and the admins reach the control node. The master runs the start.sh, run.sh and
# groups.rules this repository renders. As root on a VM, or in the VPN server's image with python3, jinja2 and PyYAML:
#
#   tests/netns/on-vm.sh VM tests/netns/vpn-start.sh [CASE...]
#
# CASE: first second broken refused run kill (all of them without one). EVERY=N: kill only at every Nth command of a start.
#
# m is the master (203.0.113.1), c the control node, x a machine, adm an admin's device, lim in a group that has x's port 8000 only, non
# in a group that reaches nothing, pl outside every group, k a peer that was cut off, f a linked network that has x's port 8000 only,
# s a stranger on the Internet. All of them ask all the time for what they may not have, a packet every few milliseconds, and what
# arrives is counted where it arrives.
set -u
[ "$(id -u)" = 0 ] && [ -z "$(ip -o link show | grep -v -e ': lo:' -e '@NONE:')" ] || { sed -n '2,15p' "$0"; exit 2; }
SRC=$(cd "$(dirname "$0")/../.." && pwd)
W=$(mktemp -d /tmp/vpn-start.XXXXXX); bad=0
want=${*:-first second broken refused run kill}
ok() { echo "ok    $*"; }
no() { echo "FAIL  $*"; bad=1; }
is() { if [ "$1" = "$2" ]; then ok "$3: $1"; else no "$3: $1 (expected $2)"; fi; }
at() { local n=$1; shift; nsenter --net="/run/netns/$n" "$@"; }
mkdir -p /run/netns; ip link set lo up
ip link add inet type bridge; ip link set inet up
declare -A VPN=([c]=10.8.0.25 [x]=10.8.0.5 [adm]=10.8.3.7 [lim]=10.8.1.9 [non]=10.8.2.9 [pl]=10.8.0.60 [k]=10.8.0.77 [f]=10.10.3.7) K P
i=1
for n in m c x adm lim non pl k f s; do
    ip netns add $n; at $n ip link set lo up; ip link add to-$n type veth peer name eth0 netns $n; ip link set to-$n master inet up
    at $n ip link set eth0 up; at $n ip addr add 203.0.113.$i/24 dev eth0; i=$((i + 1)); K[$n]=$(wg genkey); P[$n]=$(wg pubkey <<<"${K[$n]}")
done
at m sysctl -qw net.ipv4.ip_forward=1
mkdir -p "$W/secrets/wg-easy" "$W/bin"; head -c 32 /dev/urandom | base64 > "$W/secrets/seed"
{ printf '[Interface]\nPrivateKey = %s\nAddress = 10.8.0.1/24\nListenPort = 51820\nPostUp = bash /etc/wireguard/start.sh\nPostDown = true\n' "${K[m]}"
  for n in c x adm lim non pl k; do printf '\n# %s (id-%s)\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n' "$n" "$n" "${P[$n]}" "${VPN[$n]}"; done; } > "$W/secrets/wg-easy/gate.conf"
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
    unlock_relay: {"7500": "10.8.0.5:7500"}
    local_rings: { away: "7501" }
    relay_names: [home.example.dyndns]
    groups:
      guests: { subnet: 10.8.1.0/24, reach: ["x:8000"], peers: false, internet: false }
      pentest: { subnet: 10.8.2.0/24, reach: [], peers: false }
      devices: { subnet: 10.8.3.0/24, reach: [nodes], peers: false, admin: true }
      quiet: { subnet: 10.8.3.64/26, reach: [], admin: true }
      ctl: { subnet: 10.8.0.24/31, reach: [all] }
    federation:
      friends: { endpoint: 203.0.113.9, public_key: "${P[f]}", mesh: 10.10.0.0/16, domain: friends, dns: 10.10.0.1, share: ["x:8000"] }
Y
( cd "$W" && PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$SRC/lib" KIWI_MODULES_HOME="$SRC/modules" python3 -m kiwimodules render m.yaml -o out >/dev/null ) \
    || { echo "FAIL  the VPN server did not render"; exit 1; }
C=$W/out/km-vpn-server; printf 'id-k %s\n' "${P[k]}" > "$C/cut-keys"; cp -r "$C" "$W/good"
printf '#!/bin/sh\n[ ! -e %s/slow ] || sleep 60\nexit 2\n' "$W" > "$W/bin/getent"; chmod +x "$W/bin/getent"
# stops a start before its command number KILL_AT, whichever shell of it that is in; the file beside it counts them
cat > "$W/kill.sh" <<'X'
case $0 in */start.sh) : > "$KILL_SAID.n"; set -T
    trap 'echo >> "$KILL_SAID.n"; if [ -n "$KILL_AT" ]; then mapfile -t KN < "$KILL_SAID.n"; if [ "${#KN[@]}" -ge "$KILL_AT" ]; then echo "$BASH_COMMAND" > "$KILL_SAID"; kill -9 $$ $BASHPID; fi; fi' DEBUG ;; esac
X
cat > "$W/traffic.py" <<'X'
import os, socket, struct, sys, time
def send(flows):        # ADDRESS/PROTO/PORT, again and again
    flows = [f.split("/") for f in flows]; u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.setblocking(False)
    while True:
        while os.path.exists(os.environ.get("HOLD", "")): time.sleep(0.004)     # (here no socket is open: of a stopped process the kernel sends a SYN again)
        for a, proto, port in flows:
            try:
                if proto == "udp": u.sendto(b"x", (a, int(port)))
                else:
                    t = socket.socket(); t.setblocking(False); t.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)); t.connect_ex((a, int(port))); t.close()
            except OSError: pass
        time.sleep(0.004)
def sink(path):         # what arrives here: a line "SOURCE PROTO PORT COUNT LONGEST-PAUSE-IN-MS"
    socks = {socket.socket(socket.AF_INET, socket.SOCK_RAW, p): n for p, n in ((socket.IPPROTO_UDP, "udp"), (socket.IPPROTO_TCP, "tcp"))}
    import select
    got, wrote = {}, 0
    for s in socks: s.setblocking(False)
    while True:
        for s in select.select(list(socks), [], [], 0.05)[0]:
            for _ in range(200):
                try: d, (src, _p) = s.recvfrom(2048)
                except BlockingIOError: break
                h = (d[0] & 15) * 4; port = struct.unpack("!H", d[h + 2:h + 4])[0]
                if socks[s] == "tcp" and d[h + 13] & 0x12 != 2: continue            # (the SYN alone)
                n = time.monotonic(); e = got.setdefault((src, socks[s], port), [0, n, 0])
                e[0] += 1; e[2] = max(e[2], n - e[1]); e[1] = n
        if time.monotonic() - wrote > 0.05:
            wrote = time.monotonic()
            with open(path + ".new", "w") as f: f.write("".join("%s %s %d %d %d\n" % (*k, v[0], v[2] * 1000) for k, v in got.items()))
            os.rename(path + ".new", path)
            if os.path.exists(path + ".reset"): os.unlink(path + ".reset"); got = {k: [v[0], v[1], 0] for k, v in got.items()}
def reach(a, port):     # TCP: does it answer within a second?
    try: socket.create_connection((a, int(port)), 1).close(); print("yes")
    except OSError: print("no")
{"send": lambda *f: send(f), "sink": sink, "reach": reach}[sys.argv[1]](*sys.argv[2:])
X
T="python3 $W/traffic.py"
# the container: its own /etc/wireguard, /run and /dev/shm
at m unshare -m --propagation private bash -c 'mkdir -p /etc/wireguard; mount --bind "$1" /etc/wireguard; mount --bind "$2/bin/getent" /usr/bin/getent
    mount -t tmpfs none /run; mount -t tmpfs none /dev/shm; echo $$ > "$2/pid"; exec sleep 100000' _ "$C" "$W" & sleep 1
in_m() { nsenter --target "$(cat "$W/pid")" --mount --net "$@"; }
if command -v kiwi-iptables >/dev/null; then in_m kiwi-iptables; ipt=iptables; else ipt=iptables-nft; fi
dial() { at $1 wg set wg0 peer "$2" remove; at $1 wg set wg0 peer "$2" endpoint "203.0.113.1:$3" allowed-ips 10.8.0.0/16,10.10.0.0/16 persistent-keepalive 1; }
wg_of() {       # NAME INTERFACE MASTER-KEY PORT: its tunnel to the master
    at $1 ip link add wg0 type wireguard; at $1 wg set wg0 listen-port 51822 private-key <(echo "${K[$1]}"); dial "$@"
    at $1 ip addr add ${VPN[$1]}/32 dev wg0; at $1 ip link set wg0 up mtu 1380; at $1 ip route add 10.8.0.0/16 dev wg0; at $1 ip route add 10.10.0.0/16 dev wg0
}
for n in c x adm lim non pl k; do wg_of $n "${P[m]}" 51820; done
wg_of f "$(wg pubkey < "$C/wg-fed.key")" 51822
for w in "c 443" "c 22" "x 22" "x 8000" "x 9000" "m 53"; do set -- $w; at $1 python3 -c 'import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", int(sys.argv[1]))); s.listen(500)
while True: s.accept()[0].close()' "$2" & done
declare -A observer
for n in m c x non; do
    nsenter --net="/run/netns/$n" $T sink "$W/got-$n" & observer[$n]=$!
done
# A separate UDP flow reaches each observer even with wg0 down.
at s $T send 203.0.113.1/udp/9200 203.0.113.2/udp/9200 203.0.113.3/udp/9200 203.0.113.6/udp/9200 &
# what nobody may have, and one flow that the rules give (pl to x, UDP 9000: how long the VPN is closed)
at lim $T send 10.8.0.5/udp/9101 10.8.0.5/tcp/22 10.8.0.25/tcp/443 10.8.0.1/tcp/443 10.8.0.1/udp/9101 & at non $T send 10.8.0.5/udp/9102 10.8.0.25/tcp/443 10.8.0.1/tcp/80 &
at k $T send 10.8.0.5/udp/9103 10.8.0.1/udp/9103 & at f $T send 10.8.0.5/udp/9104 10.8.0.25/tcp/22 10.8.0.1/udp/9104 & at lim $T send 10.8.2.9/udp/9105 &
: > "$W/hold"; HOLD="$W/hold" at s $T send 203.0.113.1/tcp/7500 203.0.113.1/tcp/7501 & at pl $T send 10.8.0.5/udp/9000 &
# (the relay asks as the master itself; the stranger's own address reaches the ring here)
passed() {
    local n
    for n in m c x non; do
        if ! kill -0 "${observer[$n]}" 2>/dev/null || ! awk '$1 == "203.0.113.10" && $2 == "udp" && $3 == 9200 && $4 > 0 {ok=1} END {exit !ok}' "$W/got-$n"; then
            echo "The packet observer in $n did not see the test traffic." >&2
            return 1
        fi
    done
    awk -v LIST="${1:-}" '($3 >= 9101 && $3 <= 9105) || ($1 == "10.8.0.1" && $3 == 7500) || $3 == 7501 || ($1 ~ /^10\.(8\.[12]\.9|10\.)/ && $2 == "tcp" && $3 < 1000) {n += $4; w[$1 " " $2 " " $3] += $4}
    END {if (LIST) for (i in w) printf "      %s: %d\n", i, w[i]; else print n + 0}' "$W"/got-{m,c,x,non}
}
for _ in {1..50}; do passed >/dev/null 2>&1 && break; sleep 0.1; done
passed >/dev/null || exit 1
reach() { at "$1" $T reach "$2" "$3"; }
minimum() {     # WORDS: the admins' way and SSH; the names
    is "$(reach adm 10.8.0.25 443) $(reach adm 10.8.0.5 22) $(reach c 10.8.0.5 22) $(reach adm 10.8.0.1 53)" "yes yes yes yes" "$1: the control node, SSH from an admin and from the control node, names"
    is "$(reach adm 10.8.254.53 53)" yes "$1: names at the address that every master has"; }
full() {        # WORDS: what each group has
    is "$(reach lim 10.8.0.5 8000) $(reach pl 10.8.0.5 9000) $(reach adm 10.8.0.5 9000) $(reach f 10.8.0.5 8000)" "yes yes yes yes" "$1: the group's port, a client outside the groups, the admin, the linked network"; }
word() { in_m cat /run/kiwi-firewall 2>/dev/null | cut -d' ' -f 1,3-; }
rules() { in_m $ipt-save | sed '/^#/d; s/\[[0-9:]*\]//; /KIWI_RELAY -s/d'; in_m ip rule; in_m ip route show table all | grep -v -e '^local' -e '^broadcast' | sort; }
start() { in_m env ${KILL_AT+BASH_ENV="$W/kill.sh"} KILL_AT="${KILL_AT:-}" KILL_SAID="$W/said" bash /etc/wireguard/start.sh "$@" > "$W/start.log" 2>&1; }
clean() {       # as a new container has it. The stranger waits until wg0 is there: so does the ring in the container, which starts after it
    : > "$W/hold"; sleep 0.1
    in_m sh -c "echo gone > /run/kiwi-start; wg-quick down /etc/wireguard/wg0.conf; ip link del wg-fed; for t in filter nat mangle; do $ipt -t \$t -F; $ipt -t \$t -X; done; rm -f /run/kiwi-firewall /etc/wireguard/firewall.state
        for i in 80 81 90 91 110 111; do while ip rule del pref \$i; do :; done; done" >/dev/null 2>&1
}
redial() { local n; for _ in $(seq 200); do ! at m ip link show wg0 >/dev/null 2>&1 || { rm -f "$W/hold"; break; }; sleep 0.01; done; for n in c x adm lim non pl k; do dial $n "${P[m]}" 51820; done; }      # (a tunnel notices a new wg0 after 15 s)
up() { redial & in_m bash /etc/wireguard/start.sh closed > "$W/closed.log" 2>&1; in_m wg-quick up /etc/wireguard/wg0.conf > "$W/up.log" 2>&1; }
all_of_them() { [ "$(reach adm 10.8.0.25 443) $(reach c 10.8.0.5 22) $(reach lim 10.8.0.5 8000) $(reach pl 10.8.0.5 9000) $(reach f 10.8.0.5 8000)" = "yes yes yes yes yes" ]; }
wg_again() { dial f "$(wg pubkey < "$C/wg-fed.key")" 51822; sleep 1; }       # (a tunnel notices a new interface after 15 s)
settle() { for _ in $(seq 20); do ! all_of_them || return 0; sleep 0.3; done; no "$1: the VPN does not come up"; tail -n 5 "$W"/*.log; }
dialled() {     # each of them, by its key: six of any would do without the control node, as k's tunnel counts too
    local n heard; for _ in $(seq 60); do heard=$(in_m wg show wg0 latest-handshakes | awk '$2 > 0 {print $1}')
        for n in c x adm lim non pl; do grep -qxF "${P[$n]}" <<<"$heard" || { sleep 0.3; continue 2; }; done; return 0; done
    no "the tunnels are not up after 18 s"; }
count() {       # WORDS COMMAND...: nothing passes meanwhile that should not
    local words=$1 a b; shift; a=$(passed) || exit 1
    passed 1 | sort > "$W/before"; "$@"; sleep 0.3; b=$(passed) || exit 1
    is $((b - a)) 0 "$words: packets that should not pass"
    passed 1 | sort | comm -13 "$W/before" - | sed 's/$/ (from the beginning)/'; }
put_back() { local f; for f in start.sh groups.rules groups.spare run.sh; do cp "$W/good/$f" "$C/$f.new"; mv "$C/$f.new" "$C/$f"; done; rm -f "$W/slow"; }     # (never into a file that a shell reads)
has() { case " $want " in *" $1 "*) echo "== $1"; return 0 ;; esac; return 1; }

if has first; then
    first() { for _ in 1 2 3 4 5; do clean; sleep 0.3; up; sleep 0.5; done; }
    count "five first starts" first; settle first
else count "a first start" eval 'clean; up'; settle "a start"; fi
is "$(word)" open "how it stands"; minimum "open"; full "open"; rules > "$W/reference"
if has second; then
    second() { local i; for i in 1 2 3 4 5; do start; sleep 0.2; done; }
    touch "$W/got-x.reset"; sleep 0.3; count "five second starts" second; is "$(rules | diff - "$W/reference" | wc -l)" 0 "lines of the rules and routes that differ after them"
    pause=$(awk '$1 == "10.8.0.60" && $2 == "udp" && $3 == 9000 {print $5}' "$W/got-x"); echo "      the longest pause of a client that may: $pause ms"
    touch "$W/slow"; t=$(date +%s%N); count "a second start without DNS" start; echo "      it took $(( ($(date +%s%N) - t) / 1000000 )) ms"; rm "$W/slow"
    is "$(word)" open "how it stands"; start & start & sleep 0.1; count "three starts at once" start; wait %% 2>/dev/null; sleep 1
    is "$(rules | diff - "$W/reference" | wc -l)" 0 "lines that differ after them"
fi
if has broken; then
    broken() {  # WORDS: the file is as it is now; a start with it, then the good one again
        count "$1" start; is "$(word)" "open groups=all" "$1: how it stands"; minimum "$1"
        is "$(reach pl 10.8.0.5 9000) $(reach lim 10.8.0.5 8000) $(reach adm 10.8.0.5 9000)" "yes no no" "$1: a client outside the groups, the group, the admin's rest"
        cp "$W/good/groups.rules" "$C/groups.rules"; sleep 7; is "$(word)" open "$1: 7 s after a good file"; full "$1, a good file"
    }
    : > "$C/groups.rules"; broken "an empty file"
    printf '*filter\nCOMMIT\n' > "$C/groups.rules"; broken "a file without its first line"
    grep -v "^-A .* -s 10.8.2.0/24" "$W/good/groups.rules" > "$C/groups.rules"; broken "a file without one group's rules"
    rm "$C/groups.rules"; broken "no file"
    head -n $(( $(wc -l < "$W/good/groups.rules") / 2 )) "$W/good/groups.rules" > "$C/groups.rules"; broken "half a file"
    awk '/ -j DROP$/ && !n++ {$0 = "???"} 1' "$W/good/groups.rules" > "$C/groups.rules"; broken "a refusal that cannot be read"
    # one group's rules are refused by the kernel (a match that names no cgroup), and only they
    sed 's/^COMMIT$/-A KIWI_GROUPS_FWD -s 10.8.1.0\/24 -m cgroup --path no-such\/group -j DROP\n&/' "$W/good/groups.rules" > "$C/groups.rules"
    count "a damaged group with a good spare" start; is "$(word)" open "the spare loads"; full "a good spare"
    # Give the kernel a complete file containing the unsupported match.
    sum=$(awk '$1 == "-A" && $3 == "-s" && $4 == "10.8.1.0/24"' "$C/groups.rules" | sha256sum)
    sed -i "s|^# sum 10.8.1.0/24 .*|# sum 10.8.1.0/24 ${sum%% *}|" "$C/groups.rules"
    cp "$C/groups.rules" "$C/groups.spare"
    count "a refused group" start; is "$(word)" "open groups=guests" "a refused group: how it stands"
    is "$(reach lim 10.8.0.5 8000) $(reach adm 10.8.0.5 9000) $(reach pl 10.8.0.5 9000)" "no yes yes" "a refused group: it, the admin, a client outside the groups"
    cp "$W/good/groups.rules" "$C/groups.rules"; sleep 7; is "$(word)" open "a refused group: 7 s after a good file"; full "a refused group, a good file"
    cp "$C/groups.spare" "$C/groups.rules"
    count "refused while it runs" sleep 7; is "$(word)" "open groups=guests" "only the refused group closes"; minimum "refused while it runs"
    is "$(reach lim 10.8.0.5 8000)" no "the refused group stays closed"
    put_back; sleep 6; start       # (a new start: the one before took no rights from the refused file)
    is "$(rules | diff - "$W/reference" | wc -l)" 0 "lines that differ at the end"
fi
no="-m cgroup --path no-such\/group"         # (a match that this kernel refuses, as it names no cgroup)
refuse() { sed -i "s/^filter -A $1 .*\$/filter -A $1 $no -j DROP\n&/" "$C/start.sh"; }
left() {        # WORDS STATE: a start that goes on without what was refused
    count "$1" start; is "$(word)" "$2" "$1: how it stands"; minimum "$1"; full "$1"; }
if has refused; then
    # what gives something or only refines is left out by itself
    sed -i "s/^mangle -A KIWI_FORWARD /&$no /" "$C/start.sh"; left "the segment size is refused" "open without=mss"; put_back
    sed -i "s/ -m limit --limit 6/ $no&/" "$C/start.sh"; left "the log lines are refused" "open without=log"; put_back
    sed -i "s/ -m hashlimit / $no&/" "$C/start.sh"; left "the rate limits are refused" "open without=limits"
    is "$(in_m $ipt -S KIWI_RELAY | grep -c -- '-A KIWI_RELAY -s [0-9./]* -j ACCEPT')" "$(in_m $ipt -S KIWI_RELAY | grep -c '^-A')" "the gate's addresses without a limit"; put_back
    sed -i "s/^nat -A [A-Z_]* /&$no /" "$C/start.sh"; left "all of NAT is refused" "open without=internet,containers,relay"
    stack=$(awk '/^filter -A KIWI_FORWARD -i wg0 -o eth0 ! -d / {print $10; exit}' "$C/start.sh")
    in_m $ipt -C KIWI_FORWARD -i wg0 -o eth0 ! -d "$stack" -j DROP || no "no way to the Internet"
    put_back
    # a link by itself, and tried again by itself
    refuse KIWI_FED; count "a linked network's rule is refused" start; is "$(word)" "open wg-fed" "how it stands"; minimum "without the link"
    is "$(reach lim 10.8.0.5 8000) $(reach pl 10.8.0.5 9000) $(reach f 10.8.0.5 8000)" "yes yes no" "the group, a client outside the groups, the linked network"; put_back
    sed -i 's/n % 12/n % 2/' "$C/start.sh"; mv "$C/wg-fed.key" "$W/key"; count "a link's own command fails" start; is "$(word)" "open wg-fed" "how it stands"
    count "the link is tried again" sleep 12; is "$(word)" "open wg-fed" "it still fails"; is "$(reach lim 10.8.0.5 8000) $(reach pl 10.8.0.5 9000) $(reach f 10.8.0.5 8000)" "yes yes no" "it still fails: the others go on"; mv "$W/key" "$C/wg-fed.key"; sleep 12
    is "$(word)" open "12 s after it works again"; wg_again f; full "12 s after it works again"; put_back; start
    # a rule that refuses something is refused itself
    refuse "KIWI_FORWARD -o wg0"; count "a rule of the master is refused" start; is "$(word)" closed "how it stands"; minimum "closed"
    is "$(reach lim 10.8.0.5 8000) $(reach pl 10.8.0.5 9000)" "no no" "closed: a group, a client outside the groups"
    count "refused at a first start" eval 'clean; up'; dialled; is "$(word)" closed "how it stands"; minimum "closed at a first start"; put_back
    count "and a good start" start; is "$(word)" open "how it stands"; full "open"
    is "$(rules | diff - "$W/reference" | wc -l)" 0 "lines that differ at the end"
fi
if has run; then        # run.sh is the container's first process: a cut peer stays off although wg0.conf had to be loaded with it, and a start that broke off is made again
    clean; in_m touch /dev/shm/kiwi-wg0
    sed -i 's/SECONDS + 60/SECONDS + 5/; s/^again=60/again=5/' "$C/run.sh"
    count "run.sh, with a cut peer that wg0.conf still has" eval 'in_m bash /etc/wireguard/run.sh > "$W/run.log" 2>&1 & redial; sleep 5'
    is "$(word)" open "how it stands"; is "$(in_m wg show wg0 peers | grep -c "${P[k]}")" 0 "the cut peer on wg0"; settle run; full "run.sh"
    KILL_AT=150 count "a start by hand that is cut off" start; is "$(word)" starting "how it stands"; minimum "cut off"
    sleep 13; is "$(word)" open "13 s later"; full "13 s later"
    refuse "KIWI_FORWARD -o wg0"; start; is "$(word | grep -c open)" 0 "a refused start by hand: open"; put_back; sleep 18; is "$(word)" open "18 s after the rule is good again"; full "18 s after"
    kill "$(pgrep -f '^bash /etc/wireguard/run.sh')"; in_m rm /dev/shm/kiwi-wg0; sleep 1; put_back; count "a new container after that" eval 'clean; up'; settle "after run.sh"
fi
if has kill; then
    rm -f "$W/said"; KILL_AT='' start; steps=$(wc -l < "$W/said.n"); is "$(rules | diff - "$W/reference" | wc -l)" 0 "lines that differ when a start is counted"
    from=$(passed) || exit 1; locked=0 left=0 n=0 missed=0
    for (( at = 1; at <= steps; at += ${EVERY:-1} )); do
        n=$((n + 1)); rm -f "$W/said"; KILL_AT=$at start; said=$(cat "$W/said") || missed=$((missed + 1))
        got="$(reach adm 10.8.0.25 443) $(reach adm 10.8.0.5 22) $(reach adm 10.8.0.1 53)"
        [ "$got" = "yes yes yes" ] || { locked=$((locked + 1)); echo "      cut off before command $at ($said): $got"; }
        start again; now=$(passed) || exit 1; [ "$now" = "$from" ] || { echo "      command $at ($said): $((now - from)) passed"; from=$now; }
        [ "$(word)" = open ] && rules | cmp -s - "$W/reference" || { left=$((left + 1)); echo "      command $at ($said): $(word), other rules than before"; rules | diff - "$W/reference" | head -n 4; }
    done
    echo "      cut off before each of $n commands of $steps"
    is "$missed" 0 "times that the start was not cut off"; is "$locked" 0 "times that an admin did not reach the control node, SSH or the names after that"; is "$left" 0 "times that the start after it left other rules"
    full "after all of them"
    # the same in a new container: run.sh closes, wg0 comes up, and wg-quick takes it away again when its PostUp was cut off
    cold() { clean; rm -f "$W/said"; in_m env BASH_ENV="$W/kill.sh" KILL_AT=$1 KILL_SAID="$W/said" timeout 8 bash /etc/wireguard/run.sh > "$W/run.log" 2>&1 & run=$!; redial; wait $run; }
    hot() {         # run.sh once more, with everything that the one before left behind
        in_m timeout 20 bash /etc/wireguard/run.sh > "$W/run.log" 2>&1 & run=$!; redial
        r=1; for _ in $(seq 30); do if [ "$(word)" = open ] && all_of_them; then r=0; break; fi; sleep 0.3; done
        # (run.sh itself, not only what called it: a second one beside the next would start a firewall while clean empties it)
        pkill -f '^bash /etc/wireguard/run.sh'; while pgrep -f '^bash /etc/wireguard/run.sh' >/dev/null; do sleep 0.1; done; wait $run 2>/dev/null; return $r
    }
    cold ''; steps=$(wc -l < "$W/said.n"); hots=0 stayed=0 n=0 left=0 missed=0 past=0       # (counted with what its watches did until run.sh ended: the last ones may come to no cut)
    for (( at = 1; at <= steps; at += 5 * ${EVERY:-1} )); do
        n=$((n + 1)); cold $at; if [ -s "$W/said" ]; then missed=$((missed + past)) past=0; else past=$((past + 1)); fi
        ! in_m ip link show wg0 >/dev/null 2>&1 || { left=$((left + 1)); echo "      cut off before command $at ($(cat "$W/said")): wg0 is up"; }
        if [ $((n % 4)) = 1 ]; then hots=$((hots + 1)); hot || { stayed=$((stayed + 1)); echo "      command $at: the run.sh after it, without a clean container: $(word)"; }; fi
        now=$(passed) || exit 1; [ "$now" = "$from" ] || { echo "      command $at: $((now - from)) passed"; from=$now; }
    done
    is "$stayed" 0 "times of $hots that a run.sh after it, with what was left behind, did not open"
    echo "      cut off before each of $((n - past)) commands of a container's first start, $past more came after its end"
    is "$missed $((past * 10 < n))" "0 1" "times that a command before the last one was missed, and nearly all of them cut off"
    is "$left" 0 "times that wg0 stayed without a whole start"; count "a new container after that" eval 'clean; up'; settle "a start after that"; full "a start after that"
fi
is "$(passed)" 0 "packets that should not pass, from the beginning"; [ "$(passed)" = 0 ] || passed 1
kill $(jobs -p) 2>/dev/null
[ $bad = 0 ] && echo "PASSED" || echo "FAILED"
exit $bad
