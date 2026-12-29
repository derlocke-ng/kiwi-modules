#!/bin/bash
# The LAN groups of a gateway (modules/gateway, kiwi-server docs/design/lans.md) with the real kernel: its guard's unit and gw.sh as
# this repository renders them, with vpn-client and with mesh, with FORWARD's policy ACCEPT (podman) and DROP (Docker), with iptables-nft
# and iptables-legacy. A client of a group (l), one of no group (p), the machine's SSH, the Internet through the VPN, and a stream of packets to what is
# forbidden during a first start, restarts and applies: none may get through. Then a DROP the kernel refuses, a refused single rule,
# iptables' rules taken out as by a reload of firewalld, a lock that somebody keeps (legacy), and the gateway taken off. It needs root: on a Linux VM (on-vm.sh says what it has, and NETNS_SSH):
#
#   tests/netns/lan-groups.sh root@ADDRESS [nft|legacy [vpn-client|mesh [ACCEPT|DROP]]]        or NETNS_VM=root@ADDRESS
#
# l (192.168.20.10) and p (192.168.1.10) are on the LAN of the gateway g, r is the LAN's own router: nothing of theirs may come to it.
# m is the VPN behind g: machines at 10.8.0.30, .40 and .41 (10.9.0.41 with mesh) and "the Internet" at 198.51.100.1. c is the VPN client's
# container and x the proxy's, on g's bridge.
set -u
case ${1:-${NETNS_VM:-}} in ''|nft|legacy) ;; *) exec "$(dirname "$0")/on-vm.sh" "${1:-$NETNS_VM}" "$0" "${@:2}" ;; esac
[ "$(id -u)" = 0 ] && [ -z "$(ip -o link show | grep -v -e ': lo:' -e '@NONE:')" ] || { sed -n '2,9p' "$0"; exit 2; }
SRC=$(cd "$(dirname "$0")/../.." && pwd); W=$(mktemp -d /tmp/lan-groups.XXXXXX); bad=0
ok() { echo "ok    $*"; }
no() { echo "FAIL  $*"; bad=1; }
is() { if [ "$1" = "$2" ]; then ok "$3: $1"; else no "$3: $1 (expected $2)"; fi; }
at() { local n=$1; shift; nsenter --net="/run/netns/$n" "$@"; }
in_() { local n=$1; shift; exec nsenter --net="/run/netns/$n" "$@"; }        # for the background: its pid is the program's

# ---- what the module makes of it: gw.sh and the guard's command, for the groups A and B (an apply that gives one more port)
cat > "$W/render.py" <<'PY'
import json, re, sys
from kiwimodules import modules
out, via = sys.argv[1:]
a = ["192.168.20.0/24 to 10.8.0.30 tcp:443", "192.168.20.0/24 drop"]
for name, groups in (("a", a), ("b", ["192.168.20.0/24 to 10.8.0.30 tcp:22"] + a), ("none", [])):
    cfg = {"gateway": {"lan_groups": groups}, via: {"mesh_b": "10.9.0.0/16", "master_b": "10.8.0.2"} if via == "mesh" else {}, "reverse-proxy": {}}
    b = modules.Renderer().render(modules.StackSpec("node", "box.home", list(cfg), domain="home", vpn_ip="10.8.0.25", master_ip="10.8.0.1",
        pub_iface="lan", module_config=cfg, files={"mesh/config_a": b"wg", "mesh/config_b": b"wg", "vpn-client/wireguard_config": b"wg"}))
    def write(kind, text):
        with open("%s/%s.%s" % (out, kind, name), "w") as f:
            f.write(text.replace("/var/lib/kiwi-gateway", out + "/state").replace("sleep 30", "sleep 1"))
    write("gw", b.files["kiwi/gw.sh"][0])
    unit = b.units["kn-gateway-guard.service"]
    env = "\n".join("export " + m for line in re.findall(r"^Environment=(.*)$", unit, re.M) for m in re.findall(r'"[^"]*"', line))
    write("guard", env + "\n" + json.loads(re.search(r"^ExecStart=.*? -c (.*)$", unit, re.M)[1]).replace("%%", "%"))
    write("post", next((v[0] for k, v in b.files.items() if k.endswith("vpn-client/post-rules.txt")), ""))
PY
# ---- servers, clients and the stream
cat > "$W/serve.py" <<'PY'
import selectors, socket, sys, time
s = selectors.DefaultSelector(); last = 0; gap = 0
for a in sys.argv[2:]:
    kind, ip, port = a.split(":"); x = socket.socket(socket.AF_INET, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
    x.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); x.bind((ip, int(port))); kind == "tcp" and x.listen(64); s.register(x, 1, kind)
while True:
    for k, _ in s.select():
        if k.data == "tcp": k.fileobj.accept()[0].close()
        else:       # the longest pause of p's stream, in ms
            m = k.fileobj.recv(99); now = time.monotonic(); gap = 0 if m == b"new" else max(gap, now - last); last = now
            open(sys.argv[1], "w").write("%d" % (gap * 1000))
PY
cat > "$W/stream.py" <<'PY'
import errno, socket, sys, time
end = time.monotonic() + 600; u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.setblocking(False); old = []
if sys.argv[1] == "slow":
    u.sendto(b"new", (sys.argv[2], 9999))
    while time.monotonic() < end: u.sendto(b"x", (sys.argv[2], 9999)); time.sleep(0.005)
while time.monotonic() < end:
    for a in sys.argv[1:]:
        for _ in range(4):
            try: u.sendto(b"x", (a, 443))
            except OSError: pass
        t = socket.socket(); t.setblocking(False)
        try: t.connect_ex((a, 443))
        except OSError: pass
        old.append(t)
    while len(old) > 600: old.pop(0).close()
    time.sleep(0.0005)
PY
mkdir -p "$W/bin"; real=$PATH
cat > "$W/bin/systemctl" <<X
#!/bin/sh
case "\$1" in is-enabled) [ -e $W/enabled ] ;; *) exit 1 ;; esac
X
# the kernel that refuses: whatever fits the pattern in refuse
cat > "$W/bin/iptables-restore" <<X
#!/bin/bash
t=\$(cat); r=\$(cat $W/refuse 2>/dev/null)
if [ -n "\$r" ] && grep -Eq -- "\$r" <<< "\$t"; then echo "iptables-restore: line 5 failed: refused in this drill" >&2; exit 1; fi
PATH=$real exec iptables-\$(cat $W/tool)-restore "\$@" <<< "\$t"
X
printf '#!/bin/sh\nPATH=%s exec iptables-$(cat %s/tool) "$@"\n' "$real" "$W" > "$W/bin/iptables"
printf '#!/bin/sh\n[ ! -e %s/no-nft ] || exit 1\nPATH=%s exec nft "$@"\n' "$W" "$real" > "$W/bin/nft"; chmod 755 "$W"/bin/*
g() { at g env PATH="$W/bin:$real" KIWI_GW_STATE="$W/state" "$@"; }

world() {   # vpn-client|mesh ACCEPT|DROP nft|legacy
    local n
    base=(); via=$1; echo "$3" > "$W/tool"; rm -rf "$W/state" "$W/refuse" "$W/no-nft"; touch "$W/enabled"
    for n in home g l p r m c x; do ip netns add $n; at $n ip link set lo up; at $n sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0; done
    at home ip link add lan type bridge; at home ip link set lan up
    for n in g l p r; do ip link add "v$n" type veth peer name lan netns $n; ip link set "v$n" netns home; at home ip link set "v$n" master lan up; at $n ip link set lan up; done
    at l ip addr add 192.168.20.10/24 dev lan; at l ip route add default via 192.168.20.2
    at p ip addr add 192.168.1.10/24 dev lan; at p ip route add default via 192.168.1.2
    at r ip addr add 192.168.1.1/24 dev lan; at r ip addr add 198.51.100.1/32 dev lo
    at g ip addr add 192.168.1.2/24 dev lan; at g ip addr add 192.168.20.2/24 dev lan; at g ip route add default via 192.168.1.1
    at g sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.lan.send_redirects=0
    python="env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=$SRC/lib KIWI_MODULES_HOME=$SRC/modules python3"
    $python "$W/render.py" "$W" "$via" || { no "the module did not render"; exit 1; }
    sed -n 's/^\(PROXY_IP\|CONTAINER_IP\|DOCKER_SUBNET\)=/\1=/p' "$W/gw.a" > "$W/vars"; CONTAINER_IP=172.128.0.3; . "$W/vars"
    at g ip link add kn0 type bridge; at g ip addr add "${DOCKER_SUBNET%.*}.1/24" dev kn0; at g ip link set kn0 up
    for n in c x; do at g ip link add "k$n" type veth peer name eth0 netns $n; at g ip link set "k$n" master kn0 up; at $n ip link set eth0 up; done
    at x ip addr add "$PROXY_IP/24" dev eth0; at x ip route add default via "${DOCKER_SUBNET%.*}.1"
    at c ip addr add "$CONTAINER_IP/24" dev eth0; at c sysctl -qw net.ipv4.ip_forward=1
    for n in 10.8.0.1 10.8.0.30 10.8.0.40 10.8.0.41 10.9.0.41 198.51.100.1; do at m ip addr add $n/32 dev lo; done
    if [ "$via" = mesh ]; then
        at g ip link add kiwi-mesh-a type veth peer name vpn netns m; at g ip addr add 10.8.0.25/32 dev kiwi-mesh-a; at g ip link set kiwi-mesh-a up
        at g ip route add 10.8.0.0/16 dev kiwi-mesh-a; at g ip route add 10.9.0.0/16 dev kiwi-mesh-a
        at g iptables-nft -t nat -A PREROUTING -d 10.8.0.25 -p tcp --dport 443 -j DNAT --to-destination "$PROXY_IP"     # (published by the proxy)
    else
        at c ip link add tun0 type veth peer name vpn netns m; at c ip addr add 10.8.0.25/32 dev tun0; at c ip link set tun0 up; at c ip route add default dev tun0
        at c iptables-nft -P FORWARD DROP; (PATH=$W/nft-only:$PATH; mkdir -p "$W/nft-only"; ln -sf "$(command -v iptables-nft)" "$W/nft-only/iptables"; at c sh "$W/post.a")
        at g ip route add 10.8.0.0/16 via "$CONTAINER_IP"
    fi
    at m ip link set vpn up; at m ip route add 10.8.0.25/32 dev vpn; at m ip route add 192.168.0.0/16 dev vpn
    at g "iptables-$3" -P FORWARD "$2"
    # what must not come: the group's stream at the VPN and at the proxy, and anything of the LAN's clients at the LAN's own router
    # (443: the machines between answer the check below with ICMP, seconds later)
    for n in tcp udp; do at m iptables-nft -t raw -A PREROUTING -d 10.8.0.41 -p $n --dport 443; at m iptables-nft -t raw -A PREROUTING -d 10.9.0.41 -p $n --dport 443; done
    at x iptables-nft -t raw -A PREROUTING -s 192.168.20.10; for n in 192.168.20.10 192.168.1.10; do at r iptables-nft -t raw -A PREROUTING -s $n; done
    in_ m python3 "$W/serve.py" "$W/gap" tcp:10.8.0.30:443 tcp:10.8.0.30:22 tcp:10.8.0.30:8000 tcp:10.8.0.40:22 tcp:198.51.100.1:80 udp:10.8.0.30:9999 & jobs1=$!
    in_ x python3 "$W/serve.py" "$W/x" tcp:0.0.0.0:443 & jobs1="$jobs1 $!"; in_ g python3 "$W/serve.py" "$W/g" tcp:0.0.0.0:22 & jobs1="$jobs1 $!"
    at g iptables-nft -t raw -A PREROUTING -i lan -s 192.168.20.10
    sleep 0.5
    # do the counters count, and does the stream come? before the gateway is there everything gets through
    at g "iptables-$3" -P FORWARD ACCEPT; streams "$PROXY_IP"; at l ping -c 3 -i 0.2 -W 1 192.0.2.77 > /dev/null; sleep 0.5; kill $s1 $s2; wait $s1 $s2 2>/dev/null; sleep 1       # (the last ones are still under way)
    for n in g m x r; do [ "$(seen $n)" -ge 3 ] 2>/dev/null && ok "$via, $2, $3: without the gateway $(seen $n) packets of the group come to $n" || no "the counter in $n: $(seen $n)"; from_now $n; done
    at g "iptables-$3" -P FORWARD "$2"
}
end() { local n; unwatch; kill $jobs1; wait $jobs1 2>/dev/null; for n in home g l p r m c x; do ip netns del $n; done; }
# packets that came to NAMESPACE since from_now; "unread" when it cannot be said (iptables-nft -Z leaves some)
declare -A base=()
seen() { local t; t=$(at "$1" iptables-nft -w 5 -t raw -vnxL PREROUTING 2>/dev/null) && awk -v b="${base[$1]:-0}" 'NR > 2 {n += $1; r = 1} END {if (!r) exit 1; print n - b}' <<< "$t" || echo unread; }
from_now() { base[$1]=0; base[$1]=$(seen "$1"); }
tcp() { at "$1" timeout 0.5 bash -c "exec 3<>/dev/tcp/$2/$3" 2>/dev/null && echo yes || echo no; }
look() {    # NAME, then yes/no: the group's 443, its 22 there, other machines for no group, the proxy for no group
    local w=$1
    is "$(tcp l 10.8.0.30 443) $(tcp l 10.8.0.30 22)" "$2 $3" "$w: the group at its machine, 443 and 22"
    is "$(tcp l 10.8.0.40 22) $(tcp l 10.8.0.30 8000) $(tcp l 10.8.0.25 443)" "no no no" "$w: the group at another machine, another port, this machine's pages"
    is "$(tcp p 10.8.0.40 22) $(tcp p 10.8.0.25 443)" "$4 $4" "$w: no group: any machine, this machine's pages"
    is "$(tcp l 198.51.100.1 80) $(tcp p 198.51.100.1 80)" "yes yes" "$w: both on the Internet"
    is "$(tcp l 192.168.20.2 22) $(tcp p 192.168.1.2 22)" "yes yes" "$w: both at this machine's SSH"
    is "$(seen r)" 0 "$w: packets of the LAN beside the VPN"
}
unwatch() { [ -z "$watcher" ] || { kill "$watcher"; pkill -P "$watcher"; wait "$watcher"; watcher=''; } 2>/dev/null; }
unit() {    # as systemd starts it: SCRIPT-NAME. The watch goes on in the background
    [ -z "$watcher" ] || { unwatch; g bash "$W/gw.$last" stop > /dev/null; }
    g bash "$W/guard.$1"
    g bash "$W/gw.$1" start > "$W/log" 2>&1 || no "gw.sh start: status $?: $(tail -n 3 "$W/log")"
    last=$1; in_ g env PATH="$W/bin:$real" KIWI_GW_STATE="$W/state" bash "$W/gw.$1" watch >> "$W/log" 2>&1 & watcher=$!
}
again() { kill -0 "$watcher" 2>/dev/null || { watcher=''; unit "$last"; }; }       # (with mesh the watch ends without the bridge's rules: systemd starts it anew)
streams() { rm -f "$W/gap"; in_ l python3 "$W/stream.py" 10.8.0.41 $([ "$via" = mesh ] && echo 10.9.0.41) 10.8.0.25 "$@" & s1=$!; in_ p python3 "$W/stream.py" slow 10.8.0.30 & s2=$!; }
stopped() {
    local n
    kill -0 $s1 && kill -0 $s2 || no "$1: a stream ended before it was stopped"
    kill $s1 $s2; wait $s1 $s2 2>/dev/null; n=$(seen g); from_now g
    [ "$n" -ge 200 ] 2>/dev/null && ok "$1: packets of the group that came to the gateway: $n" || no "$1: packets of the group that came to the gateway: $n (expected 200 and more)"
    is "$(seen m) $(seen x)" "0 0" "$1: packets of the group that came to a forbidden machine, to the pages"; is "$(seen r)" 0 "$1: packets of the LAN beside the VPN"
}
left() { grep -o '^[a-z]*\|groups=.*' "$W/state/firewall.state" 2>/dev/null | paste -sd' '; }
until_ok() { local i; for i in $(seq 60); do "$@" >/dev/null 2>&1 && return; sleep 0.25; done; return 1; }

round() {
    local name="$1, $2, $3" i t
    echo "---- $name"; world "$@"; watcher=''
    # the first start: from the guard's unit on nothing gets through
    g bash "$W/guard.a"; streams; sleep 0.5; unit a; sleep 1; stopped "$name, first start"
    look "$name" yes no yes; is "$(left)" open "$name: the state"
    # restarts and applies, one after the other
    streams; sleep 0.5; t=$(date +%s)
    for i in 1 2 3 4 5 6 7 8 9 10; do unit a; sleep 0.2; unit b; sleep 0.2; done; sleep 0.5
    stopped "$name, 20 restarts and applies in $(($(date +%s) - t)) s"
    i=$(cat "$W/gap"); [ "${i:-0}" -gt 0 ] && [ "$i" -lt 3000 ] && ok "$name: the longest pause of a permitted stream: $i ms" || no "$name: the longest pause of a permitted stream: ${i:-not measured} ms"
    look "$name, after them" yes yes yes
    # a reload of firewalld with its iptables backend: every rule of iptables goes. The watch brings the groups back
    streams; sleep 0.3
    for i in 1 2 3; do
        [ $i != 1 ] || kill -STOP "$watcher"
        for t in mangle filter; do g iptables -w 5 -t $t -F; g iptables -w 5 -t $t -X; done; at g "iptables-$3" -P FORWARD ACCEPT
        [ $i != 1 ] || is "$(tcp l 10.8.0.30 443) $(tcp p 10.8.0.40 22) $(tcp l 198.51.100.1 80) $(tcp l 192.168.20.2 22)" "no no yes yes" "$name, iptables' rules gone: the VPN for both, the Internet, SSH"
        [ $i != 1 ] || kill -CONT "$watcher"
        until_ok eval 'again; [ "$(tcp l 10.8.0.30 443)" = yes ]'
    done
    stopped "$name, iptables' rules gone and back"; unit b; at g "iptables-$3" -P FORWARD "$2"; look "$name, iptables' rules back" yes yes yes
    # somebody keeps the lock (iptables-legacy has one): short, and longer than an apply waits
    if [ "$3" = legacy ]; then
        touch "$W/no-nft"; flock /run/xtables.lock sleep 2 & sleep 0.3; g bash "$W/guard.b"; wait $!; rm "$W/no-nft"
        is "$(g iptables -w 5 -t mangle -S FORWARD | grep -c KIWI_GW_GUARD)" 1 "$name, a lock for 2 s: jumps to the guard"
        g iptables -w 5 -t mangle -F KIWI_GW_GUARD; g iptables -w 5 -t mangle -D FORWARD -j KIWI_GW_GUARD; g iptables -w 5 -t mangle -X KIWI_GW_GUARD
        streams; flock /run/xtables.lock sleep 70 & i=$!; sleep 0.3
        g bash "$W/gw.a" start > "$W/log" 2>&1; echo "      an apply under the lock: status $?"
        is "$(tcp l 10.8.0.30 22) $(tcp p 10.8.0.40 22)" "no no" "$name, an apply under a lock: the VPN for both"
        kill $i; pkill -P $i; wait $i 2>/dev/null; unit a; stopped "$name, a lock kept"; look "$name, after the lock" yes no yes; unit b
        is "$(g iptables -w 5 -t mangle -S FORWARD | grep -c 'KIWI_GW_IN')" 1 "$name, after the lock: jumps to the groups"
    fi
    # one rule refused, and taken again later
    echo 'dport 443 -j RETURN' > "$W/refuse"; unit a; look "$name, one rule refused" no no yes
    is "$(left)" "open groups=192.168.20.0/24" "$name: the state"; grep -q "left out a rule of group:192.168.20.0/24" "$W/log" && ok "$name: the log names it" || no "$name: the log: $(cat "$W/log")"
    echo "damaged" > "$W/state/firewall.state"; rm "$W/refuse"; until_ok eval '[ "$(tcp l 10.8.0.30 443)" = yes ]'; look "$name, the rule taken" yes no yes
    # the DROP refused, over rules that stand and at a first start; without nftables the guard is iptables' own
    for i in standing first no-nft; do
        [ $i = standing ] || { rm "$W/enabled"; unwatch; g bash "$W/gw.a" stop > /dev/null; touch "$W/enabled"; }
        [ $i != no-nft ] || touch "$W/no-nft"
        echo 'KIWI_GW_(LAN|TRY) -s [0-9./]* -j DROP' > "$W/refuse"; g bash "$W/guard.a"; streams; sleep 0.3; unit b; sleep 1.5; stopped "$name, DROP refused ($i)"
        look "$name, DROP refused ($i)" no no no; is "$(left)" closed "$name: the state"
        rm "$W/refuse"; until_ok eval '[ "$(tcp l 10.8.0.30 443)" = yes ]'; look "$name, DROP taken ($i)" yes yes yes
    done
    # nft did not answer at boot: the guard is iptables' own, and goes when gw.sh has the other in; and the other way round
    rm "$W/no-nft" "$W/enabled"; unwatch; g bash "$W/gw.b" stop > /dev/null; touch "$W/enabled" "$W/no-nft"
    g bash "$W/guard.b"; is "$(tcp p 10.8.0.40 22)" no "$name, boot without nft: any machine"
    rm "$W/no-nft"; unit b; look "$name, boot without nft" yes yes yes
    is "$(g iptables -w 5 -t mangle -S | grep -c KIWI_GW_GUARD)" 0 "$name, boot without nft: rules of its guard"
    touch "$W/no-nft"; g bash "$W/guard.b"; look "$name, nft gone while its guard stands" yes yes yes; rm "$W/no-nft"
    # no groups any more, and the gateway taken off
    unit none; is "$(tcp l 10.8.0.40 22)" yes "$name, no groups any more: any machine"
    unwatch; rm "$W/enabled"; g bash "$W/gw.none" stop >/dev/null
    is "$(at g "iptables-$3-save" | grep -c 'KIWI\|kiwi') $(at g nft list tables | grep -c kiwi_gateway) $(ls "$W/state" 2>/dev/null | wc -l)" "0 0 0" "$name, taken off: rules, tables, files left"
    end
}
for tool in ${1:-nft legacy}; do for via in ${2:-vpn-client mesh}; do for policy in ${3:-ACCEPT DROP}; do round $via $policy $tool; done; done; done
rm -rf "$W"; [ $bad = 0 ] && echo "all ok" || { echo FAILED; exit 1; }
