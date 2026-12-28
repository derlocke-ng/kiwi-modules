#!/bin/bash
# The ports a machine with the mesh app opens on the VPN (modules/mesh/vpn-ports.sh.j2), in network namespaces: the rendered
# script, with a stand-in for each service. One row for each conversation machines and devices have over the VPN.
#
#   tests/netns/on-vm.sh VM tests/netns/vpn-ports.sh        (root, namespaces of its own: see on-vm.sh)
set -euo pipefail
cd "$(dirname "$0")/../.."
T=$(mktemp -d); fails=0
ok() { echo "ok    $*"; }
bad() { echo "FAIL  $*"; fails=$((fails + 1)); }
render() { # DIR MESH-SETTINGS: a gateway with every app that has a port of its own on the VPN
    mkdir -p "$T/n/secrets"; head -c 32 /dev/zero | base64 > "$T/n/secrets/seed"
    printf '[Interface]\nPrivateKey = %s\nAddress = 10.8.0.5/24\n[Peer]\nPublicKey = %s\nEndpoint = 192.0.2.1:51820\n' "$(wg genkey)" "$(wg genkey | wg pubkey)" > "$T/n/secrets/m.home.conf"
    cat > "$T/n/m.yaml" <<Y
name: m
domain: home
role: node
target: debian
admin: { ssh_port: 2222 }
master_ip: 10.8.0.1
seed: secrets/seed
node:
  modules: [mesh, dns, reverse-proxy, gateway, git, sftp, tang, games]
  docker_dir: /root/stack
  runtime: ${RUNTIME:-podman}
  pub_iface: lan0
  mesh: $2
  dns: { pihole_password: p }
  reverse-proxy: { public: true, via: 10.8.0.1 }
  git: { ssh_port: 2223, git_hostname: git.example.org }
  sftp: { sftp_password: p, sftp_port: 2322 }
  tang: { rings: { home: "7500", house: "7502" } }
  games: { eula: true, servers: { w: { game: ${GAME} } } }
Y
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=lib python3 -m kiwimodules render "$T/n/m.yaml" -o "$1" > "$T/render.log" 2>&1 || { cat "$T/render.log"; exit 1; }
}
GAME=$(python3 -c 'import yaml; s = yaml.safe_load(open("modules/games/module.yaml")); print(next(k for x in s["settings"] if x["key"] == "catalog" for k in x["default"]))' 2>/dev/null || echo minecraft)
render "$T/b" '{ vpn_ports: [8443/udp, 9000-9002/tcp] }'
P=$T/b/kiwi/vpn-ports.sh
export KIWI_VPN_PORTS_LAST=$T/last/vpn-ports.nft
grep -E 'dport|dnat' "$P" | sed 's/^ */      /'
game=$(sed -n 's/.* \(tcp\|udp\) dport { \([0-9]*\).*comment "games".*/\1 \2/p' "$P" | head -n 1)
c_of() { sed -n "s/.*dport { $1 }.* dnat ip to \([0-9.]*\):.*/\1/p" "$P" | head -n 1; }
sftp=$(c_of 2322) git=$(c_of 2223) proxy=$(c_of 8443)
gw=${proxy%.*}.1

# ---- the machine m: the VPN through master a, through master b, a neighbour, its LAN, its containers
for n in m a b s l c; do ip netns add $n; ip -n $n link set lo up; done
m() { ip netns exec m "$@"; }
wire() { # NAMESPACE INTERFACE-IN-M
    ip link add "$2" netns m type veth peer name e0 netns "$1"; ip -n m link set "$2" up; ip -n "$1" link set e0 up
}
wire a kiwi-mesh-a; wire b kiwi-mesh-b; wire s kiwi-mesh-site; wire l lan0; wire c br0
for i in kiwi-mesh-a kiwi-mesh-b kiwi-mesh-site; do ip -n m addr add 10.8.0.5/32 dev $i; m sysctl -qw "net.ipv4.conf.$i.rp_filter=0"; done
m sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0
ip -n a addr add 10.8.0.1/32 dev e0; ip -n a addr add 10.8.0.9/32 dev e0; ip -n b addr add 10.8.0.2/32 dev e0; ip -n b addr add 10.8.0.10/32 dev e0; ip -n s addr add 10.8.0.7/32 dev e0
for n in a b s; do ip -n $n route add 10.8.0.5 dev e0; ip -n $n route add default via 10.8.0.5 dev e0 onlink; done
for x in 10.8.0.1:a 10.8.0.9:a 10.8.0.2:b 10.8.0.10:b 10.8.0.7:site; do ip -n m route add "${x%:*}" dev "kiwi-mesh-${x#*:}" src 10.8.0.5; done
ip -n m addr add 192.168.7.5/24 dev lan0; ip -n l addr add 192.168.7.20/24 dev e0; ip -n l route add default via 192.168.7.5
ip -n m addr add "$gw/24" dev br0; for x in $sftp $git $proxy; do ip -n c addr add "$x/24" dev e0; done; ip -n c route add default via "$gw"
ip -n m -6 addr add fe80::a08:5/64 dev kiwi-mesh-site nodad; ip -n s -6 addr add fe80::a08:7/64 dev e0 nodad
# (WireGuard asks no neighbour for its hardware address; these wires would)
hw() { ip -n "$1" -br link show "$2" | awk '{print $3}'; }
ip -n m -6 neigh replace fe80::a08:7 lladdr "$(hw s e0)" dev kiwi-mesh-site; ip -n s -6 neigh replace fe80::a08:5 lladdr "$(hw m kiwi-mesh-site)" dev e0
# as podman publishes a port, after these rules
m nft -f - <<N
table ip published {
    chain pre { type nat hook prerouting priority -100; fib daddr type local tcp dport { 80, 443 } dnat to $proxy; }
    chain post { type nat hook postrouting priority 100; ip saddr $gw/24 oifname != "br0" masquerade; }
}
N
cat > "$T/serve.py" <<'P'
import selectors, socket, sys
sel = selectors.DefaultSelector()
for w in sys.argv[1:]:
    proto, port = w.split("/")
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind(("::", int(port)))
    if proto == "tcp": s.listen(20)
    sel.register(s, selectors.EVENT_READ, proto)
while True:
    for k, _ in sel.select():
        if k.data == "udp":
            d, a = k.fileobj.recvfrom(100); k.fileobj.sendto(d, a)
        elif k.data == "tcp":
            c, _a = k.fileobj.accept(); sel.register(c, selectors.EVENT_READ, "conn")
        else:
            d = k.fileobj.recv(100)
            if d: k.fileobj.sendall(d)
            else: sel.unregister(k.fileobj); k.fileobj.close()
P
cat > "$T/ask.py" <<'P'
import socket, sys
src, dst, proto, port = sys.argv[1:5]
s = socket.socket(socket.AF_INET6 if ":" in dst else socket.AF_INET, socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
s.settimeout(1.2)
at = lambda a, p: socket.getaddrinfo(a, p, type=s.type)[0][4]
if src != "-": s.bind(at(src, 0))
to = at(dst, int(port))
try: s.connect(to); s.sendall(b"x"); got = s.recv(9)
except OSError: got = b""
print("open" if got == b"x" else "closed")
P
read -r g_proto g_port <<<"$game"
m python3 "$T/serve.py" tcp/2222 tcp/7500 tcp/7502 "$g_proto/$g_port" tcp/53 udp/53 tcp/3142 udp/69 tcp/8099 udp/8098 udp/8443 tcp/9001 tcp/9003 & pids=$!
ip netns exec c python3 "$T/serve.py" tcp/80 tcp/443 tcp/22 tcp/8443 tcp/5432 tcp/2222 & pids+=" $!"
for n in a b s l; do ip netns exec $n python3 "$T/serve.py" tcp/443 udp/53 tcp/53 tcp/22 & pids+=" $!"; done
# shellcheck disable=SC2064
trap "kill $pids 2>/dev/null; rm -rf $T" EXIT
sleep 1
ask() { ip netns exec "$1" python3 "$T/ask.py" "$2" "$3" "$4" "$5" 2>&1 | tail -n 1; }      # NAMESPACE FROM TO PROTO PORT: open|closed, or why it was not asked
row() { # open|closed NAMESPACE FROM TO PROTO PORT WORDS
    local is want=$1 w="$7"; is=$(ask "$2" "$3" "$4" "$5" "$6")
    if [ "$is" = "$want" ]; then ok "$w: $5 $6 from $3 $is"; else bad "$w: $5 $6 from $3 is $is, not $want"; fi
}
if m bash "$P"; then ok "the rules load"; else bad "the rules do not load"; m nft -c -f <(sed -n "/^rules=/,/^N$/p" "$P" | sed '1d;$d') || true; fi

echo "--- what is open"
M=10.8.0.5
while IFS='|' read -r who proto port what; do
    [ -n "$who" ] || continue
    case $who in
        everybody) for x in "a 10.8.0.9" "b 10.8.0.10" "s 10.8.0.7"; do row open ${x} $M "$proto" "$port" "$what"; done ;;
        master)    row open a 10.8.0.1 $M "$proto" "$port" "$what"
                   for x in "a 10.8.0.9" "b 10.8.0.10" "s 10.8.0.7"; do row closed ${x} $M "$proto" "$port" "$what"; done ;;
        nobody)    for x in "a 10.8.0.1" "a 10.8.0.9" "b 10.8.0.10" "s 10.8.0.7"; do row closed ${x} $M "$proto" "$port" "$what"; done ;;
        site)      row open s 10.8.0.7 $M "$proto" "$port" "$what"      # (on kiwi-mesh-site, where a PC at home asks too)
                   for x in "a 10.8.0.1" "a 10.8.0.9" "b 10.8.0.10"; do row closed ${x} $M "$proto" "$port" "$what"; done ;;
    esac
done <<ROWS
everybody|tcp|443|the control page, the agents' reports, the apps' sites, the status page's looks, the backups' server, the image cache
everybody|tcp|80|the sites' redirect
everybody|tcp|22|SSH: the control node's jobs, a backup by SFTP, a standby master's copies
everybody|tcp|2222|SSH at the machine's own port
everybody|tcp|7500|a machine that opens its disk with this Tang server
everybody|tcp|7502|its second ring
everybody|tcp|2223|Git by SSH
everybody|tcp|2322|the SFTP app
everybody|$g_proto|$g_port|a game server
everybody|udp|8443|a port a person added
everybody|tcp|9001|a port in a range a person added
master|tcp|8443|a public site, handed on by the master
nobody|tcp|9003|a port beside that range
nobody|tcp|8099|a program of the machine
nobody|udp|8098|a program of the machine
nobody|tcp|3142|the package cache, for its LAN
nobody|udp|69|netboot, for its LAN
site|udp|53|a gateway's DNS server, for its LAN and the site's PCs
nobody|tcp|5432|a container's own port
ROWS
row open a 10.8.0.9 $M tcp 443 "after all that"
for x in a b s; do if ip netns exec $x ping -c 1 -W 1 $M >/dev/null; then ok "ping through $x"; else bad "no ping through $x"; fi; done
if ip netns exec s ping -6 -c 1 -W 1 -s 1232 -M "do" -I e0 fe80::a08:5 >/dev/null; then ok "a neighbour's check, over IPv6"; else bad "a neighbour's check gets no answer"; fi
row closed s fe80::a08:7%e0 fe80::a08:5%e0 tcp 8099 "over IPv6 a program of the machine"
row closed s fe80::a08:7%e0 fe80::a08:5%e0 tcp 7500 "over IPv6 the Tang server (the ports on the VPN are IPv4; the check is ping)"
echo "--- past the machine"
row closed a 10.8.0.9 192.168.7.20 tcp 443 "a computer on its LAN"
row closed a 10.8.0.9 "$sftp" tcp 5432 "a container, at its own address"
row closed a 10.8.0.9 192.168.7.5 tcp 8099 "the machine, at its LAN address"
echo "--- what the machine, its containers and its LAN ask"
for x in 10.8.0.1 10.8.0.2 10.8.0.7; do
    row open m - $x tcp 443 "the machine asks $x"; row open m - $x udp 53 "a name, at $x"
    row open c - $x tcp 443 "a container asks $x"; done
for p in "tcp 53" "udp 53" "tcp 3142" "udp 69" "tcp 8099" "tcp 2222"; do row open l 192.168.7.20 192.168.7.5 ${p} "from its LAN, as before"; done

echo "--- another set of rules, connections open"
cat > "$T/hold.py" <<'P'
import socket, sys, time
s = socket.create_connection((sys.argv[1], int(sys.argv[2])), 2); s.settimeout(2); worst = 0; end = time.time() + 4
while time.time() < end:
    t = time.time(); s.sendall(b"x"); s.recv(1); worst = max(worst, time.time() - t); time.sleep(.02)
print("%.2f" % worst)
P
ip netns exec a python3 "$T/hold.py" $M 9001 > "$T/h1" 2>&1 & h1=$!
m python3 "$T/hold.py" 10.8.0.1 443 > "$T/h2" 2>&1 & h2=$!
sleep 1; render "$T/b2" '{}'; m bash "$T/b2/kiwi/vpn-ports.sh" && ok "other rules load"
row closed a 10.8.0.9 $M tcp 9001 "a port taken off again"
if wait $h1; then ok "a connection to that port goes on ($(cat "$T/h1") s)"; else bad "the open connection ended"; fi
if wait $h2; then ok "the machine's own connection goes on ($(cat "$T/h2") s)"; else bad "the machine's own connection ended"; fi
render "$T/b3" '{ mesh_ssh: false }'; m bash "$T/b3/kiwi/vpn-ports.sh"
row closed a 10.8.0.9 $M tcp 22 "SSH switched off"; row closed a 10.8.0.9 $M tcp 2222 "SSH switched off"

echo "--- rules that do not load"
m bash "$T/b2/kiwi/vpn-ports.sh"; before=$(m nft -s list table inet kiwi_vpn_ports)
broken() { if m bash "$T/broken.sh" 2> "$T/err"; then bad "$1: no error"; else ok "$1: an error: $(tail -n 1 "$T/err")"; fi; }
# (the word stands in the emergency rules too: only the first one is broken)
sed '0,/established,related accept/s//established,related accpt/' "$T/b/kiwi/vpn-ports.sh" > "$T/broken.sh"
broken "a table is there"
if [ "$before" = "$(m nft -s list table inet kiwi_vpn_ports)" ]; then ok "the rules before stay"; else bad "the rules before are gone"; fi
m nft delete table inet kiwi_vpn_ports; broken "after a restart"
row open a 10.8.0.9 $M tcp 443 "the last good rules"; row closed a 10.8.0.9 $M tcp 8099 "the last good rules"
m nft delete table inet kiwi_vpn_ports; rm -rf "$T/last"; broken "a first load"
row open a 10.8.0.9 $M tcp 2222 "SSH only"; row open a 10.8.0.9 $M tcp 22 "SSH only, passed on to its port"; row closed a 10.8.0.9 $M tcp 443 "SSH only"; row closed a 10.8.0.9 $M tcp 8099 "SSH only"
row open m - 10.8.0.1 tcp 443 "the machine still asks"
m nft delete table inet kiwi_vpn_ports; rm -rf "$T/last"
sed '0,/established,related accept/s//established,related accpt/' "$T/b3/kiwi/vpn-ports.sh" > "$T/broken.sh"; broken "a first load, SSH switched off"
for x in 22 2222 443; do row closed a 10.8.0.9 $M tcp $x "nothing is open"; done
m bash "$P"; row open a 10.8.0.9 $M tcp 443 "good rules again"
# at boot nothing but /run can be written yet; and a disk that takes nothing more
m nft delete table inet kiwi_vpn_ports
if TMPDIR=/proc/none m unshare -m --propagation private bash -c 'cat "$1" > /run/ports.sh; mount -t tmpfs -o ro none /tmp; bash /run/ports.sh' _ "$P"; then ok "a start while the disk is read-only: it loads"; else bad "a start while the disk is read-only: it does not load"; fi
row open a 10.8.0.9 $M tcp 443 "after that start"; row closed a 10.8.0.9 $M tcp 8099 "after that start"

echo "--- Docker, whose FORWARD lets through what its containers publish"
RUNTIME=docker render "$T/b4" '{}'
m iptables -P FORWARD DROP; m iptables -N DOCKER; m iptables -A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
m iptables -A FORWARD -o br0 -j DOCKER; m iptables -A FORWARD -i br0 -j ACCEPT
for x in "$proxy 80" "$proxy 443" "$sftp 22" "$git 2222"; do m iptables -A DOCKER -d "${x% *}/32" ! -i br0 -o br0 -p tcp --dport "${x#* }" -j ACCEPT; done
m iptables -A DOCKER ! -i br0 -o br0 -j DROP
m bash "$T/b4/kiwi/vpn-ports.sh"; m bash "$T/b4/kiwi/vpn-ports.sh"
m iptables -C FORWARD -j DOCKER-USER 2>/dev/null || m iptables -I FORWARD -j DOCKER-USER          # (Docker's, at its start)
[ "$(m iptables -S DOCKER-USER | grep -c kiwi-mesh)" = 1 ] && ok "one rule in DOCKER-USER" || bad "not one rule in DOCKER-USER"
row open a 10.8.0.9 $M tcp 443 "the web server"; row open a 10.8.0.1 $M tcp 8443 "a public site, handed on by the master"
row closed a 10.8.0.9 $M tcp 8443 "a public site, not from the master"; row closed a 10.8.0.9 "$proxy" tcp 8443 "the container, at its own address"
m bash -c "$(sed -n 's/^Gone=//p' "$T/b4/host-units/kn-mesh.service" | tail -n 1)"
[ "$(m iptables -S DOCKER-USER | grep -c kiwi-mesh)" = 0 ] && ok "the rule goes with the mesh app" || bad "the rule stays without the mesh app"
echo "-- $( [ $fails = 0 ] && echo "all as it should be" || echo "$fails wrong")"
[ $fails = 0 ]
