#!/bin/bash
# bash tests/netns/ufw.sh on Debian with ufw, as root. Both the rules on disk and the network are private to the test.
cd "$(dirname "$0")/../.." || exit 1
exec unshare --net --mount --pid --fork --kill-child --mount-proc --propagation private bash -euo pipefail <<'TEST'
export LC_ALL=C LANGUAGE=
trap 'echo "failed at line $LINENO: $BASH_COMMAND" >&2' ERR
mount -t tmpfs -o mode=0755 none /run
mount -t tmpfs -o mode=0755 none /etc/ufw
mkdir /etc/ufw/applications.d
cp /usr/share/ufw/{*.rules,ufw.conf} /etc/ufw/
printf '[Example]\ntitle=Example\ndescription=Example\nports=8111,8112/tcp\n' > /etc/ufw/applications.d/example
ip link set lo up
T=/run/test
mkdir -p "$T/bin" "$T/n/secrets"
export PATH="$T/bin:$PATH" KIWI_VPN_PORTS_LAST=$T/last/vpn-ports.nft
printf '#!/bin/sh\nexit 252\n' > "$T/bin/firewall-cmd"
printf '#!/bin/sh\necho "$*" >> /run/test/systemctl\n' > "$T/bin/systemctl"
printf '#!/bin/sh\n[ "$*" = "network inspect --format {{.NetworkInterface}} knet-node" ] && echo "${BRIDGE-podman3}"\n' > "$T/bin/podman"
chmod +x "$T"/bin/*
head -c 32 /dev/zero | base64 > "$T/n/secrets/seed"
printf '[Interface]\nPrivateKey = key\nAddress = 10.8.0.5/24\n[Peer]\nPublicKey = pub\nEndpoint = 192.0.2.1:51820\n' > "$T/n/secrets/m.home.conf"
render() { # DIR APP SETTINGS [RUNTIME]
    cat > "$T/n/m.yaml" <<Y
name: m
domain: home
role: node
target: debian
master_ip: 10.8.0.1
seed: secrets/seed
node:
  runtime: ${4:-podman}
  modules: [$2]
  $2: $3
Y
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=lib python3 -m kiwimodules render "$T/n/m.yaml" -o "$T/$1" >/dev/null
}
render mesh mesh '{ config_b: secrets/m.home.conf, mesh_b: 10.9.0.0/16, vpn_ports: [8080/tcp, 8080/tcp, 9000-9004/udp, 22/tcp, 8100/tcp, 8101/tcp, 8102/tcp, 8103/tcp, 8111/tcp] }'
render less mesh '{ vpn_ports: [8080/tcp] }'
render changed mesh '{ vpn_ports: [8080/tcp, 8099/tcp] }'
render docker vpn-client '{ vpn_ports: [8080/tcp] }' docker
render pod vpn-client '{ vpn_ports: [8080/tcp, 8090/tcp] }'
render none vpn-client '{}'
apply() { bash "$T/$1/kiwi/vpn-ports.sh" firewalld; }
gone() {
    mv "$T/$1/kiwi" "$T/$1/away"
    bash -c "$(sed -n 's|^Gone=||p' "$T/$1/host-units/kn-vpn-ports.service" | sed "s|/var/lib/kiwi-mesh|$T/last|g")"
}
# The same VPN address on each wire, including a forged source on the LAN.
ip netns add peer
peer() { nsenter --net=/run/netns/peer "$@"; }
ip link add lan0 type veth peer name wire netns peer
ip addr add 192.0.2.1/24 dev lan0
ip link set lan0 up
peer ip link set wire up
peer ip addr add 192.0.2.2/24 dev wire
for a in 10.8.0.7 10.9.0.7; do peer ip addr add "$a/32" dev wire; done
wire=lan0
via() {
    if [ "$wire" != "$1" ]; then ip link set "$wire" down; ip link set "$wire" name "$1"; wire=$1; fi
    ip link set "$wire" up
    for a in 10.8.0.7 10.9.0.7; do ip route replace "$a" dev "$wire"; done
}
via lan0
python3 - <<'PY' &
import select, socket
listeners = []
for port in (22, 8080, 8099):
    s = socket.socket()
    s.bind(("", port))
    s.listen(64)
    listeners.append(s)
udp = []
for port in range(9000, 9005):
    s = socket.socket(type=socket.SOCK_DGRAM)
    s.bind(("", port))
    udp.append(s)
while True:
    for s in select.select(udp, [], [])[0]:
        data, address = s.recvfrom(100)
        s.sendto(data, address)
PY
ask() { # SOURCE PORT EXPECTED
    peer python3 - "$@" <<'PY'
import socket, sys
source, service, want = sys.argv[1:]
port, _, proto = service.partition("/")
s = socket.socket(type=socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM)
s.bind((source, 0))
s.settimeout(0.5)
try:
    s.connect(("192.0.2.1", int(port)))
    if proto == "udp":
        s.send(b"test")
        assert s.recv(100) == b"test"
    got = "open"
except socket.timeout:
    got = "closed"
assert got == want, (source, service, got, want)
PY
}
apply mesh
test "$(ufw status)" = 'Status: inactive'
test ! -e "$T/last/vpn-ports.ufw"
ufw allow 22/tcp
ufw deny in on kiwi-mesh-a from 10.8.0.0/16 to any port 8100 proto tcp
ufw limit 8101/tcp
ufw allow 8102 comment 'kiwi-stack example'
ufw allow in on kiwi-mesh-a from 10.8.0.0/16 to any port 8103 proto tcp
ufw deny Example
ufw deny proto udp to any port 8888,9002
ufw allow 8080/udp
ufw deny out 8080/tcp
ufw deny in on other0 to any port 8080 proto tcp
ufw deny from 203.0.113.73 to any port 8080 proto tcp
ufw allow in on other0
ufw deny from 203.0.113.72
ufw --force enable
# A reload would lose this rule. Keep checking both families and the order of the owner's rules.
iptables -A ufw-user-input -s 203.0.113.47 -j RETURN
before=$(ufw status)
input=$(iptables -S INPUT)
v6=$(ip6tables -S)
ask 192.0.2.2 22 open
# An incomplete status listing must not give us permission to change a rule.
printf '#!/bin/sh\necho "Status: active"\necho "bad listing"\n' > "$T/bin/ufw"
chmod +x "$T/bin/ufw"
apply mesh
rm "$T/bin/ufw"
test "$(ufw status)" = "$before"
LANGUAGE=de_DE:de apply mesh 2>"$T/log"
test "$(wc -l < "$T/log")" = 7
for p in 22/tcp 8100/tcp 8101/tcp 8102/tcp 8103/tcp 8111/tcp 9000:9004/udp; do grep -F "$p " "$T/log"; done
after=$(ufw status)
test "$(grep -v ' # kiwi vpn-ports$' <<<"$after")" = "$before"
test "$(grep -c ' # kiwi vpn-ports$' <<<"$after")" = 18
test "$(ip6tables -S)" = "$v6"
for net in 'kiwi-mesh-a 10.8' 'kiwi-mesh-site 10.8' 'kiwi-mesh-b 10.8' 'kiwi-mesh-b 10.9'; do
    for p in 8080/tcp 9000:9001/udp 9003:9004/udp; do
        grep -E "^$p on ${net% *} +ALLOW +${net#* }.0.0/16 +# kiwi vpn-ports$" <<<"$after"
    done
    if [[ $net != kiwi-mesh-a* ]]; then
        for p in 8100/tcp 8103/tcp; do
            grep -E "^$p on ${net% *} +ALLOW +${net#* }.0.0/16 +# kiwi vpn-ports$" <<<"$after"
        done
    fi
done
apply mesh
test "$(ufw status)" = "$after"
ask 192.0.2.2 8080 closed
ask 10.8.0.7 8080 closed
via kiwi-mesh-a
ask 10.8.0.7 8080 open
ask 10.8.0.7 9000/udp open
ask 10.8.0.7 9002/udp closed
ask 10.8.0.7 9004/udp open
ask 10.9.0.7 8080 closed
ask 192.0.2.2 8080 closed
via kiwi-mesh-site
ask 10.8.0.7 8080 open
ask 10.9.0.7 8080 closed
ask 192.0.2.2 8080 closed
via kiwi-mesh-b
ask 10.9.0.7 8080 open
ask 10.8.0.7 8080 open
apply less
ask 10.8.0.7 8080 closed
test "$(ufw status | grep -c ' # kiwi vpn-ports$')" = 2
via kiwi-mesh-a
ask 10.8.0.7 9004/udp closed
iptables -C ufw-user-input -s 203.0.113.47 -j RETURN
# A missing rule comes back on the next apply.
ufw delete allow in on kiwi-mesh-a from 10.8.0.0/16 to any port 8080 proto tcp
ask 10.8.0.7 8080 closed
iptables -A ufw-user-input -s 203.0.113.47 -j RETURN
apply less
ask 10.8.0.7 8080 open
# A deny added later must take precedence even when our allow came first.
ufw deny 8080/tcp
apply less
ask 10.8.0.7 8080 closed
iptables -C ufw-user-input -s 203.0.113.47 -j RETURN
ufw delete deny 8080/tcp
# While disabled, keep a wanted rule, drop a stale one, never open a new one or take over a changed rule.
apply mesh
ufw disable
ufw allow in on kiwi-mesh-b from 10.8.0.0/16 to any port 8080 proto tcp comment 'mine'
ufw deny in on kiwi-mesh-b from 10.9.0.0/16 to any port 8080 proto tcp comment 'kiwi vpn-ports'
LANGUAGE=de_DE:de apply changed
test "$(ufw status)" = 'Status: inactive'
test "$(wc -l < "$T/last/vpn-ports.ufw")" = 2
ufw --force enable
via kiwi-mesh-a
ask 10.8.0.7 8080 open
ask 10.8.0.7 8099 closed
ask 10.8.0.7 9004/udp closed
ufw disable
gone changed
test ! -e "$T/last/vpn-ports.ufw"
test ! -e "$T/last/vpn-ports.ufw.service"
ufw --force enable
ask 10.8.0.7 8080 closed
ufw status | grep -E '^8080/tcp on kiwi-mesh-b +ALLOW +10.8.0.0/16 +# mine$'
ufw status | grep -E '^8080/tcp on kiwi-mesh-b +DENY +10.9.0.0/16 +# kiwi vpn-ports$'
ufw delete allow in on kiwi-mesh-b from 10.8.0.0/16 to any port 8080 proto tcp
ufw delete deny in on kiwi-mesh-b from 10.9.0.0/16 to any port 8080 proto tcp
test "$(ufw status)" = "$before"
iptables -A ufw-user-input -s 203.0.113.47 -j RETURN
apply docker
ask 10.8.0.7 8080 closed
# The client forwards over the stack bridge. Its container's tunnel is not an interface on the host.
ip addr del 192.0.2.1/24 dev "$wire"
ip link add knet-node type bridge
ip link set "$wire" master knet-node
wire=knet-node
ip addr add 192.0.2.1/24 dev "$wire"
via knet-node
ask 10.8.0.7 8080 open
ask 192.0.2.2 8080 closed
apply none
test "$(ufw status)" = "$before"
BRIDGE='+' apply pod
test "$(ufw status)" = "$before"
apply pod
via podman3
ask 10.8.0.7 8080 open
# A person takes over a rule. Gone can remove only the rules whose comment is still ours.
ufw allow in on podman3 from 10.8.0.0/16 to any port 8080 proto tcp comment 'kiwi vpn-ports mine'
ufw deny in on podman3 from 10.8.0.0/16 to any port 8090 proto tcp comment 'kiwi vpn-ports'
mine=$(ufw status)
gone pod
test "$(ufw status)" = "$mine"
ufw delete allow in on podman3 from 10.8.0.0/16 to any port 8080 proto tcp
ufw delete deny in on podman3 from 10.8.0.0/16 to any port 8090 proto tcp
iptables -A ufw-user-input -s 203.0.113.47 -j RETURN
apply docker
# ufw holds its lock until after the bundle is gone. The saved retry must still know exactly what to close.
python3 -c 'from ufw.util import create_lock; import time; lock = create_lock(); open("/run/locked","w"); time.sleep(30)' &
pid=$!
until [ -e /run/locked ]; do kill -0 "$pid"; sleep 0.1; done
gone docker
kill "$pid"
grep -q '^enable .*vpn-ports.ufw.service$' "$T/systemctl"
bash -c "$(sed -n 's/^ExecStart=//p' "$T/last/vpn-ports.ufw.service")"
test "$(ufw status)" = "$before"
test "$(iptables -S INPUT)" = "$input"
test "$(ip6tables -S)" = "$v6"
iptables -C ufw-user-input -s 203.0.113.47 -j RETURN
ask 192.0.2.2 22 open
echo 'ok    VPN ports in ufw'
TEST
