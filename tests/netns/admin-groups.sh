#!/bin/bash
# Who opens the admin pages on a master, with the real kernel: the start.sh and groups.rules this repository renders, in network
# namespaces of their own (no root, no network of this computer; needs python3 with jinja2 and PyYAML, ip, unshare, iptables-nft):
#
#   tests/netns/admin-groups.sh
#
# A master (10.8.0.1) and a client in each group and outside every group. Tried are the web server with
# the admin pages (80, 443), Pi-hole's own page (8081), the DNS (53) and two other ports of the master, with admin_from_mesh on
# and off. Expected: a group with `admin: true` opens the admin pages, whatever it reaches and whatever admin_from_mesh says; a
# group without it never does, but for a Pi-hole port that its reach names; clients outside every group as admin_from_mesh says.
set -eu
src=$(cd "$(dirname "$0")/../.." && pwd)
[ "${IN_NS:-}" = 1 ] || { w=$(mktemp -d /tmp/admin-groups.XXXXXX); trap 'rm -rf "$w"' EXIT
    IN_NS=1 unshare -rUnm --propagation private bash "$0" "$w"; exit; }
set +e
w=$1; bad=0
mount -t tmpfs none /run; mkdir -p /run/netns "$w/wg"
mount --bind "$w/wg" /etc/wireguard 2>/dev/null || { mkdir -p /etc/wireguard 2>/dev/null; mount --bind "$w/wg" /etc/wireguard; } || exit 1
head -c 32 /dev/urandom | base64 > "$w/seed"
#        NAME:ADDRESS:admin pages with admin_from_mesh on, off:another port of the master
clients="all-admin:10.8.3.9:yes:yes:yes all:10.8.4.9:no:no:yes gate-admin:10.8.6.9:yes:yes:yes none-admin:10.8.7.9:yes:yes:no none:10.8.2.9:no:no:no named:10.8.8.9:no:no:no all-named:10.8.9.9:no:no:yes plain:10.8.0.9:yes:no:yes"
run() {         # on|off: the master with admin_from_mesh so
    local mesh=$1 c name ip on off other port want got
    printf '[Interface]\nAddress = 10.8.0.1/24\nPostUp = sh /etc/wireguard/start.sh\n' > "$w/gate.conf"
    cat > "$w/m.yaml" <<Y
name: gate
domain: home
role: master
seed: $w/seed
dns_records: [[10.8.0.1, gate.home], [10.8.0.25, control.c.home], [10.8.0.5, x.home]]
master:
  modules: [vpn-server, dns, reverse-proxy, tor]
  tor: { network_mode: vpn-server, socks_bind: "$([ "$mesh" = on ] && echo 10.8.0.1:8081 || echo 127.0.0.1:8000)" }
  dns: { network_mode: vpn-server }
  reverse-proxy: { network_mode: vpn-server }
  docker_dir: $w/out
  mesh_subnet: 10.8.0.0/16
  vpn-server:
    wg_host: vpn.example.org
    server_config: gate.conf
    admin_from_mesh: $([ "$mesh" = on ] && echo true || echo false)
    groups:
      all-admin: { subnet: 10.8.3.0/24, reach: [all], admin: true }
      all: { subnet: 10.8.4.0/24, reach: [all] }
      gate-admin: { subnet: 10.8.6.0/24, reach: [gate], admin: true }
      none-admin: { subnet: 10.8.7.0/24, reach: [], admin: true }
      none: { subnet: 10.8.2.0/24, reach: [] }
      named: { subnet: 10.8.8.0/24, reach: ["gate:8081"] }
      all-named: { subnet: 10.8.9.0/24, reach: [all, "gate:8081"] }
Y
    rm -rf "$w/out"
    ( cd "$w" && PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$src/lib" KIWI_MODULES_HOME="$src/modules" python3 -m kiwimodules render m.yaml -o out >/dev/null ) \
        || { echo "FAIL  the master does not render"; bad=1; return; }
    cp "$w"/out/km-vpn-server/{start.sh,groups.rules} "$w/wg/"
    # Pi-hole keeps 8081. A listener on loopback gives the groups no port on the VPN address.
    want=0; [ "$mesh" = on ] || want=127.0.0.1:8000
    got=$(awk '$1 == "SOCKSPort" {print $2}' "$w/out/km-tor/etc/torrc")
    [ "$got" = "$want" ] || { echo "FAIL  Tor listens at $got, expected $want"; bad=1; }
    echo "== admin_from_mesh $mesh"
    # the master in a namespace of its own; wg0 is a cable here (the rules know it by its name), eth0 leads nowhere
    ip netns add master; ip netns add clients; ip -n master link set lo up; ip -n clients link set lo up
    ip link add wg0 netns master type veth peer name vpn netns clients
    ip -n master link add eth0 type dummy; ip -n master link set eth0 up
    ip -n master addr add 10.8.0.1/24 dev wg0; ip -n master link set wg0 up; ip -n clients link set vpn up
    for c in $clients; do IFS=: read -r name ip on off other <<<"$c"; ip -n clients addr add "$ip/32" dev vpn; done
    ip -n clients route add 10.8.0.1/32 dev vpn
    ip netns exec master sh /etc/wireguard/start.sh >"$w/log" 2>&1
    for port in 51821 80 443 8081 53 8000; do ip netns exec master python3 -m http.server --bind 0.0.0.0 $port >/dev/null 2>&1 & done; sleep 2
    for c in $clients; do
        IFS=: read -r name ip on off other <<<"$c"
        for port in 51821 80 443 8081 53 8000; do
            case $port in 53) want=yes ;; 8000|51821) want=$other ;; *) want=${!mesh} ;; esac
            case $name:$port in *named:8081) want=yes ;; esac       # (their reach names that port)
            if ip netns exec clients timeout 3 python3 -c "import socket; socket.create_connection(('10.8.0.1',$port),1.5,('$ip',0)).close()" 2>/dev/null
            then got=yes; else got=no; fi
            [ $got = "$want" ] && echo "ok    $name to $port: $got" || { echo "FAIL  $name to $port: $got"; bad=1; }
        done
    done
    kill $(jobs -p) 2>/dev/null; for p in /run/kiwi-*.pid; do [ -e "$p" ] && kill "$(cat "$p")" 2>/dev/null; done
    ip netns del master; ip netns del clients; sleep 1
}
run on
run off
exit $bad
