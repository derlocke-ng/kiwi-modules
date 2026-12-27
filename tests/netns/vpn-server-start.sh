#!/bin/bash
# The VPN server's start.sh at the edges of a start, with the real kernel: the start.sh and groups.rules this repository renders,
# in network namespaces of their own (as admin-groups.sh; needs python3 with jinja2 and PyYAML, ip, unshare, iptables-nft):
#
#   tests/netns/vpn-server-start.sh
#
# A master (10.8.0.1, plain WireGuard, a Tang ring here) and a client in each group and outside every group: all (reaches all), none
# (reaches nothing), named (gate:8081) and plain (no group). Each case ends with the same answers for every client and nothing
# left of the early guard (the DROP of wg0 in mangle PREROUTING that start.sh sets first and takes away at its end):
#   twice     a start, then a second one in the same namespace: groups.rules in force once, its watch once
#   guard     `start.sh guard` (wg-easy's WG_PRE_UP, run.sh) closes wg0, twice is one DROP, the start after it opens it
#   refused   groups.rules with a rule this kernel refuses: the rules one by one, the refused one left out, the others in force;
#             its watch does not try the same file again
#   garbage   groups.rules with a line that is no rule: the rules one by one, all of them in force
#   failing   commands in the middle fail (a rule, the MTU, the watch's pid file, the jump to the NAT chain), with sh and bash
set -eu
src=$(cd "$(dirname "$0")/../.." && pwd)
[ "${IN_NS:-}" = 1 ] || { w=$(mktemp -d /tmp/vpn-server-start.XXXXXX); trap 'rm -rf "$w"' EXIT
    # (as root, as on-vm.sh runs it: no user namespace, or the watch of groups.rules cannot write to PID 1's output)
    if [ "$(id -u)" = 0 ]; then u=-nm; else u=-rUnm; fi
    IN_NS=1 unshare $u --propagation private bash "$0" "$w"; exit; }
set +e
w=$1; bad=0
ok() { echo "ok    $*"; }
no() { echo "FAIL  $*"; bad=1; }
is() { if [ "$1" = "$2" ]; then ok "$3: $1"; else no "$3: $1 (expected $2)"; fi; }
mount -t tmpfs none /run; mkdir -p /run/netns "$w/wg"
mount --bind "$w/wg" /etc/wireguard 2>/dev/null || { mkdir -p /etc/wireguard 2>/dev/null; mount --bind "$w/wg" /etc/wireguard; } || exit 1
head -c 32 /dev/urandom | base64 > "$w/seed"
cat > "$w/m.yaml" <<Y
name: gate
domain: home
role: master
seed: $w/seed
dns_records: [[10.8.0.1, gate.home], [10.8.0.25, control.c.home], [10.8.0.5, x.home]]
master:
  modules: [vpn-server, dns, reverse-proxy, tang]
  dns: { network_mode: vpn-server }
  reverse-proxy: { network_mode: vpn-server }
  tang: { rings: { away: "7501" } }
  docker_dir: $w/out
  mesh_subnet: 10.8.0.0/16
  vpn-server:
    wg_host: vpn.example.org
    local_rings: { away: "7501" }
    groups:
      all: { subnet: 10.8.4.0/24, reach: [all] }
      none: { subnet: 10.8.2.0/24, reach: [] }
      named: { subnet: 10.8.8.0/24, reach: ["gate:8081"] }
Y
( cd "$w" && PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$src/lib" KIWI_MODULES_HOME="$src/modules" python3 -m kiwimodules render m.yaml -o out >/dev/null ) \
    || { echo "FAIL  the master does not render"; exit 1; }
cp "$w/out/km-vpn-server/start.sh" "$w/start.sh"; cp "$w/out/km-vpn-server/groups.rules" "$w/groups.rules"
#        NAME:ADDRESS:to 8000:to 8081 (Pi-hole's own page):to 53
clients="all:10.8.4.9:yes:no:yes none:10.8.2.9:no:no:yes named:10.8.8.9:no:yes:yes plain:10.8.0.9:yes:yes:yes"
x() { ip netns exec master "$@"; }
up() {          # the master and the clients, before its start
    ip netns add master; ip netns add clients; ip -n master link set lo up; ip -n clients link set lo up
    ip link add wg0 netns master type veth peer name vpn netns clients
    ip -n master link add eth0 type dummy; ip -n master link set eth0 up
    ip -n master addr add 10.8.0.1/24 dev wg0; ip -n master link set wg0 up; ip -n clients link set vpn up
    for c in $clients; do IFS=: read -r name ip _ <<<"$c"; ip -n clients addr add "$ip/32" dev vpn; done
    ip -n clients route add 10.8.0.1/32 dev vpn
    for port in 8000 8081 53; do x python3 -m http.server --bind 0.0.0.0 $port >/dev/null 2>&1 & done
    cp "$w/start.sh" /etc/wireguard/start.sh; cp "${1:-$w/groups.rules}" /etc/wireguard/groups.rules
}
down() {
    kill $(jobs -p) 2>/dev/null; for p in /run/kiwi-*.pid; do [ -f "$p" ] && kill "$(cat "$p")" 2>/dev/null; done
    ip netns del master; ip netns del clients; rm -rf /run/kiwi-*; sleep 1
}
start() { x "${SH:-sh}" /etc/wireguard/start.sh "$@" >> "$w/log" 2>&1; }
guards() { x iptables-nft -t mangle -S PREROUTING | grep -c -- '-i wg0 -j DROP'; }
rules() { x iptables-nft ${2:+-t $2} -S "$1" | grep -c '^-A'; }
lines() { grep -c "^-A $1 " "${2:-/etc/wireguard/groups.rules}"; }
answers() {     # WORDS [closed]: every client as its group says, or none at all with wg0 closed
    local c name ip p8000 p8081 p53 port want got
    for c in $clients; do
        IFS=: read -r name ip p8000 p8081 p53 <<<"$c"
        for port in 8000 8081 53; do
            case $port in 8000) want=$p8000 ;; 8081) want=$p8081 ;; 53) want=$p53 ;; esac
            [ "${2:-}" != closed ] || want=no
            if ip netns exec clients timeout 3 python3 -c "import socket; socket.create_connection(('10.8.0.1',$port),1.5,('$ip',0)).close()" 2>/dev/null
            then got=yes; else got=no; fi
            [ $got = "$want" ] && echo "ok    $1: $name to $port: $got" || { echo "FAIL  $1: $name to $port: $got"; bad=1; }
        done
    done
}
in_force() {    # WORDS [FILE]: the groups' chains hold the file's rules once
    is "$(rules KIWI_GROUPS_IN)" "$(lines KIWI_GROUPS_IN "${2:-}")" "$1: rules in KIWI_GROUPS_IN"
    is "$(rules KIWI_GROUPS_FWD)" "$(lines KIWI_GROUPS_FWD "${2:-}")" "$1: rules in KIWI_GROUPS_FWD"
    is "$(rules KIWI_GROUPS_NAT nat)" "$(lines KIWI_GROUPS_NAT "${2:-}")" "$1: rules in KIWI_GROUPS_NAT"
}

echo "== twice: a start, and a second one in the same namespace"
up; : > "$w/log"; start
is "$(guards)" 0 "after the first start: guards left"
answers "after the first start"
in_force "after the first start"
is "$(cat /run/kiwi-groups.loaded 2>/dev/null)" "$(sha256sum < /etc/wireguard/groups.rules | cut -d' ' -f1)" "after the first start: /run/kiwi-groups.loaded"
first=$(x iptables-nft-save | grep -c '^-A') watch=$(cat /run/kiwi-groups.pid)
start
is "$(guards)" 0 "after the second start: guards left"
answers "after the second start"
in_force "after the second start"
kill -0 "$watch" 2>/dev/null && no "the first start's watch of groups.rules still runs" || ok "the first start's watch of groups.rules has ended"
kill -0 "$(cat /run/kiwi-groups.pid)" 2>/dev/null && ok "the second start's watch runs" || no "the second start's watch does not run"
echo "info  rules after the first start: $first, after the second: $(x iptables-nft-save | grep -c '^-A');" \
     "jumps to KIWI_GROUPS_IN: $(x iptables-nft -S INPUT | grep -c -- '-j KIWI_GROUPS_IN'), to KIWI_GROUPS_FWD: $(x iptables-nft -S FORWARD | grep -c -- '-j KIWI_GROUPS_FWD')"
# a change while it runs is taken in by the one watch
echo "# changed" >> /etc/wireguard/groups.rules; sleep 7
is "$(cat /run/kiwi-groups.loaded 2>/dev/null)" "$(sha256sum < /etc/wireguard/groups.rules | cut -d' ' -f1)" "a changed groups.rules: /run/kiwi-groups.loaded"
in_force "a changed groups.rules"
answers "a changed groups.rules"
down

echo "== guard: wg0 closed before it comes up, opened by the start"
up; start guard
is "$(guards)" 1 "after start.sh guard: guards"
answers "after start.sh guard" closed
start guard
is "$(guards)" 1 "after start.sh guard twice: guards"
start
is "$(guards)" 0 "after the start: guards left"
answers "after the start"
down

echo "== refused: a rule in groups.rules that this kernel refuses"
awk '/^-A KIWI_GROUPS_FWD / && !done { print "-A KIWI_GROUPS_FWD -s 10.8.2.0/24 -m nosuchmatch -j ACCEPT"; done = 1 } { print }' "$w/groups.rules" > "$w/refused.rules"
mkdir -p "$w/bin"; : > "$w/tests"     # (each check of a groups.rules as a whole, the start's and its watch's)
printf '#!/bin/sh\ncase "$*" in *--test*) echo x >> %s ;; esac\nexec %s "$@"\n' "$w/tests" "$(command -v iptables-nft-restore)" > "$w/bin/iptables-nft-restore"
chmod +x "$w/bin/iptables-nft-restore"
up "$w/refused.rules"; : > "$w/log"; PATH="$w/bin:$PATH" start; sleep 12
is "$(wc -l < "$w/tests")" 1 "refused: checks of the same groups.rules as a whole in 12 s (its watch waits for a new one)"
rm -rf "$w/bin"
grep -q "did not load as a whole: its rules are set one by one" "$w/log" && ok "refused: the start says the rules are set one by one" || no "refused: the start does not say so"
is "$(guards)" 0 "refused: guards left"
[ ! -e /run/kiwi-groups.loaded ] && ok "refused: no /run/kiwi-groups.loaded" || no "refused: /run/kiwi-groups.loaded is there"
in_force "refused" "$w/groups.rules"
x iptables-nft -S KIWI_GROUPS_IN | grep -qx -- '-A KIWI_GROUPS_IN -s 10.8.2.0/24 -j DROP' && ok "refused: the group none's DROP is in force" || no "refused: the group none's DROP is missing"
answers "refused"
down

echo "== garbage: a line in groups.rules that is no rule"
awk '/^COMMIT/ && !done { print "this is no rule"; done = 1 } { print }' "$w/groups.rules" > "$w/garbage.rules"
up "$w/garbage.rules"; : > "$w/log"; start
grep -q "did not load as a whole: its rules are set one by one" "$w/log" && ok "garbage: the start says the rules are set one by one" || no "garbage: the start does not say so"
is "$(guards)" 0 "garbage: guards left"
in_force "garbage" "$w/groups.rules"
answers "garbage"
down

for SH in sh bash; do
    echo "== failing, with $SH: commands in the middle fail"
    mkdir -p "$w/bin"
    printf '#!/bin/sh\ncase "$*" in *TCPMSS*|*"-j KIWI_GROUPS_NAT"*) echo "stand-in: refused" >&2; exit 1 ;; esac\nexec %s "$@"\n' "$(command -v iptables-nft)" > "$w/bin/iptables-nft"
    printf '#!/bin/sh\ncase "$*" in *mtu*) echo "stand-in: refused" >&2; exit 2 ;; esac\nexec %s "$@"\n' "$(command -v ip)" > "$w/bin/ip"
    chmod +x "$w/bin/iptables-nft" "$w/bin/ip"
    up; : > "$w/log"; mkdir /run/kiwi-groups.pid       # (its pid cannot be written)
    PATH="$w/bin:$PATH" start
    grep -c "stand-in: refused" "$w/log" | grep -qx 3 && ok "failing, $SH: three commands failed" || no "failing, $SH: $(grep -c 'stand-in: refused' "$w/log") commands failed, not 3"
    is "$(guards)" 0 "failing, $SH: guards left"
    in_force "failing, $SH"
    answers "failing, $SH"
    rmdir /run/kiwi-groups.pid; down
done
rm -rf "$w/bin"
[ $bad = 0 ] && echo "all as expected" || { echo "== the last start's output"; cat "$w/log"; }
exit $bad
