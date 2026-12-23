#!/bin/bash
# A key that was cut off a master with plain WireGuard (kiwi-server device cut; vpn-server's run.sh), with the real kernel, in
# network namespaces of their own (no root, no network of this computer; needs wg, wg-quick, ip, unshare):
#
#   tests/netns/cut-key.sh RUN.SH          RUN.SH: the rendered km-vpn-server/run.sh
#
# A master (10.8.0.1) and two devices: one that leaves (10.8.0.5) and one that stays (10.8.0.6). The one that leaves is cut off
# while wg0.conf still names it. Checked is that its key is on the interface at no moment from then on, whatever makes the
# master load wg0.conf again (another device, a start after a power cut), that the other device never notices, and the ways back:
# the line taken off the list, and the same key added anew.
set -eu
[ "${IN_NS:-}" = 1 ] || { w=$(mktemp -d /tmp/cut-key.XXXXXX); trap 'rm -rf "$w"' EXIT; cp "$1" "$w/run.sh"; cp "$0" "$w/test.sh"
    IN_NS=1 unshare -rUnm --propagation private bash "$w/test.sh" "$w"; exit; }
set +e; umask 077
w=$1; bad=0
mount -t tmpfs none /run; mount -t tmpfs none /dev/shm; mkdir -p /run/netns "$w/master"
mount --bind "$w/master" /etc/wireguard 2>/dev/null || { mkdir -p /etc/wireguard 2>/dev/null; mount --bind "$w/master" /etc/wireguard; } || exit 1
ip link set lo up
ip link add br0 type bridge; ip addr add 192.0.2.1/24 dev br0; ip link set br0 up
for k in server leaves stays other; do wg genkey > "$w/$k"; wg pubkey < "$w/$k" > "$w/$k.pub"; done
pub() { cat "$w/$1.pub"; }
echo 'sleep 2' > "$w/master/start.sh"            # (the real one takes its time too, with the interface up)
device() {      # NAME NUMBER: a device on the VPN
    ip netns add "$1"; ip -n "$1" link set lo up
    ip link add "v$2" type veth peer name net0 netns "$1"; ip link set "v$2" master br0 up
    ip -n "$1" addr add "192.0.2.$2/24" dev net0; ip -n "$1" link set net0 up
    ip -n "$1" link add wg0 type wireguard
    ip netns exec "$1" wg set wg0 private-key "$w/$1" peer "$(pub server)" endpoint 192.0.2.1:51820 allowed-ips 10.8.0.0/16 persistent-keepalive 1
    ip -n "$1" addr add "10.8.0.$2/32" dev wg0; ip -n "$1" link set wg0 up; ip -n "$1" route add 10.8.0.0/16 dev wg0; }
conf() {        # ID [other]: wg0.conf as kiwi-server renders it; ID: of the device that leaves
    { printf '# The VPN server\n[Interface]\nPrivateKey = %s\nAddress = 10.8.0.1/24\nListenPort = 51820\nPostUp = bash /etc/wireguard/start.sh\n' "$(cat "$w/server")"
      printf '\n# leaves (%s)\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.8.0.5/32\n' "$1" "$(pub leaves)"
      printf '\n# stays (bb-22)\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.8.0.6/32\n' "$(pub stays)"
      [ -z "${2:-}" ] || printf '\n# other (cc-33)\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.8.0.9/32\n' "$(pub other)"
    } > "$w/new.conf"; mv "$w/new.conf" "$w/master/wg0.conf"; }
server() { bash "$w/run.sh" >> "$w/log" 2>&1 & server=$!; for _ in $(seq 100); do grep -q 'wg0 is up' "$w/log" && return; sleep 0.1; done; }
gets_in() {     # DEVICE SECONDS: does the master answer it within them
    local end=$(($(date +%s) + $2)); while [ "$(date +%s)" -le "$end" ]; do ip netns exec "$1" ping -c 1 -W 1 10.8.0.1 >/dev/null 2>&1 && return 0; done; return 1; }
t() { local want=$1 what=$2 got; shift 2; if "$@"; then got=yes; else got=no; fi
    [ "$got" = "$want" ] && echo "ok    $what: $got" || { echo "FAIL  $what: $got"; tail -5 "$w/log"; bad=1; }; }
watch_key() { : > "$w/seen"; while :; do wg show wg0 peers 2>/dev/null | grep -qxF "$(pub leaves)" && echo x >> "$w/seen"; sleep 0.02; done & watch=$!; }
seen() { [ -s "$w/seen" ]; }
lost() { ip netns exec stays ping -i 0.2 -W 1 -c $(($1 * 5)) 10.8.0.1 > "$w/ping"; ! grep -q ' 0% packet loss' "$w/ping"; }     # SECONDS
loaded() { sleep 11; }      # run.sh looks every 10 s

conf aa-11; server; device leaves 5; device stays 6
t yes "before: the one that leaves" gets_in leaves 8
t yes "before: the one that stays" gets_in stays 8
# as kiwi-server does it: the list first, then off the interface
printf '\n%s %s\n' aa-11 "$(pub leaves)" >> "$w/master/cut-keys"; wg set wg0 peer "$(pub leaves)" remove
watch_key
t no "cut off" gets_in leaves 3
conf aa-11 other; t no "another device is added, wg0.conf is loaded: the one that stays loses a packet" lost 12
t yes "... and the new device is on" grep -qxF "$(pub other)" <(wg show wg0 peers)
t no "... and the one that is cut off gets in" gets_in leaves 3
: > "$w/log"; kill "$server"; wait "$server"; server
t yes "the master started again: the one that stays" gets_in stays 20
t no "the master started again: the one that is cut off" gets_in leaves 8
t no "its key was on the interface at any moment since" seen
kill "$watch"
wg set wg0 peer "$(pub leaves)" allowed-ips 10.8.0.5/32; loaded
t no "put onto the interface by something else: ten seconds later" gets_in leaves 3
conf dd-44 other; loaded
t yes "the same key, added anew: it works" gets_in leaves 6
conf aa-11 other; loaded
t no "the entry that was cut off is back (an old wg0.conf): still off" gets_in leaves 6
: > "$w/master/cut-keys"; loaded
t yes "taken off the list: it works" gets_in leaves 6
printf '%s %s\n' aa-11 "$(pub leaves)" > "$w/master/cut-keys"; mount -o remount,size=4k /dev/shm; loaded
t no "cut off, and no room to write what is loaded" gets_in leaves 6
t yes "... and the one that stays" gets_in stays 6
kill "$server" 2>/dev/null; kill $(jobs -p) 2>/dev/null; wait 2>/dev/null
exit $bad
