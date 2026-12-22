#!/bin/bash
# A machine's next WireGuard key on a master with plain WireGuard (vpn-server's run.sh), with the real kernel, in network
# namespaces of their own (no root, no network of this computer; needs wg, wg-quick, ip, unshare):
#
#   tests/netns/next-key.sh RUN.SH          RUN.SH: the rendered km-vpn-server/run.sh
#
# A master (10.8.0.1) and a machine (10.8.0.5). wg0.conf names the machine's key and its next one; checked is that the first key
# works until the first handshake with the next one, that the next one then has the address, that a changed wg0.conf and a master
# that starts again (a power cut) change nothing for the machine whichever key it has, that it can go back, and that the first
# key is out once wg0.conf names the next one alone.
set -eu
[ "${IN_NS:-}" = 1 ] || { w=$(mktemp -d /tmp/next-key.XXXXXX); trap 'rm -rf "$w"' EXIT; cp "$1" "$w/run.sh"; cp "$0" "$w/test.sh"
    IN_NS=1 unshare -rUnm --propagation private bash "$w/test.sh" "$w"; exit; }
set +e; umask 077
w=$1; bad=0
mount -t tmpfs none /run; mkdir -p /run/netns "$w/master" "$w/etc"
mount --bind "$w/master" /etc/wireguard 2>/dev/null || { mkdir -p /etc/wireguard 2>/dev/null; mount --bind "$w/master" /etc/wireguard; } || exit 1
ip netns add machine; ip link set lo up; ip -n machine link set lo up
ip link add net0 type veth peer name net0 netns machine
ip addr add 192.0.2.1/24 dev net0; ip link set net0 up; ip -n machine addr add 192.0.2.5/24 dev net0; ip -n machine link set net0 up
for k in server first next other psk1 psk2; do wg genkey > "$w/$k"; [ -s "$w/$k" ] && wg pubkey < "$w/$k" > "$w/$k.pub"; done
pub() { cat "$w/$1.pub"; }
echo 'true' > "$w/master/start.sh"
conf() {        # first|both|next [other]: wg0.conf as kiwi-server renders it
    { printf '[Interface]\nPrivateKey = %s\nAddress = 10.8.0.1/24\nListenPort = 51820\nPostUp = bash /etc/wireguard/start.sh\n' "$(cat "$w/server")"
      [ "$1" = next ] || printf '\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = 10.8.0.5/32\n' "$(pub first)" "$(cat "$w/psk1")"
      [ "$1" != both ] || printf '\n# Next = %s %s 10.8.0.5/32\n[Peer]\nPublicKey = %s\nPresharedKey = %s\n' "$(pub first)" "$(pub next)" "$(pub next)" "$(cat "$w/psk2")"
      [ "$1" != next ] || printf '\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = 10.8.0.5/32\n' "$(pub next)" "$(cat "$w/psk2")"
      [ -z "${2:-}" ] || printf '\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.8.0.9/32\n' "$(pub other)"
    } > "$w/new.conf"; mv "$w/new.conf" "$w/master/wg0.conf"; }
server() { bash "$w/run.sh" >> "$w/log" 2>&1 & server=$!; for _ in $(seq 50); do ip link show wg0 >/dev/null 2>&1 && return; sleep 0.1; done; }
machine() {     # first|next: the machine's tunnel with that key, made anew
    ip -n machine link del wg0 2>/dev/null
    ip -n machine link add wg0 type wireguard
    ip netns exec machine wg set wg0 private-key "$w/$1" peer "$(pub server)" preshared-key "$w/$([ "$1" = first ] && echo psk1 || echo psk2)" \
        endpoint 192.0.2.1:51820 allowed-ips 10.8.0.0/16 persistent-keepalive 25
    ip -n machine addr add 10.8.0.5/32 dev wg0; ip -n machine link set wg0 up; ip -n machine route add 10.8.0.0/16 dev wg0; }
gets_in() {     # SECONDS: does the master answer the machine within them
    local end=$(($(date +%s) + $1)); while [ "$(date +%s)" -le "$end" ]; do ip netns exec machine ping -c 1 -W 1 10.8.0.1 >/dev/null 2>&1 && return 0; done; return 1; }
t() { local want=$1 what=$2 got; shift 2; if "$@"; then got=yes; else got=no; fi
    [ "$got" = "$want" ] && echo "ok    $what: $got" || { echo "FAIL  $what: $got"; tail -5 "$w/log"; bad=1; }; }
reached() { ping -c 1 -W 1 10.8.0.5 >/dev/null 2>&1; }
holder() { [ "$(awk '{print $4}' /run/kiwi-next 2>/dev/null)" = "$1" ]; }
loaded() { sleep 11; }      # run.sh looks every 10 s, every 2 s while a machine has a next key

conf first; server; machine first
t yes "its first key, before anything" gets_in 5
t yes "/run/kiwi-next is there, empty" test -e /run/kiwi-next
conf both; loaded
t yes "announced: the first key works on" gets_in 3
t yes "announced: the first key has the address" holder old
machine next
t yes "the next key works from its first handshake" gets_in 8
sleep 2; t yes "the next key has the address" holder new
conf both other; sleep 4
t yes "another peer added: the next key works on" gets_in 3
t yes "another peer added: the next key has the address" holder new
sleep 5; conf both; sleep 3     # (the machine sends nothing now: its keepalive is due after 25 s)
t yes "wg0.conf changed while the machine is quiet: the master reaches it" reached
kill "$server"; wait "$server"; server
# (a machine shakes hands anew when nothing answered for 15 s)
t yes "the master started again: the next key works" gets_in 30
machine first
t yes "the machine back on its first key: it works" gets_in 12
kill "$server"; wait "$server"; server
t yes "the master started again: the first key works" gets_in 30
machine next; t yes "forward once more" gets_in 12
# both keys shake hands within one second: the one that sends has the address (by the handshakes alone: out for 2 minutes)
races() { for _ in 1 2 3 4 5; do machine first; gets_in 8 || return 1; machine next; gets_in 8 || return 1; done; }
t yes "one key right after the other, five times" races
conf next other; sleep 4
t yes "finished: the next key works" gets_in 5
machine first; t no "finished: the first key is out" gets_in 6
machine next; t yes "finished: the next key gets in anew" gets_in 6
sleep 11; t yes "finished: nothing stands in /run/kiwi-next" test ! -s /run/kiwi-next
kill "$server" 2>/dev/null; wait 2>/dev/null
exit $bad
