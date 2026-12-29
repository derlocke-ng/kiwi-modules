#!/bin/sh
# The moving address (VRRP) from the environment:
#   VIP_ADDRESS   the address, with its prefix (192.168.2.70/24); without one: /32 on the interface
#   VIP_INTERFACE the interface; empty: the one with the default route
#   VIP_PEERS     the other machines' addresses on that LAN, space separated (unicast, no multicast)
#   VIP_PRIORITY  higher holds the address (the first of a pair by name: 150, the others 100)
#   VIP_ROUTER_ID 1-255, the same on both machines of a pair
#   VIP_PASSWORD  the pair's password (VRRP keeps its first 8 characters; a " is left out)
#   VIP_CHECK_DNS 1: the address goes when the Pi-hole here does not answer a name
#   VIP_CHECK_PING addresses, space separated, that must answer through this machine (the masters on
#                 the VPN): the gateway works while one of them answers (check-ping.sh); empty: no such check
# A check that fails lowers this machine's priority by more than the pair's gap: the other one takes
# the address. When both fail the same check (the master's VPN restarts: both lose the route at the
# same second), the one that holds the address keeps it. Until kiwi2 a failed check put the machine
# into FAULT, and then both gave the address up: the home had no DNS and no gateway for 17 seconds
# (28 Nov 2026), though both Pi-holes answered all the time.
set -eu
iface=${VIP_INTERFACE:-}
[ -n "$iface" ] || iface=$(ip -4 route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1)
[ -n "$iface" ] || { echo "vip: no interface (no default route): set VIP_INTERFACE" >&2; exit 1; }
# in quotes below: without them keepalived ends the word at a space, # or !. It has no way to write a ": both machines leave it out
password=$(printf '%s' "${VIP_PASSWORD:-}" | tr -d '"[:cntrl:]' | cut -c1-8)
[ -n "$password" ] || { echo "vip: no password: set VIP_PASSWORD, the same on both machines" >&2; exit 1; }
addr=$VIP_ADDRESS
case $addr in */*) ;; *) addr="$addr/32" ;; esac
peers=""
for p in ${VIP_PEERS:-}; do peers="$peers        $p
"; done
checks=""
track=""
if [ "${VIP_CHECK_DNS:-0}" = 1 ]; then
    checks="$checks
vrrp_script dns {
    script \"/usr/bin/dig +time=1 +tries=2 +short @${VIP_DNS_TARGET:-127.0.0.1} localhost A\"
    interval 3
    fall 2
    rise 2
    weight -120
}"
    track="$track        dns
"
fi
pings=""
for a in ${VIP_CHECK_PING:-}; do pings="$pings $a"; done
if [ -n "$pings" ]; then
    checks="$checks
vrrp_script route {
    script \"/bin/sh /check-ping.sh$pings\"
    interval 5
    fall 3
    rise 2
    weight -120
}"
    track="$track        route
"
fi
mkdir -p /etc/keepalived
{
    # the holder says again and again whose address it is (gratuitous ARP): a device with an old entry
    # in its table (it asked while the other one held it) learns it within half a minute at the latest
    printf 'global_defs {\n    router_id %s\n    enable_script_security\n    script_user root\n' "$(hostname)"
    printf '    vrrp_garp_master_delay 2\n    vrrp_garp_master_repeat 3\n    vrrp_garp_master_refresh 30\n'
    printf '    vrrp_garp_master_refresh_repeat 2\n}\n'
    printf '%s\n' "$checks"
    cat <<CONF
vrrp_instance kiwi {
    state BACKUP
    interface $iface
    virtual_router_id ${VIP_ROUTER_ID:-70}
    priority ${VIP_PRIORITY:-100}
    advert_int 1
    authentication {
        auth_type PASS
        auth_pass "$password"
    }
    unicast_peer {
$peers    }
    virtual_ipaddress {
        $addr dev $iface
    }
CONF
    [ -n "$track" ] && printf '    track_script {\n%s    }\n' "$track"
    printf '}\n'
} > /etc/keepalived/keepalived.conf
echo "vip: $addr on $iface, priority ${VIP_PRIORITY:-100}, peers: ${VIP_PEERS:-none}"
exec /usr/sbin/keepalived --dont-fork --log-console --vrrp -f /etc/keepalived/keepalived.conf
