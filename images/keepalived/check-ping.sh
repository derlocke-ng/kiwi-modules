#!/bin/sh
# The route check of start.sh (vrrp_script route): passes when one of the addresses given answers through
# this machine, tried in order. With two masters in use these are each master's VPN address, the first
# one first: the gateway works while one of them answers. One address a ping: iputils' ping takes a
# second one as a hop of a source route, so `ping a b` never passes.
for a in "$@"; do
    ping -c 1 -W 2 "$a" >/dev/null 2>&1 && exit 0
done
exit 1
