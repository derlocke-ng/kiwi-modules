#!/bin/bash
set -euo pipefail
last=${KIWI_VPN_PORTS_LAST:-/var/lib/kiwi-mesh/vpn-ports.nft}

# An accept in our table still goes through firewalld. The VPN client forwards to the machine with the VPN source intact.
# Neither path needs a change of zone. Remember the zone we wrote to, since the default can change between applies.
fw() {
    # If the daemon stops answering halfway through, do not wait another five seconds for each remaining port.
    [ -z "$silent" ] || return 124
    local rc=0
    reply=$(timeout -k 1 5 firewall-cmd "$@" 2>&1) || rc=$?
    case $rc in 124|137) silent=1 ;; esac
    return "$rc"
}
firewalld() {
    local state=${last%/*}/vpn-ports.firewalld zone scope rule entry rc reply silent=
    local -A wanted=() ours=()
    local rules=(
    )
    [ -n "${rules[*]}" ] || [ -s "$state" ] || return 0
    command -v firewall-cmd >/dev/null 2>&1 || return 0
    fw --state || { [ "$?" = 252 ] && return 0; return 1; }    # 252: firewalld is not running
    fw --get-default-zone && [ -n "$reply" ] || return 1
    zone=$reply
    for rule in "${rules[@]}"; do
        for scope in runtime --permanent; do wanted["$scope $zone $rule"]=1; done
    done

    # A person may have the very same rule in just one of the two lists. Only a successful add makes it ours there.
    mkdir -p "${state%/*}" && : > "$state.new" || return 1
    if [ -s "$state" ]; then
        while read -r scope zone rule; do
            entry="$scope $zone $rule"
            if [ -n "${wanted[$entry]:-}" ]; then
                ours["$entry"]=1
            elif ! fw ${scope#runtime} --zone="$zone" --remove-rich-rule="$rule"; then
                echo "firewalld: could not close the VPN port: $entry" >&2
                echo "$entry" >> "$state.new" || return 1
            fi
        done < "$state" || return 1
    fi
    for entry in "${!wanted[@]}"; do
        read -r scope zone rule <<< "$entry"
        rc=0
        fw ${scope#runtime} --zone="$zone" --query-rich-rule="$rule" || rc=$?
        if [ "$rc" = 1 ]; then
            unset 'ours[$entry]'
            # Somebody else may have added it since the query. firewalld calls that a success too.
            if ! fw ${scope#runtime} --zone="$zone" --add-rich-rule="$rule"; then echo "firewalld: could not open the VPN port: $entry" >&2
            elif [[ $reply != *ALREADY_ENABLED* ]]; then ours["$entry"]=1; fi
        elif [ "$rc" != 0 ]; then
            echo "firewalld: could not check the VPN port: $entry" >&2
        fi
        if [ -n "${ours[$entry]:-}" ]; then echo "$entry" >> "$state.new" || return 1; fi
    done
    mv -f "$state.new" "$state"
}
open_ports() { firewalld || echo "firewalld: could not set the ports open on the VPN" >&2; }

# kiwi-server: the mesh app opens the same ports as the VPN client. What may be opened on this machine from the VPN: its web
# server, SSH, what its apps name (`firewall:` with scope vpn-client in their module.yaml) and what a person added
# (mesh.vpn_ports). Answers and ping come through, and what the machine and its containers open themselves is not looked at.
# One nftables table for IPv4 and IPv6, replaced in one step, before the VPN's interfaces are up (kn-vpn-ports.service) and
# with every apply. Rules that do not load change nothing: those before stay, also over a restart ($last). A machine that
# has none yet opens SSH only (nothing with mesh_ssh off). Either way this ends with an error, and so does the apply.
# nftables gets its rules through a pipe, never from a file: at boot no disk can be written yet, and under SELinux (Fedora,
# CoreOS, uCore) nft, started by a unit, may not read a file in /run
load() { printf '%s\n' "$1" | nft -f -; }
# Before the forwarding of a container's published port, as the LAN groups' rules (kiwi_lan): both look at the port that was
# asked
rules=$(cat <<'N'
table inet kiwi_vpn_ports
delete table inet kiwi_vpn_ports
table inet kiwi_vpn_ports {
    chain pre {
        type filter hook prerouting priority -158; policy accept;
        iifname != { "kiwi-mesh-a", "kiwi-mesh-b", "kiwi-mesh-site" } accept
        ct state established,related accept
        fib daddr type local jump open
        counter drop
    }
    chain open {
        meta l4proto { icmp, ipv6-icmp } accept
        meta nfproto ipv4 tcp dport { 80, 443 } accept comment "reverse-proxy"
        meta nfproto ipv4 tcp dport { 22 } accept comment "ssh"
    }
    chain to {
        type nat hook prerouting priority -109; policy accept;
        iifname != { "kiwi-mesh-a", "kiwi-mesh-b", "kiwi-mesh-site" } accept
        fib daddr type != local accept
    }
}
N
)
if load "$rules"; then
    if [ "$rules" != "$(cat "$last" 2>/dev/null)" ]; then
        { mkdir -p "${last%/*}" && printf '%s\n' "$rules" > "$last.new" && sync "$last.new" && mv -f "$last.new" "$last"; } \
            || echo "the ports open on the VPN: they are in force, and could not be kept as the last good ones" >&2
    fi
    open_ports
    exit 0
fi
if nft list table inet kiwi_vpn_ports >/dev/null 2>&1; then
    echo "the ports open on the VPN: the new rules do not load, those before stay" >&2
elif [ -s "$last" ] && load "$(cat "$last")"; then
    echo "the ports open on the VPN: the new rules do not load, the last good ones are back" >&2
elif nft -f - <<'N'
table inet kiwi_vpn_ports {
    chain pre {
        type filter hook prerouting priority -158; policy accept;
        iifname != { "kiwi-mesh-a", "kiwi-mesh-b", "kiwi-mesh-site" } accept
        ct state established,related accept
        meta l4proto { icmp, ipv6-icmp } accept
        meta nfproto ipv4 tcp dport { 22 } accept
        counter drop
    }
}
N
then
    echo "the ports open on the VPN: the rules do not load, only SSH is open" >&2
else
    echo "the ports open on the VPN: nftables takes no rules on this machine, nothing is closed" >&2
fi
exit 1
