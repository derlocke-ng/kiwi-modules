#!/bin/bash
# Runs a script of this folder on a Linux VM, in namespaces of its own that are gone when it ends:
#
#   tests/netns/on-vm.sh VM SCRIPT [ARGUMENT...]       VM: root@ADDRESS, as ssh takes it
#
# This tree is copied to a temporary folder there and removed again. NETNS_SSH: the ssh command with its options (a key, a
# jump host), "ssh -o BatchMode=yes" when it is not set. The VM has python3 with jinja2 and PyYAML, iproute with tc,
# wireguard-tools, iptables-nft, nftables, iputils, diffutils and tar, and the kernel's WireGuard.
set -euo pipefail
[ $# -ge 2 ] || { sed -n '2,8p' "$0"; exit 2; }
vm=$1 script=$(realpath "$2"); shift 2
cd "$(dirname "$0")/../.."
script=${script#"$(pwd -P)"/}
[ -f "$script" ] || { echo "$script: not in this tree" >&2; exit 2; }
read -ra ssh <<<"${NETNS_SSH:-ssh -o BatchMode=yes}"
tar --exclude=./.git --exclude=__pycache__ -cz . | "${ssh[@]}" "$vm" "$(printf '%q ' bash -c '
    d=$(mktemp -d /var/tmp/netns.XXXXXX) || exit 1; trap "rm -rf \"$d\"" EXIT
    tar -xz --no-same-owner -C "$d" && modprobe wireguard && cd "$d" || exit 1
    unshare --net --mount --pid --fork --kill-child --mount-proc --propagation private bash -c "
        mount -t tmpfs none /run && mount -t tmpfs none /tmp && mount -t sysfs none /sys && ip link set lo up && exec bash \"\$@\"" _ "$@" < /dev/null
' _ "$script" "$@")"
