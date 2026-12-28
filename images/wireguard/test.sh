#!/bin/bash
# Run in a throwaway container. The listeners need BusyBox's nc with -k and -e, and Bash's /dev/tcp.
set -eu
for tool in sh env bash wg wg-quick ip iptables iptables-save iptables-restore iptables-nft iptables-nft-restore iptables-legacy iptables-legacy-restore \
            awk base64 busybox cat chmod date flock getent grep head ln ls mkdir mv nc nslookup ping readlink rm sha256sum sleep sort stat sync sysctl timeout resolvconf; do
    command -v "$tool"
done
umask 077
printf '[Interface]\nAddress = 10.8.0.1/24\nListenPort = 51820\n' > /tmp/wg0.conf
wg-quick strip /tmp/wg0.conf | grep -q '^ListenPort = 51820'
wg --version
ip rule show pref 0
test -s /etc/iproute2/rt_tables
( flock 9 && flock -u 9 ) 9>/tmp/lock
stat -c '%Y %s %i' /tmp/wg0.conf
printf 'a\tb\n' | awk -F '\t' -v k=a '{ a[$1] = $2 } END { exit a[k] != "b" }'
getent ahostsv4 localhost | grep -q '^127\.0\.0\.1'
getent ahosts localhost | grep -q .
ping -q -c 1 -W 2 -I lo -M do -s 1352 127.0.0.1
busybox nc -lk -p 51825 -s 127.0.0.1 -e cat /tmp/wg0.conf &
listener=$!
sleep 0.5
for i in 1 2; do
    timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/51825 && head -c 262144 <&3' | grep -q '^Address = 10.8.0.1/24'
done
kill "$listener"

# Simulate both kernels without loading modules on the runner. Check the real tools a later exec finds.
mkdir /tmp/probe
printf '#!/bin/sh\nexit 0\n' > /tmp/probe/iptables-legacy
for backend in nft legacy; do
    printf '#!/bin/sh\n[ "%s" = nft ]\n' "$backend" > /tmp/probe/iptables-nft
    chmod +x /tmp/probe/iptables-*
    PATH=/tmp/probe:$PATH kiwi-iptables
    iptables-restore -w 5 --noflush --version
    for cmd in iptables ip6tables; do
        for suffix in '' -restore -save; do
            test "$(readlink -f "$(command -v "$cmd$suffix")")" = "/usr/sbin/xtables-$backend-multi"
            "$cmd$suffix" --version
        done
    done
done
