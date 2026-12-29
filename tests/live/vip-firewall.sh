#!/bin/bash
# Drill: a pair with one virtual IP behind firewalld, and behind ufw. Real firewalls and the real keepalived, each machine a container
# with a network of its own: a lab machine, as root. IMAGE has firewalld, ufw, keepalived, iptables, iproute2, dbus, systemd-sysv (all Debian packages).
#   IMAGE=localhost/fw tests/live/vip-firewall.sh [WORKDIR]      (the checkout is the folder it is run from; podman, python3 with PyYAML and Jinja2)
# Checked: without the app's firewall step the second one takes the address for a moment at each start (it hears nothing until it has sent
# something itself: then what comes in is an answer to the firewall), with it never, also after a reload; a third machine with the pair's
# password and a higher priority does not get it; with ufw off there is no rule of ours; nothing of the step is left once the app is gone.
# Then the second machine is restarted, under systemd with the app's own units: something in docker.service's place starts keepalived at
# once, and the network is late. Without the units it takes the address, with them never.
set -eu
src=$PWD; D=${1:-/work/vip-firewall}; mkdir -p "$D"; D=$(mktemp -d "$D/run-XXXXXX"); n=kiwi-vipfw-$$; bad=0
end() { podman rm -f -i -t 0 $n-a $n-b $n-c >/dev/null 2>&1 || true; podman network rm $n >/dev/null 2>&1 || true; }
trap end EXIT
cat > "$D/render.py" <<'P'
import os, sys
src, d = sys.argv[1:3]
sys.path.insert(0, src + "/lib")
for k in [k for k in os.environ if k.startswith("KIWI_")]: del os.environ[k]
from kiwimodules import modules
for name, peer in (("a", "10.89.71.12"), ("b", "10.89.71.11")):
    b = modules.Renderer().render(modules.StackSpec("node", name + ".home", ["vip"], domain="home", docker_dir="/d/" + name, runtime="docker",
                                  module_config={"vip": {"address": "10.89.71.70/24", "peers": [peer], "password": "pairpass"}}))
    for where, text in [("kiwi/vip-firewall.sh", b.files["kiwi/vip-firewall.sh"][0])] + [("units/" + k, v) for k, v in b.units.items() if k.startswith("kn-vip-")] + [
            ("gone.sh", "\n".join(x[5:] for x in b.units["kn-vip-firewall.service"].splitlines() if x.startswith("Gone=")))]:
        os.makedirs(os.path.dirname(os.path.join(d, name, where)), exist_ok=True)
        open(os.path.join(d, name, where), "w").write(text)
P
python3 "$D/render.py" "$src" "$D"
podman network create --subnet 10.89.71.0/24 $n >/dev/null
on() { local c=$1; shift; podman exec $n-$c "$@"; }
who() { for c in a b c; do ! on $c ip -4 addr show eth0 2>/dev/null | grep -q 10.89.71.70/ || printf %s $c; done; }
say() { if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "WRONG $1: $2 instead of $3"; bad=1; fi; }
keepalived() { # MACHINE PRIORITY PEERS
    podman exec -d -e VIP_ADDRESS=10.89.71.70/24 -e VIP_INTERFACE=eth0 -e VIP_PEERS="$3" -e VIP_PRIORITY=$2 -e VIP_ROUTER_ID=70 -e VIP_PASSWORD=pairpass $n-$1 sh -c "exec sh /k/start.sh > /tmp/log 2>&1" >/dev/null
}
start() { # FIREWALL: both machines anew, the firewall on
    podman rm -f -i -t 0 $n-a $n-b $n-c >/dev/null
    for c in a:11 b:12 c:13; do
        podman run -d --privileged --name $n-${c%:*} --network $n --ip 10.89.71.${c#*:} -v "$src/images/keepalived:/k:ro,z" -v "$D:/d:ro,z" "$IMAGE" sleep infinity >/dev/null
    done
    for c in a b; do
        if [ $1 = firewalld ]; then
            on $c rm -f /usr/sbin/ufw
            on $c sh -c 'mkdir -p /run/dbus && dbus-daemon --system --fork && firewalld && for i in 1 2 3 4 5 6 7 8 9; do firewall-cmd --state >/dev/null 2>&1 && exit; sleep 1; done; exit 1'
        else
            on $c sh -c 'rm -f /usr/bin/firewall-cmd; ufw --force enable >/dev/null && ufw status | grep -q "Status: active"'
        fi
    done
}
takes() { # the second machine starts while the first one holds the address: how often does it take it?
    keepalived a 150 10.89.71.12; sleep 6; keepalived b 100 10.89.71.11; sleep 9
    on b grep -c "Entering MASTER" /tmp/log || true
}
for fw in firewalld ufw; do
    start $fw; say "$fw: without the step the second one takes the address at its start, then the first has it again" "$(takes) $(who)" "1 a"
    start $fw
    for c in a b; do on $c bash /d/$c/kiwi/vip-firewall.sh; done
    say "$fw: with it never" "$(takes) $(who)" "0 a"
    for c in a b; do if [ $fw = firewalld ]; then on $c firewall-cmd -q --reload; else on $c ufw reload >/dev/null; fi; done
    on b pkill keepalived; sleep 1; say "$fw: nor after a reload of the firewall" "$(takes) $(who)" "0 a"
    keepalived c 200 "10.89.71.11 10.89.71.12"
    sleep 7; say "$fw: a third machine takes it from neither" "$(who)" ac
    podman rm -f -t 0 $n-c >/dev/null
    on a pkill keepalived; sleep 6; say "$fw: the second one takes over" "$(on b ip -4 addr show eth0 | grep -c 10.89.71.70/)" 1
    if [ $fw = ufw ]; then
        for how in "disable 0" "--force_enable 3" "--force_enable 3"; do
            on b sh -c "ufw $(echo ${how% *} | tr _ ' ') >/dev/null; bash /d/b/kiwi/vip-firewall.sh"
            say "ufw ${how% *}: lines of ours after the next run" "$(on b iptables -S | grep -c kiwi)" ${how#* }
        done
    fi
    on b bash /d/b/gone.sh || true
    if [ $fw = firewalld ]; then left=$(on b sh -c 'firewall-cmd --list-rich-rules; firewall-cmd --permanent --list-rich-rules'); else left=$(on b iptables -S | grep kiwi || true); fi
    say "$fw: nothing is left of it once the app is gone" "$left$(on b ls /var/lib/kiwi-vip)" ""
done
cat > "$D/docker.service" <<'U'
[Service]
Environment=VIP_ADDRESS=10.89.71.70/24 VIP_INTERFACE=eth0 VIP_PEERS=10.89.71.11 VIP_PRIORITY=100 VIP_ROUTER_ID=70 VIP_PASSWORD=pairpass
ExecStart=/bin/sh -c 'exec sh /k/start.sh > /run/keepalived.log 2>&1'
[Install]
WantedBy=multi-user.target
U
printf '%s\n' '[Unit]' 'Before=network-online.target' '[Service]' Type=oneshot 'ExecStart=/bin/sleep 25' '[Install]' WantedBy=network-online.target > "$D/late-network.service"
# (a container gets a new card address at each start, and the first one would send to the old one for a while: a machine keeps its own)
again() { # the second machine restarts: how often does it take the address, who has it, is the network there yet, and is the step done?
    podman restart -t 5 $n-b >/dev/null; sleep 14
    echo "$(on b grep -c "Entering MASTER" /run/keepalived.log || true) $(who) $(on b systemctl is-active network-online.target kn-vip-firewall.service | tr '\n' ' ')"
}
for fw in ufw firewalld; do
    podman rm -f -i -t 0 $n-a $n-b $n-c >/dev/null
    podman run -d --privileged --name $n-a --network $n --ip 10.89.71.11 -v "$src/images/keepalived:/k:ro,z" "$IMAGE" sleep infinity >/dev/null
    podman run -d --privileged --systemd=always --name $n-b --network $n --ip 10.89.71.12 --mac-address 02:00:00:00:71:12 -v "$src/images/keepalived:/k:ro,z" -v "$D:/d:ro,z" "$IMAGE" /sbin/init >/dev/null
    keepalived a 150 10.89.71.12; sleep 5
    other=ufw; [ $fw = firewalld ] || other=firewalld
    on b sh -c "systemctl disable -q --now keepalived $other; systemctl mask -q $other; systemctl enable -q --now $fw; [ $fw = firewalld ] || ufw --force enable >/dev/null
        cp /d/docker.service /d/late-network.service /etc/systemd/system/; systemctl daemon-reload; systemctl enable -q docker late-network"
    if [ $fw = ufw ]; then say "$fw: a restart without the units" "$(again)" "1 a inactive inactive "; fi
    on b sh -c 'cp /d/b/units/*.service /etc/systemd/system/; systemctl daemon-reload; systemctl enable -q kn-vip-firewall kn-vip-firewalld; systemctl start network-online.target kn-vip-firewall kn-vip-firewalld'
    for i in 1 2; do say "$fw: a restart with them, $i" "$(again)" "0 a inactive active "; done
    sleep 16; say "$fw: the second step once the network is there" "$(on b systemctl is-active kn-vip-firewalld)" active
    say "$fw: one rule" "$(on b sh -c 'iptables -S INPUT | grep -c kiwi; firewall-cmd --list-rich-rules 2>/dev/null | grep -c vrrp' | tr -d '\n')" $([ $fw = ufw ] && echo 10 || echo 01)
done
rm -rf "$D"
exit $bad
