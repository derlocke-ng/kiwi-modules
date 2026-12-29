#!/bin/bash
# Drill: a pair with one virtual IP behind firewalld, and behind ufw. Real firewalls and the real keepalived, each machine a container
# with a network of its own: a lab machine, as root. IMAGE has firewalld, ufw, keepalived, iptables, iproute2, dbus (all Debian packages).
#   IMAGE=localhost/fw tests/live/vip-firewall.sh [WORKDIR]      (the checkout is the folder it is run from; podman, python3 with PyYAML and Jinja2)
# Checked: without the app's firewall step the second one takes the address for a moment at each start (it hears nothing until it has sent
# something itself: then what comes in is an answer to the firewall), with it never, also after a reload; a third machine with the pair's
# password and a higher priority does not get it; nothing of the step is left once the app is gone.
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
    b = modules.Renderer().render(modules.StackSpec("node", name + ".home", ["vip"], domain="home", docker_dir=d,
                                  module_config={"vip": {"address": "10.89.71.70/24", "peers": [peer], "password": "pairpass"}}))
    os.makedirs(d + "/" + name)
    open(d + "/" + name + "/step.sh", "w").write(b.files["kiwi/vip-firewall.sh"][0])
    open(d + "/" + name + "/gone.sh", "w").write("\n".join(x[5:] for x in b.units["kn-vip-firewall.service"].splitlines() if x.startswith("Gone=")))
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
    for c in a b; do on $c bash /d/$c/step.sh; done
    say "$fw: with it never" "$(takes) $(who)" "0 a"
    for c in a b; do if [ $fw = firewalld ]; then on $c firewall-cmd -q --reload; else on $c ufw reload >/dev/null; fi; done
    on b pkill keepalived; sleep 1; say "$fw: nor after a reload of the firewall" "$(takes) $(who)" "0 a"
    keepalived c 200 "10.89.71.11 10.89.71.12"
    sleep 7; say "$fw: a third machine takes it from neither" "$(who)" ac
    podman rm -f -t 0 $n-c >/dev/null
    on a pkill keepalived; sleep 6; say "$fw: the second one takes over" "$(on b ip -4 addr show eth0 | grep -c 10.89.71.70/)" 1
    on b bash /d/b/gone.sh || true
    if [ $fw = firewalld ]; then left=$(on b sh -c 'firewall-cmd --list-rich-rules; firewall-cmd --permanent --list-rich-rules'); else left=$(on b iptables -S | grep kiwi || true); fi
    say "$fw: nothing is left of it once the app is gone" "$left$(on b ls /var/lib/kiwi-vip)" ""
done
rm -rf "$D"
exit $bad
