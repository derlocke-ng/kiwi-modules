#!/bin/bash
# The public part of a Tang server (tang.public) with real Tang, real Clevis bindings on LUKS2 files and kiwi-server's own script for its
# keys: which disks it opens, and whether one stranger can keep a laptop out. No machine, no root, no network. One ok or FAIL a line.
#
#   tests/tang-public.sh KIWI-SERVER-CHECKOUT       needs podman, this module's Tang image and localhost/kiwi-tang-client
#                                                   (kiwi-server's tests/drills/tang-keys.sh makes that one)
set -u
here=$(cd "$(dirname "$0")/.." && pwd); server=$(cd "$1" && pwd) || exit 2
w=$(mktemp -d); mkdir "$w/c"; client=localhost/kiwi-tang-client; bad=0
image=$(sed -n 's/^ *default: \(ghcr.io.*tang:.*\)/\1/p' "$here/modules/tang/module.yaml")
# (the client last: it has the network of the other two, and is not removed before them)
end() { podman rm -f -t 1 ktp-home ktp-public >/dev/null 2>&1; podman rm -f -t 1 ktp-client >/dev/null 2>&1; podman volume rm ktp-home ktp-public >/dev/null 2>&1; [ "${1:-}" != all ] || rm -rf "$w"; }
trap 'end all' EXIT; end
is() { if [ "$1" = "$2" ]; then echo "ok    $3: $1"; else echo "FAIL  $3: $1, not $2"; bad=1; fi; }
# the public part as the module renders it: its script and its rights
cat > "$w/m.yaml" <<Y
name: box
domain: home
role: node
seed: seed
node: { modules: [tang], vpn_ip: 10.8.0.25, docker_dir: $w/out, tang: { rings: { home: "7500" }, public: { home: "7590" } } }
Y
head -c 32 /dev/urandom | base64 > "$w/seed"
( cd "$w" && PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$here/lib" KIWI_MODULES_HOME="$here/modules" python3 -m kiwimodules render m.yaml -o out >/dev/null ) || exit 1
mapfile -t rights < <(python3 - "$w/out/docker-compose.yml" <<'P'
import sys, yaml
s = yaml.safe_load(open(sys.argv[1]))["services"]["kn-tang-home-public"]
print("\n".join(["--read-only"] * bool(s["read_only"]) + ["--cap-drop=" + c for c in s["cap_drop"]] + ["--cap-add=" + c for c in s["cap_add"]]
                + ["--security-opt=" + o for o in s["security_opt"]] + ["--pids-limit=%d" % s["pids_limit"]]))
P
)
python3 -B -c "import sys; sys.path.insert(0, '$server/lib'); from kiwiserver import tangkeys; open('$w/keys.sh', 'w').write(tangkeys.SCRIPT)" || exit 2
# both listen on 7500 in namespaces of their own; the client reaches them as home and public on a pod's network without a way out
podman run -d --name ktp-client --network none --security-opt label=disable --pids-limit 4096 -v "$w/c:/w" -w /w $client sleep 600 >/dev/null || exit 2
public() { podman run -d --name ktp-public --network container:ktp-client --security-opt label=disable "${rights[@]}" -v ktp-public:/db \
    -v "$w/out/kiwi/tang/public.sh:/public.sh:ro" --entrypoint /bin/sh "$image" /public.sh >/dev/null; }
public
podman run -d --name ktp-home --network container:ktp-client --security-opt label=disable -e TANG_PORT=7501 -v ktp-home:/db "$image" >/dev/null; sleep 3
t() { local n=$1; shift; podman exec -i "ktp-$n" sh -s -- "$@" < "$w/keys.sh"; }
c() { podman exec -i ktp-client bash -c "$1"; }
opens() { if c "timeout 20 clevis luks pass -d $1.img -s ${2:-1} >/dev/null 2>&1"; then echo opens; else echo shut; fi; }

echo "== whose keys are there"
t home keys lime quince | while read -r _ name _ adv; do printf '%s' "$adv" > "$w/c/$name.home"; done
t public keys quince fig | while read -r _ name _ adv; do printf '%s' "$adv" > "$w/c/$name.public"; done
# lime, a server: its disk's binding names the public port, as a thief would write it. quince, a laptop: at home (slot 1) and away (slot 2)
c 'set -e; printf pw > pw; for m in lime quince; do truncate -s 32M $m.img; cryptsetup luksFormat -q --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 $m.img pw; done
b() { clevis luks bind -y -k pw -d $1.img tang "{\"url\":\"http://127.0.0.1:$2\",\"adv\":$(cat $1.$3)}" 2>/dev/null; }
b lime 7501 home; b lime 7500 home; b quince 7501 home; b quince 7500 public' || { echo "FAIL  the disks were not bound"; exit 1; }
t home may 1 1 lime quince
is "$(opens lime)" opens "a server at home"
is "$(opens lime 2)" shut "the same server at the public port, its key in use at home"
is "$(c 'curl -s http://127.0.0.1:7500/adv | jose fmt -j- -Og payload -SyOg keys -Alo-')" 1 "keys that the public part advertises (its signing key)"
echo "== a laptop away"
is "$(opens quince)" opens "at home, where it is Automatic"
is "$(opens quince 2)" shut "away, On demand"
t public open 5 quince >/dev/null; sleep 25; is "$(opens quince 2)" opens "...after Unlock disk, 25 s before it asks"
is "$(opens quince 2)" opens "...and at once again, as through a second master"
sleep 22; is "$(opens quince 2)" shut "...and 20 s after the first time no more"
t public open 5 quince >/dev/null; is "$(opens quince 2)" opens "...after another Unlock disk"
t public close quince; is "$(opens quince 2)" shut "...its minutes over"
t public may 1 1 quince; is "$(opens quince 2)" opens "Automatic"
t public open 5 quince >/dev/null; is "$(opens quince 2)" opens "Automatic, and Unlock disk pressed"
sleep 22; is "$(opens quince 2)" opens "...20 s later"
podman rm -f -t 1 ktp-public >/dev/null; public; sleep 2; is "$(opens quince 2)" shut "after a new start, before it has the newest list"
t public may 1 1 quince; is "$(opens quince 2)" opens "...and with it"
t public whose "$(podman exec ktp-public cat /db/machines/quince.thp)" | grep -qx quince,; is $? 0 "its question names it"
is "$(podman logs ktp-public 2>&1 | grep -vc 'POST /rec/')" 0 "other lines in the log"
echo "== a stranger who holds connections"
# (each from a process of its own: one that waits for its turn holds up no other)
idle() { c "for i in \$(seq $1); do (exec 3<>/dev/tcp/127.0.0.1/7500 && sleep $2) 2>/dev/null & done; wait"; }
took() { local from; from=$(date +%s%N); echo "$(opens quince 2) after $(( ($(date +%s%N) - from) / 1000000 )) ms"; }
busy() { podman exec ktp-public sh -c 'ps -o args | grep -c "^/usr/libexec/tangd"'; }
listener() { podman exec ktp-public sh -c 'ps -o pid,args | awk "\$2 == \"nc\" {print \$1}"'; }
first=$(listener)
idle 45 10 & sleep 2; echo "      $(busy) connections, what one address can hold: the laptop $(took)"; is "$(opens quince 2)" opens "beside them"
sleep 7; is "$(busy)" 0 "of them left, although the other side holds them still"; wait $!
idle 500 12 & sleep 3; n=0; for _ in 1 2 3 4 5 6 7 8; do [ "$(opens quince 2)" != opens ] || n=$((n + 1)); sleep 1; done
echo "      $(busy) connections, more than it has room for, from many addresses: the laptop got through $n times of 8, a second apart"
wait $!; sleep 7; is "$(opens quince 2)" opens "and after them"
is "$(busy)" 0 "of them left"
is "$(listener)" "$first" "its listener, the same process as before"
is "$(podman logs ktp-public 2>&1 | grep -vc 'POST /rec/')" 0 "lines about it in the log"
echo "== the laptop is reported stolen"
t public gone quince; is "$(opens quince 2)" shut "its key is gone"
is "$(podman exec ktp-public sh -c 'ls /db/machines | grep -c quince')" 0 "files of it left"
is "$(opens lime)" opens "the server at home, meanwhile"
from=$(date +%s); podman stop -t 10 ktp-public >/dev/null; is $(($(date +%s) - from < 5)) 1 "it stops at once"
[ $bad = 0 ] && echo PASSED || echo FAILED
exit $bad
