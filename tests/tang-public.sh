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
# Each run has names of its own and takes away those only. (The client last: it has the network of the other two, and is not removed before them)
k=ktp-${w##*.}
end() { podman rm -f -t 1 "$k-home" "$k-public" >/dev/null 2>&1; podman rm -f -t 1 "$k-client" >/dev/null 2>&1; podman volume rm "$k-home" "$k-public" >/dev/null 2>&1; rm -rf "$w"; }
trap end EXIT
is() {
    if [ "$1" = "$2" ]; then echo "ok    $3"
    else echo "FAIL  $3 The check returned '$1' but expected '$2'."; bad=1; fi
}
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
python3 - "$w/out/docker-compose.yml" > "$w/args" <<'P' || exit 1
import sys, yaml
s = yaml.safe_load(open(sys.argv[1]))["services"]["kn-tang-home-public"]
if s.get("entrypoint") != ["/bin/sh"] or s.get("command") != ["/public.sh"]:
    raise SystemExit("The public Tang service must run /bin/sh /public.sh.")
print("\n".join(["--read-only"] * bool(s["read_only"]) + ["--cap-drop=" + c for c in s["cap_drop"]] + ["--cap-add=" + c for c in s["cap_add"]]
                + ["--security-opt=" + o for o in s["security_opt"]] + ["--pids-limit=%d" % s["pids_limit"]]
                + ["--entrypoint=" + s["entrypoint"][0], s["image"]] + s["command"]))
P
mapfile -t args < "$w/args" || exit 1
python3 -B -c "import sys; sys.path.insert(0, '$server/lib'); from kiwiserver import tangkeys; open('$w/keys.sh', 'w').write(tangkeys.SCRIPT)" || exit 2
# both listen on 7500 in namespaces of their own; the client reaches them as home and public on a pod's network without a way out
podman run -d --name "$k-client" --network none --security-opt label=disable --pids-limit 4096 -v "$w/c:/w" -w /w $client sleep 600 >/dev/null || exit 2
public() { podman run -d --name "$k-public" --network "container:$k-client" --security-opt label=disable -v "$k-public:/db" \
    -v "$w/out/kiwi/tang/public.sh:/public.sh:ro" "${args[@]}" >/dev/null || exit 1; }
public
podman run -d --name "$k-home" --network "container:$k-client" --security-opt label=disable -e TANG_PORT=7501 -v "$k-home:/db" "$image" >/dev/null; sleep 3
t() { local n=$1; shift; podman exec -i "$k-$n" sh -s -- "$@" < "$w/keys.sh"; }
c() { podman exec -i "$k-client" bash -c "$@"; }
opens() {
    # Clevis returns 1 for both a missing key and local errors. Record the HTTP result of its own request.
    c '
        curl() { command curl -w "%{stderr}Tang %{http_code} %{url_effective}\n" "$@"; }
        export -f curl
        reply=$(timeout 20 clevis luks pass -d "$1.img" -s "$2" 2>&1 >/dev/null)
        status=$?
        if [ "$status" = 0 ]; then
            echo opens
        elif [ "$status" = 1 ] && grep -q "^Tang 404 http://127[.]0[.]0[.]1:7500/rec/" <<< "$reply" &&
             command curl -fsS --max-time 3 -o /dev/null http://127.0.0.1:7500/adv; then
            echo shut
        else
            exit 1
        fi
    ' _ "$1" "${2:-1}" || echo error
}

echo "== whose keys are there"
t home keys lime quince | while read -r _ name _ adv; do printf '%s' "$adv" > "$w/c/$name.home"; done
t public keys quince fig | while read -r _ name _ adv; do printf '%s' "$adv" > "$w/c/$name.public"; done
# lime, a server: its disk's binding names the public port, as a thief would write it. quince, a laptop: at home (slot 1) and away (slot 2)
c 'set -e; printf pw > pw; for m in lime quince; do truncate -s 32M $m.img; cryptsetup luksFormat -q --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 $m.img pw; done
b() { clevis luks bind -y -k pw -d $1.img tang "{\"url\":\"http://127.0.0.1:$2\",\"adv\":$(cat $1.$3)}" 2>/dev/null; }
b lime 7501 home; b lime 7500 home; b quince 7501 home; b quince 7500 public' || { echo "FAIL  the disks were not bound"; exit 1; }
t home may 1 1 lime quince
is "$(opens lime)" opens "The server unlocks at home."
is "$(opens lime 2)" shut "The public port refuses the server while its home key is active."
is "$(c 'curl -s http://127.0.0.1:7500/adv | jose fmt -j- -Og payload -SyOg keys -Alo-')" 1 "The public service advertises only its signing key."
echo "== a laptop away"
is "$(opens quince)" opens "The laptop unlocks automatically at home."
is "$(opens quince 2)" shut "The public service refuses an on-demand unlock before approval."
t public open 5 quince >/dev/null; sleep 25; is "$(opens quince 2)" opens "The laptop unlocks 25 seconds after approval."
is "$(opens quince 2)" opens "The laptop can ask again immediately through another master."
sleep 22; is "$(opens quince 2)" shut "The public service refuses another request after 20 seconds."
t public open 5 quince >/dev/null; is "$(opens quince 2)" opens "Another approval lets the laptop unlock again."
t public close quince; is "$(opens quince 2)" shut "The public service refuses the laptop after the approval ends."
t public may 1 1 quince; is "$(opens quince 2)" opens "Automatic unlocking works away from home."
t public open 5 quince >/dev/null; is "$(opens quince 2)" opens "Manual approval still works in automatic mode."
sleep 22; is "$(opens quince 2)" opens "Automatic unlocking still works after 20 seconds."
podman rm -f -t 1 "$k-public" >/dev/null; public; sleep 2; is "$(opens quince 2)" shut "The restarted service refuses the laptop before it gets the machine list."
t public may 1 1 quince; is "$(opens quince 2)" opens "The laptop unlocks once the list arrives."
t public whose "$(podman exec "$k-public" cat /db/machines/quince.thp)" | grep -qx quince,; is $? 0 "The service identifies the laptop that asked."
is "$(podman logs "$k-public" 2>&1 | grep -vc 'POST /rec/')" 0 "The log contains only recovery requests."
echo "== a stranger who holds connections"
# Time the image's own BusyBox shell with the client end still open.
c 'exec 3<>/dev/tcp/127.0.0.1/7500 || exit 1
   start=$(date +%s%N)
   timeout 8 cat <&3 >/dev/null || exit 1
   ms=$(( ($(date +%s%N) - start) / 1000000 ))
   (( ms >= 4400 && ms <= 5600 ))' || { echo "FAIL  The image did not close an idle connection in five seconds."; bad=1; }
idle() {
    # Keep every socket open in one shell. Give nc time to accept each one before its listen queue fills.
    c 'for ((i=0; i<$1; i++)); do
           exec {fd}<>/dev/tcp/127.0.0.1/7500 || exit 1
           sleep 0.01 || exit 1
       done
       sleep "$2"' _ "$1" "$2"
}
busy() { podman exec "$k-public" sh -c 'ps -o args | grep -c "^/usr/libexec/tangd"'; }
listener() { podman exec "$k-public" sh -c 'ps -o pid,args | awk "\$2 == \"nc\" {print \$1}"'; }
active() {
    local count
    count=$(busy) && [[ $count =~ ^[0-9]+$ ]] && (( count >= $1 )) && kill -0 "$load" 2>/dev/null
}
under_load() {
    local load i n=0
    idle "$1" "$2" & load=$!
    sleep 2
    if ! active "$3"; then echo "FAIL  Fewer than $3 idle connections reached Tang."; bad=1; fi
    is "$(opens lime)" opens "The home disk unlocks during the load."
    if ! active 1; then echo "FAIL  The load ended before the home check finished."; bad=1; fi
    for ((i=0; i<$4; i++)); do
        if [ "$(opens quince 2)" = opens ] && active 1; then n=$((n + 1)); fi
        sleep 1
    done
    echo "The laptop unlocked on $n of $4 attempts under load."
    if (( n == 0 )); then echo "FAIL  No laptop unlock succeeded under load."; bad=1; fi
    if [ "$1" = 45 ]; then
        sleep 7
        is "$(busy)" 0 "Tang released the idle connections."
    fi
    if ! wait "$load"; then echo "FAIL  The connection generator failed."; bad=1; fi
    sleep 7
    is "$(opens quince 2)" opens "The laptop unlocks after the load."
    is "$(opens lime)" opens "The home disk unlocks after the load."
    is "$(busy)" 0 "No idle connection remains."
}
first=$(listener)
[ -n "$first" ] || { echo "FAIL  Tang has no listener."; exit 1; }
under_load 45 12 40 1
under_load 500 12 100 8
is "$(listener)" "$first" "The same listener survived both loads."
is "$(podman logs "$k-public" 2>&1 | grep -vc 'POST /rec/')" 0 "Idle connections add no log entries."
echo "== the laptop is reported stolen"
t public gone quince; is "$(opens quince 2)" shut "The public service refuses the removed laptop."
is "$(podman exec "$k-public" sh -c 'ls /db/machines | grep -c quince')" 0 "The service keeps no files for the removed laptop."
is "$(opens lime)" opens "The server still unlocks at home."
from=$(date +%s); podman stop -t 10 "$k-public" >/dev/null; is $(($(date +%s) - from < 5)) 1 "The public service stops within five seconds."
[ $bad = 0 ] && echo PASSED || echo FAILED
exit $bad
