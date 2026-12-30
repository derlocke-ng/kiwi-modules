#!/bin/bash
# Drill: a night of the offsite copy that is cut off in the middle of a pack, with the real rclone against its own SFTP and WebDAV
# servers, with and without encrypted names. As root on a lab machine that has the images and no internet need.
#   tests/live/offsite-half.sh [WORKDIR] [OLD-SCRIPT.j2]   (from the checkout; podman, python3 with PyYAML and Jinja2, ssh-keyscan; 1 GB free)
# Checked for each place: what the cut left there; the whole repository comes back by hand (restore) and by itself (first); a young half
# file stays, one a day old goes after a night that ended well, and nothing else does. OLD-SCRIPT: what that one does instead, only said.
# To WebDAV rclone writes under the real name at once. What is cut off there is a pack that no index names, so restic passes it over, and
# its next prune takes it away: here it may come along, and only it.
set -u
src=$PWD; W=${1:-/var/tmp}; old=${2:-}; D=$(mktemp -d "$W/half-XXXXXX"); n=kiwi-half-$$; bad=0; img=docker.io/rclone/rclone:1.76.1
end() { podman rm -f -i -t 0 $n >/dev/null 2>&1; rm -rf "$D"; }
trap end EXIT
ok() { if [[ $1 == 0 ]]; then echo "  ok   $2"; else echo "  BAD  $2"; bad=1; fi; }
cat > "$D/render.py" <<'P'
import os, re, sys
src, d, url, names, tpl = sys.argv[1:6]
sys.path.insert(0, src + "/lib")
for k in [k for k in os.environ if k.startswith("KIWI_")]: del os.environ[k]
from kiwimodules import modules
ren = modules.Renderer(); ren.ms.get("backup-server").requires = []
b = ren.render(modules.StackSpec("node", "a.home", ["backup-server"], domain="home", docker_dir=d, vpn_ip="10.9.0.5", module_config={"backup-server": {
    "clients": ["a.home"], "client_hashes": {"a.home": "x"}, "offsite_url": url, "offsite_user": "u", "offsite_password": "p-half", "offsite_key": "copy-key",
    "offsite_until": "", "offsite_bwlimit": "2M"}}))
for rel, (text, mode) in b.files.items():
    if "backup" in rel:
        if names == "plain": text = text.replace("FILENAME_ENCRYPTION=standard", "FILENAME_ENCRYPTION=off").replace("DIRECTORY_NAME_ENCRYPTION=true", "DIRECTORY_NAME_ENCRYPTION=false")
        p = os.path.join(d, rel); os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "w").write(re.sub(r"^nets=.*$", "nets=/nowhere", text, flags=re.M)); os.chmod(p, mode)
P
put() { head -c "$2" /dev/urandom > "$D/new"; local s; s=$(sha256sum < "$D/new" | cut -d' ' -f1); mkdir -p "$R/$1"; mv "$D/new" "$R/$1/$s"; echo "$R/$1/$s"; }     # FOLDER BYTES
night() { bash "$D/d/kiwi/backup-offsite.sh" "$@" > "$D/said" 2>&1; }
there() { (cd "$D/place" && find . -type f -printf '%P\n' | sort); }
# all of the first night's files as they were, and nothing else but the pack that WebDAV has under its real name
all_of() { local extra; extra=$(comm -13 "$D/here" <(sums "$1")) && [[ -z $(comm -23 "$D/here" <(sums "$1")) ]] && [[ -z $extra || $kind == webdav && ${extra##* } == "./data/07/${pack##*/}" ]]; }
sums() { (cd "$1" && find . -type f | xargs sha256sum | sort); }
for kind in sftp webdav; do for names in standard plain; do
    echo "== $kind, names: $names"
    rm -rf "$D/d" "$D/place"; mkdir -p "$D/place/store"; R=$D/d/kn-backup-server/data/a.home; podman rm -f -i -t 0 $n >/dev/null 2>&1
    podman run -d --name $n --network host -v "$D/place:/data:z" $img serve $kind /data --addr 127.0.0.1:22026 --dir-cache-time 1s --user u --pass p-half >/dev/null
    for _ in $(seq 30); do (exec 3<>/dev/tcp/127.0.0.1/22026) 2>/dev/null && break; sleep 0.3; done
    url=http://127.0.0.1:22026/store; [[ $kind != sftp ]] || url=sftp://127.0.0.1:22026/store
    python3 "$D/render.py" "$src" "$D/d" "$url" $names -; [[ -f $D/d/kiwi/backup-offsite.sh ]] || { echo "does not render"; exit 1; }
    mkdir -p "$R"; head -c 155 /dev/urandom > "$R/config"; put keys 400 >/dev/null; for i in 1 2 3 4; do put data/0$i 300000; put snapshots 300; done >/dev/null; put index 3000 >/dev/null
    night; ok $? "a night ($(tail -n 1 "$D/said"))"; there > "$D/first"; sums "$R" > "$D/here"
    pack=$(put data/07 30000000)
    night & p=$!; for _ in $(seq 600); do x=$(comm -13 "$D/first" <(there) | head -n 1); [[ -n $x && $(stat -c %s "$D/place/$x") -gt 3000000 ]] && break; sleep 0.2; done
    kill -9 $p; podman ps --format '{{.ID}} {{.Names}}' --filter ancestor=$img | grep -v " $n\$" | cut -d' ' -f1 | xargs -r podman kill -s KILL >/dev/null; wait $p 2>/dev/null; sleep 2
    x=$(comm -13 "$D/first" <(there)); [[ -n $x ]]; ok $? "cut off in the middle of a pack of 30000000 bytes; it left $(for f in $x; do echo "${f: -30} $(stat -c %s "$D/place/$f")"; done | tr '\n' ' ')"
    # the pack is taken away by a clean-up, and the machine is lost with its store
    night pruning a.home; rm -f "$pack"; night forgot a.home; night pruned a.home; ok $? "a clean-up took that pack away here"
    if [[ -n $old ]]; then
        cp "$D/d/kiwi/backup-offsite.sh" "$D/this.sh"; cp "$src/modules/backup-server/offsite.sh.j2" "$D/this.j2"; cp "$old" "$src/modules/backup-server/offsite.sh.j2"
        python3 "$D/render.py" "$src" "$D/d" "$url" $names -; cp "$D/this.j2" "$src/modules/backup-server/offsite.sh.j2"
        night restore a.home "$D/back"; echo "  the old script's restore: exit $?, $(grep -ac 'failed to authenticate\|ERROR' "$D/said") errors"; rm -rf "$D/back"; cp "$D/this.sh" "$D/d/kiwi/backup-offsite.sh"
    fi
    night restore a.home "$D/back"; r=$?; [[ $r == 0 ]] && all_of "$D/back"; ok $? "restore by hand brings all of it, and nothing else (exit $r, $(grep -ac ERROR "$D/said") errors)"; rm -rf "$D/back"
    mv "$R" "$D/lost"; rm -f "$D"/d/kn-backup-server/offsite-{first,last,listed,pending,state}
    night first; r=$?; [[ $r == 0 ]] && all_of "$R"; ok $? "the new store gets all of it by itself (exit $r: $(grep -av NOTICE "$D/said" | tail -n 1 | cut -c1-150))"
    [[ -d $R ]] || mv "$D/lost" "$R"; rm -rf "$D/lost"
    night; ok $? "the next night ($(tail -n 1 "$D/said"))"
    [[ $(comm -13 "$D/first" <(there)) == "$x" ]]; ok $? "leaves the young half file there"
    for f in $x; do touch -d '25 hours ago' "$D/place/$f"; done
    night; ok $? "a day later ($(tail -n 1 "$D/said"))"
    y=$(comm -3 "$D/first" <(there)); [[ -z $y || $kind == webdav && ${y#$'\t'} == "$x" ]]; ok $? "the half file is gone, and nothing else ($(if [[ -z $y ]]; then echo as before the cut; else echo "the pack under its real name: ${y: -30}"; fi))"
    [[ -z $y || $kind == webdav ]] || cat "$D/said"
done; done
exit $bad
