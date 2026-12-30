#!/bin/bash
# Drill: a night of the offsite copy that is cut off in the middle of a pack, with the real rclone against its own SFTP and WebDAV
# servers, with and without encrypted names. As root on a lab machine that has the images and no internet need.
#   tests/live/offsite-half.sh [WORKDIR] [OLD-SCRIPT.j2]   (from the checkout; podman, python3 with PyYAML and Jinja2, ssh-keyscan; 1 GB free)
# Checked for each place: a night before the first backup; a cut in the first night, and the loss after it: nothing to bring back, and a new store goes on; a pack that came
# during a night waits for the next, which is cut off in the middle of it; what the cut left there; the whole repository comes back by hand (restore) and by itself (first); a young half
# file stays, one a day old goes after a night that ended well, and nothing else does. OLD-SCRIPT: what that one does instead, only said.
# To WebDAV rclone writes under the real name at once: what is cut off there stays out by the record of that night, at the edge of one of
# rclone's blocks (it is decrypted then, and short) and in the middle of one; and a pack of the first night that is cut short stops both.
# Then a pack that was whole there is damaged, and its sending again is cut off: no restore comes back without it, and each names it.
# Last, backups that are written while the store is listed: of each one the place has the index only with its pack, the snapshot only with both.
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
cat > "$D/writer.py" <<'P'
import glob, hashlib, os, sys
top, log = sys.argv[1:3]
def put(what, body):
    name = hashlib.sha256(body).hexdigest()
    name = "%s/%s" % (what if what != "data" else "data/" + name[:2], name)
    os.makedirs(os.path.dirname(top + "/" + name), exist_ok=True)
    with open(top + "/" + name, "wb") as f: f.write(body)
    return name
if log == "fill":
    for i in range(1024): put("data", os.urandom(300))
    sys.exit()
runs = []
while not runs: runs = glob.glob("/run/kiwi-offsite.*")
lists = runs[0] + "/all.raw"        # (the list of a night, as it is made)
while not os.path.exists(lists): pass
n = 0
while os.path.exists(lists) and n < 3000:
    n += 1; open(log, "a").write(" ".join(put(what, os.urandom(200)) for what in ("data", "index", "snapshots")) + "\n")
P
put() { head -c "$2" /dev/urandom > "$D/new"; local s; s=$(sha256sum < "$D/new" | cut -d' ' -f1); mkdir -p "$R/$1"; mv "$D/new" "$R/$1/$s"; echo "$R/$1/$s"; }     # FOLDER BYTES
night() { bash "$D/d/kiwi/backup-offsite.sh" "$@" > "$D/said" 2>&1; }
forget_all() { rm -f "$D"/d/kn-backup-server/{offsite-{first,last,listed,pending,state,sending,cut,shrunk,away},offsite-pruned.*,.pruning.*}; }        # (a new machine)
coming() { # BYTES: until that much of a file that was not there is there
    local x; for _ in $(seq 600); do x=$(comm -13 "$D/first" <(there) | while read -r f; do [[ $(stat -c %s "$D/place/$f" 2>/dev/null || echo 0) -gt $1 ]] && echo "$f" && break; done); [[ -z $x ]] || return 0; sleep 0.2; done; }
cut_night() { # a night, killed when more than 3 MB of a file that was not there are there
    local p; night & p=$!; coming 3000000
    kill -9 $p; podman ps --format '{{.ID}} {{.Names}}' --filter ancestor=$img | grep -v " $n\$" | cut -d' ' -f1 | xargs -r podman kill -s KILL >/dev/null; wait $p 2>/dev/null; sleep 2; rm -rf /run/kiwi-offsite.*; }
there() { (cd "$D/place" && if [[ -n $repo ]]; then find "store/$repo" -type f; else find store -type f -size +1k ! -name '*.age*'; fi | sort); }    # (without .gone, where the record of the night is)
all_of() { [[ $(sums "$1") == "$(cat "$D/here")" ]]; }          # the first night's files as they were, and nothing else
sums() { (cd "$1" && find . -type f | xargs sha256sum | sort); }
for kind in sftp webdav; do for names in standard plain; do
    echo "== $kind, names: $names"
    rm -rf "$D/d" "$D/place"; mkdir -p "$D/place/store"; R=$D/d/kn-backup-server/data/a.home; podman rm -f -i -t 0 $n >/dev/null 2>&1
    podman run -d --name $n --network host -v "$D/place:/data:z" $img serve $kind /data --addr 127.0.0.1:22026 --dir-cache-time 1s --user u --pass p-half >/dev/null
    for _ in $(seq 30); do (exec 3<>/dev/tcp/127.0.0.1/22026) 2>/dev/null && break; sleep 0.3; done
    url=http://127.0.0.1:22026/store; [[ $kind != sftp ]] || url=sftp://127.0.0.1:22026/store
    python3 "$D/render.py" "$src" "$D/d" "$url" $names -; [[ -f $D/d/kiwi/backup-offsite.sh ]] || { echo "does not render"; exit 1; }
    mkdir -p "${R%/*}"; night; r=$?; [[ $r == 0 && ! -e $D/d/kn-backup-server/offsite-state && -z $(ls -A "$D/place/store") ]]; ok $? "the first night of a new server without a backup (exit $r: $(tail -n 1 "$D/said"))"
    mkdir -p "$R"; head -c 155 /dev/urandom > "$R/config"; put keys 400 >/dev/null; for i in 1 2 3 4; do put data/0$i 300000; put snapshots 300; done >/dev/null; put index 3000 >/dev/null
    first=$(put data/08 30000000); : > "$D/first"; repo=; cut_night; x=$(there | wc -l); [[ $x -gt 0 ]]; ok $? "the first night is cut off in the middle of a pack; $x files are there"
    rm -f "$first"; mv "$R" "$D/lost"; forget_all; night first; r=$?; [[ $r == 0 && ! -e $R ]] && grep -aq 'no backup of it had been completed' "$D/said"; ok $? "lost after it: nothing to bring back (exit $r: $(grep -a '^a.home' "$D/said" | tail -n 1))"
    rm -rf "$R"; mv "$D/lost" "$R"; forget_all; : > "$D/d/kn-backup-server/offsite-first"
    night; ok $? "a new store's night ($(tail -n 1 "$D/said"))"
    there > "$D/first"; put data/09 9000000 >/dev/null; night & p=$!; coming 1000000; pack=$(put data/07 30000000); wait $p; ok $? "a night while a pack of 30000000 bytes is made here ($(tail -n 1 "$D/said"))"
    repo=$(cd "$D/place/store" && find . -type f | cut -d/ -f2 | sort | uniq -c | sort -n | awk 'END { print $2 }'); there > "$D/first"; mv "$pack" "$D/pack"; sums "$R" > "$D/here"; mv "$D/pack" "$pack"
    [[ $(wc -l < "$D/first") == "$(wc -l < "$D/here")" ]]; ok $? "that pack waits for the next night"
    cut_night
    x=$(comm -13 "$D/first" <(there)); [[ -n $x ]]; ok $? "cut off in the middle of it; it left $(for f in $x; do echo "${f: -30} $(stat -c %s "$D/place/$f")"; done | tr '\n' ' ')"
    # the pack is taken away by a clean-up, and the machine is lost with its store
    night pruning a.home; rm -f "$pack"; night forgot a.home; night pruned a.home; ok $? "a clean-up took that pack away here"
    if [[ -n $old ]]; then
        cp "$D/d/kiwi/backup-offsite.sh" "$D/this.sh"; cp "$src/modules/backup-server/offsite.sh.j2" "$D/this.j2"; cp "$old" "$src/modules/backup-server/offsite.sh.j2"
        python3 "$D/render.py" "$src" "$D/d" "$url" $names -; cp "$D/this.j2" "$src/modules/backup-server/offsite.sh.j2"
        night restore a.home "$D/back"; echo "  the old script's restore: exit $?, $(grep -ac 'failed to authenticate\|ERROR' "$D/said") errors"; rm -rf "$D/back"; cp "$D/this.sh" "$D/d/kiwi/backup-offsite.sh"
    fi
    night restore a.home "$D/back"; r=$?; [[ $r == 0 ]] && all_of "$D/back"; ok $? "restore by hand brings all of it, and nothing else (exit $r, $(grep -ac ERROR "$D/said") errors)"; rm -rf "$D/back"
    if [[ $kind == webdav ]]; then
        truncate -s -100 "$D/place/$x"; night restore a.home "$D/back"; r=$?; [[ $r == 0 ]] && all_of "$D/back"; ok $? "also when the cut is in the middle of a block (exit $r, $(grep -ac ERROR "$D/said") errors: $(tail -n 1 "$D/said" | cut -c1-200))"; rm -rf "$D/back"
        y=$(head -n 400 "$D/first" | xargs -I {} stat -c '%s {}' "$D/place/{}" | sort -n | tail -n 1); y=$D/place/${y#* }; cp -p "$y" "$D/whole"; truncate -s -100 "$y"
        night restore a.home "$D/back"; r=$?; [[ $r != 0 ]] && grep -aq 'a.home: not whole' "$D/said"; ok $? "a pack of the first night cut short stops it (exit $r: $(tail -n 1 "$D/said" | cut -c1-120))"; rm -rf "$D/back"; cp -p "$D/whole" "$y"
    fi
    mv "$R" "$D/lost"; forget_all
    night first; r=$?; [[ $r == 0 ]] && all_of "$R"; ok $? "the new store gets all of it by itself (exit $r: $(grep -av NOTICE "$D/said" | tail -n 1 | cut -c1-150))"
    [[ -d $R ]] || mv "$D/lost" "$R"; rm -rf "$D/lost"
    night; ok $? "the next night ($(tail -n 1 "$D/said"))"
    if [[ $kind == sftp ]]; then
        [[ $(comm -13 "$D/first" <(there)) == "$x" ]]; ok $? "leaves the young half file there"
        for f in $x; do touch -d '25 hours ago' "$D/place/$f"; done
    fi
    night; ok $? "a day later ($(tail -n 1 "$D/said"))"
    y=$(comm -3 "$D/first" <(there)); [[ -z $y ]]; ok $? "the half file is gone, and nothing else (${y:-as before the cut})"
    y=$(there | while read -r f; do stat -c "%s $f" "$D/place/$f"; done | sort -n | tail -n 1); y=${y#* }; there | grep -vxF "$y" > "$D/first"; truncate -s 1000 "$D/place/$y"
    cut_night; x=$(stat -c %s "$D/place/$y" 2>/dev/null); [[ ${x:-0} -lt 9000000 ]]; ok $? "the largest pack was damaged there, and its sending again is cut off: ${x:-nothing} of it under its name"
    night restore a.home "$D/back"; r=$?; [[ $r != 0 ]] && grep -aq '^  data/09/' "$D/said"; ok $? "restore by hand names it (exit $r: $(tail -n 1 "$D/said" | cut -c1-60))"; rm -rf "$D/back"
    printf '#!/bin/bash\n[[ " $* " != *" cat kiwi:.gone/sending/"* ]] || podman stop -t 0 %s >/dev/null\nexec podman "$@"\n' $n > "$D/rt"; chmod 755 "$D/rt"; sed "s#^rt=.*#rt=$D/rt#" "$D/d/kiwi/backup-offsite.sh" > "$D/away.sh"
    bash "$D/away.sh" restore a.home "$D/back" > "$D/said" 2>&1; r=$?; [[ $r == 1 ]] && grep -aq 'unfinished files could not be read: it counts as not restored' "$D/said"; ok $? "the server goes away when its record is read: no restore (exit $r: $(tail -n 1 "$D/said" | cut -c1-110))"; rm -rf "$D/back"
    podman start $n >/dev/null; for _ in $(seq 30); do (exec 3<>/dev/tcp/127.0.0.1/22026) 2>/dev/null && break; sleep 0.3; done
    cp -a "$D/d/kn-backup-server" "$D/kept"; rm -rf "$R"; forget_all; night first; r=$?; [[ $r != 0 && ! -e $R ]] && grep -aq '^  data/09/' "$D/said"; ok $? "lost now, the new store does not come back without it, and names it (exit $r)"
    rm -rf "$D/d/kn-backup-server"; mv "$D/kept" "$D/d/kn-backup-server"; night; ok $? "the store is here: the next night sends it ($(tail -n 1 "$D/said"))"
    night restore a.home "$D/back"; r=$?; [[ $r == 0 ]] && all_of "$D/back"; ok $? "and restore by hand brings all of it (exit $r)"; rm -rf "$D/back"
    python3 "$D/writer.py" "$R" fill; night; ok $? "1024 small packs more ($(tail -n 1 "$D/said"))"
    for x in 1 2 3; do
        rm -f "$D/log"; python3 "$D/writer.py" "$R" "$D/log" & p=$!; night; r=$?; kill $p 2>/dev/null; wait $p; night restore a.home "$D/back"
        got=$(while read -r a b c; do for f in $a $b $c; do [[ -e $D/back/$f ]] && printf 1 || printf 0; done; echo; done < "$D/log" | sort | uniq -c | awk '{ print $2 " " $1 }' | paste -sd ' ')
        [[ $r == 0 && -n $got && ! " $got" =~ \ (001|010|011|101)\  ]]; ok $? "$(wc -l < "$D/log") backups while it was listed (exit $r); pack, index, snapshot there: $got"; rm -rf "$D/back"
    done
done; done
exit $bad
