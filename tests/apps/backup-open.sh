#!/bin/bash
# The backup server's backup-open.sh (Open files…) with the real restic: a repository made here as the backup app makes one
# (a run under NAME.pending, then rewritten to NAME), read in every mode, its password nowhere, a backup and a prune beside it, a
# connection that breaks in the middle of a file. Not in CI: it takes restic's image and a root podman. Kept small (300 MB).
#
#   bash tests/apps/backup-open.sh           (PULL=never: only an image that is here; RT=docker)
set -uo pipefail
cd "$(dirname "$0")/../.." || exit
rt=${RT:-podman}; tmp=$(mktemp -d) || exit 1; fails=0; pw=drill-password-7Q
trap '"$rt" unpause drill-prune >/dev/null 2>&1; "$rt" rm -f drill-prune >/dev/null 2>&1; rm -rf "$tmp"' EXIT
image=$(python3 -c 'import yaml; print(next(s for s in yaml.safe_load(open("modules/backup-server/module.yaml"))["settings"] if s["key"] == "restic_image")["default"])')
[[ ${PULL:-} == never ]] || "$rt" pull -q "$image" >/dev/null || exit 1
python3 - "$tmp" "$rt" "$image" <<'P'
import sys
tmp, rt, image = sys.argv[1:]
s = open("modules/backup-server/backup-open.sh.j2").read().replace("{% raw %}", "").replace("{% endraw %}", "")
s = s.replace("{% include 'backup/unmounted.sh.j2' %}", open("modules/backup/unmounted.sh.j2").read())
for k, v in {"data_path": tmp + "/data", "runtime": rt, "restic_image": image, "container_prefix": "drill"}.items():
    s = s.replace("{{ %s }}" % k, v).replace("{{ %s | shquote }}" % k, v).replace("{{ %s | trim | shquote }}" % k, v)
open(tmp + "/open.sh", "w").write(s)
P
is() { if [[ $2 == "$3" ]]; then echo "ok    $1"; else echo "WRONG $1: ${3:0:200} (wanted ${2:0:200})"; fails=$((fails + 1)); fi; }
D=/source/home/user/docker/knnc-data; src=$tmp/src
mkdir -p "$tmp"/data/lime.home "$src"/alex/files/Photos/Norway "$src"/alex/cache
echo hi > "$src/alex/files/Photos/sun set.jpg"; echo fjord > "$src/alex/files/Photos/Norway/fjord.jpg"; echo secret > "$src/alex/cache/s"
ln -s /etc/passwd "$src/alex/files/link"; echo q > "$src/alex/files/-dash \"q' \$(id) <b>.txt"; : > "$src/alex/files/empty"
head -c 300000000 /dev/urandom > "$src/alex/files/large.bin"
restic() { "$rt" run --rm -i --pull=never --network none --security-opt label=disable -v "$tmp/data/lime.home:/repo" -v "$src:$D:ro" "$image" -r /repo --no-cache "$@" <<<"$pw"; }
"$rt" run --rm -i --pull=never --network none --security-opt label=disable -v "$tmp/data/lime.home:/repo" "$image" -r /repo --no-cache init >/dev/null <<<"$pw"$'\n'"$pw"
run_at="2026-12-26 03:14:00.123456789"
id=$(restic backup --host lime.home.pending --time "$run_at" --tag cloud,bulk "$D" | sed -n 's/^snapshot \([0-9a-f]*\) saved$/\1/p')
restic rewrite --new-host lime.home "$id" >/dev/null
open() { local m=$1; shift; printf '%s\0%s\0%s\0%s\n' "$@" "$pw" | bash "$tmp/open.sh" "$m"; }
full=$(open snapshots lime.home "" "" | python3 -c 'import json,sys; a=json.load(sys.stdin); print(len(a), a[0]["id"], ",".join(a[0]["tags"]), a[0]["hostname"])')
read -r n full tags host <<<"$full"
is "one backup, the unfinished one is not among them" "1 cloud,bulk,rewrite lime.home" "$n $tags $host"
names() { python3 -c 'import json,sys
for x in sys.stdin:
    x = json.loads(x)
    if x.get("message_type") == "node": print(x["type"], x["path"][len(sys.argv[1]):])' "$1"; }
is "ls: the folder itself, then what is right in it" "dir |file /-dash \"q' \$(id) <b>.txt|dir /Photos|file /empty|file /large.bin|symlink /link" "$(open ls lime.home "$full" "$D/alex/files" | names "$D/alex/files" | paste -sd'|')"
is "ls: a folder that is not there says nothing" "" "$(open ls lime.home "$full" "$D/nobody" | names "$D")"
is "ls: nothing behind a link" "" "$(open ls lime.home "$full" "$D/alex/files/link/x" | names "$D")"
several() { local m=$1 p; shift; { printf '%s\0%s\0' lime.home "$full"; for p; do printf '%s\0' "$p"; done; printf '\0%s\n' "$pw"; } | bash "$tmp/open.sh" "$m"; }
one() { several data "f$1" | head -c -15; }           # (a file alone, without the line after it)
is "tree: down to the last file" 4 "$(several tree "$D/alex/files/Photos" | names "$D" | wc -l)"
is "tree: a file and a folder, in the backup's order" "dir /Photos|dir /Photos/Norway|file /Photos/Norway/fjord.jpg|file /Photos/sun set.jpg|file /empty" "$(several tree "$D/alex/files/empty" "$D/alex/files/Photos" | names "$D/alex/files" | paste -sd'|')"
is "file" "hi" "$(one "$D/alex/files/Photos/sun set.jpg")"
is "file: a name of quotes, a dollar and a dash" "q" "$(one "$D/alex/files/-dash \"q' \$(id) <b>.txt")"
is "file: an empty one" "0" "$(one "$D/alex/files/empty" | wc -c)"
several data "f$D/alex/files/Photos/sun set.jpg" "d$D/alex/files/Photos" "f$D/alex/files/empty" > "$tmp/three"
is "a file, a folder as a tar, an empty file: each with its line" "hi|True|Norway,Norway/fjord.jpg,sun set.jpg" "$(python3 -c '
import io, sys, tarfile
a, b, *c = open(sys.argv[1], "rb").read().split(b"\nkiwi-part-end\n")
print(a.decode().strip(), c == [b"", b""], ",".join(sorted(m.name.strip("/") for m in tarfile.open(fileobj=io.BytesIO(b)) if m.name.strip("/"))), sep="|")' "$tmp/three")"
is "a path that is not there ends it: what came before, and no line after it" "hi 1" "$(several data "f$D/alex/files/Photos/sun set.jpg" "f$D/nobody" "f$D/alex/files/empty" 2>/dev/null | python3 -c 'import sys; x = sys.stdin.read(); print(x.split()[0], x.count("kiwi-part-end"))')"
is "a large file whole" "$(sha256sum < "$src/alex/files/large.bin")" "$(one "$D/alex/files/large.bin" | sha256sum)"
code() { "$@" >/dev/null 2>&1; echo $?; }
is "another backup's ID" 1 "$(code open ls lime.home "${full//[0-9]/0}" "$D")"
is "the wrong password: restic's own number" 12 "$(pw=no code open snapshots lime.home '' '')"
is "another machine: no repository" 10 "$(code open snapshots pear.home '' '')"
is "its locks are gone after all of it" 0 "$(find "$tmp/data/lime.home/locks" -type f | wc -l)"
# the password: nowhere but in the pipe (looked for by a file: grep's own argument would be found)
printf '%s\n' "$pw" > "$tmp/pw"
(several data "f$D/alex/files/empty" "f$D/alex/files/large.bin" | { head -c 1000 >/dev/null; sleep 4; }) & sleep 2.5
is "a lock while it reads" 1 "$(find "$tmp/data/lime.home/locks" -type f | wc -l)"
is "the password is in no argument and no environment" "" "$(cat /proc/[0-9]*/cmdline /proc/[0-9]*/environ 2>/dev/null | tr '\0' '\n' | grep -F -f "$tmp/pw")"
is "nor in the container's description" "" "$("$rt" ps -aq --filter name=drill-backup-open | xargs -r "$rt" inspect 2>/dev/null | grep -F -f "$tmp/pw")"
echo more > "$src/alex/files/later.txt"
is "a backup beside it" 0 "$(code restic backup --host lime.home.pending --tag cloud,bulk "$D")"
wait
# (the reader went after 4 s with most of the file unread: the pipe broke, as when the connection breaks)
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do [[ -n $("$rt" ps -aq --filter name=drill-backup-open) ]] || break; sleep 1; done
is "who asked is gone: so is the container" "" "$("$rt" ps -aq --filter name=drill-backup-open)"
is "... and its lock" 0 "$(find "$tmp/data/lime.home/locks" -type f | wc -l)"
# a prune holds the repository alone: said as busy (11) after 15 s, never read without a lock
python3 - "$tmp" "$rt" "$image" <<'P'
import subprocess, sys, time, os
tmp, rt, image = sys.argv[1:]
pw = open(tmp + "/pw").read().strip()
# an exclusive lock as a prune holds it: a prune stopped (SIGSTOP) once its lock is there
p = subprocess.Popen([rt, "run", "--rm", "-i", "--name", "drill-prune", "--network", "none", "--security-opt", "label=disable", "-v", tmp + "/data/lime.home:/repo",
                      image, "-r", "/repo", "--no-cache", "prune", "--max-unused", "0"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
p.stdin.write((pw + "\n").encode()); p.stdin.close()
for _ in range(400):
    if os.listdir(tmp + "/data/lime.home/locks"): break
    time.sleep(0.02)
print("ok    a prune holds it" if subprocess.run([rt, "pause", "drill-prune"], capture_output=True).returncode == 0 else "WRONG the prune was over before it could be held")
P
is "a prune holds the repository: busy" 11 "$(code open snapshots lime.home '' '')"
(sleep 4; "$rt" unpause drill-prune >/dev/null 2>&1) &
is "a file asked for while a prune ends: its bytes and no word of restic's" "hi" "$(one "$D/alex/files/Photos/sun set.jpg")"
"$rt" wait drill-prune >/dev/null 2>&1
is "after it: opened again" 0 "$(code open snapshots lime.home '' '')"
export KIWI_RUN=$tmp/run; mkdir -p "$KIWI_RUN"
several data "f$D/alex/files/large.bin" > >(head -c 1000 >/dev/null; sleep 40) 2>"$tmp/why" & slow=$!; sleep 4
began=$(date +%s); is "a lock while somebody slow reads" 1 "$(find "$tmp/data/lime.home/locks" -type f | wc -l)"
( exec 7>>"$KIWI_RUN/kiwi-backup-want-lime.home.lock" 6>>"$KIWI_RUN/kiwi-backup-read-lime.home.lock"; flock -w 60 7; flock -w 60 6
  is "a prune wants the repository: the reader is gone, and its lock" 0 "$(find "$tmp/data/lime.home/locks" -type f | wc -l)"; is "meanwhile nothing new begins" 11 "$(code open snapshots lime.home '' '')"; exit "$fails" ) || fails=$((fails + 1))
took=$(($(date +%s) - began)); is "within 15 s, however slow the reader ($took s)" 1 "$((took < 15))"; wait "$slow"; is "why" 1 "$(grep -c 'being pruned' "$tmp/why")"
echo "UUID=x $tmp/data xfs defaults,nofail 0 0" > "$tmp/fstab"
is "the disk is not mounted" 66 "$(KIWI_FSTAB=$tmp/fstab code open snapshots lime.home '' '')"
if (( fails )); then echo "backup-open: $fails WRONG"; exit 1; fi
echo "backup-open: all as it should be, with $image"
