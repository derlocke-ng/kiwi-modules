#!/bin/bash
# An app restored from a backup made before the service secrets were rotated, with Paperless's own images: its database's
# files with the first secrets, its containers started with the second ones, as `kiwi-stack restore paperless` leaves them.
# Then the machine's own backup.sh sets what is in force (set_secrets). Not in CI: the images are several GB.
#
#   tests/apps/restore-old-backup.sh        (PULL=never: only images that are here)
set -euo pipefail
cd "$(dirname "$0")/../.."
pod=kiwi-restore-$$ tmp=$(mktemp -d) fails=0
trap 'podman pod rm -f "$pod" >/dev/null 2>&1 || true; podman volume rm -f "$pod" >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT
image() { python3 -c 'import sys, yaml
print(next(s for s in yaml.safe_load(open("modules/paperless/module.yaml"))["settings"] if s["key"] == sys.argv[1])["default"])' "$1"; }
run() { local n=$1; shift; podman run -d --pull="${PULL:-missing}" --pod "$pod" --name "$pod-$n" "$@" >/dev/null; }
up() { # PASSWORDS' NUMBER: the containers as an apply with these secrets makes them, on the same volume
    podman pod rm -f "$pod" >/dev/null 2>&1 || true
    podman pod create --name "$pod" --network none >/dev/null
    run redis "$(image redis_image)"
    # (the database asks for the password on every connection but the socket's, as it does between containers)
    run paperless-db -v "$pod:/var/lib/postgresql" -e POSTGRES_USER=paperless -e POSTGRES_DB=paperless -e POSTGRES_PASSWORD="db-$1" "$(image db_image)"
    until_ok podman exec "$pod-paperless-db" pg_isready -q -h 127.0.0.1
    # shellcheck disable=SC2016
    podman exec "$pod-paperless-db" sh -c 'sed -i "s/^\(host .*\)trust$/\1scram-sha-256/" "$PGDATA/pg_hba.conf"'
    podman exec "$pod-paperless-db" psql -U paperless -d paperless -qc 'select pg_reload_conf()' >/dev/null
    run paperless --restart always -e PAPERLESS_ADMIN_USER=admin -e PAPERLESS_ADMIN_PASSWORD="admin-$1" -e PAPERLESS_REDIS=redis://127.0.0.1:6379 \
        -e PAPERLESS_DBENGINE=postgresql -e PAPERLESS_DBHOST=127.0.0.1 -e PAPERLESS_DBNAME=paperless -e PAPERLESS_DBUSER=paperless \
        -e PAPERLESS_DBPASS="db-$1" -e PAPERLESS_SECRET_KEY=abcdefghijklmnopqrstuvwxyz123456 "$(image image)"
}
until_ok() { local i; for ((i = 0; i < 100; i++)); do "$@" >/dev/null 2>&1 && return 0; sleep 3; done; echo "never: $*" >&2; podman logs --tail 20 "$pod-paperless" >&2; return 1; }
login() { podman exec "$pod-paperless" curl -fsS -o /dev/null -d username=admin -d "password=$1" http://127.0.0.1:8000/api/token/; }
is() { local what=$1 want=$2 got=no; shift 2; "$@" >/dev/null 2>&1 && got=yes
    if [[ $got == "$want" ]]; then echo "ok   $what"; else echo "FAIL $what"; fails=$((fails + 1)); fi; }

# the machine's backup.sh, its functions alone, with its folder and its podman here
PYTHONPATH=lib KIWI_MODULES_HOME=$PWD/modules python3 - "$tmp" <<'E2'
import re, sys
sys.path.insert(0, "tests")
import os, test_render
from kiwimodules import machine
from test_render import SH3
t = test_render.TestRender("test_a_backup_holds_what_the_modules_declare"); t.setUp()
node = {k: v for k, v in SH3["node"].items() if k in ("vpn_ip", "vpn-client", "reverse-proxy", "pub_iface")}
node.update(modules=["vpn-client", "reverse-proxy", "paperless", "backup"], backup={"server": "https://b.home"},
            paperless={"db_password": "db-2", "admin_password": "admin-2"})
machine.Secrets.older_secrets = lambda _s, _h, _m, key: ["db-1" if key == "db_password" else "admin-1"]     # (as kiwi-server knows them)
out = t.render("m", dict(SH3, node=node))
script = open(os.path.join(out, "kiwi/backup.sh")).read()
script = re.sub(r"^DIR=.*$", "DIR=" + sys.argv[1], script, count=1, flags=re.M).split("\nexec 9>")[0]
open(sys.argv[1] + "/backup.sh", "w").write(script)
open(sys.argv[1] + "/secrets", "w").write(open(os.path.join(out, "kiwi/backup/secrets")).read())
os.makedirs(sys.argv[1] + "/holds/paperless")
given = [x.split() for x in open(sys.argv[1] + "/secrets").read().splitlines()]
open(sys.argv[1] + "/holds/paperless/secrets", "w").writelines("%s %s\n" % (k, x[1].split(":")[0]) for _m, k, *x in given)
t.tearDown()
E2
real=$(command -v podman)
mkdir "$tmp/bin"
printf '#!/bin/bash\nfor a; do shift; [[ $a != kn-* ]] || a=%s-${a#kn-}; set -- "$@" "$a"; done\nexec %s "$@"\n' "$pod" "$real" > "$tmp/bin/podman"
chmod +x "$tmp/bin/podman"

up 1
until_ok login admin-1
echo "restored: the data has the first secrets, the containers the second"
up 2
sleep 20
is "before: the app does not log in to its database" no login admin-1
PATH=$tmp/bin:$PATH bash -c '. "$1"; trap - EXIT; set_secrets 300 paperless' _ "$tmp/backup.sh"
until_ok login admin-2
is "the admin signs in with the password in force" yes login admin-2
is "not with the one of the backup" no login admin-1
is "what its data holds is written down" yes cmp <(sort "$tmp/holds/paperless/secrets") <(cut -d' ' -f2- "$tmp/secrets" | cut -d: -f1 | sort)
is "nothing is left to set" no test -e "$tmp/not-set"
exit "$fails"
