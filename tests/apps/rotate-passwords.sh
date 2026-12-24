#!/bin/bash
# The passwords a new seed changes in the apps (module.yaml, `rotate:` with a command), tried with the apps' own images: the
# command of the module is run in the running app, then the new password must sign in and the old one not; a second run changes
# nothing, and with a password a person set the command changes nothing and says so. Not in CI: the images are several GB, and an app takes minutes to start.
#
#   tests/apps/rotate-passwords.sh [paperless|immich|firefox-sync|cloud]...
set -euo pipefail
cd "$(dirname "$0")/../.."
pod=kiwi-rotate-$$; fails=0
trap 'podman pod rm -f "$pod" >/dev/null 2>&1 || true' EXIT
OLD=OldOldOldOldOldOldOldOldOldOld12; NEW=NewNewNewNewNewNewNewNewNewNew34; OWN=TheirOwnOneOfTheirOwn56

setting() { # MODULE KEY WHAT(run|default) [STEP]
    python3 - "$@" <<'E'
import sys, yaml
module, key, what = sys.argv[1:4]
s = next(s for s in yaml.safe_load(open("modules/%s/module.yaml" % module))["settings"] if s["key"] == key)
r = s.get("rotate")
print(s["default"] if what == "default" else (r[int(sys.argv[4])] if isinstance(r, list) else r)["run"])
E
}
rotate() { # CONTAINER MODULE KEY OLD NEW [STEP]   — as kiwi-server runs it (rotate.in_place)
    printf '%s\n%s\n' "$5" "$4" | OLD='' NEW='' bash -c \
        'IFS= read -r NEW; IFS= read -r OLD; export NEW OLD; exec podman exec -e NEW -e OLD "$1" sh -c "$2"' _ "$pod-$1" "$(setting "$2" "$3" run "${6:-}")"
}
run() { # NAME ARG...   — a container of the pod
    local n=$1; shift; podman run -d --pull=missing --pod "$pod" --name "$pod-$n" "$@" >/dev/null
}
start() { podman pod rm -f "$pod" >/dev/null 2>&1 || true; podman pod create --name "$pod" --network none >/dev/null; }
until_ok() { local i; for ((i = 0; i < 200; i++)); do "$@" >/dev/null 2>&1 && return 0; sleep 3; done; echo "never: $*" >&2; podman logs --tail 20 "$pod-$app" >&2; return 1; }
is() { # WHAT yes|no COMMAND...
    local what=$1 want=$2 got=no; shift 2; "$@" >/dev/null 2>&1 && got=yes
    if [[ $got == "$want" ]]; then echo "ok   $app: $what"; else echo "FAIL $app: $what"; fails=$((fails + 1)); fi
}
theirs() { local rc=0; rotate "$@" || rc=$?; [[ $rc == 77 ]]; }      # only a person can change it
account() { # CONTAINER MODULE KEY   — `login PASSWORD` and `set_own` are the app's
    is "the password of before signs in" yes login "$OLD"
    is "the command runs" yes rotate "$1" "$2" "$3" "$OLD" "$NEW"
    is "the new password signs in" yes login "$NEW"
    is "the one of before does not" no login "$OLD"
    is "a second run is harmless" yes rotate "$1" "$2" "$3" "$OLD" "$NEW"
    is "and changes nothing" yes login "$NEW"
    set_own
    is "a password of their own signs in" yes login "$OWN"
    is "the command leaves it and says that it is theirs" yes theirs "$1" "$2" "$3" "$NEW" "$OLD"
    is "and it still signs in" yes login "$OWN"
    is "without the value of before it changes nothing and says so" no rotate "$1" "$2" "$3" "" "$NEW"
}
database() { # CONTAINER MODULE KEY USER DATABASE [STEP]   — over the network, where the password is asked for
    in_db() { podman exec -e PGPASSWORD="$1" "$pod-$db" psql -h "$ip" -U "$user" -d "$name" -c 'select 1'; }
    local db=$1 user=$4 name=$5 ip=::1
    podman exec "$pod-$db" sh -c 'sed -i "s/^host .*127.0.0.1.*trust/#&/; s/^host .*::1.*trust/#&/" "${PGDATA:-/var/lib/postgresql/data}/pg_hba.conf"'
    podman exec "$pod-$db" psql -U "$user" -d "$name" -qc 'select pg_reload_conf()' >/dev/null; ip=127.0.0.1; sleep 1
    is "the database takes the password of before" yes in_db "$OLD"
    is "the command runs" yes rotate "$db" "$2" "$3" "$OLD" "$NEW" "${6:-}"
    is "the database takes the new one" yes in_db "$NEW"; is "not the one of before" no in_db "$OLD"
    is "a second run is harmless" yes rotate "$db" "$2" "$3" "$OLD" "$NEW" "${6:-}"
}

paperless() {
    django() { podman exec -w /usr/src/paperless/src -e P="$1" "$pod-paperless" python3 manage.py shell -c "$2" >/dev/null; }
    # (its API takes five logins a minute)
    login() { django "$1" 'import os, sys; from django.contrib.auth import authenticate; sys.exit(authenticate(username="admin", password=os.environ["P"]) is None)'; }
    set_own() { django "$OWN" 'import os; from django.contrib.auth.models import User; u = User.objects.get(username="admin"); u.set_password(os.environ["P"]); u.save()'; }
    run redis "$(setting paperless redis_image default)"
    run paperless-db -e POSTGRES_USER=paperless -e POSTGRES_DB=paperless -e POSTGRES_PASSWORD="$OLD" "$(setting paperless db_image default)"
    until_ok podman exec "$pod-paperless-db" pg_isready -q -h 127.0.0.1
    run paperless -e PAPERLESS_ADMIN_USER=admin -e PAPERLESS_ADMIN_PASSWORD="$OLD" -e PAPERLESS_REDIS=redis://127.0.0.1:6379 \
        -e PAPERLESS_DBENGINE=postgresql -e PAPERLESS_DBHOST=127.0.0.1 -e PAPERLESS_DBNAME=paperless -e PAPERLESS_DBUSER=paperless \
        -e PAPERLESS_DBPASS="$OLD" -e PAPERLESS_SECRET_KEY=abcdefghijklmnopqrstuvwxyz123456 "$(setting paperless image default)"
    until_ok podman exec "$pod-paperless" curl -fsS -o /dev/null -d username=admin -d "password=$OLD" http://127.0.0.1:8000/api/token/
    account paperless paperless admin_password
    django "$OLD" 'import os; from django.contrib.auth.models import User; u = User.objects.get(username="admin"); u.set_password(os.environ["P"]); u.username = "boss"; u.save()'
    is "the admin has another name: the command says so" yes theirs paperless paperless admin_password "$OLD" "$NEW"
    database paperless-db paperless db_password paperless paperless
}

immich() {
    ask() { podman exec -i "$pod-immich" node -e 'const [path, body, token, method] = process.argv.slice(1);
        fetch("http://127.0.0.1:2283/api" + path, {method: method || "POST", body, headers: {"Content-Type": "application/json", ...(token ? {Authorization: "Bearer " + token} : {})}})
        .then(async r => { console.log(await r.text()); process.exit(r.ok ? 0 : 1) }, () => process.exit(1))' "$@"; }
    login() { ask /auth/login "{\"email\":\"admin@photos.lab\",\"password\":\"$1\"}"; }
    set_own() { local t; t=$(login "$NEW" | python3 -c 'import json,sys; print(json.load(sys.stdin)["accessToken"])')
        ask /auth/change-password "{\"password\":\"$NEW\",\"newPassword\":\"$OWN\"}" "$t" >/dev/null; }
    run redis "$(setting immich redis_image default)"
    run immich-db -e POSTGRES_USER=immich -e POSTGRES_DB=immich -e POSTGRES_PASSWORD="$OLD" "$(setting immich db_image default)"
    until_ok podman exec "$pod-immich-db" pg_isready -q -h 127.0.0.1
    run immich -e DB_HOSTNAME=127.0.0.1 -e DB_USERNAME=immich -e DB_PASSWORD="$OLD" -e DB_DATABASE_NAME=immich -e REDIS_HOSTNAME=127.0.0.1 \
        -e IMMICH_MACHINE_LEARNING_ENABLED=false -e KIWI_ADMIN_EMAIL=admin@photos.lab "$(setting immich image default)"
    until_ok ask /auth/admin-sign-up "{\"email\":\"admin@photos.lab\",\"password\":\"$OLD\",\"name\":\"Admin\"}"
    account immich immich admin_password
    local t; t=$(login "$OWN" | python3 -c 'import json,sys; print(json.load(sys.stdin)["accessToken"])')
    ask /users/me '{"email":"boss@photos.lab"}' "$t" PUT >/dev/null
    is "the admin has another address: the command says so" yes theirs immich immich admin_password "$OWN" "$NEW"
    is "and the password is the one it had" yes ask /auth/login "{\"email\":\"boss@photos.lab\",\"password\":\"$OWN\"}"
    database immich-db immich db_password immich immich
}

firefox-sync() {
    run ffsync-db -e POSTGRES_USER=sync -e POSTGRES_DB=syncserver -e POSTGRES_PASSWORD="$OLD" "$(setting firefox-sync postgres_image default)"
    until_ok podman exec "$pod-ffsync-db" pg_isready -q -h 127.0.0.1
    database ffsync-db firefox-sync db_password sync syncserver
}

cloud() { # Nextcloud installed with SQLite in the image AIO runs; Talk's settings without Talk (the command reads and writes app settings)
    occ() { podman exec -e OC_PASS="${P:-}" "$pod-cloud" su-exec www-data php /var/www/html/occ "$@"; }
    login() { podman exec -e P="$1" "$pod-cloud" su-exec www-data php -r 'require "/var/www/html/lib/base.php"; exit(\OCP\Server::get(\OCP\IUserManager::class)->checkPassword("admin", getenv("P")) ? 0 : 1);'; }
    set_own() { P=$OWN occ user:resetpassword --password-from-env admin >/dev/null; }
    turn() { [[ $(occ config:app:get spreed turn_servers) == *"$1"* && $(occ config:app:get spreed turn_servers) == *hand-made-one* ]]; }
    signal() { [[ $(occ config:app:get spreed signaling_servers) == *"$1"* ]]; }
    run cloud --entrypoint sleep "${KIWI_CLOUD_IMAGE:-ghcr.io/nextcloud-releases/aio-nextcloud:latest}" infinity
    podman exec "$pod-cloud" sh -c 'mkdir -p /var/www/html /tmp/data && cp -r /usr/src/nextcloud/. /var/www/html/ && rm -f /var/www/html/config/redis.config.php; mkdir -p /var/www/html/custom_apps; chown -R www-data /var/www/html /tmp/data'
    occ maintenance:install --admin-user admin --admin-pass "$OLD" --data-dir /tmp/data >/dev/null
    account cloud cloud admin_password
    is "Talk is not there: both commands run" yes eval 'rotate cloud cloud turn_secret "$OLD" "$NEW" && rotate cloud cloud signaling_secret "$OLD" "$NEW"'
    occ config:app:set spreed turn_servers --value "[{\"schemes\":\"turn\",\"server\":\"a:3478\",\"secret\":\"$OLD\",\"protocols\":\"udp,tcp\"},{\"server\":\"b:3478\",\"secret\":\"hand-made-one\"}]" >/dev/null
    occ config:app:set spreed signaling_servers --value "{\"servers\":[{\"server\":\"https://a\",\"verify\":true}],\"secret\":\"$OLD\"}" >/dev/null
    is "the TURN secret's command runs" yes rotate cloud cloud turn_secret "$OLD" "$NEW"; is "Talk has it, and the server entered by hand stays" yes turn "$NEW"
    is "the signaling secret's command runs" yes rotate cloud cloud signaling_secret "$OLD" "$NEW"; is "Talk has it" yes signal "$NEW"
    is "twice is harmless" yes rotate cloud cloud turn_secret "$OLD" "$NEW"; is "and it stays" yes turn "$NEW"
    is "a TURN secret that is neither is said" yes theirs cloud cloud turn_secret "$OWN" "$OLD"; is "and it stays" yes turn "$NEW"
    is "a signaling secret that is neither is said" yes theirs cloud cloud signaling_secret "$OWN" "$OLD"; is "and it stays" yes signal "$NEW"
    occ config:system:set dbpassword --value "$OLD" >/dev/null          # (a line that an installation with PostgreSQL has)
    for _ in 1 2; do is "config.php takes the database's password" yes rotate cloud cloud database_password "$OLD" "$NEW" 0; done
    is "and has it" yes podman exec -e P="$NEW" "$pod-cloud" php -r 'include "/var/www/html/config/config.php"; exit($CONFIG["dbpassword"] === getenv("P") ? 0 : 1);'
    is "Nextcloud still answers" yes occ status
    occ config:app:set encryption useMasterKey --value 0 >/dev/null
    is "files encrypted for each user: the password keeps its value and counts as the old one" no rotate cloud cloud admin_password "$OWN" "$NEW"; is "and signs in" yes login "$OWN"
    is "one of their own is theirs there too" yes theirs cloud cloud admin_password "$OLD" "$NEW"
}

[[ $# -gt 0 ]] || set -- paperless immich firefox-sync cloud
for app in "$@"; do start; "$app"; done
[[ $fails == 0 ]] || { echo "$fails failed"; exit 1; }
echo "all ok"
