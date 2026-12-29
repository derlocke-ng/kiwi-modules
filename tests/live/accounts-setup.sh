#!/bin/bash
# Drill: the accounts setup against a real Kanidm, and coturn with the settings it gets. Made up and on 127.0.0.1: a lab machine with podman.
#   tests/live/accounts-setup.sh [WORKDIR]      (the checkout is the folder it is run from; python3 with PyYAML and Jinja2, or PY="podman run …")
# Kanidm is the version modules/accounts ships. Checked: `setup` ends well, and again when nothing changed and with a client there; what it
# says it set is really in Kanidm; the sign-up page's account goes with the page; a setup without Kanidm fails and leaves no mark.
set -eu
src=$PWD; D=${1:-/work/accounts-setup}; K=docker.io/kanidm; V=${KANIDM:-1.12.4}
umask 077; mkdir -p "$D"; D=$(mktemp -d "$D/run-XXXXXX"); cd "$D"; mkdir data; n=accounts-live-$$
trap 'podman rm -f -i km-accounts '"$n"'-turn >/dev/null 2>&1' EXIT
bad=0; ok() { echo "ok    $1"; }; no() { echo "WRONG $1"; bad=1; }
is() { if eval "$2"; then ok "$1"; else no "$1"; fi; }
image=$(${PY:-python3} "$src/tests/live/render.py" "$D")
cat > data/server.toml <<'T'
bindaddress = "0.0.0.0:8443"
db_path = "/data/kanidm.db"
tls_chain = "/data/chain.pem"
tls_key = "/data/key.pem"
domain = "id.box.home"
origin = "https://id.box.home"
T
mkdir -p km-accounts/data
podman run --rm -v "$D/data:/data:z" $K/server:$V /sbin/kanidmd cert-generate -c /data/server.toml >cert.log 2>&1
start() { podman run -d --name km-accounts --memory 1g -p 127.0.0.1:18443:8443 -v "$D/data:/data:z" -v "$D/data/server.toml:/config/server.toml:ro,z" \
  $K/server:$V /sbin/kanidmd server -c /config/server.toml >/dev/null; for _ in $(seq 60); do curl -fsk -m 2 -o /dev/null https://127.0.0.1:18443/status && return; sleep 1; done; no "Kanidm answers"; }
start
run() { rc=0; t=$(date +%s); sh "$1" "${@:2}" > out.log 2> err.log || rc=$?; echo "      ($1 ${*:2}: status $rc, $(($(date +%s) - t)) s)"; cat err.log; }
mark=km-accounts/data/.kiwi-policy
run accounts.sh setup;                      is "the first setup ends well" '[ $rc = 0 ]'; is "its mark is there" '[ -s $mark ]'
is "the sign-up page has a token" '[ -s km-accounts/signup/token ]'
run accounts.sh setup;                      is "the second, with nothing new, ends well" '[ $rc = 0 ]'
run accounts.sh oauth cloud Cloud https://cloud.box.home https://cloud.box.home/back
is "a service's client is made" '[ $rc = 0 ]'
rm $mark; run accounts.sh setup;            is "all of it again, with a client there, ends well" '[ $rc = 0 ]'; is "its mark is there again" '[ -s $mark ]'
rm $mark; run accounts.sh setup;            is "and once more" '[ $rc = 0 ]'
again() {       # (each setup ends the login before it)
pw=$(podman exec km-accounts kanidmd recover-account idm_admin -c /config/server.toml 2>&1 | grep -o 'new_password[^,}]*' | sed 's/new_password[": ]*//; s/"//g' | tr -d ' \n'); k login >/dev/null 2>&1; }
mkdir cli; k() { podman run --rm --network host -e KANIDM_URL=https://127.0.0.1:18443 -e KANIDM_SKIP_HOSTNAME_VERIFICATION=true -e KANIDM_ACCEPT_INVALID_CERTS=true \
  -e KANIDM_NAME=idm_admin -e KANIDM_PASSWORD="$pw" -v "$D/cli:/root:z" $K/tools:$V kanidm "$@" </dev/null; }
again; k system oauth2 get cloud > client.txt 2>&1
is "the client has the admins' word" 'grep -q "kiwi_roles.*admin" client.txt'; is "and Immich's" 'grep -q "immich_role.*admin" client.txt'
is "nobody is asked for consent" 'grep -q "oauth2_consent_prompt_enable: false" client.txt'
is "everybody has theirs" 'grep -q "kiwi_roles:kiwi_not_admin.*user" client.txt && grep -q "kiwi_roles:idm_all_persons.*network" client.txt'
is "the sign-up page's account is there" 'k service-account get kiwi-signup 2>&1 | grep "name: kiwi-signup" >/dev/null'
run accounts-without.sh setup;              is "a setup without a sign-up page ends well" '[ $rc = 0 ]'; is "the token is gone" '[ ! -e km-accounts/signup/token ]'
again; is "the sign-up page's account too" 'k group get idm_admins 2>&1 | grep "name: idm_admins" >/dev/null && ! k service-account get kiwi-signup 2>&1 | grep "name: kiwi-signup" >/dev/null'
rm -f $mark; podman stop -t 5 km-accounts >/dev/null; run accounts.sh setup
is "without Kanidm it fails" '[ $rc != 0 ]'; is "and leaves no mark" '[ ! -e $mark ]'
# coturn: takes every line of its settings, and its port answers
chmod 644 turnserver.conf
podman run -d --name $n-turn --user 0:0 -v "$D/turnserver.conf:/etc/coturn/turnserver.conf:ro,z" "$image" -c /etc/coturn/turnserver.conf >/dev/null; sleep 4
podman logs $n-turn > turn.log 2>&1; is "coturn runs" '[ "$(podman inspect -f "{{.State.Running}}" $n-turn)" = true ]'
is "and refuses none of its lines" '! grep -iE "bad configuration|wrong address|unknown|cannot|error" turn.log'
is "its port answers" 'podman exec $n-turn sh -c "grep -qi :0D96 /proc/net/udp /proc/net/udp6 /proc/net/tcp /proc/net/tcp6"'
[ $bad != 0 ] || echo "all good ($V)"; exit $bad
