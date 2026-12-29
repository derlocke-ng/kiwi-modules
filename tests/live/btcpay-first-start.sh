#!/bin/bash
# Drill: who can be BTCPay's first user, and who gets into its database. BTCPay's four real images as the app starts them, on a chain of
# their own (regtest), looked at from outside every half second. On a lab machine, as root; the images are 2 GB.
#   tests/live/btcpay-first-start.sh [WORKDIR] [EARLIER-CHECKOUT]     (the checkout is the folder it is run from; podman, python3 with PyYAML and Jinja2)
# Checked: with a public name nobody outside ever sees the page to register; the admin of the settings gets in; a restore without the mark, and
# an admin without a password in the settings, are found; no admin and no password: closed; the database asks a neighbour for the password.
# A database of PostgreSQL 13 is upgraded by the image, keeps its data and has the password of the settings afterwards.
# With an earlier checkout: a BTCPay it made goes on after the update, with its admin and its data.
set -eu
src=$PWD; D=${1:-/work/btcpay-first}; old=${2:-}; mkdir -p "$D"; D=$(mktemp -d "$D/run-XXXXXX"); n=kiwi-pay-$$; bad=0
# (one after the other: `podman rm` of several at once waited 20 seconds for each, and left the one whose network they share)
end() { for c in btcpay btcpay-nbxplorer btcpay-bitcoind btcpay-db 13 net; do podman rm -f -i -v -t 5 $n-$c >/dev/null 2>&1 || true; done; }
trap end EXIT
cat > "$D/render.py" <<'P'
"""render.py CHECKOUT DIR PREFIX SETTINGS: the files of the app into DIR, and a podman line for each container."""
import json, os, shlex, sys
src, d, n, extra = sys.argv[1], sys.argv[2], sys.argv[3], json.loads(sys.argv[4])
sys.path.insert(0, src + "/lib")
for k in [k for k in os.environ if k.startswith("KIWI_")]: del os.environ[k]
from kiwimodules import modules
pay = dict({"network": "regtest", "admin_password": "Admin-päss😀1", "pay_hostname": "pay.example.org", "db_password": "db-pass;1"}, **extra)
pay = {k: v for k, v in pay.items() if k in {s.key for s in modules.discover().get("btcpay").settings}}
cfg = {"vpn-client": {"vpn_provider": "mullvad", "wireguard_private_key": "made-up", "wireguard_addresses": "10.66.1.2/32"},
       "reverse-proxy": {"public": True, "via": ["10.8.0.1"]}, "btcpay": pay}
b = modules.Renderer().render(modules.StackSpec("node", "box.home", list(cfg), domain="home", vpn_ip="10.8.0.2", module_config=cfg, docker_dir=d, runtime="docker"))
for rel, (text, mode) in b.files.items():
    if rel.startswith("kn-btcpay/"):
        os.makedirs(os.path.dirname(d + "/" + rel), exist_ok=True)
        open(d + "/" + rel, "w").write(text if isinstance(text, str) else text.decode()); os.chmod(d + "/" + rel, mode)
for name in ("db", "bitcoind", "nbxplorer", ""):
    name = "btcpay" + ("-" + name if name else ""); s = b.compose["services"]["kn-" + name]
    a = ["podman", "run", "-d", "--name", n + "-" + name, "--network", "container:%s-net" % n, "--restart", "unless-stopped"]
    for e in s["environment"]: a += ["-e", e.replace("$$", "$")]
    for v in s["volumes"]:
        if not os.path.exists(v.split(":")[0]): os.makedirs(v.split(":")[0])
        a += ["-v", v]
    if s.get("entrypoint"): a += ["--entrypoint", json.dumps(s["entrypoint"])]
    print(shlex.join(a + [s["image"]] + [c.replace("$$", "$") for c in s.get("command", [])]) + " >/dev/null")
P
podman run -d --name $n-net docker.io/library/alpine:3.22 sleep infinity >/dev/null
ip=$(podman inspect $n-net --format '{{.NetworkSettings.IPAddress}}'); mark=$D/kn-btcpay/btcpay/kiwi-admin
down() { for c in btcpay btcpay-nbxplorer btcpay-bitcoind btcpay-db; do podman rm -f -i -v -t 20 $n-$c >/dev/null; done; }
up() { down; python3 "$D/render.py" "$1" "$D" $n "${2:-{\}}" > "$D/run.sh"; bash "$D/run.sh"; }      # CHECKOUT [SETTINGS]
fresh() { down; rm -rf "${D:?}/kn-btcpay"; }
page() { curl -s -m 5 -o /dev/null -w '%{redirect_url}' "http://$ip:49392/" || true; }
seen() { # SECONDS: what a stranger saw, each once, until there is a page to log in
    local i now all=
    for ((i = 0; i < $1 * 2; i++)); do
        case $(page) in *register*) now=register ;; *login*) now=login ;; *) now=closed ;; esac
        [[ " $all " == *" $now "* ]] || all="$all${all:+ }$now"
        [ $now != login ] || break; sleep 0.5
    done
    echo "$all"
}
me() { curl -s -m 9 -o /dev/null -w '%{http_code}' -u "admin@box.home:$1" "http://$ip:49392/api/v1/users/me" || true; }
db() { podman run --rm --network container:$n-net -e PGPASSWORD="$1" --entrypoint psql "$(podman inspect $n-btcpay-db --format '{{.ImageName}}')" -h 127.0.0.1 -U postgres -Atc 'select 1' 2>/dev/null || echo no; }
say() { if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "WRONG $1: $2 instead of $3"; bad=1; fi; }
up "$src";                                          say "new: closed, then the login page" "$(seen 120)" "closed login"
say "the admin of the settings gets in" "$(me Admin-päss😀1) $(ls "$mark")" "200 $mark"
say "and its first login was tried" "$(podman logs $n-btcpay 2>&1 | grep '^kiwi:' | cut -c1-40 | tail -1)" "kiwi: made the admin admin@box.home"
say "the database: without a password, a wrong one, the right one" "$(db '') $(db x) $(db 'db-pass;1')" "no no 1"
up "$src";                                          say "the next start" "$(seen 120)" "closed login"
down; rm "$mark"; up "$src";                        say "a restore without the mark" "$(seen 120) $(ls "$mark")" "closed login $mark"
down; rm "$mark"; up "$src" '{"admin_password": ""}'; say "an admin, and no password in the settings" "$(seen 120) $(me Admin-päss😀1)" "closed login 200"
up "$src" '{"db_password": "other\"p;2"}';          say "another password for the database" "$(seen 120) $(db 'db-pass;1') $(db 'other"p;2')" "closed login no 1"
fresh; up "$src" '{"admin_password": ""}';          say "no admin and no password: closed" "$(seen 60)" "closed"
say "and it says why" "$(podman logs $n-btcpay 2>&1 | grep -c 'Set btcpay.admin_password')" 1
down; rm -rf "${D:?}/kn-btcpay"; mkdir -p "$D/kn-btcpay/postgres"
podman run -d --name $n-13 -e POSTGRES_PASSWORD=before -v "$D/kn-btcpay/postgres:/var/lib/postgresql/data:z" docker.io/library/postgres:13 >/dev/null
until podman exec $n-13 psql -h 127.0.0.1 -U postgres -qc 'create table kept as select 7 as n' 2>/dev/null; do sleep 1; done
podman stop -t 30 $n-13 >/dev/null; up "$src";      say "a database of PostgreSQL 13" "$(seen 120) $(db before) $(db 'db-pass;1')" "closed login no 1"
say "and it has its data, in the new version" "$(podman exec $n-btcpay-db psql -U postgres -Atc "select n, current_setting('server_version_num')::int / 10000 from kept")" "7|18"
if [ -n "$old" ]; then
    fresh; up "$old"; echo "      the earlier version showed a stranger: $(seen 120)"; sleep 3
    up "$src";                                      say "its admin after the update" "$(seen 120) $(me Admin-päss😀1) $(db '')" "closed login 200 no"
fi
rm -rf "$D"
exit $bad
