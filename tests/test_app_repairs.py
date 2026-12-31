"""What reaches the apps, what they keep and how they start again."""
import contextlib
import fcntl
import json
import os
import shlex
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import quote
import unittest

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
from kiwimodules import modules  # noqa: E402


class Apps(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.renderer = modules.Renderer()

    def stack(self, config, master=False, **kw):
        cfg = {"vpn-server": {}, "reverse-proxy": {"network_mode": "vpn-server"}} if master else {
            "vpn-client": {"vpn_provider": "mullvad", "wireguard_private_key": "test", "wireguard_addresses": "10.66.1.2/32"}}
        cfg.update(config)
        spec = modules.StackSpec("master" if master else "node", "box.home", list(cfg), domain="home",
                                 vpn_ip="10.8.0.1" if master else "10.8.0.2", module_config=cfg, **kw)
        return self.renderer.render(spec)

    def test_stack_folder_owners(self):
        for runtime in ("podman", "docker"):
            for user, uid in (("core", 1000), ("user", 1001)):
                for module, name, folders in (("authenticator", "kn-auth", ["data"]), ("opencloud", "kn-opencloud", ["config", "data"])):
                    with self.subTest(runtime=runtime, uid=uid, module=module), tempfile.TemporaryDirectory() as tmp:
                        key = "app_key" if module == "authenticator" else "admin_password"
                        cfg = {module: {"through_vpn": True, key: "test-secret-value"}}
                        b = self.stack(cfg, runtime=runtime, service_user=user, docker_dir=tmp)
                        svc = yaml.safe_load(b.files["docker-compose.yml"][0])["services"][name]
                        self.assertEqual(svc["user"], "1000:1000")
                        self.assertFalse(svc.get("cap_add") or svc.get("privileged"))
                        self.assertEqual(b.files["docker-compose.yml"][1], 0o600)
                        checks = svc["x-kiwi-check"].split(" && ")
                        self.assertEqual(len(checks), 2)
                        vpn, prepare = checks
                        self.assertIn("/through-vpn.sh has ", vpn)
                        if runtime == "podman":
                            unit = b.quadlets[name + ".container"].splitlines()
                            self.assertIn("User=1000:1000", unit)
                            self.assertNotIn("test-secret-value", "\n".join(unit))
                            self.assertEqual(b.files["kiwi/env/" + name + ".env"][1], 0o600)
                            for cmd in (vpn, prepare):
                                self.assertIn("ExecStartPre=" + cmd, unit)
                        script, mode = b.files[name + "/owner.sh"]
                        self.assertEqual(mode, 0o700)
                        self.assertNotIn("test-secret-value", script)
                        parent = Path(tmp, name)
                        parent.mkdir()
                        parent.chmod(0o755)
                        (parent / "owner.sh").write_text(script)
                        for folder in folders:
                            self.assertIn(name + "/" + folder, b.dirs)
                            (parent / folder).mkdir()

                        # The target machine supplies the IDs. Exercise the real check without requiring root.
                        fake = Path(tmp, "commands")
                        fake.write_text('''id() { [[ "$*" == "-u -- $account" ]] && echo "$account_id"; }
stat() { echo "$folder_id"; }
chown() { [[ $(command stat -c %a .) == 700 ]] && echo "$*"; }
''')
                        def run(owner):
                            env = dict(os.environ, BASH_ENV=str(fake), account=user, account_id=str(uid), folder_id=str(owner))
                            return subprocess.check_output(shlex.split(prepare), env=env, text=True).splitlines()

                        self.assertEqual(run(2345), [])
                        self.assertEqual(run(uid), [] if uid == 1000 else ["-h --from=1001 1000:1000 " + f for f in folders])
                        self.assertEqual(run(1000), [])
                        for folder in folders:
                            key = parent / folder / ".key"
                            key.write_text("existing")
                            key.chmod(0o600)
                        self.assertEqual(run(uid), [])
                        self.assertEqual(key.read_text(), "existing")
                        self.assertEqual(key.stat().st_mode & 0o777, 0o600)
                        (parent / "data").rename(parent / "old")
                        (parent / "empty").mkdir()
                        (parent / "data").symlink_to(parent / "empty")
                        self.assertEqual(run(uid), [])

    def test_stack_folder_owners_on_master_and_external_storage(self):
        master = self.stack({"authenticator": {}}, master=True)
        auth = master.compose["services"]["km-auth"]
        self.assertIn("km-auth/owner.sh", master.files)
        self.assertTrue(auth["x-kiwi-check"].endswith("/km-auth/owner.sh 1000 data"))
        b = self.stack({"opencloud": {"user_id": 1001, "data_dir": "/mnt/files"}})
        svc = b.compose["services"]["kn-opencloud"]
        self.assertEqual(svc["user"], "1001:1001")
        prepare, disk = svc["x-kiwi-check"].split(" && ")
        self.assertEqual(disk, "/usr/local/bin/kiwi-stack mounted /mnt/files")
        self.assertTrue(prepare.endswith("owner.sh 1001 config"))
        self.assertNotIn("/mnt/files", b.files["kn-opencloud/owner.sh"][0])

    def test_review_payment_json(self):
        email, password = '"a"@box.home', 'words: # " $x é\U0001f600\U0001f95d \'q\' \\s <1>\nnext'
        for rt in ("podman", "docker"):
            b = self.stack({"btcpay": dict(admin_email=email, admin_password=password)}, runtime=rt)
            env = dict(s.replace("$$", "$").split("=", 1) for s in b.compose["services"]["kn-btcpay"]["environment"])
            if rt == "podman":
                data, mode = b.files["kiwi/env/kn-btcpay.env"]
                self.assertEqual(mode, 0o600)
                self.assertIn("KIWI_ADMIN_PASSWORD=" + env["KIWI_ADMIN_PASSWORD"], data.splitlines())
            with tempfile.TemporaryDirectory() as tmp:
                said, state = self.run_payment(b.files["kn-btcpay/start.sh"][0], env, tmp)
                self.assertEqual(state["asked"][0], dict(email=email, password=password, isAdministrator=True))
                self.assertTrue(os.path.exists(tmp + "/kiwi-admin"), said)      # (so its login worked, with the same password)
                self.assertNotIn(password.split("\n")[0], said)

    def test_a_backslash_in_the_admins_password_is_one(self):
        b = self.stack({"btcpay": dict(admin_password="as below")})
        env = dict(s.replace("$$", "$").split("=", 1) for s in b.compose["services"]["kn-btcpay"]["environment"])
        # the last two: the password's own \\ud8.. before a half of an emoji is no half of one
        for word in ("a\\ud83d\\ude00 b\\\\\U0001f600", "\\ud8zz\\\\ \\x5c\\", "\\ud83d\udc00 more", "\\ud8zz\udc00 more"):
            with self.subTest(word=ascii(word)), tempfile.TemporaryDirectory() as tmp:
                said, state = self.run_payment(b.files["kn-btcpay/start.sh"][0], dict(env, KIWI_ADMIN_PASSWORD=json.dumps(word)), tmp)
                self.assertEqual(state["asked"][0]["password"], word)
                self.assertTrue(os.path.exists(tmp + "/kiwi-admin"), said)
                self.assertNotIn("ud8", said)

    PAY = r"""
import base64, http.server, json, os, signal, sys
tmp = sys.argv[1]
addr, port = os.environ["BTCPAY_BIND"].split(":")
state = json.load(open(tmp + "/state")) if os.path.exists(tmp + "/state") else {}
state.setdefault("binds", []).append(addr); state.setdefault("asked", [])
if state.get("stubborn"): signal.signal(signal.SIGTERM, signal.SIG_IGN)
def save(): json.dump(state, open(tmp + "/new", "w")); os.replace(tmp + "/new", tmp + "/state")
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def answer(self, code):
        save(); self.send_response(code); self.send_header("Content-Length", "0"); self.end_headers()
    def do_POST(self):
        ask = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        state["asked"].append(ask)
        if state.get("late"): state["late"] -= 1; return self.answer(503)
        if state.get("admin"): return self.answer(401)
        if len(ask["password"]) < 6: return self.answer(422)
        state["admin"] = [ask["email"], ask["password"]]; self.answer(201)
    def do_GET(self):
        login = base64.b64decode(self.headers["Authorization"].split()[1]).decode("utf-8", "surrogatepass")
        self.answer(200 if login == ":".join(state["admin"]) and not state.get("no_login") else 401)
save()
http.server.HTTPServer((addr, int(port)), H).serve_forever()
"""

    def run_payment(self, script, env, tmp, state=None, secs=20):
        """start.sh against a stand-in for BTCPay, until it is open to all and has been asked, or stays closed. What it said, what the stand-in saw."""
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = str(s.getsockname()[1])
        Path(tmp, "pay.py").write_text(self.PAY)
        if state is not None:
            Path(tmp, "state").write_text(json.dumps(state))
        script = (script.replace("/app/docker-entrypoint.sh", "%s %s/pay.py %s" % (sys.executable, tmp, tmp)).replace("49392", port)
                  .replace("/datadir", tmp).replace("sleep 5", "sleep 0.1").replace("{1..150}", "{1..5}"))
        self.assertTrue(script.startswith("#!/bin/bash\n"))
        with open(tmp + "/said", "w") as out:
            p = subprocess.Popen(["bash", "-c", script], stdout=out, stderr=subprocess.STDOUT, start_new_session=True,
                                 env=dict(os.environ, **dict(env, BTCPAY_BIND="0.0.0.0:" + port)))
            try:
                for _ in range(secs * 10):
                    time.sleep(0.1)
                    said = Path(tmp, "said").read_text()
                    seen = json.loads(Path(tmp, "state").read_text()) if os.path.exists(tmp + "/state") else {}
                    # asked, and what came of it: the mark, or why not (on a busy machine that is not half a second later)
                    over = os.path.exists(tmp + "/kiwi-admin") or "could not make" in said or "did not let" in said
                    if "stays closed" in said or (seen.get("binds") or [""])[-1] == "0.0.0.0" and (over or not env["KIWI_ADMIN_PASSWORD"]):
                        break
                time.sleep(0.5)
            finally:
                os.killpg(p.pid, 9)
                p.wait()
        return Path(tmp, "said").read_text(), json.loads(Path(tmp, "state").read_text())

    def pay(self, state=None, mark=False, name="", tor=False, password="Admin-pass-1"):
        """(binds in their order, is the mark there, what was said) of one start, with a public name, a Tor address or neither."""
        proxy = dict(public="example" in name, via=["10.8.0.1"] if "example" in name else [], onion={"pay.box.home": "x.onion"} if tor else {})
        b = self.stack({"btcpay": dict(admin_password=password, pay_hostname=name), "reverse-proxy": proxy})
        env = dict(x.replace("$$", "$").split("=", 1) for x in b.compose["services"]["kn-btcpay"]["environment"])
        with tempfile.TemporaryDirectory() as tmp:
            if mark:
                Path(tmp, "kiwi-admin").touch()
            said, seen = self.run_payment(b.files["kn-btcpay/start.sh"][0], env, tmp, state or {})
            self.assertNotIn(password or "-pass-", said)
            return [x for x in seen["binds"]], os.path.exists(tmp + "/kiwi-admin"), said

    def test_strangers_reach_the_payment_page_only_once_it_has_an_admin(self):
        both = ["127.0.0.1", "0.0.0.0"]
        there = {"admin": ["me@box.home", "changed since"]}
        for what in (dict(name="pay.example.org"), dict(tor=True)):
            with self.subTest(what=what):
                self.assertEqual(self.pay(**what)[:2], (both, True))
                self.assertEqual(self.pay(dict(late=3), **what)[:2], (both, True))           # it was still starting
                self.assertEqual(self.pay(there, **what)[:2], (both, True))                  # an earlier version, or a restore, without the mark
                self.assertEqual(self.pay(there, password="", **what)[:2], (both, True))     # made by hand: nobody is locked out
                self.assertEqual(self.pay(there, mark=True, **what)[:2], (["0.0.0.0"], True))
                for word in ("", "short"):
                    binds, mark, said = self.pay(password=word, **what)
                    self.assertEqual((binds, mark), (["127.0.0.1"], False))
                    self.assertIn("btcpay.admin_password", said)
                self.assertEqual(self.pay(dict(stubborn=True), **what)[:2], (both, True))    # one that does not end when it is asked
                binds, mark, said = self.pay(dict(no_login=True), **what)                    # all the same there is an admin now, and it is asked again
                self.assertEqual((binds, mark), (both, True))
                self.assertIn("did not let the new admin in", said)

    def test_inside_the_network_the_payment_page_opens_at_once(self):
        for name in ("", "shop.box.home"):
            self.assertEqual(self.pay(name=name)[:2], (["0.0.0.0"], True))
        binds, mark, said = self.pay(password="")
        self.assertEqual((binds, mark), (["0.0.0.0"], False))
        self.assertIn("the first account made on the page becomes the admin", said)

    def test_the_payment_database_asks_for_its_password(self):
        """Every app behind the VPN client shares 127.0.0.1 with it (downloader, Tor). The image's own pg_hba.conf lets all of them in."""
        password = "a;b=c' \"d\" $x \\e"
        for rt in ("podman", "docker"):
            b = self.stack({"btcpay": dict(db_password=password)}, runtime=rt)
            svcs = b.compose["services"]
            hba = [line.split() for line in b.files["kn-btcpay/pg_hba.conf"][0].splitlines() if not line.startswith("#")]
            self.assertEqual([(x[0], x[-1]) for x in hba], [("local", "trust"), ("host", "scram-sha-256")])
            self.assertIn("hba_file=/kiwi-pg_hba.conf", svcs["kn-btcpay-db"]["command"])
            self.assertNotIn("trust", str(svcs["kn-btcpay-db"]))
            env = {s: dict(x.replace("$$", "$").split("=", 1) for x in svcs[s]["environment"]) for s in svcs if s.startswith("kn-btcpay")}
            self.assertEqual(env["kn-btcpay-db"]["POSTGRES_PASSWORD"], password)
            for svc, key in (("kn-btcpay-nbxplorer", "NBXPLORER_POSTGRES"), ("kn-btcpay", "BTCPAY_POSTGRES"), ("kn-btcpay", "BTCPAY_EXPLORERPOSTGRES")):
                self.assertIn(';Password="a;b=c\' ""d"" $x \\e";', env[svc][key])
                if rt == "podman":
                    self.assertNotIn("Password", b.quadlets[svc + ".container"])
            self.assertNotIn(password, str(b.files["kn-btcpay/db.sh"]))

    def run_database(self, server, minute=60, password="pass-of-today;'1", entry="docker-entrypoint.sh"):
        """db.sh with a stand-in for PostgreSQL: a socket, a port at 127.0.0.1 and an account's password, each a file SERVER makes and changes."""
        script = self.stack({"btcpay": dict(db_password=password)}).files["kn-btcpay/db.sh"][0]
        with tempfile.TemporaryDirectory() as tmp:
            script = script.replace("/scripts/", tmp + "/")
            for name, body in ((entry, server), ("psql", """
case "$*" in
    *"-h 127.0.0.1 "*) [ -e "$T/port" ] || { echo "psql: error: connection refused" >&2; exit 2; }
        [ "$PGPASSWORD" = "$(cat "$T/role")" ] || { echo "psql: error: password authentication failed" >&2; exit 2; } ;;
    *) [ -e "$T/socket" ] || exit 2; grep -q "ALTER USER postgres PASSWORD :'pw';" && printf %s "$POSTGRES_PASSWORD" > "$T/role"; echo >> "$T/set" ;;
esac""")):
                Path(tmp, name).write_text("#!/bin/bash\n" + body + "\n")
                os.chmod(os.path.join(tmp, name), 0o755)
            with open(tmp + "/said", "w") as out:
                p = subprocess.Popen(["bash", "-c", script.replace(" -ge 60 ", " -ge %d " % minute).replace("pause=5", "pause=0.2"), "db.sh", "postgres"],
                                     stdout=out, stderr=out, start_new_session=True,
                                     env=dict(os.environ, T=tmp, PATH=tmp + ":" + os.environ["PATH"], POSTGRES_PASSWORD=password))
                try:
                    code = p.wait(20)
                finally:
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(p.pid, 9)                 # (a container ends with its first process, and the loop with it)
            said = Path(tmp, "said").read_text()
            self.assertNotIn("pass-of-today", said)
            return code, said, *(Path(tmp, x).read_text() if os.path.exists(tmp + "/" + x) else "" for x in ("role", "set"))

    def test_the_payment_database_has_the_password_in_the_server_that_stays(self):
        # the first server is only for an upgrade, and what it had is lost: the role comes back as it was before
        code, said, role, tried = self.run_database("""
echo before > "$T/role"; touch "$T/socket"; sleep 0.7; rm "$T/socket"
echo before > "$T/role"; sleep 0.3; touch "$T/socket" "$T/port"; sleep 1.5; wc -l < "$T/set" > "$T/then"; sleep 0.8; [ "$(wc -l < "$T/set")" = "$(cat "$T/then")" ]""")
        self.assertEqual((code, said, role), (0, "", "pass-of-today;'1"))       # (and it stops once the login works)

    def test_an_upgrade_of_the_payment_database_has_a_folder_to_write_to(self):
        # pg_upgrade writes where it is started, and that was /: read only for everybody under podman
        code, said, role, tried = self.run_database('echo "$PWD $*"', entry="migrate-docker-entrypoint.sh")
        self.assertEqual((code, said), (0, "/tmp postgres\n"))

    def test_a_payment_database_that_never_takes_its_password_says_so_once(self):
        code, said, role, tried = self.run_database('sleep 3', minute=1)
        self.assertRegex(said, r"\Akiwi: after a minute .* Last answer: psql: error: connection refused\n\Z")
        code, said, role, tried = self.run_database('echo started >&2', password="")
        self.assertEqual((code, tried), (1, ""))
        self.assertRegex(said, r"\Akiwi: btcpay.db_password is empty.*\n\Z")

    def test_review_firefox_password(self):
        password = "a@:/#?%'$x: #"
        for rt in ("podman", "docker"):
            b = self.stack({"firefox-sync": dict(db_password=password)}, runtime=rt)
            url = "postgres://sync:%s@kn-ffsync-db:5432/syncserver" % quote(password, safe="")
            env = b.compose["services"]["kn-ffsync"]["environment"]
            for name in ("SYNCSTORAGE", "TOKENSERVER"):
                self.assertIn("SYNC_%s__DATABASE_URL=%s" % (name, url), env)
            self.assertIn("POSTGRES_PASSWORD=" + password.replace("$", "$$"), b.compose["services"]["kn-ffsync-db"]["environment"])
            if rt == "podman":
                self.assertNotIn(url, b.quadlets["kn-ffsync.container"])
                self.assertIn(url, b.files["kiwi/env/kn-ffsync.env"][0])

    def test_review_sleeping_games(self):
        cfg = {"games": dict(servers={"lab": dict(game="valheim", sleep=5)})}
        for rt in ("podman", "docker"):
            with tempfile.TemporaryDirectory() as d:
                script = self.stack(cfg, runtime=rt, docker_dir=d).files["kiwi/games-sleep.sh"][0].split("watch()")[0]
                mark = Path(d, "kiwi/backup/not-back/games")
                mark.parent.mkdir(parents=True)
                sleeping, restoring, lock = Path(d, "lab"), Path(d, "restoring"), Path(d, "starts.lock")
                env = dict(os.environ, KS_SLEEPING=d, KIWI_RESTORING=str(restoring), KS_STARTS_LOCK=str(lock))
                script += 'docker() { touch "$DIR/started"; }; systemctl() { docker; }; start_it lab\n'
                sleeping.touch()
                for block in (mark, restoring, lock, None):
                    if block == lock and rt != "docker":
                        continue
                    with lock.open("w") as f:
                        if block == lock:
                            fcntl.flock(f, fcntl.LOCK_EX)
                        elif block:
                            block.touch()
                        subprocess.run(["bash", "-c", script], env=env, timeout=3)
                        self.assertEqual((sleeping.exists(), Path(d, "started").exists()), (bool(block), not block))
                        if block and block != lock:
                            block.unlink()

    def test_game_retries_one_knock(self):
        with tempfile.TemporaryDirectory() as d:
            games = dict(servers={"lab": dict(game="valheim", sleep=5)})
            script = self.stack({"games": games}, runtime="docker", docker_dir=d).files["kiwi/games-sleep.sh"][0]
            fake = """
tick=0
counts() { echo "wake:kn-game-lab $((tick > 0))"; }
running() { return 1; }
flock() {
    if (( tick == 2 )) && [[ $cancel == yes ]]; then rm -f "$DIR/kn-game-lab"; fi
    (( tick > 1 ))
}
docker() { echo "started at $tick" >&2; }
sleep() { (( ++tick < 5 )) || exit 0; }
watch
"""
            for cancel in ("no", "yes"):
                Path(d, "kn-game-lab").touch()
                env = dict(os.environ, KS_SLEEPING=d, KS_STARTS_LOCK=d + "/lock", KIWI_RESTORING=d + "/restore", cancel=cancel)
                r = subprocess.run(["bash", "-c", script.split('case "${1:-}"')[0] + fake], env=env, capture_output=True, text=True, check=True)
                self.assertEqual(r.stderr.strip(), "started at 2" if cancel == "no" else "")
                self.assertEqual(r.stdout.count("wakes up"), int(cancel == "no"))
                self.assertFalse(Path(d, "kn-game-lab").exists())

    def test_review_store_mount(self):
        server = dict(data_dir="/mnt/copies", offsite_url="https://dav.example.org/store", offsite_password="pass", offsite_user="me")
        for rt in ("podman", "docker"):
            with tempfile.TemporaryDirectory() as d:
                b = self.stack({"backup-server": server}, runtime=rt, docker_dir=d)
                for unit in ("kn-backup-offsite", "kn-backup-offsite-first"):
                    for line in ("After=docker.service", "Requires=docker.service"):
                        with self.subTest(unit=unit, runtime=rt):
                            self.assertEqual(line in b.units[unit + ".service"], rt == "docker")
                Path(d, "kn-backup-server").mkdir()
                script = b.files["kiwi/backup-offsite.sh"][0].replace("/usr/local/bin/kiwi-stack", "mounted")
                for args in ([], ["first"], ["bring-back"]):
                    r = subprocess.run(["bash", "-c", 'mounted() { echo "$*"; return 1; }\n' + script, "offsite"] + args,
                                       capture_output=True, text=True)
                    with self.subTest(args=args):
                        self.assertEqual((r.returncode, r.stdout.strip()), (1, "mounted /mnt/copies"))

    def test_review_hub(self):
        hub = dict(relays=["wss://relay.home"])
        check = self.stack({"hub": hub}).compose["services"]["kn-hub"]["healthcheck"]["test"]
        with self.subTest("HTTP errors"):
            self.assertIn("-fsS", check)
        hub["space_relays"] = ["a=wss://relay.home/?key=value", "bad"]
        with self.assertRaisesRegex(modules.KiwiError, "space_relays: one"):
            self.stack({"hub": hub})

    def test_review_game_ports(self):
        for port in ("abc", 50000):
            with self.subTest(port=port), self.assertRaisesRegex(modules.KiwiError, "games.servers.*lab: " + str(port)):
                self.stack({"games": dict(servers={"lab": dict(game="abiotic-factor", port=port)})})
        b = self.stack({"games": dict(servers={"lab": dict(game="abiotic-factor", port="7800")})})
        self.assertEqual(b.ports, ["7800/udp", "27038/udp"])
        self.assertIn("TCP only", str(b.urls))

    def test_review_downloader(self):
        extra = {"TEXT": "a: b # c"}
        for rt in ("podman", "docker"):
            b = self.stack({"downloader": dict(download_dir="/my downloads", extra_env=extra, jd_extra_env=extra)}, runtime=rt)
            with self.subTest("urls"):
                self.assertFalse(any("https://" in u for u in b.urls))
            for name in ("kn-jdownloader", "kn-transmission"):
                self.assertIn("TEXT=a: b # c", b.compose["services"][name]["environment"])

    def test_review_paste_title(self):
        text = self.stack({"paste": dict(title='one"\ntwo')}).files["kn-paste/conf.php"][0]
        self.assertIn('name = "one two"', text.splitlines())

    def test_review_ai_allow(self):
        for addr in ("10.0.0.1/33", "10.8.0.1; deny all", "two words"):
            with self.assertRaisesRegex(modules.KiwiError, "ai.allow: use an address or network: " + addr):
                self.stack({"ai": dict(allow=[addr])})
        self.stack({"ai": dict(allow=["10.0.0.1", "2001:db8::/32", "unix:"])})

    def test_review_gpu(self):
        gpu = next(s for s in self.renderer.ms.get("ai").settings if s.key == "gpu")
        self.assertIn("CDI", gpu.help)

    def test_review_ai_context_and_stop(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "kiwi").mkdir()
            cfg = {"ai": dict(allow=["10.8.0.0/16"], model="test/model", studio_key="key")}
            b = self.stack(cfg, docker_dir=d)
            script = b.files["kiwi/ai-model.sh"][0]
            fake = r"""
podman() { if [[ $* != *Running* || $RUNNING == yes ]]; then echo started; fi; }
curl() {
    cat >/dev/null
    if [[ $* == *v1/load* ]]; then echo "$*" >> "$state/loads"; echo '{"status":"loaded"}'
    else echo '[{"id":"test/model","loaded":true}]'; fi
    printf 200
}
"""
            env = dict(os.environ, KIWI_AI_STATE=d, RUNNING="yes")
            for context in (4096, 8192, 8192):
                Path(d, "kiwi/ai-model.env").write_text(b.files["kiwi/ai-model.env"][0] + "\nKIWI_AI_CONTEXT=%d\n" % context)
                subprocess.run(["bash", "-c", fake + script, "ai", "once"], env=env, check=True)
            self.assertTrue(Path(d, "models.json").exists())
            subprocess.run(["bash", "-c", fake + script, "ai", "once"], env=dict(env, RUNNING="no"), check=True)
            with self.subTest("stop"):
                self.assertFalse(Path(d, "models.json").exists())
                self.assertRegex(b.units["kn-ai-model.service"], r"ExecStopPost=.*models.json")
            line, = Path(d, "loads").read_text().splitlines()
            self.assertIn('"max_seq_length": 8192', line)

    def test_review_tor(self):
        conf = dict(network_mode="vpn-server")
        b = self.stack({"tor": conf}, master=True, at_home=True)
        self.assertIn("SOCKSPort 0", b.files["km-tor/etc/torrc"][0])
        self.assertIn("pidof", b.compose["services"]["km-tor"]["healthcheck"]["test"])
        self.assertNotIn("9050", str(b.urls))

    def test_review_socks(self):
        conf = dict(network_mode="vpn-server")
        for bind, expected in (("10.8.0.1:9150 IsolateDestAddr", ":9150"), ("0", "off"), ("auto", "auto")):
            b = self.stack({"tor": dict(conf, socks_bind=bind)}, master=True)
            with self.subTest(bind=bind):
                self.assertIn(expected, str(b.urls))
        for key, value in (("socks_bind", "foo:bar"), ("socks_policy_accept", "127.0.0.1\ntwo"), ("countries", "us\rde")):
            with self.subTest(key=key), self.assertRaisesRegex(modules.KiwiError, key):
                self.stack({"tor": {key: value}})

    def test_jabber_api(self):
        for two in (False, True):
            settings = dict(xmpp_domain="chat.example.org", separate=two)
            b = self.stack({"xmpp": settings}, master=True)
            services = b.compose["services"]
            join = services["km-xmpp-join"]["networks"]["knet-master"]
            self.assertIn("ipv4_address", join)
            if two:
                self.assertNotEqual(join, services["km-xmpp-public"]["networks"]["knet-master"])
            for name in (["ejabberd", "ejabberd-public"] if two else ["ejabberd"]):
                conf = yaml.safe_load(b.files["km-xmpp/%s.yml" % name][0])
                self.assertEqual(conf["api_permissions"]["kiwi sign-up page"]["who"], {"ip": join["ipv4_address"] + "/32"})
            b = self.stack({"xmpp": dict(settings, invites=False, requests=False)}, master=True)
            self.assertNotIn("km-xmpp-join", b.compose["services"])
            self.assertIn("km-xmpp/join", b.dirs)
            self.assertFalse(any("/join" in url for url in b.urls))
            self.assertNotIn("location /join", b.files["km-nginx/nginx.conf"][0])
            self.assertNotIn("mod_http_api", b.files["km-xmpp/ejabberd.yml"][0])

    def test_public_folders(self):
        script = self.stack({"cloud": {"accounts_client": "cloud"}}).files["kiwi/cloud-accounts.sh"][0]
        self.assertIn('getIdentifier() === "public-accounts"', script)
        self.assertLess(script.index('getIdentifier() === "public-accounts"'), script.index("DROP FUNCTION"))
        # While the public provider stays, people on the network still need their group for those folders.
        for reply, group in (("yes", "admin|network"), ("", "admin")):
            fake = 'podman() { cat >/dev/null; echo "$reply"; }\nocc_secret() { echo "$*" >&2; }\n'
            part = script.split("allow_local_remote_servers --type=boolean --value=true >/dev/null")[1].split("# the network's admins")[0]
            result = subprocess.run(["bash", "-ec", fake + part], env=dict(os.environ, reply=reply), capture_output=True, text=True, check=True)
            self.assertIn("--group-whitelist-regex=/^(" + group + ")$/", result.stderr)

    def test_slow_payment_server(self):
        script = self.stack({"btcpay": {}}).files["kn-btcpay/start.sh"][0]
        self.assertIn("sleep 5", script)
        self.assertNotIn("tries", script)
        self.assertIn("once it has an admin", self.renderer.ms.get("btcpay").logins[0].note)

    def well(self, service, proc="", addr="", tcp=(), udp=()):
        """Does a container's health check pass, with these programs, addresses and open ports?"""
        test = service["healthcheck"]["test"]
        self.assertEqual(test[0], "CMD-SHELL")
        with tempfile.TemporaryDirectory() as tmp:
            for i, name in enumerate(proc.split()):
                os.makedirs("%s/proc/%d" % (tmp, i + 1))
                Path(tmp, "proc", str(i + 1), "comm").write_text(name + "\n")
            os.makedirs(tmp + "/proc/net")
            for name, state, ports in (("tcp", "0A", tcp), ("udp", "07", udp)):
                Path(tmp, "proc/net", name).write_text("  sl  local_address rem_address   st\n" + "".join(
                    "%4d: 0100007F:%04X 00000000:0000 %s 00000000:00000000\n" % (i, port, state) for i, port in enumerate(ports)))
            Path(tmp, "ip").write_text("#!/bin/sh\necho '2: lan0    inet %s brd 192.168.1.255 scope global lan0'\n" % addr)
            os.chmod(tmp + "/ip", 0o755)
            return subprocess.run(["sh", "-c", test[1].replace("$$", "$").replace("/proc/", tmp + "/proc/")],
                                  env=dict(os.environ, PATH=tmp + ":" + os.environ["PATH"])).returncode == 0

    def test_an_update_that_leaves_a_network_app_dead_is_seen(self):
        dhcp = dict(dhcp_enabled=True, dhcp_start="192.168.1.100", dhcp_end="192.168.1.200", dhcp_router="192.168.1.1")
        for rt in ("podman", "docker"):
            svcs = self.stack({"vip": dict(address="192.168.1.70/24", password="pairpass"), "dns": dhcp, "dhcp-relay": dict(follow="192.168.1.70"),
                               "netboot": dict(address="192.168.1.5", http_port=8067)}, runtime=rt).compose["services"]
            vip, relay, netboot = (svcs["kn-" + n] for n in ("vip", "dhcphelper", "netboot"))
            for s in (vip, relay, netboot):
                self.assertEqual(s["labels"], {"kiwi.update.go-back": "true"})
            self.assertTrue(self.well(vip, "keepalived keepalived"))            # the holder and the standby alike
            self.assertTrue(self.well(vip, "keepalived sh keepalived dig"))
            self.assertFalse(self.well(vip, "keepalived sh"))
            self.assertTrue(self.well(netboot, tcp=[22, 8067], udp=[69]))
            for ports in (dict(tcp=[8067]), dict(udp=[69]), dict(tcp=[69], udp=[8067])):
                self.assertFalse(self.well(netboot, **ports))
            self.assertTrue(self.well(relay, "sh dhcp-helper", "192.168.1.70/24"))
            self.assertFalse(self.well(relay, "sh", "192.168.1.70/24"))
            self.assertTrue(self.well(relay, "sh", "192.168.1.7/24"))           # the standby has nothing to relay
        relay = self.stack({"dns": dhcp, "dhcp-relay": {}}).compose["services"]["kn-dhcphelper"]
        self.assertTrue(self.well(relay, "dhcp-helper"))
        self.assertFalse(self.well(relay, "sh"))

    def test_a_dead_jdownloader_is_seen(self):
        def jd(**env):
            return self.stack({"downloader": dict(download_dir="/mnt/dl", jd_extra_env=env)}).compose["services"]["kn-jdownloader"]
        for env in ({}, {"WEB_LISTENING_PORT": "5800"}, {"DARK_MODE": "1"}):
            self.assertTrue(self.well(jd(**env), tcp=[5800]))
            self.assertFalse(self.well(jd(**env), tcp=[9091]))
        self.assertNotIn("healthcheck", jd(WEB_LISTENING_PORT="5801"))

    def test_forwarded_logs(self):
        for routes in ({"names": {"chat.example.org": "10.8.0.3"}}, {"ports": [dict(port=1234, to="10.8.0.3:1234")]}):
            b = self.stack({"reverse-proxy": dict(network_mode="vpn-server", exposed=routes, logs_days=4), "fail2ban": {}}, master=True)
            for service in ("km-nginx", "km-fail2ban"):
                self.assertTrue(any("/km-nginx/log:/var/log/nginx:" in v for v in b.compose["services"][service]["volumes"]))
            self.assertIn("km-nginx-logs.timer", b.units)
            self.assertIn("km-nginx-logs-size.timer", b.units)
            self.assertIn("kiwi/nginx-logs.sh", b.files)
            self.assertNotIn("km-acme.timer", b.units)
            self.assertTrue(any("[kiwi-nginx-door]" in t[0] for k, t in b.files.items() if k.endswith("kiwi.local")))

    def test_cloud_secrets(self):
        secret = "words ' \" $HOME & more"
        cfg = dict(accounts_client="one", accounts_secret=secret, public_accounts_client="two", public_accounts_secret=secret)
        env = self.stack({"cloud": cfg}).files["kiwi/cloud-accounts.env"][0]
        result = subprocess.run(["bash", "-ec", env + '\nprintf "%s\\n" "$KIWI_SECRET" "$KIWI_PUBLIC_SECRET"'], capture_output=True, text=True)
        self.assertEqual(result.stdout.splitlines(), [secret, secret])

    def test_turn_peers(self):
        b = self.stack({"turn": {}}, master=True)
        conf = b.files["km-turn/turnserver.conf"][0]
        for peers in ("::", "::ffff:0:0-::ffff:ffff:ffff", "ff00::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"):
            self.assertIn("denied-peer-ip=" + peers + "\n", conf)

    def test_unused_token(self):
        for app in ("accounts", "accounts-public"):
            settings = dict(signup=False, self_rename=True)
            if app == "accounts-public":
                settings.update(accounts_hostname="id.example.org")
            for rename in (True, False):
                b = self.stack({app: dict(settings, self_rename=rename)})
                setup = b.files["kiwi/%s.sh" % app][0].split("    setup)")[1]
                self.assertEqual("api-token generate" in setup, not rename)
                self.assertEqual("service-account delete kiwi-signup" in setup, rename)
                if rename:
                    # An interrupted setup may have saved the token just before the rename.
                    revoke = setup.split("        tok=")[1].split("\n", 1)[1].split('        [ -n "$policy_ok" ]')[0]
                    with tempfile.TemporaryDirectory() as d:
                        token = Path(d, "token")
                        for path in (token, Path(d, "token.new")):
                            path.write_text("test")
                            for status in (1, 0):
                                # (Kanidm's command line ends well for a deletion that the server refused: 29 Dec 2026)
                                fake = 'tok=$1 work=$2; k() { [ "$2" != list ] || { echo "name: other"; [ "$result" = 0 ] || echo "name: kiwi-signup"; }; }\n'
                                r = subprocess.run(["sh", "-ec", fake + revoke, "setup", str(token), d], env=dict(os.environ, result=str(status)),
                                                   stderr=subprocess.DEVNULL)
                                self.assertEqual((r.returncode, path.exists()), (status, bool(status)))

    def test_signup_proxy(self):
        cfg = {"accounts": {}, "accounts-public": {"accounts_hostname": "id.example.org"}, "xmpp": {}}
        for master, prefix, ip in [(True, "km", "172.64.0.3"), (False, "kn", "172.128.0.5")]:
            services = self.stack(cfg, master=master).compose["services"]
            for name in ("signup", "signup-public", "xmpp-join"):
                self.assertIn("KIWI_PROXY=" + ip, services[prefix + "-" + name].get("environment", []))

    def test_control_proxy(self):
        for app in ("control", "control-spare"):
            settings = {"public_status_hostname": "status.example.org"} if app == "control" else {}
            b = self.stack({app: settings, "reverse-proxy": {"network_mode": "vpn-client"}})
            for service in b.module_services[app]:
                self.assertIn("KIWI_PROXY=" + b.container_ips["vpn-client"], b.compose["services"][service]["environment"])

    def test_game_passwords(self):
        games = {"lab": dict(game="abiotic-factor", port=7800), "bird": dict(game="palworld", password="p$ss"),
                 "isle": dict(game="valheim", env={"SERVER_PASS": "override"})}
        b = self.stack({"games": dict(servers=games, server_passwords={"lab": "generated"})})
        for name, key, value in (("lab", "ServerPassword", "generated"), ("bird", "SERVER_PASSWORD", "p$ss"),
                                 ("bird", "ADMIN_PASSWORD", "p$ss"), ("isle", "SERVER_PASS", "override")):
            unit = b.quadlets["kn-game-%s.container" % name]
            self.assertNotIn(key + "=", unit)
            self.assertIn("EnvironmentFile=", unit)
            env, mode = b.files["kiwi/env/kn-game-%s.env" % name]
            self.assertEqual(mode, 0o600)
            self.assertIn(key + "=" + value, env.splitlines())

    def test_control_ram(self):
        for app in ("control", "control-spare"):
            name = "kn-control-ram.service"
            docker = self.stack({app: {}}, runtime="docker")
            self.assertIn(name, docker.units)
            self.assertIn("Before=docker.service kiwi-stack.service", docker.units[name])
            self.assertIn("d /dev/shm/kn-control 0700 root root", docker.units[name])
            self.assertIn("WantedBy=multi-user.target", docker.units[name])
            podman = self.stack({app: {}})
            self.assertNotIn(name, podman.units)
            self.assertIn("install -d -m 0700 /dev/shm/kn-control", podman.quadlets["kn-control.container"])

    def test_account_errors(self):
        for public in (False, True):
            cfg = {"accounts": dict(signup=True), "accounts-public": dict(accounts_hostname="id.example.org"),
                   "reverse-proxy": dict(network_mode="vpn-server", public=public)}
            conf = self.stack(cfg, master=True).files["km-nginx/nginx.conf"][0]
            for name in ("id.box.home", "id.example.org", "id-public.box.home"):
                site = conf.split("server_name %s;" % name)[1].split("\n    }")[0]
                log = "/var/log/nginx/error.log" if public else "/dev/null"
                self.assertIn("error_log %s warn;" % log, site.split("location ")[0])

    def test_failed_copy(self):
        start = self.stack({"xmpp": {}}).files["kn-xmpp/start.sh"][0].split("for x in database")[0]
        with tempfile.TemporaryDirectory() as d:
            old = Path(d, "data/database")
            old.mkdir(parents=True)
            (old / "passwd.DAT").write_text("chat.home")
            script = start.replace("X=/kiwi-xmpp", "X=" + d)
            env = dict(os.environ, KIWI_HOST="chat.home", KIWI_OLD="data", KIWI_OTHER="public")
            failed = subprocess.run(["sh", "-c", 'cp() { mkdir "$3/database"; return 1; }\n' + script], env=env)
            self.assertNotEqual(failed.returncode, 0)
            self.assertFalse(Path(d, "hosts/chat.home").exists())
            subprocess.run(["sh", "-c", script], env=env, check=True)
            self.assertEqual(Path(d, "hosts/chat.home/database/passwd.DAT").read_text(), "chat.home")

    def test_freeze_signup(self):
        for enabled in (False, True):
            settings = dict(signup=enabled, self_rename=True)
            b = self.stack({"accounts": settings, "accounts-public": dict(settings, accounts_hostname="id.example.org"),
                            "xmpp": dict(invites=enabled, requests=False), "backup": {"server": "backup.home", "servers": []}})
            script = b.files["kiwi/backup.sh"][0]
            for app, page in (("accounts", "signup"), ("accounts-public", "signup-public"), ("xmpp", "xmpp-join")):
                freeze = script.split('FREEZE[%s]="' % app)[1].split('"')[0].split()
                self.assertEqual(set(freeze), set(b.module_services[app]))
                self.assertEqual("kn-" + page in freeze, enabled)

    def forwarded(self, enabled):
        cfg = {"reverse-proxy": dict(public=True, via="10.8.0.1"), "vault": dict(vault_domain="https://vault.example.org")}
        if enabled:
            cfg["fail2ban"] = {}
        return self.stack(cfg)

    def test_unban(self):
        action = self.forwarded(True).files["kn-fail2ban/config/fail2ban/action.d/kiwi-nginx-deny.conf"][0]
        with tempfile.TemporaryDirectory() as d:
            cmd = action.split("actionunban = ")[1].splitlines()[0].replace("/kiwi-banned", d).replace("<name>", "door")
            path = Path(d, "door.map")
            path.write_text("192.0.2.1 1;\n192.0.2.2 1;\n")
            first = cmd.replace("<ip>", "192.0.2.1")
            error = subprocess.run(["sh", "-c", "grep() { echo partial; return 2; }\n" + first])
            self.assertNotEqual(error.returncode, 0)
            self.assertEqual(path.read_text(), "192.0.2.1 1;\n192.0.2.2 1;\n")
            subprocess.run(["sh", "-c", first], check=True)
            self.assertEqual(path.read_text(), "192.0.2.2 1;\n")
            subprocess.run(["sh", "-c", cmd.replace("<ip>", "192.0.2.2")], check=True)
            self.assertEqual(path.read_text(), "")

    def test_old_logs(self):
        for days in (0, 4):
            b = self.stack({"reverse-proxy": dict(logs_days=days)})
            self.assertIn("kn-nginx-logs.timer", b.units)
            self.assertIn("ConditionPathIsDirectory=", b.units["kn-nginx-logs.service"])
            self.assertEqual("kiwi/nginx-logs.sh" in b.files, bool(days))
            self.assertFalse(any("/var/log/nginx" in v for v in b.compose["services"]["kn-nginx"]["volumes"]))

    def test_old_bans(self):
        for enabled in (False, True):
            b = self.forwarded(enabled)
            self.assertEqual("include /etc/nginx/banned/" in b.files["kn-nginx/nginx.conf"][0], enabled)
            self.assertEqual(any("/etc/nginx/banned" in v for v in b.compose["services"]["kn-nginx"]["volumes"]), enabled)

    def test_setup_retry(self):
        b = self.stack({"accounts": {}, "accounts-public": {"accounts_hostname": "id.example.org"}})
        for app in ("accounts", "accounts-public"):
            unit = b.units["kn-%s-setup.service" % app]
            self.assertIn("Wants=kiwi-stack.service", unit)
            self.assertIn("Restart=on-failure", unit)
            self.assertIn("done; exit 1", unit)
            script = b.files["kiwi/%s.sh" % app][0]
            self.assertNotIn('> "$tok"\n', script)
            self.assertNotIn('> "$mark"\n', script)
            self.assertIn('mv -fT "$tok.new" "$tok"', script)
            self.assertIn('mv -fT "$mark.new" "$mark"', script)

    def test_failed_policy(self):
        with tempfile.TemporaryDirectory() as d:
            data = Path(d, "kn-accounts/data")
            data.mkdir(parents=True)
            b = self.stack({"accounts": {}}, docker_dir=d)
            fake = Path(d, "podman")
            fake.write_text("""#!/bin/sh
case "$*" in
    *recover-account*) echo '{"new_password":"test"}' ;;
    *'group get idm_people_self_name_write') echo 'name: idm_people_self_name_write' ;;
    *'api-token generate'*) echo eyTest ;;
    *'oauth2 list'*) [ "$FAIL" != list ] || exit 1; echo 'name: cloud' ;;
    *'update-claim-map '*) [ "$FAIL" != claim ] ;;
    *'set-image'*) [ "$FAIL" != brand ] ;;
esac
""")
            fake.chmod(0o755)
            script = b.files["kiwi/accounts.sh"][0]
            for fail in ("brand", "claim", "list", ""):
                env = dict(os.environ, PATH=d + ":" + os.environ["PATH"], KIWI_ACCOUNTS_LOCK="1", FAIL=fail)
                result = subprocess.run(["sh", "-c", script, "accounts", "setup"], capture_output=True, text=True, env=env)
                self.assertEqual((data / ".kiwi-policy").exists(), not fail, result.stderr)
                # (the name and logo on its own pages are no reason to call the setup failed)
                self.assertEqual(result.returncode, int(fail in ("claim", "list")), result.stderr)
            token = Path(d, "kn-accounts/signup/token")
            self.assertEqual(token.read_text(), "eyTest")
            self.assertEqual(token.stat().st_mode & 0o777, 0o600)

    def test_jabber_cert_dir(self):
        for two in (False, True):
            b = self.stack({"reverse-proxy": dict(network_mode="vpn-server", public=True),
                            "xmpp": dict(xmpp_domain="chat.example.org", separate=two)}, master=True)
            name = "km-xmpp-public" if two else "km-xmpp"
            self.assertIn("km-nginx/acme/chat.example.org", b.dirs)
            self.assertIn("km-nginx", b.compose["services"][name]["depends_on"])

    def test_retry_certificate(self):
        script = self.stack({"xmpp": {}}).files["kn-xmpp/start.sh"][0]
        watch = script.split("# a new certificate:")[1].split("(\n", 1)[1].split(") &")[0]
        with tempfile.TemporaryDirectory() as d:
            pem = Path(d, "fullchain.pem")
            pem.write_text("first")
            fake = '''sleep() { [ "$rounds" -lt 3 ] || return 1; echo second > fullchain.pem; }
certs() { echo copy; [ "$rounds" -gt 1 ]; }
as_ejabberd() { [ "$rounds" -gt 2 ]; }
say() { echo loaded; }
'''
            result = subprocess.run(["sh", "-c", fake + watch.replace("/kiwi-certs/", "")], cwd=d, capture_output=True, text=True)
            self.assertEqual(result.stdout.splitlines(), ["copy", "copy", "copy", "loaded"], result.stderr)

    def test_setup_units(self):
        b = self.stack({app: {"accounts_client": app} for app in ("immich", "paperless")})
        for name in ("immich-admin", "immich-accounts", "paperless-accounts"):
            self.assertIn("Restart=on-failure\nRestartSec=300", b.units["kn-%s.service" % name])

    def test_full_log_disk(self):
        b = self.forwarded(True)
        with tempfile.TemporaryDirectory() as d:
            unit = b.units["kn-nginx-logs.service"]
            daily = unit.split("ExecStart=/bin/sh -c '")[1].split("'")[0]
            hourly = b.files["kiwi/nginx-logs-size.sh"][0].replace("cap=$((50 *", "cap=$((0 *")
            for script in (hourly, daily):
                log = Path(d, "access.log")
                log.write_text("old\n")
                fake = 'stat() { if [ "$1" = -f ]; then echo 0; else command stat "$@"; fi; }\ncp() { echo partial > "$3"; return 1; }\ntail() { echo partial; return 1; }\n'
                subprocess.run(["sh", "-c", fake + script.replace("/home/user/docker/kn-nginx/log", d)], check=True)
                self.assertEqual(log.read_text(), "")
                self.assertFalse(Path(d, "access.log.cut").exists())
                self.assertFalse(Path(d, "access.log.1").exists())

    def test_acme_boot(self):
        b = self.forwarded(True)
        self.assertIn("WantedBy=multi-user.target", b.units["kn-acme.service"])
        self.assertIn("OnUnitActiveSec=1d", b.units["kn-acme.timer"])

    def test_port_check_without_interpreter(self):
        node = self.stack({"btcpay": {}, "paperless": {}, "nostr-relay": {}})
        turn = self.stack({"turn": {"port": 3434}}, master=True)
        for service, port in (("km-turn", 3434), ("kn-btcpay", 49392), ("kn-btcpay-bitcoind", 43782),
                              ("kn-btcpay-nbxplorer", 32838), ("kn-paperless-tika", 9998), ("kn-nostr-relay", 7777)):
            b = turn if service == "km-turn" else node
            check = b.compose["services"][service]["healthcheck"]["test"][1]
            with tempfile.TemporaryDirectory() as d:
                check = "command() { return 1; }\n" + check.replace("/proc/net/", d + "/")
                for state, expected in (("01", 1), ("0A", 0)):
                    Path(d, "tcp").write_text("   0: 00000000:%04X 00000000:0000 %s 00000000:00000000\n" % (port, state))
                    Path(d, "tcp6").touch()
                    result = subprocess.run(["sh", "-c", check], capture_output=True)
                    self.assertEqual(result.returncode, expected, (service, result.stderr))

    def test_proxy_host(self):
        for master, address in [(False, "192.168.1.25"), (True, "172.64.0.3")]:
            proxy = dict(listen="192.168.1.25", network_mode="vpn-server" if master else "")
            b = self.stack({"reverse-proxy": proxy}, master=master,
                           dns_records=[("10.8.0.1" if master else "10.8.0.2", "id.box.home")])
            self.assertIn((address, "id.box.home"), b.hosts)

    def test_standby(self):
        cfg = {"hub": {"relays": ["wss://elsewhere.home"]}, "turn": {"secret": "standby"}, "nostr-relay": {}}
        spec = modules.StackSpec("master", "box.home", ["vpn-server", "hub"], vpn_ip="10.8.0.1",
                                 module_config=cfg, ready=["turn", "nostr-relay"])
        env = self.renderer.render(spec).compose["services"]["km-hub"]["environment"]
        self.assertFalse(any(x.startswith(("HUB_ICE", "HUB_REGISTER_POW")) for x in env))
        self.assertIn("HUB_RELAYS=wss://elsewhere.home", env)

    def test_a_relay_name_can_move(self):
        # The name can still reach the active relay while this machine keeps its copy ready.
        cfg = {"hub": {}, "nostr-relay": {"relay_domain": "relay.network.home"}}
        spec = modules.StackSpec("master", "box.home", ["vpn-server", "hub"], vpn_ip="10.8.0.1",
                                 module_config=cfg, ready=["nostr-relay"])
        env = self.renderer.render(spec).compose["services"]["km-hub"]["environment"]
        self.assertIn("HUB_RELAYS=wss://relay.network.home", env)
        self.assertFalse(any(x.startswith("HUB_REGISTER_POW=") for x in env))

    def test_standby_hub(self):
        cfg = {"hub": {}, "turn": {"secret": "standby"}, "nostr-relay": {}}
        spec = modules.StackSpec("master", "box.home", ["vpn-server", "reverse-proxy"], vpn_ip="10.8.0.1",
                                 module_config=cfg, ready=list(cfg))
        env = self.renderer.render(spec).compose["services"]["km-hub"]["environment"]
        self.assertIn("HUB_RELAYS=wss://relay.box.home", env)
        self.assertIn("HUB_REGISTER_POW=20", env)
        self.assertIn("HUB_ICE_SECRET=standby", env)

    def test_forgejo_options(self):
        with tempfile.TemporaryDirectory() as d:
            for opened, restart in [(False, "yes"), (False, ""), (True, "yes")]:
                script = self.stack({"git": dict(public_accounts_open=opened)}).files["kn-git/start.sh"][0]
                provider = script[script.index("provider()"):script.index("# in the background, so that Forgejo runs")].replace("/var/lib/gitea", d)
                fake = '''forgejo() { [ "$2" != auth ] || echo "1 public-accounts"; }
KIWI_PUBLIC_OIDC_CLIENT=chat public_oidc_secret=test KIWI_PUBLIC_OIDC_ISSUER=https://id.example.org
accounts
echo "$again"
'''
                result = subprocess.run(["sh", "-c", provider + fake], capture_output=True, text=True, check=True)
                self.assertEqual(result.stdout.strip(), restart)

    def test_forgejo_interrupted_update(self):
        with tempfile.TemporaryDirectory() as d:
            script = self.stack({"git": {}}).files["kn-git/start.sh"][0]
            provider = script[script.index("provider()"):script.index("accounts()")].replace("/var/lib/gitea", d)
            fake = """
forgejo() {
    case $3 in
        list) echo "1 accounts" ;;
        update-oauth) echo "$client" >> changes; [ "$client" != B ] || exit 1 ;;
    esac
}
provider accounts "$1" secret https://id.example.org
"""
            for client in "ABA":
                r = subprocess.run(["sh", "-c", provider + fake, "sh", client], cwd=d)
                self.assertEqual(r.returncode, int(client == "B"))
            self.assertEqual(Path(d, "changes").read_text().split(), list("ABA"))

    def test_immich_retries_restart(self):
        with tempfile.TemporaryDirectory() as d:
            b = self.stack({"immich": dict(accounts_client="photos")}, runtime="docker", docker_dir=d)
            Path(d, "kiwi").mkdir()
            Path(d, "kiwi/immich-accounts.env").write_text("KIWI_SECRET=test")
            fake = """
docker() {
    if [[ $1 == restart ]]; then echo restart >> attempts; [[ $changed == f ]]
    elif [[ $* != *'select 1'* ]]; then cat >/dev/null; echo "$answer"; fi
}
"""
            for answer, expected in (("t", 1), ("f", 0), ("f", 0)):
                r = subprocess.run(["bash", "-c", fake + b.files["kiwi/immich-accounts.sh"][0]], cwd=d,
                                   env=dict(os.environ, answer=answer), capture_output=True, text=True, timeout=3)
                self.assertEqual(r.returncode, expected, r.stderr)
            self.assertEqual(Path(d, "attempts").read_text().split(), ["restart", "restart"])

    def test_join_host(self):
        proxy = {"onion": {"jabber.box.home": "test.onion"}, "federation": {"alias": {"domain": "home", "as": "other"}}}
        b = self.stack({"reverse-proxy": proxy, "xmpp": {"onion": {"jabber": "test.onion"}}})
        conf = b.files["kn-nginx/nginx.conf"][0]
        for name in ("jabber.box.other", "test.onion"):
            join = conf.split(name + ";")[1].split("location /join {")[1].split("}")[0]
            self.assertIn("proxy_set_header Host jabber.box.home;", join)
            self.assertIn("proxy_set_header X-Forwarded-Proto $scheme;", join)

    def test_public_ports(self):
        text = Path(ROOT, "docs/modules.md").read_text()
        self.assertIn("The master does not forward `git.ssh_port` or `cloud.talk_port`", text)

    def test_wildcard(self):
        b = self.stack({"cloud": dict(nc_hostname="*.example.org"), "reverse-proxy": dict(public=True, via="10.8.0.1")})
        for path in ("kn-nginx/start.sh", "kiwi/acme.sh"):
            script = b.files[path][0]
            self.assertIn("for name in '*.example.org';", script)
            self.assertNotIn("for name in *.example.org;", script)

    def test_relay_text(self):
        text = 'hello "there"\nback\\slash'
        cfg = dict(relay_name=text, relay_description=text, relay_contact=text)
        conf = self.stack({"nostr-relay": cfg}).files["kn-nostr-relay/strfry.conf"][0]
        for key in ("name", "description", "contact"):
            self.assertIn(key + r' = "hello \"there\" back\\slash"', conf)

    def test_vault_url(self):
        for domain in ("vault.example.org", "https://vault.example.org", "http://vault.example.org", ""):
            b = self.stack({"vault": dict(vault_domain=domain)})
            url = domain if "://" in domain else "https://" + (domain or "vault.box.home")
            self.assertIn("DOMAIN=" + url, b.compose["services"]["kn-vault"]["environment"])
            self.assertIn("Vaultwarden: " + url, b.urls)

    def test_password_length(self):
        for app in ("accounts", "accounts-public"):
            settings = dict(accounts_hostname="id.example.org") if app == "accounts-public" else {}
            for n in (0, -1):
                with self.assertRaisesRegex(modules.KiwiError, "password_min_length"):
                    self.stack({app: dict(settings, password_min_length=n)})

    def test_ssh_limits(self):
        with tempfile.TemporaryDirectory() as d:
            for limit in (12, 0):
                b = self.stack({"fail2ban": dict(ssh_port=2222, ratelimit=limit)})
                script = b.files["kn-fail2ban/init/50-kiwi-ratelimit"][0]
                fake = '''tables() {
    case "$2" in
        -S) echo "-A INPUT -p tcp --dport 22 -m hashlimit --hashlimit-name kiwi_ssh -j DROP"
            echo "-A INPUT -p tcp --dport 22 -m hashlimit --hashlimit-name other -j DROP" ;;
        -C) return 1 ;;
        *) echo "$*" ;;
    esac
}
iptables() { tables v4 "$@"; }
ip6tables() { tables v6 "$@"; }
'''
                result = subprocess.run(["/bin/bash", "-c", fake + script], env={"PATH": d}, capture_output=True, text=True, check=True)
                self.assertNotIn("other", result.stdout)
                for family in ("v4", "v6"):
                    self.assertIn(family + " -D INPUT -p tcp --dport 22", result.stdout)
                    self.assertEqual(family + " -I INPUT 1 -p tcp --dport 2222" in result.stdout, bool(limit))
                disabled = fake + 'ip6tables() { if [ "$1" = -S ]; then return 1; fi; echo unavailable; }\n'
                result = subprocess.run(["/bin/bash", "-c", disabled + script], env={"PATH": d}, capture_output=True, text=True, check=True)
                self.assertNotIn("unavailable", result.stdout)
