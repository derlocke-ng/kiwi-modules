"""What reaches the apps, what they keep and how they start again."""
import os
import subprocess
import sys
import tempfile
from pathlib import Path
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
        self.assertIn("first account", self.renderer.ms.get("btcpay").logins[0].note)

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
