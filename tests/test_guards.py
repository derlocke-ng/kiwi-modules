"""What the security scan of 20 Dec 2026 found here, each as a rule for every app: secrets only in files nobody else may read,
an upload limit for every site, a site's refusals in each of its addresses, and a partner's DNS that cannot be flooded."""
import json
import os
import re
import socket
import sys
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "lib"))

import test_render  # noqa: E402
from test_render import MACHINES, RECORDS, SH3  # noqa: E402
from kiwimodules import modules, quadlet  # noqa: E402
from kiwimodules.util import KiwiError  # noqa: E402

PARTNER = {"kiwi2": {"endpoint": "198.51.100.9", "public_key": "cGFydG5lci1wdWJsaWMta2V5LW5vdC1yZWFsLTAwMDA9", "mesh": "10.10.0.0/16",
                     "domain": "internal", "dns": "10.10.0.1", "share": [], "from": [], "as": "10.8.255.1"}}
NEEDS = {"ai": {"allow": ["10.8.0.0/16"]}, "backup": {"servers": ["https://backup.lychee.home"]},      # what an app cannot do without
         "downloader": {"download_dir": "/mnt/dl"}, "hub": {"relays": ["wss://nos.lol"]}, "vip": {"address": "192.168.2.70/24", "password": "pairpass"}}
NASTY = "q'u<o>t&e/d \\é"                      # 8 and more characters, none of which stays as it is in JSON or an address


class Guards(unittest.TestCase):
    setUp, tearDown, write, stack_of = (test_render.TestRender.setUp, test_render.TestRender.tearDown, test_render.TestRender.write,
                                        test_render.TestRender.stack_of)

    def machine(self, name, runtime="podman", settings=None):
        """(machine, bundle) of one machine that runs this app and what it needs; the app's secrets are hard to spell."""
        ms = modules.discover()
        mod = ms.get(name)
        role = "node" if "node" in mod.node_types else "master"
        data = json.loads(json.dumps(MACHINES["gate"] if role == "master" else SH3))
        part = data[role]
        part.pop("preset", None)
        want, todo = [], [name, "reverse-proxy", "accounts"] + (["vpn-client"] if name == "xmpp" else []) + (["vpn-server"] if role == "master" else [])
        while todo:
            n = todo.pop()
            if n not in want and role in ms.get(n).node_types:
                want.append(n)
                todo += ms.get(n).requires
        part["modules"] = sorted(want)
        if "vpn-server" not in want:
            part["vpn_ip"] = "10.8.0.25"
        for k in [k for k in part if k in ms.modules and k not in want]:
            del part[k]
        if "vpn-server" in want:
            part.setdefault("vpn-server", {})["federation"] = PARTNER
            data["dns_records"] = RECORDS
        mine = part.setdefault(name, {})
        mine.update(dict(NEEDS.get(name) or {}, **(settings or {})))
        for s in mod.settings:
            if s.type == "secret" and s.key not in (settings or {}):
                for value in (s.key + NASTY, "plain-secret-" + s.key):
                    try:
                        self.stack_of(dict(data, **{role: dict(part, **{name: dict(mine, **{s.key: value})})}), runtime=runtime)
                        mine[s.key] = value
                        break
                    except KiwiError:
                        continue
        return self.stack_of(data, runtime=runtime)

    def readable(self, bundle):
        """What any user of the machine may read: files, unit files, the podman units."""
        for rel, (content, mode) in bundle.files.items():
            if mode & 0o044:
                yield rel, content.decode(errors="replace") if isinstance(content, bytes) else content
        yield from bundle.units.items()
        yield from bundle.quadlets.items()

    def test_no_file_others_may_read_holds_a_secret(self):
        ms, seen, failed = modules.discover(), 0, []
        for name, mod in ms.modules.items():
            if not any(s.type == "secret" for s in mod.settings):
                continue
            try:
                m, bundle = self.machine(name)
            except KiwiError as e:
                failed.append("%s: %s" % (name, e))
                continue
            for part in m.modules:
                cfg = m.module_settings.get(part) or {}
                for value in {str(cfg[s.key]) for s in ms.get(part).settings if s.type == "secret" and cfg.get(s.key)}:
                    if len(value) < 6:
                        continue
                    seen += 1
                    for rel, text in self.readable(bundle):
                        for x in quadlet._spellings(value) | {modules.wg_key(value)}:
                            self.assertNotIn(x, text, "%s: a secret of %s" % (rel, part))
        self.assertEqual(failed, [])
        self.assertGreater(seen, 40)

    def test_a_secret_is_known_however_it_is_written(self):
        def told(value, *secrets):
            return quadlet._is_secret(value, secrets)
        for sec in (NASTY, "a'b<c>d&e"):
            for x in (sec, "pre" + sec, json.dumps({"k": sec}), json.dumps({"k": sec}, ensure_ascii=False)):
                self.assertTrue(told(x, sec), x)
        self.assertTrue(told('{"secret": "abc1234"}', "abc1234"))                   # short: as a JSON string of its own
        self.assertTrue(told("postgres://app:pw1@db/app", "pw1"))                   # or an address's password
        self.assertFalse(told("apple pie", "a"))
        self.assertFalse(told("", "a", ""))

    def test_dollars_in_a_secret_stay_in_the_private_environment_file(self):
        token = "$argon2id$v=19$m=65536,t=3,p=4$two$$dollars"
        _, bundle = self.machine("vault", settings={"admin_token": token})
        for rel, text in self.readable(bundle):
            self.assertNotIn(token, text, rel)
        text, mode = bundle.files["kiwi/env/kn-vault.env"]
        self.assertEqual(mode, 0o600)
        self.assertIn("ADMIN_TOKEN=" + token, text.splitlines())

    def test_paperless_keeps_its_login_out_of_the_unit(self):
        for sec in ("a$b", "abc1234", "x'y\"z12345"):
            m, bundle = self.machine("paperless", settings={"accounts_client": "paperless", "accounts_secret": sec,
                                                            "accounts_issuer": "https://id.sh3.home/oauth2/openid/paperless"})
            unit = next(t for n, t in bundle.quadlets.items() if "paperless" in n and "PAPERLESS_APPS" in t)
            self.assertNotIn("PAPERLESS_SOCIALACCOUNT_PROVIDERS", unit)
            kept = [(rel, mode) for rel, (c, mode) in bundle.files.items()
                    if "PAPERLESS_SOCIALACCOUNT_PROVIDERS" in (c.decode() if isinstance(c, bytes) else c) and not rel.endswith(".yml")]
            self.assertEqual([mode for _rel, mode in kept], [0o600])

    def test_the_links_private_key_is_for_root_only(self):
        m, bundle = self.machine("vpn-server")
        rel = next(r for r in bundle.files if r.endswith("/wg-fed.key"))
        content, mode = bundle.files[rel]
        self.assertEqual((mode, content.strip()), (0o600, modules.wg_key(m.module_settings["vpn-server"]["federation_secret"])))
        start = bundle.files[rel.replace("wg-fed.key", "start.sh")][0]
        self.assertIn("wg set wg-fed private-key /etc/wireguard/wg-fed.key ", start)

    def test_every_site_says_what_may_be_uploaded(self):
        missing = []
        for name, mod in modules.discover().modules.items():
            nx = mod.meta.get("nginx") or {}
            entries = list(nx.get("servers") or []) + ([nx] if nx.get("server_name") else [])
            missing += ["%s: %s" % (name, e["server_name"]) for e in entries if "client_max_body_size" not in e]
        self.assertEqual(missing, [])

    def test_a_group_that_may_not_reach_a_name_reaches_none_of_its_addresses(self):
        data = json.loads(json.dumps(SH3))
        data["node"].pop("preset")
        data["node"].pop("cloud")
        data["node"].update(modules=["reverse-proxy", "vault"], vpn_ip="10.8.0.25")
        data["node"]["reverse-proxy"]["access"] = {"others": ["10.8.1.0/24"], "admin": ["10.8.5.0/24"], "names": {}}
        data["node"]["reverse-proxy"]["federation"] = {"deny": ["10.10.0.0/16"], "names": {}}
        conf = self.stack_of(data)[1].files["kn-nginx/nginx.conf"][0]
        conf = conf.decode() if isinstance(conf, bytes) else conf
        vault = conf[conf.index("server_name vault.sh3.home"):]
        place = vault[vault.index("location ^~ /admin"):]
        place = place[:place.index("}")]
        rules = re.findall(r"(allow|deny) ([^;]+);", place)
        self.assertLess(rules.index(("deny", "10.8.1.0/24")), [r[0] for r in rules].index("allow"))     # before the VPN is let in
        self.assertIn(("deny", "10.10.0.0/16"), rules[:rules.index(("deny", "10.8.1.0/24"))])

    def test_a_linked_network_reaches_of_a_shared_app_what_is_shared(self):
        """b has the app, d has another one of this machine: both come from addresses inside this mesh."""
        data = json.loads(json.dumps(SH3))
        data["node"].pop("preset")
        data["node"].pop("cloud")
        data["node"].update(modules=["reverse-proxy", "vault", "hub"], vpn_ip="10.8.0.25", hub={
            "relays": ["wss://nos.lol"], "caldav": "https://cloud.sh3.home"})
        b, d = "10.8.255.1", "10.8.255.2"
        data["node"]["reverse-proxy"]["federation"] = {"deny": [b, d], "names": {
            "vault.sh3.home": {"allow": [b], "deny": [b, d]}, "hub.sh3.home": {"allow": [b], "deny": [b, d]}}}
        conf = self.stack_of(data)[1].files["kn-nginx/nginx.conf"][0]
        conf = conf.decode() if isinstance(conf, bytes) else conf

        def first(name, location, address):
            """What nginx does with it there: the first line that fits."""
            import ipaddress
            block = conf[conf.index("server_name %s;" % name):]
            block = block[block.index("location %s {" % location):]
            for what, whom in re.findall(r"(allow|deny) ([^;]+);", block[:block.index("}")]):
                if whom == "all" or ipaddress.ip_address(address) in ipaddress.ip_network(whom):
                    return what
        self.assertEqual([first("vault.sh3.home", "^~ /admin", x) for x in (b, d, "10.8.0.7", "203.0.113.9")], ["deny", "deny", "allow", "deny"])
        if "location ^~ /remote.php/dav/" in conf:
            self.assertEqual([first("hub.sh3.home", "^~ /remote.php/dav/", x) for x in (b, d, "10.8.0.7")], ["allow", "deny", "allow"])

    def test_the_paste_app_limits_by_the_proxys_word(self):
        conf = next(c for r, (c, _m) in self.machine("paste")[1].files.items() if r.endswith("conf.php"))
        self.assertIn('header = "X_REAL_IP"', conf if isinstance(conf, str) else conf.decode())


class FedDnsUnderLoad(unittest.TestCase):
    def test_a_flood_and_a_silent_partner_cost_the_others_nothing(self):
        test_render.TestFedDns.setUpClass.__func__(FedDnsUnderLoad)
        m, go = FedDnsUnderLoad.m, threading.Event()
        m.LISTEN = ("127.0.0.1", 0)
        real, bound = m.socket.socket, []

        class Seen(real):
            def bind(self, where):
                super().bind(where if not bound else ("127.0.0.1", bound[0]))
                bound.append(self.getsockname()[1])
        links = [m.Link({"alias": a, "real": "home", "upstream": u, "mesh": "10.9.0.0/16"}) for a, u in
                 (("silent.home", "10.0.0.1"), ("well.home", "10.0.0.2"))]

        def handle(links, query, ask):
            link = m.link_of(links, query)
            if link and link.upstream == "10.0.0.1":
                go.wait(20)
            return (link.upstream if link else "nobody").encode()
        m.handle = handle
        m.socket = type("S", (), dict(vars(socket), socket=Seen))
        before = threading.active_count()
        threading.Thread(target=m.serve, args=(links,), daemon=True).start()
        end = time.time() + 5
        while len(bound) < 2 and time.time() < end:
            time.sleep(0.01)
        ask = lambda name: test_render.TestFedDns.query(FedDnsUnderLoad, name)      # noqa: E731
        with real(socket.AF_INET, socket.SOCK_DGRAM) as flood, real(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(1)
            for _ in range(3000):
                flood.sendto(ask("a.silent.home"), ("127.0.0.1", bound[0]))
            time.sleep(0.3)
            self.assertLessEqual(threading.active_count() - before, 3 * m.WORKERS + 2)
            for name, want in (("b.well.home", b"10.0.0.2"), ("c.elsewhere", b"nobody")):
                start = time.time()
                got = None
                while got is None and time.time() - start < 5:          # (a packet the flood pushed out of the socket: asked again)
                    s.sendto(ask(name), ("127.0.0.1", bound[0]))
                    try:
                        got = s.recv(100)
                    except socket.timeout:
                        pass
                self.assertEqual(got, want)
                self.assertLess(time.time() - start, 3)
            go.set()
        with socket.create_connection(("127.0.0.1", bound[0]), timeout=5) as c:
            q = ask("b.well.home")
            c.sendall(len(q).to_bytes(2, "big") + q)
            self.assertEqual(c.recv(100), b"\x00\x0810.0.0.2")


if __name__ == "__main__":
    unittest.main()
