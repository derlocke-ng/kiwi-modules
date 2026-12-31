"""The reverse proxy: what one name can break or tell, and a renewed certificate cut in the middle. The scripts run as they are
rendered, with a stand-in for podman and nginx."""
from http.client import HTTPResponse, RemoteDisconnected
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
from kiwimodules import modules, profiles, resolver  # noqa: E402
from kiwimodules.util import KiwiError  # noqa: E402
import test_access_rules as rules  # noqa: E402
import test_render  # noqa: E402

MASTER, MESH = rules.MASTER, rules.MESH

PODMAN = """#!/bin/bash
# stand-in: certbot changes nothing, nginx is there, and its reload fails while the file `down` is there
echo "$*" >> "$STATE/asked"
case "$*" in *"nginx -s reload") [ ! -e "$STATE/down" ] ;; esac
"""
NGINX = """#!/bin/sh
# stand-in: a certificate and its key belong together when their second words are the same
for d in "$ACME"/*/; do
    for f in fullchain privkey; do
        grep -q cut "$d/$f.pem" && { echo "nginx: [emerg] cannot load certificate \\"/etc/nginx/acme/$(basename "$d")/$f.pem\\": PEM_read_bio_X509_AUX() failed (SSL: error:0480006C:PEM routines::no start line)" >&2; exit 1; }
    done
    n=$(basename "$d"); a=$(cut -d' ' -f2 "$d/fullchain.pem"); b=$(cut -d' ' -f2 "$d/privkey.pem")
    [ "$a" = "$b" ] || { echo "nginx: [emerg] SSL_CTX_use_PrivateKey(\\"/etc/nginx/acme/$n/privkey.pem\\") failed (SSL: error:05800074:x509 certificate routines::key values mismatch)" >&2; exit 1; }
done
[ "$1" = -t ] || echo started
"""


def blocks(conf):
    """The server blocks of an nginx configuration, by brackets."""
    out = []
    for m in re.finditer(r"^    server \{\n", conf, re.M):
        out.append(conf[m.start():conf.index("\n    }\n", m.start())])
    return out


class Names(unittest.TestCase):
    render = rules.AccessRules.render

    @classmethod
    def setUpClass(cls):
        cls.renderer = modules.Renderer()

    def conf(self, servers=(), **kw):
        args = dict(servers=[dict(dict(alias="", comment="x", proxy_pass="http://x", extra_directives=[], extra_locations=[], public=False,
                                       websocket=False, hsts=None, same_as=""), **s) for s in servers], machine_registry="https://status.box.home/api/registry?machine=gate",
                    machine_page="https://status.box.home/?machine=gate", rate_limit=20, public_names=[], tls_profile="standard", hsts=True)
        args.update(kw)
        return self.render("reverse-proxy/nginx.conf", **args)

    def test_a_stranger_is_not_told_the_networks_names(self):
        """Asked by its bare address, by an unknown name or by its own: the network and a LAN get the way on, the Internet does not."""
        for kw, closed in ((dict(public_names=["chat.example.org"]), True), (dict(exposed={"names": {"box.example.org": "10.8.0.9"}}), True),
                           ({}, False), (dict(public_names=["chat.example.org"], via=MASTER), False)):
            with self.subTest(kw=kw):
                told = [b for b in blocks(self.conf(**kw)) if "status.box.home" in b]
                self.assertEqual(len(told), 2)
                for b in told:
                    before = b[:b.index("return 302")]
                    self.assertEqual("deny all;" in before, closed, b)
                    self.assertEqual("allow %s;" % MESH in before and "allow 192.168.0.0/16;" in before, closed, b)

    def test_who_may_not_open_a_site_is_not_told_its_public_name(self):
        site = dict(server_name="cloud.example.org", alias="cloud.gate.home")
        conf = self.conf([site], access={"names": {"cloud.example.org": ["10.8.5.0/24"]}}, federation={"deny": ["10.9.0.0/16"]})
        block = next(b for b in blocks(conf) if "server_name cloud.gate.home;" in b)
        for who in ("deny 10.8.5.0/24;", "deny 10.9.0.0/16;"):
            self.assertIn(who, block[:block.index("return 301")])

    def test_a_long_name_fits_into_nginxs_table(self):
        self.assertIn("server_names_hash_bucket_size 512;", self.conf())

    def test_the_private_nodes_check_precedes_returns_and_locations(self):
        site = dict(server_name="ui.gate.home", alias="redirect.gate.home")
        for mode, public in (("", []), ("vpn-server", []), ("", ["chat.example.org"])):
            conf = self.conf([site], node_type="node", network_mode=mode, public_names=public, onion={"ui.gate.home": "ui.onion"})
            if not mode and not public:
                for net in rules.PRIVATE + ["fc00::/7", "fe80::/10"]:
                    self.assertIn("        %s 0;" % net, conf)
            for block in blocks(conf):
                first = block.split("location ")[0].split("return 30")[0]
                self.assertEqual("if ($kiwi_outside)" in first, not mode and not public and "listen 8043" not in block, block)

    @unittest.skipUnless(shutil.which("nginx"), "no nginx here")
    def test_nginx_takes_the_longest_name_there_is(self):
        """(It makes its table of names only for an address with two servers. Its folders for uploads are not asked: a user may not
        write there, and it says so after the configuration.)"""
        name = ".".join(["x" * 61] * 4) + ".org"
        for size, fits in ((512, True), (64, False)):
            with self.subTest(size=size), tempfile.TemporaryDirectory() as d:
                conf = os.path.join(d, "nginx.conf")
                with open(conf, "w") as f:
                    f.write("pid %s/pid; error_log stderr; events {}\nhttp { access_log off; server_names_hash_bucket_size %d;\n%s}\n" % (d, size, "".join(
                        "server { listen 127.0.0.1:8099; server_name %s; }\n" % n for n in (name, "cloud.example.org"))))
                said = subprocess.run(["nginx", "-t", "-c", conf, "-p", d], capture_output=True, text=True).stderr
                self.assertEqual(("syntax is ok" in said, "server_names_hash" in said), (fits, not fits), said)

    def test_a_name_that_would_break_the_configuration_is_refused(self):
        spec = types.SimpleNamespace(hostname="gate.home")
        for good in ("cloud.example.org", "Cloud.Example.org", "cloud_1.home", "*.example.org", "10.8.0.1", "xn--bcher-kva.example"):
            modules.Renderer.check_names(spec, {"module": "cloud", "server_name": good, "alias": ""})
        for bad in ("https://cloud.example.org", "cloud.example.org/", "cloud example.org", "..", "a..b", "a.home;", "a.home\n", "x" * 254):
            for where in ("server_name", "alias"):
                with self.subTest(bad=bad, where=where), self.assertRaises(KiwiError):
                    modules.Renderer.check_names(spec, dict({"module": "cloud", "server_name": "a.home", "alias": ""}, **{where: bad}))

    def test_a_range_is_one(self):
        env = self.renderer.env
        for good in ("192.168.0.0/16", "192.168.2.5", "192.168.2.5/24", "fd00::/8"):
            self.assertTrue(env.tests["network"](good), good)
        for bad in ("999.999.999.999/99", "192.168.0.0/16 10.0.0.0/8", "gate.home", "192.168.0.0/33", "", None, "fe80::1%eth0"):
            self.assertFalse(env.tests["network"](bad), bad)


class AdminPages(unittest.TestCase):
    setUp, tearDown, write, stack_of = (test_render.TestRender.setUp, test_render.TestRender.tearDown, test_render.TestRender.write,
                                        test_render.TestRender.stack_of)
    pages = [("dns", "dns.example.org", "/api"), ("portainer", "containers.example.org", "/"),
             ("downloader", "dl.example.org", "/"), ("downloader", "jd.example.org", "/socket"),
             ("vault", "vault.example.org", "/admin"), ("xmpp", "chat.example.org", "/admin")]

    def node(self, opened=(), via=MASTER, **proxy):
        apps = {"backup-server": {"backup_domain": "backup.example.org"}, "dns": {"pihole_hostname": "dns.example.org"},
                "portainer": {"portainer_hostname": "containers.example.org"}, "vault": {"vault_domain": "https://vault.example.org"},
                "downloader": {"download_dir": "/mnt/dl", "transmission_hostname": "dl.example.org", "jd_hostname": "jd.example.org"},
                "xmpp": {"xmpp_domain": "chat.example.org"}}
        for name in opened:
            apps[name]["public_admin"] = True
        apps["reverse-proxy"] = dict(test_render.TLS, public=True, via=via, **proxy)
        return dict(test_render.SH3, node=dict(apps, modules=["vpn-client"] + list(apps)))

    def test_only_the_five_apps_have_the_switch(self):
        ms = modules.discover()
        settings = {n: s for n, m in ms.modules.items() for s in m.settings if s.key == "public_admin"}
        self.assertEqual(set(settings), {app for app, _, _ in self.pages})
        for s in settings.values():
            self.assertEqual((s.type, s.default, s.help), ("bool", False, "Opens its admin page under its public name and at its onion address, if it has one."))
        self.assertFalse(any(s.get("admin") for s in ms.get("downloader").nginx["servers"]))

    def test_each_public_name_keeps_its_certificate_and_its_own_switch(self):
        for opened in ([], ["vault", "downloader", "dns"], ["xmpp", "portainer"]):
            data = self.node(opened, onion={"chat.example.org": "chat.onion", "containers.example.org": "containers.onion"})
            data["node"]["xmpp"]["separate"] = bool(opened)
            m, b = self.stack_of(data)
            conf = b.files["kn-nginx/nginx.conf"][0]
            acme = b.files["kiwi/acme.sh"][0].split("for name in ")[1].split(";")[0].split()
            spec = resolver.stack_spec(m, profiles.discover()["node"])
            renderer = modules.Renderer()
            names = renderer.exposure(spec)[0]
            self.assertCountEqual(names, acme)
            self.assertTrue(set(names) <= set(renderer.service_names(spec)))
            self.assertCountEqual(renderer.admin_names(spec), ["backup.example.org", "containers.example.org", "dns.example.org"])
            sites = {s.split("server_name ")[1].split(";")[0]: s for s in blocks(conf)}
            self.assertIn("backup.example.org", names)
            self.assertFalse(any("backup.example.org" in w for w in m.warnings))
            for app, name, path in self.pages:
                with self.subTest(name=name, opened=opened):
                    self.assertIn(name, names)
                    self.assertIn("/acme/%s/fullchain.pem" % name, sites[name])
                    site, page = sites[name], name
                    if path == "/admin":
                        page += path
                        rest, site = site.split("location ^~ /admin {")
                        self.assertNotIn("$kiwi_outside", rest)
                    self.assertEqual(any(page in w and "closed for the Internet" in w and app + ".public_admin" in w
                                         for w in m.warnings), app not in opened)
                    self.assertEqual("if ($kiwi_outside)" in site.split("proxy_pass")[0], app not in opened)
            self.assertIn("if ($kiwi_outside)", sites["jabber.sh3.home"])
            for name, app in (("chat.onion", "xmpp"), ("containers.onion", "portainer")):
                self.assertEqual("return 403" in sites[name], app not in opened)
            self.assertFalse(any("does nothing" in w for w in m.warnings))

    def test_only_names_that_answer_count(self):
        data = self.node(["downloader", "portainer"])
        data["node"]["downloader"].update(jdownloader=False, transmission_hostname="dl.home")
        data["node"]["portainer"]["portainer_hostname"] = "containers.home"
        for public in (True, False):
            data["node"]["reverse-proxy"]["public"] = public
            m, _ = self.stack_of(data)
            for name in ("downloader", "portainer"):
                self.assertIn(name + ".public_admin does nothing without a public name.", m.warnings)
            self.assertFalse(any("jd.example.org" in w for w in m.warnings))
            self.assertEqual(any("closed for the Internet" in w for w in m.warnings), public)

    def test_the_standby_takes_the_pages_setting(self):
        for opened in (False, True):
            data = self.node()
            data["node"]["modules"].remove("portainer")
            settings = dict(data["node"].pop("portainer"), public_admin=opened)
            _, b = self.stack_of(data, {"portainer": (settings, {})})
            self.assertNotIn("containers.example.org", b.files["kn-nginx/nginx.conf"][0])
            site = next(s for s in blocks(b.files["kn-nginx/nginx-ready.conf"][0]) if "server_name containers.example.org;" in s)
            self.assertEqual("if ($kiwi_outside)" in site, not opened)

    def test_only_the_named_masters_can_hand_on_a_connection(self):
        masters = [MASTER, "10.8.0.2"]
        for via, expected in ((MASTER, [MASTER]), (masters, masters)):
            for mesh, separate in ((True, False), (False, False), (False, True)):
                data = self.node(via=via)
                node = data["node"]
                node["modules"] = ["mesh" if mesh else "vpn-client", "reverse-proxy", "vault", "fail2ban"]
                if not mesh:
                    node["modules"].append("xmpp")
                    node["xmpp"]["separate"] = separate
                _, b = self.stack_of(data)
                conf = b.files["kn-nginx/nginx.conf"][0]
                block = next(s for s in blocks(conf) if "server_name vault.example.org;" in s)
                self.assertEqual(re.findall(r"set_real_ip_from (.*);", block), expected)
                peers = conf.split("geo $realip_remote_addr $kiwi_master {")[1].split("}")[0]
                self.assertEqual(re.findall(r"(\S+) 1;", peers), expected)
                self.assertLess(block.index("if ($kiwi_bad_proxy)"), block.index("if ($kiwi_banned)"))
                own = b.files["kiwi/fail2ban-own.sh"][0]
                self.assertEqual(re.findall(r"http://(.*?)/\.well-known/kiwi-own", own), expected)
                if mesh:
                    script = b.files["kiwi/vpn-ports.sh"][0]
                    for action in ("accept", "dnat ip to"):
                        self.assertEqual(re.findall(r"ip saddr (\S+) .*?tcp dport { 8443 } " + action, script), expected)
                else:
                    script = b.files["kn-vpn-client/post-rules.txt"][0]
                    for port in ["8443"] + (["15222", "15223", "15269"] if separate else ["15222,15223,15269"]):
                        self.assertEqual(re.findall(r"-s (\S+) .*?--dports? " + port + " -j", script), expected)

    def test_a_forwarded_nodes_own_port_answers_strangers_for_the_public_name_only(self):
        # its port 443 can stand open beside the master's way (Docker): only the public name itself answers a stranger there
        data = self.node(via=MASTER, federation={"allow": ["10.41.0.0/16"], "alias": {"domain": "example.org", "as": "there.home"}},
                         alias_fullchain=test_render.TLS["tls_fullchain"])
        _, b = self.stack_of(data)
        closed = {re.search(r"server_name ([^;]+);", x).group(1): "$kiwi_outside" in x.split("location")[0]
                  for x in blocks(b.files["kn-nginx/nginx.conf"][0]) if re.search(r"listen \S*443\b", x) and "return 301" not in x.split("location")[0]}
        self.assertTrue(closed["vault.there.home"])         # the same site by the name a linked network has for it
        self.assertEqual({n for n in closed if not closed[n]}, {"vault.example.org", "backup.example.org", "chat.example.org",
                                                                   "_", "vault.sh3.home"})      # (nothing there, and the way to its public name)

    def test_via_takes_individual_vpn_addresses(self):
        for via in ([], "", [MASTER, ""], "10.8.0.256", [MASTER, MESH], [MASTER, "gate.home"], [MASTER, "::1"]):
            with self.subTest(via=via), self.assertRaisesRegex(KiwiError, "via"):
                self.stack_of(dict(test_render.SH3, node={"modules": ["reverse-proxy", "vault"], "vault": {"vault_domain": "https://vault.example.org"},
                                                          "reverse-proxy": dict(test_render.TLS, public=True, via=via)}))

    def test_docker_web_ports_are_reserved_in_the_vpn_servers_namespace(self):
        gate = test_render.MACHINES["gate"]
        for port in (10080, 10443):
            master = dict(gate["master"], dns={"web_port": port, "pihole_hostname": "dns.example.org"},
                          **{"reverse-proxy": dict(test_render.TLS, public=True)})
            with self.assertRaisesRegex(KiwiError, "both listen on %d" % port):
                self.stack_of(dict(gate, master=master), runtime="docker")

    def serve(self, conf, node=None, reply="$http_x_real_ip $http_upgrade"):
        # The real sites, with temporary paths, loopback listeners and one backend that says what reached it.
        d = self.enterContext(tempfile.TemporaryDirectory())
        sockets = [socket.socket() for _ in range(9)]
        for s in sockets:
            s.bind(("127.0.0.1", 0))
        http, https, forwarded, app, tor_http, tor_https, published_http, published_https, relay = [s.getsockname()[1] for s in sockets]
        for s in sockets:
            s.close()
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=box.home",
                        "-keyout", d + "/privkey.pem", "-out", d + "/fullchain.pem"], check=True, capture_output=True)
        conf = conf.replace("/etc/nginx/onion-", "/etc/nginx/")
        os.makedirs(d + "/.well-known/acme-challenge", exist_ok=True)
        with open(d + "/.well-known/acme-challenge/token", "w") as f:
            f.write("challenge")
        conf = re.sub(r"/etc/nginx/(acme/[^/]+/)?", d + "/", conf).replace("/var/www/acme", d)
        conf = re.sub(r"^\s*(access_log|error_log|pid|include) +.*?;$", "", conf, flags=re.M)
        conf = conf.replace("worker_processes auto;", "master_process off; daemon off; pid nginx.pid; error_log stderr;")
        conf = conf.replace("http {", """http {
    access_log off;
    client_body_temp_path body; proxy_temp_path proxy; fastcgi_temp_path fastcgi; uwsgi_temp_path uwsgi; scgi_temp_path scgi;
    server { listen 127.0.0.1:%s; return 200 "%s"; }
""" % (app, reply))
        conf = re.sub(r"set \$(backend|join) https?://[^/;]+", r"set $\1 http://127.0.0.1:%d" % app, conf)
        for port, local in ((80, http), (443, https), (8443, forwarded), (8043, tor_http), (8044, tor_https),
                            (10080, published_http), (10443, published_https)):
            conf = conf.replace('"%d:' % port, '"%d:' % local)
            conf = re.sub(r"listen %s\b" % port, "listen 127.0.0.1:%s" % local, conf)
        conf = conf.replace("~^8443:", "~^%d:" % forwarded)
        if node:
            stream = os.path.join(os.path.dirname(shutil.which("nginx")), "../lib/nginx/modules/ngx_stream_module.so")
            if os.path.isfile(stream):
                conf = "load_module %s;\n" % os.path.abspath(stream) + conf
            elif "--with-stream " not in subprocess.run(["nginx", "-V"], capture_output=True, text=True).stderr:
                self.skipTest("needs nginx stream")
            conf = conf.replace("127.0.0.2:8443", "127.0.0.2:%s" % relay)
            conf = conf.replace("127.0.0.1:8443", "127.0.0.1:%s" % forwarded)
            conf = conf.replace(rules.NODE + ":8443", "127.0.0.1:%s" % node.forwarded).replace(rules.NODE + ":80", "127.0.0.1:%s" % node.http)
        with open(d + "/nginx.conf", "w") as f:
            f.write(conf)
        args = ["nginx", "-p", d, "-c", f.name]
        result = subprocess.run(args + ["-t"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        nginx = subprocess.Popen(args, stderr=subprocess.PIPE, text=True)
        self.addCleanup(nginx.communicate, timeout=5)
        self.addCleanup(nginx.terminate)
        for _ in range(100):
            if nginx.poll() is not None:
                self.fail(nginx.communicate()[1])
            try:
                socket.create_connection(("127.0.0.1", http), timeout=1).close()
                break
            except ConnectionRefusedError:
                time.sleep(.02)

        def ask(host, path="/", source="127.0.0.2", visitor="", plain=False, tor=None, published=False):
            port = http if plain else forwarded if visitor else https
            if published:
                port = published_http if plain else published_https
            if tor:
                port, plain = (tor_http, True) if tor == 8043 else (tor_https, False)
            conn = socket.create_connection(("127.0.0.1", port), timeout=3, source_address=(source, 0))
            if visitor == "UNKNOWN":
                conn.sendall(b"PROXY UNKNOWN\r\n")
            elif visitor:
                family, dest = ("TCP6", "::1") if ":" in visitor else ("TCP4", "127.0.0.1")
                conn.sendall(("PROXY %s %s %s 45678 443\r\n" % (family, visitor, dest)).encode())
            if not plain:
                conn = ssl._create_unverified_context().wrap_socket(conn, server_hostname=host)
            with conn:
                conn.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nX-Real-IP: 10.8.0.7\r\nX-Forwarded-For: 10.8.0.7\r\n"
                              "Upgrade: websocket\r\nConnection: close\r\n\r\n" % (path, host)).encode())
                with HTTPResponse(conn) as response:
                    response.begin()
                    return response.status, response.getheader("Location") or response.getheader("Content-Type"), response.read()
        ask.http, ask.forwarded, ask.nginx = http, forwarded, nginx
        return ask

    @unittest.skipUnless(shutil.which("nginx") and shutil.which("openssl"), "needs nginx and openssl")
    def test_a_private_node_answers_only_the_network_and_the_lan(self):
        # Only 127.0.0.1 is local in nginx's table. Give the VPN, a partner and the containers their own loopback ranges.
        page, registry = "https://status.box.home/?machine=box", "https://status.box.home/api/registry?machine=box"
        shared = {"names": {"ui.box.home": {"allow": ["127.4.0.0/16"]}}, "deny": ["127.4.0.0/16"]}
        proxy = dict(machine_page=page, machine_registry=registry, federation=shared)
        renderer = modules.Renderer()
        site = renderer.ms.get("portainer")
        site.nginx = dict(site.nginx, alias="redirect.box.home", extra_locations=[dict(path="/api", config="allow all;", proxy=True)])
        spec = modules.StackSpec("node", "box.home", ["mesh", "reverse-proxy", "portainer", "vault"], domain="home", docker_subnet="127.5.0.0/24",
                                 vpn_ip="127.2.0.7", mesh_subnet="127.2.0.0/16", files={"mesh/config_a": "config"},
                                 module_config={"mesh": {"mesh_b": "127.3.0.0/16"}, "reverse-proxy": proxy,
                                                "portainer": {"portainer_hostname": "ui.box.home"}})
        ask = self.serve(renderer.render(spec).files["kn-nginx/nginx.conf"][0])
        refused = (403, "text/plain", b"Closed for the Internet. Connect to the VPN first.\n")
        for host in ("ui.box.home", "vault.box.home", "redirect.box.home", "box.home", "unknown.example.org", "192.0.2.8"):
            for plain in (True, False):
                for path in ("/", "/.well-known/kiwi", "/api"):
                    with self.subTest(host=host, path=path, plain=plain):
                        self.assertEqual(ask(host, path, plain=plain), refused)
        for source in ("127.0.0.1", "127.2.0.8", "127.3.0.8", "127.4.0.8", "127.5.0.130"):
            self.assertEqual(ask("ui.box.home", "/api", source)[0], 200, source)
            self.assertEqual(ask("box.home", source=source, plain=True)[:2], (301, "https://box.home/"))
            self.assertEqual(ask("box.home", source=source)[:2], (302, page))
            self.assertEqual(ask("192.0.2.8", "/.well-known/kiwi", source)[:2], (302, registry))
        self.assertEqual(ask("vault.box.home", source="127.4.0.8")[0], 403)
        self.assertEqual(ask("ui.box.home", source="127.5.1.130"), refused)
        self.assertEqual(ask("redirect.box.home", source="127.0.0.1")[0], 301)
        with self.assertRaises(ConnectionResetError):
            ask("unknown.example.org", source="127.0.0.1")

    @unittest.skipUnless(shutil.which("nginx") and shutil.which("openssl"), "needs nginx and openssl")
    def test_each_master_hands_on_the_visitors_address(self):
        masters = ["127.0.0.3", "127.0.0.1"]
        _, b = self.stack_of(self.node(via=masters))
        ask = self.serve(b.files["kn-nginx/nginx.conf"][0])
        for source in masters:
            for visitor in ("203.0.113.8", "2001:db8::8"):
                self.assertEqual(ask("vault.example.org", "/", source, visitor)[2], (visitor + " websocket").encode())
                self.assertEqual(ask("vault.example.org", "/admin", source, visitor)[0], 403)
                self.assertEqual(ask("containers.example.org", "/", source, visitor)[0], 403)
            self.assertEqual(ask("vault.example.org", "/api", source, plain=True)[:2], (301, "https://vault.example.org/api"))
            self.assertEqual(ask("vault.example.org", "/.well-known/acme-challenge/token", source, plain=True)[2], b"challenge")
            with self.assertRaises((ConnectionResetError, RemoteDisconnected)):
                ask("containers.example.org", source=source, visitor="UNKNOWN")
        with self.assertRaises((ConnectionResetError, RemoteDisconnected)):
            ask("vault.example.org", visitor="10.8.0.7")

    @unittest.skipUnless(shutil.which("nginx") and shutil.which("openssl"), "needs nginx and openssl")
    def test_who_can_open_each_page(self):
        # The Internet may be let into /admin. It was never open to the LAN, containers or linked networks.
        masters = ["127.0.0.3", "127.0.0.4"]
        links = {"allow": ["198.18.1.0/24"], "deny": ["10.8.255.0/24"]}
        onion = {host: host.split(".")[0] + ".onion" for _, host, _ in self.pages}
        data = self.node(["dns", "xmpp"], via=masters, federation=links, onion=onion,
                         onion_fullchain=test_render.TLS["tls_fullchain"], onion_privkey=test_render.TLS["tls_privkey"])
        data["node"]["modules"].append("mesh")
        data["node"]["mesh"] = {"mesh_b": "10.9.0.0/16"}
        data["node"]["vpn-client"] = test_render.MACHINES["gate"]["master"]["vpn-client"]
        _, bundle = self.stack_of(data)
        ask = self.serve(bundle.files["kn-nginx/nginx.conf"][0])
        first, second = masters
        internet = "203.0.113.8"
        pages = [("containers.example.org", "/"), ("dns.example.org", "/admin"), ("vault.example.org", "/"),
                 ("vault.example.org", "/admin"), ("chat.example.org", "/admin")]
        # Who                       TCP peer     PROXY visitor    Tor    closed  opened  public  /admin  /admin opened
        for who, source, visitor, tor, *expected in [
            ("Internet",            "127.0.0.2", "",              None,   403,    200,    200,    403,    200),
            ("Internet via master 1", first,     internet,        None,   403,    200,    200,    403,    200),
            ("Internet via master 2", second,    internet,        None,   403,    200,    200,    403,    200),
            ("stranger's PROXY",    "127.0.0.1", internet,        None,   None,   None,   None,   None,   None),
            ("VPN",                 first,      "10.8.0.7",       None,   200,    200,    200,    200,    200),
            ("phone on master 2",   second,     "10.9.0.7",       None,   200,    200,    200,    200,    200),
            ("LAN",                 first,      "192.168.1.7",    None,   200,    200,    200,    403,    403),
            ("same range behind a master", first, "172.128.0.100", None, 403,   200,    200,    403,    200),
            ("linked network",      first,      "198.18.1.7",     None,   200,    200,    200,    403,    403),
            ("denied linked network", first,    "10.8.255.7",     None,   403,    403,    403,    403,    403),
            ("Tor",                 "127.0.0.1", "",              8043,   403,    200,    200,    403,    200),
            ("Tor with TLS",        "127.0.0.1", "",              8044,   403,    200,    200,    403,    200),
        ]:
            for (host, path), status in zip(pages, expected):
                with self.subTest(who=who, host=host, path=path):
                    if status is None:
                        with self.assertRaises((ConnectionResetError, RemoteDisconnected)):
                            ask(host, path, source, visitor)
                    else:
                        self.assertEqual(ask(onion[host] if tor else host, path, source, visitor, tor=tor)[0], status)

    @unittest.skipUnless(shutil.which("nginx") and shutil.which("openssl"), "needs nginx and openssl")
    def test_onion_without_public_names(self):
        for opened in (False, True):
            proxy = dict(test_render.TLS, onion={"portainer.sh3.home": "ui.onion", "vault.sh3.home": "vault.onion"})
            data = dict(test_render.SH3, node={"modules": ["vpn-client", "reverse-proxy", "portainer", "vault"],
                                               "reverse-proxy": proxy, "portainer": {"public_admin": opened}, "vault": {"public_admin": opened}})
            machine, bundle = self.stack_of(data)
            self.assertFalse(any("does nothing" in w for w in machine.warnings))
            self.assertEqual(any("vault.onion/admin is closed" in w for w in machine.warnings), not opened)
            ask = self.serve(bundle.files["kn-nginx/nginx.conf"][0])
            self.assertEqual(ask("vault.onion", tor=8043)[0], 200)
            for host, path in (("vault.onion", "/admin"), ("ui.onion", "/")):
                self.assertEqual(ask(host, path, source="127.0.0.1", tor=8043)[0], 200 if opened else 403)

    @unittest.skipUnless(shutil.which("nginx") and shutil.which("openssl"), "needs nginx and openssl")
    def test_phones_on_the_second_master(self):
        gate = test_render.MACHINES["gate"]
        master = dict(gate["master"], modules=["vpn-client", "vpn-server", "reverse-proxy", "dns", "xmpp"],
                      xmpp={"xmpp_domain": "chat.example.org"}, dns={"pihole_hostname": "dns.example.org"})
        master["vpn-server"] = dict(master["vpn-server"], phones_subnet="10.9.0.0/16")
        master["reverse-proxy"] = dict(test_render.TLS, public=True, access={"admin": ["10.8.5.0/24"]})
        for opened in (False, True):
            master["xmpp"]["public_admin"] = opened
            _, bundle = self.stack_of(dict(gate, master=master))
            # Stand in for the phone range on loopback, including the group without admin access.
            ask = self.serve(bundle.files["km-nginx/nginx.conf"][0].replace("10.9.", "127.9."))
            self.assertEqual(ask("dns.example.org", source="127.9.0.7")[0], 200)
            self.assertEqual(ask("chat.example.org", "/admin", "127.9.0.7")[0], 200)
            self.assertEqual(ask("chat.example.org", "/admin", "127.9.5.7")[0], 403)

    @unittest.skipUnless(shutil.which("nginx") and shutil.which("openssl"), "needs nginx and openssl")
    def test_play_keeps_the_normal_path_and_the_query(self):
        for name in ("", "play.example.org"):       # its own name is for the VPN; one of the person's own, on a public proxy, is for everybody
            node = {"modules": ["vpn-client", "reverse-proxy", "control"], "reverse-proxy": dict(test_render.TLS, public=bool(name), via="127.0.0.1"),
                    "control": {"play_page": True, "play_hostname": name}}
            _, b = self.stack_of(dict(test_render.SH3, node=node))
            ask = self.serve(b.files["kn-nginx/nginx.conf"][0], reply="$request_uri")
            for source, visitor, status in ((("127.0.0.1", "10.8.0.7", 200), ("127.0.0.1", "203.0.113.8", 200)) if name else
                                            (("127.0.0.1", "", 200), ("127.0.0.2", "", 403))):      # (127.0.0.2: nobody of this network)
                with self.subTest(name=name, source=source, visitor=visitor):
                    got, _, path = ask(name or "play.sh3.home", "/worlds/./new%20game?room=one&players=2", source, visitor)
                    self.assertEqual(got, status)
                    if got == 200:
                        self.assertEqual(path, b"/play/worlds/new%20game?room=one&players=2")

    @unittest.skipUnless(shutil.which("nginx") and shutil.which("openssl"), "needs nginx and openssl")
    def test_nginx_checks_the_https_visitor_before_upgrade(self):
        shared = {"allow": ["10.8.255.1", "198.18.1.0/24"], "deny": ["10.8.255.2", "198.18.0.0/16"]}
        data = self.node(via="127.0.0.1", access={"admin": ["10.8.5.0/24"]}, federation={"names": {"dl.example.org": shared}, "deny": shared["deny"]})
        _, b = self.stack_of(data)
        ask = self.serve(b.files["kn-nginx/nginx.conf"][0])
        refused = (403, "text/plain", b"Closed for the Internet. Connect to the VPN first.\n")
        for _, host, path in self.pages:
            with self.subTest(host=host):
                self.assertEqual(ask(host, path), refused)
                for visitor in ("203.0.113.8", "2001:db8::8"):
                    self.assertEqual(ask(host, path, "127.0.0.1", visitor), refused)
                self.assertEqual(ask(host, path, "127.0.0.1", "10.8.0.7")[0], 200)
        self.assertEqual(ask("backup.example.org", "/sh3.home/config")[0], 200)
        self.assertEqual(ask("backup.example.org", "/sh3.home/config", "127.0.0.1", "203.0.113.8")[0], 200)
        for visitor in ("172.128.0.1", "172.128.0.100"):       # nobody behind a master has an address of this machine's own containers
            self.assertEqual(ask("containers.example.org", "/", "127.0.0.1", visitor), refused)
        self.assertEqual(ask("vault.example.org", "/x%23/../admin")[0] in (400, 403), True)
        self.assertEqual(ask("vault.example.org", "/x#/../admin")[0], 400)
        for visitor in ("10.8.0.1", "192.168.1.13", "fd00::7", "fe80::1", "::1"):
            self.assertEqual(ask("containers.example.org", "/", "127.0.0.1", visitor)[0], 200, visitor)
        self.assertEqual(ask("containers.example.org", source="127.0.0.1")[2], b"127.0.0.1 websocket")
        self.assertEqual(ask("dl.example.org", "/", "127.0.0.1", "10.8.5.1")[0], 200)
        self.assertEqual(ask("dl.example.org", "/", "127.0.0.1", "10.8.255.1")[0], 200)
        self.assertEqual(ask("dl.example.org", "/", "127.0.0.1", "10.8.255.2")[0], 403)
        self.assertEqual(ask("dl.example.org", "/", "127.0.0.1", "198.18.1.7")[0], 200)
        self.assertEqual(ask("jd.example.org", "/", "127.0.0.1", "198.18.1.7")[0], 403)
        self.assertEqual(ask("vault.sh3.home", "/admin/details"), refused)
        self.assertEqual(ask("vault.sh3.home", "/api")[0], 301)
        self.assertEqual(ask("vault.sh3.home", "/admin", "127.0.0.1")[0], 301)
        self.assertEqual(ask("vault.example.org", "/api")[0], 200)
        self.assertEqual(ask("chat.example.org")[0], 302)
        self.assertEqual(ask("containers.example.org", "/index?q=1", plain=True)[:2], (301, "https://containers.example.org/index?q=1"))
        self.assertEqual(ask("containers.example.org", "/.well-known/acme-challenge/token", plain=True)[2], b"challenge")

    @unittest.skipUnless(shutil.which("nginx") and shutil.which("openssl"), "needs nginx and openssl")
    def test_both_meshes_reach_every_name_of_an_admin_page(self):
        # A second site in the same module has only the VPN mark. The first has several names and its own location rules.
        renderer = modules.Renderer()
        site = renderer.ms.get("portainer")
        site.nginx = dict(site.nginx, also="second.example.org", vpn_name="ui", alias="redirect.box.home",
                          servers=[dict(server_name="other.example.org", admin=True, proxy_pass="http://portainer")],
                          extra_locations=[dict(path="/api", config="allow all;", proxy=True)])
        proxy = dict(public=True, via=MASTER, federation={"allow": ["127.4.0.0/16"], "alias": {"domain": "home", "as": "there.home"}})
        spec = modules.StackSpec("node", "box.home", ["mesh", "reverse-proxy", "portainer"], domain="home",
                                 vpn_ip="127.2.0.7", mesh_subnet="127.2.0.0/16", files={"mesh/config_a": "config"},
                                 module_config={"mesh": {"mesh_b": "127.3.0.0/16"}, "reverse-proxy": proxy,
                                                "portainer": {"portainer_hostname": "ui.example.org"}})
        ask = self.serve(renderer.render(spec).files["kn-nginx/nginx.conf"][0])
        self.assertEqual(ask("other.example.org")[0], 200)
        for name in ("ui.example.org", "second.example.org", "ui.box.home", "ui.box.there.home", "redirect.box.home"):
            self.assertEqual(ask(name, "/api")[0], 403, name)
            for source in ("127.2.0.1", "127.3.0.8", "127.4.0.7"):
                self.assertEqual(ask(name, "/api", source)[0], 301 if name == "redirect.box.home" else 200, (name, source))

    @unittest.skipUnless(shutil.which("nginx") and shutil.which("openssl"), "needs nginx and openssl")
    def test_opening_the_public_name_keeps_the_access_rules(self):
        access = {"admin": ["10.8.5.0/24"], "others": ["10.8.6.0/24"]}
        shared = {"names": {"vault.example.org": {"allow": ["10.8.255.1"], "deny": ["10.8.255.2"]}}}
        _, b = self.stack_of(self.node({app for app, _, _ in self.pages}, via="127.0.0.1", access=access, federation=shared))
        ask = self.serve(b.files["kn-nginx/nginx.conf"][0])
        for _, name, path in self.pages:
            self.assertEqual(ask(name, path)[0], 200, name)
            self.assertEqual(ask(name, path, "127.0.0.1", "10.8.6.4")[0], 403, name)
        for visitor in ("10.8.5.4", "10.8.255.1", "192.168.1.13"):
            self.assertEqual(ask("vault.example.org", "/admin", "127.0.0.1", visitor)[0], 403, visitor)
            self.assertEqual(ask("vault.example.org", "/", "127.0.0.1", visitor)[0], 200, visitor)
        self.assertEqual(ask("vault.sh3.home", "/admin")[0], 403)
        self.assertEqual(ask("jabber.sh3.home", "/admin")[0], 403)

    @unittest.skipUnless(shutil.which("nginx") and shutil.which("openssl"), "needs nginx and openssl")
    def test_docker_published_ports_do_not_trust_the_bridge_gateway(self):
        # The gateway stands in for IPv6 clients of docker-proxy, even with a private bridge range.
        gateway = "127.20.0.1"
        for public in (False, True):
            data = self.node(["dns", "xmpp"], via="127.0.0.1")
            if not public:
                data["node"]["modules"] = ["vpn-client", "reverse-proxy", "vault", "portainer"]
                data["node"]["reverse-proxy"] = dict(test_render.TLS)
            data["node"]["docker_subnet"] = "127.20.0.0/24"
            _, bundle = self.stack_of(data, runtime="docker")
            service = bundle.compose["services"]["kn-nginx"]
            self.assertEqual(service["ports"], ["80:10080", "443:10443"])
            proxy = service["networks"]["knet-node"]["ipv4_address"]
            self.assertIn((proxy, "vault.sh3.home"), bundle.hosts)
            ask = self.serve(bundle.files["kn-nginx/nginx.conf"][0])
            self.assertEqual(ask("containers.example.org", source=gateway, published=True)[0], 403)
            for source in (gateway, "127.20.0.100"):
                self.assertEqual(ask("containers.example.org", source=source)[0], 200)
            self.assertEqual(ask("containers.example.org", source="127.20.0.100", published=True)[0], 200)
            self.assertEqual(ask("vault.example.org", source=gateway, plain=True, published=True)[0], 301 if public else 403)
            self.assertEqual(ask("vault.example.org", source=gateway, published=True)[0], 200 if public else 403)
            if public:
                self.assertEqual(ask("dns.example.org", source=gateway, published=True)[0], 200)
                self.assertEqual(ask("chat.example.org", "/admin", gateway, published=True)[0], 200)
                self.assertEqual(ask("chat.example.org", "/admin", gateway)[0], 403)
                self.assertEqual(ask("vault.example.org", "/api", gateway, plain=True, published=True)[:2], (301, "https://vault.example.org/api"))
                self.assertEqual(ask("vault.example.org", "/.well-known/acme-challenge/token", gateway, plain=True, published=True)[2], b"challenge")

    @unittest.skipUnless(shutil.which("nginx") and shutil.which("openssl"), "needs nginx and openssl")
    def test_docker_master_does_not_hand_on_the_gateway_as_a_lan_visitor(self):
        gate = test_render.MACHINES["gate"]
        master = dict(gate["master"], docker_subnet="172.20.0.0/24", dns={"pihole_hostname": "gate.example.org"})
        _, bundle = self.stack_of(self.node(["xmpp"], via="127.0.0.1"))
        # On the node the master's bridge looks like a LAN. It must not be handed on as the source.
        node = self.serve(bundle.files["kn-nginx/nginx.conf"][0].replace("172.16.0.0/12", "127.16.0.0/12"))
        names = {name: rules.NODE for name in ("containers.example.org", "vault.example.org", "chat.example.org")}
        for via in (None, node):
            master["reverse-proxy"] = dict(test_render.TLS, public=True, exposed={"names": names} if via else {})
            _, b = self.stack_of(dict(gate, master=master), runtime="docker")
            self.assertIn("443:10443/tcp", b.compose["services"]["km-vpn-server"]["ports"])
            conf = b.files["km-nginx/nginx.conf"][0].replace("172.20.0.", "127.20.0.")
            ask = self.serve(conf, via)
            gateway = "127.20.0.1"
            self.assertEqual(ask("gate.example.org", source=gateway, published=True)[0], 403)
            self.assertEqual(ask("gate.example.org", source=gateway)[0], 200)
            self.assertEqual(ask("gate.example.org", source="127.20.0.7", published=True)[0], 200)
            if via:
                self.assertEqual(ask("containers.example.org", source=gateway, published=True)[0], 403)
                self.assertEqual(ask("vault.example.org", source=gateway, published=True)[0], 200)
                self.assertEqual(ask("chat.example.org", "/admin", gateway, published=True)[0], 200)

    @unittest.skipUnless(shutil.which("nginx") and shutil.which("openssl"), "needs nginx and openssl")
    def test_the_master_answers_its_own_name_and_hands_on_a_nodes(self):
        _, b = self.stack_of(self.node(via="127.0.0.1"))
        node = self.serve(b.files["kn-nginx/nginx.conf"][0])
        master = dict(test_render.MACHINES["gate"]["master"])
        master["dns"] = dict(master["dns"], pihole_hostname="gate.example.org")
        master["reverse-proxy"] = dict(test_render.TLS, public=True, exposed={"names": {"vault.example.org": rules.NODE}})
        _, b = self.stack_of(dict(test_render.MACHINES["gate"], master=master))
        ask = self.serve(b.files["km-nginx/nginx.conf"][0], node)
        for name in ("gate.example.org", "vault.example.org"):
            self.assertEqual(ask(name, "/admin")[0], 403)
            self.assertEqual(ask(name, "/.well-known/acme-challenge/token", plain=True)[2], b"challenge")
        self.assertEqual(ask("gate.example.org", "/admin", "127.0.0.1")[0], 200)
        self.assertEqual(ask("vault.example.org", "/api")[0], 200)
        node.nginx.terminate()
        node.nginx.wait(timeout=5)
        for name in ("gate.example.org", "vault.example.org"):
            with self.subTest(name=name):
                self.assertEqual(ask(name, "/admin?q=1", plain=True)[:2], (301, "https://%s/admin?q=1" % name))


class LinkedNetworks(unittest.TestCase):
    """Several linked networks have this network's domain: they call its machines by one name, and each one's devices trust their own CA."""
    ONE, TWO, CUT = "127.4.0.1", "127.4.0.2", "127.4.0.3"
    PEM = "-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n"
    serve = AdminPages.serve

    def linked(self, chains, runtime="podman", files=None, vault=None, **proxy):
        at = [self.ONE, self.TWO, self.CUT]
        shared = {"names": {n: {"allow": at, "deny": at} for n in ("vault.box.home", "paste.box.home")}, "deny": at, "alias": {"domain": "home", "as": "berg-one.home"}}
        given = {"reverse-proxy/tls_fullchain": b"own", "reverse-proxy/tls_privkey": b"key", "reverse-proxy/alias_fullchain": b"first"}
        spec = modules.StackSpec("node", "box.home", ["mesh", "reverse-proxy", "vault"] + (["paste"] if vault else []), domain="home",
                                 vpn_ip="127.2.0.7", mesh_subnet="127.2.0.0/16", runtime=runtime, files=dict({"mesh/config_a": "config"}, **(given if files is None else files)),
                                 module_config={"reverse-proxy": dict(proxy, federation=shared, alias_chains=chains, alias_key="0123456789abcdef"),
                                                "vault": vault or {}})
        return modules.Renderer().render(spec)

    def test_each_one_has_a_file_of_its_own(self):
        for runtime in ("podman", "docker"):
            b = self.linked({self.ONE: self.PEM % "one", self.TWO: self.PEM % "two"}, runtime)
            for n, word in ((self.ONE, "one"), (self.TWO, "two")):
                self.assertEqual(b.files["kn-nginx/alias-%s.pem" % n][:2], (self.PEM % word, 0o644))
            nginx = b.compose["services"]["kn-nginx"]
            mounts = [v.split(":")[1] for v in nginx["volumes"]]
            for f in ("alias-fullchain.pem", "alias-%s.pem" % self.ONE, "alias-%s.pem" % self.TWO, "start.sh"):
                self.assertIn("/etc/nginx/" + f, mounts)
            self.assertEqual(nginx["command"], "/bin/sh /etc/nginx/start.sh")
            self.assertNotIn("public_names", b.files["kn-nginx/start.sh"][0])
            self.assertIn("0123456789abcdef", b.files["kn-nginx/start.sh"][0])      # another key: another file, so nginx starts again
            self.assertEqual(b.preflight, ["kn-nginx|/bin/sh /etc/nginx/start.sh"])
            for name in ("BEGIN", "key"):
                self.assertNotIn(name + "\n", b.files["kn-nginx/nginx.conf"][0])

    def test_one_alone_stays_as_it_was(self):
        b = self.linked({})
        self.assertFalse([f for f in b.files if re.search(r"nginx/(alias-1|start)", f)])
        conf = b.files["kn-nginx/nginx.conf"][0]
        self.assertIn("ssl_certificate     /etc/nginx/alias-fullchain.pem;\n        ssl_certificate_key /etc/nginx/privkey.pem;", conf)
        self.assertNotIn("kiwi_alias_cert", conf)
        self.assertNotIn("command", b.compose["services"]["kn-nginx"])
        self.assertEqual(b.preflight, ["kn-nginx|nginx -t"])

    def test_what_does_not_fit_is_refused(self):
        with self.assertRaisesRegex(KiwiError, "IPv4 address"):
            self.linked({"berg-two": self.PEM % "two"})
        with self.assertRaisesRegex(KiwiError, "goes with alias_fullchain"):
            self.linked({self.ONE: self.PEM % "one"}, files={})

    @unittest.skipUnless(shutil.which("nginx") and shutil.which("openssl"), "needs nginx and openssl")
    def test_each_one_gets_what_its_own_ca_signed(self):
        conf = self.linked({n: self.PEM % n for n in (self.ONE, self.TWO, self.CUT)}).files["kn-nginx/nginx.conf"][0]
        self.assertEqual(conf.count("/dev/shm/kiwi-alias/privkey.pem;"), 1)
        ask = self.serve(conf.replace("/dev/shm/kiwi-alias/", "/etc/nginx/"))
        d = ask.nginx.args[2]

        def sign(f, cn):
            subprocess.run(["openssl", "req", "-x509", "-key", d + "/privkey.pem", "-days", "1", "-subj", "/CN=" + cn, "-out", d + "/" + f],
                           check=True, capture_output=True)

        def shown(source, name="vault.box.berg-one.home"):
            port = int(re.search(r"listen 127.0.0.1:(\d+) ssl", open(d + "/nginx.conf").read()).group(1))
            with socket.create_connection(("127.0.0.1", port), timeout=3, source_address=(source, 0)) as conn:
                with ssl._create_unverified_context().wrap_socket(conn, server_hostname=name) as tls:
                    der = tls.getpeercert(binary_form=True)
            return subprocess.run(["openssl", "x509", "-inform", "DER", "-noout", "-subject", "-nameopt", "RFC2253"], input=der,
                                  check=True, capture_output=True).stdout.decode().strip().split("CN=")[1]
        sign("alias-fullchain.pem", "one"), sign("alias-%s.pem" % self.ONE, "one"), sign("alias-%s.pem" % self.TWO, "two")
        self.assertEqual([shown(x) for x in (self.ONE, self.TWO, self.ONE, "127.2.0.9")], ["one", "two", "one", "one"])
        self.assertEqual(shown(self.TWO, "vault.box.home"), "box.home")             # this network's own name: its own certificate
        # one that is missing, or cut short, is that network's alone
        for what in (None, "-----BEGIN CERTIFICATE-----\nMIIB"):
            if what:
                with open(d + "/alias-%s.pem" % self.CUT, "w") as f:
                    f.write(what)
            with self.assertRaises(OSError):
                shown(self.CUT)
            self.assertEqual([shown(x) for x in (self.ONE, self.TWO)], ["one", "two"])
        sign("alias-%s.pem" % self.TWO, "two again")            # renewed for the same key
        self.assertEqual(shown(self.TWO), "two again")

    def test_no_page_leads_to_the_key(self):
        """nginx's workers can open the copy, so nothing that hands files out may lead there. Two places do, each with a folder of its own."""
        files = r"(?<![\w$.:-])(root|alias|try_files|autoindex|index|include|proxy_store|dav_methods|ssi|xslt_stylesheet)\s+[^;{]*;"
        with open(os.path.join(ROOT, "modules", "reverse-proxy", "nginx.conf.j2")) as f:
            own = [m.group(0) for m in re.finditer(files, re.sub(r"(?m)^\s*#.*$", "", f.read()))]
        self.assertEqual(sorted(own), ["alias /etc/nginx/kiwi-own/list;", "include       /etc/nginx/mime.types;",
                                       "include /etc/nginx/banned/*.map;", "root /var/www/acme;"])

        def texts(v):
            return [v] if isinstance(v, str) else [t for x in (v.values() if isinstance(v, dict) else v if isinstance(v, list) else ()) for t in texts(x)]
        for name, mod in modules.Renderer().ms.modules.items():         # what an app adds to its site
            for text in texts(mod.nginx):
                self.assertNotRegex(text + ";", files, name)
                self.assertNotIn("/dev/", text, name)

    @unittest.skipUnless(shutil.which("nginx") and shutil.which("openssl"), "needs nginx and openssl")
    def test_a_path_with_dots_does_not_leave_its_folder(self):
        conf = self.linked({n: self.PEM % n for n in (self.ONE, self.TWO)}, public=True, via=["127.0.0.3"],
                           vault={"vault_domain": "vault.example.org"}).files["kn-nginx/nginx.conf"][0]
        self.assertIn("root /var/www/acme;", conf)
        ask = self.serve(conf.replace("/dev/shm/kiwi-alias/", "/etc/nginx/"))
        d, challenge = ask.nginx.args[2], "/.well-known/acme-challenge/"
        os.mkdir(d + "/.well-known/secret")
        shutil.copy(d + "/fullchain.pem", d + "/alias-%s.pem" % self.ONE)
        for place in (d + "/.well-known/secret/key", d + "/key"):
            with open(place, "w") as f:
                f.write("the key")
        self.assertEqual(ask("vault.example.org", challenge + "token", plain=True)[2], b"challenge")
        self.assertEqual(ask("paste.box.berg-one.home", source=self.ONE)[0], 200)

        def got(*args, **kw):
            try:
                return ask(*args, **kw)[2]
            except (ConnectionResetError, RemoteDisconnected):          # (nothing for that name there)
                return b""
        for up in ("..", "%2e%2e", "%2E.", ".%2e", "..%2f..", "%2e%2e%2f%2e%2e", "..%5c..", "....", "..;", "%252e%252e", "//..", "token/.."):
            for path in ("secret/key", "../key", "key", up + "/key", up + "/" + up + "/" + up + d + "/key"):
                for host in ("vault.example.org", "paste.box.berg-one.home"):
                    for plain in (True, False):
                        with self.subTest(up=up, path=path, plain=plain):
                            self.assertNotIn(b"the key", got(host, challenge + up + "/" + path, self.ONE, plain=plain))

    def test_the_key_is_for_nginx_alone(self):
        d = self.enterContext(tempfile.TemporaryDirectory())
        for name, does in (("nginx", "echo started"), ("chgrp", 'echo "$*" >> "%s/asked"' % d)):        # (that ID is root's to give)
            with open(os.path.join(d, name), "w") as f:
                f.write("#!/bin/sh\n%s\n" % does)
            os.chmod(f.name, 0o755)
        text = self.linked({self.ONE: self.PEM % "one", self.TWO: self.PEM % "two"}).files["kn-nginx/start.sh"][0]
        for a, b in (("/dev/shm/", d + "/shm/"), ("/etc/group", d + "/group"), ("/etc/nginx/privkey.pem", d + "/privkey.pem")):
            self.assertIn(a, text)
            text = text.replace(a, b)
        with open(d + "/group", "w") as f:
            f.write("nginx:x:101:nginx\n")

        def start(**env):
            r = subprocess.run(["sh", "-c", text], env=dict(os.environ, PATH=d + ":" + os.environ["PATH"], **env), capture_output=True, text=True)
            self.assertEqual((r.returncode, r.stdout), (0, "started\n"), r.stderr)
            return r.stderr
        self.assertIn("could not get the key", start())         # every other name opens all the same
        for key in ("one key", "another"):
            with open(d + "/privkey.pem", "w") as f:
                f.write(key)
            self.assertEqual(start(), "")
            copy = d + "/shm/kiwi-alias/privkey.pem"
            with open(copy) as f:
                self.assertEqual(f.read(), key)
            self.assertEqual((os.stat(copy).st_mode & 0o7777, os.stat(os.path.dirname(copy)).st_mode & 0o7777), (0o440, 0o710))
        self.assertEqual(os.listdir(os.path.dirname(copy)), ["privkey.pem"])
        with open(d + "/group") as f:
            self.assertEqual(f.read(), "nginx:x:101:nginx\nkiwi-alias:x:2000000000:nginx\n")
        with open(d + "/asked") as f:
            self.assertEqual({x.split()[0] for x in f}, {"2000000000"})


class RenewedCertificate(unittest.TestCase):
    render = rules.AccessRules.render

    @classmethod
    def setUpClass(cls):
        cls.renderer = modules.Renderer()

    def setUp(self):
        self.d = self.enterContext(tempfile.TemporaryDirectory())
        self.nginx = os.path.join(self.d, "km-nginx")
        for folder in ("letsencrypt/live/chat.example.org", "acme/chat.example.org", "www"):
            os.makedirs(os.path.join(self.nginx, folder))
        os.makedirs(os.path.join(self.d, "bin"))
        for name, text in (("podman", PODMAN), ("nginx", NGINX), ("sleep", "#!/bin/sh\n"), ("systemd-run", "#!/bin/sh\n"),
                           ("cmp", '#!/bin/sh\n[ -f "$3" ] && [ "$(cat "$2")" = "$(cat "$3")" ]\n')):       # (not in the image of CI)
            with open(os.path.join(self.d, "bin", name), "w") as f:
                f.write(text)
            os.chmod(f.name, 0o755)
        self.put("letsencrypt/live", "new"), self.put("acme", "old")
        self.env = dict(os.environ, PATH=os.path.join(self.d, "bin") + ":" + os.environ["PATH"], STATE=self.d, ACME=os.path.join(self.nginx, "acme"))

    def put(self, where, what, files=("fullchain", "privkey")):
        for f in files:
            with open(os.path.join(self.nginx, where, "chat.example.org", f + ".pem"), "w") as fh:
                fh.write("%s %s\n" % (f, what))
            os.chmod(fh.name, 0o600)

    def there(self):
        out = []
        for f in ("fullchain", "privkey"):
            with open(os.path.join(self.nginx, "acme", "chat.example.org", f + ".pem")) as fh:
                out.append(fh.read().split()[1])
        return out

    def renew(self):
        text = self.render("reverse-proxy/acme.sh", docker_dir=self.d, container_prefix="km", public_names=["chat.example.org"],
                           acme_image="certbot", acme_email="it's@example.org", acme_staging=False)
        r = subprocess.run(["bash", "-c", text], env=self.env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(self.d, "asked")) as f:
            asked = f.read()
        os.unlink(os.path.join(self.d, "asked"))
        return asked

    def test_certificate_and_key_come_together_after_a_cut(self):
        self.put("acme", "new", ["fullchain"])              # the run before stopped between the two
        asked = self.renew()
        self.assertEqual(self.there(), ["new", "new"])
        self.assertIn("nginx -s reload", asked)
        self.assertIn("--email it's@example.org", asked)
        self.assertEqual(os.stat(os.path.join(self.nginx, "acme", "chat.example.org", "privkey.pem")).st_mode & 0o777, 0o600)
        self.assertNotIn("nginx -s reload", self.renew())   # nothing new

    def test_a_reload_that_failed_is_asked_for_again(self):
        down = os.path.join(self.d, "down")
        open(down, "w").close()
        self.assertIn("nginx -s reload", self.renew())
        os.unlink(down)
        self.assertIn("nginx -s reload", self.renew())
        self.assertNotIn("nginx -s reload", self.renew())

    def test_the_web_server_starts_with_a_pair_that_was_cut(self):
        for f in ("fullchain", "privkey"):
            with open(os.path.join(self.nginx, f + ".pem"), "w") as fh:
                fh.write("%s own\n" % f)
        os.makedirs(os.path.join(self.nginx, "acme", "wiki.example.org"))
        for f in ("fullchain", "privkey"):
            shutil.copy(os.path.join(self.nginx, "acme", "chat.example.org", f + ".pem"), os.path.join(self.nginx, "acme", "wiki.example.org"))
        self.put("acme", "new", ["fullchain"])
        text = self.render("reverse-proxy/start.sh", public_names=["wiki.example.org", "chat.example.org", "new.example.org"])
        text = re.sub(r'(?<!PrivateKey\(")(?<!-e .s\|\.\*")/etc/nginx', self.nginx, text)
        r = subprocess.run(["sh", "-c", text], env=self.env, capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout), (0, "started\n"), r.stderr)
        self.assertEqual(self.there(), ["own", "own"])      # (acme.sh puts the right ones there again)
        with open(os.path.join(self.nginx, "acme", "wiki.example.org", "privkey.pem")) as fh:
            self.assertEqual(fh.read(), "privkey old\n")    # the one that is whole stays
        # one that is cut short, or empty: nginx names it by another error, or the script sees it
        for what in ("fullchain cut\n", ""):
            with open(os.path.join(self.nginx, "acme", "chat.example.org", "fullchain.pem"), "w") as fh:
                fh.write(what)
            r = subprocess.run(["sh", "-c", text], env=self.env, capture_output=True, text=True)
            self.assertEqual((r.returncode, r.stdout), (0, "started\n"), r.stderr)
            self.assertEqual(self.there(), ["own", "own"])


if __name__ == "__main__":
    unittest.main()
