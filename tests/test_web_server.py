"""The reverse proxy: what one name can break or tell, and a renewed certificate cut in the middle. The scripts run as they are
rendered, with a stand-in for podman and nginx."""
from http.client import HTTPResponse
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
                                       websocket=False, hsts=None, same_as=""), **s) for s in servers], upstreams=[], machine_registry="https://status.box.home/api/registry?machine=gate",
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
            self.assertEqual((s.type, s.default, s.help), ("bool", False, "Opens its admin page for the Internet, under its public name."))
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
            for name in ("jabber.sh3.home", "chat.onion", "containers.onion"):
                self.assertIn("if ($kiwi_outside)", sites[name])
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

    def test_via_takes_individual_vpn_addresses(self):
        for via in ([], "", [MASTER, ""], "10.8.0.256", [MASTER, MESH], [MASTER, "gate.home"], [MASTER, "::1"]):
            with self.subTest(via=via), self.assertRaisesRegex(KiwiError, "via"):
                self.stack_of(dict(test_render.SH3, node={"modules": ["reverse-proxy", "vault"], "vault": {"vault_domain": "https://vault.example.org"},
                                                          "reverse-proxy": dict(test_render.TLS, public=True, via=via)}))

    def serve(self, conf, node=None):
        # The real sites, with temporary paths, loopback listeners and one backend that says what reached it.
        d = self.enterContext(tempfile.TemporaryDirectory())
        sockets = [socket.socket() for _ in range(4)]
        for s in sockets:
            s.bind(("127.0.0.1", 0))
        http, https, forwarded, app = [s.getsockname()[1] for s in sockets]
        for s in sockets:
            s.close()
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=box.home",
                        "-keyout", d + "/privkey.pem", "-out", d + "/fullchain.pem"], check=True, capture_output=True)
        os.makedirs(d + "/.well-known/acme-challenge", exist_ok=True)
        with open(d + "/.well-known/acme-challenge/token", "w") as f:
            f.write("challenge")
        conf = re.sub(r"/etc/nginx/(acme/[^/]+/)?", d + "/", conf).replace("/var/www/acme", d)
        conf = re.sub(r"^\s*(access_log|error_log|pid|include) +.*?;$", "", conf, flags=re.M)
        conf = conf.replace("worker_processes auto;", "master_process off; daemon off; pid nginx.pid; error_log stderr;")
        conf = conf.replace("http {", """http {
    access_log off;
    client_body_temp_path body; proxy_temp_path proxy; fastcgi_temp_path fastcgi; uwsgi_temp_path uwsgi; scgi_temp_path scgi;
    server { listen 127.0.0.1:%s; return 200 "$http_x_real_ip $http_upgrade"; }
""" % app)
        conf = re.sub(r"set \$(backend|join) https?://[^;]+;", r"set $\1 http://127.0.0.1:%d;" % app, conf)
        for port, local in ((80, http), (443, https), (8443, forwarded)):
            conf = re.sub(r"listen %s\b" % port, "listen 127.0.0.1:%s" % local, conf)
        if node:
            stream = os.path.join(os.path.dirname(shutil.which("nginx")), "../lib/nginx/modules/ngx_stream_module.so")
            if os.path.isfile(stream):
                conf = "load_module %s;\n" % os.path.abspath(stream) + conf
            elif "--with-stream " not in subprocess.run(["nginx", "-V"], capture_output=True, text=True).stderr:
                self.skipTest("needs nginx stream")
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

        def ask(host, path="/", source="127.0.0.2", visitor="", plain=False):
            port = http if plain else forwarded if visitor else https
            conn = socket.create_connection(("127.0.0.1", port), timeout=3, source_address=(source, 0))
            if visitor:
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
        self.assertEqual(ask("containers.example.org", visitor="10.8.0.7")[0], 403)
        self.assertEqual(ask("vault.example.org", visitor="203.0.113.8")[2], b"127.0.0.2 websocket")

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
        for visitor in ("10.8.0.1", "192.168.1.13", "fd00::7", "fe80::1", "::1", "172.128.0.1"):
            self.assertEqual(ask("containers.example.org", "/", "127.0.0.1", visitor)[0], 200, visitor)
        self.assertEqual(ask("containers.example.org", source="127.0.0.1")[2], b"127.0.0.1 websocket")
        self.assertEqual(ask("containers.example.org", visitor="10.8.0.7"), refused)    # PROXY from someone else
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
        proxy = dict(public=True, via=MASTER, federation={"alias": {"domain": "home", "as": "there.home"}})
        spec = modules.StackSpec("node", "box.home", ["mesh", "reverse-proxy", "portainer"], domain="home",
                                 vpn_ip="127.2.0.7", mesh_subnet="127.2.0.0/16", files={"mesh/config_a": "config"},
                                 module_config={"mesh": {"mesh_b": "127.3.0.0/16"}, "reverse-proxy": proxy,
                                                "portainer": {"portainer_hostname": "ui.example.org"}})
        ask = self.serve(renderer.render(spec).files["kn-nginx/nginx.conf"][0])
        self.assertEqual(ask("other.example.org")[0], 200)
        for name in ("ui.example.org", "second.example.org", "ui.box.home", "ui.box.there.home", "redirect.box.home"):
            self.assertEqual(ask(name, "/api")[0], 403, name)
            for source in ("127.2.0.1", "127.3.0.8"):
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
        text = re.sub(r'(?<!PrivateKey\(")/etc/nginx', self.nginx, text)
        r = subprocess.run(["sh", "-c", text], env=self.env, capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout), (0, "started\n"), r.stderr)
        self.assertEqual(self.there(), ["own", "own"])      # (acme.sh puts the right ones there again)
        with open(os.path.join(self.nginx, "acme", "wiki.example.org", "privkey.pem")) as fh:
            self.assertEqual(fh.read(), "privkey old\n")    # the one that is whole stays


if __name__ == "__main__":
    unittest.main()
