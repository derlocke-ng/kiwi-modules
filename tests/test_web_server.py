"""The reverse proxy: what one name can break or tell, and a renewed certificate cut in the middle. The scripts run as they are
rendered, with a stand-in for podman and nginx."""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
from kiwimodules import modules  # noqa: E402
from kiwimodules.util import KiwiError  # noqa: E402
import test_access_rules as rules  # noqa: E402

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
