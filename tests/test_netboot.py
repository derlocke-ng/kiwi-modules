"""The netboot module (kiwi-server docs/design/local-first.md, 2): its rendering, and images/netboot/netboot.py,
the proxy DHCP's configuration and the HTTP server that gives each waiting machine its installer once.
Run: python3 -m unittest discover -s tests
"""
import hashlib
import importlib.util
import io
import json
import os
import shutil
import socket
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import ipaddress

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "lib"))

import yaml  # noqa: E402

from kiwimodules import cli  # noqa: E402

MAC = "52:54:00:81:00:21"


def load_netboot():
    spec = importlib.util.spec_from_file_location("netboot", os.path.join(ROOT, "images", "netboot", "netboot.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def piece_tar(name="pxe1", files=None, once=("config.img",), fetch=(), expires=None, script="#!ipxe\nkernel @BASE@/k\nboot\n"):
    files = files if files is not None else {"config.img": b"its secrets"}
    meta = {"name": name, "kind": "coreos", "files": sorted(files), "once": list(once), "fetch": list(fetch),
            "made": int(time.time()), "expires": expires if expires is not None else int(time.time()) + 3600}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for n, data in [("boot.ipxe", script.encode()), ("piece.json", json.dumps(meta).encode())] + sorted(files.items()):
            info = tarfile.TarInfo(n)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    buf.seek(0)
    return buf


class TestNetbootModule(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-netboot-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def render(self, modules):
        p = os.path.join(self.tmp, "nb.yaml")
        with open(os.path.join(self.tmp, "seed"), "wb") as f:
            f.write(b"kiwi-netboot-test-seed-0123456789")
        with open(p, "w") as f:
            yaml.safe_dump({"name": "nb", "domain": "home", "target": "debian", "role": "node", "seed": "seed",
                            "node": {"docker_dir": "/srv/kiwi", "modules": modules}}, f)
        out = os.path.join(self.tmp, "out")
        return cli.main(["render", p, "-o", out]), out

    def test_it_answers_on_the_hosts_network_with_its_installers_in_ram(self):
        rc, out = self.render(["netboot"])
        self.assertEqual(rc, 0)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            svc = yaml.safe_load(f)["services"]["kn-netboot"]
        self.assertEqual(svc["network_mode"], "host")
        self.assertIn("NET_ADMIN", svc["cap_add"])
        self.assertEqual(svc["tmpfs"], ["/run/netboot:mode=0700"])          # what waits, with its secrets: RAM only
        self.assertEqual(svc["environment"]["NETBOOT_PORT"], "8067")
        self.assertIn("/srv/kiwi/kn-netboot:/data:z", svc["volumes"])
        with open(os.path.join(out, "stack.sh")) as f:
            stack = f.read()
        for port in ("67/udp", "69/udp", "4011/udp", "8067/tcp"):
            self.assertIn("'%s'" % port, stack)

    def test_it_does_not_share_port_67_with_the_dhcp_relay(self):
        import contextlib
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc, _out = self.render(["dns", "dhcp-relay", "netboot"])
        self.assertNotEqual(rc, 0)
        self.assertIn("netboot and dhcp-relay both answer DHCP on port 67", err.getvalue())


class TestNetbootServer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-netboot-")
        self.nb = load_netboot()
        self.nb.RUN = os.path.join(self.tmp, "run")
        self.nb.DATA = os.path.join(self.tmp, "data")
        os.makedirs(self.nb.RUN)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_proxy_dhcp_answers_only_the_machines_that_wait(self):
        net = ipaddress.ip_network("10.81.0.0/24")
        conf = self.nb.dnsmasq_conf("enp1s0", "10.81.0.10", net, 8067, [])
        self.assertIn("dhcp-range=10.81.0.0,proxy,255.255.255.0", conf)    # no addresses of its own
        self.assertIn("port=0", conf)                                       # no DNS
        self.assertIn("interface=enp1s0", conf)
        self.assertNotIn("dhcp-mac", conf)                                  # nobody waits: nobody is answered
        self.assertIn("dhcp-ignore=tag:!install", conf)
        self.assertTrue(all("tag:chain" in ln or "tag:script" in ln for ln in conf.splitlines() if ln.startswith("pxe-service")))
        conf = self.nb.dnsmasq_conf("enp1s0", "10.81.0.10", net, 8067, [MAC])
        self.assertIn("dhcp-mac=set:install,%s" % MAC, conf)
        self.assertIn('pxe-service=tag:chain,x86PC,"kiwi netboot",undionly.kpxe', conf)        # firmware without iPXE
        self.assertIn('pxe-service=tag:chain,X86-64_EFI,"kiwi netboot",snponly.efi', conf)
        self.assertIn('pxe-service=tag:script,X86-64_EFI,"kiwi netboot",http://10.81.0.10:8067/boot.ipxe', conf)

    def test_paths_it_answers(self):
        r = self.nb.route
        self.assertEqual(r("/boot.ipxe"), ("boot",))
        self.assertEqual(r("/m/52%3A54%3A00%3A81%3A00%3A21"), ("script", MAC))
        self.assertEqual(r("/m/52-54-00-81-00-21/config.img"), ("file", MAC, "config.img"))
        self.assertEqual(r("/files/deb.debian.org/debian/linux"), ("shared", "deb.debian.org/debian/linux"))
        self.assertIsNone(r("/files/../run/netboot/machines"))
        self.assertIsNone(r("/m/52:54:00:81:00:21/..%2Fpiece.json"))
        self.assertIsNone(r("/etc/passwd"))
        self.assertEqual(self.nb.shared_path("https://deb.debian.org/debian/dists/trixie/x/linux"),
                         "deb.debian.org/debian/dists/trixie/x/linux")

    def test_the_neighbour_table_names_who_asks(self):
        p = os.path.join(self.tmp, "arp")
        with open(p, "w") as f:
            f.write("IP address       HW type     Flags       HW address            Mask     Device\n"
                    "10.81.0.112      0x1         0x2         52:54:00:81:00:21     *        enp1s0\n"
                    "10.81.0.113      0x1         0x0         00:00:00:00:00:00     *        enp1s0\n")
        self.assertEqual(self.nb.neighbour_mac("10.81.0.112", p), MAC)
        self.assertEqual(self.nb.neighbour_mac("10.81.0.113", p), "")      # incomplete: nobody
        self.assertEqual(self.nb.neighbour_mac("10.81.0.114", p), "")

    def test_put_fetches_the_shared_files_once_and_checks_them(self):
        src = os.path.join(self.tmp, "kernel")
        with open(src, "wb") as f:
            f.write(b"a kernel")
        sha = hashlib.sha256(b"a kernel").hexdigest()
        url = "file://" + src
        out = io.StringIO()
        self.nb.put(MAC, piece_tar(fetch=[{"url": url, "sha256": sha}]), out)
        kept = os.path.join(self.nb.DATA, "files", self.nb.shared_path(url))
        with open(kept, "rb") as f:
            self.assertEqual(f.read(), b"a kernel")
        self.assertIn(MAC, self.nb.waiting())
        self.assertEqual(oct(os.stat(os.path.join(self.nb.RUN, "machines", MAC, "config.img")).st_mode & 0o777), "0o600")
        os.unlink(src)                                         # fetched once: not again
        self.nb.put(MAC, piece_tar(fetch=[{"url": url, "sha256": sha}]), out)
        with self.assertRaises(SystemExit):                    # a file that is not what its checksum says: refused
            self.nb.put("52:54:00:81:00:22", piece_tar(fetch=[{"url": "file://" + kept, "sha256": "0" * 64}]), out)
        self.assertNotIn("52:54:00:81:00:22", self.nb.waiting())
        with self.assertRaises(SystemExit):                    # only plain files with plain names
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as t:
                info = tarfile.TarInfo("../escape")
                t.addfile(info, io.BytesIO(b""))
            buf.seek(0)
            self.nb.put(MAC, buf, out)
        self.nb.drop(MAC)
        self.assertEqual(self.nb.waiting(), {})
        self.assertEqual([e["what"] for e in self.nb.listing()["events"]], ["waits", "waits", "dropped"])

    def test_a_machine_past_its_time_waits_no_more(self):
        self.nb.put(MAC, piece_tar(expires=int(time.time()) - 1), io.StringIO())
        self.assertEqual(self.nb.waiting(), {})

    def test_its_installer_goes_to_its_mac_only_and_only_once(self):
        arp = os.path.join(self.tmp, "arp")
        with open(arp, "w") as f:
            f.write("IP address HW type Flags HW address Mask Device\n127.0.0.1 0x1 0x2 %s * lo\n" % MAC)
        real = self.nb.neighbour_mac
        self.nb.neighbour_mac = lambda ip: real(ip, arp)
        try:
            httpd = self.nb.Server(("127.0.0.1", 0), self.nb.Handler)
        except OSError as e:
            self.skipTest("no loopback here: %s" % e)
        httpd.base = "http://127.0.0.1:%d" % httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)

        def get(path, method="GET"):
            req = urllib.request.Request(httpd.base + path, method=method)
            try:
                with urllib.request.urlopen(req, timeout=10) as r:
                    return r.status, r.read()
            except urllib.error.HTTPError as e:
                with e:
                    return e.code, e.read()

        self.assertIn(b"chain http://127.0.0.1:%d/m/${netX/mac}" % httpd.server_address[1], get("/boot.ipxe")[1])
        code, body = get("/m/%s" % MAC)
        self.assertEqual(code, 200)
        self.assertIn(b"exit", body)                           # nothing waits: from its disk
        self.nb.put(MAC, piece_tar(), io.StringIO())
        self.nb.put("52:54:00:81:00:22", piece_tar(name="other"), io.StringIO())
        code, body = get("/m/%s" % MAC)
        self.assertEqual((code, body), (200, ("#!ipxe\nkernel %s/k\nboot\n" % httpd.base).encode()))
        self.assertEqual(get("/m/52:54:00:81:00:22/config.img")[0], 403)     # another MAC's: not to this address
        self.assertEqual(get("/m/%s/piece.json" % MAC)[0], 404)              # only the files it names
        self.assertEqual(get("/m/%s/config.img" % MAC, "HEAD")[0], 200)      # a look does not use it up
        self.assertEqual(get("/m/%s/config.img" % MAC), (200, b"its secrets"))
        until = time.time() + 10                     # the server lets it go right after the last byte went
        while MAC in self.nb.waiting() and time.time() < until:
            time.sleep(0.05)
        self.assertNotIn(MAC, self.nb.waiting())                             # once: then it starts from its disk
        self.assertFalse(os.path.exists(os.path.join(self.nb.RUN, "machines", MAC)))
        self.assertEqual(get("/m/%s/config.img" % MAC)[0], 404)
        self.assertIn(b"exit", get("/m/%s" % MAC)[1])
        whats = [(e["what"], e["name"]) for e in self.nb.events()]
        self.assertIn(("refused", "other"), whats)
        self.assertIn(("fetched", "pxe1"), whats)
        shared = os.path.join(self.nb.DATA, "files", "example.org", "k")
        os.makedirs(os.path.dirname(shared))
        with open(shared, "wb") as f:
            f.write(b"k")
        self.assertEqual(get("/files/example.org/k")[0], 404)               # not checked yet: not served
        with open(shared + ".sha256", "w") as f:
            f.write(hashlib.sha256(b"k").hexdigest())
        self.assertEqual(get("/files/example.org/k"), (200, b"k"))


if __name__ == "__main__":
    unittest.main()
