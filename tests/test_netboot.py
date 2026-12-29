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
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from unittest import mock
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


def piece_tar(name="pxe1", secret=None, public=None, fetch=(), expires=None, script="#!ipxe\nkernel @BASE@/k\nboot\n",
              grub="linux @GRUB@/k\nboot\n", https=None, pid="0123456789abcdef"):
    secret = secret if secret is not None else {"live.ign": b"its secrets"}
    public = public if public is not None else {"stub.img": b"the CA and where its file is"}
    meta = {"name": name, "kind": "coreos", "id": pid, "public": sorted(public), "secret": sorted(secret),
            "fetch": list(fetch), "made": int(time.time()), "expires": expires if expires is not None else int(time.time()) + 3600}
    if https:
        meta["https"] = https
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for n, data in [("boot.ipxe", script.encode()), ("grub.cfg", grub.encode()), ("piece.json", json.dumps(meta).encode())] \
                + sorted(dict(secret, **public).items()):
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

    def render(self, modules, config=None, files=None, settings=None, runtime=None):
        """`config`: {module: settings}; `files`: {name next to the machine file: bytes}; `settings`: netboot's."""
        p = os.path.join(self.tmp, "nb.yaml")
        with open(os.path.join(self.tmp, "seed"), "wb") as f:
            f.write(b"kiwi-netboot-test-seed-0123456789")
        node = {"docker_dir": "/srv/kiwi", "modules": modules}
        if runtime:
            node["runtime"] = runtime
        for m, v in (config or {}).items():
            node[m] = dict(v)
        if settings:
            node.setdefault("netboot", {}).update(settings)
        for name, data in (files or {}).items():
            with open(os.path.join(self.tmp, name), "wb") as f:
                f.write(data)
        with open(p, "w") as f:
            yaml.safe_dump({"name": "nb", "domain": "home", "target": "debian", "role": "node", "seed": "seed",
                            "node": node}, f)
        out = os.path.join(self.tmp, "out")
        shutil.rmtree(out, ignore_errors=True)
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
        self.assertEqual(svc["environment"]["NETBOOT_HTTPS_PORT"], "8443")
        self.assertNotIn("NETBOOT_DHCP", svc["environment"])                # proxy DHCP of its own
        self.assertIn("/srv/kiwi/kn-netboot:/data:z", svc["volumes"])
        with open(os.path.join(out, "stack.sh")) as f:
            stack = f.read()
        for port in ("67/udp", "69/udp", "4011/udp", "8067/tcp", "8443/tcp"):
            self.assertIn("'%s'" % port, stack)

    def test_its_installers_in_ram_never_go_to_swap_where_the_system_takes_it(self):
        """tmpfs pages can be swapped out: where kiwi-server says the machine's kernel and podman take it, the RAM
        the installers wait in is noswap. docker refuses the option: never there."""
        for runtime, noswap, want in (("podman", True, "/run/netboot:mode=0700,noswap"), ("podman", False, "/run/netboot:mode=0700"),
                                      ("docker", True, "/run/netboot:mode=0700")):
            rc, out = self.render(["netboot"], settings={"noswap": noswap}, runtime=runtime)
            self.assertEqual(rc, 0)
            with open(os.path.join(out, "docker-compose.yml")) as f:
                self.assertEqual(yaml.safe_load(f)["services"]["kn-netboot"]["tmpfs"], [want], (runtime, noswap))

    def test_its_certificate_lands_beside_its_data_and_the_key_is_roots(self):
        rc, out = self.render(["netboot"], files={"fullchain.pem": b"CHAIN", "privkey.pem": b"KEY"},
                              settings={"tls_fullchain": "fullchain.pem", "tls_privkey": "privkey.pem"})
        self.assertEqual(rc, 0)
        key = os.path.join(out, "kn-netboot", "tls", "privkey.pem")
        with open(key, "rb") as f:
            self.assertEqual(f.read(), b"KEY")
        self.assertEqual(oct(os.stat(key).st_mode & 0o777), "0o600")

    def test_it_does_not_share_port_67_with_the_dhcp_relay(self):
        import contextlib
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc, _out = self.render(["dns", "dhcp-relay", "netboot"])
        self.assertNotEqual(rc, 0)
        self.assertIn("netboot and dhcp-relay both answer DHCP on port 67", err.getvalue())

    def test_with_pihole_as_the_dhcp_server_pihole_answers_the_network_boot(self):
        rc, out = self.render(["dns", "dhcp-relay", "netboot"],
                              config={"dns": {"dhcp_enabled": True, "dhcp_start": "10.81.0.100", "dhcp_end": "10.81.0.199",
                                              "dhcp_router": "10.81.0.1"},
                                      "netboot": {"address": "10.81.0.10/24"}})
        self.assertEqual(rc, 0)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            svcs = yaml.safe_load(f)["services"]
        env = svcs["kn-netboot"]["environment"]
        self.assertEqual((env["NETBOOT_DHCP"], env["NETBOOT_HOSTS_DIR"]), ("pihole", "/data/dhcp"))
        ph = svcs["kn-pihole"]
        lines = next(e for e in ph["environment"] if e.startswith("FTLCONF_misc_dnsmasq_lines=")).split("=", 1)[1].split(";")
        self.assertIn("dhcp-hostsdir=/etc/kiwi-netboot", lines)
        self.assertIn("dhcp-no-override", lines)          # the boot file in its field: shim reads nothing else
        self.assertIn("dhcp-boot=tag:kiwi-efi-fedora,fedora/shimx64.efi,,10.81.0.10", lines)
        self.assertIn("dhcp-boot=tag:kiwi-efi-debian,debian-installer/amd64/bootnetx64.efi,,10.81.0.10", lines)
        self.assertIn("dhcp-boot=tag:kiwi-bios,undionly.kpxe,,10.81.0.10", lines)
        self.assertIn("dhcp-boot=tag:kiwi-script,http://10.81.0.10:8067/boot.ipxe", lines)
        self.assertIn("/srv/kiwi/kn-netboot/dhcp:/etc/kiwi-netboot:ro,z", ph["volumes"])
        # without Pi-hole's DHCP nothing of it is in Pi-hole
        rc, out = self.render(["dns", "netboot"], config={"netboot": {"address": "10.81.0.10/24"}})
        with open(os.path.join(out, "docker-compose.yml")) as f:
            svcs = yaml.safe_load(f)["services"]
        self.assertNotIn("kiwi-netboot", json.dumps(svcs["kn-pihole"]))
        self.assertNotIn("NETBOOT_DHCP", svcs["kn-netboot"]["environment"])


class TestNetbootServer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-netboot-")
        self.nb = load_netboot()
        self.nb.RUN = os.path.join(self.tmp, "run")
        self.nb.DATA = os.path.join(self.tmp, "data")
        self.nb.TFTP = os.path.join(self.tmp, "tftp")
        os.makedirs(self.nb.RUN)
        tls = os.path.join(self.tmp, "tls")
        os.makedirs(tls)
        self.cert, self.key = os.path.join(tls, "fullchain.pem"), os.path.join(tls, "privkey.pem")
        r = subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                            "-days", "2", "-subj", "/CN=netboot", "-addext", "subjectAltName=IP:127.0.0.1",
                            "-keyout", self.key, "-out", self.cert], capture_output=True)
        if r.returncode != 0:
            for p in (self.cert, self.key):
                with open(p, "w") as f:
                    f.write("x")
        os.environ["NETBOOT_TLS"] = tls
        self.addCleanup(os.environ.pop, "NETBOOT_TLS", None)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_proxy_dhcp_answers_only_the_machines_that_wait(self):
        net = ipaddress.ip_network("10.81.0.0/24")
        conf = self.nb.dnsmasq_conf("enp1s0", "10.81.0.10", net, 8067, {})
        self.assertIn("dhcp-range=10.81.0.0,proxy,255.255.255.0", conf)    # no addresses of its own
        self.assertIn("port=0", conf)                                       # no DNS
        self.assertIn("interface=enp1s0", conf)
        self.assertNotIn("dhcp-mac", conf)                                  # nobody waits: nobody is answered
        self.assertIn("dhcp-ignore=tag:!install", conf)
        conf = self.nb.dnsmasq_conf("enp1s0", "10.81.0.10", net, 8067, {MAC: "fedora", "52:54:00:81:00:22": "debian"})
        self.assertIn("dhcp-mac=set:install,%s" % MAC, conf)
        self.assertIn("dhcp-mac=set:fedora,%s" % MAC, conf)
        self.assertIn('pxe-service=tag:firmware,x86PC,"kiwi netboot",undionly.kpxe', conf)     # BIOS: iPXE
        # UEFI: the operating system's signed shim, then its GRUB (Secure Boot on or off); never unsigned iPXE
        self.assertIn('pxe-service=tag:efi-fedora,X86-64_EFI,"kiwi netboot",fedora/shimx64.efi', conf)
        self.assertIn('pxe-service=tag:efi-debian,X86-64_EFI,"kiwi netboot",debian-installer/amd64/bootnetx64.efi', conf)
        self.assertNotIn("snponly.efi", conf)
        self.assertIn('pxe-service=tag:script,X86-64_EFI,"kiwi netboot",http://10.81.0.10:8067/boot.ipxe', conf)
        self.assertIn("tag-if=set:efi-fedora,tag:firmware,tag:fedora", conf)
        # Pi-hole answers: TFTP only, no DHCP of its own
        conf = self.nb.dnsmasq_conf("enp1s0", "10.81.0.10", net, 8067, {MAC: "fedora"}, dhcp="pihole")
        self.assertIn("enable-tftp", conf)
        self.assertNotIn("dhcp-range", conf)
        self.assertNotIn("pxe-service", conf)
        self.assertEqual(self.nb.pihole_hosts({MAC: "fedora", "52:54:00:81:00:22": ""}),
                         "%s,set:kiwi-install,set:kiwi-fedora\n52:54:00:81:00:22,set:kiwi-install\n" % MAC)

    def test_every_grub_reads_the_script_of_its_mac_over_http(self):
        self.nb.write_grub_configs("(http,10.81.0.10:8067)", self.nb.TFTP)
        for cfg in ("EFI/fedora/grub.cfg", "debian-installer/amd64/grub/grub.cfg"):
            with open(os.path.join(self.nb.TFTP, cfg)) as f:
                self.assertIn("configfile (http,10.81.0.10:8067)/m/${net_default_mac}/grub.cfg", f.read())
        self.assertIn("exit", self.nb.grub_from_disk(MAC))

    def test_paths_it_answers(self):
        r = self.nb.route
        self.assertEqual(r("/boot.ipxe"), ("boot",))
        self.assertEqual(r("/m/52%3A54%3A00%3A81%3A00%3A21"), ("script", MAC))
        self.assertEqual(r("/m/52-54-00-81-00-21/live.ign"), ("file", MAC, "live.ign"))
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

    def test_the_loaders_member_of_a_cpio(self):
        p = os.path.join(self.tmp, "rootfs.img")
        cpio = b""
        for name, data in (("etc", b""), ("root.erofs", b"EROFS!")):
            nameb = name.encode() + b"\0"
            head = b"070701" + b"".join(b"%08X" % v for v in (1, 0o100644, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(nameb), 0))
            cpio += head + nameb
            cpio += b"\0" * (-len(cpio) % 4) + data
            cpio += b"\0" * (-len(cpio) % 4)
        with open(p, "wb") as f:
            f.write(cpio)
        off, name = self.nb.cpio_member(p, ("root.erofs",))
        self.assertEqual(name, "root.erofs")
        with open(p, "rb") as f:
            f.seek(off)
            self.assertEqual(f.read(6), b"EROFS!")
        self.assertIsNone(self.nb.cpio_member(p, ("root.squashfs",)))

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
        self.assertEqual(oct(os.stat(os.path.join(self.nb.RUN, "machines", MAC, "live.ign")).st_mode & 0o777), "0o600")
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
        self.assertNotIn(MAC, self.nb.waiting())               # (and the one before it for that MAC goes with it)
        with open(os.path.join(self.nb.RUN, "https"), "w") as f:
            f.write("https://10.81.0.10:8443\n")
        with self.assertRaises(SystemExit):                    # made for another address: its file would never come
            self.nb.put("52:54:00:81:00:23", piece_tar(https="https://10.81.0.11:8443"), out)
        os.environ["NETBOOT_TLS"] = os.path.join(self.tmp, "none")
        with self.assertRaises(SystemExit):                    # no certificate: its own file would go over plain HTTP
            self.nb.put("52:54:00:81:00:23", piece_tar(), out)
        self.nb.put("52:54:00:81:00:23", piece_tar(secret={}), out)     # nothing of its own: no certificate needed
        self.nb.drop("52:54:00:81:00:23")
        self.nb.drop(MAC)
        self.assertEqual(self.nb.waiting(), {})
        self.assertEqual([e["what"] for e in self.nb.listing()["events"]], ["waits", "waits", "dropped", "waits", "dropped", "dropped"])

    def test_a_machine_past_its_time_waits_no_more(self):
        with self.assertRaisesRegex(SystemExit, "over already"):
            self.nb.put(MAC, piece_tar(expires=int(time.time()) - 1), io.StringIO())
        self.assertEqual(self.nb.waiting(), {})
        self.nb.put(MAC, piece_tar(expires=int(time.time()) + 60), io.StringIO())
        self.assertEqual(self.nb.waiting(now=time.time() + 61), {})

    def test_a_machine_waits_a_day_at_most_whatever_its_installer_says(self):
        """Its own file (password hash, SSH keys, LUKS password) is here while it waits: a day at most, whatever
        time its installer names; no time, not a number, NaN or infinite: refused."""
        now = time.time()
        self.nb.put(MAC, piece_tar(expires=int(now) + 365 * 86400), io.StringIO())
        self.assertLessEqual(self.nb.waiting()[MAC]["expires"], time.time() + 24 * 3600)
        self.assertGreater(self.nb.waiting()[MAC]["expires"], now + 23 * 3600)
        self.assertEqual(self.nb.waiting(now=time.time() + 24 * 3600 + 1), {})
        self.nb.put(MAC, piece_tar(expires=int(now) + 600), io.StringIO())
        self.assertEqual(self.nb.waiting()[MAC]["expires"], int(now) + 600)         # less than a day: as it says
        for bad in (float("nan"), float("inf"), "soon", None):
            buf = piece_tar()
            with tarfile.open(fileobj=buf) as t:
                members = {m.name: t.extractfile(m).read() for m in t.getmembers()}
            meta = json.loads(members["piece.json"])
            if bad is None:
                del meta["expires"]
            else:
                meta["expires"] = bad
            members["piece.json"] = json.dumps(meta).encode()
            out = io.BytesIO()
            with tarfile.open(fileobj=out, mode="w") as t:
                for n, data in members.items():
                    info = tarfile.TarInfo(n)
                    info.size = len(data)
                    t.addfile(info, io.BytesIO(data))
            out.seek(0)
            with self.assertRaisesRegex(SystemExit, "says no time it waits until"):
                self.nb.put("52:54:00:81:00:22", out, io.StringIO())
        self.assertEqual(sorted(self.nb.waiting()), [MAC])

    def test_a_new_installer_that_does_not_come_takes_the_old_one_with_it(self):
        self.nb.put(MAC, piece_tar(pid="old"), io.StringIO())
        with self.assertRaisesRegex(SystemExit, "could not be fetched"):     # a shared file that does not come
            self.nb.put(MAC, piece_tar(pid="new", fetch=[{"url": "file:///nonexistent/k", "sha256": "0" * 64}]), io.StringIO())
        self.assertEqual(self.nb.waiting(), {})
        self.assertEqual(self.nb.events()[-1]["what"], "dropped")
        self.assertEqual(self.nb.events()[-1]["detail"], "its new installer did not come")

    def test_its_own_file_goes_over_https_to_its_mac_only_and_only_once(self):
        import ssl
        with open(self.cert) as f:
            made = f.read().startswith("-----")
        if not made:
            self.skipTest("no openssl here")
        arp = os.path.join(self.tmp, "arp")
        with open(arp, "w") as f:
            f.write("IP address HW type Flags HW address Mask Device\n127.0.0.1 0x1 0x2 %s * lo\n" % MAC)
        real = self.nb.neighbour_mac
        self.nb.neighbour_mac = lambda ip: real(ip, arp)
        try:
            httpd = self.nb.Server(("127.0.0.1", 0), self.nb.Handler)
            secure = self.nb.https_server("127.0.0.1", 0, self.cert, self.key)
        except OSError as e:
            self.skipTest("no loopback here: %s" % e)
        httpd.base = "http://127.0.0.1:%d" % httpd.server_address[1]
        httpd.grub = "(http,127.0.0.1:%d)" % httpd.server_address[1]
        secure.base, secure.grub = httpd.base, httpd.grub
        for srv in (httpd, secure):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
        https = "https://127.0.0.1:%d" % secure.server_address[1]
        ctx = ssl.create_default_context(cafile=self.cert)
        try:
            socket.create_connection(("127.0.0.1", httpd.server_address[1]), timeout=5).close()
        except OSError as e:
            self.skipTest("no loopback here: %s" % e)

        def get(path, method="GET", base=None):
            req = urllib.request.Request((base or httpd.base) + path, method=method)
            try:
                with urllib.request.urlopen(req, timeout=10, context=ctx if base else None) as r:
                    return r.status, r.read()
            except urllib.error.HTTPError as e:
                with e:
                    return e.code, e.read()

        self.assertIn(b"chain http://127.0.0.1:%d/m/${netX/mac}" % httpd.server_address[1], get("/boot.ipxe")[1])
        code, body = get("/m/%s" % MAC)
        self.assertEqual(code, 200)
        self.assertIn(b"exit", body)                           # nothing waits: from its disk
        self.assertIn(b"exit", get("/m/%s/grub.cfg" % MAC)[1])
        self.nb.put(MAC, piece_tar(), io.StringIO())
        self.nb.put("52:54:00:81:00:22", piece_tar(name="other"), io.StringIO())
        code, body = get("/m/%s" % MAC)
        self.assertEqual((code, body), (200, ("#!ipxe\nkernel %s/k\nboot\n" % httpd.base).encode()))
        self.assertEqual(get("/m/%s/grub.cfg" % MAC), (200, ("linux %s/k\nboot\n" % httpd.grub).encode()))
        self.assertEqual(get("/m/%s/stub.img" % MAC), (200, b"the CA and where its file is"))   # public: over HTTP
        self.assertEqual(get("/m/%s/live.ign" % MAC)[0], 404)                 # its own file: never over HTTP
        self.assertEqual(get("/m/%s/stub.img" % MAC, base=https)[0], 404)     # and HTTPS gives nothing else
        self.assertEqual(get("/m/52:54:00:81:00:22/live.ign", base=https)[0], 403)     # another MAC's: not to this address
        self.assertEqual(get("/m/%s/piece.json" % MAC, base=https)[0], 404)            # only the files it names
        self.assertEqual(get("/m/%s/live.ign" % MAC, "HEAD", base=https)[0], 200)     # a look does not use it up
        self.assertIn(MAC, self.nb.waiting())
        self.assertEqual(get("/m/%s/live.ign" % MAC, base=https), (200, b"its secrets"))
        until = time.time() + 10                     # the server lets it go right after the last byte went
        gone = os.path.join(self.nb.RUN, "machines", MAC)
        while (MAC in self.nb.waiting() or os.path.exists(gone)) and time.time() < until:
            time.sleep(0.05)       # (its folder goes a moment after its name leaves the list: CI saw it in between, 17 Dec 2026)
        self.assertNotIn(MAC, self.nb.waiting())                             # once: then it starts from its disk
        self.assertFalse(os.path.exists(os.path.join(self.nb.RUN, "machines", MAC)))
        # asked for once more after it went: whoever took it first was perhaps not the machine (scan of 20 Dec 2026)
        self.assertEqual(get("/m/%s/live.ign" % MAC, "HEAD", base=https)[0], 404)       # a look says nothing
        self.assertNotIn("again", [e["what"] for e in self.nb.events()])
        self.assertEqual(get("/m/%s/live.ign" % MAC, base=https)[0], 410)
        self.assertEqual(get("/m/%s/live.ign" % MAC, base=https)[0], 410)                # (once an hour: one event)
        self.assertEqual(get("/m/52:54:00:81:00:99/live.ign", base=https)[0], 404)     # one that never waited: nothing to say
        self.assertIn(b"exit", get("/m/%s" % MAC)[1])
        whats = [(e["what"], e["name"]) for e in self.nb.events()]
        self.assertIn(("refused", "other"), whats)
        self.assertIn(("fetched", "pxe1"), whats)
        self.assertIn(("again", "pxe1"), whats)
        said = self.nb.lines()
        self.assertIn("kiwi-netboot waits 52:54:00:81:00:22 0123456789abcdef other", said)
        self.assertTrue(any(x.startswith("kiwi-netboot fetched %s 0123456789abcdef pxe1 " % MAC) for x in said))
        self.assertTrue(any(x.startswith("kiwi-netboot again %s 0123456789abcdef pxe1 " % MAC) and x.endswith(" 127.0.0.1")
                            for x in said), said)
        self.assertTrue(any(x.startswith("kiwi-netboot refused 52:54:00:81:00:22 0123456789abcdef other ")
                            and x.endswith(" 127.0.0.1") for x in said), said)
        self.assertEqual(len([x for x in said if " again " in x]), 1)
        shared = os.path.join(self.nb.DATA, "files", "example.org", "k")
        os.makedirs(os.path.dirname(shared))
        with open(shared, "wb") as f:
            f.write(b"k")
        self.assertEqual(get("/files/example.org/k")[0], 404)               # not checked yet: not served
        with open(shared + ".sha256", "w") as f:
            f.write(hashlib.sha256(b"k").hexdigest())
        self.assertEqual(get("/files/example.org/k"), (200, b"k"))

    def test_an_installer_with_two_own_files_waits_until_both_went(self):
        self.nb.put(MAC, piece_tar(secret={"preseed.cfg": b"a", "kiwi-server.tar": b"b"}), io.StringIO())
        piece = self.nb.read_piece(MAC)
        self.assertEqual(self.nb.claim(MAC, "preseed.cfg", piece), (True, False))
        self.assertEqual(self.nb.claim(MAC, "preseed.cfg", piece), (False, False))      # once
        self.assertEqual(self.nb.claim(MAC, "kiwi-server.tar", piece), (True, True))

    def serve(self):
        """Its HTTP and HTTPS servers on 127.0.0.1, whose MAC is MAC: (http base, https base, get)."""
        import ssl
        with open(self.cert) as f:
            if not f.read().startswith("-----"):
                self.skipTest("no openssl here")
        arp = os.path.join(self.tmp, "arp")
        with open(arp, "w") as f:
            f.write("IP address HW type Flags HW address Mask Device\n127.0.0.1 0x1 0x2 %s * lo\n" % MAC)
        real = self.nb.neighbour_mac
        self.nb.neighbour_mac = lambda ip: real(ip, arp)
        try:
            httpd = self.nb.Server(("127.0.0.1", 0), self.nb.Handler)
            secure = self.nb.https_server("127.0.0.1", 0, self.cert, self.key)
        except OSError as e:
            self.skipTest("no loopback here: %s" % e)
        httpd.base = "http://127.0.0.1:%d" % httpd.server_address[1]
        httpd.grub = "(http,127.0.0.1:%d)" % httpd.server_address[1]
        secure.base, secure.grub = httpd.base, httpd.grub
        for srv in (httpd, secure):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
        https = "https://127.0.0.1:%d" % secure.server_address[1]
        ctx = ssl.create_default_context(cafile=self.cert)
        try:
            socket.create_connection(("127.0.0.1", httpd.server_address[1]), timeout=5).close()
        except OSError as e:
            self.skipTest("no loopback here: %s" % e)

        def get(path, method="GET"):
            req = urllib.request.Request(https + path, method=method)
            try:
                with urllib.request.urlopen(req, timeout=20, context=ctx) as r:
                    return r.status, r.read()
            except urllib.error.HTTPError as e:
                with e:
                    return e.code, e.read()
        return httpd.base, https, get

    def test_https_accepts_another_installer_during_a_handshake(self):
        import ssl
        _, https, _ = self.serve()
        dest = ("127.0.0.1", int(https.rsplit(":", 1)[1]))
        ctx = ssl.create_default_context(cafile=self.cert)
        with socket.create_connection(dest, timeout=3), socket.create_connection(dest, timeout=3) as client:
            with ctx.wrap_socket(client, server_hostname=dest[0]) as ready:
                self.assertIsNotNone(ready.version())

    def test_its_own_files_go_once_also_when_asked_for_at_the_same_time(self):
        """Seen in a review: Debian's preseed fetched five times while its other file had not gone, and four GETs
        of live.ign at the same time all answered. Each own file is taken before it is sent: one request gets it."""
        import concurrent.futures
        _base, _https, get = self.serve()
        self.nb.put(MAC, piece_tar(secret={"preseed.cfg": b"PRESEED", "kiwi-server.tar": b"TAR"}), io.StringIO())
        self.assertEqual(get("/m/%s/preseed.cfg" % MAC, "HEAD")[0], 200)                 # a look takes nothing
        self.assertEqual(get("/m/%s/preseed.cfg" % MAC), (200, b"PRESEED"))
        self.assertEqual([get("/m/%s/preseed.cfg" % MAC)[0] for _ in range(4)], [410] * 4)
        self.assertEqual(get("/m/%s/preseed.cfg" % MAC, "HEAD")[0], 410)
        self.assertIn(MAC, self.nb.waiting())                                            # its other file has not gone
        self.assertEqual(get("/m/%s/kiwi-server.tar" % MAC), (200, b"TAR"))
        until = time.time() + 10
        while MAC in self.nb.waiting() and time.time() < until:
            time.sleep(0.05)
        self.assertNotIn(MAC, self.nb.waiting())
        self.assertIn("again", [e["what"] for e in self.nb.events()])
        big = os.urandom(8 << 20)
        self.nb.put(MAC, piece_tar(secret={"live.ign": big}), io.StringIO())
        with concurrent.futures.ThreadPoolExecutor(4) as ex:
            got = [f.result() for f in [ex.submit(get, "/m/%s/live.ign" % MAC) for _ in range(4)]]
        self.assertEqual(sorted(c for c, _b in got), [200, 410, 410, 410])
        self.assertEqual(next(b for c, b in got if c == 200), big)

    def test_its_own_file_is_not_taken_again_while_the_machine_is_dropped(self):
        """Its folder goes file by file: with the note of what went gone and piece.json still there, a request at that moment
        was the first one again, and got the file a second time or an answer of nothing."""
        self.nb.put(MAC, piece_tar(secret={"live.ign": b"OWN"}), io.StringIO())
        piece, real, got = self.nb.read_piece(MAC), shutil.rmtree, []
        self.assertEqual(self.nb.claim(MAC, "live.ign", piece), (True, True))

        def half(path, **kw):
            os.remove(os.path.join(path, "went"))
            got.append(self.nb.claim(MAC, "live.ign", piece))
            real(path, **kw)
        with mock.patch.object(self.nb.shutil, "rmtree", half):
            self.nb.drop(MAC, "fetched")
        self.assertEqual(got, [(False, False)])
        self.assertEqual(os.listdir(self.nb.machines_dir()), [])

    def test_what_a_cut_off_removal_left_goes_at_the_next_look(self):
        """A power cut while a machine's folder went: what is left of it holds secrets, and has no MAC as its name any more."""
        self.nb.put(MAC, piece_tar(secret={"live.ign": b"OWN"}), io.StringIO())
        with mock.patch.object(self.nb.shutil, "rmtree"):
            self.nb.clear(MAC)
        left = os.listdir(self.nb.machines_dir())
        self.assertEqual((len(left), MAC in left), (1, False))
        self.nb.tidy({})
        self.assertEqual(os.listdir(self.nb.machines_dir()), [])

    def test_a_machines_folder_goes_also_when_nothing_new_can_be_made(self):
        """With the memory of the boot server full no folder can be made: the old one goes all the same."""
        self.nb.put(MAC, piece_tar(secret={"live.ign": b"OWN"}), io.StringIO())
        with mock.patch.object(self.nb.os, "mkdir", side_effect=OSError(28, "No space left on device")):
            self.nb.clear(MAC)
        self.assertEqual(os.listdir(self.nb.machines_dir()), [])

    def test_a_machine_is_cleared_by_its_mac_however_it_is_written(self):
        """What a removal that was cut off leaves is named by the MAC as the server writes it, or the next look would not know it."""
        self.nb.put(MAC, piece_tar(), io.StringIO())
        with mock.patch.object(self.nb.shutil, "rmtree"):
            self.nb.clear(" %s " % MAC.upper().replace(":", "-"))
        self.assertEqual([x.split(".gone.")[0] for x in os.listdir(self.nb.machines_dir())], ["." + MAC])
        with self.assertRaises(ValueError):
            self.nb.clear("../" + MAC)

    def test_a_machine_is_dropped_also_when_its_event_cannot_be_written(self):
        """The memory of the boot server is full: the note of what happened does not go in, the folder with the secrets goes all
        the same, and the server goes on. The room it makes is the note's."""
        real = self.nb.event
        for free in (True, False):
            self.nb.put(MAC, piece_tar(secret={"live.ign": b"OWN"}), io.StringIO())

            def full(*a, **kw):
                if not free or os.path.isdir(self.nb.piece_dir(MAC)):
                    raise OSError(28, "No space left on device")
                real(*a, **kw)
            with mock.patch.object(self.nb, "event", full), mock.patch.object(self.nb, "say") as said:
                self.nb.drop(MAC, "fetched")
            self.assertEqual(os.listdir(self.nb.machines_dir()), [], free)
            self.assertEqual(said.call_count, 0 if free else 1)
            self.assertEqual([e["what"] for e in self.nb.events()][-1], "fetched" if free else "waits")

    def test_a_machine_past_its_time_goes_and_the_others_stay(self):
        other = MAC[:-2] + "99"
        self.nb.put(MAC, piece_tar(), io.StringIO())
        self.nb.put(other, piece_tar(name="pxe2"), io.StringIO())
        with open(os.path.join(self.nb.piece_dir(MAC), "piece.json")) as f:
            piece = json.load(f)
        with open(os.path.join(self.nb.piece_dir(MAC), "piece.json"), "w") as f:
            json.dump(dict(piece, expires=int(time.time()) - 1), f)
        self.nb.tidy(self.nb.waiting())
        self.assertEqual(os.listdir(self.nb.machines_dir()), [other])
        self.assertEqual([(e["what"], e["mac"]) for e in self.nb.events()][-1], ("expired", MAC))

    def test_a_waiting_machine_is_replaced_in_one_step(self):
        """A second installer for a machine that waits: while the first one goes, none of its files can be taken again, and what
        waits then is the second, with nothing taken of it."""
        self.nb.put(MAC, piece_tar(secret={"live.ign": b"ONE"}, pid="1" * 16), io.StringIO())
        piece, real, got = self.nb.read_piece(MAC), shutil.rmtree, []
        self.assertEqual(self.nb.claim(MAC, "live.ign", piece), (True, True))

        def half(path, **kw):
            if os.path.exists(os.path.join(path, "went")):
                os.remove(os.path.join(path, "went"))
                got.append(self.nb.claim(MAC, "live.ign", piece))
            real(path, **kw)
        with mock.patch.object(self.nb.shutil, "rmtree", half):
            self.nb.put(MAC, piece_tar(secret={"live.ign": b"TWO"}, pid="2" * 16), io.StringIO())
        self.assertEqual(got, [(False, False)])
        self.assertEqual(os.listdir(self.nb.machines_dir()), [MAC])
        self.assertEqual(self.nb.read_piece(MAC)["id"], "2" * 16)
        with open(os.path.join(self.nb.piece_dir(MAC), "live.ign"), "rb") as f:
            self.assertEqual(f.read(), b"TWO")
        self.assertEqual(self.nb.claim(MAC, "live.ign", self.nb.read_piece(MAC)), (True, True))

    def test_its_own_file_cut_off_by_the_installer_ends_the_wait_and_says_so(self):
        """Seen in a review: an installer that broke off while its own file went (a reset connection) made the send
        raise before the end of the wait was said: the machine kept waiting with a file that can never go again
        (410), and the control node took it for held. Now it waits no more, and the event says why."""
        import ssl
        import struct
        _base, https, _get = self.serve()
        self.nb.put(MAC, piece_tar(secret={"live.ign": os.urandom(48 << 20)}), io.StringIO())
        port = int(https.rsplit(":", 1)[1])
        ctx = ssl.create_default_context(cafile=self.cert)
        s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=10), server_hostname="127.0.0.1")
        s.sendall(("GET /m/%s/live.ign HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n" % MAC).encode())
        got = b""
        while b"\r\n\r\n" not in got:                          # its headers, and a little of the file
            got += s.recv(65536)
        self.assertTrue(got.startswith(b"HTTP/1.1 200"), got[:60])
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.close()                                              # cut off: a reset, as a machine that stops
        until = time.time() + 20
        gone = lambda: MAC not in self.nb.waiting() and not os.path.exists(os.path.join(self.nb.RUN, "machines", MAC))  # noqa: E731
        while not gone() and time.time() < until:     # (its folder goes a moment after it stops waiting: CI saw both)
            time.sleep(0.05)
        self.assertNotIn(MAC, self.nb.waiting())
        self.assertFalse(os.path.exists(os.path.join(self.nb.RUN, "machines", MAC)))
        broken = [e for e in self.nb.events() if e["what"] == "broken"]
        self.assertEqual([(e["mac"], e["detail"]) for e in broken], [(MAC, "live.ign did not go whole")])


if __name__ == "__main__":
    unittest.main()
