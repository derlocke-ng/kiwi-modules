"""kiwi-modules renders a bundle from a one-machine file. The golden sh3
under tests/golden/sh3 is kiwi-server's: the same machine, rendered from a
fleet there and from a machine file here, must give the same bytes (the
secrets derive from the same seed). Run: python3 -m unittest discover -s tests
"""
import base64
import calendar
import configparser
import contextlib
import copy
import datetime
import difflib
import hashlib
import io
import ipaddress
import json
import os
import select
import shlex
import re
import shutil
import signal
import socket
import subprocess
import time
import sys
import tempfile
import textwrap
import types
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "lib"))
sys.path.insert(0, HERE)

import yaml  # noqa: E402

from kiwimodules import VERSION, cli, machine, modules, quadlet, resolver  # noqa: E402
from kiwimodules.util import KiwiError  # noqa: E402
from vpn_start import as_commands, function  # noqa: E402

GOLDEN = os.path.join(HERE, "golden")
SEED = b"kiwi-golden-seed-0123456789abcdef"      # 32 bytes, never used for a real machine
CA_PEM = "-----BEGIN CERTIFICATE-----\nR09MREVOLUNBLU5PVC1BLVJFQUwtQ0VSVA==\n-----END CERTIFICATE-----\n"
KEY_PEM = "-----BEGIN PRIVATE KEY-----\nR09MREVOLUtFWS1OT1QtUkVBTA==\n-----END PRIVATE KEY-----\n"
WG = "[Interface]\nPrivateKey = Z29sZGVuLXByaXZhdGUta2V5LW5vdC1yZWFsLTAwMDAwMDAwMDA=\nAddress = %s/24\nDNS = 10.8.0.1\n\n[Peer]\nPublicKey = Z29sZGVuLXNlcnZlci1wdWJsaWMta2V5LW5vdC1yZWFsLTAwMDA=\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.org:51820\n"
SERVER = "[Interface]\nPrivateKey = golden-server-key\nAddress = 10.8.0.1/24\nListenPort = 51820\nPostUp = bash /etc/wireguard/start.sh\n"
TLS = {"tls_fullchain": "secrets/golden-fullchain.pem", "tls_privkey": "secrets/golden-privkey.pem"}
RECORDS = [["10.8.0.1", "gate.home"], ["10.8.0.1", "pihole.gate.home"],
           ["10.8.0.6", "m1.home"], ["10.8.0.6", "pihole.m1.home"], ["10.8.0.6", "dl.m1.home"],
           ["10.8.0.6", "jd.m1.home"], ["10.8.0.6", "portainer.m1.home"],
           ["10.8.0.25", "sh3.home"], ["10.8.0.25", "cloud.sh3.home"], ["10.8.0.25", "vault.sh3.home"],
           ["10.8.0.25", "portainer.sh3.home"], ["10.8.0.9", "min.home"]]
SH3 = {"name": "sh3", "domain": "home", "target": "ucore", "timezone": "Europe/Berlin", "admin": {"user": "core"},
       "role": "node", "node": {"preset": "cloud", "cloud": {"admin_password": "golden-nc-admin", "collabora": True,
                                                            "talk": True}, "reverse-proxy": dict(TLS)},
       "dns_records": RECORDS, "master_ip": "10.8.0.1", "ca_cert": "ca.pem", "seed": "secrets/seed"}
# the same with the VPN client by name, as somebody may set it: what is tested of that client
SH3_CLIENT = dict(SH3, node=dict(SH3["node"], modules=["vpn-client", "reverse-proxy", "cloud", "vault", "portainer"]))
MACHINES = {
    "gate": {"name": "gate", "domain": "home", "target": "debian", "timezone": "Europe/Berlin", "admin": {"user": "admin"},
             "role": "master", "master": {
                 "vpn-client": {"vpn_provider": "mullvad", "wireguard_private_key": "golden-mullvad-key",
                                "wireguard_addresses": "10.66.1.2/32", "server_countries": "Germany"},
                 "vpn-server": {"wg_host": "vpn.example.org", "server_config": "secrets/server.conf"},
                 "dns": {"pihole_password": "golden-pihole-master"}, "reverse-proxy": dict(TLS)},
             "seed": "secrets/seed"},
    "m1": {"name": "m1", "domain": "home", "role": "node", "node": {
               "preset": "gateway", "pub_iface": "eth0", "dns": {"pihole_password": "golden-pihole-m1"},
               "modules": ["vpn-client", "dns", "dhcp-relay", "reverse-proxy", "downloader", "gateway", "portainer", "sftp"],
               "downloader": {"download_dir": "/mnt/dl", "transmission_password": "golden-transmission"},
               "sftp": {"sftp_password": "golden-sftp"}, "reverse-proxy": dict(TLS)},
           "master_ip": "10.8.0.1", "seed": "secrets/seed"},
    "min": {"name": "min", "domain": "home", "target": "coreos", "role": "node",
            "node": {"preset": "minimal", "reverse-proxy": dict(TLS)}, "seed": "secrets/seed"},
    # a semi-public hub on a master: its own relay for the hub, Armory's chat on public relays
    "hub1": {"name": "hub1", "domain": "home", "target": "debian", "role": "master", "master": {
                 "modules": ["vpn-client", "vpn-server", "dns", "tor", "reverse-proxy", "nostr-relay", "hub"],
                 "vpn-client": {"vpn_provider": "mullvad", "wireguard_private_key": "golden-mullvad-key",
                                "wireguard_addresses": "10.66.1.2/32", "server_countries": "Germany"},
                 "vpn-server": {"wg_host": "vpn.example.org", "server_config": "secrets/server.conf"}, "reverse-proxy": dict(TLS),
                 "nostr-relay": {"relay_name": "Golden relay"},
                 "hub": {"public_relays": ["wss://nos.lol"], "public_mounts": ["uplink"], "account_mounts": ["tradingpost"],
                         "space_relays": ["outpost=wss://relay.hub1.home"]}},
             "seed": "secrets/seed"},
}
ADDRESSES = {"m1": "10.8.0.6", "sh3": "10.8.0.25", "min": "10.8.0.9"}


def as_text(data):
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        import base64
        return "base64:" + base64.b64encode(data).decode()


def read(out, rel):
    with open(os.path.join(out, rel)) as f:
        if rel.endswith("vpn-server/start.sh"):
            shares = os.path.join(os.path.dirname(rel), "shares.rules")
            return as_commands(f.read(), read(out, shares) if os.path.exists(os.path.join(out, shares)) else "")
        return f.read()



def vpn_rules(out, prefix="km"):
    """The VPN server's start script with the groups' rules (groups.rules, loaded by it) where it loads them, each in the
    words of the command that would set it."""
    start = read(out, prefix + "-vpn-server/start.sh")
    groups = read(out, prefix + "-vpn-server/groups.rules")
    for chain, words in (("KIWI_GROUPS_FWD", "-A FORWARD"), ("KIWI_GROUPS_IN", "-A INPUT -i wg0")):
        groups = groups.replace("-A %s " % chain, "iptables %s " % words)
    mark = "iptables -A FORWARD -j KIWI_GROUPS_FWD\n"
    assert start.count(mark) == 1
    return start.replace(mark, groups + mark)

class TestRender(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-modules-")
        os.makedirs(os.path.join(self.tmp, "secrets"), mode=0o700)
        with open(os.path.join(self.tmp, "secrets", "seed"), "wb") as f:
            f.write(SEED)
        with open(os.path.join(self.tmp, "secrets", "server.conf"), "w") as f:
            f.write(SERVER)
        with open(os.path.join(self.tmp, "secrets", "golden-fullchain.pem"), "w") as f:
            f.write(CA_PEM)
        with open(os.path.join(self.tmp, "secrets", "golden-privkey.pem"), "w") as f:
            f.write(KEY_PEM)
        with open(os.path.join(self.tmp, "ca.pem"), "w") as f:
            f.write(CA_PEM)
        for name, addr in ADDRESSES.items():
            with open(os.path.join(self.tmp, "secrets", "%s.home.conf" % name), "w") as f:
                f.write(WG % addr)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, name, data):
        p = os.path.join(self.tmp, name + ".yaml")
        with open(p, "w") as f:
            yaml.safe_dump(data, f, sort_keys=False)
        return p

    def render(self, name, data):
        out = os.path.join(self.tmp, name + ".bundle")
        self.assertEqual(cli.main(["render", self.write(name, data), "-o", out]), 0)
        return out

    def stack_of(self, data, ready=None, runtime="podman", moving=None, leased=None, linked=None):
        """(spec, bundle) of a machine file's data, with parts kept ready ({part: (settings, files)})."""
        from kiwimodules import machine as machinemod, profiles as profmod
        data = dict(data)
        data[data["role"]] = dict(data[data["role"]], runtime=runtime)
        m = machinemod.load(self.write(data["name"], data))
        profile = profmod.discover()[m.role]
        ms = modules.discover()
        resolver.resolve_settings(profile, m, ms)
        spec = resolver.stack_spec(m, profile, m.dns_records, master_ip=m.master_ip, ca_cert=m.ca_cert, ready=ready,
                                   moving=moving, leased=leased, linked=linked)
        return m, modules.Renderer(ms).render(spec)

    def test_a_unit_before_the_network_says_that_it_is_before_the_stack(self):
        """kiwi-stack stops the stack's units one by one and waits for each, but for those that say Before=kiwi-stack.service. What
        starts before the network stops after it, and the network stops after kiwi-stack: a unit that says only the first held
        every restart of a Podman master up for 180 s (0.252.0). Every unit of every module, as written and as rendered."""
        # The one exception: what says Before=kiwi-stack.service is restarted at once by an apply, also while restarts are held for the
        # update window, and kn-gateway.service requires its guard: the LAN's way out would go down at any time of the day. kiwi-stack
        # itself does not wait for it when the machine goes down
        apart = {"kn-gateway-guard.service"}
        early = {"network-pre.target", "network.target", "network-online.target", "systemd-networkd.service", "NetworkManager.service",
                 "nss-lookup.target", "time-set.target", "time-sync.target", "local-fs.target", "remote-fs.target", "sysinit.target",
                 "basic.target", "sockets.target", "docker.service", "docker.socket", "firewalld.service", "nftables.service", "ufw.service"}

        def lines(text):
            return [set(re.findall(r"[\w@-]+\.(?:service|target|socket)", line)) for line in re.findall(r"(?m)^Before=(.*)$", text)]
        written, without = set(), set()
        for d, _, files in os.walk(os.path.join(ROOT, "modules")):
            for f in files:
                if not re.search(r"\.(service|timer|path|socket)\.j2$", f):
                    continue
                with open(os.path.join(d, f)) as fh:
                    for names in lines(fh.read()):
                        if names & early:
                            without |= set() if "kiwi-stack.service" in names else {f[:-3]}
                            written |= {f[:-3]} if "network-pre.target" in names else set()
        gateway = dict(MACHINES["m1"], node=dict(MACHINES["m1"]["node"], modules=["mesh", "dns", "reverse-proxy", "gateway"]))
        rendered = set()
        for data in (MACHINES["gate"], MACHINES["m1"], gateway):
            for runtime in ("podman", "docker"):
                for name, text in self.stack_of(data, runtime=runtime)[1].units.items():
                    names = set().union(*lines(text))
                    if names & early:
                        without |= set() if "kiwi-stack.service" in names else {name}
                        rendered |= {name} if "network-pre.target" in names else set()
        self.assertEqual(without, apart)
        self.assertEqual(rendered, written)         # (one more unit of this kind: a machine that has it belongs in the list above)

    def test_unused_app_settings(self):
        apps = {"control": dict(website_hostname="www.example.org", website_repo="https://git.example.org/web",
                                website_commit="a" * 40, website_cdn_hostname="cdn.home"),
                "accounts-public": {"accounts_hostname": "id.example.org"}, "xmpp": {"through_vpn": True, "admins": ["anna"]},
                "vault": {"listen": "192.168.1.4"}, "hub": {"relays": ["wss://relay.home"], "ice_secret": "unused", "ice_hours": 7},
                "reverse-proxy": dict(TLS, onion={"control.sh3.home": "hidden.onion"})}
        m, _ = self.stack_of(dict(SH3, node=dict(apps, modules=["vpn-client"] + list(apps))))
        for key in ("control.sh3.home", "xmpp.admins", "vault.listen", "xmpp.through_vpn", "hub.ice ", "hub.ice_hours", "accounts-public",
                    "website_hostname", "website_cdn_hostname"):
            self.assertTrue(any(key in w for w in m.warnings), (key, m.warnings))

    def test_public_accounts_only_list_the_sign_up_page_when_enabled(self):
        accounts = {"accounts_hostname": "id.example.org"}
        node = {"modules": ["vpn-client", "reverse-proxy", "accounts-public"],
                "reverse-proxy": dict(TLS, public=True, via="10.8.0.1"), "accounts-public": accounts}
        for signup in (True, False):
            with self.subTest(signup=signup):
                accounts["signup"] = signup
                _, bundle = self.stack_of(dict(SH3, node=node))
                self.assertEqual("https://id.example.org/join" in " ".join(bundle.urls), signup)

    def test_downloader_lists_only_the_pages_it_runs(self):
        data = json.loads(json.dumps(MACHINES["m1"]))
        settings = data["node"]["downloader"]
        settings["jd_hostname"] = "load.example.org"
        _, on = self.stack_of(data)
        settings["jdownloader"] = False
        _, off = self.stack_of(data)
        self.assertIn("Transmission: https://dl.m1.home", off.urls)
        jd = "JDownloader: https://load.example.org"
        self.assertIn(jd, on.urls)
        self.assertEqual(off.urls, [url for url in on.urls if url != jd])

    def test_vip_needs_an_address(self):
        for vip in ({}, {"address": "", "router_id": 70}):
            with self.subTest(vip=vip), self.assertRaisesRegex(KiwiError, "vip.address is required"):
                self.stack_of(dict(SH3, node={"modules": ["vip"], "vip": vip}))

    def test_tang_without_a_ring_opens_nothing_on_the_vpn(self):
        # (its rule had no port behind --dports: the VPN client's rules did not load)
        for vpn in ("vpn-client", "mesh"):
            with self.subTest(vpn=vpn):
                _, b = self.stack_of(dict(SH3, node={"modules": [vpn, "tang"], "vpn_ip": "10.8.0.25", "tang": {"rings": {}}}))
                self.assertFalse([n for n in b.services if "tang" in n])
                self.assertNotRegex("\n".join(str(f) for f in vars(b).values()), r"--dports +-j")

    def test_a_vault_name_alone_uses_https(self):
        for value in ("vault.example.org", "https://vault.example.org", "http://vault.example.org"):
            _, b = self.stack_of(dict(SH3, node={"modules": ["vpn-client", "reverse-proxy", "vault"], "reverse-proxy": TLS,
                                                "vault": {"vault_domain": value}}))
            self.assertIn("DOMAIN=" + (value if "://" in value else "https://" + value), b.compose["services"]["kn-vault"]["environment"])
            self.assertIn("server_name vault.example.org;", b.files["kn-nginx/nginx.conf"][0])

    def test_file_apps_check_their_ports(self):
        for app, key in (("git", "ssh_port"), ("sftp", "sftp_port"), ("cloud", "talk_port"), ("cloud", "apache_port")):
            node = {"modules": ["vpn-client", "reverse-proxy", app], "reverse-proxy": TLS, app: {key: 65536}}
            if app == "cloud":
                node[app]["talk"] = True
            with self.assertRaisesRegex(KiwiError, key):
                self.stack_of(dict(SH3, node=node))
        m, _ = self.stack_of(dict(SH3, node={"modules": ["vpn-client", "reverse-proxy", "git"], "reverse-proxy": TLS},
                                  admin={"ssh_port": 2223}))
        self.assertTrue(any("git.ssh_port" in w for w in m.warnings))
        # Compose can ask the host to pick a free port, but the client cannot use zero.
        m, _ = self.stack_of(dict(SH3, node={"modules": ["sftp"], "sftp": {"sftp_port": 0}}))
        self.assertTrue(any("sftp.sftp_port" in w for w in m.warnings))

    def test_relative_file_folders_give_a_warning(self):
        apps = {"cloud": ["nextcloud_datadir", "nextcloud_mount"], "paperless": ["store_dir", "consume_dir"],
                "opencloud": ["data_dir"], "immich": ["library_dir"], "sftp": ["sftp_dir"]}
        node = {"modules": ["vpn-client", "reverse-proxy", *apps], "reverse-proxy": TLS}
        for app, keys in apps.items():
            node[app] = {key: "./" + key for key in keys}
        m, _ = self.stack_of(dict(SH3, node=node))
        for app, keys in apps.items():
            for key in keys:
                self.assertTrue(any("%s.%s" % (app, key) in w and "absolute" in w for w in m.warnings), m.warnings)

    def test_overlapping_cloud_folders_give_a_warning(self):
        m, _ = self.stack_of(self.folders_data(nextcloud_mount="/home/user/docker", shared_folders={"Docs": "/home/user/docker/knnc-data/"},
                                               read_only_folders={"More": "/home/user/docker/knnc-data/extra"}))
        for key in ("nextcloud_mount", "shared_folders", "read_only_folders"):
            self.assertTrue(any("cloud.%s overlaps" % key in w for w in m.warnings), m.warnings)
        m, _ = self.stack_of(self.folders_data(nextcloud_datadir="/mnt/nc", nextcloud_mount="/mnt/nc-extra"))
        self.assertFalse(any("overlaps" in w for w in m.warnings))

    def test_sftp_warns_when_it_shares_the_ssh_port(self):
        for ssh, port, vpn, warns in ((22, 22, False, True), (2222, 2222, False, True), (2222, 22, False, False),
                                      (2222, 22, True, True), (22, 2224, True, False)):
            with self.subTest(ssh=ssh, port=port, vpn=vpn):
                node = {"modules": ["vpn-client", "sftp"] if vpn else ["sftp"], "sftp": {"sftp_port": port}, "vpn_ip": "10.8.0.25"}
                m, b = self.stack_of(dict(SH3, admin={"ssh_port": ssh}, node=node))
                self.assertEqual(b.compose["services"]["kn-sftp"]["ports"], ["%d:22" % port])
                self.assertEqual(any("sftp_port" in w and str(port) in w for w in m.warnings), warns)

    def test_a_part_with_a_standby_runs_by_its_permission(self):
        """kiwi-server's permissions (docs/design/authority.md, step 2): a part of this machine that
        has a standby is everything it was (site, backup, units), but nothing starts it except its
        permission: no `up`, no boot. A part named that the machine does not run is left out."""
        src = dict(MACHINES["min"], name="quince")
        src["node"] = dict(src["node"], modules=["vpn-client", "reverse-proxy", "firefox-sync"])
        with open(os.path.join(self.tmp, "secrets", "quince.home.conf"), "w") as f:
            f.write(WG % "10.8.0.30")
        from kiwimodules import manifest
        for runtime in ("podman", "docker"):
            _m, plain = self.stack_of(src, runtime=runtime)
            m, b = self.stack_of(src, runtime=runtime, leased=["firefox-sync", "gitea"])
            self.assertEqual(b.leased_parts, {"firefox-sync": ["kn-ffsync", "kn-ffsync-db"]})
            self.assertEqual(b.services, plain.services)                                  # still its own
            self.assertEqual(b.compose["services"]["kn-ffsync"]["profiles"], [modules.LEASED])
            self.assertEqual(b.compose["services"]["kn-ffsync"]["restart"], "on-failure")      # no daemon start starts it
            self.assertEqual(plain.compose["services"]["kn-ffsync"]["restart"], "unless-stopped")
            self.assertNotIn("profiles", b.compose["services"]["kn-nginx"])
            self.assertEqual(b.files.get("kn-nginx/nginx.conf"), plain.files.get("kn-nginx/nginx.conf"))   # its site stays
            self.assertEqual(plain.leased_parts, {})
            if runtime == "podman":
                self.assertNotIn("[Install]", b.quadlets["kn-ffsync.container"])         # no boot starts it
                self.assertIn("[Install]", plain.quadlets["kn-ffsync.container"])
            self.assertIn("KS_STACK_LEASED=", "\n".join(manifest.stack_vars(m, b)))
            self.assertIn("kn-ffsync-db", [x for x in manifest.stack_vars(m, b) if x.startswith("KS_STACK_LEASED=")][0])
            self.assertFalse([x for x in manifest.stack_vars(m, plain) if x.startswith("KS_STACK_LEASED=")])

    def test_a_part_kept_ready_is_made_and_not_started(self):
        """A standby keeps a part ready (kiwi-server keep_ready): its containers are made from the
        settings and secrets of the machine it runs on, in a profile no apply starts; it gets no
        site, unit, port or backup there, and moves no other container's address."""
        src = dict(MACHINES["min"], name="quince")
        src["node"] = dict(src["node"], modules=["vpn-client", "reverse-proxy", "firefox-sync"])
        with open(os.path.join(self.tmp, "secrets", "quince.home.conf"), "w") as f:
            f.write(WG % "10.8.0.30")
        there, there_bundle = self.stack_of(src)
        part = (there.module_settings["firefox-sync"], {k: v for k, v in there.module_files.items() if k.startswith("firefox-sync/")})
        sync_name = "ffsync.quince.home"
        part[0]["sync_hostname"] = sync_name             # (kiwi-server keeps the name the part has where it runs)
        for runtime in ("podman", "docker"):
            plain_m, plain = self.stack_of(MACHINES["min"], runtime=runtime)
            m, b = self.stack_of(MACHINES["min"], {"firefox-sync": part}, runtime=runtime)
            self.assertEqual(b.modules, plain.modules)                                    # its own parts as before
            self.assertEqual(b.ready, ["firefox-sync"])
            self.assertEqual(b.services, plain.services)
            self.assertEqual(b.ready_services, ["kn-ffsync", "kn-ffsync-db"])
            self.assertEqual({k: v for k, v in b.container_ips.items() if k != "firefox-sync"}, plain.container_ips)
            svc = b.compose["services"]["kn-ffsync"]
            self.assertEqual(svc["profiles"], [modules.READY])
            # the secrets of the machine it runs on, not this one's
            token = lambda env: [e for e in env if str(e).startswith("SYNC_MASTER_SECRET=")]    # noqa: E731
            mine = token(there_bundle.compose["services"]["kn-ffsync"]["environment"])
            self.assertTrue(mine)
            self.assertEqual(token(svc["environment"]), mine)
            nginx = b.files["kn-nginx/nginx.conf"][0] if "kn-nginx/nginx.conf" in b.files else ""
            self.assertNotIn("ffsync", nginx)                                             # no site of its own here
            # the proxy as it is once the part runs here: its site, at its address here
            later = b.files["kn-nginx/nginx-ready.conf"][0]
            self.assertIn("server_name %s;" % sync_name, later)
            self.assertIn("http://kn-ffsync:8000", later)                                 # by its container's name
            self.assertNotIn("kn-nginx/nginx-ready.conf", plain.files)
            self.assertEqual((b.units, b.ports, b.urls), (plain.units, plain.ports, plain.urls))
            self.assertIn(svc["image"], b.images)                                        # its image is pulled
            self.assertEqual(b.vpn_dependents, plain.vpn_dependents)                     # a VPN restart starts none of it
            if runtime == "podman":
                q = b.quadlets["kn-ffsync.container"]
                self.assertNotIn("[Install]", q)                                         # nothing starts it
                self.assertIn("[Install]", b.quadlets["kn-nginx.container"])
        with self.assertRaisesRegex(KiwiError, "keeps firefox-sync ready, but has no reverse-proxy"):
            bare = dict(MACHINES["min"], name="bare")
            bare["node"] = {"preset": "minimal", "modules": []}
            self.stack_of(bare, {"firefox-sync": part})

    def test_the_names_of_parts_that_can_move_are_in_a_file_of_their_own(self):
        """A part kept ready on another machine may be switched there: Pi-hole serves its name from a
        hosts file of its own, which the switch rewrites in a moment (dnsmasq reloads it by itself)."""
        m1 = dict(MACHINES["m1"], dns_records=RECORDS)
        _m, plain = self.stack_of(m1)
        _m, b = self.stack_of(m1, moving=["vault.sh3.home"])
        env = lambda bundle: bundle.files["kn-pihole/names/kiwi.hosts"][0]     # noqa: E731  the fleet's names
        self.assertIn("vault.sh3.home", env(plain))
        self.assertNotIn("vault.sh3.home", env(b))
        self.assertIn("cloud.sh3.home", env(b))                                 # the others as before
        hosts = b.files["kn-pihole/moving/kiwi.hosts"][0]
        self.assertIn("\n10.8.0.25 vault.sh3.home\n", hosts)
        self.assertNotIn("cloud.sh3.home", hosts)
        lines = next(e for e in b.compose["services"]["kn-pihole"]["environment"] if str(e).startswith("FTLCONF_misc_dnsmasq_lines="))
        self.assertIn("hostsdir=/etc/kiwi-moving", lines)
        self.assertIn("/etc/kiwi-moving:ro", " ".join(b.compose["services"]["kn-pihole"]["volumes"]))
        self.assertIn("kn-pihole/moving", b.dirs)
        self.assertIn("kn-pihole/moving/kiwi.hosts", b.live)                    # a switch or an apply restarts nothing
        self.assertNotIn("kn-pihole/moving/kiwi.hosts", plain.files)

    def test_a_new_name_restarts_no_pi_hole(self):
        """The fleet's names are a hosts file in a folder dnsmasq watches, marked live: an apply that
        brings a new site rewrites the file, and kiwi-stack restarts nothing for it. Before (0.140.0)
        they were an env var, and every new or removed site restarted Pi-hole on every DNS machine."""
        m1 = dict(MACHINES["m1"], dns_records=RECORDS)
        _m, b = self.stack_of(m1)
        _m, more = self.stack_of(dict(m1, dns_records=RECORDS + [["10.8.0.25", "paste.sh3.home"]]))
        self.assertEqual(b.compose, more.compose)                               # the container stays as it is
        self.assertIn("\n10.8.0.25 paste.sh3.home\n", more.files["kn-pihole/names/kiwi.hosts"][0])
        self.assertIn("kn-pihole/names/kiwi.hosts", more.live)
        svc = b.compose["services"]["kn-pihole"]
        self.assertFalse([e for e in svc["environment"] if str(e).startswith("FTLCONF_dns_hosts=")])
        self.assertIn("hostsdir=/etc/kiwi-names", next(e for e in svc["environment"] if str(e).startswith("FTLCONF_misc_dnsmasq_lines=")))
        self.assertIn("/etc/kiwi-names:ro", " ".join(svc["volumes"]))
        self.assertIn("kn-pihole/names", b.dirs)

    def test_pihole_addresses_follow_the_proxy_and_the_published_port(self):
        gate = json.loads(json.dumps(MACHINES["gate"]))
        gate["master"]["dns"].update(expose_web_ui=True, web_ui_bind="192.168.1.5", web_ui_port=9090)
        for proxy, target in ((True, 8081), (False, 80)):
            with self.subTest(proxy=proxy):
                if not proxy:
                    gate["master"]["modules"] = ["vpn-client", "vpn-server", "dns"]
                _, b = self.stack_of(gate)
                self.assertIn("127.0.0.1:8080:%s/tcp" % target, b.compose["services"]["km-vpn-server"]["ports"])
                self.assertNotIn("ports", b.compose["services"]["km-pihole"])
                urls = " ".join(b.urls)
                self.assertEqual("https://pihole.gate.home/admin" in urls, proxy)
                self.assertIn("http://127.0.0.1:8080/admin", urls)
                self.assertNotIn("192.168.1.5:9090", urls)

        node = dict(MACHINES["min"], node={"modules": ["dns"], "dns": {"expose_web_ui": True, "web_ui_port": 9090}})
        _, b = self.stack_of(node)
        self.assertIn("127.0.0.1:9090:80/tcp", b.compose["services"]["kn-pihole"]["ports"])
        self.assertIn("http://127.0.0.1:9090/admin", " ".join(b.urls))
        self.assertNotIn("https://pihole.", " ".join(b.urls))
        node["node"]["dns"]["expose_web_ui"] = False
        _, b = self.stack_of(node)
        self.assertFalse([url for url in b.urls if "Pi-hole" in url])

    def test_a_part_says_how_it_is_named(self):
        """named_by: the setting that holds a part's name and its own word (kiwi-server names a part
        by service and keeps the name when it moves)."""
        ms = modules.discover()
        named = {name: m.named_by for name, m in ms.modules.items() if m.named_by}
        self.assertEqual(named["paste"], {"setting": "paste_domain", "word": "paste", "url": False})
        self.assertEqual(named["vault"], {"setting": "vault_domain", "word": "vault", "url": True})
        self.assertEqual(named["cloud"]["setting"], "nc_hostname")
        for name, nb in named.items():                    # the setting exists, and the word is the default name's
            keys = {x.key for x in ms.modules[name].settings}
            self.assertIn(nb["setting"], keys, name)
            self.assertIn("'%s.' ~ hostname" % nb["word"], open(os.path.join(ms.modules[name].dir, "module.yaml")).read(), name)
        # every part with a page of its own under a name setting says so
        self.assertGreaterEqual(len(named), 14)

    def test_tor_never_leaves_on_a_home_line_unless_chosen(self):
        """A master at home without a VPN exit, and a node without a VPN client: their Tor gets no
        network. A master at a hoster, a node behind its VPN client, or the owner's choice: it runs."""
        def tor(name, machine):
            out = self.render(name, machine)
            with open(os.path.join(out, "docker-compose.yml")) as f:
                return yaml.safe_load(f)["services"]
        home = json.loads(json.dumps(MACHINES["hub1"]))
        home["master"]["at_home"] = True
        home["master"]["modules"] = [m for m in home["master"]["modules"] if m != "vpn-client"]
        home["master"].pop("vpn-client", None)
        self.assertEqual(tor("hub-home", home)["km-tor"]["network_mode"], "none")
        home["master"]["tor"] = dict(home["master"].get("tor") or {}, without_vpn=True)
        self.assertEqual(tor("hub-home-chosen", home)["km-tor"]["network_mode"], "service:km-vpn-server")
        away = json.loads(json.dumps(MACHINES["hub1"]))
        away["master"]["modules"] = [m for m in away["master"]["modules"] if m != "vpn-client"]
        away["master"].pop("vpn-client", None)
        self.assertEqual(tor("hub-away", away)["km-tor"]["network_mode"], "service:km-vpn-server")   # a hoster's line
        node = json.loads(json.dumps(MACHINES["min"]))
        node["node"]["modules"] = ["vpn-client", "reverse-proxy", "tor"]
        node["node"]["vpn-client"] = {"vpn_provider": "mullvad", "wireguard_private_key": "k", "wireguard_addresses": "10.66.1.2/32"}
        node["vpn_ip"] = "10.8.0.9"
        self.assertEqual(tor("min-tor", node)["kn-tor"]["network_mode"], "service:kn-vpn-client")    # behind its VPN

    def test_a_ring_on_the_master_answers_the_homes_addresses_only(self):
        hub = json.loads(json.dumps(MACHINES["hub1"]))
        hub["master"]["modules"] = hub["master"]["modules"] + ["tang"]
        hub["master"]["tang"] = {"rings": {"away": "7501"}}
        hub["master"]["vpn-server"] = dict(hub["master"]["vpn-server"], local_rings={"away": "7501"})
        out = self.render("hub-away", hub)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            services = yaml.safe_load(f)["services"]
        tang = services["km-tang-away"]
        self.assertEqual(tang["network_mode"], "service:km-vpn-server")          # in the VPN server's namespace
        self.assertNotIn("ports", tang)
        self.assertIn("TANG_PORT=7501", tang["environment"])
        self.assertIn("7501:7501/tcp", " ".join(services["km-vpn-server"]["ports"]))
        start = [os.path.join(d, f) for d, _ds, fs in os.walk(out) for f in fs if f == "start.sh" and "vpn-server" in d][0]
        with open(start) as f:
            script = as_commands(f.read())
        self.assertIn("-A INPUT -i eth0 -p tcp --dport 7501 -m conntrack --ctstate NEW -j KIWI_RELAY", script)
        self.assertIn("-A INPUT -i eth0 -p tcp --dport 7501 -m conntrack --ctstate NEW -j DROP", script)
        self.assertIn("relay_gate()", script)                                     # the gate of enrolled machines' addresses
        self.assertEqual(subprocess.run(["bash", "-n", start]).returncode, 0)
        # a home's dynamic name opens it too: its address now, before any machine at home is back on the VPN
        hub["master"]["vpn-server"]["relay_names"] = ["home.example.dyndns"]
        out = self.render("hub-away-named", hub)
        start = [os.path.join(d, f) for d, _ds, fs in os.walk(out) for f in fs if f == "start.sh" and "vpn-server" in d][0]
        with open(start) as f:
            script = as_commands(f.read())
        gate = tang_gate(script)
        bin_ = os.path.join(self.tmp, "gatebin")
        os.makedirs(bin_)
        for name, body in (("wg", "echo 'peerkey\t198.51.100.7:51820'; echo 'other\t(none)'"),
                           ("getent", "[ \"$2\" = home.example.dyndns ] && echo '203.0.113.9     STREAM home.example.dyndns'"),
                           ("iptables", "echo \"$@\" >> %s/calls" % self.tmp), ("iptables-restore", "cat >> %s/calls" % self.tmp),
                           ("iptables-nft-restore", "cat >> %s/calls" % self.tmp)):
            with open(os.path.join(bin_, name), "w") as f:
                f.write("#!/bin/sh\n%s\n" % body)
            os.chmod(os.path.join(bin_, name), 0o755)
        subprocess.run(["bash", "-c", gate + "\nrelay_gate"], check=True, env=dict(os.environ, PATH=bin_ + os.pathsep + os.environ["PATH"]))
        with open(os.path.join(self.tmp, "calls")) as f:
            calls = f.read()
        self.assertIn("-A KIWI_RELAY -s 198.51.100.7 ", calls)                   # a peer's last address, as before
        self.assertIn("-A KIWI_RELAY -s 203.0.113.9 ", calls)                    # and the home's name's
        self.assertEqual(calls.count("-A KIWI_RELAY"), 2)

    def test_the_relay_gate_says_once_that_it_takes_no_ipv6_endpoint(self):
        """The Tang servers' gate is an IPv4 chain: a peer that dials over IPv6 never goes into it, and the gate says so once."""
        hub = json.loads(json.dumps(MACHINES["hub1"]))
        hub["master"]["modules"] = hub["master"]["modules"] + ["tang"]
        hub["master"]["tang"] = {"rings": {"away": "7501"}}
        hub["master"]["vpn-server"] = dict(hub["master"]["vpn-server"], local_rings={"away": "7501"})
        out = self.render("hub-away-v6", hub)
        start = [os.path.join(d, f) for d, _ds, fs in os.walk(out) for f in fs if f == "start.sh" and "vpn-server" in d][0]
        with open(start) as f:
            script = as_commands(f.read())
        gate = tang_gate(script)
        bin_ = os.path.join(self.tmp, "gatebin6")
        os.makedirs(bin_)
        for name, body in (("wg", "echo 'peerkey\t198.51.100.7:51820'; echo 'six\t[2001:db8::7]:51820'; echo 'other\t(none)'"),
                           ("getent", "exit 2"), ("iptables", "echo \"$@\" >> %s/calls6" % self.tmp),
                           ("iptables-restore", "cat >> %s/calls6" % self.tmp), ("iptables-nft-restore", "cat >> %s/calls6" % self.tmp)):
            with open(os.path.join(bin_, name), "w") as f:
                f.write("#!/bin/sh\n%s\n" % body)
            os.chmod(os.path.join(bin_, name), 0o755)
        r = subprocess.run(["bash", "-c", gate + "\nrelay_gate; relay_gate"], capture_output=True, text=True, check=True,
                           env=dict(os.environ, PATH=bin_ + os.pathsep + os.environ["PATH"]))
        with open(os.path.join(self.tmp, "calls6")) as f:
            calls = f.read()
        self.assertEqual(calls.count("-A KIWI_RELAY -s 198.51.100.7 "), 2)       # the IPv4 peer, at each look
        self.assertEqual(calls.count("-A KIWI_RELAY"), 2)
        self.assertNotIn("2001:db8", calls)
        self.assertEqual(len(r.stderr.splitlines()), 1, r.stderr)
        self.assertIn("IPv6", r.stderr)

    def test_a_node_whose_master_is_named_reads_the_resolved_config(self):
        """gluetun takes only an address for the master. Where the client config names it (a dynamic DNS
        name), kiwi-stack resolves the name on the machine and writes wg0.resolved.conf: the VPN client
        mounts that one. kiwi-server sets endpoint_named; without it nothing changes."""
        node = json.loads(json.dumps(MACHINES["min"]))
        node["node"]["modules"] = ["vpn-client", "reverse-proxy"]
        with open(os.path.join(self.render("min-numbered", node), "docker-compose.yml")) as f:
            self.assertIn("kn-vpn-client/wg0.conf:/gluetun/wireguard/wg0.conf", f.read())
        node["node"]["vpn-client"] = dict(node["node"].get("vpn-client") or {}, endpoint_named=True)
        with open(os.path.join(self.render("min-named", node), "docker-compose.yml")) as f:
            text = f.read()
        self.assertIn("kn-vpn-client/wg0.resolved.conf:/gluetun/wireguard/wg0.conf", text)
        self.assertNotIn("kn-vpn-client/wg0.conf:/gluetun", text)

    def test_a_failed_change_of_master_does_not_count_as_a_move(self):
        ends = ["198.51.100.9:51820:22", "192.168.2.70:51820:22"]
        node = dict(MACHINES["min"], master_ip="10.8.0.1", node={"modules": ["mesh", "vpn-client"], "mesh": {"standby_endpoints": ends}})
        out = self.render("standby", node)
        script = read(out, "kn-vpn-client/master-switch.sh")
        # A failed edit, and one that found no Endpoint line. Neither may tell the client to restart.
        for edit in ("sed() { return 1; }", ":"):
            with open(os.path.join(self.tmp, "wg0.conf"), "w") as f:
                f.write("[Peer]\n")
            r = subprocess.run(["bash", "-c", script[:script.index('[ "${1:-}" = watch ]')] + """
say() { echo "$*"; }
restart_client() { echo restarted; }
echo "$ping_to ${endpoints[*]}"
%s
move_to 1
""" % edit], cwd=self.tmp, capture_output=True, text=True, env=dict(os.environ, KIWI_SWITCH_STATE="state", KIWI_SWITCH_CONF="wg0.conf"))
            self.assertIn("10.8.0.1 " + " ".join(ends), r.stdout)
            self.assertNotIn("restarted", r.stdout)
            self.assertFalse(os.path.exists(os.path.join(self.tmp, "state")))
            self.assertNotEqual(r.returncode, 0)

    def test_an_inherited_standby_uses_the_masters_address_at_render_time(self):
        from kiwimodules import profiles
        role, ms = profiles.discover()["node"], modules.discover()
        ends = ["198.51.100.9:51820:22", "backup.example.org:51820:22"]
        for client, address in (({}, "10.8.0.1"), ({"standby_ping": "10.8.0.8"}, "10.8.0.8")):
            data = dict(MACHINES["min"], node={"modules": ["mesh", "vpn-client"], "mesh": {"standby_endpoints": ends}, "vpn-client": client})
            host = machine.load(self.write("late", data))
            resolver.resolve_settings(role, host, ms)
            spec = resolver.stack_spec(host, role, master_ip="10.8.0.1")
            script = modules.Renderer(ms).render(spec).files["kn-vpn-client/master-switch.sh"][0]
            r = subprocess.run(["bash", "-c", script[:script.index('[ "${1:-}" = watch ]')] +
                                'podman() { echo "${@: -1}" > ping; }\ntunnel_up\ncat ping'], cwd=self.tmp, capture_output=True, text=True)
            self.assertEqual(r.stdout.strip(), address, r.stderr)

    def test_a_named_standby_reaches_the_client_as_an_address(self):
        ends = ["198.51.100.9:51820:22", "backup.example.org:51820:22"]
        node = dict(MACHINES["min"], master_ip="10.8.0.1", node={"modules": ["mesh", "vpn-client"], "mesh": {"standby_endpoints": ends}})
        with open(os.path.join(self.tmp, "secrets", "min.home.conf"), "w") as f:
            f.write((WG % ADDRESSES["min"]).replace("vpn.example.org", "198.51.100.9"))
        out = self.render("named-standby", node)
        volumes = yaml.safe_load(read(out, "docker-compose.yml"))["services"]["kn-vpn-client"]["volumes"]
        mounted = next(os.path.basename(v.split(":")[0]) for v in volumes if ":/gluetun/wireguard/wg0.conf:" in v)
        folder = os.path.join(out, "kn-vpn-client")
        # The first address is a number. The second needs kiwi-stack even on the first move.
        with open(os.path.join(folder, "kiwi-stack"), "w") as f:
            f.write('#!/bin/bash\n[ "$1" = endpoint ] && sed s/backup.example.org/192.0.2.7/ wg0.conf > wg0.resolved.conf\n')
        os.chmod(os.path.join(folder, "kiwi-stack"), 0o755)
        script = read(folder, "master-switch.sh")
        r = subprocess.run(["bash", "-c", script[:script.index('[ "${1:-}" = watch ]')] +
                            'restart_client() { return 0; }\nmove_to 1'], cwd=folder, capture_output=True, text=True,
                           env=dict(os.environ, KIWI_SWITCH_STATE="state", KIWI_SWITCH_CONF="wg0.conf", KIWI_STACK_BIN="./kiwi-stack"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(re.findall(r"^Endpoint = (.*)$", read(folder, mounted), re.M), ["192.0.2.7:51820"])
        self.assertEqual(read(folder, "state"), "1\n")

    def test_a_failed_client_update_keeps_the_old_tunnel(self):
        for named in (True, False):
            with self.subTest(named=named):
                ends = ["198.51.100.9:51820:22", ("backup.example.org" if named else "192.0.2.7") + ":51820:22"]
                client = dict(standby_endpoints=ends, standby_ping="10.8.0.1", endpoint_named=named)
                out = self.render("failed%d" % named, dict(MACHINES["min"], node={"modules": ["vpn-client"], "vpn-client": client}))
                folder = os.path.join(out, "kn-vpn-client")
                script = read(folder, "master-switch.sh")
                before = {"wg0.conf": "[Peer]\nEndpoint = 198.51.100.9:51820\n# kept\n", "state": "0\n"}
                if named:
                    before["wg0.resolved.conf"] = before["wg0.conf"]
                for name, body in before.items():
                    with open(os.path.join(folder, name), "w") as f:
                        f.write(body)
                r = subprocess.run(["bash", "-c", script[:script.index('[ "${1:-}" = watch ]')] + """
restart_client() { echo restart; return 1; }
update() { echo "$1"; echo incomplete > wg0.resolved.conf; return 1; }
move_to 1
"""], cwd=folder, capture_output=True, text=True, env=dict(os.environ, KIWI_SWITCH_STATE="state", KIWI_SWITCH_CONF="wg0.conf", KIWI_STACK_BIN="update"))
                self.assertIn("endpoint" if named else "restart", r.stdout.splitlines())
                self.assertNotEqual(r.returncode, 0, r.stdout)
                self.assertEqual({name: read(folder, name) for name in before}, before)

    def test_a_node_whose_master_has_a_standby_switches_its_tunnel(self):
        def files(out):
            return {os.path.relpath(os.path.join(d, f), out) for d, _ds, fs in os.walk(out) for f in fs}
        node = json.loads(json.dumps(MACHINES["min"]))
        plain = files(self.render("min-plain", node))
        self.assertFalse([f for f in plain if "master-switch" in f])            # no standby: nothing of it
        node["node"]["vpn-client"] = dict(node["node"].get("vpn-client") or {},
                                          standby_endpoints=["198.51.100.9:51820:41022", "192.168.2.70:51820:41022"],
                                          standby_ping="10.8.0.1")
        out = self.render("min-standby", node)
        found = files(out)
        script = [f for f in found if f.endswith("kn-vpn-client/master-switch.sh")]
        self.assertTrue(script, sorted(found))
        self.assertTrue([f for f in found if f.endswith("kn-master-switch.service")], sorted(found))
        path = os.path.join(out, script[0])
        self.assertEqual(subprocess.run(["bash", "-n", path]).returncode, 0)
        with open(path) as f:
            text = f.read()
        self.assertIn("endpoints=(198.51.100.9:51820:41022 192.168.2.70:51820:41022 )", text)
        self.assertIn("ping_to=10.8.0.1", text)
        self.assertIn("systemctl restart kn-vpn-client.service", text)
        # run: the master's VPN goes, its machine stays; the return fails and the next waits longer
        t = os.path.join(self.tmp, "switch")
        os.makedirs(os.path.join(t, "bin"))
        conf = os.path.join(t, "wg0.conf")
        with open(conf, "w") as f:
            f.write("[Peer]\nEndpoint = 198.51.100.9:51820\n")
        stubs = {
            # the tunnel answers when the address it goes to is in `alive`
            "podman": 'e=$(sed -n "s/^Endpoint *= *//p" "$KIWI_SWITCH_CONF"); grep -qx "${e%%:*}" "$T/alive"',
            "systemctl": 'echo "restart $(sed -n "s/^Endpoint *= *//p" "$KIWI_SWITCH_CONF")" >> "$T/log"',
            "timeout": 'grep -qx "$5" "$T/ssh" && echo SSH-2.0',
            "logger": 'shift 2; echo "$*" >> "$T/log"',
            # each check: a step of the story, and the end of it
            "sleep": 'n=$(( $(cat "$T/n" 2>/dev/null || echo 0) + 1 )); echo $n > "$T/n"\n'
                     'case $n in 2) echo 192.168.2.70 > "$T/alive";; 70) echo 198.51.100.9 > "$T/alive";; 150) exit 99;; esac\n'
                     '[ $n -ge 150 ] && kill $PPID',
        }
        for name, body in stubs.items():
            with open(os.path.join(t, "bin", name), "w") as f:
                f.write("#!/bin/bash\n" + body + "\n")
            os.chmod(os.path.join(t, "bin", name), 0o755)
        with open(os.path.join(t, "alive"), "w") as f:
            f.write("198.51.100.9\n")
        with open(os.path.join(t, "ssh"), "w") as f:
            f.write("198.51.100.9\n")
        subprocess.run(["bash", path, "watch"], env=dict(os.environ, PATH=os.path.join(t, "bin") + ":" + os.environ["PATH"],
                       T=t, KIWI_SWITCH_CONF=conf, KIWI_SWITCH_STATE=os.path.join(t, "state"), KIWI_SWITCH_EVERY="0"),
                       capture_output=True, timeout=60)
        with open(os.path.join(t, "log")) as f:
            log = f.read()
        moves = re.findall(r"^restart (\S+)$", log, re.M)
        # down: to the standby; its machine answers 20 checks: back; down again: away; back after 40: and it works
        self.assertEqual(moves, ["192.168.2.70:51820", "198.51.100.9:51820", "192.168.2.70:51820", "198.51.100.9:51820"], log)
        self.assertIn("the next return to the master waits 0 minutes", log)       # doubled (0 s checks here)
        with open(conf) as f:
            self.assertIn("Endpoint = 198.51.100.9:51820", f.read())
        # a master that is named: the VPN client reads wg0.resolved.conf, which kiwi-stack writes from wg0.conf and
        # restarts the client with: the switch has kiwi-stack do it, else the client stayed on the master's address
        with open(os.path.join(t, "wg0.resolved.conf"), "w") as f:
            f.write("[Peer]\nEndpoint = 198.51.100.9:51820\n")
        with open(os.path.join(t, "bin", "kiwi-stack"), "w") as f:
            f.write('#!/bin/bash\necho "$1 $(sed -n "s/^Endpoint *= *//p" "$KIWI_SWITCH_CONF")" >> "$T/log"\n')
        os.chmod(os.path.join(t, "bin", "kiwi-stack"), 0o755)
        for name in ("log", "n", "state"):
            if os.path.exists(os.path.join(t, name)):
                os.remove(os.path.join(t, name))
        with open(os.path.join(t, "alive"), "w") as f:
            f.write("198.51.100.9\n")
        subprocess.run(["bash", path, "watch"], env=dict(os.environ, PATH=os.path.join(t, "bin") + ":" + os.environ["PATH"],
                       T=t, KIWI_SWITCH_CONF=conf, KIWI_SWITCH_STATE=os.path.join(t, "state"), KIWI_SWITCH_EVERY="0",
                       KIWI_STACK_BIN=os.path.join(t, "bin", "kiwi-stack")), capture_output=True, timeout=60)
        with open(os.path.join(t, "log")) as f:
            log = f.read()
        self.assertEqual(re.findall(r"^endpoint (\S+)$", log, re.M)[:2], ["192.168.2.70:51820", "198.51.100.9:51820"], log)
        self.assertEqual(re.findall(r"^restart (\S+)$", log, re.M), [], log)

    def test_with_two_masters_the_proxy_lets_in_from_both_vpn_subnets(self):
        """Two masters in use (kiwi2, 18 Dec 2026): the control page answered 403 to everyone who came through the second
        master, its allow lines named the first VPN subnet only. With the mesh app every allow of the VPN subnet names
        the second master's range for phones too (that master translates it: a phone that came through it has its
        address at the same place there), and a group's deny names the same place in each."""
        from kiwimodules import modules
        self.assertEqual(modules.parallel("10.10.1.0/24", ["10.10.0.0/16", "10.11.0.0/16"]), ["10.10.1.0/24", "10.11.1.0/24"])
        self.assertEqual(modules.parallel("10.10.255.1", ["10.10.0.0/16", "10.11.0.0/16"]), ["10.10.255.1", "10.11.255.1"])
        self.assertEqual(modules.parallel("192.168.2.0/24", ["10.10.0.0/16", "10.11.0.0/16"]), ["192.168.2.0/24"])
        self.assertEqual(modules.parallel("10.10.1.0/24", ["10.10.0.0/16"]), ["10.10.1.0/24"])
        n = json.loads(json.dumps(SH3))
        n["node"]["modules"] = ["mesh", "reverse-proxy", "vault"]
        n["node"].pop("preset", None); n["node"].pop("cloud", None)
        os.makedirs(os.path.join(self.tmp, "secrets"), exist_ok=True)
        for stem in ("sh3.home", "sh3.home@b"):
            with open(os.path.join(self.tmp, "secrets", stem + ".conf"), "w") as f:
                f.write(WG % "10.8.0.7")
        n["node"]["mesh"] = {"mesh_b": "10.9.0.0/16", "config_b": "secrets/sh3.home@b.conf", "master_b": "10.8.0.2"}
        n["node"]["reverse-proxy"] = dict(n["node"].get("reverse-proxy") or {}, access={"others": ["10.8.1.0/24"], "admin": ["10.8.5.0/24"]})
        out = self.render("two-masters-proxy", n)
        with open(os.path.join(out, "km-nginx", "nginx.conf") if os.path.exists(os.path.join(out, "km-nginx", "nginx.conf")) else
                  next(os.path.join(d, f) for d, _s, fs in os.walk(out) for f in fs if f == "nginx.conf")) as f:
            conf = f.read()
        self.assertIn("deny 10.8.1.0/24;", conf)
        self.assertIn("deny 10.9.1.0/24;", conf)
        self.assertIn("deny 10.9.5.0/24;", conf)
        self.assertIn("allow 10.9.0.0/16;", conf)

    def test_fail2ban_spares_both_vpn_ranges_with_ignore_home_off(self):
        node = self._mesh_node("bans")
        node["node"]["modules"].append("fail2ban")
        node["node"]["fail2ban"] = {"ignore_home": False, "ignore": ["198.51.100.7"]}
        out = self.render("bans", node)
        jail = configparser.RawConfigParser()
        jail.read_string(read(out, "kn-fail2ban/config/fail2ban/jail.d/kiwi.local"))
        ignored = [ipaddress.ip_network(net, strict=False) for net in jail["sshd"]["ignoreip"].split()]
        for addr in ("10.8.5.4", "10.9.5.4", "198.51.100.7", "127.0.0.1", "::1", "172.128.0.2"):
            self.assertTrue(any(ipaddress.ip_address(addr) in net for net in ignored), addr)
        self.assertFalse(any(ipaddress.ip_address("10.10.5.4") in net for net in ignored))

    def test_the_mesh_app_is_the_vpn_an_app_wants_and_only_an_exit_brings_gluetun(self):
        """Two masters in use (docs/design/two-masters.md): a node runs mesh instead of vpn-client. Cloud, paste and
        the others require vpn-client and brought it back, and gluetun ran beside kiwi-mesh-a with the same WireGuard
        key (kiwi2's nashi, 18 Dec 2026). With mesh asked for, they have the VPN through it; the downloader and
        BTCPay leave through the VPN client and still bring it."""
        from kiwimodules import modules
        ms = modules.discover()
        for app in ("cloud", "immich", "git", "paperless", "backup-server", "vault", "games", "opencloud"):
            got = ms.resolve(["mesh", "reverse-proxy", app], "node")
            self.assertNotIn("vpn-client", got, app)
            self.assertIn(app, got)
        for app in ("downloader", "btcpay"):
            self.assertIn("vpn-client", ms.resolve(["mesh", "reverse-proxy", app], "node"), app)
        self.assertIn("vpn-client", ms.resolve(["mesh", "vpn-client", "cloud"], "node"))        # asked for: stays
        self.assertIn("vpn-client", ms.resolve(["reverse-proxy", "cloud"], "node"))             # no mesh: as before

    def test_the_presets_have_the_mesh_app_and_an_app_in_the_vpn_clients_network_keeps_the_client(self):
        """docs/design/one-address.md: every node is on the VPN by the mesh app, with one master too. Tor, xmpp, the
        downloader and BTCPay run in the VPN client's network: their machine has that client and not the mesh app (both
        have one WireGuard key). Nobody's own choice goes."""
        from kiwimodules import machine as machmod, profiles
        from kiwimodules.util import KiwiError
        with open(os.path.join(self.tmp, "secrets", "n.home.conf"), "w") as f:
            f.write("[Interface]\nPrivateKey = k\nAddress = 10.8.0.7/24\n[Peer]\nPublicKey = p\nEndpoint = 1.2.3.4:51820\n")

        def has(node, role="node"):
            mm = machmod.load(self.write("n", {"name": "n", "domain": "home", "role": role, "master_ip": "10.8.0.1", "seed": "secrets/seed",
                                               role: dict({"pub_iface": "eth0", "dns": {"pihole_password": "golden-p"},
                                                           "downloader": {"download_dir": "/mnt/dl"}}, **node)}))
            resolver.resolve_settings(profiles.discover()[mm.role], mm, None)
            return ("mesh" in mm.modules, "vpn-client" in mm.modules, mm.vpn_client_for)
        for p in ("gateway", "cloud", "cloud-gateway", "minimal"):
            self.assertEqual(has({"preset": p}), (True, False, []), p)
        for role in ("node-gw", "node-cloud"):
            self.assertEqual(has({}, role), (True, False, []), role)
        for app in ("onion", "xmpp", "tor", "downloader", "btcpay"):
            self.assertEqual(has({"modules": ["mesh", "reverse-proxy", app]}), (False, True, [app]), app)
        for app in ("onion", "tor"):        # its owner lets Tor out without the VPN: nothing needs the client
            self.assertEqual(has({"modules": ["mesh", "reverse-proxy", app], app: {"without_vpn": True}}), (True, False, []), app)
        # what somebody set stays: a VPN client with settings, one named in the list, one beside the mesh app (another VPN's)
        self.assertEqual(has({"preset": "minimal", "vpn-client": {"wireguard_config": "secrets/n.home.conf"}}), (False, True, []))
        self.assertEqual(has({"modules": ["vpn-client", "reverse-proxy"]}), (False, True, []))
        self.assertEqual(has({"modules": ["mesh", "vpn-client", "downloader"], "vpn-client": {"vpn_provider": "mullvad"}}), (True, True, []))
        # a provider's tunnel for the downloads, not in the list: the client comes beside the mesh app, not in its place
        self.assertEqual(has({"modules": ["mesh", "downloader"], "vpn-client": {"vpn_provider": "mullvad"}}), (True, True, []))
        # a config under another name counts as another VPN's; the network's own one, copied under that name, is refused: one key
        with open(os.path.join(self.tmp, "secrets", "other.conf"), "w") as f:
            f.write("[Interface]\nPrivateKey = other\nAddress = 10.66.0.7/24\n[Peer]\nPublicKey = p\nEndpoint = 1.2.3.5:51820\n")
        other = {"modules": ["mesh", "reverse-proxy", "onion"], "vpn-client": {"wireguard_config": "secrets/other.conf"}}
        self.assertEqual(has(other), (True, True, []))
        shutil.copy(os.path.join(self.tmp, "secrets", "n.home.conf"), os.path.join(self.tmp, "secrets", "other.conf"))
        with self.assertRaisesRegex(KiwiError, "mesh and vpn-client have the same WireGuard key"):
            has(other)
        self.assertEqual(has(dict(other, modules=["vpn-client", "reverse-proxy", "onion"])), (False, True, []))
        # the network's own client named beside the mesh app: one of them, the client
        self.assertEqual(has({"modules": ["mesh", "reverse-proxy", "vpn-client"]}), (False, True, []))
        # an app that goes out through the VPN client keeps it as well
        self.assertEqual(has({"modules": ["mesh", "paste"], "paste": {"through_vpn": True}})[2] if "through_vpn" in str(
            [x.key for x in modules.discover().get("paste").settings]) else ["paste"], ["paste"])
        # and what the mesh app opens on the VPN stays open and closed with the client
        mm = machmod.load(self.write("n", {"name": "n", "domain": "home", "role": "node", "seed": "secrets/seed",
                                           "node": {"modules": ["mesh", "xmpp"], "mesh": {"mesh_ssh": False, "vpn_ports": ["8080/tcp"]}}}))
        resolver.resolve_settings(profiles.discover()["node"], mm, None)
        self.assertEqual((mm.module_settings["vpn-client"]["mesh_ssh"], mm.module_settings["vpn-client"]["vpn_ports"]), (False, ["8080/tcp"]))
        # and its place on the VPN comes along
        mm = machmod.load(self.write("n", {"name": "n", "domain": "home", "role": "node", "seed": "secrets/seed",
                                           "node": {"modules": ["mesh", "xmpp"], "mesh": {"config_a": "secrets/n.home.conf"}}}))
        resolver.resolve_settings(profiles.discover()["node"], mm, None)
        self.assertIn(b"10.8.0.7", mm.module_files["vpn-client/wireguard_config"])

    def test_vpn_false_never_drops_the_vpn_client_a_module_sends_its_traffic_through(self):
        """The downloader, the gateway and BTCPay leave through the VPN client: on a machine with no
        VPN they need a commercial one listed, not a silent drop (their traffic would leave at home)."""
        from kiwimodules import modules
        from kiwimodules.util import KiwiError
        ms = modules.discover()
        self.assertEqual(ms.resolve(["cloud"], without=("vpn-client",))[-1], "cloud")      # the mesh only: fine          # the mesh only: fine
        for m in ("downloader", "btcpay"):
            with self.assertRaisesRegex(KiwiError, "%s sends its traffic out through vpn-client.*vpn_provider" % m):
                ms.resolve([m], without=("vpn-client",))
        # listed, as a commercial VPN's exit: it stays
        self.assertIn("vpn-client", ms.resolve(["vpn-client", "downloader"], without=("vpn-client",)))
        # the gateway goes out through vpn-client or mesh: with neither (the preset's VPN client left out) it is refused
        solo = {"name": "solo", "domain": "home", "role": "node", "network": {"dhcp": False, "address": "192.168.1.30/24"},
                "node": {"preset": "gateway", "vpn": False, "pub_iface": "eth0", "dns": {"pihole_password": "golden-p"}},
                "seed": "secrets/seed"}
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = cli.main(["render", self.write("solo-gw", solo), "-o", os.path.join(self.tmp, "solo-gw.bundle")])
        self.assertEqual(code, 1)
        self.assertIn("add vpn-client (one master, or with vpn: false a VPN provider's tunnel) or mesh", err.getvalue())

    def test_a_machine_off_the_vpn_answers_at_its_home_address(self):
        """vpn: false (a network without a master): no VPN client, the home address stands in for
        the mesh address, and the names point there."""
        solo = {"name": "solo", "domain": "home", "target": "ucore", "role": "node",
                "network": {"dhcp": False, "address": "192.168.1.30/24"},
                "node": {"preset": "cloud", "vpn": False, "modules": ["dns", "reverse-proxy", "cloud", "vault"],
                         "reverse-proxy": dict(TLS)},
                "dns_records": [["192.168.1.30", "solo.home"], ["192.168.1.30", "cloud.solo.home"]],
                "seed": "secrets/seed"}
        out = self.render("solo", solo)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            svcs = yaml.safe_load(f)["services"]
        self.assertNotIn("kn-vpn-client", svcs)
        self.assertIn("80:80", svcs["kn-nginx"]["ports"])                       # the sites answer at home
        with open(os.path.join(out, "kn-pihole", "names", "kiwi.hosts")) as f:
            self.assertIn("192.168.1.30 cloud.solo.home", f.read())
        # the home network stands in for the mesh: what is only for "us" lets the home in
        from kiwimodules import machine as machmod, profiles
        mm = machmod.load(self.write("solo2", solo))
        resolver.resolve_settings(profiles.discover()[mm.role], mm, None)
        self.assertEqual((mm.role_settings["vpn_ip"], mm.role_settings["mesh_subnet"]), ("192.168.1.30", "192.168.1.0/24"))
        # also when the fleet has a mesh of its own in mind for later (a new network gets one): this
        # machine is on none, and its admin pages let the home in, not a mesh that does not exist
        # (found by the starter drill, 20 Nov 2026: the control page of "No master yet" said 403 at home)
        planned = dict(solo, node=dict(solo["node"], mesh_subnet="10.105.0.0/16", master_ip="10.105.0.1",
                                       modules=["dns", "reverse-proxy", "control"]))
        mm = machmod.load(self.write("solo3", planned))
        resolver.resolve_settings(profiles.discover()[mm.role], mm, None)
        self.assertEqual(mm.role_settings["mesh_subnet"], "192.168.1.0/24")
        with open(os.path.join(self.render("solo3r", planned), "kn-nginx", "nginx.conf")) as f:
            conf = f.read()
        control = conf[conf.index("server_name control.solo.home;"):]
        control = control[:control.index("\n    }\n")]
        self.assertIn("allow 192.168.1.0/24;", control)
        self.assertNotIn("10.105.", control)
        # the preset's VPN client is left out; named outright, it is refused
        bad = dict(solo, node=dict(solo["node"], modules=["vpn-client", "reverse-proxy", "cloud"]))
        ms = None
        with self.assertRaisesRegex(Exception, "vpn is false"):
            mm = machmod.load(self.write("bad", bad))
            resolver.resolve_settings(profiles.discover()[mm.role], mm, ms)
        # with no fixed address there is nothing to stand in
        moving = dict(solo, network={"dhcp": True})
        with self.assertRaisesRegex(Exception, "give it a static IP address"):
            mm = machmod.load(self.write("moving", moving))
            resolver.resolve_settings(profiles.discover()[mm.role], mm, ms)
        # off the mesh, a commercial VPN may still be its exit (Tor never leaves on the home line):
        # its VPN client is allowed then, and nothing routes the "mesh" (the home network) into it
        exit_ = dict(solo, node=dict(solo["node"], modules=["dns", "reverse-proxy", "vpn-client", "downloader"],
                                     **{"vpn-client": {"vpn_provider": "mullvad", "wireguard_private_key": "golden-mullvad-key",
                                                       "wireguard_addresses": "10.66.1.2/32"},
                                        "downloader": {"download_dir": "/srv/dl", "transmission_password": "golden-t"}}))
        out = self.render("solo-exit", exit_)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            svcs = yaml.safe_load(f)["services"]
        self.assertIn("kn-vpn-client", svcs)
        self.assertEqual(svcs["kn-transmission"]["network_mode"], "service:kn-vpn-client")    # downloads leave there
        with open(os.path.join(out, "stack.sh")) as f:
            stack = f.read()
        self.assertIn("KS_STACK_MESH_SUBNET=''\nKS_STACK_MESH_VIA=''", stack)          # the home is not routed into it
        # and its tunnel is the provider's: none of the mesh's ways in are opened there
        with open(os.path.join(out, "kn-vpn-client", "post-rules.txt")) as f:
            rules = f.read()
        self.assertNotIn("PREROUTING", rules)
        self.assertNotRegex(rules, r"-A INPUT -i tun0 (?!-m state)")
        self.assertIn("-o tun0 -j MASQUERADE", rules)                                   # what leaves still does
        # Tor without any VPN: only when the owner chooses it; else its Tor gets no network at all
        tor = dict(solo, node=dict(solo["node"], modules=["dns", "reverse-proxy", "onion"]))
        out = self.render("solo-tor", tor)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            self.assertEqual(yaml.safe_load(f)["services"]["kn-onion"]["network_mode"], "none")
        tor["node"] = dict(tor["node"], onion={"without_vpn": True})
        out = self.render("solo-tor-direct", tor)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            onion = yaml.safe_load(f)["services"]["kn-onion"]
        self.assertNotIn("network_mode", onion)
        self.assertIn("networks", onion)                                       # its own connection, chosen
        mesh = dict(exit_, node=dict(exit_["node"], **{"vpn-client": {"wireguard_config": "x.conf"}}))
        with self.assertRaisesRegex(Exception, "only be a commercial VPN"):
            mm = machmod.load(self.write("mesh", mesh))
            resolver.resolve_settings(profiles.discover()[mm.role], mm, None)
        from kiwimodules import modules as modmod
        ms = modmod.discover()
        self.assertIn("vpn-client", ms.resolve(["cloud"], "node"))
        self.assertNotIn("vpn-client", ms.resolve(["cloud"], "node", ("vpn-client",)))

    def test_sh3_matches_kiwi_servers_golden_bundle(self):
        out = self.render("sh3", SH3)
        gdir = os.path.join(GOLDEN, "sh3")
        problems, modes = [], []
        for dp, _dn, fns in os.walk(gdir):
            for fn in fns:
                rel = os.path.relpath(os.path.join(dp, fn), gdir)
                if rel == "meta.txt":
                    continue
                p = os.path.join(out, rel)
                if not os.path.isfile(p):
                    problems.append("%s: not rendered" % rel)
                    continue
                with open(os.path.join(gdir, rel)) as f:
                    expected = f.read()
                with open(p, "rb") as f:
                    got = as_text(f.read())
                if rel == "stack.sh":
                    expected = expected.replace("KS_VERSION='VERSION'", "KS_VERSION='kiwi-modules %s'" % VERSION)
                if expected != got:
                    diff = difflib.unified_diff(expected.splitlines(), got.splitlines(), "golden/sh3/" + rel,
                                                "rendered", lineterm="", n=2)
                    problems.append("\n".join(list(diff)[:40]))
        self.assertEqual(problems, [], "\n\n".join(problems))
        for dp, _dn, fns in os.walk(out):
            for fn in fns:
                p = os.path.join(dp, fn)
                rel = os.path.relpath(p, out)
                self.assertTrue(os.path.isfile(os.path.join(gdir, rel)), "%s: rendered but not golden" % rel)
                if not rel.startswith(("host-units/", "quadlets/")) and rel != "stack.sh":
                    modes.append("%s:%04o" % (rel, os.stat(p).st_mode & 0o777))
        with open(os.path.join(gdir, "meta.txt")) as f:
            self.assertEqual("modes: " + " ".join(sorted(modes)), f.readline().strip())
            dirs = re.search(r"^KS_STACK_DIRS=\((.*)\)$", read(out, "stack.sh"), re.M).group(1)
            self.assertEqual("dirs: " + " ".join(re.findall(r"'([^']*)'", dirs)), f.readline().strip())   # (kiwi-server's test reads it)

    def test_the_manifest_names_the_seed_this_one_replaced(self):
        from unittest import mock
        name, data = next(iter(MACHINES.items()))
        with open(os.path.join(self.render(name, data), "stack.sh")) as f:
            sh = f.read()
        self.assertRegex(sh, r"KS_SEED_ID='[0-9a-f]{12}'")
        self.assertNotIn("KS_SEED_FROM", sh)                     # a machine file knows no older seed
        with mock.patch.object(machine.Secrets, "seed_from", lambda _s: "0123456789ab", create=True):
            with open(os.path.join(self.render(name + "-again", data), "stack.sh")) as f:
                self.assertIn("KS_SEED_FROM='0123456789ab'", f.read())

    def test_a_bundle_says_what_is_each_apps(self):
        """An app whose backup fails stays as it is while the rest of an apply goes on (kiwi-stack): which containers, files and
        host units are its own. Every file of the bundle but the shared ones is somebody's, and nobody else's."""
        for name, data in MACHINES.items():
            out = self.render("apps-" + name, data)
            said = read(out, "stack.sh")
            said = {k: re.findall(r"'([^']*)'", v) for k, v in re.findall(r"^KS_STACK_([A-Z]+)=\((.*)\)$", said, re.M)}
            apps = {x.split("|")[0]: [y.split() for y in x.split("|")[1:]] for x in said["APPS"]}
            self.assertEqual(sorted(s for a in apps.values() for s in a[0]), sorted(said["SERVICES"]), name)
            self.assertEqual(sorted(f for a in apps.values() for f in a[1]),
                             sorted({f.rsplit(":", 1)[0] for f in said["FILES"]} - {"docker-compose.yml", "kiwi/ca/kiwiCA.crt"}), name)
            self.assertEqual(sorted(u for a in apps.values() for u in a[2]), sorted(said["UNITS"]), name)

    def test_every_preset_renders_a_bundle_kiwi_stack_takes(self):
        for name, data in MACHINES.items():
            out = self.render(name, data)
            self.assertTrue(os.path.isfile(os.path.join(out, "stack.sh")), name)
            self.assertTrue(os.path.isfile(os.path.join(out, "quadlets", "kiwi-stack.target")), name)
            self.assertTrue(os.path.isfile(os.path.join(out, "docker-compose.yml")), name)
            with open(os.path.join(out, "stack.sh")) as f:
                sh = f.read()
            for var in ("KS_STACK_DIR=", "KS_STACK_MODULES=(", "KS_STACK_QUADLETS=(", "KS_STACK_IMAGES=(",
                        "KS_SEED_ID='", "KS_STACK=1"):
                self.assertIn(var, sh, name)
            self.assertEqual(subprocess.run(["bash", "-n", os.path.join(out, "stack.sh")]).returncode, 0, name)
            if shutil.which("shellcheck"):
                r = subprocess.run(["shellcheck", "-S", "warning", "-s", "bash", os.path.join(out, "stack.sh")],
                                   capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stdout)
            for dp, _dn, fns in os.walk(os.path.join(out, "quadlets")):
                for fn in fns:
                    with open(os.path.join(dp, fn)) as f:
                        self.assertTrue(f.readline().startswith("# kiwi-server stack"), "%s/%s: no marker" % (name, fn))

    def test_a_hub_on_a_master_uses_its_own_relay(self):
        out = self.render("hub1", MACHINES["hub1"])
        with open(os.path.join(out, "docker-compose.yml")) as f:
            compose = f.read()
        self.assertIn("HUB_RELAYS=wss://relay.hub1.home", compose)
        self.assertIn("HUB_ACCOUNT_MOUNTS=tradingpost", compose)
        self.assertNotIn("HUB_REQUIRE_ACCOUNT", compose, "not said: the distribution's own policy stands")
        self.assertIn("HUB_SPACE_RELAYS=outpost=wss://relay.hub1.home", compose)
        self.assertIn("HUB_PUBLIC_RELAYS=wss://nos.lol", compose)
        self.assertIn("HUB_PUBLIC_MOUNTS=uplink", compose)
        self.assertIn("HUB_RELAYS_LOCKED=true", compose)
        self.assertIn("HUB_REQUIRE_HUB=true", compose)
        with open(os.path.join(out, "km-nginx", "nginx.conf")) as f:
            nginx = f.read()
        self.assertIn("server_name relay.hub1.home;", nginx)
        self.assertIn("server_name hub.hub1.home;", nginx)
        with open(os.path.join(out, "km-nostr-relay", "strfry.conf")) as f:
            strfry = f.read()
        self.assertIn('name = "Golden relay"', strfry)
        self.assertIn("maxEventSize = 262144", strfry)
        # keep_days 0 is "no limit": strfry reads 0 as "nothing older than now", and refused a note dated
        # five seconds back, so a phone's slow clock or a sealed message dated back on purpose never got in
        self.assertIn("rejectEventsOlderThanSeconds = 3153600000", strfry)
        import copy
        kept = copy.deepcopy(MACHINES["hub1"])
        kept["master"]["nostr-relay"] = dict(kept["master"].get("nostr-relay") or {}, keep_days=30)
        with open(os.path.join(self.render("hub1-kept", kept), "km-nostr-relay", "strfry.conf")) as f:
            self.assertIn("rejectEventsOlderThanSeconds = 2592000\n", f.read())
        # a hub with nothing to name as its relay, and public mounts without public relays, are refused
        master = MACHINES["hub1"]["master"]
        norelay = {k: v for k, v in master.items() if k != "nostr-relay"}
        norelay["modules"] = [m for m in master["modules"] if m != "nostr-relay"]
        self.assertNotEqual(cli.main(["render", self.write("hub1-norelay", dict(MACHINES["hub1"], master=norelay)),
                                      "-o", os.path.join(self.tmp, "norelay.bundle")]), 0)
        # and so is a space's relays line without the space's id
        odd = dict(MACHINES["hub1"], master=dict(master, hub={"space_relays": ["wss://relay.hub1.home"]}))
        self.assertNotEqual(cli.main(["render", self.write("hub1-oddspace", odd), "-o", os.path.join(self.tmp, "oddspace.bundle")]), 0)

    def test_a_machines_own_names_lead_to_where_its_proxy_answers(self):
        """The research of 13 Dec 2026, seen on crumble: a master's own names led to 127.0.0.1 in its /etc/hosts, where
        nothing answers (its proxy lives in the WireGuard server's network and publishes 443 for public names only);
        at the WireGuard server's address they answered. Its own name stays at 127.0.0.1 (SSH, the machine itself)."""
        master = dict(MACHINES["hub1"], vpn_ip="10.8.0.1",
                      dns_records=[["10.8.0.1", "hub1.home"], ["10.8.0.1", "relay.hub1.home"], ["10.8.0.25", "sh3.home"]])
        _m, b = self.stack_of(master)
        hosts = {n: ip for ip, n in b.hosts}
        wg = next(l for l in b.files["docker-compose.yml"][0].split("km-vpn-server:", 1)[1].splitlines() if "ipv4_address" in l)
        self.assertEqual(hosts["relay.hub1.home"], wg.split(":", 1)[1].strip())
        self.assertEqual((hosts["hub1.home"], hosts["sh3.home"]), ("127.0.0.1", "10.8.0.25"))
        node = json.loads(json.dumps(SH3))
        node["vpn_ip"] = "10.8.0.25"
        _m, b = self.stack_of(node)
        self.assertEqual({n: ip for ip, n in b.hosts}["cloud.sh3.home"], "127.0.0.1")       # its proxy on the host: as before
        node["node"]["reverse-proxy"]["listen"] = "192.168.2.40"
        _m, b = self.stack_of(node)
        hosts = {n: ip for ip, n in b.hosts}
        self.assertEqual((hosts["cloud.sh3.home"], hosts["sh3.home"]), ("192.168.2.40", "127.0.0.1"))   # at that one only

    def test_the_machines_own_name_leads_to_its_status_page(self):
        node = json.loads(json.dumps(SH3))
        node["node"].pop("cloud", None)                 # a machine with no site of its own: only its page
        node["node"]["modules"] = ["vpn-client", "reverse-proxy"]
        node["vpn_ip"] = "10.8.0.31"
        out = self.render("sh3-own", node)
        with open(os.path.join(out, "kn-nginx", "nginx.conf")) as f:
            self.assertNotIn("return 302", f.read())                 # no status page in the network: nothing there
        node["node"]["reverse-proxy"] = dict(node["node"].get("reverse-proxy") or {},
                                             machine_page="https://status.papaya.home/?machine=sh3")
        out = self.render("sh3-own-page", node)
        with open(os.path.join(out, "kn-nginx", "nginx.conf")) as f:
            nginx = f.read()
        block = nginx.split("server_name sh3.home;", 1)[1].split("}", 2)
        self.assertIn("return 302 https://status.papaya.home/?machine=sh3;", block[0] + block[1])
        self.assertNotIn("/.well-known/kiwi", nginx)                  # no registry named: none
        with open(os.path.join(out, "docker-compose.yml")) as f:          # the page answers at the mesh address too
            ports = next(l for l in f.read().splitlines() if "FIREWALL_VPN_INPUT_PORTS=" in l)
        self.assertIn("443", ports.split("=", 1)[1].split(","))
        # the registry: at the machine's name and at its address on the LAN, for an app that scans
        node["node"]["reverse-proxy"]["machine_registry"] = "https://status.papaya.home/api/registry?machine=sh3"
        out = self.render("sh3-own-registry", node)
        with open(os.path.join(out, "kn-nginx", "nginx.conf")) as f:
            nginx = f.read()
        self.assertEqual(nginx.count("location = /.well-known/kiwi {\n            return 302 https://status.papaya.home/api/registry?machine=sh3;"), 2)
        default = nginx.split("server_name _;", 2)[2].split("\n    }", 1)[0]          # the TLS default server
        self.assertIn("return 444;", default)
        self.assertIn("/.well-known/kiwi", default)

    def test_a_hub_on_a_node_keeps_its_data_at_home(self):
        """The master routes; the hub and its relay can live on a node like any service with data."""
        from kiwimodules import modules as modmod, profiles
        node = json.loads(json.dumps(SH3))
        node["node"].pop("preset", None)
        node["node"].pop("cloud", None)
        node["node"]["modules"] = ["vpn-client", "reverse-proxy", "nostr-relay", "hub"]
        node["node"]["nostr-relay"] = {"relay_name": "Home relay"}
        out = self.render("sh3-hub", node)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            compose = f.read()
        self.assertIn("HUB_RELAYS=wss://relay.sh3.home", compose)
        self.assertIn("kn-nostr-relay", compose)
        with open(os.path.join(out, "kn-nginx", "nginx.conf")) as f:
            nginx = f.read()
        self.assertIn("server_name relay.sh3.home;", nginx)
        self.assertIn("server_name hub.sh3.home;", nginx)
        # public names: handed on by the master, the certificate and the data stay on the node
        node["node"]["reverse-proxy"] = dict(TLS, public=True, via="10.8.0.1")
        node["node"]["hub"] = {"hub_domain": "hub.example.org"}
        node["node"]["nostr-relay"] = {"relay_name": "Home relay", "relay_domain": "relay.example.org"}
        node["vpn_ip"] = "10.8.0.25"
        mm = machine.load(self.write("sh3-hub-public", node))
        profile = profiles.discover()[mm.role]
        ms = modmod.discover()
        resolver.resolve_settings(profile, mm, ms)
        spec = resolver.stack_spec(mm, profile, mm.dns_records, master_ip=mm.master_ip, ca_cert=mm.ca_cert, lan_addresses=mm.lan_addresses)
        names, _ports = modmod.Renderer(ms).exposure(spec)
        self.assertEqual(sorted(names), ["hub.example.org", "relay.example.org"])

    def public_hub(self, **proxy):
        master = dict(MACHINES["hub1"]["master"], **{"reverse-proxy": dict(TLS, public=True, **proxy)})
        master["hub"] = dict(master["hub"], hub_domain="hub.example.org")
        master["nostr-relay"] = dict(master["nostr-relay"], relay_domain="relay.example.org")
        return dict(MACHINES["hub1"], master=master)

    def test_the_proxy_is_asked_before_its_files_are_written(self):
        """module.yaml `preflight`: kiwi-stack asks nginx about its new config in a throwaway
        container before the stack is written (KS_STACK_CHECKS). With public names its own start
        script answers, after the stand-in certificates it also makes at a real start."""
        out = self.render("sh3-ask", json.loads(json.dumps(SH3)))
        with open(os.path.join(out, "stack.sh")) as f:
            self.assertIn("KS_STACK_CHECKS=('kn-nginx|nginx -t')", f.read())
        out = self.render("hub-ask", self.public_hub())
        with open(os.path.join(out, "stack.sh")) as f:
            self.assertIn("KS_STACK_CHECKS=('km-nginx|/bin/sh /etc/nginx/start.sh')", f.read())
        with open(os.path.join(out, "km-nginx", "start.sh")) as f:
            start = f.read()
        self.assertLess(start.index('stand_in "$name"'), start.index('[ -z "${KIWI_CHECK:-}" ] || exec nginx -t'))
        self.assertLess(start.index("exec nginx -t"), start.index("exec nginx -g"))
        # the accounts: Kanidm's own config test, the program itself (its image has no shell)
        self.assertIn(("kn-accounts", "exec /sbin/kanidmd configtest -c /config/server.toml"),
                      [(a["service"].replace("{{ container_prefix }}", "kn"), a["run"]) for a in modules.discover().get("accounts").preflight])
        # what a module may write there
        self.assertEqual(modules.load_preflight("modules/x", [{"service": "a", "run": "b -t"}]), [{"service": "a", "run": "b -t"}])
        for bad, word in (([{"service": "a"}], "run is required"), ([{"service": "a", "run": "b", "when": "x"}], "unknown key(s): when"),
                          (["a|b"], "each entry is a mapping")):
            with self.assertRaises(KiwiError) as cm:
                modules.load_preflight("modules/x", bad)
            self.assertIn(word, str(cm.exception))

    def test_the_images_a_parts_scripts_run_are_the_stacks(self):
        """The research of 13 Dec 2026: restic, certbot, rclone and Kanidm's tools were pulled at first use, so a night's
        backup needed a registry, and a tight disk's prune took them again. They are the stack's images now: pulled at
        the apply, kept by the prune. Only where the script is there: certbot with public names."""
        ms = modules.discover()
        default = lambda part, key: next(x.default for x in ms.get(part).settings if x.key == key)     # noqa: E731
        node = {k: v for k, v in SH3["node"].items() if k in ("vpn_ip", "vpn-client", "reverse-proxy", "pub_iface")}
        node.update(modules=["vpn-client", "reverse-proxy", "vault", "backup"], backup={"server": "https://backup.lychee.home"})
        _m, b = self.stack_of(dict(SH3, node=node, vpn_ip="10.8.0.25"))
        self.assertIn(default("backup", "image"), b.images)
        self.assertNotIn(default("reverse-proxy", "acme_image"), b.images)       # no public name: no certbot
        _m, b = self.stack_of(self.public_hub())
        self.assertIn(default("reverse-proxy", "acme_image"), b.images)
        self.assertNotIn("", b.images)

    def test_a_flood_cuts_nginx_logs_to_their_last_lines(self):
        """The research of 13 Dec 2026: nginx's log files were emptied once a day only, and a master in RAM keeps them in
        memory. Hourly, a file past logs_cap_mb keeps its last 20,000 lines, in place (nginx appends on)."""
        out = self.render("hub2", self.public_hub())
        with open(os.path.join(out, "kiwi", "nginx-logs-size.sh")) as f:
            script = f.read()
        named = subprocess.run(["grep", "-rl", "nginx-logs-size.timer", out], capture_output=True, text=True).stdout
        self.assertTrue(named.strip())                                    # its hourly timer comes with the stack
        logdir = os.path.join(self.tmp, "nginx-log")
        os.makedirs(logdir)
        with open(os.path.join(logdir, "access.log"), "w") as f:
            f.write("".join("line %d\n" % i for i in range(30000)))
        with open(os.path.join(logdir, "error.log"), "w") as f:
            f.write("small\n")
        inode = os.stat(os.path.join(logdir, "access.log")).st_ino
        script = re.sub(r"^cd .*$", "cd %s || exit 0" % logdir, script, flags=re.M).replace("cap=$((50 *", "cap=$((0 *")
        subprocess.run(["sh", "-c", script], check=True)
        with open(os.path.join(logdir, "access.log")) as f:
            lines = f.read().splitlines()
        self.assertEqual((len(lines), lines[-1]), (20000, "line 29999"))
        self.assertEqual(os.stat(os.path.join(logdir, "access.log")).st_ino, inode)      # the same file: nginx appends on
        self.assertFalse(os.path.exists(os.path.join(logdir, "access.log.cut")))
        self.assertIn("cap=$((50 * 1024 * 1024))", open(os.path.join(out, "kiwi", "nginx-logs-size.sh")).read())

    def test_a_public_hub_opens_only_its_own_sites(self):
        out = self.render("hub2", self.public_hub())
        with open(os.path.join(out, "km-nginx", "nginx.conf")) as f:
            nginx = f.read()
        blocks = {b.split("server_name ", 1)[1].split(";", 1)[0]: b for b in nginx.split("    server {") if "server_name " in b}
        for name in ("hub.example.org", "relay.example.org"):
            self.assertIn("/etc/nginx/acme/%s/fullchain.pem" % name, blocks[name])
            self.assertNotIn("deny all", blocks[name])
        self.assertIn("location /.well-known/acme-challenge/", nginx)
        mesh_only = [n for n in blocks if n.endswith(".home")]
        self.assertTrue(any(n.startswith("pihole.") for n in mesh_only), mesh_only)
        for name in mesh_only:
            self.assertIn("allow 10.8.0.0/16;", blocks[name], name)
            self.assertIn("deny all;", blocks[name], name)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            compose = yaml.safe_load(f)["services"]
        self.assertIn("443:443/tcp", compose["km-vpn-server"]["ports"])
        self.assertIn("80:80/tcp", compose["km-vpn-server"]["ports"])
        self.assertEqual(compose["km-nginx"]["command"], "/bin/sh /etc/nginx/start.sh")
        with open(os.path.join(out, "km-vpn-server", "start.sh")) as f:
            self.assertIn("--sport 443 ! -d 10.8.0.0/16 -j MARK", f.read())
        with open(os.path.join(out, "kiwi", "acme.sh")) as f:
            acme = f.read()
        self.assertRegex(acme, r"for name in (hub|relay)\.example\.org (hub|relay)\.example\.org; do")
        self.assertNotIn("--staging", acme)
        self.assertIn("acme-staging", acme)                  # a test certificate does not survive leaving the test service
        self.assertIn("--register-unsafely-without-email", acme)
        self.assertIn('${account:+--account "$account"}', acme)   # certbot refuses to choose among several
        self.assertTrue(os.path.isfile(os.path.join(out, "host-units", "km-acme.timer")))
        with open(os.path.join(out, "stack.sh")) as f:
            self.assertRegex(f.read(), r"KS_STACK_PORTS=\([^)]*443/tcp")
        # a name without a certificate is asked for again soon, three times, not a day later
        work = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, work, True)
        os.makedirs(os.path.join(work, "bin"))
        os.makedirs(os.path.join(work, "nginx", "acme"))
        stub = os.path.join(work, "bin", "rt")
        with open(stub, "w") as f:          # the container runtime: nginx answers, certbot does as $CERTBOT says
            f.write('#!/bin/bash\n[ "$1" = run ] || exit 0\n[ "$CERTBOT" = ok ] || exit 1\n'
                    'for n in hub relay; do mkdir -p %s/nginx/letsencrypt/live/$n.example.org; '
                    'echo cert > %s/nginx/letsencrypt/live/$n.example.org/fullchain.pem; '
                    'echo key > %s/nginx/letsencrypt/live/$n.example.org/privkey.pem; done\n' % (work, work, work))
        with open(os.path.join(work, "bin", "systemd-run"), "w") as f:
            f.write('#!/bin/bash\necho "$@" >> %s/asked\n' % work)
        for x in ("rt", "systemd-run"):
            os.chmod(os.path.join(work, "bin", x), 0o755)
        script = os.path.join(work, "acme.sh")
        with open(script, "w") as f:
            f.write(re.sub(r"(?m)^rt=.*$", "rt=" + stub, re.sub(r"(?m)^dir=.*$", "dir=%s/nginx" % work, acme)))
        env = dict(os.environ, PATH=os.path.join(work, "bin") + os.pathsep + os.environ["PATH"])
        for _ in range(5):
            r = subprocess.run(["bash", script], env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(work, "asked")) as f:
            asked = f.read().splitlines()
        self.assertEqual(asked, ["--quiet --on-active=10min systemctl start km-acme.service"] * 3)
        self.assertNotIn("asking again", r.stdout)                               # the fourth and fifth: the daily run goes on
        r = subprocess.run(["bash", script], env=dict(env, CERTBOT="ok"), capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(os.path.exists(os.path.join(work, "nginx", "acme", ".tries")))      # it has them: the count starts anew
        self.assertTrue(os.path.isfile(os.path.join(work, "nginx", "acme", "hub.example.org", "fullchain.pem")))
        if shutil.which("shellcheck"):
            r = subprocess.run(["shellcheck", "-S", "warning", os.path.join(out, "kiwi", "acme.sh"),
                                os.path.join(out, "km-nginx", "start.sh")], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout)

    def test_a_private_hub_publishes_nothing(self):
        out = self.render("hub3", MACHINES["hub1"])
        with open(os.path.join(out, "km-nginx", "nginx.conf")) as f:
            nginx = f.read()
        self.assertNotIn("deny all", nginx)
        self.assertNotIn("acme", nginx)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            compose = yaml.safe_load(f)["services"]
        self.assertFalse([p for p in compose["km-vpn-server"]["ports"] if p.split("/")[0].endswith((":80", ":443"))])
        self.assertFalse(os.path.exists(os.path.join(out, "kiwi", "acme.sh")))

    def test_staging_certificates_get_no_hsts(self):
        out = self.render("hub4", self.public_hub(acme_staging=True, acme_email="a@example.org"))
        with open(os.path.join(out, "km-nginx", "nginx.conf")) as f:
            nginx = f.read()
        block = next(b for b in nginx.split("    server {") if "server_name hub.example.org;" in b)
        self.assertNotIn("Strict-Transport-Security", block)
        with open(os.path.join(out, "kiwi", "acme.sh")) as f:
            acme = f.read()
        self.assertIn("--staging", acme)
        self.assertNotIn("grep -qs 'acme-staging'", acme)
        self.assertIn("--email a@example.org", acme)

    def test_public_needs_a_master_and_a_public_name(self):
        nameless = dict(MACHINES["hub1"], master=dict(MACHINES["hub1"]["master"], **{"reverse-proxy": dict(TLS, public=True)}))
        self.assertNotEqual(cli.main(["render", self.write("nameless", nameless), "-o", os.path.join(self.tmp, "nl.bundle")]), 0)
        node = {"name": "n2", "domain": "home", "role": "node", "seed": "secrets/seed", "master_ip": "10.8.0.1",
                "node": {"preset": "minimal", "vpn_ip": "10.8.0.31", "reverse-proxy": dict(TLS, public=True)}}
        self.assertNotEqual(cli.main(["render", self.write("n2", node), "-o", os.path.join(self.tmp, "n2.bundle")]), 0)

    def relay_files(self, name, **relay):
        master = dict(MACHINES["hub1"]["master"])
        master["nostr-relay"] = dict(master["nostr-relay"], **relay)
        out = self.render(name, dict(MACHINES["hub1"], master=master))
        with open(os.path.join(out, "km-nostr-relay", "strfry.conf")) as f:
            conf = f.read()
        return out, conf

    def test_the_relay_knows_linked_networks_named_by_one_range(self):
        """allow and deny take one range as text too: it was read letter by letter, or stopped the rendering."""
        master = dict(MACHINES["hub1"]["master"])
        for fed in ({"allow": "10.41.0.0/16", "deny": "10.42.0.0/16"}, {"allow": ["10.41.0.0/16"], "names": {"x.home": {"deny": "10.42.0.0/16"}}}):
            master["reverse-proxy"] = dict(TLS, federation=fed)
            out = self.render("one-range", dict(MACHINES["hub1"], master=master))
            with open(os.path.join(out, "km-nostr-relay", "write-policy.py")) as f:
                self.assertIn('for net in ["10.41.0.0/16", "10.42.0.0/16"]]', f.read())
            shutil.rmtree(out)

    def ask_policy(self, out, requests, prefix="km"):
        """The rendered write policy, run the way strfry runs it."""
        with tempfile.TemporaryDirectory() as d:
            scan = os.path.join(d, "strfry")
            with open(scan, "w") as f:
                f.write("#!/bin/sh\nexit 0\n")
            os.chmod(scan, 0o755)
            r = subprocess.run([sys.executable, os.path.join(out, prefix + "-nostr-relay", "write-policy.py")],
                               input="\n".join(requests) + "\n", capture_output=True, text=True, timeout=30, env=dict(os.environ, PATH=d))
        self.assertEqual(r.returncode, 0, r.stderr)
        return [json.loads(line) for line in r.stdout.splitlines()]

    @staticmethod
    def post(pubkey, source, content="hello", kind="new", source_type="IP4", authed=None, event_kind=1, tags=(),
             event_id="e" * 64, created_at=100):
        request = {"type": kind, "sourceType": source_type, "sourceInfo": source, "receivedAt": 1,
                   "event": {"id": event_id, "pubkey": pubkey, "kind": event_kind, "tags": list(tags), "content": content,
                             "created_at": created_at}}
        if authed:
            request["authed"] = authed
        return json.dumps(request)

    OUTSIDE, MESH_ADDRESS = "203.0.113.9", "10.8.3.5"
    ADMIN, PERSON, OTHER, BOARD = "a" * 64, "b" * 64, "c" * 64, "d" * 64
    WORKED = "00" + "f" * 62       # 8 bits of proof of work

    def signup(self, key=None, event_id=None, source=None):
        return self.post(key or self.PERSON, source or self.OUTSIDE, content="sealed", event_kind=30790, tags=[["v", "2"]],
                         event_id=event_id or self.WORKED)

    def admin_list(self, name, *keys, key=None, created_at=200):
        return self.post(key or self.ADMIN, self.OUTSIDE, event_kind=30000, created_at=created_at,
                         tags=[["d", name]] + [["p", k] for k in keys])

    def verdicts(self, answers):
        return [a["action"] for a in answers]

    def test_review_warnings(self):
        apps = {"btcpay": dict(data_dir="./pay", pay_hostname="pay.example.org"), "ai": dict(allow=["10.8.0.0/16"], model="test/model", models_dir="./models"),
                "downloader": dict(download_dir="./dl"), "portainer": dict(listen="192.168.1.1"),
                "tor": dict(listen="192.168.1.1", socks_bind="9091", countries="uk", socks_policy_accept="10.0.0.0/8,127.0.0.1"),
                "backup-server": dict(through_vpn=True, offsite_url="https://dav.example.org", offsite_user="me",
                                      offsite_password="offsite-word", keep_daily=-1),
                "nostr-relay": dict(write_pubkeys=["A" * 64], keep_days=-1, max_filter_limit=0, notes_per_hour=-1),
                "reverse-proxy": dict(TLS, public=True, via=["10.8.0.1"]), "control": {}}
        m, b = self.stack_of(dict(SH3, node=dict(apps, modules=["vpn-client"] + list(apps))))
        for key in ("btcpay.data_dir", "ai.models_dir", "downloader.download_dir", "portainer.listen", "tor.listen", "tor.countries",
                    "tor.socks_policy_accept", "9091/tcp", "ai.studio_key", "/dev/shm", "backup-server.through_vpn",
                    "keep_daily", "write_pubkeys", "keep_days", "max_filter_limit", "notes_per_hour"):
            with self.subTest(key=key):
                self.assertIn(key, " ".join(m.warnings))
        self.assertNotIn("offsite-word", " ".join(m.warnings))
        self.assertIn("SOCKSPort 9091", b.files["kn-tor/etc/torrc"][0])

    def test_review_shared_ports(self):
        for on in (True, False):
            cfg = {"vpn-client": {}, "downloader": dict(download_dir="/data", jdownloader=on, jd_extra_env={"WEB_LISTENING_PORT": "5810"}),
                   "dns": dict(network_mode="vpn-client", web_port=5800)}
            m, _ = self.stack_of(dict(SH3, node=dict(cfg, modules=list(cfg))))
            self.assertEqual(any("5800/tcp" in w and "downloader" in w for w in m.warnings), on)

    def test_review_relay(self):
        proxy = dict(TLS, federation={"names": {"relay.sh3.home": {"allow": ["10.8.255.1"]}}})
        apps = {"nostr-relay": {"write_pubkeys": [self.ADMIN]}, "reverse-proxy": proxy}
        out = self.render("linked", dict(SH3, node=dict(apps, modules=["vpn-client"] + list(apps))))
        answers = self.ask_policy(out, [self.admin_list("banned", self.PERSON), self.post(self.PERSON, self.MESH_ADDRESS),
                                        self.post(self.OTHER, self.MESH_ADDRESS, authed=self.PERSON),
                                        self.post(self.OTHER, "10.8.255.1"), self.post(self.OTHER, self.MESH_ADDRESS)], prefix="kn")
        self.assertEqual(self.verdicts(answers), ["accept", "reject", "reject", "reject", "accept"])

    def test_review_failed_scan(self):
        out, _ = self.relay_files("bad-scan")
        scan = os.path.join(self.tmp, "strfry")
        with open(scan, "w") as f:
            f.write("#!/bin/sh\necho 'store unreadable' >&2\nexit 2\n")
        os.chmod(scan, 0o755)
        r = subprocess.run([sys.executable, os.path.join(out, "km-nostr-relay", "write-policy.py")],
                           input=self.post(self.PERSON, self.MESH_ADDRESS), capture_output=True, text=True, env=dict(PATH=self.tmp))
        self.assertEqual((r.returncode, r.stdout), (1, ""))
        self.assertIn("store unreadable", r.stderr)

    def test_the_relay_takes_posts_from_both_vpn_ranges(self):
        node = self._mesh_node("posts")
        node["node"]["modules"].extend(["reverse-proxy", "nostr-relay"])
        node["node"]["reverse-proxy"] = dict(TLS)
        out = self.render("posts", node)
        answers = self.ask_policy(out, [self.post(self.PERSON, addr) for addr in ("10.8.5.4", "10.9.5.4", "10.10.5.4", self.OUTSIDE)], prefix="kn")
        self.assertEqual(self.verdicts(answers), ["accept", "accept", "reject", "reject"])

    def test_the_relay_takes_posts_from_the_mesh_and_admins(self):
        out, conf = self.relay_files("hub5", write_pubkeys=[self.ADMIN])
        self.assertIn('plugin = "/app/kiwi-write-policy.py"', conf)
        self.assertIn('realIpHeader = "x-real-ip"', conf)     # nginx overwrites this one; a client can pre-fill the other
        answers = self.ask_policy(out, [
            self.post(self.PERSON, self.MESH_ADDRESS),        # the mesh
            self.post(self.ADMIN, self.OUTSIDE),              # an admin, from anywhere
            self.post(self.PERSON, self.OUTSIDE),             # a stranger
            # a stranger hiding an admin's key in the content: only a parser tells them apart
            self.post(self.PERSON, self.OUTSIDE, content='"pubkey":"%s"' % self.ADMIN),
            self.post(self.PERSON, "wss://other.example", source_type="Stream"),
            "this is not json",
            '{"type":"new"}'])
        self.assertEqual(self.verdicts(answers), ["accept", "accept", "reject", "reject", "reject", "reject", "reject"])
        self.assertIn("auth-required:", answers[2]["msg"])
        self.assertEqual(answers[2]["id"], "e" * 64)

    def test_a_connection_can_prove_its_key(self):
        _out, conf = self.relay_files("hub7", relay_domain="relay.example.org")
        self.assertIn('serviceUrl = "wss://relay.example.org"', conf)
        self.assertRegex(conf, r"auth \{\s+enabled = true")

    def test_a_registered_member_writes_what_others_signed(self):
        out, _conf = self.relay_files("hub8", members="registered", register_pow=8)
        answers = self.ask_policy(out, [
            self.signup(event_id="f" * 64),                                                  # no work done
            self.signup(),
            self.post(self.BOARD, self.OUTSIDE, authed=self.PERSON, event_kind=30700),       # a board's own key
            self.post(self.BOARD, self.OUTSIDE, event_kind=30700),                           # the same, not signed in
            self.post(self.BOARD, self.OUTSIDE, authed=self.OTHER, event_kind=30700),        # signed in, no account
            self.post(self.BOARD, self.OUTSIDE, event_kind=1059, tags=[["p", self.PERSON]]), # sealed note to a member
            self.post(self.BOARD, self.OUTSIDE, event_kind=1059, tags=[["p", self.OTHER]])])  # and to nobody here
        self.assertEqual(self.verdicts(answers), ["reject", "accept", "accept", "reject", "reject", "accept", "reject"])
        self.assertIn("pow:", answers[0]["msg"])
        self.assertIn("auth-required:", answers[3]["msg"])
        self.assertIn("restricted:", answers[4]["msg"])

    def test_a_stranger_cannot_fill_the_relay_with_sealed_notes(self):
        """The security scan of 20 Dec 2026: gift wraps to a member need no sign-in, and nothing counted them."""
        out, _conf = self.relay_files("hub8b", members="registered", register_pow=8, notes_per_hour=3)

        def note(source=self.OUTSIDE, content="x", **kw):
            return self.post(self.BOARD, source, event_kind=1059, tags=[["p", self.PERSON]], content=content, **kw)
        answers = self.verdicts(self.ask_policy(out, [self.signup()] + [note()] * 5 + [
            note("203.0.113.10"), note("203.0.113.10", content="x" * 200000), note("203.0.113.10"),       # another address; too much at once
            note(authed=self.PERSON), note(self.MESH_ADDRESS)]))                                          # a member, the VPN: not counted
        self.assertEqual(answers, ["accept"] + ["accept"] * 3 + ["reject"] * 2 + ["accept", "reject", "accept", "accept", "accept"])
        # many addresses: the member's own limit, and over Tor (one address for all) only that
        many = self.verdicts(self.ask_policy(out, [self.signup()] + [note("198.51.100.%d" % i) for i in range(40)]))
        self.assertEqual(many.count("accept"), 1 + 30)
        tor = self.verdicts(self.ask_policy(out, [self.signup()] + [note("127.0.0.1")] * 40))
        self.assertEqual(tor.count("accept"), 1 + 30)
        out, _conf = self.relay_files("hub8c", members="registered", register_pow=8, notes_per_hour=0)
        self.assertEqual(self.verdicts(self.ask_policy(out, [self.signup()] + [note()] * 400)).count("accept"), 401)

    def test_an_approved_relay_reads_only_until_an_admin_says_so(self):
        out, _conf = self.relay_files("hub9", members="approved", register_pow=8, write_pubkeys=[self.ADMIN])
        answers = self.ask_policy(out, [
            self.signup(),                                                                   # still stored: it asks to join
            self.post(self.PERSON, self.OUTSIDE, authed=self.PERSON),
            self.admin_list("members", self.PERSON, key=self.OTHER),                         # not an admin: refused and ignored
            self.post(self.PERSON, self.OUTSIDE, authed=self.PERSON),
            self.admin_list("members", self.PERSON),
            self.post(self.PERSON, self.OUTSIDE, authed=self.PERSON),
            self.admin_list("members", self.OTHER, created_at=150),                          # older than the one that counts
            self.post(self.PERSON, self.OUTSIDE, authed=self.PERSON),
            self.admin_list("members", self.OTHER, created_at=300),
            self.post(self.PERSON, self.OUTSIDE, authed=self.PERSON)])
        self.assertEqual(self.verdicts(answers),
                         ["accept", "reject", "reject", "reject", "accept", "accept", "accept", "accept", "accept", "reject"])
        self.assertIn("restricted:", answers[1]["msg"])

    def test_a_ban_beats_membership(self):
        out, _conf = self.relay_files("hub10", members="registered", register_pow=8, write_pubkeys=[self.ADMIN])
        answers = self.ask_policy(out, [
            self.signup(),
            self.admin_list("banned", self.PERSON),
            self.post(self.BOARD, self.OUTSIDE, authed=self.PERSON, event_kind=30700),
            self.post(self.BOARD, self.OUTSIDE, event_kind=1059, tags=[["p", self.PERSON]]),
            self.signup(),
            self.post(self.ADMIN, self.OUTSIDE, authed=self.ADMIN)])
        self.assertEqual(self.verdicts(answers), ["accept", "accept", "reject", "reject", "reject", "accept"])
        self.assertIn("banned", answers[2]["msg"])

    def test_a_retired_account_is_no_member(self):
        out, _conf = self.relay_files("hub11", members="registered", register_pow=8)
        retired = self.post(self.PERSON, self.OUTSIDE, content="", event_kind=30790, created_at=500, authed=self.PERSON,
                            tags=[["v", "2"], ["retired", "1"]])
        answers = self.ask_policy(out, [self.signup(), retired, self.post(self.PERSON, self.OUTSIDE, authed=self.PERSON)])
        self.assertEqual(self.verdicts(answers), ["accept", "accept", "reject"])

    def test_new_accounts_are_limited_per_address(self):
        out, _conf = self.relay_files("hub12", members="registered", register_pow=8, register_per_hour=2)
        answers = self.ask_policy(out, [self.signup(key=k * 64) for k in "123"] + [self.signup(key="4" * 64, source="203.0.113.77")])
        self.assertEqual(self.verdicts(answers), ["accept", "accept", "reject", "accept"])
        self.assertIn("rate-limited:", answers[2]["msg"])

    def test_the_hub_is_told_the_work_a_sign_up_costs(self):
        out, _conf = self.relay_files("hub13", register_pow=17)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            self.assertIn("HUB_REGISTER_POW=17", f.read())

    def test_a_hub_reads_unsigned_notes_unless_it_is_told_not_to(self):
        for on in (False, True):
            hub = dict(MACHINES["hub1"]["master"].get("hub") or {}, **({"require_signed": True} if on else {}))
            m = dict(MACHINES["hub1"], master=dict(MACHINES["hub1"]["master"], hub=hub))
            env = yaml.safe_load(read(self.render("signed-%s" % on, m), "docker-compose.yml"))["services"]["km-hub"]["environment"]
            self.assertEqual([e for e in env if "SIGNED" in e], ["HUB_REQUIRE_SIGNED=true"] if on else [])

    def test_too_much_work_is_refused(self):
        master = dict(MACHINES["hub1"]["master"])
        master["nostr-relay"] = dict(master["nostr-relay"], register_pow=64)
        self.assertNotEqual(cli.main(["render", self.write("badpow", dict(MACHINES["hub1"], master=master)),
                                      "-o", os.path.join(self.tmp, "bp.bundle")]), 0)

    def test_open_writes_is_asked_for_by_name(self):
        out, conf = self.relay_files("hub6", open_writes=True)
        self.assertIn('plugin = ""', conf)
        self.assertRegex(conf, r"auth \{\s+enabled = false")
        self.assertFalse(os.path.exists(os.path.join(out, "km-nostr-relay", "write-policy.py")))
        with open(os.path.join(out, "docker-compose.yml")) as f:
            self.assertNotIn("kiwi-write-policy", f.read())

    def test_a_key_in_the_wrong_form_is_refused(self):
        master = dict(MACHINES["hub1"]["master"])
        master["nostr-relay"] = dict(master["nostr-relay"], write_pubkeys=["npub1abc"])
        self.assertNotEqual(cli.main(["render", self.write("badkey", dict(MACHINES["hub1"], master=master)),
                                      "-o", os.path.join(self.tmp, "bk.bundle")]), 0)

    def hub_with(self, name, **hub):
        master = dict(MACHINES["hub1"]["master"])
        master["hub"] = dict(master["hub"], **hub)
        return dict(MACHINES["hub1"], master=master)

    def cloud_with(self, name, **cloud):
        node = dict(SH3["node"])
        node["cloud"] = dict(node["cloud"], **cloud)
        return dict(SH3, node=node)

    def turn_hub(self, hub=None, **turn):
        """hub1 with the turn module, its settings `turn`, and the hub's own settings changed by `hub`."""
        master = dict(MACHINES["hub1"]["master"])
        master["modules"] = master["modules"] + ["turn"]
        if turn:
            master["turn"] = turn
        if hub:
            master["hub"] = dict(master["hub"], **hub)
        return dict(MACHINES["hub1"], master=master)

    def test_a_turn_server_relays_the_hubs_calls_from_the_hosts_own_address(self):
        out = self.render("turn1", self.turn_hub())
        with open(os.path.join(out, "docker-compose.yml")) as f:
            services = yaml.safe_load(f)["services"]
        self.assertEqual(services["km-turn"]["network_mode"], "host", "the host's address and ports, past the mesh's double hop")
        self.assertTrue(services["km-turn"]["image"].startswith("docker.io/coturn/coturn:"))
        conf = read(out, "km-turn/turnserver.conf")
        # no login of its own: the hub signs one for each call, with a secret nobody else on the machine may read
        self.assertIn("\nuse-auth-secret\n", conf)
        secret = re.search(r"^static-auth-secret=(\S+)$", conf, re.M).group(1)
        self.assertEqual(len(secret), 32, "generated from the seed")
        self.assertNotRegex(conf, r"(?m)^(user|lt-cred-mech)\b(?!-)")
        self.assertEqual(services["km-turn"]["user"], "0:0")      # root reads the file, nobody serves
        self.assertIn("\nproc-user=nobody\nproc-group=nogroup\n", conf)
        self.assertIn("\nuser-quota=12\ntotal-quota=40\n", conf)
        self.assertIn("realm=vpn.example.org", conf, "the WireGuard server's public endpoint names it")
        self.assertIn("listening-port=3478", conf)
        self.assertIn("min-port=49160", conf)
        self.assertIn("max-port=49200", conf)
        self.assertNotIn("external-ip", conf)
        # a session gets what a call needs, no more (3 Mbit/s each way); all of them: no limit unless one is set
        self.assertIn("max-bps=375000\n", conf)
        self.assertNotIn("bps-capacity", conf)
        # never a way into the machine's own networks: the private ranges, the mesh, and the stack's own network
        for r in ("10.0.0.0-10.255.255.255", "127.0.0.0-127.255.255.255", "172.16.0.0-172.31.255.255",
                  "192.168.0.0-192.168.255.255", "100.64.0.0-100.127.255.255", "172.64.0.0-172.64.0.255"):
            self.assertIn("denied-peer-ip=%s\n" % r, conf)
        self.assertEqual(oct(os.stat(os.path.join(out, "km-turn", "turnserver.conf")).st_mode & 0o777), "0o600")
        stack = read(out, "stack.sh")
        for port in ("3478/udp", "3478/tcp", "49160-49200/udp"):
            self.assertIn("'%s'" % port, stack)
        # the hub on the same host names it to its pages, the secret kept out of the unit
        env = services["km-hub"]["environment"]
        self.assertIn("HUB_ICE=stun:vpn.example.org:3478 turn:vpn.example.org:3478?transport=udp turn:vpn.example.org:3478?transport=tcp", env)
        self.assertIn("HUB_ICE_SECRET=" + secret, env)
        self.assertIn("HUB_ICE_TTL=43200", env)
        self.assertFalse([e for e in env if e.startswith(("HUB_ICE_USERNAME", "HUB_ICE_CREDENTIAL"))])
        self.assertNotIn(secret, read(out, "quadlets/km-hub.container"))
        self.assertIn("HUB_ICE_SECRET=" + secret, read(out, "kiwi/env/km-hub.env"))
        # a name of its own, behind a router, other ports
        out = self.render("turn2", self.turn_hub(turn_domain="turn.example.org", external_ip="203.0.113.7", port=3479,
                                                 relay_ports="50000-50100", secret="a-shared-secret-of-ours", session_kbps=2000, total_mbps=50,
                                                 user_quota=6, total_quota=90, hub={"ice_hours": 3}))
        conf = read(out, "km-turn/turnserver.conf")
        self.assertIn("external-ip=203.0.113.7", conf)
        self.assertIn("realm=turn.example.org", conf)
        self.assertIn("max-bps=250000\n", conf)
        self.assertIn("bps-capacity=6250000\n", conf)
        self.assertIn("listening-port=3479", conf)
        self.assertIn("min-port=50000", conf)
        self.assertIn("\nstatic-auth-secret=a-shared-secret-of-ours\n", conf)
        self.assertIn("\nuser-quota=6\ntotal-quota=90\n", conf)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            env = yaml.safe_load(f)["services"]["km-hub"]["environment"]
        self.assertIn("HUB_ICE=stun:turn.example.org:3479 turn:turn.example.org:3479?transport=udp turn:turn.example.org:3479?transport=tcp", env)
        self.assertIn("HUB_ICE_SECRET=a-shared-secret-of-ours", env)
        self.assertIn("HUB_ICE_TTL=10800", env)

    def test_a_turn_server_takes_a_port_range_it_can_use(self):
        for turn in ({"relay_ports": "100-200"}, {"relay_ports": "50000-49000"}, {"relay_ports": "40000-50000"},
                     {"port": 49170}, {"relay_ports": "49160"}, {"external_ip": "turn.example.org"}):
            name = "turnbad-%d" % len(os.listdir(self.tmp))
            self.assertNotEqual(cli.main(["render", self.write(name, self.turn_hub(**turn)), "-o", os.path.join(self.tmp, name + ".bundle")]),
                                0, turn)

    def test_a_turn_server_runs_on_a_master_only(self):
        node = dict(MACHINES["min"], node=dict(MACHINES["min"]["node"], modules=["vpn-client", "reverse-proxy", "turn"]))
        self.assertNotEqual(cli.main(["render", self.write("turnnode", node), "-o", os.path.join(self.tmp, "turnnode.bundle")]), 0)

    def test_a_hub_names_servers_for_calls_elsewhere_or_none(self):
        master = dict(MACHINES["hub1"]["master"], hub=dict(MACHINES["hub1"]["master"]["hub"], ice=["turn:turn.example.org:3478?transport=udp"],
                                                            ice_username="hub1", ice_credential="a-turn-login-for-hub1"))
        out = self.render("ice1", dict(MACHINES["hub1"], master=master))
        with open(os.path.join(out, "docker-compose.yml")) as f:
            env = yaml.safe_load(f)["services"]["km-hub"]["environment"]
        self.assertIn("HUB_ICE=turn:turn.example.org:3478?transport=udp", env)
        self.assertIn("HUB_ICE_USERNAME=hub1", env)
        self.assertNotIn("a-turn-login-for-hub1", read(out, "quadlets/km-hub.container"))
        self.assertFalse([e for e in env if e.startswith("HUB_ICE_SECRET")])
        # a server elsewhere that takes logins which expire (the master's, for a hub on a node: kiwi-server names it)
        shared = dict(MACHINES["hub1"], master=dict(master, hub=dict(MACHINES["hub1"]["master"]["hub"], ice=["turn:turn.example.org:3478"],
                                                                     ice_secret="a-shared-secret-of-ours")))
        out = self.render("ice4", shared)
        env = yaml.safe_load(read(out, "docker-compose.yml"))["services"]["km-hub"]["environment"]
        self.assertIn("HUB_ICE_SECRET=a-shared-secret-of-ours", env)
        self.assertNotIn("a-shared-secret-of-ours", read(out, "quadlets/km-hub.container"))
        # nothing named and no turn module: nothing passed, the distribution's public STUN stands
        out = self.render("ice2", MACHINES["hub1"])
        with open(os.path.join(out, "docker-compose.yml")) as f:
            env = yaml.safe_load(f)["services"]["km-hub"]["environment"]
        self.assertFalse([e for e in env if e.startswith("HUB_ICE")])
        # what is no STUN or TURN address is refused
        # (nor two kinds of login at once, a secret the hub's container would leave out, or a login for more than a day)
        for hub in ({"ice": ["https://turn.example.org"]}, {"ice_secret": "a-shared-secret-of-ours"},
                    {"ice_credential": "", "ice_secret": 'a"secret'}, {"ice_hours": 0}, {"ice_hours": 25}):
            bad = dict(MACHINES["hub1"], master=dict(master, hub=dict(master["hub"], **hub)))
            self.assertNotEqual(cli.main(["render", self.write("ice3", bad), "-o", os.path.join(self.tmp, "ice3.bundle")]), 0, hub)

    def test_the_hub_forwards_the_calendar_to_the_mesh_only(self):
        out = self.render("cal1", self.hub_with("cal1", caldav="https://cloud.sh3.home"))
        self.assertIn("HUB_CALDAV=https://cloud.sh3.home", read(out, "docker-compose.yml"))
        conf = read(out, "km-nginx/nginx.conf")
        block = conf[conf.index("location ^~ /remote.php/dav/"):]
        self.assertRegex(block[:400], r"allow 10\.\d+\.0\.0/16; deny all;")
        self.assertIn("proxy_pass $backend;", block)
        out = self.render("cal2", self.hub_with("cal2"))
        self.assertNotIn("HUB_CALDAV", read(out, "docker-compose.yml"))
        self.assertNotIn("/remote.php/dav/", read(out, "km-nginx/nginx.conf"))

    def test_a_calendar_server_with_a_path_is_refused(self):
        for bad in ("https://cloud.sh3.home/nextcloud", "cloud.sh3.home", "https://a b"):
            self.assertNotEqual(cli.main(["render", self.write("cal3", self.hub_with("cal3", caldav=bad)),
                                          "-o", os.path.join(self.tmp, "c3.bundle")]), 0, bad)

    def test_nextcloud_answers_browsers_only_on_the_listed_origins(self):
        out = self.render("cors1", self.cloud_with("cors1", cors_origins=["https://derlocke-ng.github.io", "https://hub.example.org:8443"]))
        conf = read(out, "kn-nginx/nginx.conf")
        self.assertIn('"https://derlocke-ng.github.io" $http_origin;', conf)
        self.assertIn('"https://hub.example.org:8443" $http_origin;', conf)
        block = conf[conf.index("location ^~ /remote.php/dav/"):]
        self.assertIn("return 204;", block)
        self.assertIn("always;", block[:200])
        self.assertIn('add_header X-Frame-Options "SAMEORIGIN" always;', block)      # add_header here drops the server's
        self.assertIn("proxy_set_header Host $host;", block)
        # only a browser's preflight: a DAV client's OPTIONS has to reach Nextcloud
        self.assertIn('"~^OPTIONS:.+" 1;', conf)
        self.assertNotIn("$request_method = OPTIONS", conf)
        self.assertNotIn("/remote.php/dav/ {", read(self.render("cors2", SH3), "kn-nginx/nginx.conf"))

    def test_nextcloud_reads_the_address_nginx_saw(self):
        out = self.render("addr1", SH3)
        self.assertIn("'forwarded_for_headers' => ['HTTP_X_REAL_IP']", read(out, "nextcloud-aio-nextcloud/kiwi.config.php"))
        self.assertIn("/var/www/html/config/kiwi.config.php:ro", read(out, "docker-compose.yml"))
        self.assertIn("proxy_set_header X-Real-IP $remote_addr;", read(out, "kn-nginx/nginx.conf"))

    def test_the_log_has_no_query(self):
        """A link that logs somebody in (a password's reset, a share) was in the proxy's log, which more people read than may use it."""
        conf = read(self.render("query1", SH3), "kn-nginx/nginx.conf")
        form = conf[conf.index("log_format main"):].split(";")[0]
        for whole in ('"$request"', "$request_uri", "$http_referer", "$args"):
            self.assertNotIn(whole, form)
        self.assertIn('"$kiwi_request"', form)
        # nor in the container's log when such a request fails: the accounts' sites write that into the file only
        for app in ("accounts", "accounts-public"):
            self.assertTrue(modules.discover().get(app).nginx["private_errors"])

    def test_the_log_has_no_enrolment_code(self):
        """A desktop's enrolment code is part of the path on the control page: it was in the proxy's log, which more people
        read than may use it. The log's map, as nginx reads it: its regexes in order, the first that fits."""
        conf = read(self.render("query2", SH3), "kn-nginx/nginx.conf")
        block = conf[conf.index("map $request $kiwi_request {"):].split("}", 1)[0]
        rules = [(re.compile(a.replace("(?<", "(?P<")), b) for a, b in re.findall(r'^\s*"~(.*)" "(.*)";$', block, re.M)]

        def logged(line):
            for rx, said in rules:
                m = rx.search(line)
                if m:
                    return re.sub(r"\$(\w+)", lambda v: m.group(v.group(1)), said)
            return line
        code = "K7QW2M9XRT4V8BNC3HJ6PLD5F"
        for asked in ("GET /api/client/join/%s HTTP/1.1", "GET /api/desktops/enrol/%s HTTP/2.0", "GET /api/client/join/%s?x=1 HTTP/1.1",
                      "GET /api/client/join/%s"):
            self.assertNotIn(code, logged(asked % code), asked)
        self.assertEqual(logged("GET /api/client/join/%s HTTP/1.1" % code), "GET /api/client/join/... HTTP/1.1")
        self.assertEqual(logged("GET /reset?token=%s HTTP/1.1" % code), "GET /reset?... HTTP/1.1")
        self.assertEqual(logged("GET /api/client/code/0123abcd HTTP/1.1"), "GET /api/client/code/0123abcd HTTP/1.1")

    def test_a_cors_origin_must_be_only_an_origin(self):
        for bad in ("https://x.example/path", "http://x.example", 'https://x.example" $http_origin; #'):
            self.assertNotEqual(cli.main(["render", self.write("cors3", self.cloud_with("cors3", cors_origins=[bad])),
                                          "-o", os.path.join(self.tmp, "c.bundle")]), 0, bad)

    def apps_node(self, name, **settings):
        node = {k: v for k, v in SH3["node"].items() if k in ("vpn_ip", "vpn-client", "reverse-proxy", "pub_iface")}
        node["modules"] = ["vpn-client", "reverse-proxy", "opencloud", "immich", "paperless"]
        node.update(settings)
        return self.render(name, dict(SH3, node=node))

    def test_the_three_apps_render_as_units_with_their_secrets_kept_out(self):
        out = self.apps_node("apps1")
        conf = read(out, "kn-nginx/nginx.conf")
        for name in ("opencloud", "immich", "paperless"):
            self.assertIn("server_name %s.sh3.home;" % name, conf)
        compose = read(out, "docker-compose.yml")
        self.assertIn("OC_URL=https://opencloud.sh3.home", compose)
        self.assertIn("IMMICH_MACHINE_LEARNING_URL=http://kn-immich-ml:3003", compose)
        self.assertIn("PAPERLESS_URL=https://paperless.sh3.home", compose)
        self.assertIn("proxy_set_header X-Forwarded-For $remote_addr;", conf)
        self.assertNotIn("$proxy_add_x_forwarded_for", conf)
        # an entrypoint of one word becomes the unit's; the script is mounted, with its own line
        unit = read(out, "quadlets/kn-opencloud.container")
        self.assertIn("PodmanArgs=--entrypoint=/bin/sh", unit)
        self.assertIn("Exec=/kiwi-start.sh", unit)
        self.assertIn("exec opencloud server", read(out, "kn-opencloud/start.sh"))
        # generated secrets go to the root-only env file, not the unit anyone can read
        for name in ("kn-opencloud", "kn-immich", "kn-immich-db", "kn-paperless", "kn-paperless-db"):
            self.assertIn("EnvironmentFile=", read(out, "quadlets/%s.container" % name), name)
        for line in unit.splitlines():
            self.assertFalse(line.startswith("Environment=") and "IDM_ADMIN_PASSWORD" in line, line)

    def test_the_folders_of_a_stack_user_with_another_id(self):
        for app in ("git", "opencloud"):
            with self.assertRaisesRegex(KiwiError, "above zero"):
                self.stack_of(dict(SH3, node={"modules": ["vpn-client", "reverse-proxy", app], "reverse-proxy": TLS, app: {"user_id": 0}}))
        for uid in (None, 1000, 1001):
            settings = {"user_id": uid} if uid else {}
            out = self.backup_node("owner%s" % uid, modules=("git", "opencloud"), git=settings, opencloud=dict(settings, insecure=False))
            services = yaml.safe_load(read(out, "docker-compose.yml"))["services"]
            self.assertEqual(services["kn-opencloud"]["user"], "1001:1001" if uid == 1001 else "1000:1000")
            git = services["kn-git"]
            if uid:
                self.assertEqual(git["user"], "%d:%d" % (uid, uid))
                self.assertEqual(git["command"], ["/kiwi-start.sh"])
                self.assertNotIn("as-owner", read(out, "kn-git/start.sh"))
            else:
                self.assertEqual(git["command"], ["/kiwi-start.sh", "as-owner"])
            self.assertIn("User=" + git["user"] + "\n", read(out, "quadlets/kn-git.container"))
            self.assertIn("SSL_CERT_DIR=/etc/ssl/certs:/kiwi-ca", services["kn-opencloud"]["environment"])
            self.assertIn("/home/user/docker/kiwi/ca:/kiwi-ca:ro,z", services["kn-opencloud"]["volumes"])

    def test_what_the_upload_limit_and_published_ports_reach(self):
        for limit, size in (("50G", 50 * 1024**3), ("1536m", 1536 * 1024**2), ("512M", 1024**3), ("0", 1024**3)):
            _, b = self.stack_of(self.folders_data(upload_limit=limit, clamav=True))
            for name, pair in (("apache", "APACHE_MAX_SIZE=%d" % size), ("nextcloud", "PHP_UPLOAD_LIMIT=" + limit), ("clamav", "MAX_SIZE=" + limit)):
                self.assertIn(pair, b.compose["services"]["nextcloud-aio-" + name]["environment"])
        ms = modules.discover()
        self.assertEqual(next(x for x in ms.get("cloud").settings if x.key == "upload_limit").default, "50G")
        for app, key, words in (("cloud", "upload_limit", "1 GiB per request"), ("cloud", "talk_port", "do not forward"),
                                ("cloud", "nextcloud_mount", "SELinux"), ("immich", "external_dirs", "mounted"),
                                ("git", "ssh_port", "VPN name"), ("sftp", "listen", "VPN forwarding")):
            setting = next(x for x in ms.get(app).settings if x.key == key)
            self.assertIn(words, setting.help)
            self.assertLessEqual(len(setting.help), 140)

    def test_a_failed_first_start_or_certificate_copy_stops_the_app(self):
        login = {"accounts_client": "vault", "accounts_secret": "app-secret", "accounts_issuer": "https://id.home/vault"}
        out = self.backup_node("init", modules=("opencloud", "vault"), vault=login)
        script = read(out, "kn-opencloud/start.sh").replace("exec opencloud server", "echo started")
        def start():
            return subprocess.run(["sh", "-c", 'opencloud() { return 1; }\n' + script], capture_output=True, text=True,
                                  env=dict(os.environ, OC_CONFIG_DIR=self.tmp))
        r = start()
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("started", r.stdout)
        with open(os.path.join(self.tmp, "opencloud.yaml"), "w") as f:
            f.write("already here\n")
        self.assertIn("started", start().stdout)
        script = read(out, "kn-vault-kiwi/kiwi-start.sh").replace("/tmp/kiwi-ca-bundle.pem", self.tmp + "/bundle").replace("exec /start.sh", "echo started")
        r = subprocess.run(["sh", "-c", "cat() { return 1; }\n" + script], capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("started", r.stdout)

    def test_a_database_brought_to_a_machine_outlives_the_images_first_start(self):
        """The database image deletes the data folder at its first start on a machine, unless its mark lies in the dump volume:
        after a switchover, a move or a restore on a new machine Nextcloud ran on an empty database (kiwi2, 18 Dec 2026)."""
        out = self.render("sh3", SH3)
        box = tempfile.mkdtemp(dir=self.tmp)
        data, dump = os.path.join(box, "data"), os.path.join(box, "dump")
        image = os.path.join(box, "start.sh")           # the image's rule, in its own words
        with open(image, "w") as f:
            f.write('#!/bin/sh\nif ! [ -f "%s/export.failed" ] && ! [ -f "%s/initial-cleanup-done" ]; then\n'
                    '    rm -rf "%s/"*; touch "%s/initial-cleanup-done"\nfi\n' % (dump, dump, data, dump))
        script = os.path.join(box, "kiwi-start.sh")
        with open(script, "w") as f:
            f.write(read(out, "nextcloud-aio-database/kiwi-start.sh").replace("/var/lib/postgresql/data", data)
                    .replace("=/mnt/data", "=" + dump).replace("exec /start.sh", "exec sh " + image))

        def start(here=(), dumps=()):
            for d, names in ((data, here), (dump, dumps)):
                shutil.rmtree(d, ignore_errors=True)
                os.makedirs(d)
                for n in names:
                    with open(os.path.join(d, n), "w") as f:
                        f.write("17\n")
            r = subprocess.run(["sh", script], capture_output=True, text=True)
            return r, sorted(os.listdir(data)), sorted(os.listdir(dump))
        r, kept, marks = start(here=["PG_VERSION", "base"])                    # brought here: no mark, no dump
        self.assertEqual((r.returncode, kept, marks), (0, ["PG_VERSION", "base"], ["initial-cleanup-done"]), r.stderr)
        self.assertIn("it stays", r.stdout)
        self.assertEqual(start()[1:], ([], ["initial-cleanup-done"]))          # a new installation: as the image does it
        self.assertEqual(start(here=["leftover"])[1], [])                      # no database in the folder: the image's business
        r, kept, marks = start(here=["PG_VERSION", "base"], dumps=["database-dump.sql"])       # its own dump: it imports that
        self.assertEqual((kept, marks), ([], ["database-dump.sql", "initial-cleanup-done"]))
        r, kept, marks = start(here=["PG_VERSION", "base"], dumps=["initial-cleanup-done"])     # every later start
        self.assertEqual((kept, r.stdout), (["PG_VERSION", "base"], ""))

    def test_a_new_nextcloud_has_time_to_install_itself(self):
        """Its check counted from the first second: "unhealthy" after 90, while it still installed itself or rebuilt its
        database after an update (a machine without its data, 19 Dec 2026)."""
        out = self.render("sh3", SH3)
        services = yaml.safe_load(read(out, "docker-compose.yml"))["services"]
        self.assertEqual(services["nextcloud-aio-nextcloud"]["healthcheck"]["start_period"], "900s")
        self.assertEqual(services["nextcloud-aio-redis"]["healthcheck"]["start_period"], "0s")     # these are up in seconds

    def test_a_new_nextcloud_can_write_its_config_folder(self):
        """kiwi.config.php is mounted into Nextcloud's config folder: in a new volume the container engine makes the folder,
        as root, and every first installation failed (0.11.0 to 0.181.0). The image's start script reads kiwi-before.sh."""
        out = self.render("sh3", SH3)
        compose = yaml.safe_load(read(out, "docker-compose.yml"))["services"]["nextcloud-aio-nextcloud"]
        self.assertIn("BASH_ENV=/kiwi-before.sh", compose["environment"])
        self.assertTrue(any(v.endswith("/nextcloud-aio-nextcloud/kiwi-before.sh:/kiwi-before.sh:ro,z") for v in compose["volumes"]))
        box = tempfile.mkdtemp(dir=self.tmp)
        html, data, fake = (os.path.join(box, x) for x in ("html", "data", "bin"))
        for d in (os.path.join(html, "config"), data, fake):
            os.makedirs(d)
        script = os.path.join(box, "before.sh")
        with open(script, "w") as f:
            f.write(read(out, "nextcloud-aio-nextcloud/kiwi-before.sh").replace("/var/www/html", html))
        for name, body in (("id", "echo ${FAKE_ID:-0}"), ("stat", "echo ${FAKE_OWNER:-0}"), ("chown", 'echo "$*" >> "$FAKE_LOG"')):
            with open(os.path.join(fake, name), "w") as f:
                f.write("#!/bin/sh\n%s\n" % body)
            os.chmod(os.path.join(fake, name), 0o755)
        log = os.path.join(box, "log")

        def start(installed=False, **env):
            for path in (os.path.join(html, "version.php"), os.path.join(data, "install.failed")):
                with open(path, "w") as f:
                    f.write("x")
            with open(os.path.join(html, "config", "config.php"), "w") as f:
                f.write("<?php" if installed else "")
            if os.path.exists(log):
                os.remove(log)
            # (no input, as a container has none: with a socket there bash takes itself for a remote shell and skips BASH_ENV)
            r = subprocess.run(["bash", "-c", "echo started"], stdin=subprocess.DEVNULL, capture_output=True, text=True, env=dict(
                {"PATH": fake + ":" + os.environ["PATH"], "BASH_ENV": script, "FAKE_LOG": log, "NEXTCLOUD_DATA_DIR": data}, **env))
            self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "started\n", ""))
            return os.path.exists(log), os.path.exists(os.path.join(data, "install.failed")), os.path.exists(os.path.join(html, "version.php"))
        self.assertEqual(start(), (True, False, False))                     # new, or failed so before: it starts over
        self.assertEqual(start(installed=True), (True, True, True))         # a Nextcloud with data: the owner, nothing else
        self.assertEqual(start(FAKE_OWNER="33"), (False, True, True))       # its folder is its own: nothing to do
        self.assertEqual(start(FAKE_ID="33"), (False, True, True))          # read again by its own scripts, not as root

    def test_every_container_says_whether_it_is_well(self):
        """Backlog 11: a container without a health check is "running" while its service is dead, and neither verify nor an
        update that goes back can tell. What has none is on this list, with why."""
        without = {"portainer": "no shell in its image", "dns-up": "no shell in its image"}
        found = set()
        for d in sorted(os.listdir(os.path.join(ROOT, "modules"))):
            path = os.path.join(ROOT, "modules", d, "docker-compose.yml.j2")
            if not os.path.isfile(path):
                continue
            with open(path, encoding="utf-8") as f:
                text = f.read()
            for m in re.finditer(r"(?m)^  (\{\{[^\n]*?|[a-z][^\n:]*):\n(.*?)(?=^  (?:\{\{|[a-z])[^\n]*:\n|\Z)", text, re.S):
                if "    image:" in m.group(2) and "healthcheck" not in m.group(2):
                    found.add(re.sub(r"\{\{.*?\}\}-?", "", m.group(1)).strip())
        self.assertEqual(found, set(without))

    def test_what_helper_containers_print_stays_out_of_the_journal(self):
        """podman keeps a container's output in the journal: passwords, reset links and client secrets were in there."""
        for path in ("accounts/accounts.sh.j2", "backup-server/offsite.sh.j2"):
            with open(os.path.join(ROOT, "modules", path), encoding="utf-8") as f:
                runs = [x for x in f.read().splitlines() if re.search(r'rt"? run ', x)]
            self.assertTrue(runs, path)
            for x in runs:
                self.assertIn("--log-driver none", x)

    def test_paperless_can_take_a_login_form(self):
        conf = read(self.apps_node("apps4"), "kn-nginx/nginx.conf")
        site = conf[conf.index("server_name paperless.sh3.home;"):]
        self.assertIn('add_header Referrer-Policy "same-origin" always;', site[:900])
        other = conf[conf.index("server_name immich.sh3.home;"):]
        self.assertIn('add_header Referrer-Policy "no-referrer" always;', other[:900])

    def test_the_big_data_can_live_on_another_disk(self):
        out = self.apps_node("apps2", opencloud={"data_dir": "/mnt/data/oc"}, immich={"library_dir": "/mnt/data/im"},
                             paperless={"store_dir": "/mnt/data/pl", "consume_dir": "/mnt/scans"})
        compose = read(out, "docker-compose.yml")
        for path in ("/mnt/data/oc:/var/lib/opencloud", "/mnt/data/im:/data", "/mnt/data/pl/media:/usr/src/paperless/media",
                     "/mnt/scans:/usr/src/paperless/consume"):
            self.assertIn(path, compose)

    def folders_data(self, **cloud):
        return dict(SH3, node=dict(SH3["node"], cloud=dict(SH3["node"]["cloud"], **cloud)))

    def folders_refusal(self, **cloud):
        """What the renderer says about these settings; they must not render."""
        out, err = os.path.join(self.tmp, "refused.bundle"), io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["render", self.write("refused", self.folders_data(**cloud)), "-o", out]), 1)
        return err.getvalue()

    def test_nextcloud_shows_folders_other_apps_can_use(self):
        out = self.render("folders1", self.folders_data(shared_folders={"Photos": "/mnt/data/shared/Photos"},
                                                        read_only_folders={"Archive": "/mnt/data/pl/archive"}))
        compose = read(out, "docker-compose.yml")
        self.assertIn("/mnt/data/shared/Photos:/mnt/data/shared/Photos:rw,z", compose)
        self.assertIn("/mnt/data/pl/archive:/mnt/data/pl/archive:ro,z", compose)
        script = read(out, "kiwi/cloud-folders.sh")
        self.assertIn("folder Photos /mnt/data/shared/Photos false", script)
        self.assertIn("folder Archive /mnt/data/pl/archive true", script)
        self.assertIn("find /mnt/data/shared/Photos ", script)
        self.assertNotIn("find /mnt/data/pl/archive", script)   # what another app owns stays its own
        self.assertIn('files:scan --path="admin/files/Archive"', script)
        self.assertNotIn('files:scan --path="admin/files/Photos"', script)
        self.assertIn("kiwi/cloud-folders.sh", read(out, "host-units/kn-cloud-folders.service"))
        for path in ("/mnt/data/shared/Photos", "/mnt/data/pl/archive"):
            self.assertIn(path, read(out, "stack.sh"))      # made before a container mounts them

    def test_folders_and_talk_wait_for_php_and_fail_when_they_cannot_start(self):
        out = self.render("waiting", self.folders_data(talk=True, shared_folders={"Docs": "/mnt/docs"}))
        stub = """
sleep() { :; }
stack() { [[ $disk == yes ]]; }
find() { echo chown; }
podman() {
    case "$*" in
        *status*) echo '{"installed":true,"maintenance":false,"needsDbUpgrade":false}' ;;
        *"nc -z"*) [[ $php == yes ]] ;;
        *) echo "ran occ" >&2; return 1 ;;
    esac
}
"""
        for name in ("folders", "talk"):
            script = read(out, "kiwi/cloud-%s.sh" % name).replace("/usr/local/bin/kiwi-stack", "stack").replace("{1..360}", "1")
            def run(disk, php):
                return subprocess.run(["bash", "-c", stub + script], env=dict(os.environ, disk=disk, php=php), text=True, capture_output=True)
            r = run("yes", "no")
            self.assertEqual(r.returncode, 1)
            self.assertIn("not ready", r.stderr)
            self.assertNotIn("ran occ", r.stderr)
            if name == "talk":
                self.assertEqual(run("yes", "yes").returncode, 1)     # Talk is not there yet
            else:
                r = run("no", "yes")
                self.assertEqual(r.returncode, 1)
                self.assertNotIn("chown", r.stdout)

    def test_talk_drops_the_servers_under_a_name_the_nextcloud_no_longer_has(self):
        """After a change of its name (cloud.nc_hostname, or data taken over from an installation
        under another name) Talk keeps the old signalling, STUN and TURN servers beside the new
        ones, the old ones first (rehearsed 27 Nov 2026). A unit takes them out after every start."""
        data = self.folders_data()
        data["node"]["cloud"] = dict(data["node"].get("cloud") or {}, talk=True, nc_hostname="cloud.new.home")
        out = self.render("talk1", data)
        self.assertIn("kiwi/cloud-talk.sh", read(out, "host-units/kn-cloud-talk.service"))
        script = os.path.join(out, "kiwi", "cloud-talk.sh")
        # a stand-in for the container runtime: occ's answers as Talk gives them, and what is deleted
        bin_dir, log = os.path.join(self.tmp, "talk-bin"), os.path.join(self.tmp, "talk-deleted")
        os.makedirs(bin_dir)
        rt = "podman" if "podman exec" in read(out, "kiwi/cloud-talk.sh") else "docker"
        with open(os.path.join(bin_dir, rt), "w") as f:
            f.write("""#!/bin/bash
shift 6                                   # exec --user 33 nextcloud-aio-nextcloud php /var/www/html/occ
case "$1" in
  status) echo '{"installed":true,"version":"35.0.3.2","maintenance":false,"needsDbUpgrade":false}' ;;
  talk:stun:list) printf '  - cloud.old.kiwi:3478\n  - cloud.new.home:3478\n' ;;
  talk:turn:list) printf '0:\n  schemes: turn\n  server: cloud.old.kiwi:3478\n  secret: s3cret\n  protocols: udp,tcp\n1:\n  schemes: turn\n  server: cloud.new.home:3478\n  secret: s3cret\n  protocols: udp,tcp\n' ;;
  talk:signaling:list) printf 'servers:\n  0:\n    server: https://cloud.old.kiwi/standalone-signaling/\n    verify: true\n  1:\n    server: https://cloud.new.home/standalone-signaling/\n    verify: true\nsecret: s3cret\n' ;;
  talk:*:delete) echo "$*" >> %s ;;
esac
""" % shlex.quote(log))
        os.chmod(os.path.join(bin_dir, rt), 0o755)
        r = subprocess.run(["bash", script], env=dict(os.environ, PATH=bin_dir + ":" + os.environ["PATH"]),
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(log) as f:
            self.assertEqual(f.read().splitlines(), ["talk:stun:delete cloud.old.kiwi:3478",
                                                     "talk:turn:delete turn cloud.old.kiwi:3478 udp,tcp",
                                                     "talk:signaling:delete https://cloud.old.kiwi/standalone-signaling/"])
        self.assertIn("3 server(s)", r.stdout)
        self.assertNotIn("s3cret", r.stdout + r.stderr)
        # without Talk there is no such unit
        out = self.render("talk2", self.folders_data(talk=False))
        self.assertFalse(os.path.exists(os.path.join(out, "host-units", "kn-cloud-talk.service")))
        self.assertFalse(os.path.exists(os.path.join(out, "kiwi", "cloud-talk.sh")))

    def test_a_nextcloud_whose_first_start_found_no_app_store_gets_its_apps_later(self):
        """The first-use walk (15 December 2026): the app store did not answer in the minute of Nextcloud's first start. Its
        image asks once: no calendar, no contacts, no Office, and its push service started anew for good."""
        out = self.render("apps", self.folders_data())
        unit = read(out, "host-units/kn-cloud-apps.service")
        self.assertIn("kiwi/cloud-apps.sh", unit)
        self.assertIn("Restart=on-failure", unit)
        before = read(out, "nextcloud-aio-nextcloud/kiwi-before.sh")
        self.assertIn('[ "$0" = /start.sh ] && [ ! -s /var/www/html/config/config.php ]', before)    # (a new one waits for it)
        script = read(out, "kiwi/cloud-apps.sh")
        rt = "podman" if "podman exec" in script else "docker"
        work = os.path.join(self.tmp, "apps-work")
        os.makedirs(os.path.join(work, "bin"))
        done = re.search(r"(?m)^DONE=(\S+)", script).group(1)
        script = script.replace(done, os.path.join(work, "done"))
        with open(os.path.join(work, "bin", rt), "w") as f:
            f.write("""#!/bin/bash
cd %s
[[ $1 == restart ]] && { echo restart >> did; touch app-notify_push; exit 0; }
case "$*" in
  *healthcheck*) exit 0 ;;
  *curl*) [[ -e store ]] ;;
  *"test -d"*) [[ -e app-${@: -1} ]] ;;
  *" status "*) echo '{"installed":true,"maintenance":false,"needsDbUpgrade":false}' ;;
  *installedat*) cat made ;;
  *app:install*) echo "install ${@: -1}" >> did; touch "app-${@: -1}" ;;
esac
""" % shlex.quote(work))
        with open(os.path.join(work, "bin", "systemctl"), "w") as f:
            f.write("#!/bin/bash\n%s restart\n" % rt)
        for name in (rt, "systemctl"):
            os.chmod(os.path.join(work, "bin", name), 0o755)

        def run(store, made, *there):
            for name in os.listdir(work):
                if name.startswith("app-") or name in ("did", "done", "store"):
                    os.unlink(os.path.join(work, name))
            for name in ["app-" + x for x in there] + (["store"] if store else []):
                open(os.path.join(work, name), "w").close()
            with open(os.path.join(work, "made"), "w") as f:
                f.write("%s.5\n" % made)
            return again()

        def again():
            r = subprocess.run(["bash", "-c", script], env=dict(os.environ, PATH=os.path.join(work, "bin") + ":" + os.environ["PATH"], KIWI_WAIT="0"),
                               capture_output=True, text=True)
            did = read(work, "did").split("\n")[:-1] if os.path.exists(os.path.join(work, "did")) else []
            return r.returncode, did
        now, old = int(time.time()), int(time.time()) - 90 * 86400
        every = ["deck", "tasks", "calendar", "contacts", "notes", "end_to_end_encryption"]
        rc, did = run(True, now)                                        # nothing there: all of them, then its own start's
        self.assertEqual((rc, did), (0, ["install " + a for a in every] + ["restart"]))
        self.assertEqual(again(), (0, did))                             # and nothing a second time
        os.unlink(os.path.join(work, "app-deck"))                       # removed by its admin later: stays so
        self.assertEqual(again(), (0, did))
        self.assertEqual(run(True, old, "notify_push", "calendar"), (0, []))        # an older one, some removed long ago
        self.assertEqual(run(True, now, "notify_push", "calendar")[1], ["install " + a for a in every if a != "calendar"])
        self.assertEqual(run(False, now), (1, []))                      # no store yet: the unit tries again
        self.assertFalse(os.path.exists(os.path.join(work, "done")))

    def test_a_company_nextcloud_keeps_its_records(self):
        """GoBD Rz. 107-111 and 134 (kiwi-server's docs/design/compliance.md, proposal 7): `company`
        turns the audit log on, keeps file versions and deleted files ten years, the activity 90 days,
        rotates the logs at 100 MB and leaves end-to-end encryption out. A setting of its own changes
        one value of that."""
        out = self.render("rec1", self.folders_data(company=True))
        script = read(out, "kiwi/cloud-retention.sh")
        for line in ('system versions_retention_obligation "3650, 3650"', 'system trashbin_retention_obligation "3650, 3650"',
                     "system activity_expire_days 90 integer", "system log_rotate_size 104857600 integer",
                     "occ_set app:enable admin_audit", "occ_set app:disable end_to_end_encryption"):
            self.assertIn(line, script)
        self.assertIn("kiwi/cloud-retention.sh", read(out, "host-units/kn-cloud-retention.service"))
        apps = re.search(r"STARTUP_APPS=(.*)", read(out, "docker-compose.yml")).group(1).split()
        self.assertEqual(apps, ["deck", "twofactor_totp", "tasks", "calendar", "contacts", "notes"])
        # the rest of a list of one's own stays as it is
        out = self.render("rec2", self.folders_data(company=True, versions_keep_days=365, log_rotate_mb=20,
                                                    startup_apps="deck end_to_end_encryption -dashboard"))
        script = read(out, "kiwi/cloud-retention.sh")
        self.assertIn('system versions_retention_obligation "365, 365"', script)
        self.assertIn('system trashbin_retention_obligation "3650, 3650"', script)
        self.assertIn("system log_rotate_size 20971520 integer", script)
        self.assertIn("STARTUP_APPS=deck -dashboard\n", read(out, "docker-compose.yml"))

    def test_a_retention_setting_without_company_changes_only_its_value(self):
        out = self.render("rec3", self.folders_data(audit_log=True, activity_keep_days=14))
        script = read(out, "kiwi/cloud-retention.sh")
        self.assertIn("occ_set app:enable admin_audit", script)
        self.assertIn("system activity_expire_days 14 integer", script)
        for other in ("versions_retention_obligation", "trashbin_retention_obligation", "log_rotate_size", "end_to_end_encryption"):
            self.assertNotIn(other, script)
        self.assertIn("STARTUP_APPS=deck twofactor_totp tasks calendar contacts notes end_to_end_encryption\n",
                      read(out, "docker-compose.yml"))

    def test_without_the_retention_settings_nextcloud_keeps_its_own_values(self):
        out = self.render("rec4", SH3)
        self.assertFalse(os.path.exists(os.path.join(out, "host-units", "kn-cloud-retention.service")))
        self.assertFalse(os.path.exists(os.path.join(out, "kiwi", "cloud-retention.sh")))
        self.assertIn("STARTUP_APPS=deck twofactor_totp tasks calendar contacts notes end_to_end_encryption\n",
                      read(out, "docker-compose.yml"))

    def test_a_retention_below_zero_is_refused(self):
        for key in ("versions_keep_days", "trash_keep_days", "activity_keep_days", "log_rotate_mb"):
            self.assertIn("0 or more", self.folders_refusal(**{key: -1}), key)

    def test_the_retention_script_sets_each_value_once(self):
        """Run against a stand-in for the container runtime, occ and flock, with Nextcloud's values as
        files and its app data as a folder: a new Nextcloud as AIO's start script leaves it, then the
        same again (nothing is written), then end-to-end encryption on again with a key, and with no
        answer about keys (the app stays)."""
        out = self.render("rec5", self.folders_data(company=True))
        script = os.path.join(out, "kiwi", "cloud-retention.sh")
        rt = "podman" if "podman exec" in read(out, "kiwi/cloud-retention.sh") else "docker"
        state, bin_dir = os.path.join(self.tmp, "nc-state"), os.path.join(self.tmp, "nc-bin")
        appdata = os.path.join(state, "ncdata", "appdata_oc1a2b3c")
        for d in ("system", "app", os.path.join(appdata, "end_to_end_encryption", "public-keys")):
            os.makedirs(os.path.join(state, d))
        os.makedirs(bin_dir)

        def put(where, key, value):
            with open(os.path.join(state, where, key), "w") as f:
                f.write(value)
        for key, value in (("versions_retention_obligation", "auto, 30"), ("trashbin_retention_obligation", "auto, 30"),
                           ("activity_expire_days", "30"), ("log_rotate_size", "10485760"),
                           ("logfile_audit", "/var/www/html/data/audit.log"), ("instanceid", "oc1a2b3c"),
                           ("datadirectory", os.path.join(state, "ncdata"))):
            put("system", key, value)
        with open(os.path.join(state, "enabled"), "w") as f:
            f.write("files\nend_to_end_encryption\n")
        with open(os.path.join(bin_dir, "flock"), "w") as f:
            f.write(r"""#!/bin/bash
while [[ $1 == -* ]]; do [[ $1 == -w ]] && shift; shift; done
echo "$1" >> "$STATE/locks"; shift
LOCKED=1 exec "$@"
""")
        with open(os.path.join(bin_dir, rt), "w") as f:
            f.write(r"""#!/bin/bash
[[ $1 == exec ]] && shift
[[ $1 == --user ]] && shift 2
shift                                                   # the container
case "$1" in
  nc) exit 0 ;;                                         # PHP answers: the start script is through
  sh) [[ -e $STATE/exec-fails ]] && exit 125; exec "$@" ;;   # the key check, here on the stand-in's folder
  php) shift 2 ;;                                       # php /var/www/html/occ
esac
cmd=$1; shift
args=(); value=; type=
for a in "$@"; do
  case "$a" in --value=*) value=${a#--value=} ;; --type=*) type=${a#--type=} ;; --output=*) ;; *) args+=("$a") ;; esac
done
key=$(IFS=.; echo "${args[*]}")
locked=; [[ -n $LOCKED ]] || locked=" (unlocked)"
case "$cmd" in
  status) echo '{"installed":true,"version":"32.0.2.2","maintenance":false,"needsDbUpgrade":false}' ;;
  app:list)
    en=$(sed 's/.*/"&":"1.0"/' "$STATE/enabled" | paste -sd, -)
    dis='"weather_status":"1.0"'; grep -qx admin_audit "$STATE/enabled" || dis+=',"admin_audit":"1.0"'
    printf '{"enabled":{%s},"disabled":{%s}}\n' "$en" "$dis" ;;
  app:enable) echo "${args[0]}" >> "$STATE/enabled"; echo "app:enable ${args[0]}$locked" >> "$STATE/log" ;;
  app:disable) grep -vx "${args[0]}" "$STATE/enabled" > "$STATE/left"; mv "$STATE/left" "$STATE/enabled"
               echo "app:disable ${args[0]}$locked" >> "$STATE/log" ;;
  config:system:get) [[ -e $STATE/system/$key ]] && cat "$STATE/system/$key" ;;
  config:system:set)
    if [[ $key == log.condition.apps.* ]]; then printf '["%s"]' "$value" > "$STATE/system/log.condition.apps"
    else printf '%s' "$value" > "$STATE/system/$key"; fi
    echo "system $key=$value${type:+ ($type)}$locked" >> "$STATE/log" ;;
  config:app:get) [[ -e $STATE/app/$key ]] && cat "$STATE/app/$key" ;;
  config:app:set) printf '%s' "$value" > "$STATE/app/$key"; echo "app $key=$value$locked" >> "$STATE/log" ;;
esac
""")
        for name in ("flock", rt):
            os.chmod(os.path.join(bin_dir, name), 0o755)
        env = dict(os.environ, PATH=bin_dir + ":" + os.environ["PATH"], STATE=state)

        def run():
            r = subprocess.run(["bash", script], env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)
            if not os.path.exists(os.path.join(state, "log")):
                return [], r.stdout
            with open(os.path.join(state, "log")) as f:
                return f.read().splitlines(), r.stdout

        def e2e_on():
            with open(os.path.join(state, "enabled"), "a") as f:
                f.write("end_to_end_encryption\n")
        log, said = run()
        self.assertEqual(log, ["app:enable admin_audit", "system log.condition.apps.0=admin_audit",
                               "app admin_audit.logfile=/var/www/html/data/audit.log",
                               "system versions_retention_obligation=3650, 3650", "system trashbin_retention_obligation=3650, 3650",
                               "system activity_expire_days=90 (integer)", "system log_rotate_size=104857600 (integer)",
                               "app:disable end_to_end_encryption"], "every write under the lock")
        self.assertIn("end-to-end encryption is off", said)
        with open(os.path.join(state, "locks")) as f:
            self.assertEqual(set(f.read().split()), {"/run/kn-cloud-config.lock"})
        # again: everything is in place, nothing is written
        self.assertEqual(run(), (log, ""))
        # someone keeps a key in end-to-end encryption: the app stays, and the log says why
        e2e_on()
        open(os.path.join(appdata, "end_to_end_encryption", "public-keys", "alex.public.key"), "w").close()
        again, said = run()
        self.assertEqual(again, log)
        self.assertIn("end-to-end encryption stays on: people keep keys", said)
        # no answer about keys: the app stays, whatever went wrong
        os.remove(os.path.join(appdata, "end_to_end_encryption", "public-keys", "alex.public.key"))
        for doubt in ("exec-fails", "system/instanceid", "system/datadirectory", "ncdata/appdata_oc1a2b3c"):
            path = os.path.join(state, doubt)
            if doubt == "exec-fails":
                open(path, "w").close()
            elif os.path.isdir(path):
                os.rename(path, path + ".away")
            else:
                os.rename(path, path + ".away")
            again, said = run()
            self.assertEqual(again, log, doubt)
            self.assertIn("could not be read", said, doubt)
            if doubt == "exec-fails":
                os.remove(path)
            else:
                os.rename(path + ".away", path)
        # all in place again, and still no key: now it goes
        again, said = run()
        self.assertEqual(again, log + ["app:disable end_to_end_encryption"])

    def test_both_cloud_units_take_turns_writing_nextclouds_config(self):
        """occ writes the whole config.php from what it read when it started: two units setting
        values at once would lose one. The sign-in set-up and the retention take the same lock."""
        out = self.render("rec6", self.folders_data(company=True, accounts_client="nextcloud-sh3",
                                                    accounts_issuer="https://id.sh3.home/oauth2/openid/nextcloud-sh3",
                                                    accounts_secret="golden-accounts-secret"))
        for script in ("cloud-accounts.sh", "cloud-retention.sh"):
            self.assertIn("occ_set() { flock -w 600 /run/kn-cloud-config.lock ", read(out, "kiwi/" + script), script)
        self.assertIn("occ_set config:system:set user_oidc soft_auto_provision", read(out, "kiwi/cloud-accounts.sh"))
        # a person is their account's id there: a name can change, or be somebody else's next
        self.assertIn("--mapping-uid=sub --mapping-display-name=name", read(out, "kiwi/cloud-accounts.sh"))
        self.assertIn("occ_set config:system:set allow_local_remote_servers --type=boolean --value=true", read(out, "kiwi/cloud-accounts.sh"))

    def test_the_accounts_settings_wait_for_nextclouds_own_start_script(self):
        """While the image's start script runs, it writes config.php again and again: "occ status" answers long before that is
        over, and a setting made then was lost after a machine's restart (22 Dec 2026)."""
        out = self.render("ncwait", self.folders_data(accounts_client="nextcloud-sh3", accounts_secret="golden-accounts-secret",
                                                      accounts_issuer="https://id.sh3.home/oauth2/openid/nextcloud-sh3"))
        self.assertIn("$CONFIG['allow_local_remote_servers'] = true;", read(out, "nextcloud-aio-nextcloud/kiwi.config.php"))
        self.assertNotIn("allow_local", read(self.render("ncwait0", SH3), "nextcloud-aio-nextcloud/kiwi.config.php"))
        box = os.path.join(out, "box")
        os.makedirs(box)
        for name, text in (("podman", """#!/bin/bash
case "$*" in
*" nc -z 127.0.0.1 9000") n=$(cat {0}/n 2>/dev/null || echo 0); echo $((n + 1)) > {0}/n; echo port >> {0}/log; [ "$n" -ge 2 ] ;;
*" status "*) echo '{{"installed":true,"maintenance":false,"needsDbUpgrade":false}}' ;;
*) echo set >> {0}/log; echo '"user_oidc"' ;;
esac
""".format(box)), ("sleep", "#!/bin/bash\n"), ("flock", "#!/bin/bash\nshift 3; exec \"$@\"\n")):
            with open(os.path.join(box, name), "w") as f:
                f.write(text)
            os.chmod(os.path.join(box, name), 0o755)
        sh = read(out, "kiwi/cloud-accounts.sh").replace("/home/user/docker/kiwi/cloud-accounts.env", os.path.join(out, "kiwi/cloud-accounts.env"))
        r = subprocess.run(["bash", "-c", sh], capture_output=True, text=True, env=dict(os.environ, PATH=box + ":" + os.environ["PATH"]))
        self.assertEqual(r.returncode, 0, r.stderr)
        said = read(box, "log").split()
        self.assertEqual(said[:3], ["port"] * 3)
        self.assertEqual(set(said[3:]), {"set"})
        # PHP never answers, or Nextcloud stays in maintenance: nothing is written, and the unit says so and tries again
        self.assertIn("Restart=on-failure\nRestartSec=300\n", read(out, "host-units/kn-cloud-accounts.service"))
        kept = self.render("ncwait1", self.folders_data(company=True))
        for script in (sh, read(kept, "kiwi/cloud-retention.sh")):
            for was, never in (('[ "$n" -ge 2 ]', "false"), ('"maintenance":false', '"maintenance":true')):
                fake = read(box, "podman")
                with open(os.path.join(box, "podman"), "w") as f:
                    f.write(fake.replace(was, never))
                with open(os.path.join(box, "log"), "w"):
                    pass
                r = subprocess.run(["bash", "-c", script.replace("{1..360}", "{1..3}")], capture_output=True, text=True,
                                   env=dict(os.environ, PATH=box + ":" + os.environ["PATH"]))
                self.assertEqual((r.returncode, "Nextcloud is not up" in r.stderr), (1, True), r.stderr)
                self.assertNotIn("set", read(box, "log").split())
                with open(os.path.join(box, "podman"), "w") as f:
                    f.write(fake)

    def test_without_shared_folders_there_is_no_unit(self):
        out = self.render("folders2", SH3)
        self.assertFalse(os.path.exists(os.path.join(out, "host-units", "kn-cloud-folders.service")))
        self.assertFalse(os.path.exists(os.path.join(out, "kiwi", "cloud-folders.sh")))

    def test_a_shared_folder_must_be_a_plain_name_and_path(self):
        for bad in ({"shared_folders": {"a b": "/mnt/x"}}, {"shared_folders": {"Photos": "mnt/x"}},
                    {"shared_folders": {"Photos": "/mnt/x;reboot"}}, {"read_only_folders": {"$(id)": "/mnt/x"}}):
            self.assertIn("is not a valid", self.folders_refusal(**bad))

    def test_a_name_cannot_be_two_shared_folders(self):
        self.assertIn("read_only_folders too", self.folders_refusal(shared_folders={"A": "/mnt/a"},
                                                                    read_only_folders={"A": "/mnt/b"}))

    def test_the_data_directory_is_not_a_shared_folder(self):
        self.assertIn("must not hold the data directory",
                      self.folders_refusal(nextcloud_datadir="/mnt/nc", shared_folders={"A": "/mnt/nc"}))

    def test_immich_only_reads_a_folder_another_app_holds(self):
        out = self.apps_node("apps5", immich={"external_dirs": ["/mnt/data/shared/Photos"]})
        self.assertIn("/mnt/data/shared/Photos:/mnt/data/shared/Photos:ro,z", read(out, "docker-compose.yml"))
        self.assertIn("/mnt/data/shared/Photos", read(out, "stack.sh"))

    def test_paperless_can_share_an_owner_and_name_its_files(self):
        compose = read(self.apps_node("apps6"), "docker-compose.yml")
        self.assertIn("USERMAP_UID=1000", compose)
        self.assertNotIn("PAPERLESS_FILENAME_FORMAT", compose)
        out = self.apps_node("apps7", paperless={"user_id": 33, "filename_format": "{{created_year}}/{{title}}"})
        compose = read(out, "docker-compose.yml")
        self.assertIn("USERMAP_UID=33", compose)
        self.assertIn("USERMAP_GID=33", compose)
        self.assertIn("PAPERLESS_FILENAME_FORMAT={{created_year}}/{{title}}", compose)
        self.assertIn("{{created_year}}/{{title}}", read(out, "quadlets/kn-paperless.container"))

    def backup_node(self, name, modules=("vault", "paperless"), **settings):
        node = {k: v for k, v in SH3["node"].items() if k in ("vpn_ip", "vpn-client", "reverse-proxy", "pub_iface")}
        node["modules"] = ["vpn-client", "reverse-proxy", *modules, "backup"]
        node["backup"] = {"server": "https://backup.lychee.home"}
        node.update(settings)
        return self.render(name, dict(SH3, node=node))

    def test_restore_at_a_time_picks_the_newest_snapshot_from_then(self):
        script = read(self.backup_node("backup7"), "kiwi/backup.sh")
        func = "AFTER=0\n" + "\n".join(re.search(r"^%s\(\) \{.*?^\}$" % f, script, re.S | re.M).group(0) for f in ("listed", "snapshot_at"))
        listing = json.dumps([      # restic's own order and fields, as `snapshots --json` gives them
            {"time": "2026-11-09T22:05:00.123456789+01:00", "tree": "t", "paths": ["/x"], "hostname": "h",
             "summary": {"backup_start": "2026-11-09T21:05:00Z", "backup_end": "2026-11-09T21:05:01Z"}, "id": "a" * 64, "short_id": "aaaaaaaa"},
            {"time": "2026-11-10T08:44:17.5Z", "tree": "t", "paths": ["/x"], "hostname": "h", "id": "b" * 64, "short_id": "bbbbbbbb"},
            {"time": "2026-11-10T10:06:12+01:00", "tree": "t", "paths": ["/x"], "hostname": "h", "parent": "c" * 64, "id": "c" * 64, "short_id": "cccccccc"}])

        def pick(when):
            prog = "set -uo pipefail\nHOST=h\nREPO_HOST=h\nASK_LIMIT=3m\nrestic() { cat <<'J'\n%s\nJ\n}\n%s\nsnapshot_at vault frozen $(date -d '%s' +%%s%%N)" % (listing, func, when)
            r = subprocess.run(["bash", "-c", prog], capture_output=True, text=True)
            return (r.stdout.split() or [""])[-1], r.returncode       # "NANOSECONDS SHORT-ID"
        self.assertEqual(pick("2026-11-10T09:10:00Z"), ("cccccccc", 0))   # 10:06+01:00 is 09:06Z
        self.assertEqual(pick("2026-11-10T09:00:00Z"), ("bbbbbbbb", 0))
        self.assertEqual(pick("2026-11-10T08:44:17Z"), ("aaaaaaaa", 0))   # not the one half a second later
        self.assertEqual(pick("2026-11-09T21:05:00.123456789Z"), ("aaaaaaaa", 0))   # at the moment itself
        self.assertEqual(pick("2026-11-09T21:05:00Z"), ("", 1))          # nothing that old
        self.assertIn('restore "$5" --target /restore --delete', script)
        self.assertIn('"${tags[@]}"', script)                             # snapshots MODULE...

    def test_a_machine_backs_up_to_each_of_its_servers(self):
        out = self.backup_node("backup6", backup={"servers": ["https://backup.lychee.home", "https://backup.papaya.home"],
                                                  "server": "https://backup.lychee.home"})
        script = read(out, "kiwi/backup.sh")
        self.assertIn("TARGETS=(https://backup.lychee.home https://backup.papaya.home)", script)   # once each
        self.assertIn("AUTO_RESTORE=yes", script)
        self.assertIn('-r "rest:$TARGET/$REPO_HOST/"', script)
        self.assertIn("REPO_HOST=$HOST", script)                     # its own copies, unless a module moved here
        # a module that moved here: the other machine's copies, its way in read from standard input for one run
        self.assertIn("restore_from() { # MACHINE [--at TIME] MODULE...", script)
        self.assertIn('if [[ ${1:-} == --from ]]; then shift; restore_from "$@"; else restore "$@"; fi', script)
        self.assertIn('--env-file "$ENV_FILE"', script)
        self.assertNotIn('--env-file "$DIR/restic.env"', script)
        self.assertIn("backup.lychee.home, https://backup.papaya.home", read(out, "host-units/kn-backup.service"))
        env = read(out, "kiwi/backup/restic.env")
        self.assertTrue(env.startswith("RESTIC_REPOSITORY=rest:https://backup.lychee.home/"), env[:60])
        held = self.backup_node("backup5", backup={"server": "https://backup.lychee.home", "restore": "hold"})
        self.assertIn("AUTO_RESTORE=no", read(held, "kiwi/backup.sh"))
        node = {k: v for k, v in SH3["node"].items() if k in ("vpn_ip", "vpn-client", "reverse-proxy", "pub_iface")}
        node.update(modules=["vpn-client", "reverse-proxy", "vault", "backup"], backup={})
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = cli.main(["render", self.write("backup4", dict(SH3, node=node)), "-o", os.path.join(self.tmp, "b4")])
        self.assertNotEqual(rc, 0)
        self.assertRegex(err.getvalue(), "servers or .*server is required")

    def test_a_server_that_does_not_answer_is_not_nothing_stored(self):
        """The research of 13 Dec 2026: a rebuilt machine whose backup server was away took "no answer" for "nothing
        stored", marked itself restored without restoring anything, and its next backup put its empty state on top."""
        script = read(self.backup_node("rs1", backup={"servers": ["https://a.home", "https://b.home"]}), "kiwi/backup.sh")
        funcs = "\n".join(re.search(r"^%s\(\) \{.*?^\}$" % f, script, re.S | re.M).group(0)
                          for f in ("name", "listed", "snapshot_at", "freshest", "freshest_of", "silent"))
        funcs = "AFTER=0\n" + funcs
        one = '[{"time": "2026-11-10T08:00:00Z", "short_id": "aaaaaaaa"}]'

        def ask(a, b):          # what each server answers: "away", "none" or "some"
            fake = ("restic() { case $TARGET in *a.home*) w=%s ;; *) w=%s ;; esac\n"
                    "  case $w in away) return 1 ;; none) echo '[]' ;; some) echo '%s' ;; esac; }\n" % (a, b, one))
            prog = ("set -uo pipefail\nREPO_HOST=rs1\nASK_LIMIT=3m\nTARGETS=(https://a.home https://b.home)\n"
                    "declare -A BULK=([vault]='') FROZEN=([vault]='/x')\n" + fake + funcs
                    + "\nfreshest_of vault frozen $(date -d 2026-12-01 +%s%N); echo \"rc=$? away=$(silent)\"")
            r = subprocess.run(["bash", "-c", prog], capture_output=True, text=True)
            return r.stdout.strip().splitlines()[-1], r.stdout
        self.assertEqual(ask("none", "none")[0], "rc=1 away=one of them")                    # nothing stored anywhere
        last, out = ask("some", "none")
        self.assertEqual(last, "rc=0 away=one of them")
        self.assertIn("https://a.home aaaaaaaa", out)
        self.assertEqual(ask("away", "none")[0], "rc=2 away=a.home")             # not "nothing": it did not answer
        self.assertEqual(ask("away", "some")[0], "rc=2 away=a.home")             # the one away could hold the fresher copy
        self.assertIn("did not answer: nothing was restored, the restore is tried again", script)
        restore = re.search(r"^restore\(\) \{.*?^\}$", script, re.S | re.M).group(0)
        self.assertLess(restore.index("found == 2"), restore.index("take_down"))   # before anything stops
        self.assertLess(restore.index("found == 2"), restore.index("settled"))

    def test_a_database_and_its_files_come_from_one_run(self):
        """A run whose files did not get through left a newer database beside older files, and a restore paired them; a move
        picked the backup by the clock of the machine it went to (a review, 18 Dec 2026)."""
        script = read(self.backup_node("pair1", backup={"servers": ["https://a.home", "https://b.home"]}), "kiwi/backup.sh")
        funcs = "\n".join(re.search(r"^%s\(\) \{.*?^\}$" % f, script, re.S | re.M).group(0)
                          for f in ("name", "service", "listed", "snapshot_at", "freshest", "freshest_of", "whole_run", "freshest_run", "take_down", "clear_mark", "restore", "came", "came_back", "release", "let_up"))
        funcs += "\nkeep_down() { :; }\nHOLDS=$DIR/holds\nunmounted() { return 1; }\nmoving_from() { return 1; }\nhold_unknown() { :; }\nset_secrets() { :; }\nSET_WAIT=0\nmine() { false; }"

        def restore(a, b=(), args="cloud"):         # what a.home and b.home hold: (kind, time, id)
            d = tempfile.mkdtemp(dir=self.tmp)
            for host, held in (("a.home", a), ("b.home", b)):
                for kind in ("frozen", "bulk"):
                    with open(os.path.join(d, "%s.%s" % (host, kind)), "w") as f:
                        json.dump([{"time": t, "short_id": i} for k, t, i in held if k == kind], f)
            prog = ("set -uo pipefail\nDIR=%s\nHOST=h REPO_HOST=h\nASK_LIMIT=3m\nTARGETS=(https://a.home https://b.home)\nMODULES=(cloud)\nAFTER=0\n"
                    "declare -A BULK=([cloud]='/files') FROZEN=([cloud]='/db') NO_RESTORE=([cloud]='') ASIDE=([cloud]='') SERVICES=([cloud]='')\n" % shlex.quote(d)
                    + funcs + "\nKIWI_RESTORING=$DIR/run/restoring\nrestic() { local h=${TARGET#https://}; case \"$*\" in *cloud,frozen*) cat \"$DIR/$h.frozen\" ;; *) cat \"$DIR/$h.bulk\" ;; esac; }\n"
                    "stack_up() { :; }\nsettled() { :; }\nafter_restore() { :; }\nput_back() { [[ ${6:-} == look ]] || echo \"put $2 ${4#https://} $5\"; }\nrestore %s\necho rc=$?\n" % args)
            r = subprocess.run(["bash", "-c", prog], capture_output=True, text=True)
            return [x for x in r.stdout.splitlines() if x.startswith(("put ", "rc="))], r.stdout + r.stderr
        day1 = [("frozen", "2026-12-01T03:00:00.25Z", "f1"), ("bulk", "2026-12-01T03:00:00.25Z", "b1")]
        day2 = [("frozen", "2026-12-02T03:00:00.25Z", "f2"), ("bulk", "2026-12-02T03:00:00.25Z", "b2")]
        first, second = ["put frozen a.home f1", "put bulk a.home b1", "rc=0"], ["put frozen a.home f2", "put bulk a.home b2", "rc=0"]
        self.assertEqual(restore(day1 + day2)[0], second)
        got, said = restore(day1 + day2[:1])                        # the second run's files did not get through
        self.assertEqual(got, first)
        self.assertIn("a newer run is not whole", said)
        self.assertEqual(restore(day1 + day2[1:])[0], first)        # nor do files alone make a run
        self.assertEqual(restore(day1 + day2[:1], day2)[0], ["put frozen b.home f2", "put bulk b.home b2", "rc=0"])    # another server has it whole
        self.assertEqual(restore(day1 + day2, args="--at '2026-12-02 01:00 UTC' cloud")[0], first)
        self.assertEqual(restore(day1 + day2, args="--at '2026-12-02 02:59:59 UTC' cloud")[0], first)
        self.assertEqual(restore(day1 + day2, args="--at '2026-12-02 03:00:00 UTC' cloud")[0], second)     # (the time a list shows for it)
        got, said = restore(day1[:1])                               # no whole run at all: better than nothing, and said
        self.assertEqual(got, ["put frozen a.home f1", "rc=0"])
        self.assertIn("holds both its database and its files", said)
        got, said = restore(day1[:1] + day2[1:])
        self.assertEqual(got, ["put frozen a.home f1", "put bulk a.home b2", "rc=0"])
        self.assertIn("not fit together", said)
        args = "--after 1700000000 cloud"                           # a move never takes two halves
        self.assertEqual(restore(day1[:1] + day2[1:], args=args)[0], ["rc=1"])
        self.assertEqual(restore(day1[:1], day1[1:], args=args)[0], ["rc=1"])
        # a move: the backup made after the app stopped, and no other; by the clock of the machine that made it
        stopped = calendar.timegm((2026, 12, 2, 2, 59, 0))
        self.assertEqual(restore(day1 + day2, args="--after %d cloud" % stopped)[0], second)
        got, said = restore(day1, args="--after %d cloud" % stopped)
        self.assertEqual(got, ["rc=1"])
        self.assertIn("the backup made after it stopped is not there, or not all of it: nothing was restored", said)
        soon = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 600))           # its clock is ten minutes ahead
        late = [("frozen", soon, "f3"), ("bulk", soon, "b3")]               # (a run since 0.215.0: one time for both)
        self.assertEqual(restore(day1 + late)[0], ["put frozen a.home f3", "put bulk a.home b3", "rc=0"])

    def test_nothing_is_restored_under_a_container_that_still_runs(self):
        """A stop that failed was not noticed, and the restore wrote under a running database (a review, 18 Dec 2026)."""
        script = read(self.backup_node("st1", backup={"server": "https://backup.lychee.home"}), "kiwi/backup.sh")
        funcs = "\n".join(re.search(r"^%s\(\) \{.*?^\}$" % f, script, re.S | re.M).group(0)
                          for f in ("service", "ask", "runs", "take_down", "clear_mark", "restore", "came", "settled", "came_back", "release", "let_up")) + \
            "\nkeep_down() { :; }\nHOLDS=$DIR/holds\nunmounted() { return 1; }\nmoving_from() { return 1; }\nhold_unknown() { :; }\nset_secrets() { :; }\nSET_WAIT=0\nmine() { false; }"
        for runs, want in (("inactive", (0, True)), ("active", (1, False))):
            d = tempfile.mkdtemp(dir=self.tmp)
            prog = ("set -uo pipefail\nDIR=%s\nMODULES=(vault)\ndeclare -A BULK=([vault]='') FROZEN=([vault]='/x') NO_RESTORE=([vault]='') ASIDE=([vault]='') SERVICES=([vault]='kn-vault') NOT_OVER=([vault]='')\nHOST=h REPO_HOST=h\n" % shlex.quote(d)
                    + funcs + "\nhas_mine() { :; }" + "\nname() { echo lychee; }\nfreshest_of() { echo 'https://b aaaa'; }\nstack_up() { :; }\nafter_restore() { :; }\n"
                    "put_back() { [[ ${6:-} != look ]] || return 0; echo \"put back $1, marked $(( $(cat \"$KIWI_RESTORING\") == $$ ))\"; }\nKIWI_RESTORING=$DIR/run/restoring\n"
                    "systemctl() { echo \"systemctl $*\" >&2; [[ $1 != is-active ]] || echo %s; [[ $1 != stop || %s == inactive ]]; }\n"
                    "restore vault; exit $?" % (runs, runs))
            r = subprocess.run(["bash", "-c", prog], capture_output=True, text=True)
            self.assertEqual((r.returncode, "put back vault" in r.stdout), want, r.stdout + r.stderr)
            self.assertEqual(os.path.exists(os.path.join(d, "restored")), want[1])
            self.assertIn("systemctl start kn-vault.service", r.stderr)            # it runs again either way
            # while it runs, kiwi-stack verify can see that (an apply in that moment failed, 18 Dec 2026)
            self.assertEqual("put back vault, marked 1" in r.stdout, want[1], r.stdout)
            self.assertEqual(sorted(os.listdir(os.path.join(d, "run"))), ["restoring.ended"])

    def test_a_stop_that_another_start_cancels_is_asked_again(self):
        """On a machine that was just applied somebody else started the app while the restore stopped it: systemd cancelled the
        stop, and nothing was restored for an hour (24 Dec 2026). It is stopped again, and once more when it is marked: until
        then it may come up again."""
        script = read(self.backup_node("st2", backup={"server": "https://backup.lychee.home"}), "kiwi/backup.sh")
        funcs = "\n".join(re.search(r"^%s\(\) \{.*?^\}$" % f, script, re.S | re.M).group(0)
                          for f in ("service", "ask", "runs", "take_down", "clear_mark", "restore", "came", "settled", "came_back", "release", "let_up", "unmask")) + \
            "\nmasked() { return 1; }\nHOLDS=$DIR/holds\nunmounted() { return 1; }\nmoving_from() { return 1; }\nhold_unknown() { :; }\nset_secrets() { :; }\nSET_WAIT=0\nmine() { false; }\nsleep() { :; }"
        # (how many stops are cancelled, whether it comes up again before it is marked, whether it does after)
        for cancelled, before, after, back in ((2, 0, 0, True), (0, 1, 0, True), (0, 1, 1, False)):
            d = tempfile.mkdtemp(dir=self.tmp)
            prog = ("set -uo pipefail\nDIR=%s\nMODULES=(vault)\ndeclare -A BULK=([vault]='') FROZEN=([vault]='/x') NO_RESTORE=([vault]='') ASIDE=([vault]='') SERVICES=([vault]='kn-vault') NOT_OVER=([vault]='')\nHOST=h REPO_HOST=h\n" % shlex.quote(d)
                    + funcs + "\nhas_mine() { :; }\nname() { echo lychee; }\nfreshest_of() { echo 'https://b aaaa'; }\nstack_up() { :; }\nafter_restore() { :; }\n"
                    "put_back() { [[ ${6:-} != look ]] || return 0; echo \"put back $1: $(cat $DIR/unit)\"; }\nKIWI_RESTORING=$DIR/run/restoring\n"
                    "echo active > $DIR/unit; echo %d > $DIR/cancel\n"
                    "keep_down() { mkdir -p $DIR/not-back; echo kn-vault > $DIR/not-back/$1; [[ %d == 0 ]] || echo active > $DIR/unit; }\n"
                    "systemctl() { local n; n=$(cat $DIR/cancel); case $1 in is-active) cat $DIR/unit ;;\n"
                    "stop) if (( n > 0 )); then echo $(( n - 1 )) > $DIR/cancel; return 1; fi; [[ %d == 1 && -e $DIR/not-back/vault ]] || echo inactive > $DIR/unit ;;\n"
                    "start) echo active > $DIR/unit ;; esac; }\n"
                    "restore vault; rc=$?; echo \"unit $(cat $DIR/unit), kept down $(ls $DIR/not-back 2>/dev/null)\"; exit $rc" % (cancelled, before, after))
            r = subprocess.run(["bash", "-c", prog], capture_output=True, text=True)
            self.assertEqual((r.returncode, "put back vault: inactive" in r.stdout, "put back" in r.stdout), (0 if back else 1, back, back), r.stdout + r.stderr)
            self.assertIn("unit active, kept down \n", r.stdout)           # it runs again either way, and nothing holds it
            self.assertEqual("not all of it stopped" in r.stderr, not back, r.stderr)

    def test_a_restore_and_a_start_of_the_stack_take_turns_on_docker(self):
        """A `compose up` that had looked before the restore marked the app started it while its data was put back (docker 29 in
        a VM, 24 Dec 2026). The start holds a lock, the restore waits for it, and stops what came up; the start after it
        waits until the app is marked. podman's masked unit needs none of that."""
        script = read(self.backup_node("st3", backup={"server": "https://backup.lychee.home"}, runtime="docker"), "kiwi/backup.sh")
        self.assertNotIn("in_turn", read(self.backup_node("st4", backup={"server": "https://backup.lychee.home"}), "kiwi/backup.sh"))
        funcs = "\n".join(re.search(r"^%s\(\) \{.*?^\}$" % f, script, re.S | re.M).group(0)
                          for f in ("service", "ask", "runs", "in_turn", "take_down", "clear_mark", "restore", "came", "settled", "came_back", "release", "let_up")) + \
            "\nHOLDS=$DIR/holds\nunmounted() { return 1; }\nmoving_from() { return 1; }\nhold_unknown() { :; }\nset_secrets() { :; }\nSET_WAIT=0\nmine() { false; }"
        for wait, again, back in (("9", 0, True), ("0", 0, False), ("9", 2, True)):    # (how long it waits, how often another start follows the stop)
            d = tempfile.mkdtemp(dir=self.tmp)
            prog = ("set -uo pipefail\nDIR=%s\nMODULES=(vault)\ndeclare -A BULK=([vault]='') FROZEN=([vault]='/x') NO_RESTORE=([vault]='') ASIDE=([vault]='') SERVICES=([vault]='kn-vault') NOT_OVER=([vault]='')\nHOST=h REPO_HOST=h\n" % shlex.quote(d)
                    + funcs + "\nhas_mine() { :; }\nname() { echo lychee; }\nfreshest_of() { echo 'https://b aaaa'; }\nstack_up() { :; }\nafter_restore() { :; }\n"
                    "put_back() { [[ ${6:-} != look ]] || return 0; echo \"put back $1: $(cat $DIR/unit)\"; }\nKIWI_RESTORING=$DIR/run/restoring KS_STARTS_LOCK=$DIR/run/starts.lock KS_STARTS_WAIT=%s\n"
                    "echo true > $DIR/unit; echo %d > $DIR/again; mkdir $DIR/run\n"
                    "keep_down() { mkdir -p $DIR/not-back; echo kn-vault > $DIR/not-back/$1; flock -n $KS_STARTS_LOCK true && echo 'marked, and a start may come in between'; return 0; }\n"
                    "INSPECT_LIMIT=20; timeout() { shift 3; \"$@\"; }\n"
                    "docker() { local n; n=$(cat $DIR/again); case $1 in inspect) cat $DIR/unit ;; container) ;;\n"
                    "stop) if (( n > 0 )); then echo $(( n - 1 )) > $DIR/again; else echo false > $DIR/unit; fi ;; start) echo true > $DIR/unit ;; esac; }\n"
                    # a start of the stack that is under way: the app comes up at its end
                    "( flock 7; touch $DIR/on; command sleep 1; echo true > $DIR/unit; echo started ) 7>$KS_STARTS_LOCK & while [[ ! -e $DIR/on ]]; do command sleep 0.05; done\n"
                    "sleep() { :; }\nrestore vault; rc=$?; wait; echo \"unit $(cat $DIR/unit), kept down $(ls $DIR/not-back 2>/dev/null)\"; exit $rc" % (wait, again))
            r = subprocess.run(["bash", "-c", prog], capture_output=True, text=True)
            self.assertEqual((r.returncode, "started\nput back vault: false\n" in r.stdout, "put back" in r.stdout), (0 if back else 1, back, back), r.stdout + r.stderr)
            self.assertNotIn("in between", r.stdout)
            self.assertIn("unit true, kept down \n", r.stdout)
            self.assertEqual("the stack has been starting" in r.stderr, not back, r.stderr)
        # docker that says nothing about the container has not said that it stopped (a review, 28 Dec 2026)
        shutil.rmtree(d)
        os.makedirs(d)
        r = subprocess.run(["bash", "-c", prog.replace('timeout() { shift 3; "$@"; }', "timeout() { return 124; }")], capture_output=True, text=True)
        self.assertEqual((r.returncode, "put back" in r.stdout), (1, False), r.stdout + r.stderr)

    def test_a_container_asks_for_the_disk_of_its_data(self):
        """nofail starts the machine without a data disk, and the app would begin anew in the empty folder (backlog 251). Docker
        makes the folder; a quadlet's RequiresMountsFor= does not follow a link (/mnt on CoreOS; both seen in a VM, 24 Dec 2026)."""
        ask = "/usr/local/bin/kiwi-stack mounted "
        settings = {"immich": {"library_dir": "/mnt/photos", "external_dirs": ["/mnt/usb"]}, "backup-server": {"data_dir": "/mnt/b/store"},
                    "cloud": {"nextcloud_datadir": "/mnt/our data/nc", "nextcloud_mount": "/mnt/usb", "shared_folders": {"Docs": "/srv/docs"}}}
        out = self.backup_node("disks", modules=("vault", "immich", "cloud", "backup-server"), **settings)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            services = yaml.safe_load(f)["services"]
        asks = {name: body["x-kiwi-check"] for name, body in services.items() if "x-kiwi-check" in body}
        # what is the app's own data; not a folder somebody else fills, which may well be away
        self.assertEqual(asks, {"kn-immich": ask + "/mnt/photos", "kn-backup-server": ask + "/mnt/b/store",
                                "nextcloud-aio-nextcloud": ask + "'/mnt/our data/nc' /srv/docs"})
        self.assertIn("\nExecStartPre=%s/mnt/photos\n" % ask, read(out, "quadlets/kn-immich.container"))
        self.assertNotIn("kiwi-stack mounted", read(out, "quadlets/kn-vault.container"))
        # beside the question of an app that goes out through the VPN only
        out = self.backup_node("disks2", modules=("immich",), immich={"library_dir": "/mnt/100%", "through_vpn": True})
        unit = read(out, "quadlets/kn-immich.container")
        self.assertRegex(unit, r"\nExecStartPre=/usr/bin/bash \S+/through-vpn\.sh has [0-9.]+\nExecStartPre=%s/mnt/100%%%%\n" % re.escape(ask))

    def test_a_rebuilt_machine_does_not_call_an_empty_restore_done(self):
        """Nothing to restore yet, with automatic restores: it marked itself restored and backed its empty apps up as the
        newest state (a review, 18 Dec 2026). It waits until a server has its backups."""
        script = read(self.backup_node("hb3", backup={"server": "https://backup.lychee.home", "had_backups": True}), "kiwi/backup.sh")
        held = re.search(r"^mine\(\) \{.*\}$", script, re.M).group(0) + "\n" + "\n".join(
            re.search(r"^%s\(\) \{.*?^\}$" % f, script, re.S | re.M).group(0) for f in ("has_mine", "held"))
        arm = re.search(r"^    backup\) .*?;;$", script, re.S | re.M).group(0)
        for holds, want in (("[]", (1, [])), ('[{"short_id":"ab"}]', (0, ["restored", "backed up"]))):
            d = tempfile.mkdtemp(dir=self.tmp)
            prog = ("set -uo pipefail\nDIR=%s\nHOST=hb3.home\nHAD_BACKUPS=yes\nAUTO_RESTORE=yes\nTARGETS=(https://b)\nASK_LIMIT=3m\n" % shlex.quote(d)
                    + held + "\nname() { echo lychee; }\ntest_yield() { :; }\ngone_apps() { :; }\nrestore_all() { echo restored; touch \"$DIR/restored\"; }\nbackup() { echo 'backed up'; }\n"
                    "restic() { case \"$*\" in *snapshots*) echo '%s' ;; esac; }\nset -- backup\ncase $1 in\n%s\nesac\n" % (holds, arm))
            r = subprocess.run(["bash", "-c", prog], capture_output=True, text=True)
            self.assertEqual((r.returncode, [x for x in r.stdout.splitlines() if not x.startswith("backup:")]), want, r.stdout + r.stderr)

    def test_a_rebuilt_machine_that_had_backups_waits_when_no_server_has_them_yet(self):
        """The recovery audit, 9 Dec 2026 (G2): a machine rebuilt while its backup servers were rebuilt too found no
        repository, started an empty history, and the bring-back from the offsite copy then skipped it. With
        had_backups (kiwi-server: a backup of it succeeded once) it waits instead, and says why."""
        plain = read(self.backup_node("hb1", backup={"server": "https://backup.lychee.home"}), "kiwi/backup.sh")
        self.assertIn("HAD_BACKUPS=no", plain)
        script = read(self.backup_node("hb2", backup={"server": "https://backup.lychee.home", "had_backups": True}), "kiwi/backup.sh")
        self.assertIn("HAD_BACKUPS=yes", script)
        held = re.search(r"^mine\(\) \{.*\}$", script, re.M).group(0) + "\n" + "\n".join(
            re.search(r"^%s\(\) \{.*?^\}$" % f, script, re.S | re.M).group(0) for f in ("has_mine", "held"))
        name = re.search(r"^name\(\) \{.*?^\}$", script, re.S | re.M).group(0)

        def run(had, repo, marks=()):
            d = tempfile.mkdtemp(dir=self.tmp)
            for m in marks:
                open(os.path.join(d, m), "w").close()
            prog = ("DIR=%s\nHOST=hb2.home\nHAD_BACKUPS=%s\nTARGETS=(https://backup.lychee.home)\nASK_LIMIT=3m\n" % (shlex.quote(d), had)
                    + name + "\n" + held + "\n"
                    + "restic() { while [[ $1 != -- ]]; do shift; done; shift; [[ ${1:-} == --no-lock ]] && shift\n"
                    + ("  case $1 in cat) case %s in none) return 10 ;; away) return 1 ;; esac ;;\n"
                       "  snapshots) [[ %s == some ]] && echo '[{\"short_id\":\"ab\"}]' || echo '[]' ;; esac; }\n" % (repo, repo))
                    + "held; echo rc=$?\n")
            r = subprocess.run(["bash", "-c", prog], capture_output=True, text=True)
            kept = read(d, "held") if os.path.exists(os.path.join(d, "held")) else ""
            return r.stdout.strip(), r.stderr, kept
        self.assertEqual(run("no", "none")[0], "rc=1")                  # a new machine: its first backup starts its history
        self.assertEqual(run("no", "empty")[0], "rc=1")
        out, err, _kept = run("no", "away")                              # a server that does not answer is no "none" (27 Dec 2026)
        self.assertEqual(out, "rc=0")
        self.assertIn("did not say what it holds of hb2.home", err)
        out, err, kept = run("yes", "none")                              # it had backups and none is there: it waits
        self.assertEqual(out, "rc=0")
        self.assertIn("no backup server has backups of hb2.home, though it had backups", err)
        self.assertIn("kiwi-stack backup --new", kept)                   # (the Backups page shows it: "Rebuilt: waiting")
        self.assertEqual(run("yes", "empty")[0], "rc=0")
        self.assertIn("holds backups of hb2.home", run("yes", "some")[1])   # they are back: restore first, as before
        for mark in ("last-success", "restored", "new-history"):        # it backs up here already, or was told to start anew
            self.assertEqual(run("yes", "none", [mark])[0], "rc=1", mark)

    def test_a_rebuilt_control_node_keeps_the_network_it_got(self):
        """The lab, 16 Dec 2026: a lost first machine's network came back from the newest network backup, and the machine's own
        restore then put last night's copy of the control node over it: settings and SSH host keys from before. While it holds
        a network, the rest comes back without it; an empty one gets it from the backup as before."""
        src = read(os.path.join(ROOT, "modules", "backup"), "backup.sh.j2")
        func = "DIR=%s\nmoving_from() { return 1; }\n" % shlex.quote(self.tmp) + "\n".join(re.search(r"^%s\(\) \{.*?^\}$" % f, src, re.S | re.M).group(0) for f in ("restore_all", "came_back"))
        here = os.path.join(self.tmp, "kn-control")
        os.makedirs(here)
        prog = ("MODULES=(cloud control vpn-server)\ndeclare -A NO_RESTORE=([cloud]= [control]= [vpn-server]=carries) "
                "NOT_OVER=([cloud]= [control]=\"%s/fleet.yaml.age %s/fleet.yaml\" [vpn-server]=)\nrestore() { echo \"restores $*\"; }\n%s\nrestore_all" % (here, here, func))
        run = lambda: subprocess.run(["bash", "-uc", prog], capture_output=True, text=True).stdout.splitlines()      # noqa: E731
        self.assertEqual(run(), ["restores cloud control"])
        with open(os.path.join(here, "fleet.yaml.age"), "w") as f:
            f.write("x")
        said = run()
        self.assertIn("control is left as it is: its data here is newer", said[0])
        self.assertEqual(said[1], "restores cloud")
        from kiwimodules import modules as m
        block = m.discover().get("control").backup
        self.assertEqual([x.rsplit("/", 1)[1] for x in block["not_over"]], ["fleet.yaml.age", "fleet.yaml"])

    def test_a_module_that_moved_here_is_restored_from_the_other_machines_copies(self):
        """restore --from MACHINE: that machine's copies, its servers and its way in (read from
        standard input, kept in RAM for the run and removed), and nothing of it stays."""
        out = self.backup_node("backup7", backup={"server": "https://backup.lychee.home"})
        script = read(out, "kiwi/backup.sh")
        func = script[script.index("restore_from() {"):script.index("restore_all() {")]
        prog = ("set -uo pipefail\nHOST=here.home\nREPO_HOST=$HOST\nENV_FILE=/own/restic.env\nTARGETS=(https://own.home)\nTARGET=${TARGETS[0]}\n"
                "restore() { echo \"repo=$REPO_HOST target=$TARGET targets=${TARGETS[*]} args=$*\"; grep -c . \"$ENV_FILE\"; "
                "grep -q KIWI_TARGETS \"$ENV_FILE\" && echo leaked; echo \"file=$ENV_FILE\"; }\n"
                "settled() { :; }\nTMPDIR=%s\n" % shlex.quote(self.tmp) + "mktemp() { command mktemp \"${TMPDIR:-/tmp}/kiwi-backup-from.XXXXXX\"; }\n" + func +
                "\nrestore_from \"$@\"; echo \"rc=$? after: repo=$REPO_HOST env=$ENV_FILE\"\n")
        env = "RESTIC_PASSWORD=repo-secret\nRESTIC_REST_USERNAME=there.home\nRESTIC_REST_PASSWORD=server-secret\nKIWI_TARGETS=https://a.home https://b.home\n"
        r = subprocess.run(["bash", "-c", prog, "x", "there.home", "--at", "yesterday", "vault"], input=env, capture_output=True, text=True)
        lines = r.stdout.splitlines()
        self.assertIn("repo=there.home target=https://a.home targets=https://a.home https://b.home args=--at yesterday vault", lines)
        self.assertIn("3", lines)                                             # its three lines; KIWI_TARGETS is ours, not restic's
        self.assertNotIn("leaked", lines)
        self.assertIn("rc=0 after: repo=here.home env=/own/restic.env", lines)    # this machine's own again
        kept = next(x for x in lines if x.startswith("file=")).split("=", 1)[1]
        self.assertFalse(os.path.exists(kept))                                 # the way in is gone after the run
        self.assertNotIn("secret", r.stdout + r.stderr)
        # nothing on standard input: refused, and nothing is restored
        r = subprocess.run(["bash", "-c", prog, "x", "there.home", "vault"], input="", capture_output=True, text=True)
        self.assertIn("wants there.home's way into its backups on standard input", r.stderr)
        self.assertIn("rc=1", r.stdout)
        self.assertNotIn("repo=there.home", r.stdout)

    def test_a_restore_takes_the_freshest_copy_of_any_server(self):
        script = read(self.backup_node("backup3", backup={"servers": ["https://a.home", "https://b.home"]}), "kiwi/backup.sh")
        funcs = "\n".join(re.search(r"^%s\(\) \{.*?^\}$" % f, script, re.S | re.M).group(0) for f in ("listed", "snapshot_at", "freshest"))
        funcs = "AFTER=0\n" + funcs

        def listing(*snaps):
            return json.dumps([{"time": t, "hostname": "h", "id": i * 8, "short_id": i * 8} for t, i in snaps])
        a = listing(("2026-11-10T08:00:00Z", "a"), ("2026-11-10T09:00:00Z", "b"))
        b = listing(("2026-11-10T08:30:00Z", "c"))           # b missed the night's second run
        prog = ("set -uo pipefail\nHOST=h\nREPO_HOST=h\nASK_LIMIT=3m\nTARGETS=(https://a.home https://b.home)\n"
                "restic() { if [[ $TARGET == https://a.home ]]; then echo '%s'; else echo '%s'; fi; }\n%s\n"
                "freshest m frozen $(date -d \"$1\" +%%s%%N)" % (a, b, funcs))

        def pick(when):
            return subprocess.run(["bash", "-c", prog, "x", when], capture_output=True, text=True).stdout.strip()
        self.assertEqual(pick("2026-11-10T10:00:00Z"), "https://a.home bbbbbbbb")
        self.assertEqual(pick("2026-11-10T08:45:00Z"), "https://b.home cccccccc")
        self.assertEqual(pick("2026-11-10T07:00:00Z"), "")

    def test_a_restore_test_runs_once_a_week_when_it_is_turned_on(self):
        out = self.backup_node("rt1", backup={"server": "https://backup.lychee.home", "restore_test": "weekly", "at": "23:30"})
        timer = read(out, "host-units/kn-backup-test.timer")
        self.assertIn("OnCalendar=*-*-* 01:30:00", timer)               # two hours after the backup, every day
        unit = read(out, "host-units/kn-backup-test.service")
        self.assertIn("backup.sh test-due", unit)                       # it asks whether a test is due
        self.assertIn("backup.sh restore-test", unit)
        self.assertIn("SuccessExitStatus=2", unit)                      # a fault found is its result, not a failed unit
        self.assertIn("backup.sh test-clean", unit)                     # a test stopped half way leaves nothing
        self.assertIn("TimeoutStopSec=30min", unit)
        for i, off in enumerate(({}, {"restore_test": "off"}, {"restore_test": False})):     # off unquoted is YAML's false
            units = os.listdir(os.path.join(self.backup_node("rt2%d" % i, backup=dict({"server": "https://backup.lychee.home"}, **off)),
                                            "host-units"))
            self.assertEqual(sorted(units), ["kn-backup.service", "kn-backup.timer", "kn-nginx-logs.service", "kn-nginx-logs.timer", "kn-vpn-ports.service"], off)
        node = {k: v for k, v in SH3["node"].items() if k in ("vpn_ip", "vpn-client", "reverse-proxy", "pub_iface")}
        node.update(modules=["vpn-client", "reverse-proxy", "vault", "backup"],
                    backup={"server": "https://backup.lychee.home", "restore_test": "daily"})
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertNotEqual(cli.main(["render", self.write("rt3", dict(SH3, node=node)), "-o", os.path.join(self.tmp, "rt3")]), 0)
        self.assertIn("restore_test must be one of off, weekly", err.getvalue())

    def restore_test(self, body, src, **env):
        """backup.sh's restore test with restic, the newest snapshot, df and systemctl stubbed: the server
        holds src/<module>-<kind>/, a snapshot's tree; the disk has 100 GiB free (TIGHT: none). restic
        notes in DIR/log what it was asked without a lock, and whether lock 9 was held then. Returns
        (rc, out, err, the result's lines, dir)."""
        if not getattr(self, "backup_script", None):
            self.backup_script = read(self.backup_node("rt9", backup={"server": "https://backup.lychee.home"}), "kiwi/backup.sh")
        script = self.backup_script
        region = script[script.index("# ---- the restore test"):script.index('exec 9>"$DIR/lock"')]
        name = "\n".join(re.search(r"^%s\(\) \{.*?^\}$" % f, script, re.S | re.M).group(0) for f in ("name", "recorded", "put_back"))
        d = os.path.join(self.tmp, "state")
        place = os.path.join(self.tmp, "place")
        os.makedirs(d, exist_ok=True)
        os.makedirs(place, exist_ok=True)
        prog = ("set -uo pipefail\nDIR=%s\nMODULES=(vault cloud wg)\ndeclare -A FROZEN BULK NO_RESTORE ASIDE=([vault]= [cloud]= [wg]=)\n"
                'FROZEN[vault]="/v:/source/v"; BULK[vault]=""; NO_RESTORE[vault]=""\n'
                'FROZEN[cloud]="cloud_db:/volume/cloud_db\t$DIR/dumps/cloud:/source$DIR/dumps/cloud\t$DIR/holds/cloud:/source$DIR/holds/cloud"; BULK[cloud]="/data:/source/data"; NO_RESTORE[cloud]=""\n'
                'FROZEN[wg]="/wg:/source/wg"; BULK[wg]=""; NO_RESTORE[wg]="it carries the mesh"\n'
                "TARGETS=(https://backup.lychee.home)\nTARGET=${TARGETS[0]}\nASK_LIMIT=3m\n" % shlex.quote(d)
                + name + "\n" + region +
                "TEST_PLACE=%s\nSRC=%s\nexec 9>\"$DIR/lock\"\n" % (shlex.quote(place), shlex.quote(src)) +
                r"""
freshest_of() { [[ -d $SRC/$1-$2 ]] && echo "https://backup.lychee.home $1-$2"; }
freshest_run() { [[ -d $SRC/$1-frozen && -d $SRC/$1-bulk ]] && echo "https://backup.lychee.home $1-frozen $1-bulk"; }
restic() {
    local mounts=()
    while [[ $1 != -- ]]; do mounts+=("$1"); shift; done
    shift
    local nolock=''
    [[ ${1:-} == --no-lock ]] && { nolock=1; shift; }
    [[ -z ${DOWN:-} ]] || return 1
    if [[ $1 == stats || $1 == restore || $1 == dump ]]; then
        [[ -z $nolock ]] || echo "$1 without a lock" >> "$DIR/log"
        flock -n "$DIR/lock" true && echo "$1 while lock 9 is free" >> "$DIR/log"
        [[ -f $DIR/test-running ]] || echo "$1 without test-running" >> "$DIR/log"
    fi
    case $1 in
        cat) return 0 ;;
        snapshots) local paths='"/source/v"'
                   [[ $3 != cloud-frozen ]] || paths="\"/volume/cloud_db\",\"/source$DIR/dumps/cloud\""
                   [[ $3 != cloud-bulk ]] || paths='"/source/data"'
                   [[ ${MOVED:-} != "$3" ]] || paths='"/source/before"'
                   [[ -z ${ASTRAY:-} ]] || paths+=',"/source/before"'
                   [[ ${MOVED:-} != cloud-frozen || $3 != cloud-frozen ]] || paths+=",\"/source$DIR/dumps/cloud\",\"/source$DIR/holds/cloud\""
                   [[ ${UNREAD:-} != silent || ! -e $DIR/asked ]] || return 1
                   printf '[{"time":"2026-12-06T03:00:00Z","paths":[%s],"short_id":"%s"}]\n' "$paths" "$3"
                   [[ ${UNREAD:-} != first && ( ${UNREAD:-} != second || ! -e $DIR/asked ) ]] || return 1
                   touch "$DIR/asked" ;;
        stats) local id=${*: -1}
               printf '{"total_size":%s,"total_file_count":%s,"snapshots_count":1}\n' \
                   "${CLAIM:-$(find "$SRC/$id" -type f -printf '%s\n' | awk '{s += $1} END {print s + 0}')}" "$(find "$SRC/$id" | wc -l)" ;;
        restore) [[ -z ${BROKEN:-} ]] || return 1
                 [[ -z ${SLOW:-} ]] || sleep 2
                 cp -a "$SRC/$2/." "${mounts[0]%%:*}/" ;;
        dump) tar -cf - -C "$SRC/$4" . ;;
    esac
}
df() { if [[ -n ${TIGHT:-} ]]; then printf 'h\nx 1000 0 1 100%% /\n'; else printf 'h\nx 104857600 0 104857600 0%% /\n'; fi; }
systemctl() {
    case $1 in
        is-active) [[ -n ${ACTIVE:-} ]] ;;
        stop) echo "systemctl stop $2" >> "$DIR/log"; kill "$HOLDER"; wait "$HOLDER" 2>/dev/null; return 0 ;;
    esac
}
trap 'test_clean' EXIT
""" + body)
        r = subprocess.run(["bash", "-c", prog], capture_output=True, text=True, env=dict(os.environ, **env))
        res = os.path.join(d, "restore-test")
        lines = read(d, "restore-test").splitlines() if os.path.exists(res) else []
        self.assertEqual(os.listdir(place), [], "the scratch folder is deleted")
        return r.returncode, r.stdout, r.stderr, lines, d

    def server_with(self, dump_end=True):
        """What a backup server holds of vault and cloud: cloud's database, its dump and a person's file."""
        src = os.path.join(self.tmp, "src")
        shutil.rmtree(src, ignore_errors=True)
        d = os.path.join(self.tmp, "state")
        def write(p, text):
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write(text)
        write(os.path.join(src, "vault-frozen/source/v/db.sqlite3"), "v" * 100)
        write(os.path.join(src, "cloud-frozen/volume/cloud_db/PG_VERSION"), "16\n")
        dump = "--\n-- PostgreSQL database cluster dump\n--\n\nSET default_transaction_read_only = off;\n" + "x\n" * 50
        if dump_end:
            dump += "--\n-- PostgreSQL database cluster dump complete\n--\n\n"
        write(os.path.join(src, "cloud-frozen/source" + d + "/dumps/cloud/pg_dumpall.sql"), dump)
        write(os.path.join(src, "cloud-bulk/source/data/anna/Steuer 2025 geheim.pdf"), "p" * 5000)
        return src

    def test_a_restore_test_restores_a_modules_newest_copy_beside_its_data_and_checks_it(self):
        src = self.server_with()
        rc, out, err, lines, d = self.restore_test('restore_test vault; echo "rc=$?"; restore_test cloud; echo "rc=$?"', src)
        self.assertIn("rc=0\n", out, err)
        self.assertEqual(out.count("rc=0"), 2, err)
        by = {x.split()[1]: x.split() for x in lines}
        t = int(time.time())
        self.assertLessEqual(abs(int(by["vault"][0]) - t), 60)
        # TESTED MODULE ok FAILS SNAPSHOT-TIME IDS SERVER FILES BYTES HOW DUMP
        self.assertEqual(by["vault"][1:], ["vault", "ok", "0", str(calendar.timegm((2026, 12, 6, 3, 0, 0))),
                                           "vault-frozen", "backup.lychee.home", "1", "100", "restored", "-"])
        self.assertEqual(by["cloud"][2:4] + by["cloud"][5:], ["ok", "0", "cloud-frozen,cloud-bulk", "backup.lychee.home", "3",
                                                              str(3 + len(read(src, "cloud-frozen/source" + d + "/dumps/cloud/pg_dumpall.sql")) + 5000),
                                                              "restored", "whole"])
        self.assertNotIn("Steuer", out + err + "\n".join(lines))           # no file's name, anywhere
        self.assertNotIn("anna", out + err + "\n".join(lines))
        # a module this machine does not restore, or does not have
        rc, _o, err, _l, _d = self.restore_test("restore_test wg", src)
        self.assertEqual(rc, 1)
        self.assertIn("wg is not restored from here", err)
        rc, _o, err, _l, _d = self.restore_test("restore_test 'x$(id)'", src)
        self.assertEqual(rc, 1)

    def test_a_restore_test_finds_its_module_on_a_busy_machine(self):
        """The list of modules is still being written when its first name was found: with grep -q and pipefail
        the module then counted as not restored from here (a gate under load, 28 Dec 2026)."""
        slow = "testable() { echo vault; sleep 0.3; echo cloud; }\n"
        rc, out, err, lines, _d = self.restore_test(slow + "restore_test vault", self.server_with())
        self.assertEqual((rc, [x.split()[1:3] for x in lines]), (0, [["vault", "ok"]]), out + err)

    def test_a_restore_test_says_what_failed(self):
        def failed(src, module="cloud", **env):
            shutil.rmtree(os.path.join(self.tmp, "state"), ignore_errors=True)
            rc, out, err, lines, _d = self.restore_test("restore_test %s" % module, src, **env)
            self.assertEqual(rc, 2, out + err)
            line = next(x for x in lines if x.split()[1] == module).split(" ", 11)
            self.assertEqual(line[2:4], ["failed", "1"])
            self.assertNotIn("Steuer", out + err + "\n".join(lines))
            return line[11]
        self.assertEqual(failed(self.server_with(dump_end=False)), "its database dump is not whole")
        src = self.server_with()
        os.remove(os.path.join(src, "cloud-frozen/source" + os.path.join(self.tmp, "state") + "/dumps/cloud/pg_dumpall.sql"))
        self.assertEqual(failed(src), "its database dump is missing")
        src = self.server_with()
        self.assertEqual(failed(src, BROKEN="1"), "the copy could not be read back")
        self.assertRegex(failed(src, CLAIM="999999"), r"^fewer bytes came back than the copy holds \(\d+ of 999999\)$")
        self.assertEqual(failed(src, DOWN="1"), "no backup server answered")
        # made before a folder setting changed: it reads back whole, and a restore of it is refused (a review, 29 Dec 2026)
        # (what backup.sh itself keeps, the dumps and the secrets' sums, lies where it was and is none of the app's data)
        for unread in ("silent", "first", "second"):        # (first, second: it prints, and says that it failed)
            self.assertEqual(failed(src, "vault", UNREAD=unread), "what the copy holds could not be read", unread)
        for module, kind in (("vault", "vault-frozen"), ("cloud", "cloud-bulk"), ("cloud", "cloud-frozen")):
            self.assertEqual(failed(src, module, MOVED=kind), "its newest copy holds none of the folders it has now: a restore would put nothing back")
        # the folder that is still there is empty, the files lie where the app had them before: restored or read through
        moved = self.server_with()
        os.makedirs(os.path.join(moved, "vault-frozen/source/before"))
        os.rename(os.path.join(moved, "vault-frozen/source/v/db.sqlite3"), os.path.join(moved, "vault-frozen/source/before/db.sqlite3"))
        for tight in ("", "1"):
            self.assertEqual(failed(moved, "vault", ASTRAY="1", TIGHT=tight),
                             "its newest copy holds files, but none in the folders the app has now: a restore would put none of them back")
        # a folder that the app no longer has, beside one with its files: nothing wrong
        with open(os.path.join(moved, "vault-frozen/source/v/a b"), "w") as f:
            f.write("a")
        for tight in ("", "1"):
            rc, out, err, lines, _d = self.restore_test("restore_test vault", moved, ASTRAY="1", TIGHT=tight)
            self.assertEqual((rc, lines[0].split()[2]), (0, "ok"), out + err)
        src = self.server_with()
        # its database without its files is no whole run (a review, 25 Dec 2026)
        shutil.rmtree(os.path.join(src, "cloud-bulk"))
        self.assertEqual(failed(src), "no backup holds its database and its files of one run")
        src = self.server_with()
        # no room for a database part: not tested, which is no failure
        shutil.rmtree(os.path.join(self.tmp, "state"), ignore_errors=True)
        rc, out, err, lines, _d = self.restore_test("restore_test cloud", src, TIGHT="1")
        line = lines[0].split(" ", 11)
        self.assertEqual((rc, line[1:4]), (0, ["cloud", "untested", "0"]), out + err)
        self.assertRegex(line[11], r"^no room in .*place to restore its database part \(1 MiB needed, 0 MiB to spare\)$")
        # a module without a database is read through when it does not fit, and nothing is written
        shutil.rmtree(os.path.join(self.tmp, "state"), ignore_errors=True)
        rc, out, err, lines, _d = self.restore_test("restore_test vault", src, TIGHT="1")
        self.assertEqual((rc, lines[0].split()[2], lines[0].split()[9]), (0, "ok", "read"), out + err)
        self.assertEqual(lines[0].split()[7:9], ["1", "100"])
        # an empty copy of an empty part (a Pastebin nobody used yet): it shows nothing about a restore,
        # untested and not failed, and a weekly false alarm would teach people to ignore the real ones
        empty = os.path.join(self.tmp, "empty")
        os.makedirs(os.path.join(empty, "vault-frozen/source/v"))
        shutil.rmtree(os.path.join(self.tmp, "state"), ignore_errors=True)
        rc, out, err, lines, _d = self.restore_test("restore_test vault", empty)
        line = lines[0].split(" ", 11)
        self.assertEqual((rc, line[1:4]), (0, ["vault", "untested", "0"]), out + err)
        self.assertEqual(line[11], "its newest copy holds no files: the part had none when it was backed up")
        # files the copy holds that do not come back stay a failure
        self.assertRegex(failed(src, CLAIM="999999"), r"^fewer bytes came back")
        # nothing stored yet: nothing to say
        shutil.rmtree(os.path.join(self.tmp, "state"), ignore_errors=True)
        rc, out, _e, lines, _d = self.restore_test("restore_test", os.path.join(self.tmp, "nothing"))
        self.assertEqual((rc, lines), (0, []))
        self.assertIn("nothing stored yet", out)

    def test_restore_tests_take_turns_and_try_a_failure_again_the_next_day(self):
        src = self.server_with()
        state = os.path.join(self.tmp, "state")
        os.makedirs(state, exist_ok=True)
        now = int(time.time())

        def order(*lines):
            with open(os.path.join(state, "restore-test"), "w") as f:
                f.write("".join(x + "\n" for x in lines))
            rc, out, _e, _l, _d = self.restore_test('test_next; test_due && echo due || echo "not due"', src)
            return out.split()
        line = "%d %s %s %d 1 x backup.lychee.home 1 1 restored - "
        # not before the machine's first backup of its own: a rebuilt one restores first, a master in RAM
        # starts without one at every boot
        self.assertEqual(order(), ["vault", "cloud", "not", "due"])
        with open(os.path.join(state, "last-success"), "w") as f:
            f.write("2026-12-06T03:00:00Z\n")
        self.assertEqual(order(), ["vault", "cloud", "due"])                      # never tested: the machine's order
        self.assertEqual(order(line % (now - 100, "vault", "ok", 0)), ["cloud", "vault", "not", "due"])
        self.assertEqual(order(line % (now - 7 * 86400, "vault", "ok", 0)), ["cloud", "vault", "due"])
        self.assertEqual(order(line % (now - 9 * 86400, "cloud", "ok", 0), line % (now - 8 * 86400, "vault", "ok", 0)),
                         ["cloud", "vault", "due"])
        # failed once: the same module again, the next day
        failed = (line % (now - 9 * 86400, "vault", "ok", 0), line % (now - 3600, "cloud", "failed", 1) + "no backup server answered")
        self.assertEqual(order(*failed), ["cloud", "vault", "not", "due"])
        failed = (failed[0], line % (now - 21 * 3600, "cloud", "failed", 1) + "no backup server answered")
        self.assertEqual(order(*failed), ["cloud", "vault", "due"])
        # failed twice: it waits for its turn, a week on
        failed = (failed[0], line % (now - 21 * 3600, "cloud", "failed", 2) + "no backup server answered")
        self.assertEqual(order(*failed), ["vault", "cloud", "not", "due"])
        # one that could not be tested (no room) counts as its turn, and the week starts anew
        self.assertEqual(order(line % (now - 9 * 86400, "vault", "ok", 0), line % (now - 3600, "cloud", "untested", 0) + "no room"),
                         ["vault", "cloud", "not", "due"])
        # a line of a module the machine no longer has, or one that is not a line, is left out
        self.assertEqual(order("garbage", line % (now - 100, "gone", "ok", 0)), ["vault", "cloud", "due"])
        # a run writes its own line and keeps the others
        self.restore_test("test_run", src)
        lines = read(state, "restore-test").splitlines()
        self.assertEqual(sorted(x.split()[1] for x in lines), ["vault"])
        self.restore_test("test_run", src)
        lines = read(state, "restore-test").splitlines()
        self.assertEqual(sorted(x.split()[1] for x in lines), ["cloud", "vault"])
        self.assertTrue(all(x.split()[2] == "ok" for x in lines))
        # a leftover of a test cut short (a power cut) goes first thing at the next test
        os.makedirs(os.path.join(self.tmp, "place", "kiwi-restore-test.abc123", "source"))
        self.restore_test("test_run vault", src)

    def test_a_restore_test_holds_the_backups_lock_and_gives_way_to_a_backup(self):
        """A test holds lock 9 from start to end, so a rebuilt machine's restore never runs beside it; it
        waits for a backup that runs (bounded), and a backup that starts stops a test the timer started."""
        src = self.server_with()
        state = os.path.join(self.tmp, "state")
        rc, out, err, lines, d = self.restore_test("test_run cloud; ls $DIR", src)
        self.assertEqual((rc, lines[0].split()[1:3]), (0, ["cloud", "ok"]), out + err)
        log = read(d, "log") if os.path.exists(os.path.join(d, "log")) else ""
        self.assertEqual(log, "")                       # never without restic's lock, lock 9 held, marked as running
        self.assertNotIn("test-running", out)           # and the mark is gone after it
        # a backup that runs: waited for, at most TEST_WAIT; then it is noted as missed, not as a result
        shutil.rmtree(state)
        hold = ('flock -o "$DIR/lock" sleep 30 >/dev/null 2>&1 & HOLDER=$!; '      # a backup that holds lock 9
                'until ! flock -n "$DIR/lock" true; do sleep 0.05; done; ')
        rc, out, err, lines, d = self.restore_test(hold + "TEST_WAIT=1 test_run cloud; kill $HOLDER", src)
        self.assertEqual((rc, lines), (0, []), out + err)
        self.assertIn("waiting for it, at most", out)
        self.assertEqual(read(d, "restore-test.missed").split()[1], "waited")
        # the next test that runs clears that note
        rc, out, err, lines, d = self.restore_test("test_run cloud", src)
        self.assertFalse(os.path.exists(os.path.join(d, "restore-test.missed")))
        # a test stopped half way (an apply, a backup first): noted as missed, its scratch folder gone
        for sig, code in (("TERM", 143), ("HUP", 129)):
            rc, out, err, lines, d = self.restore_test(
                '( trap test_clean EXIT; test_run vault ) & p=$!; sleep 1; kill -%s $p; wait $p; echo "rc=$?"; ls "$DIR"' % sig, src, SLOW="1")
            self.assertIn("rc=%s" % code, out, err)
            self.assertIn("restore-test.missed", out)
            self.assertEqual(read(d, "restore-test.missed").split()[1], "stopped")
            os.remove(os.path.join(d, "restore-test.missed"))
            self.assertNotIn("test-running", out)
            self.assertEqual([x.split()[1] for x in lines], ["cloud"])          # no result for vault
        # a backup that starts while the timer's test runs: the test is stopped, the backup goes on
        # (the stand-in for systemctl stops nothing, so the lock is free when its holder ends: after 3 s here, not 30)
        rc, out, err, _l, d = self.restore_test(hold.replace("sleep 30", "sleep 3") + 'touch "$DIR/test-running"; ACTIVE=1 test_yield && echo got-lock', src)
        self.assertIn("got-lock", out, err)
        self.assertIn("systemctl stop kn-backup-test.service", read(d, "log"))
        # one started by hand is not stopped: the backup waits for it, and says why it does not run when it does not end
        os.remove(os.path.join(d, "log"))
        rc, out, err, _l, d = self.restore_test(hold + 'touch "$DIR/test-running"; YIELD_WAIT=1 test_yield || echo refused; kill $HOLDER', src)
        self.assertIn("refused", out)
        self.assertIn("a restore test is running on this machine: waiting for it", out)
        self.assertIn("a restore test still runs on this machine", err)
        self.assertFalse(os.path.exists(os.path.join(d, "log")))
        # a backup or a restore that runs: waited for, and then it goes on (kiwi-server, 18 Dec 2026: a move failed at it at once)
        rc, out, err, _l, d = self.restore_test('rm -f "$DIR/test-running"; ' + hold.replace("sleep 30", "sleep 1") + "test_yield && echo got-lock", src)
        self.assertIn("a backup or a restore is running on this machine: waiting for it, at most 15 minutes", out, err)
        self.assertIn("got-lock", out, err)

    def test_a_commercial_exit_that_stays_unhealthy_is_started_anew(self):
        text, _ = quadlet.container_unit("km-vpn-client", {
            "image": "gluetun:3", "restart": "unless-stopped", "x-kiwi-health-on-failure": "kill",
            "healthcheck": {"test": ["CMD", "/gluetun-entrypoint", "healthcheck"], "interval": "60s", "retries": 5}},
            {}, {"km-vpn-client": {}})
        self.assertIn('HealthCmd=["/gluetun-entrypoint","healthcheck"]', text)
        self.assertIn("HealthOnFailure=kill", text)
        self.assertIn("Restart=always", text)
        with self.assertRaisesRegex(Exception, "not one of"):
            quadlet.container_unit("x", {"image": "i", "x-kiwi-health-on-failure": "reboot",
                                         "healthcheck": {"test": ["CMD", "true"]}}, {}, {"x": {}})

    def test_a_container_in_anothers_network_lives_and_dies_with_it(self):
        from kiwimodules import quadlet
        text, _ = quadlet.container_unit("km-nginx", {"image": "nginx:1", "network_mode": "service:km-vpn-server", "restart": "always"},
                                         {}, {"km-nginx": {}, "km-vpn-server": {}})
        self.assertIn("BindsTo=km-vpn-server.service", text)
        self.assertNotIn("Requires=km-vpn-server.service", text)
        install = text.split("[Install]", 1)[1]
        self.assertIn("WantedBy=kiwi-stack.target", install)
        self.assertIn("WantedBy=km-vpn-server.service", install)       # its start brings this one back
        host, _ = quadlet.container_unit("km-vpn-server", {"image": "wg:1", "restart": "always"}, {},
                                         {"km-nginx": {"network_mode": "service:km-vpn-server"}, "km-vpn-server": {}})
        self.assertIn("ExecStartPre=-/usr/bin/podman rm -f -i --depend km-vpn-server", host)   # nothing left there blocks it
        self.assertNotIn("--depend", text)

    def test_a_container_keeps_its_hardware_address_over_a_restart(self):
        """The machine and the containers beside it sent to the old one for 25 to 45 s after every restart (kiwi2, 22 Dec
        2026): a fixed one, made from the fixed address, for every container with one."""
        out = self.render("hub-mac", json.loads(json.dumps(MACHINES["hub1"])))
        seen = {}
        for f in sorted(os.listdir(os.path.join(out, "quadlets"))):
            text = read(out, "quadlets/" + f) if f.endswith(".container") else ""
            ip = re.search(r"^IP=([0-9.]+)$", text, re.M)
            mac = re.findall(r"^PodmanArgs=--mac-address=(\S+)$", text, re.M)
            self.assertEqual(len(mac), 1 if ip else 0, f)
            if ip:
                self.assertEqual(mac[0], "02:42:" + ":".join("%02x" % int(x) for x in ip.group(1).split(".")), f)
                self.assertNotIn(mac[0], seen, f)
                seen[mac[0]] = f
        self.assertTrue(seen)
        # in two networks podman takes none, and one without a fixed address keeps podman's
        for nets in ({"a": {"ipv4_address": "172.64.0.2"}, "b": {}}, {"a": {}}):
            text, _ = quadlet.container_unit("x", {"image": "x:1", "networks": nets}, {"a": {}, "b": {}}, {"x": {}})
            self.assertNotIn("mac-address", text)

    def test_the_container_the_mesh_is_routed_through_sets_the_route_at_each_start(self):
        """A master's VPN server restarted alone (by hand, after a crash, by an update) took its stack network
        and the host's route of the mesh with it (lab, 8 Dec 2026: gate's reports stopped). Its unit sets the
        route again after each start; only the container the host routes the mesh through, only on the mesh."""
        post = "ExecStartPost=-/usr/local/bin/kiwi-stack mesh-route"
        out = self.render("hub-route", json.loads(json.dumps(MACHINES["hub1"])))
        self.assertIn(post, read(out, "quadlets/km-vpn-server.container"))
        others = [f for f in os.listdir(os.path.join(out, "quadlets")) if f.endswith(".container") and f != "km-vpn-server.container"]
        self.assertTrue(others)
        for f in others:
            self.assertNotIn(post, read(out, "quadlets/" + f), f)
        via = re.search(r"KS_STACK_MESH_VIA='([^']+)'", read(out, "stack.sh")).group(1)
        self.assertIn("IP=%s\n" % via, read(out, "quadlets/km-vpn-server.container"))
        # a node: through its VPN client
        out = self.render("sh3-route", json.loads(json.dumps(SH3_CLIENT)))
        self.assertIn(post, read(out, "quadlets/kn-vpn-client.container"))
        self.assertNotIn(post, read(out, "quadlets/kn-nginx.container"))
        # nothing routed through it: nothing set
        unit = ("km-vpn-client", {"image": "g:3", "networks": {"s": {"ipv4_address": "172.64.0.2"}}}, {"s": {}},
                {"km-vpn-client": {}})
        self.assertNotIn("ExecStartPost", quadlet.container_unit(*unit)[0])
        self.assertIn(post, quadlet.container_unit(*unit, mesh_via="172.64.0.2")[0])

    def test_a_backup_holds_what_the_modules_declare(self):
        script = read(self.backup_node("backup1"), "kiwi/backup.sh")
        self.assertIn('FREEZE[vault]="kn-vault"', script)
        self.assertIn('FROZEN[vault]=/home/user/docker/kn-vault:/source/home/user/docker/kn-vault', script)
        self.assertIn('FREEZE[paperless]="kn-paperless-db"', script)
        # (and its pg_dumpall, made before the backup, in the same snapshot: kiwi/backup/dumps/<part>)
        self.assertIn("FROZEN[paperless]='paperless_db:/volume/paperless_db\t/home/user/docker/kiwi/backup/dumps/paperless:"
                      '/source/home/user/docker/kiwi/backup/dumps/paperless\t'
                      "/home/user/docker/kiwi/backup/holds/paperless:/source/home/user/docker/kiwi/backup/holds/paperless'", script)
        self.assertIn('EXCLUDE[paperless]=/source/home/user/docker/kn-paperless/data/log', script)
        self.assertIn('SERVICES[vault]="kn-vault"', script)

    def test_a_restore_knows_every_secret_an_app_keeps_in_its_data(self):
        """An app restored from before a rotation: each setting with a `rotate:` command is set in it again, by that command."""
        ms = modules.discover()
        apps = {m.name: [s for s in m.settings if s.rotate == "exec"] for m in ms.modules.values()
                if m.backup and not m.backup.get("no_restore") and any(s.rotate == "exec" for s in m.settings)}
        self.assertLessEqual({"cloud", "immich", "paperless", "firefox-sync"}, set(apps))
        node = {k: v for k, v in SH3["node"].items() if k != "preset"}
        out = self.render("holds1", dict(SH3, node=dict(node, modules=["vpn-client", "reverse-proxy", *apps, "backup"], pub_iface="eth0",
                                                        backup={"server": "https://backup.lychee.home"})))
        script, given = read(out, "kiwi/backup.sh"), [x.split() for x in read(out, "kiwi/backup/secrets").splitlines()]
        self.assertEqual({(m, k) for m, k, _v in given}, {(m, s.key) for m, ss in apps.items() for s in ss})
        self.assertIn(("cloud", "admin_password", base64.b64encode(b"golden-nc-admin").decode()),
                      [(m, k, v.split(":")[1]) for m, k, v in given])
        for module, ss in apps.items():
            self.assertRegex(script, r'FROZEN\[%s\]=.*kiwi/backup/holds/%s' % (module, module))
            for s in ss:
                part = script.split('"%s %s")' % (module, s.key), 1)[1].split("\n            ;;\n", 1)[0]
                self.assertEqual(part.count("            inside "), len(s.rotate_steps), s.key)
                for step in s.rotate_steps:
                    self.assertIn(shlex.quote(step["run"]), part)
        for _m, _k, v in given:         # no value in the script
            self.assertNotIn(base64.b64decode(v.split(":")[1]).decode(), script)
        self.assertEqual(subprocess.run(["bash", "-n"], input=script, text=True).returncode, 0)
        unit = read(out, "host-units/kn-backup.service")
        self.assertLess(unit.index("backup.sh set-secrets"), unit.index("backup.sh due"))

    def test_the_sum_of_a_kept_secret(self):
        """What goes into a backup for it: the same on every machine of the network and after a rotation, and another one for
        another app, setting, value or network."""
        class Network:
            seed, before = b"A" * 32, None

            def has_seed(self):
                return True

            def derive_secret(self, *parts, length=32):        # (the salt is pinned at a rotation)
                return machine.derive_secret(self.before if self.before and parts == ("box", "salt") else self.seed, *parts, length=length)

            def older_secrets(self, _host, _module, _key):
                return ["newest", "v", "oldest", "newest"]
        n = Network()
        held = lambda host="fig", module="immich", key="db_password", value="v": modules.StackSpec(     # noqa: E731
            "node", host, [], secrets=n).held(module, key, value)
        got = held()
        self.assertEqual([base64.b64decode(x.split(":")[1]).decode() for x in got], ["v", "newest", "oldest"])
        self.assertEqual(len({x.split(":")[0] for x in got}), 3)
        n.seed, n.before = b"B" * 32, n.seed
        self.assertEqual(held(host="plum"), got)
        n.before = None
        for other in (held(), held(module="paperless"), held(key="admin_password"), held(value="w")):
            self.assertNotEqual(other[0].split(":")[0], got[0].split(":")[0])
        n.has_seed = lambda: False                          # (without a seed nothing keys them: a password could be guessed from one)
        self.assertEqual((held(), modules.StackSpec("node", "fig", []).held("immich", "db_password", "v")), ([], []))

    def test_after_a_restore_nextcloud_scans_its_files(self):
        """Backlog 210 (kiwi-server, 18 Dec 2026): files uploaded while a backup ran are in its copy's folders but not in
        the database's dump made first; after a restore Nextcloud's files scan takes them in (after_restore: nc_scan),
        once its services run again. A module without after_restore: nothing."""
        import subprocess
        script = read(self.backup_node("backup-ar", modules=("cloud",)), "kiwi/backup.sh")
        self.assertIn("        cloud)\n            nc_scan nextcloud-aio-nextcloud || { rc=$?; echo", script)
        # after the services are up again, and for each app that came back, also when another one did not
        self.assertRegex(script, r' stack_up \|\| rc=1\n(    .*\n){3}    for m in "\$\{back\[@\]\}"; do after_restore "\$m" \|\| rc=1; done\n')
        self.assertIn("php occ files:scan --all", script)
        self.assertEqual(subprocess.run(["bash", "-n"], input=script, text=True).returncode, 0)
        scan = re.search(r"^nc_scan\(\) \{.*?^\}$", script, re.S | re.M).group(0)
        for ready in ("no", "yes"):
            r = subprocess.run(["bash", "-c", scan + """
INSPECT_LIMIT=1
timeout() { shift 3; "$@"; }
sleep() { ((++round)); }
podman() {
    case "$*" in
        *status*) echo '{"installed":true,"maintenance":'$( (( round )) && echo false || echo true )',"needsDbUpgrade":false}' ;;
        *"nc -z"*) [[ $ready == yes && $round -ge 2 ]] ;;
        *files:scan*) echo "scan $round" >&2 ;;
    esac
}
round=0
nc_scan cloud
"""], text=True, capture_output=True, env=dict(os.environ, ready=ready))
            self.assertEqual((r.returncode, r.stderr.strip()), (0, "scan 2") if ready == "yes" else (1, ""), r.stderr)
        plain = read(self.backup_node("backup-nar"), "kiwi/backup.sh")
        self.assertNotIn("nc_scan nextcloud", plain.split("after_restore() {")[1].split("\n}")[0])

    def test_an_app_that_runs_through_its_restore_names_nothing_else(self):
        """Backlog 581: `aside: true` (dns) stops nothing for a backup or a restore. So its block may name no folder, volume or
        container, and the script knows none of its services: nothing in it can stop the machine's DNS."""
        from kiwimodules import modules
        real, seen = modules.Renderer.backup_sources, []

        def sources(r, *a):
            dns = r.ms.get("dns")
            block = dns.backup
            for more in ({"paths": ["/x"]}, {"volumes": ["x"]}, {"frozen": {"containers": ["x"]}}, {"exclude": ["x"]}, {"before": []},
                         {"after_restore": []}, {"aside": "yes"}, {"aside": ""}, {"before": ["{{ '' }}"]}, {"after_restore": ["{{ '' }}"]}):
                dns.backup = dict(block, **more)
                with self.assertRaisesRegex(modules.KiwiError, "aside: true goes with before: and after_restore:"):
                    real(r, *a)
            dns.backup = block
            seen.extend(real(r, *a))
            return real(r, *a)
        host = self.public_hub()
        host["master"]["modules"] = [*host["master"]["modules"], "backup"]
        host["master"]["backup"] = {"server": "https://backup.lychee.home"}
        with mock.patch.object(modules.Renderer, "backup_sources", sources):
            script = read(self.render("aside", host), "kiwi/backup.sh")
        dns = next(s for s in seen if s["name"] == "dns")
        self.assertEqual((dns["services"], dns["freeze"], dns["bulk"]), ([], [], []))
        self.assertEqual(dns["frozen"], ["/home/user/docker/kiwi/backup/dumps/dns:/source/home/user/docker/kiwi/backup/dumps/dns"])
        self.assertIn('SERVICES[dns]=""\n', script)
        self.assertIn('ASIDE[dns]="yes"\n', script)
        self.assertIn('ASIDE[reverse-proxy]=""\n', script)

    def test_a_backup_keeps_the_certificates_of_a_public_site(self):
        host = self.public_hub()
        host["master"]["modules"] = [*host["master"]["modules"], "backup"]
        host["master"]["backup"] = {"server": "https://backup.lychee.home"}
        script = read(self.render("backup9", host), "kiwi/backup.sh")
        self.assertIn("/home/user/docker/km-nginx/letsencrypt:/source/home/user/docker/km-nginx/letsencrypt", script)
        self.assertIn('SERVICES[reverse-proxy]="km-nginx"', script)
        # a machine without public names has none to keep, and the backup would say so every night
        self.assertNotIn("letsencrypt", read(self.backup_node("backup8"), "kiwi/backup.sh"))

    def test_a_backup_holds_sftps_own_folder(self):
        # without sftp_dir and without a download station, sftp serves a folder of its own: it is backed up
        out = self.backup_node("backup2", modules=("sftp",), sftp={"sftp_password": "x"})
        self.assertIn('BULK[sftp]=/home/user/docker/sftp:/source/home/user/docker/sftp', read(out, "kiwi/backup.sh"))

    def test_the_offsite_copy_names_its_folder_apart(self):
        """rclone makes no folder that is part of a WebDAV address: a new one was never made (19 Dec 2026)."""
        with open(os.path.join(ROOT, "modules", "backup-server", "offsite.sh.j2")) as f:
            script = f.read()
        block = script[script.index("        url=${OFFSITE_URL%/}"):script.index("        case $OFFSITE_URL in\n            */remote.php")] \
            + '        echo "RCLONE_CONFIG_KIWI_REMOTE=dav:$folder"\n'
        for address, url, folder in (
                ("https://sd2dav.1und1.de/kiwi", "https://sd2dav.1und1.de", "kiwi"),
                ("https://sd2dav.1und1.de/kiwi/", "https://sd2dav.1und1.de", "kiwi"),
                ("https://host:8443/a/b", "https://host:8443/a", "b"),
                ("https://sd2dav.1und1.de/", "https://sd2dav.1und1.de/", ""),
                ("https://sd2dav.1und1.de", "https://sd2dav.1und1.de", ""),
                ("https://cloud.home/remote.php/dav/files/mira/kiwi", "https://cloud.home/remote.php/dav/files/mira", "kiwi"),
                ("https://cloud.home/remote.php/dav/files/mira", "https://cloud.home/remote.php/dav/files/mira", ""),
                ("https://cloud.home/remote.php/webdav", "https://cloud.home/remote.php/webdav", ""),
                ("https://cloud.home/remote.php/webdav/kiwi", "https://cloud.home/remote.php/webdav", "kiwi"),
                ("https://host/my%20backups", "https://host/my%20backups", "")):
            out = subprocess.run(["bash", "-c", "set -euo pipefail\nOFFSITE_URL='%s'\n%s" % (address, block)], capture_output=True, text=True)
            self.assertEqual(out.stdout.splitlines(), ["RCLONE_CONFIG_DAV_TYPE=webdav", "RCLONE_CONFIG_DAV_URL=" + url,
                                                       "RCLONE_CONFIG_KIWI_REMOTE=dav:" + folder], address + out.stderr)

    def test_a_restore_can_only_empty_the_folders_it_puts_back(self):
        script = read(self.backup_node("backup3"), "kiwi/backup.sh")
        self.assertIn("--target /restore --delete", script)
        self.assertNotIn("--target / ", script)

    def test_a_backup_keeps_its_passwords_in_a_file_only_root_reads(self):
        out = self.backup_node("backup4")
        env = read(out, "kiwi/backup/restic.env")
        self.assertIn("RESTIC_REPOSITORY=rest:https://backup.lychee.home/sh3.home/", env)
        self.assertEqual(os.stat(os.path.join(out, "kiwi/backup/restic.env")).st_mode & 0o777, 0o600)
        secret = dict(line.split("=", 1) for line in env.splitlines())["RESTIC_PASSWORD"]
        self.assertNotIn(secret, read(out, "kiwi/backup.sh"))

    def test_a_backup_runs_at_night_and_not_at_every_apply(self):
        out = self.backup_node("backup5", backup={"server": "https://backup.lychee.home", "at": "04:30"})
        self.assertIn("OnCalendar=*-*-* 04:30:00", read(out, "host-units/kn-backup.timer"))
        self.assertIn("backup.sh due", read(out, "host-units/kn-backup.service"))
        self.assertIn("backup.sh thaw", read(out, "host-units/kn-backup.service"))
        script = read(out, "kiwi/backup.sh")
        self.assertIn('touch "$DIR/restored"', script)         # a restore lets a rebuilt machine back up again
        self.assertIn("kiwi-stack backup --new", script)
        unit = read(out, "host-units/kn-backup.service")
        self.assertIn("Restart=on-failure", unit)
        self.assertIn("StartLimitIntervalSec=0", unit)          # applies restart it; a limit kept the night out
        self.assertNotIn("kiwi-stack start", read(out, "kiwi/backup.sh"))   # it would restart this very unit

    def test_a_backup_needs_a_server_it_can_name(self):
        data = dict(SH3, node=dict(SH3["node"], modules=["vpn-client", "reverse-proxy", "backup"],
                                   backup={"server": "http://nope"}))
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(["render", self.write("b6", data), "-o", os.path.join(self.tmp, "b6.bundle")]), 1)
        self.assertIn("is not a valid value", err.getvalue())

    def test_a_backup_server_knows_each_client_by_the_password_it_derives(self):
        client = dict(line.split("=", 1) for line in read(self.backup_node("backup7"), "kiwi/backup/restic.env").splitlines())
        node = {k: v for k, v in SH3["node"].items() if k in ("vpn_ip", "vpn-client", "reverse-proxy", "pub_iface")}
        node["modules"] = ["vpn-client", "reverse-proxy", "backup-server"]
        node["backup-server"] = {"clients": ["sh3.home", "other.home"]}
        out = self.render("backup8", dict(SH3, node=node))
        lines = dict(line.split(":", 1) for line in read(out, "kn-backup-server/users/htpasswd").splitlines())
        want = "{SHA}" + base64.b64encode(hashlib.sha1(client["RESTIC_REST_PASSWORD"].encode()).digest()).decode()
        self.assertEqual(lines["sh3.home"], want)
        self.assertNotEqual(lines["other.home"], want)
        self.assertNotIn(client["RESTIC_REST_PASSWORD"], read(out, "kn-backup-server/users/htpasswd"))
        # its folder is mounted, not the file, and the file is live: a new client restarts nothing
        self.assertIn("kn-backup-server/users:/kiwi:ro,z", read(out, "docker-compose.yml"))
        self.assertIn("--private-repos --append-only", read(out, "docker-compose.yml"))

    def test_a_backup_store_keeps_an_encrypted_copy_at_another_place(self):
        """backup-server.offsite_url: every night rclone brings a copy of the store up to date in a
        WebDAV folder, encrypted once more (names too) with a key from the seed."""
        node = {k: v for k, v in SH3["node"].items() if k in ("vpn_ip", "vpn-client", "reverse-proxy", "pub_iface")}
        node["modules"] = ["vpn-client", "reverse-proxy", "backup-server"]
        node["backup-server"] = {"clients": ["sh3.home"]}
        out = self.render("offsite-none", dict(SH3, node=node))
        self.assertFalse(os.path.exists(os.path.join(out, "kiwi", "backup-offsite.sh")))       # none unless asked for
        node["backup-server"] = dict(node["backup-server"], offsite_url="https://dav.example.org/kiwi",
                                     offsite_user="me", offsite_password="golden-dav-password", offsite_bwlimit="5M")
        out = self.render("offsite", dict(SH3, node=node))
        env = dict(line.split("=", 1) for line in read(out, "kn-backup-server/offsite.env").splitlines() if "=" in line and not line.startswith("#"))
        self.assertEqual((env["OFFSITE_URL"], env["OFFSITE_USER"], env["OFFSITE_PASS"]), ("https://dav.example.org/kiwi", "me", "golden-dav-password"))
        self.assertGreaterEqual(len(env["OFFSITE_KEY"]), 20)                                   # from the seed
        self.assertEqual(oct(os.stat(os.path.join(out, "kn-backup-server", "offsite.env")).st_mode & 0o777), "0o600")
        script = read(out, "kiwi/backup-offsite.sh")
        self.assertNotIn("golden-dav-password", script)                                        # the password stays in the env file
        self.assertIn("RCLONE_CONFIG_KIWI_TYPE=crypt", script)
        self.assertIn("RCLONE_CONFIG_KIWI_DIRECTORY_NAME_ENCRYPTION=true", script)
        self.assertIn('-v "$data:/data:ro,z"', script)                                           # the store is only read
        self.assertIn('--bwlimit "5M"', script)
        self.assertIn("start=05:30; until=07:00; size=\n", script)                             # a window each night (backlog 472)
        self.assertFalse(os.path.exists(os.path.join(out, "kn-backup-server", "offsite-known_hosts")))
        self.assertIn("RCLONE_CONFIG_DAV_HOST_KEY_ALGORITHMS=ssh-ed25519 ", script)    # not the server's host certificate
        self.assertIn('--exclude "/*/locks/**"', script)
        key = "[dav.example.org]:23 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExample0"
        kept = dict(node["backup-server"], offsite_url="sftp://dav.example.org:23/kiwi", offsite_host_key=key, offsite_size="50G", offsite_until="")
        sftp = self.render("offsite-sftp", dict(SH3, node=dict(node, **{"backup-server": kept})))
        self.assertEqual(read(sftp, "kn-backup-server/offsite-known_hosts"), key + "\n")    # the confirmed one, never another
        self.assertIn("start=05:30; until=; size=50G\n", read(sftp, "kiwi/backup-offsite.sh"))
        # a store installed anew: what the copy holds and the store has not comes back; what it has stays
        fake = os.path.join(self.tmp, "fakert")
        here = os.path.join(self.tmp, "store")
        os.makedirs(os.path.join(here, "data", "lime.home"))
        with open(os.path.join(here, "data", "lime.home", "config"), "w") as f:
            f.write("x")
        with open(os.path.join(here, "offsite.env"), "w") as f:
            f.write("OFFSITE_URL=https://dav.example.org/kiwi\nOFFSITE_USER=me\nOFFSITE_PASS=p\nOFFSITE_KEY=k\n")
        with open(fake, "w") as f:
            # (the record of what a night sends: written there, and read back)
            f.write('#!/bin/bash\ncase "$*" in *"copyto /kiwi/record.new "*) for a; do case $a in *:/kiwi:ro,z) cp "${a%%%%:/kiwi*}/record.new" "%s/record" ;; esac; done ;; '
                    '*"cat kiwi:.gone/sending/"*) cat "%s/record"; exit ;; *"lsf --files-only kiwi:.gone/sending"*) exit 3 ;; esac\n' % (here, here))
            f.write('echo "$*" >> "%s/calls"\ncase "$*" in *"/data --format sp"*) ;; *"--format sp"*) (cd "%s/data" && find . -mindepth 2 -type f -printf "%%s %%P\\n") ;; *lsf*/snapshots*) ;; *" size "*) echo "{\\"count\\":0,\\"bytes\\":0}" ;; '
                    '*"lsf kiwi:"*.home*) printf "config\\ndata/\\nsnapshots/\\n" ;; *lsf*) printf "lime.home/\\nquince.home/\\n" ;; '
                    '*"cat kiwi:lime.home/config"*) printf x ;; *"cat kiwi:quince.home/config"*) printf q ;; '
                    '*"copy kiwi:"*) for a; do case $a in *:/back:z) printf c > "${a%%:/back:z}/config" ;; esac; done ;; '
                    '*obscure*) echo obscured ;; esac\nexit 0\n' % (here, here))
        os.chmod(fake, 0o755)
        test = script
        for line in test.splitlines():
            if line.startswith(("dir=", "data=", "rt=")):
                test = test.replace(line, {"dir": "dir=" + here, "data": "data=" + os.path.join(here, "data"),
                                           "rt": "rt=" + fake}[line.split("=", 1)[0]], 1)
        path = os.path.join(self.tmp, "offsite-test.sh")
        with open(path, "w") as f:
            f.write(test.replace("/run/kiwi-offsite.XXXXXX", os.path.join(self.tmp, "run.XXXXXX"))
                    .replace("/var/lib/kiwi-server/backups/offsite", os.path.join(self.tmp, "nets")))
        r = subprocess.run(["bash", path, "bring-back"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("lime.home: here already, left as it is", r.stdout)
        self.assertIn("quince.home: from the copy", r.stdout)
        with open(os.path.join(here, "calls")) as f:
            calls = f.read()
        self.assertIn("copy kiwi:quince.home /back", calls)
        self.assertNotIn("copy kiwi:lime.home", calls)
        # whole or not at all: it came into a hidden folder and took its name only then
        self.assertTrue(os.path.isdir(os.path.join(here, "data", "quince.home")))
        self.assertFalse(os.path.exists(os.path.join(here, "data", ".quince.home.incoming+")))

        def nightly():
            os.remove(os.path.join(here, "calls"))
            r = subprocess.run(["bash", path], capture_output=True, text=True)
            with open(os.path.join(here, "calls")) as f:
                return r, f.read()
        # the copy holds a repository this store has not (a store installed anew): nothing is deleted there
        import shutil as sh
        sh.rmtree(os.path.join(here, "data", "quince.home"))
        r, calls = nightly()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertLess(calls.index("mkdir kiwi:"), calls.index("lsf --dirs-only"))     # an account is empty at first
        self.assertNotIn(" lsf -R --files-only kiwi: --filter-from ", calls)                                 # (no deletions there)
        self.assertIn("holds what this store has not (quince.home): nothing is deleted there", r.stdout)
        # both here, the same repositories: brought up to date, what was pruned here goes there too
        os.makedirs(os.path.join(here, "data", "quince.home"))
        with open(os.path.join(here, "data", "quince.home", "config"), "w") as f:
            f.write("q")
        r, calls = nightly()
        self.assertIn(" lsf -R --files-only kiwi: --filter-from /kiwi/rules", calls)      # (what this store had not goes into .gone)
        self.assertIn('/.*/**', calls)                                  # (one coming back is not brought there)
        # a folder without a repository: the copy keeps that machine's backups, and nothing is deleted there
        os.remove(os.path.join(here, "data", "quince.home", "config"))
        r, calls = nightly()
        self.assertNotIn(" lsf -R --files-only kiwi: --filter-from ", calls)
        self.assertIn("/quince.home/**", calls)
        self.assertIn("quince.home: the folder here holds no repository, the copy keeps its own", r.stdout)
        # another repository under a name the copy has (a machine installed anew began an empty one): left out, and said
        with open(os.path.join(here, "data", "quince.home", "config"), "w") as f:
            f.write("new")
        r, calls = nightly()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("NOT in the copy: the backups of quince.home", r.stdout)
        self.assertIn("/quince.home/**", calls)
        # while one comes back (the lock), tonight's copy waits
        import fcntl
        with open(path) as f:
            text = f.read()
        self.assertIn("flock -w 1200 8", text)                             # (a prune by the control node: twenty minutes at most)
        with open(path, "w") as f:
            f.write(text.replace("flock -w 1200 8", "flock -w 1 8"))
        with open(os.path.join(here, "offsite.lock"), "w") as lk:
            fcntl.flock(lk, fcntl.LOCK_EX)
            r = subprocess.run(["bash", path], capture_output=True, text=True)
        self.assertIn("tonight's copy waits", r.stdout)
        # a store installed anew asks once by itself: one with a repository of its own is left alone; an empty one gets
        # everything back, then this machine's backup job restores its apps; afterwards nothing is asked again
        done = os.path.join(here, "offsite-first")
        sbin = os.path.join(self.tmp, "sbin")
        os.makedirs(sbin)
        with open(os.path.join(sbin, "systemctl"), "w") as f:
            f.write('#!/bin/sh\necho "systemctl $*" >> "%s/calls"\n' % here)
        os.chmod(os.path.join(sbin, "systemctl"), 0o755)

        def first(answers=True):
            for gone in (os.path.join(here, "calls"), os.path.join(here, "offsite-last")):
                if os.path.exists(gone):
                    os.remove(gone)
            with open(fake) as f:
                good = f.read()
            if not answers:
                with open(fake, "w") as f:
                    f.write(good.replace("*lsf*) printf", "*lsf*) exit 3; printf"))
            r = subprocess.run(["bash", path, "first"], capture_output=True, text=True, env=dict(os.environ, PATH=sbin + ":" + os.environ["PATH"]))
            with open(fake, "w") as f:
                f.write(good)
            with contextlib.suppress(OSError), open(os.path.join(here, "calls")) as f:
                return r, f.read()
            return r, ""
        r, calls = first()
        self.assertEqual((r.returncode, os.path.exists(done)), (0, True), r.stdout + r.stderr)
        self.assertNotIn("copy kiwi:", calls)
        for left in ("data/lime.home", "data/quince.home"):
            sh.rmtree(os.path.join(here, left))
        os.remove(done)
        r, calls = first(answers=False)             # the other place is away: tried again (the unit), nothing is called done
        self.assertEqual((r.returncode, os.path.exists(done)), (1, False), r.stdout)
        # one of the two does not come: the next try goes on with it, also after a night's copy in between
        with open(fake) as f:
            good = f.read()
        with open(fake, "w") as f:
            f.write(good.replace("#!/bin/sh\n", '#!/bin/sh\ncase "$*" in *"copy kiwi:quince.home"*) exit 5 ;; esac\n', 1)
                    .replace("#!/bin/bash\n", '#!/bin/bash\ncase "$*" in *"copy kiwi:quince.home"*) exit 5 ;; esac\n', 1))
        with open(fake) as f:
            self.assertNotEqual(f.read(), good)
        r, calls = first()
        self.assertEqual((r.returncode, os.path.exists(done)), (1, False), r.stdout)
        self.assertTrue(os.path.isdir(os.path.join(here, "data", "lime.home")))
        self.assertNotIn("systemctl start", calls)
        with open(os.path.join(here, "data", "lime.home", "config"), "w") as f:
            f.write("l")
        with open(fake, "w") as f:
            f.write(good)
        r, calls = first()
        self.assertEqual((r.returncode, os.path.exists(done)), (0, True), r.stdout)
        self.assertIn("copy kiwi:quince.home /back", calls)
        self.assertNotIn("copy kiwi:lime.home /back", calls)
        self.assertIn("systemctl start --no-block kn-backup.service", calls)
        self.assertFalse(os.path.exists(os.path.join(here, "offsite-pending")))
        for left in ("data/lime.home", "data/quince.home"):
            sh.rmtree(os.path.join(here, left))
        os.remove(done)
        r, calls = first()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("holds lime.home quince.home: they come back", r.stdout)
        self.assertIn("copy kiwi:lime.home /back", calls)
        self.assertIn("copy kiwi:quince.home /back", calls)
        self.assertIn("systemctl start --no-block kn-backup.service", calls)
        self.assertTrue(os.path.isdir(os.path.join(here, "data", "lime.home")))
        r, calls = first()
        self.assertEqual((r.returncode, calls.count("lsf")), (0, 0))
        unit = read(out, "host-units/kn-backup-offsite-first.service")
        self.assertIn("backup-offsite.sh first", unit)
        self.assertIn("ConditionPathExists=|!", unit)
        timer = read(out, "host-units/kn-backup-offsite.timer")
        self.assertIn("OnCalendar=*-*-* 05:30:00", timer)
        self.assertTrue(os.path.isfile(os.path.join(out, "host-units", "kn-backup-offsite.service")))
        if shutil.which("shellcheck"):
            r = subprocess.run(["shellcheck", "-S", "warning", os.path.join(out, "kiwi", "backup-offsite.sh")], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout)
        # an address without the account: refused
        node["backup-server"] = {"clients": ["sh3.home"], "offsite_url": "https://dav.example.org/kiwi"}
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertNotEqual(cli.main(["render", self.write("offsite-bad", dict(SH3, node=node)), "-o", os.path.join(self.tmp, "ob.bundle")]), 0)
        self.assertIn("needs offsite_user and offsite_password", err.getvalue())
        # a line break, a space or a leading dash in the address or the user: refused (the script and its env file are lines),
        # and so is a size in units no provider sells
        for bad in ({"offsite_url": "https://dav.example.org/kiwi\necho INJECTED"}, {"offsite_url": "sftp://-oProxyCommand=x/kiwi"},
                    {"offsite_user": "me\nRCLONE_CONFIG_DAV_KNOWN_HOSTS_FILE="}, {"offsite_user": "a b"}, {"offsite_size": "500M"},
                    {"clients": ["sh3.home", ".old"]}):       # (the nightly copy leaves out what starts with a dot)
            node["backup-server"] = dict({"clients": ["sh3.home"], "offsite_url": "sftp://box.example.org:23/kiwi", "offsite_user": "me",
                                          "offsite_password": "p"}, **bad)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertNotEqual(cli.main(["render", self.write("offsite-bad", dict(SH3, node=node)), "-o", os.path.join(self.tmp, "ob.bundle")]), 0, bad)

    def tang_node(self, name, **settings):
        node = {k: v for k, v in SH3["node"].items() if k in ("vpn_ip", "vpn-client", "reverse-proxy", "pub_iface")}
        node["modules"] = ["vpn-client", "reverse-proxy", "tang"]
        node.update(settings)
        return self.render(name, dict(SH3, node=node))

    def test_a_ring_is_a_server_with_a_port_and_keys_of_its_own(self):
        out = self.tang_node("tang1", tang={"rings": {"infra": "7500", "emergency": "7501"}})
        compose = read(out, "docker-compose.yml")
        self.assertIn("kn-tang-infra:", compose)
        self.assertIn("kn-tang-emergency:", compose)
        self.assertIn("7501:7500", compose)
        self.assertIn("/home/user/docker/kn-tang/emergency:/db:z", compose)
        stack = read(out, "stack.sh")
        self.assertIn("kn-tang/infra", stack)
        self.assertIn("kn-tang/emergency", stack)
        self.assertIn("7500/tcp", stack)
        self.assertIn("7501/tcp", stack)

    def test_the_mesh_reaches_a_ring_through_the_hosts_port(self):
        rules = read(self.tang_node("tang4", tang={"rings": {"infra": "7500", "b": "7501"}}), "kn-vpn-client/post-rules.txt")
        self.assertIn("-d 10.8.0.25 -p tcp -m multiport --dports 7500,7501 -j DNAT --to-destination 172.128.0.1", rules)
        self.assertIn("-i tun0 -m conntrack --ctstate DNAT -j ACCEPT", rules)

    def test_tang_forwards_at_most_fifteen_ports_per_rule(self):
        for home, away in ((8, 8), (16, 0), (20, 20)):
            with self.subTest(home=home, away=away):
                rings = {"ring%02d" % i: str(7500 + i) for i in range(home)}
                public = {"ring%02d" % i: str(7600 + i) for i in range(away)}
                out = self.tang_node("batch%d" % home, tang=dict(rings=rings, public=public))
                rules = read(out, "kn-vpn-client/post-rules.txt")
                ports = list(rings.values()) + list(public.values())
                self.assertEqual(re.findall(r"^iptables -t nat -A PREROUTING -d 10\.8\.0\.25 -p tcp -m multiport "
                                            r"--dports (\S+) -j DNAT --to-destination 172\.128\.0\.1$", rules, re.M),
                                 [",".join(ports[i:i + 15]) for i in range(0, len(ports), 15)])

    def test_a_public_tang_server_is_a_container_and_a_folder_of_its_own(self):
        """tang.public (kiwi-server backlog 461): what the Internet reaches has none of the machines' keys, and the machines' Tang server
        stays as it was."""
        rings = {"infra": "7500", "b": "7501"}
        plain, out = (self.tang_node(n, tang=t) for n, t in (("tangp0", {"rings": rings}), ("tangp1", {"rings": rings, "public": {"infra": "7590"}})))
        before, now = (yaml.safe_load(read(x, "docker-compose.yml"))["services"] for x in (plain, out))
        self.assertEqual({k: v for k, v in now.items() if k != "kn-tang-infra-public"}, before)
        public = now["kn-tang-infra-public"]
        self.assertEqual(public.get("entrypoint"), ["/bin/sh"])
        self.assertEqual(public.get("command"), ["/public.sh"])
        self.assertEqual(public["ports"], ["7590:7500"])
        self.assertEqual([v.split(":")[0] for v in public["volumes"]], ["/home/user/docker/kn-tang/infra-public", "/home/user/docker/kiwi/tang/public.sh"])
        self.assertFalse([k for k, v in now.items() if k != "kn-tang-infra-public" and "infra-public" in str(v)])
        self.assertEqual((public["cap_drop"], public["read_only"], public["security_opt"]), (["ALL"], True, ["no-new-privileges"]))
        self.assertNotIn("NET_ADMIN", public["cap_add"])
        self.assertNotIn("kiwi/tang", read(plain, "stack.sh"))
        stack = read(out, "stack.sh")
        self.assertIn("kn-tang/infra-public", stack)
        self.assertIn("7590/tcp", stack)
        self.assertIn("--dports 7500,7501,7590 -j DNAT --to-destination 172.128.0.1", read(out, "kn-vpn-client/post-rules.txt"))
        name = "kn-tang-infra-public.container"
        self.assertEqual([d for d, _, files in os.walk(out) if name in files], [os.path.join(out, "quadlets")])
        unit = read(out, "quadlets/" + name).splitlines()
        self.assertIn("PodmanArgs=--pids-limit=700", unit)
        # (a restore of an older backup takes its folder away. Without the machines' one a disk is not mounted, and it makes none)
        self.assertEqual([x for x in unit if x.startswith("ExecStartPre=") and "kn-tang" in x],
                         ["ExecStartPre=/usr/bin/test -d /home/user/docker/kn-tang/infra", "ExecStartPre=/usr/bin/mkdir -p /home/user/docker/kn-tang/infra-public"])
        self.assertIn("PodmanArgs=--entrypoint=/bin/sh", unit)
        self.assertIn("Exec=/public.sh", unit)

    def test_what_a_public_tang_server_may_not_be(self):
        def said(name, data):
            with contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(cli.main(["render", self.write(name, data), "-o", os.path.join(self.tmp, name + ".bundle")]), 1, name)
            return err.getvalue()
        node = lambda **tang: dict(SH3, node=dict({k: v for k, v in SH3["node"].items() if k in ("vpn_ip", "vpn-client", "reverse-proxy", "pub_iface")},      # noqa: E731
                                                  modules=["vpn-client", "reverse-proxy", "tang"], tang=tang))
        self.assertIn("only Tang servers of this machine", said("tangx1", node(rings={"infra": "7500"}, public={"other": "7590"})))
        self.assertIn("Rename that Tang server and bind its disks again: with a new name it has new keys", said("tangx2", node(rings={"infra": "7500", "infra-public": "7501"}, public={"infra": "7590"})))
        self.assertIn("7500", said("tangx3", node(rings={"infra": "7500"}, public={"infra": "7500"})))
        gate = json.loads(json.dumps(MACHINES["hub1"]))
        gate["master"].update(modules=gate["master"]["modules"] + ["tang"], tang={"rings": {"away": "7501"}, "public": {"away": "7590"}})
        self.assertIn("a master, which holds no Tang keys", said("tangx4", gate))
        # a master's forward: never the machines' Tang server, and never one public port for both
        for i, (public, words) in enumerate((({"7700": "10.8.0.25:7500"}, "never public"), ({"7600": "10.8.0.25:7590"}, "Use another public port"),
                                             ({"7700": "lychee:7590"}, "is not a valid value"), ({"7700": "10.8.0.256:7590"}, "is not a valid value"),
                                             ({"7700": "192.168.50.30:7590"}, "a VPN address of this network"))):
            gate = json.loads(json.dumps(MACHINES["gate"]))
            gate["master"]["vpn-server"].update(unlock_relay={"7600": "10.8.0.25:7500"}, unlock_public=public)
            self.assertIn(words, said("tangy%d" % i, gate))

    def test_a_public_port_is_the_number_that_was_checked(self):
        """07590 is an octal number for iptables, which refuses it: the whole VPN server stayed closed."""
        out = self.relay_master("relayz", unlock_relay={"7600": "10.8.0.25:7500"}, unlock_public={"07700": "10.8.0.25:07590", "007701": "10.8.0.26:7590"},
                                unlock_public_closed=["007700"])
        for f in ("km-vpn-server/start.sh", "docker-compose.yml", "stack.sh", "km-vpn-server/public.ports"):
            self.assertNotRegex(read(out, f), r"(?<![0-9])0+7[57][0-9]{2}(?![0-9])", f)
        self.assertEqual(read(out, "km-vpn-server/public.ports"), "7701\n")
        # The names of Tang servers are no numbers: 01 and 1 are two
        out = self.tang_node("tangn", tang={"rings": {"01": "7500", "1": "7501"}, "public": {"01": "07590"}})
        services = yaml.safe_load(read(out, "docker-compose.yml"))["services"]
        self.assertEqual((services["kn-tang-01-public"]["ports"], "kn-tang-1-public" in services), (["7590:7500"], False))
        out = self.tang_node("tangz", tang={"rings": {"infra": "7500"}, "public": {"infra": "07590"}})
        self.assertEqual(yaml.safe_load(read(out, "docker-compose.yml"))["services"]["kn-tang-infra-public"]["ports"], ["7590:7500"])
        self.assertIn("--dports 7500,7590 ", read(out, "kn-vpn-client/post-rules.txt"))
        self.assertRegex(read(out, "stack.sh"), r"(?<![0-9])7590/tcp")

    def test_a_public_part_outlives_an_error_of_its_listener(self):
        """By set -e its loop ended with it, then the container, and every key in its memory was gone."""
        script = read(self.tang_node("tangserve", tang={"rings": {"infra": "7500"}, "public": {"infra": "7590"}}), "kiwi/tang/public.sh")
        runs = os.path.join(tempfile.mkdtemp(dir=self.tmp), "runs")
        r = subprocess.run(["bash", "-c", "set -eu\nONE=x\nsaid() { cat; }\nsetpriv() { echo ran >> %s; return 1; }\nsleep() { [ \"$(wc -l < %s)\" -lt 3 ] || exit 0; }\n%s\nserve"
                            % (runs, runs, function(script, "serve"))], capture_output=True, text=True, timeout=20)
        self.assertEqual((read(os.path.dirname(runs), "runs"), r.stderr), ("ran\n" * 3, ""))

    def test_without_the_switch_an_older_renderer_takes_these_modules(self):
        """KIWI_MODULES_HOME: the checks of the public ports name filters that only this release has."""
        env = modules._jinja()
        with mock.patch.dict(env.filters), mock.patch.object(modules, "_COMPILED", {}), mock.patch.object(modules, "_EXPRESSIONS", {}):
            for name in ("port_number", "tang_destination"):
                del env.filters[name]
            self.tang_node("tango", tang={"rings": {"infra": "7500"}})
            self.relay_master("relayo", unlock_relay={"7600": "10.8.0.25:7500"})

    def test_a_master_publishes_the_port_of_a_public_tang_server(self):
        out = self.relay_master("relayp", unlock_relay={"7600": "10.8.0.25:7500"}, unlock_public={"7700": "10.8.0.25:7590"})
        self.assertEqual(read(out, "km-vpn-server/public.ports"), "7700\n")
        shut = self.relay_master("relays", unlock_relay={"7600": "10.8.0.25:7500"}, unlock_public={"7700": "10.8.0.25:7590"}, unlock_public_closed=["7700"])
        self.assertEqual(read(shut, "km-vpn-server/public.ports").strip(), "")                   # closed, and nothing else changes: no restart
        for bundle in (out, shut):
            live = re.search(r"^KS_STACK_LIVE=\((.*)\)$", read(bundle, "stack.sh"), re.M)
            self.assertIsNotNone(live)
            self.assertIn("km-vpn-server/public.ports", shlex.split(live.group(1)))
        self.assertEqual([read(shut, f) for f in ("docker-compose.yml", "km-vpn-server/start.sh")], [read(out, f) for f in ("docker-compose.yml", "km-vpn-server/start.sh")])
        ports = " ".join(yaml.safe_load(read(out, "docker-compose.yml"))["services"]["km-vpn-server"]["ports"])
        self.assertIn("7600:7600/tcp", ports)
        self.assertIn("7700:7700/tcp", ports)
        self.assertIn("7700/tcp", read(out, "stack.sh"))
        script = read(out, "km-vpn-server/start.sh")
        self.assertEqual(subprocess.run(["sh", "-n", os.path.join(out, "km-vpn-server/start.sh")]).returncode, 0)
        self.assertLess(script.index("-j KIWI_PUBLIC"), script.index("iptables -A FORWARD -o wg0 -j ACCEPT"))
        self.assertFalse(os.path.exists(os.path.join(self.relay_master("relayq", unlock_relay={"7600": "10.8.0.25:7500"}), "km-vpn-server/public.ports")))

    def test_a_connection_to_a_public_tang_server_ends_by_itself(self):
        self.check_public_connection(["bash"])

    @unittest.skipUnless(shutil.which("busybox"), "The Tang shell test needs BusyBox.")
    def test_a_public_connection_ends_in_busybox_sh(self):
        self.check_public_connection(["busybox", "sh"])

    def check_public_connection(self, shell):
        """Without a signal: on Debian 13 AppArmor lets no process in there send one, and idle connections stayed (tests/tang-public.sh)."""
        script = read(self.tang_node("tangi", tang={"rings": {"infra": "7500"}, "public": {"infra": "7590"}}), "kiwi/tang/public.sh")
        self.assertNotIn("exec timeout", script)
        one = script[script.index("\nONE='\n") + 7:script.index("one 2>/dev/null | /usr/libexec/tangd /db'")]
        self.assertNotIn("'", one)
        got = os.path.join(tempfile.mkdtemp(dir=self.tmp), "got")

        def ask(text):
            """What tangd reads of it, and after how many seconds its input ends, while the other side holds the connection."""
            r, w = os.pipe()
            os.write(w, text)
            began = time.monotonic()
            p = subprocess.Popen(shell + ["-c", one + "one 2>/dev/null | cat > " + shlex.quote(got)], stdin=r)
            try:
                self.assertEqual(p.wait(timeout=8), 0)
            finally:
                p.kill()
                p.wait()
                os.close(r)
                os.close(w)
            with open(got, "rb") as f:
                return f.read(), time.monotonic() - began
        body = b'{"alg":"ECMR","x":"a"}\n'
        post = b"POST /rec/abc HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n"
        for text in (b"GET /adv HTTP/1.1\r\nHost: x\r\n\r\n", post % len(body) + body, post % (len(body) - 1) + body[:-1], post % 46 + body + body):
            said, took = ask(text)
            self.assertEqual(said, text)
            self.assertLess(took, 3)
        self.assertEqual(ask(post % len(body) + body + post % 3 + b"abc")[0], post % len(body) + body)          # one question a connection
        for text in (b"", b"GET /adv HTTP/1.1\r\nHost: x\r\n", post % 9000 + b"x", post % 400 + body):
            said, took = ask(text)
            self.assertAlmostEqual(took, 5, delta=0.6, msg=(shell, text))
        self.assertNotIn(b"xxx", ask(b"x" * 5000)[0])
        self.assertNotIn(b"\r\n\r\n", ask(post.replace(b"%d", b"99999") + b"x")[0])                             # (no question has so much)

    def test_the_log_of_a_public_tang_server_has_the_laptops_questions_only(self):
        script = read(self.tang_node("tangl", tang={"rings": {"infra": "7500"}, "public": {"infra": "7590"}}), "kiwi/tang/public.sh")
        self.assertEqual(subprocess.run(["sh", "-n"], input=script, text=True).returncode, 0)
        db = tempfile.mkdtemp(dir=self.tmp)
        mine, other = "NXmWyPmHIfSKvhK6ehe7qk-lPIw9UwBKnjws1DA014k", "R6yH-gOpLq2vdoIszmJe6rmYQdyDqdUZjwEOZRhjB6Q"
        os.symlink("/dev/shm/kiwi/quince.jwk", os.path.join(db, "." + mine + ".jwk"))
        with open(os.path.join(db, other + ".jwk"), "w"):
            pass
        asked = "<unknown> POST /rec/%s => 404 (../src/tangd.c:154)"
        cut = "<unknown> POST /rec/%sCannot load JSON file (/db/.%s.jwk); skipping" % (mine, mine)
        lines = [asked % mine, asked % other, cut, "<unknown> GET /adv => 200 (../src/tangd.c:101)", "GET /" + "x" * 5000, asked % "../../etc/passwd", asked % "", "nc: bind: Address in use"]
        body = function(script, "said").replace("/db/", db + "/")
        r = subprocess.run(["bash", "-c", "set -eu\nonce() { :; }\n" + body + "\nsaid"], input="\n".join(lines) + "\n", capture_output=True, text=True, timeout=20)
        self.assertEqual((r.returncode, r.stderr, r.stdout.splitlines()), (0, "", [lines[0], cut, lines[-1]]))

    def test_a_key_that_a_person_opened_goes_after_its_first_answer(self):
        """Unlock disk away from home: 20 s (here 1 s) after the laptop's first question its key is out again. Automatic stays."""
        script = read(self.tang_node("tango", tang={"rings": {"infra": "7500"}, "public": {"infra": "7590"}}), "kiwi/tang/public.sh")
        self.assertIn("\nONCE=20\n", script)
        d = tempfile.mkdtemp(dir=self.tmp)
        db, ram = os.path.join(d, "db"), os.path.join(d, "ram")
        os.makedirs(db)
        os.makedirs(ram)
        thp = {n: (c * 43) for n, c in (("quince", "q"), ("fig", "f"), ("lime", "l"), ("lime.old", "o"))}
        for n, t in thp.items():
            os.symlink("/dev/shm/kiwi/%s.jwk" % n, os.path.join(db, "." + t + ".jwk"))
        body = "\n".join(function(script, f) for f in ("once", "said")).replace("/db/", db + "/").replace("/dev/shm/kiwi", ram)

        def there():
            return sorted(x for x in os.listdir(ram) if not x.startswith("."))

        def asked(*names, then=""):
            line = "".join("<unknown> POST /rec/" + thp[n] for n in names) + " => 200 (../src/tangd.c:185)"        # (two at once: one line)
            r = subprocess.run(["bash", "-c", "set -eu\nONCE=1\n%s\nsaid <<< %s\n%s\nwait" % (body, shlex.quote(line), then)], capture_output=True, text=True, timeout=30)
            self.assertEqual((r.returncode, r.stderr), (0, ""))

        def put(**files):
            for n, text in files.items():
                with open(os.path.join(ram, n.replace("__", ".")), "w") as f:
                    f.write(text)
        put(quince__jwk="k", quince__min="500\n", fig__jwk="k", may="fig\n")
        asked("fig", then="ls %s > %s/seen" % (ram, d))
        self.assertEqual(there(), ["fig.jwk", "may", "quince.jwk", "quince.min"])               # Automatic: as it was
        asked("quince", then="ls %s > %s/seen" % (ram, d))
        with open(os.path.join(d, "seen")) as f:
            self.assertIn("quince.jwk", f.read())                                                # it is there while Clevis asks again
        self.assertEqual(there(), ["fig.jwk", "may"])
        put(quince__jwk="k", quince__min="800\n")
        asked("quince", then="echo 900 > %s/quince.min" % ram)                                   # Unlock disk pressed again meanwhile
        self.assertEqual(there(), ["fig.jwk", "may", "quince.asked", "quince.jwk", "quince.min"])
        asked("quince")
        self.assertEqual(there(), ["fig.jwk", "may"])
        put(lime__jwk="k", lime__min="500\n", lime__old__jwk="k", lime__old__min="500\n")
        asked("fig", "lime.old")                                                                 # the key before a new one: both go
        self.assertEqual(there(), ["fig.jwk", "may"])
        asked("quince")                                                                          # On demand, nobody opened it: nothing to count
        self.assertEqual(there(), ["fig.jwk", "may"])

    def relay_master(self, name, **vpn):
        data = json.loads(json.dumps(MACHINES["gate"]))
        data["master"]["vpn-server"].update(vpn)
        return self.render(name, data)

    def test_a_master_relays_a_ring_only_past_its_gate(self):
        out = self.relay_master("relay1", unlock_relay={"7500": "10.8.0.25:7500"})
        script = read(out, "km-vpn-server/start.sh")
        self.assertIn("-t nat -A PREROUTING -i eth0 -p tcp --dport 7500 -j DNAT --to-destination 10.8.0.25:7500", script)
        self.assertIn("wg show wg0 endpoints", script)
        # the gate and its DROP come before the accept of everything towards wg0
        self.assertLess(script.index("-j KIWI_RELAY"), script.index("iptables -A FORWARD -o wg0 -j ACCEPT"))
        self.assertLess(script.index("--ctstate NEW -j DROP"), script.index("iptables -A FORWARD -o wg0 -j ACCEPT"))
        self.assertIn("7500:7500/tcp", read(out, "docker-compose.yml"))
        self.assertIn("7500/tcp", read(out, "stack.sh"))

    def test_a_master_runs_plain_wireguard_from_the_networks_data(self):
        out = self.relay_master("plain1")
        self.assertEqual(read(out, "km-vpn-server/wg0.conf"), SERVER)
        run = read(out, "km-vpn-server/run.sh")
        self.assertIn('wg-quick up "$from"', run)
        self.assertIn('if from=$(to_load) && stripped=$(wg-quick strip "$from") && grep -qE \'^[[:blank:]]*PrivateKey[[:blank:]]*=[[:blank:]]*[^[:blank:]]\' <<< "$stripped" \\\n'
                      '     && wg syncconf wg0 <(printf \'%s\\n\' "$stripped"); then', run)
        compose = yaml.safe_load(read(out, "docker-compose.yml"))["services"]["km-vpn-server"]
        self.assertEqual((compose["entrypoint"], compose["command"]), ("/bin/bash", ["/etc/wireguard/run.sh"]))
        self.assertFalse([e for e in compose["environment"] if e.startswith(("PASSWORD=", "WG_"))])
        self.assertFalse([p for p in compose["ports"] if "51821" in p])
        self.assertIn("51820/udp", " ".join(compose["ports"]))
        self.assertIn("ip route replace", read(out, "km-vpn-server/start.sh"))
        nginx = read(out, "km-nginx/nginx.conf")
        self.assertNotIn("server_name wg.gate", nginx)
        self.assertIn("server_name pihole.gate.home", nginx)
        self.assertNotIn("51821", vpn_rules(out))

    def test_a_master_without_a_relay_stays_as_it_was(self):
        out = self.relay_master("relay2")
        self.assertNotIn("KIWI_RELAY", read(out, "km-vpn-server/start.sh"))

    def test_the_wireguard_server_is_not_restored_from_over_its_own_mesh(self):
        data = json.loads(json.dumps(MACHINES["gate"]))
        data["master"]["modules"] = ["vpn-client", "vpn-server", "dns", "reverse-proxy", "backup"]
        data["master"]["backup"] = {"server": "https://backup.lychee.home"}
        script = read(self.render("norestore1", data), "kiwi/backup.sh")
        self.assertIn('NO_RESTORE[vpn-server]="it carries the mesh', script)
        self.assertIn("is not restored from here", script)
        self.assertLess(script.index("is not restored from here"), script.index("take_down \"$m\""))

    def test_a_restore_brings_back_what_shares_a_network(self):
        script = read(self.backup_node("norestore2"), "kiwi/backup.sh")
        self.assertIn("systemctl start kiwi-stack.target", script)    # not kiwi-stack start: it restarts this unit

    def test_a_relay_needs_a_mesh_address_and_port(self):
        data = json.loads(json.dumps(MACHINES["gate"]))
        for i, to in enumerate(("papaya:7500", "10.8.0.256:7500", "10.8.0:7500")):       # (the firewall takes none, and the whole VPN stayed closed)
            data["master"]["vpn-server"]["unlock_relay"] = {"7500": to}
            with contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(cli.main(["render", self.write("relay3%d" % i, data), "-o", os.path.join(self.tmp, "relay3.bundle")]), 1)
            self.assertIn("is not a valid value", err.getvalue(), to)

    def test_the_infra_ring_is_the_default(self):
        self.assertIn("kn-tang-infra:", read(self.tang_node("tang2"), "docker-compose.yml"))

    def test_a_backup_keeps_the_rings_keys(self):
        out = self.backup_node("tang3", modules=("tang",))
        self.assertIn('BULK[tang]=/home/user/docker/kn-tang:/source/home/user/docker/kn-tang', read(out, "kiwi/backup.sh"))

    def test_ldap_is_for_apps_on_the_container_network_and_xmpp_keeps_its_accounts(self):
        node = dict(SH3, node={"modules": ["vpn-client", "reverse-proxy", "accounts", "xmpp"], "reverse-proxy": TLS})
        _, off = self.stack_of(node)
        node["node"]["accounts"] = {"ldap": True}
        _, on = self.stack_of(node)
        self.assertEqual(off.files["kn-xmpp/ejabberd.yml"], on.files["kn-xmpp/ejabberd.yml"])
        self.assertNotIn("ldapbindaddress", off.files["kn-accounts/server.toml"][0])
        port = re.search(r'ldapbindaddress = "0.0.0.0:(\d+)"', on.files["kn-accounts/server.toml"][0])[1]
        self.assertNotIn("ports", on.compose["services"]["kn-accounts"])
        app = modules.discover().get("accounts").as_dict()
        self.assertNotIn("XMPP", app["description"])
        self.assertIn(port, next(s["help"] for s in app["settings"] if s["key"] == "ldap"))

    def test_the_extra_containers_can_be_left_out(self):
        compose = read(self.apps_node("apps3", immich={"machine_learning": False}, paperless={"office_documents": False}),
                       "docker-compose.yml")
        self.assertIn("IMMICH_MACHINE_LEARNING_ENABLED=false", compose)
        for name in ("kn-immich-ml:", "kn-paperless-tika:", "kn-paperless-gotenberg:", "PAPERLESS_TIKA_ENABLED"):
            self.assertNotIn(name, compose)

    def test_a_new_nextcloud_gets_end_to_end_encryption(self):
        self.assertIn("end_to_end_encryption", read(self.render("e2e1", SH3), "docker-compose.yml"))

    def test_a_node_on_this_lan_answers_with_its_lan_address(self):
        data = dict(MACHINES["m1"], dns_records=[["10.8.0.1", "gate.home"], ["10.8.0.25", "sh3.home"], ["10.8.0.25", "cloud.sh3.home"]],
                    lan_addresses={"10.8.0.25": "192.168.1.25"})
        out = self.render("lan1", data)
        with open(os.path.join(out, "kn-pihole", "names", "kiwi.hosts")) as f:
            compose = f.read()
        self.assertIn("192.168.1.25 sh3.home", compose)
        self.assertIn("192.168.1.25 cloud.sh3.home", compose)
        self.assertIn("10.8.0.1 gate.home", compose)          # not on this LAN: still the mesh
        self.assertNotIn("10.8.0.25 sh3.home", compose)
        with open(os.path.join(out, "stack.sh")) as f:
            stack = f.read()
        self.assertIn("192.168.1.25 sh3.home", stack)         # the host's own /etc/hosts
        self.assertIn("10.8.0.1 gate.home", stack)
        # a name whose service answers at the mesh address only keeps it, also on this LAN
        data = dict(data, dns_records=data["dns_records"] + [["10.8.0.25", "jabber.sh3.home"]], mesh_only=["jabber.sh3.home"])
        out = self.render("lan2", data)
        with open(os.path.join(out, "kn-pihole", "names", "kiwi.hosts")) as f:
            compose = f.read()
        self.assertIn("10.8.0.25 jabber.sh3.home", compose)
        self.assertIn("192.168.1.25 cloud.sh3.home", compose)
        with open(os.path.join(out, "stack.sh")) as f:
            self.assertIn("10.8.0.25 jabber.sh3.home", f.read())

    def test_an_empty_blocklist_is_fetched_again(self):
        """Pi-hole's own fetch at its start fails where the machine resolves through it: a timer
        looks at the list and fetches an empty one."""
        out = self.render("gw1", MACHINES["m1"])
        found = {f: os.path.join(d, f) for d, _s, files in os.walk(out) for f in files}
        script = found["pihole-blocklist.sh"]
        self.assertEqual(subprocess.run(["bash", "-n", script]).returncode, 0)
        with open(script) as f:
            text = f.read()
        self.assertIn('C="kn-pihole"', text)
        self.assertIn("select count(*) from gravity", text)
        self.assertIn("pihole -g", text)
        self.assertLess(text.index("rm -f /etc/pihole/gravity.db"), text.index("pihole -g"))    # an empty file first
        with open(found["kn-pihole-blocklist.timer"]) as f:
            timer = f.read()
        self.assertIn("OnUnitActiveSec=1h", timer)
        self.assertIn("Unit=kn-pihole-blocklist.service", timer)
        with open(found["kn-pihole-blocklist.service"]) as f:
            self.assertIn("kiwi/pihole-blocklist.sh", f.read())

    def test_a_gateway_lets_its_lan_clients_through(self):
        out = self.render("gw1", MACHINES["m1"])
        path = next(os.path.join(d, "gw.sh") for d, _s, files in os.walk(out) if "gw.sh" in files)
        with open(path) as f:
            text = f.read()
        self.assertEqual(subprocess.run(["bash", "-n", path]).returncode, 0)
        # both of these were refused by iptables at every start, and nobody saw
        self.assertNotIn("--ctstatus", text)
        self.assertNotRegex(text, r"! -s \S+ ! -s")
        self.assertIn("-j KIWI_GW_NAT", text)
        self.assertLess(text.index("--ctstate DNAT -j RETURN"), text.index("-A KIWI_GW_NAT -j MASQUERADE"))    # nginx sees who the LAN client is
        # firewalld refuses forwarded LAN traffic without a policy, and a reload must not untrust the stack
        self.assertIn("--policy=kiwi-lan-gateway --set-target=ACCEPT", text)
        self.assertLess(text.index('$r --zone=trusted --add-source="$DOCKER_SUBNET"'), text.index("firewall-cmd -q --reload"))
        self.assertNotIn("--change-interface=kiwi-mesh-site", text)          # (no mesh app here: nobody comes in there)
        # the node's own mesh address goes straight to its proxy for a LAN client
        self.assertRegex(text, r'-d "\$OWN_MESH_IP" -p tcp -m multiport --dports 80,443 -j DNAT --to-destination "\$PROXY_IP"')
        # An accept in the host's filter chain cannot override a drop in the gateway's own hook.
        self.assertIn('type filter hook forward priority -10', text)
        self.assertIn('nft delete table inet kiwi_gateway', text)
        self.assertLess(text.index('guard "$(endpoints)"'), text.index('ping -c 1 -W 2 "$CONTAINER_IP"'))
        self.assertGreater(text.rindex("endpoints_add || exit 1"), text.index('iptables -I FORWARD -i "$PUB_IFACE" -o "$BRIDGE"'))
        # and the unit stays to watch what a network manager may take away
        unit = next(os.path.join(d, "kn-gateway.service") for d, _s, files in os.walk(out) if "kn-gateway.service" in files)
        with open(unit) as f:
            u = f.read()
        self.assertIn("gw.sh watch", u)
        self.assertNotIn("oneshot", u)
        self.assertIn("ExecStopPost=", u)
        # with the VPN client (no mesh app) everything goes into it, as it always did
        self.assertIn('ip route replace table 128 default via "$CONTAINER_IP"', text)
        self.assertIn("iptables -t nat -N KIWI_GW_NAT", text)
        active = text[:text.index("untrust() {")] + text[text.index("firewall_del() {"):]
        self.assertFalse([ln for ln in active.splitlines() if "kiwi-mesh" in ln and " -D " not in ln])      # (only what takes the other way's rules out)
        # a LAN host's own tunnel reaches the masters: UDP to their WireGuard endpoints passes, added after the LAN-to-LAN drop
        self.assertIn('ip rule add pref "$ENDPOINT_PREF" iif "$PUB_IFACE" to "$ip/32" ipproto udp dport "$port" table main', text)
        self.assertLess(text.index('udp dport $port return'), text.index("echo 'drop'"))
        # a master that has another address now: the watch compares what the rules have with the endpoints there are
        there = subprocess.run(["bash", "-c", "ip() { printf '32700:\\tfrom all to %s iif eth0 ipproto udp dport 51820 lookup main\\n' 203.0.113.9 198.51.100.7; }\n"
                                "ENDPOINT_PREF=32700 PUB_IFACE=eth0\n" + text[text.index("endpoints_there()"):text.index("endpoints_del()")] + "endpoints_there"],
                               capture_output=True, text=True)
        self.assertEqual(there.stdout, "198.51.100.7 51820\n203.0.113.9 51820\n", there.stderr)
        self.assertIn("-vpn-client/wg0*.conf", text)

    def _mesh_gateway(self, two=True):
        """A gateway on the machine's own WireGuard (the mesh app), no VPN client; with two masters in use."""
        with open(os.path.join(self.tmp, "secrets", "gw2.home.conf"), "w") as f:
            f.write(WG % "10.8.0.7")
        data = {"name": "gw2", "domain": "home", "role": "node", "master_ip": "10.8.0.1", "seed": "secrets/seed",
                "node": {"pub_iface": "eth0", "modules": ["mesh", "gateway", "dns"],
                         "docker_dir": os.path.join(self.tmp, "gw2.bundle"), "dns": {"pihole_password": "golden-pihole-gw2"}}}
        if two:         # the second master's config: the same key and address, its own endpoint
            with open(os.path.join(self.tmp, "secrets", "gw2.home@b.conf"), "w") as f:
                f.write((WG % "10.8.0.7").replace("vpn.example.org", "vpn-b.example.org"))
            data["node"]["mesh"] = {"mesh_b": "10.9.0.0/16", "config_b": "secrets/gw2.home@b.conf", "master_b": "10.8.0.2"}
        return data

    def test_a_lan_host_keeps_its_way_to_a_master_whose_tunnel_tries_its_lan_address(self):
        """The gateway lets a LAN host's own tunnel reach each master's endpoint past its kill switch. While the mesh app's
        tunnel tries, or goes to, the master's LAN address (kiwi-server docs/design/master-at-home.md), the address it went to
        before stays among them: a PC at home still dials the master there."""
        out = self.render("gw2k", self._mesh_gateway())
        gw = read(out, "kiwi/gw.sh")
        t = os.path.join(self.tmp, "gw2k-run")
        os.makedirs(t)
        with open(os.path.join(t, "public.a"), "w") as f:
            f.write("203.0.113.8:51820\n")
        wg = "wg() { printf 'kiwi-mesh-a\\tKEY\\t192.168.1.2:51820\\nkiwi-mesh-b\\tKEY\\t198.51.100.7:51820\\n'; }\n"
        got = subprocess.run(["bash", "-c", wg + gw[gw.index("endpoints() {"):gw.index("endpoints_there()")] + "endpoints"],
                             capture_output=True, text=True, env=dict(os.environ, KIWI_MESH_KEPT=os.path.join(t, "public")))
        self.assertEqual(got.stdout, "192.168.1.2 51820\n198.51.100.7 51820\n203.0.113.8 51820\n", got.stderr)

    def _run_gw(self, path, t, arg):
        """gw.sh with stand-ins for ip, iptables, ping and sleep: what it asks for lands in $T/log. Every interface
        is there; a master answers when its interface is listed in $T/up; the watch looks once."""
        stubs = {
            "ip": 'echo "ip $*" >> "$T/log"\ncase "$*" in\n'
                  '  "rule del "*) exit 1 ;;\n'
                  '  "route show table 128 default") cat "$T/default" 2>/dev/null ;;\n'
                  '  "route show table 128 10.8.0.0/16") cat "$T/subnet" 2>/dev/null ;;\n'
                  '  "route replace table 128 default dev kiwi-mesh-b"*) echo "default dev kiwi-mesh-b proto static scope link metric 50" > "$T/default" ;;\n'
                  '  "route del table 128 default dev kiwi-mesh-b metric 50") [ -s "$T/default" ] || exit 2; : > "$T/default" ;;\n'
                  'esac\nexit 0',
            "iptables": 'echo "iptables $*" >> "$T/log"',
            "nft": 'echo "nft $*" >> "$T/log"; [ "$1" != -f ] || cat >> "$T/log"',
            "systemctl": "exit 1",
            "ping": 'while [ $# -gt 1 ]; do [ "$1" = -I ] && grep -qx "$2" "$T/up" && exit 0; shift; done\nexit 1',
            "sleep": 'n=$(( $(cat "$T/n" 2>/dev/null || echo 0) + 1 )); echo $n > "$T/n"; [ $n -le 1 ]',
        }
        os.makedirs(os.path.join(t, "bin"), exist_ok=True)
        for name, body in stubs.items():
            with open(os.path.join(t, "bin", name), "w") as f:
                f.write("#!/bin/bash\n" + body + "\n")
            os.chmod(os.path.join(t, "bin", name), 0o755)
        for name in ("log", "n"):
            if os.path.exists(os.path.join(t, name)):
                os.remove(os.path.join(t, name))
        r = subprocess.run(["bash", path, arg], env=dict(os.environ, PATH=os.path.join(t, "bin") + ":" + os.environ["PATH"], T=t,
                                                         KIWI_GW_STATE=os.path.join(t, "state"), KIWI_GW_IPV4_CONF=os.path.join(t, "conf")),
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        with open(os.path.join(t, "log")) as f:
            return f.read(), r.stdout

    def _run_mesh(self, out, t, stand=None, code=0, **env):
        """mesh.sh with stand-ins for systemd-networkd, ip and nft: its .netdev and .network files land in T/network
        (which is returned), what it gives nft in T/nft.1 to T/nft.3, what it asks of ip in T/ip, what it says in
        self.said. `stand`: {program: another body, or None: the machine has no such program}; `code`: how it ends."""
        net = os.path.join(t, "network")
        for d in (net, os.path.join(t, "bin")):
            os.makedirs(d, exist_ok=True)
        stubs = {"install": 'case "${@: -1}" in "$KIWI_MESH_NETWORKD"/*) cp "${@: -2:1}" "${@: -1}" ;; esac',
                 "wg": 'echo "$*" >> "$T/wg"', "timedatectl": "echo yes",
                 "systemctl": "exit 0", "networkctl": "exit 0", "ip": 'echo "$*" >> "$T/ip"; [ "$1 $2" = "rule add" ]',
                 "nft": '[ "$1" != list ] || exit 0; [ "$1" != delete ] || { echo "$*" >> "$T/nft.deleted"; exit 0; }; n=$(( $(cat "$T/nfts" 2>/dev/null || echo 0) + 1 )); echo $n > "$T/nfts"; cat > "$T/nft.$n"'}
        stubs.update(stand or {})
        gone, path = {k for k, v in stubs.items() if v is None}, os.environ["PATH"]
        if gone:        # (this computer may have them: a folder with links to all its other programs)
            path = os.path.join(t, "programs")
            os.makedirs(path, exist_ok=True)
            for d in os.environ["PATH"].split(":"):
                for name in os.listdir(d) if os.path.isdir(d) else ():
                    if name not in gone and not os.path.lexists(os.path.join(path, name)):
                        os.symlink(os.path.join(d, name), os.path.join(path, name))
        for name in sorted(set(stubs) - gone):
            body = stubs[name]
            with open(os.path.join(t, "bin", name), "w") as f:
                f.write("#!/bin/bash\n" + body + "\n")
            os.chmod(os.path.join(t, "bin", name), 0o755)
        r = subprocess.run(["bash", os.path.join(out, "kiwi", "mesh.sh")], capture_output=True, text=True, timeout=60,
                           env=dict(dict(os.environ, PATH=os.path.join(t, "bin") + ":" + path, T=t, KIWI_MESH_NETWORKD=net,
                                         KIWI_MESH_DIR=os.path.join(out, "kiwi", "mesh"), KIWI_MESH_CONF4=os.path.join(t, "conf4"),
                                         KIWI_MESH_CLOCK=os.path.join(t, "clock"), KIWI_MESH_AT=os.path.join(t, "standby"),
                                         KIWI_MESH_CLOCK_WAIT="0", KIWI_MESH_LINK_WAIT="0",
                                         KIWI_VPN_PORTS=os.path.join(t, "no-ports")), **env))     # (its rules have tests of their own)
        self.assertEqual(r.returncode, code, r.stderr)
        self.said, self.printed = r.stderr, r.stdout
        return net

    def _mesh_node(self, name, **mesh):
        """A node on the machine's own WireGuard with two masters in use, at 10.8.0.7: (its machine file's data, its
        rendered folder's name)."""
        for stem in (name + ".home", name + ".home@b"):
            with open(os.path.join(self.tmp, "secrets", stem + ".conf"), "w") as f:
                f.write((WG % "10.8.0.7").replace("vpn.example.org", "vpn-b.example.org" if "@" in stem else "vpn.example.org"))
        return {"name": name, "domain": "home", "role": "node", "master_ip": "10.8.0.1", "seed": "secrets/seed",
                "node": {"modules": ["mesh"], "docker_dir": os.path.join(self.tmp, name + ".bundle"), "wg_mtu": 1380,
                         "mesh": dict({"mesh_b": "10.9.0.0/16", "config_b": "secrets/%s.home@b.conf" % name, "master_b": "10.8.0.2"}, **mesh)}}

    def _watch(self, out, t, looks, stubs, have="ab", **env):
        """mesh.sh's watch for `looks` looks, with stand-ins (`stubs`: {program: its body}; sleep counts the looks in
        $T/log and ends the watch): (the lines of $T/log, what it said). Every look is a slow one too. `have`: the
        masters' interfaces that are there."""
        for d in ["bin", "network", "sys/lo"] + ["sys/kiwi-mesh-" + x for x in have]:
            os.makedirs(os.path.join(t, d), exist_ok=True)
        for x in have:
            with open(os.path.join(t, "sys", "kiwi-mesh-" + x, "flags"), "w") as f:
                f.write("0x10091\n")
            with open(os.path.join(t, "network", "kiwi-mesh-%s.key" % x), "w") as f:
                f.write("not-a-real-key\n")
        base = {"ip": 'echo "ip $*" >> "$T/log"\ncase "$*" in "link show kiwi-mesh-site") [ -e "$T/site" ] ;; '
                      '"link add kiwi-mesh-site"*) : > "$T/site"; : > "$T/sys/kiwi-mesh-site" ;; '
                      '"link delete kiwi-mesh-site") [ ! -e "$T/stays" ] || exit 2; rm -f "$T/site" "$T/sys/kiwi-mesh-site" ;; '
                      '*"addr show dev"*) echo "7: ${@: -1} inet 10.8.0.7/32" ;; esac',
                "wg": 'echo "wg $*" >> "$T/log"',
                # an address answers as its plan says for this look (a line a look: here or gone; the last one stays)
                "ping": 'p=$T/plan.${@: -1}; [ -f "$p" ] || exit 1; n=$(grep -c "^look" "$T/log" 2>/dev/null); m=$(wc -l < "$p"); '
                        'n=$((${n:-0} + 1)); [ "$(sed -n "$(( n < m ? n : m ))p" "$p")" = here ]',
                "networkctl": "exit 0", "nft": "exit 0",
                # (LOOK: a look's seconds, where something that runs beside the watch has to get its turn on a busy computer)
                "sleep": '[ -z "${LOOK:-}" ] || PATH=${PATH#*:} command sleep "$LOOK"; '
                         'echo look >> "$T/log"; n=$(grep -c "^look" "$T/log"); [ -x "$T/at.$n" ] && "$T/at.$n"; '
                         '[ "$n" -lt "$LOOKS" ] || kill $PPID'}
        stubs = dict(base, **stubs)
        gone, path = {k for k, v in stubs.items() if v is None}, os.environ["PATH"]
        if gone:        # (as _run_mesh: a folder with links to all the other programs of this computer)
            path = os.path.join(t, "programs")
            os.makedirs(path, exist_ok=True)
            for d in os.environ["PATH"].split(":"):
                for name in os.listdir(d) if os.path.isdir(d) else ():
                    if name not in gone and not os.path.lexists(os.path.join(path, name)):
                        os.symlink(os.path.join(d, name), os.path.join(path, name))
        for name, body in stubs.items():
            if os.path.lexists(os.path.join(t, "bin", name)):
                os.remove(os.path.join(t, "bin", name))
            if body is None:
                continue
            with open(os.path.join(t, "bin", name), "w") as f:
                f.write("#!/bin/bash\n" + body + "\n")
            os.chmod(os.path.join(t, "bin", name), 0o755)
        if os.path.exists(os.path.join(t, "log")):
            os.remove(os.path.join(t, "log"))
        # (a look that took a second has no sleep after it, and the stand-in would not count it: on a busy computer one lost packet was two)
        script = read(out, "kiwi/mesh.sh")
        always = "if (( spent < 1000000 )); then"
        if always in script:
            with open(os.path.join(out, "kiwi", "mesh.sh"), "w") as f:
                f.write(script.replace(always, "if (( spent = spent < 1000000 ? spent : 999999, 1 )); then"))
        self.assertIn("spent : 999999, 1", read(out, "kiwi/mesh.sh"))
        r = subprocess.run(["bash", os.path.join(out, "kiwi", "mesh.sh"), "watch"], capture_output=True, text=True, timeout=60,
                           env=dict(dict(os.environ, PATH=os.path.join(t, "bin") + ":" + path, T=t, LOOKS=str(looks),
                                         KIWI_MESH_NETWORKD=os.path.join(t, "network"), KIWI_MESH_SYS=os.path.join(t, "sys"),
                                         KIWI_MESH_DIR=os.path.join(out, "kiwi", "mesh"), KIWI_MESH_STATE=os.path.join(t, "state"),
                                         KIWI_MESH_NEAR=os.path.join(t, "near"), KIWI_MESH_CONF4=os.path.join(t, "conf4"),
                                         KIWI_MESH_CONF6=os.path.join(t, "conf6"), KIWI_MESH_NAMES=os.path.join(t, "names.conf"),
                                         KIWI_MESH_AT=os.path.join(t, "standby"), KIWI_MESH_RESOLVER="false",
                                         KIWI_VPN_PORTS=os.path.join(t, "no-ports"), KIWI_MESH_EVERY="1"), **env))
        self.assertEqual(r.stderr, "")
        # (a watch begins with what one before it may have left: the PCs' rules and routes, mesh.sh clean)
        lines, kept = read(t, "log").splitlines(), []
        clean = {"ip link delete kiwi-mesh-site", "ip route flush table 153"} | {"ip rule del pref %d" % p for p in (153, 154, 155)}
        while lines and lines[0] in clean:
            x = lines.pop(0)
            kept += [x] if x == "ip link delete kiwi-mesh-site" else []
        return kept + lines, r.stdout

    def _public_mesh_node(self, name, **f2b):
        n = self._ports_node(name, "mesh", **{"fail2ban": f2b})
        n["node"]["modules"] = ["mesh", "reverse-proxy", "git", "fail2ban"]
        return n

    def test_a_node_with_the_mesh_app_asks_the_master_for_the_homes_address_itself(self):
        """A node with the mesh app has no VPN client's container: the machine itself is on the VPN and asks. The rendered
        script against a stand-in master and fail2ban: what counts as an address, what stays when the master is silent, and that
        the log says it once."""
        data = self._public_mesh_node("own-mesh")
        data["node"]["reverse-proxy"]["via"] = ["10.8.0.1", "10.8.0.2"]
        out = self.render("own-mesh", data)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            self.assertNotIn("kn-vpn-client", yaml.safe_load(f)["services"])
        sh = read(out, "kiwi/fail2ban-own.sh")
        self.assertNotIn("vpn-client", sh)
        t = os.path.join(self.tmp, "own-run")
        os.makedirs(os.path.join(t, "bin"))
        for tool, body in (("curl", 'for a; do :; done; echo "$a" >> $T/asked; case $a in *10.8.0.2/*) cat $T/second;; *) cat $T/page;; esac'),
                           ("runtime", 'case $1 in inspect) cat $T/started;; exec) cat >> $T/told;; esac')):
            with open(os.path.join(t, "bin", tool), "w") as f:
                f.write("#!/bin/sh\n%s\n" % body)
            os.chmod(os.path.join(t, "bin", tool), 0o755)
        sh = re.sub(r"(?m)^rt=.*$", "rt=runtime", sh).replace("/run/kiwi-fail2ban-own", os.path.join(t, "state"))

        def run(page, started="1", second=""):
            for name, text in (("page", page), ("second", second), ("started", started), ("told", "")):
                if text is None:
                    os.remove(os.path.join(t, name))
                else:
                    with open(os.path.join(t, name), "w") as f:
                        f.write(text)
            r = subprocess.run(["sh", "-c", sh], capture_output=True, text=True, timeout=20,
                               env=dict(os.environ, T=t, PATH=os.path.join(t, "bin") + ":" + os.environ["PATH"]))
            self.assertEqual((r.returncode, r.stderr), (0, ""))
            return read(t, "told").split(), r.stdout
        # a page that is no list names nobody; the log says it once
        told, log = run("<html><head><title>301 Moved</title></head> added 1.27 face 12:34:56 a:b:c </html>")
        self.assertEqual((told, log.count("did not name")), ([], 1))
        self.assertIn("wrong logins can ban them", log)
        self.assertEqual(run(""), ([], ""))
        # the list, IPv6 too
        told, log = run("203.0.113.7", second="203.0.113.7 2001:db8:1::7 ")
        self.assertEqual((told, log.count("names the network's own public addresses again")), (["203.0.113.7", "2001:db8:1::7"], 1))
        self.assertEqual(run("203.0.113.7 2001:db8:1::7 "), ([], ""))              # nothing changed: nothing told
        # the master is silent: a fail2ban that started anew is told what the master named last
        with open(os.path.join(t, "bin", "curl"), "w") as f:
            f.write("#!/bin/sh\nexit 7\n")
        told, log = run("", started="2")
        self.assertEqual(told, ["203.0.113.7", "2001:db8:1::7"])
        self.assertIn("stay on the never-ban list", log)
        self.assertEqual(run("", started="2"), ([], ""))
        self.assertEqual(set(read(t, "asked").split()), {"http://10.8.0.1/.well-known/kiwi-own", "http://10.8.0.2/.well-known/kiwi-own"})
        # a fail2ban that starts has no jails yet: not remembered as told, so the next minute tells it
        for tool, body in (("runtime", 'case $1 in inspect) cat $T/started;; exec) shift 3; exec "$@";; esac'),
                           ("fail2ban-client", '[ "$1" != status ] || { [ ! -e $T/up ] || echo "`- Jail list:   sshd, nginx"; exit 0; }; echo "$*" >> $T/told')):
            with open(os.path.join(t, "bin", tool), "w") as f:
                f.write("#!/bin/sh\n%s\n" % body.replace("`- ", "- "))
            os.chmod(os.path.join(t, "bin", tool), 0o755)
        before = read(t, "state")
        with self.assertRaisesRegex(AssertionError, "1, ''"):
            run("", started="3")
        self.assertEqual(read(t, "state"), before)
        with open(os.path.join(t, "up"), "w"):
            pass
        told, _log = run("", started="3")
        self.assertEqual(" ".join(told).count("addignoreip 203.0.113.7"), 2)
        self.assertEqual(run("", started="3"), ([], ""))

    def test_a_node_beside_another_vpns_client_asks_over_the_mesh(self):
        n = self._public_mesh_node("own-both")
        n["node"]["modules"].append("vpn-client")
        n["node"]["vpn-client"] = {"vpn_provider": "mullvad", "wireguard_private_key": "golden-mullvad-key", "wireguard_addresses": "10.66.1.2/32"}
        out = self.render("own-both", n)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            self.assertIn("kn-vpn-client", yaml.safe_load(f)["services"])
        self.assertNotIn("vpn-client", read(out, "kiwi/fail2ban-own.sh"))

    def test_fail2ban_never_bans_the_second_masters_range(self):
        """Phones with the plain WireGuard app come through the second master from its own range (mesh.mesh_b)."""
        def never(name, **f2b):
            n = self._public_mesh_node(name, **f2b)
            shutil.copy(os.path.join(self.tmp, "secrets", name + ".home.conf"), os.path.join(self.tmp, "secrets", name + ".home@b.conf"))
            n["node"]["mesh"].update(mesh_b="10.9.0.0/16", config_b="secrets/%s.home@b.conf" % name, master_b="10.8.0.2")
            jail = read(self.render(name, n), "kn-fail2ban/config/fail2ban/jail.d/kiwi.local")
            return re.search(r"(?m)^ignoreip = (.*)$", jail).group(1).split()
        off = never("never-off", ignore_home=False)
        self.assertIn("10.8.0.0/16", off)
        self.assertIn("10.9.0.0/16", off)
        self.assertNotIn("10.0.0.0/8", off)
        self.assertIn("10.0.0.0/8", never("never-on"))

    def _ports_node(self, name, on, **node):
        """A machine with every app that has a port of its own on the VPN, its VPN through `on` (mesh, vpn-client)."""
        with open(os.path.join(self.tmp, "secrets", name + ".home.conf"), "w") as f:
            f.write(WG % "10.8.0.7")
        return {"name": name, "domain": "home", "role": "node", "master_ip": "10.8.0.1", "seed": "secrets/seed", "admin": {"ssh_port": 2222},
                "node": dict({"modules": [on, "reverse-proxy", "git", "sftp", "tang", "games"], "pub_iface": "eth0",
                              "docker_dir": os.path.join(self.tmp, name + ".bundle"),
                              "reverse-proxy": {"public": True, "via": "10.8.0.1"}, "git": {"ssh_port": 2223, "git_hostname": "git.example.org"},
                              "sftp": {"sftp_password": "golden-sftp", "sftp_port": 2322}, "tang": {"rings": {"home": "7500", "house": "7502"}},
                              "games": {"eula": True, "servers": {"w": {"game": "minecraft"}}},
                              on: {"vpn_ports": ["8080/tcp", "27015-27020/udp"]}}, **node)}

    def test_a_machine_installed_over_the_vpn_is_reached_through_its_one_time_tunnel(self):
        """kiwi-server's install.over_vpn: the control node sets the machine up through its one-time tunnel (kiwi-join),
        over SSH from an address of the VPN. The rule that drops the VPN's addresses on other cards lets that through, TCP to
        the tunnel's own address at the SSH ports alone (22, and admin.ssh_port the setup moves it to), while the tunnel's
        file is there (lab, 26 Dec 2026: the setup lost the machine the moment the mesh app started); everything else from
        the tunnel stays dropped (an outside review). Without the file, with no address in it or one that is no address,
        nothing of it is there; of two Address lines the first counts."""
        out = self.render("joining", self._mesh_node("joining", ssh_port=2222))
        rule = 'iifname "kiwi-join" ip daddr @join tcp dport { 22, 2222 } accept'
        drop = 'iifname != "lo" iifname != "kiwi-mesh-*" ip saddr { 10.8.0.0/16, 10.9.0.0/16 } drop'
        for n, text in enumerate(("[Interface]\nPrivateKey = x\nAddress = 10.8.6.2/32\nTable = 4242\n", None,
                                  "[Interface]\nAddress = nowhere\n", "[Interface]\nAddress = 10.8.6.299/32\n",
                                  "[Interface]\nAddress = 10.8.6.2/32\nAddress = 10.8.6.3/32\n")):
            t = os.path.join(self.tmp, "joining-%d" % n)
            os.makedirs(t)
            conf = os.path.join(t, "kiwi-join.conf")
            if text is not None:
                with open(conf, "w") as f:
                    f.write(text)
            self._run_mesh(out, t, KIWI_MESH_JOIN=conf)
            table = read(t, "nft.1")
            self.assertIn(drop, table)
            if n in (0, 4):
                self.assertIn("set join { type ipv4_addr; elements = { 10.8.6.2 }; }", table)
                self.assertLess(table.index(rule), table.index(drop))
                self.assertEqual(table.count("kiwi-join"), 1)
                # nothing else lets anything of the tunnel in before the drop
                self.assertNotIn("accept", table[:table.index(drop)].replace(rule, "").replace("policy accept;", ""))
            else:
                self.assertNotIn("join", table)

    def test_the_mesh_app_opens_the_same_ports_as_the_vpn_client(self):
        """One source for both: each way in that the VPN client's rules forward is in the mesh app's table, from the same
        source and to the same place, and nothing else is."""
        client = self.render("open1", self._ports_node("open1", "vpn-client"))
        with open(os.path.join(client, "stack.sh")) as f:
            gateway = re.search(r"\b(172\.\d+\.\d+\.1)\b", f.read() + read(client, "kn-vpn-client/post-rules.txt")).group(1)
        want = set()
        for line in read(client, "kn-vpn-client/post-rules.txt").splitlines():
            m = re.match(r"iptables -t nat -A PREROUTING (?:-d \S+ )?(?:-s (\S+) )?(?:-d \S+ )?-p (\w+) (?:-m multiport )?--dports? (\S+) -j DNAT --to-destination (\S+)", line)
            for port in m.group(3).split(",") if m else []:
                want.add((m.group(1) or "", m.group(2), port.replace(":", "-"), "" if m.group(4).split(":")[0] == gateway else m.group(4)))
        self.assertGreater(len(want), 10, want)
        text = read(self.render("open2", self._ports_node("open2", "mesh")), "kiwi/vpn-ports.sh")
        # (80 and 443 are the proxy's published ports, and SSH's own port answers besides 22)
        opened = {(m.group(1) or "", m.group(2), p) for m in re.finditer(r"^ +(?:ip saddr (\S+) |meta nfproto ipv4 )?(\w+) dport \{ ([^}]*) \} accept comment", text, re.M)
                  for p in m.group(3).split(", ")}
        self.assertEqual(opened - {("", "tcp", "2222")}, {w[:3] for w in want})
        led = {(m.group(1) or "", m.group(2), p, m.group(4)) for m in re.finditer(
            r"^ +(?:ip saddr (\S+) )?meta nfproto ipv4 (\w+) dport \{ ([^}]*) \} dnat ip to (\S+)", text, re.M) for p in m.group(3).split(", ")}
        self.assertEqual(led, {w for w in want if w[3] and w[2] not in ("80", "443")})
        self.assertIn("tcp dport { 22 } redirect to :2222", text)

    def test_a_provider_alone_gives_no_way_in_over_the_vpn(self):
        spec = modules.StackSpec(node_type="node", hostname="min.home", modules=["vpn-client"], without=("vpn-client",),
                                 module_config={"vpn-client": dict(MACHINES["gate"]["master"]["vpn-client"], vpn_ports=["2222/tcp"])})
        self.assertEqual(modules.Renderer(modules.discover()).vpn_open(spec), [])

    def test_what_is_open_on_the_vpn_is_told_before_its_tunnel_is_there(self):
        for on in ("mesh", "vpn-client"):       # (a machine not enrolled yet: kiwi-server's page asks all the same)
            spec = modules.StackSpec(node_type="node", hostname="min.home", modules=[on], without=(on,), mesh_subnet="10.8.0.0/16",
                                     module_config={on: {"vpn_ports": ["2222/tcp"], "vpn_provider": "custom", "vpn_type": "wireguard"}})
            renderer = modules.Renderer(modules.discover())
            ways = [{"app": app, "ports": [port], "proto": "tcp", "source": ""} for app, port in (("ssh", "22"), (on, "2222"))]
            self.assertEqual(renderer.vpn_open(spec), ways if on == "mesh" else [])
            spec.without = ()
            self.assertEqual(renderer.vpn_open(spec), ways)

    def test_what_is_open_on_the_vpn_is_told_without_a_render(self):
        """Renderer.vpn_open, for kiwi-server's page of a machine: the ways in of the rendered table, and the same for both apps."""
        from kiwimodules import modules as modmod, profiles
        said = {}
        for on in ("mesh", "vpn-client"):
            data = self._ports_node("told-" + on[:3], on)
            data["node"]["reverse-proxy"]["via"] = ["10.8.0.1", "10.8.0.2"]
            mm = machine.load(self.write("told-" + on, data))
            ms, profile = modmod.discover(), profiles.discover()[mm.role]
            resolver.resolve_settings(profile, mm, ms)
            said[on] = modmod.Renderer(ms).vpn_open(resolver.stack_spec(mm, profile, master_ip=mm.master_ip))
        ways = {(w["app"], w["proto"], tuple(w["ports"])) for w in said["mesh"]}
        self.assertLessEqual({("reverse-proxy", "tcp", ("80", "443")), ("ssh", "tcp", ("22",)), ("mesh", "tcp", ("8080",)),
                              ("mesh", "udp", ("27015-27020",))}, ways)
        self.assertIn("git", {a for a, _proto, _ports in ways})
        apps = lambda on: {(w["app"], w["proto"], tuple(w["ports"]), w["source"]) for w in said[on] if w["app"] not in (on, "ssh")}     # noqa: E731
        self.assertEqual(apps("mesh"), apps("vpn-client"))
        self.assertEqual([w["source"] for w in said["mesh"] if w["ports"] == ["8443"]], ["10.8.0.1", "10.8.0.2"])

    def _firewalld(self):
        # The two lists can differ: a person may have added the same rule to just one. Record even an attempted second add.
        for name, body in (("nft", r"""
if [ "$1 $2" = "list chain" ]; then grep -q "chain $5 {" "$D/nft.live" 2>/dev/null; exit; fi
if [ "$1" = list ]; then [ -s "$D/nft.in" ]; exit; fi
if [ "$1" = -c ]; then text=$(cat); [[ -z $NFT_OLD || $text != *iifkind* ]]; exit; fi
if [ -n "$NFT_FAIL" ]; then cat >/dev/null; exit 1; fi
cat > "$D/nft.in"; cat "$D/nft.in" >> "$D/nft.live"
"""), ("ufw", r"""
echo "$LC_ALL$LANGUAGE $*" >> "$D/ufw.calls"
[ -z "$UFW_HANG" ] || sleep 30
echo "${UFW_STATUS-Status: inactive}"
exit "${UFW_EXIT:-0}"
"""), ("systemctl", r"""
case "$1" in
    enable) ln -s "$2" "$D/enabled" ;;
    start) test -s "$D/enabled" && echo "$3" > "$D/started" ;;
    disable) rm -f "$D/enabled" ;;
    *) exit 2 ;;
esac
"""), ("firewall-cmd", r"""
echo "$*" >> "$D/calls"
if [ -n "$HANG" ] && [[ "$*" == *"$HANG"* ]]; then exit 124; fi
case "$1" in
    --state) [ -z "$SILENT" ] || sleep 30; echo running; exit "${STATUS:-0}" ;;
    --get-default-zone) [ -z "$WARN" ] || echo "a warning from firewall-cmd" >&2; printf '%s\n' "${ZONE-public}"; exit 0 ;;
esac
list=runtime
for arg; do
    case "$arg" in
        --permanent) list=permanent ;;
        --zone=*) zone=${arg#*=} ;;
        --*-rich-rule=*) op=${arg%%=*}; rule=${arg#*=} ;;
        *) echo "unexpected $arg" >> "$D/changes"; exit 2 ;;
    esac
done
line="$list ${zone:-public} $rule"
if [ -n "$ERROR" ] && [[ "$op $line" == *"$ERROR"* ]]; then echo "daemon error" >&2; exit 12; fi
if [ "$op" = --query-rich-rule ]; then grep -Fxq "$line" "$D/rules"; exit; fi
echo "$op $line" >> "$D/changes"
[ -z "$REFUSE" ] || [[ "$op $line" != *"$REFUSE"* ]] || exit 12
case "$op" in
    --add-rich-rule) echo "$line" >> "$D/rules"; if [ "$list" = "$RACE" ]; then echo "Warning: ALREADY_ENABLED" >&2; fi ;;
    --remove-rich-rule) grep -Fxv "$line" "$D/rules" > "$D/left"; mv "$D/left" "$D/rules" ;;
    *) exit 2 ;;
esac
""")):
            with open(os.path.join(self.tmp, name), "w") as f:
                f.write("#!/bin/bash\n" + body + "\n")
            os.chmod(os.path.join(self.tmp, name), 0o755)
        for name in ("rules", "changes"):
            with open(os.path.join(self.tmp, name), "w"):
                pass

    def _run_ports(self, out, gone=False, **env):
        if gone:
            # kiwi-stack has the old unit, but the new bundle need no longer have its script.
            unit = read(out, "host-units/kn-vpn-ports.service")
            if os.path.isdir(os.path.join(out, "kiwi")):
                os.rename(os.path.join(out, "kiwi"), os.path.join(out, "away"))
            command = ["bash", "-c", "\n".join(x[5:] for x in unit.splitlines() if x.startswith("Gone=")).replace("/var/lib/kiwi-mesh", self.tmp)]
        else:
            command = ["bash", os.path.join(out, "kiwi/vpn-ports.sh")]
        r = subprocess.run(command, text=True, capture_output=True, timeout=12, env=dict(os.environ, D=self.tmp, PATH=self.tmp + ":" + os.environ["PATH"],
                           KIWI_VPN_PORTS_LAST=os.path.join(self.tmp, "vpn-ports.nft"), **env))
        self.assertEqual(r.returncode, int(env.get("NFT_FAIL", 0)), r.stderr)
        return r.stderr

    def _rich(self, source, port, proto, lists=("runtime", "permanent")):
        return ['%s public rule family="ipv4" source address="%s" port port="%s" protocol="%s" accept' % (which, source, port, proto) for which in lists]

    def test_ufw_can_be_off_broken_or_busy(self):
        self._firewalld()
        out = self.render("busy", self._ports_node("busy", "mesh"))
        self.assertEqual(self._run_ports(out, STATUS="252", LANGUAGE="de_DE:de"), "")
        for env in (dict(UFW_STATUS=""), dict(UFW_STATUS="Status: active?"), dict(UFW_STATUS="Status: active", UFW_EXIT="1"),
                    dict(UFW_STATUS="WARN: broken rule\nStatus: active"), dict(UFW_HANG="yes")):
            self.assertIn("ufw", self._run_ports(out, STATUS="252", **env))
        self.assertEqual(read(self.tmp, "ufw.calls").splitlines(), ["C status"] * 6)
        self.assertEqual(read(self.tmp, "nft.in"), read(self.tmp, "vpn-ports.nft"))
        self.assertFalse(any(f.startswith("vpn-ports.ufw") for f in os.listdir(self.tmp)))
        self._run_ports(out, NFT_FAIL="1")
        self.assertEqual(len(read(self.tmp, "ufw.calls").splitlines()), 6)
        # The command is there but the Python package is missing.
        with open(os.path.join(self.tmp, "ufw.py"), "w") as f:
            f.write("raise ImportError\n")
        self.assertIn("ufw", self._run_ports(out, STATUS="252", UFW_STATUS="Status: active", PYTHONPATH=self.tmp))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "vpn-ports.ufw")))

    def test_removing_ports_after_uninstalling_the_firewall_needs_no_retry(self):
        self._firewalld()
        out = self.render("removed", self._ports_node("removed", "vpn-client"))
        script = read(out, "kiwi/vpn-ports.sh").split("\nopen_ports()")[0]
        # Only the tools needed for cleanup are still installed.
        tools = os.path.join(self.tmp, "bin")
        os.mkdir(tools)
        for tool in ("flock", "mkdir", "rm"):
            os.symlink(shutil.which(tool), os.path.join(tools, tool))
        for name in ("ufw", "firewalld"):
            state = os.path.join(self.tmp, "vpn-ports." + name)
            with open(state, "w") as f:
                f.write("saved rule\n")
            with open(state + ".sh", "w") as f:
                f.write(script + '\nset_ports "$@"\n')
            for action in ("apply", "gone"):
                r = subprocess.run(["/bin/bash", state + ".sh", action, state] + (["rule"] if action == "apply" else []),
                                   env={"PATH": tools}, capture_output=True)
                self.assertEqual((r.returncode, r.stderr), (0, b""))
                for suffix in ("", ".sh"):
                    self.assertEqual(os.path.exists(state + suffix), action == "apply")
                self.assertFalse(os.path.exists(state + ".service"))

    def test_firewalld_on_the_mesh(self):
        self._firewalld()
        a, b = "10.40.0.0/16", "10.41.0.0/16"

        def render(name, ports, subnet=a):
            return self.render(name, self._ports_node(name, "mesh", mesh=dict(mesh_a=subnet, mesh_b=b, vpn_ports=ports)))

        out = render("more", ["8123/tcp", "27015-27020/udp", "8123/tcp"])
        mine = self._rich(a, "8123", "tcp", ["runtime"]) + self._rich(b, "27015-27020", "udp", ["permanent"]) + self._rich(a, "9999", "udp")
        with open(os.path.join(self.tmp, "rules"), "w") as f:
            f.write("\n".join(mine) + "\n")
        want = self._rich(a, "9999", "udp")
        for subnet in (a, b):
            want += self._rich(subnet, "8123", "tcp") + self._rich(subnet, "27015-27020", "udp")
        self.assertEqual(self._run_ports(out), "")
        self.assertCountEqual(read(self.tmp, "rules").splitlines(), want)
        changes = read(self.tmp, "changes")
        self.assertEqual(len(changes.splitlines()), len(want) - len(mine))
        self._run_ports(out)
        self.assertEqual(read(self.tmp, "changes"), changes)
        new = render("less", ["8123/tcp"], "10.42.0.0/16")
        before = read(self.tmp, "nft.in")
        self.assertTrue(self._run_ports(new, NFT_FAIL="1"))
        self.assertEqual(read(self.tmp, "nft.in"), before)
        self.assertEqual(read(self.tmp, "vpn-ports.nft"), before)
        self.assertEqual(read(self.tmp, "changes"), changes)
        self._run_ports(new)
        # The permanent copy is mine, so the running one now belongs to me too.
        mine += self._rich(b, "27015-27020", "udp", ["runtime"])
        self.assertCountEqual(read(self.tmp, "rules").splitlines(), mine + self._rich(b, "8123", "tcp") + self._rich("10.42.0.0/16", "8123", "tcp"))
        self._run_ports(render("none", []))
        self.assertCountEqual(read(self.tmp, "rules").splitlines(), mine)
        self._run_ports(out)
        self._run_ports(out, gone=True)
        self.assertCountEqual(read(self.tmp, "rules").splitlines(), mine)

    def test_firewalld_refuses_a_vpn_port(self):
        self._firewalld()
        out = self.render("refused", self._ports_node("refused", "mesh"))
        self.assertEqual(self._run_ports(out, STATUS="252"), "")
        self.assertEqual(read(self.tmp, "rules"), "")
        self.assertEqual(read(self.tmp, "nft.in"), read(self.tmp, "vpn-ports.nft"))
        self.assertIn("firewalld", self._run_ports(out, SILENT="yes"))
        self.assertEqual(read(self.tmp, "rules"), "")
        self.assertIn("firewalld", self._run_ports(out, REFUSE="--add-rich-rule permanent"))
        a = "10.8.0.0/16"
        self.assertCountEqual(read(self.tmp, "rules").splitlines(), self._rich(a, "8080", "tcp", ["runtime"]) + self._rich(a, "27015-27020", "udp", ["runtime"]))
        # A person adds a rule that was refused. It never became ours.
        mine = self._rich(a, "8080", "tcp")
        with open(os.path.join(self.tmp, "rules"), "a") as f:
            f.write(mine[1] + "\n")
        self._run_ports(out)
        self.assertCountEqual(read(self.tmp, "rules").splitlines(), self._rich(a, "8080", "tcp") + self._rich(a, "27015-27020", "udp"))
        off = self.render("closed", self._ports_node("closed", "mesh", mesh={"vpn_ports": []}))
        self.assertIn("firewalld", self._run_ports(off, REFUSE="--remove-rich-rule permanent"))
        self.assertCountEqual(read(self.tmp, "rules").splitlines(), mine + self._rich(a, "27015-27020", "udp", ["permanent"]))
        self._run_ports(off)
        self.assertEqual(read(self.tmp, "rules").splitlines(), mine)

    def test_firewalld_keeps_both_copies_of_a_persons_permanent_rule(self):
        for gone in (False, True):
            with self.subTest(gone=gone):
                self._firewalld()
                name = "reload%d" % gone
                out = self.render(name, self._ports_node(name, "mesh"))
                self._run_ports(out, REFUSE="--add-rich-rule permanent")
                # Only one rule was made permanent, by hand. A reload dropped the other runtime rule.
                mine = self._rich("10.8.0.0/16", "8080", "tcp")
                with open(os.path.join(self.tmp, "rules"), "w") as f:
                    f.write("\n".join(mine) + "\n")
                if not gone:
                    out = self.render("off", self._ports_node("off", "mesh", mesh={"vpn_ports": []}))
                self._run_ports(out, gone=gone)
                self.assertCountEqual(read(self.tmp, "rules").splitlines(), mine)
                self.assertNotIn("--remove", read(self.tmp, "changes"))
                self.assertFalse(os.path.exists(os.path.join(self.tmp, "vpn-ports.firewalld")))

    def test_firewalld_uses_one_zone_and_keeps_the_old_one_until_it_can_check_it(self):
        self._firewalld()
        out = self.render("zones", self._ports_node("zones", "mesh", mesh={"vpn_ports": ["8080/tcp"]}))
        self._run_ports(out, WARN="yes")
        want = self._rich("10.8.0.0/16", "8080", "tcp")
        self.assertCountEqual(read(self.tmp, "rules").splitlines(), want)
        for zone in ("", "two words", "here\nthere", "  "):
            self.assertIn("firewalld", self._run_ports(out, ZONE=zone))
            self.assertCountEqual(read(self.tmp, "rules").splitlines(), want)
        self.assertIn("firewalld", self._run_ports(out, ZONE="home-2", ERROR="--query-rich-rule permanent public"))
        self.assertNotIn("--remove", read(self.tmp, "changes"))
        self._run_ports(out, ZONE="home-2")
        self.assertCountEqual(read(self.tmp, "rules").splitlines(), [x.replace("public", "home-2") for x in want])
        self._run_ports(out, gone=True)
        self.assertEqual(read(self.tmp, "rules"), "")

    def test_firewalld_forgets_a_vanished_rule_and_never_claims_a_racing_add(self):
        self._firewalld()
        out = self.render("race", self._ports_node("race", "vpn-client", **{"vpn-client": {"vpn_ports": ["8080/tcp"]}}))
        self._run_ports(out)
        with open(os.path.join(self.tmp, "rules"), "w"):
            pass
        self._run_ports(out, REFUSE="--add-rich-rule permanent", RACE="runtime", BASHOPTS="assoc_expand_once")
        if os.path.exists(os.path.join(self.tmp, "vpn-ports.firewalld")):
            self.assertEqual(read(self.tmp, "vpn-ports.firewalld"), "")
        self._run_ports(out, gone=True)
        self.assertEqual(read(self.tmp, "rules").splitlines(), self._rich("10.8.0.0/16", "8080", "tcp", ["runtime"]))

    def test_firewalld_needs_a_vpn_range_and_can_be_absent(self):
        self._firewalld()
        for i, net in enumerate(("0.0.0.0/0", "2001:db8::/32", "10.8.0.0/16")):
            name = "range%d" % i
            out = self.render(name, self._ports_node(name, "vpn-client", mesh_subnet=net))
            if i == 2:
                # Only the stand-ins are on PATH and firewall-cmd is gone.
                os.rename(os.path.join(self.tmp, "firewall-cmd"), os.path.join(self.tmp, "away"))
                os.rename(os.path.join(self.tmp, "ufw"), os.path.join(self.tmp, "also-away"))
                r = subprocess.run(["/bin/bash", os.path.join(out, "kiwi/vpn-ports.sh")], capture_output=True,
                                   env={"PATH": self.tmp, "KIWI_VPN_PORTS_LAST": os.path.join(self.tmp, "vpn-ports.nft")})
                self.assertEqual((r.returncode, r.stderr), (0, b""))
            else:
                self.assertEqual(self._run_ports(out), "")
            self.assertFalse(os.path.exists(os.path.join(self.tmp, "calls")))
            self.assertFalse(os.path.exists(os.path.join(self.tmp, "ufw.calls")))

    def test_gone_stops_at_one_timeout_and_can_finish_without_the_bundle(self):
        self._firewalld()
        out = self.render("gone", self._ports_node("gone", "vpn-client"))
        self._run_ports(out)
        state = read(self.tmp, "vpn-ports.firewalld")
        for settings in (dict(STATUS="252"), dict(HANG="--remove-rich-rule")):
            with open(os.path.join(self.tmp, "calls"), "w"):
                pass
            self._run_ports(out, gone=True, **settings)
            calls = read(self.tmp, "calls").splitlines()
            self.assertEqual(calls[0], "--state")
            self.assertEqual(sum("--remove" in x for x in calls), int("HANG" in settings))
            self.assertCountEqual(read(self.tmp, "vpn-ports.firewalld").splitlines(), state.splitlines())
        self.assertIn("firewalld", self._run_ports(out, gone=True, REFUSE="--remove-rich-rule permanent"))
        self.assertTrue(read(self.tmp, "rules"))
        self._run_ports(out, gone=True)
        self.assertEqual(read(self.tmp, "rules"), "")

    def _retry_ports(self):
        # A reboot loses every running job. Only the enabled service and the saved record are left.
        unit = read(self.tmp, "enabled")
        self.assertIn("WantedBy=multi-user.target", unit)
        self.assertIn("Restart=on-failure", unit)
        self.assertEqual(read(self.tmp, "started").strip(), os.path.basename(os.readlink(os.path.join(self.tmp, "enabled"))))
        return shlex.split(next(x[10:] for x in unit.splitlines() if x.startswith("ExecStart=")))

    def test_a_failed_gone_is_retried_only_while_the_module_is_gone(self):
        for i, app in enumerate(("mesh", "vpn-client")):
            self._firewalld()
            name = "retry%d" % i
            out = self.render(name, self._ports_node(name, app))
            self._run_ports(out)
            self._run_ports(out, gone=True, STATUS="252")
            self.assertTrue(read(self.tmp, "rules"))
            command = self._retry_ports()
            env = dict(os.environ, D=self.tmp, PATH=self.tmp + ":" + os.environ["PATH"])
            self.assertNotEqual(subprocess.run(command, env=dict(env, STATUS="252")).returncode, 0)
            if i:
                # The client came back before firewalld did. Its new rules must survive the delayed cleanup.
                new = self.render("back", self._ports_node("back", app))
                self._run_ports(new)
                self.assertFalse(os.path.lexists(os.path.join(self.tmp, "enabled")))
                subprocess.run(command, env=env, check=True)
                self.assertTrue(read(self.tmp, "rules"))
                self._run_ports(new, gone=True)
            else:
                subprocess.run(command, env=env, check=True)
            self.assertEqual(read(self.tmp, "rules"), "")
            self.assertFalse(os.path.lexists(os.path.join(self.tmp, "enabled")))
            self.assertFalse([x for x in os.listdir(self.tmp) if x.startswith("vpn-ports.firewalld")])

    def test_the_vpn_client_retries_after_its_last_port_goes(self):
        self._firewalld()
        self._run_ports(self.render("client", self._ports_node("client", "vpn-client")))
        out = self.render("empty", self._ports_node("empty", "vpn-client", **{"vpn-client": {"vpn_ports": []}}))
        self.assertTrue(os.path.isfile(os.path.join(out, "kiwi/vpn-ports.sh")))
        unit = read(out, "host-units/kn-vpn-ports.service")
        self.assertIn("ExecStart=-", unit)
        self.assertRegex(unit, r"(?m)^After=.*ufw.service.*kiwi-stack.service")
        self.assertNotIn("Needed=yes", unit)
        self._run_ports(out, STATUS="252")
        self.assertTrue(read(self.tmp, "rules"))
        subprocess.run(self._retry_ports(), env=dict(os.environ, D=self.tmp, PATH=self.tmp + ":" + os.environ["PATH"]), check=True)
        self.assertEqual(read(self.tmp, "rules"), "")
        self._run_ports(out)
        self.assertEqual(read(self.tmp, "rules"), "")
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "nft.in")))

    def test_the_mesh_loads_nft_before_firewalld_can_wait(self):
        self._firewalld()
        out = self.render("boot", self._ports_node("boot", "mesh"))
        def start(unit):
            text = read(out, "host-units/" + unit + ".service")
            command = next(x.split("=", 1)[1] for x in text.splitlines() if x.startswith("ExecStart="))
            env = dict(os.environ, D=self.tmp, PATH=self.tmp + ":" + os.environ["PATH"], KIWI_VPN_PORTS_LAST=os.path.join(self.tmp, "vpn-ports.nft"))
            return text, subprocess.run(shlex.split(command.lstrip("-")), env=env, capture_output=True)
        early, p = start("kn-vpn-ports")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(read(self.tmp, "nft.in"))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "calls")))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "ufw.calls")))
        self.assertNotIn("firewalld.service", early)
        self.assertNotIn("ufw.service", early)
        late, p = start("kn-vpn-firewalld")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(read(self.tmp, "rules"))
        self.assertEqual(read(self.tmp, "ufw.calls").splitlines(), ["C status"])
        self.assertRegex(late, r"(?m)^After=.*ufw.service")
        self.assertRegex(late, r"(?m)^After=.*kn-vpn-ports.service")
        self.assertNotRegex(late, r"(?m)^Before=.*(network-pre.target|kn-mesh.service)")

    def test_firewalld_with_the_vpn_client(self):
        self._firewalld()
        a = "10.60.0.0/16"
        out = self.render("client", self._ports_node("client", "vpn-client", mesh_subnet=a))
        self._run_ports(out)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "nft.in")))
        want = self._rich(a, "8080", "tcp") + self._rich(a, "27015-27020", "udp")
        self.assertCountEqual(read(self.tmp, "rules").splitlines(), want)
        # A restart of firewalld replaces its running rules with the permanent ones.
        before = read(self.tmp, "rules").splitlines()
        with open(os.path.join(self.tmp, "rules"), "w") as f:
            for rule in before:
                if rule.startswith("permanent "):
                    f.write(rule + "\n" + rule.replace("permanent ", "runtime ") + "\n")
        self.assertCountEqual(read(self.tmp, "rules").splitlines(), want)
        self._run_ports(out, gone=True)
        self.assertEqual(read(self.tmp, "rules"), "")

    def test_what_a_person_opens_on_the_vpn(self):
        out = self.render("open3", self._ports_node("open3", "mesh", mesh={"vpn_ports": ["8080/tcp", "27015-27020/udp"], "mesh_ssh": False}))
        text = read(out, "kiwi/vpn-ports.sh")
        table = text[text.index("chain open"):text.index("chain to")]
        self.assertIn('tcp dport { 8080 } accept comment "mesh"', table)
        self.assertIn('udp dport { 27015-27020 } accept comment "mesh"', table)
        self.assertNotIn('"ssh"', table)
        for on in ("mesh", "vpn-client"):       # (a port that cannot be: nft would take none of the rules)
            for wrong in ("8080", "80/icmp", "x/tcp", "8080/tcp } accept; #", "70000/tcp", "0/udp", "9002-9000/tcp", "9000-70000/tcp"):
                with self.assertRaisesRegex(AssertionError, "1 != 0", msg=wrong):
                    self.render("open4", self._ports_node("open4", on, **{on: {"vpn_ports": [wrong]}}))
        # its unit is up before any network is, and an apply in which it is not ends with an error
        unit = read(out, "host-units/kn-vpn-ports.service")
        self.assertRegex(unit, r"(?m)^Before=network-pre.target kn-mesh.service kiwi-stack.service$")
        self.assertRegex(unit, r"(?m)^\[X-Kiwi\]\nNeeded=yes$")
        self.assertRegex(read(out, "host-units/kn-mesh.service"), r"(?m)^Wants=.*kn-vpn-ports.service$")

    def _lan(self, name="lan", vpn_ip="", **mesh):
        """A node with the mesh app, and cards(ARGUMENT..., {interface: what is on it}): its vpn-ports.sh on a machine with these
        interfaces (card: a physical one). Returns what nft was given; what it said is in self.said."""
        self._firewalld()
        out = self.render(name, self._ports_node(name, "mesh", mesh=dict({"vpn_ports": ["8080/tcp"]}, **mesh), **({"vpn_ip": vpn_ip} if vpn_ip else {})))
        sysfs = os.path.join(self.tmp, "sys")
        def cards(*args, **env):     # noqa: E306
            on, args = (args[-1], args[:-1]) if args and isinstance(args[-1], dict) else ({}, args)
            shutil.rmtree(sysfs, ignore_errors=True)
            os.makedirs(sysfs)
            for name, uppers in on.items():
                os.makedirs(os.path.join(sysfs, name))
                with open(os.path.join(sysfs, name, "uevent"), "w") as f:
                    f.write("DEVTYPE=vxlan\n" if name.startswith("vx") else "INTERFACE=%s\n" % name)
                for u in uppers.split():
                    os.mkdir(os.path.join(sysfs, name, "device" if u == "card" else "upper_" + u))
            r = subprocess.run(["bash", os.path.join(out, "kiwi/vpn-ports.sh"), *args], text=True, capture_output=True, timeout=30,
                               env=dict(os.environ, **dict(dict(D=self.tmp, PATH=self.tmp + ":" + os.environ["PATH"], KIWI_MESH_SYS=sysfs,
                                                                KIWI_VPN_PORTS_LAST=os.path.join(self.tmp, "vpn-ports.nft"),
                                                                KIWI_VPN_PORTS_LOCK=self.tmp), **env)))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.said = r.stderr
            return read(self.tmp, "nft.in")
        return out, cards

    _names = staticmethod(lambda text: re.search(r"elements = \{ (.*) \} # cards", text).group(1))

    def test_only_a_gateway_node_carries_its_lan_into_the_vpn(self):
        """Every other machine keeps its LAN out of the VPN, and off its own VPN address: by the names of its cards, which are
        the physical ones and the VLANs, bonds and bridges on them, and not the bridges of its VMs and containers. At a start
        the cards of the last time count as well. tests/netns/vpn-lan.sh has it with the kernel and packets."""
        out, cards = self._lan()
        names = self._names
        text = cards({"lo": "", "eth0": "card br0", "br0": "br0.20", "br0.20": "", "eth1": "card bond0", "eth2": "card bond0", "bond0": "",
                      "vnet0": "virbr0", "virbr0": "", "veth1": "knet-a", "eth3": "card vxlan1", "vxlan1": "", "wg0": ""})
        self.assertEqual(names(text), '"-", "bond0", "br0", "br0.20", "eth0", "eth1", "eth2", "eth3"')
        self.assertEqual((text, self.said), (read(self.tmp, "vpn-ports.nft"), ""))
        # the list alone is renewed when it changes, and the file for the next start with it
        self.assertEqual(cards("cards", {"eth0": "card", "lo": ""}),
                         'flush set inet kiwi_vpn_ports cards\nadd element inet kiwi_vpn_ports cards { "-", "eth0" }\n')
        self.assertEqual(read(self.tmp, "vpn-ports.nft"), text.replace(names(text), '"-", "eth0"'))
        self.assertEqual(names(cards("nft", {"lo": "", "eth9": "card"})), '"-", "eth0", "eth9"')
        self.assertEqual(names(cards("nft")), '"-", "eth0", "eth9"')
        self.assertEqual(names(cards()), '"-"')
        gateway = self.render("lan-gw", self._mesh_gateway())
        for f in ("kiwi/vpn-ports.sh", "kiwi/mesh.sh"):
            self.assertNotRegex(read(gateway, f), r"cards\(\)|set cards|chain way|@cards|cards keep", f)

    def test_the_cards_of_the_last_time_stay_until_the_watch_looks(self):
        """A bridge, bond or VLAN may come up long after the VPN's start, which waits for the clock for up to a minute and a half: until
        the watch's first look the names of the last time stay, and every ten seconds the new ones come to them."""
        out, cards = self._lan()
        cards({"eth0": "card br0", "br0": ""})
        self.assertIn('{ "-", "br0", "eth0", "eth1" }', cards("cards", "keep", {"eth0": "card", "eth1": "card"}))
        self.assertEqual(self._names(read(self.tmp, "vpn-ports.nft")), '"-", "br0", "eth0", "eth1"')
        self.assertIn('{ "-", "eth0" }', cards("cards", {"eth0": "card"}))
        t = os.path.join(self.tmp, "clock-run")
        os.makedirs(t)
        ports = os.path.join(t, "ports.sh")
        with open(ports, "w") as f:
            f.write('echo "$*" >> "$T/asked"\n')
        self._run_mesh(out, t, {"timedatectl": "echo no", "sleep": "exit 0"}, KIWI_MESH_CLOCK_WAIT="25", KIWI_VPN_PORTS=ports)
        self.assertEqual(read(t, "asked").splitlines(), ["cards keep"] * 3)        # (its start, then with 20 and with 10 s left)
        mesh = read(out, "kiwi/mesh.sh")
        self.assertLess(mesh.index("\nnew_cards\n"), mesh.index("\none a\n"))

    def test_rules_that_stay_get_those_for_the_lan(self):
        """The first apply of this version whose rules do not load: what an earlier one loaded stays, and knows nothing of the
        LAN. Its chains go beside it, also in the file for the next start, and the apply says it when that fails too."""
        out, cards = self._lan()
        script = read(out, "kiwi/vpn-ports.sh")
        early = re.search(r"(?s)\nrules=\$\(cat <<'N'\n(.*?)N\n\)", script).group(1)
        for name in ("vpn-ports.nft", "nft.live", "nft.in"):
            with open(os.path.join(self.tmp, name), "w") as f:
                f.write(early)
        with open(os.path.join(self.tmp, "nft"), "r+") as f:        # (the whole set is refused, and the LAN's own with NFT_ALL)
            body = f.read().replace('cat > "$D/nft.in"', """text=$(cat)
[[ $text != *"chain pre"* && -z $NFT_ALL ]] || { echo refused >&2; exit 1; }
printf '%s\\n' "$text" > "$D/nft.in\"""")
            f.seek(0)
            f.write(body)
        env = dict(os.environ, D=self.tmp, PATH=self.tmp + ":" + os.environ["PATH"], KIWI_VPN_PORTS_LAST=os.path.join(self.tmp, "vpn-ports.nft"),
                   KIWI_MESH_SYS=os.path.join(self.tmp, "sys"), KIWI_VPN_PORTS_LOCK=self.tmp)
        run = lambda **more: subprocess.run(["bash", os.path.join(out, "kiwi/vpn-ports.sh")], text=True, capture_output=True, timeout=30, env=dict(env, **more))      # noqa: E731
        r = run(NFT_ALL="1")
        self.assertEqual((r.returncode, read(self.tmp, "vpn-ports.nft")), (1, early))
        self.assertIn("those before stay", r.stderr)
        self.assertIn("the rules that keep this machine's LAN out of the VPN do not load: it gets in", r.stderr)
        r = run()
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("it gets in", r.stderr)
        beside = read(self.tmp, "nft.in")
        self.assertRegex(beside, r"(?s)^table inet kiwi_vpn_ports \{\n    set cards .*chain address .*chain way .*chain cards ")
        self.assertEqual(read(self.tmp, "vpn-ports.nft"), early + beside)
        run()
        self.assertEqual(read(self.tmp, "vpn-ports.nft"), early + beside)          # (once)

    def test_two_changes_of_the_vpns_ports_come_one_after_the_other(self):
        """An apply and the watch: the second one reads the cards when the first one has written what it loaded. The firewalls'
        lock on the same folder is taken after this one is given back; whoever waits too long goes on without it."""
        import fcntl
        out, cards = self._lan()
        self._run_ports(out, KIWI_VPN_PORTS_LOCK=self.tmp, KIWI_VPN_PORTS_WAIT="1")      # (with firewalld, in the folder set_ports locks)
        self.assertTrue(read(self.tmp, "rules"))
        folder = os.open(self.tmp, os.O_RDONLY)
        fcntl.flock(folder, fcntl.LOCK_EX)
        began = time.monotonic()
        text = cards("nft", {"eth0": "card"}, KIWI_VPN_PORTS_WAIT="1")
        self.assertGreaterEqual(time.monotonic() - began, 1)
        self.assertEqual(self._names(text), '"-", "eth0"')
        self.assertIn("going on beside it", self.said)
        os.close(folder)
        self.assertEqual([x for x in os.listdir(self.tmp) if x.startswith("vpn-ports.nft")], ["vpn-ports.nft"])

    def test_the_rules_come_back_after_nftables_own_service(self):
        """nftables.service begins with `flush ruleset`: the VPN's ports are loaded after it, and the watch has them again when
        somebody starts it later, on a gateway node too. What does not work it says once."""
        out, _cards = self._lan()
        gateway = self.render("flush-gw", self._mesh_gateway())
        for at, n in ((out, 0), (gateway, 1)):
            self.assertRegex(read(at, "host-units/kn-vpn-ports.service"), r"(?m)^After=nftables.service$")
            t = os.path.join(self.tmp, "flush-%d" % n)
            os.makedirs(t)
            ports = os.path.join(t, "ports.sh")
            with open(ports, "w") as f:
                f.write('echo "$*" >> "$T/asked"; [ "$1" != nft ] || { : > "$T/there"; }; [ "$1" != cards ] || { echo "no cards today"; exit 1; }\n')
            try:
                _did, said = self._watch(at, t, 8, {"nft": '[ "$1 $2 $5" != "list table kiwi_vpn_ports" ] && [ "$1 $2 $4" != "list table kiwi_vpn_ports" ] || [ -e "$T/there" ]'},
                                         KIWI_VPN_PORTS=ports)
                warned = ""
            except AssertionError as e:         # (_watch wants nothing on stderr: here the one line of a list that cannot be renewed)
                said, warned = "", str(e)
            asked = read(t, "asked").splitlines()
            self.assertEqual(asked[0], "nft")
            self.assertEqual(asked.count("nft"), 1)
            if n:
                self.assertEqual(asked, ["nft"])
                self.assertEqual(said.count("were gone: loaded again"), 1)
            else:
                self.assertGreater(asked.count("cards"), 3)
                self.assertEqual(warned.count("\n- no cards today"), 1, warned)

    def test_every_name_of_a_card_that_nftables_can_take(self):
        """The kernel lets a bridge be called nearly anything. What cannot be written for nftables is said, never left out in
        silence, and no name is taken for a pattern."""
        out, cards = self._lan()
        text = cards({"eth0": "card br~#&,ü", "br~#&,ü": "b?", "b?": "", "eth1": "card br*", "br*": "", "eth2": 'card q"q', 'q"q': "", "bx": ""})
        self.assertEqual(self._names(text), '"-", "b?", "br~#&,ü", "eth0", "eth1", "eth2"')
        self.assertEqual(self.said.count("nftables cannot take this name"), 2, self.said)
        self.assertEqual(self._names(cards("nft")), '"-", "b?", "br~#&,ü", "eth0", "eth1", "eth2"')
        self.assertIn('{ "-", "b?" }', cards("cards", {"b?": "card"}))
        self.assertEqual(self._names(read(self.tmp, "vpn-ports.nft")), '"-", "b?"')

    def test_the_masters_addresses_count_for_the_lan_as_well(self):
        """While a master is away mesh.sh hands the questions for its DNS server to the other one: for the machine, its virtual machines
        and its containers, and not for its LAN. (tests/netns/vpn-lan.sh has it with the watch and packets.)"""
        for second, want in ((None, "10.8.0.1,10.8.0.7"), ("10.8.0.2", "10.8.0.1,10.8.0.2,10.8.0.7")):
            _out, cards = self._lan(name="lan%d" % bool(second), **({"master_b": second} if second else {}))
            self.assertIn("        ip daddr { %s } jump cards\n" % want, cards({"eth0": "card"}))

    def test_the_address_the_lan_does_not_reach_is_the_one_the_machine_has(self):
        """The one of its WireGuard config, as mesh.sh takes it, also when vpn_ip in the machine's file is another one."""
        out, cards = self._lan(vpn_ip="10.8.0.99")
        self.assertIn("        ip daddr { 10.8.0.1,10.8.0.7 } jump cards\n", cards({"eth0": "card"}))
        with open(os.path.join(out, "kiwi/mesh/a.conf"), "r+") as f:       # (the second master's config has the same one)
            text = f.read()
            f.seek(0)
            f.truncate()
        with open(os.path.join(out, "kiwi/mesh/b.conf"), "w") as f:
            f.write(text)
        self.assertIn("        ip daddr { 10.8.0.1,10.8.0.7 } jump cards\n", cards({"eth0": "card"}))

    def test_an_apply_ends_with_an_error_without_the_units_a_machine_cannot_do_without(self):
        """kiwi-stack's Needed=yes (ks_units_missing): the machine's place on the VPN, what connects its tunnels and follows
        the masters, and a gateway's routes. Until mesh 0.6.1 an apply in which kn-mesh did not start warned and ended well."""
        mesh = self.render("needed", self._ports_node("needed", "mesh"))
        gateway = self.render("gw2-needed", self._mesh_gateway())
        for out, unit in ((mesh, "kn-mesh.service"), (mesh, "kn-mesh-watch.service"), (gateway, "kn-gateway.service")):
            self.assertRegex(read(out, "host-units/" + unit), r"(?m)^\[X-Kiwi\]\n(?:[^\[\n].*\n)*Needed=yes$", unit)

    def linked_cloud(self, linked=("berg-shac.home",), outside="berg-knae.home", **cloud):
        """{file: text} of a node with Nextcloud, whose network is linked to others of its own domain (their names here:
        `linked`; "": one of another domain)."""
        data = copy.deepcopy(SH3)
        if any(linked):
            data["node"].setdefault("reverse-proxy", {})["federation"] = {"alias": {"domain": "home", "as": outside}, "names": {}, "deny": []}
        data["node"]["cloud"] = dict(data["node"].get("cloud") or {}, **cloud)
        _m, b = self.stack_of(data, linked=[dict({"name": "n%d" % i, "mesh": "10.%d.0.0/16" % (200 + i), "cas": []}, **{"domain": x} if x else {}) for i, x in enumerate(linked)])
        text = {f: x[0].decode() if isinstance(x[0], bytes) else x[0] for f, x in b.files.items()}
        return dict(text, **{"host-units/" + u: x.decode() if isinstance(x, bytes) else x for u, x in b.units.items()})

    def test_a_nextcloud_has_another_name_for_linked_networks_of_its_own_domain(self):
        """Two linked networks with the domain home both have a cloud.sh3.home. Each Nextcloud says which address it has when it shares a
        folder: the other one looked for it on itself (two networks in the lab, 31 Dec 2026)."""
        plain, both = self.linked_cloud(linked=("",)), self.linked_cloud()
        config, ours = "nextcloud-aio-nextcloud/kiwi.config.php", {"kiwi/cloud-linked.sh", "host-units/kn-cloud-linked.service"}
        self.assertFalse(ours & set(plain))
        self.assertNotIn("overwritehost", plain[config])
        self.assertIn("OVERWRITEHOST=cloud.sh3.home", plain["docker-compose.yml"])
        self.assertLessEqual(ours, set(both))
        self.assertTrue(both[config].startswith(plain[config]))
        self.assertNotIn("OVERWRITEHOST", both["docker-compose.yml"])       # (Nextcloud reads it after kiwi.config.php)
        self.assertIn("NAME=cloud.sh3.berg-knae.home\n", both["kiwi/cloud-linked.sh"])
        self.assertRegex(both["host-units/kn-cloud-linked.service"], r"(?m)^\[X-Kiwi\]\n(?:#.*\n)*Gone=.*cloud-linked\.sh gone$")
        self.assertIn("'cloud.berg-knae.home'", self.linked_cloud(nc_hostname="cloud.home")[config])
        # a name outside the network's domain is the same for everybody
        self.assertFalse(ours & set(self.linked_cloud(nc_hostname="cloud.example.org")))

    @unittest.skipUnless(shutil.which("php"), "php not installed")
    def test_nextcloud_takes_the_other_name_only_for_them(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        config = self.linked_cloud(linked=("berg-shac.home", "tal-x2yz.home"))["nextcloud-aio-nextcloud/kiwi.config.php"]
        with open(os.path.join(self.tmp, "router.php"), "w") as f:
            f.write("<?php ob_start(); ?>" + config + "\nob_end_clean(); echo $CONFIG['overwritehost'], ' ', md5(file_get_contents('php://input'));\n")
        php = subprocess.Popen(["php", "-S", "127.0.0.1:%d" % port, os.path.join(self.tmp, "router.php")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(php.wait)
        self.addCleanup(php.kill)
        api = "/ocs/v2.php/apps/files_sharing/api/v1/shares"

        def name(path=api, host="cloud.sh3.home", method="POST", form=None, body=None, kind="application/json"):
            data = urllib.parse.urlencode(form).encode() if form is not None else body
            req = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path), data=data, method=method,
                                         headers={"Host": host, "Content-Type": "application/x-www-form-urlencoded" if form is not None else kind})
            for _ in range(100):
                try:
                    with urllib.request.urlopen(req, timeout=10) as r:
                        got, left = r.read().decode().split(" ")
                        self.assertEqual(left, hashlib.md5(data or b"").hexdigest())        # (Nextcloud reads the body after this)
                        return got
                except urllib.error.URLError as e:
                    if isinstance(e, urllib.error.HTTPError):
                        raise
                    time.sleep(0.1)
            self.fail("php does not answer")
        own, outside = "cloud.sh3.home", "cloud.sh3.berg-knae.home"
        for host, want in ((own, own), (outside, outside), ("Cloud.SH3.berg-knae.HOME", outside), ("x" + outside, own), ("cloud.sh3.berg-shac.home", own)):
            self.assertEqual(name("/index.php/apps/files", host, "GET"), want, host)
        takes = ["sara@cloud.quince.berg-shac.home", "sara@cloud.quince.berg-shac.home/", "sara@https://cloud.quince.berg-shac.home",
                 "sara@https://Cloud.Quince.BERG-SHAC.home/", "SARA@HTTP://cloud.quince.berg-shac.home:443/index.php", "sara@example.org@cloud.papaya.tal-x2yz.home"]
        leaves = ["sara@cloud.quince.home", "sara@berg-shac.home", "sara@xberg-shac.home", "sara@cloud.xberg-shac.home", "sara@cloud.berg-shac.home.example.org",
                  "sara@example.org/@cloud.quince.berg-shac.home", "sara@example.org/cloud.quince.berg-shac.home", "cloud.quince.berg-shac.home", "sara", "",
                  "sara@cloud.quince.berg-shac.home\n"]
        for to, want in [(x, outside) for x in takes] + [(x, own) for x in leaves]:
            for number in (6, "9"):
                sent = {"path": "/Plans", "shareType": number, "shareWith": to}
                self.assertEqual(name(form=sent), want, sent)
                self.assertEqual(name(api + "?format=json", body=json.dumps(sent).encode()), want, sent)
        good = {"shareType": 6, "shareWith": takes[0]}
        for form in (dict(good, shareType=0), dict(good, shareType="06"), {"shareWith": takes[0]}, {"shareType": 6}):
            self.assertEqual(name(form=form), own, form)
        for body in (b"", b"{", b"[]", b"null", b"7", b'"%s"' % takes[0].encode(), b'{"shareType": 6, "shareWith": ["%s"]}' % takes[0].encode(),
                     b'{"shareType": [6], "shareWith": "%s"}' % takes[0].encode(), b"\xff\xfe"):
            self.assertEqual(name(body=body), own, body)
        self.assertEqual(name(api + "/12", form=good), own)
        self.assertEqual(name("/index.php/apps/files?x=" + api, form=good), own)
        self.assertEqual(name(method="PUT", form=good), own)

    def test_the_name_nextcloud_signs_with_goes_with_the_link(self):
        work = os.path.join(self.tmp, "linked-work")
        os.makedirs(os.path.join(work, "bin"))
        script = self.linked_cloud()["kiwi/cloud-linked.sh"]
        units, keep, app = (os.path.join(work, x) for x in ("units", "keep", "app"))
        for d in (units, app):
            os.makedirs(d)
        docker_dir = re.search(r"-e (\S+)/nextcloud-aio-nextcloud/kiwi\.config\.php", script).group(1)
        for a, b in (("/etc/systemd/system", units), ("/var/lib/kiwi-cloud", keep), (docker_dir + "/nextcloud-aio-nextcloud", app)):
            self.assertIn(a, script)
            script = script.replace(a, b)
        config = os.path.join(app, "kiwi.config.php")
        for name, text in (("podman", """#!/bin/bash
cd %s
[[ -e up ]] || exit 125
shift 4
case "$*" in
  true|nc*) ;;
  "cat "*) cat mark 2>/dev/null ;;
  "rm -f "*) rm -f mark ;;
  "sh -c "*) echo "$5" > mark ;;
  *" status "*) echo status >> did; echo '{"installed":true,"maintenance":false,"needsDbUpgrade":false}' ;;
  *config:app*|*memcache*) echo "${*:3}" >> did; [[ ! -e broken ]] ;;
esac
""" % shlex.quote(work)), ("systemctl", "#!/bin/bash\necho systemctl \"$@\" >> %s/did\n" % shlex.quote(work))):
            with open(os.path.join(work, "bin", name), "w") as f:
                f.write(text)
            os.chmod(os.path.join(work, "bin", name), 0o755)

        def run(*args, script=script, at="cloud-linked.sh", **there):
            path = at if os.path.isabs(at) else os.path.join(work, at)
            if not os.path.isabs(at):
                with open(path, "w") as f:
                    f.write(script)
            for name, on in there.items():
                open(os.path.join(work, name), "w").close() if on else os.path.exists(os.path.join(work, name)) and os.unlink(os.path.join(work, name))
            if os.path.exists(os.path.join(work, "did")):
                os.unlink(os.path.join(work, "did"))
            r = subprocess.run(["bash", path, *args], env=dict(os.environ, PATH=os.path.join(work, "bin") + ":" + os.environ["PATH"], KIWI_WAIT="0"),
                               capture_output=True, text=True, timeout=60)
            did = read(work, "did").splitlines() if os.path.exists(os.path.join(work, "did")) else []
            return r.returncode, did
        name, clear = "config:app:%s core ocm_signed_request_identity_external", "memcache:distributed:clear --prefix=ocm-"
        sets = [(name % "set") + " --lazy --type=string --value=cloud.sh3.berg-knae.home", clear]
        self.assertEqual(run(up=True), (0, ["status"] + sets))
        self.assertEqual(run(), (0, []))                                    # an apply that changes nothing, a restart: Nextcloud is not asked
        more = self.linked_cloud(linked=("berg-shac.home", "tal-x2yz.home"))["kiwi/cloud-linked.sh"].replace("/etc/systemd/system", units)
        self.assertEqual(run(script=more), (0, ["status"] + sets))          # another one of them: its address may be known wrongly
        self.assertEqual(run(), (0, ["status"] + sets))
        self.assertEqual(run("gone"), (0, ["status", name % "delete", clear]))
        self.assertFalse(os.listdir(units))
        self.assertEqual(run(), (0, ["status"] + sets))                     # and linked again
        # it fails, or Nextcloud does not run when the link ends: a copy of the script does it later
        open(config, "w").close()
        for how in ({"broken": True}, {"broken": False, "up": False}):
            self.assertEqual([x for x in run("gone", **how)[1] if x.startswith("systemctl")],
                             ["systemctl daemon-reload", "systemctl enable --now kn-cloud-unlinked.service"])
            unit = read(units, "kn-cloud-unlinked.service")
            later = re.search(r"(?m)^ExecStart=/usr/bin/bash (\S+) gone$", unit).group(1)
            self.assertIn("Restart=on-failure", unit)
            self.assertEqual(run("gone", at=later)[0], 1)                   # (not yet: systemd starts it again)
        self.assertEqual(run("gone", at=later, up=True), (0, ["status", name % "delete", clear, "systemctl disable kn-cloud-unlinked.service"]))
        self.assertFalse(os.listdir(units) or os.path.exists(keep))
        # linked again before that, and the app gone from this machine: nothing waits for ever
        run("gone", up=False)
        self.assertEqual(run(up=True)[1][0], "systemctl disable --now kn-cloud-unlinked.service")
        self.assertFalse(os.listdir(units) or os.path.exists(keep))
        run("gone", up=False)
        os.unlink(config)
        self.assertEqual(run("gone", at=later)[0], 0)
        self.assertFalse(os.listdir(units) or os.path.exists(keep))

    def test_a_node_asks_a_linked_networks_service(self):
        """A share between two Nextclouds: each asks the other itself, from its node (kiwi-server backlog 608, the lab, 29 Dec
        2026). The linked network's VPN subnet goes through the first master, which holds the link; its CA lies beside this
        network's own, and Nextcloud takes both although they have one name."""
        out = self.render("ask", self._mesh_node("ask"))
        with open(os.path.join(out, "kiwi", "mesh.sh")) as f:
            self.assertNotIn("the linked networks' VPN subnets", f.read())
        _m, b = self.stack_of(dict(self._mesh_node("ask"), name="ask"), linked=[{"name": "south", "mesh": "10.179.0.1/16", "cas": ["A", "B"]}])       # (as its card may give it: no route takes that)
        with open(os.path.join(out, "kiwi", "mesh.sh"), "w") as f:
            f.write(b.files["kiwi/mesh.sh"][0])
        net = self._run_mesh(out, os.path.join(self.tmp, "ask-run"))
        self.assertIn("AllowedIPs=10.8.0.0/16,10.179.0.0/16\n", read(net, "50-kiwi-mesh-a.netdev"))
        self.assertIn("[Route]\nDestination=10.179.0.0/16\nPreferredSource=10.8.0.7\n", read(net, "50-kiwi-mesh-a.network"))
        if os.path.exists(os.path.join(net, "50-kiwi-mesh-b.netdev")):
            self.assertNotIn("10.179", read(net, "50-kiwi-mesh-b.netdev"))
        php = {}
        for linked in ((), [{"name": "south", "mesh": "10.179.0.0/16", "cas": ["A", "B"]}]):
            _m, b = self.stack_of(SH3, linked=linked)
            files = {k: v[0] for k, v in b.files.items()}
            php[bool(linked)] = files["nextcloud-aio-nextcloud/kiwi.config.php"]
            self.assertEqual({k: v for k, v in files.items() if k.startswith("kiwi/ca/linked")},
                             {"kiwi/ca/linked-south.crt": "A\n", "kiwi/ca/linked-south.2.crt": "B\n"} if linked else {})
        self.assertNotIn("allow_local_remote_servers", php[False])
        self.assertIn("$CONFIG['allow_local_remote_servers'] = true;", php[True])
        self.assertIn("$CONFIG['default_certificates_bundle_path'] = '/etc/ssl/certs/ca-certificates.crt';", php[False])

    def test_a_machine_has_one_address_on_every_master(self):
        """docs/design/one-address.md: both masters' interfaces carry the machine's one address, the VPN subnet is routed
        through the first master first, each master is asked through its own tunnel, and the second master's range for
        phones with the plain WireGuard app leads through it. A second config that names another address does not
        give the machine a second one."""
        data = self._mesh_node("one")
        with open(os.path.join(self.tmp, "secrets", "one.home@b.conf"), "w") as f:
            f.write(WG % "10.9.0.7")
        out = self.render("one", data)
        t = os.path.join(self.tmp, "one-run")
        net = self._run_mesh(out, t)
        self.assertIn("names the address 10.9.0.7, and this machine's is 10.8.0.7", self.said)
        self.assertIn("AllowedIPs=10.8.0.0/16\n", read(net, "50-kiwi-mesh-a.netdev"))
        self.assertIn("AllowedIPs=10.8.0.0/16,10.9.0.0/16\n", read(net, "50-kiwi-mesh-b.netdev"))
        self.assertTrue(read(net, "50-kiwi-mesh-a.network").endswith(
            "[Network]\nAddress=10.8.0.7/32\n[Route]\nDestination=10.8.0.0/16\nPreferredSource=10.8.0.7\nMetric=10\n"
            "[Route]\nDestination=10.8.0.1/32\nPreferredSource=10.8.0.7\n"
            "[Route]\nDestination=10.8.0.0/16\nPreferredSource=10.8.0.7\nTable=151\n"))
        self.assertTrue(read(net, "50-kiwi-mesh-b.network").endswith(
            "[Network]\nAddress=10.8.0.7/32\n[Route]\nDestination=10.8.0.0/16\nPreferredSource=10.8.0.7\nMetric=20\n"
            "[Route]\nDestination=10.8.0.2/32\nPreferredSource=10.8.0.7\n"
            "[Route]\nDestination=10.9.0.0/16\nPreferredSource=10.8.0.7\n"
            "[Route]\nDestination=10.8.0.0/16\nPreferredSource=10.8.0.7\nTable=152\n"))
        # whoever sends as an address of the VPN on another card is dropped before anything looks at the packet
        self.assertIn('iifname != "lo" iifname != "kiwi-mesh-*" ip saddr { 10.8.0.0/16, 10.9.0.0/16 } drop', read(t, "nft.1"))
        # no standby master here: what dropped one's address goes before the tunnel does
        self.assertIn("delete table inet kiwi_mesh_left\n", read(t, "nft.deleted"))
        unit = read(out, "host-units/kn-mesh.service")
        self.assertIn("nft delete table inet kiwi_mesh 2>/dev/null;", unit)
        # started anew it keeps them: its ExecStop, run with a systemctl that says so and an nft that writes down what it is asked
        stop = re.search(r"(?m)^ExecStop=-(.*)$", unit).group(1)
        b = tempfile.mkdtemp(dir=self.tmp)
        for name, text in (("nft", 'echo "$*" >> "$ASKED"'), ("ip", 'test "$1 $2" != "rule del"'),
                           ("systemctl", 'test -z "$JOB" || echo "71 kn-mesh.service $JOB running"')):
            with open(os.path.join(b, name), "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\n%s\n" % text)
            os.chmod(os.path.join(b, name), 0o755)
        # (a stop keeps the rule for VPN addresses on other cards while the interfaces stay: Gone takes it with them)
        self.assertNotIn("kiwi_mesh ", stop)
        for job, deleted in (("restart", 0), ("stop", 4), ("", 4)):
            asked = os.path.join(b, "asked" + job)
            subprocess.run(["bash", "-c", stop], env=dict(os.environ, PATH=b + ":" + os.environ["PATH"], JOB=job, ASKED=asked), check=True)
            self.assertEqual(len(read(b, "asked" + job).splitlines()) if os.path.exists(asked) else 0, deleted, job)
        # what a container or a LAN client sends into the VPN: its source set before the masquerade rules (priority 100),
        # which lose an open connection when its way out becomes another interface
        self.assertIn('type nat hook postrouting priority 99; policy accept;\n        oifname "kiwi-mesh-*" ip saddr != 10.8.0.7 snat to 10.8.0.7\n',
                      read(t, "nft.2"))
        self.assertIn("nft delete table ip kiwi_mesh_src 2>/dev/null;", read(out, "host-units/kn-mesh.service"))
        # a question is answered through the master it came through: each packet from a master marks its connection, what is
        # sent on it looks in that master's table first; on the direct connection the mark goes
        ways = read(t, "nft.3")
        for line in ('iifname "kiwi-mesh-a" ct mark set ct mark and 4278255615 or 0x00a10000',
                     'iifname "kiwi-mesh-b" ct mark set ct mark and 4278255615 or 0x00b10000',
                     'iifname "kiwi-mesh-site" ct mark set ct mark and 4278255615',
                     'iifname != "kiwi-mesh-*" ct mark and 0x00ff0000 == 0x00b10000 meta mark set meta mark and 4278255615 or 0x00b10000',
                     "type route hook output priority mangle"):
            self.assertIn(line, ways)
        # (rules from a run before are taken away first, a bounded number of times: never a loop that cannot end)
        self.assertIn('for _ in 1 2 3 4 5 6 7 8; do ip rule del pref "${WAY[$x]}" 2>/dev/null || break; done', read(out, "kiwi/mesh.sh"))
        rules = [x for x in read(t, "ip").splitlines() if x.startswith("rule add")]
        self.assertEqual(rules, ["rule add pref 151 fwmark 0x00a10000/0x00ff0000 lookup 151",
                                 "rule add pref 152 fwmark 0x00b10000/0x00ff0000 lookup 152"])
        # the masters it asks: each at its own address in the one VPN subnet
        from kiwimodules import machine as machmod, profiles
        mm = machmod.load(self.write("one-m", data))
        profile = profiles.discover()[mm.role]
        resolver.resolve_settings(profile, mm, None)
        spec = resolver.stack_spec(mm, profile, master_ip=mm.master_ip)
        self.assertEqual(modules.master_ips(spec, ["mesh"]), ["10.8.0.1", "10.8.0.2"])
        self.assertEqual(modules.master_ips(spec, ["vpn-client"]), ["10.8.0.1"])
        self.assertEqual(modules.mesh_subnets(spec, ["mesh"]), ["10.8.0.0/16", "10.9.0.0/16"])
        # its port for the machines at its site is open on the machine, and not with direct connections off
        self.assertIn("KS_STACK_PORTS=('51830/udp')", read(out, "stack.sh"))
        off = self.render("one-off", self._mesh_node("one-off", direct=False, site_port=51999))
        self.assertNotIn("51999", read(off, "stack.sh"))
        self.assertIn("ExecStopPost=-/bin/sh -c 'ip link delete kiwi-mesh-site", read(out, "host-units/kn-mesh-watch.service"))
        self.assertIn("PartOf=kn-mesh.service\n", read(out, "host-units/kn-mesh-watch.service"))
        # a machine without nft: it says what it does not get, and goes on (only the tools the script needs in its PATH)
        tools = os.path.join(t, "tools")
        os.makedirs(tools)
        for tool in ("awk", "cat", "cmp", "cp", "mktemp", "rm", "mkdir", "sleep", "timeout"):
            os.symlink(shutil.which(tool), os.path.join(tools, tool))
        os.remove(os.path.join(t, "bin", "nft"))
        os.remove(os.path.join(t, "nft.1"))
        r = subprocess.run([shutil.which("bash"), os.path.join(out, "kiwi", "mesh.sh")], capture_output=True, text=True, timeout=60,
                           env={"PATH": os.path.join(t, "bin") + ":" + tools, "T": t, "KIWI_MESH_NETWORKD": net,
                                "KIWI_MESH_DIR": os.path.join(out, "kiwi", "mesh"), "KIWI_MESH_CONF4": os.path.join(t, "conf4"),
                                "KIWI_MESH_CLOCK": os.path.join(t, "clock"), "KIWI_MESH_LINK_WAIT": "0"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("no nft on this machine", r.stderr)
        self.assertIn("no direct connections to the machines at its site", r.stderr)
        self.assertFalse(os.path.exists(os.path.join(t, "nft.1")))

    # a wg whose interfaces have the config's peer, connected to nothing until something connects it (T/ends.INTERFACE)
    WG_PEER = ('echo "wg $*" >> "$T/log"\ncase "$1 $3" in "show allowed-ips") printf \'%s\\t10.8.0.0/16\\n\' "$PUB" ;; '
               '"show endpoints") printf \'%s\\t%s\\n\' "$PUB" "$(cat "$T/ends.$2" 2>/dev/null || echo "(none)")" ;; esac\n'
               'if [ "$1" = set ]; then while [ $# -gt 1 ]; do [ "$1" != endpoint ] || echo "$2" > "$T/ends.$ifc"; [ "$1" != set ] || ifc=$2; shift; done; fi')

    def _peer(self, out):
        return re.search(r"(?m)^PublicKey = (\S+)", read(out, "kiwi/mesh/a.conf")).group(1)

    def test_the_machine_connects_its_tunnels_itself_once_the_clock_is_right(self):
        """systemd-networkd's files name no endpoint: it would connect at boot before the clock is right, and a master
        remembers the time of a machine's last handshake. The first run of a boot waits for the clock, then connects;
        without wireguard-tools systemd-networkd connects."""
        out = self.render("clock", self._mesh_node("clock"))
        t = os.path.join(self.tmp, "clock-run")
        net = self._run_mesh(out, t)
        self.assertNotIn("Endpoint", read(net, "50-kiwi-mesh-a.netdev"))
        self.assertIn("the clock is not synchronized yet: going on", self.printed)      # (the stand-in waits no second)
        os.remove(os.path.join(t, "clock"))
        self._run_mesh(out, t, KIWI_MESH_CLOCK_WAIT="5")
        self.assertNotIn("clock", self.printed)                                         # (it is right)
        self.assertTrue(os.path.exists(os.path.join(t, "clock")))
        self._run_mesh(out, t)
        self.assertNotIn("clock", self.printed)                                         # once a boot

    def test_without_systemd_networkd_the_script_makes_the_interfaces(self):
        """Fedora CoreOS and uCore have no systemd-networkd (24 Dec 2026: a new machine stayed without its VPN): mesh.sh
        makes the interfaces from the same files. tests/netns/any-master.sh with NETD=no: with the kernel."""
        out = self.render("bare", self._mesh_node("bare"))
        t = os.path.join(self.tmp, "bare-run")
        ip = 'echo "$*" >> "$T/ip"; case "$1 $2" in "link show") exit 1 ;; "rule del"|"addr show") exit 1 ;; esac; exit 0'
        ctl = 'echo "$*" >> "$T/systemctl"; exit 0'
        net = self._run_mesh(out, t, {"networkctl": None, "ip": ip, "systemctl": ctl})
        did, wg = read(t, "ip").splitlines(), read(t, "wg")
        for x, metric in (("a", "10"), ("b", "20")):
            ifc = "kiwi-mesh-" + x
            self.assertIn("link add %s type wireguard" % ifc, did)
            self.assertIn("addr replace 10.8.0.7/32 dev " + ifc, did)
            self.assertIn("link set %s mtu 1380 up" % ifc, did)
            self.assertIn("route replace 10.8.0.0/16 dev %s proto static src 10.8.0.7 metric %s table main" % (ifc, metric), did)
            self.assertIn("set %s private-key %s/%s.key peer " % (ifc, net, ifc), wg)
            # every route of its file, and none that the file has not
            self.assertEqual(sum(d.startswith("route replace ") and " dev %s proto static " % ifc in d for d in did),
                             read(net, "50-%s.network" % ifc).count("[Route]"))
        self.assertFalse(os.path.exists(os.path.join(t, "systemctl")))       # (nothing asked of a service it has not)
        # another VPN address, or a route less: systemd-networkd takes the old one away, here the interface is made anew
        os.makedirs(os.path.join(t, "sys", "kiwi-mesh-a"))
        env = {"KIWI_MESH_SYS": os.path.join(t, "sys")}
        os.remove(os.path.join(t, "ip"))
        self._run_mesh(out, t, {"networkctl": None, "ip": ip}, **env)
        self.assertNotIn("link delete kiwi-mesh-a", read(t, "ip"))                      # (nothing changed: it stays)
        conf = os.path.join(out, "kiwi", "mesh", "a.conf")
        text = read(out, "kiwi/mesh/a.conf")
        with open(conf, "w") as f:
            f.write(text.replace("10.8.0.7", "10.8.0.8"))
        self._run_mesh(out, t, {"networkctl": None, "ip": ip}, **env)
        did = read(t, "ip").splitlines()
        self.assertLess(did.index("link delete kiwi-mesh-a"), did.index("addr replace 10.8.0.8/32 dev kiwi-mesh-a"))
        # an interface that cannot be made ends it with an error that says which, after the other one had its turn, and
        # so does a machine without wg
        self._run_mesh(out, t, {"networkctl": None, "ip": ip.replace("esac;", '"link add") [ "$3" = kiwi-mesh-b ] || exit 2 ;; esac;')}, code=1)
        self.assertIn("mesh: kiwi-mesh-a could not be set up", self.said)
        self.assertNotIn("kiwi-mesh-b could not", self.said)
        self._run_mesh(out, os.path.join(self.tmp, "bare-run2"), {"networkctl": None, "wg": None, "ip": ip}, code=1)
        self.assertIn("neither systemd-networkd nor wireguard-tools", self.said)

    def test_a_masters_name_with_only_an_ipv6_address(self):
        mesh = read(self.render("named", self._mesh_node("named")), "kiwi/mesh.sh")
        # WireGuard takes the brackets, the SSH check through bash's /dev/tcp takes the plain address.
        commands = mesh[mesh.index("numbered()"):mesh.index("goes_to()")] + mesh[mesh.index("    machine_answers()"):mesh.index("    move_to()")]
        checks = """
getent() {
    [ "$1" != ahostsv4 ] || return 2
    echo '2001:db8::1 STREAM master'
    echo '2001:db8::1 DGRAM master'
}
timeout() {
    if [ "$2" = getent ]; then shift; "$@"
    elif [ "$6" = 2001:db8::1 ] && [ "$7" = 22 ]; then echo SSH-2.0; fi
}
answers_of master
machine_answers master 22
"""
        r = subprocess.run(["bash", "-uc", commands + checks], capture_output=True, text=True)
        self.assertEqual((r.stdout.split(), r.returncode), (["[2001:db8::1]"], 0), r.stderr)

    def test_a_tunnel_that_goes_nowhere_is_connected_and_a_standby_master_followed(self):
        """What the VPN client did, for the mesh app: a tunnel without an endpoint is connected at the next look; the
        first master away for so long, its tunnel goes to the standby master, and that is kept for the next start."""
        out = self.render("stand", self._mesh_node("stand", standby_endpoints=["203.0.113.1:51820:22", "203.0.113.9:51820:22"]))
        conf = os.path.join(out, "kiwi", "mesh", "a.conf")
        text = read(out, "kiwi/mesh/a.conf").replace("vpn.example.org", "203.0.113.1")
        with open(conf, "w") as f:
            f.write(text)
        t = os.path.join(self.tmp, "stand-run")
        os.makedirs(t)
        env = {"PUB": self._peer(out), "KIWI_MESH_EVERY": "100", "KIWI_MESH_DOWN": "3"}
        with open(os.path.join(t, "plan.10.8.0.1"), "w") as f:
            f.write("here\n")
        did, said = self._watch(out, t, 3, {"wg": self.WG_PEER}, **env)
        self.assertEqual(read(t, "ends.kiwi-mesh-a"), "203.0.113.1:51820\n")
        self.assertIn("kiwi-mesh-a went nowhere: connected to 203.0.113.1:51820", said)
        self.assertEqual(sum(x.startswith("wg set kiwi-mesh-a") for x in did), 1)    # once
        self.assertFalse(os.path.exists(os.path.join(t, "standby")))
        os.remove(os.path.join(t, "plan.10.8.0.1"))
        did, said = self._watch(out, t, 4, {"wg": self.WG_PEER}, **env)
        self.assertEqual((read(t, "ends.kiwi-mesh-a"), read(t, "standby")), ("203.0.113.9:51820\n", "1\n"))
        self.assertIn("no answer from 10.8.0.1 through 203.0.113.1:51820 for 3 s", said)
        with open(os.path.join(t, "plan.10.8.0.1"), "w") as f:
            f.write("here\n")
        did, said = self._watch(out, t, 3, {"wg": self.WG_PEER}, **env)              # started again: it stays there
        self.assertEqual((read(t, "ends.kiwi-mesh-a"), read(t, "standby")), ("203.0.113.9:51820\n", "1\n"))
        self.assertFalse([x for x in did if x.startswith("wg set kiwi-mesh-a")])

    # an address answers while the tunnel of its interface goes where $T/answers names (a line each)
    PING_AT = ('for x; do [ "${y:-}" != -I ] || i=$x; y=$x; done; [ "$i" = kiwi-mesh-b ] && exit 0; '
               'grep -qxF "$(cat "$T/ends.$i" 2>/dev/null)" "$T/answers" 2>/dev/null')

    def test_a_master_at_this_site_is_dialled_at_its_lan_address(self):
        """kiwi-server docs/design/master-at-home.md: the site file's line `@master` names a master in use at this site and its
        LAN address. The watch dials it there; after two misses its public endpoint again, and the LAN address is tried anew
        after LAN_WAIT looks, twice as long each time. A try without an answer is no miss of the master: the VPN's route stays
        (tests/netns/lan-endpoint.sh has it with the kernel)."""
        out = self.render("home", self._mesh_node("home"))
        conf = os.path.join(out, "kiwi", "mesh", "a.conf")
        text = read(out, "kiwi/mesh/a.conf").replace("vpn.example.org", "203.0.113.8")
        with open(conf, "w") as f:
            f.write(text)
        t = os.path.join(self.tmp, "home-run")
        os.makedirs(t)

        def put(rel, body, mode=0o644):
            with open(os.path.join(t, rel), "w") as f:
                f.write(body)
            os.chmod(os.path.join(t, rel), mode)
        put("near", "@master 10.8.0.1 192.168.1.2:51820\n", 0o600)
        put("ends.kiwi-mesh-a", "203.0.113.8:51820\n")                    # (where the main run connected it)
        put("answers", "192.168.1.2:51820\n203.0.113.8:51820\n")
        put("at.3", '#!/bin/bash\necho 203.0.113.8:51820 > "$T/answers"\n', 0o755)       # the LAN address silent from the fourth look
        put("at.11", '#!/bin/bash\nprintf "192.168.1.2:51820\\n203.0.113.8:51820\\n" > "$T/answers"\n', 0o755)     # and back
        env = {"PUB": self._peer(out), "KIWI_MESH_EVERY": "100", "KIWI_MESH_LAN_WAIT": "2"}
        did, said = self._watch(out, t, 15, {"wg": self.WG_PEER, "ping": self.PING_AT}, **env)
        moves = [x.split(" endpoint ")[1].split()[0] for x in did if x.startswith("wg set kiwi-mesh-a") and " endpoint " in x]
        # the LAN address at once; back after two misses (looks 4, 5); tried at look 7, two misses; again at look 13
        self.assertEqual(moves, ["192.168.1.2:51820", "203.0.113.8:51820", "192.168.1.2:51820", "203.0.113.8:51820", "192.168.1.2:51820"], said)
        self.assertEqual(read(t, "ends.kiwi-mesh-a"), "192.168.1.2:51820\n")
        self.assertEqual(said.count("the master 10.8.0.1 answers at 192.168.1.2:51820 in the LAN: dialled there"), 2, said)
        self.assertIn("the master 10.8.0.1 did not answer twice at 192.168.1.2:51820 in the LAN: dialled at 203.0.113.8:51820 again, "
                      "the LAN address in 2 s", said)
        self.assertIn("the master 10.8.0.1 does not answer at 192.168.1.2:51820 in the LAN: dialled at 203.0.113.8:51820 again, "
                      "the LAN address in 4 s", said)
        # the two misses while it was dialled there count (the master may be away); the try's do not
        self.assertEqual(said.count("the master 10.8.0.1 did not answer twice: the VPN goes through 10.8.0.2"), 1, said)
        self.assertEqual(said.count("the master 10.8.0.1 answers again"), 3, said)
        # the VPN through the second master while a try is open (the one at look 7 found it there already)
        self.assertEqual(said.count("the master 10.8.0.1 is tried at its LAN address: the VPN goes through 10.8.0.2 meanwhile"), 2, said)
        # the line goes, and the LAN address is silent: its public endpoint, and nothing is tried there any more (one that
        # answers there stays: test_a_master_no_longer_named_here_keeps_a_tunnel_that_answers_in_the_lan)
        os.remove(os.path.join(t, "near"))
        for f in ("at.3", "at.11"):
            os.remove(os.path.join(t, f))
        put("answers", "203.0.113.8:51820\n")
        did, said = self._watch(out, t, 8, {"wg": self.WG_PEER, "ping": self.PING_AT}, **env)
        self.assertEqual(read(t, "ends.kiwi-mesh-a"), "203.0.113.8:51820\n")
        self.assertEqual(self._moves(did), ["203.0.113.8:51820"], said)
        # lines that name no master's LAN address are left out, each said once; the second master's line counts for its tunnel
        bad = ["@master 10.8.0.1 203.0.113.8:51820", "@master 10.8.0.1 10.8.0.9:51820", "@master 10.8.0.1 192.168.1.2:0",
               "@master 10.8.0.1 192.168.1.2", "@master 10.8.0.1 192.168.1.2:51820 more", "@master 10.8.0.1 192.168.1.300:51820"]
        put("near", "".join(x + "\n" for x in bad) + "@master 10.8.0.2 192.168.1.3:51820\n", 0o600)
        did, said = self._watch(out, t, 4, {"wg": self.WG_PEER, "ping": self.PING_AT}, **env)
        self.assertEqual(said.count("is no master's LAN address: left out"), len(bad), said)
        self.assertEqual(read(t, "ends.kiwi-mesh-a"), "203.0.113.8:51820\n")
        self.assertEqual(read(t, "ends.kiwi-mesh-b"), "192.168.1.3:51820\n")
        self.assertNotIn("not a neighbour", said)                                        # (the neighbours' part skips the lines)

    def test_an_apply_leaves_a_tunnel_at_the_lan_address(self):
        """The main run connects a tunnel to its public endpoint, but not one that the watch took to the LAN address of a master
        at this site: the line in the site file says it."""
        out = self.render("stay", self._mesh_node("stay"))
        text = read(out, "kiwi/mesh/a.conf").replace("vpn.example.org", "203.0.113.8")
        with open(os.path.join(out, "kiwi", "mesh", "a.conf"), "w") as f:
            f.write(text)
        t = os.path.join(self.tmp, "stay-run")
        os.makedirs(t)
        with open(os.path.join(t, "ends.kiwi-mesh-a"), "w") as f:
            f.write("192.168.1.2:51820\n")
        near = os.path.join(t, "near")
        with open(near, "w") as f:
            f.write("@master 10.8.0.1 192.168.1.2:51820\n")
        ip = 'echo "$*" >> "$T/ip"; [ "$1 $2" = "rule add" ] || [ "$1 $2" = "link show" ]'
        self._run_mesh(out, t, {"wg": self.WG_PEER, "ip": ip}, PUB=self._peer(out), KIWI_MESH_NEAR=near)
        self.assertEqual(read(t, "ends.kiwi-mesh-a"), "192.168.1.2:51820\n")
        os.remove(near)
        self._run_mesh(out, t, {"wg": self.WG_PEER, "ip": ip}, PUB=self._peer(out), KIWI_MESH_NEAR=near)
        self.assertEqual(read(t, "ends.kiwi-mesh-a"), "203.0.113.8:51820\n")

    def _lan_run(self, name, endpoint=None):
        """A node at the site of its first master: (its rendered folder, its run folder, put(REL, BODY, MODE) for files there).
        `endpoint`: the master's public endpoint in its config instead of the name vpn.example.org."""
        out = self.render(name, self._mesh_node(name))
        if endpoint:
            text = read(out, "kiwi/mesh/a.conf").replace("vpn.example.org:51820", endpoint)
            with open(os.path.join(out, "kiwi", "mesh", "a.conf"), "w") as f:
                f.write(text)
        t = os.path.join(self.tmp, name + "-run")
        os.makedirs(t)

        def put(rel, body, mode=0o644):
            with open(os.path.join(t, rel), "w") as f:
                f.write(body)
            os.chmod(os.path.join(t, rel), mode)
        return out, t, put

    @staticmethod
    def _moves(did, x="a"):
        """Where the watch connected the tunnel to the master `x`, one after the other."""
        return [d.split(" endpoint ")[1].split()[0] for d in did if d.startswith("wg set kiwi-mesh-" + x) and " endpoint " in d]

    def test_a_try_at_the_lan_address_never_costs_the_tunnel_that_works(self):
        """The tunnel works at the master's public address, and its name cannot be looked up now (no DNS, or DNS only
        through the VPN). A try at the LAN address that gets no answer goes back to the address the tunnel had, and so does a
        watch that started again in the middle of a try."""
        out, t, put = self._lan_run("try")
        put("near", "@master 10.8.0.1 192.168.1.2:51820\n", 0o600)
        put("ends.kiwi-mesh-a", "203.0.113.8:51820\n")
        put("answers", "203.0.113.8:51820\n")                                  # (the LAN address is silent)
        env = {"PUB": self._peer(out), "KIWI_MESH_EVERY": "100", "KIWI_MESH_LAN_WAIT": "100"}
        stubs = {"wg": self.WG_PEER, "ping": self.PING_AT}
        did, said = self._watch(out, t, 5, stubs, **env)
        self.assertEqual(self._moves(did), ["192.168.1.2:51820", "203.0.113.8:51820"], said)
        # the VPN through the second master while the try is open, and back once it is over; the try's misses are none of the
        # master
        self.assertEqual(said.count("the master 10.8.0.1 is tried at its LAN address: the VPN goes through 10.8.0.2 meanwhile"), 1, said)
        self.assertEqual(said.count("the master 10.8.0.1 answers again: the VPN goes through it"), 1, said)
        self.assertNotIn("did not answer twice", said)
        self.assertTrue([d for d in did if d.startswith("ip route del table ") and d.endswith(" dev kiwi-mesh-a")], did)
        # the watch ends in the middle of a try, and the next one cannot look the name up either
        put("ends.kiwi-mesh-a", "203.0.113.8:51820\n")
        did, said = self._watch(out, t, 2, stubs, **env)
        self.assertEqual(self._moves(did), ["192.168.1.2:51820"], said)
        did, said = self._watch(out, t, 4, stubs, **env)
        self.assertEqual(self._moves(did), ["203.0.113.8:51820"], said)

    def test_one_miss_after_the_lan_address_answered_is_no_way_back(self):
        """Two misses in a row at the LAN address are the way back, not a miss of the try and one after its answer."""
        out, t, put = self._lan_run("once", "203.0.113.8:51820")
        put("near", "@master 10.8.0.1 192.168.1.2:51820\n", 0o600)
        put("ends.kiwi-mesh-a", "203.0.113.8:51820\n")
        put("answers", "203.0.113.8:51820\n")
        both = '#!/bin/bash\nprintf "192.168.1.2:51820\\n203.0.113.8:51820\\n" > "$T/answers"\n'
        put("at.2", both, 0o755)                                                # it answers from the try's second look
        put("at.3", '#!/bin/bash\necho 203.0.113.8:51820 > "$T/answers"\n', 0o755)    # one packet lost
        put("at.4", both, 0o755)
        did, said = self._watch(out, t, 7, {"wg": self.WG_PEER, "ping": self.PING_AT}, PUB=self._peer(out),
                                KIWI_MESH_EVERY="100", KIWI_MESH_LAN_WAIT="100")
        self.assertEqual(self._moves(did), ["192.168.1.2:51820"], said)

    def test_a_tunnel_that_works_at_a_lan_address_is_left_there(self):
        """WireGuard follows a master that answers from another address, a LAN address too, and a watch may start while the
        tunnel is at one that the site file does not name. It stays there while the master answers there, also when the
        master's packets take it there again after each move; silent there, it goes to the public endpoint once."""
        out, t, put = self._lan_run("roam", "203.0.113.8:51820")
        put("ends.kiwi-mesh-a", "192.168.1.9:51820\n")
        put("answers", "192.168.1.9:51820\n203.0.113.8:51820\n")
        for n in range(1, 6):                                                   # (where the master's packets take it)
            put("at.%d" % n, '#!/bin/bash\necho 192.168.1.9:51820 > "$T/ends.kiwi-mesh-a"\n', 0o755)
        env = {"PUB": self._peer(out), "KIWI_MESH_EVERY": "100"}
        did, said = self._watch(out, t, 5, {"wg": self.WG_PEER, "ping": self.PING_AT}, **env)
        self.assertEqual(self._moves(did), [], said)
        for n in range(1, 6):
            os.remove(os.path.join(t, "at.%d" % n))
        put("answers", "203.0.113.8:51820\n")
        did, said = self._watch(out, t, 5, {"wg": self.WG_PEER, "ping": self.PING_AT}, **env)
        self.assertEqual(self._moves(did), ["203.0.113.8:51820"], said)

    def test_an_apply_that_made_the_tunnel_anew_is_followed_by_a_try_at_once(self):
        """An apply that makes the interface anew connects it to the public endpoint (the interface has no endpoint any more).
        Behind a router that does not send its public address back into the LAN that one leads nowhere: the watch tries the
        LAN address again at once, not after its wait."""
        out, t, put = self._lan_run("again", "203.0.113.8:51820")
        put("near", "@master 10.8.0.1 192.168.1.2:51820\n", 0o600)
        put("ends.kiwi-mesh-a", "203.0.113.8:51820\n")
        put("answers", "192.168.1.2:51820\n")
        put("at.3", '#!/bin/bash\necho 203.0.113.8:51820 > "$T/ends.kiwi-mesh-a"\n', 0o755)      # (the apply)
        did, said = self._watch(out, t, 6, {"wg": self.WG_PEER, "ping": self.PING_AT}, PUB=self._peer(out), KIWI_MESH_EVERY="100",
                                KIWI_MESH_LAN_WAIT="100")
        self.assertEqual(self._moves(did), ["192.168.1.2:51820", "192.168.1.2:51820"], said)
        self.assertEqual(read(t, "ends.kiwi-mesh-a"), "192.168.1.2:51820\n")

    def test_an_ipv6_endpoint_does_not_end_the_watch(self):
        """WireGuard writes an IPv6 endpoint its own way ([2001:db8::8] for [2001:db8:0::8]): no LAN address, and the watch
        goes on."""
        out, t, put = self._lan_run("six", "[2001:db8:0::8]:51820")
        put("ends.kiwi-mesh-a", "[2001:db8::8]:51820\n")
        put("answers", "[2001:db8::8]:51820\n")
        did, said = self._watch(out, t, 3, {"wg": self.WG_PEER, "ping": self.PING_AT}, PUB=self._peer(out), KIWI_MESH_EVERY="100")
        self.assertEqual(self._moves(did), [], said)

    def test_a_named_master_keeps_what_answers_and_tries_each_other_address(self):
        out, t, put = self._lan_run("addresses")
        stubs = {"wg": self.WG_PEER, "ping": self.PING_AT,
                 "getent": 'printf "%s STREAM master\\n" 2001:db8::1 2001:db8::2 192.0.2.1 192.0.2.1 192.0.2.2'}
        env = dict(PUB=self._peer(out), KIWI_MESH_RESOLVER="getent ahosts", KIWI_MESH_EVERY="100", KIWI_MESH_TURN="1", LOOK=".05")
        # A working tunnel stays even if DNS no longer lists its address, also on an apply.
        for current in ("[2001:db8::9]:51820\n", "[2001:db8::1]:51820\n"):
            put("ends.kiwi-mesh-a", current)
            put("answers", current)
            self._run_mesh(out, t, stubs, **env)
            self.assertEqual(read(t, "ends.kiwi-mesh-a"), current)
            did, said = self._watch(out, t, 7, stubs, have="a", **env)
            self.assertEqual(self._moves(did), [], said)
        put("answers", "192.0.2.2:51820\n")
        did, said = self._watch(out, t, 19, stubs, have="a", **env)
        self.assertEqual(self._moves(did), ["192.0.2.1:51820", "192.0.2.2:51820"], said)
        self.assertGreaterEqual(did[:next(i for i, x in enumerate(did) if x.startswith("wg set kiwi-mesh-a"))].count("look"), 4)
        # The first IPv4 address is still dead. Get past both IPv4 answers and the first IPv6 answer.
        put("answers", "[2001:db8::2]:51820\n")
        did, said = self._watch(out, t, 23, stubs, have="a", **env)
        self.assertEqual(self._moves(did), ["192.0.2.1:51820", "[2001:db8::1]:51820", "[2001:db8::2]:51820"], said)
        put("answers", "")
        # Nobody answers, as while the master restarts: from the front again, until one does.
        did, said = self._watch(out, t, 43, stubs, have="a", **env)
        moves = self._moves(did)
        self.assertEqual(moves[:5], ["192.0.2.1:51820", "192.0.2.2:51820", "[2001:db8::1]:51820", "192.0.2.1:51820", "192.0.2.2:51820"], said)
        # Each has fifteen seconds for its answer.
        put("ends.kiwi-mesh-a", "[2001:db8::2]:51820\n")
        did, said = self._watch(out, t, 36, stubs, have="a", **dict(env, KIWI_MESH_TURN="15"))
        self.assertEqual(self._moves(did)[:2], ["192.0.2.1:51820", "192.0.2.2:51820"], said)
        first, second = [i for i, x in enumerate(did) if x.startswith("wg set kiwi-mesh-a")][:2]
        self.assertIn(did[first:second].count("look"), (15, 16), said)

    def test_without_ping_no_lan_address_is_tried(self):
        """Without ping the watch cannot tell an answer at the LAN address (its stand-in sends and hears nothing): the master is
        dialled at its public endpoint, and the machine says why once."""
        out, t, put = self._lan_run("noping", "203.0.113.8:51820")
        put("near", "@master 10.8.0.1 192.168.1.2:51820\n", 0o600)
        put("ends.kiwi-mesh-a", "203.0.113.8:51820\n")
        did, said = self._watch(out, t, 4, {"wg": self.WG_PEER, "ping": None}, PUB=self._peer(out), KIWI_MESH_EVERY="1",
                                KIWI_MESH_LAN_WAIT="1")
        self.assertEqual(self._moves(did), [], said)
        self.assertEqual(said.count("no ping on this machine"), 1, said)

    def test_a_master_no_longer_named_here_keeps_a_tunnel_that_answers_in_the_lan(self):
        """The control node names the master at this site no more (its reports were late, or the machine moved): a tunnel that
        works at the LAN address stays there until the master does not answer there twice, and nothing is tried there after.
        Lines the control node has not said for an hour count no more, as a PC's."""
        out, t, put = self._lan_run("kept", "203.0.113.8:51820")
        put("near", "@master 10.8.0.1 192.168.1.2:51820\n", 0o600)
        put("ends.kiwi-mesh-a", "203.0.113.8:51820\n")
        put("answers", "192.168.1.2:51820\n203.0.113.8:51820\n")
        put("at.3", '#!/bin/bash\n: > "$T/near"\n', 0o755)
        env = {"PUB": self._peer(out), "KIWI_MESH_EVERY": "1", "KIWI_MESH_LAN_WAIT": "2"}
        stubs = {"wg": self.WG_PEER, "ping": self.PING_AT}
        did, said = self._watch(out, t, 6, stubs, **env)
        self.assertEqual(self._moves(did), ["192.168.1.2:51820"], said)
        os.remove(os.path.join(t, "at.3"))
        put("at.2", '#!/bin/bash\necho 203.0.113.8:51820 > "$T/answers"\n', 0o755)       # silent there from the third look
        did, said = self._watch(out, t, 9, stubs, **env)
        self.assertEqual(self._moves(did), ["203.0.113.8:51820"], said)
        # a line from two hours ago
        os.remove(os.path.join(t, "at.2"))
        put("near", "@master 10.8.0.1 192.168.1.2:51820\n", 0o600)
        os.utime(os.path.join(t, "near"), (time.time() - 7200, time.time() - 7200))
        put("answers", "192.168.1.2:51820\n203.0.113.8:51820\n")
        did, said = self._watch(out, t, 4, stubs, **env)
        self.assertEqual(self._moves(did), [], said)

    def test_a_silent_connection_is_sent_through_both_masters(self):
        """A phone that only receives sends no ACK through the master it went to: what the machine sends again goes
        through the other master as well (tests/drills/one-address-netns.py of kiwi-server has the connection)."""
        out = self.render("quiet", self._mesh_node("quiet"))
        t = os.path.join(self.tmp, "quiet-run")
        self._run_mesh(out, t)
        rules = read(t, "nft.4")
        for line in ("ip daddr != 10.8.0.0/16 return", "ct id @heard return", 'oifname "kiwi-mesh-a" dup to 10.8.0.2', 'oifname "kiwi-mesh-b" dup to 10.8.0.1'):
            self.assertIn("        " + line + "\n", rules)
        self.assertIn("nft delete table ip kiwi_mesh_try", read(out, "kn-mesh.service") if os.path.exists(os.path.join(out, "kn-mesh.service"))
                      else "".join(read(d, f) for d, _s, fs in os.walk(out) for f in fs if f == "kn-mesh.service"))

    def test_the_vpn_goes_through_the_master_that_answers(self):
        """A master that did not answer twice loses the VPN subnet's route while the other one answers, and has it back
        after three answers: a connection goes on through the other master. With neither answering both routes stay:
        a machine never takes its own VPN away."""
        out = self.render("move", self._mesh_node("move"))
        t = os.path.join(self.tmp, "move-run")
        os.makedirs(t)

        def plan(a, b):
            for ip, states in (("10.8.0.1", a), ("10.8.0.2", b)):
                with open(os.path.join(t, "plan." + ip), "w") as f:
                    f.write("".join(x + "\n" for x in states))
        on = {x: ["ip route replace table %s 10.8.0.0/16 dev kiwi-mesh-%s proto static src 10.8.0.7 metric %d" % (t_, x, m)
                  for t_ in ("main", own)] for x, m, own in (("a", 10, "151"), ("b", 20, "152"))}
        off_a = ["ip route del table %s 10.8.0.0/16 dev kiwi-mesh-a" % t_ for t_ in ("main", "151")]
        plan(["here", "gone", "gone", "gone", "here", "here", "here"], ["here"])
        did, said = self._watch(out, t, 8, {}, KIWI_MESH_EVERY="100")
        # (each master's own address, a /32: the test after the next)
        routes = [x for x in did if x == "look" or " route " in x and "/32 " not in x]
        self.assertEqual(routes, on["a"] + on["b"] + ["look", "look"] + (off_a + ["look"]) * 4 + on["a"] + ["look", "look"], said)
        self.assertIn("the master 10.8.0.1 did not answer twice: the VPN goes through 10.8.0.2", said)
        self.assertIn("the master 10.8.0.1 answers again: the VPN goes through it", said)
        self.assertIn("ping -c 1", read(out, "kiwi/mesh.sh"))
        plan(["gone"], ["gone"])
        did, said = self._watch(out, t, 5, {}, KIWI_MESH_EVERY="100")
        self.assertFalse([x for x in did if " route del " in x], did)
        self.assertEqual(said, "")
        plan(["here"], ["here", "gone"])                # the second master away: nothing moves, the first carries it
        did, said = self._watch(out, t, 5, {}, KIWI_MESH_EVERY="100")
        self.assertIn("ip route del table main 10.8.0.0/16 dev kiwi-mesh-b", did)
        self.assertIn("ip route del table 152 10.8.0.0/16 dev kiwi-mesh-b", did)     # (what came through it is answered as the rest)
        self.assertNotIn(off_a[0], did)

    def test_a_master_that_does_not_answer_is_asked_through_the_other(self):
        """The masters pass each other's own address on (their link): a machine that one of them does not answer opens its
        address through the other one's tunnel, and through its own again once it answers. With neither answering it stays."""
        out = self.render("over", self._mesh_node("over"))
        t = os.path.join(self.tmp, "over-run")
        os.makedirs(t)

        def ways(a, b, looks, address):
            for ip, states in (("10.8.0.1", a), ("10.8.0.2", b)):
                with open(os.path.join(t, "plan." + ip), "w") as f:
                    f.write("".join(x + "\n" for x in states))
            did, said = self._watch(out, t, looks, {}, KIWI_MESH_EVERY="100")
            return [re.search(r" dev kiwi-mesh-([ab]) ", x).group(1) for x in did if x.startswith("ip route replace table main %s/32 " % address)]
        self.assertEqual(ways(["here"], ["here", "gone", "gone", "here"], 8, "10.8.0.2")[-2:], ["a", "b"])
        self.assertNotIn("b", ways(["here"], ["here", "gone", "gone", "here"], 8, "10.8.0.1"))
        self.assertEqual(ways(["gone"], ["here"], 5, "10.8.0.1")[-1], "b")
        self.assertNotIn("b", ways(["gone"], ["gone"], 5, "10.8.0.1"))

    def test_the_master_a_machine_does_not_reach_is_on_record(self):
        """The state file kiwi-server reads with each look names a master that does not answer here while the other one does,
        and since when: once it answers again, or with neither answering, nothing. With direct connections or without."""
        t = os.path.join(self.tmp, "away-run")
        os.makedirs(t)
        for name, node in (("away1", {}), ("away2", {"direct": False})):
            out = self.render(name, self._mesh_node(name, **node))
            port = "" if node else "port 51830\n"

            def seen(a, b, looks=7, out=out):
                for ip, states in (("10.8.0.1", a), ("10.8.0.2", b)):
                    with open(os.path.join(t, "plan." + ip), "w") as f:
                        f.write("".join(x + "\n" for x in states))
                for n in range(1, looks + 1):
                    with open(os.path.join(t, "at.%d" % n), "w") as f:
                        f.write('#!/bin/bash\ncat "$T/state" > "$T/seen.%d" 2>/dev/null || true\n' % n)
                    os.chmod(os.path.join(t, "at.%d" % n), 0o755)
                self._watch(out, t, looks, {}, KIWI_MESH_EVERY="100")
                return [re.sub(r"(?m)^(away \S+) (\d+)$", lambda m: "%s %s" % (m.group(1), abs(int(m.group(2)) - time.time()) < 60),
                               read(t, "seen.%d" % n)) for n in range(1, looks + 1)]
            away = "away 10.8.0.2 True\n" + port
            self.assertEqual(seen(["here"], ["here", "gone", "gone", "here"]), [port, port, away, away, away, port, port], name)
            self.assertEqual(seen(["gone"], ["here"])[-1], "away 10.8.0.1 True\n" + port, name)
            self.assertEqual(seen(["gone"], ["gone"])[-1], port, name)

    def test_the_machines_at_one_site_are_peers_as_the_file_says(self):
        """docs/design/one-address.md, direct connections: the peers of kiwi-mesh-site are the neighbours in the file
        kiwi-server's agent keeps, each with its key, the pair's pre-shared key, its VPN address and the address where it
        answers on the direct connection only. One that answers there is reached directly; after two misses through a
        master, and directly again when it answers. A line that is torn or wrong is left out; without the file the
        interface goes; when the watch ends it goes too."""
        out = self.render("site", self._mesh_node("site"))
        t = os.path.join(self.tmp, "site-run")
        os.makedirs(t)
        key, psk = "K" * 43 + "=", "P" * 43 + "="         # (the length of a WireGuard key; never one of a real machine)
        for ip in ("10.8.0.1", "10.8.0.2"):
            with open(os.path.join(t, "plan." + ip), "w") as f:
                f.write("here\n")
        with open(os.path.join(t, "plan.fe80::a08:6"), "w") as f:
            f.write("here\ngone\ngone\nhere\n")
        with open(os.path.join(t, "near"), "w") as f:
            f.write("y %s %s 10.8.0.6 192.168.1.21:51830\n" % (key, psk)         # a neighbour
                    + "torn %s\n" % key                                           # a line cut off
                    + "self %s %s 10.8.0.7 192.168.1.30:51830\n" % (key, psk)     # this machine's own address
                    + "gate %s %s 10.8.0.1 192.168.1.31:51830\n" % (key, psk)     # a master's address
                    + "odd %s %s 10.8.0.9 192.168.1.32:51830;reboot\n" % (key, psk)
                    + "far %s %s 192.168.1.1 192.168.1.33:51830\n" % (key, psk))  # an address outside the VPN subnet
        with open(os.path.join(t, "at.4"), "w") as f:      # after the fourth look the control node names nobody any more
            f.write('#!/bin/bash\nrm -f "$T/near"\n')
        os.chmod(os.path.join(t, "at.4"), 0o755)
        did, said = self._watch(out, t, 6, {}, KIWI_MESH_EVERY="100")
        did = [x for x in did if "kiwi-mesh-site" in x or x == "look"]
        net = os.path.join(t, "network")
        direct = ["ip route replace table %s 10.8.0.6/32 dev kiwi-mesh-site proto static src 10.8.0.7" % t_ for t_ in ("main", "151", "152")]
        gone = ["ip route del table %s 10.8.0.6/32 dev kiwi-mesh-site" % t_ for t_ in ("main", "151", "152")]
        self.assertEqual(did[:15], [
            "ip link delete kiwi-mesh-site",                # (what a watch before this one left)
            "ip link show kiwi-mesh-site", "ip link add kiwi-mesh-site type wireguard",
            "wg set kiwi-mesh-site private-key %s/kiwi-mesh-a.key listen-port 51830" % net,
            # its VPN address there too: what a container or a LAN client sends through it masqueraded leaves from it
            "ip addr add 10.8.0.7/32 dev kiwi-mesh-site",
            "ip -6 addr add fe80::a08:7/64 dev kiwi-mesh-site nodad", "ip link set kiwi-mesh-site mtu 1380 up",
            "wg set kiwi-mesh-site peer %s preshared-key /dev/fd/63 allowed-ips 10.8.0.6/32,fe80::a08:6/128 endpoint 192.168.1.21:51830" % key,
            ] + direct + direct + ["look"], said)           # (said again with each slow look, of which the first is one)
        self.assertEqual(did[15:], ["look"] + gone + ["look"] + direct + ["look", "ip link show kiwi-mesh-site",
                                   "ip link delete kiwi-mesh-site", "look", "look", "ip link delete kiwi-mesh-site"], said)
        for name in ("torn", "self", "gate", "odd", "far"):
            self.assertIn("is not a neighbour: left out (%s)" % name, said)
        self.assertIn("y is reached directly\n", said)
        self.assertIn("y did not answer on the LAN twice: reached through a master\n", said)
        self.assertIn("no neighbour at this site: kiwi-mesh-site goes", said)
        self.assertFalse(os.path.exists(os.path.join(t, "state")))          # (gone with the interface)
        # the neighbour's LAN address is only named again when the control node says another one: WireGuard follows it itself
        with open(os.path.join(t, "near"), "w") as f:
            f.write("y %s %s 10.8.0.6 192.168.1.21:51830\n" % (key, psk))
        with open(os.path.join(t, "at.2"), "w") as f:
            f.write('#!/bin/bash\nsed -i "s/192.168.1.21/192.168.1.77/" "$T/near"; cp "$T/state" "$T/state.seen"\n')
        os.chmod(os.path.join(t, "at.2"), 0o755)
        os.remove(os.path.join(t, "at.4"))
        with open(os.path.join(t, "plan.fe80::a08:6"), "w") as f:
            f.write("here\n")
        did, said = self._watch(out, t, 4, {}, KIWI_MESH_EVERY="100")
        peers = [x for x in did if x.startswith("wg set kiwi-mesh-site peer")]
        self.assertEqual([x.split(" allowed-ips ")[1] for x in peers],
                         ["10.8.0.6/32,fe80::a08:6/128 endpoint 192.168.1.21:51830", "10.8.0.6/32,fe80::a08:6/128 endpoint 192.168.1.77:51830"])
        self.assertEqual(did.count(direct[0]), 2)           # (it stayed direct while its address changed)
        self.assertEqual(read(t, "state.seen"), "port 51830\ny direct\n")     # what kiwi-server's agent reports
        # the check is a packet as big as the tunnel carries: a small one passes a LAN that drops a transfer's
        self.assertIn('-s "$(( site_mtu - 48 ))" -M do -I "$SITE"', read(out, "kiwi/mesh.sh"))
        # direct connections off: the file is not read, the interface is never made, and no port is reported
        os.remove(os.path.join(t, "at.2"))
        off = self.render("site-off", self._mesh_node("site-off", direct=False))
        did, said = self._watch(off, t, 3, {}, KIWI_MESH_EVERY="100")
        self.assertFalse([x for x in did if x.startswith("wg set kiwi-mesh-site") or "link add" in x], did)
        self.assertFalse(os.path.exists(os.path.join(t, "state")))
        # no nftables rule against the VPN's addresses on other cards (no nft, or it took no table): no direct connection
        # either, said once, and nothing reported that would make the control node name this machine to others
        did, said = self._watch(out, t, 3, {"nft": "exit 1"}, KIWI_MESH_EVERY="100")
        self.assertFalse([x for x in did if x.startswith("wg set") or "link add" in x], did)
        self.assertEqual(said.count("no direct connections: nothing keeps the VPN's addresses off this machine's other cards"), 1)
        self.assertFalse(os.path.exists(os.path.join(t, "state")))
        # no config of a master yet, so no VPN address: that is the reason it says, nothing about nft
        did, said = self._watch(out, t, 3, {}, KIWI_MESH_EVERY="100", KIWI_MESH_DIR=os.path.join(t, "none"))
        self.assertFalse([x for x in did if x.startswith("wg set") or "link add" in x], did)
        self.assertIn("no direct connections: this machine has no VPN address yet. Its neighbours", said)
        self.assertNotIn("is nft installed?", said)
        # the rule goes while a direct connection is up (kn-mesh.service stopped): the interface goes with it, at the next look
        with open(os.path.join(t, "at.2"), "w") as fh:
            fh.write('#!/bin/sh\n: > "$T/norule"\n')
        os.chmod(os.path.join(t, "at.2"), 0o755)
        did, said = self._watch(out, t, 4, {"nft": '[ ! -e "$T/norule" ]'})
        made = did.index("ip link add kiwi-mesh-site type wireguard")
        gone = [i for i, x in enumerate(did) if x == "ip link delete kiwi-mesh-site" and i > made]
        self.assertTrue(gone, did)
        self.assertGreaterEqual(did[:gone[0]].count("look"), 2)
        self.assertNotIn("ip link add kiwi-mesh-site type wireguard", did[gone[0]:])       # and stays away without the rule
        self.assertEqual(said.count("no direct connections: nothing keeps"), 1)
        self.assertFalse(os.path.exists(os.path.join(t, "state")))
        os.remove(os.path.join(t, "at.2"))
        os.remove(os.path.join(t, "norule"))

    def test_pc_at_home_uses_a_listener_that_can_answer_again(self):
        drill = read(ROOT, "tests/netns/pc-at-home.sh")
        choose = drill[drill.index("# the VPN server's image"):drill.index('N="net ha hb')]
        for help_, stand_in in (("-l -p PORT -e PROG", True), ("-l -k -s ADDR -p PORT -e PROG", False)):
            d = tempfile.mkdtemp(dir=self.tmp)
            r = subprocess.run(["bash", "-c", 'busybox() { echo "$HELP"; }\n' + choose], capture_output=True, text=True, env=dict(os.environ, W=d, HELP=help_))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(os.access(os.path.join(d, "bin", "busybox"), os.X_OK), stand_in)

    def test_a_pc_at_home_is_a_peer_that_is_answered_where_it_was_heard(self):
        """docs/design/one-address.md, "A PC at home": a line with `-` for the LAN address is a PC. It is a peer of
        kiwi-mesh-site for its one address, without an endpoint: it connects. No route to it but in a table of its own,
        which only what goes to a PC heard there last takes; nobody pings it, and it is no neighbour in what is reported.
        Not named any more, or its file an hour old: out."""
        out = self.render("pc", self._mesh_node("pc"))
        sh = read(out, "kiwi/mesh.sh")
        t = os.path.join(self.tmp, "pc-run")
        os.makedirs(t)
        key, psk = "K" * 43 + "=", "P" * 43 + "="
        for ip in ("10.8.0.1", "10.8.0.2"):
            with open(os.path.join(t, "plan." + ip), "w") as f:
                f.write("here\n")
        line = "desk %s %s 10.8.6.2 -\n" % (key, psk)

        def near(text=line, age=0):
            with open(os.path.join(t, "near"), "w") as f:
                f.write(text)
            os.utime(os.path.join(t, "near"), (time.time() - age,) * 2)

        def at(look, body):
            with open(os.path.join(t, "at.%d" % look), "w") as f:
                f.write("#!/bin/bash\n" + body + "\n")
            os.chmod(os.path.join(t, "at.%d" % look), 0o755)
        # nft as the kernel keeps it: which tables there are, what each run was given
        nft = 'echo "nft $*" >> "$T/log"; case "$*" in "-f -") cat >> "$T/tables" ;; "list table inet kiwi_mesh_pc") grep -q kiwi_mesh_pc "$T/tables" 2>/dev/null ;; "delete table inet kiwi_mesh_pc") rm -f "$T/tables" ;; esac'
        other = "y %s %s 10.8.0.6 192.168.1.21:51830\n" % ("Y" * 43 + "=", psk)
        near(line + other)
        at(3, 'cp "$T/state" "$T/state.seen"; cp "$T/tables" "$T/tables.seen"; sed -i /^desk/d "$T/near"')
        did, said = self._watch(out, t, 5, {"nft": nft})
        peers = [x for x in did if x.startswith("wg set kiwi-mesh-site peer " + key)]
        self.assertEqual(peers, ["wg set kiwi-mesh-site peer %s preshared-key /dev/fd/63 allowed-ips 10.8.6.2/32" % key,
                                 "wg set kiwi-mesh-site peer %s remove" % key], said)
        self.assertEqual([x for x in did if "10.8.6.2" in x and x.startswith("ip ")],
                         ["ip route replace table 153 10.8.6.2/32 dev kiwi-mesh-site proto static src 10.8.0.7",
                          "ip route del table 153 10.8.6.2/32"])
        self.assertIn("ip rule add pref 153 fwmark 0x00c10000/0x00ff0000 lookup 153", did)
        self.assertIn("add element inet kiwi_mesh_pc pcs { 10.8.6.2 }\n", read(t, "tables.seen"))
        self.assertIn("nft delete element inet kiwi_mesh_pc here { 10.8.6.2 }", did)
        self.assertEqual(read(t, "state.seen"), "port 51830\ny master\n")
        table = read(t, "tables.seen")
        self.assertIn('iifname "kiwi-mesh-site" ip saddr @pcs ip saddr != @here add @here { ip saddr }', table)
        self.assertIn('iifname "kiwi-mesh-a" ip saddr @here delete @here { ip saddr }', table)
        # a connection in the second master's range stays with that master, and says nothing about where the PC is
        self.assertIn('iifname "kiwi-mesh-b" ct state new ip saddr @here delete @here { ip saddr }', table)
        self.assertEqual(table.count("ip daddr @here ct mark and 0x00ff0000 != 0x00b10000 meta mark set meta mark and 4278255615 or 0x00c10000"), 2)
        # who comes in there reaches this machine alone: nothing behind it, no other peer
        self.assertIn('echo "iifname \\"$SITE\\" ip daddr != $own drop"', sh)
        # This node carries no PC for others. When its last neighbour goes, its PC table and routes go too.
        near(line)
        at(3, ': > "$T/near"; echo removed >> "$T/log"')
        did, said = self._watch(out, t, 5, {"nft": nft, "iptables": 'echo "iptables $*" >> "$T/log"'})
        first = did.index("removed") + 1
        after = did[first:did.index("look", first)]
        self.assertIn("nft delete table inet kiwi_mesh_pc", after)
        self.assertIn("ip route flush table 153", after)
        self.assertFalse([x for x in did if "KIWI_HOME" in x and " -D " not in x and " -F " not in x and " -X " not in x], said)
        # an address of the network's own machines, or no such address, is no PC
        for bad in ("10.8.0.7", "10.8.0.1", "192.168.1.9"):
            near(line.replace("10.8.6.2", bad))
            did, said = self._watch(out, t, 2, {"nft": nft})
            self.assertFalse([x for x in did if x.startswith("wg set kiwi-mesh-site peer")], bad)
        # the control node has not named it for an hour (no word from it at all): out; the neighbours stay
        os.remove(os.path.join(t, "at.3"))
        near(line + other)
        at(3, 'touch -d "2 hours ago" "$T/near"')
        did, said = self._watch(out, t, 6, {"nft": nft})
        self.assertIn("wg set kiwi-mesh-site peer %s remove" % key, did)
        self.assertNotIn("wg set kiwi-mesh-site peer %s remove" % ("Y" * 43 + "="), did)
        # nothing was heard of it there for a minute: through a master again
        os.remove(os.path.join(t, "at.3"))
        near()
        wg = 'echo "wg $*" >> "$T/log"; [ "$*" != "show kiwi-mesh-site transfer" ] || echo "%s 500 900"' % key
        did, said = self._watch(out, t, 4, {"nft": nft, "wg": wg}, KIWI_MESH_PC_QUIET="0")
        self.assertIn("nft delete element inet kiwi_mesh_pc here { 10.8.6.2 }", did)
        self.assertNotIn("wg set kiwi-mesh-site peer %s remove" % key, did)
        # the main run ran before this machine had an address: its table lacks the rule for what comes in there. The watch sets
        # it; where it cannot, there is no peer at all, and with the rule there it is set once
        rule = 'nft add rule inet kiwi_mesh in iifname "kiwi-mesh-site" ip daddr != 10.8.0.7 drop'
        self.assertIn(rule, did)
        self.assertLess(did.index(rule), did.index("ip link add kiwi-mesh-site type wireguard"))
        near()
        did, said = self._watch(out, t, 3, {"nft": nft + '; case "$*" in "add rule inet kiwi_mesh "*) exit 1 ;; esac'})
        self.assertFalse([x for x in did if x.startswith("wg set kiwi-mesh-site") or x.startswith("ip link add")], did)
        there = '"list chain inet kiwi_mesh in") echo "iifname \\"kiwi-mesh-site\\" ip daddr != 10.8.0.7 drop" ;; "list table inet kiwi_mesh_pc")'
        did, said = self._watch(out, t, 3, {"nft": nft.replace('"list table inet kiwi_mesh_pc")', there, 1)})
        self.assertTrue([x for x in did if x.startswith("wg set kiwi-mesh-site peer " + key)], did)
        self.assertNotIn(rule, did)
        # without nftables there is no way to tell where a PC was heard: it stays with the masters
        did, said = self._watch(out, t, 3, {"nft": '[ "$1" != -f ] && [ "$*" != "list table inet kiwi_mesh_pc" ]'})
        self.assertFalse([x for x in did if x.startswith("wg set kiwi-mesh-site peer") and "allowed-ips" in x], did)

    def test_a_gateway_node_carries_the_pcs_at_home(self):
        """kiwi-server's docs/design/pc-at-home.md: on a gateway node every PC of the network is a peer, and what it sends goes on as it is,
        by its group's rules, which come with it: without them there is no PC. (tests/netns/pc-at-home.sh proves it with WireGuard.)"""
        m = self._mesh_node("home")
        m["node"]["modules"] = ["mesh", "gateway"]
        out = self.render("home", m)
        for rel in ("kiwi/mesh.sh", "kiwi/gw.sh", "kiwi/vpn-ports.sh"):
            self.assertEqual(subprocess.run(["bash", "-n", os.path.join(out, rel)]).returncode, 0, rel)
        self.assertEqual(read(out, "kiwi/vpn-ports.sh").count("ct state untracked fib daddr type != local accept"), 2)
        self.assertNotIn("dport 53", read(out, "kiwi/vpn-ports.sh"))
        named = self._mesh_node("names")
        named["node"]["modules"] = ["mesh", "gateway", "dns"]
        dns = self.render("names", named)
        self.assertIn('iifname "kiwi-mesh-site" meta nfproto ipv4 meta l4proto { tcp, udp } th dport 53 accept', read(dns, "kiwi/vpn-ports.sh"))
        self.assertIn('iifname "kiwi-mesh-site" ip daddr 10.8.254.53 meta l4proto { tcp, udp } th dport 53 accept', read(dns, "kiwi/vpn-ports.sh"))
        # the network's one address for names, which is a phone's only one: this node's own DNS server answers there, with none a master
        self.assertRegex(read(dns, "kiwi/mesh.sh"), r'\nDNS_AT="10\.8\.254\.53" DNS_OWN="172\.[0-9.]+"\n')
        self.assertIn('\nDNS_AT="10.8.254.53" DNS_OWN=""\n', read(out, "kiwi/mesh.sh"))
        gw = read(out, "kiwi/gw.sh")
        for way in ("-i kiwi-mesh-site -o kiwi-mesh-+", "-i kiwi-mesh-+ -o kiwi-mesh-site"):
            self.assertIn("iptables -I FORWARD %s -j ACCEPT\n" % way, gw)
            self.assertIn("iptables -D FORWARD %s -j ACCEPT 2>/dev/null || true\n" % way, gw)
        # what a PC at home sends on through this node comes in on kiwi-mesh-site: into the zone trusted, for good and now, once
        # (the default zone passes nothing on)
        block = gw[gw.index("    local permanent runtime"):gw.index('    [[ -z $reload ]]')]
        self.assertLess(gw.index(block), gw.index("firewall-cmd -q --reload"))
        t = os.path.join(self.tmp, "home-fw")
        os.makedirs(t)
        with open(os.path.join(t, "firewall-cmd"), "w") as f:
            f.write('#!/bin/bash\na="$*"; case "$*" in *--permanent*) z=%s/for-good ;; *) z=%s/now ;; esac\n'
                    'case "$*" in *--get-zone-of-interface=*) [ -s "$z" ] || exit 2; echo trusted ;; *"--zone=trusted --add-interface="*) echo "${a##*=}" >> "$z" ;; *) exit 9 ;; esac\n' % (t, t))
        os.chmod(os.path.join(t, "firewall-cmd"), 0o755)
        for _ in range(2):
            lookup = gw[gw.index("zone_of() {"):gw.index("untrust() {")]
            subprocess.run(["bash", "-ec", lookup + "bind() {\n" + block + "}\nbind"],
                           env=dict(os.environ, state=t, PATH=t + ":" + os.environ["PATH"]), check=True)
        for marker in ("site", "site--permanent"):
            self.assertTrue(os.path.isfile(os.path.join(t, marker)))
        self.assertEqual((read(t, "for-good"), read(t, "now")), ("kiwi-mesh-site\n", "kiwi-mesh-site\n"))
        self.assertIn("ip saddr != @pcs ip saddr . ip daddr != @back drop", read(out, "kiwi/mesh.sh"))
        plain = self.render("plain", self._mesh_node("plain"))
        self.assertNotIn("untracked", read(plain, "kiwi/vpn-ports.sh"))
        self.assertIn('\nDNS_AT="" DNS_OWN=""\n', read(plain, "kiwi/mesh.sh"))
        self.assertIn('ip daddr != $own drop" )', read(plain, "kiwi/mesh.sh"))
        t = os.path.join(self.tmp, "home-run")
        os.makedirs(t)
        for ip in ("10.8.0.1", "10.8.0.2"):
            with open(os.path.join(t, "plan." + ip), "w") as f:
                f.write("here\n")
        psk = "P" * 43 + "="
        pcs = ["desk %s %s 10.8.6.2 - full 10.8.0.6" % ("K" * 43 + "=", psk), "pad %s %s 10.8.6.3 - split -" % ("L" * 43 + "=", psk)]
        rules = ["-A -d 10.8.0.1 -j RETURN", "-A -s 10.8.6.0/24 ! -d 10.8.0.0/16 -j DROP"]
        stubs = {"nft": 'echo "nft $*" >> "$T/log"; case "$*" in "-f -") cat >> "$T/tables" ;; "list table inet kiwi_mesh_pc") grep -q kiwi_mesh_pc "$T/tables" 2>/dev/null ;; esac',
                 "iptables": 'echo "iptables $*" >> "$T/log"; case "$*" in *" -C "*) [ -e "$T/hooked" ] ;; *" -I "*) : > "$T/hooked" ;; esac',
                 "iptables-restore": '[ ! -e "$T/refuse" ] || exit 1; cat > "$T/rules"'}

        def carried(lines):
            with open(os.path.join(t, "near"), "w") as f:
                f.write("".join(x + "\n" for x in lines))
            for x in ("tables", "hooked", "rules"):
                if os.path.exists(os.path.join(t, x)):
                    os.remove(os.path.join(t, x))
            did, said = self._watch(out, t, 3, stubs)
            return [x.split()[-1] for x in did if x.startswith("wg set kiwi-mesh-site peer") and "allowed-ips" in x], did, said
        got, did, said = carried(pcs + rules)
        self.assertEqual(got, ["10.8.6.2/32", "10.8.6.3/32"], said)
        self.assertEqual(read(t, "rules"), "*mangle\n:KIWI_HOME - [0:0]\n-A KIWI_HOME -d 10.8.254.53 -p udp --dport 53 -j RETURN\n"
                                           "-A KIWI_HOME -d 10.8.254.53 -p tcp --dport 53 -j RETURN\n-A KIWI_HOME -d 10.8.0.1 -j RETURN\n"
                                           "-A KIWI_HOME -s 10.8.6.0/24 ! -d 10.8.0.0/16 -j DROP\nCOMMIT\n")
        self.assertIn("iptables -w 5 -t mangle -I PREROUTING 1 -i kiwi-mesh-site -j KIWI_HOME", did)
        table = read(t, "tables")
        for want in ("add element inet kiwi_mesh_pc pcs { 10.8.6.2, 10.8.6.3 }", "add element inet kiwi_mesh_pc full { 10.8.6.2 }",
                     "add element inet kiwi_mesh_pc lan { 10.8.6.2 . 10.8.0.6 }", "add element inet kiwi_mesh back { 10.8.0.6 . 10.8.6.2 }",
                     'iifname "kiwi-mesh-*" ip saddr @pcs ip daddr != 10.8.0.7 notrack', 'ip saddr @pcs oifname != "kiwi-mesh-*" drop'):
            self.assertIn(want, table)
        # the node's addresses on its LAN and to its containers, and broadcasts, are no way around the group's rules, which name VPN addresses
        self.assertLess(table.index("ip daddr 10.8.0.7 return"), table.index("ip saddr @pcs fib daddr type != unicast drop"))
        self.assertLess(table.index("ip saddr @pcs fib daddr type != unicast drop"), table.index("ip saddr . ip daddr @lan return"))
        self.assertIn("ip rule add pref 154 fwmark 0x00d10000/0x00ff0000 lookup 154", did)
        self.assertIn("ip route replace table 154 10.8.0.0/16 dev kiwi-mesh-a proto static metric 10", did)
        self.assertFalse([x for x in did if "table 154" in x and "kiwi-mesh-site" in x])        # (never a neighbour's direct route there)
        # no rules, one that is none, rules that do not load: no PC is a peer
        for lines in (pcs, pcs + ["-A -d 10.8.0.1 -j RETURN; reboot"], pcs + rules):
            if lines == pcs + rules:
                open(os.path.join(t, "refuse"), "w").close()
            got, did, said = carried(lines)
            self.assertEqual(got, [], lines)
            self.assertIn("none comes through this machine", said)
        # rules that did not load once are tried again with the next slow look, not only when the file is another one
        with open(os.path.join(t, "at.1"), "w") as f:
            f.write('#!/bin/sh\nrm -f "$T/refuse"\n')
        os.chmod(os.path.join(t, "at.1"), 0o755)
        got, did, said = carried(pcs + rules)
        self.assertEqual(got, ["10.8.6.2/32", "10.8.6.3/32"], said)
        self.assertGreater(next(i for i, x in enumerate(did) if x.startswith("wg set kiwi-mesh-site peer")), did.index("look"))

    def test_a_node_takes_pcs_from_its_sites_gateway_node(self):
        """The gateway node's line names the PCs that come from it: their addresses are that peer's too, and they are answered over the LAN for
        three seconds after each packet from there, through a master otherwise."""
        out = self.render("taker", self._mesh_node("taker"))
        t = os.path.join(self.tmp, "taker-run")
        os.makedirs(t)
        for ip in ("10.8.0.1", "10.8.0.2"):
            with open(os.path.join(t, "plan." + ip), "w") as f:
                f.write("here\n")
        gate = "g %s %s 10.8.0.5 192.168.1.2:51830" % ("G" * 43 + "=", "P" * 43 + "=")
        nft = {"nft": 'echo "nft $*" >> "$T/log"; case "$*" in "-f -") cat >> "$T/tables" ;; "list table inet kiwi_mesh_pc") grep -q kiwi_mesh_pc "$T/tables" 2>/dev/null ;; esac'}
        for more, want in ((" 10.8.6.2,10.8.6.3", ",10.8.6.2/32,10.8.6.3/32"), ("", ""), (" 10.8.0.1", None), (" 192.168.1.9", None), (" 10.8.0.7", None)):
            with open(os.path.join(t, "near"), "w") as f:
                f.write(gate + more + "\n")
            if os.path.exists(os.path.join(t, "tables")):
                os.remove(os.path.join(t, "tables"))
            did, said = self._watch(out, t, 2, nft)
            peers = [x for x in did if x.startswith("wg set kiwi-mesh-site peer") and "allowed-ips" in x]
            if want is None:                    # (a master's address, one outside the VPN, its own: the line is none)
                self.assertEqual(peers, [], more)
                self.assertIn("is not a neighbour", said)
                continue
            self.assertIn("allowed-ips 10.8.0.5/32,fe80::a08:5/128%s endpoint 192.168.1.2:51830" % want, peers[0])
            if more:
                self.assertIn("add element inet kiwi_mesh_pc from { 10.8.6.2, 10.8.6.3 }", read(t, "tables"))
                self.assertIn("ip saddr @from update @here { ip saddr timeout 3s }", read(t, "tables"))
                self.assertIn("ip route replace table 153 10.8.6.3/32 dev kiwi-mesh-site proto static src 10.8.0.7", did)

    def test_a_gateway_on_the_mesh_app_sends_the_lan_through_each_master(self):
        """The gateway with the mesh app (two masters in use): no VPN client comes with it. The LAN goes through the
        machine's own WireGuard: the VPN subnet through either master (the first one first; mesh.sh's watch keeps the
        route on the ones that answer), the internet through the first master's, from the machine's one VPN address
        (a master drops other sources), its MSS clamped on the machine; the watch moves the internet to the second
        master while the first does not answer, and back."""
        data = self._mesh_gateway()
        from kiwimodules import machine as machmod, profiles
        mm = machmod.load(self.write("gw2m", data))
        resolver.resolve_settings(profiles.discover()[mm.role], mm, None)
        self.assertEqual(mm.modules, ["mesh", "gateway", "dns"])                 # no vpn-client pulled in
        out = self.render("gw2", data)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            self.assertNotIn("kn-vpn-client", yaml.safe_load(f)["services"])
        self.assertFalse(os.path.exists(os.path.join(out, "kn-vpn-client")))
        path = os.path.join(out, "kiwi", "gw.sh")
        self.assertEqual(subprocess.run(["bash", "-n", path]).returncode, 0)
        gw = read(out, "kiwi/gw.sh")
        self.assertIn('declare -A MASTER=([a]="10.8.0.1" [b]="10.8.0.2") METRIC=([a]=10 [b]=20)', gw)
        self.assertNotIn("CONTAINER_IP", gw)
        self.assertNotIn("iptables -t nat -N KIWI_GW_NAT", gw)
        self.assertIn('type filter hook forward priority -10', gw)    # the kill switch stays
        t = os.path.join(self.tmp, "gw2-run")
        log, said = self._run_gw(path, t, "start")
        self.assertIn("ip rule add pref 32710 iif eth0 table 128\n", log)
        # by number, behind the way straight out for a LAN host's own tunnel to a master: without one the kernel put it in front, and
        # a PC's tunnel went into this node's (24 Dec 2026)
        self.assertIn("\nENDPOINT_PREF=32700\n", gw)
        # answers to what the machine's own containers opened: before table 128, and only to networks of this machine
        replies = "ip rule add pref 32705 iif eth0 fwmark 0x4b000000/0xff000000 table main suppress_prefixlength 0\n"
        self.assertIn(replies, log)                                                              # (looked at first: the lower number)
        mark = "PREROUTING -i eth0 -m conntrack --ctstate RELATED,ESTABLISHED --ctdir REPLY -j MARK --set-xmark 0x4b000000/0xff000000\n"
        self.assertIn("iptables -t mangle -C " + mark, log)
        self.assertIn("ip route replace table 128 10.8.0.0/16 dev kiwi-mesh-a proto static metric 10\n", log)
        self.assertIn("ip route replace table 128 10.8.0.0/16 dev kiwi-mesh-b proto static metric 20\n", log)
        phones = "ip route replace table 128 10.9.0.0/16 dev kiwi-mesh-b proto static"
        self.assertIn(phones, log.splitlines())
        self.assertIn("ip route replace table 128 default dev kiwi-mesh-a proto static metric 100\n", log)
        self.assertIn("ip route add table 128 throw 172.128.0.0/24\n", log)
        self.assertNotIn("default via", log)
        self.assertIn("iptables -I FORWARD -i eth0 -o kiwi-mesh-+ -j ACCEPT\n", log)
        self.assertIn("iptables -I FORWARD -i kiwi-mesh-+ -o eth0 -m state --state RELATED,ESTABLISHED -j ACCEPT\n", log)
        self.assertIn("iptables -t nat -I POSTROUTING -o kiwi-mesh-+ -j MASQUERADE\n", log)
        self.assertIn("iptables -t mangle -I FORWARD -o kiwi-mesh-+ -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu\n", log)
        self.assertLess(log.index("-I FORWARD -i eth0 -o kiwi-mesh-+ -j ACCEPT"), log.rindex('oifname != "eth0" return'))
        self.assertIn("internet through kiwi-mesh-a", said)
        # the first master does not answer: the LAN's internet through the second, at a better metric
        with open(os.path.join(t, "up"), "w") as f:
            f.write("kiwi-mesh-b\n")
        with open(os.path.join(t, "subnet"), "w") as f:        # (mesh.sh's watch took the first master's route away)
            f.write("10.8.0.0/16 dev kiwi-mesh-b proto static scope link metric 20\n")
        log, said = self._run_gw(path, t, "watch")
        self.assertIn("ip route replace table 128 default dev kiwi-mesh-b proto static metric 50\n", log)
        self.assertIn(replies, log)                                         # gone with the LAN's rule: put back after it
        self.assertIn("10.8.0.1 does not answer: the LAN's internet leaves through 10.8.0.2", said)
        # the VPN subnet's route is mesh.sh's while it has one: a master that does not answer is not put back here
        self.assertNotIn("ip route replace table 128 10.8.0.0/16", log)
        # it answers again: back
        with open(os.path.join(t, "up"), "w") as f:
            f.write("kiwi-mesh-a\nkiwi-mesh-b\n")
        log, said = self._run_gw(path, t, "watch")
        self.assertIn("ip route del table 128 default dev kiwi-mesh-b metric 50\n", log)
        self.assertIn(phones, log.splitlines())     # the gateway puts it back even when A answers
        self.assertIn("10.8.0.1 answers again", said)
        # stop takes everything away again
        log, _said = self._run_gw(path, t, "stop")
        for line in ("ip route flush table 128", "iptables -t mangle -D " + mark.strip(), "iptables -t nat -D POSTROUTING -o kiwi-mesh-+ -j MASQUERADE",
                     "iptables -t mangle -D FORWARD -o kiwi-mesh-+ -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
                     "iptables -D FORWARD -i eth0 -o kiwi-mesh-+ -j ACCEPT", "nft delete table inet kiwi_gateway"):
            self.assertIn(line + "\n", log)
        # mesh.sh: each peer carries the internet for the LAN, its routes go into the gateway's table only
        self.assertEqual(subprocess.run(["bash", "-n", os.path.join(out, "kiwi", "mesh.sh")]).returncode, 0)
        net = os.path.join(t, "network")
        os.makedirs(net)
        net = self._run_mesh(out, t)
        netdev_a, network_a = read(net, "50-kiwi-mesh-a.netdev"), read(net, "50-kiwi-mesh-a.network")
        self.assertIn("RouteTable=off\n", netdev_a)
        self.assertIn("AllowedIPs=10.8.0.0/16,0.0.0.0/0\n", netdev_a)
        self.assertIn("AllowedIPs=10.8.0.0/16,10.9.0.0/16,0.0.0.0/0\n", read(net, "50-kiwi-mesh-b.netdev"))
        self.assertIn("[Network]\nAddress=10.8.0.7/32\n"
                      "[Route]\nDestination=10.8.0.0/16\nPreferredSource=10.8.0.7\nMetric=10\n"
                      "[Route]\nDestination=10.8.0.1/32\nPreferredSource=10.8.0.7\n"
                      "[Route]\nDestination=10.8.0.0/16\nPreferredSource=10.8.0.7\nTable=151\n"
                      "[Route]\nDestination=10.8.0.0/16\nTable=128\nMetric=10\n"
                      "[Route]\nDestination=0.0.0.0/0\nTable=128\nMetric=100\n", network_a)
        network_b = read(net, "50-kiwi-mesh-b.network")
        self.assertIn("[Route]\nDestination=10.8.0.0/16\nTable=128\nMetric=20\n", network_b)
        for network, expected in ((network_a, set()), (network_b, {"main", "128", "154"})):
            routes = [dict(line.split("=", 1) for line in route.splitlines() if "=" in line) for route in network.split("[Route]")[1:]]
            self.assertEqual({r.get("Table", "main") for r in routes if r["Destination"] == "10.9.0.0/16"}, expected)
        self.assertNotIn("0.0.0.0/0", network_b)            # the LAN's internet: the first master's, the watch moves it

    def test_the_mesh_interfaces_take_the_tunnels_mtu(self):
        """mesh.sh: each interface's MTU is its config's MTU, else the network's wg_mtu; in the .network file, so
        networkctl reconfigure sets it on an interface that is there already."""
        data = self._mesh_gateway()
        data["node"].update(wg_mtu=1360, docker_dir=os.path.join(self.tmp, "gw2-mtu.bundle"))    # mesh.sh reads the configs there
        with open(os.path.join(self.tmp, "secrets", "gw2.home@b.conf")) as f:
            conf_b = f.read()
        with open(os.path.join(self.tmp, "secrets", "gw2.home@b.conf"), "w") as f:
            f.write(conf_b.replace("DNS = 10.8.0.1\n", "DNS = 10.8.0.1\nMTU = 1392\n"))
        out = self.render("gw2-mtu", data)
        self.assertIn("mtu=1360 ;;", read(out, "kiwi/mesh.sh"))
        t = os.path.join(self.tmp, "gw2-mtu-run")
        net = os.path.join(t, "network")
        os.makedirs(os.path.join(t, "bin"))
        net = self._run_mesh(out, t)
        self.assertIn("[Match]\nName=kiwi-mesh-a\n[Link]\nMTUBytes=1360\n[Network]\n", read(net, "50-kiwi-mesh-a.network"))
        self.assertIn("[Match]\nName=kiwi-mesh-b\n[Link]\nMTUBytes=1392\n[Network]\n", read(net, "50-kiwi-mesh-b.network"))
        self.assertNotIn("MTU", read(net, "50-kiwi-mesh-a.netdev"))
        # systemd-networkd keeps the key and the peer an interface was made with: with another key it is made anew, and
        # only then (a key alone was written through a pipe, and nobody heard that it changed: 22 Dec 2026)
        sys = os.path.join(t, "sys")
        os.makedirs(os.path.join(sys, "kiwi-mesh-a"))
        os.makedirs(os.path.join(sys, "kiwi-mesh-b"))
        with open(os.path.join(t, "bin", "ip"), "w") as f:
            f.write("#!/bin/bash\n[ \"$1 $2\" = \"link delete\" ] && { echo \"$3\" >> \"%s/deleted\"; exit 0; }\nexit 1\n" % t)
        conf_a = os.path.join(out, "kiwi", "mesh", "a.conf")
        was = read(out, "kiwi/mesh/a.conf")

        def again(text):
            open(os.path.join(t, "deleted"), "w").close()
            with open(conf_a, "w") as f:
                f.write(text)
            r = subprocess.run(["bash", os.path.join(out, "kiwi", "mesh.sh")], capture_output=True, text=True, timeout=60,
                               env=dict(os.environ, PATH=os.path.join(t, "bin") + ":" + os.environ["PATH"], KIWI_MESH_NETWORKD=net,
                                        KIWI_MESH_CLOCK=os.path.join(t, "clock"), KIWI_MESH_CLOCK_WAIT="0", KIWI_MESH_LINK_WAIT="0",
                                        KIWI_MESH_SYS=sys))
            self.assertEqual(r.returncode, 0, r.stderr)
            return read(t, "deleted").split()
        self.assertEqual(again(was), [])                                                    # as it was
        self.assertEqual(again(was.replace("[Peer]", "MTU = 1300\n[Peer]", 1)), [])         # its .network file alone
        self.assertEqual(again(re.sub(r"(?m)^PrivateKey = .*$", "PrivateKey = other", was)), ["kiwi-mesh-a"])
        self.assertEqual(read(net, "kiwi-mesh-a.key"), "other")
        self.assertEqual(again(re.sub(r"(?m)^PublicKey = .*$", "PublicKey = another", read(out, "kiwi/mesh/a.conf"))), ["kiwi-mesh-a"])

    def test_a_machines_next_key_has_its_address_from_its_first_handshake_on(self):
        """run.sh of a master with plain WireGuard: a machine with a next key ("# Next = OLD NEW ADDRESS") has its address on
        the key that sent something last; tests/netns/next-key.sh shows it with the kernel."""
        text = read(ROOT, "modules/vpn-server/run.sh.j2")
        fn = re.search(r"(?ms)^declare -A seen=.*?^\}$", text).group(0).replace("/run/kiwi-next", "$D/kiwi-next")
        d = tempfile.mkdtemp(dir=self.tmp)
        # a wg that keeps the address where `set` puts it; each LOOK: the bytes and the last handshake of either key
        wg = ('wg() { case "$*" in *latest-handshakes) printf "OLD=\\t$SO\\nNEW=\\t$SN\\n" ;; *transfer) printf "OLD=\\t$RO\\t1\\n${RN:+NEW=\\t$RN\\t1\\n}" ;; '
              '*allowed-ips\\ *) holder=$4 ;; *allowed-ips) for k in OLD= NEW=; do [ $k = $holder ] && printf "$k\\t10.8.0.5/32\\n" || printf "$k\\t(none)\\n"; done ;; esac; }\n')

        def looks(*each, conf="# Next = OLD= NEW= 10.8.0.5/32\n", holder="OLD="):
            with open(os.path.join(d, "conf"), "w") as f:
                f.write(conf)
            body = "D=%s; conf=$D/conf; holder=%s\n%s%s\n" % (d, holder, wg, fn)
            body += "".join("RO=%s; RN=%s; SO=%s; SN=%s; next >/dev/null; cat $D/kiwi-next; echo -\n" % look if look != "conf" else "holder=OLD=\n"
                            for look in each)
            r = subprocess.run(["bash", "-uc", body], capture_output=True, text=True)
            self.assertEqual((r.returncode, r.stderr), (0, ""))
            return [x.strip().rpartition(" ")[2] for x in r.stdout.split("-\n")[:-1]]
        # bytes from the first key, from the next one: the last handshake of each
        self.assertEqual(looks((0, 0, 0, 0), (50, 0, 100, 0)), ["old", "old"])
        self.assertEqual(looks((50, 0, 100, 0), (50, 9, 100, 101), (50, 9, 100, 101), (50, 20, 100, 101)), ["old", "new", "new", "new"])
        self.assertEqual(looks((50, 0, 100, 0), (50, 9, 100, 100)), ["old", "new"])             # two handshakes in one second
        self.assertEqual(looks((50, 9, 100, 100), (50, 20, 100, 100)), ["new", "new"])          # ... and between two looks
        # both between two looks and in the same second: the key without the address may send for 2 minutes and is not counted, so
        # each has it in turn until one is heard
        tie = [(50, 9, 100, 100)] * 3
        self.assertEqual(looks((0, 0, 0, 0), *tie, (50, 20, 100, 100), (50, 20, 100, 100)), ["old", "new", "old", "new", "new", "new"])
        self.assertEqual(looks((0, 0, 0, 0), *tie[:2], (60, 9, 100, 100), (60, 9, 100, 100)), ["old", "new", "old", "old", "old"])
        self.assertEqual(looks((50, 9, 100, 101), (60, 9, 102, 101)), ["new", "old"])           # it went back
        # a changed wg0.conf (wg syncconf) puts the address back on the first key: the machine keeps the one it had, also a quiet one
        self.assertEqual(looks((50, 0, 100, 0), (50, 9, 100, 101), (50, 9, 100, 101), "conf", (50, 9, 100, 101)), ["old", "new", "new", "new"])
        self.assertEqual(looks((50, 9, 100, 101), "conf", (60, 9, 102, 101), "conf", (60, 9, 102, 101)), ["new", "old", "old"])
        self.assertEqual(looks((0, 9, 0, 101), holder="OLD="), ["new"])                         # the master started again
        self.assertEqual(looks((50, "", 100, 0)), [""])                                         # the next key is not on wg0
        self.assertEqual(looks((50, 9, 100, 101), conf="[Peer]\n"), [""])

    def test_a_new_wg0_conf_is_loaded_at_once_when_kiwi_server_asks(self):
        """kiwi-server puts a new wg0.conf on the master when a phone joins and sends USR1 (wgplain.push): run.sh loads it at once,
        not after its pause of ten seconds, and says which one it loaded (/run/kiwi-wg0.loaded), which kiwi-server waits for before
        it answers the join (backlog 543: the masters took a new key 10 to 15 s after the answer)."""
        d = tempfile.mkdtemp(dir=self.tmp)
        text = read(ROOT, "modules/vpn-server/run.sh.j2")
        for a, b in (("/etc/wireguard", d), ("/dev/shm/kiwi-wg0", d + "/shm"), ("/run/kiwi-wg0.loaded", d + "/loaded"), ("/run/kiwi-next", d + "/next"),
                     ("/run/kiwi-", d + "/run-")):
            text = text.replace(a, b)
        with open(os.path.join(d, "run.sh"), "w") as f:
            f.write(text)
        with open(os.path.join(d, "start.sh"), "w") as f:
            f.write("exit 0\n")
        os.makedirs(os.path.join(d, "bin"))
        for name, body in (("wg-quick", 'case $1 in strip) cat "$2" ;; esac'), ("wg", 'case "$1 $2" in "syncconf wg0") cat "$3" > /dev/null; echo loaded >> "$D/log" ;; "show wg0") ;; esac')):
            with open(os.path.join(d, "bin", name), "w") as f:
                f.write("#!/bin/bash\n%s\n" % body)
            os.chmod(os.path.join(d, "bin", name), 0o755)
        conf = os.path.join(d, "wg0.conf")
        with open(conf, "w") as f:
            f.write("[Interface]\nPrivateKey = P=\n")
        sha = lambda: hashlib.sha256(open(conf, "rb").read()).hexdigest()       # noqa: E731
        loaded = lambda: open(os.path.join(d, "loaded")).read().strip() if os.path.exists(os.path.join(d, "loaded")) else ""     # noqa: E731
        p = subprocess.Popen(["bash", os.path.join(d, "run.sh")], env=dict(os.environ, D=d, PATH=d + "/bin:" + os.environ["PATH"]),
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(p.wait)
        self.addCleanup(p.terminate)
        end = time.time() + 5
        while loaded() != sha() and time.time() < end:
            time.sleep(0.05)
        self.assertEqual(loaded(), sha())                       # the one it came up with
        for peer in ("A=", "B="):
            with open(conf + ".new", "w") as f:
                f.write("[Interface]\nPrivateKey = P=\n\n# phone (1-a)\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.8.5.2/32\n" % peer)
            os.replace(conf + ".new", conf)
            began = time.time()
            p.send_signal(signal.SIGUSR1)
            while loaded() != sha() and time.time() - began < 3:
                time.sleep(0.05)
            self.assertEqual(loaded(), sha())
            self.assertLess(time.time() - began, 1.5)
        self.assertEqual(open(os.path.join(d, "log")).read(), "loaded\nloaded\n")

    def test_what_an_earlier_start_left_in_run_is_gone_before_anything_reads_it(self):
        """Docker starts the same container again and its /run stays: the number in kiwi-worker belonged to another process by then, start.sh
        took the link to the other master for running, and it stayed away for as long as the container ran (the lab, 30 Dec 2026)."""
        d = tempfile.mkdtemp(dir=self.tmp)
        os.makedirs(os.path.join(d, "bin"))
        os.makedirs(os.path.join(d, "run"))
        text = read(ROOT, "modules/vpn-server/run.sh.j2").replace("/etc/wireguard", d).replace("/dev/shm/", d + "/shm-").replace("/run/", d + "/run/")
        with open(os.path.join(d, "run.sh"), "w") as f:
            f.write(text)
        with open(os.path.join(d, "start.sh"), "w") as f:       # the first that reads there: what it finds
            f.write('for f in "$D"/run/*; do [ ! -e "$f" ] || echo "${f##*/}"; done > "$D/found"\nexit 1\n')
        with open(os.path.join(d, "wg0.conf"), "w") as f:
            f.write("[Interface]\nPrivateKey = P=\n\n# pc (11-aa)\n[Peer]\nPublicKey = PC=\nAllowedIPs = 10.8.5.2/32\n")
        with open(os.path.join(d, "cut-keys"), "w") as f:
            f.write("11-aa PC=\n")
        left = ["kiwi-fed", "kiwi-firewall", "kiwi-masters", "kiwi-next", "kiwi-start", "kiwi-start.lock", "kiwi-wg0.loaded", "kiwi-worker", "other"]
        for name in left:
            with open(os.path.join(d, "run", name), "w") as f:
                f.write("%d\n" % os.getpid())

        def run(*args):
            return subprocess.run(["bash", os.path.join(d, "run.sh"), *args], env=dict(os.environ, D=d, PATH=d + "/bin:" + os.environ["PATH"]),
                                  capture_output=True, text=True, timeout=20)
        # what start.sh asks of the VPN server that runs takes nothing away
        self.assertEqual(run("cut-addresses").stdout.split(), ["10.8.5.2/32"])
        self.assertEqual(sorted(os.listdir(os.path.join(d, "run"))), left)
        self.assertEqual(run().returncode, 1)
        self.assertEqual(read(d, "found").split(), ["other"])

    def test_a_peer_that_was_cut_off_is_never_loaded(self):
        """cut-keys beside wg0.conf (kiwi-server device cut): run.sh loads wg0.conf without the peers it names; the same key
        added again (another ID) works, and a list that is not one changes nothing. tests/netns/cut-key.sh: with the kernel."""
        text = read(ROOT, "modules/vpn-server/run.sh.j2")
        fns = "".join(re.search(r"(?ms)^%s\(\) \{.*?^\}$" % f, text).group(0) + "\n" for f in ("peers", "to_load", "drop"))
        d = tempfile.mkdtemp(dir=self.tmp)
        head = "# The VPN server of gate\n# PublicKey = SRV=\n[Interface]\nPrivateKey = P=\nPostUp = bash start.sh\n"

        def peer(name, cid, key, address):
            return "\n# %s (%s)\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s/32\n" % (name, cid, key, key.lower(), address)
        following = "\n# Next = NODE= NEXT= 10.8.0.5/32\n[Peer]\nPublicKey = NEXT=\nPresharedKey = next=\n"
        conf = head + peer("pc", "11-aa", "PC=", "10.8.0.4") + peer("fig", "22-bb", "NODE=", "10.8.0.5") + following + peer("tab", "33-cc", "TAB=", "10.8.0.6")

        def load(listed, conf=conf):
            """(the keys that are loaded, the keys that are taken off wg0)"""
            for name, body in (("conf", conf), ("cut", listed)):
                with open(os.path.join(d, name), "w") as f:
                    f.write(body)
            r = subprocess.run(["bash", "-uc", 'conf=%s/conf; cut=%s/cut; ready=%s/shm/wg0.conf; wg() { echo "off $4" >&2; }\n%s'
                                'f=$(to_load) || f=$conf; cat "$f"; rm -f "$ready"; drop' % (d, d, d, fns)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(r.stdout.startswith(head), r.stdout)
            return re.findall(r"(?m)^PublicKey = (\S+)", r.stdout), re.findall(r"off (\S+)", r.stderr)
        every = ["PC=", "NODE=", "NEXT=", "TAB="]
        self.assertEqual(load(""), (every, []))
        self.assertEqual(load("\n11-aa PC=\n99-zz TAB=\n33-cc\n"), (["NODE=", "NEXT=", "TAB="], ["PC="]))
        self.assertEqual(load("\n11-aa PC=\n"), (["NODE=", "NEXT=", "TAB="], ["PC="]))
        self.assertEqual(load("33-cc TAB=\n\n11-aa PC=\n"), (["NODE=", "NEXT="], ["PC=", "TAB="]))
        self.assertEqual(load("22-bb NODE=\n"), (["PC=", "TAB="], ["NODE=", "NEXT="]))        # (its next key with it)
        self.assertEqual(load("11-aa PC=\n", conf.replace("(11-aa)", "(44-dd)")), (every, []))     # added again, with the key it had
        self.assertEqual(load("11-aa PC=\n", conf.replace("PC=", "NEW=")), (["NEW="] + every[1:], []))      # another key for it
        self.assertEqual(load("11-aa NODE=\n", conf.replace("22-bb", "22.b_b")), (every, []))
        self.assertEqual(load("22.b_b NODE=\n", conf.replace("22-bb", "22.b_b")), (["PC=", "TAB="], ["NODE=", "NEXT="]))
        for junk in ("PC=\n", "11-aa\n", "\0\0\0", "11-aa PC", "* *\n", "[Peer]\n"):
            self.assertEqual(load(junk), (every, []), junk)
        # what is to be loaded did not come out whole (no room for it): at a start all of wg0.conf, and those keys right after
        os.makedirs(os.path.join(d, "shm", "wg0.conf"))
        self.assertIn('from=$(to_load) || from=$conf', text)
        self.assertEqual(load("11-aa PC=\n"), (every, ["PC="]))

    def test_a_machine_whose_vpn_is_down_sets_it_up_again(self):
        """Nobody reaches it to do that: it stayed away for good (a drill, 19 Dec 2026)."""
        out = self.render("gw2-watch", self._mesh_gateway())
        t = os.path.join(self.tmp, "gw2-watch-run")
        os.makedirs(os.path.join(t, "network"))
        for x in "ab":                              # both should be there; a is gone, b is up and has its address
            with open(os.path.join(t, "network", "50-kiwi-mesh-%s.netdev" % x), "w") as f:
                f.write("")
        stubs = {"ping": "exit 0", "networkctl": 'echo "networkctl $*" >> "$T/log"'}
        did, said = self._watch(out, t, 7, stubs, have="b")
        did = [x for x in did if x == "look" or x.startswith("networkctl")]
        again = ["networkctl reload", "networkctl reconfigure kiwi-mesh-a"]
        self.assertEqual(did, ["look"] * 2 + again + ["look"] * 3 + again + ["look"] * 2)   # the third look, and every third after
        self.assertIn("kiwi-mesh-a is not up", said)
        os.remove(os.path.join(t, "network", "50-kiwi-mesh-a.netdev"))       # one the machine should not have is left alone
        did, said = self._watch(out, t, 7, stubs, have="b")
        self.assertFalse([x for x in did if x.startswith("networkctl")])

    def test_the_names_are_asked_at_the_other_master_while_one_is_away(self):
        """The first name took 5 s on the machine and every name 3.4 s in a container while a master was down (kiwi2, 22 Dec
        2026). The watch asks each master whether it stops, and sends what is asked of it to the other one meanwhile."""
        import socket
        import threading
        A, B = "127.10.0.1", "127.11.0.1"
        data = self._mesh_gateway()
        data["master_ip"], data["node"]["mesh"]["master_b"] = A, B
        out = self.render("gw2-leave", data)
        t = os.path.join(self.tmp, "gw2-leave-run")
        os.makedirs(t)

        def write(path, text):
            with open(os.path.join(t, path), "w") as f:
                f.write(text)
        asked, socks = [], [socket.create_server((A, 0))]
        port = socks[0].getsockname()[1]
        socks.append(socket.create_server((B, port)))

        def serve(sock):
            me = sock.getsockname()[0]
            while True:
                try:
                    conn, _who = sock.accept()
                except OSError:
                    return
                with conn, contextlib.suppress(OSError):
                    q = conn.recv(512)
                    if not q:                       # only whether the port is open: no question, so nothing in Pi-hole's log
                        continue
                    asked.append(q)
                    looks = read(t, "log").count("look") if os.path.exists(os.path.join(t, "log")) else 0
                    state = plan[me][min(looks, len(plan[me]) - 1)]
                    if state != "gone":
                        r = q[2:4] + b"\x81\x80\0\1" + (b"\0\1" if state == "leaves" else b"\0\0") + b"\0\0\0\0" + q[14:]
                        conn.sendall(len(r).to_bytes(2, "big") + r)
        for s in socks:
            threading.Thread(target=serve, args=(s,), daemon=True).start()
            self.addCleanup(s.close)
        write("names.conf", "[Resolve]\nDNS=%s %s\nDomains=~example.internal\n" % (A, B))
        nft = ('case $1 in list|add) exit 0 ;; -f) cat > "$T/rules"; echo "$(grep -m1 -o "ip daddr.*;" "$T/rules")" ;; '
               '*) [ -e "$T/rules" ] && rm "$T/rules" && echo back ;; esac >> "$T/log"')

        def watch(looks):
            # (a master that is about to stop answers no ping, as one that is gone)
            for ip, states in plan.items():
                write("plan." + ip, "".join(x + "\n" for x in states))
            did, said = self._watch(out, t, looks, {"nft": nft}, KIWI_MESH_DNS_PORT=str(port))
            return [x for x in did if not re.match(r"ip (route|link|addr|-[46]) |wg ", x)], said
        plan = {A: ["here"], B: ["here"]}
        self.assertEqual(watch(3)[0], ["look"] * 3)
        self.assertEqual(asked, [])             # both are well: not one question (91 days in Pi-hole's log each, 22 Dec 2026)
        to_b, to_a = ("ip daddr %s udp dport 53 dnat to %s;" % x for x in ((A, B), (B, A)))
        plan = {A: ["leaves", "leaves", "gone", "gone", "here"], B: ["here"]}
        did, said = watch(6)
        self.assertEqual(did, [to_b, "look", "look", "look", "look", "back", "look", "look"], said)
        self.assertIn("%s stops in a moment" % A, said)
        want = b"\x0d_kiwi-leaving\x07example\x08internal\0\0\1\0\1"
        self.assertEqual({(int.from_bytes(q[:2], "big"), q[14:]) for q in asked}, {(12 + len(want), want)})
        # one that does not answer: at the second look, as one lost answer is none
        plan = {A: ["here"], B: ["gone", "here", "gone", "gone"]}
        did, said = watch(4)
        self.assertEqual(did, ["look", "look", "look", to_a, "look", "back"], said)       # (the watch ends: as it was)
        self.assertIn("%s does not answer" % B, said)
        # neither answers, or a machine without the network's names: nothing is sent anywhere else
        plan = {A: ["leaves"], B: ["gone"]}
        self.assertEqual(watch(3)[0], ["look"] * 3)
        os.remove(os.path.join(t, "names.conf"))
        plan = {A: ["leaves"], B: ["here"]}
        self.assertEqual(watch(2)[0], ["look"] * 2)

    def test_a_gateway_on_the_mesh_app_with_one_master_keeps_its_exit(self):
        out = self.render("gw2-one", self._mesh_gateway(two=False))
        path = os.path.join(out, "kiwi", "gw.sh")
        self.assertIn('declare -A MASTER=([a]="10.8.0.1" [b]="") METRIC=([a]=10 [b]=20)', read(out, "kiwi/gw.sh"))
        t = os.path.join(self.tmp, "gw2-one-run")
        os.makedirs(t)
        with open(os.path.join(t, "up"), "w") as f:
            f.write("")
        log, _said = self._run_gw(path, t, "watch")
        self.assertNotIn("metric 50", log)                  # no other master to move to
        self.assertNotIn("kiwi-mesh-b", log)

    def test_a_gateway_needs_a_way_out(self):
        """Without vpn-client or mesh the gateway would have nothing to send the LAN through: refused."""
        node = json.loads(json.dumps(MACHINES["m1"]))
        node["node"]["modules"] = ["dns", "gateway"]
        node["node"].pop("preset", None)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = cli.main(["render", self.write("gw-none", node), "-o", os.path.join(self.tmp, "gw-none.bundle")])
        self.assertEqual(code, 1)
        self.assertIn("gateway: the gateway sends what its LAN sends out through the VPN: add vpn-client", err.getvalue())

    def test_an_app_goes_through_the_vpn(self):
        """Backlog 42: through_vpn, a setting every app has. Its containers keep their network, names and ports; the machine
        sends what they open on the Internet into the VPN client."""
        def machine_of(modules, **settings):
            m = json.loads(json.dumps(SH3))
            m["node"] = {k: v for k, v in m["node"].items() if k in ("reverse-proxy", "vpn_ip")}
            m["node"].update(modules=modules, **settings)
            return m
        off = self.render("vpn-off", machine_of(["vpn-client", "reverse-proxy", "firefox-sync", "git"]))
        self.assertFalse(os.path.exists(os.path.join(off, "kiwi", "through-vpn.sh")))
        out = self.render("vpn-on", machine_of(["vpn-client", "reverse-proxy", "firefox-sync", "git"], **{"firefox-sync": {"through_vpn": True}}))
        services = yaml.safe_load(read(out, "docker-compose.yml"))["services"]
        ip = {n: (b.get("networks") or {}).get("knet-node", {}).get("ipv4_address") for n, b in services.items()}
        before = {n: (b.get("networks") or {}).get("knet-node", {}).get("ipv4_address")
                  for n, b in yaml.safe_load(read(off, "docker-compose.yml"))["services"].items()}
        self.assertEqual(ip["kn-ffsync"], before["kn-ffsync"])
        self.assertIsNone(before["kn-ffsync-db"])
        self.assertIn(ipaddress.ip_address(ip["kn-ffsync-db"]), ipaddress.ip_network("172.128.0.192/26"))
        self.assertEqual({n: v for n, v in ip.items() if n != "kn-ffsync-db"}, {n: v for n, v in before.items() if n != "kn-ffsync-db"})
        script = read(out, "kiwi/through-vpn.sh")
        self.assertIn("APPS=(%s %s)" % (ip["kn-ffsync"], ip["kn-ffsync-db"]), script)
        self.assertIn('VPN_CLIENT="172.128.0.2"', script)
        self.assertEqual(subprocess.run(["bash", "-n"], input=script, text=True).returncode, 0)
        unit = read(out, "quadlets/kn-ffsync.container")
        self.assertIn("After=kn-through-vpn.service\nWants=kn-through-vpn.service\n", unit)
        self.assertIn("\nExecStartPre=/usr/bin/bash /home/user/docker/kiwi/through-vpn.sh has %s\n" % ip["kn-ffsync"], unit)
        self.assertTrue(services["kn-ffsync-db"]["x-kiwi-check"].endswith("/kiwi/through-vpn.sh has %s" % ip["kn-ffsync-db"]))
        self.assertNotIn("x-kiwi-check", services["kn-git"])
        self.assertNotIn("through-vpn", read(out, "quadlets/kn-git.container"))
        self.assertIn("Before=kiwi-stack.service\n", read(out, "host-units/kn-through-vpn.service"))

    def test_through_the_vpn_run_twice_changes_nothing(self):
        """The script against an ip and an iptables that remember, and answer as the real ones do (a VM, 22 Dec 2026: the second
        run did not see its own rules, and the unit failed over and over)."""
        m = json.loads(json.dumps(SH3))
        m["node"] = {"modules": ["vpn-client", "reverse-proxy", "firefox-sync"], "vpn_ip": "10.8.0.25",
                     "reverse-proxy": m["node"]["reverse-proxy"], "firefox-sync": {"through_vpn": True}}
        script = read(self.render("vpn-twice", m), "kiwi/through-vpn.sh")
        box = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, box)
        fake = {"ip": """#!/bin/bash
echo "ip $*" >> "$BOX/log"; touch "$BOX/rules" "$BOX/routes"
case "$1 $2" in
    "rule show") sed -n "s/^$4 /$4:\\t/p" "$BOX/rules" ;;
    "rule add") l="$4 ${*:5}"; ! grep -qxF "$l" "$BOX/rules" || { echo "RTNETLINK answers: File exists" >&2; exit 2; }; echo "$l" >> "$BOX/rules" ;;
    "rule del") grep -q "^$4 ${*:5}" "$BOX/rules" || exit 2; sed -i "0,\\|^$4 ${*:5}|{//d}" "$BOX/rules" ;;
    "route show") sed 's/$/ /' "$BOX/routes" ;;
    "route add") l="${*:5}"; ! grep -qxF "$l" "$BOX/routes" || { echo "RTNETLINK answers: File exists" >&2; exit 2; }; echo "$l" >> "$BOX/routes" ;;
    "route flush") : > "$BOX/routes" ;;
esac
""", "iptables": """#!/bin/bash
touch "$BOX/fw"; shift; a=(); for x; do case $x in -C|-I|-D) op=$x ;; *) a+=("$x") ;; esac; done
case ${op:-} in -C) grep -qxF -- "${a[*]}" "$BOX/fw" ;; -I) echo "${a[*]}" >> "$BOX/fw" ;; -D) grep -vxF -- "${a[*]}" "$BOX/fw" > "$BOX/fw2"; mv "$BOX/fw2" "$BOX/fw" ;; esac
""", "systemctl": """#!/bin/bash
echo "$ENABLED"
""", "podman": "#!/bin/bash\n"}
        for name, text in fake.items():
            with open(os.path.join(box, name), "w") as f:
                f.write(text)
            os.chmod(os.path.join(box, name), 0o755)

        def run(verb, enabled="enabled", script=script):
            r = subprocess.run(["bash", "-c", script, "through-vpn.sh", *verb.split()], capture_output=True, text=True,
                               env=dict(os.environ, BOX=box, ENABLED=enabled, PATH=box + ":" + os.environ["PATH"]))
            self.assertEqual((r.returncode, r.stderr), (0, ""), verb)
            return tuple(read(box, f) for f in ("rules", "routes", "fw"))
        first = run("start")
        rules = first[0].splitlines()
        self.assertEqual([r.split()[2] for r in rules if r.startswith("32650 ")], re.search(r"APPS=\((.*)\)", script).group(1).split())
        self.assertEqual(first[1].splitlines()[0], "unreachable default metric 4000")
        self.assertIn("throw 172.128.0.0/24", first[1])
        self.assertEqual(run("start"), first)
        # an app starts only with its rule there: what is gone is put back first
        app = first[0].split()[2]
        self.assertEqual(run("has " + app), first)
        for rules, routes in (("", first[1]), (first[0], "")):
            for name, text in (("rules", rules), ("routes", routes)):
                with open(os.path.join(box, name), "w") as f:
                    f.write(text)
            self.assertEqual([sorted(x.splitlines()) for x in run("has " + app)[:2]], [sorted(x.splitlines()) for x in first[:2]])
        with self.assertRaises(AssertionError):
            run("has 172.128.0.199")
        self.assertEqual(run("stop"), first)                                # with the stack: it stays closed
        # an app that goes leaves no rule behind; switched off (the unit is disabled), nothing is left
        one = re.sub(r"APPS=\((\S+) .*\)", r"APPS=(\1)", script)
        self.assertEqual(sum(r.startswith("32650 ") for r in run("start", script=one)[0].splitlines()), 1)
        moved = run("start", script=script.replace('SUBNET="172.128.0.0/24"', 'SUBNET="172.129.0.0/24"'))[0].splitlines()
        self.assertEqual([r.split()[2] for r in moved if r.startswith("32649 ")], ["172.129.0.0/24"])          # another stack network
        self.assertEqual(run("stop", "disabled")[:2], ("", ""))

    def test_through_the_vpn_an_address_keeps_its_rule_while_a_container_has_it(self):
        """An app's fixed address may move with another app's change; its container has the old one until its restart, which may
        wait for an update window. In a runtime that does not answer, nothing is let go."""
        for runtime in ("podman", "docker"):
            m = json.loads(json.dumps(SH3))
            m["node"] = {"runtime": runtime, "modules": ["vpn-client", "reverse-proxy", "firefox-sync"], "vpn_ip": "10.8.0.25",
                         "reverse-proxy": m["node"]["reverse-proxy"], "firefox-sync": {"through_vpn": True}}
            script = read(self.render("vpn-moved-" + runtime, m), "kiwi/through-vpn.sh")
            ips = re.search(r"APPS=\((.*)\)", script).group(1).split()
            box = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, box)
            fake = {"ip": """#!/bin/bash
touch "$BOX/rules" "$BOX/routes"
case "$1 $2" in
    "rule show") sed -n "s/^$4 /$4:\\t/p" "$BOX/rules" ;;
    "rule add") l="$4 ${*:5}"; ! grep -qxF "$l" "$BOX/rules" || exit 2; echo "$l" >> "$BOX/rules" ;;
    "rule del") grep -q "^$4 ${*:5}" "$BOX/rules" || exit 2; sed -i "0,\\|^$4 ${*:5}|{//d}" "$BOX/rules" ;;
    "route show") sed 's/$/ /' "$BOX/routes" ;;
    "route add") echo "${*:5}" >> "$BOX/routes" ;;
esac
""", "iptables": """#!/bin/bash
[[ $* != *"-t mangle -S FORWARD"* ]] || sed 's/^/-A FORWARD -s /; s/$/\\/32 -j KIWI_THROUGH_VPN/' "$BOX/hooks"
[[ $* != *"-t mangle -D FORWARD -s "* ]] || { a="$*"; a=${a#* -s }; sed -i "/^${a%%/*}$/d" "$BOX/hooks"; }
""", runtime: """#!/bin/bash
[[ ! -e $BOX/away ]] || exit 1
case $1 in ps) [[ ! -s $BOX/has ]] || echo c1 ;; inspect) if [[ $* == *.Name* ]]; then cat "$BOX/has"; else sed 's/[^ ]*=//g' "$BOX/has"; fi ;; esac
"""}
            for name, text in fake.items():
                with open(os.path.join(box, name), "w") as f:
                    f.write(text)
                os.chmod(os.path.join(box, name), 0o755)

            def run(has, *verb):
                with open(os.path.join(box, "has"), "w") as f:
                    f.write(has)
                r = subprocess.run(["bash", "-c", script, "through-vpn.sh", *verb], capture_output=True, text=True,
                                   env=dict(os.environ, BOX=box, PATH=box + ":" + os.environ["PATH"]))
                return r.returncode, [x.split()[2] for x in read(box, "rules").splitlines() if x.startswith("32650 ")], read(box, "hooks").split()
            old, slash = "172.128.0.207", "/" if runtime == "docker" else ""
            self.assertNotIn(old, ips)
            with open(os.path.join(box, "hooks"), "w") as f:
                f.write("".join("%s\n" % x for x in ips + [old]))
            with open(os.path.join(box, "rules"), "w") as f:
                f.write("32650 from %s lookup 129\n" % old)
            self.assertEqual(run("%skn-app=%s " % (slash, old), "start"), (0, [old] + ips, ips + [old]))        # its container still has it
            open(os.path.join(box, "away"), "w").close()
            self.assertEqual(run("", "start"), (0, [old] + ips, ips + [old]))               # nobody says who has it
            os.unlink(os.path.join(box, "away"))
            self.assertEqual(run("%skn-app=172.128.0.20 \n" % slash, "start"), (0, ips, ips))                # restarted: it goes
            # switched off for an app whose address is fixed anyway: its container has it for good, and goes out as the others do
            others = dict(x.split("=") for x in re.search(r"OTHERS=\((.*)\)", script).group(1).split() if "=" in x) or {"kn-nginx": "172.128.0.5"}
            nginx = others["kn-nginx"]
            with open(os.path.join(box, "rules"), "a") as f:
                f.write("32650 from %s lookup 129\n" % nginx)
            self.assertEqual(run("%skn-nginx=%s \n" % (slash, nginx), "start"), (0, ips, ips))
            # another app gets the address that a container of an app through the VPN still has (paste leaves, git moves to where
            # immich is): it stays closed until that one is restarted
            with open(os.path.join(box, "rules"), "a") as f:
                f.write("32650 from %s lookup 129\n" % nginx)
            self.assertEqual(run("%skn-immich=%s \n" % (slash, nginx), "start"), (0, ips + [nginx], ips))
            self.assertEqual(run("%skn-immich=172.128.0.104 \n%skn-nginx=%s \n" % (slash, slash, nginx), "start"), (0, ips, ips))
            # an app that asks before its start puts back what somebody took away; an address that is no app's stays refused
            with open(os.path.join(box, "rules"), "w"):
                pass
            self.assertEqual(run("", "has", ips[0])[:2], (0, ips))
            self.assertEqual(run("", "has", old)[:2], (1, ips))

    def test_a_restore_on_docker_starts_the_others_with_kiwi_stack(self):
        """kiwi-stack knows what may not start now: an app whose restore broke off, one whose way into the VPN is not there."""
        for runtime, want in (("docker", "/usr/local/bin/kiwi-stack up >/dev/null"), ("podman", "systemctl start kiwi-stack.target")):
            m = json.loads(json.dumps(SH3))
            m["node"].update(runtime=runtime, modules=["reverse-proxy", "git", "backup"], backup={"servers": ["https://b.home:8443"]})
            script = read(self.render("restore-up-" + runtime, m), "kiwi/backup.sh")
            body = re.search(r"^stack_up\(\) \{\n(.*?)^\}", script, re.M | re.S).group(1)
            self.assertEqual([x.strip() for x in body.splitlines() if x.strip() and not x.strip().startswith("#")], [want])

    def test_through_the_vpn_needs_a_vpn_client(self):
        from kiwimodules import modules
        ms = modules.discover()
        has = {n for n, m in ms.modules.items() if any(s.key == "through_vpn" for s in m.settings)}
        self.assertLessEqual({"cloud", "git", "immich", "games", "vault", "hub"}, has)
        self.assertFalse(has & set(modules.NOT_THROUGH_VPN))
        m = json.loads(json.dumps(SH3))
        m["node"] = {"modules": ["reverse-proxy", "firefox-sync"], "vpn_ip": "10.8.0.25", "reverse-proxy": m["node"]["reverse-proxy"],
                     "firefox-sync": {"through_vpn": True}}
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["render", self.write("vpn-none", m), "-o", os.path.join(self.tmp, "vpn-none.bundle")]), 1)
        self.assertIn("firefox-sync: through_vpn needs the VPN client (vpn-client) on this machine", err.getvalue())

    def test_an_exec_health_check_needs_no_shell(self):
        def health(test):
            unit, _env = quadlet.container_unit("s", {"image": "x", "healthcheck": {"test": test}}, {}, {"s": {}})
            return [line for line in unit.splitlines() if line.startswith("HealthCmd=")]
        # quadlet passes the value on as it stands, so the quotes must not be escaped
        self.assertEqual(health(["CMD", "/usr/bin/coolwsd", "--probe"]), ['HealthCmd=["/usr/bin/coolwsd","--probe"]'])
        self.assertEqual(health(["CMD-SHELL", "/healthcheck.sh"]), ["HealthCmd=/healthcheck.sh"])
        self.assertEqual(health("/healthcheck.sh"), ["HealthCmd=/healthcheck.sh"])
        # with quotes inside as a list: as text, podman 5.4 (Debian 13) kept the backslashes and the check failed every time
        self.assertEqual(health(["CMD-SHELL", 'x -c "a b" || exit 1']), ['HealthCmd=["/bin/sh","-c","x -c \\"a b\\" || exit 1"]'])

    def test_systemd_waits_as_long_as_the_container_may_take_to_stop(self):
        """Nextcloud's database dumps itself when it stops (1800 s): systemd killed it after its own 90."""
        unit, _env = quadlet.container_unit("s", {"image": "x", "stop_grace_period": "1800s"}, {}, {"s": {}})
        self.assertIn("StopTimeout=1800\n", unit)
        self.assertIn("TimeoutStopSec=1815\n", unit)
        unit, _env = quadlet.container_unit("s", {"image": "x"}, {}, {"s": {}})
        self.assertNotIn("TimeoutStopSec", unit)

    def test_a_node_can_run_a_hub_or_a_relay_separately(self):
        for app in ("hub", "nostr-relay"):
            with self.subTest(app=app):
                node = {"modules": ["vpn-client", "reverse-proxy", app], "reverse-proxy": dict(TLS)}
                if app == "hub":
                    node["hub"] = {"relays": ["wss://relay.home"]}
                out = self.render("sh3-" + app, dict(SH3, node=node))
                services = yaml.safe_load(read(out, "docker-compose.yml"))["services"]
                self.assertIn("kn-" + app, services)

    def test_errors_are_messages_not_tracebacks(self):
        out = os.path.join(self.tmp, "x.bundle")
        noseed = dict(SH3)
        del noseed["seed"]
        self.assertEqual(cli.main(["render", self.write("noseed", noseed), "-o", out]), 1)
        self.assertEqual(cli.main(["render", self.write("norole", {"name": "x"}), "-o", out]), 1)
        self.assertEqual(cli.main(["render", self.write("badrole", {"name": "x", "role": "nope"}), "-o", out]), 1)
        bare = {"name": "x", "role": "bare"}
        self.assertEqual(cli.main(["render", self.write("bare", bare), "-o", out]), 1)
        self.render("sh3", SH3)
        self.assertEqual(cli.main(["render", self.write("sh3", SH3), "-o", os.path.join(self.tmp, "sh3.bundle")]), 1)

    def test_a_master_opens_nothing_towards_its_exit_tunnel(self):
        """A master's VPN client is its exit, a provider's tunnel: nobody of the network comes in through it. Its own
        sites answer in the VPN server's network namespace, at the mesh address itself. So what lets the members in
        through a node's tunnel (80 and 443 towards the tunnel, their redirect to the reverse proxy, the pass for what
        was redirected) is not written on a master (26 Dec 2026, read on a running master: all three were there, never
        used). A node's stay, and so does what an administrator names for a master by hand."""
        def all_of(out):
            text = {}
            for d, _dirs, files in os.walk(out):
                for f in files:
                    try:
                        with open(os.path.join(d, f)) as h:
                            text[os.path.relpath(os.path.join(d, f), out)] = h.read()
                    except (UnicodeDecodeError, OSError):
                        pass
            return text
        m = json.loads(json.dumps(MACHINES["gate"]))
        # with a status page in the network a master's proxy answers at its own name: that made the three be written
        m["master"]["reverse-proxy"] = dict(m["master"].get("reverse-proxy") or {}, machine_page="https://status.papaya.home/?machine=gate")
        gate = all_of(self.render("gate-exit", m))
        self.assertIn("return 302 https://status.papaya.home/?machine=gate;", gate["km-nginx/nginx.conf"])
        rules = gate["km-vpn-client/post-rules.txt"]
        self.assertEqual([l for l in rules.splitlines() if l.startswith("iptables ") and "DNAT" in l], [])
        self.assertEqual([n for n, s in gate.items() if "FIREWALL_VPN_INPUT_PORTS" in s], [])
        self.assertIn("-o tun0 -j ACCEPT", rules)                        # out through the exit, as before
        self.assertIn("-A INPUT -i tun0 -m state --state RELATED,ESTABLISHED -j ACCEPT", rules)     # and the replies to it
        m["master"]["vpn-client"]["extra_dnat_rules"] = ["8443/tcp:198.18.0.9:8443"]      # named by hand: written, with its pass
        named = all_of(self.render("gate-exit-named", m))
        rules = named["km-vpn-client/post-rules.txt"]
        self.assertIn("--dport 8443 -j DNAT --to-destination 198.18.0.9:8443", rules)
        self.assertIn("-A FORWARD -i tun0 -m conntrack --ctstate DNAT -j ACCEPT", rules)
        self.assertNotIn("--dport 443 -j DNAT", rules)
        ports = [l for s in named.values() for l in s.splitlines() if "FIREWALL_VPN_INPUT_PORTS=" in l]
        self.assertEqual({l.split("=")[-1].strip('"') for l in ports}, {"8443"})
        node = all_of(self.render("m1-tunnel", MACHINES["m1"]))          # a node: its tunnel is the network's own
        rules = node["kn-vpn-client/post-rules.txt"]
        self.assertIn("--dport 443 -j DNAT", rules)
        self.assertIn("-A FORWARD -i tun0 -m conntrack --ctstate DNAT -j ACCEPT", rules)
        ports = [l for s in node.values() for l in s.splitlines() if "FIREWALL_VPN_INPUT_PORTS=" in l]
        self.assertTrue(ports and all(p in ports[0] for p in ("80", "443")), ports)

    def test_the_bridge_and_the_tunnels_have_an_mtu_each(self):
        def read(out, rel):
            with open(os.path.join(out, rel)) as f:
                return f.read()
        # defaults: the bridge at 1500 carries the 1376 tunnels with their headers; wg0 set before the
        # MSS rule, which is the tunnels' MTU less 40 both ways, not the interface a SYN leaves by
        out = self.render("gate", MACHINES["gate"])
        self.assertIn("Options=mtu=1500", read(out, "quadlets/knet-master.network"))
        self.assertNotIn("Environment=WG_MTU=", read(out, "quadlets/km-vpn-server.container"))
        start = read(out, "km-vpn-server/start.sh")
        self.assertIn("ip link set dev wg0 mtu 1376", start)
        self.assertIn("TCPMSS --set-mss 1336", start)
        self.assertNotIn("-j TCPMSS --clamp-mss-to-pmtu", start)
        self.assertIn("TCPMSS --set-mss 1336", read(out, "km-vpn-client/post-rules.txt"))
        # a gateway node sets the MSS in its VPN client: LAN clients advertise 1460
        out = self.render("m1", MACHINES["m1"])
        self.assertIn("TCPMSS --set-mss 1336", read(out, "kn-vpn-client/post-rules.txt"))
        # the old single `mtu` is the tunnels' MTU, with a warning; the bridge keeps 1500
        old = dict(SH3, node=dict(SH3_CLIENT["node"], mtu=1360))
        from io import StringIO
        import contextlib
        err = StringIO()
        with contextlib.redirect_stderr(err):
            out = self.render("old", old)
        self.assertIn("node.mtu is the old name of wg_mtu", err.getvalue())
        self.assertIn("Options=mtu=1500", read(out, "quadlets/knet-node.network"))
        self.assertIn("Environment=WIREGUARD_MTU=1360", read(out, "quadlets/kn-vpn-client.container"))
        # the 1412 fleets set does not fit as the tunnels' MTU: padded to 1424, plus 80, over 1500
        err = StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["render", self.write("old1412", dict(SH3, node=dict(SH3["node"], mtu=1412))),
                                       "-o", os.path.join(self.tmp, "old1412.bundle")]), 1)
        self.assertIn("mtu 1412 is the old name of wg_mtu", err.getvalue())
        # a tunnel whose padded packets do not fit the bridge with their headers is refused
        for wg, ok in ((1408, True), (1409, False)):
            data = dict(SH3, node=dict(SH3["node"], wg_mtu=wg))
            with contextlib.redirect_stderr(StringIO()), contextlib.redirect_stdout(StringIO()):
                code = cli.main(["render", self.write("w%d" % wg, data), "-o", os.path.join(self.tmp, "w%d.bundle" % wg)])
            self.assertEqual(code, 0 if ok else 1, wg)

    def test_a_kept_password_comes_from_the_secret_store(self):
        """A secret nothing can generate (a provider's key) may live in the secret store instead of the
        fleet file (kiwi-server secrets keep): the same value as when it was written there."""
        from kiwimodules import modules as modmod, profiles
        data = dict(MACHINES["hub1"], master=dict(MACHINES["hub1"]["master"], **{"vpn-client": {
            k: v for k, v in MACHINES["hub1"]["master"]["vpn-client"].items() if k != "wireguard_private_key"}}))
        mm = machine.load(self.write("hub1-kept", data))
        mm.secrets.pins = lambda: {"hub1.home/vpn-client/wireguard_private_key": "kept-mullvad-key"}
        profile = profiles.discover()[mm.role]
        ms = modmod.discover()
        resolver.resolve_settings(profile, mm, ms)
        self.assertEqual(mm.module_settings["vpn-client"]["wireguard_private_key"], "kept-mullvad-key")
        mm = machine.load(self.write("hub1-written", MACHINES["hub1"]))
        mm.secrets.pins = lambda: {"hub1.home/vpn-client/wireguard_private_key": "kept-mullvad-key"}
        resolver.resolve_settings(profile, mm, ms)
        self.assertEqual(mm.module_settings["vpn-client"]["wireguard_private_key"], "golden-mullvad-key")   # written wins

    def test_secret_derivation_is_frozen(self):
        # kiwi-server derives the same values: a change here rotates every generated secret
        self.assertEqual(machine.derive_secret(SEED, "sh3.home", "cloud", "redis_password"),
                         "ErXoT6obmcMFnpKb3N73gQp1R0fAUOzt")
        self.assertEqual(machine.seed_id(SEED), "956141ccd4bc")

    def test_lists(self):
        with contextlib.redirect_stdout(io.StringIO()) as listing:
            self.assertEqual(cli.main(["modules", "-v"]), 0)
        self.assertRegex(listing.getvalue(), r"(?m)^hub\s+master/node\b")
        self.assertRegex(listing.getvalue(), r"(?m)^ +hub_domain\s+string\b")
        with contextlib.redirect_stdout(io.StringIO()) as listing:
            self.assertEqual(cli.main(["profiles"]), 0)
        self.assertRegex(listing.getvalue(), r"(?m)^node\s")
        self.assertRegex(listing.getvalue(), r"(?m)^ +preset cloud\s")


class TestTheSiteAndTheVpnClient(unittest.TestCase):
    """What a node lets in at its site and through its VPN client (the reviews of 26 Dec 2026): the rules for the PCs at home go
    after the interface they stand at, a provider's tunnel opens nothing of the mesh, and the masters' addresses are checked."""
    setUp, tearDown, render, write = TestRender.setUp, TestRender.tearDown, TestRender.render, TestRender.write
    _mesh_node, _watch = TestRender._mesh_node, TestRender._watch

    def test_a_standby_master_at_an_ipv6_address(self):
        """kiwi-server writes an IPv6 master as [2001:db8::1]:51820:22: the way back to it probes that address at its SSH port."""
        ends = ["[2001:db8::9]:51820:41022", "192.168.2.70:51820:41022"]
        node = json.loads(json.dumps(MACHINES["min"]))
        node["node"]["vpn-client"] = dict(node["node"].get("vpn-client") or {}, standby_endpoints=ends, standby_ping="10.8.0.1")
        out = self.render("min-standby6", node)
        script = [os.path.join(d, f) for d, _ds, fs in os.walk(out) for f in fs if f == "master-switch.sh"][0]
        with open(script) as f:
            lines = [x for x in f.read().splitlines() if "first=${endpoints[0]}" in x or x.strip().startswith("addr=${first")]
        for first, want in ((ends[0], "2001:db8::9 41022"), (ends[1], "192.168.2.70 41022")):
            r = subprocess.run(["bash", "-c", "endpoints=(%s)\n%s\necho \"$addr $ssh\"" % (first, "\n".join(lines))],
                               capture_output=True, text=True, check=True)
            self.assertEqual(r.stdout.strip(), want)

    def test_the_mesh_app_checks_its_masters_as_the_vpn_client_does(self):
        """mesh's standby_endpoints through the same check as the VPN client's: no option, no port 0, no address that is none."""
        for i, bad in enumerate(("-x:51820:22", "ok:0:22", "ok:51820:99999", "[::::]:51820:22", "[abc]:51820:22", ".x:51820:22")):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code = cli.main(["render", self.write("mb%d" % i, self._mesh_node("mb%d" % i, standby_endpoints=[bad])),
                                 "-o", os.path.join(self.tmp, "mb%d.bundle" % i)])
            self.assertNotEqual(code, 0, bad)
            self.assertIn("standby_endpoints takes", err.getvalue(), bad)

    def test_the_mesh_app_takes_a_master_at_an_ipv6_address(self):
        """The same list for the mesh app is valid, and its probe of the first master gets the address without brackets."""
        out = self.render("stand6", self._mesh_node("stand6", standby_endpoints=["[2001:db8::1]:51820:22", "203.0.113.9:51820:22"]))
        text = read(out, "kiwi/mesh.sh")
        probe = text[text.index("    machine_answers()"):text.index("    move_to()")]
        first = [x for x in text.splitlines() if x.strip().startswith("local addr=${first")]
        self.assertEqual(len(first), 1)
        p = os.path.join(self.tmp, "probe6")
        r = subprocess.run(["bash", "-c", text[text.index("numbered()"):text.index("answers_of()")] +
                            'timeout() { echo "${@: -2}" > "$P"; echo SSH-; }\n' + probe + "\nf() { first='[2001:db8::1]:51820:22'\n" + first[0] +
                            '\necho "$addr"; machine_answers "$addr" "${first##*:}" && echo answers; }; f'],
                           capture_output=True, text=True, env=dict(os.environ, P=p))
        self.assertEqual(r.stdout.splitlines(), ["[2001:db8::1]", "answers"], r.stderr)
        self.assertEqual(read(self.tmp, "probe6"), "2001:db8::1 22\n")         # (what /dev/tcp gets: the address without brackets)

    def test_the_mesh_apps_ipv6_master_is_no_shell_pattern(self):
        """[2001:db8::1]:51820:22 unquoted is a pattern: a file 1:51820:22 where mesh.sh runs would stand in its place."""
        ends = ["[2001:db8::1]:51820:22", "203.0.113.9:51820:22"]
        text = read(self.render("stand6q", self._mesh_node("stand6q", standby_endpoints=ends)), "kiwi/mesh.sh")
        line = [x for x in text.splitlines() if x.startswith("ENDS=(")]
        self.assertEqual(len(line), 1)
        here = os.path.join(self.tmp, "ends6")
        os.makedirs(here)
        open(os.path.join(here, "1:51820:22"), "w").close()
        r = subprocess.run(["bash", "-c", line[0] + '\nprintf "%s\\n" "${ENDS[@]}"'], capture_output=True, text=True, check=True, cwd=here)
        self.assertEqual(r.stdout.splitlines(), ends)

    def refused(self, name, data):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = cli.main(["render", self.write(name, data), "-o", os.path.join(self.tmp, name + ".bundle")])
        return code != 0, err.getvalue()

    def node_client(self, name, **vc):
        node = json.loads(json.dumps(MACHINES["min"]))
        node["node"]["vpn-client"] = dict(node["node"].get("vpn-client") or {}, **vc)
        return node

    def test_a_vpn_clients_forwards_and_standby_masters_are_checked_first(self):
        for i, (key, values) in enumerate((("extra_dnat_rules", ["22:999.2.3.4", "22/bad:10.8.0.1", "0:10.8.0.1", "80:10.8.0.1:65536",
                                                                 "25-21/udp:10.8.0.1", "22:10.8.0.1\n", "22:host"]),
                                           ("standby_endpoints", ["bad/name:1:22", "ok:0:22", "ok:51820:65536", "-x:51820:22", "a b:1:2",
                                                                  "[abc]:51820:22", "[:::]:51820:22", "[1.2.3.4]:51820:22", ".x:1:2",
                                                                  "999.1.1.1:51820:22", "a..b:51820:22"]),
                                           ("standby_ping", ["-x", "10.8.0.1;id", "a b", "10.8.0.0/24", "999.0.0.1"]))):
            for j, bad in enumerate(values):
                refused, said = self.refused("c%d%d" % (i, j), self.node_client("c", **{key: bad if key == "standby_ping" else [bad, bad]}))
                self.assertTrue(refused, bad)
                self.assertIn(key + " takes", said)
        out = self.render("c-good", self.node_client("c", extra_dnat_rules=["22/tcp:10.8.0.5:22", "30-50/udp:10.8.0.5"],
                                                     standby_endpoints=["gate.example:51820:22", "[2001:db8::1]:51820:22"],
                                                     standby_ping="10.8.0.1"))
        script = next(os.path.join(dp, f) for dp, _d, fs in os.walk(out) for f in fs if f == "master-switch.sh")
        text = read(os.path.dirname(script), "master-switch.sh")
        self.assertIn("endpoints=(gate.example:51820:22 '[2001:db8::1]:51820:22' )", text)
        # quoted, the bracket is no pattern: a file whose name it matches does not take its place
        d = tempfile.mkdtemp(dir=self.tmp)
        open(os.path.join(d, "2:51820:22"), "w").close()
        line = next(x for x in text.splitlines() if x.startswith("endpoints=("))
        r = subprocess.run(["bash", "-c", line + '\nprintf "%s\\n" "${endpoints[1]}"'], cwd=d, capture_output=True, text=True)
        self.assertEqual(r.stdout, "[2001:db8::1]:51820:22\n")

    def test_a_providers_tunnel_gets_none_of_the_meshs_ways_in(self):
        """A node off the VPN with a commercial VPN as its exit: post-rules.txt sets none of the mesh's ways in there, and
        gluetun's own firewall opens none of their ports either. What an administrator names (vpn_input_ports) stays."""
        solo = {"name": "solo", "domain": "home", "role": "node", "network": {"dhcp": False, "address": "192.168.1.30/24"},
                "node": {"preset": "cloud", "vpn": False, "modules": ["vpn-client", "reverse-proxy", "vault"], "reverse-proxy": dict(TLS),
                         "vpn-client": {"vpn_provider": "mullvad", "wireguard_private_key": "golden-mullvad-key",
                                        "wireguard_addresses": "10.66.1.2/32", "vpn_input_ports": "9090",
                                        "extra_dnat_rules": ["2224/tcp:172.128.0.251:22"]}},
                "dns_records": [["192.168.1.30", "solo.home"]], "seed": "secrets/seed"}
        with open(os.path.join(self.render("solo-provider", solo), "docker-compose.yml")) as f:
            env = yaml.safe_load(f)["services"]["kn-vpn-client"]["environment"]
        self.assertEqual([x for x in env if x.startswith("FIREWALL_VPN_INPUT_PORTS=")], ["FIREWALL_VPN_INPUT_PORTS=9090"])
        # a node on the VPN through its client: as before
        with open(os.path.join(self.render("sh3-client", SH3_CLIENT), "docker-compose.yml")) as f:
            env = yaml.safe_load(f)["services"]["kn-vpn-client"]["environment"]
        self.assertEqual([x for x in env if x.startswith("FIREWALL_VPN_INPUT_PORTS=")], ["FIREWALL_VPN_INPUT_PORTS=80,443,22"])
        # a master: nothing towards its exit tunnel (0.238.1), still
        with open(os.path.join(self.render("gate-exit", MACHINES["gate"]), "docker-compose.yml")) as f:
            env = yaml.safe_load(f)["services"]["km-vpn-client"]["environment"]
        self.assertEqual([x for x in env if x.startswith("FIREWALL_VPN_INPUT_PORTS=")], [])

    def test_every_port_opened_in_the_tunnel_has_its_forward(self):
        """gluetun's own firewall (docker-compose.yml) and post-rules.txt ask the same: a port is opened by itself only where
        a forward of the VPN's address takes it, and neither on another VPN's tunnel. A node on the VPN through its client, one on
        the mesh app with a provider's client beside it (custom too: another VPN's config), one off the VPN, a master."""
        paid = {"vpn_provider": "mullvad", "wireguard_private_key": "golden-mullvad-key", "wireguard_addresses": "10.66.1.2/32"}
        other = {"wireguard_config": "secrets/other.conf"}
        with open(os.path.join(self.tmp, "secrets", "other.conf"), "w") as f:
            f.write(re.sub(r"(?m)^PrivateKey = .*$", "PrivateKey = golden-other-key", WG % "10.66.1.2"))
        beside = dict(SH3, node=dict(SH3["node"], modules=["mesh", "vpn-client", "reverse-proxy", "cloud", "vault"], cloud={"through_vpn": True}))
        more = ["8443/tcp:172.128.0.251:8443", "9000:172.128.0.251"]
        seen = {}
        for name, base, where, vc, off in (("own", SH3_CLIENT, "node", {}, False), ("beside", beside, "node", paid, False), ("custom", beside, "node", other, False),
                                           ("off", SH3_CLIENT, "node", paid, True), ("only", SH3_CLIENT, "node", paid, False),
                                           ("exit", MACHINES["gate"], "master", {}, False)):
            m = json.loads(json.dumps(base))
            m[where]["vpn-client"] = dict(m[where].get("vpn-client") or {}, extra_dnat_rules=more, **vc)
            if off:
                m["node"]["vpn"], m["network"] = False, {"dhcp": False, "address": "192.168.1.30/24"}
            out = self.render("led-" + name, m)
            short = "km" if where == "master" else "kn"
            env = yaml.safe_load(read(out, "docker-compose.yml"))["services"][short + "-vpn-client"]["environment"]
            opened = {p for x in env if x.startswith("FIREWALL_VPN_INPUT_PORTS=") for p in x.split("=")[1].split(",")}
            led = set(re.findall(r"(?m)^iptables -t nat -A PREROUTING .*--dport (\S+) -j DNAT", read(out, short + "-vpn-client/post-rules.txt")))
            self.assertEqual(opened, led, name)
            self.assertEqual(os.path.exists(os.path.join(out, "kiwi/mesh.sh")), name in ("beside", "custom"), name)
            seen[name] = opened
        self.assertEqual(seen, {"own": {"80", "443", "22", "8443", "9000"}, "beside": set(),
                                "custom": set(), "off": set(), "only": {"8443", "9000"}, "exit": {"8443", "9000"}})

    def test_a_tunnel_that_is_not_the_networks_own_gets_nothing_of_the_machine(self):
        """A node whose only VPN is a provider's, by its name or by an .ovpn, and a master's exit: SSH, the web server, the apps' own
        ports and vpn_ports face the network's VPN alone, and nobody of it comes in there. A forward written by hand stays
        (the review of 28 Dec 2026)."""
        with open(os.path.join(self.tmp, "secrets", "paid.ovpn"), "w") as f:
            f.write("client\nremote vpn.example.org 1194\n<ca>\nx\n</ca>\n")
        paid = {"vpn_provider": "mullvad", "wireguard_private_key": "golden-mullvad-key", "wireguard_addresses": "10.66.1.2/32"}
        node = dict(SH3_CLIENT, node=dict(SH3_CLIENT["node"], modules=["vpn-client", "reverse-proxy", "cloud", "vault", "git"], git={"admin_password": "golden-git-pass", "ssh_port": 2222}))
        led = {}
        for name, base, where, vc in (("n-own", node, "node", {}), ("n-paid", node, "node", paid),
                                      ("n-ovpn", node, "node", {"vpn_type": "openvpn", "openvpn_config": "secrets/paid.ovpn"}), ("n-exit", MACHINES["gate"], "master", {})):
            m = json.loads(json.dumps(base))
            m[where]["vpn-client"] = dict(m[where].get("vpn-client") or {}, vpn_ports=["8080/tcp"], extra_dnat_rules=["2224/tcp:172.128.0.251:22"], **vc)
            out = self.render(name, m)
            self.assertEqual(os.path.isfile(os.path.join(out, "host-units/kn-vpn-ports.service")), name == "n-own")
            rules = read(out, ("km" if where == "master" else "kn") + "-vpn-client/post-rules.txt")
            led[name] = sorted(re.findall(r"(?m)^iptables -t nat -A PREROUTING .*--dport (\S+) -j DNAT", rules), key=int)
            self.assertIn("iptables -A FORWARD -i tun0 -m conntrack --ctstate DNAT -j ACCEPT", rules)       # (for the one by hand)
        self.assertEqual(led, {"n-own": ["22", "80", "443", "2222", "2224", "8080"], "n-paid": ["2224"], "n-ovpn": ["2224"], "n-exit": ["2224"]})

    def mesh_out(self, name="meshy", **mesh):
        return self.render(name, TestRender._mesh_node(self, name, **mesh))

    def test_a_watch_that_died_leaves_nothing_of_the_pcs(self):
        out = self.mesh_out()
        unit = read(out, "host-units/kn-mesh-watch.service")
        stops = [x for x in unit.splitlines() if x.startswith("ExecStopPost=")]
        self.assertEqual(len(stops), 2)
        self.assertIn("ip link delete kiwi-mesh-site", stops[0])               # without the script too: when the app leaves
        self.assertLess(stops[0].index("! -e /sys/class/net/kiwi-mesh-site"), stops[0].index("nft delete"))
        self.assertTrue(stops[1].endswith("/kiwi/mesh.sh clean"))
        script = read(out, "kiwi/mesh.sh")
        d = tempfile.mkdtemp(dir=self.tmp)
        for name, body in (("ip", '[ "$1 $2" != "rule del" ] || { [ ! -e "$D/$4" ] || exit 1; touch "$D/$4"; }\n'
                                  '[ "$1 $2" != "link delete" ] || { [ ! -e "$D/stays" ] || exit 2; rm -f "$D/sys/$3"; }'),
                           ("nft", ""), ("iptables", ""), ("wg", '[ "$1 $3" != "show peers" ] || echo PEER=')):
            with open(os.path.join(d, name), "w") as f:
                f.write('#!/bin/sh\necho "%s $*" >> "$D/calls"\n%s\n' % (name, body))
            os.chmod(os.path.join(d, name), 0o755)
        with open(os.path.join(d, "mesh.sh"), "w") as f:
            f.write(script)
        os.makedirs(os.path.join(d, "sys", "lo"))
        open(os.path.join(d, "sys", "kiwi-mesh-site"), "w").close()

        def run(*command):
            if os.path.exists(os.path.join(d, "calls")):
                os.remove(os.path.join(d, "calls"))
            r = subprocess.run(command, capture_output=True, text=True,
                               env=dict(os.environ, D=d, PATH=d + ":" + os.environ["PATH"], KIWI_MESH_SYS=os.path.join(d, "sys")))
            return r, read(d, "calls").splitlines()
        first = ("sh", "-c", re.search(r"-c '(.*)'$", stops[0]).group(1).replace("$$", "$").replace("/sys/class/net", d + "/sys"))
        # the interface does not go: the PCs' rules stay, all of them, no peer is on it any more, and it fails
        open(os.path.join(d, "stays"), "w").close()
        r, calls = run(*first)
        self.assertEqual((r.returncode, calls), (1, ["ip link delete kiwi-mesh-site"]))
        r, calls = run("bash", os.path.join(d, "mesh.sh"), "clean")
        self.assertEqual(r.returncode, 1)
        self.assertIn("kiwi-mesh-site could not be taken away", r.stdout)
        self.assertIn("wg set kiwi-mesh-site peer PEER= remove", calls)
        self.assertFalse([x for x in calls if x.startswith(("nft", "iptables", "ip rule", "ip route flush table 153 ")) and "dev kiwi-mesh-site" not in x], calls)
        # nobody can say whether it went: the same
        os.remove(os.path.join(d, "stays"))
        os.rename(os.path.join(d, "sys"), os.path.join(d, "none"))
        self.assertEqual(run(*first)[0].returncode, 1)
        self.assertEqual(run("bash", os.path.join(d, "mesh.sh"), "clean")[0].returncode, 1)
        os.rename(os.path.join(d, "none"), os.path.join(d, "sys"))
        r, calls = run(*first)
        self.assertEqual(r.returncode, 0)
        self.assertIn("nft delete table inet kiwi_mesh_pc", calls)
        for x in ("153", "154", "155"):
            os.remove(os.path.join(d, x))
        r, calls = run("bash", os.path.join(d, "mesh.sh"), "clean")
        self.assertEqual(r.returncode, 0, r.stderr)
        for want in ("ip link delete kiwi-mesh-site", "nft delete table inet kiwi_mesh_pc", "nft flush set inet kiwi_mesh pcs",
                     "nft flush set inet kiwi_mesh back", "iptables -w 5 -t mangle -D PREROUTING -i kiwi-mesh-site -j KIWI_HOME",
                     "iptables -w 5 -t mangle -X KIWI_HOME", "ip rule del pref 153", "ip rule del pref 155", "ip route flush table 153"):
            self.assertIn(want, calls)
        self.assertFalse([x for x in calls if x.startswith(("ip link add", "nft -f", "wg "))])     # clean sets nothing up
        self.assertLess(script.index('if [ "${1:-}" = clean ] || [ "${1:-}" = watch ]'), script.index('if [ "${1:-}" = watch ]; then'))

    def test_a_stopped_mesh_keeps_the_source_check_while_its_interfaces_stay(self):
        unit = read(self.mesh_out(), "host-units/kn-mesh.service")
        stop = next(x for x in unit.splitlines() if x.startswith("ExecStop="))
        self.assertNotIn("nft delete table inet kiwi_mesh ", stop)
        self.assertIn("nft delete table inet kiwi_mesh_way", stop)
        gone = next(x for x in unit.splitlines() if x.startswith("Gone=rm -f"))
        self.assertLess(gone.index("ip link delete kiwi-mesh-"), gone.index("nft delete table inet kiwi_mesh "))
        # run as kiwi-stack runs it, with the interfaces gone, with one that stays, and where nobody can say
        d = tempfile.mkdtemp(dir=self.tmp)
        for name, body in (("ip", '[ "$3" = "$STAYS" ] || rm -rf "$D/sys/$3"'), ("nft", 'echo "nft $*" >> "$D/calls"'),
                           ("networkctl", "true"), ("rm", '[ "$1" = -rf ] || echo "rm ${@: -1}" >> "$D/calls"; [ "$1" != -rf ] || exec /bin/rm "$@"')):
            with open(os.path.join(d, name), "w") as f:
                f.write("#!/bin/bash\n%s\n" % body)
            os.chmod(os.path.join(d, name), 0o755)

        def leave(stays, *there):
            for x in there:
                os.makedirs(os.path.join(d, "sys", x), exist_ok=True)
            subprocess.run(["bash", "-c", gone[len("Gone="):].replace("/sys/class/net", d + "/sys")],
                           env=dict(os.environ, D=d, STAYS=stays, PATH=d + ":" + os.environ["PATH"]), check=False)
            calls = read(d, "calls").splitlines()
            os.remove(os.path.join(d, "calls"))
            return calls[1:]                                # (after the interfaces' own files)
        every = ["kiwi-mesh-a", "kiwi-mesh-b", "kiwi-mesh-site"]
        self.assertEqual(leave("", "lo", *every), ["nft delete table inet kiwi_mesh", "nft delete table inet kiwi_vpn_ports", "rm /var/lib/kiwi-mesh/vpn-ports.nft"])
        for stays in every:
            self.assertEqual(leave(stays, "lo", *every), [], stays)
        shutil.rmtree(os.path.join(d, "sys"))
        self.assertEqual(leave("", *every), [])

    def test_the_pcs_rules_outlast_an_interface_that_does_not_go(self):
        """A gateway node's watch: kiwi-mesh-site cannot be deleted. No peer stays on it, the PCs' rules do, and they go at the
        look at which it is gone. A watch that begins with such an interface makes no direct connection until then."""
        node = self._mesh_node("stuck")
        node["node"]["modules"] = ["mesh", "gateway"]
        out = self.render("stuck", node)
        t = os.path.join(self.tmp, "stuck-run")
        os.makedirs(t)
        for ip in ("10.8.0.1", "10.8.0.2"):
            with open(os.path.join(t, "plan." + ip), "w") as f:
                f.write("here\n")
        psk = "P" * 43 + "="
        near = "desk %s %s 10.8.6.2 - full -\n-A -d 10.8.0.1 -j RETURN\n" % ("K" * 43 + "=", psk)
        stubs = {"nft": 'echo "nft $*" >> "$T/log"; case "$*" in "-f -") x=$(cat); [ ! -e "$T/nosets" ] || case $x in *"set inet kiwi_mesh pcs"*) exit 1 ;; esac; echo "$x" >> "$T/tables" ;; '
                        '"list table inet kiwi_mesh_pc") grep -q kiwi_mesh_pc "$T/tables" 2>/dev/null ;; "delete table inet kiwi_mesh_pc") rm -f "$T/tables" ;; esac',
                 "wg": 'echo "wg $*" >> "$T/log"; [ "$*" != "show kiwi-mesh-site peers" ] || echo OLD=',
                 "iptables": 'echo "iptables $*" >> "$T/log"; case "$*" in *" -C "*) [ -e "$T/hooked" ] ;; *" -I "*) : > "$T/hooked" ;; *" -D "*) rm -f "$T/hooked" ;; esac',
                 "iptables-restore": 'cat > /dev/null'}

        def at(look, text):
            with open(os.path.join(t, "at.%d" % look), "w") as f:
                f.write("#!/bin/bash\n%s\n" % text)
            os.chmod(os.path.join(t, "at.%d" % look), 0o755)

        def looks(n):
            with open(os.path.join(t, "near"), "w") as f:
                f.write(near)
            did, said = self._watch(out, t, n, stubs)
            parts = [[]]
            for x in did:
                parts[-1].append(x)
                if x == "look":
                    parts.append([])
            return parts, said
        hook = "iptables -w 5 -t mangle -F KIWI_HOME"
        peer = "wg set kiwi-mesh-site peer %s preshared-key /dev/fd/63 allowed-ips 10.8.6.2/32" % ("K" * 43 + "=")
        # the control node names nobody any more, and the interface stays for two looks
        at(2, 'rm -f "$T/near"; : > "$T/stays"')
        at(4, 'rm -f "$T/stays"')
        parts, said = looks(6)
        self.assertIn(peer, sum(parts[:2], []))
        self.assertIn("could not be taken away", said)
        for part in parts[2:4]:
            self.assertIn("ip link delete kiwi-mesh-site", part)
            self.assertIn("wg set kiwi-mesh-site peer OLD= remove", part)
            self.assertNotIn(hook, part)
            self.assertNotIn("nft delete table inet kiwi_mesh_pc", part)
        self.assertLess(parts[4].index("ip link delete kiwi-mesh-site"), parts[4].index("nft delete table inet kiwi_mesh_pc"))
        self.assertIn(hook, parts[4])
        # one that a watch before this one left, and that stays until the second look
        os.remove(os.path.join(t, "at.4"))
        for x in ("stays", "site", "sys/kiwi-mesh-site"):
            open(os.path.join(t, x), "w").close()
        at(2, 'rm -f "$T/stays"')
        parts, said = looks(4)
        self.assertIn("no direct connections: the kiwi-mesh-site there was could not be taken away", said)
        for part in parts[:2]:
            self.assertNotIn(hook, part)
            self.assertNotIn(peer, part)
        self.assertLess(parts[2].index("ip link delete kiwi-mesh-site"), parts[2].index(hook))
        self.assertLess(parts[2].index(hook), parts[2].index(peer))
        # the PCs' sets do not load: a PC is taken off the interface before the rules of its group go, and comes back with them
        near = near + "pad %s %s 10.8.6.3 - split -\n" % ("L" * 43 + "=", psk)
        os.remove(os.path.join(t, "at.2"))
        at(1, ': > "$T/nosets"; echo "# another line" >> "$T/near"')
        at(3, 'rm -f "$T/nosets"')
        near, more = near.replace("pad ", "#pad "), near
        with open(os.path.join(t, "more"), "w") as f:
            f.write(more)
        at(1, ': > "$T/nosets"; cp "$T/more" "$T/near"')
        parts, said = looks(5)
        off = "wg set kiwi-mesh-site peer %s remove" % ("K" * 43 + "=")
        self.assertIn(peer, parts[0])
        self.assertIn(off, parts[1])
        self.assertLess(parts[1].index(off), parts[1].index(hook))
        self.assertIn(peer, parts[3])

    PSK, HOOK = "P" * 43 + "=", "iptables -w 5 -t mangle -F KIWI_HOME"
    SITE = {"nft": 'echo "nft $*" >> "$T/log"; case "$*" in "-f -") x=$(cat); [ ! -e "$T/nosets" ] || case $x in *"flush set inet kiwi_mesh_pc from"*) exit 1 ;; esac; '
                   'echo "$x" >> "$T/tables" ;; "list table inet kiwi_mesh_pc") grep -q "table inet kiwi_mesh_pc" "$T/tables" 2>/dev/null ;; '
                   '"delete table inet kiwi_mesh_pc") rm -f "$T/tables" ;; esac',
            # the interface's peers as the kernel has them; sticky: none can be taken off, mute: wg says nothing
            "wg": 'echo "wg $*" >> "$T/log"; touch "$T/peers"; case "$*" in "show kiwi-mesh-site peers") [ ! -e "$T/mute" ] && cat "$T/peers" ;; '
                  '"set kiwi-mesh-site peer "*" remove") [ ! -e "$T/sticky" ] || exit 1; grep -vxF -- "$4" "$T/peers" > "$T/p"; mv "$T/p" "$T/peers" ;; '
                  '"set kiwi-mesh-site peer "*) grep -qxF -- "$4" "$T/peers" || echo "$4" >> "$T/peers" ;; esac',
            "ip": 'echo "ip $*" >> "$T/log"\ncase "$*" in "link show kiwi-mesh-site") [ -e "$T/site" ] ;; '
                  '"link add kiwi-mesh-site"*) : > "$T/site"; : > "$T/sys/kiwi-mesh-site" ;; '
                  '"link delete kiwi-mesh-site") [ ! -e "$T/stays" ] || exit 2; rm -f "$T/site" "$T/sys/kiwi-mesh-site" "$T/peers" ;; '
                  '"rule add"*) [ ! -e "$T/norule" ] ;; "rule del"*) exit 2 ;; *"addr show dev"*) echo "7: ${@: -1} inet 10.8.0.7/32" ;; esac',
            "iptables": 'echo "iptables $*" >> "$T/log"; case "$*" in *" -C "*) [ -e "$T/hooked" ] ;; *" -I "*) : > "$T/hooked" ;; *" -D "*) rm -f "$T/hooked" ;; esac',
            "iptables-restore": 'cat > /dev/null'}

    def site_looks(self, name, n, near, at, gateway=True):
        """n looks of a node's watch at its site, with `near` as the file of its neighbours. at: {look: a script after it}. The log look by look, what it said."""
        node = self._mesh_node(name)
        if gateway:
            node["node"]["modules"] = ["mesh", "gateway"]
        out, t = self.render(name, node), os.path.join(self.tmp, name + "-run")
        os.makedirs(t)
        for ip in ("10.8.0.1", "10.8.0.2"):
            with open(os.path.join(t, "plan." + ip), "w") as f:
                f.write("here\n")
        for look, text in at.items():
            with open(os.path.join(t, "at.%d" % look), "w") as f:
                f.write("#!/bin/bash\n%s\n" % text)
            os.chmod(os.path.join(t, "at.%d" % look), 0o755)
        with open(os.path.join(t, "near"), "w") as f:
            f.write(near)
        did, said = self._watch(out, t, n, self.SITE)
        return [x.splitlines() for x in "\n".join(did).split("look\n")], said

    def test_a_pc_that_stays_a_peer_keeps_its_groups_rules(self):
        """The PCs' sets do not load, so the PCs go, but one cannot be taken off kiwi-mesh-site, which stays for another
        neighbour: the rules of its group stay as long as it is a peer, or as long as nobody can tell (the review of 28 Dec 2026)."""
        key, mate = "K" * 43 + "=", "M" * 43 + "="
        near = "mate %s %s 10.8.0.9 192.168.1.9:51823\ndesk %s %s 10.8.6.2 - full -\n-A -d 10.8.0.1 -j RETURN\n" % (mate, self.PSK, key, self.PSK)
        for how in ("sticky", "mute"):
            parts, said = self.site_looks("held-" + how, 6, near, {
                1: ': > "$T/nosets"; : > "$T/%s"; echo "pad %s %s 10.8.6.3 - split -" >> "$T/near"' % (how, "L" * 43 + "=", self.PSK),
                3: 'rm -f "$T/%s"' % how, 4: 'rm -f "$T/nosets"'})
            peer = "wg set kiwi-mesh-site peer %s preshared-key /dev/fd/63 allowed-ips 10.8.6.2/32" % key
            off = "wg set kiwi-mesh-site peer %s remove" % key
            self.assertIn(peer, parts[0], said)
            self.assertIn(off, parts[1])
            for part in parts[1:3]:
                self.assertNotIn(self.HOOK, part, how)
                self.assertNotIn("nft delete table inet kiwi_mesh_pc", part, how)
                self.assertNotIn(peer, part)
                self.assertNotIn("ip link delete kiwi-mesh-site", part)         # (its other neighbour is there)
            self.assertEqual(said.count("a PC at home could not be taken off kiwi-mesh-site"), 1)
            # seen to be gone: the rules go, and the PC comes back with them once the sets load
            self.assertIn(self.HOOK, parts[3], how)
            self.assertNotIn(peer, parts[3])
            if how == "sticky":
                self.assertLess(parts[3].index(off), parts[3].index(self.HOOK))
            self.assertIn(peer, parts[4], how)

    def test_the_pcs_rules_stay_with_an_interface_that_stays_whatever_fails(self):
        """kiwi-mesh-site cannot be deleted, somebody took the PCs' table away, and it cannot be made again: nothing of the PCs'
        rules goes before the interface does (the review of 28 Dec 2026)."""
        near = "desk %s %s 10.8.6.2 - full -\n-A -d 10.8.0.1 -j RETURN\n" % ("K" * 43 + "=", self.PSK)
        parts, said = self.site_looks("stays", 7, near, {2: 'rm -f "$T/near"; : > "$T/stays"', 3: 'rm -f "$T/tables"; : > "$T/norule"',
                                                         5: 'rm -f "$T/stays"'})
        self.assertIn("could not be taken away", said)
        for part in parts[2:5]:
            self.assertIn("ip link delete kiwi-mesh-site", part)
            self.assertNotIn(self.HOOK, part)
            self.assertNotIn("nft delete table inet kiwi_mesh_pc", part)
        self.assertLess(parts[5].index("ip link delete kiwi-mesh-site"), parts[5].index(self.HOOK))

    def test_a_node_that_takes_pcs_from_its_gateway_node_tries_again(self):
        """No gateway itself: the way back to the PCs could not be set. It is tried again at every slow look, not when the file
        changes the next time (the review of 28 Dec 2026)."""
        key = "G" * 43 + "="
        near = "gate %s %s 10.8.0.9 192.168.1.9:51823 10.8.6.2\n" % (key, self.PSK)
        peer = "wg set kiwi-mesh-site peer %s preshared-key /dev/fd/63 allowed-ips 10.8.0.9/32,%s/128" % (key, "fd00:6b69:7769::a08:9")
        parts, said = self.site_looks("taker", 8, near, {2: ': > "$T/nosets"; sed -i "s/$/,10.8.6.3/" "$T/near"', 4: 'rm -f "$T/nosets"'}, gateway=False)
        mine = lambda part: [x.split(peer.split("/32,")[0], 1)[1] for x in part if x.startswith(peer.split(" allowed-ips")[0])]      # noqa: E731
        self.assertTrue(mine(parts[0])[0].count("10.8.6.2/32"), parts[0])
        self.assertIn("nft delete table inet kiwi_mesh_pc", parts[2])           # the sets did not load
        self.assertIn("nft delete table inet kiwi_mesh_pc", parts[3])           # nor at the next look
        self.assertTrue(any("10.8.6.2/32,10.8.6.3/32" in x for x in mine(parts[4])), parts[4])
        self.assertIn("ip route replace table 153 10.8.6.3/32 dev kiwi-mesh-site proto static src 10.8.0.7", parts[4])
        self.assertNotIn("nft delete table inet kiwi_mesh_pc", parts[4])
        self.assertEqual([mine(x) for x in parts[5:7]], [[], []])               # and then it is still

    def test_a_nodes_ports_on_the_vpn_are_ipv4_only(self):
        """The VPN is IPv4: its services and SSH are not reached at a link-local IPv6 address of a direct connection."""
        script = read(self.render("ports4", TestRender._ports_node(self, "ports4", "mesh")), "kiwi/vpn-ports.sh")
        chain = script.split("chain open {")[1].split("}\n")[0]
        rules = [x.strip() for x in chain.splitlines() if "dport" in x]
        self.assertTrue(rules)
        self.assertTrue(all(x.startswith(("meta nfproto ipv4 ", "ip saddr ")) for x in rules), rules)
        self.assertIn("meta l4proto { icmp, ipv6-icmp } accept", chain)                       # the checks' ping stays
        fallback = script.split("elif nft -f -")[1]
        self.assertIn("meta nfproto ipv4 tcp dport { 22, 2222 } accept", fallback)


class TestFederation(unittest.TestCase):
    setUp, tearDown, render, write = TestRender.setUp, TestRender.tearDown, TestRender.render, TestRender.write
    PARTNER = {"endpoint": "198.51.100.9", "public_key": "cGFydG5lci1wdWJsaWMta2V5LW5vdC1yZWFsLTAwMDA9",
               "mesh": "10.10.0.0/16", "domain": "internal", "dns": "10.10.0.1",
               "share": ["cloud.sh3", "m1:22", "min", "nowhere"], "from": ["10.10.3.0/24"], "as": "10.8.255.1"}

    def test_pihole_serves_the_time_and_never_sets_the_clock(self):
        """dns.ntp: Pi-hole answers time questions on port 123 (published, open, handed out by DHCP);
        it never sets the clock itself, which is the machine's own time service's to do."""
        m = json.loads(json.dumps(MACHINES["m1"]))
        out = self.render("m1-ntp", m)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            pihole = yaml.safe_load(f)["services"]["kn-pihole"]
        self.assertIn("FTLCONF_ntp_sync_active=false", pihole["environment"])
        self.assertNotIn("FTLCONF_ntp_ipv4_active=false", pihole["environment"])
        self.assertIn("123:123/udp", pihole["ports"])
        self.assertNotIn("SYS_TIME", pihole["cap_add"])
        with open(os.path.join(out, "stack.sh")) as f:
            stack = f.read()
        self.assertRegex(stack, r"KS_STACK_PORTS=\([^)]*123/udp")
        # the devices that get their address from it get the time from it too
        dhcp = json.loads(json.dumps(m))
        dhcp["node"]["dns"] = dict(dhcp["node"]["dns"], dhcp_enabled=True, dhcp_start="192.168.1.100",
                                   dhcp_end="192.168.1.200", dhcp_router="192.168.1.1")
        with open(os.path.join(self.render("m1-ntp-dhcp", dhcp), "docker-compose.yml")) as f:
            env = yaml.safe_load(f)["services"]["kn-pihole"]["environment"]
        self.assertIn("dhcp-option=option:ntp-server,0.0.0.0", next(e for e in env if e.startswith("FTLCONF_misc_dnsmasq_lines=")))
        # switched off: it answers no time questions, and nothing is published for it
        off = json.loads(json.dumps(m))
        off["node"]["dns"] = dict(off["node"]["dns"], ntp=False)
        out = self.render("m1-ntp-off", off)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            pihole = yaml.safe_load(f)["services"]["kn-pihole"]
        self.assertIn("FTLCONF_ntp_ipv4_active=false", pihole["environment"])
        self.assertIn("FTLCONF_ntp_sync_active=false", pihole["environment"])
        self.assertNotIn("123:123/udp", pihole["ports"])
        # the machine's own time servers (kiwi-server fills them in) reach the role library
        from kiwimodules import machine as machmod, manifest, modules as modmod, profiles
        mm = machmod.load(self.write("m1-ntp-servers", m))
        profile = profiles.discover()[mm.role]
        ms = modmod.discover()
        resolver.resolve_settings(profile, mm, ms)
        mm.role_settings["ntp_servers"] = ["192.168.1.5", "10.8.0.1"]
        b = modmod.Renderer(ms).render(resolver.stack_spec(mm, profile, mm.dns_records, master_ip=mm.master_ip))
        self.assertIn("KS_STACK_NTP=('192.168.1.5' '10.8.0.1')", manifest.stack_vars(mm, b))

    def test_a_nodes_pihole_goes_on_while_the_master_is_away(self):
        """A node's Pi-hole asks a small resolver in front of it, which asks the master while it
        answers and the fallbacks, over TLS, while it does not. Pi-hole's own order switched only
        when a client asked again: lookups took seconds or got nothing (the master-down drill)."""
        m = json.loads(json.dumps(MACHINES["m1"]))
        out = self.render("m1-up", m)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            svcs = yaml.safe_load(f)["services"]
        self.assertIn("FTLCONF_dns_upstreams=127.0.0.1#5335", svcs["kn-pihole"]["environment"])
        up = svcs["kn-dns-up"]
        self.assertEqual((up["network_mode"], up["command"]), ("service:kn-pihole", ["-conf", "/Corefile"]))
        self.assertTrue(up["image"].startswith("docker.io/coredns/coredns:"))
        with open(os.path.join(out, "kn-pihole", "Corefile")) as f:
            core = f.read()
        master = MACHINES["m1"]["node"].get("master_ip") or "10.8.0.1"
        self.assertIn("forward . %s tls://1.1.1.1 tls://1.0.0.1 {" % master, core)
        self.assertIn("tls_servername cloudflare-dns.com", core)
        self.assertIn("policy sequential", core)
        self.assertIn("bind 127.0.0.1", core)
        self.assertTrue(os.path.isfile(os.path.join(out, "quadlets", "kn-dns-up.container")))
        with open(os.path.join(out, "quadlets", "kn-dns-up.container")) as f:
            self.assertIn("Network=container:kn-pihole", f.read())
        # the fallbacks in plain text when asked so; none without fallbacks, nor with upstreams of one's own
        plain = json.loads(json.dumps(m))
        plain["node"]["dns"] = dict(plain["node"]["dns"], fallback_tls_name="")
        with open(os.path.join(self.render("m1-plain", plain), "kn-pihole", "Corefile")) as f:
            self.assertIn("forward . %s 1.1.1.1 1.0.0.1 {" % master, f.read())
        for name, dns in (("m1-nofb", {"fallback_dns": ""}), ("m1-own", {"upstream_dns": "9.9.9.10"})):
            other = json.loads(json.dumps(m))
            other["node"]["dns"] = dict(other["node"]["dns"], **dns)
            out2 = self.render(name, other)
            with open(os.path.join(out2, "docker-compose.yml")) as f:
                svcs2 = yaml.safe_load(f)["services"]
            self.assertNotIn("kn-dns-up", svcs2, name)
            self.assertFalse(os.path.exists(os.path.join(out2, "kn-pihole", "Corefile")), name)
            self.assertNotIn("FTLCONF_dns_upstreams=127.0.0.1#5335", svcs2["kn-pihole"]["environment"])
        # a master asks its VPN client, which sits next to it: as before
        with open(os.path.join(self.render("gate-up", MACHINES["gate"]), "docker-compose.yml")) as f:
            gate = yaml.safe_load(f)["services"]
        self.assertNotIn("km-dns-up", gate)

    def test_a_master_without_a_vpn_client_asks_over_tls(self):
        """Its Pi-hole asked 1.1.1.1 in plain text: the hosting provider could read every name the network looks up (24 Dec 2026).
        The resolver a node has in front, here with the fallbacks alone, in the VPN server's network where Pi-hole is."""
        def master(name, **dns):
            m = json.loads(json.dumps(MACHINES["gate"]))
            m["master"].pop("vpn-client", None)
            m["master"]["modules"] = ["vpn-server", "dns", "reverse-proxy"]
            m["master"]["dns"] = dict(m["master"].get("dns") or {}, **dns)
            out = self.render(name, m)
            with open(os.path.join(out, "docker-compose.yml")) as f:
                return out, yaml.safe_load(f)["services"]
        out, svcs = master("gate-direct")
        self.assertIn("FTLCONF_dns_upstreams=127.0.0.1#5335", svcs["km-pihole"]["environment"])
        up = svcs["km-dns-up"]
        self.assertEqual((up["network_mode"], up["depends_on"]), ("service:km-vpn-server", ["km-vpn-server"]))
        core = read(out, "km-pihole/Corefile")
        self.assertIn("    forward . tls://1.1.1.1 tls://1.0.0.1 {\n        tls_servername cloudflare-dns.com\n", core)
        self.assertIn("bind 127.0.0.1", core)
        self.assertNotIn("10.8.0.1", core)                              # (never itself)
        self.assertTrue(core.startswith("# kiwi-server: behind Pi-hole"))
        # in plain text only when asked so (a provider that blocks port 853); resolvers of one's own as they are written
        for name, dns, asks in (("gate-direct-plain", {"fallback_tls_name": ""}, "1.1.1.1;1.0.0.1"),
                                ("gate-direct-own", {"upstream_dns": "9.9.9.10"}, "9.9.9.10")):
            out, svcs = master(name, **dns)
            self.assertIn("FTLCONF_dns_upstreams=" + asks, svcs["km-pihole"]["environment"])
            self.assertNotIn("km-dns-up", svcs)
            self.assertFalse(os.path.exists(os.path.join(out, "km-pihole", "Corefile")))

    def test_a_nodes_pihole_asks_the_master_for_a_partners_names(self):
        m = json.loads(json.dumps(MACHINES["m1"]))
        m["node"]["dns"] = dict(m["node"]["dns"], partner_domains=["internal", m["domain"], ""])
        out = self.render("m1-fed", m)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            compose = f.read()
        self.assertRegex(compose, r"server=/internal/[0-9.]+;server=/\*\.internal/[0-9.]+")    # past Pi-hole's local=/internal/
        self.assertEqual(compose.count("server=/%s/" % m["domain"]), 1)                       # its own domain once, as before

    def test_a_nodes_pihole_asks_every_master_in_use(self):
        """Two masters in use (the mesh app): the node's Pi-hole asks both, the first master first; CoreDNS in front
        forwards to both with its health check, then to the fallbacks; dnsmasq lists both in order for the network's
        names and a partner's. With one master nothing changes but local-ttl."""
        def lines(compose):
            env = yaml.safe_load(compose)["services"]["kn-pihole"]["environment"]
            return next(e for e in env if e.startswith("FTLCONF_misc_dnsmasq_lines=")).split("=", 1)[1].split(";")
        # one master
        out = self.render("m1-one", MACHINES["m1"])
        one = lines(read(out, "docker-compose.yml"))
        self.assertEqual(one[:4], ["strict-order", "no-hosts", "local-ttl=30", "server=/home/10.8.0.1"])
        self.assertNotIn("use-stale-cache", ";".join(one))     # Pi-hole writes its own; a second one stops its DNS
        self.assertIn("forward . 10.8.0.1 tls://1.1.1.1 tls://1.0.0.1 {", read(out, "kn-pihole/Corefile"))
        # two: a node on both masters by the mesh app
        with open(os.path.join(self.tmp, "secrets", "dn2.home.conf"), "w") as f:
            f.write(WG % "10.8.0.8")
        with open(os.path.join(self.tmp, "secrets", "dn2.home@b.conf"), "w") as f:
            f.write(WG % "10.8.0.8")
        node = {"name": "dn2", "domain": "home", "role": "node", "master_ip": "10.8.0.1", "seed": "secrets/seed",
                "node": {"modules": ["mesh", "dns"],
                         "mesh": {"mesh_b": "10.9.0.0/16", "config_b": "secrets/dn2.home@b.conf", "master_b": "10.8.0.2"},
                         "dns": {"pihole_password": "golden-pihole-dn2", "partner_domains": ["kiwi2.home"]}}}
        out = self.render("dn2", node)
        two = lines(read(out, "docker-compose.yml"))
        self.assertEqual([x for x in two if x.startswith("server=")],
                         ["server=/home/10.8.0.1", "server=/home/10.8.0.2",
                          "server=/kiwi2.home/10.8.0.1", "server=/kiwi2.home/10.8.0.2",
                          "server=/*.kiwi2.home/10.8.0.1", "server=/*.kiwi2.home/10.8.0.2"])
        core = read(out, "kn-pihole/Corefile")
        self.assertIn("forward . 10.8.0.1 10.8.0.2 tls://1.1.1.1 tls://1.0.0.1 {", core)
        self.assertIn("policy sequential", core)
        self.assertIn("health_check 1s", core)
        # without the resolver in front, Pi-hole's own upstreams: both masters, in order
        node["node"]["dns"]["fallback_dns"] = ""
        with open(os.path.join(self.render("dn2-nofb", node), "docker-compose.yml")) as f:
            self.assertIn("FTLCONF_dns_upstreams=10.8.0.1;10.8.0.2", yaml.safe_load(f)["services"]["kn-pihole"]["environment"])
        # the second master's address is the one kiwi-server names (mesh.master_b), in the network's one VPN subnet: its range
        # for phones (mesh_b) is nothing a machine asks at. Without the mesh app, one master
        from types import SimpleNamespace
        spec = SimpleNamespace(master_ip="10.8.0.254", mesh_subnet="10.8.0.0/16",
                               module_config={"mesh": {"mesh_a": "10.8.0.0/16", "mesh_b": "10.9.0.0/16", "master_b": "10.8.0.253"}})
        self.assertEqual(modules.master_ips(spec, ["mesh", "dns"]), ["10.8.0.254", "10.8.0.253"])
        self.assertEqual(modules.master_ips(spec, ["vpn-client", "dns"]), ["10.8.0.254"])
        spec.module_config["mesh"].pop("master_b")
        self.assertEqual(modules.master_ips(spec, ["mesh", "dns"]), ["10.8.0.254"])
        self.assertEqual(modules.master_ips(SimpleNamespace(master_ip="", mesh_subnet="", module_config={}), ["mesh"]), [])

    def test_a_master_links_to_a_partner_and_lets_in_only_what_is_shared(self):
        m = json.loads(json.dumps(MACHINES["gate"]))
        own = dict(self.PARTNER, share=self.PARTNER["share"] + ["control.m1", "wiki.sh4", "wiki.shop"])  # (pages with own names)
        m["master"].setdefault("vpn-server", {})["federation"] = {"kiwi2": own}
        m["dns_records"] = RECORDS + [["10.8.0.25", "shop.home"]]
        out = self.render("gate-fed", m)
        start = read(out, "km-vpn-server/start.sh")
        self.assertIn("ip link add wg-fed type wireguard", start)
        self.assertIn("listen-port 51822 fwmark 65", start)      # gate exits through Mullvad: the link must not
        self.assertIn("endpoint 198.51.100.9:51822 allowed-ips 10.10.0.0/16 persistent-keepalive 25", start)
        self.assertRegex(start, r"-A KIWI_FED -s 10\.10\.3\.0/24 -d [0-9.]+ -p tcp --dport 443 -j ACCEPT")   # a service
        self.assertRegex(start, r"-A KIWI_FED -s 10\.10\.3\.0/24 -d [0-9.]+ -p tcp --dport 22 -j ACCEPT")    # a port
        self.assertRegex(start, r"-A KIWI_FED -s 10\.10\.3\.0/24 -d [0-9.]+ -j ACCEPT")                      # a node
        self.assertIn("# share nowhere: no such name in this fleet, left out", start)
        self.assertIn("-A KIWI_FED -s 10.10.3.0/24 -d 10.8.0.6 -p tcp --dport 443 -j ACCEPT", start)
        self.assertIn("# share wiki.sh4: no such name in this fleet, left out", start)
        self.assertIn("# share wiki.shop: no such name in this fleet, left out", start)     # (a page is no machine)
        self.assertIn("-t nat -A POSTROUTING -s 10.10.0.0/16 -o wg0 -j SNAT --to-source 10.8.255.1", start)
        self.assertLess(start.index("-A KIWI_FED -s"), start.index("-A KIWI_FED -j DROP"))
        with open(os.path.join(out, "docker-compose.yml")) as f:
            compose = f.read()
        self.assertIn("server=/internal/10.10.0.1", compose)
        self.assertIn("server=/*.internal/10.10.0.1", compose)     # past Pi-hole's own local=/internal/
        self.assertIn("51822:51822/udp", compose)
        # what it opens to the partner, for the partner's picture; and whom to ask the same
        self.assertIn("txt-record=10-10-0-0-16._kiwi-share.%s,cloud.sh3,m1:22,min,nowhere" % m["domain"], compose)
        self.assertIn("txt-record=_kiwi-master.%s,gate.%s" % (m["domain"], m["domain"]), compose)
        with open(os.path.join(out, "kiwi", "federation-ask")) as f:
            self.assertEqual(f.read().split(), ["kiwi2", "internal", "10-8-0-0-16"])        # its own mesh, as the partner names it

    def test_a_partners_values_are_its_own_characters_and_quoted_in_the_script(self):
        """A partner's values come from its card, from someone else. The start script wrote its
        endpoint into a command line as it was (2 Dec 2026): each value is quoted there now, and a
        value with a character that is not its own is refused before anything is rendered."""
        def start(partner, name="kiwi2"):
            m = json.loads(json.dumps(MACHINES["gate"]))
            m["master"].setdefault("vpn-server", {})["federation"] = {name: partner}
            m["dns_records"] = RECORDS
            with open(os.path.join(self.render("gate-fed-" + str(abs(hash(json.dumps([name, partner])))), m), "km-vpn-server", "start.sh")) as f:
                return f.read()
        def refused(partner, name="kiwi2"):
            m = json.loads(json.dumps(MACHINES["gate"]))
            m["master"].setdefault("vpn-server", {})["federation"] = {name: partner}
            m["dns_records"] = RECORDS
            TestRender.stack_of(self, m)
        honest = start(self.PARTNER)
        self.assertIn("endpoint 198.51.100.9:51822 allowed-ips 10.10.0.0/16 persistent-keepalive 25", honest)   # as it was
        self.assertIn("# kiwi2: 10.10.0.0/16 at 198.51.100.9\n", honest)
        six = start(dict(self.PARTNER, endpoint="[2001:db8::7]:51822"))
        self.assertIn("endpoint '[2001:db8::7]:51822' allowed-ips", six)                    # brackets are the shell's too
        # an IPv6 address by itself, as a card may name it: its last group was taken for the port, and wg refused the line
        for given in ("2001:db8::7", "[2001:db8::7]"):
            self.assertIn("wg set wg-fed peer %s endpoint '[2001:db8::7]:51822' allowed-ips" % self.PARTNER["public_key"],
                          start(dict(self.PARTNER, endpoint=given)), given)
        self.assertIn(" endpoint 198.51.100.9:4500 allowed-ips", start(dict(self.PARTNER, endpoint="198.51.100.9:4500")))
        for given, wanted in (("vpn.example.org", "vpn.example.org:51822"), ("vpn.example.org:4500", "vpn.example.org:4500")):
            named = start(dict(self.PARTNER, endpoint=given))
            self.assertIn("wg set wg-fed peer %s allowed-ips 10.10.0.0/16 persistent-keepalive 25" % self.PARTNER["public_key"], named)
            self.assertIn("dial_link %s %s " % (self.PARTNER["public_key"], wanted), named)
        for field, value in (("endpoint", "198.51.100.9;touch /tmp/x"), ("endpoint", "198.51.100.9 x"), ("endpoint", "$(id)"),
                             ("endpoint", "198.51.100.9\n"), ("public_key", self.PARTNER["public_key"] + ";id"),
                             ("public_key", self.PARTNER["public_key"] + "\n"), ("mesh", "10.10.0.0/16;id"), ("mesh", "10.10.0.0/16\n"),
                             ("domain", "internal;x"), ("domain", "internal\n"), ("dns", "10.10.0.1;server=/#/203.0.113.9"),
                             ("dns", "10.10.0.1\n"), ("endpoint", 5)):
            with self.assertRaises(KiwiError, msg=(field, value)) as e:
                refused(dict(self.PARTNER, **{field: value}))
            # (a line break in what Pi-hole's lines take breaks that part's compose file first: refused there)
            self.assertRegex(str(e.exception), "holds a character that is not its own|rendered compose is not valid YAML", (field, value))
        for name in ("kiwi 2", "kiwi2\n", "$(id)", "a;b"):
            with self.assertRaises(KiwiError, msg=name) as e:
                refused(self.PARTNER, name)
            self.assertIn("holds a character that is not its own", str(e.exception))

    def test_a_module_that_is_off_keeps_its_settings(self):
        """A part with a setting of its own could not be switched off in a settings form: the list
        was saved without it, its settings stayed in the file, and that was an error ("module paste
        is not enabled here; add it to modules:"). They wait now. A key that is no module's stays one."""
        for name in ("m1", "gate"):                                                         # a node and a master
            m = json.loads(json.dumps(MACHINES[name]))
            role = m["role"]
            m[role] = dict(m[role], paste={"title": "Our pastes"})
            self.assertNotIn("paste", m[role].get("modules") or [])
            out = self.render(name + "-waiting", m)
            with open(os.path.join(out, "stack.sh")) as f:
                self.assertNotIn("paste", f.read())                                         # off, and nothing of it rendered
        m[role]["no-such-thing"] = {"x": 1}
        with self.assertRaises(KiwiError) as e:
            TestRender.stack_of(self, m)
        self.assertIn("unknown key(s): no-such-thing", str(e.exception))

    def test_a_partner_with_this_networks_mesh_and_domain_is_translated_at_the_link(self):
        """docs/design/federation.md in kiwi-server: seen here under another /16 and domain; the link's
        DNS translates its names, NETMAP its addresses, its answers go back over the link."""
        m = json.loads(json.dumps(MACHINES["gate"]))
        same = dict(self.PARTNER, mesh="10.8.0.0/16", domain=m["domain"], dns="10.8.0.1", **{"from": []},
                    seen_as={"mesh": "10.208.0.0/16", "domain": "kiwi2." + m["domain"], "dns": "10.208.0.1", "link": "10.8.255.254"})
        m["master"].setdefault("vpn-server", {})["federation"] = {"kiwi2": same}
        m["dns_records"] = RECORDS
        out = self.render("gate-same", m)
        path = os.path.join(out, "km-vpn-server", "start.sh")
        self.assertEqual(subprocess.run(["sh", "-n", path]).returncode, 0)
        with open(path) as f:
            start = as_commands(f.read())
        self.assertNotIn("ip route replace 10.8.0.0/16 dev wg-fed", start)          # never over this network's own mesh
        for hook in ("PREROUTING", "OUTPUT"):
            self.assertIn("iptables -t nat -A %s -d 10.208.0.0/16 -m mark --mark 301 -j NETMAP --to 10.8.0.0/16" % hook, start)
        self.assertIn("ip rule add pref 90 fwmark 301 table 301", start)
        self.assertIn("ip route replace 10.208.0.0/16 dev wg-fed", start)            # its own lookups find a way
        self.assertIn("-o wg-fed -m mark --mark 301 -s 10.8.0.1 -j SNAT --to-source 10.8.255.254", start)
        self.assertIn("-o wg0 -m connmark --mark 301 -j SNAT --to-source 10.8.255.1", start)
        self.assertNotIn("-s 10.8.0.0/16 -o wg0 -j SNAT", start)                      # that would catch its own clients
        self.assertIn("--dport 5353 -j DROP", start)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            compose = f.read()
        self.assertIn("km-fed-dns:", compose)
        self.assertIn("km-fed-dns:\n    image: docker.io/library/python:3.15-alpine\n    container_name: km-fed-dns\n    network_mode: service:km-vpn-server", compose)
        self.assertIn("server=/kiwi2.%s/127.0.0.1#5353" % m["domain"], compose)
        self.assertIn("server=/*.kiwi2.%s/127.0.0.1#5353" % m["domain"], compose)
        with open(os.path.join(out, "km-vpn-server", "fed-dns", "fed-dns.json")) as f:
            self.assertEqual(json.load(f), [{"name": "kiwi2", "alias": "kiwi2." + m["domain"], "real": m["domain"],
                                             "upstream": "10.208.0.1", "mesh": "10.8.0.0/16", "seen_as": "10.208.0.0/16"}])
        self.assertTrue(os.path.isfile(os.path.join(out, "km-vpn-server", "fed-dns", "fed-dns.py")))
        with open(os.path.join(out, "kiwi", "federation-ask")) as f:
            self.assertEqual(f.read().split()[:2], ["kiwi2", "kiwi2." + m["domain"]])     # asked under its alias
        # a partner of another mesh and domain: no translation, no proxy
        out = self.render("gate-other", dict(m, master=dict(m["master"], **{"vpn-server": dict(m["master"]["vpn-server"], federation={"kiwi2": self.PARTNER})})))
        with open(os.path.join(out, "docker-compose.yml")) as f:
            self.assertNotIn("fed-dns", f.read())

    def test_the_kernel_settings_of_a_link_are_the_containers(self):
        """/proc/sys is read-only in the container (Podman and Docker): start.sh wrote accept_local there in vain, and no name of
        a linked network with this network's own VPN subnet resolved (31 Dec 2026). Its master answers from our own address.
        Only the links that need them get them: another setting makes the container anew."""
        m = json.loads(json.dumps(MACHINES["gate"]))
        same = dict(self.PARTNER, mesh="10.8.0.0/16", domain=m["domain"], dns="10.8.0.1", **{"from": []},
                    seen_as={"mesh": "10.208.0.0/16", "domain": "kiwi2." + m["domain"], "dns": "10.208.0.1", "link": "10.8.255.254"})
        name = dict(self.PARTNER, domain=m["domain"], seen_as={"domain": "kiwi2." + m["domain"], "dns": "10.10.0.1"})
        own, loose, local = (["net.ipv4.ip_forward=1", "net.ipv4.conf.all.src_valid_mark=1"], ["net.ipv4.conf.all.rp_filter=2"],
                             ["net.ipv4.conf.default.accept_local=1"])
        two = dict(other_master_psk="C" * 42 + "A=", other_master={"name": "gate-b", "address": "10.8.0.2", "endpoint": "203.0.113.2:51823", "public_key": "B" * 42 + "A="})
        ranges = {"the same range": ["10.208.0.0/16"], "the same range, two masters": ["10.208.0.0/16"], "the exit": [self.PARTNER["mesh"]]}
        for what, settings, want in (
                ("no link", {}, []), ("another range", dict(federation={"kiwi2": self.PARTNER}), []),
                ("the domain alone", dict(federation={"kiwi2": name}), []), ("two masters", two, loose),
                ("the same range", dict(federation={"kiwi2": same}), loose + local),
                ("the same range, two masters", dict(two, federation={"kiwi2": same}), loose + local),
                ("the exit", dict(federation={"kiwi2": dict(self.PARTNER, exit=True)}), loose)):
            for runtime in ("podman", "docker"):
                with self.subTest(what, runtime=runtime):
                    machine = dict(m, master=dict(m["master"], runtime=runtime, **{"vpn-server": dict(m["master"].get("vpn-server") or {}, **settings)}))
                    out = self.render("gate-%s-%s" % (what.replace(" ", "-").replace(",", ""), runtime), machine)
                    server = yaml.safe_load(read(out, "docker-compose.yml"))["services"]["km-vpn-server"]
                    self.assertEqual([x for x in server["sysctls"] if "nonlocal" not in x], own + want)
                    start = read(out, "km-vpn-server/start.sh")
                    self.assertNotRegex(start, r"> */proc/sys/")
                    # a loose reverse-path check, and own addresses taken in: then nothing on the stack network may have one of the VPN,
                    # nor of a linked network
                    closed = {hook: re.findall(r"(?m)^iptables -A %s -i eth0 -s (\S+) -j DROP$" % hook, start) for hook in ("INPUT", "FORWARD")}
                    nets = ["10.8.0.0/16"] + ranges.get(what, []) if want else []
                    self.assertEqual({hook: list(dict.fromkeys(got)) for hook, got in closed.items()}, {"INPUT": nets, "FORWARD": nets})

    def test_a_linked_networks_range_never_shuts_this_masters_own_containers_out(self):
        """What a linked network has at home says nothing about the stack network here: its range can be the one the containers have,
        which can be why it is seen at another one."""
        m = json.loads(json.dumps(MACHINES["gate"]))
        m["master"]["docker_subnet"] = "10.88.3.0/24"
        far = dict(self.PARTNER, mesh="10.88.0.0/16", domain="south", dns="10.88.0.1", **{"from": []})
        seen = dict(far, seen_as={"mesh": "10.208.0.0/16", "dns": "10.208.0.1", "link": "10.8.255.254"})
        for what, partner, shut, free in (("translated", seen, ["10.8.0.5", "10.208.0.5"], ["10.88.3.5", "10.88.4.5"]),
                                          ("as it is", dict(far, exit=True), ["10.8.0.5", "10.88.0.1", "10.88.4.5", "10.88.255.254"], ["10.88.3.5"])):
            with self.subTest(what):
                machine = dict(m, master=dict(m["master"], **{"vpn-server": dict(m["master"].get("vpn-server") or {}, federation={"south": partner})}))
                start = read(self.render("gate-own-" + what.replace(" ", ""), machine), "km-vpn-server/start.sh")
                for hook in ("INPUT", "FORWARD"):
                    nets = [ipaddress.ip_network(x) for x in re.findall(r"(?m)^iptables -A %s -i eth0 -s (\S+) -j DROP$" % hook, start)]
                    self.assertEqual([x for x in shut + free if any(ipaddress.ip_address(x) in n for n in nets)], shut, hook)
                self.assertRegex(start, r"-s 10\.88\.3\.0/24 -o \S+ -j MASQUERADE")          # (they are the containers' range)

    def test_the_links_address_has_its_ranges_size_on_a_second_master(self):
        """One address, two interfaces (wg0 and the link): Pi-hole takes a range's size from the interface where it finds
        the asked address first. With /32 on the link a second master answered with both addresses of every name (kiwi2,
        23 Dec 2026). The first master, which answers in one range only, keeps /32."""
        m = json.loads(json.dumps(MACHINES["gate"]))
        m["master"].setdefault("vpn-server", {})["federation"] = {"kiwi2": dict(self.PARTNER, **{"from": []})}
        start = read(self.render("gate-link", m), "km-vpn-server/start.sh")
        self.assertRegex(start, r"(?m)^    ip addr add [0-9.]+/32 dev wg-fed \|\| return 1$")
        m["master"]["vpn-server"].update(server_ip="10.8.0.2", phones_subnet="10.11.0.0/16")
        out = self.render("gate-link-b", m)
        start = read(out, "km-vpn-server/start.sh")
        self.assertEqual(subprocess.run(["sh", "-n", os.path.join(out, "km-vpn-server", "start.sh")]).returncode, 0)
        self.assertRegex(start, r"(?m)^    ip addr add 10\.8\.0\.2/16 dev wg-fed noprefixroute \|\| return 1$")      # (the range itself: over wg0)
        self.assertNotIn("/32 dev wg-fed", start)

    def test_what_the_masters_of_linked_networks_tell_each_other(self):
        """fed-link: each linked network is told its own part over the link (kiwi-server's link_info), and nobody else asks."""
        m = json.loads(json.dumps(MACHINES["gate"]))
        same = dict(self.PARTNER, mesh="10.8.0.0/16", domain=m["domain"], dns="10.8.0.1", public_key="other", **{"from": []},
                    seen_as={"mesh": "10.208.0.0/16", "domain": "kiwi3." + m["domain"], "dns": "10.208.0.1", "link": "10.8.255.254"})
        m["master"].setdefault("vpn-server", {}).update(federation={"kiwi2": self.PARTNER, "kiwi3": same}, link_info={"kiwi2": {"ca": "PEM <2>"}})
        out = self.render("gate-link", m)
        with open(os.path.join(out, "km-vpn-server", "fed-link", "fed-link.json")) as f:
            self.assertEqual(json.load(f), [
                {"name": "kiwi2", "at": self.PARTNER["dns"], "mesh": self.PARTNER["mesh"], "tell": {"ca": "PEM <2>"}},
                {"name": "kiwi3", "at": "10.208.0.1", "mesh": "10.8.0.0/16", "tell": {}}])
        with open(os.path.join(out, "docker-compose.yml")) as f:
            self.assertIn("km-fed-link:\n    image: docker.io/library/python:3.15-alpine\n    container_name: km-fed-link\n    network_mode: service:km-vpn-server", f.read())
        with open(os.path.join(out, "km-vpn-server", "start.sh")) as f:
            start = as_commands(f.read())
        rules = [x for x in start.splitlines() if x.startswith("iptables -A INPUT") and ("51824" in x or x.endswith("-i wg-fed -j DROP"))]
        self.assertEqual(rules, ["iptables -A INPUT -i wg0 -p tcp --dport 51824 -j DROP", "iptables -A INPUT -i wg-fed -p tcp --dport 51824 -j ACCEPT",
                                 "iptables -A INPUT -i wg-fed -j DROP"])

    def test_who_asks_over_the_link_is_the_network_whose_key_has_the_address(self):
        """fed-link takes an address for the linked network WireGuard takes it from (start.sh's allowed-ips): also with one that is
        the exit, whose key has every other address, one seen under another mesh, one inside another's, one that cannot be asked."""
        import ipaddress
        m = json.loads(json.dumps(MACHINES["gate"]))
        fed = {"exit": dict(self.PARTNER, exit=True, **{"from": []}),
               "same": dict(self.PARTNER, mesh="10.8.0.0/16", dns="10.8.0.1", public_key="c2FtZS1wdWJsaWMta2V5LW5vdC1yZWFsLTAwMDAwMDA9", **{"from": []},
                            seen_as={"mesh": "10.208.0.0/16", "domain": "same." + m["domain"], "dns": "10.208.0.1", "link": "10.8.255.254"}),
               "bits": dict(self.PARTNER, mesh="10.20.0.1/16", dns="10.20.0.1", public_key="Yml0cy1wdWJsaWMta2V5LW5vdC1yZWFsLTAwMDAwMDA9", **{"from": []}),
               "inside": dict(self.PARTNER, mesh="10.20.128.0/17", dns="", public_key="aW5zaWRlLXB1YmxpYy1rZXktbm90LXJlYWwtMDAwMDA9", **{"from": []})}
        m["master"].setdefault("vpn-server", {})["federation"] = fed
        out = os.path.join(self.render("gate-asks", m), "km-vpn-server")
        with open(os.path.join(out, "start.sh")) as f:
            peers = re.findall(r"^    wg set wg-fed peer (\S+) .* allowed-ips (\S+)", f.read(), re.M)
        self.assertEqual(len(peers), len(fed))
        held = [(ipaddress.ip_network(net, strict=False), next(n for n, p in fed.items() if p["public_key"] == key.strip("'")))
                for key, nets in peers for net in nets.strip("'").split(",")]
        links = TestFedLink.module().Links(os.path.join(out, "fed-link", "fed-link.json"))
        for address, who in (("10.10.0.1", "exit"), ("10.8.255.254", "same"), ("10.8.0.77", "same"), ("10.208.0.77", None), ("10.20.0.1", "bits"),
                             ("10.20.200.1", "inside"), ("198.51.100.7", None)):
            key = max((net.prefixlen, i, n) for i, (net, n) in enumerate(held) if ipaddress.ip_address(address) in net)[2]
            self.assertIn(who, (key, None), address)         # (never another one's than the key's; the exit's other addresses are nobody's)
            self.assertEqual((links.of(address) or {}).get("name"), who, address)

    def test_a_shared_node_answers_the_name_a_partner_of_the_same_domain_gives_it(self):
        m = json.loads(json.dumps(SH3))
        m["node"]["reverse-proxy"] = dict(m["node"].get("reverse-proxy") or {}, federation={
            "names": {"cloud.sh3.home": {"allow": ["10.8.255.1"], "deny": []}}, "deny": [],
            "alias": {"domain": "home", "as": "kiwi.home"}})
        out = self.render("sh3-alias", m)
        with open(os.path.join(out, "kn-nginx", "nginx.conf")) as f:
            nginx = f.read()
        self.assertIn("server_name cloud.sh3.home cloud.sh3.kiwi.home;", nginx)
        # with a certificate the partner's CA signed: the alias in a server of its own, with that certificate
        m["node"]["reverse-proxy"]["alias_fullchain"] = TLS["tls_fullchain"]
        out = self.render("sh3-alias-cert", m)
        with open(os.path.join(out, "kn-nginx", "nginx.conf")) as f:
            nginx = f.read()
        self.assertIn("server_name cloud.sh3.home;", nginx)
        alias = nginx.split("server_name cloud.sh3.kiwi.home;", 1)[1].split("\n    }\n", 1)[0]
        self.assertIn("ssl_certificate     /etc/nginx/alias-fullchain.pem;", alias)
        self.assertIn("allow 10.8.255.1;", alias)                     # the partner's rules hold there too
        self.assertIn("location / {", alias)
        self.assertTrue(os.path.isfile(os.path.join(out, "kn-nginx", "alias-fullchain.pem")))
        with open(os.path.join(out, "docker-compose.yml")) as f:
            self.assertIn("alias-fullchain.pem:/etc/nginx/alias-fullchain.pem:ro", f.read())

    def start_of(self, name, **partner):
        m = json.loads(json.dumps(MACHINES["gate"]))
        m["master"].setdefault("vpn-server", {})["federation"] = {"kiwi2": dict(self.PARTNER, **partner)}
        m["dns_records"] = RECORDS
        out = self.render(name, m)
        path = os.path.join(out, "km-vpn-server", "start.sh")
        self.assertEqual(subprocess.run(["sh", "-n", path]).returncode, 0)
        return vpn_rules(out)

    def test_a_network_leaves_through_its_partner_over_the_link(self):
        """The exit rides the link that is there: no VPN client that logs in to the partner's
        VPN server, no second tunnel."""
        plain = self.start_of("gate-fed-plain")
        self.assertNotIn("table 202", plain)
        self.assertNotIn("0.0.0.0/0", plain)
        start = self.start_of("gate-fed-exit", exit=True)
        self.assertIn("allowed-ips 10.10.0.0/16,0.0.0.0/0 persistent-keepalive 25", start)
        self.assertIn("ip rule add pref 111 iif wg0 table 202", start)        # what the clients send
        self.assertIn("ip route replace default dev wg-fed table 202", start) # the internet: over the link
        for mesh in ("10.8.0.0/16", "10.10.0.0/16"):                          # the meshes: as before
            self.assertIn("ip route replace throw %s table 202" % mesh, start)
        # the partner sees this master, not its clients; what goes to the partner's mesh keeps its address
        self.assertLess(start.index("-A KIWI_FED_SNAT -d 10.10.0.0/16 -j RETURN"),
                        start.index("-A KIWI_FED_SNAT -j SNAT --to-source 10.8.0.1"))
        self.assertIn("-t nat -A POSTROUTING -o wg-fed -j KIWI_FED_SNAT", start)
        # the kill switch: with the link down, not out by this master's own connection
        self.assertRegex(start, r"iptables -A FORWARD -i wg0 -o eth0 ! -d [0-9./]+ -j DROP")

    def test_only_some_groups_leave_through_the_partner(self):
        """exit: [groups]: those groups' clients leave over the link, with their own kill switch;
        the others leave by this master's own way. A group the VPN does not have is refused."""
        start = self.start_of("gate-fed-groups", exit=["family", "devices"])
        self.assertIn("allowed-ips 10.10.0.0/16,0.0.0.0/0 persistent-keepalive 25", start)
        self.assertNotIn("111 iif wg0 table 202", start)
        self.assertIn("ip rule add pref 111 iif wg0 from 10.8.5.0/24 table 202", start)
        self.assertIn("ip rule add pref 111 iif wg0 from 10.8.3.0/24 table 202", start)
        self.assertNotIn("from 10.8.1.0/24 table 202", start)
        self.assertRegex(start, r"iptables -A FORWARD -i wg0 -s 10.8.5.0/24 -o eth0 ! -d [0-9./]+ -j DROP")
        self.assertNotRegex(start, r"iptables -A FORWARD -i wg0 -o eth0 ")
        m = json.loads(json.dumps(MACHINES["gate"]))
        m["master"].setdefault("vpn-server", {})["federation"] = {"kiwi2": dict(self.PARTNER, exit=["family", "nobody"])}
        m["dns_records"] = RECORDS
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertNotEqual(cli.main(["render", self.write("gate-fed-bad", m), "-o", os.path.join(self.tmp, "bad")]), 0)
        self.assertIn("exit names groups this VPN does not have: nobody", err.getvalue())

    def test_a_partner_may_leave_through_this_master_and_only_to_the_internet(self):
        plain = self.start_of("gate-fed-plain2")
        self.assertNotIn("KIWI_FED_OUT", plain)
        start = self.start_of("gate-fed-out", internet=True)
        for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"):
            self.assertIn("-A KIWI_FED_OUT -d %s -j RETURN" % net, start)     # never a private network, this mesh included
        self.assertLess(start.index("-A KIWI_FED_OUT -d 10.0.0.0/8 -j RETURN"), start.index("-A KIWI_FED_OUT -j ACCEPT"))
        self.assertIn("-A KIWI_FED -s 10.10.0.1 -j KIWI_FED_OUT", start)      # the partner's master, as it arrives
        self.assertLess(start.index("-j KIWI_FED_OUT"), start.index("-A KIWI_FED -j DROP"))
        self.assertIn("-t nat -A POSTROUTING -s 10.10.0.0/16 -o eth0 -j MASQUERADE", start)
        self.assertNotIn("table 202", start)                                  # letting out is not leaving

    def test_a_masters_containers_reach_its_own_names_where_the_proxy_is(self):
        m = json.loads(json.dumps(MACHINES["gate"]))
        m["dns_records"] = RECORDS
        out = self.render("gate-names", m)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            compose = yaml.safe_load(f)
        server = compose["services"]["km-vpn-server"]
        ip = server["networks"]["knet-master"]["ipv4_address"]
        self.assertIn("pihole.gate.home:%s" % ip, server["extra_hosts"])     # nginx lives in this namespace

    def test_a_moving_address_on_the_hosts_network(self):
        """vip (basics-twice.md): keepalived on the host's network, configured from its environment."""
        name = "m1"
        m = json.loads(json.dumps(MACHINES[name]))
        m["node"]["modules"] = ["vpn-client", "dns", "dhcp-relay", "reverse-proxy", "downloader", "gateway", "portainer",
                                "sftp", "vip"]      # its preset's, and the moving address
        m["node"]["vip"] = {"address": "192.168.2.70/16", "peers": ["192.168.2.30"], "priority": 150, "password": "pairpass"}
        out = self.render(name + "-vip", m)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            svc = [v for k, v in yaml.safe_load(f)["services"].items() if k.endswith("-vip")][0]
        self.assertEqual(svc["network_mode"], "host")
        self.assertIn("NET_ADMIN", svc["cap_add"])
        env = svc["environment"]
        self.assertEqual((env["VIP_ADDRESS"], env["VIP_PEERS"], env["VIP_PRIORITY"], env["VIP_ROUTER_ID"], env["VIP_CHECK_DNS"]),
                         ("192.168.2.70/16", "192.168.2.30", "150", "70", "1"))
        self.assertEqual(env["VIP_CHECK_PING"], "")
        self.assertEqual(svc["image"], "ghcr.io/derlocke-ng/keepalived:2.3-kiwi6")

    def test_the_moving_address_checks_each_master(self):
        """vip.check_ping is a list: kiwi-server fills in each master in use, the first one first (two masters, the
        mesh app); one answering is enough (the image's check-ping.sh). One address, as fleets set it, stays one."""
        m = json.loads(json.dumps(MACHINES["m1"]))
        m["node"]["modules"] = ["vpn-client", "dns", "gateway", "vip"]
        m["node"]["vip"] = {"address": "192.168.2.70/16", "peers": ["192.168.2.30"], "priority": 150, "password": "pairpass"}

        def check_ping(name):
            with open(os.path.join(self.render(name, m), "docker-compose.yml")) as f:
                return yaml.safe_load(f)["services"]["kn-vip"]["environment"]["VIP_CHECK_PING"]
        m["node"]["vip"]["check_ping"] = "10.8.0.1"
        self.assertEqual(check_ping("vip-one"), "10.8.0.1")
        m["node"]["vip"]["check_ping"] = ["10.8.0.1", "10.9.0.1"]
        self.assertEqual(check_ping("vip-two"), "10.8.0.1 10.9.0.1")
        # a kiwi-server that fills in one address after the settings are read (as before the list) gives a string
        from kiwimodules import machine as machinemod, profiles as profmod
        del m["node"]["vip"]["check_ping"]
        mm = machinemod.load(self.write("vip-filled", m))
        profile, ms = profmod.discover()[mm.role], modules.discover()
        resolver.resolve_settings(profile, mm, ms)
        self.assertEqual(mm.module_settings["vip"]["check_ping"], [])
        mm.module_settings["vip"]["check_ping"] = "10.8.0.1"
        spec = resolver.stack_spec(mm, profile, mm.dns_records, master_ip=mm.master_ip, ca_cert=mm.ca_cert)
        bundle = modules.Renderer(ms).render(spec)
        self.assertEqual(bundle.compose["services"]["kn-vip"]["environment"]["VIP_CHECK_PING"], "10.8.0.1")

    def test_the_route_check_passes_when_one_master_answers(self):
        """images/keepalived/check-ping.sh, with a stand-in ping: one address a ping, in order; one answering is
        enough. start.sh runs it for the route check, and the image has it."""
        here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "images", "keepalived")
        t = os.path.join(self.tmp, "check-ping")
        os.makedirs(t)
        with open(os.path.join(t, "ping"), "w") as f:
            f.write('#!/bin/sh\necho "$*" >> "$T/log"\nfor a; do :; done\ngrep -qx "$a" "$T/up"\n')
        os.chmod(os.path.join(t, "ping"), 0o755)

        def check(up, *addresses):
            with open(os.path.join(t, "up"), "w") as f:
                f.write("".join(a + "\n" for a in up))
            if os.path.exists(os.path.join(t, "log")):
                os.remove(os.path.join(t, "log"))
            r = subprocess.run(["sh", os.path.join(here, "check-ping.sh")] + list(addresses), capture_output=True,
                               text=True, timeout=30, env=dict(os.environ, PATH=t + ":" + os.environ["PATH"], T=t))
            return r.returncode, read(t, "log") if os.path.exists(os.path.join(t, "log")) else ""
        self.assertEqual(check(["10.9.0.1"], "10.8.0.1", "10.9.0.1"),
                         (0, "-c 1 -W 2 10.8.0.1\n-c 1 -W 2 10.9.0.1\n"))           # the first is gone, the second answers
        self.assertEqual(check(["10.8.0.1", "10.9.0.1"], "10.8.0.1", "10.9.0.1"), (0, "-c 1 -W 2 10.8.0.1\n"))
        self.assertEqual(check([], "10.8.0.1", "10.9.0.1")[0], 1)                        # neither answers
        self.assertEqual(check(["10.8.0.1"], "10.8.0.1"), (0, "-c 1 -W 2 10.8.0.1\n"))   # one address, as before
        self.assertEqual(check([])[0], 1)
        start, image = read(here, "start.sh"), read(here, "Containerfile")
        self.assertIn('script \\"/bin/sh /check-ping.sh$pings\\"', start)
        self.assertIn("COPY start.sh check-ping.sh /", image)

    def test_dhcp_follows_the_moving_address(self):
        """dhcp-relay with `follow` (filled in by kiwi-server beside vip): only the holder of the moving
        address relays, so one Pi-hole at a time hands out leases (tests/drills/dhcp-pair.sh in
        kiwi-server: halves on both gave devices new addresses). Without it, it relays as before."""
        name = "m1"
        m = json.loads(json.dumps(MACHINES[name]))
        m["node"]["modules"] = ["vpn-client", "dns", "dhcp-relay", "reverse-proxy", "downloader", "gateway", "portainer",
                                "sftp", "vip"]
        m["node"]["vip"] = {"address": "192.168.2.70/16", "peers": ["192.168.2.30"], "priority": 150, "password": "pairpass"}
        m["node"]["dhcp-relay"] = {"follow": "192.168.2.70"}
        out = self.render(name + "-follow", m)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            svc = [v for k, v in yaml.safe_load(f)["services"].items() if k.endswith("-dhcphelper")][0]
        self.assertEqual((svc["entrypoint"], svc["command"]), (["/bin/sh"], ["/kiwi/follow.sh"]))
        script = [os.path.join(r, f) for r, _d, fs in os.walk(out) for f in fs if f == "follow.sh"]
        self.assertEqual(len(script), 1)
        with open(script[0]) as f:
            text = f.read()
        self.assertIn('VIP="192.168.2.70"', text)
        self.assertIn("dhcp-helper -n -s", text)
        del m["node"]["dhcp-relay"]
        out = self.render(name + "-always", m)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            svc = [v for k, v in yaml.safe_load(f)["services"].items() if k.endswith("-dhcphelper")][0]
        self.assertNotIn("entrypoint", svc)
        self.assertFalse([f for _r, _d, fs in os.walk(out) for f in fs if f == "follow.sh"])

    def test_the_vpn_client_connects_anew_every_day(self):
        """vpn-client reconnect: a daily timer runs kiwi-stack vpn-restart; with server cities a
        provider gives another random server each time (v1's master: docker restart at 07:00)."""
        m = json.loads(json.dumps(MACHINES["gate"]))
        m["master"]["vpn-client"] = dict(m["master"].get("vpn-client") or {}, reconnect="07:00")
        out = self.render("gate-reconnect", m)
        units = [os.path.join(r, f) for r, _d, fs in os.walk(out) for f in fs if "vpn-reconnect" in f]
        timer = [u for u in units if u.endswith(".timer")]
        self.assertEqual(len(timer), 1, units)
        with open(timer[0]) as f:
            self.assertIn("OnCalendar=*-*-* 07:00:00", f.read())
        with open([u for u in units if u.endswith(".service")][0]) as f:
            self.assertIn("ExecStart=/usr/local/bin/kiwi-stack vpn-restart", f.read())
        m["master"]["vpn-client"]["reconnect"] = "7 Uhr"
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertNotEqual(cli.main(["render", self.write("gate-reconnect-bad", m), "-o", os.path.join(self.tmp, "rb")]), 0)
        self.assertIn("vpn-client.reconnect is a time of day like 07:00", err.getvalue())
        del m["master"]["vpn-client"]["reconnect"]
        out = self.render("gate-reconnect-none", m)
        self.assertFalse([f for _r, _d, fs in os.walk(out) for f in fs if "vpn-reconnect" in f])

    def test_ai_listen_is_no_address_for_published_ports(self):
        renderer = modules.Renderer()
        spec = modules.StackSpec("node", "min.home", ["ai"])
        base, bundle = renderer.base_context(spec, spec.modules), modules.Bundle()
        # Neither engine publishes a port today. If one does, its address must never be a list of networks.
        with mock.patch.object(renderer.ms.get("ai"), "template", return_value='services: {kn-ai: {ports: ["8000:8000"]}}'):
            renderer.render_compose(spec, spec.modules, base, bundle)
        self.assertEqual(bundle.compose["services"]["kn-ai"]["ports"], ["8000:8000"])

    def test_a_local_ai_on_the_lan_and_the_vpn_only(self):
        """ai (Unsloth Studio): the GPU into the container, the page and the API only for the
        addresses kiwi-server fills in, ipc and ulimits as Unsloth asks, for docker and podman."""
        m = json.loads(json.dumps(MACHINES["m1"]))
        m["node"]["modules"] = ["vpn-client", "dns", "dhcp-relay", "reverse-proxy", "downloader", "gateway", "portainer",
                                "sftp", "ai"]
        m["node"]["ai"] = {"gpu": "amd", "allow": ["192.168.2.0/24", "10.9.0.0/16"]}
        out = self.render("m1-ai", m)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            svc = yaml.safe_load(f)["services"]["kn-ai"]
        self.assertEqual(svc["image"], "docker.io/unsloth/unsloth-rocm:studio@sha256:05492821adf8cd447a07eafb5066d631aa9833812d4f6e93aa398c4b837349d0")
        self.assertEqual(svc["devices"], ["/dev/kfd", "/dev/dri"])
        self.assertEqual((svc["ipc"], svc["ulimits"]), ("host", {"memlock": -1, "stack": 67108864}))
        self.assertIn("UNSLOTH_STUDIO_PORT=8000", svc["environment"])
        self.assertFalse([e for e in svc["environment"] if e.startswith("UNSLOTH_SAMPLING_")])   # nothing fixed unless asked
        cmd = svc["command"][-1]
        self.assertIn("--no-cloudflare --disable-tools", cmd)            # no tunnel, no tools; no JupyterLab
        self.assertIn("unsloth-studio-run --stored", cmd)                # the initial password only once
        meta = yaml.safe_load(open(os.path.join(ROOT, "modules", "ai", "module.yaml")))
        self.assertEqual(meta["module"]["title"], "Local AI")            # two engines: the title names neither
        self.assertEqual([(x.get("user", ""), x["password"], x["when"]) for x in meta["logins"]],
                         [("unsloth", "studio_password", "studio"), ("", "api_key", "lean")])
        nginx = "".join(open(os.path.join(r, f)).read() for r, _d, fs in os.walk(out) for f in fs if f == "nginx.conf")
        self.assertIn("allow 192.168.2.0/24; allow 10.9.0.0/16; deny all;", nginx)
        m["node"]["runtime"] = "podman"
        out = self.render("m1-ai-podman", m)
        quad = [os.path.join(r, f) for r, _d, fs in os.walk(out) for f in fs if f == "kn-ai.container"]
        self.assertTrue(quad, out)
        with open(quad[0]) as f:
            text = f.read()
        for want in ("AddDevice=/dev/kfd", "PodmanArgs=--ipc=host", "Ulimit=memlock=-1:-1", "Ulimit=stack=67108864:67108864",
                     "--disable-tools"):
            self.assertIn(want, text)
        self.assertNotIn("UNSLOTH_SAMPLING_TOP_K", text)
        m["node"]["ai"] = {"gpu": "amd", "allow": ["192.168.2.0/24"], "top_k": 20}       # Top-K fixed for every request
        out = self.render("m1-ai-topk", m)
        quad = [os.path.join(r, f) for r, _d, fs in os.walk(out) for f in fs if f == "kn-ai.container"]
        with open(quad[0]) as f:
            self.assertIn("UNSLOTH_SAMPLING_TOP_K=20", f.read())
        m["node"]["ai"] = {"gpu": "amd", "allow": ["192.168.2.0/24"], "top_k": 500}
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertNotEqual(cli.main(["render", self.write("m1-ai-topk-bad", m), "-o", os.path.join(self.tmp, "topk-bad")]), 0)
        self.assertIn("ai.top_k: 0 (not fixed) to 100", err.getvalue())
        m["node"]["ai"] = {"gpu": "amd", "allow": []}
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertNotEqual(cli.main(["render", self.write("m1-ai-closed", m), "-o", os.path.join(self.tmp, "closed")]), 0)
        self.assertIn("ai.allow: nobody may reach it", err.getvalue())

    def test_a_lean_local_ai_is_llama_cpp_alone(self):
        """ai with engine: llama: llama.cpp's server in place of Studio, for a small graphics chip
        (Vulkan, /dev/dri) or the processor alone; its models in a file, one in memory at a time,
        asleep when idle; a key from the seed; no Studio volume, nothing of Studio's to back up."""
        m = json.loads(json.dumps(MACHINES["m1"]))
        m["node"]["modules"] = ["vpn-client", "dns", "dhcp-relay", "reverse-proxy", "downloader", "gateway", "portainer",
                                "sftp", "backup", "ai"]
        m["node"]["ai"] = {"engine": "llama", "gpu": "vulkan", "allow": ["192.168.2.0/24"],
                           "models": ["ggml-org/gemma-3-4b-it-GGUF:Q4_K_M", "unsloth/Qwen3-8B-GGUF",
                                      "unsloth/Qwen3-8B-GGUF:UD-Q4_K_XL", "ggml-org/Qwen3-0.6B-GGUF:q8_0"]}
        m["node"]["backup"] = {"server": "https://backup.lychee.home"}
        out = self.render("m1-lean", m)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            compose = yaml.safe_load(f)
        svc = compose["services"]["kn-ai"]
        self.assertEqual(svc["image"], "ghcr.io/ggml-org/llama.cpp:server-vulkan-b13235")
        self.assertEqual(svc["devices"], ["/dev/dri"])
        self.assertEqual(svc["command"], ["--host", "0.0.0.0", "--port", "8000", "--models-preset", "/etc/llama/models.ini",
                                          "--models-max", "1", "--sleep-idle-seconds", "600"])
        for off in ("--tools", "--agent", "--connect", "--ui-mcp-proxy", "--allow-unauthenticated-tools"):
            self.assertNotIn(off, svc["command"])
        env = dict(e.split("=", 1) for e in svc["environment"])
        self.assertEqual(env["LLAMA_CACHE"], "/models/hub")                 # where Studio keeps its models too
        self.assertRegex(env["LLAMA_API_KEY"], r"^[A-Za-z0-9]{16,}$")       # from the seed
        self.assertNotIn("ipc", svc)
        self.assertNotIn("unsloth_studio", compose.get("volumes") or {})
        self.assertIn("/kn-ai/models.ini:/etc/llama/models.ini:ro,z", " ".join(svc["volumes"]))
        ini = [read(r, f) for r, _d, fs in os.walk(out) for f in fs if f == "models.ini"]
        self.assertEqual(len(ini), 1, out)
        self.assertIn("[*]\nctx-size = 8192\n", ini[0])
        self.assertIn("[ggml-org/gemma-3-4b-it-GGUF:Q4_K_M]\nhf-repo = ggml-org/gemma-3-4b-it-GGUF:Q4_K_M\nload-on-startup = true\n",
                      ini[0])
        self.assertIn("[unsloth/Qwen3-8B-GGUF]\nhf-repo = unsloth/Qwen3-8B-GGUF\n", ini[0])
        self.assertEqual(ini[0].count("load-on-startup"), 1)                # the first one only
        # llama.cpp lists UD-Q4_K_XL as Q4_K_XL and q8_0 as Q8_0: the fleet's name is an alias, so
        # that a request with it finds the model (lemonaide, 28 Nov 2026: "model not found")
        self.assertIn("[unsloth/Qwen3-8B-GGUF:UD-Q4_K_XL]\nhf-repo = unsloth/Qwen3-8B-GGUF:UD-Q4_K_XL\n"
                      "; llama.cpp lists it as unsloth/Qwen3-8B-GGUF:Q4_K_XL; asked for by this name too\n"
                      "alias = unsloth/Qwen3-8B-GGUF:UD-Q4_K_XL\n", ini[0])
        self.assertIn("alias = ggml-org/Qwen3-0.6B-GGUF:q8_0\n", ini[0])
        self.assertEqual(ini[0].count("alias ="), 2)                        # not for a name it lists as it is
        self.assertNotIn("threads", ini[0])
        # with a card: llama.cpp's own margin (1024 MiB) unless the fleet names another, and a log that
        # says where each model went (beside a card another program holds, it went to the processor
        # without a word: lemonaide, 28 Nov 2026)
        self.assertIn("fit-target = 1024\n", ini[0])
        self.assertIn("log-verbosity = 4\n", ini[0])
        m2 = json.loads(json.dumps(m))
        m2["node"]["ai"]["card_free_mb"] = 256
        ini2 = [read(r, f) for r, _d, fs in os.walk(self.render("m1-lean-256", m2)) for f in fs if f == "models.ini"][0]
        self.assertIn("fit-target = 256\n", ini2)
        everything = "".join(open(os.path.join(r, f), errors="replace").read() for r, _d, fs in os.walk(out) for f in fs)
        self.assertNotIn("unsloth_studio", everything)                      # no volume, no backup of one
        self.assertIn("allow 192.168.2.0/24; deny all;", everything)
        # the processor alone, always loaded, with fewer threads; NVIDIA takes the CUDA image
        m["node"]["ai"].update(gpu="none", idle_minutes=0, threads=4, context=0)
        m["node"]["runtime"] = "podman"
        out = self.render("m1-lean-cpu", m)
        quad = [os.path.join(r, f) for r, _d, fs in os.walk(out) for f in fs if f == "kn-ai.container"]
        text = read(os.path.dirname(quad[0]), "kn-ai.container")
        self.assertIn("Image=ghcr.io/ggml-org/llama.cpp:server-b13235\n", text)
        self.assertNotIn("AddDevice", text)
        self.assertNotIn("sleep-idle", text)
        ini = [read(r, f) for r, _d, fs in os.walk(out) for f in fs if f == "models.ini"][0]
        self.assertIn("threads = 4", ini)
        self.assertNotIn("ctx-size", ini)
        self.assertNotIn("fit-target", ini)                                 # no card: nothing to leave free
        self.assertNotIn("log-verbosity", ini)
        self.assertFalse([f for _r, _d, fs in os.walk(out) for f in fs if f == "unsloth_studio.volume"])
        m["node"]["ai"].update(gpu="nvidia")
        out = self.render("m1-lean-nvidia", m)
        text = "".join(read(r, f) for r, _d, fs in os.walk(out) for f in fs if f == "kn-ai.container")
        self.assertIn("Image=ghcr.io/ggml-org/llama.cpp:server-cuda-b13235\n", text)
        self.assertIn("nvidia.com/gpu=all", text)
        # what is refused: Studio without a graphics card, no model, a name that is not one
        for ai, want in (({"engine": "studio", "gpu": "vulkan"}, "Unsloth Studio needs a graphics card"),
                         ({"engine": "llama", "gpu": "none", "models": []}, "llama.cpp needs at least one model"),
                         ({"engine": "llama", "gpu": "none", "models": ["gemma]\nagent = true"]}, "named as on Hugging Face"),
                         ({"engine": "llama", "gpu": "none", "models": ["../x/y"]}, "named as on Hugging Face"),
                         ({"engine": "llama", "gpu": "vulkan", "card_free_mb": -1}, "ai.card_free_mb: 0 to 65536"),
                         ({"engine": "ollama", "gpu": "none"}, "ai.engine must be one of studio, llama")):
            m["node"]["ai"] = dict(ai, allow=["192.168.2.0/24"])
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertNotEqual(cli.main(["render", self.write("m1-lean-bad", m), "-o", os.path.join(self.tmp, "bad")]), 0)
            self.assertIn(want, err.getvalue())

    def test_fail2ban_watches_the_ssh_port_and_limits_new_connections(self):
        m = json.loads(json.dumps(MACHINES["gate"]))
        m["master"]["modules"] = ["vpn-client", "vpn-server", "dns", "tor", "reverse-proxy", "fail2ban"]
        m["admin"] = dict(m["admin"], ssh_port=2222)          # fail2ban follows it
        m["master"]["fail2ban"] = {"ignore": ["198.51.100.7"]}
        out = self.render("gate-f2b", m)
        with open(os.path.join(out, "km-fail2ban", "config", "fail2ban", "jail.d", "kiwi.local")) as f:
            jail = f.read()
        self.assertIn("port     = 2222", jail)
        self.assertIn("198.51.100.7", jail)
        self.assertIn("10.8.0.0/16", jail)          # the mesh is never banned
        with open(os.path.join(out, "km-fail2ban", "init", "50-kiwi-ratelimit")) as f:
            self.assertIn("--dport 2222", f.read())
        with open(os.path.join(out, "docker-compose.yml")) as f:
            svc = yaml.safe_load(f)["services"]["km-fail2ban"]
        self.assertEqual(svc["network_mode"], "host")
        self.assertIn("/var/log/kiwi:/var/log/kiwi:ro,z", svc["volumes"])
        self.assertTrue(os.path.isfile(os.path.join(out, "host-units", "kn-sshd-log.service")))
        # A start of that unit keeps the log fail2ban reads. It emptied the file each time: every restart of the unit
        # (kiwi-stack restarted it at every update, 22 Dec 2026) took the failed logins of the last hours from
        # fail2ban's sight. Emptied only once it is big; what the unit's own lines do, run here on a file of the test's
        with open(os.path.join(out, "host-units", "kn-sshd-log.service")) as f:
            pre = [line.split("=", 1)[1] for line in f.read().splitlines() if line.startswith("ExecStartPre=/bin/sh -c ")]
        self.assertTrue(pre)
        log = os.path.join(self.tmp, "sshd.log")

        def start():            # (as systemd runs them: $$ is a dollar, %% a percent sign)
            for line in pre:
                script = line[len("/bin/sh -c "):].strip()[1:-1].replace("$$", "$").replace("%%", "%").replace("/var/log/kiwi/sshd.log", log)
                subprocess.run(["sh", "-c", script], check=True)
        start()
        self.assertEqual(os.path.getsize(log), 0)                           # none yet: made, for the first line
        with open(log, "w") as f:
            f.write("%s gate sshd[1]: Failed password for root from 203.0.113.9 port 4 ssh2\n"
                    % time.strftime("%Y-%m-%dT%H:%M:%S+0000", time.gmtime(time.time() - 3600)))
        start()
        self.assertIn("203.0.113.9", open(log).read())                      # a start keeps what fail2ban reads
        with open(log, "w") as f:
            f.write("x" * (6 * 1024 * 1024))
        ino = os.stat(log).st_ino
        start()
        self.assertEqual((os.path.getsize(log), os.stat(log).st_ino), (0, ino))    # grown big: emptied, in place
        # and it names people and addresses: emptied once its first entry is older than logs_days, a day where that is not set
        for days in (0, 7):
            if days:
                m["master"]["fail2ban"] = dict(m["master"].get("fail2ban") or {}, logs_days=days)
                out = self.render("gate-f2b-%d" % days, m)
                with open(os.path.join(out, "host-units", "kn-sshd-log.service")) as f:
                    pre = [line.split("=", 1)[1] for line in f.read().splitlines() if line.startswith("ExecStartPre=/bin/sh -c ")]
            for hours, stays in ((-1, True), (1, False)):
                at = time.strftime("%Y-%m-%dT%H:%M:%S+0000", time.gmtime(time.time() - (days or 1) * 86400 - hours * 3600))
                with open(log, "w") as f:           # (an older journalctl begins with a line of its own)
                    f.write("-- Journal begins at Mon 2025-01-06 --\n%s gate sshd[1]: Accepted publickey for anna from 203.0.113.9 port 4 ssh2\n" % at)
                start()
                self.assertEqual("203.0.113.9" in open(log).read(), stays, (days, at))

    def test_fail2ban_watches_a_public_masters_sites_in_forward(self):
        m = TestRender.public_hub(self)
        m["master"] = dict(m["master"], modules=list(m["master"].get("modules") or
                           ["vpn-client", "vpn-server", "dns", "tor", "reverse-proxy", "nostr-relay", "hub"]) + ["fail2ban"])
        out = self.render("hub-f2b", m)
        with open(os.path.join(out, "km-fail2ban", "config", "fail2ban", "jail.d", "kiwi.local")) as f:
            jail = f.read()
        self.assertIn("[kiwi-nginx-probe]", jail)
        self.assertIn("chain    = FORWARD", jail)
        self.assertTrue(os.path.isfile(os.path.join(out, "km-fail2ban", "config", "fail2ban", "filter.d", "kiwi-nginx-probe.conf")))
        with open(os.path.join(out, "docker-compose.yml")) as f:
            svcs = yaml.safe_load(f)["services"]
        self.assertIn("/home/user/docker/km-nginx/log:/var/log/nginx:ro,z", svcs["km-fail2ban"]["volumes"])
        self.assertIn("/home/user/docker/km-nginx/log:/var/log/nginx:z", svcs["km-nginx"]["volumes"])
        self.assertTrue(os.path.isfile(os.path.join(out, "host-units", "km-nginx-logs.timer")))

    def test_the_logs_with_addresses_are_kept_as_many_days_as_set(self):
        """kiwi-server's privacy.logs_days and privacy.dns_days arrive as reverse-proxy.logs_days,
        fail2ban.logs_days and dns.query_days. Unset (0), every log is kept as it was, and copies a
        setting before left are deleted; set, Pi-hole's query log and device table, nginx's log files
        and fail2ban's memory of banned addresses are kept that long."""
        m = TestRender.public_hub(self)
        m["master"] = dict(m["master"], modules=list(m["master"].get("modules") or
                           ["vpn-client", "vpn-server", "dns", "tor", "reverse-proxy", "nostr-relay", "hub"]) + ["fail2ban"])
        f2b = os.path.join("km-fail2ban", "config", "fail2ban", "fail2ban.d", "kiwi.local")
        kept = os.path.join("km-fail2ban", "init", "52-kiwi-kept")

        def env(out):
            with open(os.path.join(out, "docker-compose.yml")) as f:
                return yaml.safe_load(f)["services"]["km-pihole"]["environment"]
        out = self.render("hub-keep-as-ever", m)
        self.assertFalse([e for e in env(out) if "maxDBdays" in e or "queryLogging" in e])
        self.assertFalse(os.path.exists(os.path.join(out, "kiwi", "nginx-logs.sh")))
        self.assertIn("cp -p \"$f\" \"$f.1\"", read(out, "host-units/km-nginx-logs.service"))
        self.assertFalse(os.path.exists(os.path.join(out, f2b)) or os.path.exists(os.path.join(out, kept)))
        self.assertFalse([e for e in env(out) if "network_expire" in e or "quiet-dhcp" in e])
        # what a setting before left is deleted: nginx's copies older than yesterday's, fail2ban's beyond seven
        unit = read(out, "host-units/km-nginx-logs.service")
        find = shlex.split(next(x for x in unit.splitlines() if x.startswith("ExecStartPre=-")).split("=-", 1)[1])
        logs = os.path.join(self.tmp, "nginx-left")
        os.makedirs(logs)
        for name in ["access.log", "error.log", "access.log.1", "error.log.1"] + ["access.log.%d" % i for i in (2, 6, 12)] + ["error.log.3"]:
            with open(os.path.join(logs, name), "w") as f:
                f.write("x\n")
        subprocess.run([logs if x == "/home/user/docker/km-nginx/log" else x for x in find], check=True)
        self.assertEqual(sorted(os.listdir(logs)), ["access.log", "access.log.1", "error.log", "error.log.1"])
        init = read(out, "km-fail2ban/init/51-kiwi-files")
        left = os.path.join(self.tmp, "f2b-left")
        os.makedirs(left)
        for i in range(1, 13):
            with open(os.path.join(left, "fail2ban.log.%d%s" % (i, ".gz" if i > 1 else "")), "w") as f:
                f.write("x\n")
        rm = next(x for x in init.splitlines() if x.startswith("rm -f /config/log/fail2ban/fail2ban.log."))
        subprocess.run(["bash", "-c", rm.replace("/config/log/fail2ban", left)], check=True)
        self.assertEqual(sorted(os.listdir(left), key=lambda n: int(n.split(".")[2])),
                         ["fail2ban.log.1"] + ["fail2ban.log.%d.gz" % i for i in range(2, 8)])

        m["master"]["dns"] = dict(m["master"].get("dns") or {}, query_days=3)
        m["master"]["reverse-proxy"] = dict(m["master"]["reverse-proxy"], logs_days=7)
        m["master"]["fail2ban"] = {"logs_days": 7}
        out = self.render("hub-keep-7", m)
        self.assertIn("FTLCONF_database_maxDBdays=3", env(out))
        self.assertIn("FTLCONF_database_network_expire=3", env(out))  # the device table: addresses, MACs, names
        self.assertIn("FTLCONF_dns_queryLogging=false", env(out))     # its text log would keep six days
        self.assertNotIn("quiet-dhcp", " ".join(env(out)))            # no DHCP here
        self.assertNotIn("fail2ban.log.", read(out, "km-fail2ban/init/51-kiwi-files"))    # 52-kiwi-kept's to keep
        self.assertIn("ExecStart=/bin/sh /home/user/docker/kiwi/nginx-logs.sh", read(out, "host-units/km-nginx-logs.service"))
        self.assertIn("dbpurgeage = 7d", read(out, f2b))
        self.assertIn("rotate 6\n", read(out, kept))
        self.assertIn("    daily\n", read(out, kept))
        r = subprocess.run(["bash", "-n", os.path.join(out, kept)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        # 52-kiwi-kept run: copies older than the days set go (a longer setting's), the logrotate file is written
        for name in os.listdir(left):
            os.remove(os.path.join(left, name))
        for i in range(1, 13):
            with open(os.path.join(left, "fail2ban.log.%d%s" % (i, ".gz" if i > 1 else "")), "w") as f:
                f.write("x\n")
        rotate = os.path.join(self.tmp, "logrotate-fail2ban")
        script = os.path.join(self.tmp, "52-kiwi-kept")
        with open(script, "w") as f:
            f.write(read(out, kept).replace("/config/log/fail2ban/fail2ban.log.", left + "/fail2ban.log.")
                    .replace("/etc/logrotate.d/fail2ban", rotate))
        subprocess.run(["bash", script], check=True)
        self.assertEqual(sorted(os.listdir(left), key=lambda n: int(n.split(".")[2])),
                         ["fail2ban.log.1"] + ["fail2ban.log.%d.gz" % i for i in range(2, 7)])
        self.assertIn("rotate 6\n", read(self.tmp, "logrotate-fail2ban"))
        # with DHCP on, under six days its leases are not logged either
        m["master"]["dns"].update(dhcp_enabled=True, dhcp_start="192.168.1.100", dhcp_end="192.168.1.200",
                                  dhcp_router="192.168.1.1")
        lines = next(e for e in env(self.render("hub-keep-dhcp", m)) if e.startswith("FTLCONF_misc_dnsmasq_lines="))
        self.assertIn(";quiet-dhcp;quiet-dhcp6;quiet-ra", lines)
        del m["master"]["dns"]["dhcp_enabled"]

        # a longer query log keeps Pi-hole's text log; an own FTLCONF_ setting is the operator's
        m["master"]["dns"]["query_days"] = 14
        self.assertNotIn("FTLCONF_dns_queryLogging=false", env(self.render("hub-keep-14", m)))
        m["master"]["dns"]["extra_env"] = {"FTLCONF_database_maxDBdays": "30"}
        e = env(self.render("hub-keep-own", m))
        self.assertIn("FTLCONF_database_maxDBdays=30", e)
        self.assertNotIn("FTLCONF_database_maxDBdays=14", e)

        # nginx's script: today's file emptied, copies shifted, none older than the days set
        script = read(out, "kiwi/nginx-logs.sh")
        logs = os.path.join(self.tmp, "nginx-log")
        os.makedirs(logs)
        r = subprocess.run(["sh", "-n", os.path.join(out, "kiwi", "nginx-logs.sh")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        run = os.path.join(self.tmp, "nginx-logs.sh")

        def day(n, text):
            with open(run, "w") as f:
                f.write(script.replace("/home/user/docker/km-nginx/log", logs).replace("keep=6", "keep=%d" % (n - 1)))
            for name in ("access.log", "error.log"):
                with open(os.path.join(logs, name), "a") as f:
                    f.write(text + "\n")
            subprocess.run(["sh", run], check=True)
        with open(os.path.join(logs, "access.log.12"), "w") as f:
            f.write("left from a longer setting\n")
        for d in range(1, 10):
            day(7, "day %d" % d)
        self.assertEqual(sorted(os.listdir(logs)), sorted(["access.log", "error.log"] + ["%s.log.%d" % (k, i)
                                                          for k in ("access", "error") for i in range(1, 7)]))
        self.assertEqual(read(logs, "access.log"), "")
        self.assertEqual(read(logs, "access.log.1"), "day 9\n")
        self.assertEqual(read(logs, "access.log.6"), "day 4\n")
        day(2, "day 10")                    # shorter now: one copy beside today's
        self.assertEqual(sorted(os.listdir(logs)), ["access.log", "access.log.1", "error.log", "error.log.1"])
        self.assertEqual(read(logs, "error.log.1"), "day 10\n")
        day(1, "day 11")                    # today's only
        self.assertEqual(sorted(os.listdir(logs)), ["access.log", "error.log"])

        # a number of days below 0 is refused
        for part, key in (("dns", "query_days"), ("reverse-proxy", "logs_days"), ("fail2ban", "logs_days")):
            bad = json.loads(json.dumps(m))
            bad["master"][part] = dict(bad["master"].get(part) or {}, **{key: -1})
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertNotEqual(cli.main(["render", self.write("hub-bad-days", bad), "-o", os.path.join(self.tmp, "bad")]), 0)
            self.assertIn("%s is a number of days" % key, err.getvalue())

    def test_every_wireguard_provider_of_gluetun_is_an_exit(self):
        def env(name, vc):
            m = json.loads(json.dumps(MACHINES["gate"]))
            m["master"]["vpn-client"] = vc
            out = self.render(name, m)
            with open(os.path.join(out, "docker-compose.yml")) as f:
                return "\n".join(yaml.safe_load(f)["services"]["km-vpn-client"]["environment"])
        e = env("exit-proton", {"vpn_provider": "protonvpn", "wireguard_private_key": "golden-proton-key", "server_countries": "Switzerland"})
        self.assertIn("VPN_SERVICE_PROVIDER=protonvpn", e)
        self.assertNotIn("WIREGUARD_ADDRESSES", e)                      # Proton and Nord give out no address
        self.assertIn("SERVER_COUNTRIES=Switzerland", e)
        e = env("exit-air", {"vpn_provider": "airvpn", "wireguard_private_key": "k", "wireguard_addresses": "10.128.0.2/32",
                             "wireguard_preshared_key": "golden-psk", "server_regions": "Europe"})
        self.assertIn("SERVER_REGIONS=Europe", e)
        self.assertIn("WIREGUARD_ADDRESSES=10.128.0.2/32", e)
        e = env("exit-other", {"vpn_provider": "custom", "wireguard_private_key": "k", "wireguard_addresses": "10.2.0.2/32",
                               "wireguard_public_key": "golden-server-pub", "wireguard_endpoint_ip": "203.0.113.9", "vpn_endpoint_port": 51820})
        for want in ("WIREGUARD_PUBLIC_KEY=golden-server-pub", "WIREGUARD_ENDPOINT_IP=203.0.113.9", "WIREGUARD_ENDPOINT_PORT=51820"):
            self.assertIn(want, e)
        # what each one needs, said before anything is sent
        m = json.loads(json.dumps(MACHINES["gate"]))
        for vc, words in (({"vpn_provider": "airvpn", "wireguard_private_key": "k", "wireguard_addresses": "10.1.0.2/32"}, "preshared"),
                          ({"vpn_provider": "surfshark", "wireguard_private_key": "k"}, "wireguard_addresses"),
                          ({"vpn_provider": "nordvpn"}, "wireguard_private_key")):
            m["master"]["vpn-client"] = vc
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                self.assertNotEqual(cli.main(["render", self.write("exit-bad", m), "-o", os.path.join(self.tmp, "bad.bundle")]), 0)
            self.assertIn(words, buf.getvalue())

    def test_accounts_is_kanidm_behind_the_proxy_with_the_machines_certificate(self):
        n = json.loads(json.dumps(SH3))
        n["node"]["modules"] = ["vpn-client", "reverse-proxy", "accounts"]
        n["node"].pop("preset", None); n["node"].pop("cloud", None)
        n["node"]["accounts"] = {"ldap": True}
        out = self.render("accounts", n)
        with open(os.path.join(out, "kn-accounts", "server.toml")) as f:
            conf = f.read()
        self.assertIn('domain = "id.sh3.home"', conf)
        self.assertIn('origin = "https://id.sh3.home"', conf)
        self.assertIn('ldapbindaddress = "0.0.0.0:3636"', conf)
        self.assertIn('tls_chain = "/certs/fullchain.pem"', conf)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            svc = yaml.safe_load(f)["services"]["kn-accounts"]
        self.assertIn("/home/user/docker/kn-nginx/fullchain.pem:/certs/fullchain.pem:ro,z", svc["volumes"])
        self.assertEqual(svc["command"], ["/sbin/kanidmd", "server", "-c", "/config/server.toml"])
        with open(os.path.join(out, "kn-nginx", "nginx.conf")) as f:
            nginx = f.read()
        block = nginx[nginx.index("server_name id.sh3.home;"):]
        self.assertIn("proxy_pass $backend;", block[:1500])
        self.assertIn("https://kn-accounts:8443", block[:1500])
        self.assertIn("proxy_ssl_verify off;", block[:1500])
        # the sign-up page in front, in its own container, with its rules
        self.assertIn("location = / {\n            return 302 /join;", block[:3000])
        self.assertIn("location /join {", block[:3000])
        self.assertIn("set $signup http://kn-signup:8080;", block[:3000])
        with open(os.path.join(out, "docker-compose.yml")) as f:
            su = yaml.safe_load(f)["services"]["kn-signup"]
        self.assertEqual(su["command"][:2], ["signup", "serve"])
        self.assertIn("/home/user/docker/kn-accounts/signup:/state:z", su["volumes"])
        self.assertTrue(os.path.isfile(os.path.join(out, "kn-accounts", "signup", "terms.txt")))
        self.assertTrue(os.path.isfile(os.path.join(out, "host-units", "kn-accounts-setup.service")))
        # it waits for Kanidm's own page, not for a command Kanidm 1.12 no longer has (the wait never
        # ended early and every apply of the machine took two minutes more, quince, 27 Nov 2026)
        unit = read(out, "host-units/kn-accounts-setup.service")
        self.assertRegex(unit, r"curl -fsk -m 3 -o /dev/null https://172\.\d+\.\d+\.\d+:8443/status && exit 0")
        self.assertNotIn("kanidmd healthcheck", unit.split("ExecStartPre=", 1)[1])
        with open(os.path.join(out, "kiwi", "accounts.sh")) as f:
            sh = f.read()
        self.assertIn("allow-primary-cred-fallback jabber true", sh)               # Jabber takes the same password
        self.assertIn("credential-type-minimum idm_all_persons any", sh)
        r = subprocess.run(["sh", "-n", os.path.join(out, "kiwi", "accounts.sh")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        n["node"]["accounts"] = {"signup": False, "second_factor": True}
        out = self.render("accounts-noldap", n)
        with open(os.path.join(out, "kn-accounts", "server.toml")) as f:
            self.assertNotIn("ldapbindaddress", f.read())
        # (its container stays, for the page where people change their display name: no way in there makes an account)
        su = yaml.safe_load(read(out, "docker-compose.yml"))["services"]["kn-signup"]
        self.assertEqual(su["command"][su["command"].index("--ways") + 1], "none")
        nginx = read(out, "kn-nginx/nginx.conf")
        self.assertNotIn("location /join", nginx)
        self.assertNotIn("return 302 /join", nginx)
        self.assertIn("location /display-name {", nginx)
        with open(os.path.join(out, "kiwi", "accounts.sh")) as f:
            self.assertIn("credential-type-minimum idm_all_persons mfa", f.read())
        n["node"]["accounts"] = {"signup": False, "self_rename": True}
        out = self.render("accounts-own", n)
        self.assertNotIn("kn-signup", yaml.safe_load(read(out, "docker-compose.yml"))["services"])
        self.assertNotIn("/display-name", read(out, "kn-nginx/nginx.conf"))

    def test_the_public_accounts_are_a_second_app_without_rights(self):
        """Backlog 205 (kiwi-server's docs/design/two-accounts.md): strangers sign up in a Kanidm of their own."""
        n = json.loads(json.dumps(SH3))
        n["node"]["modules"] = ["vpn-client", "reverse-proxy", "accounts", "accounts-public", "git", "cloud"]
        n["node"].pop("preset", None)
        n["node"]["reverse-proxy"] = dict(n["node"]["reverse-proxy"], public=True, via="10.8.0.1")
        n["node"]["accounts-public"] = {"accounts_hostname": "id.example.org"}
        n["node"]["git"] = {"public_accounts_client": "git-public", "public_accounts_issuer": "https://id.example.org/oauth2/openid/git-public",
                            "public_accounts_secret": "PUBLIC-SECRET"}
        n["node"]["cloud"] = dict(n["node"].get("cloud") or {}, **n["node"]["git"])
        out = self.render("accounts-two", n)
        services = yaml.safe_load(read(out, "docker-compose.yml"))["services"]
        inside, outside = [json.dumps([services["kn-" + s] for s in names]) for names in (("accounts", "signup"), ("accounts-public", "signup-public"))]
        self.assertNotIn("kn-accounts-public", inside)
        self.assertNotIn("signup-public", inside)
        self.assertNotRegex(outside, r"kn-(accounts|signup)\b(?!-public)")              # neither has a folder of the other
        self.assertNotEqual(*[services[s]["networks"]["knet-node"]["ipv4_address"] for s in ("kn-accounts", "kn-accounts-public")])
        self.assertIn('origin = "https://id.example.org"', read(out, "kn-accounts-public/server.toml"))
        self.assertIn('origin = "https://id.sh3.home"', read(out, "kn-accounts/server.toml"))
        self.assertIn("kiwi/accounts-public.sh setup", read(out, "host-units/kn-accounts-public-setup.service"))
        # its script knows no rights: nobody becomes an admin, logs in to a computer or is in a group
        sh, own = read(out, "kiwi/accounts-public.sh"), read(out, "kiwi/accounts.sh")
        for word in ("admins", "computers", "tech", "jabber", "kiwi_not_admin", "immich_role", "posix", "email profile groups"):
            self.assertNotIn(word, sh.replace("idm_admins", "").replace("idm_people_admins", ""), word)
            self.assertIn(word, own)
        self.assertEqual(re.findall(r'update-claim-map "\$c" (.*?) >', sh), ["kiwi_roles idm_all_persons public"])   # where they come from
        r = subprocess.run(["sh", "-n", os.path.join(out, "kiwi", "accounts-public.sh")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        ops = lambda text: set(re.findall(r"^    ([a-z|]+)\)", text[text.index('case "${1:-}" in'):], re.M))
        self.assertEqual(ops(sh), {"create", "reset", "list", "delete", "earlier", "forget", "update", "disable|enable", "oauth", "setup", "people"})
        self.assertEqual(ops(own) - ops(sh), {"jabber", "desktop", "member", "members", "groups", "group", "factors", "login"})
        # the apps: people of the second provider get an ID of their own, whatever name they chose, and no role
        nc = read(out, "kiwi/cloud-accounts.sh")
        self.assertNotIn("user_oidc:provider accounts ", nc)
        self.assertRegex(nc, r"(?s)user_oidc:provider public-accounts .*--mapping-uid=sub .*--unique-uid=0 .*--group-whitelist-regex='/\^public\$/'")
        # what is for everybody in Nextcloud is the network's own people's before the first of them can sign in
        self.assertLess(nc.index('setApplicableGroups(["network"])'), nc.index("user_oidc:provider public-accounts"))
        self.assertLess(nc.index('"spreed", "allowed_groups", \'["network"]\''), nc.index("user_oidc:provider public-accounts"))
        self.assertLess(nc.index("CREATE OR REPLACE TRIGGER kiwi_not_for_everybody"), nc.index('setApplicableGroups(["network"])'))   # and later ones
        self.assertIn("the public accounts are not connected", nc)
        # who is or was from outside is never added to network, also when their provider was deleted in Nextcloud: that goes by a mark
        # of our own, not by what providers there are. Tried in the lab, with a Nextcloud
        self.assertLess(nc.index('foreach ($public->getUsers() as $u) $c->setUserValue($u->getUID(), "kiwi", "public", "yes")'), nc.index("$network->addUser($u)"))
        self.assertIn('$c->getUserValue($u->getUID(), "kiwi", "public", "") !== "") return;', nc)
        self.assertIn('$known = $mark === "yes" || array_diff($ids, ["accounts"]) ? ["Database"]', nc)
        # an admin's own group of that name is not taken over; public shares nothing and is offered nobody's name
        self.assertLess(nc.index("$groups->groupExists($g)"), nc.index('$groups->createGroup("public")'))
        for key in ("shareapi_exclude_groups_list", "shareapi_only_share_with_group_members_exclude_group_list"):
            self.assertLess(nc.index('$c->setAppValue("core", "%s"' % key), nc.index("user_oidc:provider public-accounts"))
        public = nc.split("user_oidc:provider public-accounts")[1]              # no address: names would be offered by it
        self.assertIn('--scope="openid profile"', public)
        self.assertNotIn("--mapping-email=email", public)
        self.assertIn("nc -z 127.0.0.1 9000", nc)                               # and all of it once PHP answers
        # what comes later is closed before what is there is looked through: nothing falls in between. And the shared folders' own
        # script makes no group: one that is there at the first connecting is an admin's
        self.assertLess(nc.index("CREATE OR REPLACE TRIGGER"), nc.index("getAllStorages"))
        n["node"]["cloud"]["shared_folders"] = {"Photos": "/srv/photos"}
        self.assertNotIn("group", read(self.render("accounts-two-folders", n), "kiwi/cloud-folders.sh"))
        self.assertIn("allow_local_remote_servers", read(out, "nextcloud-aio-nextcloud/kiwi.config.php"))
        self.assertNotIn("PUBLIC-SECRET", nc)
        env = services["kn-git"]["environment"]
        self.assertIn("KIWI_PUBLIC_OIDC_CLIENT=git-public", env)
        self.assertIn("FORGEJO__oauth2_client__ACCOUNT_LINKING=login", env)
        self.assertRegex(read(out, "kn-git/start.sh"), r'provider public-accounts "\$KIWI_PUBLIC_OIDC_CLIENT" "\$public_oidc_secret" "\$KIWI_PUBLIC_OIDC_ISSUER" '
                         r'--required-claim-name kiwi_roles --required-claim-value public \\\n +--group-claim-name kiwi_roles --restricted-group public\n')
        n["node"]["git"].update(accounts_client="git-in", accounts_issuer="https://id.sh3.home/oauth2/openid/git-in", accounts_secret="S")
        self.assertIn("--admin-group admin --restricted-group nobody\n", read(self.render("accounts-two-both", n), "kn-git/start.sh"))
        n["node"]["git"]["public_accounts_open"] = True
        self.assertIn("--restricted-group nobody\n", read(self.render("accounts-two-open", n), "kn-git/start.sh"))

    def test_the_public_accounts_ask_nobody_for_consent(self):
        """The same script as the network's own accounts': an app of this network, for people from outside (its stand-in for podman says
        what Kanidm says, and a refusal can have the word Success in it)."""
        n = json.loads(json.dumps(SH3))
        n["node"]["modules"] = ["vpn-client", "reverse-proxy", "accounts-public"]
        n["node"].pop("preset", None); n["node"].pop("cloud", None)
        n["node"]["reverse-proxy"] = dict(n["node"]["reverse-proxy"], public=True, via="10.8.0.1")
        n["node"]["accounts-public"] = {"accounts_hostname": "id.example.org"}
        sh = read(self.render("accounts-public-consent", n), "kiwi/accounts-public.sh")
        base = tempfile.mkdtemp(dir=self.tmp)
        os.makedirs(os.path.join(base, "kn-accounts-public", "data"))
        with open(os.path.join(base, "podman"), "w") as f:
            f.write('''#!/bin/bash
case "$*" in
    *recover-account*) echo '{"new_password": "x"}' ;;
    *show-basic-secret*) echo sekret ;;
    *disable-consent-prompt*) s="$*"; echo "${s#* kanidm }" >> %s/log; echo "$SAYS" ;;
esac
''' % base)
        os.chmod(os.path.join(base, "podman"), 0o755)
        script = os.path.join(base, "accounts-public.sh")
        with open(script, "w") as f:
            f.write(re.sub(r"(?m)^rt=.*$", "rt=" + os.path.join(base, "podman"), sh).replace("/home/user/docker", base))
        for says, warned in (("Success", False), ("HTTP Error: 403 no Success", True)):
            r = subprocess.run(["sh", script, "oauth", "git-public", "Forgejo", "https://git.example.org", "https://git.example.org/cb"],
                               capture_output=True, text=True, env=dict(os.environ, SAYS=says))
            self.assertEqual((r.returncode, json.loads(r.stdout)["secret"]), (0, "sekret"), r.stderr)
            self.assertEqual("Kanidm keeps its consent page for git-public" in r.stderr, warned, r.stderr)
        self.assertEqual(read(base, "log").splitlines(), ["system oauth2 disable-consent-prompt git-public"] * 2)

    def test_the_networks_own_accounts_stay_inside(self):
        n = json.loads(json.dumps(SH3))
        n["node"]["modules"] = ["vpn-client", "reverse-proxy", "accounts"]
        n["node"].pop("preset", None); n["node"].pop("cloud", None)
        proxy = n["node"]["reverse-proxy"]

        def said(name, modules=("accounts",), proxy=proxy, **settings):
            node = dict(n["node"], modules=["vpn-client", "reverse-proxy", *modules], **{modules[-1]: settings})
            node["reverse-proxy"] = proxy
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = cli.main(["render", self.write(name, dict(n, node=node)), "-o", os.path.join(self.tmp, name + ".bundle")])
            return "" if rc == 0 else err.getvalue()
        public = dict(proxy, public=True, via="10.8.0.1")
        self.assertIn("accounts: id.example.org is for the VPN only, never for the Internet: give it a name under home",
                      said("inside-1", proxy=public, accounts_hostname="id.example.org"))
        self.assertIn("accounts-public app", said("inside-2", proxy=public, accounts_hostname="id.example.org"))
        self.assertIn("give it a name under home", said("inside-8", accounts_hostname="id.example.org"))      # whatever the proxy says
        self.assertIn("never for Tor: take it out of the reverse proxy's onion services", said("inside-3", proxy=dict(proxy, onion={"id.sh3.home": "a" * 56 + ".onion"})))
        n["node"]["accounts-public"] = {"accounts_hostname": "id.example.org"}                      # beside a public one: fine
        self.assertEqual(said("inside-4", ("accounts-public", "accounts"), public, accounts_hostname="login.home"), "")
        self.assertEqual(said("inside-5", ("accounts-public", "accounts"), public), "")
        for name, host in (("inside-6", ""), ("inside-7", "id.sh3.home")):
            self.assertIn("a public name", said(name, ("accounts-public",), accounts_hostname=host))
    def test_the_control_pages_sign_in_takes_its_three_groups(self):
        """kiwi-server's roles (admins, operators, viewers): its control page's sign-in lets the members of all three in,
        and the two new groups are there to be picked. The stand-in answers for the groups it was told to have."""
        n = json.loads(json.dumps(SH3))
        n["node"]["modules"] = ["vpn-client", "reverse-proxy", "accounts"]
        n["node"].pop("preset", None); n["node"].pop("cloud", None)
        sh = read(self.render("accounts-roles", n), "kiwi/accounts.sh")
        base = tempfile.mkdtemp(dir=self.tmp)
        os.makedirs(os.path.join(base, "kn-accounts", "data"))
        fake, log = os.path.join(base, "podman"), os.path.join(base, "log")
        with open(os.path.join(base, "groups"), "w") as f:
            f.write("admins\ncomputers\ntech\nkiwi_not_admin\n")
        with open(fake, "w") as f:
            f.write('''#!/bin/bash
B=%s
case "$*" in *recover-account*) echo '{"new_password": "x"}'; exit ;; *" kanidm "*) ;; *) exit ;; esac
s="$*"; a=${s#* kanidm }; echo "$a" >> $B/log
case $a in
    "group create "*) echo "${a##* }" >> $B/groups ;;
    "group get "*) grep -qx "${a##* }" $B/groups && echo "name: ${a##* }" ;;
    "system oauth2 show-basic-secret "*) echo secret ;;
esac
''' % base)
        os.chmod(fake, 0o755)
        script = os.path.join(base, "accounts.sh")
        with open(script, "w") as f:
            f.write(re.sub(r"(?m)^rt=.*$", "rt=" + fake, sh).replace("/home/user/docker", base))

        def run(*words, rc=0):
            open(log, "w").close()
            r = subprocess.run(["sh", script, *words], capture_output=True, text=True)
            self.assertEqual(r.returncode, rc, r.stderr)
            return open(log).read().splitlines(), r
        said, _r = run("list")                                  # the rules for everyone, once: the two groups are made
        self.assertEqual([x for x in said if x.startswith("group create ")], ["group create operators", "group create viewers"])
        self.assertEqual([x for x in run("list")[0] if x.startswith("group create ")], [])
        page = ("oauth", "control-page-sh3", "Control page on sh3", "https://control.sh3.home", "https://control.sh3.home/login/back", "--pkce")
        said, r = run(*page, "--group", "admins,operators,viewers")
        maps = [x for x in said if "scope-map" in x]
        self.assertEqual(maps, ["system oauth2 delete-scope-map control-page-sh3 idm_all_persons"] + [
            "system oauth2 update-scope-map control-page-sh3 %s openid email profile groups" % g for g in ("admins", "operators", "viewers")])
        self.assertIn('"client": "control-page-sh3"', r.stdout)
        # one group, as the game page's; none: everyone
        said, _r = run("oauth", "control-sh3", "Game page", "https://play.sh3.home", "https://play.sh3.home/back", "--group", "games")
        self.assertEqual([x for x in said if "update-scope-map" in x], ["system oauth2 update-scope-map control-sh3 games openid email profile groups"])
        self.assertIn("group create games", said)
        said, _r = run("oauth", "git-sh3", "Forgejo", "https://git.sh3.home", "https://git.sh3.home/cb")
        self.assertEqual([x for x in said if "update-scope-map" in x], ["system oauth2 update-scope-map git-sh3 idm_all_persons openid email profile groups"])
        # a group that is no name, or none after --group: refused, and nobody is let in by it
        for words in (("--group", "admins,Bad Name"), ("--group",), ("--group", "admins,idm admins")):
            said, r = run(*page, *words, rc=2)
            self.assertEqual([x for x in said if "scope-map" in x], [], words)

    def test_who_leaves_the_admins_is_told_so_to_immich(self):
        """The security scan of 20 Dec 2026: Immich changes a role only when the sign-in names one. The stand-in answers as
        Kanidm 1.12.4 does (tried the same day: with its members in quotes every admin was taken for none)."""
        n = json.loads(json.dumps(SH3))
        n["node"]["modules"] = ["vpn-client", "reverse-proxy", "accounts"]
        n["node"].pop("preset", None); n["node"].pop("cloud", None)
        sh = read(self.render("accounts-not-admin", n), "kiwi/accounts.sh")
        base = tempfile.mkdtemp(dir=self.tmp)
        os.makedirs(os.path.join(base, "kn-accounts", "data"))
        fake, log = os.path.join(base, "podman"), os.path.join(base, "log")
        with open(os.path.join(base, "admins"), "w") as f:
            f.write("mira\n")
        with open(fake, "w") as f:
            f.write('''#!/bin/bash
B=%s
case "$*" in *recover-account*) echo '{"new_password": "x"}'; exit ;; *" kanidm "*) ;; *) exit ;; esac
s="$*"; a=${s#* kanidm }; echo "$a" >> $B/log
case $a in
    "group add-members admins "*) echo "${a##* }" >> $B/admins ;;
    "group remove-members admins "*) sed -i "/^${a##* }\\$/d" $B/admins ;;
    "group list-members admins") sed 's/.*/"&@sh3.home"/' $B/admins ;;
    "group get admins") [ ! -e $B/silent ] || exit 1
        echo ---; echo "class: group"; sed 's/.*/member: &@sh3.home/' $B/admins; echo "name: admins"; echo "spn: admins@sh3.home" ;;
    "group get "*) echo "name: ${a##* }" ;;
    "person list -o json") echo '[{"name":["anna"],"displayname":["Anna B"]},{"name":["ben"]},{"name": ["mira"]}]' ;;
esac
''' % base)
        os.chmod(fake, 0o755)
        script = os.path.join(base, "accounts.sh")
        with open(script, "w") as f:
            f.write(re.sub(r"(?m)^rt=.*$", "rt=" + fake, sh).replace("/home/user/docker", base))

        def run(*words):
            open(log, "w").close()
            r = subprocess.run(["sh", script, *words], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            return [x for x in open(log).read().splitlines() if "kiwi_not_admin" in x and ("set-members" in x or "purge-members" in x)]
        self.assertEqual(run("list"), ["group set-members kiwi_not_admin anna ben"])            # once, for those who left before this
        self.assertEqual(run("list"), [])
        mark = os.path.join(base, "kn-accounts", "data", ".kiwi-policy")
        with open(mark) as f:
            was = f.read()
        with open(mark, "w") as f:                              # 0.215.0 had run here: its wrong list is set right by the next call
            f.write(was.replace("admins5", "admins2"))
        self.assertEqual(run("list"), ["group set-members kiwi_not_admin anna ben"])
        self.assertEqual(run("member", "admins", "mira", "off"), ["group set-members kiwi_not_admin anna ben mira"])
        self.assertEqual(run("member", "admins", "anna", "on"), ["group set-members kiwi_not_admin ben mira"])
        self.assertEqual(run("member", "games", "ben", "on"), [])
        self.assertEqual(run("group", "admins", "add", "mira"), ["group set-members kiwi_not_admin ben"])        # a directory's way
        # everyone is an admin (a network of one person): nobody stays in it, where its word would come beside "admin"
        self.assertEqual(run("member", "admins", "ben", "on"), ["group purge-members kiwi_not_admin"])
        # Kanidm does not answer: nobody is taken for no admin
        open(os.path.join(base, "silent"), "w").close()
        self.assertEqual(run("member", "admins", "ben", "off"), [])
        os.remove(os.path.join(base, "silent"))
        r = subprocess.run(["sh", script, "members", "admins"], capture_output=True, text=True)
        self.assertEqual(json.loads(r.stdout), {"group": "admins", "members": ["anna", "mira"]})

    def test_the_user_name_stays_and_the_display_name_is_the_persons(self):
        """Backlog 265. Kanidm 1.12.4 has one rule for both names and takes no second one: everyone goes out of it, and the
        display name has a page of ours, with a client of its own at Kanidm."""
        n = json.loads(json.dumps(SH3))
        n["node"]["modules"] = ["vpn-client", "reverse-proxy", "accounts"]
        n["node"].pop("preset", None); n["node"].pop("cloud", None)

        def setup_of(settings, group, stuck=False, down=False, app="accounts"):
            """What `accounts.sh setup` tells a Kanidm whose rule has these members."""
            n["node"][app] = settings
            base = tempfile.mkdtemp(dir=self.tmp)
            sh = read(self.render("names-" + os.path.basename(base), n), "kiwi/%s.sh" % app)
            os.makedirs(os.path.join(base, "kn-" + app, "data")); os.makedirs(os.path.join(base, "kn-" + app, "signup"))
            with open(os.path.join(base, "kn-" + app, "signup", "token"), "w") as f:
                f.write("t")
            with open(os.path.join(base, "in"), "w") as f:
                f.write(group)
            with open(os.path.join(base, "podman"), "w") as f:
                f.write('''#!/bin/bash
B=%s
case "$*" in *recover-account*) echo '{"new_password": "x"}'; exit ;; *" kanidm "*) ;; *) exit ;; esac
s="$*"; a=${s#* kanidm }; echo "$a" >> $B/log
case $a in
    "group get idm_people_self_name_write") [ %d = 0 ] || exit 1; echo "name: idm_people_self_name_write"; [ ! -s $B/in ] || echo "member: $(cat $B/in)@id.sh3.home" ;;
    "group add-members idm_people_self_name_write "*) [ %d = 1 ] || echo "${a##* }" > $B/in ;;
    "group remove-members idm_people_self_name_write "*) [ %d = 1 ] || : > $B/in ;;
    "group get "*) echo "name: ${a##* }" ;;
esac
''' % (base, down, stuck, stuck))
            os.chmod(os.path.join(base, "podman"), 0o755)
            with open(os.path.join(base, "accounts.sh"), "w") as f:
                f.write(re.sub(r"(?m)^rt=.*$", "rt=" + os.path.join(base, "podman"), sh).replace("/home/user/docker", base))
            runs = []
            for _ in range(2):
                r = subprocess.run(["sh", os.path.join(base, "accounts.sh"), "setup"], capture_output=True, text=True)
                log = read(base, "log").splitlines(); os.remove(os.path.join(base, "log"))
                runs.append((r.returncode, [x for x in log if "self_name_write" in x and " get " not in x], [x for x in log if "kiwi-display-name" in x]))
            return runs + [read(base, "in").strip()]
        first, again, members = setup_of({}, "idm_all_persons")
        self.assertEqual(first[:2], (0, ["group remove-members idm_people_self_name_write idm_all_persons"]))
        self.assertEqual((again[:2], members), ((0, []), ""))
        self.assertIn("system oauth2 create-public kiwi-display-name Display name https://id.sh3.home/display-name", first[2])
        self.assertIn("system oauth2 add-redirect-url kiwi-display-name https://id.sh3.home/display-name/back", first[2])
        self.assertIn("system oauth2 disable-consent-prompt kiwi-display-name", first[2])
        # Kanidm's own way back, which a new version of it may bring, does not last past the next apply; and one that does
        # not take the change is no success
        self.assertEqual(setup_of({}, "idm_all_persons", stuck=True)[0][0], 1)
        # no answer is not "nobody may": it left the rule open, without a word (a review, 22 Dec 2026)
        for settings in ({}, {"self_rename": True}):
            self.assertEqual(setup_of(settings, "idm_all_persons", down=True)[0][0], 1, settings)
        # the public accounts' script the same
        n["node"]["modules"].append("accounts-public")
        first, _again, members = setup_of({"accounts_hostname": "id.example.org"}, "idm_all_persons", app="accounts-public")
        self.assertEqual((first[:2], members), ((0, ["group remove-members idm_people_self_name_write idm_all_persons"]), ""))
        self.assertIn("system oauth2 disable-consent-prompt kiwi-display-name", first[2])
        self.assertEqual(setup_of({"accounts_hostname": "id.example.org"}, "idm_all_persons", down=True, app="accounts-public")[0][0], 1)
        n["node"]["modules"].remove("accounts-public"); del n["node"]["accounts-public"]
        first, again, members = setup_of({"self_rename": True}, "")
        self.assertEqual((first[:2], members), ((0, ["group add-members idm_people_self_name_write idm_all_persons"]), "idm_all_persons"))
        self.assertFalse([x for x in first[2] if "create-public" in x])
        su = yaml.safe_load(read(self.render("accounts-names-web", dict(n, node=dict(n["node"], accounts={}))), "docker-compose.yml"))["services"]["kn-signup"]
        self.assertIn("KIWI_NAME_CLIENT=kiwi-display-name", su["environment"])

    def test_the_name_of_a_deleted_account_stays_noted(self):
        """Who takes a name that somebody had is told: Forgejo and Immich refuse a second person of that name (22 Dec 2026)."""
        n = json.loads(json.dumps(SH3))
        n["node"]["modules"] = ["vpn-client", "reverse-proxy", "accounts"]
        n["node"].pop("preset", None); n["node"].pop("cloud", None)
        out = self.render("accounts-used", n)
        sh = read(out, "kiwi/accounts.sh")
        base = tempfile.mkdtemp(dir=self.tmp)
        os.makedirs(os.path.join(base, "kn-accounts", "data"))
        noted = os.path.join(base, "kn-accounts", "names", "used-names")
        fake = os.path.join(base, "podman")
        with open(fake, "w") as f:
            f.write('''#!/bin/bash
people=%s/people; log=%s/log
case "$*" in
    *recover-account*) echo '{"new_password": "x"}' ;;
    *"person get "*) p=${*: -1}; grep -qx "$p" "$people" && { [ -s "$people.$p" ] || cat /proc/sys/kernel/random/uuid > "$people.$p"; echo "name: $p"; echo "uuid: $(cat "$people.$p")"; } ;;
    *"person delete "*)
        grep -qx "${*: -1}" "$people" || { echo "no such entry"; exit 1; }
        echo "delete ${*: -1} noted: $(grep -c "^${*: -1} " %s)" >> "$log"
        [ ! -e %s/cut ] || kill -9 0
        sed -i "/^${*: -1}$/d" "$people"; rm -f "$people.${*: -1}"; echo "Successfully deleted" ;;
    *"person create "*) grep -oP "person create \\K[^ ]+" <<< "$*" >> "$people" ;;
    *"person list -o json"*) cat "$people.json" 2>/dev/null; exit 0 ;;
    *create-reset-token*) echo "token=abc-1" ;;
esac
''' % (base, base, noted, base))
        os.chmod(fake, 0o755)
        script = os.path.join(base, "accounts.sh")
        with open(script, "w") as f:
            f.write(re.sub(r"(?m)^rt=.*$", "rt=" + fake, sh).replace("/home/user/docker", base))
        with open(os.path.join(base, "people"), "w") as f:
            f.write("".join(p + "\n" for p in ["mira-b", "cut"] + ["p%d" % i for i in range(12)]))

        def run(*words, code=0):
            r = subprocess.run(["sh", script, *words], capture_output=True, text=True, start_new_session=True)
            self.assertEqual(r.returncode, code, r.stderr)
            return json.loads(r.stdout) if code == 0 else None

        def notes():
            with open(noted) as f:
                return re.sub(r" [0-9a-f-]{36}(?=\n)", "", f.read())        # (each line ends with the account's id)
        self.assertEqual(run("create", "mira"), {"name": "mira", "link": "https://id.sh3.home/ui/reset?token=abc-1", "used": ""})
        run("delete", "gone", code=3)                       # no such account: nothing is noted
        self.assertFalse(os.path.exists(noted))
        run("delete", "mira"); run("delete", "mira-b"); run("create", "mira", "Mira B"); run("delete", "mira")
        today = time.strftime("%Y-%m-%d", time.gmtime())
        # both who were called mira, by their ids: the apps' data of each is found by it
        self.assertEqual(notes(), "mira %s\nmira-b %s\nmira %s\n" % (today, today, today))
        earlier = run("earlier", "mira")["earlier"]
        # what ends a person's access goes by: all accounts, and all deleted ones. No answer is an error, and so is an empty list
        for silent in (None, "", "[]\n", "error\n"):
            if silent is not None:
                with open(os.path.join(base, "people.json"), "w") as f:
                    f.write(silent)
            run("people", code=4)
        with open(os.path.join(base, "people.json"), "w") as f:
            f.write('[{"name": ["cut"], "uuid": ["1"]}]\n')
        every = run("people")
        self.assertEqual(every["people"], [{"name": ["cut"], "uuid": ["1"]}])
        self.assertEqual([x["name"] for x in every["earlier"]], ["mira", "mira-b", "mira"])
        self.assertLess({x["id"] for x in earlier}, {x["id"] for x in every["earlier"]})
        self.assertEqual([x["until"] for x in earlier], [today, today])
        self.assertEqual(len({x["id"] for x in earlier}), 2)
        self.assertEqual(run("earlier", "mir"), {"name": "mir", "earlier": []})
        self.assertEqual(os.stat(noted).st_mode & 0o777, 0o600)
        run("delete", "mira", code=3)                       # gone already: its note stays
        self.assertEqual(notes(), "mira %s\nmira-b %s\nmira %s\n" % (today, today, today))
        self.assertEqual(run("create", "mira", "Mira B", "", "--no-link"), {"name": "mira", "link": "", "used": today})
        self.assertEqual(run("create", "mir")["used"], "")
        run("delete", "mira"); run("forget", "mira")        # nothing of theirs is left anywhere: nor the name here
        self.assertEqual(notes(), "mira-b %s\n" % today)
        # noted before Kanidm deletes it: a run cut off at that moment leaves no free name without a note
        open(os.path.join(base, "cut"), "w").close()
        run("delete", "cut", code=-9)
        os.remove(os.path.join(base, "cut"))
        self.assertIn("cut %s\n" % today, notes())
        # several at the same time (an offboarding, a directory's sync): none of the notes is lost
        several = [subprocess.Popen(["sh", script, "delete", "p%d" % i], stdout=subprocess.DEVNULL) for i in range(12)]
        self.assertEqual([p.wait() for p in several], [0] * 12)
        self.assertEqual(sorted(notes().splitlines()), sorted("%s %s" % (p, today) for p in ["mira-b", "cut"] + ["p%d" % i for i in range(12)]))
        for name in ["mira-b", "mira-b", "cut"] + ["p%d" % i for i in range(12)]:
            run("forget", name)
        self.assertEqual(os.path.getsize(noted), 0)
        with open(os.path.join(base, "log")) as f:
            self.assertNotIn("0", {line.split(": ")[1].strip() for line in f})
        # the note cannot be written: the account stays
        os.remove(noted); os.mkdir(noted)
        run("delete", "mir", code=4)
        with open(os.path.join(base, "people")) as f:
            self.assertIn("mir\n", f.read())
        # the sign-up page's container, which strangers reach, reads them only; they are in the backup
        n["node"]["accounts"] = {"signup": True}
        out = self.render("accounts-used-signup", n)
        signup = yaml.safe_load(read(out, "docker-compose.yml"))["services"]["kn-signup"]
        self.assertIn("/home/user/docker/kn-accounts/names:/names:ro,z", signup["volumes"])
        self.assertIn("KIWI_USED_NAMES=/names/used-names", signup["environment"])
        n["node"]["modules"].append("backup")
        n["node"]["backup"] = {"server": "https://backup.lychee.home", "server_password": "x" * 20, "repo_password": "y" * 20}
        self.assertIn("/kn-accounts/names", read(self.render("accounts-used-backup", n), "kiwi/backup.sh"))
        r = subprocess.run(["sh", script, "nothing"], capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout.splitlines()[-1].split()[:2]), (2, ["accounts.sh", "setup"]))

    def test_accounts_oauth_makes_the_client_with_its_callbacks(self):
        """accounts.sh oauth, run for real against a stand-in for podman that writes down the
        kanidm commands it is given."""
        n = json.loads(json.dumps(SH3))
        n["node"]["modules"] = ["vpn-client", "reverse-proxy", "accounts"]
        n["node"].pop("preset", None); n["node"].pop("cloud", None)
        out = self.render("accounts-oauth", n)
        with open(os.path.join(out, "kiwi", "accounts.sh")) as f:
            sh = f.read()
        base = tempfile.mkdtemp()
        os.makedirs(os.path.join(base, "kn-accounts", "data"))
        log = os.path.join(base, "log")
        fake = os.path.join(base, "podman")
        with open(fake, "w") as f:
            f.write('#!/bin/sh\ncase "$*" in\n'
                    '  *recover-account*) echo \'{"new_password": "x"}\' ;;\n'
                    '  *show-basic-secret*) echo sekret ;;\n'
                    '  *"oauth2 list"*) echo "name: old-sh3" ;;\n'
                    '  *disable-consent-prompt*) echo "$*" | sed "s/.* kanidm //" >> ' + log + '; [ -n "$REFUSED" ] && echo "HTTP Error: 403 Forbidden, no Success" >&2 || echo Success ;;\n'
                    '  *" kanidm "*) echo "$*" | sed "s/.* kanidm //" >> ' + log + '; echo "$*" | grep -o "KANIDM_URL=[^ ]*" >> ' + log + '.url ;;\n'
                    'esac\n')
        os.chmod(fake, 0o755)
        script = os.path.join(base, "accounts.sh")
        with open(script, "w") as f:
            f.write(re.sub(r"(?m)^rt=.*$", "rt=" + fake, sh).replace("/home/user/docker", base))

        def oauth(*words):
            open(log, "w").close()
            r = subprocess.run(["sh", script, "oauth"] + list(words), capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertNotIn("consent", r.stderr)
            with open(log) as f:
                return json.loads(r.stdout), f.read().splitlines()
        answer, cmds = oauth("immich-sh3", "Immich on sh3", "https://immich.sh3.home", "https://immich.sh3.home/auth/login",
                             "https://immich.sh3.home/api/oauth/mobile-redirect", "--pkce")
        self.assertEqual((answer["client"], answer["secret"]), ("immich-sh3", "sekret"))
        # the network's admins, told to every client in its own words: this one and the one made before
        for c in ("immich-sh3", "old-sh3"):
            self.assertIn("system oauth2 update-claim-map %s kiwi_roles admins admin" % c, cmds)
            self.assertIn("system oauth2 update-claim-map-join %s kiwi_roles array" % c, cmds)
            self.assertIn("system oauth2 update-claim-map %s immich_role admins admin" % c, cmds)
            self.assertIn("system oauth2 update-claim-map-join %s immich_role ssv" % c, cmds)
            self.assertIn("system oauth2 update-claim-map %s immich_role kiwi_not_admin user" % c, cmds)
            # a claim that is only there for the admins says nothing of the others, and an app may leave them as they are:
            # each one has a word for who is no admin (Nextcloud's user_oidc does nothing without it)
            of = {g: {x.split()[4] for x in cmds if x.startswith("system oauth2 update-claim-map %s " % c) and x.split()[5] == g}
                  for g in ("admins", "kiwi_not_admin")}
            self.assertEqual(of["admins"], of["kiwi_not_admin"])
        self.assertIn("system oauth2 create immich-sh3 Immich on sh3 https://immich.sh3.home", cmds)
        self.assertIn("system oauth2 add-redirect-url immich-sh3 https://immich.sh3.home/auth/login", cmds)
        self.assertIn("system oauth2 add-redirect-url immich-sh3 https://immich.sh3.home/api/oauth/mobile-redirect", cmds)
        self.assertFalse(any("disable-pkce" in c or "--pkce" in c for c in cmds))
        with open(log + ".url") as f:                              # every call goes to Kanidm itself
            self.assertEqual(set(f.read().split()), {"KANIDM_URL=https://172.128.0.%s:8443" % re.search(r"rt=.*\nurl=https://172\.128\.0\.(\d+)", sh).group(1)})
        _answer, cmds = oauth("git-sh3", "Forgejo on sh3", "https://git.sh3.home", "https://git.sh3.home/user/oauth2/accounts/callback")
        self.assertIn("system oauth2 create git-sh3 Forgejo on sh3 https://git.sh3.home", cmds)
        self.assertIn("system oauth2 warning-insecure-client-disable-pkce git-sh3", cmds)
        self.assertIn("system oauth2 update-scope-map git-sh3 idm_all_persons openid email profile groups", cmds)
        # the network's own app asks nobody for consent, and nothing is said of a client that was there (old-sh3: made by hand, say).
        # Kanidm's command line ends well when it refuses: what it says counts, and the app has its login all the same
        self.assertEqual([c for c in cmds if "consent" in c], ["system oauth2 disable-consent-prompt git-sh3"])
        r = subprocess.run(["sh", script, "oauth", "git-sh3", "Forgejo", "https://git.sh3.home", "https://git.sh3.home/cb"],
                           capture_output=True, text=True, env=dict(os.environ, REFUSED="1"))
        self.assertEqual((r.returncode, json.loads(r.stdout)["secret"]), (0, "sekret"), r.stderr)
        self.assertIn("Kanidm keeps its consent page for git-sh3: HTTP Error: 403 Forbidden, no Success", r.stderr)
        # only a group's members (the game page): the group is made, everyone else is no longer mapped
        _answer, cmds = oauth("control-sh3", "Game page on sh3", "https://play.sh3.home", "https://play.sh3.home/back", "--group", "games")
        self.assertIn("system oauth2 add-redirect-url control-sh3 https://play.sh3.home/back", cmds)
        self.assertFalse(any("add-redirect-url control-sh3 games" in c for c in cmds))
        self.assertIn("group create games", cmds)
        self.assertIn("system oauth2 delete-scope-map control-sh3 idm_all_persons", cmds)
        self.assertIn("system oauth2 update-scope-map control-sh3 games openid email profile groups", cmds)
        r = subprocess.run(["sh", script, "oauth", "c-sh3", "C", "https://c.sh3.home", "https://c.sh3.home/b", "--group", "Bad Group"],
                           capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        # who is in a group, and in or out
        open(log, "w").close()
        r = subprocess.run(["sh", script, "member", "games", "alice", "on"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), {"name": "alice", "group": "games", "member": "off"})   # (the stand-in keeps nobody)
        with open(log) as f:
            self.assertIn("group add-members games alice", f.read().splitlines())
        r = subprocess.run(["sh", script, "members", "games"], capture_output=True, text=True)
        self.assertEqual(json.loads(r.stdout), {"group": "games", "members": []})
        # Kanidm refuses: said, not swallowed
        with open(fake) as f:
            body = f.read().replace("#!/bin/sh\n", "#!/bin/sh\n" + 'case "$*" in *"oauth2 create"*) echo "invalid origin" >&2; exit 1 ;; esac\n', 1)
        with open(fake, "w") as f:
            f.write(body)
        r = subprocess.run(["sh", script, "oauth", "x-sh3", "X", "https://x.sh3.home", "https://x.sh3.home/cb"], capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("did not make the client x-sh3: invalid origin", r.stderr)

    def test_accounts_for_scim_update_disable_and_groups(self):
        """kiwi-server's SCIM API (Entra ID, Okta): accounts.sh update, disable/enable, groups and group, run for real
        against a stand-in for podman that keeps one person (anna), her expiry and one group."""
        n = json.loads(json.dumps(SH3))
        n["node"]["modules"] = ["vpn-client", "reverse-proxy", "accounts"]
        n["node"].pop("preset", None); n["node"].pop("cloud", None)
        out = self.render("accounts-scim", n)
        with open(os.path.join(out, "kiwi", "accounts.sh")) as f:
            sh = f.read()
        self.assertIn('--mail "${4:-$2@id.sh3.home}"', sh)                 # (create: an address of its own, else none read)
        base = tempfile.mkdtemp()
        os.makedirs(os.path.join(base, "kn-accounts", "data"))
        log, fake = os.path.join(base, "log"), os.path.join(base, "podman")
        with open(fake, "w") as f:
            f.write('#!/bin/sh\nB=' + base + '\nk=$(echo "$*" | sed -n "s/.* kanidm //p")\n[ -n "$k" ] && echo "$k" >> $B/log\n'
                    'case "$k" in\n'
                    '  "person get anna") [ ! -f $B/away ] || exit 1; echo "---"; echo "displayname: anna"; echo "name: anna"; [ -f $B/noid ] || echo "uuid: 0b4f6c9e-1d2a-4c3b-8e5f-a1b2c3d4e5f6"; [ -f $B/expired ] && echo "account_expire: 1970-01-01T00:00:00Z" ;;\n'
                    '  "person validity expire-at anna 1970-01-01T00:00:00+00:00") touch $B/expired; [ ! -f $B/cut ] || touch $B/away ;;\n'
                    '  "person validity expire-at anna clear") rm -f $B/expired; [ ! -f $B/cut ] || touch $B/away ;;\n'
                    '  "person create staff-group "*|*"--mail taken@corp.example"|"person validity expire-at hugo "*) exit 1 ;;\n'
                    '  "person credential create-reset-token dora "*) echo "https://x/ui/reset?token=abc-1" ;;\n'
                    '  "group list -o json") echo \'[{"name": ["staff"], "member": ["anna@id.sh3.home"]}]\' ;;\n'
                    '  "group get staff") [ -f $B/staff ] && { echo "member: anna@id.sh3.home"; echo "member: bert@id.sh3.home"; echo "name: staff"; } ;;\n'
                    '  "group create staff") touch $B/staff ;;\n'
                    '  "group delete staff") rm -f $B/staff ;;\n'
                    'esac\n'
                    'case "$*" in *recover-account*) echo \'{"new_password": "x"}\' ;; esac\n')
        os.chmod(fake, 0o755)
        script = os.path.join(base, "accounts.sh")
        with open(script, "w") as f:
            f.write(re.sub(r"(?m)^rt=.*$", "rt=" + fake, sh).replace("/home/user/docker", base))

        def run(*words):
            open(log, "w").close()
            r = subprocess.run(["sh", script] + list(words), capture_output=True, text=True)
            with open(log) as f:
                return r, f.read().splitlines()
        # an account SCIM makes gets no reset link: one nobody reads stays valid for a day
        r, cmds = run("create", "carla", "Carla", "", "--no-link")
        self.assertEqual((r.returncode, json.loads(r.stdout)), (0, {"name": "carla", "link": "", "used": ""}), r.stderr)
        self.assertFalse([c for c in cmds if "create-reset-token" in c])
        self.assertIn("person update carla --mail carla@id.sh3.home", cmds)
        # a name that is there is said so, and nothing else is: Kanidm away, a group of that name, an address it does not take
        r, cmds = run("create", "anna")
        self.assertEqual((r.returncode, r.stderr.strip()), (3, "accounts: anna exists already"))
        self.assertFalse([c for c in cmds if c.startswith("person create")])
        r, cmds = run("create", "staff-group", "Staff", "", "--no-link")
        self.assertEqual((r.returncode, "did not make staff-group" in r.stderr), (4, True), r.stderr)
        r, cmds = run("create", "emil", "Emil", "taken@corp.example", "--no-link")
        self.assertEqual((r.returncode, r.stderr.strip()), (4, "accounts: Kanidm did not take the address taken@corp.example"))
        self.assertIn("person delete emil", cmds)                             # (else the next try found the name taken)
        r, cmds = run("create", "frida", "-Frida", "", "--no-link")
        self.assertEqual((r.returncode, [c for c in cmds if c.startswith("person")]), (2, []), r.stderr)
        # one that may not log in yet: never there without its expiry
        r, cmds = run("create", "gerd", "Gerd", "", "--no-link", "--disabled")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertLess(cmds.index("person create gerd Gerd"), cmds.index("person validity expire-at gerd 1970-01-01T00:00:00+00:00"))
        r, cmds = run("create", "hugo", "Hugo", "", "--no-link", "--disabled")
        self.assertEqual((r.returncode, "person delete hugo" in cmds), (4, True), r.stderr)
        r, cmds = run("create", "ida")                                        # (Kanidm gave no token: no link that leads nowhere)
        self.assertEqual((r.returncode, json.loads(r.stdout)["link"]), (0, ""), r.stderr)
        r, cmds = run("create", "dora")                                       # the page's: with its link
        self.assertEqual(json.loads(r.stdout)["link"], "https://id.sh3.home/ui/reset?token=abc-1")
        self.assertTrue([c for c in cmds if c.startswith("person credential create-reset-token dora")])
        anna = {"name": "anna", "id": "0b4f6c9e-1d2a-4c3b-8e5f-a1b2c3d4e5f6"}
        r, cmds = run("disable", "anna")
        self.assertEqual((r.returncode, json.loads(r.stdout)), (0, dict(anna, active=False)), r.stderr)
        self.assertIn("person validity expire-at anna 1970-01-01T00:00:00+00:00", cmds)
        r, cmds = run("enable", "anna")
        self.assertEqual(json.loads(r.stdout), dict(anna, active=True))
        self.assertIn("person validity expire-at anna clear", cmds)
        open(os.path.join(base, "noid"), "w").close()                         # (the change goes by the id: none is made without it)
        r, cmds = run("disable", "anna")
        self.assertEqual((r.returncode, [c for c in cmds if "expire-at" in c]), (4, []), r.stderr)
        os.remove(os.path.join(base, "noid"))
        for op in ("disable", "enable"):                                      # (Kanidm gone before it was asked again: nothing is confirmed)
            open(os.path.join(base, "cut"), "w").close()
            r, cmds = run(op, "anna")
            self.assertEqual((r.returncode, r.stdout, len([c for c in cmds if "expire-at" in c])), (4, "", 1), op)
            os.remove(os.path.join(base, "cut")); os.remove(os.path.join(base, "away"))
        r, _cmds = run("disable", "nobody")
        self.assertEqual((r.returncode, r.stderr.strip()), (3, "accounts: no account nobody"))
        r, cmds = run("update", "anna", "Anna Berg", "anna.berg@corp.example")
        self.assertEqual(json.loads(r.stdout), {"name": "anna", "updated": True})
        self.assertIn("person update anna --displayname Anna Berg", cmds)
        self.assertIn("person update anna --mail anna.berg@corp.example", cmds)
        r, cmds = run("update", "anna", "", "")                                 # ("": as it is)
        self.assertFalse([c for c in cmds if c.startswith("person update")])
        r, _cmds = run("groups")
        self.assertEqual(json.loads(r.stdout), [{"name": ["staff"], "member": ["anna@id.sh3.home"]}])
        r, cmds = run("group", "staff", "make")
        self.assertEqual(json.loads(r.stdout), {"group": "staff", "exists": True})
        r, cmds = run("group", "staff", "add", "anna", "bert")
        self.assertIn("group add-members staff anna bert", cmds)
        self.assertEqual(json.loads(r.stdout), {"group": "staff", "members": ["anna", "bert"]})
        r, cmds = run("group", "tech", "add", "anna")                          # (a Unix account on the managed desktops)
        self.assertIn("person posix set anna", cmds)
        r, cmds = run("group", "staff", "remove", "bert")
        self.assertIn("group remove-members staff bert", cmds)
        r, cmds = run("group", "staff", "delete")
        self.assertEqual(json.loads(r.stdout), {"group": "staff", "exists": False})
        # Kanidm's own groups: never through the script, neither here nor through `member`
        for words in (("group", "idm_admins", "add", "anna"), ("group", "system_admins", "delete"), ("member", "idm_people_admins", "anna", "on"),
                      ("group", "kiwi_not_admin", "remove", "anna"), ("create", "system_bot")):
            r, cmds = run(*words)
            self.assertEqual(r.returncode, 2, words)
            self.assertIn("Kanidm's own groups", r.stderr)
            self.assertFalse([c for c in cmds if c.startswith("group ")], words)
        r, _cmds = run("group", "staff")
        self.assertEqual(r.returncode, 2)

    def test_a_service_with_a_public_name_keeps_its_vpn_name_as_a_way_there(self):
        n = json.loads(json.dumps(SH3))
        n["node"]["modules"] = ["vpn-client", "reverse-proxy", "git"]
        n["node"].pop("preset", None); n["node"].pop("cloud", None)
        n["node"]["git"] = {"git_hostname": "git.example.org", "admin_password": "golden-git-pass"}
        n["node"].setdefault("reverse-proxy", {}).update(public=True, via="10.8.0.1")
        out = self.render("alias", n)
        with open(os.path.join(out, "kn-nginx", "nginx.conf")) as f:
            nginx = f.read()
        block = nginx[nginx.index("server_name git.sh3.home;") - 200:nginx.index("server_name git.sh3.home;") + 200]
        self.assertIn("return 301 https://git.example.org$request_uri;", block)
        self.assertIn("listen 443 ssl;", block)                         # the VPN's door, never the master's
        self.assertNotIn("8443", block)
        # without a public name there is nothing to send on
        n["node"]["git"] = {"admin_password": "golden-git-pass"}
        n["node"]["reverse-proxy"] = {}
        with open(os.path.join(self.render("alias-none", n), "kn-nginx", "nginx.conf")) as f:
            self.assertNotIn("return 301 https://git.", f.read())

    def test_a_public_app_answers_on_the_vpn_itself_too(self):
        """Backlog 42. The public name leads through the master, at home as well."""
        n = json.loads(json.dumps(SH3))
        n["node"]["modules"] = ["vpn-client", "reverse-proxy", "paste", "paperless", "btcpay", "git"]
        n["node"].pop("preset", None); n["node"].pop("cloud", None)
        n["node"]["reverse-proxy"] = dict(n["node"].get("reverse-proxy") or {}, public=True, via="10.8.0.1")
        names = {"paste": ("paste_domain", "paste"), "paperless": ("paperless_domain", "paperless"), "btcpay": ("pay_hostname", "pay"),
                 "git": ("git_hostname", "git")}

        def nginx_of(case, end):
            for mod, (key, word) in names.items():
                n["node"][mod] = dict({k: v for k, v in (n["node"].get(mod) or {}).items() if k not in (key, "onion")},
                                      **({key: word + end} if end else {}))
            n["node"]["paperless"]["onion"] = {"paperless": "a" * 56 + ".onion"}
            n["node"]["reverse-proxy"]["public"] = case.startswith("public")
            out = self.render("near-" + case, n)
            blocks = {re.search(r"server_name ([^;]+);", b).group(1): b
                      for b in re.split(r"(?m)^    server \{$", read(out, "kn-nginx/nginx.conf")) if "server_name " in b}
            env = yaml.safe_load(read(out, "docker-compose.yml"))["services"]["kn-paperless"]["environment"]
            return blocks, [e.split("=", 1)[1] for e in env if e.startswith("PAPERLESS_CSRF")]
        blocks, origins = nginx_of("public", ".example.org")
        for word in ("paste", "paperless", "pay"):
            near, far = blocks[word + "-public.sh3.home"], blocks[word + ".example.org"]
            self.assertIn("listen 443 ssl;", near)
            self.assertNotIn("8443", near)                              # the VPN's door only, never the master's
            self.assertNotIn("return 301", near)
            self.assertNotIn("/acme/", near)                            # the machine's own certificate
            pass_ = re.search(r"set \$\w+ [^;]+;|proxy_pass [^;]+;", far).group(0)
            self.assertIn(pass_, near)
            self.assertIn("return 301 https://%s.example.org" % word, blocks[word + ".sh3.home"])
        self.assertNotIn("git-public.sh3.home", blocks)                 # one address of its own: only sent on
        self.assertEqual(origins, ["https://paperless-public.sh3.home,http://%s.onion" % ("a" * 56)])
        # a VPN group's rule for the public name counts here too: refused at one, refused at the other
        n["node"]["reverse-proxy"]["access"] = {"names": {"paste.example.org": [], "pay.example.org": ["10.8.9.0/24"]},
                                                "others": ["10.8.7.0/24"]}
        blocks, _ = nginx_of("public-groups", ".example.org")
        refused = {b: re.findall(r"deny (10\.8\.[79]\.\S+);", blocks[b]) for b in blocks}
        for word, want in (("paste", []), ("pay", ["10.8.9.0/24"]), ("paperless", ["10.8.7.0/24"])):
            self.assertEqual((refused[word + "-public.sh3.home"], refused[word + ".example.org"]), (want, want), word)
        del n["node"]["reverse-proxy"]["access"]
        # a name inside the network leads there directly already
        for case, end in (("none", ""), ("inside", ".home")):
            blocks, origins = nginx_of(case, end)
            self.assertFalse([b for b in blocks if "-public" in b], case)
            self.assertEqual(origins, ["http://%s.onion" % ("a" * 56)])

    def test_the_bundle_says_which_module_each_container_is_of(self):
        from kiwimodules import machine as machmod, modules as modmod, profiles
        mm = machmod.load(self.write("owner", SH3_CLIENT))
        ms = modmod.discover()
        profile = profiles.discover()[mm.role]
        resolver.resolve_settings(profile, mm, ms)
        b = modmod.Renderer(ms).render(resolver.stack_spec(mm, profile, mm.dns_records))
        self.assertEqual(sorted(b.service_modules), sorted(b.services))       # every container, by its name
        self.assertEqual(b.service_modules[next(s for s in b.services if s.endswith("-nginx"))], "reverse-proxy")
        self.assertEqual(b.service_modules[next(s for s in b.services if s.endswith("-vpn-client"))], "vpn-client")

    def test_a_command_word_with_spaces_or_quotes_stays_one_word_in_the_quadlet(self):
        from kiwimodules import quadlet
        units, _env = quadlet.from_compose_with_env({"services": {"x": {"image": "img", "container_name": "x",
            "command": ["serve", "--map", '{"a b": {"c": "d"}}', "--name", "50% off"]}}}, "net")
        execline = [l for l in units["x.container"].splitlines() if l.startswith("Exec=")][0]
        self.assertEqual(execline, 'Exec=serve --map "{\\"a b\\": {\\"c\\": \\"d\\"}}" --name "50%% off"')
        self.assertEqual(shlex.split(execline[5:].replace("%%", "%")), ["serve", "--map", '{"a b": {"c": "d"}}', "--name", "50% off"])
        # an empty word stays one word (an empty --id-onion vanished and the sign-up stopped, 19 Nov 2026)
        units, _env = quadlet.from_compose_with_env({"services": {"x": {"image": "img", "container_name": "x",
            "command": ["serve", "--id-onion", "", "--listen", "0.0.0.0:8080"]}}}, "net")
        execline = [l for l in units["x.container"].splitlines() if l.startswith("Exec=")][0]
        self.assertEqual(shlex.split(execline[5:]), ["serve", "--id-onion", "", "--listen", "0.0.0.0:8080"])

    def test_nextcloud_reads_both_clients_as_written(self):
        secret, client, issuer = "it's a $value", "name $one", "https://id.home/a?$two"
        n = json.loads(json.dumps(SH3))
        for prefix in ("", "public_"):
            for key, v in (("client", client), ("issuer", issuer), ("secret", secret)):
                n["node"]["cloud"][prefix + "accounts_" + key] = v
        out = self.render("cloud-quoted", n)
        script = read(out, "kiwi/cloud-accounts.sh")
        self.assertEqual(script.count("--clientid=" + shlex.quote(client)), 2)
        self.assertEqual(script.count("--discoveryuri=" + shlex.quote(issuer)), 2)
        r = subprocess.run(["bash", "-uc", '. "$1"; printf "%s\\n" "$KIWI_SECRET" "$KIWI_PUBLIC_SECRET"', "sh",
                            os.path.join(out, "kiwi/cloud-accounts.env")], capture_output=True, text=True)
        self.assertEqual(r.stdout.splitlines(), [secret, secret], r.stderr)

    def test_nextcloud_signs_people_in_with_the_networks_accounts(self):
        n = json.loads(json.dumps(SH3))
        n["node"]["cloud"] = dict(n["node"].get("cloud") or {}, accounts_client="cloud-sh3", accounts_secret="golden-oidc-secret",
                                  accounts_issuer="https://id.example.org/oauth2/openid/cloud-sh3")
        out = self.render("cloud-accounts", n)
        with open(os.path.join(out, "kiwi", "cloud-accounts.sh")) as f:
            sh = f.read()
        self.assertIn("occ_secret user_oidc:provider accounts --clientid=cloud-sh3", sh)
        self.assertIn("exec -e KIWI_SECRET", sh)                                     # the secret: not on a command line here
        self.assertNotIn('--clientsecret="$KIWI_SECRET" \\', sh)
        # nobody becomes a local user of Nextcloud by having the same name
        self.assertIn("occ_set config:system:set user_oidc soft_auto_provision --type=boolean --value=false", sh)
        self.assertIn("https://id.example.org/oauth2/openid/cloud-sh3/.well-known/openid-configuration", sh)
        self.assertNotIn("golden-oidc-secret", sh)                                 # in the unit's environment file only
        with open(os.path.join(out, "kiwi", "cloud-accounts.env")) as f:
            self.assertEqual(f.read().strip(), "KIWI_SECRET=golden-oidc-secret")
        self.assertTrue(os.path.isfile(os.path.join(out, "host-units", "kn-cloud-accounts.service")))
        with open(os.path.join(out, "host-units", "kn-cloud-accounts.service")) as f:
            self.assertNotIn("EnvironmentFile", f.read())                         # systemd may not read the home folder
        self.assertIn("/home/user/docker/kiwi/cloud-accounts.env", sh)
        r = subprocess.run(["bash", "-n", os.path.join(out, "kiwi", "cloud-accounts.sh")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        plain = self.render("cloud-plain", SH3)
        for path in ("kiwi/cloud-accounts.sh", "kiwi/cloud-accounts.env", "host-units/kn-cloud-accounts.service"):
            self.assertFalse(os.path.exists(os.path.join(plain, path)), path)

    def test_paperless_signs_people_in_with_the_networks_accounts(self):
        n = json.loads(json.dumps(SH3))
        n["node"]["modules"] = ["vpn-client", "reverse-proxy", "paperless"]
        n["node"].pop("preset", None); n["node"].pop("cloud", None)
        n["node"]["paperless"] = {"admin_password": "golden-paperless", "accounts_client": "paperless-sh3",
                                  "accounts_secret": "golden-oidc", "accounts_issuer": "https://id.example.org/oauth2/openid/paperless-sh3"}
        out = self.render("paperless-accounts", n)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            env = yaml.safe_load(f)["services"]["kn-paperless"]["environment"]
        prov = json.loads(next(e for e in env if e.startswith("PAPERLESS_SOCIALACCOUNT_PROVIDERS=")).split("=", 1)[1])
        app = prov["openid_connect"]["APPS"][0]
        self.assertEqual((app["provider_id"], app["client_id"], app["settings"]["server_url"]),
                         ("accounts", "paperless-sh3", "https://id.example.org/oauth2/openid/paperless-sh3"))
        self.assertIn("PAPERLESS_APPS=allauth.socialaccount.providers.openid_connect", env)
        self.assertIn("REQUESTS_CA_BUNDLE=/usr/src/paperless/kiwi-ca-bundle.pem", env)
        self.assertTrue(os.path.isfile(os.path.join(out, "kn-paperless", "init", "10-kiwi-ca.sh")))
        # a new person lands in the group "accounts", which the host unit makes: not the workflows
        self.assertIn("PAPERLESS_SOCIAL_ACCOUNT_DEFAULT_GROUPS=accounts", env)
        with open(os.path.join(out, "kiwi", "paperless-accounts.sh")) as f:
            script = f.read()
        self.assertIn('get_or_create(name="accounts")', script)
        self.assertIn('exclude(content_type__model__startswith="workflow")', script)
        # The tables exist a little before the first admin. Run the program given to manage.py at both moments.
        models = mock.MagicMock()
        py = script.split("py='\n")[1].split("\n'\n")[0]
        with mock.patch.dict(sys.modules, {"django.contrib.auth.models": models, "documents.data_models": models, "documents.models": models}):
            models.Group.objects.get_or_create.return_value = (mock.Mock(), True)
            first = models.User.objects.filter.return_value.order_by.return_value.first
            first.return_value = None
            with self.assertRaises(SystemExit) as stopped:
                exec(py, {})
            self.assertEqual(stopped.exception.code, 1)
            models.Group.objects.get_or_create.assert_not_called()
            first.return_value = mock.Mock(username="admin")
            models.Workflow.objects.filter.return_value.exists.return_value = False
            models.Document.objects.filter.return_value.update.return_value = 0
            exec(py, {})
            models.Document.objects.filter.return_value.update.assert_called_once_with(owner=first.return_value)
            self.assertEqual(models.WorkflowAction.objects.create.call_args.kwargs["assign_owner"], first.return_value)
        self.assertTrue(os.path.isfile(os.path.join(out, "host-units", "kn-paperless-accounts.service")))

    def test_immich_signs_people_in_with_the_networks_accounts(self):
        n = json.loads(json.dumps(SH3))
        n["node"]["modules"] = ["vpn-client", "reverse-proxy", "immich"]
        n["node"].pop("preset", None); n["node"].pop("cloud", None)
        n["node"]["immich"] = {"db_password": "golden-immich", "accounts_client": "immich-sh3", "accounts_secret": "golden-oidc",
                               "accounts_issuer": "https://id.example.org/oauth2/openid/immich-sh3"}
        out = self.render("immich-accounts", n)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            immich = yaml.safe_load(f)["services"]["kn-immich"]
        self.assertIn("NODE_EXTRA_CA_CERTS=/kiwi-ca/kiwiCA.crt", immich["environment"])
        self.assertTrue(os.path.isfile(os.path.join(out, "host-units", "kn-immich-accounts.service")))
        with open(os.path.join(out, "kiwi", "immich-accounts.sh")) as f:
            script = f.read()
        self.assertIn("-v client=immich-sh3", script)
        self.assertIn("mobile=https://immich.sh3.home/api/oauth/mobile-redirect", script)
        self.assertNotIn("golden-oidc", script)                   # the secret is in the root-only env file
        with open(os.path.join(out, "kiwi", "immich-accounts.env")) as f:
            self.assertIn("KIWI_SECRET=golden-oidc", f.read())

    def test_setup_runs_again_after_a_slow_start(self):
        login = {"accounts_client": "app", "accounts_secret": "app-secret", "accounts_issuer": "https://id.home/app"}
        n = dict(SH3, node={"modules": ["vpn-client", "reverse-proxy", "immich", "paperless"], "immich": login, "paperless": login,
                            "reverse-proxy": TLS})
        out = self.render("slow", n)
        for name in ("immich-admin", "immich-accounts", "paperless-accounts"):
            unit = read(out, "host-units/kn-%s.service" % name)
            self.assertIn("Restart=on-failure\nRestartSec=300", unit)
        script = read(out, "kiwi/immich-admin.sh").replace("/home/user/docker", out).replace("{1..1000}", "1")
        # it runs and does not answer: tried again. It does not run here (switched off, or kept for another machine): no failure, or
        # its unit would fail and start for good
        for runs, rc, said in (("true", 1, "Immich does not answer"), ("false", 0, "Immich does not run here now")):
            fake = "sleep() { :; }\npodman() { [ \"$1\" = inspect ] && { echo %s; return; }; return 1; }\n" % runs
            r = subprocess.run(["bash", "-c", fake + script], capture_output=True, text=True)
            self.assertEqual((r.returncode, said in r.stdout + r.stderr), (rc, True), r.stderr)
        n["node"]["runtime"] = "docker"
        docker = self.render("slow-docker", n)
        for name in ("immich-admin", "immich-accounts"):
            self.assertIn("systemctl restart kn-immich.service", read(out, "kiwi/%s.sh" % name))
            self.assertIn("docker restart kn-immich", read(docker, "kiwi/%s.sh" % name))

    def test_immich_starts_again_when_a_new_database_version_left_its_index_out(self):
        """PostgreSQL 14 to 19 (tried on a real one, 22 Dec 2026): the image takes the data along without Immich's search index,
        which Immich makes at its own start only. The stand-in answers as the containers do."""
        n = json.loads(json.dumps(SH3))
        n["node"]["modules"] = ["vpn-client", "reverse-proxy", "immich"]
        n["node"].pop("preset", None); n["node"].pop("cloud", None)
        out = self.render("immich-index", n)
        services = yaml.safe_load(read(out, "docker-compose.yml"))["services"]
        self.assertTrue(services["kn-immich-db"]["image"].endswith("-upgrade"))       # it opens an older version's data, a backup's too
        self.assertEqual(services["kn-immich-db"]["healthcheck"]["start_period"], "900s")
        base = tempfile.mkdtemp(dir=self.tmp)
        log, env = os.path.join(base, "log"), os.path.join(base, "immich-admin.env")
        shutil.copy(os.path.join(out, "kiwi", "immich-admin.env"), env)
        with open(os.path.join(base, "podman"), "w") as f:
            f.write('#!/bin/sh\necho "$*" >> %s\ncase "$*" in *"immich node "*) cat >/dev/null; echo "$ANSWER" ;; *psql*) [ -n "$INDEX" ] || exit 2; echo "$INDEX" ;; esac\n' % log)
        os.chmod(os.path.join(base, "podman"), 0o755)
        os.symlink("podman", os.path.join(base, "systemctl"))
        script = re.sub(r"^set -a; \. \S+", "set -a; . " + env, read(out, "kiwi/immich-admin.sh"), flags=re.M)

        def run(answer, index):
            open(log, "w").close()
            r = subprocess.run(["bash", "-c", script], env=dict(os.environ, PATH=base + ":" + os.environ["PATH"], ANSWER=answer, INDEX=index),
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
            self.assertEqual(r.returncode, 0, r.stdout)
            with open(log) as f:
                return r.stdout, f.read()
        for answer in ("there", "made"):
            said, did = run(answer, "0")
            self.assertIn("restart kn-immich.service\n", did)
            self.assertIn("search index anew", said)
            for index in ("1", ""):                               # it is there, or the database does not say: nothing restarts
                said, did = run(answer, index)
                self.assertNotIn("restart", did)
        self.assertRegex(did, r"exec kn-immich-db find /var/lib/postgresql/data -maxdepth 1 -name \[0-9\]\[0-9\]\.bak -mtime \+14 -exec rm -rf")
        self.assertNotIn("golden", did)

    def test_vaultwarden_signs_people_in_with_the_networks_accounts(self):
        n = json.loads(json.dumps(SH3))
        n["node"]["modules"] = ["vpn-client", "reverse-proxy", "vault"]
        n["node"].pop("preset", None); n["node"].pop("cloud", None)
        out = self.render("vault-plain", n)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            plain = yaml.safe_load(f)["services"]["kn-vault"]
        self.assertFalse(any(e.startswith("SSO_") for e in plain["environment"]))
        self.assertNotIn("entrypoint", plain)
        n["node"]["vault"] = {"accounts_client": "vault-sh3", "accounts_secret": "golden-oidc",
                              "accounts_issuer": "https://id.example.org/oauth2/openid/vault-sh3"}
        out = self.render("vault-accounts", n)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            vault = yaml.safe_load(f)["services"]["kn-vault"]
        env = vault["environment"]
        for e in ("SSO_ENABLED=true", "SSO_ONLY=false", "SSO_CLIENT_ID=vault-sh3", "SSO_PKCE=false", "SSO_SIGNUPS_MATCH_EMAIL=false",
                  "SSO_AUTHORITY=https://id.example.org/oauth2/openid/vault-sh3"):
            self.assertIn(e, env)
        self.assertEqual(vault["entrypoint"], ["/kiwi-start.sh"])
        start = os.path.join(out, "kn-vault-kiwi", "kiwi-start.sh")
        self.assertTrue(os.path.isfile(start))
        with open(start) as f:
            self.assertIn("exec /start.sh", f.read())
        self.assertTrue(any(v.endswith(":/kiwi-start.sh:ro,z") for v in vault["volumes"]))

    def test_jabber_has_a_sign_up_page_with_the_ways_chosen(self):
        n = json.loads(json.dumps(SH3))
        n["node"]["modules"] = ["vpn-client", "reverse-proxy", "xmpp"]
        n["node"].pop("preset", None); n["node"].pop("cloud", None)
        n["node"]["xmpp"] = {"xmpp_domain": "chat.example.org", "separate": True, "admin_password": "golden-xmpp",
                             "invites": True, "requests": True, "registration": True, "admins": ["ben"]}
        n["node"].setdefault("reverse-proxy", {}).update(public=True, via="10.8.0.1",
                                                         access={"admin": ["10.9.5.0/24"]})    # a group without the admin pages
        out = self.render("xmpp-join", n)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            join = yaml.safe_load(f)["services"]["kn-xmpp-join"]
        pages = json.loads(join["command"][join["command"].index("--ejabberd") + 1])
        self.assertEqual(pages["jabber.sh3.home"]["api"], "http://kn-vpn-client:5281/api")      # the internal instance
        self.assertEqual(pages["chat.example.org"]["api"], "http://kn-xmpp-public:5281/api")    # the public one
        self.assertEqual(pages["chat.example.org"]["host"], "chat.example.org")
        self.assertEqual([p["admins"] for p in pages.values()], [["ben"], ["ben"]])             # no code makes an admin's address
        # each page is called after its own service: the internal one never after the public name
        self.assertEqual((pages["jabber.sh3.home"]["brand"], pages["chat.example.org"]["brand"]), ("jabber.sh3.home", "chat.example.org"))
        self.assertEqual(join["command"][join["command"].index("--ways") + 1], "invites,requests,captcha")
        for conf in ("ejabberd.yml", "ejabberd-public.yml"):
            with open(os.path.join(out, "kn-xmpp", conf)) as f:
                e = yaml.safe_load(f)
            api = [x for x in e["listen"] if x["port"] == 5281][0]
            self.assertEqual(api["request_handlers"], {"/api": "mod_http_api"})
            self.assertEqual(e["api_permissions"]["kiwi sign-up page"]["what"], ["register", "check_account"])
        with open(os.path.join(out, "kn-nginx", "nginx.conf")) as f:
            nginx = f.read()
        self.assertEqual(nginx.count("set $join http://kn-xmpp-join:8080;"), 2)    # the VPN's name and the public one
        self.assertIn("return 302 /join;", nginx)
        self.assertTrue(os.path.isfile(os.path.join(out, "kn-xmpp", "join", "terms.txt")))
        # ejabberd's own sign-up page leads to the one page; its admin panel answers the VPN only
        for site in nginx.split("server_name ")[1:]:
            if site.startswith(("jabber.sh3.home;", "chat.example.org;")):
                self.assertIn("location ^~ /register {\n            return 302 /join;", site)
                # ejabberd's admin panel: the group without the admin pages first refused, then the VPN only
                self.assertRegex(site, r"location \^~ /admin \{\n\s+default_type text/plain;\n\s+if \(\$kiwi_outside\) \{ return 403 [^\n]+"
                                       r"\n\s+#[^\n]*\n\s+deny 10\.9\.5\.0/24;\n\s+allow 10\.[0-9./]+; deny all;"
                                       r"\n\s+set \$backend \S+;\n\s+proxy_pass")
                self.assertNotIn("deny 10.9.5.0/24", site.split("location ^~ /admin", 1)[0])    # the rest of the site is theirs
        # only the open way: the same one page, with the picture test only
        n["node"]["xmpp"].update(invites=False, requests=False)
        out = self.render("xmpp-open", n)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            join = yaml.safe_load(f)["services"]["kn-xmpp-join"]
        self.assertEqual(join["command"][join["command"].index("--ways") + 1], "captcha")
        with open(os.path.join(out, "kn-nginx", "nginx.conf")) as f:
            self.assertNotIn("/register/", f.read())

    def test_fail2ban_on_a_master_never_bans_the_networks_own_addresses(self):
        m = TestRender.public_hub(self)
        m["master"] = dict(m["master"], modules=list(m["master"].get("modules") or
                           ["vpn-client", "vpn-server", "dns", "tor", "reverse-proxy", "nostr-relay", "hub"]) + ["fail2ban"])
        out = self.render("hub-f2b-own", m)
        units = os.path.join(out, "host-units")
        self.assertTrue(os.path.isfile(os.path.join(units, "kn-fail2ban-own.timer")))
        with open(os.path.join(units, "kn-fail2ban-own.service")) as f:
            self.assertIn("/bin/sh /home/user/docker/kiwi/fail2ban-own.sh", f.read())
        with open(os.path.join(out, "kiwi", "fail2ban-own.sh")) as f:
            sh = f.read()
        self.assertIn("km-vpn-server wg show wg0 dump", sh)
        self.assertIn("addignoreip", sh)
        self.assertIn("{{.State.StartedAt}}", sh)
        r = subprocess.run(["sh", "-n", os.path.join(out, "kiwi", "fail2ban-own.sh")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_the_networks_own_addresses_are_read_whole_ipv6_too(self):
        """The rendered script's reading part, with a stand-in for the container runtime and every awk there is here."""
        m = TestRender.public_hub(self)
        m["master"] = dict(m["master"], modules=list(m["master"].get("modules") or
                           ["vpn-client", "vpn-server", "dns", "tor", "reverse-proxy", "nostr-relay", "hub"]) + ["fail2ban"])
        m["dns_records"] = [["10.8.0.6", "m1.home"], ["10.8.0.25", "sh3.home"], ["10.8.0.9", "min.home"]]
        with open(os.path.join(self.render("hub-f2b-own6", m), "kiwi", "fail2ban-own.sh")) as f:
            sh = f.read()
        ours = sh.split('machines=" ', 1)[1].split(' "', 1)[0].split()
        self.assertGreater(len(ours), 2)
        peers = [("203.0.113.7:51820", ours[0]), ("[2001:db8:1::7]:51820", ours[1]), ("(none)", ours[2]),
                 ("198.51.100.10:51820", "192.0.2.10")]             # (the last one is a device, no machine)
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "dump"), "w") as f:
                f.write("private\tpublic\t51820\toff\n" + "".join("key\tpsk\t%s\t%s/32\t0\t0\t0\toff\n" % p for p in peers))
            reading = "rt=runtime\nruntime() { cat %s; }\n" % shlex.quote(os.path.join(tmp, "dump")) \
                + sh[sh.index('machines="'):sh.index("# the nodes it hands")] + 'echo "$now"\n'
            for awk in ("awk", "gawk", "mawk", "busybox awk"):
                if not shutil.which(awk.split()[0]):
                    continue
                with self.subTest(awk=awk):
                    r = subprocess.run(["sh", "-c", ("" if awk == "awk" else 'awk() { %s "$@"; }\n' % awk) + reading],
                                       capture_output=True, text=True, timeout=20)
                    self.assertEqual((r.stdout.split(), r.stderr), (["2001:db8:1::7", "203.0.113.7"], ""))

    def test_a_public_node_bans_wrong_logins_in_nginx(self):
        n = json.loads(json.dumps(SH3))
        n["node"]["modules"] = ["vpn-client", "reverse-proxy", "git", "vault", "fail2ban"]
        n["node"].pop("preset", None); n["node"].pop("cloud", None)
        n["node"]["git"] = {"git_hostname": "git.example.org", "admin_password": "golden-git-pass"}
        n["node"].setdefault("reverse-proxy", {}).update(public=True, via="10.8.0.1")
        out = self.render("f2b-node", n)
        f2b = os.path.join(out, "kn-fail2ban", "config", "fail2ban")
        with open(os.path.join(f2b, "jail.d", "kiwi.local")) as f:
            jail = f.read()
        # behind the master a ban is nginx's, never a firewall rule that would only ever see the master
        self.assertNotIn("chain    = FORWARD", jail)
        self.assertIn("[kiwi-git]", jail)
        self.assertIn("[kiwi-vault]", jail)
        self.assertNotIn("[kiwi-cloud]", jail)                                   # not on this machine
        git = jail[jail.index("[kiwi-git]"):]
        self.assertIn("action   = kiwi-nginx-deny", git[:400])
        self.assertIn("logpath  = /kiwi-apps/git.log", git[:400])
        self.assertIn("from <HOST>", git[:400])
        limit = jail[jail.index("[nginx-limit-req]"):jail.index("[kiwi-nginx-refused]")]
        self.assertIn("findtime = 5m\nmaxretry = 600", limit)                   # floods, not page loads
        # the master's door: an address that keeps on opening more connections than it lets through
        door = jail[jail.index("[kiwi-nginx-door]"):]
        self.assertIn('limiting connections by zone "kiwi_door", client: <HOST>,', door[:700])
        self.assertIn("maxretry = 300", door[:700])
        # gentle, as others ship it (fail2ban, Debian, YunoHost, mailcow): no ban for a 400, sshd's
        # failed logins only, never a home address, short bans that grow, Forgejo's own count
        self.assertNotIn("[nginx-bad-request]", jail)
        self.assertIn("mode     = normal", jail)
        self.assertIn("192.168.0.0/16 fc00::/7", jail)
        self.assertIn("bantime  = 10m\nbantime.increment = true\nbantime.maxtime = 1w", jail)
        self.assertIn("maxretry = 10", git[:500])
        self.assertIn("maxretry = 5", jail[jail.index("[recidive]"):])
        with open(os.path.join(f2b, "filter.d", "kiwi-nginx-refused.conf")) as f:
            refused = f.read()
        self.assertIn("ignoreregex = ^<HOST> -[^\"]*\"[A-Z]+ /(?:remote\\.php|ocs", refused)
        with open(os.path.join(out, "kn-nginx", "nginx.conf")) as f:
            self.assertIn('~^/remote\\.php/(?:dav|webdav)/ "";', f.read())          # sync clients are not limited
        self.assertTrue(os.path.isfile(os.path.join(f2b, "action.d", "kiwi-nginx-deny.conf")))
        self.assertTrue(os.path.isfile(os.path.join(f2b, "filter.d", "kiwi-app.conf")))
        units = os.path.join(out, "host-units")
        for u in ("kn-f2b-tap.service", "kn-nginx-banned.path", "kn-nginx-banned.service"):
            self.assertTrue(os.path.isfile(os.path.join(units, u)), u)
        # the network's own addresses: asked of the master, which sees the tunnels
        self.assertTrue(os.path.isfile(os.path.join(units, "kn-fail2ban-own.timer")))
        with open(os.path.join(out, "kiwi", "fail2ban-own.sh")) as f:
            own = f.read()
        self.assertIn("kn-vpn-client wget -q -T 10 -O - http://10.8.0.1/.well-known/kiwi-own", own)
        self.assertNotIn("wg show", own)
        with open(os.path.join(f2b, "..", "..", "init", "51-kiwi-files")) as f:
            init = f.read()
        self.assertIn("touch /config/log/fail2ban/fail2ban.log", init)       # recidive's file, or fail2ban stops
        self.assertIn("rm -f /kiwi-banned/*.map", init)                      # nobody stays locked out by a jail gone
        with open(os.path.join(f2b, "action.d", "kiwi-nginx-deny.conf")) as f:
            self.assertIn("/kiwi-banned/<name>.map", f.read())                # one list per jail: one unban lifts one ban
        with open(os.path.join(units, "kn-nginx-banned.service")) as f:
            self.assertIn("StartLimitIntervalSec=0", f.read())
        self.assertIn("touch /kiwi-apps/git.log", init)
        with open(os.path.join(out, "kiwi", "f2b-tap.sh")) as f:
            tap = f.read()
        self.assertIn("tap git kn-git '' 'Failed authentication attempt|", tap)
        r = subprocess.run(["sh", "-n", os.path.join(out, "kiwi", "f2b-tap.sh")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(out, "kn-nginx", "nginx.conf")) as f:
            nginx = f.read()
        self.assertIn("include /etc/nginx/banned/*.map;", nginx)
        block = nginx[nginx.index("server_name git.example.org;") - 400:nginx.index("server_name git.example.org;")]
        self.assertIn("if ($kiwi_banned) {", block)
        self.assertIn("map $uri $kiwi_limit_key", nginx)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            svcs = yaml.safe_load(f)["services"]
        self.assertIn("/home/user/docker/kn-nginx/banned:/etc/nginx/banned:ro,z", svcs["kn-nginx"]["volumes"])
        self.assertIn("/home/user/docker/kn-nginx/banned:/kiwi-banned:z", svcs["kn-fail2ban"]["volumes"])
        self.assertIn("/home/user/docker/kn-fail2ban/apps:/kiwi-apps:z", svcs["kn-fail2ban"]["volumes"])
        env = "\n".join(svcs["kn-git"]["environment"])
        self.assertIn("FORGEJO__security__REVERSE_PROXY_TRUSTED_PROXIES=", env)
        # not asked for: a node whose sites strangers reach gets it anyway
        n["node"]["modules"] = ["vpn-client", "reverse-proxy", "git"]
        n["node"].pop("vault", None)
        out = self.render("f2b-node-implied", n)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            self.assertIn("kn-fail2ban", yaml.safe_load(f)["services"])

    def test_the_mesh_part_says_its_range_and_routes_nothing_into_a_container(self):
        """A machine moved from vpn-client to the mesh part: its stack says the mesh range with no container
        to route it through, so kiwi-stack takes the old route into the VPN client away (lab, 8 Dec 2026)."""
        m = json.loads(json.dumps(SH3))
        m["node"]["modules"] = ["mesh", "reverse-proxy"]
        m["node"].pop("preset", None)
        for k in ("cloud", "vault"):
            m["node"].pop(k, None)
        out = self.render("sh3-mesh", m)
        with open(os.path.join(out, "stack.sh")) as f:
            stack = f.read()
        self.assertRegex(stack, r"KS_STACK_MESH_SUBNET='?10\.\d+\.0\.0/16'?\nKS_STACK_MESH_VIA=''")
        # not a gateway: its WireGuard peers carry the VPN subnet only, and nothing goes into another table
        mesh = read(out, "kiwi/mesh.sh")
        self.assertIn("AllowedIPs=$allowed\n", mesh)
        self.assertNotIn("0.0.0.0/0", mesh)
        self.assertNotIn("Table=128", mesh)

    def test_control_is_for_the_mesh_and_a_node_takes_ssh_from_it(self):
        m = json.loads(json.dumps(SH3))
        m["node"]["modules"] = ["vpn-client", "reverse-proxy", "control"]
        m["node"].pop("preset", None)
        for k in ("cloud", "vault"):
            m["node"].pop(k, None)
        m["node"]["control"] = {"allow_from": "192.168.0.0/16"}
        m["admin"] = dict(m.get("admin") or {}, ssh_port=41022)
        out = self.render("sh3-control", m)
        with open(os.path.join(out, "kn-nginx", "nginx.conf")) as f:
            conf = f.read()
        site = conf[conf.index("server_name control.sh3.home"):]
        self.assertIn("allow 10.8.0.0/16;", site)
        self.assertIn("allow 192.168.0.0/16;", site)
        self.assertIn("deny all;", site)
        # the agents' reports are signed and need no address rule: the control node's own machine reports
        # from the stack's network, which the rule above does not know
        report = site[site.index("location = /api/report"):]
        report = report[:report.index("}")]
        self.assertIn("allow all;", report)
        # an init collects its finished background SSH connections (the lab, 12 Dec 2026: 2042 zombies after three days)
        compose = read(out, "docker-compose.yml")
        svc = compose[compose.index("kn-control:"):]
        self.assertIn("init: true", svc[:svc.index("environment:")])
        # its open store in the machine's memory: an update keeps it open, a reboot closes it (12 Dec 2026)
        self.assertIn("KIWI_STORE_RAM=/store-ram", svc)
        self.assertIn("/dev/shm/kn-control:/store-ram:Z", svc)
        import yaml
        parsed = yaml.safe_load(compose)["services"]["kn-control"]
        self.assertEqual(parsed["x-kiwi-host-dirs"], ["/dev/shm/kn-control"])
        from kiwimodules import quadlet
        units = quadlet.from_compose({"services": {"kn-control": {"image": "x", "x-kiwi-host-dirs": ["/dev/shm/kn-control"]}}})
        text = "".join(units.values()) if isinstance(units, dict) else str(units)
        self.assertIn("ExecStartPre=/usr/bin/install -d -m 0700 /dev/shm/kn-control", text)
        self.assertIn("proxy_pass", report)
        # and so are a person's computer's, from any VPN group it is in (a pentest system's has no admin pages)
        # and so are a machine's requests for the pieces it should run (kiwi-server's engine): signed with its
        # key, the secrets among them sealed for it (the proxy answered 403, a lab, 7 Dec 2026)
        # and a new machine's first contact, with its install media's own key (kiwi-server's machineagent.first_key)
        # and a phone's question for its site's gateway node, signed with its WireGuard config's own key (kiwi-server's near.py)
        # and the question of the control node and its spare which of them is in charge, over the LAN too (the lab, 25 Dec 2026:
        # 403, and with the VPN away the automatic jobs stopped)
        for where in ("location = /api/client-report", "location ^~ /api/client/", "location ^~ /api/pieces/",
                      "location = /api/agent/first-key", "location = /api/device/near", "location = /api/charge"):
            client = site[site.index(where):]
            client = client[:client.index("}")]
            self.assertIn("allow all;", client)
            self.assertIn("proxy_pass", client)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            svcs = yaml.safe_load(f)["services"]
        self.assertIn("/home/user/docker/kn-control:/fleet:Z", svcs["kn-control"]["volumes"])
        self.assertIn("KIWI_CONTROL_HOST=sh3", svcs["kn-control"]["environment"])
        self.assertEqual(svcs["kn-control"]["tmpfs"], ["/run/kiwi:size=2048m,mode=0700"])    # the open store lives in RAM
        self.assertIn("--wait", svcs["kn-control"]["command"])
        with open(os.path.join(out, "kn-vpn-client", "post-rules.txt")) as f:
            rules = f.read()
        self.assertIn("--dport 22 -j DNAT --to-destination 172.128.0.1:41022", rules)   # follows admin.ssh_port
        m["node"]["vpn-client"] = dict(m["node"].get("vpn-client") or {}, mesh_ssh=False)
        with open(os.path.join(self.render("sh3-nossh", m), "kn-vpn-client", "post-rules.txt")) as f:
            self.assertNotIn("--dport 22 ", f.read())

    def test_a_spare_control_node_has_the_control_pages_name_and_rules(self):
        """control-spare (backlog 16): its own page, and the control page's name with the same rules, so that it answers there
        from the moment it took over; the control node's container and folder; never beside the control node."""
        m = json.loads(json.dumps(SH3))
        m["node"].pop("preset", None)
        for k in ("cloud", "vault"):
            m["node"].pop(k, None)
        m["node"]["modules"] = ["vpn-client", "reverse-proxy", "control"]
        m["node"]["control"] = {"control_hostname": "control.home", "controller_lans": ["192.168.0.0/24"]}
        control = self.render("control", m)
        conf = {"control": read(control, "kn-nginx/nginx.conf")}
        m["node"].pop("control")
        m["node"]["modules"] = ["vpn-client", "reverse-proxy", "control-spare"]
        m["node"]["control-spare"] = {"control_hostname": "control.home", "spare_hostname": "control-spare.home", "controller_lans": ["192.168.0.0/24"]}
        from unittest import mock
        seen = []
        real = modules.Renderer.render
        with mock.patch.object(modules.Renderer, "render", lambda r, spec, *a, **k: (seen.append((r, spec)), real(r, spec, *a, **k))[1]):
            spare = self.render("spare", m)
        conf["spare"] = read(spare, "kn-nginx/nginx.conf")

        def site(which, name):
            # (the last site of the file ends with the brace of http { } too)
            return conf[which].split("server_name %s;" % name, 1)[1].split("\n    server {", 1)[0].split("# Kiwi")[0].split("\n}")[0].rstrip()
        self.assertEqual(site("spare", "control.home"), site("control", "control.home"))
        self.assertEqual(site("spare", "control-spare.home"), site("control", "control.home"))
        self.assertIn("deny all;", site("spare", "control-spare.home"))
        # both are in every list of the machine's names, and closed to the groups without the admin pages
        renderer, spec = seen[0]
        for names in (renderer.service_names(spec), renderer.admin_names(spec)):
            self.assertLessEqual({"control.home", "control-spare.home"}, set(names))
        # the same container, folder and memory; it is told that it waits
        c, w = (yaml.safe_load(read(d, "docker-compose.yml"))["services"]["kn-control"] for d in (control, spare))
        for k in ("container_name", "image", "volumes", "tmpfs", "restart", "healthcheck", "x-kiwi-host-dirs", "init"):
            self.assertEqual(w[k], c[k], k)
        self.assertEqual(c["command"][:4], w["command"][:4])
        self.assertIn("KIWI_CONTROL_SPARE=1", w["environment"])
        self.assertNotIn("KIWI_CONTROL_SPARE=1", c["environment"])
        self.assertEqual(set(c["environment"]) - set(w["environment"]) - {e for e in c["environment"] if e.startswith(
            ("KIWI_BRAND=", "KIWI_ACCENT=", "KIWI_ABOUT=", "KIWI_CONTACT="))}, set())
        # without the names kiwi-server gives it: its own only
        m["node"]["control-spare"] = {}
        alone = read(self.render("alone", m), "kn-nginx/nginx.conf")
        self.assertIn("server_name control-spare.sh3.home;", alone)
        self.assertEqual(alone.count("# Kiwi spare control node"), 1)
        m["node"]["modules"] = ["vpn-client", "reverse-proxy", "control", "control-spare"]
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["render", self.write("both", m), "-o", os.path.join(self.tmp, "both")]), 1)
        self.assertIn("control and control-spare are not for one machine: both run kn-control", err.getvalue())

    def test_controller_lans_lock_no_page_without_a_vpn(self):
        """There the local network is the page's own way in, and from a controller's LAN the page takes a token only."""
        for module in ("control", "control-spare"):
            for apps in (["vpn-client"], ["mesh"]):
                spec = modules.StackSpec("node", "sh3.home", apps + ["reverse-proxy", module], docker_dir="/d", domain="home", vpn_ip="10.8.0.5",
                                         module_config={module: {"controller_lans": ["192.168.0.0/24", "192.168.2.0/24"]},
                                                        "vpn-client": MACHINES["gate"]["master"]["vpn-client"]}, files={"mesh/config_a": b"[Interface]\nPrivateKey = x\n"})
                with self.subTest(module=module, apps=apps):
                    self.assertEqual(self.controller_lans(modules.Renderer().render(spec)), "192.168.0.0/24 192.168.2.0/24")
            # vpn: false, alone and with a VPN provider's tunnel: a controller in another LAN keeps its way
            for tunnel in ({}, {"vpn-client": {"vpn_provider": "mullvad", "wireguard_private_key": "golden-mullvad-key", "wireguard_addresses": "10.66.1.2/32"}}):
                for lans, want in ((["192.168.1.0/24", "192.168.2.0/24"], "192.168.2.0/24"), (["192.168.1.0/24"], ""), (["192.168.0.0/23", "192.168.1.7/32"], "192.168.0.0/24"),
                                   (["10.20.0.0/16"], "10.20.0.0/16")):
                    solo = {"name": "solo", "domain": "home", "role": "node", "network": {"dhcp": False, "address": "192.168.1.30/24"}, "seed": "secrets/seed",
                            "dns_records": [["192.168.1.30", "solo.home"]],
                            "node": dict({"vpn": False, "modules": list(tunnel) + ["reverse-proxy", module], "reverse-proxy": dict(TLS),
                                          module: dict({"control_hostname": "control.home", "controller_lans": lans},
                                                       **({"spare_hostname": "control-spare.home"} if module == "control-spare" else {}))}, **tunnel)}
                    with self.subTest(module=module, tunnel=list(tunnel), lans=lans):
                        self.assertEqual(self.controller_lans(TestRender.stack_of(self, solo)[1]), want)

    def controller_lans(self, bundle):
        """The networks that nginx lets in for a controller's token, which are the ones the control node knows."""
        conf = next(t for p, (t, _m) in bundle.files.items() if p.endswith("nginx/nginx.conf"))
        env = yaml.safe_load(bundle.files["docker-compose.yml"][0])["services"]["kn-control"]["environment"]
        lans = next(e for e in env if e.startswith("KIWI_CONTROLLER_LANS=")).partition("=")[2]
        for n in ("192.168.2.0/24", "192.168.0.0/24", "10.20.0.0/16"):
            self.assertEqual("allow %s;" % n in conf, n in lans.split(), n)
        return lans

    def test_the_control_page_is_served_at_its_former_names(self):
        """former_hostnames (kiwi-server fills it in): each a site of its own with the page's rules, in the lists the records, the
        certificate and the access rules are made from; the same at its spare."""
        m = json.loads(json.dumps(SH3))
        m["node"].pop("preset", None)
        for k in ("cloud", "vault"):
            m["node"].pop(k, None)
        for module, own in (("control", "control_hostname"), ("control-spare", "spare_hostname")):
            m["node"]["modules"] = ["vpn-client", "reverse-proxy", module]
            m["node"][module] = {own: "new.home", "controller_lans": ["192.168.0.0/24"], "former_hostnames": "old.home older.home"}
            from unittest import mock
            seen, real = [], modules.Renderer.render
            with mock.patch.object(modules.Renderer, "render", lambda r, spec, *a, **k: (seen.append((r, spec)), real(r, spec, *a, **k))[1]):
                conf = read(self.render("former-" + module, m), "kn-nginx/nginx.conf")

            def site(name):
                return conf.split("server_name %s;" % name, 1)[1].split("\n    server {", 1)[0].split("# Kiwi")[0].split("\n}")[0].rstrip()
            self.assertIn("deny all;", site("new.home"))
            self.assertEqual({site("old.home"), site("older.home")}, {site("new.home")})
            renderer, spec = seen[0]
            for names in (renderer.service_names(spec), renderer.admin_names(spec)):
                self.assertLessEqual({"new.home", "old.home", "older.home"}, set(names))
            m["node"].pop(module)

    def test_the_status_page_is_one_path_without_a_login(self):
        m = json.loads(json.dumps(SH3))
        m["node"]["modules"] = ["vpn-client", "reverse-proxy", "control"]
        m["node"].pop("preset", None)
        for k in ("cloud", "vault"):
            m["node"].pop(k, None)
        out = self.render("sh3-status", m)
        with open(os.path.join(out, "kn-nginx", "nginx.conf")) as f:
            conf = f.read()
        site = conf.split("server_name status.sh3.home;", 1)[1].split("\n    server {", 1)[0]
        self.assertIn("set $backend http://kn-control:8740/start;", site)        # whatever is asked for: the start page
        self.assertIn("location = /status {", site)                                # and the status page, nothing else
        self.assertIn("set $backend http://kn-control:8740/status;", site)
        for path in ("/api/registry", "/.well-known/kiwi"):                       # the same as data, for the apps
            part = site.split("location = %s {" % path, 1)[1].split("}", 1)[0]
            self.assertIn("set $backend http://kn-control:8740/api/registry$is_args$args;", part)
        self.assertIn("set $backend http://kn-control:8740/api/ca;", site.split("location = /api/ca {", 1)[1].split("}", 1)[0])
        # the control part hears who asks from the proxy at each of them, never from the visitor
        self.assertEqual(site.count("proxy_set_header X-Real-IP $remote_addr;"), site.count("proxy_pass $backend;"))
        self.assertEqual(site.count("proxy_pass "), 5)
        m["node"]["control"] = {"about": "Ours: chat, files. # and more", "brand_name": "dlhost", "contact": "a@b.org"}
        with open(os.path.join(self.render("sh3-brand", m), "docker-compose.yml")) as f:
            env = yaml.safe_load(f)["services"]["kn-control"]["environment"]
        self.assertIn("KIWI_ABOUT=Ours: chat, files. # and more", env)        # a sentence with ": " stays a string
        self.assertIn("KIWI_BRAND=dlhost", env)
        m["node"]["control"] = {}
        self.assertNotIn("deny all;", site)                                       # no admin page: the access rules decide
        from kiwimodules import modules
        nx = modules.discover().get("control").nginx
        self.assertEqual([bool(e.get("admin")) for e in nx["servers"]], [False] * 6)  # status, the Internet's, games, the website twice, its files
        # the website: its name and www. to the control part, which knows them from its environment
        m["node"]["control"] = {"website_hostname": "example.org", "website_repo": "https://example.org/site.git",
                                "website_commit": "a" * 40, "website_cdn_hostname": "cdn.example.org"}
        out = self.render("sh3-site", m)
        with open(os.path.join(out, "kn-nginx", "nginx.conf")) as f:
            conf = f.read()
        for name in ("example.org", "www.example.org", "cdn.example.org"):
            self.assertIn("server_name %s;" % name, conf)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            env = yaml.safe_load(f)["services"]["kn-control"]["environment"]
        self.assertIn("KIWI_SITE_HOST=example.org", env)
        self.assertIn("KIWI_SITE_COMMIT=" + "a" * 40, env)
        self.assertIn("KIWI_SITE_CDN=cdn.example.org", env)
        # the public pages in their own container: no fleet, read-only, the public data only
        with open(os.path.join(out, "docker-compose.yml")) as f:
            services = yaml.safe_load(f)["services"]
        pub = services["kn-control-public"]
        self.assertEqual(pub["command"][:2], ["serve-public", "/public"])
        self.assertTrue(pub["read_only"])
        self.assertTrue(all(":ro" in v and "/fleet" not in v for v in pub["volumes"]))
        self.assertIn("KIWI_PUBLIC_DIR=/public", services["kn-control"]["environment"])
        site = conf.split("server_name example.org;", 1)[1].split("\n    server {", 1)[0]
        self.assertIn("kn-control-public:8741", site)
        self.assertNotIn("kn-control:8740", site)
        err = io.StringIO()
        m["node"]["control"] = {"website_hostname": "example.org"}
        with contextlib.redirect_stderr(err):                                     # no repository, no pin: refused
            self.assertEqual(cli.main(["render", self.write("sh3-site-bad", m), "-o", self.tmp + "/sb"]), 1)
        self.assertIn("website_repo", err.getvalue())
        m["node"]["control"] = {"status_page": False}
        with open(os.path.join(self.render("sh3-nostatus", m), "kn-nginx", "nginx.conf")) as f:
            conf = f.read()
        self.assertNotIn("status.sh3.home", conf)
        self.assertNotIn("play.sh3.home", conf)                                    # the game page: only when asked for
        # the game page: everything at its name is the control part's /play/, nothing else
        m["node"]["control"] = {"play_page": True}
        with open(os.path.join(self.render("sh3-play", m), "kn-nginx", "nginx.conf")) as f:
            site = f.read().split("server_name play.sh3.home;", 1)[1].split("\n    server {", 1)[0]
        self.assertIn("set $backend http://kn-control:8740;", site)
        self.assertIn("rewrite ^ /play$uri break;", site)    # nginx keeps the query and escapes the path again
        m["node"]["control"] = {"play_page": True, "play_extra": ["papaya/kn-jellyfin"]}
        with open(os.path.join(self.render("sh3-play2", m), "docker-compose.yml")) as f:
            env = yaml.safe_load(f)["services"]["kn-control"]["environment"]
        self.assertIn("KIWI_PLAY_HOST=play.sh3.home", env)
        self.assertIn("KIWI_PLAY_GROUP=games", env)
        self.assertIn("KIWI_PLAY_EXTRA=papaya/kn-jellyfin", env)
        self.assertNotIn("deny all;", site)
        err = io.StringIO()
        m["node"]["control"] = {"play_page": True, "play_group": "Not A Group"}
        with contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["render", self.write("sh3-play-bad", m), "-o", self.tmp + "/pb"]), 1)

    def test_a_nodes_service_is_open_to_the_internet_through_the_master(self):
        """The service and its certificate on the node; the master hands on names (still
        encrypted) and ports, each connection with the address it came from in front."""
        # the master: what kiwi-server gives it from the nodes
        m = json.loads(json.dumps(MACHINES["hub1"]))
        m["master"].setdefault("reverse-proxy", {})["exposed"] = {
            "names": {"chat.example.org": "10.8.0.25"},
            "ports": [{"port": 5222, "to": "10.8.0.25:15222", "proxy_protocol": True},
                      {"port": 10666, "to": "10.8.0.25:10666", "proxy_protocol": False, "proto": "udp"}]}
        out = self.render("exp-master", m)
        with open(os.path.join(out, "km-nginx", "nginx.conf")) as f:
            nginx = f.read()
        self.assertIn("stream {", nginx)
        self.assertIn("chat.example.org 10.8.0.25:8443;", nginx)
        self.assertIn("default 127.0.0.1:8443;", nginx)
        self.assertIn("ssl_preread on;", nginx)
        self.assertEqual(nginx.count("limit_conn kiwi_door 80;"), 3)       # one address, so many connections at once: the door and the port
        self.assertIn("listen 5222;\n        proxy_pass 10.8.0.25:15222;\n        proxy_protocol on;", nginx)
        self.assertIn("listen 10666 udp;\n        proxy_pass 10.8.0.25:10666;", nginx)     # a game's port, as it is
        self.assertNotIn("listen 443 ssl", nginx)                      # its own sites moved behind the stream block
        self.assertIn("listen 127.0.0.1:8443 ssl proxy_protocol;", nginx)
        self.assertIn("real_ip_header proxy_protocol;", nginx)        # and still see who asks
        self.assertIn("port_in_redirect off;", nginx)                 # a redirect names no inner port
        self.assertIn("proxy_pass http://10.8.0.25:80;", nginx)       # Let's Encrypt's question goes to the node
        # with only a node's names handed on, the master's Pi-hole stays the mesh's
        own = nginx[nginx.index("server_name pihole.hub1.home;"):]
        own = own[:own.index("location")]
        self.assertIn("allow 10.8.0.0/16;", own)
        self.assertIn("deny all;", own)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            ports = yaml.safe_load(f)["services"]["km-vpn-server"]["ports"]
        for want in ("80:80/tcp", "443:443/tcp", "5222:5222/tcp", "10666:10666/udp"):
            self.assertTrue(any(p.endswith(want) for p in ports), (want, ports))
        with open(os.path.join(out, "km-vpn-server", "start.sh")) as f:
            start = as_commands(f.read())
        self.assertIn("--sport 5222 ! -d", start)                      # the answers leave by the real interface
        self.assertIn("-p udp --sport 10666 ! -d", start)
        self.assertIn("--sport 443 ! -d", start)
        # the node may ask port 80 for the network's own addresses, which fail2ban here writes down
        self.assertIn("-A INPUT -i wg0 -s 10.8.0.25 -p tcp --dport 80 -j ACCEPT", start)
        self.assertNotIn("--sport 80 -j MARK", start)                     # port 80's answers to the mesh stay in the tunnel
        self.assertIn("location = /.well-known/kiwi-own {", nginx)
        # a master that hands nothing on is as it was
        with open(os.path.join(self.render("exp-plain", MACHINES["hub1"]), "km-nginx", "nginx.conf")) as f:
            plain = f.read()
        self.assertNotIn("stream {", plain)
        self.assertNotIn("8443", plain)

        # the new rules ask for no mesh address where they do not apply (a node not enrolled yet)
        from kiwimodules import modules as mods
        self.assertNotIn("${VPN_IP}", " ".join(mods.discover().get("reverse-proxy").firewall_rules))
        # the node: Jabber with a public name, in the VPN client's network
        n = json.loads(json.dumps(SH3))
        n["node"]["modules"] = ["vpn-client", "reverse-proxy", "xmpp"]
        n["node"].pop("preset", None); n["node"].pop("cloud", None)
        n["node"]["xmpp"] = {"xmpp_domain": "chat.example.org", "admin_password": "golden-xmpp"}
        rp = n["node"].setdefault("reverse-proxy", {})
        rp.update(public=True)
        # nobody hands on to it: said, not rendered
        self.assertNotEqual(cli.main(["render", self.write("exp-alone", n), "-o", os.path.join(self.tmp, "exp-alone.bundle")]), 0)
        rp["via"] = "10.8.0.1"
        out = self.render("exp-node", n)
        with open(os.path.join(out, "kn-nginx", "nginx.conf")) as f:
            nginx = f.read()
        block = nginx[nginx.index("server_name chat.example.org;") - 400:nginx.index("server_name chat.example.org;") + 400]
        self.assertIn("listen 8443 ssl proxy_protocol;", block)
        self.assertIn("listen 443 ssl;", block)                        # and from the VPN, directly
        self.assertIn("port_in_redirect off;", nginx)
        self.assertIn("set_real_ip_from 10.8.0.1;", block)
        self.assertIn("/etc/nginx/acme/chat.example.org/fullchain.pem", block)
        internal = nginx[nginx.index("server_name jabber.sh3.home;") - 200:nginx.index("server_name jabber.sh3.home;") + 300]
        self.assertIn("listen 443 ssl;", internal)                     # the VPN's site stays as it is
        self.assertNotIn("deny all;", internal)
        self.assertNotIn("stream {", nginx)
        with open(os.path.join(out, "kn-vpn-client", "post-rules.txt")) as f:
            rules = f.read()
        self.assertIn("-s 10.8.0.1 -d 10.8.0.25 -p tcp --dport 8443 -j DNAT", rules.replace("${VPN_IP}", "10.8.0.25"))
        self.assertIn("-A INPUT -i tun0 -p tcp -m multiport --dports 5222,5223 -j ACCEPT", rules)
        self.assertIn("-A INPUT -i tun0 -s 10.8.0.1 -p tcp -m multiport --dports 15222,15223,15269 -j ACCEPT", rules)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            svcs = yaml.safe_load(f)["services"]
        self.assertEqual(svcs["kn-xmpp"]["network_mode"], "service:kn-vpn-client")
        self.assertNotIn("ports", svcs["kn-xmpp"])                     # nothing opened at home
        with open(os.path.join(out, "kn-xmpp", "ejabberd.yml")) as f:
            conf = yaml.safe_load(f)
        handed = {x["port"]: x for x in conf["listen"] if x.get("use_proxy_protocol")}
        self.assertEqual(sorted(handed), [15222, 15223, 15269])
        self.assertEqual(conf["hosts"], ["chat.example.org"])
        self.assertTrue(os.path.isfile(os.path.join(out, "kiwi", "acme.sh")))     # the node fetches the certificate
        # and what kiwi-server asks the library, to tell the master
        from kiwimodules import modules as modmod, profiles
        mm = machine.load(self.write("exp-node2", n))
        profile = profiles.discover()[mm.role]
        ms = modmod.discover()
        resolver.resolve_settings(profile, mm, ms)
        spec = resolver.stack_spec(mm, profile, mm.dns_records, master_ip=mm.master_ip, ca_cert=mm.ca_cert,
                                   lan_addresses=mm.lan_addresses)
        names, ports = modmod.Renderer(ms).exposure(spec)
        self.assertEqual(names, ["chat.example.org"])
        # Jabber's ports on a node are at its mesh address only: its names say so
        self.assertEqual(sorted(modmod.Renderer(ms).mesh_only_names(spec)), ["chat.example.org", "jabber.sh3.home"])
        self.assertEqual(ports, [{"port": 5222, "to": 15222, "proxy_protocol": True, "proto": "tcp"},
                                 {"port": 5223, "to": 15223, "proxy_protocol": True, "proto": "tcp"},
                                 {"port": 5269, "to": 15269, "proxy_protocol": True, "proto": "tcp"}])

    def test_messages_older_than_history_days_are_deleted_once_a_day(self):
        """xmpp.history_days: every service gets it, and start.sh has ejabberd delete what is older, day by day; 0: nothing."""
        for days in (90, 0):
            m = self.xmpp_master(xmpp_domain="chat.example.org", separate=True, history_days=days)
            m["master"].setdefault("reverse-proxy", {}).update(public=True, acme_email="me@example.org")
            out = self.render("xmpp-days-%d" % days, m)
            with open(os.path.join(out, "docker-compose.yml")) as f:
                svcs = yaml.safe_load(f)["services"]
            for name in ("km-xmpp", "km-xmpp-public"):
                self.assertIn("KIWI_HISTORY_DAYS=%d" % days, svcs[name]["environment"])
        sh = read(out, "km-xmpp/start.sh")
        part = sh[sh.index("old_messages() {"):sh.index("# a new certificate:")]
        # ejabberd answers at the second look; the third wait ends the run (each wait is a line of the log)
        stand_in = """say() { echo "say $*"; }
as_ejabberd() { case $1 in *status) [ -e "$T/up" ] || { : > "$T/up"; return 1; };; *) echo "$1" >&3; [ -z "$FAIL" ];; esac; }
sleep() { echo "sleep $1"; n=$((${n:-0} + 1)); [ "$n" -lt 3 ] || exit 0; }
exec 3>&1
"""
        def run(days, **env):
            with tempfile.TemporaryDirectory() as t:
                r = subprocess.run(["sh", "-c", stand_in + part + "wait\n"], capture_output=True, text=True, timeout=20,
                                   env=dict(os.environ, T=t, KIWI_HISTORY_DAYS=days, **dict({"FAIL": ""}, **env)))
            self.assertEqual((r.returncode, r.stderr), (0, ""))
            return r.stdout.splitlines()
        both = ["ejabberdctl delete_old_mam_messages all 90", "ejabberdctl delete_old_messages 90"]
        self.assertEqual(run("90"), ["sleep 60"] + both + ["sleep 86400"] + both + ["sleep 86400"])
        self.assertEqual(run("0"), [])
        self.assertEqual(run(""), [])
        for no_number in ("00", "0x5", "-1", "9 0"):
            self.assertEqual(run(no_number), [], no_number)
        self.assertEqual(len([x for x in run("90", FAIL="1") if x.startswith("say messages older than 90 days were not deleted")]), 4)
        with self.assertRaisesRegex(AssertionError, "1 != 0"):
            self.render("xmpp-days-bad", self.xmpp_master(history_days=-1))

    def test_jabber_keeps_every_message_until_a_number_is_set(self):
        """Nothing is deleted on a network that only updates."""
        out = self.render("xmpp-days-unset", self.xmpp_master(xmpp_domain="chat.example.org", separate=True))
        with open(os.path.join(out, "docker-compose.yml")) as f:
            text = f.read()
        self.assertGreater(text.count("KIWI_HISTORY_DAYS="), 0)
        self.assertEqual(text.count("KIWI_HISTORY_DAYS="), text.count("KIWI_HISTORY_DAYS=0"))

    def xmpp_master(self, **xmpp):
        m = json.loads(json.dumps(MACHINES["hub1"]))
        m["master"]["modules"] = list(m["master"]["modules"]) + ["xmpp"]
        if xmpp:
            m["master"]["xmpp"] = xmpp
        return m

    def test_jabber_is_one_service_with_three_doors_or_two_apart(self):
        def rendered(name, **xmpp):
            m = self.xmpp_master(**xmpp)
            if xmpp.get("xmpp_domain"):
                m["master"].setdefault("reverse-proxy", {}).update(public=True, acme_email="me@example.org")
            out = self.render(name, m)
            with open(os.path.join(out, "docker-compose.yml")) as f:
                svcs = yaml.safe_load(f)["services"]
            conf = {}
            for fn in ("ejabberd.yml", "ejabberd-public.yml"):
                path = os.path.join(out, "km-xmpp", fn)
                if os.path.isfile(path):
                    with open(path) as f:
                        conf[fn] = yaml.safe_load(f)
            with open(os.path.join(out, "km-nginx", "nginx.conf")) as f:
                nginx = f.read()
            return out, svcs, conf, nginx
        # for the VPN only: one service in the WireGuard server's network, no other server reached
        out, svcs, conf, nginx = rendered("x1", upload_mb=50)
        x, c = svcs["km-xmpp"], conf["ejabberd.yml"]
        self.assertEqual(x["network_mode"], "service:km-vpn-server")
        self.assertNotIn("km-xmpp-public", svcs)
        self.assertNotIn("5222", str(svcs["km-vpn-server"]["ports"]))
        self.assertIn("/home/user/docker/km-nginx:/kiwi-certs:ro,z", x["volumes"])           # the fleet CA's certificate
        self.assertEqual((x["user"], x["entrypoint"], x["command"]), ("0:0", ["/bin/sh"], ["/kiwi-start.sh"]))
        self.assertIn("ERLANG_NODE_ARG=ejabberd@localhost", x["environment"])
        self.assertEqual((c["hosts"], c["s2s_access"]), (["jabber.hub1.home"], "none"))
        self.assertEqual([l["port"] for l in c["listen"]], [5222, 5223, 5280, 5281])        # 5281: the sign-up page's API
        web = [l for l in c["listen"] if l["port"] == 5280][0]
        self.assertEqual(web["ip"], "127.0.0.1")                                             # the proxy shares the network
        self.assertNotIn("/register", web["request_handlers"])                               # the one page is /join
        self.assertNotIn("mod_register_web", c["modules"])
        self.assertEqual((c["captcha_cmd"], c["captcha_url"]), ("/usr/local/bin/captcha.sh", "https://jabber.hub1.home/captcha"))
        self.assertTrue(c["modules"]["mod_register"]["captcha_protected"])
        # by default only with an invite code or an accepted request: no open sign-up, in the apps either
        self.assertEqual(c["access_rules"]["register"], {"deny": "all"})
        self.assertEqual(c["modules"]["mod_http_upload"]["max_size"], 50 * 1024 * 1024)
        self.assertEqual(c["modules"]["mod_http_upload_quota"], {"max_days": 30})        # files go after 30 days
        self.assertEqual(c["access_rules"]["muc_create"], {"allow": "local"})
        self.assertEqual(c["acl"]["admin"]["user"], ["admin@jabber.hub1.home"])
        self.assertIn("mod_fail2ban", c["modules"])
        self.assertNotIn("mod_s2s_dialback", c["modules"])
        site = nginx.split("server_name jabber.hub1.home;", 1)[1].split("\n    server {", 1)[0]
        self.assertIn("client_max_body_size 50m;", site)
        self.assertIn("http://127.0.0.1:5280", site)
        script = os.path.join(out, "km-xmpp", "start.sh")
        self.assertEqual(subprocess.run(["sh", "-n", script]).returncode, 0)
        with open(script) as f:
            text = f.read()
        self.assertIn("unset KIWI_ADMIN_PASSWORD", text)
        self.assertIn("exec su ejabberd", text)
        # open sign-up when chosen; rooms by the admins only; more admins; files kept
        c = rendered("x1b", registration=True, room_creators="admins", admins=["anna", "ben"], file_days=0)[2]["ejabberd.yml"]
        self.assertEqual(c["access_rules"]["register"], [{"deny": "admin"}, {"allow": "all"}])       # an admin's name is nobody's to register
        self.assertEqual(c["access_rules"]["muc_create"], {"allow": "admin"})
        self.assertEqual(c["acl"]["admin"]["user"], ["admin@jabber.hub1.home", "anna@jabber.hub1.home", "ben@jabber.hub1.home"])
        self.assertNotIn("mod_http_upload_quota", c["modules"])
        # a public name, one service: the name after the @ is the public one, the WireGuard server
        # publishes the ports, the VPN's name stays a door, Tor is a third (its own name too)
        out, svcs, conf, nginx = rendered("x2", xmpp_domain="chat.example.org", onion={"jabber": "abcdef.onion"})
        c = conf["ejabberd.yml"]
        self.assertEqual(c["hosts"], ["chat.example.org", "abcdef.onion"])
        self.assertNotIn("s2s_access", c)
        self.assertIn(5269, [l["port"] for l in c["listen"]])
        self.assertIn("mod_s2s_dialback", c["modules"])
        for port in ("5222:5222/tcp", "5223:5223/tcp", "5269:5269/tcp"):
            self.assertIn(port, svcs["km-vpn-server"]["ports"])
        self.assertIn("/home/user/docker/km-nginx/acme/chat.example.org:/kiwi-certs:ro,z", svcs["km-xmpp"]["volumes"])
        self.assertIn("KIWI_ONION=abcdef.onion", svcs["km-xmpp"]["environment"])
        self.assertIn("server_name jabber.hub1.home;", nginx)
        self.assertIn("server_name chat.example.org;", nginx)
        # two apart: the VPN's stays as it was, the public one has a container and ports of its own
        out, svcs, conf, nginx = rendered("x3", xmpp_domain="chat.example.org", separate=True, onion={"xmpp": "abcdef.onion"})
        inner, outer = conf["ejabberd.yml"], conf["ejabberd-public.yml"]
        self.assertEqual((inner["hosts"], inner["s2s_access"]), (["jabber.hub1.home"], "none"))
        self.assertEqual(outer["hosts"], ["chat.example.org", "abcdef.onion"])
        self.assertIn(5269, [l["port"] for l in outer["listen"]])
        self.assertEqual(outer["listen"][-1]["ip"], "::")
        pub = svcs["km-xmpp-public"]
        self.assertEqual(pub["ports"], ["5222:5222", "5223:5223", "5269:5269"])
        self.assertNotIn("network_mode", pub)
        self.assertIn("/home/user/docker/km-xmpp:/kiwi-xmpp:z", pub["volumes"])           # each name's folder under hosts/
        env = dict(e.split("=", 1) for e in pub["environment"])
        self.assertEqual((env["KIWI_HOST"], env["KIWI_OLD"], env["KIWI_OTHER"]), ("chat.example.org", "public", "data"))
        with open(os.path.join(out, "km-xmpp", "start.sh")) as f:
            start = f.read()
        self.assertIn('d=$X/hosts/$host', start)
        self.assertIn('for o in "$KIWI_OLD" "$KIWI_OTHER"', start)          # the old folder that holds the name's accounts
        self.assertEqual(subprocess.run(["sh", "-n", os.path.join(out, "km-xmpp", "start.sh")]).returncode, 0)
        self.assertNotIn("5222", str(svcs["km-vpn-server"]["ports"]))
        self.assertIn("http://km-xmpp-public:5280", nginx.split("server_name chat.example.org;", 1)[1].split("\n    server {", 1)[0])
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = cli.main(["render", self.write("x4", self.xmpp_master(separate=True)), "-o", self.tmp + "/x4"])
        self.assertEqual(rc, 1)
        self.assertIn("two instances need a public name", err.getvalue())

    def test_btcpay_runs_behind_the_vpn_client_and_makes_its_admin_first(self):
        m = json.loads(json.dumps(SH3))
        m["node"]["modules"] = ["vpn-client", "reverse-proxy", "btcpay"]
        m["node"].pop("preset", None)
        for k in ("cloud", "vault", "portainer"):
            m["node"].pop(k, None)
        out = self.render("sh3-pay", m)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            svcs = yaml.safe_load(f)["services"]
        four = ["kn-btcpay-db", "kn-btcpay-bitcoind", "kn-btcpay-nbxplorer", "kn-btcpay"]
        for name in four:                                   # the node's traffic leaves through the VPN, not the home's line
            self.assertEqual(svcs[name]["network_mode"], "service:kn-vpn-client", name)
            self.assertNotIn("ports", svcs[name])
        btc = svcs["kn-btcpay-bitcoind"]
        self.assertIn("-rpcbind=127.0.0.1:43782", btc["command"])
        self.assertIn("-bind=127.0.0.1", btc["command"])
        self.assertIn("-prune=5000", btc["command"])
        self.assertIn("BITCOIN_NETWORK=mainnet", btc["environment"])
        self.assertIn("CREATE_WALLET=false", btc["environment"])
        self.assertIn("listen_addresses=127.0.0.1", svcs["kn-btcpay-db"]["command"])
        self.assertTrue(all("\n" not in str(e) for name in four for e in svcs[name].get("environment") or []))   # a unit file holds no line breaks
        pay = svcs["kn-btcpay"]
        self.assertEqual((pay["entrypoint"], pay["command"]), (["/bin/bash"], ["/kiwi-start.sh"]))
        self.assertIn("KIWI_ADMIN=admin@sh3.home", pay["environment"])
        self.assertIn("BTCPAY_BTCEXPLORERURL=http://127.0.0.1:32838/", pay["environment"])
        script = os.path.join(out, "kn-btcpay", "start.sh")
        self.assertEqual(subprocess.run(["bash", "-n", script]).returncode, 0)
        with open(script) as f:
            text = f.read()
        self.assertIn("unset KIWI_ADMIN_PASSWORD", text)
        self.assertIn("POST /api/v1/users", text)
        with open(os.path.join(out, "kn-nginx", "nginx.conf")) as f:
            site = f.read().split("server_name pay.sh3.home;", 1)[1].split("\n    server {", 1)[0]
        self.assertIn("http://kn-vpn-client:49392", site)
        # a chain of one's own for trying it: the node gets a wallet, nothing is pruned when 0
        m["node"]["btcpay"] = {"network": "regtest", "prune_mb": 0}
        with open(os.path.join(self.render("sh3-pay2", m), "docker-compose.yml")) as f:
            btc = yaml.safe_load(f)["services"]["kn-btcpay-bitcoind"]
        self.assertIn("CREATE_WALLET=true", btc["environment"])
        self.assertFalse([a for a in btc["command"] if a.startswith("-prune")])

    def test_the_pastebin_is_one_container_with_its_settings(self):
        m = json.loads(json.dumps(SH3))
        m["node"]["modules"] = ["vpn-client", "reverse-proxy", "paste"]
        m["node"].pop("preset", None)
        for k in ("cloud", "vault", "portainer"):
            m["node"].pop(k, None)
        m["node"]["paste"] = {"title": "Our \"paste\"", "size_mb": 20, "default_expire": "1day", "file_upload": False}
        out = self.render("sh3-paste", m)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            d = yaml.safe_load(f)
        self.assertEqual(d["services"]["kn-paste"]["volumes"],
                         ["privatebin_data:/srv/data", "/home/user/docker/kn-paste/conf.php:/srv/cfg/conf.php:ro,z"])
        self.assertIn("privatebin_data", d["volumes"])                         # it owns its pastes: a volume, in the backup
        with open(os.path.join(out, "kn-paste", "conf.php")) as f:
            conf = f.read()
        self.assertTrue(conf.startswith(";<?php http_response_code(403); /*"))  # asked for as a page, it gives nothing away
        for line in ('name = "Our paste"', "sizelimit = 20971520", 'default = "1day"', "fileupload = false",
                     'header = "X_REAL_IP"'):
            self.assertIn(line, conf)
        with open(os.path.join(out, "kn-nginx", "nginx.conf")) as f:
            site = f.read().split("server_name paste.sh3.home;", 1)[1].split("\n    server {", 1)[0]
        self.assertIn("client_max_body_size 25m;", site)
        self.assertIn("http://kn-paste:8080", site)

    def test_sites_strangers_reach_are_rate_limited_and_fail2ban_reads_it(self):
        pub = self.xmpp_master(xmpp_domain="chat.example.org")
        pub["master"]["modules"] = list(pub["master"]["modules"]) + ["fail2ban"]
        pub["master"].setdefault("reverse-proxy", {}).update(public=True, acme_email="me@example.org")
        out = self.render("lim1", pub)
        with open(os.path.join(out, "km-nginx", "nginx.conf")) as f:
            nginx = f.read()
        self.assertIn("limit_req_zone $kiwi_limit_key zone=kiwi_public:10m rate=20r/s;", nginx)
        public = nginx.split("server_name chat.example.org;", 1)[1].split("\n    server {", 1)[0]
        self.assertIn("limit_req zone=kiwi_public burst=80 nodelay;", public)
        self.assertIn("limit_conn kiwi_conn 60;", public)
        mesh = nginx.split("server_name jabber.hub1.home;", 1)[1].split("\n    server {", 1)[0]
        self.assertNotIn("limit_req", mesh)                                    # the VPN's own sites are not limited
        with open(os.path.join(out, "km-fail2ban", "config", "fail2ban", "jail.d", "kiwi.local")) as f:
            jail = f.read()
        for name in ("[sshd]", "[nginx-limit-req]", "[kiwi-nginx-refused]", "[kiwi-nginx-probe]", "[recidive]"):
            self.assertIn(name, jail)
        self.assertIn("recidive-forward, chain=FORWARD", jail)
        with open(os.path.join(out, "km-fail2ban", "config", "fail2ban", "filter.d", "kiwi-nginx-refused.conf")) as f:
            rule = re.search(r"failregex = (.*)", f.read()).group(1).replace("<HOST>", r"(?P<host>\S+)")
        hit = '203.0.113.9 - - [15/Nov/2026:12:00:00 +0100] "POST /login HTTP/2.0" 401 12 "-" "curl" "-"'
        fine = '203.0.113.9 - - [15/Nov/2026:12:00:00 +0100] "GET / HTTP/2.0" 200 12 "-" "curl" "-"'
        self.assertEqual(re.match(rule, hit).group("host"), "203.0.113.9")
        self.assertIsNone(re.match(rule, fine))
        # rate_limit: 0 takes the limits out; a machine without public or hidden sites has none to begin with
        pub["master"]["reverse-proxy"]["rate_limit"] = 0
        with open(os.path.join(self.render("lim2", pub), "km-nginx", "nginx.conf")) as f:
            self.assertNotIn("limit_req", f.read())
        with open(os.path.join(self.render("lim3", json.loads(json.dumps(SH3))), "kn-nginx", "nginx.conf")) as f:
            self.assertNotIn("limit_req", f.read())

    def test_firefox_sync_is_mozillas_server_with_its_database(self):
        m = json.loads(json.dumps(SH3))
        m["node"]["modules"] = ["vpn-client", "reverse-proxy", "firefox-sync"]
        m["node"].pop("preset", None)
        for k in ("cloud", "vault", "portainer"):
            m["node"].pop(k, None)
        out = self.render("sh3-ffsync", m)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            svcs = yaml.safe_load(f)["services"]
        env = dict(e.split("=", 1) for e in svcs["kn-ffsync"]["environment"])
        dbenv = dict(e.split("=", 1) for e in svcs["kn-ffsync-db"]["environment"])
        self.assertEqual(env["SYNC_TOKENSERVER__INIT_NODE_URL"], "https://ffsync.sh3.home")      # where browsers find their data
        self.assertEqual(env["SYNC_SYNCSTORAGE__DATABASE_URL"], "postgres://sync:%s@kn-ffsync-db:5432/syncserver" % dbenv["POSTGRES_PASSWORD"])
        self.assertEqual(env["SYNC_TOKENSERVER__DATABASE_URL"], env["SYNC_SYNCSTORAGE__DATABASE_URL"])
        self.assertTrue(len(env["SYNC_MASTER_SECRET"]) >= 20 and len(dbenv["POSTGRES_PASSWORD"]) >= 20)       # from the seed
        self.assertEqual(env["SYNC_TOKENSERVER__NODE_TYPE"], "postgres")
        self.assertEqual(svcs["kn-ffsync-db"]["volumes"], ["/home/user/docker/kn-ffsync/db:/var/lib/postgresql:z"])
        self.assertNotIn("ports", svcs["kn-ffsync"])
        with open(os.path.join(out, "kn-nginx", "nginx.conf")) as f:
            self.assertIn("http://kn-ffsync:8000", f.read().split("server_name ffsync.sh3.home;", 1)[1].split("\n    server {", 1)[0])

    def games_machine(self, **games):
        m = json.loads(json.dumps(SH3))
        m["node"]["modules"] = ["vpn-client", "games"]
        m["node"].pop("preset", None)
        for k in ("cloud", "vault", "reverse-proxy", "portainer"):
            m["node"].pop(k, None)
        m["node"]["games"] = games
        return m

    def source(self, name="hello", folder="src"):
        """A module source: a folder with one module, as a community repository has them."""
        d = os.path.join(self.tmp, folder, name)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "module.yaml"), "w") as f:
            f.write("schema_version: \"1.0\"\nmodule:\n  name: %s\n  title: Hello\n  version: 0.1.0\n"
                    "  description: a module from a source\n  category: productivity\n  node_types: [node]\n"
                    "dependencies: {required: [], optional: []}\nnetwork: {needs_vpn_dnat: false, open_ports: []}\n"
                    "firewall: {scope: self, rules: []}\ntemplates: {compose: docker-compose.yml.j2}\n"
                    "settings:\n  - key: greeting\n    default: hi\n" % name)
        with open(os.path.join(d, "docker-compose.yml.j2"), "w") as f:
            f.write("services:\n  {{ container_prefix }}-%s:\n    image: docker.io/library/busybox:1\n"
                    "    container_name: {{ container_prefix }}-%s\n    command: [\"echo\", {{ greeting | tojson }}]\n"
                    "    networks:\n      {{ network_name }}: {}\n" % (name, name))
        return os.path.join(self.tmp, folder)

    def test_a_module_of_a_source_renders_like_a_built_in_one(self):
        from kiwimodules import modules
        from kiwimodules.util import KiwiError
        src = self.source()
        ms = modules.discover(extra=[("community", src)])
        self.assertEqual((ms.get("hello").source, ms.get("cloud").source), ("community", None))
        self.assertEqual(ms.get("hello").as_dict()["source"], "community")
        m = self.games_machine()
        m["node"]["modules"] = ["vpn-client", "hello"]
        m["node"].pop("games")
        m["node"]["hello"] = {"greeting": "from the community"}
        path = self.write("sh3-hello", m)
        out = os.path.join(self.tmp, "sh3-hello.bundle")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["render", path, "-o", out]), 1)            # without the source: unknown
        self.assertIn("unknown module 'hello'", err.getvalue())
        self.assertEqual(cli.main(["render", path, "-o", out, "--source", "community=" + src]), 0)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            self.assertEqual(yaml.safe_load(f)["services"]["kn-hello"]["command"], ["echo", "from the community"])
        # a source never takes a built-in module's name, nor another source's
        self.source("cloud", "bad")
        with self.assertRaisesRegex(KiwiError, "module source bad: its module cloud has the name of a built-in module"):
            modules.discover(extra=[("bad", os.path.join(self.tmp, "bad"))])
        with self.assertRaisesRegex(KiwiError, "its module hello has the name of a module of the source community"):
            modules.discover(extra=[("community", src), ("personal", src)])
        os.makedirs(os.path.join(self.tmp, "empty"))
        with self.assertRaisesRegex(KiwiError, "module source e: no modules in"):
            modules.discover(extra=[("e", os.path.join(self.tmp, "empty"))])

    def test_an_output_with_each_makes_one_file_per_entry(self):
        """Backlog 260: a server with several exits, each exit's logins in a file that only its own container mounts."""
        src = self.source()
        mod = os.path.join(src, "hello")
        with open(os.path.join(mod, "module.yaml")) as f:
            meta = yaml.safe_load(f)
        meta["settings"] += [{"key": "exits", "type": "map", "label": "Exits", "help": "x", "default": {}},
                             {"key": "logins", "type": "map", "label": "Logins", "help": "x", "secret": True,
                              "generate_each": "exits"}]
        meta.setdefault("templates", {}).update(logins="logins.j2", watch="watch.service.j2")
        meta.setdefault("outputs", {}).update(
            logins={"each": "exits", "path": "{{ container_prefix }}-hello/{{ item }}.conf", "mode": 0o600},
            watch={"each": "exits", "kind": "host_unit", "name": "kn-hello-{{ item }}.service"})
        for name, text in (("logins.j2", "{{ item }} {{ exits[item] }} {{ logins[item] }}\n"),
                           ("watch.service.j2", "[Service]\nExecStart=/bin/true {{ item }}\n")):
            with open(os.path.join(mod, name), "w") as f:
                f.write(text)

        def render(name, exits):
            with open(os.path.join(mod, "module.yaml"), "w") as f:
                yaml.safe_dump(meta, f)
            m = self.games_machine()
            m["node"]["modules"] = ["vpn-client", "hello"]
            m["node"].pop("games")
            m["node"]["hello"] = {"exits": exits}
            out, err = os.path.join(self.tmp, name + ".bundle"), io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = cli.main(["render", self.write(name, m), "-o", out, "--source", "community=" + src])
            return out, rc, err.getvalue()
        out, rc, err = render("each", {"berlin": "one", "oslo": "two"})
        self.assertEqual(rc, 0, err)
        berlin, oslo = read(out, "kn-hello/berlin.conf"), read(out, "kn-hello/oslo.conf")
        self.assertRegex(berlin, r"^berlin one \w{16}\n$")
        self.assertRegex(oslo, r"^oslo two \w{16}\n$")
        self.assertNotEqual(berlin.split()[2], oslo.split()[2])
        self.assertEqual(os.stat(os.path.join(out, "kn-hello/oslo.conf")).st_mode & 0o777, 0o600)
        self.assertIn("/bin/true oslo", read(out, "host-units/kn-hello-oslo.service"))
        out, rc, err = render("each-none", {})
        self.assertEqual((rc, os.path.exists(os.path.join(out, "kn-hello"))), (0, False), err)
        # a name that would leave its folder, and a path that is the same for all
        self.assertIn("cannot be part of a file's name", render("each-bad", {"../../etc/x": "one"})[2])
        meta["outputs"]["logins"]["path"] = "kn-hello/logins.conf"
        self.assertIn("each: its path needs {{ item }}", render("each-same", {"berlin": "one"})[2])
        # a misspelt setting made no file and said nothing; so did one that is no list or map
        for where, part in (("outputs", meta["outputs"]["watch"]), ("storage.bind_mounts", {"host": "/srv/{{ item }}"}), ("backup", {})):
            for name, said in (("exist", "there is no setting exist"), ("listen", "listen is no list or map setting")):
                bad = dict(part, each=name)
                old = dict(meta)
                meta.update({"outputs": {"outputs": dict(meta["outputs"], watch=bad)}, "storage.bind_mounts": {"storage": {"bind_mounts": [bad]}},
                             "backup": {"backup": {"paths": ["/srv", bad]}}}[where])
                self.assertIn("modules/hello/module.yaml %s: each: %s" % (where, said), render("each-name", {})[2])
                meta.clear()
                meta.update(old)

    def test_a_module_names_its_pages_and_its_sign_in(self):
        from kiwimodules import modules
        from kiwimodules.util import KiwiError
        src = self.source("grow")
        mod = os.path.join(src, "grow", "module.yaml")
        with open(mod, "a") as f:
            f.write("pages:\n  grow: {label: Grow lights, about: Light schedules for the plugs}\n"
                    "accounts:\n  site: \"{{ 'grow.' ~ hostname }}\"\n  callbacks: [/oauth/back]\n  pkce: true\n"
                    "  - key: accounts_client\n")
        # (the settings it takes the client in are missing: said)
        with open(mod) as f:
            text = f.read().replace("  - key: accounts_client\n", "")
        with open(mod, "w") as f:
            f.write(text)
        with self.assertRaisesRegex(KiwiError, "the settings accounts_client, accounts_issuer, accounts_secret take the client"):
            modules.discover(extra=[("c", src)])
        with open(mod, "w") as f:
            f.write(text.replace("settings:\n", "settings:\n  - key: accounts_client\n    default: \"\"\n"
                                 "  - key: accounts_issuer\n    default: \"\"\n  - key: accounts_secret\n    type: secret\n    default: \"\"\n"))
        m = modules.discover(extra=[("c", src)]).get("grow")
        self.assertEqual(m.pages, {"grow": {"label": "Grow lights", "about": "Light schedules for the plugs", "public": ""}})
        self.assertEqual((m.accounts["callbacks"], m.accounts["pkce"], m.accounts["label"]), (["/oauth/back"], True, "Hello"))      # (its title)
        self.assertEqual(m.as_dict()["pages"]["grow"]["label"], "Grow lights")

    def test_each_site_says_how_it_can_be_opened_beyond_the_vpn(self):
        """The app's and the page's "Open to": the name setting for the Internet, Tor, admin pages never."""
        from kiwimodules import modules
        ms = modules.discover()
        by = {(m, x["key"]): x for m in ("git", "vault", "xmpp", "control", "games") for x in ms.get(m).sites()}
        self.assertEqual((by["git", "git"]["setting"], by["git", "git"]["tor"]), ("git_hostname", True))
        self.assertTrue(by["vault", "vault"]["url"])                         # vault_domain is https://<name>
        self.assertEqual(by["xmpp", "jabber"]["setting"], "xmpp_domain")     # its own door, from pages:
        self.assertTrue(by["control", "control"]["admin"])                   # never offered beyond the VPN
        self.assertEqual(by["control", "status"]["setting"], "public_status_hostname")
        self.assertFalse([k for k in by if k[0] == "games"])                 # no web site

    def test_a_public_game_server_is_handed_on_by_the_master(self):
        from kiwimodules import modules as modmod, profiles
        m = self.games_machine(eula=True, servers={
            "survival": {"game": "minecraft", "public": True},
            "doom": {"game": "zandronum", "public": True, "port": 10700},
            "private": {"game": "terraria"}})
        mm = machine.load(self.write("sh3-games-public", m))
        profile = profiles.discover()[mm.role]
        ms = modmod.discover()
        resolver.resolve_settings(profile, mm, ms)
        spec = resolver.stack_spec(mm, profile, mm.dns_records, master_ip=mm.master_ip, ca_cert=mm.ca_cert, lan_addresses=mm.lan_addresses)
        names, ports = modmod.Renderer(ms).exposure(spec)
        self.assertEqual(names, [])                                    # no web site: a game needs no public proxy
        self.assertEqual(sorted((p["port"], p["to"], p["proto"], p["proxy_protocol"]) for p in ports),
                         [(10700, 10700, "udp", False), (25565, 25565, "tcp", False)])        # the private one stays at home

    def test_game_servers_each_get_a_container_a_folder_and_their_ports(self):
        out = self.render("sh3-games", self.games_machine(eula=True, servers={
            "survival": {"game": "minecraft", "memory": "4G", "name": "Our world"},
            "doom": {"game": "zandronum"},
            "lab": {"game": "abiotic-factor", "port": 7800, "password": "join-me", "env": {"MaxServerPlayers": "4"}}}))
        with open(os.path.join(out, "docker-compose.yml")) as f:
            svcs = yaml.safe_load(f)["services"]
        mc, doom, lab = svcs["kn-game-survival"], svcs["kn-game-doom"], svcs["kn-game-lab"]
        self.assertEqual(mc["image"], "docker.io/itzg/minecraft-server:latest")
        self.assertEqual(mc["ports"], ["25565:25565/tcp"])
        for e in ("EULA=TRUE", "MEMORY=4G", "MOTD=Our world", "UID=1000"):
            self.assertIn(e, mc["environment"])
        # the world, backed up; and a folder for a server pack's archive (a modded server), not backed up
        self.assertEqual(mc["volumes"], ["/home/user/docker/kn-games-files/survival/modpacks:/modpacks:z",
                                         "/home/user/docker/kn-games/survival/data:/data:z"])
        # the image's own word that it takes players (the catalog's `health`); a game without one has no check
        self.assertEqual(mc["healthcheck"]["test"], ["CMD", "mc-health"])
        self.assertEqual(mc["healthcheck"]["start_period"], "900s")
        self.assertNotIn("healthcheck", doom)
        # Satisfactory: the game apart from the folder that is backed up, and the server's own answer as its check
        factory = self.render("sh3-factory", self.games_machine(servers={"factory": {"game": "satisfactory"}}))
        with open(os.path.join(factory, "docker-compose.yml")) as f:
            sat = yaml.safe_load(f)["services"]["kn-game-factory"]
        self.assertEqual(sat["volumes"], ["/home/user/docker/kn-games-files/factory/gamefiles:/config/gamefiles:z",
                                          "/home/user/docker/kn-games/factory/config:/config:z"])
        self.assertEqual(sat["healthcheck"]["test"][:3], ["CMD", "sh", "-c"])
        self.assertIn('"function":"HealthCheck"', sat["healthcheck"]["test"][3])
        self.assertEqual(doom["command"], "zandronum-server -port 10666 -iwad /data/freedoom2.wad +sv_hostname doom +deathmatch 1 +map MAP01")
        self.assertEqual(doom["ports"], ["10666:10666/udp"])
        # another first port: every port of the server moves with it, inside it stays the game's own
        self.assertEqual(lab["ports"], ["7800:7777/udp", "27038:27015/udp"])
        self.assertIn("ServerPassword=join-me", lab["environment"])
        self.assertIn("MaxServerPlayers=4", lab["environment"])             # the server's own setting over the catalog's
        self.assertNotIn("MaxServerPlayers=6", lab["environment"])
        # what it keeps is backed up, the game it downloads is not
        self.assertEqual(sorted(lab["volumes"]), ["/home/user/docker/kn-games-files/lab/game:/server:z",
                                                  "/home/user/docker/kn-games/lab/saves:/server/AbioticFactor/Saved:z"])
        with open(os.path.join(out, "stack.sh")) as f:
            sh = f.read()
        dirs = re.search(r"KS_STACK_DIRS=\(([^)]*)\)", sh).group(1)
        for d in ("'kn-games/survival/data'", "'kn-games/doom/data'", "'kn-games/lab/saves'", "'kn-games-files/lab/game'"):
            self.assertIn(d, dirs)
        self.assertIn("KS_STACK_PORTS=('25565/tcp' '10666/udp' '7800/udp' '27038/udp')", sh)
        with open(os.path.join(out, "kn-vpn-client", "post-rules.txt")) as f:
            rules = f.read()
        for proto, port in (("tcp", 25565), ("udp", 10666), ("udp", 7800), ("udp", 27038)):      # from the VPN, at the mesh address
            self.assertIn("-d 10.8.0.25 -p %s --dport %d -j DNAT --to-destination 172.128.0.1:%d" % (proto, port, port), rules)
        with open(os.path.join(out, "quadlets", "kn-game-survival.container")) as f:
            unit = f.read()
        self.assertIn("PublishPort=25565:25565/tcp", unit)
        self.assertIn("StopTimeout=90", unit)

    def test_abiotic_factor_gets_a_password_of_its_own_when_none_is_given(self):
        # its image joins with the word "password" when none is set (backlog 45, 18 Dec 2026)
        def envs(file):
            out = self.render(file, self.games_machine(servers={
                "lab": {"game": "abiotic-factor"}, "lab2": {"game": "abiotic-factor", "port": 7800},
                "given": {"game": "abiotic-factor", "port": 7900, "password": "join-me"},
                "isle": {"game": "enshrouded"}}))
            with open(os.path.join(out, "docker-compose.yml")) as f:
                svcs = yaml.safe_load(f)["services"]
            return {n: dict(e.split("=", 1) for e in svcs["kn-game-" + n]["environment"]) for n in ("lab", "lab2", "given", "isle")}
        first, again = envs("sh3-games"), envs("sh3-games-again")      # (a second file: a render's folder is new)
        made = first["lab"]["ServerPassword"]
        self.assertRegex(made, r"^[A-Za-z0-9]{16}$")
        self.assertEqual(made, again["lab"]["ServerPassword"])                  # the same at every render
        self.assertNotEqual(made, first["lab2"]["ServerPassword"])             # one per server
        self.assertEqual(first["given"]["ServerPassword"], "join-me")          # a given one wins
        self.assertEqual(first["isle"]["SERVER_PASSWORD"], "")                 # a game that is open without one stays so

    def test_a_game_server_sleeps_while_nobody_plays_and_wakes_for_the_first_who_does(self):
        out = self.render("sh3-games-sleep", self.games_machine(eula=True, servers={
            "survival": {"game": "minecraft", "sleep": 5},
            "lab": {"game": "abiotic-factor", "port": 7800, "sleep": 5},
            "doom": {"game": "zandronum"}}))
        script = read(out, "kiwi/games-sleep.sh")
        self.assertIn("kiwi/games-sleep.sh watch", read(out, "host-units/kn-games-sleep.service"))
        self.assertIn('"kn-game-survival 5 25565/tcp"', script)
        self.assertIn('"kn-game-lab 5 7800/udp 27038/udp"', script)         # its ports where they moved to
        self.assertNotIn("kn-game-doom", script)                             # no sleep: always on
        path = os.path.join(out, "kiwi", "games-sleep.sh")
        self.assertEqual(subprocess.run(["bash", "-n", path]).returncode, 0)
        # without a sleeper there is nothing to install
        plain = self.render("sh3-games-awake", self.games_machine(servers={"doom": {"game": "zandronum"}}))
        self.assertFalse(os.path.exists(os.path.join(plain, "kiwi", "games-sleep.sh")))
        self.assertFalse(os.path.exists(os.path.join(plain, "host-units", "kn-games-sleep.service")))
        for bad in (2, "soon"):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = cli.main(["render", self.write("gs", self.games_machine(servers={"d": {"game": "zandronum", "sleep": bad}})),
                               "-o", self.tmp + "/gs"])
            self.assertEqual(rc, 1)
            self.assertIn("5 or more", err.getvalue())
        # run for real against stand-ins: the counters of iptables, and systemd's units as files
        bin_, state, sleeping = (os.path.join(self.tmp, d) for d in ("sleep-bin", "sleep-state", "sleeping"))
        for d in (bin_, state, sleeping):
            os.makedirs(d)
        counts, said = os.path.join(self.tmp, "counts"), os.path.join(self.tmp, "said")
        stubs = {
            "iptables": 'case "$*" in *" -L KN-GAMES-WAKE "*) cat %s.wake ;; *" -L "*) cat %s ;; esac\nexit 0\n' % (counts, counts),
            "ip6tables": "exit 1\n",
            "systemctl": 'u=""; for a; do u=${a%%.service}; done\n[ "$1" = -q ] && shift\ncase "$1" in\n'
                         '  is-active) [ -e %s/$u ] ;;\n  stop) rm -f %s/$u; echo "stop $u" >> %s ;;\n'
                         '  start) touch %s/$u; echo "start $u" >> %s ;;\n  *) exit 0 ;;\nesac\n' % (state, state, said, state, said),
        }
        for name, body in stubs.items():
            with open(os.path.join(bin_, name), "w") as f:
                f.write("#!/bin/sh\n" + body)
            os.chmod(os.path.join(bin_, name), 0o755)

        def knock(survival, lab, wake=None):
            """Packets per server; `wake` (survival, lab): of them, those that may wake one (not handed on by the master)."""
            ws, wl = wake if wake is not None else (survival, lab)
            for path_, chain, prefix, a, b in ((counts, "KN-GAMES-SLEEP", "", survival, lab),
                                               (counts + ".wake", "KN-GAMES-WAKE", "wake:", ws, wl)):
                with open(path_ + ".new", "w") as f:
                    f.write("Chain %s (1 references)\n    pkts      bytes target     prot opt in     out     source               destination\n"
                            "%8d 0  tcp -- * * 0.0.0.0/0 0.0.0.0/0 tcp dpt:25565 ctdir ORIGINAL /* %skn-game-survival */\n"
                            "%8d 0  udp -- * * 0.0.0.0/0 0.0.0.0/0 udp dpt:7800 ctdir ORIGINAL /* %skn-game-lab */\n"
                            "       1 0  udp -- * * 0.0.0.0/0 0.0.0.0/0 udp dpt:27038 ctdir ORIGINAL /* %skn-game-lab */\n"
                            % (chain, a, prefix, b, prefix, prefix))
                os.replace(path_ + ".new", path_)

        def until(what, seconds=8):
            end = time.time() + seconds
            while time.time() < end:
                if what():
                    return True
                time.sleep(0.1)
            return False
        knock(0, 0)
        open(os.path.join(state, "kn-game-survival"), "w").close()          # it runs; lab was stopped by hand
        # who knocked last, as the kernel lists it for the counting rule (xt_recent): the log names the address
        recent = os.path.join(self.tmp, "recent")
        os.makedirs(recent)
        with open(os.path.join(recent, "kn-game-survival"), "w") as f:
            f.write("src=198.51.100.7 ttl: 52 last_seen: 4295000100 oldest_pkt: 1 4295000100\n"
                    "src=203.0.113.9 ttl: 51 last_seen: 4295000900 oldest_pkt: 2 4295000800, 4295000900\n")
        env = dict(os.environ, PATH=bin_ + ":" + os.environ["PATH"], KS_SLEEPING=sleeping, KIWI_SLEEP_STEP="0.2",
                   KIWI_SLEEP_MINUTE="1", KS_RECENT=recent)
        proc = subprocess.Popen(["bash", path, "watch"], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            time.sleep(3)
            knock(7, 0)                                                     # someone plays: its time begins again
            time.sleep(3)
            self.assertTrue(os.path.exists(os.path.join(state, "kn-game-survival")))
            self.assertTrue(until(lambda: not os.path.exists(os.path.join(state, "kn-game-survival"))))      # five quiet "minutes"
            self.assertTrue(os.path.exists(os.path.join(sleeping, "kn-game-survival")))                     # asleep, not down
            knock(30, 0, wake=(7, 0))                                       # the Internet's scanners, through the master
            time.sleep(2)
            knock(60, 0, wake=(7, 0))
            time.sleep(2)
            self.assertFalse(os.path.exists(os.path.join(state, "kn-game-survival")))       # they do not wake it
            knock(61, 5, wake=(8, 5))                                       # a player at home knocks on both
            self.assertTrue(until(lambda: os.path.exists(os.path.join(state, "kn-game-survival"))))
            self.assertTrue(until(lambda: not os.path.exists(os.path.join(sleeping, "kn-game-survival"))))   # (just after the start)
            time.sleep(1)
            self.assertFalse(os.path.exists(os.path.join(state, "kn-game-lab")))    # stopped by hand: stays stopped
        finally:
            proc.kill()
            log = proc.communicate()[0]
        self.assertIn("kn-game-survival: nobody played for 5 minutes, it sleeps", log)
        self.assertIn("kn-game-survival: a player knocked, it wakes up (the knock came from 203.0.113.9)", log)
        self.assertRegex(script, r"(?m)^MASTERS=\(10\.\d+\.\d+\.\d+\) ")        # the master's own address means "from outside"
        self.assertEqual(log.count("a knock from outside the home, through the master: it sleeps on"), 1)    # once a sleep
        self.assertIn('-A "$WAKE" -s "$m" -j RETURN', script)
        with open(said) as f:
            self.assertEqual(f.read().split(), ["stop", "kn-game-survival", "start", "kn-game-survival"])
        self.assertIn('systemctl reset-failed "$1.service"', script)          # a game that ends with an error code: not failed

    def test_bedrock_has_its_handshake_on_tcp_and_its_game_on_udp_at_one_port(self):
        from kiwimodules import modules as modmod, profiles
        m = self.games_machine(eula=True, servers={"pocket": {"game": "minecraft-bedrock", "public": True, "port": 19200}})
        out = self.render("sh3-bedrock", m)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            be = yaml.safe_load(f)["services"]["kn-game-pocket"]
        # it listens on its own port inside too: the server tells clients that port, and a second one
        # on 19132 inside would send them to the first server
        self.assertEqual(be["ports"], ["19200:19200/tcp", "19200:19200/udp"])
        self.assertIn("SERVER_UDP_PORTS=19200", be["environment"])
        self.assertIn("SERVER_PORT=19200", be["environment"])
        self.assertFalse(any(e.startswith("UID=") for e in be["environment"]))   # it takes the folder's owner
        mm = machine.load(self.write("sh3-bedrock-public", m))
        profile = profiles.discover()[mm.role]
        ms = modmod.discover()
        resolver.resolve_settings(profile, mm, ms)
        spec = resolver.stack_spec(mm, profile, mm.dns_records, master_ip=mm.master_ip, ca_cert=mm.ca_cert, lan_addresses=mm.lan_addresses)
        _names, ports = modmod.Renderer(ms).exposure(spec)
        self.assertEqual(sorted((p["port"], p["proto"]) for p in ports), [(19200, "tcp"), (19200, "udp")])

    def test_game_servers_say_what_is_missing(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = cli.main(["render", self.write("g1", self.games_machine(servers={"a": {"game": "minecraft"}})), "-o", self.tmp + "/g1"])
        self.assertEqual(rc, 1)
        self.assertIn("needs its licence accepted", err.getvalue())
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = cli.main(["render", self.write("g2", self.games_machine(servers={"a": {"game": "pong"}, "B b": {"game": "terraria"}})),
                           "-o", self.tmp + "/g2"])
        self.assertEqual(rc, 1)
        self.assertIn("no such game: pong", err.getvalue())
        # a game of one's own: one more entry of the catalog
        from kiwimodules import modules
        catalog = dict(next(s.default for s in modules.discover().get("games").settings if s.key == "catalog"))
        catalog["pong"] = {"title": "Pong", "image": "example.org/pong:1", "ports": ["4000/udp"], "data": {"scores": "/scores"}}
        out = self.render("g3", self.games_machine(servers={"p": {"game": "pong"}}, catalog=catalog))
        with open(os.path.join(out, "docker-compose.yml")) as f:
            pong = yaml.safe_load(f)["services"]["kn-game-p"]
        self.assertEqual((pong["image"], pong["ports"], pong["volumes"]),
                         ("example.org/pong:1", ["4000:4000/udp"], ["/home/user/docker/kn-games/p/scores:/scores:z"]))
        # no server at all: the module is there and starts nothing
        out = self.render("g4", self.games_machine())
        with open(os.path.join(out, "docker-compose.yml")) as f:
            self.assertFalse([n for n in yaml.safe_load(f)["services"] if "game" in n])

    def test_a_nextcloud_that_stops_lets_its_uploads_end(self):
        """Stopped in the middle of a large overwrite, the file kept what had arrived (a VM, 22 Dec 2026): PHP's workers were
        killed at once, the web server after dinit's 10 s."""
        out = self.render("sh3-uploads", json.loads(json.dumps(SH3)))
        with open(os.path.join(out, "docker-compose.yml")) as f:
            web = yaml.safe_load(f)["services"]["nextcloud-aio-apache"]
        self.assertEqual((web["command"], web["stop_grace_period"]), (["/bin/sh", "/kiwi-start.sh"], "135s"))
        # the proxy has the whole upload before Nextcloud sees any of it: it stops last, on both runtimes
        self.assertIn("kn-nginx", web["depends_on"])
        self.assertIn("/home/user/docker/nextcloud-aio-apache/kiwi-start.sh:/kiwi-start.sh:ro,z", web["volumes"])
        self.assertIn("TimeoutStopSec=150\n", read(out, "quadlets/nextcloud-aio-apache.container"))
        # the script for real: the image's services, each with the time, and dinit with all of them
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        for d in ("dinit.d", "bin"):
            os.makedirs(os.path.join(tmp, d))
        for s in ("apache", "caddy"):
            with open(os.path.join(tmp, "dinit.d", s), "w") as f:
                f.write("type = process\ncommand = %s" % s)
        with open(os.path.join(tmp, "bin", "dinit"), "w") as f:
            f.write("#!/bin/sh\necho \"$*\"\n")
        os.chmod(os.path.join(tmp, "bin", "dinit"), 0o755)
        script = read(out, "nextcloud-aio-apache/kiwi-start.sh").replace("/etc/dinit.d", tmp + "/dinit.d").replace("/tmp/kiwi-dinit", tmp + "/own")
        r = subprocess.run(["sh", "-c", script], capture_output=True, text=True, env=dict(os.environ, PATH=tmp + "/bin:" + os.environ["PATH"]))
        self.assertEqual(r.stdout, "--system --container --services-dir %s/own apache caddy\n" % tmp, r.stderr)
        self.assertEqual(read(tmp, "own/caddy"), "type = process\ncommand = caddy\nstop-timeout = 120\n")
        # PHP: its workers get the time, and dinit waits longer than they do
        before = read(out, "nextcloud-aio-nextcloud/kiwi-before.sh")
        self.assertIn("process_control_timeout = 120", before)
        self.assertIn("stop-timeout = 130", before)

    def test_nextclouds_web_server_hands_on_the_address_nginx_saw(self):
        """The image's Caddyfile takes X-Real-IP away since late 2026: every person was 127.0.0.1, and the refused logins of one device
        (an old app password) shut the sync clients of everybody out (429, a VM, 2 Jan 2027)."""
        out = self.render("sh3-address", json.loads(json.dumps(SH3)))
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        for d in ("dinit.d", "bin"):
            os.makedirs(os.path.join(tmp, d))
        with open(os.path.join(tmp, "bin", "dinit"), "w") as f:
            f.write("#!/bin/sh\n")
        os.chmod(os.path.join(tmp, "bin", "dinit"), 0o755)
        caddy = ("{\n\tservers {\n\t\ttrusted_proxies static private_ranges 100.64.0.0/10\n\t}\n}\n\nhttp://cloud.example.org:11000 {\n"
                 "\theader {\n\t\t-Server\n\t}\n%s\trequest_header -Forwarded\n\trequest_header -X-Forwarded-Prefix\n}\n")
        with open(os.path.join(tmp, "Caddyfile"), "w") as f:
            f.write(caddy % "\trequest_header -X-Real-IP\n")
        script = read(out, "nextcloud-aio-apache/kiwi-start.sh").replace("/tmp/", tmp + "/").replace("/etc/dinit.d", tmp + "/dinit.d")
        for _ in range(2):                      # (a second start finds nothing to take out)
            r = subprocess.run(["sh", "-c", script], capture_output=True, text=True, env=dict(os.environ, PATH=tmp + "/bin:" + os.environ["PATH"]))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(read(tmp, "Caddyfile"), caddy % "")

    def test_nextclouds_database_gets_its_settings_back_after_a_power_cut(self):
        out = self.render("sh3-dbguard", json.loads(json.dumps(SH3)))
        with open(os.path.join(out, "docker-compose.yml")) as f:
            db = yaml.safe_load(f)["services"]["nextcloud-aio-database"]
        self.assertEqual((db["entrypoint"], db["command"]), (["/bin/sh"], ["/kiwi-start.sh"]))
        self.assertIn("/home/user/docker/nextcloud-aio-database/kiwi-start.sh:/kiwi-start.sh:ro,z", db["volumes"])
        script = os.path.join(out, "nextcloud-aio-database", "kiwi-start.sh")
        self.assertEqual(subprocess.run(["sh", "-n", script]).returncode, 0)
        # run for real against a folder that looks like the database's: an emptied file is put back, a good one kept
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        data, sample, started = os.path.join(tmp, "data"), os.path.join(tmp, "sample"), os.path.join(tmp, "started")
        os.makedirs(data)
        with open(sample, "w") as f:
            f.write("listen_addresses = '*'\nmax_connections = 100\n")
        with open(os.path.join(tmp, "start.sh"), "w") as f:
            f.write("#!/bin/sh\ntouch %s\n" % started)
        os.chmod(os.path.join(tmp, "start.sh"), 0o755)
        with open(script) as f:
            text = f.read().replace("/var/lib/postgresql/data", data).replace(
                "/usr/local/share/postgresql/postgresql.conf.sample", sample).replace("exec /start.sh", "exec %s/start.sh" % tmp).replace(
                "=/mnt/data", "=" + os.path.join(tmp, "dump"))
        os.makedirs(os.path.join(tmp, "dump"))          # (an installation that runs: the image's mark is there)
        open(os.path.join(tmp, "dump", "initial-cleanup-done"), "w").close()
        guard = os.path.join(tmp, "guard.sh")
        with open(guard, "w") as f:
            f.write(text)
        conf = os.path.join(data, "postgresql.conf")

        def run(before):
            if before is not None:
                with open(conf, "w") as f:
                    f.write(before)
            r = subprocess.run(["sh", guard], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(os.path.exists(started))
            os.remove(started)
            return (open(conf).read() if os.path.exists(conf) else None), r.stdout
        self.assertEqual(run("log_min_messages = warning\n")[0], "log_min_messages = warning\n")     # no database yet: left alone
        open(os.path.join(data, "PG_VERSION"), "w").write("18\n")
        after, said = run("log_min_messages = warning\n")                         # what a power cut left
        self.assertEqual(after, "listen_addresses = '*'\nmax_connections = 100\n")
        self.assertIn("putting the image's own back", said)
        self.assertEqual(oct(os.stat(conf).st_mode & 0o777), "0o600")
        kept = "listen_addresses = '*'\nmax_connections = 5000\n"
        self.assertEqual(run(kept), (kept, ""))                                   # a good file is not touched

    def test_the_cache_mirrors_registries_behind_the_proxy_and_proxies_apt(self):
        m = json.loads(json.dumps(SH3))
        m["node"]["modules"] = ["vpn-client", "reverse-proxy", "cache"]
        m["node"].pop("preset", None)
        for k in ("cloud", "vault"):
            m["node"].pop(k, None)
        m["node"]["cache"] = {"registries": ["docker.io", "ghcr.io"]}
        out = self.render("sh3-cache", m)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            svcs = yaml.safe_load(f)["services"]
        self.assertIn("REGISTRY_PROXY_REMOTEURL=https://registry-1.docker.io", svcs["kn-cache-docker"]["environment"])
        self.assertIn("REGISTRY_PROXY_REMOTEURL=https://ghcr.io", svcs["kn-cache-ghcr"]["environment"])
        # a layer whose data expired is fetched again, not served empty (no in-memory descriptor cache)
        self.assertIn("REGISTRY_STORAGE_CACHE_BLOBDESCRIPTOR=off", svcs["kn-cache-docker"]["environment"])
        self.assertNotIn("kn-cache-quay", svcs)
        self.assertEqual(svcs["kn-cache-apt"]["ports"], ["3142:3142"])
        nginx = open(os.path.join(out, "kn-nginx", "nginx.conf")).read()
        site = nginx.split("server_name cache.sh3.home;", 1)[1]
        self.assertIn("set $mirror http://kn-cache-ghcr:5000; rewrite ^/v2/ghcr\\.io/(.*)$ /v2/$1 break;", site)   # set first: break ends them
        apt = open(os.path.join(out, "kn-cache", "apt-nginx.conf")).read()
        self.assertIn("deb.debian.org 1;", apt)
        self.assertIn("max_size=10g", apt)
        # install images: kept for the LAN at cache.<hostname>/files/<server>/<path>, from a few servers only
        self.assertIn("kn-cache-files", svcs)
        self.assertIn("set $files http://kn-cache-files:8080; proxy_pass $files;", site)
        files = open(os.path.join(out, "kn-cache", "files-nginx.conf")).read()
        for server in ("builds.coreos.fedoraproject.org 1;", "cdimage.debian.org 1;"):
            self.assertIn(server, files)
        self.assertIn("proxy_ssl_verify on;", files)
        self.assertEqual(files.count("max_size=10240m"), 2)
        # it says its machine's LAN address itself (kiwi-stack asks before it pulls), looked at every minute
        self.assertIn("location = /lan {", site)
        self.assertIn("set $lan http://kn-cache-files:8080; proxy_pass $lan;", site)
        self.assertIn("location = /lan { default_type text/plain; root /etc/nginx/lan; try_files /address =404; }", files)
        self.assertTrue([v for v in svcs["kn-cache-files"]["volumes"] if v.endswith("/kn-cache/lan:/etc/nginx/lan:ro,z")])
        lan = os.path.join(out, "kn-cache", "lan.sh")
        units = [f for _d, _s, fs in os.walk(out) for f in fs if f.startswith("kn-cache-lan.")]
        self.assertEqual(sorted(units), ["kn-cache-lan.service", "kn-cache-lan.timer"])
        self.assertEqual(self.lan_said(lan, "default via 192.168.7.1 dev eno1 proto dhcp", "192.168.7.30/24"), "192.168.7.30")
        self.assertEqual(self.lan_said(lan, "default dev ppp0 scope link", "93.184.216.34/32"), "")
        self.assertEqual(self.lan_said(lan, "", ""), "")
        m["node"]["cache"]["files"] = False
        out = self.render("sh3-cache-nofiles", m)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            self.assertNotIn("kn-cache-files", yaml.safe_load(f)["services"])
        self.assertNotIn("kn-cache-files", open(os.path.join(out, "kn-nginx", "nginx.conf")).read())
        self.assertIn("set $lan http://kn-cache-apt:3142; proxy_pass $lan;", open(os.path.join(out, "kn-nginx", "nginx.conf")).read())
        m["node"]["cache"]["apt"] = False           # neither web server: nobody would answer, so nothing is asked
        out = self.render("sh3-cache-images", m)
        self.assertNotIn("location = /lan", open(os.path.join(out, "kn-nginx", "nginx.conf")).read())
        self.assertFalse([f for _d, _s, fs in os.walk(out) for f in fs if "cache-lan" in f or f == "lan.sh"])

    def lan_said(self, script, route, address):
        """What lan.sh writes on a machine with this default route and this address on its card."""
        import subprocess
        import tempfile
        with tempfile.TemporaryDirectory() as t, open(script) as f:
            with open(os.path.join(t, "ip"), "w") as g:
                g.write("#!/bin/sh\ncase \"$*\" in *route*) echo '%s' ;; *'dev eno1 '*|*'dev ppp0 '*) echo '2: x inet %s scope global x' ;; esac\n" % (route, address))
            os.chmod(os.path.join(t, "ip"), 0o755)
            text = re.sub(r'(?m)^f=.*$', 'f="%s/lan/address"' % t, f.read())
            subprocess.run(["bash", "-c", text], env={"PATH": t + ":" + os.environ["PATH"]}, check=True)
            with open(os.path.join(t, "lan", "address")) as g:
                return g.read().strip()

    def test_a_node_lets_partners_open_only_the_shared_names(self):
        m = json.loads(json.dumps(SH3))
        m["node"].setdefault("reverse-proxy", {})["federation"] = {
            "names": {"cloud.sh3.home": {"allow": ["10.10.3.0/24"], "deny": ["10.10.0.0/16"]}},
            "deny": ["10.10.0.0/16"]}
        out = self.render("sh3-fed", m)
        nginx = open(os.path.join(out, "kn-nginx", "nginx.conf")).read()
        cloud = nginx.split("server_name cloud.sh3.home;", 1)[1].split("server {", 1)[0]
        vault = nginx.split("server_name vault.sh3.home;", 1)[1].split("server {", 1)[0]
        self.assertLess(cloud.index("allow 10.10.3.0/24;"), cloud.index("deny 10.10.0.0/16;"))
        self.assertIn("deny 10.10.0.0/16;", vault)
        self.assertNotIn("allow 10.10.3.0/24;", vault)


class TestAccess(unittest.TestCase):
    """Who on the VPN may reach what: a group's reach names nodes, one service or one port."""
    setUp, tearDown, render, write = TestRender.setUp, TestRender.tearDown, TestRender.render, TestRender.write

    def start_of(self, name, groups, dns_records=None):
        m = json.loads(json.dumps(MACHINES["gate"]))
        m["master"]["vpn-server"]["groups"] = groups
        m["dns_records"] = dns_records or RECORDS
        out = self.render(name, m)
        path = os.path.join(out, "km-vpn-server", "start.sh")
        self.assertEqual(subprocess.run(["sh", "-n", path]).returncode, 0)
        return vpn_rules(out)

    def test_a_narrow_group_reaches_a_linked_network_only_when_named(self):
        m = json.loads(json.dumps(MACHINES["gate"]))
        m["master"]["vpn-server"]["groups"] = {
            "guests": {"subnet": "10.8.1.0/24", "reach": ["nodes"]},
            "friends": {"subnet": "10.8.2.0/24", "reach": ["nodes", "kiwi2"]},
            "devices": {"subnet": "10.8.3.0/24", "reach": ["all"]}}
        m["master"]["vpn-server"]["federation"] = {"kiwi2": {
            "endpoint": "198.51.100.9", "public_key": "cGFydG5lci1wdWJsaWMta2V5LW5vdC1yZWFsLTAwMDA9", "mesh": "10.10.0.0/16",
            "domain": "internal", "dns": "10.10.0.1", "share": [], "from": [], "as": "10.8.255.1"}}
        m["dns_records"] = RECORDS
        start = vpn_rules(self.render("gate-groups-fed", m))
        self.assertIn("-A FORWARD -s 10.8.1.0/24 -d 10.10.0.0/16 -j DROP", start)       # not named: what kiwi2 opens is not theirs
        self.assertIn("-A FORWARD -s 10.8.2.0/24 -d 10.10.0.0/16 -j ACCEPT", start)     # named
        self.assertNotIn("-s 10.8.3.0/24 -d 10.10.0.0/16", start)                      # everything: as before
        self.assertNotIn("reach kiwi2: no such name", start)

    def test_a_group_reaches_one_service_or_one_port_of_a_node(self):
        start = self.start_of("gate-access", {
            "guests": {"subnet": "10.8.1.0/24", "reach": ["cloud.sh3", "m1:22", "min", "vault.sh3.home", "nowhere"], "peers": False},
            "family": {"subnet": "10.8.5.0/24", "reach": ["sh3", "cloud.sh3", "10.8.0.99"]}})
        g = [x for x in start.splitlines() if "-s 10.8.1.0/24" in x]
        for want in ("-d 10.8.0.25 -p tcp --dport 443 -j ACCEPT", "-d 10.8.0.25 -p tcp --dport 80 -j ACCEPT",   # a service: its web address
                     "-d 10.8.0.6 -p tcp --dport 22 -j ACCEPT",                                                 # a port
                     "-d 10.8.0.9 -j ACCEPT"):                                                                  # a whole node
            self.assertTrue(any(x.endswith(want) for x in g), want)
        self.assertFalse(any(x.endswith("-d 10.8.0.25 -j ACCEPT") or x.endswith("-d 10.8.0.6 -j ACCEPT") for x in g))
        self.assertEqual(len([x for x in g if "--dport 443" in x and "FORWARD" in x]), 1)      # two services of sh3: one rule
        self.assertEqual(g[-2:], ["iptables -A FORWARD -s 10.8.1.0/24 -d 10.8.0.0/16 -j DROP",
                                  "iptables -A FORWARD -s 10.8.1.0/24 -o eth0 -d 172.64.0.0/24 -j DROP"])     # the master's own containers
        self.assertIn("# reach nowhere: no such name in this fleet, left out", start)
        self.assertNotIn("-d nowhere", start)
        f = [x for x in start.splitlines() if "-s 10.8.5.0/24" in x]
        self.assertIn("iptables -A FORWARD -s 10.8.5.0/24 -d 10.8.0.25 -j ACCEPT", f)          # the whole node: no port rules beside it
        self.assertFalse(any("--dport" in x and "FORWARD" in x for x in f))
        self.assertIn("iptables -A FORWARD -s 10.8.5.0/24 -d 10.8.0.99 -j ACCEPT", f)          # an address as written
        self.assertIn("iptables -A FORWARD -s 10.8.5.0/24 -d 10.8.0.6 -j DROP", f)             # the other nodes, one by one

    def test_a_group_reaches_a_page_with_a_name_of_its_own(self):
        """The control page is control.home on whatever machine: control.sh3 in a rule is that machine's web address, not a
        name nobody knows (23 Dec 2026: a phone's one-time key reached nothing, so its QR code did not join)."""
        self.assertFalse([n for _a, n in RECORDS if n.startswith("control.")])
        start = self.start_of("gate-own-name", {
            "kiwi-join": {"subnet": "10.8.6.0/24", "reach": ["control.sh3"], "peers": False, "internet": False, "admin": False},
            "typo": {"subnet": "10.8.7.0/24", "reach": ["control.sh4", "wiki.sh3:22", "wiki.shop"], "peers": False}},
            dns_records=RECORDS + [["10.8.0.25", "shop.home"]])
        g = [x for x in start.splitlines() if "-A FORWARD -s 10.8.6.0/24" in x and "10.8.0.25" in x]
        self.assertEqual(g, ["iptables -A FORWARD -s 10.8.6.0/24 -d 10.8.0.25 -p tcp --dport %s -j ACCEPT" % p for p in (80, 443)])
        self.assertNotIn("reach control.sh3: no such name", start)
        for wrong in ("control.sh4", "wiki.sh3:22", "wiki.shop"):   # no such machine; a port belongs to a machine; shop is a page
            self.assertIn("# reach %s: no such name in this fleet, left out" % wrong, start)
        self.assertFalse([x for x in start.splitlines() if "-s 10.8.7.0/24 -d 10.8.0.25" in x and "ACCEPT" in x])

    def test_apps_are_the_web_pages_of_every_node_and_nothing_else(self):
        start = self.start_of("gate-apps", {"family": {"subnet": "10.8.5.0/24", "reach": ["apps"]}})
        f = [x for x in start.splitlines() if "-s 10.8.5.0/24" in x and "FORWARD" in x]
        for ip in ("10.8.0.6", "10.8.0.25", "10.8.0.9"):
            self.assertIn("iptables -A FORWARD -s 10.8.5.0/24 -d %s -p tcp --dport 443 -j ACCEPT" % ip, f)
            self.assertIn("iptables -A FORWARD -s 10.8.5.0/24 -d %s -j DROP" % ip, f)          # no SSH, nothing else
            self.assertNotIn("iptables -A FORWARD -s 10.8.5.0/24 -d %s -j ACCEPT" % ip, f)

    def test_a_group_reaches_of_the_master_what_it_was_given(self):
        """Every group gets the answers to what the master starts, its names (DNS) and ping; Tor's SOCKS port with
        the internet; the admin pages with admin; the rest of the master only by all, its name, an address or range
        holding its mesh address, or one port of it. At every address of its own: no -d."""
        start = self.start_of("gate-master", {
            "kiwi-join": {"subnet": "10.8.6.0/24", "reach": ["cloud.sh3"], "peers": False, "internet": False, "admin": False},
            "devices": {"subnet": "10.8.3.0/24", "reach": ["all"], "admin": True},
            "routers": {"subnet": "10.8.4.0/24", "reach": ["all"]},
            "guests": {"subnet": "10.8.1.0/24", "reach": ["nodes"], "peers": False},
            "pentest": {"subnet": "10.8.2.0/24", "reach": [], "peers": False},
            "ssh": {"subnet": "10.8.7.0/24", "reach": ["gate:22", "sh3"]},
            "named": {"subnet": "10.8.8.0/24", "reach": ["gate"]},
            "range": {"subnet": "10.8.9.0/24", "reach": ["10.8.0.0/24"]},
            "admins": {"subnet": "10.8.10.0/24", "reach": ["apps"], "admin": True}})

        def master(subnet):
            head = "iptables -A INPUT -i wg0 -s %s " % subnet
            return [x[len(head):] for x in start.splitlines() if x.startswith(head)]
        basics = ["-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", "-p udp --dport 53 -j ACCEPT",
                  "-p tcp --dport 53 -j ACCEPT", "-p icmp --icmp-type echo-request -j ACCEPT"]
        pages = ("80", "443", "8081")                  # (the web server and Pi-hole's own)
        admin = ["-p tcp --dport %s -j DROP" % p for p in pages]
        tor = ["-p tcp --dport 9050 -j ACCEPT"]
        # the phones' one-time places: the names and ping, nothing else (no Tor either: no internet)
        self.assertEqual(master("10.8.6.0/24"), admin + basics + ["-j DROP"])
        # everything: all of the master as before, the admin pages by the switch
        # (and open by name: start.sh closes them behind this chain with admin_from_mesh off; tests/netns/admin-groups.sh)
        self.assertEqual(master("10.8.3.0/24"), ["-p tcp --dport %s -j ACCEPT" % p for p in pages])
        self.assertEqual(master("10.8.4.0/24"), admin)
        # every node (the master is none) or nothing: Tor, which is a way to the internet
        self.assertEqual(master("10.8.1.0/24"), admin + basics + tor + ["-j DROP"])
        self.assertEqual(master("10.8.2.0/24"), admin + basics + tor + ["-j DROP"])
        # one port of the master, beside a whole node
        self.assertEqual(master("10.8.7.0/24"), admin + basics + tor + ["-p tcp --dport 22 -j ACCEPT", "-j DROP"])
        self.assertIn("iptables -A FORWARD -s 10.8.7.0/24 -d 10.8.0.25 -j ACCEPT", start)
        # the master by its name, or a range holding its mesh address: all of it but the admin pages
        self.assertEqual(master("10.8.8.0/24"), admin)
        self.assertEqual(master("10.8.9.0/24"), admin)
        # the admin switch: the admin pages and Pi-hole's own page, not the rest
        self.assertEqual(master("10.8.10.0/24"), basics + ["-p tcp --dport %s -j ACCEPT" % p for p in ("9050", "80", "443", "8081")]
                         + ["-j DROP"])
        # before the accept-all for wg0
        self.assertLess(start.index("-s 10.8.6.0/24 -j DROP"), start.index("iptables -A FORWARD -i wg0 -j ACCEPT"))

    def test_a_groups_internet_is_the_internet_alone(self):
        """A group that reaches nothing and has Internet got to the master's own containers and its host at their addresses
        (Portainer at 172.x.0.250, past the switch Admin services), and without an exit to the LAN of a master at home or a
        hosting provider's metadata (backlog 36, 17 Dec 2026). tests/netns/groups-rules.sh shows it with the kernel."""
        groups = {"devices": {"subnet": "10.8.3.0/24", "reach": ["all"], "admin": True},
                  "routers": {"subnet": "10.8.4.0/24", "reach": ["all"]},
                  "guests": {"subnet": "10.8.1.0/24", "reach": ["nodes"], "peers": False},
                  "quiet": {"subnet": "10.8.2.0/24", "reach": [], "internet": False}}

        def dropped(name, subnet, exits):
            m = json.loads(json.dumps(MACHINES["gate"]))
            m["master"]["vpn-server"]["groups"] = groups
            if not exits:
                m["master"].pop("vpn-client")
                m["master"]["modules"] = ["vpn-server", "dns", "reverse-proxy"]
            rules = read(self.render("%s-%s" % (name, subnet.split(".")[2]), m), "km-vpn-server/groups.rules")
            head = "-A KIWI_GROUPS_FWD -s %s -o eth0 -d " % subnet
            return [x[len(head):].split()[0] for x in rules.splitlines() if x.startswith(head) and x.endswith(" -j DROP")]
        private = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16"]
        for name, exits in (("gate-with-exit", True), ("gate-no-exit", False)):
            self.assertEqual(dropped(name, "10.8.3.0/24", exits), [])                   # all of it, and the admin pages
            self.assertEqual(len(dropped(name, "10.8.4.0/24", exits)), 1)               # all, without the admin pages: its containers
            self.assertEqual(dropped(name, "10.8.2.0/24", exits), [])                   # no Internet: nothing leaves at all
            self.assertEqual(dropped(name, "10.8.1.0/24", exits)[1:], [] if exits else private)

    def test_the_groups_rules_load_at_once_and_again_when_they_change(self):
        """A machine added to the network was out of reach for every group without `all` until the master's maintenance
        window: the rules were part of start.sh, so the VPN server had to restart (16 Dec 2026). They are a file of their
        own, which the running server reads again (`live`), as iptables-restore takes it: all at once."""
        m = json.loads(json.dumps(MACHINES["gate"]))
        m["master"]["vpn-server"]["groups"] = {"guests": {"subnet": "10.8.1.0/24", "reach": ["nodes"], "peers": False},
                                               "quiet": {"subnet": "10.8.2.0/24", "reach": [], "internet": False}}
        m["dns_records"] = RECORDS
        out = self.render("gate-live", m)
        rules = read(out, "km-vpn-server/groups.rules")
        for line in rules.splitlines():
            self.assertRegex(line, r"^(#.*|\*filter|:KIWI_GROUPS_[A-Z]+ - \[0:0\]|-A KIWI_GROUPS_[A-Z]+ .*|COMMIT)$")
        self.assertEqual((rules.count("COMMIT"), rules.count("*filter"), rules.count("\n*")), (1, 1, 1))     # one table: one commit
        self.assertIn("-A KIWI_GROUPS_FWD -s 10.8.1.0/24 -d 10.8.0.25 -j ACCEPT\n", rules)
        self.assertIn("-A KIWI_GROUPS_FWD -s 10.8.2.0/24 ! -d 10.8.0.0/16 -j DROP\n", rules)               # no internet: no way out
        start = read(out, "km-vpn-server/start.sh")
        self.assertNotIn("10.8.1.0/24", start)                                  # another machine, another rule: start.sh stays
        # the chains stand before wg0's accept-all
        self.assertLess(start.index("-A FORWARD -j KIWI_GROUPS_FWD"), start.index("iptables -A FORWARD -i wg0 -j ACCEPT"))
        with open(os.path.join(os.path.dirname(__file__), "..", "modules", "vpn-server", "module.yaml")) as f:
            self.assertIn("vpn-server/groups.rules\", mode: 0644, live: true }", f.read())       # (its change restarts nothing)
        self.assertIn("KIWI_GROUPS_FWD -s 10.8.1.0/24 -d 10.8.0.0/16 -j DROP", rules)
        # the control node gets its answers from every group, also from one that reaches nothing: only answers, and before the DROPs
        self.assertNotIn("ESTABLISHED,RELATED -j ACCEPT\n-A KIWI_GROUPS_FWD -s", rules)                    # (a network without one)
        m["dns_records"] = RECORDS + [["10.8.0.25", "control.sh3.home"]]
        rules = read(self.render("gate-control", m), "km-vpn-server/groups.rules")
        answers = "-A KIWI_GROUPS_FWD -d 10.8.0.25 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n"
        self.assertEqual(rules.count(answers), 1)
        self.assertLess(rules.index(answers), rules.index("-j DROP"))
        # ... and the answers of a connection that was open through the other master when that one went away: this one
        # never saw it start (tests/netns/one-address-master.sh: the transfer stops without). No SYN: nothing is opened
        self.assertIn(answers + "-A KIWI_GROUPS_FWD -d 10.8.0.25 -p tcp ! --syn -j ACCEPT\n", rules)

    def test_a_machine_that_waits_at_boot_has_an_address_of_its_own(self):
        """NAME-boot (kiwi-server's docs/design/one-address.md): a machine's boot system is reached at an address of its
        own, port 22, on every master: the place in the last /20 of the VPN subnet that its tunnel's port has after
        61000. From the control node and the admin groups only; everything else there is refused. No port at the master's
        own address any more."""
        self.assertEqual(modules.boot_range("10.8.0.0/16"), "10.8.240.0/20")
        self.assertEqual(modules.boot_range("10.59.0.0/16"), "10.59.240.0/20")
        self.assertEqual(modules.boot_range("192.168.1.0/24"), "")              # (a home network standing in for the VPN: none)
        self.assertEqual(modules.boot_address(61005, "10.8.0.0/16"), "10.8.240.5")
        self.assertEqual(modules.boot_address("62284", "10.8.0.0/16"), "10.8.245.4")     # (10.8.5.4)
        self.assertEqual(modules.boot_address(63048, "10.8.0.0/16"), "10.8.248.0")       # the masters' own, after the machines'
        for port in (61000, 60999, 65095, "x", None):
            self.assertEqual(modules.boot_address(port, "10.8.0.0/16"), "", port)
        m = json.loads(json.dumps(MACHINES["gate"]))
        m["master"]["vpn-server"].update(unlock_tunnels=[61005, 63048], admin_from_mesh=False, groups={
            "devices": {"subnet": "10.8.3.0/24", "reach": ["all"], "admin": True},
            "family": {"subnet": "10.8.5.0/24", "reach": ["apps"]}})
        m["dns_records"] = RECORDS + [["10.8.0.25", "control.sh3.home"]]
        out = self.render("gate-boot", m)
        start = read(out, "km-vpn-server/start.sh")
        self.assertEqual(subprocess.run(["sh", "-n", os.path.join(out, "km-vpn-server", "start.sh")]).returncode, 0)
        gw = re.search(r"-d 10\.8\.240\.5 -j DNAT --to-destination ([0-9.]+):61005\n", start).group(1)
        self.assertIn("iptables -t nat -A KIWI_BOOT -p tcp -d 10.8.248.0 -j DNAT --to-destination %s:63048\n" % gw, start)
        into = [x for x in start.splitlines() if x.endswith("-j KIWI_BOOT")]
        self.assertEqual(into, ["iptables -t nat -A PREROUTING -i wg0 -s %s -d 10.8.240.0/20 -p tcp --dport 22 -j KIWI_BOOT" % src
                                for src in ("10.8.0.25", "10.8.3.0/24")])       # the control node, the admin group; not family
        self.assertIn("iptables -A FORWARD -i wg0 -o eth0 -d %s -p tcp -m multiport --dports 61005,63048 -m conntrack --ctstate DNAT "
                      "--ctorigdstport 22 -j ACCEPT\n" % gw, start)
        self.assertIn("iptables -A FORWARD -i wg0 -d 10.8.240.0/20 -p tcp -j REJECT --reject-with tcp-reset\n", start)
        self.assertNotIn("-d 10.8.0.1 -p tcp -m multiport", start)              # (the ports at the master's own address: gone)
        self.assertNotIn("KIWI_BOOT", read(self.render("gate-no-boot", MACHINES["gate"]), "km-vpn-server/start.sh"))

    def test_every_master_answers_names_at_one_address(self):
        """One address for the DNS server (kiwi-server's docs/design/one-address.md): 10.8.254.53 on each master's wg0, names
        and ping only. A second master's has the size of the VPN subnet: its DNS answers by the range asked in."""
        self.assertEqual(modules.names_address("10.8.0.0/16"), "10.8.254.53")
        self.assertEqual(modules.names_address("10.59.0.0/19"), "10.59.30.53")
        self.assertEqual(modules.names_address("192.168.1.0/24"), "")
        self.assertEqual(modules.boot_address(61000 + 2048 + 15, "10.8.0.0/16"), "10.8.248.15")     # the last boot name: below it
        m = json.loads(json.dumps(MACHINES["gate"]))
        start = read(self.render("gate-names", m), "km-vpn-server/start.sh")
        self.assertIn("ip addr replace 10.8.254.53/32 dev wg0\n", start)
        self.assertIn("".join("iptables -A INPUT -i wg0 -d 10.8.254.53 -p %s ! --dport 53 -j REJECT\n" % x for x in ("udp", "tcp")), start)
        m["master"]["vpn-server"].update(server_ip="10.8.0.2", phones_subnet="10.9.0.0/16")
        start = read(self.render("gate-names-b", m), "km-vpn-server/start.sh")
        self.assertIn("ip addr replace 10.8.254.53/16 dev wg0\n", start)
        self.assertLess(start.index("ip addr replace 10.8.0.2/16"), start.index("ip addr replace 10.8.254.53/16"))  # (its own first)
        m["master"]["dns"] = dict(m["master"].get("dns") or {}, network_mode="")
        self.assertNotIn("254.53", read(self.render("gate-names-c", m), "km-vpn-server/start.sh"))      # (its DNS is not in there)

    def test_a_second_master_translates_its_range_for_phones(self):
        """One address per machine: a phone with the plain WireGuard app tells two masters apart by range only. The
        second master translates its range (phones_subnet) to the VPN subnet, the phone appears to a machine at its own
        place in that range, the master answers there itself, and its Pi-hole
        answers by the range a question came in on. The first master has nothing of it."""
        m = json.loads(json.dumps(MACHINES["gate"]))
        one = self.render("gate-one", m)
        self.assertNotIn("NETMAP", read(one, "km-vpn-server/start.sh"))
        self.assertNotIn("localise-queries", read(one, "docker-compose.yml"))
        m["master"]["vpn-server"].update(server_ip="10.8.0.2", phones_subnet="10.9.0.0/16", unlock_tunnels=[61005])
        out = self.render("gate-b", m)
        start = read(out, "km-vpn-server/start.sh")
        self.assertEqual(subprocess.run(["sh", "-n", os.path.join(out, "km-vpn-server", "start.sh")]).returncode, 0)
        self.assertIn("    ip addr replace 10.8.0.2/16 dev wg0\n    ip addr del 10.8.0.2/24 dev wg0 2>/dev/null\n    ip addr replace 10.9.0.2/16 dev wg0\n", start)
        lines = ["iptables -t nat -A PREROUTING -i wg0 -d 10.9.0.2 -j RETURN",
                 "iptables -t nat -A PREROUTING -i wg0 -d 10.9.0.0/16 -j NETMAP --to 10.8.0.0/16",
                 "iptables -t nat -A POSTROUTING -o wg0 -s 10.8.0.0/16 -m conntrack --ctstate DNAT --ctorigdst 10.9.0.0/16 -j NETMAP --to 10.9.0.0/16"]
        self.assertIn("\n".join(lines) + "\n", start)
        # what the master asks itself (its host and containers at the stack address, 127.0.0.1 beside the VPN server) counts as
        # asked at its own address: one address for a name, never the one in the range for phones, which is dead from here
        for proto in ("udp", "tcp"):
            self.assertIn("iptables -t nat -A PREROUTING ! -i wg0 -p %s --dport 53 -m addrtype --dst-type LOCAL -j DNAT --to-destination 10.8.0.2\n"
                          "iptables -t nat -A OUTPUT -d 127.0.0.0/8 -p %s --dport 53 -j DNAT --to-destination 10.8.0.2\n" % (proto, proto), start)
        # with Docker its own resolver at 127.0.0.11 stays: a new Pi-hole asks it before it answers itself (the lab, 30 Dec 2026)
        self.assertNotIn("127.0.0.11", start)
        m["master"]["runtime"] = "docker"
        docker = read(self.render("gate-b-docker", m), "km-vpn-server/start.sh")
        del m["master"]["runtime"]
        for proto in ("udp", "tcp"):
            rules = [x for x in docker.splitlines() if x.startswith("iptables -t nat -A OUTPUT ") and "-p %s --dport 53" % proto in x]
            self.assertEqual(rules, ["iptables -t nat -A OUTPUT -d 127.0.0.11/32 -p %s --dport 53 -j RETURN" % proto]
                             + ["iptables -t nat -A OUTPUT -d %s -p %s --dport 53 -j DNAT --to-destination 10.8.0.2" % (at, proto)
                                for at in ("172.64.0.3/32", "127.0.0.0/8")])
        # a machine's boot name at its place in that range too, before the translation takes the packet
        boot = "iptables -t nat -A KIWI_BOOT -p tcp -d 10.9.240.5 -j DNAT --to-destination"
        self.assertIn(boot, start)
        self.assertLess(start.index("-d 10.9.240.0/20 -p tcp --dport 22 -j KIWI_BOOT"), start.index("-j NETMAP"))
        compose = read(out, "docker-compose.yml")
        self.assertNotIn("WG_DEFAULT_DNS", compose)       # client configs come from the network data
        self.assertIn("local-ttl=30;localise-queries", compose)
        # a range that is the VPN subnet, or a master outside the VPN subnet: refused
        for change, said in (({"phones_subnet": "10.8.0.0/16"}, "a range of its own"), ({"server_ip": "10.7.0.2"}, "has no place in its range")):
            bad = json.loads(json.dumps(m))
            bad["master"]["vpn-server"].update(change)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code = cli.main(["render", self.write("gate-b-bad", bad), "-o", os.path.join(self.tmp, "gate-b-bad.bundle")])
            self.assertEqual(code, 1)
            self.assertIn(said, err.getvalue())

    OTHER = {"name": "gate-b", "address": "10.8.0.2", "endpoint": "203.0.113.2:51823", "public_key": "B" * 42 + "A="}

    def test_a_master_takes_the_tickets_of_pcs_at_home(self):
        """kiwi-server's docs/design/pc-at-home.md: with a key for them the VPN server has home.sh, the key (0600, nowhere else) and the port, on the
        VPN alone. Without one nothing of it exists. (tests/netns/home-ticket.sh proves it with WireGuard.)"""
        m = json.loads(json.dumps(MACHINES["gate"]))
        one = self.render("gate-no-home", m)
        self.assertNotIn("51826", read(one, "km-vpn-server/start.sh"))
        for rel in ("home.sh", "home.conf"):
            self.assertFalse(os.path.exists(os.path.join(one, "km-vpn-server", rel)))
        m["master"]["vpn-server"]["home_key"] = "Ab3" * 21 + "x"
        out = self.render("gate-home", m)
        self.assertEqual(subprocess.run(["bash", "-n", os.path.join(out, "km-vpn-server", "home.sh")]).returncode, 0)
        self.assertEqual([x for x in read(out, "km-vpn-server/home.conf").splitlines() if not x.startswith("#")], ["key " + "Ab3" * 21 + "x"])
        self.assertEqual(os.stat(os.path.join(out, "km-vpn-server", "home.conf")).st_mode & 0o777, 0o600)
        start = read(out, "km-vpn-server/start.sh")
        for rel in ("km-vpn-server/start.sh", "km-vpn-server/home.sh", "docker-compose.yml"):
            self.assertNotIn("Ab3Ab3", read(out, rel), rel)
        self.assertNotIn("51826", read(out, "docker-compose.yml"))                  # (never open to the Internet)
        mine = [x for x in start.splitlines() if "51826" in x]
        self.assertEqual(mine[-1], "iptables -A INPUT -p tcp --dport 51826 -j DROP")
        self.assertEqual([x for x in mine[:-1] if " -i wg0 -s 10.8.0.0/" not in x], [])
        self.assertIn("( until ! current || bash /etc/wireguard/home.sh; do sleep 5; done )", start)
        self.assertNotIn("51827", start)
        self.assertIn(" port=51826 link=\n", read(out, "km-vpn-server/home.sh"))
        # with another master in use: a ticket also over the link, on a port of its own, and the way there from here, whatever a group may reach
        m["master"]["vpn-server"].update(other_master=self.OTHER, other_master_psk="D" * 42 + "A=")
        out = self.render("gate-home-two", m)
        start = read(out, "km-vpn-server/start.sh").splitlines()
        self.assertIn(" port=51826 link=51827\n", read(out, "km-vpn-server/home.sh"))
        self.assertNotIn("51827", read(out, "docker-compose.yml"))
        link = [x for x in start if "51827" in x]
        self.assertRegex(link[0], r"^iptables -t nat -A PREROUTING -i wg-masters -s 10\.8\.0\.0/\d+ -d 10\.8\.0\.1 -p tcp --dport 51826 -j DNAT --to-destination 10\.8\.0\.1:51827$")
        self.assertEqual(link[-1], "iptables -A INPUT -p tcp --dport 51827 -j DROP")
        self.assertEqual([x for x in link[1:-1] if " -i wg-masters -s 10.8.0.0/" not in x or " --ctstate DNAT " not in x], [])
        self.assertEqual([x for x in start if "--dport 51826" in x and "-i wg-masters" in x and " DNAT " not in x], [])
        on = ["iptables -A KIWI_MASTERS -i wg0 -o wg-masters -d 10.8.0.2 -p " + x for x in ("tcp --dport 51826 -j ACCEPT", "icmp --icmp-type echo-request -j ACCEPT")]
        self.assertEqual([x for x in start if x.startswith("iptables -A KIWI_MASTERS -i wg0 ")], on)
        self.assertGreater(start.index(on[0]), max(i for i, x in enumerate(start) if x.startswith("iptables -A KIWI_MASTERS") and x.endswith("-j DROP")))

    def test_two_masters_in_use_have_a_link(self):
        """docs/design/two-masters.md (kiwi-server): with another master in use the VPN server has wg-masters beside wg0, its
        script, its data (0600) and its port; what start.sh says of wg0 for the master's own ports it says of the link too, its
        chain comes before the groups', and nothing starts without it. With one master nothing of it exists."""
        m = json.loads(json.dumps(MACHINES["gate"]))
        one = self.render("gate-alone", m)
        for rel in ("km-vpn-server/start.sh", "docker-compose.yml"):
            for word in ("masters.sh", "MASTERS", "51823", "rp_filter"):
                self.assertNotIn(word, read(one, rel), rel)
        self.assertFalse(os.path.exists(os.path.join(one, "km-vpn-server", "masters.sh")))
        self.assertFalse(os.path.exists(os.path.join(one, "km-vpn-server", "masters.conf")))
        psk = "C" * 42 + "A="
        m["master"]["vpn-server"].update(other_master=dict(self.OTHER), other_master_psk=psk)
        out = self.render("gate-of-two", m)
        for rel in ("start.sh", "masters.sh"):
            self.assertEqual(subprocess.run(["bash", "-n", os.path.join(out, "km-vpn-server", rel)]).returncode, 0, rel)
        conf = read(out, "km-vpn-server/masters.conf")
        self.assertEqual([x for x in conf.splitlines() if not x.startswith("#")],
                         ["name gate-b", "address 10.8.0.2", "endpoint 203.0.113.2:51823", "key " + self.OTHER["public_key"], "psk " + psk])
        self.assertEqual(os.stat(os.path.join(out, "km-vpn-server", "masters.conf")).st_mode & 0o777, 0o600)
        for rel in ("km-vpn-server/start.sh", "km-vpn-server/masters.sh", "docker-compose.yml"):
            self.assertNotIn(psk, read(out, rel), rel)
        compose = read(out, "docker-compose.yml")
        self.assertRegex(compose, r"(?m)^ +- [0-9.:]*51823:51823/udp$")
        self.assertIn("- net.ipv4.conf.all.rp_filter=2\n", compose)
        start = read(out, "km-vpn-server/start.sh")
        mine = [x for x in start.splitlines() if x.startswith("iptables ") and " INPUT " in x and "-i wg0" in x]
        self.assertTrue(mine)
        for line in mine:
            self.assertIn(line.replace("-i wg0", "-i wg-masters"), start)
        # its chain comes first of all, from it and into it, and is part of the one load: nothing passes without it. Nor does anything
        # come from another linked network into it
        ways = ["iptables -A FORWARD %s wg-masters -j KIWI_MASTERS" % x for x in ("-i", "-o")]
        self.assertEqual([x for x in function(start, "masters_rules").splitlines() if x.startswith("iptables -A FORWARD ")], ways)
        self.assertIn(" masters_rules && own_rules && ", start)
        # a loop that was killed starts again and first takes its old routes away;
        # a peer of the link carries this master's own peers, never the VPN subnet; the VPN server is well with wg0 only
        self.assertIn('bash /etc/wireguard/masters.sh "$start" && break', start)
        self.assertIn('kill -0 "$pid"', function(start, "masters_work"))
        loop = read(out, "km-vpn-server/masters.sh")
        self.assertLess(loop.index('ip link delete "$link"'), loop.index("ip link add"))
        self.assertNotRegex(loop, r'allowed-ips "?\$subnet')
        self.assertIn("wg show wg0 | grep -q interface", compose)
        # the second key while the other one's is rotated; and no half of it
        m["master"]["vpn-server"]["other_master"]["next_key"] = "D" * 42 + "A="
        self.assertIn("\nnext %s\n" % ("D" * 42 + "A="), read(self.render("gate-rotated", m), "km-vpn-server/masters.conf"))

    def test_the_link_goes_to_the_next_key_when_both_shook_hands_in_one_second(self):
        """WireGuard gives a handshake in whole seconds. The other master got its new key in the second its session under the old one was
        renewed: the old key kept the link, with nobody behind it, until the next handshake (the lab, 1 Jan 2027)."""
        m = json.loads(json.dumps(MACHINES["gate"]))
        m["master"]["vpn-server"].update(other_master=dict(self.OTHER), other_master_psk="C" * 42 + "A=")
        holds = function(read(self.render("gate-tie", m), "km-vpn-server/masters.sh"), "holds")
        for shook, nxt, want in (("old 50\nnew 50", "new", "new"), ("new 50\nold 50", "new", "new"), ("old 50\nnew 49", "new", "old"),
                                 ("old 49\nnew 50", "new", "new"), ("new 0\nold 0", "new", "old"), ("old 50", "", "old"), ("old 0", "", "old")):
            r = subprocess.run(["bash", "-c", """
declare -A ours=()
link=wg-masters holder='' other=10.8.0.2 key=old next=$2
wg() { if [ "$1" = show ]; then printf '%s\n' "$shook"; else echo "$*"; fi; }
shook=$1
""" + holds + "\nholds\n", "_", shook, nxt], capture_output=True, text=True)
            self.assertIn("set wg-masters peer %s allowed-ips 10.8.0.2/32\n" % want, r.stdout, (shook, r.stderr))
        del m["master"]["vpn-server"]["other_master"]["endpoint"]
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = cli.main(["render", self.write("gate-half", m), "-o", os.path.join(self.tmp, "gate-half.bundle")])
        self.assertEqual(code, 1)
        self.assertIn("vpn-server.other_master names the other master's", err.getvalue())

    def test_jabber_and_tor_on_the_master_stay_for_the_groups_that_had_them(self):
        """Jabber on the master (5222, 5223) for a group with every app or every node, or the port named; Tor's SOCKS
        port where its torrc puts it, for a group with the internet; no Tor in the VPN server's network: no port."""
        m = json.loads(json.dumps(MACHINES["gate"]))
        m["master"]["modules"] = ["vpn-client", "vpn-server", "dns", "tor", "reverse-proxy", "fail2ban", "xmpp"]
        m["master"]["tor"] = {"socks_bind": "10.8.0.1:9150"}
        m["master"]["vpn-server"]["groups"] = {
            "family": {"subnet": "10.8.5.0/24", "reach": ["apps"]},
            "guests": {"subnet": "10.8.1.0/24", "reach": ["nodes"], "peers": False},
            "pentest": {"subnet": "10.8.2.0/24", "reach": [], "peers": False},
            "offline": {"subnet": "10.8.11.0/24", "reach": ["apps"], "internet": False},
            "chat": {"subnet": "10.8.12.0/24", "reach": ["cloud.sh3", "gate:5222"]}}
        m["dns_records"] = RECORDS
        start = vpn_rules(self.render("gate-jabber", m))

        def ports(subnet):
            head = "iptables -A INPUT -i wg0 -s %s -p tcp --dport " % subnet
            return [x[len(head):].split()[0] for x in start.splitlines() if x.startswith(head) and x.endswith("-j ACCEPT")]
        self.assertEqual(ports("10.8.5.0/24"), ["53", "9150", "5222", "5223"])
        self.assertEqual(ports("10.8.1.0/24"), ["53", "9150", "5222", "5223"])
        self.assertEqual(ports("10.8.2.0/24"), ["53", "9150"])
        self.assertEqual(ports("10.8.11.0/24"), ["53", "5222", "5223"])
        self.assertEqual(ports("10.8.12.0/24"), ["53", "9150", "5222"])
        m["master"]["modules"].remove("tor")
        start = read(self.render("gate-notor", m), "km-vpn-server/start.sh")
        self.assertNotIn("--dport 9150", start)
        self.assertNotIn("--dport 9050", start)

    def test_a_master_is_reached_through_one_tunnel_also_after_networkd_added_its_own_route(self):
        """mesh.sh's one_way with the kernel's routes, in a network of its own: `ip route replace` refuses with "File exists" when
        the wanted route stands behind the one to replace, and the wrong one stayed for good (kiwi2, 24 Dec 2026)."""
        for tool in ("unshare", "ip"):
            if shutil.which(tool) is None:
                self.skipTest("no %s here" % tool)
        if subprocess.run(["unshare", "-rn", "ip", "link", "add", "d0", "type", "dummy"], capture_output=True).returncode != 0:
            self.skipTest("no network namespace for a user here")
        with open(os.path.join(ROOT, "modules", "mesh", "mesh.sh.j2")) as f:
            one_way = re.search(r"^    one_way\(\) \{.*?^    \}$", f.read(), re.S | re.M)[0]
        r = subprocess.run(["unshare", "-rn", "bash", "-euc", one_way + """
            for x in a b; do ip link add kiwi-mesh-$x type dummy; ip link set kiwi-mesh-$x up; ip addr add 10.10.0.5/32 dev kiwi-mesh-$x; done
            said() { ip route show 10.10.0.10 | awk '{printf "%s ", $3}'; echo; }
            one_way main 10.10.0.10/32 b src 10.10.0.5; said
            one_way main 10.10.0.10/32 a src 10.10.0.5; said            # (its master does not answer: through the other one)
            ip route append 10.10.0.10/32 dev kiwi-mesh-b proto static src 10.10.0.5; said      # (systemd-networkd)
            one_way main 10.10.0.10/32 b src 10.10.0.5; said
            one_way main 10.10.0.10/32 b src 10.10.0.5; said
            """], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.stdout.splitlines(), ["kiwi-mesh-b ", "kiwi-mesh-a ", "kiwi-mesh-a kiwi-mesh-b ", "kiwi-mesh-b ", "kiwi-mesh-b "], r.stderr)

    def test_the_masters_rules_hold_in_a_network_namespace(self):
        """The rendered INPUT rules loaded into a throwaway network namespace (inside a user namespace: no root,
        nothing of this computer's network touched) whose wg0 leads to a client with an address in each group.
        Everything the master could have listens there, also at its address on the stack network; each group
        reaches what the rules say. A node (the plain mesh, where a hidden service's Tor comes from) is untouched."""
        self.maxDiff = None
        for tool in ("unshare", "nsenter", "ip"):
            if not shutil.which(tool):
                self.skipTest("no %s here" % tool)
        if not (shutil.which("iptables-nft") or shutil.which("iptables")):
            self.skipTest("no iptables here")
        start = self.start_of("gate-netns", {
            "kiwi-join": {"subnet": "10.8.6.0/24", "reach": ["cloud.sh3"], "peers": False, "internet": False, "admin": False},
            "guests": {"subnet": "10.8.1.0/24", "reach": ["nodes"], "peers": False},
            "devices": {"subnet": "10.8.3.0/24", "reach": ["all"], "admin": True},
            "ssh": {"subnet": "10.8.7.0/24", "reach": ["gate:22"]}})
        # (the groups' rules stand in it one by one, in place of the jump to their chain)
        rules = [x for x in start.splitlines() if re.match(r"iptables -[AI] INPUT ", x) and not x.endswith(" -j KIWI_GROUPS_IN")]
        self.assertTrue(rules)
        ports = [22, 53, 123, 443, 5222, 8081, 9050, 51821]
        sources = {"kiwi-join": "10.8.6.2", "guests": "10.8.1.2", "devices": "10.8.3.2", "ssh": "10.8.7.2", "node": "10.8.0.25"}
        work = tempfile.mkdtemp(prefix="kiwi-master-netns-", dir=self.tmp)
        with open(os.path.join(work, "listen.py"), "w") as f:
            f.write(textwrap.dedent("""\
                import socket, sys, threading
                def tcp(port):
                    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    s.bind(("0.0.0.0", port)); s.listen(64)
                    while True:
                        c, _a = s.accept(); c.close()
                u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("0.0.0.0", 53))
                for p in %r:
                    threading.Thread(target=tcp, args=(p,), daemon=True).start()
                open(sys.argv[1], "w").close()
                while True:
                    data, a = u.recvfrom(512); u.sendto(data, a)
                """ % ports))
        with open(os.path.join(work, "probe.py"), "w") as f:
            f.write(textwrap.dedent("""\
                import json, socket, subprocess, sys, threading
                sources, ports = json.loads(sys.argv[1]), json.loads(sys.argv[2])
                got = {}
                def tcp(name, src, dst, port):
                    s = socket.socket(); s.settimeout(1.5); s.bind((src, 0))
                    try:
                        s.connect((dst, port)); got["%%s %%s:%%d" %% (name, dst, port)] = "open"
                    except OSError:
                        got["%%s %%s:%%d" %% (name, dst, port)] = "closed"
                    s.close()
                def udp(name, src):
                    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1.5); s.bind((src, 0))
                    try:
                        s.sendto(b"x", ("10.8.0.1", 53)); s.recvfrom(16); got[name + " dns"] = "open"
                    except OSError:
                        got[name + " dns"] = "closed"
                def ping(name, src):
                    r = subprocess.run(["ping", "-c", "1", "-W", "2", "-I", src, "10.8.0.1"], capture_output=True)
                    got[name + " ping"] = "open" if r.returncode == 0 else "closed"
                jobs = []
                for name, src in sources.items():
                    jobs += [(tcp, (name, src, "10.8.0.1", p)) for p in ports] + [(tcp, (name, src, "172.64.0.2", 22)), (udp, (name, src))]
                    jobs += [(ping, (name, src))] if %r else []
                ts = [threading.Thread(target=f, args=a) for f, a in jobs]
                for t in ts: t.start()
                for t in ts: t.join()
                print(json.dumps(got))
                """ % bool(shutil.which("ping"))))
        with open(os.path.join(work, "run.sh"), "w") as f:
            f.write(textwrap.dedent("""\
                set -eu
                if command -v iptables-nft >/dev/null 2>&1; then iptables() { command iptables-nft "$@"; }; fi
                iptables -S INPUT >/dev/null
                unshare -n sleep 60 &
                client=$!
                while [ "$(readlink /proc/$client/ns/net)" = "$(readlink /proc/$$/ns/net)" ]; do sleep 0.05; done
                ip link set lo up
                ip link add wg0 type veth peer name c0 netns "$client"
                ip addr add 10.8.0.1/16 dev wg0 && ip link set wg0 up
                # its address on the stack network: one more address of its own, reached through wg0
                ip link add eth0 type dummy && ip addr add 172.64.0.2/24 dev eth0 && ip link set eth0 up
                nsenter -t "$client" -n sh -c 'ip link set lo up && for a in %s; do ip addr add $a/16 dev c0; done &&
                    ip link set c0 up && ip route add 172.64.0.0/24 via 10.8.0.1'
                echo kiwi-netns-ready >&2
                iptables -N KIWI_CUT  # No peers are cut off in this fixture.
                %s
                python3 listen.py ready & listener=$!
                while [ ! -e ready ]; do sleep 0.05; done
                nsenter -t "$client" -n python3 probe.py '%s' '%s'
                kill "$listener" "$client" 2>/dev/null || true
                """) % (" ".join(sources.values()), "\n".join(rules), json.dumps(sources), json.dumps(ports)))
        r = subprocess.run(["unshare", "-rn", "sh", "run.sh"], cwd=work, capture_output=True, text=True, timeout=120)
        if r.returncode and "kiwi-netns-ready" not in r.stderr:      # this computer cannot make them (a CI runner)
            self.skipTest("no network namespaces of our own here: %s" % r.stderr.strip()[-200:])
        self.assertEqual(r.returncode, 0, r.stderr)
        got = json.loads(r.stdout.strip().splitlines()[-1])
        want = {}
        for name in sources:
            whole = name in ("devices", "node")
            given = {"kiwi-join": [], "guests": [9050], "ssh": [9050, 22]}.get(name, ports)
            for p in ports:
                want["%s 10.8.0.1:%d" % (name, p)] = "open" if whole or p == 53 or p in given else "closed"
            want["%s 172.64.0.2:22" % name] = "open" if whole or 22 in given else "closed"
            want[name + " dns"] = "open"
            if shutil.which("ping"):
                want[name + " ping"] = "open"
        self.assertEqual({k: got.get(k) for k in want}, want)

    def test_the_admin_pages_are_marked(self):
        from kiwimodules import modules
        ms = modules.discover()

        def admin(name):
            nx = ms.get(name).nginx
            return [bool(e.get("admin")) for e in ([nx] if nx.get("server_name") else []) + list(nx.get("servers") or [])]
        self.assertIsNone(ms.get("vpn-server").nginx)
        for name in ("portainer", "dns", "backup-server", "cache"):
            self.assertEqual(admin(name), [True], name)
        self.assertEqual(admin("control"), [True] + [False] * 6)    # the control page is one; status, games and the website are not
        for name in ("cloud", "vault", "paperless", "git"):
            self.assertFalse(any(admin(name)), name)

    def test_a_node_refuses_a_group_the_names_it_was_not_given(self):
        m = json.loads(json.dumps(SH3))
        m["node"].setdefault("reverse-proxy", {})["access"] = {
            "names": {"cloud.sh3.home": []}, "others": ["10.8.1.0/24"]}
        out = self.render("sh3-access", m)
        with open(os.path.join(out, "kn-nginx", "nginx.conf")) as f:
            nginx = f.read()
        cloud = nginx.split("server_name cloud.sh3.home;", 1)[1].split("server {", 1)[0]
        vault = nginx.split("server_name vault.sh3.home;", 1)[1].split("server {", 1)[0]
        self.assertNotIn("deny 10.8.1.0/24;", cloud)
        self.assertIn("deny 10.8.1.0/24;", vault)

    def test_a_site_with_its_own_allow_list_still_shuts_out_who_was_not_given_it(self):
        """The control page allows the mesh in its location. nginx then ignores the server
        block's deny lines: a group or a partner that was given another service of the node
        opened the control page too (found by kiwi-server's access drill)."""
        m = json.loads(json.dumps(SH3))
        m["node"]["modules"] = ["vpn-client", "reverse-proxy", "cloud", "control"]
        m["node"].pop("preset", None)
        m["node"]["reverse-proxy"]["access"] = {"names": {"cloud.sh3.home": []}, "others": ["10.8.1.0/24"]}
        m["node"]["reverse-proxy"]["federation"] = {
            "names": {"cloud.sh3.home": {"allow": ["10.8.255.1"], "deny": ["10.8.255.1"]}}, "deny": ["10.8.255.1"]}
        out = self.render("sh3-control", m)
        with open(os.path.join(out, "kn-nginx", "nginx.conf")) as f:
            nginx = f.read()
        site = nginx.split("server_name control.sh3.home;", 1)[1].split("\n    server {", 1)[0]
        where = site.split("location / {", 1)[1]
        for shut in ("deny 10.8.1.0/24;", "deny 10.8.255.1;"):
            self.assertIn(shut, where)
            self.assertLess(where.index(shut), where.index("allow 10.8.0.0/16;"))      # the first match counts
        cloud = nginx.split("server_name cloud.sh3.home;", 1)[1].split("\n    server {", 1)[0]
        self.assertNotIn("deny 10.8.1.0/24;", cloud.split("location / {", 1)[1])        # no rules of its own there


class TestOnion(unittest.TestCase):
    """Hidden services: Tor in the VPN client's network, the proxy's .onion sites."""
    setUp, tearDown, render, write = TestRender.setUp, TestRender.tearDown, TestRender.render, TestRender.write
    KEYS = {"vault": {"address": "a" * 56 + ".onion", "secret": "c2VjcmV0", "public": "cHVibGlj", "clients": {}},
            "cloud": {"address": "b" * 56 + ".onion", "secret": "c2VjcmV0Mg==", "public": "cHVibGljMg==", "clients": {"anna": "ANNAKEY"}}}

    def node(self, name, **change):
        m = json.loads(json.dumps(SH3))
        m["node"]["modules"] = ["vpn-client", "reverse-proxy", "cloud", "vault", "onion"]
        m["node"].pop("preset", None)
        m["node"]["onion"] = {"services": {"vault": {}, "cloud": {"clients": ["anna"]}}, "keys": self.KEYS}
        m["node"]["reverse-proxy"]["onion"] = {"vault.sh3.home": self.KEYS["vault"]["address"], "cloud.sh3.home": self.KEYS["cloud"]["address"]}
        m["node"].update(change)
        out = self.render(name, m)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            compose = yaml.safe_load(f)
        return out, compose

    def test_paperless_trusts_both_addresses_of_its_tls_hidden_service(self):
        n = json.loads(json.dumps(SH3))
        address = self.KEYS["vault"]["address"]
        n["node"] = {"modules": ["vpn-client", "reverse-proxy", "paperless", "onion"],
                     "paperless": {"onion": {"paperless": address}},
                     "onion": {"services": {"paperless": {}}, "keys": {"paperless": self.KEYS["vault"]}, "tls": True},
                     "reverse-proxy": dict(TLS, onion={"paperless.sh3.home": address},
                                           onion_fullchain=TLS["tls_fullchain"], onion_privkey=TLS["tls_privkey"])}
        out = self.render("papers-tls", n)
        env = yaml.safe_load(read(out, "docker-compose.yml"))["services"]["kn-paperless"]["environment"]
        self.assertIn("PAPERLESS_CSRF_TRUSTED_ORIGINS=http://%s,https://%s" % (address, address), env)

    def test_a_hidden_service_answers_https_when_asked_to_and_names_no_inner_port(self):
        out, _compose = self.node("sh3-onion-plain")
        with open(os.path.join(out, "kn-nginx", "nginx.conf")) as f:
            nginx = f.read()
        self.assertIn("port_in_redirect off;", nginx)             # a redirect at a hidden service names no port 8043
        # Nextcloud's site has a proxy_redirect of its own: at its hidden service only one is left (nginx refuses two)
        at = nginx.index("server_name %s;" % self.KEYS["cloud"]["address"])
        end = nginx.index("\n    }\n", at)
        self.assertEqual(nginx[at:end].split("location / {")[1].split("}")[0].count("proxy_redirect "), 1)
        self.assertNotIn("8044", nginx)
        with open(os.path.join(out, "kn-onion", "etc", "torrc")) as f:
            self.assertNotIn("HiddenServicePort 443", f.read())
        # tls: Tor hands 443 over too, and the proxy answers it with a certificate for the addresses
        m = json.loads(json.dumps(SH3))
        m["node"]["modules"] = ["vpn-client", "reverse-proxy", "vault", "onion"]
        m["node"].pop("preset", None); m["node"].pop("cloud", None)
        m["node"]["onion"] = {"services": {"vault": {}}, "keys": {"vault": self.KEYS["vault"]}, "tls": True}
        m["node"]["reverse-proxy"]["onion"] = {"vault.sh3.home": self.KEYS["vault"]["address"]}
        self.assertNotEqual(cli.main(["render", self.write("sh3-onion-nocert", m), "-o", os.path.join(self.tmp, "nocert.bundle")]), 0)
        m["node"]["reverse-proxy"].update(onion_fullchain=TLS["tls_fullchain"], onion_privkey=TLS["tls_privkey"])
        out = self.render("sh3-onion-tls", m)
        with open(os.path.join(out, "kn-nginx", "nginx.conf")) as f:
            nginx = f.read()
        at = nginx.index("server_name %s;" % self.KEYS["vault"]["address"])
        block = nginx[at - 400:at]
        self.assertIn("listen 8043;", block)
        self.assertIn("listen 8044 ssl;", block)
        self.assertIn("ssl_certificate     /etc/nginx/onion-fullchain.pem;", block)
        self.assertIn("listen 8044 ssl default_server;", nginx)
        # the service's cookies, made for its usual name, hold for the hidden address
        self.assertIn("proxy_cookie_domain vault.sh3.home $host;", nginx[at:at + 2500])
        with open(os.path.join(out, "kn-onion", "etc", "torrc")) as f:
            self.assertRegex(f.read(), r"HiddenServicePort 443 [0-9.]+:8044")
        self.assertTrue(os.path.isfile(os.path.join(out, "kn-nginx", "onion-privkey.pem")))
        with open(os.path.join(out, "docker-compose.yml")) as f:
            vols = yaml.safe_load(f)["services"]["kn-nginx"]["volumes"]
        self.assertTrue(any(v.endswith("/etc/nginx/onion-fullchain.pem:ro,z") for v in vols))

    def test_a_page_at_a_hidden_service_asks_as_its_own_site(self):
        """Immich 4 refuses a change whose Origin is not the name it hears (tried on a real one, 22 Dec 2026): the hidden address
        becomes the usual name, another site's origin stays what it is."""
        out, _compose = self.node("sh3-onion-origin")
        conf = read(out, "kn-nginx/nginx.conf")
        for name in ("vault", "cloud"):
            at = conf.index("server_name %s;" % self.KEYS[name]["address"])
            block = conf[at:conf.index("\n    }\n", at)]
            self.assertIn("set $kiwi_origin $http_origin;", block)
            for scheme in ("http", "https"):
                self.assertIn('if ($http_origin = "%s://$host") { set $kiwi_origin https://%s.sh3.home; }' % (scheme, name), block)
            self.assertEqual(block.count("proxy_set_header Origin $kiwi_origin;"), block.count("proxy_set_header Host %s.sh3.home;" % name))
        self.assertNotIn("Origin", conf[:conf.index("server_name %s;" % self.KEYS["cloud"]["address"])].split("listen 8043;")[0])

    def test_the_authenticator_is_for_the_vpn_and_keeps_its_key(self):
        m = json.loads(json.dumps(SH3))
        m["node"]["modules"] = ["vpn-client", "reverse-proxy", "authenticator"]
        m["node"].pop("preset", None); m["node"].pop("cloud", None)
        out = self.render("sh3-auth", m)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            svc = yaml.safe_load(f)["services"]["kn-auth"]
        env = dict(e.split("=", 1) for e in svc["environment"])
        self.assertEqual(len(env["APP_KEY"]), 32)                     # from the seed: the same at every render
        self.assertEqual(env["APP_URL"], "https://auth.sh3.home")
        self.assertEqual(env["WEBAUTHN_ID"], "auth.sh3.home")
        self.assertNotIn("ports", svc)
        self.assertTrue(any(v.endswith("/kn-auth/data:/2fauth:z") for v in svc["volumes"]))
        with open(os.path.join(self.render("sh3-auth2", m), "docker-compose.yml")) as f:
            again = dict(e.split("=", 1) for e in yaml.safe_load(f)["services"]["kn-auth"]["environment"])
        self.assertEqual(again["APP_KEY"], env["APP_KEY"])
        with open(os.path.join(out, "kn-nginx", "nginx.conf")) as f:
            self.assertIn("server_name auth.sh3.home;", f.read())
        # the secrets of one's logins are not for a public name
        m["node"]["authenticator"] = {"auth_hostname": "auth.example.org"}
        self.assertNotEqual(cli.main(["render", self.write("sh3-auth3", m), "-o", os.path.join(self.tmp, "auth3.bundle")]), 0)

    def test_tor_shares_the_vpn_clients_network_and_only_serves(self):
        out, compose = self.node("sh3-onion")
        svc = compose["services"]["kn-onion"]
        self.assertEqual(svc["network_mode"], "service:kn-vpn-client")      # leaves at the master, never from home
        self.assertNotIn("ports", svc)
        self.assertEqual((svc["entrypoint"], svc["command"]), ("/bin/sh", ["/etc/tor/start.sh"]))
        # its health is asked where it listens: the image's own check asks a control port that is not there
        kind, ask = svc["healthcheck"]["test"]
        self.assertEqual(kind, "CMD-SHELL")
        self.assertIn("socks5h://localhost/var/lib/tor/self-check.sock", ask)
        for rc, well in ((97, 0), (0, 0), (7, 1)):                              # (97: Tor answers, and refuses the address)
            r = subprocess.run(["sh", "-c", "curl() { return %d; }; %s" % (rc, ask.replace("$$", "$"))])
            self.assertEqual(r.returncode, well)
        with open(os.path.join(out, "kn-onion", "etc", "torrc")) as f:
            torrc = f.read()
        self.assertIn("SocksPort unix:/var/lib/tor/self-check.sock", torrc)       # its own self-check only
        self.assertNotRegex(torrc, r"SocksPort [0-9]")
        self.assertEqual(torrc.count("HiddenServiceDir /var/lib/tor/onion/"), 2)
        self.assertRegex(torrc, r"HiddenServicePort 80 [0-9.]+:8043")
        start = os.path.join(out, "kn-onion", "etc", "start.sh")
        self.assertEqual(subprocess.run(["sh", "-n", start]).returncode, 0)
        with open(start) as f:
            script = f.read()
        self.assertIn("printf '%s\\n' descriptor:x25519:ANNAKEY > \"$D/cloud/authorized_clients/anna.auth\"", script)
        self.assertNotIn("vault/authorized_clients/anna", script)             # open to anyone with the address
        self.assertIn("su-exec tor tor -f /etc/tor/torrc &", script)
        addresses = re.search(r'^    set -- (.*)$', script, re.M).group(1).split()
        self.assertEqual(addresses, ["vault=" + self.KEYS["vault"]["address"]])    # cloud is for anna only: not asked
        # what it found, for the status pages: name, address, answer, when; replaced whole each round
        self.assertIn('printf \'%s %s %s %s\\n\' "${na%=*}" "$a" "${code:-000}" "$(date +%s)" >> "$CHECK.new"', script)
        self.assertIn('mv -f "$CHECK.new" "$CHECK"', script)
        self.assertIn("CHECK=${KIWI_CHECK:-/var/lib/tor/kiwi-check}", script)
        self.assertIn('-x "socks5h://localhost/var/lib/tor/self-check.sock"', script)
        self.assertIn('if [ "$misses" -ge 3 ]; then', script)
        self.assertEqual(os.stat(start).st_mode & 0o077, 0)                   # it carries the services' keys
        # its folder is new and open to look into (docker compose, a first start): Tor makes no socket in such a one and ends
        # (a first onion app, 23 Dec 2026). What comes before Tor's start, run for real over a folder of our own
        base = tempfile.mkdtemp()
        data = os.path.join(base, "tor")
        os.mkdir(data, 0o755)
        with open(os.path.join(base, "chown"), "w") as f:                      # (no user tor here)
            f.write("#!/bin/sh\n")
        os.chmod(os.path.join(base, "chown"), 0o755)
        first = script[:script.index("su-exec tor tor")].replace("/var/lib/tor", data)
        r = subprocess.run(["sh", "-c", first], capture_output=True, text=True, env=dict(os.environ, PATH=base + ":" + os.environ["PATH"]))
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        self.assertEqual(os.stat(data).st_mode & 0o777, 0o700)
        self.assertTrue(os.path.exists(os.path.join(data, "onion", "vault", "hs_ed25519_secret_key")))
        # the check run for real (its part of the script, under set -eu as there): an address that
        # does not answer is written down and the check goes on; three rounds of it and Tor ends.
        # Until 0.79.1 the first curl that failed ended the check itself, quietly
        part = script[script.index("CHECK=${KIWI_CHECK"):script.index(") &") + 1]
        part = re.sub(r'^    set -- .*$', '    set -- vault=live.onion cloud=dead.onion', part, flags=re.M)
        base = tempfile.mkdtemp()
        for name, body in (("su-exec", 'shift; exec "$@"'),
                           ("curl", 'for a; do u=$a; done\ncase "$u" in *dead*) printf 000; exit 7 ;; esac\nprintf 200')):
            with open(os.path.join(base, name), "w") as f:
                f.write("#!/bin/sh\n" + body + "\n")
            os.chmod(os.path.join(base, name), 0o755)
        tor = subprocess.Popen(["sleep", "60"])
        self.addCleanup(tor.kill)
        r = subprocess.run(["sh", "-euc", "tor=%d\n%s\nwait" % (tor.pid, part)], capture_output=True, text=True, timeout=30,
                           env=dict(os.environ, PATH=base + ":" + os.environ["PATH"], KIWI_FIRST="0", KIWI_EVERY="0",
                                    KIWI_CHECK=os.path.join(base, "check")))
        self.assertIn("not found through Tor three times in a row: dead.onion; Tor starts anew", r.stdout, r.stderr)
        self.assertIsNotNone(tor.wait(timeout=5))                             # Tor was ended: the container starts anew
        with open(os.path.join(base, "check")) as f:
            self.assertEqual([l.split()[:3] for l in f.read().splitlines()],
                             [["vault", "live.onion", "200"], ["cloud", "dead.onion", "000"]])

    def test_the_proxy_answers_a_hidden_service_as_that_one_site(self):
        out, _compose = self.node("sh3-onion-nginx")
        with open(os.path.join(out, "kn-nginx", "nginx.conf")) as f:
            nginx = f.read()
        site = nginx.split("server_name %s;" % self.KEYS["vault"]["address"], 1)[1].split("\n    server {", 1)[0]
        before = nginx.split("server_name %s;" % self.KEYS["vault"]["address"], 1)[0].rsplit("server {", 1)[1]
        self.assertIn("listen 8043;", before)
        self.assertNotIn("ssl", before)
        self.assertIn("proxy_set_header Host vault.sh3.home;", site)          # its usual name, and https
        self.assertIn("proxy_set_header X-Forwarded-Proto https;", site)
        self.assertIn("proxy_redirect https://vault.sh3.home/ /;", site)
        self.assertNotIn("$remote_addr", site)                               # a stranger's circuit is nobody's address
        self.assertIn("listen 8043 default_server;", nginx)                  # another name on that port: nothing
        self.assertIn("server_names_hash_bucket_size 512;", nginx)           # or nginx does not start: the name is 62 long
        self.check_with_nginx(os.path.join(out, "kn-nginx", "nginx.conf"))
        self.assertNotIn("8043", yaml.safe_dump(_compose["services"]["kn-nginx"].get("ports", [])))   # not published
        plain = self.render("sh3-no-onion", json.loads(json.dumps(SH3)))
        with open(os.path.join(plain, "kn-nginx", "nginx.conf")) as f:
            self.assertNotIn("8043", f.read())


    def check_with_nginx(self, conf):
        """nginx itself reads the file, where podman and its image are here (not in CI): a
        hidden service's name once kept the proxy of a real machine from starting."""
        import shutil
        if not shutil.which("podman") or subprocess.run(["podman", "image", "exists", "docker.io/library/nginx:1-alpine"]).returncode:
            return
        with open(conf) as f:
            text = f.read()
        # nothing to proxy to and no certificates here: only the names and the syntax are asked
        import re
        text = re.sub(r"ssl_certificate(_key)?\s+[^;]+;", "", text)
        text = re.sub(r"listen 443 ssl( default_server)?;", lambda m: "listen 8443%s;" % (m.group(1) or ""), text).replace("http2 on;", "")
        tmp = conf + ".check"
        with open(tmp, "w") as f:
            f.write(text)
        r = subprocess.run(["podman", "run", "--rm", "--network", "none", "-v", "%s:/etc/nginx/nginx.conf:ro,z" % tmp,
                            "docker.io/library/nginx:1-alpine", "nginx", "-t"], capture_output=True, text=True)
        self.assertNotIn("server_names_hash", r.stderr)



class TestTlsProfile(unittest.TestCase):
    """reverse-proxy.tls_profile: standard is the config of before, to the byte; bsi takes what the
    BSI's TR-02102-2 (2026-01) recommends, for every site of the machine."""
    setUp, tearDown, render, write = TestRender.setUp, TestRender.tearDown, TestRender.render, TestRender.write

    BSI = [
        "ssl_protocols TLSv1.2 TLSv1.3;",
        "ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:"
        "ECDHE-RSA-AES128-GCM-SHA256;",
        "ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256;",
        "ssl_ecdh_curve SecP256r1MLKEM768:SecP384r1MLKEM1024:secp256r1:secp384r1:secp521r1:brainpoolP256r1tls13:"
        "brainpoolP384r1tls13:brainpoolP512r1tls13:brainpoolP256r1:brainpoolP384r1:brainpoolP512r1:ffdhe3072:ffdhe4096;",
        "ssl_conf_command SignatureAlgorithms ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:"
        "ecdsa_brainpoolP256r1tls13_sha256:ecdsa_brainpoolP384r1tls13_sha384:ecdsa_brainpoolP512r1tls13_sha512:"
        "rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pss_pss_sha256:rsa_pss_pss_sha384:rsa_pss_pss_sha512;",
        "ssl_prefer_server_ciphers on;",
    ]
    # what decides a TLS connection, besides the certificate: said once for the whole http block
    TLS_KEYS = ("ssl_protocols", "ssl_ciphers", "ssl_conf_command", "ssl_ecdh_curve", "ssl_prefer_server_ciphers",
                "ssl_session_cache", "ssl_session_timeout", "ssl_dhparam", "ssl_early_data")

    def nginx(self, name, data, prefix="kn"):
        with open(os.path.join(self.render(name, data), prefix + "-nginx", "nginx.conf")) as f:
            return f.read()

    def sh3(self, **proxy):
        data = json.loads(json.dumps(SH3))
        data["node"]["reverse-proxy"].update(proxy)
        return data

    def directives(self, conf):
        return [l.strip() for l in conf.splitlines() if l.strip() and not l.strip().startswith("#")]

    def test_standard_is_the_config_of_before(self):
        default = self.nginx("tls-default", self.sh3())
        with open(os.path.join(GOLDEN, "sh3", "kn-nginx", "nginx.conf")) as f:
            self.assertEqual(default, f.read())
        self.assertEqual(self.nginx("tls-standard", self.sh3(tls_profile="standard")), default)
        self.assertIn("    ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_prefer_server_ciphers off;\n", default)
        for key in ("ssl_ciphers", "ssl_conf_command", "ssl_ecdh_curve"):
            self.assertNotIn(key, default)                       # OpenSSL's own choice, as before

    def test_a_site_says_that_it_opens_on_the_vpn_only(self):
        """A person at home without the VPN read "403 Forbidden nginx" on the control page's new address (the first-use
        walk, 15 Dec 2026). A machine with a public name keeps the bare 403: a stranger learns nothing from it."""
        conf = self.nginx("vpn-only", self.sh3())
        sites = conf.count("        location / {\n            set $backend")
        self.assertGreater(sites, 1)
        self.assertEqual(conf.count("error_page 403 @vpn_only;"), sites)
        self.assertEqual(conf.count("This page opens on the VPN only</h1>"), 1)      # the text once, for all of them
        self.assertIn("<center>nginx</center>", conf)           # Kiwi 0.1.282 knows this 403 by nginx's own mark
        self.assertIn("<meta name='kiwi' content='vpn-only'>", conf)
        self.assertNotIn("error_page 403 @vpn_only;", conf.split("server_name _;")[1])
        master = json.loads(json.dumps(MACHINES["hub1"]))
        master["master"]["reverse-proxy"] = dict(TLS, public=True, exposed={"names": {"chat.example.org": "10.8.0.25"}, "ports": []})
        master["master"]["hub"] = dict(master["master"]["hub"], hub_domain="hub.example.org")
        self.assertNotIn("vpn_only", self.nginx("vpn-only-public", master, "km"))

    def test_bsi_takes_aes_gcm_and_the_groups_the_tr_lists(self):
        default = self.nginx("tls-default", self.sh3())
        bsi = self.nginx("tls-bsi", self.sh3(tls_profile="bsi"))
        lines = self.directives(bsi)
        for line in self.BSI:
            self.assertEqual(lines.count(line), 1, line)
        self.assertNotIn("ssl_prefer_server_ciphers off;", bsi)
        tls = " ".join(l for l in lines if l.startswith(self.TLS_KEYS))
        for gone in ("X25519", "x25519", "CHACHA", "ChaCha", "CBC", "SHA1", "ffdhe2048", "rsa_pkcs1", "TLSv1.1", "ed25519"):
            self.assertNotIn(gone, tls)
        # nothing else changes: the lines of the profile and their comment replace the one line of before
        added = [l for l in difflib.ndiff(default.splitlines(), bsi.splitlines()) if l[:2] in ("+ ", "- ")]
        self.assertEqual([l for l in added if l.startswith("- ")], ["-     ssl_prefer_server_ciphers off;"])
        self.assertEqual([l[2:].strip() for l in added if l.startswith("+ ") and not l[2:].strip().startswith("#")],
                         self.BSI[1:])

    def test_bsi_holds_for_every_site_of_the_machine(self):
        """Said once in the http block, before the first server: no server sets its own, so every site
        follows it: the admin pages, public ones, a partner's name with its own certificate, and on a
        master the sites behind the stream block that hands names on to nodes."""
        master = json.loads(json.dumps(MACHINES["hub1"]))
        master["master"]["reverse-proxy"] = dict(TLS, public=True, tls_profile="bsi", exposed={
            "names": {"chat.example.org": "10.8.0.25"}, "ports": []})
        master["master"]["hub"] = dict(master["master"]["hub"], hub_domain="hub.example.org")
        node = self.sh3(tls_profile="bsi", alias_fullchain=TLS["tls_fullchain"], federation={
            "names": {}, "deny": [], "alias": {"domain": "home", "as": "kiwi.home"}})
        for name, data, prefix, kinds in (
                ("tls-master", master, "km", ("listen 127.0.0.1:8443 ssl proxy_protocol", "/etc/nginx/acme/hub.example.org/")),
                ("tls-node", node, "kn", ("listen 443 ssl", "/etc/nginx/alias-fullchain.pem"))):
            conf = self.nginx(name, data, prefix)
            for kind in kinds:
                self.assertIn(kind, conf)                        # the kinds of site this is about are there
            http = conf[conf.index("\nhttp {"):]
            head, servers = http.split("\n    server {", 1)
            for line in self.BSI:
                self.assertEqual(self.directives(head).count(line), 1, (name, line))
            self.assertEqual([l for l in self.directives(servers) if l.startswith(self.TLS_KEYS)], [], name)
            self.assertNotIn("ssl_", conf[:conf.index("\nhttp {")].replace("ssl_preread", ""))   # the stream block hands on, it does not decrypt

    def test_a_profile_it_does_not_know_is_refused(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["render", self.write("tls-bad", self.sh3(tls_profile="strict")), "-o", self.tmp + "/b"]), 1)
        self.assertIn("tls_profile must be one of standard, bsi", err.getvalue())

    def test_nginx_takes_both_profiles(self):
        """nginx itself reads the config with a certificate, where podman, its image and openssl are
        (not in CI): an unknown group or signature name keeps it from starting."""
        if not (shutil.which("podman") and shutil.which("openssl")) or subprocess.run(
                ["podman", "image", "exists", "docker.io/library/nginx:1-alpine"]).returncode:
            self.skipTest("needs podman, openssl and docker.io/library/nginx:1-alpine")
        certs = os.path.join(self.tmp, "certs")
        os.makedirs(certs)
        key, crt = os.path.join(certs, "privkey.pem"), os.path.join(certs, "fullchain.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "1", "-subj", "/CN=sh3.home",
                        "-keyout", key, "-out", crt], check=True, capture_output=True)
        os.chmod(key, 0o644)                                     # read by the container's own root
        for profile in ("standard", "bsi"):
            conf = os.path.join(certs, profile + ".conf")
            with open(conf, "w") as f:
                f.write(self.nginx("tls-nginx-" + profile, self.sh3(tls_profile=profile)))
            r = subprocess.run(["podman", "run", "--rm", "--network", "none", "--entrypoint", "nginx",
                                "-v", "%s:/etc/nginx/nginx.conf:ro,z" % conf, "-v", "%s:/etc/nginx/fullchain.pem:ro,z" % crt,
                                "-v", "%s:/etc/nginx/privkey.pem:ro,z" % key, "docker.io/library/nginx:1-alpine", "-t"],
                               capture_output=True, text=True, timeout=120)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("test is successful", r.stderr)


class TestPeople(unittest.TestCase):
    """What a person of the accounts may do in an app ends by a script of the app (docs/modules.md, "When a person leaves")."""
    setUp, tearDown, render, write = TestRender.setUp, TestRender.tearDown, TestRender.render, TestRender.write
    A, B, C = ("%s-1111-4111-8111-111111111111" % (x * 8) for x in "abc")
    APPS = {"cloud": "nextcloud-aio-nextcloud", "git": "kn-git", "immich": "kn-immich-db", "paperless": "kn-paperless", "vault": "kn-vault"}

    def scripts(self, **more):
        n = {"modules": ["vpn-client", "reverse-proxy", *self.APPS], "reverse-proxy": dict(TLS)}
        for app in self.APPS:
            n[app] = dict({"accounts_client": app + "-in", "accounts_issuer": "https://id.sh3.home/oauth2/openid/" + app,
                           "accounts_secret": "golden-oidc"}, **more.get(app, {}))
        return self.render("people", dict(SH3, node=n))

    def test_each_app_has_one_with_the_accounts_and_none_without(self):
        out = self.scripts()
        self.assertEqual(sorted(os.listdir(os.path.join(out, "kiwi/people"))), sorted(a + ".sh" for a in self.APPS))
        for app, name in self.APPS.items():
            sh = read(out, "kiwi/people/%s.sh" % app)
            self.assertNotIn("golden-oidc", sh)
            box = os.path.join(self.tmp, "off")
            os.makedirs(box, exist_ok=True)
            with open(os.path.join(box, "podman"), "w") as f:       # it is not running: asked again later, and never a "done"
                f.write('#!/bin/sh\n[ "$1 $2" = "container inspect" ] || echo TOUCHED\necho false\n')
            os.chmod(os.path.join(box, "podman"), 0o755)
            r = subprocess.run(["bash", "-c", sh, app, "end", self.A], capture_output=True, text=True,
                               env=dict(os.environ, PATH=box + ":" + os.environ["PATH"]))
            self.assertEqual((r.returncode, r.stdout), (75, ""), app)
        n = {"modules": ["vpn-client", "reverse-proxy", *self.APPS], "reverse-proxy": dict(TLS)}
        self.assertFalse(os.path.exists(os.path.join(self.render("people0", dict(SH3, node=n)), "kiwi/people")))
        for app in ("cloud", "git"):                    # signed in with the public accounts only
            n[app] = {"public_accounts_client": app + "-out", "public_accounts_issuer": "https://id.example.org/oauth2/openid/" + app,
                      "public_accounts_secret": "golden-oidc"}
        self.assertEqual(sorted(os.listdir(os.path.join(self.render("people1", dict(SH3, node=n)), "kiwi/people"))), ["cloud.sh", "git.sh"])

    def test_public_links_close_and_open_again_as_they_were(self):
        """Backlog 335 b. Immich's half is SQL: tests/apps/people-links.sh runs it in a real PostgreSQL. Paperless's runs here,
        over stand-ins of its models."""
        out = self.scripts()
        immich = read(out, "kiwi/people/immich.sh")
        self.assertIn("""set "expiresAt" = case when "expiresAt" < '2300-01-01' then "expiresAt" - interval '400 years' else '1500-01-01' end""", immich)
        self.assertIn("""case when "expiresAt" < '1501-01-01' then null else "expiresAt" + interval '400 years' end""", immich)
        self.assertNotIn("delete from shared_link", immich)
        sh = read(out, "kiwi/people/paperless.sh")
        code = sh[sh.index("-c '") + 4:sh.rindex("'")]
        self.assertNotIn("'", code)                                                      # (it stands in single quotes)
        day = lambda *a: datetime.datetime(*a, tzinfo=datetime.timezone.utc)

        class Rows(list):
            def filter(self, owner=None, user=None, provider=None, uid__in=None):
                return Rows(x for x in self if (owner is None or x.owner is owner) and (user is None or x.user is user)
                            and (uid__in is None or x.uid in uid__in))
            def exclude(self, provider, uid__in):
                return Rows(x for x in self if x.uid not in uid__in)
            def select_related(self, _what):
                return self
            def exists(self):
                return bool(self)
            def delete(self):
                gone.append(len(self))

        class Row(types.SimpleNamespace):
            late = None                                                                  # what happens while the script saves this one

            def save(self, update_fields=()):
                if self.late:
                    self.late()

        class Bundle(Row):
            pass
        user = lambda: Row(is_active=True, is_superuser=False, is_staff=False, set_unusable_password=lambda: None)
        anna, ben, carl = user(), user(), user()
        carl.is_active = False                                                           # disabled by Paperless's own admin
        gone, soon = [], day(2096, 2, 29, 10, 30)
        shares = Rows(Row(owner=o, expiration=e) for o, e in ((anna, None), (anna, soon), (anna, day(2020, 1, 1)), (ben, None), (carl, None)))
        bundles = Rows(Bundle(owner=o, expiration=None, status=s, last_error=e) for o, s, e in (
            (anna, "ready", None), (anna, "failed", {"message": "x"}), (ben, "ready", None)))
        made = {"allauth.socialaccount.models": {"SocialAccount": Row(objects=Rows(Row(uid=i, user=u) for i, u in ((self.A, anna), (self.B, ben), (self.C, carl))))},
                "django.db": {"transaction": Row(atomic=contextlib.nullcontext)},
                "documents.models": {"ShareLink": Row(objects=shares), "ShareLinkBundle": Bundle},
                "rest_framework.authtoken.models": {"Token": Row(objects=Rows())}}
        Bundle.objects = bundles
        modules = {}
        for name, has in made.items():
            for i in range(1, name.count(".") + 2):
                modules.setdefault(".".join(name.split(".")[:i]), types.ModuleType(name))
            vars(modules[name]).update(has)
        state = lambda: ([x.expiration for x in shares], [(x.status, x.last_error) for x in bundles])

        def run(*words):
            said = io.StringIO()
            with mock.patch.dict(sys.modules, modules), mock.patch.dict(os.environ, KIWI_PEOPLE=" ".join(words)), contextlib.redirect_stdout(said):
                exec(compile(code, "paperless", "exec"), {"__name__": "x"})
            return said.getvalue().splitlines()
        before = state()
        self.assertEqual(run("end", self.A), ["changed " + self.A, "done"])
        dates, packs = state()
        self.assertEqual(dates, [day(1500, 1, 1), day(1696, 2, 29, 10, 30), day(2020, 1, 1), None, None])
        self.assertEqual([p[0] for p in packs], ["failed", "failed", "ready"])
        self.assertEqual(run("end", self.A), ["already " + self.A, "done"])              # (asked again every day)
        self.assertEqual(state(), (dates, packs))
        self.assertEqual(run("begin", self.A), ["changed " + self.A, "done"])
        self.assertEqual(state(), before)
        # 400 years before these is still to come: they count as links without an end
        shares += [Row(owner=anna, expiration=day(*d)) for d in ((2299, 12, 31, 23, 59), (2300, 1, 1), (9999, 12, 31, 23, 59))]
        run("end", self.A)
        self.assertEqual(state()[0][-3:], [day(1899, 12, 31, 23, 59), day(1500, 1, 1), day(1500, 1, 1)])
        run("begin", self.A)
        self.assertEqual(state()[0][-3:], [day(2299, 12, 31, 23, 59), None, None])
        del shares[-3:]
        # one that anna shares while her access ends
        anna.late = lambda: shares.append(Row(owner=anna, expiration=None)) or setattr(anna, "late", None)
        run("end", self.A)
        self.assertEqual(state()[0][-1], day(1500, 1, 1))
        run("begin", self.A)
        del shares[-1]
        self.assertEqual(state(), before)
        # no admin any more: only who was one, and only these
        anna.is_superuser = anna.is_staff = ben.is_superuser = True
        self.assertEqual(run("noadmin", self.A, self.C), ["changed " + self.A, "done"])
        self.assertEqual([(u.is_superuser, u.is_staff, u.is_active) for u in (anna, ben)], [(False, False, True), (True, False, True)])
        self.assertEqual(run("noadmin", self.A), ["done"])
        # who was not active before Kiwi came gets no `begin`: the links are named, and stay
        self.assertEqual(run("end", self.C), ["already " + self.C, "open %s links 1" % self.C, "done"])
        self.assertEqual(state(), before)

    def test_nobody_becomes_immichs_admin_through_the_proxy(self):
        """Backlog 252 b: a visitor who kept asking was there before the script that makes the admin (25 Dec 2026, Immich 4.0.1).
        Immich takes the address in any case and with a slash behind it."""
        nginx = read(self.scripts(), "kn-nginx/nginx.conf")
        site = nginx.split("server_name immich.sh3.home;", 1)[1].split("\n    server {", 1)[0]
        found = re.search(r"location ~\* (\S+) \{([^}]*)\}", site)
        self.assertIn("return 404;", found.group(2))
        self.assertNotIn("proxy_pass", found.group(2))
        for path, shut in (("/api/auth/admin-sign-up", 1), ("/api/auth/admin-sign-up/", 1), ("/API/Auth/Admin-Sign-Up", 1),
                           ("/api/admin/database-backups/start-restore", 1), ("/api/auth/login", 0), ("/api/admin/database-backups", 0), ("/", 0)):
            self.assertEqual(bool(re.match(found.group(1), path, re.I)), bool(shut), path)

    def test_forgejo_ends_exactly_the_people_it_is_told(self):
        sh = read(self.scripts(), "kiwi/people/git.sh")
        box = os.path.join(self.tmp, "forge")
        os.makedirs(box)
        for name, body in (("podman", 'case "$1" in container) echo true ;; exec) [[ "$2 $3" == "--user git" ]] || exit 1; shift 5; exec "$@" ;; esac'), ("curl", CURL), ("forgejo", FORGEJO_DUMP)):
            with open(os.path.join(box, name), "w") as f:
                f.write("#!%s\n%s\n" % ("/bin/bash" if name == "podman" else sys.executable, body))
            os.chmod(os.path.join(box, name), 0o755)
        state, ini, links, broken = os.path.join(box, "state.json"), os.path.join(box, "app.ini"), os.path.join(box, "links.sql"), ""
        with open(ini, "w") as f:
            f.write("WORK_PATH = /nowhere\n[server]\nAPP_DATA_PATH = /nowhere/data\n")
        table = "CREATE TABLE IF NOT EXISTS `external_login_user` (`external_id` TEXT NOT NULL, `user_id` INTEGER NOT NULL, `x` TEXT NULL);\n"
        with open(links, "w") as f:
            f.write(table)

        def run(*words, pw="golden-pw"):
            r = subprocess.run(["bash", "-c", sh, "git", *words], capture_output=True, text=True, env=dict(
                os.environ, PATH=box + ":" + os.environ["PATH"], KIWI_ADMIN_USER="kiwi", KIWI_ADMIN_PASSWORD=pw, STATE=state,
                GITEA_APP_INI=ini, LINKS=links, BROKEN=broken))
            self.assertNotIn("golden-pw", r.stdout + r.stderr)
            return r.returncode, r.stdout.split("\n")[:-1]

        def users():
            with open(state) as f:
                return {u["login"]: (u["prohibit_login"], u["is_admin"], u["tokens"]) for u in json.load(f)}
        with open(state, "w") as f:
            json.dump([{"id": i, "login": n, "login_name": x, "source_id": 5, "is_admin": a, "prohibit_login": False, "tokens": list(range(60))}
                       for i, (n, x, a) in enumerate([("kiwi", "", True), ("anna", self.A, True), ("ben", self.B, False)])], f)
        before = users()
        for nobody in ((), (self.C,)):                          # nobody named, or somebody it does not know
            self.assertEqual(run("end", *nobody), (0, ["done"]))
        self.assertEqual(users(), before)
        self.assertEqual(run("noadmin", self.A, self.B), (0, ["changed " + self.A, "done"]))
        self.assertEqual(run("end", self.A, self.C), (0, ["changed " + self.A, "done"]))
        self.assertEqual(users(), {"kiwi": before["kiwi"], "anna": (True, False, []), "ben": before["ben"]})
        self.assertEqual(run("end", self.A), (0, ["already " + self.A, "done"]))
        self.assertEqual(run("begin", self.A, self.B), (0, ["changed " + self.A, "done"]))
        self.assertEqual(users()["anna"], (False, False, []))
        code, said = run("end", self.B, pw="")                  # it cannot sign in there: said, not "done"
        self.assertNotEqual(code, 0)
        self.assertNotIn("done", said)
        # who had a user before and linked the account: only the database has the link, as Forgejo 17 writes it out. What people
        # wrote is there too, and a line of theirs is no link
        D, E = "dddddddd-1111-4111-8111-111111111111", "eeeeeeee-1111-4111-8111-111111111111"
        link = "INSERT INTO `external_login_user` (`external_id`, `user_id`, `x`) VALUES (%s,%d,unistr('{\\u0022a\\u0022:1}'));\n"
        with open(links, "w") as f:
            f.write(table + "INSERT INTO `issue` (`content`) VALUES ('it''s\n" + (link % ("''%s''" % self.C, 2)).replace("unistr('", "unistr(''").replace("'))", "''))")
                    + "');\n" + link % ("unistr('%s')" % D, 7) + link % ("'%s'" % E, 8) + link % ("'%s'" % self.A, 8))
        with open(state) as f:
            all_users = json.load(f)
        with open(state, "w") as f:
            json.dump(all_users + [{"id": i, "login": n, "login_name": "", "source_id": 0, "is_admin": True, "prohibit_login": False, "tokens": [1, 2]}
                                   for i, n in ((7, "dora"), (8, "both"))], f)
        before = users()
        self.assertEqual(run("end", D, self.C), (0, ["changed " + D, "done"]))
        self.assertEqual(users(), dict(before, dora=(True, True, [])))
        self.assertEqual(run("noadmin", D)[1], ["changed " + D, "done"])
        self.assertEqual(run("begin", D)[1], ["changed " + D, "done"])
        self.assertEqual(users()["dora"], (False, False, []))
        self.assertEqual(run("end", E), (0, ["open %s shared" % E, "done"]))        # anna signs in as this user too
        self.assertEqual(users()["both"], before["both"])
        self.assertEqual(run("end", E, self.A)[1], ["changed " + E, "changed " + self.A, "done"])       # now both are to end
        self.assertTrue(users()["both"][0])
        # what a cut left there goes, what another run made just now stays (and nothing else in /tmp is looked at, 23 Dec 2026)
        left, now = (tempfile.mkdtemp(prefix="kiwi-people.", dir="/tmp") for _ in range(2))
        self.addCleanup(shutil.rmtree, left, True)
        self.addCleanup(shutil.rmtree, now, True)
        with open(os.path.join(left, "sql"), "w") as f:
            f.write("x")
        os.utime(left, (time.time() - 7200,) * 2)
        self.assertNotIn("find /tmp", sh)
        self.assertEqual(run("begin", E)[1], ["changed " + E, "done"])      # one of them is back: so is the user
        self.assertEqual((os.path.exists(left), os.path.exists(now)), (False, True))
        # ben linked his account to the user that anna's account made: hers ends, and he would lose it too
        run("begin", self.A, self.B)
        with open(links, "a") as f:
            f.write(link % ("'%s'" % self.B, 1))
        before = users()
        self.assertEqual(run("end", self.A), (0, ["open %s shared" % self.A, "done"]))
        self.assertEqual(users(), before)
        self.assertEqual(run("end", self.A, self.B)[1], ["changed " + self.A, "changed " + self.B, "done"])
        self.assertTrue(users()["anna"][0] and users()["ben"][0])
        # Forgejo does not say who is linked: an access of its own ends all the same
        run("begin", self.A)
        broken = "dump"
        self.assertEqual(run("end", self.A), (0, ["changed " + self.A, "done"]))
        broken = ""
        # what a cut left of the database and Forgejo's keys goes with the next look; one that runs now stays
        left = [tempfile.mkdtemp(prefix="kiwi-people.", dir="/tmp") for _ in range(2)]
        for d in left:
            self.addCleanup(shutil.rmtree, d, True)
        os.utime(left[0], (1, 1))
        run("end", self.C)
        self.assertEqual([os.path.exists(d) for d in left], [False, True])
        # it could not look: never a "done", and asked again
        for broken in ("dump", "table", "users"):
            code, said = run("end", D)
            self.assertEqual(code, 75, broken)
            self.assertNotIn("done", said, broken)

    def test_two_calls_at_the_accounts_wait_for_each_other(self):
        """Each takes Kanidm's admin over with a new password, which ends the login of the one before."""
        n = json.loads(json.dumps(SH3))
        n["node"]["modules"] = ["vpn-client", "reverse-proxy", "accounts"]
        n["node"].pop("preset", None); n["node"].pop("cloud", None)
        base = tempfile.mkdtemp(dir=self.tmp)
        fake, script = os.path.join(base, "podman"), os.path.join(base, "accounts.sh")
        with open(fake, "w") as f:          # the login is good while no other call took the admin over
            f.write('''#!/bin/bash
case "$*" in
*recover-account*) echo $PPID > %(b)s/pw; echo "{\\"new_password\\": \\"$RANDOM$RANDOM\\"}"; date +%%s%%N > %(b)s/pw ;;
*" kanidm login") cat %(b)s/pw > "$(sed 's/.* -v \\([^:]*\\):.*/\\1/' <<< "$*")/mine" ;;
*" kanidm "*) sleep 0.2; [ "$(cat "$(sed 's/.* -v \\([^:]*\\):.*/\\1/' <<< "$*")/mine")" = "$(cat %(b)s/pw)" ] || { echo gone >> %(b)s/lost; exit 1; } ;;
esac
''' % {"b": base})
        os.chmod(fake, 0o755)
        with open(script, "w") as f:
            f.write(re.sub(r"(?m)^rt=.*$", "rt=" + fake, read(self.render("accounts-lock", n), "kiwi/accounts.sh")).replace("/home/user/docker", base))
        calls = [subprocess.Popen(["sh", script, "list"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for _ in range(4)]
        for c in calls:
            c.wait(timeout=120)
        self.assertFalse(os.path.exists(os.path.join(base, "lost")))


# `forgejo dump` of the database alone: the config it is given leads its data folder into an empty one
FORGEJO_DUMP = r'''
import io, os, sys, tarfile
a = sys.argv[1:]; config = open(a[a.index("-c") + 1]).read(); to = a[a.index("--file") + 1]
if os.environ["BROKEN"] == "dump": sys.exit(1)
assert a[0] == "dump" and "/nowhere/data" not in config and "WORK_PATH = /nowhere" in config
sql = b"" if os.environ["BROKEN"] == "table" else open(os.environ["LINKS"], "rb").read()
with tarfile.open(to, "w") as t:
    i = tarfile.TarInfo("forgejo-db.sql"); i.size = len(sql); t.addfile(i, io.BytesIO(sql))
'''
CURL = r'''
import json, os, re, sys
from urllib.parse import parse_qs, urlsplit
a = sys.argv[1:]
assert 'user = "kiwi:golden-pw"' in sys.stdin.read()
url = urlsplit(a[-1]); path = url.path.split("/api/v1/")[1].split("/"); q = parse_qs(url.query); method = a[a.index("-X") + 1]
users = json.load(open(os.environ["STATE"]))
say = lambda x: print(json.dumps(x, separators=(",", ":")))
if os.environ["BROKEN"] == "users": sys.exit(22)
if path == ["users", "search"]:
    say({"data": [u for u in users if str(u["id"]) == q["uid"][0]], "ok": True})
elif path == ["admin", "users"]:
    say([{k: v for k, v in u.items() if k != "tokens"} for u in users if u["login_name"] == q["login_name"][0]])
else:
    u = [u for u in users if u["login"] == path[2 if path[0] == "admin" else 1]][0]
    if method == "PATCH":
        d = json.loads(a[a.index("-d") + 1]); assert (d.pop("login_name"), d.pop("source_id")) == (u["login_name"], u["source_id"])
        u.update({"is_admin" if k == "admin" else k: v for k, v in d.items()}); say(u)
    elif method == "DELETE":
        u["tokens"].remove(int(path[3]))
    else:
        say([{"id": t, "name": "t"} for t in u["tokens"][:50]])
json.dump(users, open(os.environ["STATE"], "w"))
'''


class TestGit(unittest.TestCase):
    """Forgejo on a node: behind the reverse proxy, git over SSH on a port of its own,
    the admin made by the start script."""
    setUp, tearDown, render, write = TestRender.setUp, TestRender.tearDown, TestRender.render, TestRender.write

    def node(self, modules=("vpn-client", "reverse-proxy", "git"), **git):
        node = {"modules": list(modules), "reverse-proxy": dict(TLS)}
        if git:
            node["git"] = git
        return dict(SH3, node=node)

    def services(self, out):
        with open(os.path.join(out, "docker-compose.yml")) as f:
            return yaml.safe_load(f)["services"]

    def test_a_sign_in_never_takes_over_an_account_of_the_same_name(self):
        """Linked by name (ACCOUNT_LINKING=auto), a person called like an existing user of Forgejo
        became that user. Linking asks for the existing account's password now."""
        out = self.render("git-sso", self.node(accounts_client="git-sh3", accounts_secret="golden-oidc",
                                               accounts_issuer="https://id.example.org/oauth2/openid/git-sh3"))
        env = dict(e.split("=", 1) for e in self.services(out)["kn-git"]["environment"])
        self.assertEqual(env["FORGEJO__oauth2_client__ACCOUNT_LINKING"], "login")

    def test_a_changed_sign_in_starts_forgejo_again_once(self):
        """Forgejo reads a client's secret when it starts, the start script changes it afterwards: until the next start
        nobody could sign in."""
        box = os.path.join(self.tmp, "forgejo")
        os.makedirs(os.path.join(box, "bin"))
        for name, body in (("curl", "exit 0"), ("forgejo", 'case "$*" in "admin auth list") [ ! -f "$BOX/away" ] && cat "$BOX/list";; '
                            '*add-oauth*) printf "ID Name\\n1\\taccounts\\tOAuth2\\ttrue\\n" > "$BOX/list";; '
                            '*update-oauth*) echo update >> "$BOX/updates"; [ ! -e "$BOX/broken" ];; esac')):
            with open(os.path.join(box, "bin", name), "w") as f:
                f.write("#!/bin/sh\n%s\n" % body)
            os.chmod(os.path.join(box, "bin", name), 0o755)
        script = read(self.render("git-secret", self.node(accounts_client="git-sh3", accounts_secret="golden-oidc",
                                                          accounts_issuer="https://id.example.org/oauth2/openid/git-sh3")), "kn-git/start.sh")
        self.assertIn("kill -TERM 1;", script)
        script = script.split("\nexec ")[0].replace("kill -TERM 1;", "echo AGAIN;").replace("/var/lib/gitea/", box + "/") + "\nwait\n"

        def start(secret):
            r = subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=60, env={
                "PATH": os.path.join(box, "bin") + ":" + os.environ["PATH"], "BOX": box, "KIWI_OIDC_CLIENT": "git-sh3",
                "KIWI_OIDC_SECRET": secret, "KIWI_OIDC_ISSUER": "https://id.example.org/oauth2/openid/git-sh3"})
            self.assertNotIn(secret, r.stdout + r.stderr)
            return "AGAIN" in r.stdout
        open(os.path.join(box, "list"), "w").close()
        self.assertEqual([start("one-secret"), start("one-secret")], [False, False])        # (a new one Forgejo takes as it runs)
        self.assertFalse(os.path.exists(os.path.join(box, "updates")))
        open(os.path.join(box, "away"), "w").close()
        original = script
        script = 'sleep() { rm "$BOX/away" || exit 1; }\n' + script
        self.assertFalse(start("one-secret"))
        script = original
        self.assertFalse(os.path.exists(os.path.join(box, "away")))       # a failed list calls for another look, never an add
        self.assertEqual([start("two-secret"), start("two-secret")], [True, False])
        self.assertEqual(read(box, "updates"), "update\n")
        script = script.replace("--admin-group admin", "--admin-group admin --restricted-group nobody")
        self.assertEqual([start("two-secret"), start("two-secret")], [True, False])
        open(os.path.join(box, "broken"), "w").close()
        script = 'sleep() { exit 1; }\n' + script         # never restart on a failed change
        self.assertFalse(start("three-secret"))
        script = script.replace("sleep() { exit 1; }", 'sleep() { rm "$BOX/broken"; }')    # the accounts answer on the second try
        self.assertEqual([start("three-secret"), start("three-secret")], [True, False])
        self.assertEqual(read(box, "updates").count("update"), 5)

    def test_forgejo_follows_the_data_owner_before_running_any_admin_command(self):
        for runtime in ("podman", "docker"):
            machine = self.node()
            machine["node"].update(runtime=runtime, service_user="stack")
            out = self.render("owner-" + runtime, machine)
            self.assertIn("KS_STACK_USER='stack'", read(out, "stack.sh"))
            service = self.services(out)["kn-git"]
            self.assertEqual(service["command"], ["/kiwi-start.sh", "as-owner"])
            self.assertEqual(service["healthcheck"]["test"][1:6], ["/bin/su", "-p", "-s", "/bin/sh", "-c"])
            if runtime == "podman":
                self.assertIn("Exec=/kiwi-start.sh as-owner\n", read(out, "quadlets/kn-git.container"))
            # Only the image's passwd and group files may change. The data can belong to a different
            # user and group on each machine that starts the very same bundle.
            box = os.path.join(self.tmp, runtime)
            os.makedirs(box)
            script = read(out, "kn-git/start.sh").replace("/etc/passwd", box + "/passwd").replace("/etc/group", box + "/group")
            script = script.replace("/bin/su ", box + "/su ")
            with open(box + "/su", "w") as f:
                f.write('#!/bin/sh\necho "$@"\n')
            os.chmod(box + "/su", 0o755)
            self.assertNotIn("chown", script)
            for name, text in (("passwd", "git:x:1000:1000::/var/lib/gitea/git:/bin/sh"), ("group", "git:x:1000:")):
                with open(box + "/" + name, "w") as f:
                    f.write(text + "\n")
            for uid, gid in ((1000, 1000), (0, 0), (1001, 1201), (1001, 1201), (2312, 2313)):
                mock = """stat() { [ "$*" = '-c %%u:%%g /var/lib/gitea' ] || exit 1; echo %d:%d; }
id() { case "$1" in -u) cut -d: -f3 %s/passwd ;; -g) cut -d: -f4 %s/passwd ;; esac; }
""" % (uid, gid, box, box)
                result = subprocess.run(["sh", "-c", mock + script, "start", "as-owner"], text=True, capture_output=True, timeout=5)
                if uid == 0:        # (a folder of root's stays as it was: Forgejo keeps the image's number)
                    uid = gid = 1000
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), "-p -s /bin/sh git /kiwi-start.sh")
                self.assertIn("git:x:%s:%s:" % (uid, gid), read(box, "passwd"))
                self.assertEqual(read(box, "group"), "git:x:%s:\n" % gid)

    def test_forgejo_runs_behind_the_proxy_with_ssh_on_its_own_port(self):
        out = self.render("git1", self.node())
        svc = self.services(out)["kn-git"]
        self.assertEqual(svc["image"], "codeberg.org/forgejo/forgejo:17-rootless")
        self.assertEqual(svc["user"], "0:0")
        self.assertEqual(svc["cap_drop"], ["ALL"])
        self.assertEqual(svc["cap_add"], ["SETUID", "SETGID"])
        self.assertEqual((svc["entrypoint"], svc["command"]), (["/bin/sh"], ["/kiwi-start.sh", "as-owner"]))
        self.assertEqual(svc["volumes"], ["/home/user/docker/kn-git/start.sh:/kiwi-start.sh:ro,z",
                                          "/home/user/docker/kn-git/data:/var/lib/gitea:z"])
        env = dict(e.split("=", 1) for e in svc["environment"])
        for k, v in (("FORGEJO__server__ROOT_URL", "https://git.sh3.home/"), ("FORGEJO__server__DOMAIN", "git.sh3.home"),
                     ("FORGEJO__security__INSTALL_LOCK", "true"), ("FORGEJO__service__DISABLE_REGISTRATION", "true"),
                     ("FORGEJO__service__REQUIRE_SIGNIN_VIEW", "true"), ("FORGEJO__openid__ENABLE_OPENID_SIGNIN", "false"),
                     ("FORGEJO__server__OFFLINE_MODE", "true"), ("FORGEJO__mailer__ENABLED", "false"),
                     ("FORGEJO__database__DB_TYPE", "sqlite3"), ("FORGEJO__server__DISABLE_SSH", "false"),
                     ("FORGEJO__server__SSH_DOMAIN", "git.sh3.home"), ("FORGEJO__server__SSH_PORT", "2223"),
                     ("FORGEJO__server__SSH_LISTEN_PORT", "2222"), ("KIWI_ADMIN_USER", "kiwi"),
                     ("KIWI_ADMIN_EMAIL", "admin@sh3.home")):
            self.assertEqual(env.get(k), v, k)
        password = machine.derive_secret(SEED, "sh3.home", "git", "admin_password")
        self.assertEqual(env["KIWI_ADMIN_PASSWORD"], password)
        self.assertEqual(svc["ports"], ["2223:2222"])
        # the secrets are in the root-only env file, not in the unit
        unit = read(out, "quadlets/kn-git.container")
        self.assertIn("PublishPort=2223:2222", unit)
        self.assertNotIn(password, unit)
        self.assertIn("KIWI_ADMIN_PASSWORD=%s" % password, read(out, "kiwi/env/kn-git.env"))
        self.assertIn("FORGEJO__security__SECRET_KEY=", read(out, "kiwi/env/kn-git.env"))
        # the site: big pushes go through as they come
        conf = read(out, "kn-nginx/nginx.conf")
        site = conf.split("server_name git.sh3.home;", 1)[1].split("\n    server {", 1)[0]
        for line in ("client_max_body_size 0;", "proxy_request_buffering off;", "set $backend http://kn-git:3000;"):
            self.assertIn(line, site)
        # SSH from the LAN on the host's port, from the mesh through the VPN client
        self.assertIn("'2223/tcp'", read(out, "stack.sh"))
        self.assertIn("iptables -t nat -A PREROUTING -d 10.8.0.25 -p tcp --dport 2223 -j DNAT --to-destination "
                      "%s:2222" % svc["networks"]["knet-node"]["ipv4_address"], read(out, "kn-vpn-client/post-rules.txt"))

    def test_registration_and_a_public_view_can_be_switched_on(self):
        env = self.services(self.render("git2", self.node(registration=True, private=False, git_hostname="code.example.org")))["kn-git"]["environment"]
        for line in ("FORGEJO__service__DISABLE_REGISTRATION=false", "FORGEJO__service__REQUIRE_SIGNIN_VIEW=false",
                     "FORGEJO__server__ROOT_URL=https://code.example.org/"):
            self.assertIn(line, env)

    def test_ssh_port_0_publishes_nothing_and_switches_ssh_off(self):
        out = self.render("git3", self.node(ssh_port=0))
        svc = self.services(out)["kn-git"]
        self.assertNotIn("ports", svc)
        self.assertIn("FORGEJO__server__DISABLE_SSH=true", svc["environment"])
        self.assertIn("FORGEJO__server__START_SSH_SERVER=false", svc["environment"])
        self.assertFalse([e for e in svc["environment"] if e.startswith("FORGEJO__server__SSH_PORT=")])
        self.assertNotIn("PublishPort", read(out, "quadlets/kn-git.container"))
        self.assertIn("\nKS_STACK_PORTS=('80/tcp' '443/tcp')\n", read(out, "stack.sh"))
        rules = read(out, "kn-vpn-client/post-rules.txt")
        self.assertNotIn("2222", rules)
        self.assertNotIn("iptables \n", rules)

    def test_a_port_another_module_publishes_is_an_error(self):
        data = self.node(("vpn-client", "reverse-proxy", "sftp", "git"), ssh_port=2224)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(["render", self.write("git4", data), "-o", os.path.join(self.tmp, "git4.bundle")]), 1)
        self.assertIn("host port 2224/tcp is published by both", err.getvalue())
        # the defaults of the two do not collide
        self.render("git5", self.node(("vpn-client", "reverse-proxy", "sftp", "git")))

    def test_a_name_forgejo_keeps_for_itself_is_refused(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(["render", self.write("git6", self.node(admin_user="admin")),
                                       "-o", os.path.join(self.tmp, "git6.bundle")]), 1)
        self.assertIn("keeps the name admin", err.getvalue())

    def run_start(self, out, users, right_password):
        """start.sh with forgejo, curl, sleep and the image's entrypoint replaced by stubs that
        write down what they were given: (output, calls)."""
        stubs = os.path.join(self.tmp, "stubs")
        os.makedirs(stubs, exist_ok=True)
        calls = os.path.join(self.tmp, "calls")
        stub = {"forgejo": 'echo "forgejo $*" >> %s\nif [ "$3" = list ]; then printf "ID Username Email\\n%s"; fi\n'
                           % (calls, "".join("%d %s x@y\\n" % (i + 1, u) for i, u in enumerate(users))),
                # the API answers 200 only to the right password, which curl reads from its standard
                # input as a line of its configuration, with " and \\ escaped
                "curl": 'case "$*" in *healthz*) exit 0;; esac\ncat > %s.stdin\necho "curl $*" >> %s\n'
                        '[ "$(cat %s.stdin)" = "$(cat %s.right)" ]\n' % (calls, calls, calls, calls),     # (no cmp everywhere)
                "sleep": "exit 0\n"}
        with open(calls + ".right", "w") as f:
            f.write('user = "kiwi:%s"\n' % right_password.replace("\\", "\\\\").replace('"', '\\"'))
        for name, body in stub.items():
            with open(os.path.join(stubs, name), "w") as f:
                f.write("#!/bin/sh\n" + body)
            os.chmod(os.path.join(stubs, name), 0o755)
        with open(os.path.join(out, "kn-git", "start.sh")) as f:
            script = f.read()
        self.assertIn("\nexec /usr/bin/dumb-init -- /usr/local/bin/docker-entrypoint.sh\n", script)
        script = script.replace("\nexec /usr/bin/dumb-init -- /usr/local/bin/docker-entrypoint.sh\n", "\nwait\n")
        env = dict(os.environ, PATH=stubs + ":" + os.environ["PATH"], KIWI_ADMIN_USER="kiwi",
                   KIWI_ADMIN_EMAIL="admin@sh3.home", KIWI_ADMIN_PASSWORD='Pa"ss\\word-1')
        r = subprocess.run(["sh", "-c", script], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(calls) as f:
            made = f.read()
        os.unlink(calls)
        return r.stdout + r.stderr, made

    def test_the_start_script_makes_the_admin_once_and_never_prints_the_password(self):
        out = self.render("git7", self.node())
        path = os.path.join(out, "kn-git", "start.sh")
        self.assertEqual(subprocess.run(["sh", "-n", path]).returncode, 0)
        self.assertNotIn(machine.derive_secret(SEED, "sh3.home", "git", "admin_password"), read(out, "kn-git/start.sh"))
        pw = 'Pa"ss\\word-1'
        # first start: no such user yet
        said, calls = self.run_start(out, [], pw)
        self.assertIn("made the admin user kiwi", said)
        self.assertIn('user create --admin --username kiwi --email admin@sh3.home --password %s --must-change-password=false' % pw, calls)
        self.assertNotIn(pw, said)
        # the next start: there, with the right password: nothing changes, nothing is said
        said, calls = self.run_start(out, ["kiwi"], pw)
        self.assertNotIn("create", calls)
        self.assertNotIn("change-password", calls)
        self.assertEqual(said.strip(), "")
        with open(os.path.join(self.tmp, "calls.stdin")) as f:
            self.assertEqual(f.read(), 'user = "kiwi:Pa\\"ss\\\\word-1"\n')    # escaped for curl's configuration
        self.assertNotIn(pw, calls.split("\n", 1)[1])                         # not on curl's command line
        # the settings say another password: it is set, and the container goes on
        said, calls = self.run_start(out, ["other", "kiwi"], "not this one")
        self.assertIn("user change-password --username kiwi --password %s --must-change-password=false" % pw, calls)
        self.assertIn("set the password of kiwi from the settings", said)
        self.assertNotIn(pw, said)
        # nothing in the script echoes the password
        for line in read(out, "kn-git/start.sh").splitlines():
            if "echo" in line or "say " in line:
                self.assertNotIn("$pw", line)


class TestOpenVPNFile(unittest.TestCase):
    setUp = TestRender.setUp
    render = TestRender.render
    write = TestRender.write
    tearDown = TestRender.tearDown

    def test_a_providers_openvpn_file_is_the_exit(self):
        """Riseup and other OpenVPN-only providers: their .ovpn (certificates inside) as the master's exit."""
        m = json.loads(json.dumps(MACHINES["hub1"]))
        with open(os.path.join(self.tmp, "riseup.ovpn"), "w") as f:
            f.write("client\ndev tun\nproto tcp\nremote 203.0.113.5 443\n<key>\nnot a real key\n</key>\n")
        m["master"]["vpn-client"] = {"vpn_provider": "custom", "vpn_type": "openvpn",
                                     "openvpn_config": os.path.join(self.tmp, "riseup.ovpn")}
        out = self.render("ovpn", m)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            vc = yaml.safe_load(f)["services"]["km-vpn-client"]
        self.assertIn("OPENVPN_CUSTOM_CONFIG=/gluetun/custom.ovpn", vc["environment"])
        self.assertIn("VPN_TYPE=openvpn", vc["environment"])
        self.assertFalse([e for e in vc["environment"] if e.startswith(("WIREGUARD_PRIVATE_KEY", "WIREGUARD_ADDRESSES"))])
        self.assertTrue(any(v.endswith("/km-vpn-client/custom.ovpn:/gluetun/custom.ovpn:ro,z") for v in vc["volumes"]))
        with open(os.path.join(out, "km-vpn-client", "custom.ovpn")) as f:
            self.assertIn("remote 203.0.113.5 443", f.read())
        self.assertEqual(oct(os.stat(os.path.join(out, "km-vpn-client", "custom.ovpn")).st_mode & 0o777), "0o600")
        # custom OpenVPN without its file: said, not a container that never connects
        del m["master"]["vpn-client"]["openvpn_config"]
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertNotEqual(cli.main(["render", self.write("ovpn2", m), "-o", os.path.join(self.tmp, "x.bundle")]), 0)
        self.assertIn("needs openvpn_config", err.getvalue())


class TestMeshAddress(unittest.TestCase):
    def test_a_master_exiting_through_another_network_keeps_its_own_address(self):
        conf = {"vpn-client/wireguard_config": b"[Interface]\nAddress = 10.10.5.2/32\n"}

        class Host:
            def __init__(self, modules):
                self.modules, self.role_settings, self.warnings = modules, {}, []
        node, master = Host(["vpn-client"]), Host(["vpn-client", "vpn-server"])
        resolver._mesh_address_from_wireguard(node, conf, "node")
        resolver._mesh_address_from_wireguard(master, conf, "master")
        self.assertEqual(node.role_settings.get("vpn_ip"), "10.10.5.2")
        self.assertNotIn("vpn_ip", master.role_settings)     # its records keep server_ip, not the other network's

    def test_a_node_on_the_mesh_part_takes_its_address_from_its_first_config(self):
        """A node moved from vpn-client to the mesh part (two masters) needs no vpn_ip of its own: its first
        master's config says it, as vpn-client's did (lab, 8 Dec 2026: the control node's move failed validate)."""
        class Host:
            def __init__(self, modules):
                self.modules, self.role_settings, self.warnings = modules, {}, []
        node = Host(["mesh", "reverse-proxy", "control"])
        resolver._mesh_address_from_wireguard(node, {"mesh/config_a": b"[Interface]\nAddress = 10.59.0.2/24\n"}, "node")
        self.assertEqual(node.role_settings.get("vpn_ip"), "10.59.0.2")


    def test_no_daily_vpn_restart_where_the_tunnel_goes_to_the_own_master(self):
        """The research of 13 Dec 2026 (the owner's yes): a node on the network's own master gets no daily VPN
        restart by default; a provider's exit keeps it, and so does a time the machine sets itself."""
        conf = {"vpn-client/wireguard_config": b"[Interface]\nAddress = 10.10.5.2/32\n"}

        class Host:
            def __init__(self, modules):
                self.modules, self.role_settings, self.warnings = modules, {"daily_vpn_restart": "07:00"}, []
        own, provider, mine, master = Host(["vpn-client"]), Host(["vpn-client"]), Host(["vpn-client"]), \
            Host(["vpn-client", "vpn-server"])
        resolver._no_daily_restart_on_own_master(own, {}, conf)
        resolver._no_daily_restart_on_own_master(provider, {}, {})
        resolver._no_daily_restart_on_own_master(mine, {"daily_vpn_restart": "07:00"}, conf)
        resolver._no_daily_restart_on_own_master(master, {}, conf)
        self.assertEqual(own.role_settings["daily_vpn_restart"], "")
        self.assertEqual([h.role_settings["daily_vpn_restart"] for h in (provider, mine, master)], ["07:00"] * 3)

class TestHelp(unittest.TestCase):
    def test_both_vpn_apps_say_which_addresses_the_firewall_opens_a_port_for(self):
        ms = modules.discover()
        for name in ("mesh", "vpn-client"):
            help_text = next(s["help"] for s in ms.get(name).as_dict()["settings"] if s["key"] == "vpn_ports")
            self.assertIn("firewalld", help_text)
            self.assertIn("ufw", help_text)
            self.assertLessEqual(len(help_text), 140)
            self.assertIn("VPN's addresses", help_text)

    def test_the_games_catalog_and_xmpp_onion_addresses_are_advanced(self):
        ms = modules.discover()
        for name, key in (("games", "catalog"), ("xmpp", "onion")):
            with self.subTest(module=name):
                settings = ms.get(name).as_dict()["settings"]
                self.assertEqual(next(s["group"] for s in settings if s["key"] == key), "Advanced")

    def test_every_setting_says_what_it_is_for(self):
        """The app shows a setting's help beside it: a setting without one is a field nobody can
        fill in with confidence."""
        from kiwimodules import modules
        missing = ["%s.%s" % (name, s.key) for name, m in modules.discover().modules.items()
                   for s in m.settings if len(s.help.strip()) < 12]
        self.assertEqual(missing, [], "settings without help in module.yaml")


class TestVersion(unittest.TestCase):
    def test_manifest_package_and_changelog_agree(self):
        with open(os.path.join(ROOT, "kiwi.manifest")) as f:
            manifest = next(line.split("=", 1)[1].strip() for line in f if line.startswith("VERSION="))
        with open(os.path.join(ROOT, "CHANGELOG.md")) as f:
            # what is merged and not released yet waits above it, under "## Unreleased"
            changelog = next(line.split()[1] for line in f if line.startswith("## ") and line.strip() != "## Unreleased")
        self.assertEqual(VERSION, manifest)
        self.assertEqual(VERSION, changelog)


class TestRotateAttribute(unittest.TestCase):
    """Which generated secrets a new seed may replace by a restart alone."""
    def test_a_new_database_password_leaves_no_empty_config_php_after_a_power_cut(self):
        """The new config.php is on the disk before it takes the place of the one before (XFS: a rename may get there first)."""
        with open(os.path.join(HERE, "..", "modules", "cloud", "module.yaml")) as f:
            run = next(x for x in yaml.safe_load(f)["settings"] if x["key"] == "database_password")["rotate"][0]["run"]
        order = [run.find(x) for x in ("fwrite(", "fsync(", "rename(")]
        self.assertNotIn(-1, order)
        self.assertEqual(order, sorted(order))

    def test_database_passwords_are_literal_and_stay_off_the_command_line(self):
        for name, roles in (("immich", ["immich"]), ("paperless", ["paperless"]), ("firefox-sync", ["sync"]), ("cloud", ["oc_nextcloud", "nextcloud"])):
            setting = next(x for x in modules.discover().get(name).settings if x.key in ("database_password", "db_password"))
            run = setting.rotate_steps[-1]["run"]
            pw = r"one'$1\two"
            r = subprocess.run(["sh", "-c", 'psql() { echo "$*"; cat; }\n' + run], env=dict(os.environ, NEW=pw), capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertNotIn(pw, r.stdout)
            self.assertIn('\\set pw `printf %s "$NEW"`\n', r.stdout)
            for role in roles:
                self.assertIn("ALTER USER %s WITH PASSWORD :'pw';" % role, r.stdout)
        run = setting.rotate_steps[0]["run"]
        self.assertIn("preg_replace_callback(", run)
        self.assertLess(run.index('include "$f.kiwi"'), run.index('rename('))
        self.assertLess(run.index('$CONFIG["dbpassword"]'), run.index('rename('))

    def test_paperless_changes_the_password_as_its_own_user(self):
        run = next(x for x in modules.discover().get("paperless").settings if x.key == "admin_password").rotate_run
        self.assertIn("s6-setuidgid paperless python3 manage.py shell", run)

    def test_only_generated_secrets_take_it_and_only_restart(self):
        from kiwimodules.schema import Setting
        from kiwimodules.util import KiwiError
        s = Setting("t", {"key": "a_secret", "type": "secret", "generate": True, "rotate": "restart"})
        self.assertEqual((s.rotate, s.as_dict()["rotate"]), ("restart", "restart"))
        self.assertEqual(Setting("t", {"key": "a_secret", "type": "secret", "rotate": "restart"}).rotate, "")
        with self.assertRaisesRegex(KiwiError, "rotate"):
            Setting("t", {"key": "a_secret", "type": "secret", "generate": True, "rotate": "magic"})
        s = Setting("t", {"key": "a_secret", "type": "secret", "generate": True,
                          "rotate": {"in": "x-db", "run": "set-password $NEW"}})
        self.assertEqual((s.rotate, s.rotate_in, s.rotate_run), ("exec", "x-db", "set-password $NEW"))
        s = Setting("t", {"key": "a_secret", "type": "secret", "generate": True, "rotate": [
            {"name": "app", "run": "app set $NEW"}, {"in": "db", "run": "db set $NEW"}]})
        self.assertEqual(s.rotate_steps, [{"in": "", "name": "app", "run": "app set $NEW"},
                                          {"in": "db", "name": "", "run": "db set $NEW"}])
        for bad in ({"in": "x-db"}, {"in": "x-db", "run": "no value here"}, {"in": "x", "run": "$NEW", "more": 1},
                    {"in": "x", "name": "y", "run": "$NEW"}, [{"run": "$NEW"}], ["x"]):
            with self.assertRaisesRegex(KiwiError, "rotate needs"):
                Setting("t", {"key": "a_secret", "type": "secret", "generate": True, "rotate": bad})
        # a program that reads it from its environment names it without the dollar sign
        s = Setting("t", {"key": "a_secret", "type": "secret", "generate": True, "rotate": {"in": "x", "run": "node -e 'process.env.NEW'"}})
        self.assertEqual(s.rotate, "exec")

    def test_an_admins_own_password_stays(self):
        """An app's admin password is changed only while it is the generated one ($OLD), and a command that is not given that one
        ends with an error before it changes anything (tried with the apps themselves: tests/apps/rotate-passwords.sh)."""
        import subprocess
        from kiwimodules import modules as modmod
        ms, seen = modmod.discover(), []
        for m in ms.modules.values():
            for s in m.settings:
                if s.rotate == "exec" and not s.key.startswith(("db_", "database_")):
                    seen.append("%s.%s" % (m.name, s.key))
                    for step in s.rotate_steps:
                        self.assertTrue(step["run"].startswith(': "${OLD:?}"'), seen[-1])
                        r = subprocess.run(["sh", "-c", step["run"]], env={"PATH": os.environ["PATH"], "NEW": "x"}, capture_output=True, text=True)
                        self.assertNotEqual(r.returncode, 0, seen[-1])
                        self.assertIn("OLD", r.stderr)
        self.assertIn("cloud.admin_password", seen)

    def test_only_a_new_password_that_signs_in_counts(self):
        """kiwi-server forgets the value from before when a command ends with 0: an app that lets neither value in (the admin has
        another address, another name, a password of their own, or the app refuses the login) is not a success."""
        import http.server, shutil, subprocess, threading
        from kiwimodules import modules as modmod
        if not shutil.which("node"):
            self.skipTest("no node here")
        valid, email = set(), "admin@photos.lab"
        class App(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                b = json.loads(self.rfile.read(int(self.headers["Content-Length"])) or b"{}")
                ok = self.path.endswith("logout") or ((b.get("email"), b.get("password")) in valid if self.path.endswith("login") else True)
                if self.path.endswith("change-password"):
                    valid.clear(); valid.add((email, b["newPassword"]))
                self.send_response(200 if ok else 401); self.end_headers(); self.wfile.write(b'{"accessToken": "t"}')
            def log_message(self, *a):
                pass
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), App)
        self.addCleanup(srv.server_close); self.addCleanup(srv.shutdown)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        run = next(s for s in modmod.discover().modules["immich"].settings if s.key == "admin_password").rotate_run
        run = run.replace("127.0.0.1:2283", "127.0.0.1:%d" % srv.server_port)
        def rotate():
            return subprocess.run(["sh", "-c", run], env={"PATH": os.environ["PATH"], "KIWI_ADMIN_EMAIL": email, "OLD": "o", "NEW": "n"},
                                  capture_output=True, text=True)
        valid.add((email, "o"))
        self.assertEqual((rotate().returncode, valid), (0, {(email, "n")}))
        self.assertEqual(rotate().returncode, 0)                    # a second run: it has the new one
        for other in ({(email, "their own")}, {("me@photos.lab", "o")}, set()):
            valid.clear(); valid.update(other)
            r = rotate()
            self.assertEqual((r.returncode, valid), (77, other))        # (only a person can change it)
            self.assertIn("another address or password", r.stderr)

    def test_no_value_on_a_command_line(self):
        """Every program of a `rotate:` command gets the values through its environment or its input."""
        import subprocess, tempfile
        from kiwimodules import modules as modmod
        with tempfile.TemporaryDirectory() as d:
            for name in ("psql", "su-exec", "s6-setuidgid", "php", "node", "python3", "sed", "env", "curl", "base64"):
                with open(os.path.join(d, name), "w") as f:
                    f.write('#!/bin/sh\nprintf "%s\\n" "$0 $*" >> "$LOG"\n[ "$0" != "${0%/php}" ] && exit 1\nexit 0\n')
                os.chmod(f.name, 0o755)
            n = 0
            for m in modmod.discover().modules.values():
                for s in m.settings:
                    for step in s.rotate_steps:
                        log = os.path.join(d, "log")
                        with contextlib.suppress(FileNotFoundError):
                            os.remove(log)
                        subprocess.run(["sh", "-c", "cd() { :; }\n" + step["run"]], capture_output=True, stdin=subprocess.DEVNULL,
                                       env={"PATH": d + ":" + os.environ["PATH"], "LOG": log, "OLD": "value-before", "NEW": "value-after"})
                        with open(log) as f:
                            said = f.read()
                        self.assertNotRegex(said, "value-(before|after)", "%s.%s" % (m.name, s.key))
                        n += 1
            self.assertGreater(n, 8)

    def test_the_marked_ones(self):
        from kiwimodules import modules as modmod
        ms = modmod.discover()
        marked = sorted("%s.%s" % (m.name, s.key) for m in ms.modules.values() for s in m.settings if s.rotate == "restart")
        changed_in_place = sorted("%s.%s" % (m.name, s.key) for m in ms.modules.values() for s in m.settings if s.rotate == "exec")
        self.assertEqual(changed_in_place, [
            "cloud.admin_password", "cloud.database_password", "cloud.signaling_secret", "cloud.turn_secret", "firefox-sync.db_password",
            "immich.admin_password", "immich.db_password", "paperless.admin_password", "paperless.db_password"])
        self.assertEqual(marked, [
            "ai.api_key", "backup.server_password", "btcpay.db_password", "cloud.fulltextsearch_password", "cloud.imaginary_secret", "cloud.onlyoffice_secret",
            "cloud.recording_secret", "cloud.redis_password", "cloud.talk_internal_secret", "cloud.whiteboard_secret", "dns.pihole_password",
            "downloader.transmission_password", "firefox-sync.master_secret", "git.admin_password", "paperless.secret_key", "sftp.sftp_password",
            "turn.secret", "xmpp.admin_password"])



class TestLogins(unittest.TestCase):
    """What a person signs in to: a module says it in `logins:`, a machine lists it with its own values."""
    setUp, tearDown, render, write = TestRender.setUp, TestRender.tearDown, TestRender.render, TestRender.write

    def logins(self, name, data):
        from kiwimodules import modules as modmod, profiles as profmod
        m = machine.load(self.write(name, data))
        profile = profmod.discover()[m.role]
        ms = modmod.discover()
        resolver.resolve_settings(profile, m, ms)
        spec = resolver.stack_spec(m, profile, m.dns_records, master_ip=m.master_ip, ca_cert=m.ca_cert,
                                   lan_addresses=m.lan_addresses)
        return modmod.Renderer(ms).logins(spec)

    @staticmethod
    def rows(logins):
        return [(x["module"], x["label"], x["address"], x["user"], x["password"]) for x in logins]

    def test_a_gateway_lists_its_pages_with_user_names_and_passwords(self):
        generated = machine.derive_secret(SEED, "m1.home", "portainer", "admin_password")
        self.assertEqual(self.rows(self.logins("m1", MACHINES["m1"])), [
            ("dns", "DNS server (Pi-hole)", "https://pihole.m1.home/admin", "", "golden-pihole-m1"),
            ("downloader", "Downloads (Transmission)", "https://dl.m1.home", "user", "golden-transmission"),
            # JDownloader without a login of its own takes Transmission's, as its container does
            ("downloader", "Downloads (JDownloader)", "https://jd.m1.home", "user", "golden-transmission"),
            ("portainer", "Portainer", "https://portainer.m1.home", "admin", generated),
            ("sftp", "File transfer (SFTP)", "sftp://m1.home:2224", "user", "golden-sftp")])
        own = json.loads(json.dumps(MACHINES["m1"]))
        own["node"]["downloader"].update(transmission_user="anna", jd_web_user="ben", jd_web_password="golden-jd",
                                         jd_hostname="load.example.org")
        own["node"]["sftp"].update(sftp_user="carl", sftp_port=2022)
        rows = self.rows(self.logins("m1-own", own))
        self.assertIn(("downloader", "Downloads (Transmission)", "https://dl.m1.home", "anna", "golden-transmission"), rows)
        self.assertIn(("downloader", "Downloads (JDownloader)", "https://load.example.org", "ben", "golden-jd"), rows)
        self.assertIn(("sftp", "File transfer (SFTP)", "sftp://m1.home:2022", "carl", "golden-sftp"), rows)
        # what the compose file gives the containers is what the list says
        with open(os.path.join(self.render("m1-own", own), "docker-compose.yml")) as f:
            compose = f.read()
        for line in ("USER=anna", "PASS=golden-transmission", "WEB_AUTHENTICATION_USERNAME=ben",
                     "WEB_AUTHENTICATION_PASSWORD=golden-jd"):
            self.assertIn(line, compose)
        off = json.loads(json.dumps(MACHINES["m1"]))
        off["node"]["downloader"]["jdownloader"] = False
        self.assertNotIn("Downloads (JDownloader)", [r[1] for r in self.rows(self.logins("m1-off", off))])

    def test_a_cloud_node_and_a_master(self):
        logins = self.logins("sh3", SH3)
        self.assertEqual(self.rows(logins)[:2], [
            ("cloud", "Files (Nextcloud)", "https://cloud.sh3.home", "admin", "golden-nc-admin"),
            ("vault", "Passwords (Vaultwarden)", "https://vault.sh3.home", "", "")])       # everyone has an account of their own
        self.assertIn("own account", logins[1]["note"])
        self.assertEqual([r[1] for r in self.rows(logins)], ["Files (Nextcloud)", "Passwords (Vaultwarden)", "Portainer"])
        self.assertEqual(self.rows(self.logins("gate", MACHINES["gate"])), [
            ("dns", "DNS server (Pi-hole)", "https://pihole.gate.home/admin", "", "golden-pihole-master")])

    def test_vaultwardens_admin_page_says_what_to_type(self):
        def admin(token):
            data = json.loads(json.dumps(SH3))
            data["node"]["vault"] = {"admin_token": token}
            return [x for x in self.logins("sh3-" + str(len(token)), data) if x["label"] == "Vaultwarden admin page"]
        self.assertEqual(admin(""), [])                                  # no token: the page is off
        plain, = admin("golden-admin-token")
        self.assertEqual((plain["address"], plain["user"], plain["password"]),
                         ("https://vault.sh3.home/admin", "", "golden-admin-token"))
        hashed, = admin("$argon2id$v=19$m=65540,t=3,p=4$Z29sZGVu$Z29sZGVuLWhhc2g")
        self.assertEqual((hashed["address"], hashed["password"]), ("https://vault.sh3.home/admin", ""))   # a hash is not what is typed
        self.assertIn("hash", hashed["note"])

    def test_a_login_says_whose_it_is(self):
        """Backlog 742: shared, everybody's own, a program's; and only for emergencies once people sign in with their accounts."""
        whose = lambda got: {x["label"]: (x["kind"], x["sso"], x["used_by"]) for x in got}      # noqa: E731
        m1 = json.loads(json.dumps(MACHINES["m1"]))
        m1["node"]["sftp"]["used_by"] = "scanner in the hall"
        got = whose(self.logins("m1-whose", m1))
        self.assertEqual(got["DNS server (Pi-hole)"], ("shared", False, ""))
        self.assertEqual(got["File transfer (SFTP)"], ("program", False, "scanner in the hall"))
        self.assertEqual(whose(self.logins("sh3", SH3)), {"Files (Nextcloud)": ("shared", False, ""), "Portainer": ("shared", False, ""),
                                                          "Passwords (Vaultwarden)": ("own", False, "")})
        sso = json.loads(json.dumps(SH3))
        for part in ("cloud", "vault"):
            sso["node"].setdefault(part, {}).update(accounts_client="kiwi-" + part, accounts_issuer="https://id.sh3.home/oauth2/openid/kiwi-" + part,
                                                    accounts_secret="golden-client")
        self.assertEqual(whose(self.logins("sh3-sso", sso)), {"Files (Nextcloud)": ("emergency", True, ""), "Portainer": ("shared", False, ""),
                                                              "Passwords (Vaultwarden)": ("own", True, "")})

    def test_the_kind_of_a_login_is_checked(self):
        from kiwimodules import schema
        from kiwimodules.util import KiwiError
        pw = schema.load_settings("x", [{"key": "pw", "type": "secret"}, {"key": "on"}])
        kind = lambda **d: schema.Login("x", dict({"label": "X"}, **d), pw).as_dict()["kind"]      # noqa: E731
        self.assertEqual([kind(), kind(password="pw"), kind(password="pw", kind="program", used_by="a scanner")], ["own", "shared", "program"])
        for d, why in (({"kind": "mine"}, "kind is one of own, shared, program"), ({"used_by": "a scanner"}, "used_by goes with kind: program"),
                       ({"sso": "nope"}, "sso names 'nope'"), ({"kind": "program", "sso": "on"}, "not with kind: program")):
            with self.assertRaisesRegex(KiwiError, why):
                kind(**d)

    def test_paperless_makes_the_networks_admins_superusers(self):
        """Backlog 742: by the word the accounts tell Forgejo and Nextcloud; without the accounts nothing of it is there."""
        n = json.loads(json.dumps(SH3))
        n["node"].update(preset=None, cloud=None, modules=["vpn-client", "reverse-proxy", "paperless"], paperless={"admin_password": "golden-pl"})
        n["node"] = {k: v for k, v in n["node"].items() if v is not None}
        words = ("PAPERLESS_SOCIAL_ACCOUNT_SYNC_GROUPS_CLAIM=kiwi_roles", "PAPERLESS_SOCIAL_ACCOUNT_SYNC_SUPERUSER_GROUP=admin")

        def env(name):
            with open(os.path.join(self.render(name, n), "docker-compose.yml")) as f:
                return yaml.safe_load(f)["services"]["kn-paperless"]["environment"]
        self.assertFalse(set(words) & set(env("paper-own")))
        n["node"]["paperless"].update(accounts_client="kiwi-paperless", accounts_issuer="https://id.sh3.home/oauth2/openid/kiwi-paperless",
                                                     accounts_secret="golden-client")
        self.assertTrue(set(words) <= set(env("paper-sso")))

    def test_without_a_reverse_proxy_a_page_has_no_address(self):
        data = {"name": "bare1", "domain": "home", "role": "node", "seed": "secrets/seed",
                "node": {"modules": ["portainer"]}}
        row, = self.logins("bare1", data)
        self.assertEqual((row["label"], row["address"], row["user"]), ("Portainer", "", "admin"))
        self.assertEqual(row["password"], machine.derive_secret(SEED, "bare1.home", "portainer", "admin_password"))

    def test_a_login_is_checked_when_the_module_is_read(self):
        from kiwimodules.schema import Login, Setting, load_logins
        from kiwimodules.util import KiwiError
        settings = [Setting("t", {"key": "admin_password", "type": "secret", "generate": True}),
                    Setting("t", {"key": "other_password", "type": "secret"}),
                    Setting("t", {"key": "admin_user", "default": "admin"}), Setting("t", {"key": "extra", "type": "bool"})]
        full = Login("t", {"label": "Files", "site": "cloud", "path": "/login", "user": "{{ admin_user }}",
                           "password": "admin_password", "note": "A note.", "when": "extra"}, settings, ["cloud"])
        self.assertEqual(full.as_dict(), {"label": "Files", "site": "cloud", "path": "/login", "address": "",
                                          "user": "{{ admin_user }}", "password": ["admin_password"], "note": "A note.",
                                          "when": "extra", "kind": "shared", "used_by": "", "sso": ""})
        self.assertEqual(Login("t", {"label": "Files"}).as_dict()["password"], [])           # a note-only login
        self.assertEqual(Login("t", {"label": "Files", "password": ["other_password", "admin_password"]}, settings).password,
                         ["other_password", "admin_password"])
        self.assertEqual(Login("t", {"label": "Files", "address": "sftp://x:22", "when": "has_dns"}, settings).address, "sftp://x:22")
        self.assertEqual(Login("t", {"label": "Files", "when": "ready"}, settings, derived=["ready"]).when, "ready")
        self.assertEqual(load_logins("t", None), [])
        for bad, said in (({"user": "admin"}, "needs a label"),
                          ({"label": "Files", "pasword": "admin_password"}, "unknown key.*pasword"),
                          ({"label": "Files", "password": "no_such"}, "not a secret setting"),
                          ({"label": "Files", "password": "admin_user"}, "not a secret setting"),
                          ({"label": "Files", "password": {"key": "admin_password"}}, "key of a setting"),
                          ({"label": "Files", "site": "other"}, "site 'other' is not a site"),
                          ({"label": "Files", "site": "cloud", "address": "sftp://x"}, "in place of site and path"),
                          ({"label": "Files", "path": "admin"}, "path starts with a /"),
                          ({"label": "Files", "when": "nothing"}, "when names 'nothing'"),
                          ("Files", "is a mapping")):
            with self.assertRaisesRegex(KiwiError, said):
                Login("t", bad, settings, ["cloud"])
        with self.assertRaisesRegex(KiwiError, "is a list"):
            load_logins("t", {"label": "Files"}, settings)

    def test_the_modules_that_have_one_and_every_password_is_a_setting(self):
        from kiwimodules import modules as modmod
        ms = modmod.discover()
        self.assertEqual(sorted(m.name for m in ms.modules.values() if m.logins),
                         ["accounts", "accounts-public", "ai", "btcpay", "cloud", "control", "dns", "downloader", "git", "immich", "opencloud", "paperless",
                          "portainer", "sftp", "vault", "xmpp"])
        for mod in ms.modules.values():
            secrets = {s.key for s in mod.settings if s.type == "secret"}
            names = {s.key for s in mod.settings} | set(mod.derived)
            sites = [str(e.get("site") or "") for e in [mod.nginx or {}] + list((mod.nginx or {}).get("servers") or [])]
            published = mod.as_dict()["logins"]
            self.assertEqual(published, [x.as_dict() for x in mod.logins])
            for login in published:
                where = "%s: %s" % (mod.name, login["label"])
                for key in login["password"]:
                    self.assertIn(key, secrets, where)
                if login["site"]:
                    self.assertIn(login["site"], sites, where)
                if login["when"]:
                    self.assertIn(login["when"], names, where)
                self.assertTrue(login["password"] or login["note"], "%s: neither a password nor a word about it" % where)
                for text in (login["label"], login["note"]):
                    self.assertNotRegex(text.lower(), r"\b(hub|dashboard|cluster|credentials?)\b", where)


class TestWriteThroughLinks(unittest.TestCase):
    def test_a_link_is_written_where_it_points(self):
        import tempfile
        from kiwimodules import util
        with tempfile.TemporaryDirectory() as tmp:
            ram, disk = os.path.join(tmp, "ram"), os.path.join(tmp, "disk")
            os.makedirs(ram)
            os.makedirs(disk)
            util.write_text(os.path.join(ram, "fleet.yaml"), "old\n", 0o600)
            os.symlink(os.path.join(ram, "fleet.yaml"), os.path.join(disk, "fleet.yaml"))
            util.write_text(os.path.join(disk, "fleet.yaml"), "new\n", 0o600)
            self.assertTrue(os.path.islink(os.path.join(disk, "fleet.yaml")))
            self.assertEqual(os.listdir(disk), ["fleet.yaml"])           # no copy, no .tmp beside the link
            self.assertEqual(util.read_text(os.path.join(ram, "fleet.yaml")), "new\n")


class TestLanGroups(unittest.TestCase):
    setUp, tearDown, render, write = TestRender.setUp, TestRender.tearDown, TestRender.render, TestRender.write

    def test_a_gateway_takes_out_what_its_other_way_put_in(self):
        """Switched from its own WireGuard (`mesh`) back to the VPN client, a gateway kept the rules of the old way until its next
        restart (17 Dec 2026; tried with the kernel: every one of them goes, a person's own rule stays)."""
        gw = read(self.render("gw-back", MACHINES["m1"]), "kiwi/gw.sh")
        self.assertNotIn("mesh_routes", gw)                        # (it goes through the VPN client)
        gone = gw[gw.index("rules_del() {"):gw.index("\n}\n", gw.index("rules_del() {"))]
        for rule in ('-D FORWARD -i "$PUB_IFACE" -o kiwi-mesh-+ -j ACCEPT', '-D FORWARD -i kiwi-mesh-+ -o "$PUB_IFACE"',
                     "-t nat -D POSTROUTING -o kiwi-mesh-+ -j MASQUERADE", "-t mangle -D FORWARD -o kiwi-mesh-+"):
            self.assertIn(rule, gone)
        self.assertIn('\nVPN_RANGES=""\n', gw)                     # (no groups here: nothing is closed)

    def test_the_gateway_keeps_a_group_of_the_home_network_to_what_it_was_given(self):
        m = json.loads(json.dumps(MACHINES["m1"]))
        m["node"]["gateway"] = dict(m["node"].get("gateway") or {}, lan_groups=[
            "192.168.20.0/24 to 10.8.0.25 tcp:443,tcp:80", "192.168.20.0/24 drop", "192.168.30.0/24 all", "bogus"])
        out = self.render("m1-langw", m)
        path = os.path.join(out, "kiwi", "gw.sh")
        if not os.path.isfile(path):
            path = next(os.path.join(d, f) for d, _s, fs in os.walk(out) for f in fs if f == "gw.sh")
        self.assertEqual(subprocess.run(["bash", "-n", path]).returncode, 0)
        with open(path) as f:
            gw = f.read()
        self.assertIn("\n-A KIWI_GW_LAN -s 192.168.20.0/24 -d 10.8.0.25 -p tcp --dport 443 -j RETURN", gw)
        self.assertIn("\n-A KIWI_GW_LAN -s 192.168.20.0/24 -j DROP", gw)
        self.assertIn("\n-A KIWI_GW_LAN -s 192.168.30.0/24 -j RETURN", gw)
        self.assertIn("# lan group rule bogus: not understood, left out", gw)
        self.assertLess(gw.index("\nlan_groups || exit 1\n"), gw.index('-d "$VPN_SUBNET" -j ACCEPT', gw.index("\nlan_groups ||")))
        self.assertNotIn("KIWI_GW_LAN -s", self._gw_without_groups())

    def _gw_without_groups(self):
        out = self.render("m1-nolangw", json.loads(json.dumps(MACHINES["m1"])))
        path = next(os.path.join(d, f) for d, _s, fs in os.walk(out) for f in fs if f == "gw.sh")
        with open(path) as f:
            return f.read()

    def test_a_nodes_rules_for_the_groups_of_the_home_network_reach_kiwi_stack(self):
        m = json.loads(json.dumps(SH3))
        m["node"]["lan_rules"] = ["192.168.20.0/24 tcp:443,tcp:80", "192.168.30.0/24 none"]
        out = self.render("sh3-lan", m)
        with open(os.path.join(out, "stack.sh")) as f:
            stack = f.read()
        self.assertIn("KS_STACK_LAN_RULES=('192.168.20.0/24 tcp:443,tcp:80' '192.168.30.0/24 none')", stack)
        out = self.render("sh3-nolan", json.loads(json.dumps(SH3)))
        with open(os.path.join(out, "stack.sh")) as f:
            self.assertIn("KS_STACK_LAN_RULES=()", f.read())

    def test_a_module_answers_at_one_address_only(self):
        """listen (every module that publishes ports): its ports bound to one address, a VLAN's say."""
        m = json.loads(json.dumps(SH3))
        m["node"]["reverse-proxy"] = dict(m["node"]["reverse-proxy"], listen="192.168.20.5")
        out = self.render("sh3-listen", m)
        with open(os.path.join(out, "docker-compose.yml")) as f:
            compose = yaml.safe_load(f)
        nginx = next(b for n, b in compose["services"].items() if n.endswith("-nginx"))
        self.assertTrue(nginx["ports"] and all(str(p).startswith("192.168.20.5:") for p in nginx["ports"]))
        others = [p for n, b in compose["services"].items() if not n.endswith("-nginx") for p in (b or {}).get("ports") or []]
        self.assertFalse(any(str(p).startswith("192.168.20.5:") for p in others))     # its own setting only
        doc = {"services": {"x": {"network_mode": "host"}}}
        with self.assertRaises(KiwiError):
            modules.Renderer.bind_ports("dhcp-relay", "192.168.20.5", doc)
        doc = {"services": {"x": {"ports": ["127.0.0.1:8080:80", {"target": 80, "published": 8081}]}}}
        modules.Renderer.bind_ports("x", "192.168.20.5", doc)
        self.assertEqual(doc["services"]["x"]["ports"], ["127.0.0.1:8080:80", {"target": 80, "published": 8081, "host_ip": "192.168.20.5"}])

    def test_ai_networks_are_not_a_bind_address(self):
        ms = modules.discover()
        renderer = modules.Renderer(ms)
        spec = modules.StackSpec("node", "lab.home", ["ai"])
        bundle = modules.Bundle()
        # AI publishes no port today. Give it one so a list used as its address shows up.
        with mock.patch.object(ms.get("ai"), "template", return_value='services: {ai: {image: x, ports: ["8080:80"]}}'):
            renderer.render_compose(spec, spec.modules, renderer.base_context(spec, spec.modules), bundle)
        self.assertEqual(bundle.compose["services"]["ai"]["ports"], ["8080:80"])

    def test_quadlet_publishes_ports_written_as_maps(self):
        doc = {"services": {"web": {"image": "x", "ports": [
            {"target": 80, "published": "8080"}, {"target": 53, "published": 8053, "protocol": "udp", "host_ip": "127.0.0.1"},
            {"target": 443}, "127.0.0.1:8000:80", {"host_ip": "::1", "published": 8443, "target": 443}]}}}
        modules.Renderer.bind_ports("web", "192.168.20.5", doc)
        unit = quadlet.from_compose(doc)["web.container"]
        self.assertEqual([line for line in unit.splitlines() if line.startswith("PublishPort=")],
                         ["PublishPort=192.168.20.5:8080:80", "PublishPort=127.0.0.1:8053:53/udp",
                          "PublishPort=192.168.20.5::443", "PublishPort=127.0.0.1:8000:80", "PublishPort=[::1]:8443:443"])
        modules.Renderer.check_ports(doc["services"])

    def test_quadlet_keeps_exposed_ports_without_publishing_them(self):
        unit = quadlet.from_compose({"services": {"app": {"image": "x", "expose": [80, "50-59/udp"]}}})["app.container"]
        self.assertEqual([line for line in unit.splitlines() if line.startswith(("ExposeHostPort=", "PublishPort="))],
                         ["ExposeHostPort=80", "ExposeHostPort=50-59/udp"])

    def test_port_maps_and_short_ports_share_the_same_check(self):
        services = {"a": {"ports": [{"target": 53, "published": "8053", "host_ip": "127.0.0.1", "protocol": "udp"}, {"target": 8053}]},
                    "b": {"ports": ["8053:53", "192.168.20.5:8053:53/udp"]}}
        modules.Renderer.check_ports(services)
        services["b"]["ports"].append("8053:53/udp")
        with self.assertRaisesRegex(KiwiError, "host port 8053/udp is published by both a and b"):
            modules.Renderer.check_ports(services)

    def test_a_machines_vlans_reach_kiwi_stack(self):
        m = json.loads(json.dumps(SH3))
        m["node"]["vlans"] = ["20 192.168.20.5/24 eth0", "30 192.168.30.5/24"]
        out = self.render("sh3-vlan", m)
        with open(os.path.join(out, "stack.sh")) as f:
            self.assertIn("KS_STACK_VLANS=('20 192.168.20.5/24 eth0' '30 192.168.30.5/24')", f.read())

class TestFedLink(unittest.TestCase):
    """What the masters of two linked networks tell each other (vpn-server/fed-link.py.j2)."""

    @staticmethod
    def module():
        import importlib.util
        import jinja2
        path = os.path.join(os.path.dirname(__file__), "..", "modules", "vpn-server", "fed-link.py.j2")
        with open(path) as f:
            code = jinja2.Environment().from_string(f.read()).render()
        m = importlib.util.module_from_spec(importlib.util.spec_from_loader("fedlink", loader=None))
        exec(compile(code, path, "exec"), m.__dict__)
        return m

    def setUp(self):
        self.m = self.module()

    def test_each_is_told_its_own_part(self):
        import base64
        import http.client
        import socket
        import threading
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        path = os.path.join(tmp, "fed-link.json")

        def rows(tell):
            with open(path + ".new", "w") as f:
                json.dump([{"name": "other", "at": "127.0.0.9", "mesh": "10.10.0.0/16", "tell": {"ca": "not yours"}},
                           {"name": "kiwi2", "at": "127.0.0.1", "mesh": "127.0.0.0/8", "tell": tell}], f)
            os.replace(path + ".new", path)
        rows({"ca": "one"})
        with socket.create_server(("127.0.0.1", 0)) as s:
            port = s.getsockname()[1]
        threading.Thread(target=self.m.serve, args=(path, ("127.0.0.1", port)), daemon=True).start()

        def asked(what="/link"):
            early = 0
            for _ in range(50):
                try:
                    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    c.request("GET", what)
                    r = c.getresponse()
                    return r.status, r.read()
                except ConnectionRefusedError:
                    time.sleep(0.1)
                except http.client.RemoteDisconnected:      # a question's place is given back just after its answer, and
                    early += 1                              # one address has two (well before the silent one ends: WAIT)
                    if early == 20:
                        raise
                    time.sleep(0.1)
        self.assertGreater(self.m.WAIT, 3)
        self.assertEqual(asked(), (200, b'{"ca": "one"}'))
        self.assertEqual(asked("/fed-link.json")[0], 404)
        rows({"ca": "two"})                                             # another content: said without a restart
        self.assertEqual(asked(), (200, b'{"ca": "two"}'))
        got = list(self.m.ask(path, port))                              # the one that does not answer is left out
        self.assertEqual([(n, json.loads(base64.b64decode(b))) for n, b in got], [("kiwi2", {"ca": "two"})])
        with socket.create_connection(("127.0.0.1", port)):             # one that says nothing holds up nobody else
            self.assertEqual(asked()[0], 200)
        with open(path, "w") as f:
            json.dump([{"name": "other", "at": "127.0.0.9", "mesh": "10.10.0.0/16", "tell": {"ca": "not yours"}}], f)
        self.assertEqual(asked()[0], 403)                               # an address of no linked network

    def test_a_slow_one_costs_no_other_its_answer(self):
        """One linked network answers, and asks, a byte at a time: the others' answers come at once, and what is slow ends."""
        import http.client
        import socket
        import threading
        self.m.ANSWER = 3
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        path = os.path.join(tmp, "fed-link.json")
        with open(path, "w") as f:
            json.dump([{"name": "odd", "at": "", "mesh": "no mesh", "tell": {}},           # (one that cannot be read is left out)
                       {"name": "slow", "at": "127.1.0.1", "mesh": "127.1.0.1/16", "tell": {}},
                       {"name": "good", "at": "127.2.0.1", "mesh": "127.2.0.1/16", "tell": {"ca": "x"}}], f)
        with socket.create_server(("127.2.0.1", 0)) as s:
            port = s.getsockname()[1]
        threading.Thread(target=self.m.serve, args=(path, ("127.2.0.1", port)), daemon=True).start()
        slow = socket.create_server(("127.1.0.1", port))
        self.addCleanup(slow.close)

        def trickle(c, head):
            try:
                c.sendall(head)
                while True:
                    c.sendall(b"X")
                    time.sleep(0.2)
            except OSError:
                pass

        def answers():
            while True:
                try:
                    c = slow.accept()[0]
                except OSError:
                    return
                c.recv(4096)
                threading.Thread(target=trickle, args=(c, b"HTTP/1.0 200 OK\r\nContent-Length: 400000\r\n\r\n"), daemon=True).start()
        threading.Thread(target=answers, daemon=True).start()
        for _ in range(50):
            try:
                socket.create_connection(("127.2.0.1", port), 1).close()
                break
            except OSError:
                time.sleep(0.1)

        def ask_as(source):
            c = http.client.HTTPConnection("127.2.0.1", port, timeout=8, source_address=(source, 0))
            try:
                c.request("GET", "/link")
                return c.getresponse().status
            finally:
                c.close()
        # the slow one asks many times at once, a byte at a time: the good one is answered at once, meanwhile
        held = [socket.create_connection(("127.2.0.1", port), 5, source_address=("127.1.0.1", 0)) for _ in range(12)]
        for c in held:
            self.addCleanup(c.close)
            threading.Thread(target=trickle, args=(c, b"GET /"), daemon=True).start()
        time.sleep(0.5)
        begun = time.time()
        self.assertEqual(ask_as("127.2.0.1"), 200)
        self.assertLess(time.time() - begun, 1.5)
        # asked: the good one's answer is there at once, and the slow one's ends the whole at its time
        begun, when = time.time(), []
        self.m.Links.of = lambda self, a: {"name": "good", "tell": {}}      # (the asker's own address is another here)
        for name, _said in self.m.ask(path, port):
            when.append((name, time.time() - begun))
        self.assertEqual([n for n, _t in when], ["good"])
        self.assertLess(when[0][1], 1.5)
        self.assertLess(time.time() - begun, 6)


class TestFedDns(unittest.TestCase):
    """The link's DNS for a partner seen under another domain or mesh (vpn-server/fed-dns.py.j2)."""

    @classmethod
    def setUpClass(cls):
        import importlib.util
        import jinja2
        path = os.path.join(os.path.dirname(__file__), "..", "modules", "vpn-server", "fed-dns.py.j2")
        code = jinja2.Environment().from_string(open(path).read()).render()
        spec = importlib.util.spec_from_loader("feddns", loader=None)
        cls.m = importlib.util.module_from_spec(spec)
        exec(compile(code, path, "exec"), cls.m.__dict__)

    def query(self, name, qtype=1):
        import struct
        return struct.pack("!6H", 0x1234, 0x0100, 1, 0, 0, 0) + self.m.write_name([x.encode() for x in name.split(".")]) + \
            struct.pack("!2H", qtype, 1)

    def answer_for(self, q, records):
        """The partner's answer, with name compression as real servers send it."""
        import struct
        head = struct.pack("!6H", 0x1234, 0x8180, 1, len(records), 0, 0)
        body = q[12:]
        out = head + body
        for rtype, rdata in records:
            out += b"\xc0\x0c" + struct.pack("!2HIH", rtype, 1, 60, len(rdata)) + rdata
        return out

    def test_names_and_addresses_go_through_under_the_alias(self):
        import socket
        link = self.m.Link({"alias": "kiwi2.home", "real": "home", "upstream": "10.209.0.1",
                            "mesh": "10.9.0.0/16", "seen_as": "10.209.0.0/16"})
        asked = []

        def ask(upstream, data):
            asked.append((upstream, data))
            q = self.m.parse(data)
            self.assertEqual(b".".join(q["qs"][0][0]), b"cloud.papaya.home")          # the real name, to the partner
            return self.answer_for(data, [(5, b"\x06papaya\xc0\x19"), (1, socket.inet_aton("10.9.0.5"))])
        out = self.m.parse(self.m.handle([link], self.query("cloud.papaya.kiwi2.home"), ask))
        self.assertEqual(asked[0][0], "10.209.0.1")
        self.assertEqual(out["id"], 0x1234)
        self.assertEqual(b".".join(out["qs"][0][0]), b"cloud.papaya.kiwi2.home")
        cname, a = out["rrs"]
        self.assertEqual(b".".join(cname[5][1]), b"papaya.kiwi2.home")                 # a name inside: moved too
        self.assertEqual(socket.inet_ntoa(a[5][1]), "10.209.0.5")                       # the address: into the alias mesh

    def test_a_name_that_is_no_partners_is_refused_and_a_silent_partner_fails(self):
        link = self.m.Link({"alias": "kiwi2.home", "real": "home", "upstream": "10.209.0.1", "mesh": "10.9.0.0/16",
                            "seen_as": "10.209.0.0/16"})
        out = self.m.parse(self.m.handle([link], self.query("papaya.home"), lambda u, d: self.fail("asked")))
        self.assertEqual((out["flags"] & 0xF, out["rrs"]), (5, []))                    # REFUSED: not this link's
        out = self.m.parse(self.m.handle([link], self.query("papaya.kiwi2.home"), lambda u, d: (_ for _ in ()).throw(OSError())))
        self.assertEqual(out["flags"] & 0xF, 2)                                         # SERVFAIL
        self.assertIsNone(self.m.handle([link], b"\x00\x01", lambda u, d: b""))        # not a message: no answer

    def test_only_the_name_when_the_meshes_differ(self):
        import socket
        link = self.m.Link({"alias": "kiwi2.home", "real": "home", "upstream": "10.10.0.1", "mesh": "10.10.0.0/16"})
        out = self.m.parse(self.m.handle([link], self.query("papaya.kiwi2.home"),
                                         lambda u, d: self.answer_for(d, [(1, socket.inet_aton("10.10.0.5")), (16, b"\x03a,b")])))
        self.assertEqual(socket.inet_ntoa(out["rrs"][0][5][1]), "10.10.0.5")            # its own address, as it is
        self.assertEqual(out["rrs"][1][5][1], b"\x03a,b")                               # a TXT record untouched


# kiwi-stack's update goes back to the image a container had when the new one is not well (unhealthy, down,
# restarting), but only for a container labelled kiwi.update.go-back=true. Every module that starts containers is
# here, with the ones that carry it (kn- for the prefix, * for a name the settings give): a new module, or a new
# container, is classified on purpose. Only one that keeps no data a newer image could migrate carries it: the old
# image on a migrated database is worse than an unwell new one (no part with data moves by itself).
GO_BACK = {
    "accounts": [],                                       # Kanidm's database; the sign-up's invites
    "ai": ["kn-ai"],                                      # llama.cpp only (models are downloads), not Unsloth Studio
    "authenticator": [],                                  # 2FAuth's SQLite, migrated at its start
    "backup-server": [],                                  # the backups
    "btcpay": [],                                         # PostgreSQL, the chain, migrations; four images, one set
    "cache": ["kn-cache-*", "kn-cache-apt", "kn-cache-files"],          # caches
    "cloud": [],                                          # Nextcloud AIO: one set of images, PostgreSQL, migrations
    # the control page and the public page (one image): an image that does not answer must not take a network's control
    # page away. Their unit names an exact release whose image is built anew every week, and kiwi-server's own guard
    # only looks when the control node updates itself (the owner's decision, 22 Dec 2026). The network's data is the
    # fleet folder, which a release reads as the one before wrote it
    "control": ["kn-control", "kn-control-public"],
    "control-spare": ["kn-control"],                      # the same image, which waits; its folder is a copy
    "dhcp-relay": ["kn-dhcphelper"],
    "dns": ["kn-dns-up"],                                 # not Pi-hole: it migrates gravity.db, its query log, its config
    "downloader": [],                                     # Transmission's and JDownloader's state
    "fail2ban": [],                                       # its ban database, upgraded in place
    "firefox-sync": [],
    "games": [],                                          # worlds a newer server converts
    "git": [],
    "hub": ["kn-hub"],
    "immich": [],                                         # the server, its database; the ML goes with the server's version
    "netboot": ["kn-netboot"],
    "nostr-relay": [],                                    # strfry's LMDB
    "onion": ["kn-onion"],
    "opencloud": [],
    "paperless": ["kn-paperless-gotenberg", "kn-paperless-tika"],       # converters without data
    "paste": [],
    "portainer": [],
    "reverse-proxy": ["kn-nginx"],
    "sftp": ["kn-sftp"],
    "tang": ["kn-tang-*", "kn-tang-*-public"],
    "tor": ["kn-tor"],
    "turn": ["kn-turn"],
    "vault": [],
    "vip": ["kn-vip"],
    "vpn-client": ["kn-vpn-client"],
    "vpn-server": ["kn-vpn-server", "kn-fed-link", "kn-fed-dns"],
    "xmpp": [],
}
GO_BACK_LABEL = "kiwi.update.go-back"
# images that keep a database: never one that goes back, whatever its volumes
DATABASE_IMAGE = re.compile(r"postgres|mariadb|mysql|mongo|valkey|redis", re.I)


def compose_blocks(path):
    """(container name, its service's lines) of each container a compose template can start: the name with kn for
    the prefix and * for a name the settings give."""
    with open(path) as f:
        lines = f.read().splitlines()

    def boundary(line):    # a service's key, or a top-level key (services:, volumes:); not jinja, not a comment
        return (line.startswith("  ") and line[2:3] not in (" ", "#", "")) or (line[:1] not in ("", " ", "{", "#"))
    out = []
    for i, line in enumerate(lines):
        m = re.match(r"^    container_name:\s*(.*?)\s*$", line)
        if not m:
            continue
        start = max(j for j in range(i) if boundary(lines[j]))
        end = next((j for j in range(i + 1, len(lines)) if boundary(lines[j])), len(lines))
        name = re.sub(r"\{\{[^}]*\}\}", "*", m.group(1).replace("{{ container_prefix }}", "kn"))
        out.append((name, lines[start:end]))
    return out


def carries_go_back(block):
    return any(re.match(r'^\s+%s:\s*"true"\s*$' % re.escape(GO_BACK_LABEL), line) for line in block)


class TestGoBack(unittest.TestCase):
    """Which containers an update may take back to the image they had (kiwi-stack, kiwi.update.go-back)."""
    setUp, tearDown, write, stack_of = TestRender.setUp, TestRender.tearDown, TestRender.write, TestRender.stack_of

    def templates(self):
        for name in sorted(os.listdir(os.path.join(ROOT, "modules"))):
            p = os.path.join(ROOT, "modules", name, "docker-compose.yml.j2")
            if os.path.isfile(p):
                yield name, p

    def test_every_module_is_classified_and_exactly_these_carry_it(self):
        starts = {}
        for name, path in self.templates():
            blocks = compose_blocks(path)
            if blocks:
                starts[name] = sorted({n for n, b in blocks if carries_go_back(b)})
        self.assertEqual(sorted(starts), sorted(GO_BACK), "a module that starts containers is not in GO_BACK (or one is gone)")
        for name, labelled in starts.items():
            self.assertEqual(labelled, sorted(GO_BACK[name]), name)

    def test_no_database_and_no_named_volume_goes_back(self):
        """Read from the templates: a container that carries it runs no database image (the module's defaults) and
        mounts no named volume (a volume of its own is an app's data here)."""
        for name, path in self.templates():
            with open(os.path.join(ROOT, "modules", name, "module.yaml")) as f:
                meta = yaml.safe_load(f)
            known = {s["key"]: str(s.get("default", "")) for s in meta.get("settings") or []}
            known.update({k: str(v) for k, v in (meta.get("derived") or {}).items()})

            def expand(text, depth=3):
                names = re.findall(r"[a-z_][a-z0-9_]*", " ".join(re.findall(r"\{\{(.*?)\}\}", text)))
                more = " ".join(known.get(n, "") for n in names)
                return text + " " + (expand(more, depth - 1) if depth and more.strip() else more)
            for container, block in compose_blocks(path):
                if not carries_go_back(block):
                    continue
                image = next(line.split(":", 1)[1] for line in block if line.startswith("    image:"))
                self.assertIsNone(DATABASE_IMAGE.search(expand(image)), "%s: %s" % (container, expand(image)))
                mounts = [line.strip()[2:].split(":", 1)[0] for line in block if re.match(r"^      - \S", line)
                          and ":/" in line]
                self.assertEqual([m for m in mounts if not m.startswith(("/", "{{"))], [], container)

    def rendered(self):
        """(machine, bundle) of the test machines, a master with plain WireGuard, the data apps with office
        documents, and both engines of ai."""
        out = [self.stack_of(data) for data in list(MACHINES.values()) + [SH3]]
        os.makedirs(os.path.join(self.tmp, "secrets", "wg-easy"), exist_ok=True)
        with open(os.path.join(self.tmp, "secrets", "wg-easy", "plain1.conf"), "w") as f:
            f.write("[Interface]\nPrivateKey = golden-server-key\nAddress = 10.8.0.1/24\nListenPort = 51820\n")
        plain = json.loads(json.dumps(MACHINES["gate"]))
        plain.update(name="plain1")
        plain["master"]["vpn-server"].pop("server_config")
        out.append(self.stack_of(plain))
        apps = {k: v for k, v in SH3["node"].items() if k in ("vpn-client", "reverse-proxy")}
        apps.update(modules=["vpn-client", "reverse-proxy", "opencloud", "immich", "paperless"],
                    paperless={"office_documents": True})
        out.append(self.stack_of(dict(SH3, node=apps)))          # (sh3: its mesh address is in secrets/)
        for engine in ({"engine": "llama", "gpu": "vulkan", "models": ["ggml-org/gemma-3-4b-it-GGUF:Q4_K_M"]},
                       {"gpu": "amd"}):
            m = json.loads(json.dumps(MACHINES["m1"]))
            m["node"]["modules"] = m["node"]["modules"] + ["ai"]
            m["node"]["ai"] = dict(engine, allow=["192.168.2.0/24"])
            out.append(self.stack_of(m))
        return out

    def test_rendered_the_table_holds_and_podman_carries_it(self):
        from fnmatch import fnmatch
        from kiwimodules.modules import PREFIX
        seen = set()
        for m, b in self.rendered():
            services = b.compose["services"]
            labelled = {s for s, body in services.items() if (body.get("labels") or {}).get(GO_BACK_LABEL) == "true"}
            for s, body in services.items():
                module = b.service_modules[s]
                short = "kn-" + s[len(PREFIX[m.role]) + 1:] if s.startswith(PREFIX[m.role] + "-") else s
                if s in labelled:
                    seen.add(short)
                    self.assertTrue(any(fnmatch(short, p) for p in GO_BACK[module]), "%s on %s" % (s, m.name))
                    self.assertIsNone(DATABASE_IMAGE.search(body["image"]), s)
                    self.assertEqual([v for v in body.get("volumes") or [] if not v.startswith("/")], [], s)
                # an update that goes back puts the old image under the image's name: every container of that
                # image goes back with it, so a container that must not shares no image with one that does
                others = {o for o, ob in services.items() if ob["image"] == body["image"]}
                self.assertTrue(others <= labelled or not others & labelled, "%s on %s: %s" % (body["image"], m.name, others))
                unit = b.quadlets["%s.container" % s]
                self.assertEqual("Label=%s=true" % GO_BACK_LABEL in unit.splitlines(), s in labelled, s)
            if "vpn-server" in b.module_services:
                self.assertIn("km-vpn-server", labelled, m.name)
            if "ai" in b.module_services:
                self.assertEqual("kn-ai" in labelled, "llama.cpp" in services["kn-ai"]["image"], m.name)
        for short in ("kn-nginx", "kn-vpn-client", "kn-vpn-server", "kn-paperless-gotenberg", "kn-paperless-tika", "kn-ai"):
            self.assertIn(short, seen)


def tang_gate(script):
    """What makes the Tang servers' gate in a rendered start.sh, without the first look: load(), the lookups, relay_gate(). Its start is the newest one, and
    its /run a folder of its own, never this machine's."""
    return ("left=''; run=$(mktemp -d); trap 'rm -rf \"$run\"' EXIT; exec 9>>/run/kiwi-start.lock; start=newest; echo newest > /run/kiwi-start\n"
            + re.search(r"^ipt=iptables; if .*\n", script, re.M)[0] + "".join(function(script, f) for f in ("locked", "current", "restore", "load"))
            + script[script.index("limit=''; if"):script.index("relay_gate() {")] + function(script, "relay_gate")).replace("/run/", "$run/")


class TestGroupRepairs(unittest.TestCase):
    """Who on the VPN reaches what, hardened (the reviews of 26 Dec 2026): what reaches iptables is checked before it is
    rendered, a page's name never stands for a machine, a translated link is refused before the local grants, and a
    cut peer stays off."""
    setUp, tearDown, render, write = TestRender.setUp, TestRender.tearDown, TestRender.render, TestRender.write
    PARTNER = {"endpoint": "198.51.100.9", "public_key": "cGFydG5lci1wdWJsaWMta2V5LW5vdC1yZWFsLTAwMDA9", "mesh": "10.10.0.0/16",
               "domain": "internal", "dns": "10.10.0.1", "share": [], "from": [], "as": "10.8.255.1"}

    def gate(self, records=None, **vs):
        m = json.loads(json.dumps(MACHINES["gate"]))
        m["master"]["vpn-server"].update(vs)
        m["dns_records"] = RECORDS if records is None else records
        return m

    def files(self, name, data):
        out = self.render(name, data)
        got = {k: read(out, "km-vpn-server/" + k) for k in ("start.sh", "groups.rules")
               if os.path.exists(os.path.join(out, "km-vpn-server", k))}
        if "start.sh" in got:
            with open(os.path.join(out, "km-vpn-server", "start.sh")) as f:
                got["raw start.sh"] = f.read()
        return got, out

    def refused(self, name, data):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = cli.main(["render", self.write(name, data), "-o", os.path.join(self.tmp, name + ".bundle")])
        return code != 0, err.getvalue()

    def test_a_group_inside_another_is_not_refused(self):
        """Somebody may have a few addresses of a group in one of their own. kiwi-server's list says so; nothing is refused."""
        self.files("nested", self.gate(groups={"kids": {"subnet": "10.8.6.128/25"}, "friends": {"subnet": "10.8.6.0/24"}}, isolated_subnet="10.8.6.9"))

    def test_the_vpn_is_checked_before_compose_and_before_showing_its_ports(self):
        renderer = modules.Renderer(modules.discover())
        spec = modules.StackSpec(node_type="master", hostname="gate.home", domain="home", modules=["vpn-server", "dns"],
                                 module_config={"vpn-server": {"federation": {"there": dict(self.PARTNER, share=True)}}})
        for call in (renderer.vpn_open, renderer.render):
            with self.subTest(call=call.__name__), self.assertRaisesRegex(KiwiError, "Each linked network"):
                call(spec)

    def test_vpn_subnets_are_checked_before_rendering(self):
        renderer = modules.Renderer()
        for setting in ("wg_subnet", "mesh_subnet", "phones_subnet"):
            for wrong in ("10.8.0.0/33", "10.8.0.1/16", "10.8.0.0", "bogus", "2001:db8::/64"):
                spec = modules.StackSpec("master", "gate.home", ["vpn-server"], module_config={"vpn-server": {}})
                if setting == "mesh_subnet":
                    spec.mesh_subnet = wrong
                else:
                    if setting == "wg_subnet" and wrong == "10.8.0.1/16":
                        continue            # (iptables takes it, and it always worked)
                    spec.module_config["vpn-server"][setting] = wrong
                for call in (renderer.vpn_open, renderer.render):
                    with self.subTest(setting=setting, wrong=wrong, call=call.__name__), self.assertRaisesRegex(KiwiError, setting):
                        call(spec)

    def test_only_addresses_and_ports_that_load_reach_the_groups(self):
        for i, bad in enumerate(("10.8.0.5 10.8.0.6", "10.8.0.5/24", "10.8.0.999", "2001:db8::9/64", "2001::db8::9")):
            self.assertTrue(self.refused("record%d" % i, self.gate(records=RECORDS + [[bad, "x.home"]]))[0], bad)
        for app, key in (("dns", "web_port"), ("tor", "socks_bind")):
            for port in (-1, 65536):
                data = self.gate()
                data["master"].setdefault(app, {}).update({key: port if app == "dns" else "10.8.0.1:%s" % port})
                self.assertTrue(self.refused("port%s%s" % (app, port), data)[0], (app, port))

    def test_ipv6_names_stay_in_dns_and_out_of_ipv4_rules(self):
        extra = [["2001:db8::9", name] for name in ("v6.home", "control.home", "sh3.home")]
        groups = {"kids": {"subnet": "10.8.6.0/24", "reach": ["v6", "sh3:22"], "peers": False},
                  "friends": {"subnet": "10.8.7.0/24", "reach": ["nodes"]}}
        settings = dict(groups=groups, unlock_tunnels=[61001], federation={"there": dict(self.PARTNER, share=["v6", "sh3:22"])})
        before, _ = self.files("v4", self.gate(**settings))
        after, out = self.files("dual", self.gate(records=RECORDS + extra, **settings))
        names = [line.split() for line in read(out, "km-pihole/names/kiwi.hosts").splitlines()]
        for pair in extra:
            self.assertIn(pair, names)
        self.assertEqual(after, before)
        self.assertTrue(self.forwarded(after["groups.rules"], "10.8.6.7", "10.8.0.25", port=22))

    def test_tors_port_is_the_same_number_with_a_zero_in_front(self):
        def rules(port):
            data = self.gate(groups={"kids": {"subnet": "10.8.6.0/24", "reach": ["gate", "gate:9050"], "internet": False},
                                     "friends": {"subnet": "10.8.7.0/24", "reach": [], "internet": True}})
            data["master"]["tor"] = {"network_mode": "vpn-server", "socks_bind": "10.8.0.1:" + port}
            return self.files("socks" + port, data)[0]["groups.rules"]
        self.assertEqual(rules("09050"), rules("9050"))
        self.assertNotRegex(rules("0"), r"--dports? (0|\S*,0|0,\S*)( |$)")         # (0: off, no rule for it)

    def test_tors_listener_options_keep_the_groups_port(self):
        data = self.gate(groups={"kids": {"subnet": "10.8.6.0/24", "reach": [], "internet": True},
                                 "friends": {"subnet": "10.8.7.0/24", "reach": ["gate"], "internet": False}})
        for i, option in enumerate((" IsolateDestAddr", "\tIsolateDestPort")):
            data["master"]["tor"] = {"network_mode": "vpn-server", "socks_bind": "10.8.0.1:9150" + option}
            f, out = self.files("tor%d" % i, data)
            listener = next(line.split() for line in read(out, "km-tor/etc/torrc").splitlines() if line.startswith("SOCKSPort "))
            self.assertEqual(listener[1:], ["10.8.0.1:9150", option.strip()])
            self.assertIn("</dev/tcp/10.8.0.1/9150'", read(out, "docker-compose.yml"))
            tcp = "\n".join(line.replace("KIWI_GROUPS_IN", "KIWI_GROUPS_FWD") for line in f["groups.rules"].splitlines()
                            if line.startswith("-A KIWI_GROUPS_IN ") and "-p udp" not in line)
            self.assertTrue(self.forwarded(tcp, "10.8.6.7", "10.8.0.1", port=9150))
            self.assertFalse(self.forwarded(tcp, "10.8.6.7", "10.8.0.1", port=9050))
            self.assertFalse(self.forwarded(tcp, "10.8.7.7", "10.8.0.1", port=9150))
            data["master"]["tor"]["socks_bind"] = "10.8.0.1:65536" + option
            self.assertTrue(self.refused("tor-bad%d" % i, data)[0])

    def test_tors_check_asks_where_socks_is(self):
        """It always asked port 9050: with another one Tor was "unhealthy" for good, and an update of it went back each time."""
        for i, (bind, mode, asks) in enumerate((("", "vpn-server", "10.8.0.1/9050"), ("0.0.0.0:9150", "vpn-server", "127.0.0.1/9150"),
                                                ("[::]:9151", "vpn-server", "127.0.0.1/9151"), ("0.0.0.0:9152", "", "127.0.0.1/9152"),
                                                ("", "", "127.0.0.1/9050"), ("0", "vpn-server", None), ("10.8.0.1:auto", "vpn-server", None))):
            data = self.gate(groups={})
            data["master"]["tor"] = {"network_mode": mode, "socks_bind": bind, "without_vpn": True}
            _files, out = self.files("torcheck%d" % i, data)
            tor = yaml.safe_load(read(out, "docker-compose.yml"))["services"]["km-tor"]
            with self.subTest(bind=bind, mode=mode):
                if asks:
                    self.assertIn("</dev/tcp/%s'" % asks, tor["healthcheck"]["test"][1])
                else:
                    self.assertEqual(tor["healthcheck"]["test"], ["CMD", "pidof", "tor"])
                if not mode:
                    self.assertEqual(tor["ports"], ["127.0.0.1:9050:%s/tcp" % asks.split("/")[1]])

    def test_a_translated_link_needs_a_domain_and_a_name_server(self):
        seen = {"mesh": "10.208.0.0/16", "link": "10.8.255.254", "domain": "x.home"}
        for i, (dns, more) in enumerate(((None, {}), ("", {}))):
            p = dict(self.PARTNER, seen_as=dict(seen, **more), dns=dns)
            self.assertTrue(self.refused("nodns%d" % i, self.gate(federation={"there": p}))[0], p)
        for i, name in enumerate(("", None)):
            p = dict(self.PARTNER, seen_as=dict(seen, dns="10.208.0.1"), domain=name)
            self.assertTrue(self.refused("nodomain%d" % i, self.gate(federation={"there": p}))[0], p)
        p = dict(self.PARTNER, seen_as=dict(seen, dns="10.208.0.1")); p.pop("dns", None)
        out = self.files("seen-dns", self.gate(federation={"there": p}))[1]
        self.assertEqual(json.loads(read(out, "km-vpn-server/fed-dns/fed-dns.json"))[0]["upstream"], "10.208.0.1")
        env = yaml.safe_load(read(out, "docker-compose.yml"))["services"]["km-pihole"]["environment"]
        lines = next(v.split("=", 1)[1].split(";") for v in env if v.startswith("FTLCONF_misc_dnsmasq_lines="))
        self.assertIn("server=/x.home/127.0.0.1#5353", lines)
        self.assertIn("server=/*.x.home/127.0.0.1#5353", lines)
        self.assertEqual(read(out, "kiwi/federation-ask").split(), ["there", "x.home", "10-8-0-0-16"])

    def test_a_translated_name_server_keeps_its_place_in_the_range(self):
        for i, (dns, given, want) in enumerate((("10.8.0.1", None, "10.208.0.1"), ("10.8.5.7", None, "10.208.5.7"),
                                               ("10.8.5.7", "10.208.2.3", "10.208.2.3"), ("192.0.2.4", None, "192.0.2.4"))):
            seen = {"mesh": "10.208.0.3/16", "link": "10.8.255.254", "domain": "x.home"}
            if given:
                seen["dns"] = given
            p = dict(self.PARTNER, mesh="10.8.0.2/16", seen_as=seen, dns=dns)
            _, out = self.files("alias%d" % i, self.gate(federation={"there": p}))
            link, = json.loads(read(out, "km-vpn-server/fed-dns/fed-dns.json"))
            self.assertEqual(link["upstream"], want)

    def test_isolated_is_a_group_name_until_isolated_subnet_is_set(self):
        groups = {"isolated": {"subnet": "10.8.6.0/24", "reach": [], "peers": False}}
        rules = self.files("isolated-alone", self.gate(groups=groups))[0]["groups.rules"]
        self.assertFalse(self.forwarded(rules, "10.8.6.7", "10.8.0.25"))
        refused, said = self.refused("isolated-twice", self.gate(groups=groups, isolated_subnet="10.8.7.0/24"))
        self.assertTrue(refused)
        self.assertIn("isolated_subnet", said)

    def test_only_one_linked_network_can_be_the_exit(self):
        def links(a, b):
            return self.gate(federation={"one": dict(self.PARTNER, exit=a), "two": dict(self.PARTNER, mesh="10.11.0.0/16", public_key="two", exit=b)})
        for a, b in ((True, True), (["guests"], True), (True, ["family"]), (["guests"], ["family"])):
            refused, said = self.refused("exits", links(a, b))
            self.assertTrue(refused, (a, b))
            self.assertIn("exit", said)
        for i, off in enumerate((False, None, [])):
            for j, pair in enumerate(((off, True), (["guests"], off), (off, off))):
                start = self.files("exit%d%d" % (i, j), links(*pair))[0]["start.sh"]
                self.assertEqual(start.count(",0.0.0.0/0"), int(any(pair)))

    def test_a_list_written_false_is_not_an_empty_list(self):
        for key in ("reach", "share", "from"):
            for i, value in enumerate((False, 0, {}, "no")):
                vs = {"groups": {"kids": {"subnet": "10.8.6.0/24", "reach": value}}} if key == "reach" else {"federation": {"there": dict(self.PARTNER, **{key: value})}}
                self.assertTrue(self.refused("false%s%d" % (key, i), self.gate(**vs))[0], (key, value))
        for i, value in enumerate(([], None, "")):
            groups = {"kids": {"subnet": "10.8.6.0/24", "reach": value, "peers": False, "internet": False}}
            links = {"there": dict(self.PARTNER, share=value, **{"from": value})}
            files, _ = self.files("empty%d" % i, self.gate(groups=groups, federation=links))
            self.assertFalse(self.forwarded(files["groups.rules"], "10.8.6.7", "10.8.0.25"))
            if not i:
                empty = files
            self.assertEqual(files, empty)

    def test_a_translation_keeps_the_size_of_the_range(self):
        for i, net in enumerate(("10.208.0.1/15", "10.208.0.1/17", "10.208.0.1/16")):
            p = dict(self.PARTNER, seen_as={"mesh": net, "link": "10.8.255.254", "domain": "x.home", "dns": "10.208.0.1"})
            self.assertEqual(self.refused("size%d" % i, self.gate(federation={"there": p}))[0], i < 2)

    def test_a_link_needs_its_own_key_and_a_way_to_reach_it(self):
        first = dict(self.PARTNER, mesh="10.20.5.0/24")
        seen = lambda net: {"mesh": net, "link": "10.8.255.254", "domain": "x.home", "dns": "10.208.0.1"}      # noqa: E731
        other = dict(self.PARTNER, public_key="other")
        for i, second in enumerate((self.PARTNER, dict(other, mesh="10.8.0.1/16"), dict(other, seen_as=seen("10.8.0.1/16")),
                                    dict(other, seen_as=seen("10.20.0.1/16")))):
            for j, pair in enumerate(((first, second), (second, first))):
                self.assertTrue(self.refused("clash%d%d" % (i, j), self.gate(federation=dict(zip(("one", "two"), pair))))[0], pair)
        first["seen_as"] = seen("10.208.5.0/24")
        self.assertTrue(self.refused("seen-inside", self.gate(federation={"one": first, "two": dict(other, seen_as=seen("10.208.0.0/16"))}))[0])
        # A partner can keep its own addresses under a different domain.
        self.files("same-addresses", self.gate(federation={"one": dict(other, seen_as=dict(seen(other["mesh"]), dns=other["dns"]))}))

    def test_a_translated_links_dns_file_needs_a_domain_and_an_address(self):
        for key in ("domain", "dns"):
            p = dict(self.PARTNER, seen_as={"domain": "there.home"})
            del p[key]
            with self.subTest(key=key):
                refused, said = self.refused("missing-" + key, self.gate(federation={"there": p}))
                self.assertTrue(refused)
                self.assertIn(key, said)
        self.files("by-name", self.gate(federation={"there": dict(self.PARTNER, seen_as={"domain": "there.home"})}))

    def test_a_partners_rules_and_dns_use_its_network_address(self):
        def told(name, mesh, alias):
            p = dict(self.PARTNER, mesh=mesh, share=["sh3"], seen_as={"mesh": alias, "link": "10.8.255.254", "domain": "x.home", "dns": "10.208.0.1"})
            f, out = self.files(name, self.gate(federation={"there": p}))
            env = yaml.safe_load(read(out, "docker-compose.yml"))["services"]["km-pihole"]["environment"]
            commands = [line.lstrip() for line in f["start.sh"].splitlines() if line.lstrip().startswith(("iptables ", "wg set "))]
            wg = [line for line in commands if line.startswith("wg set ")]
            self.assertEqual(len(wg), 2)
            self.assertIn("wg set wg-fed private-key ", wg[0])
            self.assertIn("wg set wg-fed peer " + p["public_key"], wg[1])
            self.assertIn(" allowed-ips 10.10.0.0/16 ", wg[1])
            return env, commands, f["groups.rules"]
        self.assertEqual(told("network", "10.10.0.0/16", "10.208.0.0/16"), told("host", "10.10.0.7/16", "10.208.0.7/16"))

    def test_nested_links_have_only_their_own_shares(self):
        wide = dict(self.PARTNER, share=["sh3"])
        narrow = dict(self.PARTNER, public_key="other", mesh="10.10.5.0/24", share=["m1:22"], **{"from": ["10.10.5.7"]})
        for i, pair in enumerate(((wide, narrow), (narrow, wide))):
            for j, sources in enumerate(([], ["10.10.0.0/17", "10.10.200.7", "10.10.5.7"])):
                wide["from"] = sources
                start = self.files("shares%d%d" % (i, j), self.gate(federation=dict(zip(("one", "two"), pair))))[0]["start.sh"]
                rules = self.link_rules(start)
                for src, sh3, ssh in (("10.10.0.7", True, False), ("10.10.5.7", False, True), ("10.10.5.8", False, False),
                                      ("10.10.200.7", True, False), ("10.10.200.8", not sources, False)):
                    self.assertEqual(self.forwarded(rules, src, "10.8.0.25"), sh3, (src, i, j))
                    self.assertEqual(self.forwarded(rules, src, "10.8.0.6", port=22), ssh, (src, i, j))
        # A missing name is still reported even if every source belongs to the narrower partner.
        wide.update({"from": ["10.10.5.7"], "share": ["nowhere"]})
        start = self.files("shares-missing", self.gate(federation={"wide": wide, "narrow": narrow}))[0]["start.sh"]
        self.assertIn("# share nowhere: no such name in this fleet, left out", start.splitlines())

    def test_a_group_naming_one_link_reaches_only_that_link(self):
        wide, narrow = self.PARTNER, dict(self.PARTNER, public_key="other", mesh="10.10.5.0/24")
        groups = {"kids": {"subnet": "10.8.6.0/24", "reach": ["wide"]}, "friends": {"subnet": "10.8.7.0/24", "reach": ["narrow"]}}
        for i, links in enumerate(({"wide": wide, "narrow": narrow}, {"narrow": narrow, "wide": wide})):
            rules = self.files("group-links%d" % i, self.gate(groups=groups, federation=links))[0]["groups.rules"]
            for src, may in (("10.8.6.7", "10.10.0.7"), ("10.8.7.7", "10.10.5.7")):
                for dst in ("10.10.0.7", "10.10.5.7"):
                    self.assertEqual(self.forwarded(rules, src, dst), dst == may, (src, dst, i))

    def test_a_named_link_is_neither_a_peer_nor_the_internet(self):
        groups = {"kids": {"subnet": "10.8.6.0/24", "reach": ["there"], "peers": False, "internet": False},
                  "friends": {"subnet": "10.8.7.0/24", "reach": ["all", "there"], "peers": False, "internet": False}}
        for i, (net, dst) in enumerate((("10.10.0.0/16", "10.10.0.9"), ("10.8.40.0/24", "10.8.40.9"))):
            with self.subTest(net=net):
                p = dict(self.PARTNER, mesh=net, dns=dst)
                narrow = dict(self.PARTNER, mesh=dst + "/32", public_key="other")
                for j, links in enumerate(({"there": p}, {"there": p, "other": narrow})):
                    rules = self.files("named%d%d" % (i, j), self.gate(groups=groups, federation=links))[0]["groups.rules"]
                    for src in ("10.8.6.7", "10.8.7.7"):       # (friends have everything, so every link)
                        self.assertEqual(self.forwarded(rules, src, dst), not j or src == "10.8.7.7")
                        if net == "10.8.40.0/24":
                            self.assertFalse(self.forwarded(rules, src, dst, via="wg0"))
                        self.assertFalse(self.forwarded(rules, src, "10.8.33.7"))
                        self.assertFalse(self.forwarded(rules, src, "192.0.2.7"))

    @staticmethod
    def link_rules(start):
        return "\n".join(x.replace("iptables -A KIWI_FED ", "-A KIWI_GROUPS_FWD ") for x in start.splitlines() if x.startswith("iptables -A KIWI_FED "))

    def test_a_shared_address_without_a_port_warns_and_opens_only_443(self):
        for i, dest in enumerate(("10.8.0.25", "10.8.0.16/28")):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                files, _ = self.files("https%d" % i, self.gate(federation={"there": dict(self.PARTNER, share=[dest])}))
            rules = self.link_rules(files["start.sh"])
            for port in (22, 80, 443, 8443):
                self.assertEqual(self.forwarded(rules, "10.10.0.9", "10.8.0.25", port=port), port == 443)
            self.assertFalse(self.forwarded(rules, "10.10.0.9", "10.8.0.6"))
            self.assertRegex(err.getvalue(), r"warning: .*there.*share.*" + re.escape(dest) + r".*443 only")

    def test_only_the_named_ports_of_a_shared_address_or_range(self):
        link = dict(self.PARTNER, share=["10.8.0.25:22", "10.8.0.16/28:8443", "10.8.0.16/28:65535"], **{"from": ["10.10.0.9"]})
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            files, _ = self.files("ports", self.gate(federation={"there": link}))
        self.assertNotIn("warning:", err.getvalue())
        rules = self.link_rules(files["start.sh"])
        for src in ("10.10.0.9", "10.10.0.8"):
            for dst, ports in (("10.8.0.25", (22, 8443, 65535)), ("10.8.0.17", (8443, 65535)), ("10.8.0.32", ())):
                for port in (22, 80, 443, 8443, 65535):
                    self.assertEqual(self.forwarded(rules, src, dst, port=port), src == "10.10.0.9" and port in ports, (src, dst, port))
        for i, bad in enumerate(("10.8.0.25:0", "10.8.0.25:022", "10.8.0.0/24:65536", "10.8.0.0/08:22", "10.8.0.1/24:22", "10.8.0.999:22")):
            self.assertTrue(self.refused("bad-share%d" % i, self.gate(federation={"there": dict(link, share=[bad])}))[0], bad)

    def test_reach_keeps_whole_addresses_and_ranges(self):
        groups = {"kids": {"subnet": "10.8.6.0/24", "reach": ["10.8.0.6", "10.8.0.16/28"], "peers": False}}
        rules = self.files("whole", self.gate(groups=groups))[0]["groups.rules"]
        for port in (22, 80, 443, 8443):
            for dst in ("10.8.0.6", "10.8.0.25", "10.8.0.9"):
                self.assertEqual(self.forwarded(rules, "10.8.6.7", dst, port=port, via="wg0"), dst != "10.8.0.9")

    def test_pages_and_machines_at_one_address_can_come_in_either_order(self):
        records = [["10.8.0.25", "paste.home", "page"], ["10.8.0.25", "box.home", "machine"]]
        refused, said = self.refused("kind", self.gate(records=[["10.8.0.25", "paste.home", "typo"]]))
        self.assertTrue(refused)
        self.assertIn("dns_records", said)
        for i, order in enumerate((records, records[::-1], [records[0][:2], records[1]])):
            for name in ("paste", "box"):
                groups = {"kids": {"subnet": "10.8.6.0/24", "reach": [name], "peers": False}}
                files, out = self.files(name + str(i), self.gate(records=order, groups=groups, federation={"there": dict(self.PARTNER, share=[name])}))
                names = [line.split() for line in read(out, "km-pihole/names/kiwi.hosts").splitlines()]
                for ip, full, _ in records:
                    self.assertIn([ip, full], names)
                for port in (22, 80, 443):
                    self.assertEqual(self.forwarded(files["groups.rules"], "10.8.6.7", "10.8.0.25", port=port), name == "box" or port in (80, 443))
                    self.assertEqual(self.forwarded(self.link_rules(files["start.sh"]), "10.10.0.7", "10.8.0.25", port=port), name == "box" or port == 443)

    def test_a_dns_record_is_an_address_and_a_name(self):
        for record in ("ab", {"ip": 1, "name": 2}, 7, None, ["x"], ["10.8.0.2", "box", "machine", "page"]):
            with self.subTest(machine=record), self.assertRaisesRegex(KiwiError, "dns_records"):
                machine.Machine(dict(SH3, dns_records=[record]), self.tmp)
            with self.subTest(stack=record), self.assertRaisesRegex(KiwiError, "dns_records"):
                modules.StackSpec("node", "box", [], dns_records=[record])

    def test_a_page_on_a_machine_without_a_domain(self):
        data = self.gate(records=[["10.8.0.25", "box", "machine"]],
                         groups={"kids": {"subnet": "10.8.6.0/24", "reach": ["control.box"], "peers": False}},
                         federation={"there": dict(self.PARTNER, share=["control.box", "absent.box:22"])})
        data["domain"] = ""
        files, _ = self.files("no-domain", data)
        for port in (22, 80, 443):
            self.assertEqual(self.forwarded(files["groups.rules"], "10.8.6.7", "10.8.0.25", port=port), port in (80, 443))
            self.assertEqual(self.forwarded(self.link_rules(files["start.sh"]), "10.10.0.7", "10.8.0.25", port=port), port == 443)

    def test_a_bracketed_endpoint_names_the_partner_that_needs_an_ipv6_address(self):
        # A service name after a valid IPv6 address is still WireGuard's to read.
        data = self.gate(federation={"plum": dict(self.PARTNER, endpoint="[2001:db8::1]:domain")})
        self.assertIn("endpoint '[2001:db8::1]:domain' allowed-ips", self.files("six-service", data)[0]["start.sh"])
        for i, ep in enumerate(("[away.example.org]:4500", "[host]", "[192.0.2.3]:123", "[2001::db8::1]", "[::1", "x[::1]:4500")):
            data = self.gate(federation={"first": self.PARTNER, "plum": dict(self.PARTNER, public_key="K", mesh="10.11.0.0/16", endpoint=ep)})
            with self.subTest(endpoint=ep):
                refused, why = self.refused("brackets%d" % i, data)
                self.assertTrue(refused)
                self.assertIn("plum", why)
                self.assertIn("IPv6", why)

    def test_reach_and_share_prefer_the_machine(self):
        # A page on the master has the machine's exact name. It must not give the group a port on the master too.
        records = [["10.8.0.25", "box.home", "machine"], ["10.8.0.1", "box.home", "page"], ["10.8.0.1", "gate.home", "machine"]]
        pairs = [records[i][:2] for i in (0, 2, 1)]
        for i, order in enumerate((pairs, records, records[::-1])):
            for j, target in enumerate(("box", "box:22", "box.home:22")):
                groups = {"kids": {"subnet": "10.8.6.0/24", "reach": [target], "peers": False}}
                files, _ = self.files("names%d%d" % (i, j), self.gate(records=order, groups=groups, federation={"there": dict(self.PARTNER, share=[target])}))
                for rules, src in ((files["groups.rules"], "10.8.6.7"), (self.link_rules(files["start.sh"]), "10.10.0.7")):
                    for port in (22, 443):
                        self.assertEqual(self.forwarded(rules, src, "10.8.0.25", port=port), target == "box" or port == 22)
                self.assertFalse(self.forwarded(self.link_rules(files["start.sh"]), "10.10.0.7", "10.8.0.1", port=22))
                local = "\n".join(x.replace("KIWI_GROUPS_IN", "KIWI_GROUPS_FWD") for x in files["groups.rules"].splitlines()
                                  if x.startswith("-A KIWI_GROUPS_IN ") and "-p udp" not in x)
                self.assertFalse(self.forwarded(local, "10.8.6.7", "10.8.0.1", port=22))

    def test_a_page_keeps_its_port_when_tor_asks_for_it(self):
        groups = {"kids": {"subnet": "10.8.6.0/24", "reach": []}, "staff": {"subnet": "10.8.7.0/24", "admin": True, "internet": False},
                  "dns": {"subnet": "10.8.8.0/24", "reach": ["gate:8181"], "internet": False}}

        def tor(name, bind, mode="vpn-server", home=False, chosen=False):
            data = self.gate(groups=groups, phones_subnet="10.9.0.0/16")
            if home:
                data["master"].update(at_home=True, modules=["vpn-server", "dns", "tor", "reverse-proxy"])
            data["master"]["dns"]["web_port"] = 8181
            data["master"]["tor"] = {"network_mode": mode, "socks_bind": bind, "without_vpn": chosen}
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                files, out = self.files(name, data)
            services = yaml.safe_load(read(out, "docker-compose.yml"))["services"]
            self.assertEqual(services["km-pihole"]["network_mode"], "service:km-vpn-server")
            self.assertEqual(services["km-tor"].get("network_mode"), "none" if home and not chosen else "service:km-vpn-server" if mode else None)
            listener = [line for line in read(out, "km-tor/etc/torrc").splitlines() if line.startswith("SOCKSPort ")]
            off = "tor.socks_bind" in err.getvalue()
            self.assertEqual(listener, ["SOCKSPort " + ("0" if off else bind)])
            if off:
                self.assertNotIn("/dev/tcp/", str(services["km-tor"]["healthcheck"]["test"]))
            return files["groups.rules"], err.getvalue()
        pages, _ = tor("pages", "0")
        for port in (80, 443, 8181):
            rules, warning = tor("tor%d" % port, "10.8.0.1:0%d IsolateDestAddr" % port)
            self.assertEqual(rules, pages)
            self.assertRegex(warning, r"warning: .*Tor.*%d.*off until .*tor\.socks_bind" % port)
        for i, address in enumerate(("0.0.0.0", "*", "[::]", "10.9.0.1")):
            rules, warning = tor("any%d" % i, address + ":8181")
            self.assertEqual(rules, pages)
            self.assertIn("tor.socks_bind", warning)
        for i, (bind, mode) in enumerate((("10.8.0.1:9150", "vpn-server"), ("10.8.0.2:8181", "vpn-server"), ("10.8.0.1:8181", ""))):
            self.assertNotIn("socks_bind", tor("apart%d" % i, bind, mode)[1])
        rules, warning = tor("home", "10.8.0.1:8181", home=True)
        self.assertNotIn("tor.socks_bind", warning)
        self.assertEqual(rules, tor("home-off", "0", home=True)[0])
        self.assertIn("tor.socks_bind", tor("chosen", "10.8.0.1:8181", home=True, chosen=True)[1])
        self.assertNotIn("tor.socks_bind", tor("plain", "10.8.0.1:51821")[1])

    def test_only_a_socks_listener_on_the_vpn_has_group_rules(self):
        groups = {"kids": {"subnet": "10.8.6.0/24", "reach": []}, "offline": {"subnet": "10.8.7.0/24", "internet": False}}
        for i, (bind, on) in enumerate((("127.0.0.1:5222", False), ("10.8.0.2:5222", False), ("10.9.0.1:5222", True),
                                       ("*:5222", True), ("", True))):
            data = self.gate(groups=groups, phones_subnet="10.9.0.0/16")
            data["master"]["tor"] = {"socks_bind": bind}
            with self.subTest(bind=bind):
                f, _ = self.files("listen%d" % i, data)
                local = "\n".join(x.replace("KIWI_GROUPS_IN", "KIWI_GROUPS_FWD") for x in f["groups.rules"].splitlines()
                                  if x.startswith("-A KIWI_GROUPS_IN ") and "-p udp" not in x)
                for src, allowed in (("10.8.6.7", on), ("10.8.7.7", not on)):
                    self.assertEqual(self.forwarded(local, src, "10.9.0.1", port=5222 if bind else 9050), allowed)

    def test_a_page_kept_ready_does_not_take_tors_port(self):
        for ready in ([], ["dns"]):
            config = {"vpn-server": {"groups": {"kids": {"subnet": "10.8.6.0/24", "reach": []}}},
                      "dns": {"network_mode": "vpn-server", "web_port": 8181}, "tor": {"network_mode": "vpn-server", "socks_bind": "10.8.0.1:8181"}}
            spec = modules.StackSpec("master", "gate.home", ["vpn-server", "tor"], vpn_ip="10.8.0.1", module_config=config, ready=ready)
            bundle = modules.Renderer().render(spec)
            self.assertIn("SOCKSPort 10.8.0.1:8181", bundle.files["km-tor/etc/torrc"][0].splitlines())
            self.assertIn("-A KIWI_GROUPS_IN -s 10.8.6.0/24 -p tcp --dport 8181 -j ACCEPT", bundle.files["km-vpn-server/groups.rules"][0].splitlines())

    def test_a_page_in_the_clients_network_uses_the_nodes_own_address(self):
        data = json.loads(json.dumps(MACHINES["m1"]))
        data["node"]["modules"] = ["vpn-client", "tor", "dns"]
        data["node"]["dns"].update(network_mode="vpn-client", web_port=8181)
        for i, bind in enumerate(("10.8.0.6:8181", "10.8.0.1:8181")):
            data["node"]["tor"] = {"socks_bind": bind}
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                out = self.render("client-page%d" % i, data)
            services = yaml.safe_load(read(out, "docker-compose.yml"))["services"]
            for name in ("kn-pihole", "kn-tor"):
                self.assertEqual(services[name]["network_mode"], "service:kn-vpn-client")
            self.assertEqual("tor.socks_bind" in err.getvalue(), i == 0)
            self.assertIn("SOCKSPort " + (bind if i else "0"), read(out, "kn-tor/etc/torrc").splitlines())

    def test_an_unused_proxy_does_not_move_pihole_onto_tors_port(self):
        config = {"vpn-server": {}, "reverse-proxy": {"network_mode": "vpn-server"},
                  "dns": {"network_mode": "vpn-server"}, "tor": {"network_mode": "vpn-server", "socks_bind": "10.8.0.1:8081"}}
        spec = modules.StackSpec("master", "gate.home", ["vpn-server", "tor", "dns"], vpn_ip="10.8.0.1", module_config=config)
        bundle = modules.Renderer().render(spec)
        self.assertIn("SOCKSPort 10.8.0.1:8081", bundle.files["km-tor/etc/torrc"][0].splitlines())
        services = bundle.compose["services"]
        self.assertIn("127.0.0.1:8080:80/tcp", services["km-vpn-server"]["ports"])
        self.assertNotIn("FTLCONF_webserver_port=8081", services["km-pihole"]["environment"])

    def _links(self, name, links, stubs, log="./log"):
        data = self.gate(federation=links)
        data["master"]["modules"] = ["vpn-server"]
        start = self.files(name, data)[0]["raw start.sh"]
        start = start.replace("/etc/wireguard/", "./").replace("/run/", "./").replace("/proc/1/fd/1", log)
        with open(os.path.join(self.tmp, "groups.rules"), "w") as f:
            f.write("# groups:\n*filter\nCOMMIT\n")
        # No network tools on PATH, even on a machine that has them.
        for tool in ("cat", "grep", "sha256sum", "awk", "flock", "date", "sort", "cp", "mv", "chmod", "env", "iptables-restore"):
            path = os.path.join(self.tmp, tool)
            if not os.path.exists(path):
                os.symlink(shutil.which("true" if tool == "iptables-restore" else tool), path)
        return """
ip() { echo "ip $*" >> calls; [ "$1 $2" != "rule del" ]; }
iptables() { echo "$*" >> calls; }
""" + stubs + start

    def test_a_named_partner_is_tried_until_it_answers(self):
        # The first two lookups fail. WireGuard takes the third answer but the handshake comes only after the fourth.
        links = {"there": dict(self.PARTNER, endpoint="away.example.org:4500", share=["sh3:22"]),
                 "here": dict(self.PARTNER, public_key="other", mesh="10.11.0.0/16", endpoint="198.51.100.8")}
        stubs = """
sleep() { [ "$1" = 60 ] && [ "$(grep -c '^sleep ' calls)" -lt 5 ] || return 1; echo "sleep $1" >> calls; }
timeout() { limit=$1; shift; "$@"; }
getent() {
    echo "try $limit" >> calls
    n=$(grep -c '^try ' calls)
    if [ "$n" = 2 ]; then echo "192.0.2.1 STREAM"; return 124; fi
    if [ "$n" = 3 ]; then echo "192.0.2.9 STREAM"; elif [ "$n" = 4 ]; then echo "2001:db8::2 STREAM"; else return 1; fi
}
wg() {
    case "$*" in
        "show wg-fed latest-handshakes")
            t=0; if [ "$(grep -c '^try ' calls)" -ge 4 ]; then t=$(date +%s); elif [ "$(grep -c '^try ' calls)" = 3 ]; then t=1; fi
            echo "other $(date +%s)"; echo "$KEY $t" ;;
        *" endpoint away.example.org:4500"*) echo "try $limit" >> calls; [ "$(grep -c '^try ' calls)" -ge 3 ] ;;
        *" endpoint "*) echo "$WG_ENDPOINT_RESOLUTION_RETRIES $*" >> calls ;;
    esac
}
"""
        start = self._links("retry", links, stubs)
        p = subprocess.run(["/bin/sh", "-c", start + "\nwait"], cwd=self.tmp, env={"PATH": self.tmp, "KEY": self.PARTNER["public_key"]},
                           capture_output=True, text=True, timeout=5)
        self.assertEqual(p.returncode, 0, p.stderr)
        calls = read(self.tmp, "calls").splitlines()
        self.assertEqual([x for x in calls if x.startswith(("try ", "sleep "))][:8], ["try 5", "sleep 60"] * 4)
        self.assertEqual(calls.count("try 5"), 4)
        self.assertIn("ip link add wg-fed type wireguard", calls[:calls.index("try 5")])      # no lookup before the links are there
        self.assertEqual(sum("endpoint 198.51.100.8:51822" in x for x in calls), 1)
        self.assertEqual([x for x in calls if x.startswith("0 set")],
                         ["0 set wg-fed peer %s endpoint %s:4500" % (self.PARTNER["public_key"], a) for a in ("192.0.2.9", "[2001:db8::2]")])
        log = p.stdout + p.stderr + read(self.tmp, "log")
        self.assertEqual(log.count("away.example.org"), 2, log)
        self.assertIn("away.example.org does not answer", log)
        self.assertIn("away.example.org answers", log)

    def test_a_partner_can_be_found_with_nslookup_alone(self):
        stubs = """
sleep() { return 1; }
nslookup() { printf 'Server: 10.1.1.1\nAddress: 10.1.1.1#53\nName: %s\nAddress 1: 192.0.2.8 away.example.org\n' "$1"; }
wg() { echo "$*" >> calls; }
"""
        start = self._links("busy", {"there": dict(self.PARTNER, endpoint="away.example.org")}, stubs)
        subprocess.run(["/bin/sh", "-c", start + "\nwait"], cwd=self.tmp, env={"PATH": self.tmp}, capture_output=True, timeout=5, check=True)
        self.assertIn("endpoint 192.0.2.8:51822", read(self.tmp, "calls"))
        self.assertNotIn("does not answer", read(self.tmp, "log"))

    def test_a_slow_lookup_holds_neither_another_link_nor_the_output_open(self):
        # No timeout program and no writable log. Hold the name across a second start, once with no links at all.
        slow = dict(self.PARTNER, endpoint="old.example.org")
        fast = dict(self.PARTNER, endpoint="new.example.org", mesh="10.10.5.0/24", public_key="other")
        stubs = """
sleep() { return 1; }
hold() { echo blocked >> calls; read -r _ < release; }
getent() {
    if [ "$2" = old.example.org ]; then hold; echo 192.0.2.7; else echo 192.0.2.8; fi
}
wg() {
    case "$*" in
        "show wg-fed latest-handshakes") echo "$KEY 0"; echo "other 0"; return ;;
        *" endpoint old.example.org:"*) hold ;;
    esac
    echo "$*" >> calls
}
"""
        old = self._links("old", {"wide": slow, "narrow": fast}, stubs, "./missing/log")
        for i, links in enumerate(({"wide": self.PARTNER}, {}, {"narrow": fast})):
            new = self._links("new%d" % i, links, stubs, "./missing/log")
            d = tempfile.mkdtemp(dir=self.tmp)
            shutil.copy(os.path.join(self.tmp, "groups.rules"), d)
            shutil.copy(os.path.join(self.tmp, "old.bundle", "km-vpn-server", "shares.rules"), d)
            os.mkfifo(os.path.join(d, "release"))
            env = {"PATH": self.tmp, "KEY": slow["public_key"]}
            with self.subTest(links=list(links)), open(os.path.join(d, "release"), "r+b", buffering=0) as release:
                # Close the parent's pipes after start.sh, but keep it to wait for the worker after the second start.
                p = subprocess.Popen(["/bin/sh", "-c", old + "\nexec >/dev/null 2>&1\nwait"], cwd=d, env=env, start_new_session=True,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                try:
                    for pipe in (p.stdout, p.stderr):
                        self.assertTrue(select.select([pipe], [], [], 2)[0])
                        self.assertEqual(pipe.read(1), b"")
                    for _ in range(100):
                        calls = read(d, "calls")
                        if "blocked" in calls and "endpoint 192.0.2.8:" in calls:
                            break
                        time.sleep(.01)
                    self.assertIn("blocked", calls)
                    self.assertIn("endpoint 192.0.2.8:51822", calls)
                    for key in (slow["public_key"], "other"):
                        self.assertIn("peer %s allowed-ips" % key, calls.split("blocked")[0])
                    subprocess.run(["/bin/sh", "-c", new], cwd=d, env=env, capture_output=True, timeout=3, check=True)
                    release.write(b"go\n")
                    p.wait(timeout=2)
                    self.assertNotIn("endpoint 192.0.2.7:", read(d, "calls"))
                    if "wide" in links:
                        self.assertIn("endpoint 198.51.100.9:51822", read(d, "calls"))
                finally:
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(p.pid, signal.SIGKILL)
                    p.communicate(timeout=2)

    def test_a_waiting_link_stops_before_the_new_peer_is_set(self):
        # Wake the old retry exactly when the next start builds wg-fed. Its old name now has an answer.
        stubs = """
sleep() {
    [ "$1" = 60 ] || return 1
    echo asleep >> calls
    read -r _ < wake
}
ip() {
    if [ "$*" = "link add wg-fed type wireguard" ] && [ -f second ]; then echo go > wake; fi
    [ "$1 $2" != "rule del" ]
}
timeout() { shift; "$@"; }
getent() { echo lookup >> calls; [ -f second ] && echo 192.0.2.77; }
wg() {
    case "$*" in
        "show wg-fed latest-handshakes") echo "$KEY 0" ;;
        *" endpoint old.example.org:"*) echo lookup >> calls; [ -f second ] ;;
        *" endpoint "*) echo "$*" >> calls ;;
    esac
}
"""
        old = self._links("waiting", {"one": dict(self.PARTNER, endpoint="old.example.org")}, stubs)
        new = self._links("literal", {"one": self.PARTNER}, stubs)
        os.mkfifo(os.path.join(self.tmp, "wake"))
        env = {"PATH": self.tmp, "KEY": self.PARTNER["public_key"]}
        with subprocess.Popen(["/bin/sh", "-c", old + "\nwait"], cwd=self.tmp, env=env, start_new_session=True) as p:
            try:
                for _ in range(150):
                    if os.path.exists(os.path.join(self.tmp, "calls")) and "asleep" in read(self.tmp, "calls"):
                        break
                    time.sleep(.01)
                self.assertIn("asleep", read(self.tmp, "calls"))
                with open(os.path.join(self.tmp, "second"), "w"):
                    pass
                subprocess.run(["/bin/sh", "-c", new], cwd=self.tmp, env=env, timeout=3, check=True)
                p.wait(timeout=2)
                self.assertEqual(read(self.tmp, "calls").splitlines().count("lookup"), 1)
            finally:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(p.pid, signal.SIGKILL)

    def test_a_dotted_share_keeps_its_port(self):
        for i, (name, port) in enumerate((("sh3.home:8443", 8443), ("cloud.sh3:22", 22), ("cloud.sh3.home:8443", 8443), ("cloud.sh3", 443))):
            start = self.files("dotted%d" % i, self.gate(federation={"there": dict(self.PARTNER, share=[name])}))[0]["start.sh"]
            rules = self.link_rules(start)
            for ask in (22, 443, 8443):
                self.assertEqual(self.forwarded(rules, "10.10.0.7", "10.8.0.25", port=ask), ask == port, (name, ask))

    def test_a_translated_link_is_not_a_local_peer(self):
        same = dict(self.PARTNER, mesh="10.8.0.0/16", dns="10.8.0.1",
                    seen_as={"mesh": "10.208.0.0/16", "domain": "there.home", "dns": "10.208.0.1", "link": "10.8.255.254"})
        groups = {"kids": {"subnet": "10.8.6.0/24", "reach": ["there"], "peers": False}, "friends": {"subnet": "10.8.7.0/24", "reach": ["there"]}}
        rules = self.files("translated-peers", self.gate(groups=groups, federation={"there": same}))[0]["groups.rules"]
        for src in ("10.8.6.7", "10.8.7.7"):
            self.assertTrue(self.forwarded(rules, src, "10.8.0.25", 301))
            self.assertFalse(self.forwarded(rules, src, "10.8.0.25"))

    def test_links_groups_and_the_tang_gate_in_a_network_namespace(self):
        """Send new connections through the rendered chains. Local routes let us ask from each address without WireGuard."""
        env = dict(os.environ, PATH=os.environ["PATH"] + ":/usr/sbin")
        if not shutil.which("unshare") or subprocess.run(["unshare", "-rn", "sh", "-c", "ip link set lo up && iptables -S >/dev/null"],
                                                        env=env, capture_output=True).returncode:
            self.skipTest("no network namespace with iptables here")
        links = {"wide": dict(self.PARTNER, share=["sh3"]), "narrow": dict(self.PARTNER, mesh="10.10.5.0/24", public_key="other",
                                                                        share=["m1:22"], **{"from": ["10.10.5.7"]})}
        groups = {"kids": {"subnet": "10.8.6.0/24", "reach": ["wide"]}, "friends": {"subnet": "10.8.7.0/24", "reach": ["narrow"]}}
        f, out = self.files("netns-links", self.gate(groups=groups, federation=links, local_rings={"home": "7501"}))
        fed = "\n".join(x for x in f["start.sh"].splitlines() if x.startswith("iptables -A KIWI_FED "))
        script = """
ip link set lo up
ip route add local 10.0.0.0/8 dev lo
ip route add local 192.0.2.0/24 dev lo
iptables-restore < groups.rules
iptables -N KIWI_FED
%s
wg() { echo 'k 192.0.2.1:51820'; }
%s
relay_gate
iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED -j ACCEPT
iptables -A OUTPUT -s 10.10.0.0/16 -j KIWI_FED
iptables -A OUTPUT -s 10.8.0.0/16 -j KIWI_GROUPS_FWD
iptables -A OUTPUT -p tcp --dport 7501 -j KIWI_RELAY
iptables -A OUTPUT -p tcp --dport 7501 -j DROP
python3 - <<'PY'
import socket
for src, dst, port in (("10.10.0.7", "10.8.0.25", 443), ("10.10.5.7", "10.8.0.25", 443), ("10.10.5.7", "10.8.0.6", 22),
                       ("10.10.5.8", "10.8.0.6", 22), ("10.8.6.7", "10.10.5.7", 443), ("10.8.7.7", "10.10.5.7", 443),
                       ("192.0.2.1", "10.8.0.1", 7501), ("192.0.2.2", "10.8.0.1", 7501)):
    with socket.create_server((dst, port)):
        try:
            socket.create_connection((dst, port), 0.3, (src, 0)).close()
            print("open")
        except TimeoutError:
            print("closed")
PY
""" % (fed, tang_gate(f["start.sh"]))
        r = subprocess.run(["unshare", "-rn", "sh", "-ec", script], cwd=os.path.join(out, "km-vpn-server"), env=env, capture_output=True, text=True, timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.split(), ["open", "closed", "open", "closed", "closed", "open", "open", "closed"])

    def test_what_reaches_the_rules_is_checked_first(self):
        bad_groups = [{"subnet": ""}, {"subnet": "10.8.6.0/33"}, {"subnet": "10.8.6.0/24\n"}, {"subnet": "fd00::/64"},
                      {"reach": "nodes"}, {"admin": "false"}, {"peers": "no"}]
        bad_groups += [{"reach": [x]} for x in ("sh3:0", "sh3:65536", "sh3:bad", "999.0.0.1", "10.8.0.5:22", "1/2/3", "sh3\n",
                                                "::1", "-x", "sh3 -j ACCEPT")]
        for i, bad in enumerate(bad_groups):
            refused, said = self.refused("g%d" % i, self.gate(groups={"kids": dict({"subnet": "10.8.6.0/24"}, **bad)}))
            self.assertTrue(refused, bad)
            self.assertIn("Each VPN group needs", said, bad)
        for i, bad in enumerate([{"isolated_subnet": "10.8.9.0/24", "isolated_allow": ["10.0.0.0/40"]}, {"isolated_subnet": "bad"},
                                 {"relay_names": ["-bad"]}, {"groups": {"kids\r": {"subnet": "10.8.6.0/24"}}},
                                 {"groups": ["kids"]}]):
            self.assertTrue(self.refused("o%d" % i, self.gate(**bad))[0], bad)
        good = {"kids": {"subnet": "10.8.6.0/24", "reach": ["sh3:65535", "cloud.sh3", "m1", "10.8.0.0/24", "10.8.0.9", "nodes",
                                                             "apps", "nowhere", "vault.sh3.home"], "peers": False, "internet": True}}
        self.files("good", self.gate(groups=good, isolated_subnet="10.8.9.0/24", isolated_allow=["m1:22"]))
        self.files("none", self.gate(groups=None, federation=None))           # (not set: as the defaults)

    def test_a_linked_networks_fields_are_checked_first(self):
        bad_links = [{"share": ["sh3:65536"]}, {"share": ["sh3\n"]}, {"share": "sh3"}, {"from": ["10.37.999.1"]},
                     {"from": ["10.11.0.0/24"]}, {"as": "bad"}, {"as": "10.8.255.1/32"}, {"mesh": "fd00::/64"}, {"exit": "guests"},
                     {"internet": "false"}, {"seen_as": {"mesh": "10.204.0.0/33", "link": "10.8.255.254"}},
                     {"seen_as": {"mesh": "10.204.0.0/16"}}]
        for i, bad in enumerate(bad_links):
            refused, said = self.refused("l%d" % i, self.gate(federation={"there": dict(self.PARTNER, **bad)}))
            self.assertTrue(refused, bad)
            if bad != {"share": ["sh3\n"]}:             # (that one the dns app's lines refuse first)
                self.assertIn("Each linked network needs", said, bad)
        self.files("link-good", self.gate(federation={"there": dict(self.PARTNER, share=["sh3:65535", "cloud.sh3", "cloud.sh3:443", "cloud.sh3:22", "sh3.home:8443"],
                                                                     exit=["guests"], **{"from": ["10.10.3.0/24"]})}))
        # wg-fed gives a range to one peer: a second network at the same real range is refused, however it is written. One
        # inside another's is the longer prefix's (test_who_asks_over_the_link_is_the_network_whose_key_has_the_address)
        for mesh in ("10.10.0.0/16", "10.10.0.1/16"):
            two = {"one": dict(self.PARTNER), "two": dict(self.PARTNER, mesh=mesh, public_key="b" + self.PARTNER["public_key"][1:])}
            self.assertTrue(self.refused("two", self.gate(federation=two))[0], mesh)
        for i, mesh in enumerate(("10.11.0.0/16", "10.10.5.0/24")):
            two = {"one": dict(self.PARTNER), "two": dict(self.PARTNER, mesh=mesh, public_key="b" + self.PARTNER["public_key"][1:])}
            self.files("two-ok%d" % i, self.gate(federation=two))

    def test_two_linked_networks_are_not_seen_at_one_range(self):
        def two(second):
            seen = lambda net: {"mesh": net, "domain": "x.home", "dns": "10.208.0.1", "link": "10.8.255.254"}      # noqa: E731
            return self.gate(federation={"one": dict(self.PARTNER, seen_as=seen("10.208.0.0/16")),
                                         "two": dict(self.PARTNER, mesh="10.11.0.0/16", public_key="b" + self.PARTNER["public_key"][1:], seen_as=seen(second))})
        refused, said = self.refused("alias-twice", two("10.208.0.1/16"))
        self.assertTrue(refused)
        self.assertIn("nor seen_as at the same one", said)
        self.files("alias-two", two("10.209.0.0/16"))

    def test_a_translated_link_is_refused_before_every_local_grant(self):
        """Its real addresses are this network's own: a group's grant of a machine here held for the partner's machine there."""
        same = dict(self.PARTNER, mesh="10.8.0.0/16", domain="home", dns="10.8.0.1",
                    seen_as={"mesh": "10.208.0.0/16", "domain": "kiwi2.home", "dns": "10.208.0.1", "link": "10.8.255.254"})
        f, _ = self.files("translated", self.gate(records=RECORDS + [["10.8.0.30", "control.home"]], federation={"other": dict(self.PARTNER, public_key="other"), "kiwi2": same},
                                                  groups={"kids": {"subnet": "10.8.6.0/24", "reach": ["sh3"]},
                                                          "friends": {"subnet": "10.8.7.0/24", "reach": ["sh3", "kiwi2"]},
                                                          "devices": {"subnet": "10.8.3.0/24", "reach": ["all"]}}))
        rules = [x for x in f["groups.rules"].splitlines() if x.startswith("-A ")]
        self.assertIn("CONNMARK --set-mark 302", f["start.sh"])         # the second partner's mark, in start.sh
        first_accept = next(i for i, x in enumerate(rules) if x.endswith("-j ACCEPT") and "-o wg-fed" not in x)      # (of a machine here)
        drops = {x: i for i, x in enumerate(rules) if "-o wg-fed" in x and x.endswith("-j DROP")}
        self.assertEqual(sorted(drops), sorted([
            "-A KIWI_GROUPS_FWD -s 10.8.6.0/24 -o wg-fed -d 10.8.0.0/16 -j DROP",                             # not named: nothing of it
            "-A KIWI_GROUPS_FWD -s 10.8.7.0/24 -o wg-fed -d 10.8.0.0/16 -m connmark ! --mark 302 -j DROP",    # named: what was translated
            "-A KIWI_GROUPS_FWD -s 10.8.3.0/24 -o wg-fed -d 10.8.0.0/16 -m connmark ! --mark 302 -j DROP"]))
        self.assertTrue(all(i < first_accept for i in drops.values()))
        # its range wider or narrower than ours: the addresses both have
        for mesh, both in (("10.0.0.0/8", "10.8.0.0/16"), ("10.8.4.0/22", "10.8.4.0/22"), ("10.10.0.0/16", None)):
            seen = dict(same["seen_as"], mesh="11.0.0.0/" + mesh.split("/")[1])
            f, _ = self.files("translated-%s" % mesh[:4], self.gate(federation={"kiwi2": dict(same, mesh=mesh, seen_as=seen)}, groups={"kids": {"subnet": "10.8.6.0/24", "reach": ["sh3"]}}))
            self.assertEqual([x for x in f["groups.rules"].splitlines() if "-o wg-fed" in x],
                             ["-A KIWI_GROUPS_FWD -s 10.8.6.0/24 -o wg-fed -d %s -j DROP" % both] if both else [], mesh)
        self.assertIn("-A KIWI_GROUPS_FWD -s 10.8.6.0/24 -d 10.8.0.25 -j ACCEPT", rules)       # the machine here: still its own
        # a gateway node takes the rules of its PCs' groups from this file, without the link's (lines with -o)
        self.assertFalse([x for x in rules if "-o wg-fed" in x and "-o" not in x.split()])

    @staticmethod
    def forwarded(rules, src, dst, mark=0, port=443, via="wg-fed"):
        """Whether the groups' chain lets a new connection of src out over the link to dst, its connection marked by start.sh."""
        for line in rules.splitlines():
            if not line.startswith("-A KIWI_GROUPS_FWD ") or "ESTABLISHED" in line or "! --syn" in line or "-p icmp" in line:
                continue
            r = re.fullmatch(r"-A KIWI_GROUPS_FWD(?: -s (?P<s>\S+))?(?: -o (?P<o>\S+))?(?: (?P<no>! )?-d (?P<d>\S+))?"
                             r"(?: -m connmark (?P<nom>! )?--mark (?P<m>\d+))?(?: -p tcp --dport (?P<p>\d+))? -j (?P<j>ACCEPT|DROP|RETURN)", line)
            r = r.groupdict()
            within = lambda a, net: ipaddress.ip_address(a) in ipaddress.ip_network(net)          # noqa: E731
            if ((not r["s"] or within(src, r["s"])) and r["o"] in (None, via) and (not r["d"] or within(dst, r["d"]) != bool(r["no"]))
                    and (not r["m"] or (int(r["m"]) == mark) != bool(r["nom"])) and (not r["p"] or int(r["p"]) == port)):
                return r["j"] != "DROP"
        return True         # (what no group's rule names goes on, as from every device)

    def test_a_linked_network_inside_a_translated_ones_range_is_reached(self):
        """The refusal of a link that is seen under another range stood before the grants for its whole range: a linked network
        with a longer prefix inside it, which the checks allow and the link knows apart, was refused to every group."""
        seen = lambda net: {"mesh": net, "domain": "x.home", "dns": "10.201.0.1", "link": "10.8.255.254"}      # noqa: E731
        groups = {"devices": {"subnet": "10.8.3.0/24", "reach": ["all"]}, "narrow": {"subnet": "10.8.6.0/24", "reach": ["sh3", "narrow"]},
                  "wide": {"subnet": "10.8.7.0/24", "reach": ["wide"]}, "kids": {"subnet": "10.8.9.0/24", "reach": ["sh3"]},
                  "one": {"subnet": "10.8.10.0/24", "reach": ["10.20.0.7", "10.20.5.7"]}}

        def rules(name, wide, narrow, alias=None, first="narrow"):
            links = {"wide": dict(self.PARTNER, mesh=wide, seen_as=seen("10.201.0.0/16")),
                     "narrow": dict(self.PARTNER, mesh=narrow, public_key="b" + self.PARTNER["public_key"][1:], **({"seen_as": seen(alias)} if alias else {}))}
            links = {k: links[k] for k in sorted(links, reverse=first == "wide")}
            f, _ = self.files(name, self.gate(federation=links, groups=groups))
            return f["groups.rules"], {k: 301 + i for i, k in enumerate(links)}
        # their ranges are not ours: every packet has the verdict that the rules behind that refusal give, as before there was one
        for i, (alias, first) in enumerate(((None, "narrow"), (None, "wide"), ("10.202.5.0/24", "narrow"), ("10.202.5.0/24", "wide"))):
            told, mark = rules("nested%d" % i, "10.20.0.0/16", "10.20.5.0/24", alias, first)
            before = "\n".join(x for x in told.splitlines() if "-o wg-fed" not in x)
            for src in ("10.8.3.9", "10.8.6.9", "10.8.7.9", "10.8.9.9", "10.8.10.9"):
                for dst, m in (("10.20.0.7", mark["wide"]), ("10.20.5.7", mark["narrow"] if alias else 0)):
                    self.assertEqual(self.forwarded(told, src, dst, m), self.forwarded(before, src, dst, m), (alias, first, src, dst))
            self.assertTrue(self.forwarded(told, "10.8.3.9", "10.20.5.7", mark["narrow"] if alias else 0))
            self.assertTrue(self.forwarded(told, "10.8.10.9", "10.20.0.7", mark["wide"]))       # an address of theirs, named by itself
            self.assertFalse(self.forwarded(told, "10.8.9.9", "10.20.5.7", mark["narrow"] if alias else 0))
        # and where both are ours as well, each link has its own refusal, and no machine here stands for one there
        told, mark = rules("nested-ours", "10.8.0.0/16", "10.8.0.16/28", "10.202.0.16/28")
        for src, wide, narrow in (("10.8.3.9", True, True), ("10.8.6.9", False, True), ("10.8.7.9", True, False), ("10.8.9.9", False, False)):
            self.assertEqual(self.forwarded(told, src, "10.8.0.77", mark["wide"]), wide, src)
            self.assertEqual(self.forwarded(told, src, "10.8.0.25", mark["narrow"]), narrow, src)        # (sh3's address here)
        self.assertFalse(self.forwarded(told, "10.8.9.9", "10.8.0.25", mark["wide"]))

    def test_everything_has_the_linked_networks_also_without_the_internet(self):
        """A group with all reached what a linked network shares only while its Internet switch was on. A block still wins."""
        off = {"internet": False}
        groups = {"on": {"subnet": "10.8.3.0/24", "reach": ["all"]}, "off": dict(off, subnet="10.8.4.0/24", reach=["all"]),
                  "alone": dict(off, subnet="10.8.5.0/24", reach=["all"], peers=False), "shut": dict(off, subnet="10.8.6.0/24", reach=["all"], block=["there"]),
                  "none": dict(off, subnet="10.8.7.0/24", reach=["all"], block=["all"]), "nodes": dict(off, subnet="10.8.9.0/24", reach=["nodes"]),
                  "net": {"subnet": "10.8.10.0/24", "reach": []}, "no": dict(off, subnet="10.8.11.0/24", reach=["all"], block=["internet"])}
        want = {"on": True, "off": True, "alone": True, "shut": False, "none": False, "nodes": False, "net": False, "no": True}
        # a device in two groups: everything from the one, the Internet from the other
        members, ips = {"both": ["off", "net"], "cut": ["off", "shut"]}, {"both": "10.8.12.2", "cut": "10.8.12.3"}
        seen = {"mesh": "10.201.0.0/16", "domain": "x.home", "dns": "10.201.0.1", "link": "10.8.255.254"}
        for name, link, dst, mark in (("plain", {}, "10.10.0.7", 0), ("ours", {"mesh": "10.8.0.0/16", "seen_as": seen}, "10.8.0.77", 301)):
            told = self.files("links-" + name, self.gate(federation={"there": dict(self.PARTNER, **link)}, groups=groups, member_of=members,
                                                         device_ips=ips))[0]["groups.rules"]
            for group, may in want.items():
                src = groups[group]["subnet"].replace(".0/24", ".9")
                self.assertEqual(self.forwarded(told, src, dst, mark), may, (name, group))
            self.assertTrue(self.forwarded(told, "10.8.12.2", dst, mark), name)
            self.assertFalse(self.forwarded(told, "10.8.12.3", dst, mark), name)
            for src in ("10.8.4.9", "10.8.5.9", "10.8.11.9"):          # the Internet stays off for them
                self.assertFalse(self.forwarded(told, src, "1.1.1.1", via="eth0"), (name, src))

    def test_a_port_on_a_pages_name_is_that_port_of_its_machine(self):
        """What a person wrote with a port opens that port, by a page's name too (git.home:2222). Without a port a page is its web
        address, by its full name and by its word, never the whole machine."""
        records = RECORDS + [["10.8.0.25", "paste.home"], ["10.8.0.30", "cloud.home"], ["10.8.0.1", "wiki.home"]]

        def of(*reach):
            f, _ = self.files("port-%d" % len(os.listdir(self.tmp)), self.gate(records=records, groups={"kids": {"subnet": "10.8.6.0/24", "reach": list(reach)}},
                              federation={"there": dict(self.PARTNER, share=[r for r in reach if "." not in r])}))
            self.assertNotIn(" no such name in this fleet", f["groups.rules"] + f["start.sh"], reach)
            return [[re.sub(" -d 10.8.0.25", " -d IT", x) for x in f[k].splitlines() if x.startswith(way) and x.endswith("ACCEPT")
                     and "ESTABLISHED" not in x and " -d 10.8.0.1 " not in x]
                    for k, way in (("groups.rules", "-A KIWI_GROUPS_FWD -s 10.8.6.0/24"), ("groups.rules", "-A KIWI_GROUPS_IN -s 10.8.6.0/24"),
                                   ("start.sh", "iptables -A KIWI_FED -s 10.10.0.0/16"))]
        # with a port: as the machine's own name with it
        self.assertEqual(of("paste:22"), of("sh3:22"))
        self.assertEqual(of("paste.home:22")[:2], of("sh3:22")[:2])
        self.assertEqual(of("cloud:22")[0], ["-A KIWI_GROUPS_FWD -s 10.8.6.0/24 -d 10.8.0.30 -p tcp --dport 22 -j ACCEPT"])     # the machine first
        self.assertIn("-A KIWI_GROUPS_IN -s 10.8.6.0/24 -p tcp --dport 2222 -j ACCEPT", of("wiki:2222")[1])                      # a page of this master
        # without: 80 and 443 of it, to a linked network 443
        web = ["-A KIWI_GROUPS_FWD -s 10.8.6.0/24 -d IT -p tcp --dport %s -j ACCEPT" % p for p in ("80", "443")]
        self.assertEqual(of("paste")[0], web)
        self.assertEqual(of("paste.home")[0], web)
        self.assertEqual(of("paste")[2], ["iptables -A KIWI_FED -s 10.10.0.0/16 -d IT -p tcp --dport 443 -j ACCEPT"])

    def test_a_short_name_is_a_machine_never_a_page(self):
        """cloud.sh3 is a page; a machine called cloud is another machine. paste.home, a page named for itself, is no machine."""
        records = RECORDS + [["10.8.0.30", "cloud.home"], ["10.8.0.25", "paste.home"], ["10.8.0.1", "wiki.home"]]
        f, _ = self.files("short", self.gate(records=records,
                                             groups={"kids": {"subnet": "10.8.6.0/24", "reach": ["cloud", "paste", "wiki", "m1:22"]}},
                                             federation={"there": dict(self.PARTNER, share=["cloud", "paste", "cloud.sh3"])}))
        rules, start = f["groups.rules"], f["start.sh"]
        self.assertIn("-A KIWI_GROUPS_FWD -s 10.8.6.0/24 -d 10.8.0.30 -j ACCEPT", rules)       # the machine cloud
        self.assertNotIn("-s 10.8.6.0/24 -d 10.8.0.25 -j ACCEPT", rules)                       # not sh3 for its page cloud.sh3
        self.assertIn("-A KIWI_GROUPS_IN -s 10.8.6.0/24 -j DROP", rules)              # nor all of the master for wiki.home
        self.assertIn("-A KIWI_GROUPS_FWD -s 10.8.6.0/24 -d 10.8.0.6 -p tcp --dport 22 -j ACCEPT", rules)
        self.assertIn("iptables -A KIWI_FED -s 10.10.0.0/16 -d 10.8.0.30 -j ACCEPT", start)
        self.assertNotIn("-s 10.10.0.0/16 -d 10.8.0.25 -j ACCEPT", start)
        self.assertIn("iptables -A KIWI_FED -s 10.10.0.0/16 -d 10.8.0.25 -p tcp --dport 443 -j ACCEPT", start)   # cloud.sh3

    def test_values_are_checked_as_the_commands_take_them(self):
        """A range is written with its prefix length and without host bits (ip route and ip rule refuse those), reach and the
        switches may be written empty, a list of linked networks is refused with its sentence (the reviews of 27 Dec 2026)."""
        for i, bad in enumerate(({"subnet": "10.8.6.1/24"}, {"subnet": "10.8.6.0/255.0.255.0"}, {"subnet": "10.8.6.0/0.0.0.255"},
                                 {"subnet": "010.8.6.0/24"}, {"subnet": "10.0.0.0/08"}, {"subnet": "10.8.6.0/24", "reach": ["10.0.0.0/08"]},
                                 {"subnet": "10.8.6.0/24", "reach": ["10.8.0.1/16"]})):
            refused, said = self.refused("strict%d" % i, self.gate(groups={"kids": bad}))
            self.assertTrue(refused, bad)
            self.assertIn("Each VPN group needs", said, bad)
        self.assertTrue(self.refused("iso-bits", self.gate(isolated_subnet="10.8.9.1/24"))[0])
        f, _ = self.files("empty", self.gate(groups={"kids": {"subnet": "10.8.6.0/24", "reach": None, "admin": None, "peers": None}}))
        self.assertIn("# group kids (10.8.6.0/24): reach nothing; other clients no; internet yes; admin pages no", f["groups.rules"])
        refused, said = self.refused("fed-list", self.gate(federation=[dict(self.PARTNER)]))
        self.assertTrue(refused)
        self.assertIn("federation.yaml: the linked networks are a mapping of name to partner, not a list", said)
        self.assertNotIn("Traceback", said)
        # a partner's mesh as its card gives it, host bits and all: its routes from its network address
        f, _ = self.files("fed-bits", self.gate(federation={"there": dict(self.PARTNER, mesh="10.10.0.1/16")}))
        self.assertIn("ip route replace 10.10.0.0/16 dev wg-fed\n", f["start.sh"])
        for mesh in ("10.0.0.0/08", "10.10.0.0/016"):
            self.assertTrue(self.refused("fed-zero", self.gate(federation={"there": dict(self.PARTNER, mesh=mesh)}))[0], mesh)
        self.files("whole-ranges", self.gate(groups={"kids": {"subnet": "10.8.6.0/24", "reach": ["0.0.0.0/0", "10.0.0.0/8", "10.8.0.9/32"]}}))
        # no linked networks, written as an empty list: as none
        f, _ = self.files("fed-empty-list", self.gate(federation=[]))
        self.assertEqual(f, self.files("fed-empty", self.gate(federation={}))[0])

    def test_dotted_netmasks_render_as_prefixes(self):
        partner = dict(self.PARTNER, mesh="10.10.0.1/255.255.0.0", share=["10.8.1.0/255.255.255.0:22"])
        group = dict(subnet="10.8.6.0/255.255.255.0", reach=["10.8.3.0/255.255.255.0"])
        f, _ = self.files("masks", self.gate(wg_subnet="10.8.0.1/255.255.255.0", phones_subnet="10.9.0.0/255.255.0.0",
                                             groups={"kids": group}, federation={"there": partner}))
        self.assertIn("-s 10.8.0.1/24", f["start.sh"])
        self.assertIn("ip addr replace 10.9.0.1/16", f["start.sh"])
        self.assertIn("-s 10.8.6.0/24 -d 10.8.3.0/24", f["groups.rules"])
        for text in f.values():
            self.assertNotIn("/255.", text)

    def test_a_page_by_its_full_name_is_its_web_address(self):
        """A site at a public name (git.example.org) and a page named for itself (paste.home), written in full: 80 and 443 of
        their machine, in reach and in share. Never the whole machine, and never nothing (the reviews of 27 Dec 2026)."""
        records = RECORDS + [["10.8.0.25", "git.example.org"], ["10.8.0.25", "paste.home"]]
        f, _ = self.files("full", self.gate(records=records,
                                            groups={"kids": {"subnet": "10.8.6.0/24", "reach": ["git.example.org", "paste.home", "paste"]}},
                                            federation={"there": dict(self.PARTNER, share=["git.example.org", "paste.home"])}))
        rules, start = f["groups.rules"], f["start.sh"]
        for port in ("80", "443"):
            self.assertIn("-A KIWI_GROUPS_FWD -s 10.8.6.0/24 -d 10.8.0.25 -p tcp --dport %s -j ACCEPT" % port, rules)
        self.assertNotIn("-s 10.8.6.0/24 -d 10.8.0.25 -j ACCEPT", rules)                       # not all of sh3
        self.assertNotIn("# reach git.example.org:", rules)
        self.assertNotIn("# reach paste", rules)
        self.assertEqual(start.count("iptables -A KIWI_FED -s 10.10.0.0/16 -d 10.8.0.25 -p tcp --dport 443 -j ACCEPT"), 2)
        self.assertNotIn("-s 10.10.0.0/16 -d 10.8.0.25 -j ACCEPT", start)
        self.assertNotIn("# share ", start)

    def test_a_port_with_a_zero_in_front_is_refused(self):
        """iptables reads it as octal: sh3:022 opened port 18 (the review of 28 Dec 2026)."""
        for i, port in enumerate(("022", "080", "0", "00022", "65536")):
            for n, vs in enumerate(({"groups": {"kids": {"subnet": "10.8.6.0/24", "reach": ["sh3:" + port]}}},
                                    {"federation": {"there": dict(self.PARTNER, share=["sh3:" + port])}},
                                    {"isolated_subnet": "10.8.6.0/24", "isolated_allow": ["sh3:" + port]})):
                self.assertTrue(self.refused("zero%d%d" % (i, n), self.gate(**vs))[0], (port, vs))
        for port in ("1", "22", "65535"):
            self.assertIn("--dport %s -j ACCEPT" % port, self.files("port" + port, self.gate(groups={"kids": {"subnet": "10.8.6.0/24", "reach": ["sh3:" + port]}}))[0]["groups.rules"])

    def test_a_load_waits_for_the_lock_of_another_that_writes(self):
        """The legacy iptables has one lock for everybody: a load that met the groups' rules' one failed, and the Tang gate stayed
        closed for 30 s. The nft one has no lock and takes no such option in every version."""
        start = self.files("lock", self.gate())[0]["start.sh"]
        body = re.search(r"^ipt=iptables; if .*\n", start, re.M)[0] + function(start, "restore")
        for name, want in (("iptables-restore", "-w 5 --noflush"), ("iptables-nft-restore", "--noflush")):
            d = tempfile.mkdtemp(dir=self.tmp)
            for tool in (name, name.replace("-restore", "")):
                with open(os.path.join(d, tool), "w") as f:
                    f.write("#!/bin/sh\necho \"$@\"\n")
                os.chmod(os.path.join(d, tool), 0o755)
            r = subprocess.run(["/bin/sh", "-c", body + "\nrestore"], capture_output=True, text=True, env={"PATH": d})
            self.assertEqual(r.stdout.strip(), want, r.stderr)

    def gate_run(self, steps):
        """The Tang servers' gate of a rendered start.sh with a kernel of files: chain (what KIWI_RELAY lets through), uptime,
        wg0 (wg's answer; not there: it cannot be read), NAME (its addresses), refuse (every load is refused). steps: a shell script after it; `look` prints what the chain holds."""
        f, _ = self.files("gate-%d" % len(os.listdir(self.tmp)), self.gate(unlock_relay={"7500": "10.8.0.25:7500"}, relay_names=["home.example.dyndns", "other.example.dyndns"]))
        w = tempfile.mkdtemp(dir=self.tmp)
        for name, body in (("wg", "cat wg0"), ("getent", 'cat "$2"'),
                           ("iptables", 'case "$*" in *"-F KIWI_RELAY") : > chain ;; esac'),
                           ("iptables-restore", "cat > load; [ ! -e refuse ] || exit 1; sed -n 's/^-A KIWI_RELAY -s \\([^ ]*\\) .*-j ACCEPT$/\\1/p' load > chain")):
            for n in {name, name.replace("iptables", "iptables-nft")}:
                with open(os.path.join(w, n), "w") as out:
                    out.write("#!/bin/sh\n%s\n" % body)
                os.chmod(os.path.join(w, n), 0o755)
        script = tang_gate(f["start.sh"]).replace("/proc/uptime", "uptime")
        r = subprocess.run(["sh", "-c", "at() { echo $1.25 7 > uptime; }\nlook() { echo $(cat chain); }\nat 5000\n"
                            "printf 'k\\t198.51.100.7:51820\\n' > wg0\n%s\n%s" % (script, steps)], cwd=w, capture_output=True, text=True,
                           env=dict(os.environ, PATH=w + os.pathsep + os.environ["PATH"]))
        return r.stdout.splitlines(), r.stderr.splitlines(), sorted(os.listdir(w))

    def test_the_tang_gate_forgets_an_address_nobody_gives_any_more(self):
        """A home's name without an answer keeps its last address for 300 s, then the gate is closed for it: by then the address may
        be somebody else's. An answer that is no address changes nothing, and nothing is kept in a file."""
        said, err, files = self.gate_run("""
            echo '203.0.113.9 STREAM x' > home.example.dyndns; echo '203.0.113.20 STREAM y' > other.example.dyndns
            relay_gate; look
            at 5010; echo 'localhost\n999.1.1.1\n2001:db8::1\n1.2.3' > home.example.dyndns; relay_gate; look
            rm home.example.dyndns; at 5299; relay_gate; look
            at 5300; relay_gate; look
            echo '203.0.113.77 STREAM x' > home.example.dyndns; at 5330; relay_gate; look
            rm home.example.dyndns; at 100; relay_gate; look""")
        self.assertEqual(said, ["198.51.100.7 203.0.113.20 203.0.113.9"] * 3 + ["198.51.100.7 203.0.113.20", "198.51.100.7 203.0.113.20 203.0.113.77",
                                                                              "198.51.100.7 203.0.113.20"])
        self.assertEqual(files, ["chain", "getent", "iptables", "iptables-nft", "iptables-nft-restore", "iptables-restore", "load",
                                 "other.example.dyndns", "uptime", "wg", "wg0"])

    def test_the_tang_gate_when_wg0_cannot_be_read(self):
        """Its peers' last addresses hold as long as a name's do, and the names go on; wg0 without peers is an answer."""
        said, err, _ = self.gate_run("""
            relay_gate; look
            rm wg0; echo '203.0.113.9 STREAM x' > home.example.dyndns; at 5299; relay_gate; look
            at 5301; relay_gate; look
            printf 'k\\t198.51.100.8:51820\\n' > wg0; relay_gate; look
            : > wg0; relay_gate; look""")
        self.assertEqual(said, ["198.51.100.7", "198.51.100.7 203.0.113.9", "203.0.113.9", "198.51.100.8 203.0.113.9", "203.0.113.9"])

    def test_a_tang_gate_that_does_not_load_is_closed_and_says_so(self):
        said, err, _ = self.gate_run("""
            relay_gate; look; touch refuse
            relay_gate; look; relay_gate; look
            rm refuse; relay_gate; look""")
        self.assertEqual(said, ["198.51.100.7", "", "", "198.51.100.7"])
        self.assertEqual([x for x in err if x.startswith("vpn-server")],
                         ["vpn-server: The Tang gate did not load. It stays closed and retries every 30 seconds."])

    def test_a_second_start_never_keeps_the_tang_gate_of_before(self):
        """A start's rules bring the gate with them, made of what is said now, and the refresh of the start before changes nothing any more."""
        from test_vpn_start import VpnStart
        server = VpnStart()
        server.setUpClass()
        self.addCleanup(server.doCleanups)
        d = server.folder(unlock_relay={"7500": "10.8.0.25:7500"})
        gate = d / "kernel/filter.KIWI_RELAY"
        self.assertEqual(server.start(d)[0], "open", server.said)
        first = (d / "run/kiwi-start").read_text()
        self.assertIn("-s 198.51.100.7 ", gate.read_text())
        wg = d / "bin/wg"
        wg.write_text(wg.read_text().replace("198.51.100.7", "203.0.113.8"))
        self.assertEqual(server.start(d)[0], "open", server.said)
        self.assertNotEqual(first, (d / "run/kiwi-start").read_text())
        self.assertIn("-s 203.0.113.8 ", gate.read_text())
        self.assertNotIn("198.51.100.7", gate.read_text())
        # A late refresh from the first process has its original generation and the real lock.
        script = (d / "start.sh").read_text()
        stale = "".join(function(script, f) for f in ("current", "locked", "restore", "load", "relay_rules", "relay_load"))
        r = subprocess.run(["sh", "-c", stale + 'start=$1; ipt=iptables-nft; relay_known="home 192.0.2.1 0"; locked relay_load', "_", first.strip()],
                           cwd=d, env={"PATH": str(d / "bin")})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("-s 203.0.113.8 ", gate.read_text())
        self.assertEqual(server.start(d, fail="wg show wg0 endpoints")[0], "open", server.said)
        self.assertEqual(gate.read_text(), "")

    def test_the_whole_master_gives_no_tor_without_internet(self):
        tor = lambda reach: self.gate(groups={"kids": {"subnet": "10.8.6.0/24", "internet": False, "reach": reach}},      # noqa: E731
                                      modules=["vpn-client", "vpn-server", "dns", "tor", "reverse-proxy"])
        for i, reach in enumerate((["all"], ["gate"], ["10.8.0.1"], ["10.8.0.0/24"])):
            data = tor(reach)
            data["master"]["modules"] = data["master"]["vpn-server"].pop("modules")
            data["master"]["tor"] = {"network_mode": "vpn-server"}
            rules = self.files("tor%d" % i, data)[0]["groups.rules"]
            self.assertIn("-A KIWI_GROUPS_IN -s 10.8.6.0/24 -p tcp --dport 9050 -j DROP", rules, reach)
        data = tor(["gate:9050"])        # a port named by itself is given as named
        data["master"]["modules"] = data["master"]["vpn-server"].pop("modules")
        data["master"]["tor"] = {"network_mode": "vpn-server"}
        rules = self.files("tor-port", data)[0]["groups.rules"]
        self.assertIn("-A KIWI_GROUPS_IN -s 10.8.6.0/24 -p tcp --dport 9050 -j ACCEPT", rules)
        self.assertNotIn("--dport 9050 -j DROP", rules)

    def test_a_linked_networks_range_and_empty_switches_are_taken_as_the_check_takes_them(self):
        """`exit:` and `internet:` written empty are off, as a group's switches; a range with host bits reaches the link's DNS
        as the range it is in (it ended at its start otherwise)."""
        same = dict(self.PARTNER, mesh="10.8.0.1/16", domain="home", dns="10.8.0.1", exit=None, internet=None, **{"from": []},
                    seen_as={"mesh": "10.208.0.1/16", "domain": "there.home", "dns": "10.208.0.1", "link": "10.8.255.254"})
        out = self.render("host-bits", self.gate(federation={"there": same}))
        told = json.loads(read(out, "km-vpn-server/fed-dns/fed-dns.json"))
        self.assertEqual((told[0]["mesh"], told[0]["seen_as"]), ("10.8.0.0/16", "10.208.0.0/16"))
        start = read(out, "km-vpn-server/start.sh")
        self.assertNotIn("table 202", start)            # (no exit)
        self.assertNotIn("KIWI_FED_OUT -d", start)      # (none for the partner either)

    def test_a_list_of_linked_networks_ends_in_its_sentence_not_in_the_dns_files(self):
        text = read(ROOT, "modules/dns/federation-ask.j2")
        env = modules._jinja()
        got = env.from_string(text).render(module_config={"vpn-server": {"federation": [{"domain": "x", "dns": "y"}]}}, mesh_subnet="10.8.0.0/16")
        self.assertEqual(got.strip(), "")

    def test_the_tang_gate_is_set_in_one_step(self):
        start = read(self.render("relay", self.gate(local_rings={"home": "7501"}, relay_names=["home.example.dyndns"])), "km-vpn-server/start.sh")
        self.assertIn("for n in home.example.dyndns; do", start)
        self.assertIn('$limit getent ahostsv4 "$1"', start)
        self.assertIn("limit=''; if command -v timeout >/dev/null 2>&1; then limit='timeout 5'; fi", start)
        d = tempfile.mkdtemp(dir=self.tmp)
        body = tang_gate(start).replace("timeout 5", "").replace(function(start, "restore"), "")
        fake = ('restore() { cat > "$D/in"; echo "restore $*" >> "$D/calls"; }\niptables() { echo "iptables $*" >> "$D/calls"; }\n'
                'wg() { printf "K1\\t198.51.100.7:51820\\nK2\\t(none)\\n"; }\ngetent() { echo "203.0.113.5 STREAM home"; }\n')
        r = subprocess.run(["bash", "-c", fake + body + "\nrelay_gate"], capture_output=True, text=True, env=dict(os.environ, D=d))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(read(d, "calls"), "restore \n")                 # no flush beside it: one step
        rules = read(d, "in").splitlines()
        self.assertEqual(rules[:2] + rules[-1:], ["*filter", ":KIWI_RELAY - [0:0]", "COMMIT"])
        self.assertEqual(sorted(x.split()[3] for x in rules[2:-1]), ["198.51.100.7", "203.0.113.5"])
        self.assertTrue(all("--hashlimit-upto 30/min" in x for x in rules[2:-1]))

    def test_a_cut_against_the_next_key_takes_both(self):
        """kiwi-server may name the next key of a machine that rotates its key in cut-keys: both of its blocks stay off."""
        text = read(ROOT, "modules/vpn-server/run.sh.j2")
        fns = "".join(re.search(r"(?ms)^%s\(\) \{.*?^\}$" % f, text).group(0) + "\n" for f in ("peers", "to_load", "drop"))
        d = tempfile.mkdtemp(dir=self.tmp)
        with open(os.path.join(d, "conf"), "w") as f:
            f.write("[Interface]\nPrivateKey = P=\n\n# fig (22-bb)\n[Peer]\nPublicKey = OLD=\nAllowedIPs = 10.8.0.5/32\n"
                    "\n# Next = OLD= NEW= 10.8.0.5/32\n[Peer]\nPublicKey = NEW=\n\n# tab (33-cc)\n[Peer]\nPublicKey = KEEP=\n")
        for key in ("OLD=", "NEW="):
            with open(os.path.join(d, "cut"), "w") as f:
                f.write("22-bb %s\nother KEEP=\n" % key)
            r = subprocess.run(["bash", "-uc", "conf=%s/conf; cut=%s/cut; ready=%s/shm/wg0.conf\n%s" % (d, d, d, fns) +
                                'peers cut; f=$(to_load) && grep "^PublicKey" "$f"'], capture_output=True, text=True)
            self.assertEqual(r.stdout, "OLD=\nNEW=\nPublicKey = KEEP=\n", key)

    def test_a_change_never_loads_the_file_that_still_has_a_cut_peer(self):
        run = read(self.render("plain-reload", self.gate()), "km-vpn-server/run.sh")
        fns = "".join(re.search(r"(?ms)^%s\(\) \{.*?^\}$" % f, run).group(0) + "\n" for f in ("peers", "to_load", "drop"))
        start = run.index("  if from=$(to_load)")
        line = run[start:run.index("then\n", start) + 4]
        d = tempfile.mkdtemp(dir=self.tmp)
        with open(os.path.join(d, "conf"), "w") as f:
            f.write("[Interface]\nPrivateKey = P=\n\n# pc (11-aa)\n[Peer]\nPublicKey = PC=\n")
        with open(os.path.join(d, "cut"), "w") as f:
            f.write("11-aa PC=\n")
        os.makedirs(os.path.join(d, "shm", "wg0.conf"))           # no room for the file without it
        fake = 'wg() { echo "wg $*"; }\nwg-quick() { cat "$2"; }\n'
        r = subprocess.run(["bash", "-uc", "conf=%s/conf; cut=%s/cut; ready=%s/shm/wg0.conf\n%s%s" % (d, d, d, fake, fns) +
                            line.strip() + "\n echo LOADED\nelse\n echo KEPT; drop\nfi"], capture_output=True, text=True)
        self.assertEqual(r.stdout.splitlines(), ["KEPT", "wg set wg0 peer PC= remove"], r.stderr)
        self.assertIn("    drop\n    echo \"vpn-server: $conf did not load. The VPN server will try again.\" >&2", run)

    def test_a_change_whose_strip_failed_or_came_out_empty_loads_nothing(self):
        """wg-quick strip that fails, or gives nothing (a wg0.conf written half): wg syncconf is not called, wg0 keeps its peers."""
        run = read(self.render("plain-strip", self.gate()), "km-vpn-server/run.sh")
        fns = "".join(re.search(r"(?ms)^%s\(\) \{.*?^\}$" % f, run).group(0) + "\n" for f in ("peers", "to_load", "drop"))
        start = run.index("  if from=$(to_load)")
        cond = run[start:run.index("then\n", start) + 4]
        d = tempfile.mkdtemp(dir=self.tmp)
        with open(os.path.join(d, "conf"), "w") as f:
            f.write("[Interface]\nPrivateKey = P=\n\n# pc (11-aa)\n[Peer]\nPublicKey = PC=\n")
        for strip, want in (("return 1", "KEPT"), ("true", "KEPT"), ('cat "$2"', "LOADED")):
            fake = 'wg() { echo "wg $1"; }\nwg-quick() { %s; }\n' % strip
            r = subprocess.run(["bash", "-uc", "conf=%s/conf; cut=%s/cut; ready=%s/ready\n%s%s" % (d, d, d, fake, fns) +
                                cond + "\n echo LOADED\nelse\n echo KEPT\nfi"], capture_output=True, text=True)
            self.assertEqual(r.stdout.splitlines(), (["wg syncconf"] if want == "LOADED" else []) + [want], (strip, r.stderr))
        # however the key is spaced, as wg reads it; none, or one in a remark, is no whole file
        for line, want in (("PrivateKey=P=", "LOADED"), ("PrivateKey  =\tP=", "LOADED"), ("  PrivateKey =P=", "LOADED"), ("PrivateKey =", "KEPT"),
                           ("# PrivateKey = P=", "KEPT")):
            with open(os.path.join(d, "conf"), "w") as f:
                f.write("[Interface]\n%s\nListenPort = 51820\n\n# pc (11-aa)\n[Peer]\nPublicKey = PC=\n" % line)
            r = subprocess.run(["bash", "-uc", "conf=%s/conf; cut=%s/cut; ready=%s/ready\n%s%s" % (d, d, d, 'wg() { :; }\nwg-quick() { cat "$2"; }\n', fns) +
                                cond + "\n echo LOADED\nelse\n echo KEPT\nfi"], capture_output=True, text=True)
            self.assertEqual(r.stdout.split(), [want], (line, r.stderr))

    def test_a_cut_matches_only_the_id_and_key_of_that_peer(self):
        run = read(self.render("cut-pair", self.gate()), "km-vpn-server/run.sh")
        fns = "".join(re.search(r"(?ms)^%s\(\) \{.*?^\}$" % f, run).group(0) + "\n" for f in ("peers", "drop"))
        with open(os.path.join(self.tmp, "wg0.conf"), "w") as f:
            f.write("# one (ax1)\n[Peer]\nPublicKey = WRONG\n# Client: a (a.1)\n[Peer]\nPublicKey = A=\n\n# Client: b (b_2)\n[Peer]\nPublicKey = B=\n"
                    "\n[Peer]\nPublicKey = C=\n\n# Client: d (d)\n[Peer]\n  PublicKey=D=\n")
        for cuts, want in (("a.1 WRONG\nb_2 B=\n", ["B="]), ("a.1 B=\nb_2 A=\nb_2 C=\nd OLD=\n", []), ("a.1 A=\nb_2 B=", ["A=", "B="]), ("d D=", ["D="])):
            with open(os.path.join(self.tmp, "cut-keys"), "w") as f:
                f.write(cuts)
            r = subprocess.run(["bash", "-uc", 'conf=wg0.conf cut=cut-keys; wg() { echo "$*"; }\n' + fns + "drop"], cwd=self.tmp, capture_output=True, text=True)
            self.assertEqual(r.stdout.splitlines(), ["set wg0 peer %s remove" % k for k in want], r.stderr)


if __name__ == "__main__":
    unittest.main()
