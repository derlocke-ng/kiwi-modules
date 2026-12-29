"""What a machine file needs when kiwi-server does not fill in the settings."""
import contextlib
import io
import os
import unittest
from unittest import mock

import yaml

import test_render
from test_render import MACHINES, ROOT, SEED, TLS, read
from kiwimodules import cli, machine, modules, profiles, resolver
from kiwimodules.util import KiwiError


class TestStandalone(unittest.TestCase):
    setUp, tearDown, write, render, stack_of = (test_render.TestRender.setUp, test_render.TestRender.tearDown, test_render.TestRender.write,
                                               test_render.TestRender.render, test_render.TestRender.stack_of)

    def master(self, **vpn):
        return {"name": "gate", "role": "master", "master": {"modules": ["vpn-server"], "vpn-server": dict(wg_host="vpn.example.org", **vpn)}}

    def node(self, app, **settings):
        return {"name": "sh3", "role": "node", "node": {"modules": [app], "vpn_ip": "10.8.0.25", "reverse-proxy": TLS, app: settings}}

    def check_fails(self, data, setting):
        err, out = io.StringIO(), os.path.join(self.tmp, "bad.bundle")
        with contextlib.redirect_stderr(err):
            self.assertNotEqual(cli.main(["render", self.write("bad", data), "-o", out]), 0)
        self.assertIn(setting, err.getvalue())
        self.assertFalse(os.path.exists(out))
        return err.getvalue()

    def test_master_example_starts_wireguard(self):
        data = yaml.safe_load(read(ROOT, "examples/master.yaml"))
        data["master"]["reverse-proxy"] = TLS
        data["master"]["vpn-client"]["wireguard_private_key"] = "provider-test-key"
        with open(os.path.join(self.tmp, "secrets", "gate.conf"), "w") as f:
            f.write(test_render.SERVER)
        _, b = self.stack_of(data)
        server = b.compose["services"]["km-vpn-server"]
        self.assertEqual((server["entrypoint"], server["command"]), ("/bin/bash", ["/etc/wireguard/run.sh"]))
        self.assertEqual(server["environment"], ["KIWI_WG=plain"])
        self.assertEqual(b.files["km-vpn-server/wg0.conf"], (test_render.SERVER.encode(), 0o600))

    def test_removed_vpn_settings_warn_once_and_change_nothing(self):
        old = dict(wg_easy=True, wg_password="unused-password", wg_hostname="unused.example.org", ui_traffic_stats=False)
        settings = dict(server_config="secrets/server.conf", image="example.org/custom:1", extra_env={"MY_OPTION": "yes"})
        m, plain = self.stack_of(self.master(**settings))
        self.assertEqual(m.warnings, [])
        self.assertEqual(plain.compose["services"]["km-vpn-server"]["image"], settings["image"])
        self.assertIn("MY_OPTION=yes", plain.compose["services"]["km-vpn-server"]["environment"])
        for i, block in enumerate([old, {"wg_easy": False}] + [{k: v} for k, v in old.items()]):
            data = self.master(**settings, **block)
            err = io.StringIO()
            with self.subTest(block=block), contextlib.redirect_stderr(err):
                out = self.render("old%d" % i, data)
                self.assertEqual(err.getvalue().splitlines(), ["warning: wg-easy is gone. The VPN server is plain WireGuard."])
                self.assertEqual(yaml.safe_load(read(out, "docker-compose.yml")), plain.compose)
                self.assertEqual(read(out, "km-vpn-server/wg0.conf"), test_render.SERVER)
                self.assertEqual(read(out, "km-vpn-server/run.sh"), plain.files["km-vpn-server/run.sh"][0])
        self.check_fails(self.master(**old, wg_hots="misspelled"), "unknown setting(s): wg_hots")

    def test_plain_wireguard_needs_the_server_file(self):
        data = dict(self.master(), seed="secrets/seed")
        self.check_fails(data, "Set vpn-server.server_config to your wg0.conf file.")
        self.check_fails(self.master(wg_easy=True), "Set vpn-server.server_config to your wg0.conf file.")
        os.makedirs(os.path.join(self.tmp, "secrets", "wg-easy"))
        for path in ("secrets/wg-easy/gate.conf", "mine.conf"):
            if path == "mine.conf":
                data["master"]["vpn-server"]["server_config"] = path
            with open(os.path.join(self.tmp, path), "wb"):
                pass
            self.check_fails(data, "vpn-server.server_config")
            with open(os.path.join(self.tmp, path), "wb") as f:
                f.write(("[Interface]\n# %s\n" % path).encode())
            _, b = self.stack_of(data)
            self.assertEqual(b.files["km-vpn-server/wg0.conf"], (read(self.tmp, path).encode(), 0o600))

    def test_only_a_pihole_on_the_machines_own_port_turns_off_the_stub(self):
        for name, flag in (("m1", 1), ("gate", 0), ("min", 0)):       # (a master's Pi-hole answers inside its VPN server)
            self.assertIn("KS_STACK_NO_RESOLVED_STUB=%d" % flag, read(self.render(name, MACHINES[name]), "stack.sh").splitlines())
        dns, _ = self.stack_of(MACHINES["m1"])
        _, b = self.stack_of(MACHINES["min"], ready={"dns": (dns.module_settings["dns"], {})})
        self.assertFalse(b.no_resolved_stub)

    def test_only_a_published_port_at_the_stub_turns_it_off(self):
        data = dict(test_render.TestRender._mesh_gateway(self, two=False), target="ucore")
        for address, off in (("192.168.1.5", False), ("127.0.0.1", False), ("127.0.0.53", True), ("127.0.0.54", True), ("0.0.0.0", True)):
            with self.subTest(address=address):
                data["node"]["dns"]["listen"] = address
                _, b = self.stack_of(data)
                ports = b.compose["services"]["kn-pihole"]["ports"]
                for proto in ("tcp", "udp"):
                    self.assertIn("%s:53:53/%s" % (address, proto), ports)
                self.assertEqual(b.no_resolved_stub, off)
        data["node"]["dns"]["network_mode"] = "vpn-client"
        data["node"]["modules"] = ["vpn-client", "gateway", "dns"]
        _, b = self.stack_of(data)
        self.assertNotIn("ports", b.compose["services"]["kn-pihole"])
        self.assertFalse(b.no_resolved_stub)

    def test_a_pihole_kept_ready_is_not_asked_for_names(self):
        dns, _ = self.stack_of(MACHINES["m1"])
        _, running = self.stack_of(MACHINES["min"])
        _, ready = self.stack_of(MACHINES["min"], ready={"dns": (dns.module_settings["dns"], {})})
        self.assertIn("kn-pihole", ready.ready_services)
        self.assertEqual(ready.dns_ip, "")
        self.assertEqual(ready.compose["services"]["kn-nginx"].get("dns"), running.compose["services"]["kn-nginx"].get("dns"))

    def test_an_extra_module_checks_its_own_standalone_setting(self):
        folder = os.path.join(self.tmp, "extra")
        os.makedirs(os.path.join(folder, "local"))
        with open(os.path.join(folder, "local", "module.yaml"), "w") as f:
            yaml.safe_dump({"settings": [{"key": "standalone", "type": "bool", "default": True}],
                            "validate": [{"when": "standalone", "error": "Choose a network."}]}, f)
        role, ms = profiles.discover()["node"], modules.discover(extra=[("extra", folder)])
        for value in (False, True):
            host = machine.Machine(self.node("local", standalone=value), self.tmp)
            resolver.resolve_settings(role, host, ms)
            spec = resolver.stack_spec(host, role)
            if value:
                with self.assertRaisesRegex(KiwiError, "Choose a network"):
                    modules.Renderer(ms).render(spec)
            else:
                self.assertIn("local", modules.Renderer(ms).render(spec).modules)

    def test_pxe_beside_pihole_with_and_without_its_dhcp(self):
        data = self.node("netboot")
        node = data["node"]
        node.update(modules=["dns", "netboot"], dns={"pihole_password": "given", "dhcp_enabled": True})
        node["dns"]["dhcp_enabled"] = False
        _, b = self.stack_of(data)
        self.assertNotIn("NETBOOT_DHCP", b.compose["services"]["kn-netboot"]["environment"])
        node["dns"]["dhcp_enabled"] = True
        node["modules"].append("dhcp-relay")
        node["netboot"]["address"] = "10.81.0.10/24"
        _, b = self.stack_of(data)
        self.assertIn("http://10.81.0.10:8067/boot.ipxe", " ".join(b.compose["services"]["kn-pihole"]["environment"]))

    def test_kiwi_server_checks_before_it_fills_the_files_and_address(self):
        for data in (self.master(), self.node("netboot")):
            if "node" in data:
                data["node"].update(modules=["dns", "netboot"], dns={"dhcp_enabled": True})
            # kiwi-server's Host and fleet have the same calls as Machine and Secrets.
            host = machine.Machine(dict(data, seed="secrets/seed"), self.tmp)
            host.secrets = mock.Mock(wraps=host.secrets)
            role, ms = profiles.discover()[host.role], modules.discover()
            resolver.resolve_settings(role, host, ms)
            modules.Renderer(ms).render(resolver.stack_spec(host, role))
            if host.role == "master":       # a first link needs the master's public key before it has a partner
                self.assertEqual(host.module_settings["vpn-server"]["federation_secret"],
                                 machine.derive_secret(SEED, host.hostname, "vpn-server", "federation_secret"))

    def test_only_a_linked_network_needs_the_link_secret(self):
        _, b = self.stack_of(self.master(server_config="secrets/server.conf"))
        self.assertIn("km-vpn-server/wg0.conf", b.files)
        with self.assertRaisesRegex(KiwiError, "seed"):
            self.stack_of(self.master(server_config="secrets/server.conf", federation={"peer": test_render.TestFederation.PARTNER}))

    def test_only_the_selected_ai_engine_needs_a_secret(self):
        for engine, key, var in (("studio", "studio_password", "UNSLOTH_STUDIO_PASSWORD"), ("llama", "api_key", "LLAMA_API_KEY")):
            with self.subTest(engine=engine):
                data = self.node("ai", engine=engine, allow=["10.8.0.0/16"])
                with self.assertRaisesRegex(KiwiError, "seed"):
                    self.stack_of(data)
                data["node"]["ai"][key] = "given"
                _, b = self.stack_of(data)
                self.assertIn(var + "=given", b.compose["services"]["kn-ai"]["environment"])

    def test_only_an_offsite_copy_needs_the_offsite_key(self):
        data = self.node("backup-server", clients=["gate.home"], client_hashes={"gate.home": "given-hash"})
        _, b = self.stack_of(data)
        self.assertIn("gate.home:given-hash", b.files["kn-backup-server/users/htpasswd"][0])
        settings = data["node"]["backup-server"]
        settings.update(offsite_url="https://example.org/copy", offsite_user="me", offsite_password="given")
        with self.assertRaisesRegex(KiwiError, "seed"):
            self.stack_of(data)
        settings["offsite_key"] = "my-copy-key"
        _, b = self.stack_of(data)
        self.assertIn("OFFSITE_KEY=my-copy-key", b.files["kn-backup-server/offsite.env"][0])

    def test_nextcloud_needs_only_the_secrets_of_its_enabled_parts(self):
        data = self.node("cloud", admin_password="admin", database_password="database", redis_password="cache", imaginary=False)
        _, b = self.stack_of(data)
        self.assertIn("POSTGRES_PASSWORD=database", b.compose["services"]["nextcloud-aio-nextcloud"]["environment"])
        cloud = data["node"]["cloud"]
        cloud.update(talk=True, talk_recording=True, onlyoffice=True, collabora=False, imaginary=True, whiteboard=True, fulltextsearch=True)
        secrets = ("turn_secret", "signaling_secret", "talk_internal_secret", "recording_secret", "onlyoffice_secret",
                   "imaginary_secret", "whiteboard_secret", "fulltextsearch_password")
        cloud.update({key: "given-" + key for key in secrets})
        for key in secrets:
            given = cloud.pop(key)
            with self.subTest(key=key), self.assertRaisesRegex(KiwiError, "seed"):
                self.stack_of(data)
            cloud[key] = given
        _, b = self.stack_of(data)
        self.assertIn("INTERNAL_SECRET=given-talk_internal_secret", b.compose["services"]["nextcloud-aio-talk"]["environment"])

    def test_sftp_alone_needs_no_vpn_address(self):
        data = {"name": "sh3", "role": "node", "node": {"modules": ["sftp"], "sftp": {"sftp_password": "my-password"}}}
        _, b = self.stack_of(data)
        self.assertIn("2224:22", b.compose["services"]["kn-sftp"]["ports"])

    def test_sftp_keeps_each_field_on_one_line(self):
        data = self.node("sftp", sftp_password="my-password")
        for user in ("bad:name", "bad/name", "two words", "root"):
            data["node"]["sftp"]["sftp_user"] = user
            self.check_fails(data, "sftp_user")
        for pw in ("no:more", "two\nlines", "two\rlines"):
            data["node"]["sftp"] = {"sftp_password": pw}
            self.assertNotIn(pw, self.check_fails(data, "sftp_password"))
        for pw in ("ok $value", "$6$salt$hash:e"):
            data["node"]["sftp"] = {"sftp_user": "User.2", "sftp_password": pw}
            _, b = self.stack_of(data)
            self.assertEqual(b.files["kn-sftp/users.conf"][0].strip(), "User.2:%s:1000" % pw)

    def test_restic_uses_the_network_ca_only_when_given(self):
        data = dict(self.node("backup", server="https://backup.example.org"), seed="secrets/seed")
        for cert in (None, "ca.pem"):
            _, b = self.stack_of(dict(data, ca_cert=cert))
            script = b.files["kiwi/backup.sh"][0]
            self.assertEqual("--cacert /kiwi-ca/kiwiCA.crt" in script, bool(cert))
            self.assertEqual(":/kiwi-ca:ro" in script, bool(cert))

    def test_a_restore_keeps_the_talk_secrets_while_talk_is_off(self):
        data = dict(self.node("cloud", talk=False), seed="secrets/seed")
        data["node"]["modules"].append("backup")
        data["node"]["backup"] = {"server": "https://backup.example.org"}
        m, b = self.stack_of(data)
        held = b.files["kiwi/backup/secrets"][0].splitlines()
        for key in ("turn_secret", "signaling_secret"):
            self.assertEqual(m.module_settings["cloud"][key], machine.derive_secret(SEED, m.hostname, "cloud", key))
            self.assertTrue(any(line.startswith("cloud %s " % key) for line in held))

    def test_only_games_missing_a_required_password_need_the_seed(self):
        data = self.node("games", servers={"isle": {"game": "enshrouded"}, "lab": {"game": "abiotic-factor", "password": "given"}})
        _, b = self.stack_of(data)
        self.assertIn("ServerPassword=given", b.compose["services"]["kn-game-lab"]["environment"])
        del data["node"]["games"]["servers"]["lab"]["password"]
        with self.assertRaisesRegex(KiwiError, "seed"):
            self.stack_of(data)
