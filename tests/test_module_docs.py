"""Try the settings from the module table and compare its choices with the rendered stack."""
import os
import re
import sys
import unittest

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
from kiwimodules import modules  # noqa: E402


class TestModuleDocs(unittest.TestCase):
    client = {"vpn_provider": "mullvad", "wireguard_private_key": "test", "wireguard_addresses": "10.66.1.2/32"}

    @classmethod
    def setUpClass(cls):
        cls.ms = modules.discover()
        cls.renderer = modules.Renderer(cls.ms)
        with open(os.path.join(ROOT, "docs", "modules.md")) as f:
            cls.guide = f.read()
        table = cls.guide.split("## Modules\n", 1)[1].split("\n###", 1)[0]
        cls.rows = {name: (set(roles.split(", ")), description)
                    for name, roles, description in re.findall(r"^\| `([\w-]+)` \| (.*?) \| (.*?) \|$", table, re.M)}

    def example(self, name, key):
        for snippet in self.rows[name][1].split("`")[1::2]:
            if snippet.startswith(key + ":"):
                return yaml.safe_load(snippet)
        return {}

    def master(self, config, at_home=False):
        spec = modules.StackSpec("master", "gate.home", list(config), vpn_ip="10.8.0.1", module_config=config, at_home=at_home)
        return self.renderer.render(spec)

    def test_modules_and_profiles(self):
        self.assertEqual(set(self.rows), set(self.ms.names()))
        for name, (roles, _) in self.rows.items():
            self.assertEqual(roles, set(self.ms.get(name).node_types), name)

    def test_nextcloud_sharing_address_uses_the_account_id(self):
        section = self.guide.split("## Nextcloud and the accounts\n", 1)[1].split("\n## ", 1)[0]
        self.assertIn("Federated Cloud ID", section)
        self.assertIn("Personal settings", section)
        self.assertIn("Sharing", section)
        self.assertRegex(section, r"`[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}@cloud\.example\.org`")
        self.assertNotIn("name@cloud", section.lower())

    def test_onion_connection(self):
        def onion(settings, home=False, client=False):
            config = {"onion": settings}
            if client:
                config["vpn-client"] = self.client
            return self.master(config, home).compose["services"]["km-onion"]

        direct = self.example("onion", "without_vpn")
        self.assertIn("networks", onion({}))
        self.assertEqual(onion({}, home=True)["network_mode"], "none")
        self.assertIn("networks", onion(direct, home=True))
        self.assertEqual(onion(direct, client=True)["network_mode"], "service:km-vpn-client")

    def test_wireguard_server(self):
        module = self.ms.get("vpn-server")
        self.assertFalse({"wg_easy", "wg_password", "wg_hostname", "ui_traffic_stats"} & {s.key for s in module.settings})
        self.assertEqual(module.listen_ports, ["51820/udp"])
        settings = self.example("vpn-server", "server_config")
        self.assertEqual(settings, {"server_config": "secrets/gate.conf"})
        bundle = self.master({"vpn-server": settings})
        self.assertEqual(bundle.urls, [])
        server = bundle.compose["services"]["km-vpn-server"]
        self.assertIn("KIWI_WG=plain", server["environment"])
        self.assertEqual(server["ports"], ["51820:51820/udp"])
        with open(os.path.join(ROOT, ".github", "workflows", "wireguard-image.yml")) as f:
            tag = yaml.safe_load(f)["env"]["TAG"]
        self.assertEqual(server["image"], "ghcr.io/derlocke-ng/wireguard:" + tag)

    def test_jabber_sign_up(self):
        for settings, access, ways in [({}, "deny", "invites,requests"),
                                       (self.example("xmpp", "registration"), "allow", "invites,requests,captcha")]:
            bundle = self.master({"vpn-server": {}, "xmpp": settings})
            command = bundle.compose["services"]["km-xmpp-join"]["command"]
            self.assertEqual(command[command.index("--ways") + 1], ways)
            conf = yaml.safe_load(bundle.files["km-xmpp/ejabberd.yml"][0])
            self.assertEqual(conf["access_rules"]["register"], [{"deny": "admin"}, {"allow": "all"}] if access == "allow" else {"deny": "all"})
            self.assertTrue(conf["modules"]["mod_register"]["captcha_protected"])
            self.assertRegex(bundle.files["km-nginx/nginx.conf"][0], r"location \^~ /register \{\s+return 302 /join;")

    def test_image_tags_in_release_notes(self):
        with open(os.path.join(ROOT, "CHANGELOG.md")) as f:
            release = f.read().split("## 0.174.0 ", 1)[1].split("\n## ", 1)[0]
        catalog = next(s.default for s in self.ms.get("games").settings if s.key == "catalog")
        games = {"eula": True, "servers": {name: {"game": name, "port": 20000 + i * 100} for i, name in enumerate(catalog)}}
        spec = modules.StackSpec("node", "play.home", ["vault", "games"], vpn_ip="10.8.0.2", module_config={"games": games, "vpn-client": self.client})
        services = self.renderer.render(spec).compose["services"]
        tags = {services[name]["image"].rsplit(":", 1)[1] for name in ["kn-vault"] + ["kn-game-" + g for g in catalog]}
        # A later release may pin any of these images.
        moving = {tag for tag in tags if "latest" in tag or tag == "stable"}
        self.assertFalse(moving.difference(release.split("`")[1::2]))


class ActionsOfOthers(unittest.TestCase):
    def test_each_is_one_commit(self):
        """A tag can be moved to other code by whoever owns it; these programs see what publishes our images."""
        folder = os.path.join(ROOT, ".github", "workflows")
        for name in sorted(os.listdir(folder)):
            with open(os.path.join(folder, name), encoding="utf-8") as f:
                for used in re.findall(r"(?m)^\s*(?:- )?uses: *([^\s#]+)", f.read()):
                    with self.subTest(workflow=name, uses=used):
                        self.assertTrue(used.startswith("./") or re.search(r"@[0-9a-f]{40}$", used), "not a commit: tools of others stand as a commit, "
                                        "with the version beside it")
