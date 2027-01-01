"""Access policies, including first-match order. Run with unittest discover -s tests.

Use the renderer's template contexts so a single switch can be varied without
changing the other modules. Where possible also install the rendered rules in
a fresh network namespace. Never run a whole host startup script.
"""
import ipaddress
from itertools import product
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
sys.path.insert(0, str(ROOT / "tests"))
from kiwimodules import modules  # noqa: E402
from vpn_start import as_commands, function  # noqa: E402

MESH = "10.8.0.0/16"
STACK = "172.20.0.0/24"
MASTER = "10.8.0.1"
NODE = "10.8.0.9"
RECORDS = [(MASTER, "gate.home"), (NODE, "box.home"), (NODE, "notes.home")]
PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16"]


def group(n, **settings):
    return dict(subnet=f"10.8.{n}.0/24", **settings)


def lines(text, prefix):
    return [s.strip() for s in text.splitlines() if s.strip().startswith(prefix)]



class Chain:
    """The rules of groups.rules as the kernel walks them: from the top, the first that fits (new connections only)."""
    def __init__(self, text):
        self.rules, self.of = {"IN": [], "FWD": []}, {}
        for line in text.splitlines():
            if not line.startswith("-A KIWI_GROUPS_"):
                continue
            words, rule, no = line.split(), {}, False
            for i, w in enumerate(words[2:], 2):
                if w == "!":
                    no = True
                elif w.startswith("-") and i + 1 <= len(words) and w not in ("-m", "--syn"):
                    rule[w], no = (words[i + 1], no), False
                elif w == "--syn":
                    rule[w], no = (True, no), False
            self.rules[words[1].rpartition("_")[2]].append(rule)

    def lets(self, src, dst, port=0, out="wg0", proto="tcp", mark=0):
        """Does a new connection get through these rules? What falls off their end does."""
        chain = "IN" if dst == MASTER else "FWD"
        if (chain, src) not in self.of:         # (its own rules only: most of them are about others)
            self.of[chain, src] = [r for r in self.rules[chain] if "--ctstate" not in r and (
                "-s" not in r or ipaddress.ip_address(src) in ipaddress.ip_network(r["-s"][0]))]
        seen = {"-p": proto, "--dport": str(port), "-o": out, "--mark": str(mark), "--icmp-type": "echo-request", "--syn": True}
        for rule in self.of[chain, src]:
            for key, (value, no) in rule.items():
                if key in ("-j", "-s"):
                    continue
                if key == "-d":
                    fits = ipaddress.ip_address(dst) in ipaddress.ip_network(value)
                else:
                    fits = seen[key] == value
                if fits == no:
                    break
            else:
                return rule["-j"][0] != "DROP"
        return True


class SeveralGroups(unittest.TestCase):
    """A device in several VPN groups (kiwi-server backlog 685): what they give is added up, what one blocks is blocked."""
    NODE2 = "10.8.0.11"
    LINKS = {"plain": dict(mesh="10.30.0.0/16", public_key="A" * 44, endpoint="a.example:51822"),
             "moved": dict(mesh="10.8.0.0/16", public_key="B" * 44, endpoint="b.example:51822", domain="moved", dns="10.8.0.1",
                           seen_as=dict(mesh="10.40.0.0/16", domain="moved", dns="10.40.0.1", link="10.8.255.254"))}
    GIVES = {
        "nothing": dict(reach=[], peers=False, internet=False), "net": dict(reach=[], peers=False),
        "apps": dict(reach=["apps"]), "alone": dict(reach=["all"], peers=False, internet=False),
        "all": dict(reach=["all"]), "admin": dict(reach=["all"], admin=True), "pages": dict(reach=[], admin=True, internet=False, peers=False),
        "box": dict(reach=["box", "gate:22"], peers=False), "notes": dict(reach=["notes.box", "other:8000"], internet=False),
        "links": dict(reach=["plain", "moved"], peers=False, internet=False), "range": dict(reach=["10.8.0.8/30", "nodes"], internet=False)}
    BLOCKS = {
        "b-all": ["all"], "b-box": ["box"], "b-port": ["box:22", "gate:22"], "b-apps": ["apps"], "b-nodes": ["nodes"], "b-master": ["gate"],
        "b-net": ["internet"], "b-peers": ["peers"], "b-admin": ["admin"], "b-links": ["plain", "moved"], "b-address": ["10.8.0.8/30"]}

    def render(self, **kw):
        kw.setdefault("federation", self.LINKS)
        self.assertTrue(modules._vpn_links(kw["federation"], MESH), "module.yaml refuses this fixture")
        records = RECORDS[:2] + [(NODE, "notes.box.home"), (self.NODE2, "other.home")]
        got = AccessRules.render(AccessRules, "vpn-server/groups.rules", dns_records=records, has_xmpp=True, **kw)
        return Chain(got), got

    @classmethod
    def setUpClass(cls):
        AccessRules.setUpClass()

    def packets(self):
        for port in (53, 80, 443, 22, 5222, 9050):
            yield MASTER, port, "wg0", "tcp", 0
        for ip in (NODE, self.NODE2, "10.8.77.7"):
            for port in (22, 80, 443, 8000):
                yield ip, port, "wg0", "tcp", 0
            yield ip, 0, "wg0", "icmp", 0
        yield "10.30.0.9", 443, "wg-fed", "tcp", 0
        yield NODE, 443, "wg-fed", "tcp", 302               # the partner whose addresses are ours too
        for to in ("1.1.1.1", "172.20.0.9", "192.168.1.1"):
            yield to, 443, "eth0", "tcp", 0

    def test_two_groups_are_the_sum_less_what_one_blocks(self):
        """Every pair of the groups above: a device in both reaches exactly what one of them gives and none blocks."""
        groups, n = {}, 10
        for name, g in list(self.GIVES.items()) + [(b, dict(self.GIVES["admin"], block=w)) for b, w in self.BLOCKS.items()]:
            groups[name], n = dict(g, subnet="10.8.%d.0/24" % n), n + 1
        groups.update({b + "-only": dict(reach=[], peers=False, internet=False, block=w, subnet="10.8.%d.0/24" % (n + i))
                       for i, (b, w) in enumerate(self.BLOCKS.items())})
        pairs = [(a, b) for a in self.GIVES for b in self.GIVES if a < b] + [(a, b + "-only") for a in self.GIVES for b in self.BLOCKS]
        names = {"d%d" % i: list(p) for i, p in enumerate(pairs)}
        ips = {d: "10.8.10.%d" % (i + 1) for i, d in enumerate(names)}          # (all of them in the range of "nothing")
        for exits in (True, False):
            chain, _ = self.render(groups=groups, member_of=names, device_ips=ips, has_vpn_client=exits)
            first = {g: "10.8.%d.200" % (10 + i) for i, g in enumerate(groups)}
            for d, (a, b) in names.items():
                for to, port, out, proto, mark in self.packets():
                    def lets(src):
                        return chain.lets(src, to, port, out, proto, mark)
                    # (a linked network that a group names is not the Internet: blocked by its own name. "all" gives it with the Internet only)
                    blocked = b.endswith("-only") and not lets(first[b[:-5]]) and not (a + b == "linksb-net-only" and out == "wg-fed")
                    want = (lets(first[a]) or lets(first[b])) and not blocked
                    if port == 53 and to == MASTER:
                        want = True
                    self.assertEqual(lets(ips[d]), want, "%s + %s to %s:%s %s %s, vpn-client %s" % (a, b, to, port, proto, out, exits))

    def test_a_block_counts_in_one_group_too(self):
        chain, text = self.render(groups={"office": group(1, reach=["all"], block=["box", "other:22"])})
        self.assertEqual([chain.lets("10.8.1.5", *x) for x in ((NODE, 443), (self.NODE2, 22), (self.NODE2, 443), ("1.1.1.1", 443, "eth0"))],
                         [False, False, True, True])
        self.assertIn("blocked box, other:22", text)

    def test_no_group_is_nothing_and_a_device_from_before_keeps_everything(self):
        chain, _ = self.render(groups={"family": group(5, reach=["apps"])}, no_group_subnet="10.8.239.0/24",
                               member_of={"off": []}, device_ips={"off": "10.8.0.40"})
        for src in ("10.8.239.7", "10.8.0.40"):
            self.assertEqual([chain.lets(src, *x) for x in ((MASTER, 53), (MASTER, 443), (NODE, 443), ("10.8.5.9", 22), ("1.1.1.1", 443, "eth0"))],
                             [True, False, False, False, False], src)
        self.assertTrue(chain.lets("10.8.0.41", NODE, 22))

    def test_the_way_to_the_internet_of_the_first_group_that_names_one(self):
        """A linked network is the exit of some groups: a device in them goes by it, one whose other group names a master first does not."""
        links = {"plain": dict(self.LINKS["plain"], exit=["staff"])}
        groups = {"family": group(5, reach=["apps"]), "staff": group(6, reach=["apps"]), "far": group(7, reach=["apps"], exit="gate2")}
        got = modules.vpn_devices(groups, {"a": ["family", "staff"], "b": ["far", "staff"], "c": ["staff", "far"]},
                                  {"a": "10.8.5.4", "b": "10.8.6.1", "c": "10.8.6.3"}, links)
        self.assertEqual([got["device." + d]["exit"] for d in "abc"], ["", "gate2", ""])
        left = [ipaddress.ip_network(x) for x in got["staff"]["leaves"]]
        inside = {a: any(ipaddress.ip_address(a) in x for x in left) for a in ("10.8.5.4", "10.8.6.1", "10.8.6.3", "10.8.6.200", "10.8.5.5")}
        self.assertEqual(inside, {"10.8.5.4": True, "10.8.6.1": False, "10.8.6.3": True, "10.8.6.200": True, "10.8.5.5": False})
        start = AccessRules.render(AccessRules, "vpn-server/start.sh", groups=groups, federation=links, member_of={"b": ["far", "staff"]},
                                   device_ips={"b": "10.8.6.1"})
        self.assertIn("rule 111 iif wg0 from 10.8.6.0/32 table 202", start)
        self.assertNotIn("from 10.8.6.0/24 table 202", start)

    def test_start_sh_changes_only_for_who_is_an_admin(self):
        """start.sh is no live file: another text restarts everybody's VPN. A device's groups are in it only where it needs them."""
        groups = {"family": group(5, reach=["apps"]), "staff": group(6, reach=["box"]), "devices": group(3, reach=["all"], admin=True)}

        def start(**member_of):
            return AccessRules.render(AccessRules, "vpn-server/start.sh", groups=groups, member_of=member_of, unlock_tunnels=["61005"],
                                      device_ips={"a": "10.8.5.4", "b": "10.8.3.4", "c": "10.8.0.40"})
        plain = start()
        self.assertEqual(start(a=["family", "staff"]), plain)
        self.assertEqual(start(b=["devices", "staff"]), plain)
        up = start(a=["family", "devices"])
        self.assertIn("filter -A KIWI_SHUT_WHO -s 10.8.5.4/32 -j KIWI_SHUT_MAY", up)
        self.assertIn("filter -A KIWI_SHUT_MAY -s 10.8.5.4/32 -d 10.8.0.0/16 -j ACCEPT", up)
        self.assertIn("nat -A KIWI_PREROUTING -i wg0 -s 10.8.5.4/32 -d 10.8.240.0/20 -p tcp --dport 22 -j KIWI_BOOT", up)
        down = lines(start(b=["family"]), ("filter -A KIWI_SHUT_MAY -s 10.8.3.", "nat -A KIWI_BOOT"))
        self.assertEqual(down[0], "filter -A KIWI_SHUT_MAY -s 10.8.3.4/32 -j DROP")
        self.assertIn("nat -A KIWI_BOOT -s 10.8.3.4/32 -j RETURN", down)
        self.assertLess(down.index("nat -A KIWI_BOOT -s 10.8.3.4/32 -j RETURN"), next(i for i, x in enumerate(down) if "DNAT" in x))
        self.assertIn("filter -A KIWI_GROUPS_FWD -i wg0 -s 10.8.0.40/32 -j KIWI_SHUT", start(c=["family"]))     # (from before, in no group)

    def test_device_and_block_settings_are_checked_before_render(self):
        for settings, reason in [
                (dict(device_ips=["bad"]), "mapping"),
                (dict(device_ips={"a": NODE + "/32"}), "device_ips"),
                (dict(member_of={"a": [], "b": []}, device_ips={"a": NODE, "b": NODE}), "device_ips"),
                (dict(member_of={"a": []}, device_ips={"a": NODE}, groups={"device.a": group(3)}), "device.a"),
                (dict(no_group_subnet="bad"), "no_group_subnet"),
                (dict(groups={"a": group(3)}, no_group_subnet="10.8.3.0/25"), "no_group_subnet"),
                (dict(groups={"a": group(3, block=["box:022"])}), "block"),
                (dict(groups={"a": group(3, block=["gate:53"])}), "DNS")]:
            spec = modules.StackSpec("master", "gate.home", ["vpn-server"], domain="home", dns_records=RECORDS,
                                     module_config={"vpn-server": settings})
            with self.subTest(settings=settings), self.assertRaisesRegex(modules.KiwiError, reason):
                AccessRules.renderer.vpn_open(spec)

    def test_a_removed_machine_and_a_device_without_an_address_stop_no_apply(self):
        """kiwi-server checks a member before it knows its address, and a machine can go while a group still blocks it."""
        chain, _ = self.render(groups={"a": group(3, block=["gone", "gone:22", "gone.home", "box:22"])}, member_of={"late": ["a"]}, device_ips={})
        self.assertFalse(chain.lets("10.8.3.1", NODE, 22))
        self.assertTrue(chain.lets("10.8.3.1", NODE, 23))

    def test_a_port_block_covers_both_protocols_here_and_on_a_node(self):
        groups = dict(full=group(3), careful=group(4, reach=[], block=["box:19132", "gate:19132"]))
        chain, _ = self.render(groups=groups, member_of={"a": list(groups)}, device_ips={"a": "10.8.3.1"})
        for dst, proto in product((MASTER, NODE), ("tcp", "udp")):
            with self.subTest(dst=dst, proto=proto):
                self.assertFalse(chain.lets("10.8.3.1", dst, 19132, proto=proto))
                self.assertTrue(chain.lets("10.8.3.1", dst, 19133, proto=proto))

    def test_block_peers_keeps_nodes_and_addresses_outside_the_mesh(self):
        for net in (NODE + "/32", "10.8.0.8/30", "10.0.0.0/8"):
            with self.subTest(net=net):
                chain, _ = self.render(groups={"a": group(3, reach=[net], block=["peers"], internet=False)})
                self.assertTrue(chain.lets("10.8.3.1", NODE, 22))
                self.assertFalse(chain.lets("10.8.3.1", "10.8.0.10", 22))
                self.assertEqual(chain.lets("10.8.3.1", "10.5.0.1", 22), net == "10.0.0.0/8")

    def test_a_blocked_internet_wins_over_an_address_of_another_group(self):
        for reach in ("1.1.1.1", "1.1.1.0/24", "0.0.0.0/0"):
            for block in (["internet"], ["internet", "peers"]):
                with self.subTest(reach=reach, block=block):
                    groups = dict(ext=group(3, reach=[reach, "192.168.9.0/24"], internet=False), no=group(4, reach=[], block=block))
                    chain, _ = self.render(groups=groups, member_of={"d": list(groups)}, device_ips={"d": "10.8.3.5"})
                    self.assertTrue(chain.lets("10.8.3.6", "1.1.1.1", 443))
                    self.assertFalse(chain.lets("10.8.3.5", "1.1.1.1", 443))
                    self.assertTrue(chain.lets("10.8.3.5", "192.168.9.7", 443))      # (a LAN behind a machine is not the Internet)
                    self.assertEqual(chain.lets("10.8.3.5", "10.8.0.10", 22), "peers" not in block)

    def test_a_translated_link_does_not_take_local_peers(self):
        for mesh in (MESH, "10.8.0.0/15"):
            with self.subTest(mesh=mesh):
                link = dict(self.LINKS["moved"], mesh=mesh, seen_as=dict(self.LINKS["moved"]["seen_as"], mesh=mesh.replace("10.8.", "10.40.")))
                chain, _ = self.render(groups={"a": group(3, reach=["apps"])}, federation={"moved": link})
                self.assertTrue(chain.lets("10.8.3.1", "10.8.1.1", 22))
                self.assertFalse(chain.lets("10.8.3.1", "10.8.1.1", 22, "wg-fed", mark=301))
                if mesh.endswith("/15"):
                    self.assertFalse(chain.lets("10.8.3.1", "10.9.1.1", 22, "wg-fed", mark=301))

    def test_all_without_internet_grants_every_link_and_a_block_wins(self):
        """A group with everything reaches the linked networks too, with or without the Internet."""
        groups = dict(local=group(3, internet=False), net=group(4, reach=[]), named=group(5, reach=["moved"], internet=False),
                      closed=group(6, internet=False, block=["moved"]))
        chain, _ = self.render(groups=groups, member_of={"a": ["local", "net"], "b": ["local", "closed"]},
                               device_ips={"a": "10.8.3.1", "b": "10.8.3.3"})
        for src in ("10.8.3.1", "10.8.3.2", "10.8.3.3", "10.8.4.1", "10.8.5.1", "10.8.6.1"):
            self.assertEqual(chain.lets(src, NODE, 443, "wg-fed", mark=302), src in ("10.8.3.1", "10.8.3.2", "10.8.5.1"), src)

    def test_everything_reaches_a_link_inside_our_own_range(self):
        link = dict(self.LINKS["plain"], mesh="10.8.40.0/24")
        for internet in (True, False):
            with self.subTest(internet=internet):
                chain, _ = self.render(groups={"a": group(3, block=["peers"], internet=internet)}, federation={"plain": link})
                self.assertTrue(chain.lets("10.8.3.1", "10.8.40.5", 443, "wg-fed"))
                self.assertFalse(chain.lets("10.8.3.1", "10.8.40.5", 443))
                self.assertFalse(chain.lets("10.8.3.1", "10.8.4.5", 443))

    def test_a_link_exit_with_no_sources_is_not_everyone(self):
        for name, net in (("one", "10.8.6.1/32"), ("isolated", "10.8.6.0/31")):
            with self.subTest(name=name):
                settings = dict(isolated_subnet=net) if name == "isolated" else dict(groups={name: dict(subnet=net)})
                script = AccessRules.render(AccessRules, "vpn-server/start.sh", **settings, member_of={"off": []},
                                            device_ips={"off": "10.8.6.1"}, federation={"plain": dict(self.LINKS["plain"], exit=[name])})
                selected = ["10.8.6.0/32"] if name == "isolated" else []
                self.assertEqual(lines(script, "way peer rule 111"), [f"way peer rule 111 iif wg0 from {s} table 202 || return 1" for s in selected])
                exit_rules = script.split("# a linked network is the exit:")[1].split("# clients never reach")[0]
                self.assertEqual(lines(exit_rules, "filter -A KIWI_FORWARD -i wg0"),
                                 [f"filter -A KIWI_FORWARD -i wg0 -s {s} -o eth0 ! -d {STACK} -j DROP" for s in selected])

    def test_the_settings_are_checked(self):
        rules = {r["error"][:9]: r["when"] for r in __import__("yaml").safe_load(
            (ROOT / "modules/vpn-server/module.yaml").read_text())["validate"] if r["error"].startswith("member_of")}
        bad = AccessRules.renderer.env.compile_expression(rules["member_of"])
        groups = {"family": {}, "staff": {}}
        for value, wrong in (({}, False), (None, False), ({"a": []}, False), ({"a": ["family", "staff"]}, False), ({"a": ["gone"]}, True),
                             ({"a": "family"}, True), ({"a": ["family", "family"]}, True), ({"a b": []}, True), (["a"], True)):
            self.assertEqual(bool(bad(member_of=value, groups=groups)), wrong, value)


class AccessRules(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        cls.renderer = modules.Renderer()
        cls.env = dict(os.environ, PATH=os.environ["PATH"] + ":/usr/sbin:/sbin")
        cls.netns = all(shutil.which(x, path=cls.env["PATH"]) for x in ("unshare", "iptables", "iptables-restore"))
        if cls.netns:
            cls.netns = subprocess.run(["unshare", "-Urn", "iptables", "-S"], env=cls.env,
                                       capture_output=True).returncode == 0

    def render(self, path, **changes):
        context = dict(hostname="gate.home", domain="home", mesh_subnet=MESH, mesh_subnets=[MESH],
                       docker_subnet=STACK, docker_gateway="172.20.0.1", container_ip="172.20.0.2",
                       vpn_client_ip="172.20.0.3", proxy_ip="172.20.0.4", vpn_ip=NODE,
                       server_ip=MASTER, wg_subnet="10.8.0.0/24", wg_mtu=1380,
                       site_port=51830, ssh_port=22, has_dns=True, has_reverse_proxy=True, has_tor=True,
                       module_config={k: dict(network_mode="vpn-server") for k in ("dns", "tor", "reverse-proxy")},
                       dns_records=RECORDS, groups={}, isolated_allow=[],
                       unlock_relay={}, unlock_public={}, local_rings={}, federation={}, federation_port=51822,
                       home_port=51826, relay_names=[], modules=[], runtime="podman")
        if path.startswith("reverse-proxy/"):
            context["running"] = {"fail2ban": {}}
        context.update(changes)
        if path.startswith("gateway/"):
            for k, v in self.renderer.ms.get("gateway").derived.items():
                context[k] = self.renderer.render_text(v, dict(dict(vpn_subnet="", lan_groups=[]), **context), k).strip()
        context["mesh_ips"] = sorted({ip for ip, _ in context["dns_records"]})
        return self.renderer.render_text((ROOT / "modules" / (path + ".j2")).read_text(), context, path)

    def start(self, **kw):
        shares = self.render("vpn-server/shares.rules", **kw) if kw.get("federation") else ""
        return as_commands(self.render("vpn-server/start.sh", **kw), shares)

    def groups(self, **kw):
        return self.render("vpn-server/groups.rules", **kw)

    def ordered(self, text, *parts):
        for part in parts:
            self.assertIn(part, text, f"missing or out of order: {part}")
            text = text.split(part, 1)[1]

    def kernel(self, script):
        # The capability probe is separate. Once it succeeds, any failure to
        # load a rule or to find it in the resulting chains fails the test.
        if self.netns:
            # start.sh's own chains: a load makes them, a command does not
            made = "".join(f"iptables -t {t} -N {c} 2>/dev/null || true\n" for t, c in sorted(
                {(t or "filter", c) for t, c in re.findall(r"(?m)^iptables (?:-t (\w+) )?-A (KIWI_\w+)", script)}
                | {(t or "filter", c) for t, c in re.findall(r"(?m)^iptables (?:-t (\w+) )?-A .* -j (KIWI_\w+)", script)}) if f"-N {c}\n" not in script)
            p = subprocess.run(["unshare", "-Urn", "sh", "-ec", made + script], env=self.env,
                               capture_output=True, text=True, timeout=20)
            self.assertEqual(p.returncode, 0, p.stderr + p.stdout)

    def test_peers_and_legacy_isolation(self):
        rules = self.groups(groups={"alone": group(1, peers=False, internet=False),
                                    "normal": group(2), "web": group(3, reach=["apps"], admin=True)},
                            isolated_subnet="10.8.4.0/24", isolated_allow=["10.8.6.7"], has_vpn_client=True)
        self.assertEqual(lines(rules, ("*", ":", "COMMIT")), [
            "*filter", ":KIWI_GROUPS_IN - [0:0]", ":KIWI_GROUPS_FWD - [0:0]", "COMMIT"])      # one table, one commit

        def forward(i):
            src = f"-s 10.8.{i}.0/24"
            return [s[len("-A KIWI_GROUPS_FWD "):].replace(src + " ", "")
                    for s in lines(rules, "-A KIWI_GROUPS_FWD ") if src in s]

        master = ["-d 10.8.0.1 -j ACCEPT"]
        alone = master + [f"-p icmp --icmp-type echo-{kind} -d {MESH} -j DROP" for kind in ("request", "reply")]
        deny_stack = [f"-o eth0 -d {STACK} -j DROP"]
        nodes = [f"-d {NODE} -j ACCEPT"]
        self.assertEqual(forward(1), alone + nodes + [f"-d {MESH} -j DROP", f"! -d {MESH} -j DROP"])
        self.assertEqual(forward(2), master + deny_stack)
        self.assertEqual(forward(3), master + [f"-d {NODE} -p tcp --dport {p} -j ACCEPT" for p in (80, 443)]
                         + [f"-d {NODE} -j DROP"] + deny_stack)
        self.assertEqual(forward(4), alone + nodes + ["-d 10.8.6.7 -j ACCEPT", f"-d {MESH} -j DROP"] + deny_stack)
        # Reload over a previous generation, with the chains still attached.
        self.kernel("iptables-restore --noflush <<'END'\n" + rules + "END\n"
                    "iptables -A FORWARD -j KIWI_GROUPS_FWD\n"
                    "iptables-restore --noflush <<'END'\n" + self.groups(groups={"normal": group(2)}) + "END\n"
                    "iptables -C FORWARD -j KIWI_GROUPS_FWD\n"
                    "iptables -S KIWI_GROUPS_FWD | grep -q 10.8.1.0 && exit 1\ntrue")

    def test_named_ports_and_addresses(self):
        # No record for the master itself. Its configured hostname still works.
        conf = {"dns": dict(network_mode="vpn-server", web_port=8181),
                "tor": dict(network_mode="vpn-server", socks_bind="localhost:auto")}
        rules = self.groups(module_config=conf, dns_records=[(MASTER, "control.home")] + RECORDS[1:] +
                            [("10.8.0.7", "other.home"), ("10.8.0.7", "notes.other.home")],
                            groups={"one": group(1, reach=["gate.home:8181", "notes"]),
                                    "two": group(2, reach=["gate", "gate:9050"], internet=False)})
        self.assertNotIn("-A KIWI_GROUPS_FWD -d 10.8.0.1 ", rules)
        self.assertIn("-s 10.8.1.0/24 -d 10.8.0.9 -p tcp --dport 443 -j ACCEPT", rules)
        self.assertNotIn("-s 10.8.1.0/24 -d 10.8.0.7 -p tcp", rules)
        tcp = lines(rules, "-A KIWI_GROUPS_IN -s 10.8.1.0/24 -p tcp")
        self.assertEqual([x.split("--dport ")[1] for x in tcp],
                         [f"{p} -j DROP" for p in (80, 443)] + [f"{p} -j ACCEPT" for p in (53, 8181)])   # localhost:auto has no VPN port
        self.assertEqual(lines(rules, "-A KIWI_GROUPS_IN -s 10.8.2.0/24"),
                         [f"-A KIWI_GROUPS_IN -s 10.8.2.0/24 -p tcp --dport {p} -j DROP"
                          for p in (80, 443, 8181)])
        self.kernel("iptables-restore --noflush <<'END'\n" + rules + "END")

    def test_group_hooks_and_admin_fallback(self):
        start = self.start(admin_from_mesh=False, exposed={"names": {"web.example.org": NODE}})
        self.ordered(start, f"-A POSTROUTING -s {MESH} -o eth0 -j MASQUERADE", f"-A POSTROUTING -s {STACK} -o wg0 -j MASQUERADE",
                     f"-A FORWARD -s {MESH} -d {STACK} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
                     f"-A FORWARD -s {MESH} -d {STACK} -j DROP",
                     "-A INPUT -i wg0 -j KIWI_GROUPS_IN", "-A FORWARD -j KIWI_GROUPS_FWD",
                     f"-i wg0 -s {NODE} -p tcp --dport 80 -j ACCEPT",
                     *[f"-A INPUT -i wg0 -p tcp --dport {p} -j DROP" for p in (80, 443, 8081)],
                     "-A INPUT -p udp -m udp --dport 51820 -j ACCEPT", "-A INPUT -p tcp -m tcp --dport 80 -j ACCEPT",
                     "-A FORWARD -i wg0 -j ACCEPT", "-A FORWARD -o wg0 -j ACCEPT", "\nRULES\n",
                     f"ip route replace {MESH} dev wg0", "load_groups", "while sleep 5", "locked change load_groups")
        self.assertNotIn("-A INPUT -i wg0 -p tcp", self.start(admin_from_mesh=True))
        rules = self.groups(groups={"quiet": group(1, reach=[], internet=False)})
        self.kernel("iptables-restore --noflush <<'END'\n" + rules + "END\n" +
                    "\n".join(lines(start, "iptables ")) + "\niptables -S FORWARD 1 | grep -q KIWI_CUT\niptables -S INPUT 1 | grep -q KIWI_CUT\n"
                    "iptables -S FORWARD 4 | grep -q KIWI_GROUPS_FWD\niptables -S INPUT 4 | grep -q KIWI_GROUPS_IN")

    def test_admin_and_boot_sources(self):
        start = self.start(dns_records=RECORDS + [(MASTER, "control.home")], unlock_tunnels=[61005],
                           module_config={"dns": dict(network_mode="vpn-server", web_port=8181)})
        self.assertIn("-A INPUT -i wg0 -p tcp --dport 8181 -j DROP", start)
        small = self.start(mesh_subnet="10.8.0.0/24", unlock_tunnels=[61005])
        self.assertNotIn("KIWI_BOOT", small)
        self.assertNotIn(" ! --dport 53", small)
        external = self.start(module_config={"dns": dict(network_mode="bridge", web_port=8181)})
        self.assertNotIn("--dport 8181 ", external)
        for proto in ("udp", "tcp"):
            self.assertIn(f"iptables -A INPUT -i wg0 -d 10.8.254.53 -p {proto} ! --dport 53 -j REJECT\n", start)
        phones = self.start(phones_subnet="10.9.0.0/16", phones_ip="10.9.0.1")
        self.ordered(phones, *[x for proto in ("udp", "tcp") for x in (f"PREROUTING ! -i wg0 -p {proto} --dport 53",
                                                                    f"OUTPUT -d 127.0.0.0/8 -p {proto} --dport 53")])
        self.assertFalse([x for x in lines(start, "iptables ") if x.endswith("-j KIWI_BOOT")])

    def test_boot_and_ticket_scope(self):
        start = self.start(home_key="enabled", other_master=dict(address="10.8.0.2"), admin_from_mesh=True,
                           unlock_tunnels=list(range(61001, 61017)))
        for iface, port, match in (("wg0", 51826, ""), ("wg-masters", 51827, "-m conntrack --ctstate DNAT ")):
            head = f"iptables -A INPUT -i {iface} -s {MESH} -p tcp --dport {port}"
            self.ordered(start, f"{head} --syn {match}-m hashlimit "
                         "--hashlimit-upto 60/min --hashlimit-burst 30 --hashlimit-mode srcip --hashlimit-name kiwi_home -j ACCEPT",
                         f"{head} ! --syn {match}-j ACCEPT", f"iptables -A INPUT -p tcp --dport {port} -j DROP")
        self.ordered(start, "-s 10.8.0.0/24 -d 10.8.240.0/20 -p tcp --dport 22 -j KIWI_BOOT",
                     "-A FORWARD -i wg0 -d 10.8.240.0/20 -p tcp -j REJECT",
                     "-A FORWARD -i wg0 -d 10.8.240.0/20 -j REJECT --reject-with icmp-port-unreachable")
        for batch in (range(61001, 61016), [61016]):
            ports = ",".join(map(str, batch))
            self.ordered(start, f"-o eth0 -d 172.20.0.1 -p tcp -m multiport --dports {ports} "
                         "-m conntrack --ctstate DNAT -j SNAT --to-source 172.20.0.2",
                         f"--dports {ports} -m conntrack --ctstate DNAT --ctorigdstport 22 -j ACCEPT")
        self.kernel("\n".join(s for s in lines(start, "iptables ") if "KIWI_BOOT" in s or "multiport" in s
                              or ("51826" in s or "51827" in s) and "KIWI_MASTERS" not in s))

    def test_the_server_keeps_the_images_firewall_choice(self):
        # A custom image can have nft commands alongside a legacy default. Our image has already tried the kernel.
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)
            for name in ("cat", "flock", "sha256sum", "awk", "grep", "date", "mv", "cp", "chmod", "rm", "sort", "bash"):
                (path / name).symlink_to(shutil.which(name))
            for name in ("ip", "sleep", "wg-quick", "iptables", "iptables-restore", "iptables-nft", "iptables-nft-restore", "kiwi-iptables"):
                (path / name).write_text('#!/bin/sh\necho "${0##*/} $*" >> calls\ncase "${0##*/} $*" in wg-quick*|sleep*|"ip rule del"*) exit 1 ;; esac\n')
                (path / name).chmod(0o755)
            (path / "wg0.conf").write_text("[Interface]\n")
            (path / "groups.rules").write_text("# groups:\n*filter\nCOMMIT\n")
            (path / "start.sh").write_text("echo start.sh $* >> calls\n")
            (path / "run").mkdir()

            def run(script):
                (path / "calls").write_text("")
                script = script.replace("/etc/wireguard/", "./").replace("/run/", "./run/").replace("/proc/1/fd/1", "./log")
                subprocess.run(["/bin/bash", "-c", script], cwd=d, env={"PATH": d}, timeout=5)
                return (path / "calls").read_text().splitlines()

            self.assertEqual(run(self.render("vpn-server/run.sh")), ["kiwi-iptables ", "start.sh closed", "wg-quick up ./wg0.conf"])
            for command, restore in (("iptables", "iptables-restore -w 5 --noflush"), ("iptables-nft", "iptables-nft-restore --noflush")):
                calls = [x for x in run(self.render("vpn-server/start.sh")) if x.startswith("iptables")]
                self.assertIn(restore, calls)
                self.assertTrue(all(x == restore or x.startswith(command + " ") for x in calls))
                (path / "kiwi-iptables").unlink(missing_ok=True)

    def test_page_names_and_reserved_ports(self):
        records = RECORDS + [(MASTER, "wiki.gate.home"), (NODE, "photos.box.home"), (NODE, "news.example.org")]
        rules = self.groups(dns_records=records, groups={
            "ports": group(1, reach=["gate:51821", "gate:80", "gate:443", "wiki.gate:22"]),
            "site": group(2, reach=["photos.box"]), "public": group(3, reach=["news.example.org"]),
            "whole": group(4, reach=["box.home"])})
        self.assertNotIn("-A KIWI_GROUPS_FWD -d ", rules)
        local = lines(rules, "-A KIWI_GROUPS_IN -s 10.8.1.0/24")
        self.assertEqual([x.split("--dport ")[1] for x in local if "--dport 51821 " in x], ["51821 -j ACCEPT"])
        for port in (80, 443):
            self.assertTrue(next(x for x in local if f"--dport {port} " in x).endswith("-j DROP"))
        self.assertFalse(any("--dport 22 " in x for x in local))
        for i in (2, 3):
            prefix = f"-A KIWI_GROUPS_FWD -s 10.8.{i}.0/24 -d {NODE}"
            self.assertEqual(lines(rules, prefix), [prefix + f" -p tcp --dport {p} -j ACCEPT" for p in (80, 443)]
                             + [prefix + " -j DROP"])
        self.assertIn(f"-s 10.8.4.0/24 -d {NODE} -j ACCEPT", rules)
        self.assertNotIn(f"-s 10.8.4.0/24 -d {NODE} -j DROP", rules)
        separate = self.groups(module_config={"tor": dict(network_mode="bridge"), "dns": dict(network_mode="bridge", web_port=8181)},
                               groups={"all": group(1, internet=False), "none": group(2, reach=[])})
        self.assertNotRegex(separate, r"--dport (9050|8181| )")
        self.kernel("iptables-restore --noflush <<'END'\n" + rules + "END")

    def test_relay_and_public_replies(self):
        start = self.start(has_vpn_client=True, has_xmpp=True, public_names=["chat.example.org"],
                           module_config={"xmpp": dict(xmpp_domain="example.org")},
                           unlock_relay={"7500": NODE + ":7501"}, local_rings={"home": 7502})
        self.ordered(start, "--dport 7500 -j DNAT --to-destination 10.8.0.9:7501",
                     "-o wg0 -d 10.8.0.9 -p tcp --dport 7501 -j SNAT --to-source 10.8.0.1", "--dport 7500 -j CONNMARK --set-mark 65",
                     "--dport 7501 -m conntrack --ctstate NEW -j KIWI_RELAY",
                     "--dport 7501 -m conntrack --ctstate NEW -j DROP",
                     "--dport 7502 -m conntrack --ctstate NEW -j KIWI_RELAY",
                     "--dport 7502 -m conntrack --ctstate NEW -j DROP",
                     "-i wg0 -m connmark --mark 65 -j CONNMARK --restore-mark", "-A FORWARD -o wg0 -j ACCEPT",
                     "/^Name:/", 'split(a, o, ".") != 4', "--hashlimit-mode srcip --hashlimit-name kiwi_relay",
                     "ip route replace default via 172.20.0.1 dev eth0 table 201", "ip rule add pref 110 fwmark 65 table 201",
                     "ip route replace default via 172.20.0.3", "while sleep 5", "|| relay_gate")
        prefix = "iptables -t mangle -A OUTPUT -p "
        self.assertEqual(lines(start, prefix), [
            prefix + f"{proto} --sport {port}{dest} -j MARK --set-mark 65"
            for proto, port, dest in [("udp", 51820, "")] +
            [("tcp", p, " ! -d " + MESH) for p in (80, 443, 5222, 5223, 5269, 7502)]])
        separate = self.start(has_vpn_client=True, has_xmpp=True,
                              module_config={"xmpp": dict(xmpp_domain="example.org", separate=True)})
        self.assertNotRegex(separate, "--sport (443|5222|5223|5269) ")
        self.kernel("\n".join(s for s in lines(start, "iptables ") if "KIWI_RELAY" in s
                              or "750" in s or "CONNMARK" in s or s.startswith(prefix)))

    def test_docker_web_ports_are_only_for_the_bridge_and_reply_through_it(self):
        for names in (dict(public_names=["chat.example.org"]), dict(exposed={"names": {"box.example.org": NODE}})):
            start = self.start(runtime="docker", has_vpn_client=True, **names)
            for port in (10080, 10443):
                self.ordered(start, f"-A INPUT ! -i eth0 -p tcp --dport {port} -j DROP", "-A INPUT -i wg0 -j KIWI_GROUPS_IN")
                self.assertIn(f"-A OUTPUT -p tcp --sport {port} ! -d {MESH} -j MARK --set-mark 65", start)
            self.kernel("\n".join(s for s in lines(start, "iptables ") if "10080" in s or "10443" in s))
        for start in (self.start(runtime="docker", has_vpn_client=True), self.start(public_names=["chat.example.org"])):
            self.assertNotRegex(start, "10080|10443")

    def test_federation_entry_and_exit(self):
        partner = {"endpoint": "198.51.100.9", "public_key": "KEY", "mesh": "10.10.0.0/16",
                   "from": [], "share": ["notes", "box:22"], "internet": True}
        start = self.start(federation={"away": partner})
        self.ordered(start, "-A FORWARD -i wg-fed -j KIWI_FED",
                     "-A KIWI_FED -m conntrack --ctstate ESTABLISHED,RELATED --ctdir REPLY -j ACCEPT",
                     *[f"-A KIWI_FED -s 10.10.0.0/16 -d {NODE} -p tcp --dport {p} -j ACCEPT" for p in (443, 22)],
                     "-A KIWI_FED_OUT -j ACCEPT", "-A KIWI_FED -s 10.10.0.0/16 -j KIWI_FED_OUT", "-A KIWI_FED -j DROP")
        self.ordered(start, "-A INPUT -i wg0 -p tcp --dport 51824 -j DROP",
                     "-A INPUT -i wg-fed -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
                     "-A INPUT -i wg-fed -p udp --dport 53 -j ACCEPT",
                     "-A INPUT -i wg-fed -p tcp --dport 53 -j ACCEPT",
                     "-A INPUT -i wg-fed -p tcp --dport 51824 -j ACCEPT", "-A INPUT -i wg-fed -j DROP")
        self.ordered(start, "ip link del wg-fed", "ip link add wg-fed", "ip link set wg-fed mtu 1380 up", "ip route replace 10.10.0.0/16 dev wg-fed")
        self.assertEqual(lines(start, "iptables -A KIWI_FED_OUT "), [
            f"iptables -A KIWI_FED_OUT -d {net} -j RETURN" for net in PRIVATE + ["127.0.0.0/8", "224.0.0.0/3"]]
            + ["iptables -A KIWI_FED_OUT -j ACCEPT"])
        exit_script = self.start(federation={"away": dict(partner, internet=False, exit=True)})
        self.ordered(exit_script, f"-i wg0 -o eth0 ! -d {STACK} -j DROP", "-t nat -A KIWI_FED_SNAT -d 10.10.0.0/16 -j RETURN",
                     "KIWI_FED_SNAT -j SNAT --to-source 10.8.0.1", "-o wg-fed -j KIWI_FED_SNAT")
        self.ordered(exit_script, f"ip route replace throw {STACK} table 202",
                     "ip route replace default dev wg-fed table 202", "ip rule add pref 111 iif wg0 table 202")
        self.assertNotIn("/proc/sys/net", exit_script)       # (read-only in the container: the compose file sets it)
        for script in (start, exit_script):
            self.kernel("\n".join(lines(function(script, "fed_rules"), "iptables ")) +
                        "\niptables -S KIWI_FED 1 | grep -q ESTABLISHED")

        isolated = self.start(federation={"away": dict(partner, internet=False, exit=["isolated"])},
                              isolated_subnet="10.8.7.0/24")
        self.assertIn(f"-i wg0 -s 10.8.7.0/24 -o eth0 ! -d {STACK} -j DROP", isolated)

    def test_the_link_jumps_and_shares_come_before_the_last_drop(self):
        partner = dict(endpoint="away.example.org", public_key="KEY", mesh="10.10.0.0/16", dns="10.10.0.1")
        flags = (False, True)
        for translated, second, client, internet, share, leave in product(flags, flags, flags, flags, ([], ["box:22"]), (False, True, ["family"])):
            with self.subTest(translated=translated, second=second, client=client, internet=internet, share=share, leave=leave):
                seen = {"mesh": "10.210.0.0/16", "link": "10.8.255.254"} if translated else {}
                other = dict(name="two", address="10.8.0.2") if second else None
                link = dict(partner, share=share, seen_as=seen, exit=leave, internet=internet)
                start = self.start(federation={"away": link}, translated=translated, other_master=other,
                                   groups={"family": group(5)}, has_vpn_client=client)
                commands = lines(start, "iptables ")
                jump = commands.index("iptables -A FORWARD -i wg-fed -j KIWI_FED")
                self.assertLess(jump, commands.index("iptables -A INPUT -i wg-fed -j DROP"))
                self.assertLess(jump, commands.index("iptables -A KIWI_FED -j DROP"))
                if other:       # the link to the other master first: nothing of a linked network goes into it
                    self.assertLess(commands.index("iptables -A FORWARD -o wg-masters -j KIWI_MASTERS"), jump)
                fed = lines(start, "iptables -A KIWI_FED ")
                self.assertEqual(fed[-1], "iptables -A KIWI_FED -j DROP")
                self.assertEqual(fed.count(fed[-1]), 1)
                self.assertEqual(f"iptables -A KIWI_FED -s 10.10.0.0/16 -d {NODE} -p tcp --dport 22 -j ACCEPT" in fed[:-1], bool(share))
                self.assertEqual("iptables -A KIWI_FED -s 10.10.0.1 -j KIWI_FED_OUT" in fed[:-1], internet)
        self.assertNotIn("-j KIWI_FED", self.start())

    def test_link_name_resolution(self):
        # A page may live on a different node than the suffix suggests.
        records = RECORDS + [("10.8.0.8", "shop.home"), (NODE, "photos.shop.home"), (NODE, "news.example.org"),
                             (NODE, "chat.box.home"), ("10.8.0.8", "files.box"),
                             ("10.8.0.8", "notes.shop.home"), ("10.8.0.7", "bare")]
        partner = {"endpoint": "198.51.100.9", "public_key": "KEY", "mesh": "10.10.0.0/16",
                   "share": ["notes", "photos.shop", "news.example.org", "chat", "bare", "box", "files.box"]}
        start = self.start(federation={"away": partner}, dns_records=records)
        prefix = "iptables -A KIWI_FED -s 10.10.0.0/16 -d "
        self.assertEqual(lines(start, prefix), [prefix + addr + " -j ACCEPT" for addr in
                         ["10.8.0.9 -p tcp --dport 443"] * 4 + ["10.8.0.7", NODE, "10.8.0.8 -p tcp --dport 443"]])
        # files.box is an exact public name even though box.home is also a machine.
        rules = self.groups(groups={"site": group(1, reach=["photos.shop"]), "files": group(2, reach=["files.box"]),
                                    "machine": group(3, reach=["bare"]), "short": group(4, reach=["chat"])},
                            dns_records=records)
        self.assertIn("-s 10.8.3.0/24 -d 10.8.0.7 -j ACCEPT", rules)
        short = f"-A KIWI_GROUPS_FWD -s 10.8.4.0/24 -d {NODE}"
        self.assertEqual(lines(rules, short), [short + f" -p tcp --dport {p} -j ACCEPT" for p in (80, 443)]
                         + [short + " -j DROP"])
        self.assertIn("-s 10.8.2.0/24 -d 10.8.0.8 -p tcp --dport 443 -j ACCEPT", rules)
        self.assertIn("-s 10.8.1.0/24 -d 10.8.0.9 -p tcp --dport 443 -j ACCEPT", rules)
        self.kernel("iptables-restore --noflush <<'END'\n" + rules + "END\n" +
                    "\n".join(lines(function(start, "fed_rules"), "iptables ")))

    def test_translated_link_marks(self):
        p = {"endpoint": "198.51.100.9", "public_key": "KEY", "mesh": MESH,
             "seen_as": dict(mesh="10.208.0.0/16", link="10.8.255.254"), "as": "10.8.255.1"}
        start = self.start(federation={"away": p}, translated=True)
        self.ordered(start, "-i wg0 -p tcp --dport 5353 -j DROP", "-i wg0 -p udp --dport 5353 -j DROP",
                     *[x for hook in ("PREROUTING", "OUTPUT") for x in (f"-t mangle -A {hook} -d 10.208.0.0/16 -j CONNMARK --set-mark 301",
                                                                       f"-t nat -A {hook} -d 10.208.0.0/16 -m mark --mark 301 -j NETMAP --to {MESH}")],
                     f"-i wg-fed -s {MESH} -m conntrack --ctstate NEW -j CONNMARK --set-mark 301",
                     "-A PREROUTING ! -i wg-fed -m connmark --mark 301 -j MARK --set-mark 301",
                     "-A OUTPUT -m connmark --mark 301 -j MARK --set-mark 301",
                     "-o wg0 -m connmark --mark 301 -j SNAT --to-source 10.8.255.1",
                     "ip route replace default dev wg-fed table 301", "ip rule add pref 90 fwmark 301 table 301",
                     "ip rule add pref 100 lookup local", "ip rule del pref 0 lookup local")
        self.assertNotIn("/proc/sys/net", start)
        rules = self.groups(federation={"away": p}, groups={"default": group(1)})
        self.assertIn(f"-s 10.8.1.0/24 -o wg-fed -d {MESH} -m connmark ! --mark 301 -j DROP", rules)
        self.kernel("iptables-restore --noflush <<'END'\n" + rules + "END\n" +
                    "\n".join(lines(start, ("iptables -t mangle -A PREROUTING", "iptables -t mangle -A OUTPUT"))))

    def test_a_group_inside_another_keeps_its_translated_link(self):
        """The group listed first decides for its devices, also when the one around it reaches nothing."""
        p = {"endpoint": "198.51.100.9", "public_key": "KEY", "mesh": MESH, "domain": "away", "dns": "10.8.0.1",
             "seen_as": dict(mesh="10.208.0.0/16", link="10.8.255.254"), "as": "10.8.255.1"}
        rules = self.groups(federation={"away": p}, groups={
            "kids": dict(subnet="10.8.6.128/25", reach=["away"]), "friends": dict(subnet="10.8.6.0/24", reach=[])}).splitlines()
        mine = [r for r in rules if "-o wg-fed" in r and "10.8.6." in r and MESH in r]
        self.assertEqual(mine[:3], [
            f"-A KIWI_GROUPS_FWD -s 10.8.6.128/25 -o wg-fed -d {MESH} -m connmark ! --mark 301 -j DROP",
            f"-A KIWI_GROUPS_FWD -s 10.8.6.128/25 -o wg-fed -d {MESH} -m connmark --mark 301 -j ACCEPT",
            f"-A KIWI_GROUPS_FWD -s 10.8.6.0/24 -o wg-fed -d {MESH} -j DROP"])

    def test_inter_master_chain(self):
        start = self.start(other_master=dict(address="10.8.0.2"), phones_subnet="10.9.0.0/16")
        chain = "iptables -A KIWI_MASTERS "
        self.assertEqual(lines(start, chain), [chain + r for r in (
            f"-i eth0 -o wg-masters -s {STACK} -d {MESH} -m conntrack ! --ctstate DNAT -j ACCEPT",
            f"-i wg-masters -o eth0 -s {MESH} -d {STACK} -m conntrack --ctstate ESTABLISHED,RELATED --ctdir REPLY -j ACCEPT",
            "-i wg-masters ! -o wg0 -j DROP", "-o wg-masters ! -i wg0 -j DROP",
            f"! -s {MESH} -j DROP", f"! -d {MESH} -j DROP", "-d 10.8.240.0/20 -j DROP",
            "-o wg-masters -d 10.8.0.2 -m conntrack --ctstate ESTABLISHED,RELATED --ctdir REPLY -j ACCEPT")])
        self.ordered(start, *[f"-A {hook} -i eth0 -s {net} -j DROP" for net in (MESH, "10.9.0.0/16") for hook in ("INPUT", "FORWARD")])
        self.ordered(start, *[f"iptables -A FORWARD {way} wg-masters -j KIWI_MASTERS" for way in ("-i", "-o")],
                     "-A INPUT -i wg-masters -s 10.8.0.2 -d 10.8.0.1 -p tcp --dport 51825 -j ACCEPT",
                     "-i wg-masters -m conntrack --ctdir ORIGINAL -j CONNMARK --set-xmark 0xc10000/0xff0000",
                     *[f"-i wg0 -d {net} -m conntrack --ctdir ORIGINAL -j CONNMARK --set-xmark 0xc20000/0xff0000"
                       for net in (MESH, "10.9.0.0/16")],
                     *[f"-A {hook} -m conntrack --ctdir REPLY -m connmark --mark {m} -j MARK --set-xmark {m}"
                       for hook in ("PREROUTING", "OUTPUT") for m in ("0xc10000/0xff0000", "0xc20000/0xff0000")],
                     "-A OUTPUT -d 10.8.0.2 -p tcp --dport 51825 -j MARK --set-xmark 0xc10000/0xff0000",
                     "-A INPUT -p tcp --dport 51825 -j DROP",
                     "ip rule add pref 80 fwmark 0xc10000/0xff0000 table 203", "ip rule add pref 81 fwmark 0xc20000/0xff0000 table 204",
                     f"ip route replace {MESH} dev wg0 table 204", "bash /etc/wireguard/masters.sh")
        self.kernel("\n".join(lines(function(start, "masters_rules"), "iptables ")) +
                    "\niptables -S INPUT 1 | grep -q ACCEPT\niptables -S INPUT 2 | grep -q DROP")

    def test_client_forwarding(self):
        def client(**kw):
            return self.render("vpn-client/post-rules.txt", node_type="node", ssh_port=2222, **dict(dict(vpn_provider="custom", vpn_type="wireguard"), **kw))

        base = ["iptables -A FORWARD -i eth0 -o eth0 -j REJECT",
                "iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"]
        dnat = "iptables -A FORWARD -i tun0 -m conntrack --ctstate DNAT -j ACCEPT"
        outbound = f"iptables -A FORWARD -s {STACK} -o tun0 -j ACCEPT"
        lan = "iptables -A FORWARD -i eth0 -o tun0 -j ACCEPT"
        nat = "iptables -t nat -A POSTROUTING "
        tail = [nat + "-o tun0 -j MASQUERADE", "iptables -A INPUT -i tun0 -m state --state RELATED,ESTABLISHED -j ACCEPT"]
        app = f"-t nat -A PREROUTING -s {MASTER} -d {NODE} -p tcp --dport 8888 -j DNAT --to-destination 172.20.0.5"
        settings = dict(mesh_ssh=True, enable_vpn_dnat=True, has_gateway=True, module_rules=[app],
                        extra_dnat_rules=["4567:172.20.0.6:22", "27000-27005/udp:172.20.0.7"],
                        vpn_ports=["3500-3502/tcp"])
        master = self.render("vpn-client/post-rules.txt", node_type="master", mesh_via="",
                             extra_dnat_rules=["4567:172.20.0.6:22"])
        self.assertIn(dnat, master)
        self.assertIn("--dport 4567 -j DNAT --to-destination 172.20.0.6:22", master)
        gateway = client(mesh_via="172.20.0.3", **settings)
        self.assertEqual(lines(gateway, "iptables "), base + [dnat, outbound, lan] + [
            f"iptables -t nat -A PREROUTING -d {NODE} -p {proto} --dport {port} -j DNAT --to-destination {target}"
            for proto, port, target in (("tcp", 443, "172.20.0.4:443"), ("tcp", 80, "172.20.0.4:80"),
                                        ("tcp", 22, "172.20.0.1:2222"), ("tcp", 4567, "172.20.0.6:22"),
                                        ("udp", "27000:27005", "172.20.0.7"), ("tcp", "3500:3502", "172.20.0.1"))
        ] + ["iptables " + app] + tail)
        provider = client(mesh_via="", **settings)
        self.assertEqual(lines(provider, "iptables "), base + [outbound, lan, nat + "-m conntrack --ctstate DNAT -j MASQUERADE"] + tail)
        for option in [dict(mesh_ssh=True), dict(enable_vpn_dnat=True), dict(module_rules=[app]),
                       dict(extra_dnat_rules=["4567:172.20.0.6:22"]), dict(mesh_ssh=False)]:
            alone = client(mesh_via="172.20.0.3", **option)
            self.assertEqual(lines(alone, "iptables -A FORWARD"), base + ([] if option == dict(mesh_ssh=False) else [dnat]) + [outbound])
            if not option.get("mesh_ssh"):
                self.assertNotIn("--dport 22 ", alone)
        for script in (gateway, provider, master):
            self.kernel("iptables -P FORWARD DROP\n" + script + "\niptables -S FORWARD 1 | grep -q REJECT")

    def test_lan_chain_precedes_both_gateway_paths(self):
        source = "192.168.3.0/24"
        entries = [f"{source} to {NODE} tcp:443,udp:53", f"{source} to {MASTER} any", f"{source} drop",
                   "192.168.4.0/24 all", f"{source} typo {MASTER} any",
                   f"{source} all extra", f"{source} drop extra", f"{source} to {MASTER} any extra"]
        # The second master's range: the same machine at the same place there, and what was not given is dropped there too
        two = self.render("gateway/gw.sh", modules=["mesh"], lan_groups=[f"{source} to {MASTER} any", f"{source} drop"], pub_iface="lan0",
                          mesh_subnets=[MESH, "10.9.0.0/16"])
        self.assertEqual(lines(two, "-A KIWI_GW_LAN"), ["-A KIWI_GW_LAN -s " + r for r in (
            f"{source} -d {MASTER} -j RETURN", f"{source} -d {MASTER.replace('10.8.', '10.9.', 1)} -j RETURN", f"{source} -j DROP")])
        self.assertIn('VPN_RANGES="10.8.0.0/16 10.9.0.0/16"', two)
        default = self.render("gateway/gw.sh", modules=["mesh"], lan_groups=[])
        self.assertIn(f'VPN_SUBNET="{MESH}"', default)
        self.assertIn('VPN_RANGES=""', default)
        self.assertNotIn("-A KIWI_GW_LAN", default)
        for via in ("mesh", "vpn-client"):
            gw = self.render("gateway/gw.sh", modules=[via], lan_groups=entries, pub_iface="lan0",
                             vpn_subnet="10.8.0.0/17", network_name="br0")
            self.ordered(gw, "endpoints_del() {", "iptables -D $r", "--comment kiwi-gw-endpoint",
                         'ip rule add pref "$ENDPOINT_PREF" iif "$PUB_IFACE" to "$ip/32" ipproto udp dport "$port"',
                         'iptables -I FORWARD -i "$PUB_IFACE" -o "$PUB_IFACE" -d "$ip/32" -p udp --dport "$port"',
                         'guard "$(endpoints)"', "endpoints_add",
                         "if [[ -n $OWN_MESH_IP && -n $PROXY_IP ]]; then")
            cleanup = gw.split("rules_del() {")[1].split("\n}")[0]
            # The groups are held in mangle, before every ACCEPT in FORWARD, and the VPN is closed until they are: before the waits
            self.ordered(gw, 'VPN_SUBNET="10.8.0.0/17"', 'VPN_RANGES="10.8.0.0/17 10.8.0.0/16"',
                         'guard "$(endpoints)" || exit 1', "\nlan_groups || exit 1\n", "for _ in $(seq 60); do", "\nremember || exit 1\n",
                         'iptables -I INPUT -i "$BRIDGE" -m state --state RELATED,ESTABLISHED -j ACCEPT',
                         'iptables -I FORWARD -i "$BRIDGE" -o "$PUB_IFACE" -m state --state RELATED,ESTABLISHED -j ACCEPT',
                         'iptables -I FORWARD -i "$PUB_IFACE" ! -o "$PUB_IFACE" -d "$VPN_SUBNET" -j ACCEPT',
                         'endpoints_add || exit 1')
            self.assertNotIn("KIWI_GW_LAN", cleanup)
            self.assertNotIn("KIWI_GW_IN", cleanup)
            self.ordered(gw, "hook forward priority -10", "ct state new ct status & dnat == 0 drop",
                         "udp dport $port return", "echo 'drop'")
            self.ordered(gw, "echo '*mangle'", "-I FORWARD 1 -j KIWI_GW_GUARD",
                         "--ctstate NEW -m conntrack ! --ctstate DNAT -j DROP", "--dport $port -j RETURN", "-j DROP")
            self.assertEqual(lines(gw, "-A KIWI_GW_LAN"), ["-A KIWI_GW_LAN -s " + r for r in (
                f"{source} -m conntrack --ctorigdst {NODE} -p tcp --dport 443 -j RETURN",
                f"{source} -m conntrack --ctorigdst {NODE} -p udp --dport 53 -j RETURN",
                f"{source} -d {MASTER} -j RETURN", f"{source} -j DROP", "192.168.4.0/24 -j RETURN")])
            if via == "vpn-client":
                self.ordered(gw, "iptables -t nat -N KIWI_GW_NAT", '-A KIWI_GW_NAT -s "$DOCKER_SUBNET" -j RETURN',
                             '-A KIWI_GW_NAT -s "$VPN_SUBNET" -j RETURN', "--ctstate DNAT -j RETURN",
                             "-A KIWI_GW_NAT -j MASQUERADE", '-I POSTROUTING -o "$BRIDGE" -j KIWI_GW_NAT')
            # -I inserts at the head. Check the effective order in the kernel.
            variables = lines(gw, ('PUB_IFACE="', 'DOCKER_SUBNET="', 'VPN_SUBNET="', 'VPN_RANGES="', 'BRIDGE="', 'OWN_MESH_IP="', 'PROXY_IP="'))
            install = gw[gw.index("iptables -I INPUT "):]
            commands = lines(install, "iptables ")
            # Each built-in hook must be detachable, including when switching
            # between the mesh and the container on a later apply.
            for cmd in commands:
                if " -I " in cmd:
                    self.assertIn(cmd.replace(" -I ", " -D "), cleanup)
            self.ordered(cleanup, "-t nat -F KIWI_GW_NAT", "-t nat -X KIWI_GW_NAT")
            remove = cleanup.replace("endpoints_del", ":").split("ip route flush")[0]
            guard = gw[gw.index("guard() {"):gw.index("\n}", gw.index("guard() {")) + 2]
            gone = gw[gw.index("    nft delete table inet kiwi_gateway 2>/dev/null"):gw.index('    echo "[kiwi-gw] routing removed"')]
            groups = gw[gw.index("lan_list() {"):gw.index("\n}", gw.index("lan_again() {")) + 2]
            there = gw[gw.index("jumps() {"):gw.index("\n}", gw.index("jumps() {")) + 2]
            self.kernel("bash -ec " + shlex.quote("\n".join(
                variables + ['BRIDGE=br0 state=$(mktemp -d) shut=""', "endpoints() { echo 192.0.2.2 51820; }", there, guard, groups, "lan_groups"] + commands) + """
grep -q '^open [0-9]*$' "$state/firewall.state"
lan_groups      # a restart
rm -r "$state"
iptables -t mangle -S FORWARD 1 | grep -q KIWI_GW_IN
[ "$(iptables -t mangle -S FORWARD | grep -c KIWI_GW_IN)" = 1 ]
iptables -t mangle -S KIWI_GW_LAN 4 | grep -q DROP
case $(lan_mark) in "all-$(lan_sum)") ;; *) exit 1 ;; esac
remove() {
""" + remove + """
}
remove
""" + gone + """
for table in filter nat mangle; do
    if iptables -t "$table" -S | grep -Eq '^-(A|N) '; then exit 1; fi
done
"""))

    def test_mesh_gateway_and_docker(self):
        cfg = dict(modules=["mesh", "gateway"], mesh_a=MESH, runtime="docker", ssh_port=2222,
                   vpn_ways=[dict(app="relay", source=MASTER, proto="tcp", ports=[8443], to="dnat ip to 172.20.0.4")])
        script = self.render("mesh/mesh.sh", **cfg)
        self.ordered(script, r'Destination=%s\nTable=%s\nMetric=%s', '"$subnet" "${WAY[out]}"',
                     r'Destination=%s/32\nTable=%s', '"${MASTER[$1]}" "${WAY[out]}"',
                     r'Destination=%s\nTable=%s', '"$phones" "${WAY[out]}"',
                     "RouteTable=off", "AllowedIPs=$allowed,0.0.0.0/0", "table inet kiwi_mesh {", "set pcs { type ipv4_addr; }",
                     "set back { type ipv4_addr . ipv4_addr; }", "ip saddr != @pcs ip saddr . ip daddr != @back drop")
        ports = self.render("mesh/vpn-ports.sh", mesh_ssh=True, **cfg)
        docker = "DOCKER-USER -i kiwi-mesh-+ -m conntrack --ctstate DNAT -j ACCEPT"
        self.ordered(ports, "ip saddr 10.8.0.1 tcp dport { 8443 } accept", "chain to {",
                     "ip saddr 10.8.0.1 meta nfproto ipv4 tcp dport { 8443 } dnat ip to 172.20.0.4",
                     "iptables -N DOCKER-USER", "iptables -C " + docker, "iptables -I " + docker,
                     "if load", 'load "$(cat "$last")"', "tcp dport { 22, 2222 } accept", "counter drop",
                     "type nat hook prerouting priority -109", 'iifname { "kiwi-mesh-a", "kiwi-mesh-b", "kiwi-mesh-site" } '
                     "meta nfproto ipv4 fib daddr type local tcp dport 22 redirect to :2222")
        self.assertIn("Gone=iptables -D " + docker, self.render("mesh/kn-mesh.service", **cfg))
        small = self.render("mesh/vpn-ports.sh", mesh_a="10.8.0.0/24", modules=["mesh", "gateway", "dns"])
        self.assertNotIn("DOCKER-USER", small)
        self.assertNotIn("ip daddr", small)
        off = self.render("mesh/vpn-ports.sh", mesh_ssh=False, **cfg)
        self.assertNotIn("redirect to", off)
        self.assertNotIn("tcp dport { 22", off)
        self.kernel(ports[ports.index("if command -v iptables"):ports.index('if load "$rules"')] +
                    "iptables -C " + docker)

    def test_home_group_installation(self):
        mesh = self.render("mesh/mesh.sh", modules=["mesh", "gateway"], mesh_a=MESH)
        function = mesh[mesh.index("    home_rules()"):mesh.index("\n    }", mesh.index("    home_rules()")) + 6]
        self.ordered(function, 'sed -n ', '[ -n "$rules" ] && ! grep', '-p %s --dport 53 -j RETURN',
                     'iptables-restore -w 5 --noflush', '|| return 1', '-I PREROUTING 1 -i "$SITE" -j KIWI_HOME',
                     '|| return 1', 'home_had=$rules')
        self.ordered(mesh, "if home_rules; then carry=1", '[ -n "$carry" ] || continue', 'allowed-ips "$vpn/32"')
        self.kernel("bash -ec " + shlex.quote(function + """
SITE=kiwi-mesh-site DNS_AT=10.8.254.53
near=/dev/null
if home_rules; then exit 1; fi
exec 3<<<'-A -s 10.8.3.0/24 -j DROP'
near=/dev/fd/3
home_rules
iptables -t mangle -C PREROUTING -i "$SITE" -j KIWI_HOME
iptables -t mangle -S KIWI_HOME 1 | grep -q udp
iptables -t mangle -S KIWI_HOME 2 | grep -q tcp
iptables -t mangle -S KIWI_HOME 3 | grep -q DROP
"""))

    def proxy(self, servers, **kw):
        return self.render("reverse-proxy/nginx.conf", servers=servers, mesh_subnets=[MESH, "10.9.0.0/16"],
                           access=dict(names={"app.home": ["10.8.1.0/24"]}, others=["10.8.2.0/24"], admin=["10.8.3.0/24"]),
                           federation=dict(names={"copy.home": dict(allow=["10.8.255.1"], deny=["10.8.255.2"])},
                                           deny=["10.8.255.1", "10.8.255.2"]), **kw)

    @staticmethod
    def acl(block):
        return re.findall(r"\b((?:allow|deny) [^;\s]+);", block)

    def test_proxy_location_inheritance(self):
        # A local allow OR deny replaces nginx's inherited ACL. Repeat the
        # service restrictions first, on the second master's range as well.
        services = [dict(server_name="copy.home", same_as="app.home", extra_locations=[
            dict(path="/admin", admin=True, config="allow 10.8.0.0/16;"),
            dict(path="/feed", config="deny 192.0.2.1;"),
            dict(path="/report", config="allow all;")]),
            dict(server_name="other.home", extra_directives=["deny all;"])]
        conf = self.proxy(services, has_vpn_server=True, network_mode="vpn-server")
        site, other = conf.split("server_name copy.home;")[1].split("server_name other.home;")
        partner = ["allow 10.8.255.1", "deny 10.8.255.2"]
        private = ["deny 10.8.255.1", "deny 10.8.255.2"]
        app = ["deny 10.8.1.0/24", "deny 10.9.1.0/24"]
        rest = ["deny 10.8.2.0/24", "deny 10.9.2.0/24"]
        admin = ["deny 10.8.3.0/24", "deny 10.9.3.0/24"]
        before, root, area, feed, report = site.split("location ")[:5]
        self.assertEqual(self.acl(before), partner + app)
        self.assertEqual(self.acl(root), [])
        self.assertEqual(self.acl(area), admin + ["deny 10.8.255.2", "deny 10.8.255.1"] + app + ["allow 10.8.0.0/16"])
        self.assertEqual(self.acl(feed), ["deny 10.8.255.2"] + app + ["deny 192.0.2.1"])
        self.assertEqual(self.acl(report), ["allow all"])
        before, root = other.split("location / {", 1)
        self.assertEqual(self.acl(before), private + rest)
        self.assertEqual(self.acl(root), private + rest + ["deny all"])
        services[0]["extra_directives"] = ["allow 10.8.0.0/16;"]
        copy = self.proxy(services).split("server_name copy.home;")[1].split("location / {")[1].split("}")[0]
        self.assertEqual(self.acl(copy), partner + app + ["allow 10.8.0.0/16"])

    def test_proxy_public_and_hidden_listeners(self):
        site = dict(server_name="chat.example.org", alias="chat.home", public=True,
                    extra_directives=["allow 10.8.0.0/16;", "deny all;"],
                    extra_locations=[dict(path="/admin", admin=True, config="deny all;"),
                                     dict(path="/feed", config="allow all;")])
        conf = self.proxy([site], public_names=["chat.example.org"], exposed={"names": {"box.example.org": NODE}})
        own = conf.split("location = /.well-known/kiwi-own {")[1].split("}")[0]
        self.assertEqual(self.acl(own), ["allow 10.8.0.0/16", "allow 10.9.0.0/16", "deny all"])
        self.ordered(conf, "stream {", "default 127.0.0.1:8443;", "box.example.org 10.8.0.9:8443;", "listen 443;", "ssl_preread on;", "proxy_pass $kiwi_to;", "proxy_protocol on;",
                     "set_real_ip_from 127.0.0.1;", "real_ip_header proxy_protocol;",
                     "listen 80 default_server;", "server_name _;",
                     "location = /.well-known/kiwi-own {",
                     "allow 10.8.0.0/16;", "allow 10.9.0.0/16;", "deny all;",
                     "listen 80;", "server_name box.example.org;", "location /.well-known/acme-challenge/ {",
                     "proxy_pass http://10.8.0.9:80;", "server_name chat.home;", "allow 10.8.0.0/16;", "allow 10.9.0.0/16;", "deny all;",
                     "return 301 https://chat.example.org$request_uri;")
        via = self.proxy([site], public_names=["chat.example.org"], via=MASTER)
        self.ordered(via, "listen 8443 ssl proxy_protocol default_server;", "server_name _;", "return 444;",
                     "listen 8443 ssl proxy_protocol;", "set_real_ip_from 10.8.0.1;", "real_ip_header proxy_protocol;",
                     "if ($kiwi_banned)", "return 444;")
        hidden = self.proxy([site], onion_fullchain_present=True, onion={"chat.example.org": "chat.onion"})
        self.assertNotIn("listen 8043;", via)
        block = hidden.split("server_name chat.onion;")[1]
        self.assertEqual(self.acl(block.split("location /admin")[0]), [])
        self.ordered(block, "location /admin {", "return 403", "location /feed {", "allow all;")
        self.assertEqual(self.acl(block), ["allow all"])
        self.assertIn("listen 8044 ssl;", hidden)
        self.ordered(block, "listen 8043 default_server;", "listen 8044 ssl default_server;", "server_name _;", "return 444;")

    def test_proxy_rate_limits_and_bans(self):
        site = dict(server_name="chat.home", public=True, client_max_body_size="5m")
        args = dict(servers=[site], public_names=["chat.home"], rate_limit=7, onion={"chat.home": "chat.onion"})
        conf = self.proxy(**args, exposed=dict(names={"box.example.org": NODE},
                                              ports=[dict(port=1234, to=NODE + ":1234")]))
        self.assertNotIn("geo $kiwi_banned", conf)
        self.assertEqual(conf.count("limit_conn kiwi_door 28;"), 2)
        self.assertNotIn("proxy_protocol on;", conf.split("listen 1234;")[1].split("}")[0])
        self.ordered(conf, "limit_conn_zone $binary_remote_addr zone=kiwi_door:10m;",
                     "map $uri $kiwi_limit_key", "default $binary_remote_addr;",
                     "limit_req_zone $kiwi_limit_key zone=kiwi_public:10m rate=7r/s;",
                     "limit_conn_zone $kiwi_limit_key zone=kiwi_conn:10m;",
                     "map $kiwi_limit_key $kiwi_bulk_key", '"" $binary_remote_addr;',
                     "limit_req_zone $kiwi_bulk_key zone=kiwi_bulk:10m rate=70r/s;",
                     "limit_req_zone $server_name zone=kiwi_onion:1m rate=21r/s;",
                     "limit_req zone=kiwi_public burst=28 nodelay;", "limit_req zone=kiwi_bulk burst=280 nodelay;",
                     "limit_conn kiwi_conn 60;", "limit_req zone=kiwi_onion burst=84 nodelay;")
        via = self.proxy(**args, via=MASTER)
        self.ordered(via, "geo $kiwi_banned {", "default 0;", "include /etc/nginx/banned/*.map;",
                     "if ($kiwi_banned)", "return 444;")
        hidden = self.proxy([site], onion={"chat.home": "chat.onion"}, rate_limit=7)
        self.assertIn("limit_req_zone $server_name zone=kiwi_onion:", hidden)
        self.assertIn("client_max_body_size 5m;", hidden.split("server_name chat.onion;")[1])
        self.assertNotIn("limit_req ", self.proxy([site], rate_limit=0, onion={"chat.home": "chat.onion"}))

    def test_partner_alias_and_admin_area(self):
        # The alias has its own certificate and keeps the original name's
        # policy. Explicit site exceptions still stop at the admin area.
        app = dict(server_name="app.home", public=True, extra_locations=[dict(path="/admin", admin=True, config="deny all;")])
        fed = dict(alias={"domain": "home", "as": "other.home"},
                   names={"app.home": {"allow": ["10.8.255.1"], "deny": ["10.8.255.2"]}})
        conf = self.render("reverse-proxy/nginx.conf", federation=fed, alias_fullchain_present=True,
                           servers=[app], public_names=["app.home"])
        alias = conf.split("server_name app.other.home;")[1]
        self.assertEqual(self.acl(alias.split("location / {")[0]),
                         ["allow 10.8.255.1", "deny 10.8.255.2", "allow 10.8.0.0/16", "deny all"])
        self.assertEqual(self.acl(alias.split("location /admin {")[1]),
                         ["deny 10.8.255.2", "deny 10.8.255.1", "deny all"])

    def test_proxy_published_ports(self):
        proxy = self.renderer.ms.get("reverse-proxy")
        public = ["chat.example.org"]
        handed = {"names": {public[0]: NODE}, "ports": [dict(port=1234, proto="udp"), dict(port=4321)]}

        def ports(templates, **kw):
            context = dict(network_mode="vpn-server", vpn_ip=NODE, proxy_ip="172.20.0.4", **kw)
            return self.renderer.render_text(" ".join(templates), context, "reverse-proxy").split()

        self.assertEqual(ports(proxy.open_ports), [])
        self.assertEqual(ports(proxy.open_ports, public_names=public), ["80/tcp", "443/tcp"])
        self.assertEqual(ports(proxy.open_ports, exposed=handed), ["80/tcp", "443/tcp", "1234/udp", "4321/tcp"])
        self.assertEqual(ports(proxy.firewall_rules, via=MASTER), [])
        self.assertEqual(ports(proxy.firewall_rules, public_names=public), [])
        rule = " ".join(ports(proxy.firewall_rules, public_names=public, via=MASTER))
        self.assertEqual(rule, f"-t nat -A PREROUTING -s {MASTER} -d {NODE} -p tcp --dport 8443 "
                         "-j DNAT --to-destination 172.20.0.4:8443")
        self.kernel("iptables " + rule)
        path = "reverse-proxy/docker-compose.yml"
        self.assertIn("/etc/nginx/kiwi-own:ro,z", self.render(path, exposed=handed))
        self.assertIn("/etc/nginx/banned:ro,z", self.render(path, public_names=public, via=MASTER, exposed={}))
        spec = modules.StackSpec("node", "box.home", ["reverse-proxy"], domain="home",
                                 module_config={"reverse-proxy": {"public": True}})
        with self.assertRaisesRegex(modules.KiwiError, "public on a node needs a master"):
            self.renderer.render(spec)
