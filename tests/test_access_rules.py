"""Access policies, including first-match order. Run with unittest discover -s tests.

Use the renderer's template contexts so a single switch can be varied without
changing the other modules. Where possible also install the rendered rules in
a fresh network namespace. Never run a whole host startup script.
"""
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
                       unlock_relay={}, local_rings={}, federation={}, federation_port=51822,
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
        return as_commands(self.render("vpn-server/start.sh", **kw))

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

            def run(script):
                (path / "calls").write_text("")
                script = script.replace("/etc/wireguard/", "./").replace("/run/", "./").replace("/proc/1/fd/1", "./log")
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
                     "-A KIWI_FED -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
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
        self.assertIn("echo 2 > /proc/sys/net/ipv4/conf/wg-fed/rp_filter", exit_script)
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
                     "ip rule add pref 100 lookup local", "ip rule del pref 0 lookup local",
                     "echo 2 > /proc/sys/net/ipv4/conf/wg-fed/rp_filter")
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
                         'guard "$(endpoints)" "$shut" || exit 1', "\nlan_groups || exit 1\n", "for _ in $(seq 60); do", "\nremember || exit 1\n",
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
            there = next(x for x in gw.splitlines() if x.startswith("lan_there() {"))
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
