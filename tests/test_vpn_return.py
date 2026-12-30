"""kn-wg-conntrack.service: what comes for the VPN server before its container runs leaves no conntrack entry, so its peers are heard
at once after a start. tests/netns/vpn-return.sh has it with the kernel, here too where the system lets a user do that."""
import os
import re
import shutil
import subprocess
import tempfile
import unittest

import test_access_rules as access

ENV = dict(os.environ, PATH=os.environ["PATH"] + ":/usr/sbin:/sbin")


class VpnReturn(unittest.TestCase):
    def unit(self, **changes):
        rules = access.AccessRules()
        rules.setUpClass()
        return rules.render("vpn-server/kn-wg-conntrack.service", **dict(dict(wg_port=51820, masters_port=51823, public_ip="", other_master="", network_name="kiwi"), **changes))

    def rule(self, docker=None, nft=True, **changes):
        """What the unit gives nft to load, after "accept;". `docker`: this machine's daemon.json."""
        start = re.search(r'^ExecStart=/bin/bash -c "(.*)"$', self.unit(**changes), re.M).group(1)
        with tempfile.TemporaryDirectory() as d:
            for name in ("tr", "grep"):
                os.symlink(shutil.which(name), os.path.join(d, name))
            if nft:
                with open(os.path.join(d, "nft"), "w") as fh:
                    fh.write("#!/bin/sh\nwhile read -r x; do echo \"$x\"; done\n")
                os.chmod(fh.name, 0o755)
            if docker is not None:
                with open(os.path.join(d, "daemon.json"), "w") as fh:
                    fh.write(docker)
            for was, new in (("PATH=/usr/sbin:/sbin:$PATH", "PATH=" + d), ("/etc/docker/daemon.json", d + "/daemon.json"), (" /etc/default/docker", ""),
                             (" /etc/systemd/system/docker.service* /usr/lib/systemd/system/docker.service", " " + d + "/none")):
                self.assertEqual(start.count(was), 1 if "docker" not in was or changes.get("runtime") == "docker" else 0, was)
                start = start.replace(was, new)
            got = subprocess.run(["/bin/bash", "-c", start], capture_output=True, text=True, timeout=20)
        self.assertEqual((got.returncode, got.stderr), (0, ""))
        return got.stdout.partition("policy accept; ")[2].partition("}; }")[0].strip()

    def test_the_ports_it_is_for(self):
        self.assertEqual(self.rule(), "iifname != { lo, kiwi } meta nfproto ipv4 udp dport { 51820 } drop;")
        self.assertEqual(self.rule(wg_port=51900, other_master="b", federation={"x": {}}),
                         "iifname != { lo, kiwi } meta nfproto ipv4 udp dport { 51900, 51822, 51823 } drop;")
        # published on one address: another address's port is somebody else's
        self.assertEqual(self.rule(public_ip="203.0.113.7"), "iifname != { lo, kiwi } ip daddr 203.0.113.7 udp dport { 51820 } drop;")

    def test_what_docker_takes_there_through_its_own_program_is_never_dropped(self):
        self.assertIn(" drop;", self.rule(runtime="docker"))
        self.assertIn(" drop;", self.rule(runtime="docker", docker='{\n  "iptables": true, "icc": false, "ip6tables": false }'))
        self.assertEqual(self.rule(runtime="docker", docker='{\n  "log-driver": "journald",\n  "iptables" : false\n}\n'), "")
        self.assertEqual(self.rule(public_ip="[2001:db8::7]"), "")          # (IPv6: the container has none)

    def test_a_machine_without_nft(self):
        self.assertEqual(self.rule(nft=False), "")

    def test_it_is_there_before_the_first_packet_and_stays_while_the_stack_is_stopped(self):
        unit = self.unit()
        self.assertIn("\nBefore=network-pre.target kiwi-stack.service\n", unit)
        self.assertIn("\nDefaultDependencies=no\n", unit)
        self.assertIn("\nAfter=nftables.service\n", unit)       # (Debian's empties every table as it starts)
        self.assertNotIn("ExecStop", unit)
        self.assertIn("\nGone=", unit)                          # (the part gone: the rule too)
        self.assertNotIn("sysctl", unit)                        # nothing that counts for the other ports

    def test_a_peer_is_heard_at_once_after_the_container_starts(self):
        if not all(shutil.which(x, path=ENV["PATH"]) for x in ("unshare", "nft", "ip")) or subprocess.run(
                ["unshare", "-rUnm", "sh", "-c", "mount -t tmpfs none /run && nft add table inet x && ip link add a type veth peer name b"],
                env=ENV, capture_output=True).returncode:
            self.skipTest("no network namespaces with nftables here")
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "unit"), "w") as fh:
                fh.write(self.unit())
            got = [subprocess.run(["bash", str(access.ROOT / "tests/netns/vpn-return.sh"), how], env=ENV, capture_output=True, text=True, timeout=60)
                   for how in (fh.name, "none")]
        self.assertEqual(got[0].returncode, 0, got[0].stdout + got[0].stderr)
        self.assertIn("not back after", got[1].stdout, got[1].stderr)           # (what it is for)


if __name__ == "__main__":
    unittest.main()
