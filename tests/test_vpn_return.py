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

    def rule(self, nft="while read -r x; do echo \"$x\"; done", **changes):
        """What the unit gives nft to load, after "accept;". `nft`: what the program does here; None: there is none."""
        start = re.search(r'^ExecStart=/bin/bash -c "(.*)"$', self.unit(**changes), re.M).group(1)
        with tempfile.TemporaryDirectory() as d:
            if nft:
                with open(os.path.join(d, "nft"), "w") as fh:
                    fh.write("#!/bin/sh\n%s\n" % nft)
                os.chmod(fh.name, 0o755)
            self.assertEqual(start.count("PATH=/usr/sbin:/sbin:$PATH"), 1)
            got = subprocess.run(["/bin/bash", "-c", start.replace("PATH=/usr/sbin:/sbin:$PATH", "PATH=" + d)], capture_output=True, text=True, timeout=20)
        self.assertEqual((got.returncode, got.stderr), (0, ""))
        self.said = got.stdout
        return got.stdout.partition("policy accept; ")[2].partition("}; }")[0].strip()

    def test_the_ports_it_is_for(self):
        self.assertEqual(self.rule(), "iifname != { lo, kiwi } meta nfproto ipv4 udp dport { 51820 } drop;")
        self.assertEqual(self.rule(wg_port=51900, other_master="b", federation={"x": {}}),
                         "iifname != { lo, kiwi } meta nfproto ipv4 udp dport { 51900, 51822, 51823 } drop;")
        # published on one address: another address's port is somebody else's
        self.assertEqual(self.rule(public_ip="203.0.113.7"), "iifname != { lo, kiwi } ip daddr 203.0.113.7 udp dport { 51820 } drop;")

    def test_a_listen_address(self):
        self.assertEqual(self.rule(listen="192.0.2.5"), "iifname != { lo, kiwi } ip daddr 192.0.2.5 udp dport { 51820 } drop;")
        self.assertEqual(self.rule(listen="192.0.2.5", public_ip="203.0.113.7"), "iifname != { lo, kiwi } ip daddr 203.0.113.7 udp dport { 51820 } drop;")
        for every in ("", "0.0.0.0"):       # (as Podman reads it: every IPv4 address)
            self.assertEqual(self.rule(public_ip=every), "iifname != { lo, kiwi } meta nfproto ipv4 udp dport { 51820 } drop;", every)
        self.assertEqual(self.rule(public_ip="[2001:db8::7]"), "")          # (IPv6: the container has none)

    def test_docker_has_no_rule(self):
        """docker-proxy takes packets on the machine itself: a rule there cut every peer off (lab, 30 Dec 2026, "iptables": false)."""
        unit = self.unit(runtime="docker")
        self.assertEqual(re.findall(r"nft [^;]*", unit), ["nft delete table inet kiwi_vpn_server 2>/dev/null"])      # (Podman's, after a change)
        self.assertIn("nf_conntrack_udp_timeout=3'", unit)

    def test_docker_takes_away_what_podman_left(self):
        """The rule stays while the stack is stopped, so also over a change of the runtime without a restart."""
        start = re.search(r"^ExecStart=/bin/sh -c '(.*)'$", self.unit(runtime="docker"), re.M).group(1)
        with tempfile.TemporaryDirectory() as d:
            for name, does in (("nft", 'echo "nft $*"; exit 1'), ("modprobe", "exit 0"), ("sysctl", 'echo "sysctl $*"')):
                with open(os.path.join(d, name), "w") as fh:
                    fh.write("#!/bin/sh\n%s\n" % does)
                os.chmod(fh.name, 0o755)
            for gone in (False, True):          # (no nft at all is no failure either)
                if gone:
                    os.unlink(os.path.join(d, "nft"))
                got = subprocess.run(["/bin/sh", "-c", start.replace("PATH=/usr/sbin:/sbin:$PATH", "PATH=" + d)], capture_output=True, text=True, timeout=20)
                self.assertEqual((got.returncode, got.stderr), (0, ""))
                self.assertEqual(got.stdout.splitlines(), ([] if gone else ["nft delete table inet kiwi_vpn_server"]) + ["sysctl -qw net.netfilter.nf_conntrack_udp_timeout=3"])

    def test_nothing_fails_without_nft_or_when_it_says_no(self):
        self.assertEqual(self.rule(nft=None), "")
        self.assertEqual(self.said, "")
        self.rule(nft="exit 1")             # (rule() asks for exit 0)
        self.assertIn("nft did not take the rule", self.said)

    def test_it_is_there_before_the_first_packet_and_stays_while_the_stack_is_stopped(self):
        unit = self.unit()
        self.assertRegex(unit, r"\nBefore=network-pre.target kiwi-stack.service [a-z]*-vpn-server.service\n")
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
