"""The virtual IP: VRRP between the pair passes the machine's own firewall, from the pair's addresses only."""
import copy
import os
import re
import shutil
import subprocess
import unittest

import test_render
from test_render import SH3, read
from kiwimodules.util import KiwiError


class TestVip(unittest.TestCase):
    setUp, tearDown, write, render, stack_of, _firewalld = (getattr(test_render.TestRender, name) for name in (
        "setUp", "tearDown", "write", "render", "stack_of", "_firewalld"))

    def pair(self, *peers, **vip):
        """This machine of a pair, rendered; its firewall-cmd, ufw and iptables are stand-ins in self.tmp."""
        self.renders = getattr(self, "renders", 0) + 1
        return self.render("pair%d" % self.renders, self.data(peers=list(peers), **vip))

    def data(self, **vip):
        return dict(copy.deepcopy(SH3), node={"modules": ["vip"], "vip": dict({"address": "192.168.1.70/24", "password": "pairpass"}, **vip)})

    def firewalls(self):
        self._firewalld()
        text = read(self.tmp, "firewall-cmd").replace("    --get-default-zone)", '    --get-zone-of-interface=lan0) [ -n "$LAN_ZONE" ] || exit 2; echo "$LAN_ZONE"; exit 0 ;;\n    --get-default-zone)')
        for name, body in (("firewall-cmd", text), ("ip", '#!/bin/bash\n[ -n "$NO_LAN" ] || printf "default via 192.168.1.%s dev lan0 proto dhcp\\n" ${GATEWAYS:-1}\n'),
                           ("systemctl", read(self.tmp, "systemctl").replace("    *) exit 2", '    is-active) echo "$*" >> "$D/asked"; [ -n "$ONLINE" ] ;;\n    *) exit 2')),
                           ("iptables", """#!/bin/bash
[ "$1 $2" = "-w 5" ] || exit 2      # no chain, no jump: each in a file
case "$*" in
    *" -C "*) test -s "$D/jump" ;;
    *" -I INPUT "*) test -e "$D/chain" && echo "$*" >> "$D/jump" ;;
    *" -D INPUT "*) test -s "$D/jump" && sed -i 1d "$D/jump" ;;
    *" -S kiwi-vip") test -e "$D/chain" ;;
    *" -F kiwi-vip") test -e "$D/chain" && : > "$D/chain" ;;
    *" -X kiwi-vip") test -e "$D/chain" && [ ! -s "$D/chain" ] && [ ! -s "$D/jump" ] && rm "$D/chain" ;;
    *) exit 2 ;;
esac
"""),
                           ("iptables-restore", '#!/bin/bash\ncat > "$D/chain"\n')):
            with open(os.path.join(self.tmp, name), "w") as f:
                f.write(body)
            os.chmod(os.path.join(self.tmp, name), 0o755)

    def path(self):
        """The stand-ins and the few programs the step needs: never the firewall of the machine these tests run on."""
        tools = os.path.join(self.tmp, "tools")
        if not os.path.isdir(tools):
            os.mkdir(tools)
            for name in ("bash", "cat", "flock", "grep", "head", "ln", "mkdir", "mv", "rm", "sed", "sleep", "sync", "timeout"):
                os.symlink(shutil.which(name), os.path.join(tools, name))
        return self.tmp + ":" + tools

    def run_step(self, out, gone=False, early=False, says="", **env):
        if gone:        # the unit is all that is left of the bundle
            lines = [x[5:] for x in read(out, "host-units/kn-vip-firewall.service").splitlines() if x.startswith("Gone=")]
            commands = [["bash", "-c", x.replace("/var/lib/kiwi-vip", self.tmp).replace("/bin/bash", "bash")] for x in lines]
        else:
            commands = [["bash", os.path.join(out, "kiwi/vip-firewall.sh")] + ["early"] * early]
        for command in commands:
            r = subprocess.run(command, text=True, capture_output=True, timeout=20,
                               env=dict({"UFW_STATUS": "Status: active"}, D=self.tmp, PATH=self.path(), KIWI_VIP_STATE=self.tmp, **env))
            self.assertEqual((r.returncode, r.stderr), (0, says))

    def chain(self):
        """Our chain and the jumps to it, None: there is none."""
        there = os.path.exists(os.path.join(self.tmp, "chain"))
        jumps = len(read(self.tmp, "jump").splitlines()) if os.path.exists(os.path.join(self.tmp, "jump")) else 0
        return jumps if there or jumps else None

    def allowed(self, zone="public"):
        """The addresses that may send VRRP: the same ones in firewalld, running and permanent, and in ufw's machine."""
        rules = read(self.tmp, "rules").splitlines()
        froms = {a for a in (x.split('address="')[1].split('"')[0] for x in rules)}
        self.assertCountEqual(rules, ['%s %s rule family="ipv4" source address="%s" protocol value="vrrp" accept' % (scope, zone, a)
                                      for scope in ("runtime", "permanent") for a in froms])
        self.assertEqual(read(self.tmp, "chain").splitlines(), ["*filter", ":kiwi-vip - [0:0]"] + [
            "-A kiwi-vip -s %s -j ACCEPT" % a for a in sorted(froms, key=read(self.tmp, "chain").index)] + ["COMMIT"])
        return froms

    def test_the_pairs_addresses_and_no_other_may_send_vrrp(self):
        self.firewalls()
        out = self.pair("192.168.1.12")
        self.run_step(out)
        self.assertEqual(self.allowed(), {"192.168.1.12"})
        self.assertEqual(read(self.tmp, "jump").splitlines(), ["-w 5 -I INPUT -p 112 -j kiwi-vip"])
        changes = read(self.tmp, "changes")
        self.run_step(out)                                  # the same again: nothing new, one jump
        self.assertEqual((read(self.tmp, "changes"), len(read(self.tmp, "jump").splitlines())), (changes, 1))
        self.run_step(out, gone=True)
        self.assertEqual(read(self.tmp, "rules"), "")
        self.assertIsNone(self.chain())
        self.assertFalse([x for x in os.listdir(self.tmp) if x.startswith("vrrp.") or x == "peers"])

    def test_no_address_or_a_range_opens_nothing(self):
        self.firewalls()
        for peers in ((), ("0.0.0.0/0",), ("192.168.1.0/24", "any", "other.home")):
            with self.subTest(peers=peers):
                self.run_step(self.pair(*peers))
                self.assertEqual(read(self.tmp, "rules"), "")
                self.assertFalse(os.path.exists(os.path.join(self.tmp, "chain")))

    def test_the_other_machine_is_heard_at_its_address_before_the_change(self):
        self.firewalls()
        self.run_step(self.pair("192.168.1.12"))
        moved = self.pair("192.168.1.13")
        for _ in range(2):                                  # the other one was off at this apply, and at the next
            self.run_step(moved)
            self.assertEqual(self.allowed(), {"192.168.1.12", "192.168.1.13"})
        self.run_step(self.pair())                          # kiwi-server knows no address of it now
        self.assertEqual(self.allowed(), {"192.168.1.12", "192.168.1.13"})
        self.run_step(self.pair("192.168.1.14"))
        self.assertEqual(self.allowed(), {"192.168.1.13", "192.168.1.14"})

    def test_the_rule_is_in_the_zone_of_the_lan_card(self):
        self.firewalls()
        out = self.pair("192.168.1.12")
        self.run_step(out, LAN_ZONE="home")
        self.assertEqual(self.allowed("home"), {"192.168.1.12"})
        self.run_step(out, NO_LAN="yes")                    # no LAN yet at boot: the rule stays where it was
        self.assertEqual(self.allowed("home"), {"192.168.1.12"})

    def test_a_machine_without_either_firewall(self):
        self.firewalls()
        for name in ("ufw", "firewall-cmd", "iptables-restore", "iptables"):
            os.unlink(os.path.join(self.tmp, name))
            self.assertIsNone(shutil.which(name, path=self.path()))
        self.run_step(self.pair("192.168.1.12"))

    def test_the_chain_is_there_before_the_containers_and_waits_for_no_network(self):
        # Docker starts them by itself when the machine starts, before kiwi-stack.service: the standby heard nothing until then
        for runtime, first in (("docker", "docker.service"), ("podman", "kn-vip.service")):
            data = self.data(peers=["192.168.1.12"])
            data["node"]["runtime"] = runtime
            out = self.render(runtime, data)
            early, late = (read(out, "host-units/kn-vip-%s.service" % x) for x in ("firewall", "firewalld"))
            self.assertEqual(re.findall("^(?:Before|After|Wants|Requires)=.*", early, re.M),
                             ["After=firewalld.service ufw.service", "Before=%s kiwi-stack.service" % first])
            self.assertRegex(early, "\nTimeoutStartSec=[1-9]")
            self.assertRegex(early, "\nConditionPathExists=/.*/kiwi/vip-firewall.sh\n")
            self.assertIn("After=network-online.target kn-vip-firewall.service\n", late)
        self.firewalls()
        self.run_step(out, early=True)                      # the machine starts: ufw now, the card's zone when the network is up
        self.assertEqual((self.chain(), read(self.tmp, "rules")), (1, ""))
        self.run_step(out, LAN_ZONE="home")
        self.assertEqual(self.allowed("home"), {"192.168.1.12"})
        self.run_step(out, early=True)                      # the next start: firewalld's own copy of the rule stays in its zone
        self.assertEqual(self.allowed("home"), {"192.168.1.12"})
        self.run_step(self.pair("192.168.1.13"), early=True, ONLINE="yes", LAN_ZONE="home")     # an apply: both, before the containers
        self.assertEqual(self.allowed("home"), {"192.168.1.12", "192.168.1.13"})
        self.assertEqual(set(read(self.tmp, "asked").splitlines()), {"is-active -q network-online.target"})

    def test_ufw_that_is_off_has_no_rule_of_ours_before_a_persons_own(self):
        self.firewalls()
        out = self.pair("192.168.1.12")
        self.run_step(out, UFW_STATUS="Status: inactive")
        self.assertIsNone(self.chain())
        for status, after in (("active", 1), ("inactive", None), ("active\n\nTo   Action   From", 1)):
            self.run_step(out, UFW_STATUS="Status: " + status)
            self.assertEqual(self.chain(), after)
        for env in ({"UFW_STATUS": ""}, {"UFW_EXIT": "1"}, {"UFW_STATUS": "ERROR: problem running"}):       # no answer: as it was
            self.run_step(out, says="ufw: could not set the rule for VRRP\n", **env)
            self.assertEqual(self.chain(), 1)
        os.unlink(os.path.join(self.tmp, "ufw"))            # uninstalled
        self.run_step(out)
        self.assertIsNone(self.chain())

    def test_all_jumps_go_when_ufw_is_off_and_when_the_app_goes(self):
        self.firewalls()
        out = self.pair("192.168.1.12")
        for how in ({"UFW_STATUS": "Status: inactive"}, {"gone": True}):
            self.run_step(out)
            with open(os.path.join(self.tmp, "jump"), "a") as f:
                f.write("a second one\n")
            self.run_step(out, **how)
            self.assertIsNone(self.chain())

    def test_the_step_and_gone_wait_for_each_other(self):
        self.firewalls()
        out = self.pair("192.168.1.12")
        self.run_step(out)
        with open(os.path.join(self.tmp, "iptables"), "a+") as f:
            f.seek(0)
            text = f.read().replace("\n", '\necho >> "$D/jump.was"\n', 1)
            f.truncate(0)
            f.write(text)
        for gone in (False, True):
            if gone:                                        # (firewalld's part takes the lock by itself)
                os.unlink(os.path.join(self.tmp, "vrrp.firewalld"))
            if os.path.exists(os.path.join(self.tmp, "jump.was")):
                os.unlink(os.path.join(self.tmp, "jump.was"))
            held = subprocess.Popen(["flock", self.tmp, "sh", "-c", "echo; sleep 1; test ! -e %s/jump.was" % self.tmp], stdout=subprocess.PIPE)
            held.stdout.readline()
            self.run_step(out, gone=gone)
            held.stdout.close()
            self.assertEqual(held.wait(), 0, "it did not wait")
            self.assertTrue(os.path.exists(os.path.join(self.tmp, "jump.was")))

    def test_many_default_routes_do_not_end_the_step(self):
        # `ip route | sed | head` ends with SIGPIPE when head has its line and more come: under pipefail that ended the script
        self.firewalls()
        self.run_step(self.pair("192.168.1.12"), LAN_ZONE="home", GATEWAYS=" ".join(["1"] * 20000))
        self.assertEqual(self.allowed("home"), {"192.168.1.12"})

    def test_a_firewalld_that_hangs_is_waited_for_once(self):
        self.firewalls()
        with open(os.path.join(self.tmp, "timeout"), "w") as f:
            f.write('#!/bin/bash\nshift 3; echo "$*" >> "$D/waited"; exec "$@"\n')
        os.chmod(os.path.join(self.tmp, "timeout"), 0o755)
        self.run_step(self.pair("192.168.1.12"), HANG="--get", says="firewalld: could not set the rule for VRRP\n")
        self.assertEqual([x for x in read(self.tmp, "waited").splitlines() if "--get" in x], ["firewall-cmd --get-zone-of-interface=lan0"])

    def test_a_pair_needs_a_password_and_any_word_will_do(self):
        for word in ("", '"', '""'):
            with self.subTest(word=word), self.assertRaisesRegex(KiwiError, "vip.password is empty"):
                self.stack_of(self.data(password=word))
        for word in ("kiwi", " ", "a longer one with 'quotes' and $", 'with "two" and \\n: #', "one\ntwo", "12345678", "pärpaß"):
            m, b = self.stack_of(self.data(password=word))
            self.assertEqual(b.compose["services"]["kn-vip"]["environment"]["VIP_PASSWORD"], word.replace("$", "$$"))
            self.assertEqual("vip.password is kiwi" in "".join(m.warnings), word == "kiwi")

    def test_the_image_has_no_password_of_its_own(self):
        start = os.path.join(test_render.ROOT, "images/keepalived/start.sh")
        for env in ({}, {"VIP_PASSWORD": ""}, {"VIP_PASSWORD": '"'}):
            r = subprocess.run(["sh", start], text=True, capture_output=True, env=dict(os.environ, VIP_ADDRESS="192.168.1.70/24", VIP_INTERFACE="lan0", **env))
            self.assertEqual((r.returncode, r.stdout), (1, ""))
            self.assertIn("no password", r.stderr)

    def test_keepalived_gets_the_password_as_it_was_written(self):
        # keepalived ends an unquoted word at a space, # or !, and has no way to write a " (tried in the image, 29 Dec 2026)
        text = read(test_render.ROOT, "images/keepalived/start.sh")
        self.assertEqual(text.count("exec /usr/sbin/keepalived"), 1)
        script = text.replace("/etc/keepalived", self.tmp).replace("exec /usr/sbin/keepalived", "exec true")
        for word, got in (("k3Jx9QpZ", "k3Jx9QpZ"), ("longer than eight", "longer t"), ("pa#s !{}", "pa#s !{}"), (" ", " "), ("$HOME\\", "$HOME\\"),
                          ('"pa"ir"', "pair"), ("pa\n}\nir", "pa}ir")):
            subprocess.run(["sh", "-c", script], check=True, capture_output=True, env={
                "PATH": os.environ["PATH"], "VIP_ADDRESS": "192.168.1.70/24", "VIP_INTERFACE": "lan0", "VIP_PASSWORD": word})
            self.assertEqual([x.strip() for x in read(self.tmp, "keepalived.conf").splitlines() if "auth_pass" in x], ['auth_pass "%s"' % got])


if __name__ == "__main__":
    unittest.main()
