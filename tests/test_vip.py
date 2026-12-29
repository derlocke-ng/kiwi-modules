"""The virtual IP: VRRP between the pair passes the machine's own firewall, from the pair's addresses only."""
import copy
import os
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
        for name, body in (("firewall-cmd", text), ("ip", '#!/bin/bash\n[ -n "$NO_LAN" ] || echo "default via 192.168.1.1 dev lan0 proto dhcp"\n'),
                           ("iptables", '#!/bin/bash\ncase "$*" in *" -C "*) test -s "$D/jump" ;; *" -I INPUT "*) echo "$*" >> "$D/jump" ;; *) echo "$*" >> "$D/tables" ;; esac\n'),
                           ("iptables-restore", '#!/bin/bash\ncat > "$D/chain"\n')):
            with open(os.path.join(self.tmp, name), "w") as f:
                f.write(body)
            os.chmod(os.path.join(self.tmp, name), 0o755)

    def run_step(self, out, gone=False, **env):
        if gone:        # the unit is all that is left of the bundle
            lines = [x[5:] for x in read(out, "host-units/kn-vip-firewall.service").splitlines() if x.startswith("Gone=")]
            command = ["bash", "-c", "\n".join(lines).replace("/var/lib/kiwi-vip", self.tmp)]
        else:
            command = ["bash", os.path.join(out, "kiwi/vip-firewall.sh")]
        r = subprocess.run(command, text=True, capture_output=True, timeout=20,
                           env=dict(os.environ, D=self.tmp, PATH=self.tmp + ":" + os.environ["PATH"], KIWI_VIP_STATE=self.tmp, **env))
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stderr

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
        self.assertEqual(self.run_step(out), "")
        self.assertEqual(self.allowed(), {"192.168.1.12"})
        self.assertEqual(read(self.tmp, "jump").splitlines(), ["-w 5 -I INPUT -p 112 -j kiwi-vip"])
        changes = read(self.tmp, "changes")
        self.run_step(out)                                  # the same again: nothing new, one jump
        self.assertEqual((read(self.tmp, "changes"), len(read(self.tmp, "jump").splitlines())), (changes, 1))
        self.run_step(out, gone=True)
        self.assertEqual(read(self.tmp, "rules"), "")
        self.assertEqual(read(self.tmp, "tables").splitlines(), ["-w 5 -D INPUT -p 112 -j kiwi-vip", "-w 5 -F kiwi-vip", "-w 5 -X kiwi-vip"])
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
        self.assertEqual(self.run_step(self.pair("192.168.1.12")), "")

    def test_a_pair_needs_a_password_and_any_word_will_do(self):
        with self.assertRaisesRegex(KiwiError, "vip.password is empty"):
            self.stack_of(self.data(password=""))
        for word in ("kiwi", " ", "a longer one with 'quotes' and $"):
            m, b = self.stack_of(self.data(password=word))
            self.assertEqual(b.compose["services"]["kn-vip"]["environment"]["VIP_PASSWORD"], word.replace("$", "$$"))
            self.assertEqual("vip.password is kiwi" in "".join(m.warnings), word == "kiwi")

    def test_the_image_has_no_password_of_its_own(self):
        start = os.path.join(test_render.ROOT, "images/keepalived/start.sh")
        for env in ({}, {"VIP_PASSWORD": ""}):
            r = subprocess.run(["sh", start], text=True, capture_output=True, env=dict(os.environ, VIP_ADDRESS="192.168.1.70/24", VIP_INTERFACE="lan0", **env))
            self.assertEqual((r.returncode, r.stdout), (1, ""))
            self.assertIn("no password", r.stderr)


if __name__ == "__main__":
    unittest.main()
