"""The VPN server's start.sh and run.sh run as they are rendered, with stand-ins for the kernel's commands: what is loaded in which order, what a
refused rule closes, and what goes on after it. tests/netns/vpn-start.sh does the same with the kernel and packets."""
import hashlib
import ipaddress
import os
from pathlib import Path
import random
import re
import shlex
import shutil
import subprocess
import tempfile
import time
import unittest

import test_access_rules as access
from vpn_start import function

CONTROL = "10.8.0.25"
RECORDS = access.RECORDS + [(CONTROL, "c.home"), (CONTROL, "control.c.home"), ("10.8.3.9", "d.home")]
GROUPS = {"kids": dict(subnet="10.8.6.0/24", reach=["box"]), "ops": dict(subnet="10.8.3.0/24", admin=True)}
NODE = access.NODE
PARTNER = dict(endpoint="198.51.100.9", public_key="KEY", mesh="10.10.0.0/16", dns="10.10.0.1", share=["box:22"])

# Each stand-in writes a line to `calls`. The kernel: a file TABLE.CHAIN for each chain. `refuse`, `fail`: patterns of rules and of
# ip and wg commands that do not work. A pause runs `pause` (N: the how many-th of the groups' watch) and ends the loop when that fails
TOOLS = {
    "iptables-nft-restore": r"""cat > "try.$$"; grep -qE -f refuse "try.$$" && { echo "refused $(head -n 1 "try.$$")" >> calls; rm "try.$$"; exit 1; }
awk '/^\*/ {t = substr($0, 2)} /^:/ {f = "kernel/" t "." substr($1, 2); printf "" > f; close(f)}
    /^-A/ {f = "kernel/" t "." $2; print >> f; close(f)} END {if ($0 != "COMMIT") exit 1}' "try.$$" || exit 1
echo "load $(head -n 1 "try.$$" | tr -d '*') $(grep -c '^:KIWI_TRY' "try.$$") $(cat run/kiwi-start 2>/dev/null)" >> calls; rm "try.$$" """,
    "iptables-nft": r"""case "$*" in
    *" -C "*) exit 1 ;;
    *" -S") for f in kernel/"$4".KIWI_TRY_*; do [ ! -f "$f" ] || echo "-N ${f#*.}"; done ;;
    *" -F "*) echo "iptables $*" >> calls; if [ "$3" = -t ]; then : > "kernel/$4.$6"; else : > "kernel/filter.$4"; fi ;;
    *" -X "*) rm -f "kernel/${4}.$6" ;;
    *) echo "iptables $*" >> calls ;;
esac""",
    "ip": r"""echo "ip $*" >> calls; printf '%s\n' "ip $*" | grep -qE -f fail && exit 2; touch policy
case "$1 $2" in
    "rule add") shift 2; ! grep -qxF "$*" policy || { echo "RTNETLINK answers: File exists" >&2; exit 2; }; echo "$*" >> policy ;;
    "rule del") shift 2; awk -v want="$*" '{ n = split(want, w, " "); fits = !gone; for (i = 1; i < n; i += 2) if (!index(" " $0 " ", " " w[i] " " w[i + 1] " ")) fits = 0
            if (fits) gone = 1; else print } END { exit !gone }' policy > policy.new; gone=$?; mv policy.new policy; exit $gone ;;
    "rule show") grep "^pref $4 " policy; exit 0 ;;
esac""",
    "wg": r"""echo "wg $*" >> calls; case "$*" in "show wg0 endpoints") printf 'k\t198.51.100.7:51820\n' ;; esac
printf '%s\n' "wg $*" | grep -qE -f fail && exit 1
case "$*" in "set wg-fed peer "*) echo "$*" >> peers ;; esac""",
    # (a pause begins once the start is over, as five real seconds do: it holds the lock until it has said how it stands)
    "sleep": r"""[ "$1" = 5 ] || exit 1; exec 8>> run/kiwi-start.lock; flock -w 20 8; exec 8>&-; echo >> pauses; [ -e pause ] && sh ./pause "$(($(wc -l < pauses)))" """,
    "getent": "exit 2"}
# all else that the scripts call, and nothing more: whatever this machine has (its own iptables, ip and wg) is out of reach
SYSTEM = "sh bash awk sed grep cat cp mv rm date sha256sum flock sort cut tr head tail wc mkdir chmod touch env kill dirname basename".split()


class VpnStart(unittest.TestCase):
    maxDiff = None
    render = access.AccessRules.render

    @classmethod
    def setUpClass(cls):
        cls.renderer = access.modules.Renderer()

    def files(self, **kw):
        kw = dict(dict(groups=GROUPS, dns_records=RECORDS, admin_from_mesh=False), **kw)
        files = {n: self.render("vpn-server/" + n, **kw) for n in ("start.sh", "groups.rules", "run.sh")}
        files["groups.minimum"] = self.render("vpn-server/groups.rules", output="groups_minimum", **kw)
        if kw.get("federation"):
            files["shares.rules"] = self.render("vpn-server/shares.rules", **kw)
        if kw.get("unlock_public"):
            files["public.ports"] = self.render("vpn-server/public.ports", **kw)
        return files

    def folder(self, **kw):
        """A folder with a rendered master's files, whose paths lead into it, and the stand-ins."""
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)      # (a watch may still write)
        for name in ("bin", "run", "kernel"):
            (d / name).mkdir()
        for name, text in self.files(**kw).items():
            (d / name).write_text(text.replace("/etc/wireguard/", "./").replace("/run/", "run/").replace("/proc/1/fd/1", "./log")
                                  .replace("/proc/net/if_inet6", "./if_inet6"))
        shutil.copy(d / "groups.rules", d / "groups.spare")
        for name in SYSTEM:
            (d / "bin" / name).write_text('#!/bin/sh\nexec %s "$@"\n' % shutil.which(name))        # (no links: a test that puts its own here must not write through one)
            (d / "bin" / name).chmod(0o755)
        for name, text in TOOLS.items():
            if name == "sleep" and kw.get("unlock_public"):
                # Drive the public watch alone unless the test supplies its own clock.
                text = text.replace('"$1" = 5', '"$1" = 2')
            for name in {name, name.replace("-nft", "")}:
                (d / "bin" / name).write_text("#!/bin/sh\n" + text + "\n")
                (d / "bin" / name).chmod(0o755)
        for name in ("refuse", "fail", "calls", "pauses", "log"):
            (d / name).write_text("")
        for name in ("masters.sh", "home.sh"):
            (d / name).write_text("echo %s >> calls\n" % name)
        return d

    def start(self, d, *args, refuse="", fail="", pause=""):
        """One start. Returns its state without the second, and the calls. pause: a shell script for the watch's pauses, $1 the number of the pause."""
        (d / "refuse").write_text("".join(x + "\n" for x in refuse.splitlines()))
        (d / "fail").write_text("".join(x + "\n" for x in fail.splitlines()))
        for name in ("calls", "pauses"):
            (d / name).write_text("")
        if pause:
            (d / "pause").write_text(pause)
        r = subprocess.run([str(d / "bin/sh"), "-c", (d / "start.sh").read_text() + "\nwait", "start.sh", *args], cwd=d, capture_output=True, text=True, timeout=60,
                           env=dict(os.environ, PATH=str(d / "bin")))
        self.said = r.stdout + r.stderr + (d / "log").read_text()
        word = (d / "run/kiwi-firewall").read_text().split()
        return " ".join(word[:1] + word[2:]), (d / "calls").read_text().splitlines()

    def chain(self, d, name, table="filter"):
        f = d / "kernel" / (table + "." + name)
        return f.read_text().splitlines() if f.exists() else None

    FULL = dict(home_key="enabled", other_master=dict(name="two", address="10.8.0.2"), federation={"away": PARTNER}, has_vpn_client=True,
                unlock_relay={"7500": CONTROL + ":7500"}, local_rings={"home": 7502}, phones_subnet="10.9.0.0/16", phones_ip="10.9.0.1",
                unlock_tunnels=[61005])

    TRANSLATED = {"away": dict(PARTNER, mesh=access.MESH, seen_as=dict(mesh="10.208.0.0/16", link="10.8.255.254"))}

    def master_routes(self, samples):
        """Read the real WireGuard counters in hear() and record each route change in decide()."""
        loop = self.render("vpn-server/masters.sh", masters_port=51823, has_vpn_client=False, phones_subnet="")
        script = (loop[loop.index("SESSION="):loop.index("umask")] +
                  loop[loop.index("key_re="):loop.index("tell()")] +
                  loop[loop.index("declare -A told="):loop.index("up=0 missed=")] + function(loop, "decide"))
        script += r"""
set -u
me=10.8.0.1 name=b link=wg-masters
wg() {
    case $3 in
        transfer) echo peer "$bytes" 252 ;;
        latest-handshakes) echo peer "$handshake" ;;
        allowed-ips) echo peer 10.8.5.4/32 ;;
    esac
}
ip() { echo "$sec $2 $3"; }
say() { :; }
while read -r sec bytes shake_time remote; do
    if [ "$shake_time" != - ]; then handshake=$((EPOCHSECONDS - shake_time)); fi
    hear "$sec"
    # A duplicate report skips decide(), but hear() has already sampled wg0.
    if [ "$remote" = - ]; then continue; fi
    told[10.8.5.4]=$remote
    decide "$sec"
done
"""
        data = "".join("%s %s %s %s\n" % row for row in samples)
        result = subprocess.run(["bash", "-c", script], input=data, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.splitlines()

    def test_the_masters_list_says_whose_turn_it_is(self):
        """Two masters restart and update one after the other: the word stands in the list they give each other, also without Pi-hole.
        Only a file of this machine with an address of the turn list counts; else the row says that nobody has a turn."""
        loop = self.render("vpn-server/masters.sh", masters_port=51823, has_vpn_client=False, phones_subnet="")
        tell = loop[loop.index("tell()"):loop.index("serving=''")]
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            notice = d / "masters.turn"

            def heard():
                r = subprocess.run(["bash", "-euc", "run=$PWD home=$PWD conf=$PWD/masters.conf SLOW=30\n"
                                    "declare -A here=([10.8.0.5]=1) via=()\n%s\ntell 500\ncat heard" % tell],
                                   cwd=d, capture_output=True, text=True, timeout=10)
                self.assertEqual((r.returncode, r.stderr), (0, ""))
                return r.stdout.splitlines()
            free = ["at 500", "10.8.0.5 1", "turn -", "end"]
            self.assertEqual(heard(), free)
            notice.write_text("kiwi-master-turn 127.4.5.6\n")
            self.assertEqual(heard(), ["at 500", "10.8.0.5 1", "turn 127.4.5.6", "end"])
            for text in ("", "kiwi-master-turn\n", "kiwi-master-turn 10.8.0.1\n", "other 127.4.5.6\n", "kiwi-master-turn 127.4.5.6 x\n"):
                notice.write_text(text)
                self.assertEqual(heard(), free, repr(text))
            notice.unlink()
            (d / "elsewhere").write_text("kiwi-master-turn 127.4.5.6\n")
            notice.symlink_to("elsewhere")
            self.assertEqual(heard(), free)

    def test_idle_phone_after_link_restart(self):
        # A counted 1044, 1256 (a new handshake), 1288 and 1320 bytes from the drill's phone pf.
        # Replay those counters with B's keepalives two seconds later. Two repeated lists
        # leave ages of 2/0, 6/2, 8/4, 10/6, ... at each cycle.
        rows = [(0, 1044, 106, 22)]
        rows.extend((s, 1044, "-", s - 2) for s in range(2, 26, 2))
        for start, count in [(26, 1256), (52, 1288), (78, 1320)]:
            for age in range(0, 26, 2):
                remote = "-" if age in (0, 4) else max(0, age - 4)
                rows.append((start + age, count, 0 if start + age == 26 else "-", remote))
        self.assertEqual(self.master_routes(rows), ["0 replace 10.8.5.4/32", "36 del 10.8.5.4/32"])

    def test_phone_keeps_its_direct_route_while_using_the_other_master(self):
        # In the kernel drill with pf pinging B, A saw only a keepalive, a rekey and a keepalive.
        # Once its next keepalive is late here it goes over the link: 30 seconds, not the minute of one that says nothing to either.
        rows = [(0, 372, 90, 0)]
        for s in range(2, 126, 2):
            count = 372 if s < 10 else 404 if s < 36 else 616 if s < 62 else 648
            rows.append((s, count, 0 if s == 36 else "-", 0))
        self.assertEqual(self.master_routes(rows), ["0 replace 10.8.5.4/32", "10 del 10.8.5.4/32", "94 replace 10.8.5.4/32"])

    def test_a_phone_with_its_keepalive_here_alone_never_changes_its_way(self):
        # Five minutes of keepalives every 25 seconds here, a packet every second at the other master
        rows = [(s, 1000 + 32 * (s // 25), 2 - s // 120 if s % 120 == 0 else "-", 0) for s in range(0, 300)]
        self.assertEqual(self.master_routes(rows)[1:], ["25 del 10.8.5.4/32"])     # (the first keepalive ends what came before it)

    def test_a_peer_made_anew_is_no_slow_one(self):
        # A lone keepalive marks it as slow. Its counter starts again when the peer is made anew: the mark goes with it.
        rows = [(s, 1000, 0 if s == 0 else "-", 0) for s in range(0, 10, 2)] + [(10, 1032, "-", 0)]
        rows += [(s, 0, "-", 0) for s in range(12, 30, 2)]
        self.assertEqual(self.master_routes(rows), ["6 replace 10.8.5.4/32", "10 del 10.8.5.4/32", "18 replace 10.8.5.4/32"])

    def test_machine_needs_three_looks_to_return(self):
        # A machine sends every second. One brief return must not interrupt its link.
        rows = [(s, 180 + 256 * min(s // 2, 3), 0 if s == 0 else "-", 0) for s in range(0, 18, 2)]
        rows += [(s, 1204, "-", 0) for s in range(18, 30, 2)]
        rows += [(s, 1204 + 128 * (s - 28), "-", 0) for s in range(30, 40, 2)]
        self.assertEqual(self.master_routes(rows), ["12 replace 10.8.5.4/32", "34 del 10.8.5.4/32"])

    def test_one_old_packet_does_not_take_a_route_from_the_other_master(self):
        rows = [(0, 128, 100, 0), (2, 256, "-", 0)]
        rows += [(s, 256, "-", max(0, s - 18)) for s in range(4, 34, 2)]
        self.assertEqual(self.master_routes(rows), ["0 replace 10.8.5.4/32"])

    def test_translation_requires_both_routes_and_marks(self):
        for fail in ("wg set wg-fed private-key", "ip addr add .* dev wg-fed", "ip route replace default dev wg-fed table 301",
                     "ip rule add pref 90", "ip rule add pref 100"):
            d = self.folder(federation=self.TRANSLATED)
            state, calls = self.start(d, fail=fail)
            self.assertEqual(state, "open wg-fed", self.said)
            self.assertNotIn("ip rule del pref 0 lookup local", calls)
            self.assertFalse(any("NETMAP" in x.read_text() for x in (d / "kernel").glob("nat.*")))
            self.assertIn("-A KIWI_OUTPUT -o wg-fed -j DROP", self.chain(d, "KIWI_OUTPUT") or [])
            if fail.startswith(("wg ", "ip addr")):
                self.assertFalse(any(x.startswith(("ip link set wg-fed", "wg set wg-fed peer", "ip rule add pref 90")) for x in calls))

    def test_a_replacement_local_rule_really_looks_up_local(self):
        for fail in ("", "rule add pref 100"):
            d = self.folder(federation=self.TRANSLATED)
            (d / "policy").write_text("pref 0 lookup local\npref 100 lookup main\n")
            state, calls = self.start(d, fail=fail)
            self.assertIn("ip rule add pref 100 lookup local", calls)
            self.assertEqual(state, "open wg-fed" if fail else "open")
            self.assertIn("pref %d lookup local" % (0 if fail else 100), (d / "policy").read_text().splitlines())

    def test_an_exit_needs_every_mesh_exception(self):
        d = self.folder(federation={"away": dict(PARTNER, exit=True)})
        state, calls = self.start(d, fail="ip route replace throw 10.8.0.0/16")
        self.assertEqual(state, "open wg-fed", self.said)
        self.assertNotIn("ip route replace default dev wg-fed table 202", calls)
        self.assertFalse(any("rule add pref 111" in line for line in calls))

    def test_translations_are_withdrawn_before_a_restart_and_reinstated_last(self):
        d = self.folder(federation=self.TRANSLATED)
        # Observe each commit and the instant the old route goes away.
        restore = d / "bin/iptables-nft-restore"
        restore.write_text(restore.read_text() + """
if grep -q NETMAP kernel/nat.KIWI_OUTPUT 2>/dev/null; then
    grep -q 'CONNMARK --set-mark 301' kernel/mangle.KIWI_OUTPUT || echo unmarked >> unsafe
fi
""")
        ip = d / "bin/ip"
        ip.write_text(ip.read_text().replace('touch policy', '''touch policy
if [ "$*" = "link del wg-fed" ] && grep -q NETMAP kernel/nat.KIWI_OUTPUT; then echo unrouted >> unsafe; fi'''))
        self.assertEqual(self.start(d)[0], "open", self.said)
        self.assertIn("-A KIWI_OUTPUT -d 10.208.0.0/16 -m mark --mark 301 -j NETMAP --to 10.8.0.0/16", self.chain(d, "KIWI_OUTPUT", "nat"))
        for refused in ("^-A KIWI_OUTPUT -d 10.208.0.0/16 -j CONNMARK", "^-A KIWI_OUTPUT -d 10.208.0.0/16 .*NETMAP"):
            state, _ = self.start(d, refuse=refused)
            self.assertIn("wg-fed", state)
            self.assertFalse(any("NETMAP" in f.read_text() for f in (d / "kernel").glob("nat.*")))
            self.assertEqual(self.start(d)[0], "open", self.said)
        self.assertFalse((d / "unsafe").exists())

    def test_a_retry_cannot_change_a_working_exit_or_leave_a_translation(self):
        for refused in ("sport 51820 -j MARK", "-j KIWI_FED$"):
            d = self.folder(has_vpn_client=True, federation=self.TRANSLATED)
            state, calls = self.start(d, fail="ip link add wg-fed", pause="""
                if [ "$1" = 12 ]; then echo retry >> calls; : > fail; echo '%s' > refuse; fi
                [ "$1" -lt 14 ]""" % refused)
            self.assertEqual(state, "open wg-fed", self.said)
            later = calls[calls.index("retry") + 1:]
            self.assertIn("ip link add wg-fed type wireguard", later)
            self.assertFalse(any(x.startswith("ip route replace default via") for x in later))
            self.assertTrue(any("sport 51820 -j MARK" in x for x in self.chain(d, "KIWI_OUTPUT", "mangle")))
            self.assertFalse(any("NETMAP" in f.read_text() for f in (d / "kernel").glob("nat.*")))

    def test_the_real_gateway_precedes_removal_of_the_wireguard_mark(self):
        d = self.folder(has_vpn_client=True)
        self.assertEqual(self.start(d)[0], "open")
        for fail in ("^ip route replace default via 172.20.0.1$", ""):
            state, calls = self.start(d, refuse="sport 51820 -j MARK", fail=fail)
            self.assertEqual(state, "closed" if fail else "open without=marks,internet")
            gateway = calls.index("ip route replace default via 172.20.0.1")
            changes = [n for n, line in enumerate(calls) if line.startswith("load mangle 0 ")]
            if fail:
                self.assertFalse(changes)
            else:
                self.assertLess(gateway, changes[0])

    def test_a_closed_retry_reuses_both_links_and_an_omitted_master_stops(self):
        d = self.folder(**self.FULL)
        state, calls = self.start(d, fail="^ip route replace default via 172.20.0.1$")
        self.assertEqual(state, "closed")
        self.assertNotIn("masters.sh", calls)
        # A long-lived worker. The second start must leave its generation alone.
        (d / "masters.sh").write_text('echo masters.sh >> calls\nwhile [ -n "$1" ] && [ "$(cat run/kiwi-masters)" = "$1" ]; do /bin/sleep .05; done\necho stopped >> calls\n')
        refused = "-A KIWI_FORWARD -s 10.8.0.0/16 -d 172.20.0.0/24 -j DROP"
        self.assertEqual(self.start(d, refuse=refused)[0], "closed")
        generation = (d / "run/kiwi-masters").read_text()
        self.assertTrue(generation)
        state, calls = self.start(d, "again", refuse=refused)
        self.assertEqual(state, "closed")
        self.assertEqual((d / "run/kiwi-masters").read_text(), generation)
        self.assertFalse(any(x in ("masters.sh", "ip link del wg-fed", "ip link delete wg-masters") for x in calls))
        state, calls = self.start(d, refuse="-j KIWI_(TRY_)?MASTERS$")
        self.assertEqual(state, "open wg-masters")
        self.assertIn("ip link delete wg-masters", calls)
        for _ in range(50):
            if "stopped" in (d / "calls").read_text():
                break
            time.sleep(.02)
        self.assertIn("stopped", (d / "calls").read_text())

    def test_features_are_probed_before_wg0_and_only_grants_are_omitted(self):
        for refused, want in (("-m conntrack", "open without=boot,phones"), ("--icmp-type", "open"), ("-j REJECT", "open"),
                              ("CONNMARK", "open without=relay")):
            d = self.folder(**self.FULL, groups=dict(GROUPS, ops=dict(GROUPS["ops"], reach=["nodes"], peers=False)))
            for args in (["closed"], []):
                state, calls = self.start(d, *args, refuse=refused)
                self.assertEqual(state, "starting" if args else want, self.said)
                self.assertEqual(sum(x.startswith("refused") for x in calls), 1, calls)
                self.assertFalse(list((d / "kernel").glob("*.KIWI_TRY_*")))
                rules = self.rules(d)
                for via in ({}, {"-i": "wg-masters"}, {"-o": "wg-masters"}):
                    for dst, port in ((CONTROL, "443"), (access.NODE, "22")):
                        self.assertEqual(self.verdict(rules, "KIWI_FORWARD", self.packet("10.8.3.8", dst, port, **via)), "ACCEPT", refused)
                self.assertEqual(self.verdict(rules, "KIWI_INPUT", self.packet("10.8.3.8", "10.8.254.53", "53")), "ACCEPT")
                self.assertEqual(self.verdict(rules, "KIWI_INPUT", self.packet("10.8.3.8", "10.8.254.53", "80")), "DROP")
                if refused == "-m conntrack":
                    self.assertTrue(any("-m state --state ESTABLISHED,RELATED" in x for x in self.chain(d, "KIWI_SHUT_VPN")))
            self.assertIn("masters.sh", calls)
            self.assertTrue(any("7502 " in x and x.endswith("-j KIWI_RELAY") for x in self.chain(d, "KIWI_INPUT")))
            self.assertFalse(any(refused in f.read_text() for f in (d / "kernel").iterdir()))
        d = self.folder()
        self.start(d, "closed", refuse="-m conntrack|-m state")
        self.assertIsNone(self.chain(d, "KIWI_FORWARD"))

    def test_control_without_a_page_alias(self):
        records = [r for r in RECORDS if not r[1].startswith("control.")]
        for given in ({}, {"control_ip": CONTROL}):
            for reach, want in ((["nodes"], "ACCEPT"), (["box:22"], "DROP")):
                groups = dict(GROUPS, ops=dict(GROUPS["ops"], reach=reach, peers=False))
                d = self.folder(dns_records=records, groups=groups, **given)
                for args in (["closed"], []):
                    self.start(d, *args)
                    self.assertEqual(self.verdict(self.rules(d), "KIWI_FORWARD", self.packet("10.8.3.9", CONTROL, "443")), want)
                    self.assertEqual(self.verdict(self.rules(d), "KIWI_FORWARD", self.packet("10.8.3.9", CONTROL, "8740")), want)
                if given:
                    self.assertIn("-A KIWI_SHUT_WHO -s " + CONTROL + " -j KIWI_SHUT_MAY", self.chain(d, "KIWI_SHUT_WHO"))

    def test_a_missing_grant_and_a_refused_group_use_the_spare(self):
        groups = dict(GROUPS, ops=dict(GROUPS["ops"], reach=["nodes"], peers=False))
        d = self.folder(groups=groups)
        path = d / "groups.rules"
        good = path.read_text()
        source = "-A KIWI_GROUPS_FWD -s 10.8.3.0/24 "
        for broken in (good.replace(source + "-d " + CONTROL + " -j ACCEPT\n", ""),
                       good.replace("COMMIT", source + "-m cgroup --path absent -j DROP\nCOMMIT")):
            self.assertNotEqual(broken, good)
            path.write_text(broken)
            for args in (["closed"], []):
                state, _ = self.start(d, *args, refuse="-m cgroup")
                self.assertEqual(state, "starting" if args else "open")
                for dst, port in ((CONTROL, "443"), (access.NODE, "22")):
                    self.assertEqual(self.verdict(self.rules(d), "KIWI_FORWARD", self.packet("10.8.3.7", dst, port)), "ACCEPT")
                self.assertEqual(self.verdict(self.rules(d), "KIWI_FORWARD", self.packet("10.8.3.7", "10.8.3.17")), "DROP")

    def test_one_spare_group_does_not_replace_a_newer_restriction(self):
        d = self.folder()
        groups = dict(GROUPS, ops=dict(GROUPS["ops"], reach=[], peers=False))
        new = self.files(groups=groups)["groups.rules"]
        (d / "groups.rules").write_text(new.replace("COMMIT", "-A KIWI_GROUPS_FWD -s 10.8.6.0/24 -m cgroup --path absent -j DROP\nCOMMIT"))
        self.assertEqual(self.start(d, refuse="-m cgroup")[0], "open", self.said)
        self.assertEqual(self.chain(d, "KIWI_GROUPS_FWD"), [line for line in new.splitlines() if line.startswith("-A KIWI_GROUPS_FWD")])
        self.assertEqual(self.verdict(self.rules(d), "KIWI_FORWARD", self.packet("10.8.3.8", CONTROL, "443")), "DROP")

    def test_a_previous_minimum_cannot_restore_a_revoked_grant(self):
        groups = dict(GROUPS, ops=dict(GROUPS["ops"], reach=[], peers=False))
        d = self.folder(groups=groups)
        (d / "groups.minimum").write_text(self.files()["groups.minimum"])
        for name in ("groups.rules", "groups.spare"):
            path = d / name
            path.write_text(path.read_text().replace("COMMIT", "-A KIWI_GROUPS_FWD -s 10.8.3.0/24 -m cgroup --path absent -j DROP\nCOMMIT"))
        self.assertEqual(self.start(d)[0], "open groups=ops")
        self.assertEqual(self.verdict(self.rules(d), "KIWI_FORWARD", self.packet("10.8.3.8", CONTROL, "443")), "DROP")

    def test_live_group_recovery_refreshes_the_minimum_and_survives_a_link_retry(self):
        d = self.folder(**self.FULL)
        (d / "good").write_text(self.files(**self.FULL, groups=dict(GROUPS, ops=dict(GROUPS["ops"], reach=["nodes"], peers=False)))["groups.rules"])
        for name in ("groups.rules", "groups.spare", "groups.minimum"):
            (d / name).write_text("")
        pause = """case $1 in
            1) cp good groups.rules ;;
            2) cp kernel/filter.KIWI_SHUT_MAY rights; : > fail ;;
            14) exit 1 ;;
        esac"""
        state, calls = self.start(d, fail="link add wg-fed", refuse="-s 10.8.3.0/24 -p icmp --icmp-type echo-reply", pause=pause)
        self.assertEqual(state, "open groups=ops", self.said)
        self.assertEqual(calls.count("ip link add wg-fed type wireguard"), 2)
        self.assertEqual((d / "rights").read_text().splitlines(), self.chain(d, "KIWI_SHUT_MAY"))
        for src, dst, port, want in (("3.7", CONTROL, "443", "ACCEPT"), ("3.7", access.NODE, "22", "ACCEPT"), ("3.7", access.NODE, "80", "DROP"),
                                     ("3.7", "10.8.3.17", "22", "DROP"), ("6.7", access.NODE, "80", "ACCEPT")):
            self.assertEqual(self.verdict(self.rules(d), "KIWI_FORWARD", self.packet("10.8." + src, dst, port)), want)
        self.assertEqual((d / "firewall.state").read_text(), (d / "run/kiwi-firewall").read_text())

    def test_no_checksum_from_a_rename_after_the_commit(self):
        d = self.folder()
        shutil.copy(d / "groups.rules", d / "first")
        (d / "second").write_text(self.files(groups=dict(GROUPS, ops=dict(GROUPS["ops"], reach=[], peers=False)))["groups.rules"])
        (d / "bin/mv").write_text('#!/bin/sh\ncase "$*" in *kiwi-groups*) exit 1 ;; esac\nexec %s "$@"\n' % shutil.which("mv"))
        self.start(d, pause="case $1 in 1) cp second groups.rules ;; 2) cp kernel/filter.KIWI_GROUPS_FWD seen; cp first groups.rules ;; *) exit 1 ;; esac")
        rule = "-A KIWI_GROUPS_FWD -s 10.8.3.0/24 -d 10.8.0.0/16 -j DROP"
        self.assertIn(rule, (d / "seen").read_text().splitlines())
        self.assertNotIn(rule, self.chain(d, "KIWI_GROUPS_FWD"))
        self.assertEqual(self.verdict(self.rules(d), "KIWI_FORWARD", self.packet("10.8.3.7", CONTROL, "443")), "ACCEPT")

    def test_a_cut_during_a_live_commit_leaves_a_retry_pending(self):
        d = self.folder()
        (d / "bin/mv").write_text("""#!/bin/sh
if [ -e updating ] && grep -q '^open .*groups=all' "$2"; then kill -9 "$PPID"; exit 1; fi
exec %s "$@"
""" % shutil.which("mv"))
        state, _ = self.start(d, pause='[ "$1" = 1 ] || exit 1; touch updating; : > groups.rules')
        self.assertIn("-A KIWI_GROUPS_FWD -i wg0 ! -s 10.8.0.0/24 -j KIWI_SHUT", self.chain(d, "KIWI_GROUPS_FWD"))
        self.assertEqual(state, "starting")
        (d / "updating").unlink()
        (d / "pause").unlink()
        self.assertEqual(self.start(d, "again")[0], "open groups=all")
        self.assertEqual((d / "firewall.state").read_text(), (d / "run/kiwi-firewall").read_text())

    def test_cut_addresses_survive_a_bad_conf_on_either_master(self):
        d = self.folder(**self.FULL)
        (d / "wg0.conf").write_text("[Interface]\nPrivateKey=P=\n# peer (a)\n[Peer]\nPublicKey=K=\nAllowedIPs=10.8.3.7/32\nAllowedIPs=10.8.3.8/32\n")
        (d / "cut-keys").write_text("a K=\n")
        for args in (["closed"], []):
            self.start(d, *args, pause="case $1 in 1) rm wg0.conf ;; 2) : > wg0.conf ;; 3) echo broken > wg0.conf ;; *) exit 1 ;; esac")
            for via in ("wg0", "wg-masters"):
                for src in ("10.8.3.7", "10.8.3.8"):
                    for chain, dst, port in (("KIWI_INPUT", access.MASTER, "53"), ("KIWI_FORWARD", CONTROL, "443")):
                        self.assertEqual(self.verdict(self.rules(d), chain, self.packet(src, dst, port, **{"-i": via})), "DROP", (args, via, src))
        self.assertEqual((d / "pauses").read_text().count("\n"), 4)
        (d / "wg0.conf").unlink()
        (d / "bin/sleep").write_text("#!/bin/sh\necho waited >> calls\n")
        r = subprocess.run(["bash", "run.sh", "cut-addresses"], cwd=d, env={"PATH": str(d / "bin")})
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("waited", (d / "calls").read_text())

    def test_ipv6_is_closed_before_wg0(self):
        d = self.folder(**self.FULL)
        (d / "if_inet6").write_text("")
        tool = d / "bin/ip6tables"
        tool.write_text('#!/bin/sh\ncase "$*" in *" -C "*) exit 1 ;; esac\necho "v6 $*" >> calls\n')
        tool.chmod(0o755)
        for args in (["closed"], []):
            _, calls = self.start(d, *args)
            self.assertEqual([x for x in calls if x.startswith("v6")], ["v6 -w 5 -I " + x + " wg+ -j DROP" for x in ("INPUT 1 -i", "FORWARD 1 -i", "FORWARD 1 -o")])

        # Refused, or a kernel without IPv6: the VPN starts all the same (nobody is locked out for what WireGuard refuses anyway)
        tool.write_text("#!/bin/sh\nexit 1\n")
        for there in (True, False):
            if not there:
                (d / "if_inet6").unlink()
            state, _ = self.start(d)
            self.assertEqual(state.split()[0], "open")
            self.assertEqual("refused the IPv6 rules" in self.said, there)

    def test_a_damaged_line_in_the_cut_list_cuts_nobody_else_off(self):
        """One line that names no peer kept the VPN down for everybody. The good lines count all the same."""
        d = self.folder(**self.FULL)
        (d / "wg0.conf").write_text("[Interface]\nPrivateKey=P=\n# peer (a)\n[Peer]\nPublicKey=K=\nAllowedIPs=10.8.3.7/32\n"
                                    "# pc (b)\n[Peer]\nPublicKey=L=\n# other (c)\n[Peer]\nPublicKey=M=\nAllowedIPs=10.8.3.9/32\n")
        (d / "cut-keys").write_text("garbage\na K=\nb L=\none two three\n")      # (b: a PC at home, its address is its node's now)
        for args in (["closed"], []):
            self.start(d, *args)
            got = [self.verdict(self.rules(d), "KIWI_INPUT", self.packet(src, access.MASTER, "53")) for src in ("10.8.3.7", "10.8.3.9")]
            self.assertEqual((got[0], got[1] in ("ACCEPT", None)), ("DROP", True), args)

    def test_no_state_is_published_from_a_failed_write(self):
        d = self.folder()
        self.start(d)
        files = [d / p for p in ("firewall.state", "run/kiwi-firewall")]
        previous = [p.read_text() for p in files]
        script = d / "start.sh"
        script.write_text('echo() { case "$*" in starting*) return 1 ;; esac; command echo "$@"; }\n' + script.read_text())
        _, calls = self.start(d)
        self.assertEqual([p.read_text() for p in files], previous)
        self.assertFalse(any(x.startswith("load ") for x in calls))

    def test_wireguard_does_not_acknowledge_a_changed_file_or_failed_publication(self):
        d = self.folder()
        script = (d / "run.sh").read_text()
        body = 'conf=wg0.conf cut=cut-keys loaded=loaded\n' + ''.join(function(script, name) for name in ("look", "said", "forget", "drop", "remember"))
        body += 'echo first > wg0.conf; before=$(look); echo second > wg0.conf; echo previous > loaded; remember "$before"; [ ! -e loaded ] && [ -z "$have" ] || exit 1\n'
        body += 'echo key > cut-keys; peers() { echo a b; }; wg() { [ "$4" != a ]; }; remember "$(look)"; [ ! -e loaded ] && [ -z "$have" ] || exit 1\n'
        body += 'rm cut-keys; remember "$(look)"; [ -s loaded ] && [ "$have" = "$(look)" ] || exit 1; forget || exit 1\n'
        body += 'mkdir loaded.new; remember "$(look)"; [ ! -e loaded ] && [ -z "$have" ]'
        r = subprocess.run(["bash", "-c", body], cwd=d, capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_a_failed_starting_retry_waits_a_minute(self):
        history = self.runner(["starting", "starting", "starting", "open"], (0, 10, 59, 61))
        self.assertEqual([lines.count("start.sh again") for lines in history], [1, 1, 1, 2])

    def test_each_namespace_observer_must_see_traffic(self):
        d = self.folder()
        passed = function((access.ROOT / "tests/netns/vpn-start.sh").read_text(), "passed")
        observe = 'W=.; declare -A observer=([m]=$$ [c]=$$ [x]=$$ [non]=$$)\n' + passed

        def count(command="passed"):
            return subprocess.run(["bash", "-c", observe + command], cwd=d, capture_output=True, text=True)
        for n in ("m", "c", "x", "non"):
            (d / ("got-" + n)).write_text("203.0.113.10 udp 9200 5 0\n")
        self.assertEqual(count().stdout, "0\n")
        self.assertNotEqual(count("observer[x]=99999999; passed").returncode, 0)
        (d / "got-non").write_text("")
        self.assertNotEqual(count().returncode, 0)
        (d / "got-non").write_text("203.0.113.10 udp 9200 1 0\n10.8.1.9 udp 9101 17 2\n")
        self.assertEqual(count().stdout, "17\n")
        (d / "got-c").unlink()
        self.assertNotEqual(count().returncode, 0)

    def test_the_order_of_a_start(self):
        """Closed first, then what names and admins need, then the links, NAT and marks; the filter table's load is the last thing."""
        d = self.folder(**self.FULL)
        (d / "run/kiwi-start").write_text("the start before\n")
        state, calls = self.start(d)
        self.assertEqual(state, "open", self.said)
        loads = [i for i, x in enumerate(calls) if x.startswith("load ") and x.split()[2] == "0"]
        self.assertEqual([calls[i].split()[1] for i in loads], ["filter", "mangle", "nat", "filter"])
        self.assertNotIn("the start before", calls[loads[0]])       # what that one left behind changes nothing any more, from before it is closed

        def at(text):
            return next(i for i, x in enumerate(calls) if text in x)
        for text in ("ip route replace 10.8.0.0/16 dev wg0", "ip addr replace 10.8.254.53/16 dev wg0", "ip rule add pref 110 fwmark 65 table 201"):
            self.assertTrue(loads[0] < at(text) < loads[1], text)
        for text in ("ip link add wg-fed", "ip rule add pref 80 "):         # (a link that fails here translates nothing)
            self.assertTrue(loads[0] < at(text) < loads[1], text)
        self.assertTrue(loads[2] < at("ip route replace default via 172.20.0.3") < loads[3])
        self.assertEqual([x for x in calls if x.startswith("ip rule del")], [])     # (a policy rule that works is never away)
        self.assertEqual(calls.count("masters.sh"), 1)
        # in the chain itself: the links first, the other master's before the linked networks', then the groups
        rules = self.chain(d, "KIWI_FORWARD")
        places = [rules.index("-A KIWI_FORWARD " + x) for x in ("-i wg-masters -j KIWI_MASTERS", "-o wg-masters -j KIWI_MASTERS", "-i wg-fed -j KIWI_FED", "-j KIWI_GROUPS_FWD",
                                                                "-i wg0 -j ACCEPT")]
        self.assertEqual(places, sorted(places))

    def test_either_backend_is_the_one_of_the_folder(self):
        for ours, restore in ((False, "iptables-nft-restore"), (True, "iptables-restore")):
            d = self.folder()
            if ours:            # (our image, which made iptables the right one itself)
                (d / "bin/kiwi-iptables").write_text("#!/bin/sh\n")
                (d / "bin/kiwi-iptables").chmod(0o755)
            for name in ("iptables-nft-restore", "iptables-restore"):
                (d / "bin" / name).write_text((d / "bin" / name).read_text().replace("#!/bin/sh\n", "#!/bin/sh\necho used %s >> calls\n" % name))
            state, calls = self.start(d)
            self.assertEqual((state, {x for x in calls if x.startswith("used")}), ("open", {"used " + restore}), self.said)

    def test_what_only_refines_is_left_out_and_named(self):
        for rule, name in (("TCPMSS", "mss"), ("-j LOG", "log"), ("hashlimit", "limits")):
            d = self.folder(**self.FULL)
            state, calls = self.start(d, refuse=rule)
            self.assertEqual(state, "open without=" + name, self.said)
            self.assertIn("-A KIWI_FORWARD -j KIWI_GROUPS_FWD", self.chain(d, "KIWI_FORWARD"))
            self.assertIn("-A KIWI_INPUT -i wg0 -s 10.8.0.0/16 -p tcp --dport 51826 --syn " + (
                "-j ACCEPT" if name == "limits" else "-m hashlimit --hashlimit-upto 60/min --hashlimit-burst 30 --hashlimit-mode srcip --hashlimit-name kiwi_home -j ACCEPT"),
                self.chain(d, "KIWI_INPUT"))
            self.assertEqual(len([x for x in self.chain(d, "KIWI_RELAY") if " -s 198.51.100.7 " in x]), 1)
            self.assertIn("ip route replace default via 172.20.0.3", calls)

    def test_what_gives_something_closes_only_itself(self):
        for rule, state, chain, line in (
                ("MASQUERADE", "open without=internet,containers", "KIWI_FORWARD", "-A KIWI_FORWARD -i wg0 -o eth0 ! -d 172.20.0.0/24 -j DROP"),
                ("^:KIWI_BOOT|KIWI_TRY_BOOT", "open without=boot", "KIWI_FORWARD", "-A KIWI_FORWARD -i wg0 -d 10.8.240.0/20 -j DROP"),
                ("NETMAP", "open without=phones", "KIWI_FORWARD", "-A KIWI_FORWARD -i wg0 -d 10.9.0.0/16 -j DROP"),
                ("dport 7500 -j DNAT", "open without=relay", "KIWI_INPUT", "-A KIWI_INPUT -i eth0 -p tcp --dport 7502 -m conntrack --ctstate NEW -j DROP"),
                ("-j KIWI_(TRY_)?FED$", "open wg-fed", "KIWI_FORWARD", "-A KIWI_FORWARD -o wg-fed -j DROP"),
                ("-s 10.8.6.0/24 .*-j (ACCEPT|DROP)", "open groups=kids", "KIWI_GROUPS_FWD", "-A KIWI_GROUPS_FWD -s 10.8.6.0/24 -j KIWI_SHUT")):
            d = self.folder(**self.FULL)
            got, _calls = self.start(d, refuse=rule)
            self.assertEqual(got, state, self.said)
            self.assertIn(line, self.chain(d, chain), rule)
            self.assertIn("-A KIWI_GROUPS_FWD -s 10.8.3.0/24 -d 10.8.0.1 -j ACCEPT", self.chain(d, "KIWI_GROUPS_FWD"))
            self.assertIn("-A KIWI_SHUT_WHO -s 10.8.3.0/24 -j KIWI_SHUT_MAY", self.chain(d, "KIWI_SHUT_WHO"))
        # every rule of a refused group is out, not the refused one alone
        self.assertEqual([x for x in self.chain(d, "KIWI_GROUPS_FWD") if "10.8.6.0/24" in x], ["-A KIWI_GROUPS_FWD -s 10.8.6.0/24 -j KIWI_SHUT"])

    def test_a_refused_refusal_leaves_it_closed(self):
        d = self.folder()
        state, calls = self.start(d, refuse="-A KIWI_FORWARD -s 10.8.0.0/16 -d 172.20.0.0/24 -j DROP")
        self.assertEqual(state, "closed", self.said)
        self.assertEqual(self.chain(d, "KIWI_FORWARD"), ["-A KIWI_FORWARD -i wg0 -j KIWI_CUT", "-A KIWI_FORWARD -j KIWI_SHUT"])
        self.assertIn("ip addr replace 10.8.254.53/32 dev wg0", calls)      # (the names' address is there all the same)
        self.assertIn("-A KIWI_SHUT_WHO -s 10.8.3.0/24 -j KIWI_SHUT_MAY", self.chain(d, "KIWI_SHUT_WHO"))       # (nor are the admins locked out)
        # what the kernel does not take at all changes nothing
        d = self.folder()
        self.assertEqual(self.start(d, refuse="KIWI_SHUT")[0], "starting")
        self.assertIsNone(self.chain(d, "KIWI_FORWARD"))
        # at a second start the rules of before stay, but the addresses in the Tang servers' gate do not: the watch that forgets them has ended
        d = self.folder(**self.FULL)
        self.start(d)
        before = self.chain(d, "KIWI_FORWARD")
        state, calls = self.start(d, refuse="KIWI_SHUT")
        self.assertEqual((state, self.chain(d, "KIWI_FORWARD"), [x for x in calls if "KIWI_RELAY" in x]), ("starting", before, ["iptables -w 5 -F KIWI_RELAY"]))

    def test_the_way_back_of_wireguards_own_packets(self):
        """Without it nothing goes through the VPN client: the default route stays at the real interface, and the clients have no Internet."""
        d = self.folder(**self.FULL)
        for fail, refuse, state in (("rule add pref 110", "", "open without=exit,internet"), ("", "sport 51820 -j MARK", "open without=marks,internet")):
            got, calls = self.start(d, fail=fail, refuse=refuse)
            self.assertEqual(got, state, self.said)
            self.assertEqual([x for x in calls if "replace default" in x and "table" not in x], ["ip route replace default via 172.20.0.1"])
            self.assertIn("-A KIWI_FORWARD -i wg0 -o eth0 ! -d 172.20.0.0/24 -j DROP", self.chain(d, "KIWI_FORWARD"))

    def test_a_file_that_is_not_whole_closes_every_group(self):
        good = self.files()["groups.rules"]
        for text in ("", "COMMIT\n", "*filter\nCOMMIT\n", good.splitlines()[0] + "\n*filter\nCOMMIT\n", good[:len(good) // 2], good.replace("COMMIT\n", ""), good + "-A X\n",
                     good.split("\n", 1)[1], re.sub(r"(?m)^-A \S+ -s 10\.8\.6\.0/24 .*\n", "", good), re.sub(r"(?m)^-A .* -j DROP$", "???", good, count=1),
                     good.replace("COMMIT", "-A KIWI_GROUPS_FWD -j ACCEPT\nCOMMIT")):
            d = self.folder()
            (d / "groups.rules").write_text(text)
            self.assertEqual(self.start(d)[0], "open groups=all", text[-80:])
            self.assertEqual(self.chain(d, "KIWI_GROUPS_FWD"), ["-A KIWI_GROUPS_FWD -i wg0 ! -s 10.8.0.0/24 -j KIWI_SHUT"])
            # A good file opens them. A broken replacement closes them again.
            (d / "good").write_text(good)
            state, _calls = self.start(d, pause="case $1 in 1) cp good groups.rules ;; 2) cp kernel/filter.KIWI_GROUPS_FWD loaded; printf '*filter\\nCOMMIT\\n' > groups.rules ;; 3) ;; *) exit 1 ;; esac")
            self.assertEqual(state, "open groups=all", self.said)
            self.assertEqual((d / "loaded").read_text().splitlines(), [x for x in good.splitlines() if x.startswith("-A KIWI_GROUPS_FWD")])
            self.assertIn("-A KIWI_GROUPS_FWD -i wg0 ! -s 10.8.0.0/24 -j KIWI_SHUT", self.chain(d, "KIWI_GROUPS_FWD"))

    def test_rules_that_were_cut_off_are_never_loaded(self):
        """The text of a load ends with `whole`. Without it (a full disk, a function that failed) there is no COMMIT: an empty set would open everything."""
        d = self.folder()
        script = "ipt=iptables-nft left=out\n" + "".join(function((d / "start.sh").read_text(), f) for f in ("restore", "load")) + "load filter KIWI_FORWARD"
        for text, code in (("filter -A KIWI_FORWARD -j KIWI_SHUT\n", 1), ("", 1),
                           ("filter -A KIWI_FORWARD -j KIWI_SHUT\npart in\nfilter -A KIWI_SHUT -j DROP\npart out\nnot\nfilter -A X\nelse\nfilter -A KIWI_SHUT -j ACCEPT\npart\nnat -A KIWI_OUTPUT -j ACCEPT\nwhole\n", 0)):
            r = subprocess.run([str(d / "bin/sh"), "-c", script], input=text, cwd=d, capture_output=True, text=True, env=dict(os.environ, PATH=str(d / "bin")))
            self.assertEqual((r.returncode, self.chain(d, "KIWI_FORWARD")), (code, None if code else ["-A KIWI_FORWARD -j KIWI_SHUT"]), r.stderr)
        self.assertEqual(self.chain(d, "KIWI_SHUT"), ["-A KIWI_SHUT -j DROP", "-A KIWI_SHUT -j ACCEPT"])

    def test_the_watch_knows_which_file_it_loaded(self):
        """The file changes between the look at it and the load, and back again: what is loaded in the end is what is there."""
        d = self.folder()
        first = (d / "groups.rules").read_text()
        (d / "other").write_text(self.files(dns_records=[("10.8.0.7" if ip == access.NODE else ip, name) for ip, name in RECORDS])["groups.rules"])
        (d / "first").write_text(first)
        (d / "bin/cat").write_text('#!/bin/sh\nif [ -e swap ] && [ "$1" = ./groups.rules ]; then rm swap; cp other groups.rules; fi\nexec %s "$@"\n' % shutil.which("cat"))
        see = "cp kernel/filter.KIWI_GROUPS_FWD seen.$1; "
        self.start(d, pause=see + "case $1 in 1) sed -i '2a # new' first; cp first groups.rules; : > swap ;; 2) cp first groups.rules ;; 3) ;; *) exit 1 ;; esac")
        seen = [["7" if "-d 10.8.0.7 -j ACCEPT" in x else "9" for x in (d / ("seen.%d" % n)).read_text().splitlines() if "-d 10.8.0.7 -j ACCEPT" in x or "-d 10.8.0.9 -j ACCEPT" in x]
                for n in (1, 2, 3)]
        self.assertEqual(seen, [["9"], ["7"], ["9"]])

    def test_a_link_that_was_refused_is_tried_again(self):
        d = self.folder(**self.FULL)
        wait = "[ $1 -lt %d ] || : > refuse; [ $1 -lt 30 ]"
        state, calls = self.start(d, refuse="-j KIWI_(TRY_)?MASTERS$", pause="[ $1 -lt 30 ]")
        self.assertEqual((state, calls.count("masters.sh")), ("open wg-masters", 0))
        d = self.folder(**self.FULL)
        state, calls = self.start(d, refuse="-j KIWI_(TRY_)?MASTERS$", pause=wait % 20)
        self.assertEqual((state, calls.count("masters.sh")), ("open", 1), self.said)
        self.assertIn("-A KIWI_FORWARD -i wg-masters -j KIWI_MASTERS", self.chain(d, "KIWI_FORWARD"))
        self.assertEqual(sum(x.startswith("ip link add wg-fed") for x in calls), 1)       # (the link that works is left alone)

    def test_a_newer_start_ends_what_the_older_one_left(self):
        d = self.folder(**self.FULL)
        _state, calls = self.start(d, pause="[ $1 -lt 14 ]")
        gates = [x for x in calls if x.startswith("load filter 0 ")]
        self.assertGreater(len(gates), 3)                           # (the Tang servers' gate, anew at each sixth pause)
        _state, calls = self.start(d, pause="echo newer > run/kiwi-start; cp first groups.rules 2>/dev/null; [ $1 -lt 14 ]")
        self.assertEqual(len([x for x in calls if x.startswith("load filter 0 ")]), 2)
        self.assertEqual((d / "pauses").read_text(), "\n")          # (and its watch has ended)
        # nor what waits for the lock while the newer one begins: `locked` asks again
        script = "start=a\n" + "".join(re.search(r"(?m)^%s\(\) .*\n" % f, (d / "start.sh").read_text())[0] for f in ("locked", "current"))
        for now, ran in (("a", "yes\n"), ("b", "")):
            (d / "run/kiwi-start").write_text(now + "\n")
            self.assertEqual(subprocess.run(["sh", "-c", script + "locked echo yes"], cwd=d, capture_output=True, text=True).stdout, ran)

    def test_a_cut_peer_has_nothing_whatever_wg_does(self):
        """Its address is refused before wg0 is there, while the VPN is closed and while it is open; nobody else's is. The one of a peer that is back, or of a
        new one at the same address, works again without a new start."""
        peer = "\n# %s (1-%s)\n[Peer]\nPublicKey = %s=\nAllowedIPs = %s\n"
        conf = "[Interface]\nPrivateKey = P=\n" + peer % ("a", "a", "K", "10.8.3.7/32, 10.8.3.8/32") + peer % ("b", "b", "L", "10.8.3.9/32") + peer % ("c", "c", "M", "10.8.3.8/32")
        packets = [self.packet(ip, CONTROL, "443") for ip in ("10.8.3.7", "10.8.3.8", "10.8.3.9")]
        d = self.folder(admin_from_mesh=True)
        (d / "wg0.conf").write_text(conf)
        (d / "cut-keys").write_text("1-a K=\n")
        for args, refuse in ((["closed"], ""), ([], "-A KIWI_FORWARD -s 10.8.0.0/16 -d 172.20.0.0/24 -j DROP"), ([], "")):
            self.start(d, *args, refuse=refuse, fail="wg")          # (wg does nothing at all)
            self.assertEqual([self.verdict(self.rules(d), "KIWI_FORWARD", x) for x in packets], ["DROP", "ACCEPT", "ACCEPT"], (args, refuse))
            self.assertEqual(self.verdict(self.rules(d), "KIWI_INPUT", self.packet("10.8.3.7", access.MASTER, "53")), "DROP")
        self.start(d, pause="cp kernel/filter.KIWI_CUT seen.$1; case $1 in 1) : > cut-keys ;; 2) echo '1-b L=' > cut-keys ;; 3) ;; *) exit 1 ;; esac")
        self.assertEqual([re.findall(r"-s (\S+)", (d / ("seen.%d" % n)).read_text()) for n in (1, 2, 3)], [["10.8.3.7/32"], [], ["10.8.3.9/32"]])

    def runner(self, words, clock=(0,)):
        """run.sh with a start.sh that leaves these states, one after the other, and a clock that shows these seconds, each for a while. Returns the calls until
        the end of each."""
        d = self.folder()
        (d / "wg0.conf").write_text("[Interface]\nPrivateKey = P=\n")
        (d / "words").write_text("".join(w + "\n" for w in words))
        (d / "start.sh").write_text('echo "start.sh $*" >> calls\nw=$(head -n 1 words); sed -i 1d words\n[ "$w" != fails ] || exit 1\necho "$w 5" > run/kiwi-firewall\n')
        for name, text in (("wg-quick", 'echo "wg-quick $*" >> calls; case $1 in up) bash start.sh ;; strip) cat "$2" ;; esac'), ("sleep", "exec %s 0.1" % shutil.which("sleep"))):
            (d / "bin" / name).write_text("#!/bin/sh\n%s\n" % text)
            (d / "bin" / name).chmod(0o755)
        text = (d / "run.sh").read_text().replace("/dev/shm/", "shm/")
        text = text.replace("$((SECONDS + 60))", "$(($(cat clock) + 60))").replace('"$SECONDS"', '"$(cat clock)"')
        self.assertNotIn("SECONDS", text.replace("EPOCHSECONDS", ""))
        (d / "clock").write_text("0")
        p = subprocess.Popen([str(d / "bin/bash"), "-c", text], cwd=d, env=dict(os.environ, PATH=str(d / "bin")), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(p.wait)
        self.addCleanup(p.terminate)
        out = []
        for second in clock:
            (d / "clock.new").write_text(str(second))
            (d / "clock.new").replace(d / "clock")
            end = time.time() + 1.5
            while time.time() < end and p.poll() is None:
                time.sleep(0.05)
            out.append([x for x in (d / "calls").read_text().splitlines() if x.startswith(("start.sh", "wg-quick up"))])
        p.terminate()
        p.wait()
        return out

    def test_run_sh_closes_before_wg0_and_repeats_a_start_that_broke_off(self):
        up = ["start.sh closed", "wg-quick up ./wg0.conf", "start.sh "]
        again = ["start.sh again"]
        self.assertEqual(self.runner(["starting", "open"], (0, 500)), [up, up])
        self.assertEqual(self.runner(["starting", "closed", "closed", "open"], (0, 59, 61, 100, 122, 500)),         # refused: again after a minute
                         [up, up, up + again, up + again, up + again * 2, up + again * 2])
        self.assertEqual(self.runner(["starting", "starting", "open"]), [up + again])           # cut off: at once
        self.assertEqual(self.runner(["fails"]), [up[:1]])                                      # nothing closes: no wg0

    # ---- what works while it is closed --------------------------------------------------------------------------------------------
    def rules(self, d):
        return {f.name.split(".")[1]: [shlex.split(x)[2:] for x in f.read_text().splitlines()] for f in (d / "kernel").glob("filter.*")}

    def verdict(self, rules, chain, packet):
        """What a chain says of a new connection's first packet, from wg0 to wg0 where the packet names no other way."""
        have = dict({"-i": "wg0", "-o": "wg0", "--syn": ""}, **packet)
        for rule in rules.get(chain, []):
            wanted, fits, words = True, True, list(rule)
            while words:
                word = words.pop(0)
                if word == "!":
                    wanted = False
                    continue
                value = words.pop(0) if word != "--syn" else ""
                if word == "-j":
                    break
                if word == "-m":
                    continue
                if word in ("-s", "-d"):
                    got = ipaddress.ip_address(have[word]) in ipaddress.ip_network(value, strict=False)
                else:
                    got = have.get(word, "").startswith(value[:-1]) if value.endswith("+") else have.get(word) == value
                fits, wanted = fits and got == wanted, True
            if fits and value == "RETURN":
                return None
            if fits:
                said = "DROP" if value == "REJECT" else value if value in ("ACCEPT", "DROP") else self.verdict(rules, value, packet)
                if said:
                    return said

    @staticmethod
    def packet(src, dst, port="22", **more):
        return dict({"-s": src, "-d": dst, "-p": "tcp", "--dport": port}, **more)

    def test_a_previous_file_cannot_widen_a_device_while_starting(self):
        old = self.files()
        d = self.folder(member_of={"one": ["ops", "limit"]}, device_ips={"one": "10.8.3.7"},
                        groups=dict(GROUPS, limit=access.group(4, block=["box:22"])))
        for file in ("groups.rules", "groups.spare", "groups.minimum"):
            for name in ("groups.rules", "groups.spare", "groups.minimum"):
                (d / name).write_text("")
            (d / file).write_text(old.get(file, old["groups.rules"]))
            for args in (["closed"], []):
                self.start(d, *args)
                rules = self.rules(d)
                with self.subTest(file=file, args=args):
                    self.assertEqual(self.verdict(rules, "KIWI_FORWARD", self.packet("10.8.3.7", access.NODE)), "DROP")
                    self.assertEqual(self.verdict(rules, "KIWI_FORWARD", self.packet("10.8.3.7", CONTROL, "443")), "ACCEPT")

    def test_a_live_block_survives_a_broken_primary_before_the_spare_arrives(self):
        def config(*block):
            return dict(groups=dict(GROUPS, ops=access.group(3, admin=True, block=list(block))),
                        member_of={"a": ["ops"]}, device_ips={"a": "10.8.6.1"})
        d = self.folder(**config("internet"))
        (d / "next").write_text(self.files(**config("internet", "box:22"))["groups.rules"])
        pause = """case $1 in
            1) cp next groups.rules ;;
            2) cp kernel/filter.KIWI_GROUPS_FWD seen; : > groups.rules ;;
            3) exit 1 ;;
        esac"""
        self.assertEqual(self.start(d, pause=pause)[0], "open groups=all")
        self.assertIn("-s 10.8.6.1/32 -d 10.8.0.9 -p tcp --dport 22 -j DROP", (d / "seen").read_text())
        self.assertEqual(self.verdict(self.rules(d), "KIWI_FORWARD", self.packet("10.8.6.1", access.NODE)), "DROP")
        self.assertEqual(self.verdict(self.rules(d), "KIWI_FORWARD", self.packet("10.8.6.1", CONTROL, "443")), "ACCEPT")

    def test_a_new_block_survives_a_damaged_rule_in_the_file_that_brings_it(self):
        def config(*block):
            return dict(groups=dict(GROUPS, ops=access.group(3, admin=True, block=list(block))), member_of={"a": ["ops"]}, device_ips={"a": "10.8.6.1"})
        d = self.folder(**config("internet"))
        there = self.folder(**config("internet", "box:22"))
        new = {name: (there / name).read_text() for name in ("groups.rules", "groups.spare", "groups.minimum")}
        text = new["groups.rules"]
        line = next(x for x in text.splitlines() if x.startswith("-A KIWI_GROUPS_FWD -s 10.8.6.1/32 -d 10.8.0.9"))
        for spare in (new["groups.spare"], ""):
            for name, body in (("rules", text.replace(line + "\n", "", 1)), ("spare", spare), ("minimum", new["groups.minimum"])):
                (d / ("next." + name)).write_text(body)
            self.start(d, pause='[ "$1" = 1 ] || exit 1; for f in rules spare minimum; do cp next.$f groups.$f; done')
            with self.subTest(spare=bool(spare)):
                self.assertEqual(self.verdict(self.rules(d), "KIWI_FORWARD", self.packet("10.8.6.1", access.NODE)), "DROP")
                self.assertEqual(self.verdict(self.rules(d), "KIWI_FORWARD", self.packet("10.8.6.1", CONTROL, "443")), "ACCEPT")
            d = self.folder(**config("internet"))

    def test_closed_retires_the_watch_before_it_can_retry(self):
        d = self.folder(**self.FULL)
        pause = """case $1 in
            1) sh start.sh closed && : > fail ;;
            13) exit 1 ;;
        esac"""
        self.start(d, fail="link add wg-fed", pause=pause)
        self.assertIn("-A KIWI_FORWARD -j KIWI_SHUT", self.chain(d, "KIWI_FORWARD"))

    def test_an_ungrouped_device_in_the_plain_subnet_does_not_inherit_boot_access(self):
        d = self.folder(wg_subnet="10.8.0.1/24", no_group_subnet="10.8.0.64/26", admin_from_mesh=True, unlock_tunnels=[61005])
        for file in ("groups.rules", "groups.spare", "groups.minimum"):
            (d / file).write_text("")
        self.start(d)
        rules = self.rules(d)
        self.assertEqual(self.verdict(rules, "KIWI_FORWARD", self.packet("10.8.0.77", access.NODE)), "DROP")
        boot = [ipaddress.ip_network(line.split()[5]) for line in self.chain(d, "KIWI_PREROUTING", "nat") if line.endswith("-j KIWI_BOOT")]
        self.assertFalse(any(ipaddress.ip_address("10.8.0.77") in net for net in boot))
        self.assertTrue(any(ipaddress.ip_address("10.8.0.60") in net for net in boot))

    def test_start_with_pre_member_of_rules(self):
        d = self.folder()
        shutil.copy(Path(__file__).with_name("pre-member-of.rules"), d / "groups.rules")
        for name in ("groups.spare", "groups.minimum"):
            (d / name).unlink()
        self.assertEqual(self.start(d)[0], "open", self.said)
        for src, dst, want in (("10.8.3.7", CONTROL, "ACCEPT"), ("10.8.6.7", access.NODE, "ACCEPT"),
                               ("10.8.6.7", CONTROL, "DROP"), ("10.8.0.60", access.NODE, "ACCEPT")):
            self.assertEqual(self.verdict(self.rules(d), "KIWI_FORWARD", self.packet(src, dst)), want)

    def test_closed_uses_the_device_before_its_admin_range(self):
        groups = dict(GROUPS, limited=access.group(4, admin=True, peers=False), ordinary=access.group(5))
        ips = {"up": "10.8.6.7", "down": "10.8.3.7", "plain": "10.8.0.70", "one": "10.8.3.8", "two": "10.8.0.71"}
        members = dict(up=["ops"], down=["ordinary"], plain=["ordinary"], one=["limited"], two=["limited"])
        for good in ("rules", "minimum", "none"):
            d = self.folder(groups=groups, member_of=members, device_ips=ips, admin_from_mesh=True)
            for name in ("groups.rules", "groups.spare", "groups.minimum")[:{"rules": 0, "minimum": 2, "none": 3}[good]]:
                (d / name).write_text("")
            self.start(d, "closed")
            rules = self.rules(d)
            for name, src in ips.items():
                with self.subTest(good=good, name=name):
                    for dst, port in ((CONTROL, "443"), (access.NODE, "22"), ("10.8.6.9", "22")):
                        allowed = name == "up" or name in ("one", "two") and dst != "10.8.6.9"
                        self.assertEqual(self.verdict(rules, "KIWI_FORWARD", self.packet(src, dst, port)),
                                         "ACCEPT" if allowed else "DROP", dst)

    def test_admin_blocks_still_apply_without_files_and_during_recovery(self):
        groups = dict(GROUPS, ops=access.group(3, admin=True, block=["box:22"]),
                      cautious=access.group(5, admin=True, block=["c:443", "internet"]))
        d = self.folder(groups=groups, member_of={"one": ["cautious"]}, device_ips={"one": "10.8.3.7"})
        (d / "groups.rules").rename(d / "good")
        for name in ("groups.spare", "groups.minimum"):
            (d / name).write_text("")
        self.assertEqual(self.start(d)[0], "open groups=all")
        for args in ((), ("closed",)):
            if args:
                self.start(d, *args)
            for src, want in (("10.8.3.7", ["ACCEPT", "DROP"]), ("10.8.3.8", ["DROP", "ACCEPT"])):
                with self.subTest(src=src, args=args):
                    self.assertEqual([self.verdict(self.rules(d), "KIWI_FORWARD", self.packet(src, dst, port))
                                      for dst, port in ((access.NODE, "22"), (CONTROL, "443"))], want)
        self.assertEqual(self.start(d, pause='[ "$1" = 1 ] || exit 1; cp good groups.rules')[0], "open")
        self.assertEqual(self.verdict(self.rules(d), "KIWI_FORWARD", self.packet("10.8.3.7", CONTROL, "443")), "DROP")

    def reaches(self, d, *ways):
        """(ADDRESS, TO, PORT) of each way: is it there? To the Internet it leaves by eth0."""
        rules = self.rules(d)
        return "".join("+" if self.verdict(rules, "KIWI_FORWARD", self.packet(src, dst, port, **({"-o": "eth0"} if dst == "1.1.1.1" else {}))) == "ACCEPT" else "-"
                       for src, dst, port in ways)

    MACHINE = access.RECORDS + [(CONTROL, "c.home"), (CONTROL, "control.c.home"), ("10.8.0.7", "other.home")]

    def test_a_block_that_the_kernel_refuses_closes_that_group_alone(self):
        """The block itself holds, for the whole address then. The VPN comes up, and the rest of the ways of the same admins to SSH and the control node stay."""
        ops, kids, one, node = "10.8.3.7", "10.8.6.7", "10.8.6.9", access.NODE
        ways = [(ops, CONTROL, "443"), (ops, "10.8.0.7", "22"), (ops, node, "22"), (one, CONTROL, "443"), (CONTROL, node, "22"), (kids, node, "80")]
        for block, member, refuse, closed, opened, state in (
                ("box:19132", {}, "-s 10.8.3.0/24 .*-p udp", "++--+-", "++--++", "ops"),
                ("box:19132", {"one": ["ops"]}, "-s 10.8.6.9/32 .*-p udp", "+++++-", "++++++", "device.one"),
                ("c:19132", {}, "-s 10.8.3.0/24 .*-p udp", "-++-+-", "-++-++", "ops"),
                ("box:19132", {}, "-s 10.8.3.0/24 .*-j (ACCEPT|DROP)", "----+-", "----++", "ops")):
            for good in (True, False):
                d = self.folder(groups=dict(GROUPS, ops=access.group(3, admin=True, block=[block])), member_of=member, device_ips={"one": one}, dns_records=self.MACHINE)
                for name in () if good else ("groups.rules", "groups.spare", "groups.minimum"):
                    (d / name).write_text("")
                with self.subTest(refuse=refuse, block=block, good=good):
                    self.start(d, "closed", refuse=refuse)
                    self.assertIn("-A KIWI_FORWARD -j KIWI_SHUT", self.chain(d, "KIWI_FORWARD") or [], self.said)
                    self.assertEqual(self.reaches(d, *ways), closed)
                    self.assertEqual(self.start(d, refuse=refuse)[0], "open groups=" + (state if good else "all"), self.said)
                    self.assertEqual(self.reaches(d, *ways), opened if good else closed)
        # the same with a rule that comes while the VPN is open, until the kernel takes it
        d = self.folder(dns_records=self.MACHINE)
        (d / "next").write_text(self.files(groups=dict(GROUPS, ops=access.group(3, admin=True, block=["box:19132"])), dns_records=self.MACHINE)["groups.rules"])
        see = "mkdir seen.$1; cp kernel/filter.* seen.$1; "
        self.assertEqual(self.start(d, refuse="-p udp --dport 19132", pause=see + "case $1 in 1) cp next groups.rules ;; 3) : > refuse ;; 5) exit 1 ;; esac")[0], "open")
        for n, want in ((1, "++++++"), (2, "++--++"), (3, "++--++"), (5, "++++++")):
            shutil.rmtree(d / "kernel")
            shutil.copytree(d / ("seen.%d" % n), d / "kernel")
            self.assertEqual(self.reaches(d, *ways[:3], ways[4], ways[5]), want[:3] + want[4:], n)

    BLOCKED = dict(groups=dict(GROUPS, kids=dict(GROUPS["kids"], block=["box:8000"]), cautious=access.group(5, admin=True, block=["box:22"])),
                   member_of={"one": ["ops", "cautious"]}, device_ips={"one": "10.8.6.9"})

    def test_a_damaged_entry_with_a_block_closes_no_other_group(self):
        """At a start, where start.sh compares the entries with the checksums it has built in."""
        d = self.folder(**self.BLOCKED)
        good = (d / "groups.rules").read_text()
        ways = [("10.8.3.7", "1.1.1.1", "443"), ("10.8.6.9", CONTROL, "443"), ("10.8.6.9", access.NODE, "22"), ("10.8.6.7", access.NODE, "80"), ("10.8.6.7", access.NODE, "8000")]
        total = re.sub(r"(# sum 10\.8\.6\.0/24 )\S{4}", r"\1beef", good)
        rule = good.replace("-A KIWI_GROUPS_FWD -s 10.8.6.0/24 -d 10.8.0.9 -p udp --dport 8000 -j DROP\n", "")
        self.assertEqual(len({good, total, rule}), 3)
        for primary, spare, state, want in ((total, good, "open", "++-+-"), (total, total, "open", "++-+-"), (rule, good, "open", "++-+-"), (rule, rule, "open groups=kids", "++---")):
            (d / "groups.rules").write_text(primary)
            (d / "groups.spare").write_text(spare)
            self.assertEqual(self.start(d)[0], state, self.said)
            self.assertEqual(self.reaches(d, *ways), want)

    def test_a_restart_after_a_live_change_of_a_block(self):
        """A group with a block and an admin's device in several groups change while the VPN runs. Then it starts again: with the start.sh of the same apply all
        of it is there; with the one from before, or with files from before, what changed is closed and nothing else is."""
        new = dict(groups=dict(self.BLOCKED["groups"], kids=dict(GROUPS["kids"], block=["box"]), cautious=access.group(5, admin=True, block=["box:22", "box:443"])))
        new = dict(self.BLOCKED, **new)
        files, before = self.files(**new), self.files(**self.BLOCKED)
        files["groups.spare"], before["groups.spare"] = files["groups.rules"], before["groups.rules"]
        ways = [("10.8.3.7", "1.1.1.1", "443"), ("10.8.6.9", CONTROL, "443"), ("10.8.6.9", access.NODE, "443"), ("10.8.6.9", access.NODE, "22"), ("10.8.6.7", access.NODE, "80")]
        d = self.folder(**self.BLOCKED)
        for name in ("rules", "spare", "minimum"):
            (d / ("next." + name)).write_text(files["groups." + name])
        self.assertEqual(self.start(d)[0], "open")
        self.assertEqual(self.reaches(d, *ways), "+++-+")
        self.assertEqual(self.start(d, pause='[ "$1" = 1 ] || exit 1; for f in rules spare minimum; do cp next.$f groups.$f; done')[0], "open", self.said)
        self.assertEqual(self.reaches(d, *ways), "++---")
        (d / "pause").unlink()
        old_script = (d / "start.sh").read_text()
        for spare in ("groups.spare", None):            # (cut off before the spare arrived, too)
            (d / "groups.spare").write_text(files["groups.spare"] if spare else before["groups.spare"])
            self.assertEqual(self.start(d)[0], "open groups=device.one,kids,cautious", self.said)
            self.assertEqual(self.reaches(d, *ways), "++---")
        there = self.folder(**new)
        self.assertNotEqual((there / "start.sh").read_text(), old_script)
        shutil.copy(there / "start.sh", d / "start.sh")
        (d / "groups.spare").write_text(files["groups.spare"])
        self.assertEqual(self.start(d)[0], "open", self.said)
        self.assertEqual(self.reaches(d, *ways), "++---")
        for name in ("groups.rules", "groups.spare", "groups.minimum"):
            (d / name).write_text(before[name])
        self.assertEqual(self.start(d)[0], "open groups=device.one,kids,cautious", self.said)
        self.assertEqual(self.reaches(d, *ways), "++---")

    def test_a_device_that_the_file_does_not_know_yet_is_closed_alone(self):
        """start.sh has the device's own groups, the files are from before them: it does not get what the range has that it is in, and the range keeps it."""
        d = self.folder(member_of={"down": ["kids"]}, device_ips={"down": "10.8.3.9"})
        old = self.files()
        for name in ("groups.rules", "groups.spare", "groups.minimum"):
            (d / name).write_text(old.get(name, old["groups.rules"]))
        self.assertEqual(self.start(d)[0], "open groups=10.8.3.9/32", self.said)
        self.assertEqual(self.reaches(d, ("10.8.3.9", CONTROL, "443"), ("10.8.3.9", access.NODE, "22"), ("10.8.3.7", CONTROL, "443"), ("10.8.3.7", "1.1.1.1", "443")), "--++")

    def test_a_live_file_with_a_damaged_rule_and_no_minimum_keeps_the_rights_in_use(self):
        """Not those built into start.sh: they can be from before a block that came since."""
        def config(*block):
            return dict(groups=dict(GROUPS, ops=access.group(3, admin=True, block=list(block))))
        d = self.folder(**config("internet"))
        new = self.files(**config("internet", "box:22"))["groups.rules"]
        (d / "next").write_text(new)
        (d / "broken").write_text(new.replace("-A KIWI_GROUPS_FWD -s 10.8.3.0/24 -d 10.8.0.9 -p udp --dport 22 -j DROP\n", ""))
        self.assertEqual(self.start(d, pause="case $1 in 1) cp next groups.rules ;; 2) cp broken groups.rules; cp broken groups.spare; rm groups.minimum ;; 3) ;; *) exit 1 ;; esac")[0],
                         "open groups=ops", self.said)
        self.assertEqual(self.reaches(d, ("10.8.3.7", access.NODE, "22"), ("10.8.3.7", CONTROL, "443")), "-+")

    def test_closed_never_gives_what_open_refuses(self):
        """Random groups, one inside another too: each way that is there while the VPN is closed is one that groups.rules gives, whichever of its two files is
        good, and also when the kernel refuses every rule with a port in it. With one of them an admin and the control node have the control node and SSH
        just as with the open rules."""
        pick = random.Random(568)
        given = {n: 0 for n in ("both", "spare", "none")}
        for n in range(90):
            nets = ["10.8.3.0/24", "10.8.3.64/26", "10.8.0.0/24", "10.8.0.24/31", "10.8.2.0/23", "10.8.0.0/22"] if n % 3 < 2 else ["10.8.3.0/24", "10.8.3.64/26", "10.8.2.0/24", "10.8.6.0/24"]
            groups = {"g%d" % i: dict(subnet=net, reach=pick.choice([["all"], ["all"], [], ["all", "box"], ["nodes"], ["apps"], ["c"], ["c:443"], ["box:22"], ["10.8.0.0/25"]]),
                                      peers=pick.random() < .6, internet=pick.random() < .7, admin=pick.random() < .6,
                                      block=pick.choice([[], [], ["box:22"], ["c:443"], ["box"], ["peers"]]))
                      for i, net in enumerate(pick.choices(nets, k=pick.randint(1, 4)))}
            plain = pick.random() < .5
            d = self.folder(groups=groups, admin_from_mesh=plain)
            opened = {}
            for x in (d / "groups.rules").read_text().splitlines():
                if x.startswith("-A "):
                    opened.setdefault(x.split()[1], []).append(shlex.split(x)[2:])
            good = list(given)[n % 3]
            for name in {"both": (), "spare": ("groups.rules",), "none": ("groups.rules", "groups.spare")}[good]:
                (d / name).write_text("*filter\nCOMMIT\n")
            self.start(d, "closed", refuse="SHUT_MAY .* --dport " if n >= 45 else "")
            closed = self.rules(d)
            self.assertTrue(closed, self.said)
            for src in ("10.8.3.7", "10.8.3.70", "10.8.0.60", access.NODE, "10.8.2.5", CONTROL):
                at = ipaddress.ip_address(src)
                admin = src == CONTROL or plain and at in ipaddress.ip_network("10.8.0.0/24") or any(g["admin"] for g in groups.values() if at in ipaddress.ip_network(g["subnet"]))
                for dst in (CONTROL, access.NODE, "10.8.3.9", "10.8.2.77"):
                    for rest in (dict(port="22"), dict(port="443"), {"-p": "udp", "port": "53"}, {"-p": "icmp", "--icmp-type": "echo-request"}):
                        packet = self.packet(src, dst, **rest)
                        now, then = self.verdict(closed, "KIWI_FORWARD", packet), self.verdict(opened, "KIWI_GROUPS_FWD", packet) or "ACCEPT"
                        if src != dst:
                            self.assertFalse((now, then) == ("ACCEPT", "DROP"), (good, packet, groups))
                            given[good] += now == "ACCEPT"
                            if n < 45 and good != "none" and "-p" not in rest and admin and (dst == CONTROL or rest["port"] == "22"):
                                self.assertEqual(now, then, (good, packet, groups))
        self.assertTrue(all(x > 60 for x in given.values()), given)

    def test_an_admin_group_keeps_its_ssh_without_a_good_file(self):
        """As far as its own rules give it, also a group that may reach only some machines; and with neither file one that has everything."""
        admin = dict(subnet="10.8.3.0/24", admin=True)
        for reach, both, wanted in ((["box:22"], False, "DROP ACCEPT DROP"), (["nodes"], False, "ACCEPT ACCEPT DROP"), (["all"], False, "ACCEPT ACCEPT DROP"),
                                    (["all"], True, "ACCEPT ACCEPT DROP"), (["box:22"], True, "DROP ACCEPT DROP"), (["nodes"], True, "ACCEPT ACCEPT DROP")):
            d = self.folder(groups=dict(GROUPS, ops=dict(admin, reach=reach)))
            for name in ("groups.rules", "groups.spare")[:1 + both]:
                (d / name).write_text("")
            self.assertEqual(self.start(d)[0], "open groups=all")
            rules = self.rules(d)
            self.assertEqual(" ".join(self.verdict(rules, "KIWI_FORWARD", x) for x in (self.packet("10.8.3.7", CONTROL, "443"), self.packet("10.8.3.7", access.NODE),
                                                                                       self.packet("10.8.6.7", access.NODE))), wanted, reach)

    def test_the_control_node_that_only_the_other_master_hears(self):
        """Over the link between the two, both ways, while the groups or everything here is closed; and nothing else goes over it."""
        for refuse, state in (("", "open groups=all"), ("-A KIWI_FORWARD -s 10.8.0.0/16 -d 172.20.0.0/24 -j DROP", "closed")):
            d = self.folder(**self.FULL)
            (d / "groups.rules").write_text("")
            self.assertEqual(self.start(d, refuse=refuse)[0], state, self.said)
            end = time.time() + 5
            while "masters.sh" not in (d / "calls").read_text() and time.time() < end:
                time.sleep(0.05)
            self.assertIn("masters.sh", (d / "calls").read_text().splitlines(), state)          # (the link's worker, also while it is closed)
            rules, over = self.rules(d), {"-o": "wg-masters"}
            for packet, wanted in ((self.packet("10.8.3.7", CONTROL, "443", **over), "ACCEPT"), (self.packet("10.8.3.7", CONTROL, "443", **{"-i": "wg-masters"}), "ACCEPT"),
                                   (self.packet(CONTROL, access.NODE, **over), "ACCEPT"), (self.packet("10.8.6.7", CONTROL, "443", **over), "DROP"),
                                   (self.packet("10.8.3.7", access.NODE, "443", **over), "DROP"), (self.packet("10.8.3.7", CONTROL, "443", **{"-i": "wg-masters", "-o": "wg-masters"}), "DROP"),
                                   (self.packet("10.8.3.7", CONTROL, "443", **{"-o": "wg-fed"}), "DROP")):
                self.assertEqual(self.verdict(rules, "KIWI_FORWARD", packet), wanted, (state, packet))
            told = {"-s": "10.8.0.2", "-d": access.MASTER, "-p": "tcp", "--dport": "51825", "-i": "wg-masters"}
            self.assertEqual([self.verdict(rules, "KIWI_INPUT", x) for x in (told, dict(told, **{"-s": "10.8.6.7"}))], ["ACCEPT", "DROP"], state)

    def test_answers_come_before_every_refusal(self):
        """The control node inside an ordinary group: its answers to an admin, and a machine's to an admin's SSH."""
        d = self.folder(groups=dict(GROUPS, all=dict(subnet="10.8.0.0/24")))
        self.start(d, "closed")
        self.assertEqual([x.split(None, 2)[2] for x in self.chain(d, "KIWI_SHUT_VPN")][:4],
                         ["-d 10.8.240.0/20 -j DROP"] + [x % CONTROL for x in ("-d %s -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", "-s %s -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT")]
                         + ["-p tcp --sport 22 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"])
        # the closed state needs nothing that main did not need of every kernel
        d = self.folder(**dict(self.FULL, groups={"ops": dict(subnet="10.8.3.0/24", admin=True, reach=["nodes"], peers=False)}))
        self.start(d, "closed")
        used = {w for f in (d / "kernel").glob("filter.*") for x in f.read_text().splitlines() for w in x.split() if w.startswith("-")}
        self.assertLessEqual(used, {"-A", "-I", "-i", "-o", "-s", "-d", "-p", "-m", "-j", "--dport", "--sport", "--ctstate"})

    def test_a_match_that_a_group_needs_does_not_keep_the_vpn_away(self):
        """A kernel without --icmp-type: the group whose rules have it is closed but for the minimum, and the rest is open. Nor does any other line of a group."""
        groups = dict(GROUPS, ops=dict(subnet="10.8.3.0/24", admin=True, reach=["nodes"], peers=False))
        for refuse, state, ssh in (("icmp-type echo-reply", "open groups=ops", "ACCEPT"), ("-s 10.8.6.0/24 -d 10.8.0.9 ", "open groups=kids", "DROP")):
            d = self.folder(groups=groups)
            self.assertEqual(self.start(d, "closed", refuse=refuse)[0], "starting")
            self.assertIn("-A KIWI_FORWARD -j KIWI_SHUT", self.chain(d, "KIWI_FORWARD"))
            self.assertEqual(self.start(d, refuse=refuse)[0], state, self.said)
            if ssh == "ACCEPT":
                self.assertEqual(self.verdict(self.rules(d), "KIWI_FORWARD", self.packet("10.8.3.7", access.NODE)), ssh)

    # ---- where the start before this one, or a neighbour, must not matter ----------------------------------------------------------
    def test_a_changed_exit_leaves_nothing_of_the_one_before(self):
        d = self.folder(groups=GROUPS, federation={"away": dict(PARTNER, exit=True)})
        self.assertEqual(self.start(d)[0], "open", self.said)
        self.assertEqual([x for x in (d / "policy").read_text().splitlines() if "table 202" in x], ["pref 111 iif wg0 table 202"])
        (d / "start.sh").write_text(self.files(groups=GROUPS, federation={"away": dict(PARTNER, exit=["kids"])})["start.sh"].replace("/etc/wireguard/", "./").replace("/run/", "run/"))
        self.assertEqual(self.start(d)[0], "open", self.said)
        self.assertEqual([x for x in (d / "policy").read_text().splitlines() if "table 202" in x], ["pref 111 iif wg0 from 10.8.6.0/24 table 202"])

    def test_one_partner_that_fails_takes_no_other_with_it(self):
        two = {"away": PARTNER, "far": dict(PARTNER, public_key="FAR", mesh="10.11.0.0/16", dns="10.11.0.1", endpoint="198.51.100.10")}
        for fail in ("route replace 10.11.0.0/16", "peer FAR"):
            d = self.folder(federation=two)
            state, calls = self.start(d, fail=fail)
            self.assertEqual(state, "open", self.said)
            self.assertIn("-A KIWI_FORWARD -i wg-fed -j KIWI_FED", self.chain(d, "KIWI_FORWARD"))
            good = "set wg-fed peer KEY endpoint 198.51.100.9:51822 allowed-ips 10.10.0.0/16 persistent-keepalive 25"
            far = "set wg-fed peer FAR endpoint 198.51.100.10:51822 allowed-ips 10.11.0.0/16 persistent-keepalive 25"
            self.assertIn("wg " + far, calls)
            self.assertEqual((d / "peers").read_text().splitlines(), [good] if fail == "peer FAR" else [good, far])
            self.assertIn("ip route replace 10.10.0.0/16 dev wg-fed", calls)
            self.assertEqual("ip route replace 10.11.0.0/16 dev wg-fed" in calls, fail != "peer FAR")
        self.assertEqual(self.start(d, fail="link add wg-fed")[0], "open wg-fed")           # (what all of them need)

    def test_retry_only_the_failed_partner(self):
        far = dict(PARTNER, public_key="FAR", mesh="10.11.0.0/16", dns="10.11.0.1", endpoint="198.51.100.10")
        for fail in ("route replace 10.10.0.0/16", "peer KEY", "endpoint 198.51.100.9", "route replace throw", "rule add pref 90"):
            first = self.TRANSLATED["away"] if "pref 90" in fail else dict(PARTNER, exit=["kids"])
            d = self.folder(federation={"away": first, "far": far})
            state, calls = self.start(d, fail=fail, pause="""
                if [ "$1" = 12 ]; then
                    cp kernel/filter.KIWI_FORWARD before
                    cp kernel/nat.KIWI_OUTPUT translations
                    cp run/kiwi-firewall said
                    echo retry >> calls
                    : > fail
                fi
                [ "$1" -lt 14 ]""")
            self.assertEqual(state, "open", self.said)
            self.assertEqual((d / "said").read_text().split()[2:], ["wg-fed"] if first.get("exit") else [])        # (an exit that is away is said)
            before = (d / "before").read_text()
            self.assertIn("-i wg-fed -j KIWI_FED", before)
            if first.get("exit"):
                self.assertIn("-i wg0 -s 10.8.6.0/24 -o eth0 ! -d 172.20.0.0/24 -j DROP", before)
                self.assertIn("pref 111 iif wg0 from 10.8.6.0/24 table 202", (d / "policy").read_text())
            else:
                self.assertNotIn("NETMAP", (d / "translations").read_text())
                self.assertIn("NETMAP", (d / "kernel/nat.KIWI_OUTPUT").read_text())
            good = "ip route replace 10.11.0.0/16 dev wg-fed"
            self.assertIn(good, calls[:calls.index("retry")])
            self.assertEqual(calls.count(good), 1)
            self.assertEqual(calls.count("ip link del wg-fed"), 1)
            self.assertEqual(sum("peer KEY " in x for x in calls), 2)

    def test_a_kernel_that_refuses_a_failed_partners_rules_keeps_the_other(self):
        """29 Dec 2026, review: the search for what the kernel refuses tried the failed partner's rules too, and took the whole link down."""
        far = dict(PARTNER, public_key="FAR", mesh="10.11.0.0/16", dns="10.11.0.1", endpoint="198.51.100.10")
        d = self.folder(has_vpn_client=True, federation={"away": self.TRANSLATED["away"], "far": far})
        state = self.start(d, fail="rule add pref 90", refuse="NETMAP\nsport 51820 -j MARK")[0]
        self.assertTrue(state.startswith("open ") and "marks" in state and "wg-fed" not in state, (state, self.said))
        self.assertIn("-A KIWI_FORWARD -i wg-fed -j KIWI_FED", self.chain(d, "KIWI_FORWARD"))

    def test_retry_exit_routes(self):
        for fail in ("rule add pref 110", "route replace default via 172.20.0.3"):
            d = self.folder(has_vpn_client=True)
            state, calls = self.start(d, fail=fail, pause='[ "$1" != 12 ] || : > fail; [ "$1" -lt 26 ]')
            self.assertEqual(state, "open", self.said)
            self.assertEqual(sum(fail in x for x in calls), 2)
            self.assertEqual(calls.count("ip route del default via 172.20.0.1"), 1)

    def test_no_internet_for_a_linked_network_by_the_wrong_way(self):
        """Without the way through the VPN client its Internet ends as the clients' does; what is shared with it, and the containers' way to the nodes, go on."""
        for fail, refuse, state in (("rule add pref 110", "", "open without=exit,internet"), ("route replace default via 172.20.0.3", "", "open without=internet"),
                                    ("", "-o eth0 -j MASQUERADE", "open without=internet")):
            d = self.folder(**dict(self.FULL, federation={"away": dict(PARTNER, internet=True)}))
            self.assertEqual(self.start(d, fail=fail, refuse=refuse)[0], state, self.said)
            rules, link = self.rules(d), {"-i": "wg-fed"}
            self.assertEqual([self.verdict(rules, "KIWI_FORWARD", x) for x in (self.packet("10.10.0.1", "192.0.2.1", **link, **{"-o": "eth0"}), self.packet("10.10.0.1", access.NODE, **link),
                                                                               self.packet("10.8.0.60", "192.0.2.1", **{"-o": "eth0"}))], ["DROP", "ACCEPT", "DROP"], state)
            self.assertIn("-A KIWI_POSTROUTING -s 172.20.0.0/24 -o wg0 -j MASQUERADE", self.chain(d, "KIWI_POSTROUTING", "nat"))
        d = self.folder(**dict(self.FULL, federation={"away": dict(PARTNER, internet=True)}))
        self.start(d)
        self.assertEqual(self.verdict(self.rules(d), "KIWI_FORWARD", self.packet("10.10.0.1", "192.0.2.1", **{"-i": "wg-fed", "-o": "eth0"})), "ACCEPT")

    def test_a_translated_link_that_fails_translates_nothing(self):
        """Else what is meant for the partner's address reaches the machine of this network that has the same place."""
        seen = {"away": dict(PARTNER, mesh="10.8.0.0/16", seen_as=dict(mesh="10.208.0.0/16", link="10.10.0.9"))}
        for fail, refuse, rows in (("", "", 2), ("link add wg-fed", "", 0), ("", "-j KIWI_(TRY_)?FED$", 0)):
            d = self.folder(federation=seen)
            self.assertEqual(self.start(d, fail=fail, refuse=refuse)[0], "open" if rows else "open wg-fed", self.said)
            self.assertEqual(sum("NETMAP" in x for f in (d / "kernel").glob("nat.KIWI_[PO]*") for x in f.read_text().splitlines()), rows)

    def test_the_gate_without_a_limit_after_a_cold_start(self):
        """No peer has an address yet at the start, so its rule comes with the watch: without the limit, which this kernel refuses."""
        d = self.folder(unlock_relay={"7500": CONTROL + ":7500"})
        (d / "bin/wg").write_text((d / "bin/wg").read_text().replace("#!/bin/sh\n", '#!/bin/sh\n[ -s pauses ] || exit 1\n'))
        state, _calls = self.start(d, refuse="hashlimit", pause="[ $1 -lt 8 ]")
        self.assertEqual((state, self.chain(d, "KIWI_RELAY")), ("open without=limits", ["-A KIWI_RELAY -s 198.51.100.7 -j ACCEPT"]), self.said)

    # a public Tang server beside the machines' one, on the same machine (kiwi-server backlog 461: a laptop away from home)
    PUBLIC = {"7700": CONTROL + ":7590"}
    LIMIT = "-m hashlimit --hashlimit-upto 5/sec --hashlimit-burst 20 --hashlimit-mode srcip --hashlimit-name kiwi_public"

    def from_outside(self, d, source, port):
        """What the master says of a new connection from the Internet to a Tang server's port at home, below the gates' limits."""
        limits = {"--hashlimit-mode": "srcip"}
        for text in (self.LIMIT, "--hashlimit-upto 30/min --hashlimit-burst 30 --hashlimit-name kiwi_relay"):
            words = text.replace("-m hashlimit ", "").split()
            limits.update({k: v for k, v in zip(words[::2], words[1::2]) if k != "--hashlimit-mode"})
        name = {"7590": "kiwi_public", "7500": "kiwi_relay"}[port]
        limits.update({"--hashlimit-name": name, "--hashlimit-upto": "5/sec" if name == "kiwi_public" else "30/min",
                       "--hashlimit-burst": "20" if name == "kiwi_public" else "30"})
        return self.verdict(self.rules(d), "KIWI_FORWARD", self.packet(source, CONTROL, port, **dict(limits, **{"-i": "eth0", "-o": "wg0", "--ctstate": "NEW"})))

    def test_a_public_tang_server_takes_everybody_and_the_machines_one_does_not(self):
        for more in ({}, {"has_vpn_client": True}, {k: v for k, v in self.FULL.items() if k != "unlock_relay"}):
            d = self.folder(**dict(more, unlock_relay={"7500": CONTROL + ":7500"}, unlock_public=self.PUBLIC))
            self.assertEqual(self.start(d)[0], "open", self.said)
            for source in ("203.0.113.50", "198.51.100.7"):         # a hotel, and an address of the network's machines (wg's stand-in)
                self.assertEqual(self.from_outside(d, source, "7590"), "ACCEPT", source)
            self.assertEqual([self.from_outside(d, x, "7500") for x in ("203.0.113.50", "198.51.100.7")], ["DROP", "ACCEPT"])
            nat = self.chain(d, "KIWI_PREROUTING", "nat") + self.chain(d, "KIWI_POSTROUTING", "nat")
            self.assertIn("-A KIWI_PREROUTING -i eth0 -p tcp --dport 7700 -j DNAT --to-destination %s:7590" % CONTROL, nat)
            self.assertIn("-A KIWI_POSTROUTING -o wg0 -d %s -p tcp --dport 7590 -j SNAT --to-source 10.8.0.1" % CONTROL, nat)
            self.assertEqual(len([x for x in nat if "7500" in x]), 2)
            marks = self.chain(d, "KIWI_PREROUTING", "mangle") or []
            self.assertEqual("-A KIWI_PREROUTING -i eth0 -p tcp --dport 7700 -j CONNMARK --set-mark 65" in marks, "has_vpn_client" in more)
            self.start(d, "closed")
            self.assertEqual([self.from_outside(d, x, "7590") for x in ("203.0.113.50", "198.51.100.7")], ["DROP", "DROP"])

    def test_a_public_tang_server_alone_needs_no_other_gate(self):
        d = self.folder(unlock_public=self.PUBLIC, has_vpn_client=True)
        state, calls = self.start(d, pause="[ $1 -lt 8 ]")
        self.assertEqual((state, self.from_outside(d, "203.0.113.50", "7590")), ("open", "ACCEPT"), self.said)
        self.assertIn("-A KIWI_PREROUTING -i wg0 -m connmark --mark 65 -j CONNMARK --restore-mark", self.chain(d, "KIWI_PREROUTING", "mangle"))
        self.assertIsNone(self.chain(d, "KIWI_RELAY"))
        self.assertNotIn("wg show wg0 endpoints", calls)
        self.assertNotIn("KIWI_PUBLIC", self.files(unlock_relay={"7500": CONTROL + ":7500"})["start.sh"])

    def test_a_slow_home_lookup_cannot_delay_public_closure(self):
        d = self.folder(unlock_relay={"7500": CONTROL + ":7500"}, relay_names=["home.example"], unlock_public=self.PUBLIC)
        # Skip the first five home ticks. Remove the port two seconds before the next lookup.
        (d / "bin/sleep").write_text("""#!/bin/sh
exec 8>>run/kiwi-start.lock
flock -w 20 8 || exit 1
exec 8>&-
if [ "$1" != 5 ]; then
    [ ! -e finished ] && /bin/sleep "$1"
    exit
fi
echo >> pauses
case $(wc -l < pauses) in
    6) cp kernel/filter.KIWI_PUBLIC before; date +%s%N > removed; : > public.ports; /bin/sleep 2 ;;
    7) touch finished; exit 1 ;;
esac
""")
        (d / "bin/getent").write_text("""#!/bin/sh
[ -e removed ] || exit 2
touch lookup
/bin/sleep 4
exit 2
""")
        restore = d / "bin/iptables-nft-restore"
        restore.write_text(restore.read_text() + """
if [ -e removed ] && [ ! -s kernel/filter.KIWI_PUBLIC ] && [ ! -e closed ]; then date +%s%N > closed; fi
""")
        self.assertEqual(self.start(d)[0], "open", self.said)
        self.assertTrue((d / "lookup").exists())
        self.assertIn("-j ACCEPT", (d / "before").read_text())
        self.assertEqual(self.chain(d, "KIWI_PUBLIC"), [])
        elapsed = (int((d / "closed").read_text()) - int((d / "removed").read_text())) / 1e9
        self.assertLessEqual(elapsed, 5)

    def test_a_slow_name_keeps_nobody_at_home_out(self):
        """A restart closed everything before it asked for the home's address: no machine there could unlock for as long as its DNS took."""
        d = self.folder(unlock_relay={"7500": CONTROL + ":7500"}, relay_names=["home.example"], unlock_public=self.PUBLIC)
        (d / "bin/getent").write_text("""#!/bin/sh
if [ -e again ] && [ ! -e seen ]; then touch seen; for c in FORWARD RELAY PUBLIC; do cp kernel/filter.KIWI_$c while.$c; done; fi
exit 2
""")
        self.assertEqual(self.start(d, pause="exit 1")[0], "open", self.said)
        before = {c: self.chain(d, "KIWI_" + c) for c in ("FORWARD", "RELAY", "PUBLIC")}
        self.assertEqual(len(before["PUBLIC"]), 1)
        (d / "again").write_text("")
        self.assertEqual(self.start(d, pause="exit 1")[0], "open", self.said)
        during = {c: (d / ("while." + c)).read_text().splitlines() for c in before}
        self.assertEqual(during, dict(before, PUBLIC=[]))

    def test_a_refused_rate_limit_is_tried_again(self):
        """Refused once at the start, it was left out for good: the public ports stayed closed until somebody restarted the VPN server."""
        d = self.folder(unlock_relay={"7500": CONTROL + ":7500"}, unlock_public=self.PUBLIC)
        # The watch's clock (5) counts. The public gate's own (2) runs beside it until the end.
        (d / "bin/sleep").write_text("""#!/bin/sh
[ ! -e finished ] || exit 1
[ "$1" = 5 ] || exec /bin/sleep 0.05
echo >> pauses
case $(wc -l < pauses) in
    7) cp firewall.state refused; cp kernel/filter.KIWI_PUBLIC shut; : > refuse ;;
    13) /bin/sleep 1; touch finished; exit 1 ;;
esac
""")
        state, _ = self.start(d, refuse="kiwi_public")
        self.assertIn("public-limit", (d / "refused").read_text())
        self.assertEqual((d / "shut").read_text(), "")            # (closed until the limit stands)
        self.assertEqual(state, "open", self.said)
        self.assertEqual(len(self.chain(d, "KIWI_PUBLIC")), 1)
        self.assertIn("kiwi_public", self.chain(d, "KIWI_PUBLIC")[0])
        self.assertEqual(self.said.count("takes the rate limit"), 1, self.said)

    def test_an_empty_list_proves_no_rate_limit(self):
        d = self.folder(unlock_relay={"7500": CONTROL + ":7500"}, unlock_public=self.PUBLIC)
        (d / "public.ports").write_text("")
        (d / "bin/sleep").write_text("""#!/bin/sh
[ ! -e finished ] || exit 1
[ "$1" = 5 ] || exec /bin/sleep 0.05
echo >> pauses
case $(wc -l < pauses) in 7) : > refuse ;; 13) /bin/sleep 1; touch finished; exit 1 ;; esac
""")
        state, _ = self.start(d, refuse="kiwi_public")
        self.assertIn("public-limit", state)
        self.assertNotIn("takes the rate limit", self.said)

    def test_a_port_that_changes_while_the_gate_waits_closes_all_the_same(self):
        """The gate took the file's sum, waited for the lock and loaded the file of then. The port that was open only then stayed open."""
        d = self.folder(unlock_public=self.PUBLIC)
        lock = d / "bin/flock"
        lock.write_text(lock.read_text().replace("#!/bin/sh\n", "#!/bin/sh\nif [ -e race ]; then rm race; echo 7700 > public.ports; fi\n"))
        state, _ = self.start(d, pause="""case $1 in
            1) : > public.ports; touch race ;;
            2) cp kernel/filter.KIWI_PUBLIC meanwhile; : > public.ports ;;
            4) exit 1 ;;
        esac""")
        self.assertEqual(state, "open", self.said)
        self.assertIn("-j ACCEPT", (d / "meanwhile").read_text())
        self.assertEqual(self.chain(d, "KIWI_PUBLIC"), [])

    def test_a_public_port_closes_when_it_leaves_its_file(self):
        """kiwi-server takes it out when somebody switches it off, before any apply. The machines' gate is not touched by it."""
        two = dict(self.PUBLIC, **{"7701": NODE + ":7590"})
        rule = "-A KIWI_PUBLIC -d %s -p tcp --dport 7590 " + self.LIMIT + " -j ACCEPT"
        for text, left in (("", []), ("7701\n", [rule % NODE]), ("7701", [rule % NODE]), ("7700 7701\n7701 x\n77 00\n7500\n*\n\n", []), (None, []),
                           ("7701\n7700\n", [rule % NODE, rule % CONTROL])):
            d = self.folder(unlock_relay={"7500": CONTROL + ":7500"}, unlock_public=two)
            (d / "next").write_text(text or "")
            replace = "rm public.ports" if text is None else "cp next public.ports"
            state, _calls = self.start(d, pause="""case $1 in
                1) cp kernel/filter.KIWI_PUBLIC before; %s ;;
                2) cp kernel/filter.KIWI_PUBLIC live; echo 7700 > public.ports ;;
                3) exit 1 ;;
            esac""" % replace)
            self.assertEqual(state, "open", self.said)
            self.assertEqual((d / "before").read_text().splitlines(), [rule % CONTROL, rule % NODE])
            self.assertEqual((d / "live").read_text().splitlines(), left, text)
            self.assertEqual(self.from_outside(d, "198.51.100.7", "7500"), "ACCEPT")
            # Start with a different chain and stop the watch before its first poll.
            self.assertEqual(self.chain(d, "KIWI_PUBLIC"), [rule % CONTROL])
            if text is None:
                (d / "public.ports").unlink()
            else:
                (d / "public.ports").write_text(text)
            self.assertEqual(self.start(d, pause="exit 1")[0], "open", self.said)
            self.assertEqual(self.chain(d, "KIWI_PUBLIC"), left, text)
            self.assertEqual(self.from_outside(d, "198.51.100.7", "7500"), "ACCEPT")

    def test_a_public_gate_that_does_not_load_is_closed_until_it_does(self):
        d = self.folder(unlock_public=dict(self.PUBLIC, **{"7701": NODE + ":7590"}))
        state, _ = self.start(d, pause="""case $1 in
            1) echo 'KIWI_PUBLIC .*%s' > refuse; echo 7701 > public.ports ;;
            3) cp kernel/filter.KIWI_PUBLIC shut; cp firewall.state refused; : > refuse ;;
            5) exit 1 ;;
        esac""" % NODE)
        self.assertEqual((d / "shut").read_text(), "")
        self.assertIn("public=rules-refused", (d / "refused").read_text())
        self.assertEqual(state, "open")
        self.assertEqual(self.said.count("did not load. It stays closed"), 1, self.said)
        self.assertEqual(len(self.chain(d, "KIWI_PUBLIC")), 1)

    def test_the_public_gate_and_the_machines_one_fail_apart(self):
        both = dict(unlock_relay={"7500": CONTROL + ":7500"}, unlock_public=self.PUBLIC, has_vpn_client=True)
        for refuse, state, gone, stays in (("dport 7700 -j DNAT", "open without=public", "7700", "7500"), ("dport 7500 -j DNAT", "open without=relay", "7500", "7700")):
            d = self.folder(**both)
            self.assertEqual(self.start(d, refuse=refuse)[0], state, self.said)
            nat = "\n".join(self.chain(d, "KIWI_PREROUTING", "nat"))
            self.assertNotIn("--dport %s " % gone, nat)
            self.assertIn("--dport %s " % stays, nat)
            self.assertIn("-A KIWI_PREROUTING -i wg0 -m connmark --mark 65 -j CONNMARK --restore-mark", self.chain(d, "KIWI_PREROUTING", "mangle"))
            self.assertEqual(self.from_outside(d, "198.51.100.7", {"7700": "7590", "7500": "7500"}[gone]), "DROP")
            self.assertEqual(self.from_outside(d, "198.51.100.7", {"7700": "7590", "7500": "7500"}[stays]), "ACCEPT")
        for refuse in ("hashlimit", "kiwi_public"):
            d = self.folder(**both)
            state, _ = self.start(d, refuse=refuse, pause="[ $1 -lt 8 ]")
            self.assertEqual(self.chain(d, "KIWI_PUBLIC"), [])
            self.assertEqual(self.from_outside(d, "203.0.113.50", "7590"), "DROP")
            self.assertEqual(self.from_outside(d, "198.51.100.7", "7500"), "ACCEPT")
            self.assertEqual(self.from_outside(d, "203.0.113.50", "7500"), "DROP")
            self.assertEqual("kiwi_relay" in self.chain(d, "KIWI_RELAY")[0], refuse != "hashlimit")
            self.assertEqual(set(state.removeprefix("open without=").split(",")),
                             {"public", "public-limit"} | ({"limits"} if refuse == "hashlimit" else set()))
            self.assertIn("public-limit", (d / "firewall.state").read_text())
            self.assertIn("public Tang ports stay closed", self.said)
        # one without connection marks: the answers would leave through the exit
        d = self.folder(**both)
        self.assertEqual(sorted(self.start(d, refuse="CONNMARK|connmark")[0].split("without=")[1].split(",")), ["public", "relay"], self.said)

    def test_what_a_start_that_was_cut_off_tried_is_gone(self):
        d = self.folder()
        (d / "bin/iptables-nft").write_text("#!/bin/sh\necho \"iptables $*\" >> calls\ncase \"$*\" in *\" -C \"*) exit 1 ;; *\"-t nat -S\") echo '-N KIWI_TRY_OUTPUT' ;; esac\n")
        _state, calls = self.start(d)
        self.assertIn("iptables -w 5 -t nat -X KIWI_TRY_OUTPUT", calls)

    def test_a_table_that_takes_nothing_leaves_out_what_needs_it(self):
        """Each part of the marks works alone, the whole table does not: no way through the VPN client without the way back. After a minute there is a new start."""
        d = self.folder(**self.FULL)
        whole = "-A KIWI_OUTPUT -p udp --sport 51820 "
        state, calls = self.start(d, refuse=whole, pause="[ $1 -lt 11 ]")
        self.assertIn("marks", state.split("without=")[1].split(","))
        self.assertEqual([x for x in calls if "replace default" in x and "table" not in x], ["ip route replace default via 172.20.0.1"])
        self.assertIn("-A KIWI_FORWARD -i wg0 -o eth0 ! -d 172.20.0.0/24 -j DROP", self.chain(d, "KIWI_FORWARD"))
        d = self.folder(**self.FULL)
        state, calls = self.start(d, refuse=whole, pause="[ $1 -lt 10 ] || : > refuse; [ $1 -lt 16 ]")
        self.assertEqual((state, [x for x in calls if "replace default" in x and "table" not in x][-1]), ("open", "ip route replace default via 172.20.0.3"), self.said)

    def test_a_kernel_without_a_table_that_nothing_needs(self):
        """No mangle table at all (some rented containers): there it only cuts the packet size, and the VPN opens without."""
        for needed in (False, True):
            d = self.folder(**(self.FULL if needed else {}))
            tool = d / "bin/iptables-nft"
            tool.write_text(tool.read_text().replace('case "$*" in\n', 'case "$*" in\n    *"-t mangle"*) exit 3 ;;\n', 1))
            state, calls = self.start(d, refuse="^[*]mangle", pause="exit 1")
            self.assertEqual(state.split()[0], "open", self.said)
            self.assertIn("mss" if not needed else "marks", state.split("without=")[1].split(","), state)
            self.assertIsNone(self.chain(d, "KIWI_FORWARD", "mangle"))
            self.assertTrue(self.chain(d, "KIWI_FORWARD"))

    def test_a_vpn_range_written_with_an_address_in_it(self):
        """10.8.0.1/24, as a wg0.conf has it: every command here takes it, so it is no error."""
        for name, taken in (("wg_subnet", True), ("phones_subnet", False)):         # (the phones' range is translated: no host bits there)
            rule = next(v["when"] for v in access.modules.ModuleSet().modules["vpn-server"].meta["validate"] if name in v["when"])
            for value, wrong in (("10.8.0.1/24", not taken), ("10.8.0.0/24", False), ("10.8.0.0/255.255.255.0", False),
                                 ("10.8.0.1/255.255.255.0", not taken), ("10.8.0.0/255.0.255.0", True), ("10.8.0.1", True), ("fd00::/64", True)):
                self.assertEqual(bool(access.modules._jinja().compile_expression(rule)(**{name: value})), wrong, (name, value))

    def test_a_group_of_one_address_opens_again(self):
        for net in ("10.8.6.7", "10.8.6.7/32"):
            d = self.folder(groups=dict(GROUPS, kids=dict(subnet=net, reach=["box"])))
            refuse = "-s %s -d 10.8.0.9 " % net
            self.assertEqual(self.start(d, refuse=refuse, pause="exit 1")[0], "open groups=kids", self.said)
            self.assertEqual(self.start(d, refuse=refuse, pause="[ $1 -lt 2 ] || : > refuse; [ $1 -lt 4 ]")[0], "open", self.said)
            self.assertIn("-A KIWI_GROUPS_FWD -s %s -d 10.8.0.9 -j ACCEPT" % net, self.chain(d, "KIWI_GROUPS_FWD"))

    def test_a_start_cut_off_while_it_says_that_it_is_open(self):
        d = self.folder()
        (d / "firewall.state").write_text("closed 5\n")
        (d / "bin/mv").write_text("#!/bin/sh\ncase $(cat \"$2\") in open*) echo >> moves; [ $(cat moves | wc -l) != 2 ] || { kill -9 $PPID; exit 1; } ;; esac\nexec %s \"$@\"\n" % shutil.which("mv"))
        (d / "bin/mv").chmod(0o755)
        self.start(d)
        self.start(d, "again")
        self.assertEqual([(d / f).read_text().split()[0] for f in ("firewall.state", "run/kiwi-firewall")], ["open", "open"])

    def test_share_golden_and_live_output(self):
        def bundle(links, records):
            return self.renderer.render(access.modules.StackSpec("master", "gate.home", ["vpn-server"], vpn_ip="10.8.0.1",
                                        module_config={"vpn-server": {"federation": links}}, dns_records=records))

        path = "km-vpn-server/shares.rules"
        self.assertNotIn(path, bundle({}, RECORDS).files)
        links = {"away": dict(PARTNER, share=["box", "notes", "not-here:22", "10.8.0.0/24:8443"]),
                 "near": dict(PARTNER, mesh="10.10.5.0/24", public_key="NEAR", **{"from": ["10.10.5.7"]})}
        first = bundle(links, RECORDS)
        self.assertIn(path, first.live)
        self.assertEqual(first.files[path], ((Path(__file__).parent / "golden/vpn-server/shares.rules").read_text(), 0o644))
        added = bundle(links, RECORDS + [("10.8.0.77", "not-here.home")])
        changed = {name for name in first.files if first.files[name] != added.files[name]}
        self.assertIn(path, changed)
        self.assertLessEqual(changed, first.live)

    def test_shares_close_on_a_cut_off_apply_and_on_damage(self):
        links = {"away": dict(PARTNER, **{"from": ["10.10.3.0/24"]})}
        d = self.folder(federation=links)
        path = d / "shares.rules"
        good = path.read_text()
        (d / "good").write_text(good)
        # A previous script can have shared the whole machine, or given it to a different partner.
        wrong = [self.files(federation={"away": dict(links["away"], **change)})["shares.rules"]
                 for change in (dict(share=["box"]), {"from": []}, dict(public_key="OTHER"))]
        damaged = good.replace(" -p tcp --dport 22", "")
        # Even with a correct checksum, only grants in this file's partner chains may enter the filter.
        body = good.partition("# sum ")[0].replace("COMMIT", "-A KIWI_FORWARD -j ACCEPT\nCOMMIT")
        foreign = body + "# sum " + hashlib.sha256(body.encode()).hexdigest() + "\n"
        for i, contents in enumerate([None, "", good[:len(good) // 2], damaged, good + "COMMIT\n", foreign, *wrong]):
            if contents is None:
                path.unlink()
            else:
                path.write_text(contents)
            with self.subTest(case=i):
                self.assertEqual(self.start(d)[0], "open without=shares", self.said)
                rules = self.rules(d)
                self.assertEqual(self.verdict(rules, "KIWI_FORWARD", self.packet("10.10.3.7", access.NODE, **{"-i": "wg-fed"})), "DROP")
                self.assertEqual(self.verdict(rules, "KIWI_FORWARD", self.packet("10.8.3.7", CONTROL, "443")), "ACCEPT")

        (d / "bad").write_text(damaged)
        (d / "old").write_text(wrong[0])
        state, _ = self.start(d, pause="""
            cp kernel/filter.KIWI_SHARE_1 seen.$1
            case $1 in
                1|3|5) cp good shares.rules ;;
                2) cp bad shares.rules ;;
                4) cp old shares.rules ;;
                6) rm shares.rules ;;
                *) exit 1 ;;
            esac""")
        self.assertEqual(state, "open without=shares", self.said)
        self.assertEqual([bool((d / ("seen.%d" % i)).read_text()) for i in range(1, 8)], [False, True, False, True, False, True, False])

    def test_a_closed_share_still_allows_replies_but_not_an_old_grant(self):
        d = self.folder(federation={"away": PARTNER})
        self.start(d, pause='[ "$1" = 1 ] || exit 1; rm shares.rules')
        for direction, want in (("REPLY", "ACCEPT"), ("ORIGINAL", "DROP")):
            packet = self.packet("10.10.0.7", access.NODE, **{"-i": "wg-fed", "--ctstate": "ESTABLISHED,RELATED", "--ctdir": direction})
            self.assertEqual(self.verdict(self.rules(d), "KIWI_FORWARD", packet), want, direction)

    def test_link_replies_on_a_kernel_with_only_the_state_match(self):
        for links in ({"away": PARTNER}, self.TRANSLATED):
            d = self.folder(federation=links)
            self.assertEqual(self.start(d, refuse="-m conntrack")[0], "open", self.said)
            self.assertIn("-A KIWI_FORWARD ! -i wg-fed -o wg-fed -m state --state NEW -j CONNMARK --or-mark 0x80000000", self.chain(d, "KIWI_FORWARD", "mangle"))
            for mark, want in (("0x80000000/0x80000000", "ACCEPT"), ("0", "DROP")):
                packet = self.packet("10.10.0.7", access.NODE, "80", **{"-i": "wg-fed", "--state": "ESTABLISHED,RELATED", "--mark": mark})
                self.assertEqual(self.verdict(self.rules(d), "KIWI_FORWARD", packet), want, mark)
            if links == self.TRANSLATED:
                before = self.chain(d, "KIWI_PREROUTING", "mangle")
                self.assertIn("-A KIWI_PREROUTING -d 10.208.0.0/16 -j CONNMARK --set-xmark 301/0x7fffffff", before)
                self.assertIn("-A KIWI_PREROUTING ! -i wg-fed -m connmark --mark 301/0x7fffffff -j MARK --set-mark 301", before)

    def test_a_kernel_with_neither_conntrack_nor_marks_leaves_out_the_replies_alone(self):
        d = self.folder(federation={"away": PARTNER})
        self.assertEqual(self.start(d, refuse="-m conntrack|CONNMARK|-m connmark")[0], "open without=fed-replies", self.said)
        self.assertIn("left out fed-replies", self.said)
        self.assertNotIn("left out wg-fed", self.said)
        rules = "\n".join(self.chain(d, "KIWI_FED") + self.chain(d, "KIWI_FORWARD"))
        self.assertNotIn("0x80000000", rules)
        self.assertIn("-j KIWI_SHARE_1", rules)         # (what is shared stays shared)

    def test_a_refused_share_at_start_retries_without_opening_a_stale_chain(self):
        d = self.folder(federation={"away": PARTNER})
        self.assertEqual(self.start(d)[0], "open", self.said)
        self.start(d, "closed")
        # Observe every filter commit. The old chain must either be unreachable or empty until the watch retries.
        restore = d / "bin/iptables-nft-restore"
        restore.write_text(restore.read_text() + """
if grep -q '^-A KIWI_FORWARD -i wg-fed -j KIWI_FED' kernel/filter.KIWI_FORWARD && [ -s kernel/filter.KIWI_SHARE_1 ]; then
    echo granted >> calls
fi
""")
        state, calls = self.start(d, refuse="SHARE_1 -d 10.8.0.9", pause="""
            [ "$1" = 1 ] || exit 1
            echo retry >> calls; : > refuse""")
        self.assertIn("The firewall left out shares.", self.said)
        self.assertEqual(state, "open", self.said)
        self.assertEqual([x for x in calls if x in ("retry", "granted")], ["retry", "granted"])

    def test_shares_removed_while_the_routes_change_never_open(self):
        for retry in (False, True):
            d = self.folder(federation={"away": PARTNER})
            restore = d / "bin/iptables-nft-restore"
            restore.write_text(restore.read_text() + """
if [ -e remove ] && tail -1 calls | grep -q '^load nat 0 '; then
    rm shares.rules remove
fi
""")
            if retry:
                state, _ = self.start(d, fail="link add wg-fed", pause='[ "$1" != 12 ] || { touch remove; : > fail; }; [ "$1" -le 12 ]')
            else:
                (d / "remove").touch()
                state, _ = self.start(d)
            with self.subTest(retry=retry):
                self.assertEqual(state, "open without=shares", self.said)
                self.assertEqual(self.chain(d, "KIWI_SHARE_1"), [])

    def test_share_watch_uses_the_snapshot_it_checked(self):
        links = {"away": PARTNER}
        d = self.folder(federation=links)
        for i in (7, 8):
            records = [("10.8.0.%d" % i if ip == access.NODE else ip, name) for ip, name in RECORDS]
            (d / str(i)).write_text(self.files(federation=links, dns_records=records)["shares.rules"])
        (d / "bin/cat").write_text("""#!/bin/sh
if [ "$1" = ./shares.rules ]; then
    if [ -e swap ]; then rm swap; cp 7 shares.rules; fi
    if [ -e vanish ]; then %s "$@"; rm shares.rules; exit; fi
fi
exec %s "$@"
""" % (shutil.which("cat"), shutil.which("cat")))
        self.start(d, pause="""
            cp kernel/filter.KIWI_SHARE_1 seen.$1
            case $1 in
                1) cp 8 shares.rules; touch swap ;;
                2) cp 8 shares.rules ;;
                3) cp 7 shares.rules; touch vanish ;;
                *) exit 1 ;;
            esac""")
        self.assertEqual([(d / ("seen.%d" % n)).read_text().split()[3] for n in (1, 2, 3)], [access.NODE, "10.8.0.7", "10.8.0.8"])
        self.assertEqual((d / "seen.4").read_text(), "")

    def test_share_reload_and_retry_respect_nested_peers(self):
        links = {"away": dict(PARTNER, share=["new"]), "inside": dict(PARTNER, mesh="10.10.5.0/24", public_key="IN", **{"from": ["10.10.5.7"]})}
        d = self.folder(federation=links)
        (d / "added").write_text(self.files(federation=links, dns_records=RECORDS + [("10.8.0.77", "new.home")])["shares.rules"])
        state, _ = self.start(d, fail="peer IN", pause="""
            case $1 in
                1) cp added shares.rules ;;
                12) cp kernel/filter.KIWI_FED before; : > fail ;;
                13) exit 1 ;;
            esac""")
        self.assertEqual(state, "open", self.said)
        self.assertNotIn("-j KIWI_SHARE_2", (d / "before").read_text())
        rules = self.rules(d)
        for src, new, box in (("10.10.0.7", "ACCEPT", "DROP"), ("10.10.5.7", "DROP", "ACCEPT"), ("10.10.5.8", "DROP", "DROP")):
            for dst, want in (("10.8.0.77", new), (access.NODE, box)):
                self.assertEqual(self.verdict(rules, "KIWI_FORWARD", self.packet(src, dst, **{"-i": "wg-fed"})), want, (src, dst))

    def test_a_refused_share_closes_and_retries_only_the_shares(self):
        links = {"away": PARTNER}
        d = self.folder(federation=links)
        records = [("10.8.0.7" if ip == access.NODE else ip, name) for ip, name in RECORDS]
        (d / "next").write_text(self.files(federation=links, dns_records=records)["shares.rules"])
        state, calls = self.start(d, refuse="SHARE_1 -d 10.8.0.7", pause="""
            case $1 in
                1) cp next shares.rules ;;
                2) cp kernel/filter.KIWI_SHARE_1 seen; : > refuse ;;
                3) exit 1 ;;
            esac""")
        self.assertEqual(state, "open", self.said)
        self.assertEqual((d / "seen").read_text(), "")
        self.assertEqual(self.chain(d, "KIWI_SHARE_1"), ["-A KIWI_SHARE_1 -d 10.8.0.7 -p tcp --dport 22 -j ACCEPT"])
        self.assertEqual(calls.count("ip link add wg-fed type wireguard"), 1)

    def test_named_shares_follow_machines_without_a_restart(self):
        links = {"away": dict(PARTNER, share=["new:8443"])}
        first = self.files(federation=links)
        added = self.files(federation=links, dns_records=RECORDS + [("10.8.0.77", "new.home")])
        self.assertEqual(first["start.sh"], added["start.sh"])
        self.assertNotEqual(first["shares.rules"], added["shares.rules"])
        d = self.folder(federation=links)
        (d / "added").write_text(added["shares.rules"])
        state, calls = self.start(d, pause="""
            cp kernel/filter.KIWI_SHARE_1 seen.$1
            case $1 in
                1) echo live >> calls; mv shares.rules first; cp added shares.rules ;;
                2) mv first shares.rules ;;
                *) exit 1 ;;
            esac""")
        self.assertEqual(state, "open", self.said)
        self.assertEqual([(d / ("seen.%d" % i)).read_text() for i in (1, 2, 3)],
                         ["", "-A KIWI_SHARE_1 -d 10.8.0.77 -p tcp --dport 8443 -j ACCEPT\n", ""])
        self.assertEqual([x.split()[:3] for x in calls[calls.index("live") + 1:]], [["load", "filter", "0"]] * 2)

    def test_only_an_admin_group_or_a_link_changes_the_start(self):
        """A changed start.sh starts the VPN server anew, a changed groups.rules does not: a machine or an ordinary group changes the second one."""
        first = self.files()
        for kw in (dict(groups=dict(GROUPS, kids=dict(subnet="10.8.6.0/24", reach=["all"], internet=False))), dict(groups=dict(GROUPS, guests=dict(subnet="10.8.7.0/24"))),
                   dict(groups=dict(GROUPS, nodes=dict(subnet="10.8.8.0/24", reach=["nodes"], peers=False)))):
            other = self.files(**kw)
            self.assertEqual(other["start.sh"], first["start.sh"])
            self.assertNotEqual(other["groups.rules"], first["groups.rules"])
        for reach, peers in ((["all"], True), (["all"], False), (["apps"], True), (["nodes"], False), (["box"], True)):
            groups = {"ops": dict(subnet="10.8.3.0/24", reach=reach, peers=peers, admin=True)}
            self.assertEqual(self.files(groups=groups)["start.sh"], self.files(groups=groups, dns_records=RECORDS + [("10.8.0.77", "new.home")])["start.sh"], reach)
        self.assertNotEqual(self.files(groups={"kids": dict(subnet="10.8.6.0/24", admin=True)})["start.sh"], first["start.sh"])

    def test_the_internet_for_a_group_outside_the_vpns_subnet(self):
        start = self.files(groups=dict(GROUPS, away=dict(subnet="10.12.3.0/24")))["start.sh"]
        for net in ("10.8.0.0/16", "10.12.3.0/24"):
            self.assertIn("\nnat -A KIWI_POSTROUTING -s %s -o eth0 -j MASQUERADE\n" % net, start)
        # and for the plain range when that is the one outside, once also when a group has it
        for groups in (GROUPS, dict(GROUPS, away=dict(subnet="10.12.0.0/24"))):
            start = self.files(groups=groups, wg_subnet="10.12.0.0/24")["start.sh"]
            self.assertEqual(re.findall(r"(?m)^nat -A KIWI_POSTROUTING -s (\S+) -o eth0 -j MASQUERADE$", start), ["10.8.0.0/16", "10.12.0.0/24"])


if __name__ == "__main__":
    unittest.main()
