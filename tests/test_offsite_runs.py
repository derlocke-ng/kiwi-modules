"""The copy of a backup store at another place, whole, against an rclone made up here (the outside review of 20 Dec 2026, B4): what
was lost here is not deleted there, and what is deleted there stays for 30 days."""
import datetime
import os
import re
import shutil
import subprocess
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "lib"))

import test_render  # noqa: E402
from test_render import SH3  # noqa: E402

RCLONE = r'''#!/usr/bin/env python3
import os, re, shutil, sys
F, a = os.environ["FAKE"], sys.argv[1:]
if "obscure" in a: print("obscured"); sys.exit(0)
vols = {}
while a and not a[0].endswith("rclone:1.76.1"):
    if a[0] == "-v": src, dst = a[1].split(":")[:2]; vols[dst] = src; a.pop(0)
    a.pop(0)
a.pop(0)
open(F + "/log", "a").write(" ".join(a) + "\n")
def where(p):
    if p.startswith("kiwi:"): return F + "/there/" + p[5:]
    top = "/" + p.split("/")[1]; return vols[top] + p[len(top):]
skip, backup, words, i = [], "", [], 1
while i < len(a):
    if a[i] == "--exclude": skip.append(re.compile("^" + re.escape(a[i + 1]).replace(r"\*\*", ".*").replace(r"\*", "[^/]*") + "$")); i += 1
    elif a[i] == "--backup-dir": backup = a[i + 1]; i += 1
    elif a[i] in ("--transfers", "--stats", "--bwlimit", "--ca-cert"): i += 1
    elif not a[i].startswith("--"): words.append(a[i])
    i += 1
def files(top):
    for d, _s, names in os.walk(top):
        for n in names:
            rel = os.path.join(d, n)[len(top.rstrip("/")):]
            if not any(x.match(rel) for x in skip): yield rel
cmd = a[0]
if cmd == "mkdir": os.makedirs(where(words[0]), exist_ok=True)
elif cmd == "lsf":
    d = where(words[0])
    if words[0].endswith("/snapshots") and os.path.exists(F + "/silent"): sys.exit(1)
    if not os.path.isdir(d): sys.stderr.write("directory not found\n"); sys.exit(3)
    for n in sorted(os.listdir(d)):
        isdir = os.path.isdir(d + "/" + n)
        if isdir and "--files-only" not in a: print(n + "/")
        if not isdir and "--dirs-only" not in a: print(n)
elif cmd == "size":
    d = where(words[0]); print('{"count":1,"bytes":%d}' % sum(os.path.getsize(d + r) for r in files(d)))
elif cmd == "cat":
    sys.stdout.write(open(where(words[0])).read())
elif cmd == "purge": shutil.rmtree(where(words[0]))
elif cmd in ("move", "moveto"):
    if os.path.exists(F + "/no-move"): sys.exit(1)
    src, dst = where(words[0]), where(words[1])
    if not os.path.isdir(src): sys.exit(3)
    os.makedirs(dst, exist_ok=True)
    for i, rel in enumerate(list(files(src))):          # file by file, as a server without a move of folders
        if os.path.exists(F + "/cut") and i == 5: os.remove(F + "/cut"); os.kill(os.getppid(), 9); sys.exit(1)
        os.makedirs(os.path.dirname(dst + rel), exist_ok=True); shutil.move(src + rel, dst + rel)
    if "--delete-empty-src-dirs" in a: shutil.rmtree(src); os.makedirs(src)
elif cmd in ("copy", "sync"):
    src, dst = where(words[0]), where(words[1])
    for rel in list(files(src)):
        os.makedirs(os.path.dirname(dst + rel), exist_ok=True); shutil.copy(src + rel, dst + rel)
    if cmd == "sync":
        for rel in list(files(dst)):
            if not os.path.exists(src + rel):
                if backup: os.makedirs(os.path.dirname(where(backup) + rel), exist_ok=True); shutil.move(dst + rel, where(backup) + rel)
                else: os.remove(dst + rel)
else: sys.exit("fake rclone: " + " ".join(a))
'''


class OffsiteRuns(unittest.TestCase):
    write = test_render.TestRender.write
    render = test_render.TestRender.render

    def setUp(self):
        test_render.TestRender.setUp(self)
        self.fake = os.path.join(self.tmp, "fake")
        self.there = os.path.join(self.fake, "there")
        os.makedirs(self.there)
        rt = os.path.join(self.fake, "rt")
        with open(rt, "w") as f:
            f.write(RCLONE)
        os.chmod(rt, 0o755)
        node = {k: v for k, v in SH3["node"].items() if k in ("vpn_ip", "vpn-client", "reverse-proxy", "pub_iface")}
        node["modules"] = ["vpn-client", "reverse-proxy", "backup-server"]
        node["docker_dir"] = os.path.join(self.tmp, "docker")
        node["backup-server"] = {"clients": ["sh3.home"], "offsite_url": "https://dav.example.org/kiwi", "offsite_user": "me", "offsite_password": "p"}
        out = self.render("off", dict(SH3, node=node))
        self.dir = os.path.join(self.tmp, "docker", "kn-backup-server")
        os.makedirs(os.path.dirname(self.dir))
        shutil.copytree(os.path.join(out, "kn-backup-server"), self.dir)
        with open(os.path.join(out, "kiwi", "backup-offsite.sh")) as f:
            script = f.read()
        self.data = os.path.join(self.tmp, "store")
        os.makedirs(self.data)
        script = re.sub(r"^data=.*$", "data=" + self.data, script, flags=re.M)
        script = re.sub(r"^rt=.*$", "rt=" + rt, script, flags=re.M).replace("/run/kiwi-offsite.XXXXXX", os.path.join(self.tmp, "run.XXXXXX"))
        self.script = os.path.join(self.tmp, "backup-offsite.sh")
        with open(self.script, "w") as f:
            f.write(script)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def store(self, name, snapshots):
        for sub, names in (("snapshots", snapshots), ("data/ab", ["pack-" + s for s in snapshots])):
            d = os.path.join(self.data, name, sub)
            shutil.rmtree(d, ignore_errors=True)
            os.makedirs(d)
            for n in names:
                with open(os.path.join(d, n), "w") as f:
                    f.write(n)
        with open(os.path.join(self.data, name, "config"), "w") as f:
            f.write("config of " + name)

    def copy(self, *argv):
        r = subprocess.run(["bash", self.script, *argv], capture_output=True, text=True, env=dict(os.environ, FAKE=self.fake), timeout=60)
        self.said = r.stdout + r.stderr
        return r.returncode

    def held(self, name, top=""):
        d = os.path.join(self.there, top, name, "snapshots")
        return sorted(os.listdir(d)) if os.path.isdir(d) else []

    def good(self):
        p = os.path.join(self.dir, "offsite-last")
        here = os.path.exists(p)
        if here:
            os.remove(p)
        return here

    def test_what_was_pruned_here_stays_there_for_a_month(self):
        today = datetime.datetime.now(datetime.timezone.utc).date()
        self.store("sh3.home", list("abcdefgh"))
        self.assertEqual(self.copy(), 0, self.said)
        self.assertEqual((self.held("sh3.home"), self.good()), (list("abcdefgh"), True))
        self.store("sh3.home", list("cdefghi"))                 # a day later: two pruned, one new
        self.assertEqual(self.copy(), 0, self.said)
        self.assertEqual((self.held("sh3.home"), self.good()), (list("cdefghi"), True))
        self.assertEqual(self.held("sh3.home", ".gone/%s" % today), ["a", "b"])
        for days, stays in ((29, True), (31, False)):
            d = os.path.join(self.there, ".gone", str(today - datetime.timedelta(days=days)))
            os.makedirs(os.path.join(d, "x"))
            self.assertEqual(self.copy(), 0, self.said)
            self.assertEqual(os.path.isdir(d), stays, days)
        self.assertEqual(self.copy("list"), 0)
        self.assertEqual(self.said.split(), ["sh3.home/"])      # (.gone is no machine)

    def test_a_store_that_lost_its_backups_is_not_followed(self):
        self.store("sh3.home", list("abcdefgh"))
        self.store("m1.home", list("xyz"))
        self.assertEqual(self.copy(), 0, self.said)
        self.good()
        for left in ([], ["h"], ["h", "new"]):
            self.store("sh3.home", left)                        # its config is there, and most of it is not
            self.store("m1.home", list("xyzw"))
            self.assertEqual(self.copy(), 1, self.said)
            self.assertIn("sh3.home: less than half", self.said)
            self.assertEqual((self.held("sh3.home")[:8], self.good()), (list("abcdefgh"), False))
            self.assertIn("w", self.held("m1.home"))            # what is new goes there all the same
        self.assertIn("new", self.held("sh3.home"))
        self.assertEqual(self.copy("fewer", "sh3.home"), 0, self.said)          # on purpose: once
        self.assertEqual((self.copy(), self.held("sh3.home"), self.good()), (0, ["h", "new"], True), self.said)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "offsite-fewer")))

    def test_the_alarm_does_not_end_by_itself(self):
        """Every night brings new snapshots: after a week they were half as many as the copy's, and it deleted the rest."""
        old = ["old%02d" % i for i in range(40)]
        self.store("sh3.home", old)
        self.assertEqual(self.copy(), 0, self.said)
        self.good()
        here = []
        for night in range(12):
            here += ["n%02d-%d" % (night, i) for i in range(6)]
            self.store("sh3.home", here)
            self.assertEqual((self.copy(), self.good()), (1, False), (night, self.said))
            self.assertEqual(len([x for x in self.held("sh3.home") if x.startswith("old")]), 40)
        self.store("sh3.home", old + here)                      # brought back
        self.assertEqual((self.copy(), self.good()), (0, True), self.said)

    def another(self, name, snapshots):
        """A repository of that name with another config: a new history."""
        self.store(name, snapshots)
        with open(os.path.join(self.data, name, "config"), "w") as f:
            f.write("a new config of " + name)

    def config(self, name, top=""):
        with open(os.path.join(self.there, top, name, "config")) as f:
            return f.read()

    def test_a_new_history_that_is_not_in_the_copy_is_no_good_copy(self):
        """The copy left it out, both ways, and said "up to date" every night: that machine had no backup at another place any
        more, and nothing said so (22 Dec 2026, found with the move of a backup server)."""
        today = datetime.datetime.now(datetime.timezone.utc).date()
        self.store("sh3.home", list("abcdefgh"))
        self.store("m1.home", list("xyz"))
        self.assertEqual(self.copy(), 0, self.said)
        self.good()
        self.another("sh3.home", ["new1"])
        self.store("m1.home", list("xyzw"))
        for _night in range(2):
            self.assertEqual((self.copy(), self.good()), (1, False), self.said)
            self.assertIn("NOT in the copy: the backups of sh3.home.", self.said)
            self.assertEqual((self.held("sh3.home"), self.held("m1.home")), (list("abcdefgh"), list("wxyz")))
        # replaced on purpose, once: the copy's own stays whole for 30 days
        self.assertEqual(self.copy("fewer", "sh3.home"), 0, self.said)
        with open(os.path.join(self.fake, "no-move"), "w"):
            pass
        self.assertEqual((self.copy(), self.held("sh3.home")), (1, list("abcdefgh")), self.said)     # not put away: not written over
        os.remove(os.path.join(self.fake, "no-move"))
        self.assertEqual((self.copy(), self.good()), (0, True), self.said)
        self.assertEqual((self.held("sh3.home"), self.config("sh3.home")), (["new1"], "a new config of sh3.home"))
        gone = ".gone/%s" % today
        (old,) = os.listdir(os.path.join(self.there, gone))
        self.assertTrue(old.startswith("sh3.home."), old)
        self.assertEqual((self.held(old, gone), self.config(old, gone)), (list("abcdefgh"), "config of sh3.home"))
        self.assertEqual((self.copy(), self.good()), (0, True), self.said)

    def test_replaced_once_also_while_another_repository_is_missing(self):
        self.store("sh3.home", list("abcd"))
        self.store("m1.home", list("xyz"))
        self.assertEqual(self.copy(), 0, self.said)
        shutil.rmtree(os.path.join(self.data, "m1.home"))
        self.another("sh3.home", ["new1"])
        self.assertEqual(self.copy("fewer", "sh3.home"), 0, self.said)
        self.assertEqual((self.copy(), self.held("sh3.home"), self.held("m1.home")), (0, ["new1"], list("xyz")), self.said)
        self.store("sh3.home", ["new2"])                        # one more new history (another config): asked about again
        self.assertEqual((self.copy(), self.held("sh3.home")), (1, ["new1"]), self.said)

    def cut_off(self):
        """The copy's repository of sh3.home on its way into .gone, with the power cut after five files."""
        self.store("sh3.home", list("abcdefgh"))
        self.assertEqual(self.copy(), 0, self.said)
        self.another("sh3.home", ["new1"])
        self.assertEqual(self.copy("fewer", "sh3.home"), 0, self.said)
        with open(os.path.join(self.fake, "cut"), "w"):
            pass
        self.assertEqual(self.copy(), -9, self.said)
        self.good()
        self.assertFalse(os.path.exists(os.path.join(self.fake, "cut")))
        time.sleep(1.1)                                         # (its folder in .gone has the second in its name)

    def put_away(self):
        gone = os.path.join(self.there, ".gone")
        return sorted(os.path.relpath(os.path.join(d, n), self.there) for d, _s, names in os.walk(gone) for n in names if n == "config")

    def test_a_move_into_gone_that_was_cut_off_comes_to_its_end(self):
        """A server that moves file by file, and the power went half way: the old repository lay in two folders of .gone after the
        next copy, and restore found it in neither (a review, 22 Dec 2026)."""
        self.cut_off()
        with open(os.path.join(self.fake, "no-move"), "w"):     # not at the next one either: the new one waits
            pass
        self.assertEqual((self.copy(), self.good()), (1, False), self.said)
        self.assertNotIn("new1", self.held("sh3.home"))
        os.remove(os.path.join(self.fake, "no-move"))
        self.assertEqual((self.copy(), self.good()), (0, True), self.said)
        self.assertEqual((self.held("sh3.home"), self.config("sh3.home")), (["new1"], "a new config of sh3.home"))
        (at,) = self.put_away()
        old, back = os.path.dirname(at), os.path.join(self.tmp, "back")
        self.assertEqual(self.copy("restore", old, back), 0, self.said)
        self.assertEqual((sorted(os.listdir(back + "/snapshots")), len(os.listdir(back + "/data/ab"))), (list("abcdefgh"), 8))
        self.store("sh3.home", ["new2"])                        # said once: one more new history is asked about again
        self.assertEqual((self.copy(), self.held("sh3.home")), (1, ["new1"]), self.said)

    def test_a_move_that_was_cut_off_goes_back_when_this_store_lost_its_own(self):
        for run in (["bring-back", "sh3.home"], []):
            with self.subTest(run):
                self.cut_off()
                shutil.rmtree(os.path.join(self.data, "sh3.home"))
                self.copy(*run)
                self.assertEqual((self.held("sh3.home"), self.config("sh3.home"), self.put_away()),
                                 (list("abcdefgh"), "config of sh3.home", []), self.said)
                if run:
                    self.assertEqual(sorted(os.listdir(os.path.join(self.data, "sh3.home", "snapshots"))), list("abcdefgh"), self.said)
                shutil.rmtree(self.there)
                os.makedirs(self.there)

    def test_a_first_copy_that_was_cut_off_goes_on(self):
        self.store("sh3.home", list("abc"))
        os.makedirs(os.path.join(self.there, "sh3.home", "data", "ab"))         # some packs, neither its config nor a snapshot
        self.assertEqual((self.copy(), self.good()), (0, True), self.said)
        self.assertEqual(self.held("sh3.home"), list("abc"))

    def test_what_the_copy_has_cannot_be_read(self):
        self.store("sh3.home", list("abcdefgh"))
        self.assertEqual(self.copy(), 0, self.said)
        self.good()
        with open(os.path.join(self.fake, "silent"), "w"):
            pass
        self.store("sh3.home", [])
        self.assertEqual((self.copy(), self.held("sh3.home"), self.good()), (1, list("abcdefgh"), False), self.said)

    def test_lost_data_under_whole_snapshots_is_a_loss_too(self):
        self.store("sh3.home", list("abcdefgh"))
        self.assertEqual(self.copy(), 0, self.said)
        self.good()
        shutil.rmtree(os.path.join(self.data, "sh3.home", "data"))
        self.assertEqual((self.copy(), self.good()), (1, False), self.said)
        self.assertEqual(len(os.listdir(os.path.join(self.there, "sh3.home", "data", "ab"))), 8)

    def test_a_store_installed_anew_gets_everything_back_and_no_rubbish(self):
        self.store("sh3.home", list("abcdefgh"))
        self.assertEqual(self.copy(), 0, self.said)
        self.store("sh3.home", list("bcdefgh"))
        self.assertEqual(self.copy(), 0, self.said)             # (.gone is there now)
        shutil.rmtree(self.data)
        os.makedirs(self.data)
        os.remove(os.path.join(self.dir, "offsite-last"))
        self.assertEqual(self.copy("first"), 0, self.said)
        self.assertEqual(sorted(os.listdir(self.data)), ["sh3.home"])
        self.assertEqual(sorted(os.listdir(os.path.join(self.data, "sh3.home", "snapshots"))), list("bcdefgh"))


if __name__ == "__main__":
    unittest.main()
