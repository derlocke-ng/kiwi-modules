"""The copy of a backup store at another place, whole, against an rclone made up here (the outside review of 20 Dec 2026, B4): what
was lost here is not deleted there, and what is deleted there stays for 30 days."""
import datetime
import glob
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "lib"))

import test_render  # noqa: E402
from test_render import SH3  # noqa: E402

RCLONE = r'''#!/usr/bin/env -S python3 -IS
import os, re, shutil, sys, time
F, a = os.environ["FAKE"], sys.argv[1:]
if "obscure" in a: sys.exit(1) if os.path.exists(F + "/no-obscure") else print("obscured"); sys.exit(0)
vols = {}
while a and not a[0].endswith("rclone:1.76.1"):
    if a[0] == "-v": src, dst = a[1].split(":")[:2]; vols[dst] = src; a.pop(0)
    a.pop(0)
a.pop(0)
open(F + "/log", "a").write(" ".join(a) + "\n")
if os.path.exists(F + "/down"): sys.stderr.write("ERROR : dial tcp: connection refused\n"); sys.exit(1)     # (the place does not answer)
def where(p):
    if p.startswith("kiwi:"): return F + "/there/" + p[5:]
    if p.startswith("dav:kiwi"): return F + "/there" + p[8:]           # (the folder the crypt layer is in, as the place sees it)
    if p.startswith("dav:"): return F + "/home/" + p[4:]              # (an SFTP account's home: an address without a folder)
    top = "/" + p.split("/")[1]; return vols[top] + p[len(top):]
skip, backup, words, only, i, rules, old = [], "", [], None, 1, [], None
glob = lambda g: re.compile("(^|.*/)" + g[2:-2] + "$") if g.startswith("{{") else re.compile("^" + re.escape(g).replace(r"\*\*", ".*").replace(r"\*", "[^/]*") + "$")
cut = {"--max-duration": None, "--max-transfer": None}
while i < len(a):
    if a[i] in cut: cut[a[i]] = a[i + 1]; i += 2; continue
    if a[i] == "--cutoff-mode": i += 2; continue
    if a[i] == "--exclude": skip.append(glob(a[i + 1])); i += 1
    elif a[i] == "--backup-dir": backup = a[i + 1]; i += 1
    elif a[i] == "--filter": rules.append((a[i + 1][0], glob(a[i + 1][2:]))); i += 1
    elif a[i] == "--filter-from": rules += [(x[0], glob(x[2:])) for x in open(where(a[i + 1])).read().splitlines() if x]; i += 1
    elif a[i] == "--files-from-raw": only = {"/" + x for x in open(where(a[i + 1])).read().split()}; i += 1
    elif a[i] == "--min-age": assert a[i + 1] == "1d"; old = time.time() - 86400; i += 1
    elif a[i] in ("--transfers", "--stats", "--bwlimit", "--ca-cert", "--combined"): i += 1
    elif not a[i].startswith("-"): words.append(a[i])
    i += 1
def files(top):
    for d, _s, names in os.walk(top):
        for n in names:
            rel = os.path.join(d, n)[len(top.rstrip("/")):]
            if top.rstrip("/") == F + "/there" and rel.startswith("/network/"): continue    # (a name the crypt layer cannot read: skipped)
            if any(x.match(rel) for x in skip) or only is not None and rel not in only: continue
            if next((sign for sign, x in rules if x.match(rel)), "+") == "+": yield rel     # (rclone: the excludes first, then the filters)
cmd = a[0]
if cmd == "mkdir": os.makedirs(where(words[0]), exist_ok=True)
elif cmd == "lsf":
    d = where(words[0])
    if words[0].startswith("kiwi:.gone/") and os.path.exists(F + "/mute"): sys.exit(1)
    if words[0].endswith("/snapshots") and os.path.exists(F + "/silent"): sys.exit(1)
    if not os.path.isdir(d): sys.stderr.write("directory not found\n"); sys.exit(3)
    if "--format" in a and os.path.exists(F + "/look-fails"): sys.stderr.write("ERROR : error listing: connection lost\n"); sys.exit(1)
    if "-R" in a:
        if "--format" in a and os.path.exists(F + "/look-short"): print("%d %s" % (1, "sh3.home/config")); sys.exit(0)
        for rel in sorted(files(d)): print(("%d " % os.path.getsize(d + rel) if "--format" in a else "") + rel[1:])
        sys.exit(0)
    for n in sorted(os.listdir(d)):
        if words[0] == "kiwi:" and n == "network": continue
        isdir = os.path.isdir(d + "/" + n)
        if isdir and "--files-only" not in a: print(n + "/")
        if not isdir and "--dirs-only" not in a: print(n)
elif cmd == "size":
    d = where(words[0])
    if not os.path.isdir(d): sys.exit(3)
    every = [os.path.join(x, n) for x, _s, ns in os.walk(d) for n in ns] if words[0].startswith("dav:") else [d + r for r in files(d)]
    print('{"count":1,"bytes":%d}' % sum(os.path.getsize(x) for x in every))
elif cmd == "about":
    print(open(F + "/about").read() if os.path.exists(F + "/about") else "{}")
elif cmd == "deletefile": os.remove(where(words[0]))
elif cmd == "delete":
    if os.path.exists(F + "/no-delete"): sys.stderr.write("ERROR : Couldn't delete: permission denied\n"); sys.exit(1)
    for rel in list(files(where(words[0]))):
        if old is None or os.path.getmtime(where(words[0]) + rel) < old: os.remove(where(words[0]) + rel)
elif cmd == "cat" and os.path.exists(F + "/no-answer") and words[0].startswith("kiwi:.gone/sending/"):
    sys.stderr.write("ERROR : connection lost\n"); sys.exit(1)
elif cmd == "cat" and open(where(words[0]), "rb").read() == b"half":
    sys.stderr.write("ERROR : x: Failed to cat: failed to authenticate decrypted block - bad password?\n"); sys.exit(1)
elif cmd == "cat":
    s = open(where(words[0]), "rb").read(); sys.stdout.buffer.write(s); sys.stdout.flush(); sys.exit(0 if s else 1)
elif cmd == "purge": shutil.rmtree(where(words[0]))
elif cmd == "rmdir": os.rmdir(where(words[0]))
elif cmd == "check":                    # (--one-way --download --combined -: "= name" for one equal byte for byte)
    if os.path.exists(F + "/no-check"): sys.exit(2)
    src, dst = where(words[0]), where(words[1])
    for rel in files(src):
        here = os.path.exists(dst + rel)
        print(("= " if here and open(dst + rel, "rb").read() == open(src + rel, "rb").read() else "* " if here else "+ ") + rel[1:])
elif cmd == "copyto":
    if os.path.exists(F + "/no-copyto"): sys.exit(1)
    src, dst = where(words[0]), where(words[1])
    if words[1].startswith("kiwi:.gone/sending/") and os.path.exists(F + "/record-cut"):       # (cut off, and rclone says so; or a server that says nothing)
        os.makedirs(os.path.dirname(dst), exist_ok=True); open(dst, "w").write(open(src).read()[:-9]); sys.exit(int(open(F + "/record-cut").read()))
    os.makedirs(os.path.dirname(dst), exist_ok=True); shutil.copy(src, dst)
    if os.path.exists(F + "/hook-copyto") and os.path.basename(dst) == open(F + "/hook-copyto").read():
        open(dst, "w").write("age-encr"); sys.exit(1)               # (cut off half way)
elif cmd == "moveto" and os.path.isfile(where(words[0])):        # (a file put aside)
    os.rename(where(words[0]), where(words[1]))
elif cmd in ("move", "moveto"):
    if os.path.exists(F + "/no-move"): sys.exit(1)
    if words[0].startswith("kiwi:.gone/") and os.path.exists(F + "/cut-back"): os.rename(F + "/cut-back", F + "/cut")
    src, dst = where(words[0]), where(words[1])
    if not os.path.isdir(src): sys.exit(3)
    if os.path.exists(F + "/one-step") and not os.path.exists(dst) and only is None:     # a server that moves a folder as one: WebDAV, SFTP
        os.makedirs(os.path.dirname(dst), exist_ok=True); os.rename(src, dst)
        if os.path.exists(F + "/cut"): os.remove(F + "/cut"); os.kill(os.getppid(), 9)
        sys.exit(1 if os.path.exists(F + "/late") else 0)               # (late: it answered when rclone had given up)
    os.makedirs(dst, exist_ok=True)
    for i, rel in enumerate(list(files(src))):          # file by file, as a server without a move of folders
        os.makedirs(os.path.dirname(dst + rel), exist_ok=True)
        if os.path.exists(F + "/cut") and i == 5:           # (the file it was at is cut short there, and whole here)
            open(dst + rel, "w").close(); os.remove(F + "/cut"); os.kill(os.getppid(), 9); sys.exit(1)
        shutil.move(src + rel, dst + rel)
    if "--delete-empty-src-dirs" in a: shutil.rmtree(src); os.makedirs(src)
elif cmd in ("copy", "sync"):
    if words[0] == "/data" and os.path.exists(F + "/hook"):        # (a backup or a prune here, as this step begins: once)
        hook = open(F + "/hook").read(); os.remove(F + "/hook"); os.system(hook)
    if words[0] == "/data" and os.path.exists(F + "/each"): os.system(open(F + "/each").read())       # (as each step begins)
    if words[0] == "/data" and os.path.exists(F + "/say"): sys.stderr.write(open(F + "/say").read() + "\n"); sys.exit(1)
    src, dst = where(words[0]), where(words[1])
    if not os.path.isdir(src): sys.stderr.write("directory not found\n"); sys.exit(3)
    bad, n_copied, sent = 0, 0, 0
    clock = int(open(F + "/clock").read()) if cut["--max-duration"] and os.path.exists(F + "/clock") else None
    room = int(cut["--max-transfer"].rstrip("B")) * (1 if cut["--max-transfer"].endswith("B") else 1024) if cut["--max-transfer"] else None
    quota = int(open(F + "/quota").read()) if os.path.exists(F + "/quota") else None       # what the server takes, whatever it said
    def stop(said, rc):         # (as rclone 1.76 on SFTP: the times of the folders it did not come to make, too, and that error's number counts)
        sys.stderr.write(said + "\n")
        if not os.path.exists(F + "/folder-times") or "--no-update-dir-modtime" in a: sys.exit(rc)
        sys.stderr.write("ERROR : sh3.home/data/7b: Failed to update directory timestamp or metadata: SetModTime failed: file does not exist\n"); sys.exit(1)
    def held(): return sum(os.path.getsize(os.path.join(x, n)) for x, _s, ns in os.walk(F + "/there") for n in ns)
    for rel in list(files(src)):
        if "--ignore-existing" in a and os.path.exists(dst + rel): continue
        new = not (os.path.exists(dst + rel) and open(dst + rel, "rb").read() == open(src + rel, "rb").read())
        if new and clock is not None and n_copied >= clock:
            stop("ERROR : max transfer duration reached as set by --max-duration", 10)
        if new and room is not None and sent >= room:
            stop("NOTICE: max transfer limit reached as set by --max-transfer - stopping transfers", 8)
        if new and quota is not None and held() + os.path.getsize(src + rel) > quota:
            sys.stderr.write("ERROR : %s: Failed to copy: 507 Insufficient Storage\n" % rel[1:]); bad = 7; continue
        if new: n_copied += 1; sent += os.path.getsize(src + rel)
        if os.path.exists(dst + rel) and (open(dst + rel, "rb").read() == open(src + rel, "rb").read() or
                                          "--size-only" in a and os.path.getsize(dst + rel) == os.path.getsize(src + rel)): continue
        if os.path.exists(dst + rel) and "--immutable" in a:
            sys.stderr.write("2026/12/25 04:24:32 ERROR : %s: Source and destination exist but do not match: immutable file modified\n" % rel[1:])
            bad = 6; continue
        if words[0].startswith("kiwi:") and not os.path.getsize(src + rel): bad = 1; continue       # ("too short to be encrypted")
        if words[0].startswith("kiwi:") and open(src + rel, "rb").read(9) in (b"half", b"half lost"):       # (cut off when it was sent there; or the connection breaks now)
            sys.stderr.write("2026/12/30 08:14:22 ERROR : %s: Failed to copy: %s\n" % (rel[1:], "failed to authenticate decrypted block - bad password?" if os.path.getsize(src + rel) == 4 else "connection lost"))
            bad = 1; continue
        if words[0].startswith("kiwi:") and os.path.exists(F + "/second-try") and open(F + "/second-try").read() == rel[1:]:       # (rclone tries a file again, and it comes)
            sys.stderr.write("2026/12/30 08:14:22 ERROR : %s: Failed to copy: failed to authenticate decrypted block - bad password?\n" % rel[1:])
        if words[0] == "/data" and os.path.exists(F + "/cut-off") and open(F + "/cut-off").read().split() == [rel[1:], "partial"]:     # (SFTP: under another name, and a damaged one is in .gone by then)
            if os.path.exists(dst + rel): os.makedirs(os.path.dirname(where(backup) + rel), exist_ok=True); shutil.move(dst + rel, where(backup) + rel)
            os.makedirs(os.path.dirname(dst + rel), exist_ok=True); open(dst + rel + ".5fa13189.partial", "w").write("half")
            sys.stderr.write("ERROR : %s: Failed to copy: connection lost\n" % rel[1:]); sys.exit(1)
        if words[0] == "/data" and os.path.exists(F + "/cut-off") and open(F + "/cut-off").read().split()[0] == rel[1:]:     # (WebDAV: under its real name at once)
            os.makedirs(os.path.dirname(dst + rel), exist_ok=True); open(dst + rel, "w").write(open(F + "/cut-off").read().split()[1])
            sys.stderr.write("ERROR : %s: Failed to copy: connection lost\n" % rel[1:]); sys.exit(1)
        if os.path.exists(dst + rel) and backup:
            os.makedirs(os.path.dirname(where(backup) + rel), exist_ok=True); shutil.move(dst + rel, where(backup) + rel)
        os.makedirs(os.path.dirname(dst + rel), exist_ok=True); shutil.copy(src + rel, dst + rel)
    if cmd == "sync" and not bad:       # (rclone deletes nothing after an error)
        for rel in list(files(dst)):
            if not os.path.exists(src + rel):
                if backup: os.makedirs(os.path.dirname(where(backup) + rel), exist_ok=True); shutil.move(dst + rel, where(backup) + rel)
                else: os.remove(dst + rel)
    if words[0].startswith("kiwi:") and os.path.exists(F + "/while-back"):         # (what a night sends there meanwhile)
        hook = open(F + "/while-back").read(); os.remove(F + "/while-back"); os.system(hook)
    sys.exit(bad)
else: sys.exit("fake rclone: " + " ".join(a))
'''


HEX = "0123456789abcdef" * 4                 # (a name as restic gives it: a SHA-256)
AGE = "age-encryption.org/v1\n"           # (how an age file begins: what is not one stays here)


# the power goes before the CUT-th command of the functions that put a repository away or end that (BASH_ENV)
EVERY = 1 if os.environ.get("KIWI_EVERY_CUT") else 17     # (KIWI_EVERY_CUT=1: before each of them, half an hour)
CUT = r"""cut_n=0; set -T
trap '[[ $BASH_SUBSHELL != 0 || " ${FUNCNAME[*]-} " != *" "@(put_away|end_moves)" "* ]] || (( ++cut_n != CUT )) || kill -9 $$' DEBUG
"""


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
        # the day stays the one a test began on: midnight UTC may pass while it runs (GitHub, 2 Jan 2027: .gone had the new day's folder)
        self.today = datetime.datetime.now(datetime.timezone.utc).date()
        with open(os.path.join(self.fake, "date"), "w") as f:
            f.write('#!/bin/sh\n[ "$*" != "-u +%%F" ] || { echo %s; exit; }\nexec %s "$@"\n' % (self.today, shutil.which("date")))
        os.chmod(os.path.join(self.fake, "date"), 0o755)
        node = {k: v for k, v in SH3["node"].items() if k in ("vpn_ip", "vpn-client", "reverse-proxy", "pub_iface")}
        node["modules"] = ["vpn-client", "reverse-proxy", "backup-server"]
        node["docker_dir"] = os.path.join(self.tmp, "docker")
        node["backup-server"] = {"clients": ["sh3.home"], "offsite_url": "https://dav.example.org/kiwi", "offsite_user": "me", "offsite_password": "p"}
        out = self.render("off", dict(SH3, node=node))
        self.unit = os.path.join(out, "host-units", "kn-backup-offsite-first.service")
        self.dir = os.path.join(self.tmp, "docker", "kn-backup-server")
        os.makedirs(os.path.dirname(self.dir))
        shutil.copytree(os.path.join(out, "kn-backup-server"), self.dir)
        with open(os.path.join(out, "kiwi", "backup-offsite.sh")) as f:
            script = f.read()
        self.data = os.path.join(self.tmp, "store")
        os.makedirs(self.data)
        script = re.sub(r"^data=[^;\n]*", "data=" + self.data, script, count=1, flags=re.M)
        script = re.sub(r"^rt=.*$", "rt=" + rt, script, flags=re.M).replace("/run/kiwi-offsite.XXXXXX", os.path.join(self.tmp, "run.XXXXXX"))
        self.nets = os.path.join(self.tmp, "networks")
        os.makedirs(self.nets)
        script = re.sub(r"^nets=.*$", "nets=" + self.nets, script, flags=re.M)
        # no end by the clock unless a test sets one (the default 07:00 would end a run that a test starts at 06:59)
        script = re.sub(r"^start=.*$", "start=05:30; until=''; size=''", script, flags=re.M)
        self.cuts = os.path.join(self.tmp, "cut.sh")
        with open(self.cuts, "w") as f:
            f.write("shopt -s extglob\n" + CUT)
        self.script = os.path.join(self.tmp, "backup-offsite.sh")
        with open(self.script, "w") as f:
            f.write(script)

        self.command("systemctl", 'echo "$*" >> "$FAKE/started"')

    def command(self, name, body):
        self.fake_file(name, "#!/bin/bash\n" + body + "\n")
        os.chmod(os.path.join(self.fake, name), 0o755)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def window(self, size=""):
        """A window around now (an hour each way) and offsite_size SIZE, as the settings would render them."""
        now = datetime.datetime.now()
        at = lambda d: (now + datetime.timedelta(hours=d)).strftime("%H:%M")      # noqa: E731
        with open(self.script) as f:
            script = f.read()
        script = re.sub(r"^start=.*$", "start=%s; until=%s; size=%s" % (at(-1), at(1), size), script, flags=re.M)
        with open(self.script, "w") as f:
            f.write(script)

    def state(self):
        with open(os.path.join(self.dir, "offsite-state")) as f:
            return dict(x.split("=", 1) for x in f.read().split())

    def fake_file(self, name, text):
        with open(os.path.join(self.fake, name), "w") as f:
            f.write(text)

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

    def copy(self, *argv, cut=0):
        env = dict(os.environ, FAKE=self.fake, PATH=self.fake + ":" + os.environ["PATH"], **({"BASH_ENV": self.cuts, "CUT": str(cut)} if cut else {}))
        r = subprocess.run(["bash", self.script, *argv], capture_output=True, text=True, env=env, timeout=60)
        self.said = r.stdout + r.stderr
        return r.returncode

    def pruned(self, name, left=None, *gone):
        """A step of the control node's clean-up: what it leaves of the store, or the files it takes."""
        self.assertEqual(self.copy("pruning", name), 0, self.said)
        if left is not None:
            self.store(name, left)
        for f in gone:
            os.remove(os.path.join(self.data, name, f))
        self.assertEqual(self.copy("forgot", name), 0, self.said)
        self.assertEqual(self.copy("pruned", name), 0, self.said)

    def held(self, name, top=""):
        d = os.path.join(self.there, top, name, "snapshots")
        return sorted(os.listdir(d)) if os.path.isdir(d) else []

    def good(self):
        p = os.path.join(self.dir, "offsite-last")
        here = os.path.exists(p)
        if here:
            os.remove(p)
        return here

    def test_review_empty_store(self):
        self.store("sh3.home", ["a"])
        self.assertEqual(self.copy(), 0, self.said)
        shutil.rmtree(self.data + "/sh3.home")
        self.assertEqual(self.copy(), 1, self.said)
        self.assertEqual(self.state()["result"], "failed")
        self.assertEqual(self.held("sh3.home"), ["a"])

    def test_review_remote_data(self):
        self.store("sh3.home", ["a"])
        self.assertEqual(self.copy(), 0, self.said)
        shutil.rmtree(self.there + "/sh3.home/data")
        self.assertEqual(self.copy(), 0, self.said)
        self.assertTrue(os.path.isfile(self.there + "/sh3.home/data/ab/pack-a"))
        self.fake_file("rt", RCLONE.replace('elif cmd == "lsf":', '''elif cmd == "lsf" and words[0].endswith("/data"):
    print("1 ab/pack-a"); sys.exit(1)
elif cmd == "lsf":'''))
        self.assertEqual(self.copy(), 1, self.said)

    def test_review_offsite_marks(self):
        self.store("sh3.home", list("abcde"))
        for mark in ("offsite-last", "offsite-shrunk"):
            with self.subTest(mark=mark):
                path = self.dir + "/" + mark
                with open(path, "w") as f:
                    f.write("old\n")
                self.command("sync", '[[ $1 != */%s.new ]]' % mark)
                self.assertEqual(self.copy(), 1, self.said)
                with open(path) as f:
                    self.assertEqual(f.read(), "old\n")
                self.assertEqual(self.state()["result"], "failed")
                self.command("sync", "exit 0")
                if mark == "offsite-last":
                    self.assertEqual(self.copy(), 0, self.said)
                    self.store("sh3.home", ["a"])

    def test_review_sftp(self):
        self.command("ssh-keyscan", """
            flock -n "$FAKE/../docker/kn-backup-server/offsite.lock" true && exit 1
            [[ ${!#} == 2001:db8::1 ]] || exit 1
            if [[ $2 == 22 ]]; then echo "2001:db8::1 key"; else echo "[2001:db8::1]:$2 key"; fi
        """)
        for port in ("", ":23"):
            with open(self.dir + "/offsite.env", "w") as f:
                f.write("OFFSITE_URL='sftp://me@[2001:db8::1]%s/kiwi'\nOFFSITE_USER=u\nOFFSITE_PASS=p\nOFFSITE_KEY=k\n" % port)
            self.assertEqual(self.copy("list"), 0, self.said)
        with open(self.dir + "/offsite-known_hosts") as f:
            self.assertEqual(f.read().splitlines(), ["2001:db8::1 key", "[2001:db8::1]:23 key"])

    def test_a_stop_at_an_sftp_place_is_no_failure(self):
        """An SFTP server keeps the times of folders. rclone set them after it had stopped, for folders that were not there yet, and a full
        room or a window that was over counted as a failure (a lab, 30 Dec 2026)."""
        for x in "abcdef":
            self.store("%s.home" % x, [x])
        self.fake_file("folder-times", "")
        self.fake_file("clock", "2")
        self.window()
        self.assertEqual(self.copy(), 0, self.said)
        self.assertEqual(self.state()["result"], "clock", self.said)
        os.remove(self.fake + "/clock")
        self.fake_file("about", '{"total": 600000000, "used": 1000, "free": %d}' % ((512 << 20) + 3))
        self.assertEqual(self.copy(), 8, self.said)
        self.assertEqual(self.state()["result"], "full", self.said)

    def test_done_is_only_what_the_place_shows(self):
        """The other place had no power for a moment. rclone went on without a word, and packs it had sent before were cut short: the copy
        counted as done (a lab, 30 Dec 2026)."""
        self.store("sh3.home", list("abc"))
        pack = self.there + "/sh3.home/data/ab/pack-a"
        real = "sh3.home/data/ab/" + hashlib.sha256(b"a pack").hexdigest()       # (only such a name says which of the two is the damaged one)
        with open(os.path.join(self.data, real), "wb") as f:
            f.write(b"a pack")
        self.fake_file("each", 'p="$FAKE/there/sh3.home/data/ab/pack-a"; [ ! -e "$p" ] || rm "$p" "$FAKE/each"')
        self.assertEqual(self.copy(), 0, self.said)
        self.assertIn("1 files were not at the other place as they are here after the copy", self.said)
        self.assertTrue(os.path.exists(pack), self.said)
        self.assertEqual(self.state()["result"], "done")
        # one that is there and too short
        self.store("sh3.home", list("abcd"))
        with open(os.path.join(self.data, real), "wb") as f:
            f.write(b"a pack")
        self.fake_file("each", '[ ! -e "$FAKE/there/sh3.home/data/ab/pack-d" ] || { printf "a p" > "$FAKE/there/%s"; rm "$FAKE/each"; }' % real)
        self.assertEqual(self.copy(), 0, self.said)
        self.assertIn("1 files were not at the other place as they are here after the copy", self.said)
        with open(os.path.join(self.there, real), "rb") as f:
            self.assertEqual(f.read(), b"a pack")
        # a night without that: one round. What a backup brings meanwhile is no difference: it waits for the next night
        self.fake_file("each", 'echo new > "%s/sh3.home/snapshots/late-$RANDOM"' % self.data)
        self.assertEqual(self.copy(), 0, self.said)
        self.assertNotIn("sent again", self.said)
        # each round loses something: not done, and the state says so
        self.fake_file("each", 'rm -f "$FAKE/there/sh3.home/data/ab/pack-a"')
        self.assertEqual(self.copy(), 1, self.said)
        self.assertEqual(self.said.count("sent again"), 2, self.said)
        self.assertIn("not complete", self.said)
        self.assertEqual(self.state()["result"], "failed")
        os.remove(self.fake + "/each")
        self.assertEqual(self.copy(), 0, self.said)
        # a look that fails is no look, and one that comes back short is a difference
        last = self.state()["complete"]
        for look in ("fails", "short"):
            self.fake_file("each", 'touch "$FAKE/look-%s"' % look)       # (after the listing for the night's record)
            self.assertEqual(self.copy(), 1, self.said)
            os.remove(self.fake + "/each")
            self.assertEqual((self.state()["result"], self.state()["complete"]), ("failed", last), self.said)
            self.assertIn("not done" if look == "fails" else "not complete", self.said)
            if look == "fails":
                self.assertEqual(self.copy(), 1, self.said)
                self.assertIn("what the copy at the other place holds could not be read: it is tried again tomorrow", self.said)
            os.remove(self.fake + "/look-" + look)
        # the store's disk went as the last step began: nothing here is no sign that everything is there
        self.fake_file("each", 'echo x >> "$FAKE/steps"; [ "$(wc -l < "$FAKE/steps")" != 3 ] || mv "%s/sh3.home" "$FAKE/away"' % self.data)
        self.assertEqual(self.copy(), 1, self.said)
        self.assertEqual(self.state()["result"], "failed", self.said)

    def test_what_is_kept_back_or_pruned_is_no_difference(self):
        """A healthy copy says done: also when a repository stays out of it, when a prune here took packs away, and with .gone there."""
        self.store("sh3.home", list("abc"))
        self.store("-n", list("xyz"))        # (a name that echo would take for its own option)
        self.assertEqual(self.copy(), 0, self.said)
        # pruned here: it goes into .gone there
        self.pruned("sh3.home", "a", "data/ab/pack-a")
        self.assertEqual(self.copy(), 0, self.said)
        self.assertTrue(glob.glob(self.there + "/.gone/*/sh3.home/data/ab/pack-a"), self.said)
        self.assertNotIn("sent again", self.said)
        # a prune while the packs go: that repository waits for the next night, and says so itself
        self.store("sh3.home", list("abcd"))
        r = os.path.join(self.data, "sh3.home")
        self.fake_file("hook", "bash %s pruning sh3.home; rm %s/snapshots/b %s/data/ab/pack-b; bash %s forgot sh3.home; bash %s pruned sh3.home"
                       % (self.script, r, r, self.script, self.script))
        self.assertEqual(self.copy(), 1, self.said)
        self.assertIn("sh3.home changed here during the copy", self.said)
        self.assertNotIn("sent again", self.said)
        self.assertNotIn("not complete", self.said)
        self.assertEqual(self.copy(), 0, self.said)
        # less than half is left here: only added, with its own words
        self.store("-n", list("xyzuvw"))
        self.assertEqual(self.copy(), 0, self.said)
        for x in "xyzuv":
            os.remove(self.data + "/-n/snapshots/" + x)
            os.remove(self.data + "/-n/data/ab/pack-" + x)
        self.assertEqual(self.copy(), 1, self.said)
        self.assertIn("less than half", self.said)
        self.assertNotIn("sent again", self.said)

    def test_a_stop_is_no_difference(self):
        """A full place and the window's end keep their own words: nothing is looked at after them."""
        for x in "abcdef":
            self.store("%s.home" % x, [x])
        self.fake_file("clock", "2")
        self.window()
        self.copy()
        self.assertEqual(self.state()["result"], "clock", self.said)
        self.assertNotIn("other place as they are here", self.said)
        os.remove(self.fake + "/clock")
        self.fake_file("about", '{"total": 600000000, "used": 1000, "free": %d}' % ((512 << 20) + 3))
        self.assertEqual(self.copy(), 8, self.said)
        self.assertEqual(self.state()["result"], "full", self.said)
        self.assertNotIn("other place as they are here", self.said)

    def test_review_offsite_stop(self):
        with open(self.script) as f:
            script = f.read()
        with open(self.script, "w") as f:
            f.write(script.replace("ready=yes", "ready=yes; kill -TERM $$"))
        self.assertEqual(self.copy(), 143, self.said)
        self.assertFalse(glob.glob(self.tmp + "/run.*"))
        self.assertEqual(self.state()["result"], "failed")
        self.assertFalse(os.path.exists(self.fake + "/log"))

    def test_what_was_pruned_here_stays_there_for_a_month(self):
        today = self.today
        self.store("sh3.home", list("abcdefgh"))
        self.assertEqual(self.copy(), 0, self.said)
        self.assertEqual((self.held("sh3.home"), self.good()), (list("abcdefgh"), True))
        self.pruned("sh3.home", list("cdefgh"))                 # a day later: two pruned, one new
        self.store("sh3.home", list("cdefghi"))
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

    def test_a_store_that_cannot_be_listed_whole_moves_nothing_there(self):
        """A find that errs on part of the store (a dying disk), or a store that is a link to its disk: what the place holds and a
        short list has not is never taken for pruned (a review of #467)."""
        self.store("sh3.home", list("abcd"))
        self.assertEqual(self.copy(), 0, self.said)
        self.pruned("sh3.home", list("bcd"))
        find = os.path.join(self.fake, "bin", "find")
        os.makedirs(os.path.dirname(find))
        with open(find, "w") as f:
            f.write('#!/bin/bash\n/usr/bin/find "$@"; rc=$?\n[[ " $* " == *" -mindepth 2 "* && -e $FAKE/find-fails ]] && exit 1\nexit $rc\n')
        os.chmod(find, 0o755)
        self.fake_file("find-fails", "")
        path = os.environ["PATH"]
        os.environ["PATH"] = os.path.dirname(find) + ":" + path
        try:
            self.assertEqual(self.copy(), 1, self.said)
        finally:
            os.environ["PATH"] = path
        self.assertIn("this store could not be listed whole (its disk?): nothing goes there tonight", self.said)
        self.assertEqual(self.held("sh3.home"), list("abcd"))
        self.assertEqual(os.listdir(os.path.join(self.there, ".gone")), ["sending"])
        os.remove(os.path.join(self.fake, "find-fails"))
        link = self.data + "-link"                               # the store a link to its disk: find follows it
        os.symlink(self.data, link)
        with open(self.script) as f:
            script = f.read()
        with open(self.script, "w") as f:
            f.write(re.sub(r"^data=[^;\n]*", "data=" + link + "/", script, count=1, flags=re.M))
        self.assertEqual(self.copy(), 0, self.said)
        self.assertEqual(self.held("sh3.home"), list("bcd"))
        today = self.today
        self.assertEqual(self.held("sh3.home", ".gone/%s" % today), ["a"])     # (only what this store had and lost)

    def test_the_first_night_deletes_nothing_without_a_list_of_an_earlier_one(self):
        self.store("sh3.home", list("abcd"))
        self.assertEqual(self.copy(), 0, self.said)
        os.remove(os.path.join(self.dir, "offsite-listed"))     # (a copy from before the list)
        self.store("sh3.home", list("bcd"))
        self.assertEqual(self.copy(), 0, self.said)
        self.assertIn("goes into .gone at the other place from the next night on", self.said)
        self.assertEqual(self.held("sh3.home"), list("abcd"))
        self.pruned("sh3.home", list("cd"))
        self.assertEqual(self.copy(), 0, self.said)
        self.assertEqual(self.held("sh3.home"), list("acd"))   # (b was in the new list and is lost: it goes; a stays there, said)

    def test_a_list_from_before_the_clean_ups_lists_holds_nobody_up(self):
        self.store("sh3.home", list("abcd"))
        self.assertEqual(self.copy(), 0, self.said)
        with open(self.dir + "/offsite-listed") as f:
            lines = f.readlines()
        self.assertEqual(lines[0], "# checked\n")
        with open(self.dir + "/offsite-listed", "w") as f:
            f.writelines(lines[1:])
        self.store("sh3.home", list("bcd"))
        self.assertEqual((self.copy(), self.held("sh3.home")), (0, list("bcd")), self.said)
        self.store("sh3.home", list("cd"))                      # from the next night on it is a loss
        self.assertEqual((self.copy(), self.held("sh3.home")), (1, list("bcd")), self.said)

    def test_only_what_a_clean_up_took_goes(self):
        """A clean-up that took nothing excuses nothing, and one that took something not what was lost beside it (a review, 28 Dec 2026)."""
        self.store("sh3.home", list("abcdefgh"))
        self.assertEqual(self.copy(), 0, self.said)
        for f in ("snapshots/b", "data/ab/pack-b"):
            with self.subTest(f):
                self.pruned("sh3.home")
                self.assertFalse(glob.glob(self.dir + "/offsite-pruned*"))
                there, here = [os.path.join(d, "sh3.home", f) for d in (self.there, self.data)]
                os.remove(here)                                     # lost before the clean-up, and lost after one
                self.pruned("sh3.home", None, "snapshots/h", "data/ab/pack-h")
                self.assertEqual(self.copy(), 1, self.said)
                self.assertTrue(os.path.isfile(there) and os.path.isfile(self.there + "/sh3.home/snapshots/h"))
                shutil.copy(there, here)
                self.assertEqual((self.copy(), self.held("sh3.home")), (0, list("abcdefg")), self.said)
                self.assertFalse(glob.glob(self.dir + "/offsite-pruned*"))
                self.store("sh3.home", list("abcdefgh"))
                self.assertEqual(self.copy(), 0, self.said)

    def test_a_prune_that_was_cut_off_is_told_by_the_next_one(self):
        self.store("sh3.home", list("abcd"))
        self.assertEqual(self.copy(), 0, self.said)
        here, there = self.data + "/sh3.home/", self.there + "/sh3.home/"
        self.assertEqual(self.copy("pruning", "sh3.home"), 0, self.said)
        os.remove(here + "snapshots/a")
        self.assertEqual(self.copy("forgot", "sh3.home"), 0, self.said)
        os.remove(here + "data/ab/pack-a")                      # the power goes here
        for again in range(2):
            self.assertEqual(self.copy(), 0, self.said)         # (no failure: nothing is deleted there meanwhile)
            self.assertIn("sh3.home: a clean-up here was cut off", self.said)
            self.assertTrue(os.path.isfile(there + "data/ab/pack-a") and os.path.isfile(there + "snapshots/a"))
        os.remove(here + "snapshots/b")                         # (a lost snapshot is never a prune's doing)
        self.assertEqual(self.copy(), 1, self.said)
        self.assertEqual(self.copy("pruning", "sh3.home"), 0, self.said)
        self.assertEqual(self.copy("forgot", "sh3.home"), 0, self.said)
        self.assertNotIn("pack-a", open(self.dir + "/offsite-pruned.sh3.home").read())      # (a forget proves nothing about packs)
        self.assertEqual(self.copy("pruned", "sh3.home"), 0, self.said)
        self.assertEqual(self.copy(), 1, self.said)
        shutil.copy(there + "snapshots/b", here + "snapshots/b")
        self.assertEqual(self.copy(), 0, self.said)
        self.assertFalse(os.path.exists(there + "data/ab/pack-a") or os.path.exists(there + "snapshots/a"))

    @unittest.skipUnless(shutil.which("restic"), "restic not installed")
    def test_the_real_restics_clean_up_is_told_whole(self):
        """Its own folders, its indexes written anew and its packs put together: the copy follows, and stays one restic can read."""
        env = dict(os.environ, RESTIC_PASSWORD="pw", RESTIC_CACHE_DIR=os.path.join(self.tmp, "cache"))

        def restic(where, *argv):
            r = subprocess.run(["restic", "-q", "-r", where, *argv], capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            return r.stdout
        here, there, app = os.path.join(self.data, "sh3.home"), os.path.join(self.there, "sh3.home"), os.path.join(self.tmp, "app")
        restic(here, "init")
        os.makedirs(app)
        for day in range(6):
            for n in range(3):
                with open(os.path.join(app, "f%d" % n), "wb") as f:
                    f.write(os.urandom(200000 + day))
            restic(here, "backup", "--tag", "app", "--host", "sh3", "--time", "2026-12-%02d 03:00:00" % (10 + day), app)
        self.assertEqual(self.copy(), 0, self.said)
        for keep in ("3", "3", "1"):                            # (the second time: nothing to take)
            self.assertEqual(self.copy("pruning", "sh3.home"), 0, self.said)
            restic(here, "forget", "--group-by", "host,tags", "--keep-last", keep)
            self.assertEqual(self.copy("forgot", "sh3.home"), 0, self.said)
            restic(here, "prune", "--max-unused", "0")
            self.assertEqual(self.copy("pruned", "sh3.home"), 0, self.said)
            self.assertEqual(self.copy(), 0, self.said)
            self.assertFalse(glob.glob(self.dir + "/offsite-pruned*") + glob.glob(self.dir + "/.pruning*"))
            self.assertEqual(len(json.loads(restic(there, "--no-lock", "snapshots", "--json"))), int(keep))
            restic(there, "--no-lock", "check", "--read-data")

    def test_a_clean_up_keeps_a_persons_word(self):
        self.store("sh3.home", list("abcd"))
        self.assertEqual(self.copy(), 0, self.said)
        self.another("sh3.home", ["new1"])
        self.assertEqual(self.copy("fewer", "sh3.home"), 0, self.said)
        self.pruned("sh3.home")
        self.assertEqual((self.copy(), self.held("sh3.home")), (0, ["new1"]), self.said)

    def test_a_loss_after_a_first_night_that_ended_early_is_no_prune(self):
        self.window()
        self.store("sh3.home", list("abcdefgh"))
        self.fake_file("clock", "3")
        self.assertEqual(self.copy(), 0, self.said)
        self.assertFalse(self.held("sh3.home"))
        self.fake_file("clock", "1000")
        pack = "/sh3.home/data/ab/" + sorted(os.listdir(self.there + "/sh3.home/data/ab"))[0]
        os.remove(self.data + pack)
        self.assertEqual(self.copy(), 1, self.said)
        self.assertTrue(os.path.isfile(self.there + pack))

    def test_a_full_place_deletes_only_what_is_past_its_days(self):
        today = self.today
        self.store("sh3.home", list("abcd"))
        self.store("m1.home", list("xy"))
        self.assertEqual(self.copy(), 0, self.said)
        old = os.path.join(self.there, ".gone", str(today - datetime.timedelta(days=40)))
        os.makedirs(os.path.join(old, "x"))
        shutil.rmtree(os.path.join(self.data, "m1.home"))       # (missing here: a store installed anew)
        self.window("1G")
        self.fake_file("about", '{"total": 2000000000, "used": 1999000000, "free": 1000000}')
        self.assertEqual(self.copy(), 8, self.said)
        self.assertTrue(os.path.isdir(old))                     # (nothing deleted there)
        shutil.rmtree(os.path.join(self.data, "m1.home"), ignore_errors=True)
        self.store("m1.home", list("xy"))
        self.pruned("sh3.home", list("bcd"))
        self.assertEqual(self.copy(), 8, self.said)
        self.assertFalse(os.path.isdir(old))                    # (full, nothing missing: past 30 days goes; what was pruned here
        self.assertEqual(self.held("sh3.home"), list("abcd"))   # stays there: its snapshots need their packs, the new ones had no
        self.assertEqual(self.held("sh3.home", ".gone/%s" % today), [])     # room)
        self.window()
        self.fake_file("about", '{"total": 5000000000000, "used": 1000000, "free": 4999999000000}')
        self.assertEqual(self.copy(), 0, self.said)             # (room again: all three steps, then the deletions)
        self.assertEqual(self.held("sh3.home", ".gone/%s" % today), ["a"])

    def test_a_stopped_run_leaves_no_account_file_and_says_so(self):
        """systemctl stop, a reboot, a Ctrl-C: the rclone settings with the account's password go, and the state says failed."""
        self.store("sh3.home", list("ab"))
        self.fake_file("hook", "touch $FAKE/begun; sleep 30")
        env = dict(os.environ, FAKE=self.fake)
        p = subprocess.Popen(["bash", self.script], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
        for _ in range(300):
            if os.path.exists(os.path.join(self.fake, "begun")):
                break
            time.sleep(0.1)
        self.assertEqual(glob.glob(os.path.join(self.tmp, "run.*", "env")) != [], True)
        os.killpg(p.pid, signal.SIGTERM)                        # (systemd stops the whole unit)
        self.assertEqual(p.wait(timeout=30), 143)
        self.assertEqual(glob.glob(os.path.join(self.tmp, "run.*")), [])
        self.assertEqual(self.state()["result"], "failed")

    def test_what_a_failed_run_could_not_measure_keeps_the_last_numbers(self):
        self.store("sh3.home", list("ab"))
        self.fake_file("about", '{"total": 5000000000000, "used": 2000000000000, "free": 3000000000000}')
        self.assertEqual(self.copy(), 0, self.said)
        last = self.state()
        self.fake_file("down", "")                              # (the place does not answer)
        self.assertEqual(self.copy(), 1, self.said)
        now = self.state()
        self.assertEqual(now["result"], "failed")
        self.assertEqual([now[k] for k in ("copied", "used", "size")], [last[k] for k in ("copied", "used", "size")])
        self.assertTrue(last["copied"] and last["used"] == "2000000000000", last)

    def test_a_number_in_an_error_is_no_full_place(self):
        self.store("sh3.home", list("ab"))
        self.fake_file("say", "2026/12/25 05:30:00 ERROR : a/b: dial tcp 10.0.0.1:507: connection refused")
        self.assertEqual(self.copy(), 1, self.said)
        self.assertEqual(self.state()["result"], "failed")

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
        self.assertFalse(glob.glob(os.path.join(self.dir, "offsite-fewer*")))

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

    def test_new_backups_do_not_stand_for_the_lost_ones(self):
        """Three lost here and three new ones since: the copy keeps the lost ones until they are here again (a review, 25 Dec 2026)."""
        self.store("sh3.home", list("abcd"))
        self.assertEqual(self.copy(), 0, self.said)
        self.good()
        self.store("sh3.home", ["d"])
        self.assertEqual((self.copy(), self.good()), (1, False), self.said)
        self.store("sh3.home", list("defg"))
        for _night in range(2):
            self.assertEqual((self.copy(), self.good()), (1, False), self.said)
            self.assertEqual(self.held("sh3.home"), list("abcdefg"))
        self.store("sh3.home", list("abcdefg"))                 # brought back
        self.assertEqual((self.copy(), self.good()), (0, True), self.said)

    def test_a_damaged_file_is_not_put_over_a_whole_one(self):
        """A file here that is not what its name says stays out of the copy; one damaged there is copied again, and kept in .gone."""
        self.store("sh3.home", list("abcd"))
        os.makedirs(os.path.join(self.data, "sh3.home", "keys"))
        key = "sh3.home/keys/" + hashlib.sha256(b"a key").hexdigest()       # (restic names each file by what it holds)
        here, there = os.path.join(self.data, key), os.path.join(self.there, key)
        with open(here, "w") as f:
            f.write("a key")
        self.assertEqual(self.copy(), 0, self.said)
        self.good()
        with open(here, "w"):
            pass
        for _night in range(2):
            self.assertEqual((self.copy(), self.good()), (1, False), self.said)
            self.assertIn("DAMAGED in this store: " + key, self.said)
            with open(there) as f:
                self.assertEqual(f.read(), "a key")
        with open(here, "w") as f:                              # whole here again, and the copy's is the damaged one
            f.write("a key")
        with open(there, "w"):
            pass
        self.window()                                           # (the window holds for the copy made again too)
        os.remove(self.fake + "/log")
        self.assertEqual((self.copy(), self.good()), (0, True), self.said)
        self.assertIn("damaged in the copy at the other place: " + key, self.said)
        with open(self.fake + "/log") as f:
            again = [ln for ln in f if "--files-from-raw /kiwi/over" in ln]
        self.assertTrue(again and all("--max-duration" in ln for ln in again), again)
        with open(there) as f:
            self.assertEqual(f.read(), "a key")
        gone = os.path.join(self.there, ".gone", str(self.today), key)
        self.assertEqual(os.path.getsize(gone), 0)              # (kept for 30 days, as everything replaced there)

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
        today = self.today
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

    # ---- a move into .gone, and the power goes ----
    def flag(self, name, on=True):
        p = os.path.join(self.fake, name)
        if on:
            open(p, "w").close()
        elif os.path.exists(p):
            os.remove(p)

    def asked(self, one_step):
        """The copy has the old repository of sh3.home, this store a new one, and `fewer` was said."""
        for d in (self.there, self.data):
            shutil.rmtree(d)
            os.makedirs(d)
        for n in os.listdir(self.dir):
            if n.startswith("offsite-") and n not in ("offsite-ca.pem", "offsite-known_hosts"):
                os.remove(os.path.join(self.dir, n))
        self.flag("one-step", one_step)
        self.store("sh3.home", list("abcd"))
        self.assertEqual(self.copy(), 0, self.said)
        self.another("sh3.home", ["new1"])
        self.assertEqual(self.copy("fewer", "sh3.home"), 0, self.said)
        self.good()

    def folders(self):
        """{folder: (its config, its snapshots, its packs)} of the copy: sh3.home and each one in .gone. Whole files only."""
        out = {}
        for d, subs, _names in os.walk(self.there):
            if {"snapshots", "data"} & set(subs):
                lists = []
                for sub in ("snapshots", "data/ab"):
                    p = os.path.join(d, sub)
                    whole = []
                    for n in sorted(os.listdir(p)) if os.path.isdir(p) else []:
                        with open(os.path.join(p, n)) as f:
                            whole += [n] if f.read() == n else []
                    lists.append(whole)
                at = os.path.relpath(d, self.there)
                out[at] = (self.config(at) if os.path.exists(os.path.join(d, "config")) else None, lists)
        return out

    OLD = ("config of sh3.home", [list("abcd"), ["pack-" + s for s in "abcd"]])
    NEW = ("a new config of sh3.home", [["new1"], ["pack-new1"]])

    def not_mixed(self, why):
        """Whatever happened: every file of the old repository is there, whole, and no folder has files of both."""
        seen = [set(), set()]
        got = self.folders()
        for at, (config, lists) in got.items():
            new = [n for names in lists for n in names if "new" in n]
            old = [n for names in lists for n in names if "new" not in n]
            self.assertFalse(new and (old or config == self.OLD[0]) or old and config == self.NEW[0], (why, at, got, self.said))
            seen[0].update(lists[0])
            seen[1].update(lists[1])
        self.assertIn(self.OLD[0], [config for config, _lists in got.values()], why)
        for i in (0, 1):
            self.assertLessEqual(set(self.OLD[1][i]), seen[i], (why, got, self.said))

    def noted(self):
        p = os.path.join(self.dir, "offsite-away")
        if not os.path.exists(p):
            return []
        with open(p) as f:
            return f.read().splitlines()

    def ended(self, why, back=False):
        """The old one is whole in one folder of .gone and the new one in the copy (`back`: the old one there, under its name
        again), and no note is left."""
        got = {at: x for at, x in self.folders().items() if x != (None, [[], []])}
        self.assertEqual(got.pop("sh3.home", None), self.OLD if back else self.NEW, (why, self.said))
        self.assertEqual(list(got.values()), [] if back else [self.OLD], (why, self.said))
        self.assertEqual(self.noted(), [], why)

    def cut_in(self, one_step):
        """A copy whose power went after the move, or while it moved the sixth file: the note stands."""
        self.asked(one_step)
        self.flag("cut")
        self.assertEqual(self.copy(), -9, self.said)
        self.assertEqual(len(self.noted()), 1)
        self.not_mixed("cut")

    def cuts_of(self):
        """The state as it is now, again and again, each with the number of the command before which the power goes."""
        kept, state = os.path.join(self.tmp, "kept"), (self.there, self.data, self.dir)
        shutil.rmtree(kept, ignore_errors=True)
        for i, d in enumerate(state):
            shutil.copytree(d, os.path.join(kept, str(i)))
        for cut in range(1, 199, EVERY):
            for i, d in enumerate(state):
                shutil.rmtree(d)
                shutil.copytree(os.path.join(kept, str(i)), d)
            yield cut
        self.fail("the power went at every step, and no run came to its end")

    def test_a_move_in_one_step_that_was_not_noted_as_done(self):
        """The source is gone then. The next run uploaded the new repository to its name with the note still there, and the one
        after moved that over the old one: its config was overwritten, nobody could open the old history any more, and the run
        said "up to date" (a review, 22 Dec 2026)."""
        for flag in ("late", "cut"):                            # rclone had given up before the server answered; a power cut
            with self.subTest(flag):
                self.asked(True)
                self.flag(flag)
                self.copy()
                self.not_mixed("the same night")
                self.flag("late", False)
                for night in range(3):
                    self.assertEqual((self.copy(), self.good()), (0, True), self.said)
                    self.ended(night)

    def test_nothing_goes_to_a_name_whose_move_has_not_ended(self):
        """Also when the copy does not list that name any more: it was uploaded then, beside the note."""
        self.cut_in(True)
        self.flag("mute")                                       # the other place does not say what is in .gone
        for _night in range(2):
            self.assertEqual((self.copy(), self.good()), (1, False), self.said)
            self.assertNotIn("sh3.home", self.folders())
            self.assertIn("NOT in the copy: the backups of sh3.home.", self.said)
        self.flag("mute", False)
        self.assertEqual((self.copy(), self.good()), (0, True), self.said)
        self.ended("after")

    def test_the_power_goes_at_any_step_of_a_move_into_gone(self):
        """Before the note, between the note and the move, after the move, while the note is taken away: the old history stays
        whole, and the next copy ends it."""
        for one_step in (True, False):
            self.asked(one_step)
            for cut in self.cuts_of():
                why = ("one step" if one_step else "file by file", cut)
                rc = self.copy(cut=cut)
                self.not_mixed(why)
                if rc != -9:
                    break
                self.assertEqual((self.copy(), self.good()), (0, True), (why, self.said))
                self.ended(why)
            self.assertGreater(cut, 17, why)
            self.assertEqual(rc, 0, self.said)

    def test_the_power_goes_again_while_a_move_comes_to_its_end(self):
        for one_step in (True, False):
            for lost in (False, True):                          # lost: this store has no sh3.home any more, the old one goes back
                self.cut_in(one_step)
                if lost:
                    shutil.rmtree(os.path.join(self.data, "sh3.home"))
                for cut in self.cuts_of():
                    why = ("one step" if one_step else "file by file", "lost" if lost else "here", cut)
                    rc = self.copy(cut=cut)
                    self.not_mixed(why)
                    if rc != -9:
                        break
                    self.copy()
                    self.ended(why, back=lost)
                self.ended(why, back=lost)
                self.assertGreater(cut, 17, why)

    def test_a_new_repository_begins_while_the_old_one_goes_back(self):
        """The way back is cut off, and the machine has begun a new repository by the next copy: the old one is whole again
        before anything else, and the new one is asked about."""
        self.cut_in(False)
        shutil.rmtree(os.path.join(self.data, "sh3.home"))
        self.flag("no-move")
        self.assertEqual((self.copy(), self.good()), (1, False), self.said)     # (it could not be put back)
        self.assertIn("could not be put back now", self.said)
        self.flag("no-move", False)
        self.flag("cut-back")
        self.assertEqual(self.copy(), -9, self.said)
        self.assertTrue(self.noted()[0].startswith(".gone/"), self.noted())
        self.not_mixed("on its way back")
        self.another("sh3.home", ["new1"])
        for _night in range(2):
            self.assertEqual((self.copy(), self.good()), (1, False), self.said)
            self.ended("back", back=True)
            self.assertIn("NOT in the copy: the backups of sh3.home.", self.said)

    def test_an_old_repository_without_its_config_is_put_away_too(self):
        """Its sum could not be taken: `fewer` changed nothing then, every night."""
        for one_step in (True, False):
            self.asked(one_step)
            os.remove(os.path.join(self.there, "sh3.home", "config"))
            self.flag("cut")
            self.assertEqual(self.copy(), -9, self.said)
            self.assertEqual((self.copy(), self.good()), (0, True), self.said)
            got = self.folders()
            self.assertEqual(got.pop("sh3.home"), self.NEW)
            self.assertEqual([x for x in got.values() if x != (None, [[], []])], [(None, self.OLD[1])], self.said)
            self.assertEqual(self.noted(), [])

    def test_restore_and_forget_know_of_a_move_that_was_cut_off(self):
        """Restore fetched one half of it and said that it went well."""
        for one_step in (True, False):
            for at in range(2):
                self.cut_in(one_step)
                back = os.path.join(self.tmp, "back-%s-%d" % (one_step, at))
                self.assertEqual(self.copy("restore", self.noted()[0].split()[at], back), 0, self.said)
                self.assertEqual([sorted(os.listdir(back + x)) for x in ("/snapshots", "/data/ab")], self.OLD[1])
                with open(back + "/config") as f:
                    self.assertEqual(f.read(), self.OLD[0])
                for n in os.listdir(back + "/data/ab"):
                    with open(back + "/data/ab/" + n) as f:
                        self.assertEqual(f.read(), n)           # (not the one that was cut short)
            self.cut_in(one_step)                               # forget, too, meets an unfinished move
            shutil.rmtree(os.path.join(self.data, "sh3.home"))
            self.assertEqual(self.copy("forget", "sh3.home"), 0, self.said)
            self.assertEqual((self.folders(), self.noted()), ({}, []))
        self.assertEqual(self.copy("restore", "nobody.home", self.tmp + "/none"), 3, self.said)

    def test_each_step_is_on_the_disk_before_the_next(self):
        """The note before the move, and its end before anything of the new repository goes to that name: a power cut takes what
        was not written out."""
        bin_ = os.path.join(self.tmp, "bin")
        os.makedirs(bin_)
        with open(bin_ + "/sync", "w") as f:
            f.write('#!/bin/sh\necho "sync ${1##*/}" >> "$FAKE/log"\n')
        os.chmod(bin_ + "/sync", 0o755)
        self.asked(True)
        os.remove(self.fake + "/log")
        with unittest.mock.patch.dict(os.environ, {"PATH": bin_ + ":" + os.environ["PATH"]}):
            self.assertEqual(self.copy(), 0, self.said)
        with open(self.fake + "/log") as f:
            log = [ln.split()[:2] for ln in f if ln.startswith(("sync ", "move ", "copy ")) and not ln.startswith(("sync offsite-listed.", "sync offsite-state."))]
        written = [["sync", "offsite-away.new"], ["sync", "kn-backup-server"]]
        done = [["sync", "offsite-last.new"], ["sync", "kn-backup-server"]]
        # (the folder once more: the list of what may go there, before the first of it goes)
        self.assertEqual(log, written + [["move", "kiwi:sh3.home"]] + written + [["sync", "offsite-sending.new"]] + written[1:] * 2 + [["copy", "/data"]] * 3 + written[1:] + done, log)      # (the last but these: the record is closed)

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

    def test_one_missing_pack_or_snapshot_keeps_the_whole_copy(self):
        self.store("sh3.home", list("abcdefgh"))
        self.index("sh3.home", "old")
        self.assertEqual(self.copy(), 0, self.said)
        self.pruned("sh3.home", None, "index/old")
        for path in ("data/ab/pack-a", "snapshots/a"):
            with self.subTest(path=path):
                here, there = [os.path.join(d, "sh3.home", path) for d in (self.data, self.there)]
                os.remove(here)
                self.assertEqual(self.copy(), 1, self.said)
                self.assertIn("sh3.home", self.said)
                self.assertIn("Was something lost here?", self.said)
                self.assertTrue(os.path.isfile(there))
                self.assertTrue(os.path.isfile(self.there + "/sh3.home/index/old"))
                shutil.copy(there, here)
        self.assertEqual(self.copy(), 0, self.said)

    def test_a_store_installed_anew_gets_everything_back_and_no_rubbish(self):
        self.store("sh3.home", list("abcdefgh"))
        self.assertEqual(self.copy(), 0, self.said)
        self.pruned("sh3.home", list("bcdefgh"))
        self.assertEqual(self.copy(), 0, self.said)             # (.gone is there now)
        shutil.rmtree(self.data)
        os.makedirs(self.data)
        os.remove(os.path.join(self.dir, "offsite-last"))
        self.assertEqual(self.copy("first"), 0, self.said)
        self.assertEqual(sorted(os.listdir(self.data)), ["sh3.home"])
        self.assertEqual(sorted(os.listdir(os.path.join(self.data, "sh3.home", "snapshots"))), list("bcdefgh"))

    def tree(self, top):
        out = {}
        for d, _s, names in os.walk(top):
            for n in names:
                if d.endswith("/.gone/sending"):        # (the record of the last night: no part of a backup)
                    continue
                with open(os.path.join(d, n), "rb") as f:
                    out[os.path.relpath(os.path.join(d, n), top)] = f.read()
        return out

    def rebuilt(self, *snapshots, back=True):
        """The machine was lost with its store; the new one has all of it back (or asks for it only), and no copy went from it yet."""
        self.store("sh3.home", snapshots)
        self.assertEqual(self.copy(), 0, self.said)
        self.all_there = self.tree(self.there)
        shutil.rmtree(self.data)
        os.makedirs(self.data)
        for f in glob.glob(os.path.join(self.dir, "offsite-*")):
            if os.path.isfile(f) and not f.endswith((".sh", ".env")):
                os.remove(f)
        if back:
            self.assertEqual(self.copy("first"), 0, self.said)

    def nothing_went(self, *why):
        now = self.tree(self.there)
        self.assertEqual({f: now.get(f) for f in self.all_there}, self.all_there, (why, self.said))

    def left_unfinished(self, *names, days=0):
        """Files that rclone had not written whole when a night was cut off, as they lie at the place."""
        for n in names:
            p = os.path.join(self.there, n)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write("half")
            os.utime(p, (time.time() - days * 86400 - 60,) * 2)
        return names

    def at_place(self, *names):
        return [n for n in names if os.path.exists(os.path.join(self.there, n))]

    def test_a_restore_leaves_half_files_out(self):
        """A night was cut off in the middle of a pack. The whole repository was fetched after it: every file came, and the restore
        failed all the same, for good (a lab, 30 Dec 2026, backlog 750)."""
        self.store("sh3.home", list("abcd"))
        real = "sh3.home/data/ab/pack-e.5fa13189.partial"               # (a real name that merely ends like that)
        with open(os.path.join(self.data, real), "w") as f:
            f.write("e")
        self.assertEqual(self.copy(), 0, self.said)
        half = self.left_unfinished(*("sh3.home/%s.5fa13189.partial" % n for n in ("data/ab/" + HEX, "index/" + HEX, "snapshots/" + HEX, "config")))
        by_hand = os.path.join(self.tmp, "back")
        self.assertEqual(self.copy("restore", "sh3.home", by_hand), 0, self.said)
        self.assertEqual(self.tree(by_hand), self.tree(self.data + "/sh3.home"))
        kept = self.tree(self.data + "/sh3.home")
        self.assertIn("data/ab/pack-e.5fa13189.partial", kept)
        for how in ("bring-back", "first"):                             # the store is lost, and its machine
            self.lost()
            self.assertEqual(self.copy(how), 0, (how, self.said))
            self.assertEqual(self.tree(self.data + "/sh3.home"), kept, how)
        shutil.rmtree(self.there + "/.gone")                            # no record: nobody knows whether a backup needs what they are the half of
        self.refused(*(n[:-len(".5fa13189.partial")] for n in half[:3]))
        for n in half[:3]:
            os.remove(os.path.join(self.there, n))
        self.assertEqual(self.copy("first"), 0, self.said)              # (the half config has a whole one beside it)
        self.assertEqual(self.tree(self.data + "/sh3.home"), kept)

    def test_half_files_go_when_a_night_ended_well(self):
        self.store("sh3.home", list("abcd"))
        self.assertEqual(self.copy(), 0, self.said)
        n = "sh3.home/data/ab/%s.%s.partial"
        old = self.left_unfinished(n % (HEX, "5fa13189"), "sh3.home/snapshots/%s.aZ09aZ09.partial" % HEX, "sh3.home/config.5fa13189.partial", days=1)
        new = self.left_unfinished(n % (HEX, "00000000"))               # (another copy may write it still)
        others = self.left_unfinished(n % ("pack-a", "5fa13189"), n % (HEX, "5fa1318"), n % (HEX[1:], "5fa13189"), "sh3.home/x%s.5fa13189.partial" % HEX,
                                      "%s.5fa13189.partial" % HEX, n.replace("/ab/", "/*/") % (HEX, "5fa13189"), "sh3.home/x/%s.5fa13189.partial" % HEX, days=9)     # no half file, or where restic has none
        with self.subTest("a night that did not end well"):
            self.fake_file("look-fails", "")
            self.assertEqual(self.copy(), 1, self.said)
            os.remove(self.fake + "/look-fails")
            self.assertEqual(len(self.at_place(*old, *new, *others)), 11)
        with self.subTest("a place that lets nobody delete"):
            self.fake_file("no-delete", "")
            self.assertEqual((self.copy(), self.good()), (0, True), self.said)
            self.assertIn("half files of nights that were cut off stay at the other place", self.said)
            self.assertEqual(len(self.at_place(*old, *new, *others)), 11)
            os.remove(self.fake + "/no-delete")
        with self.subTest("a night that deletes nothing there"):
            gone = self.left_unfinished("gone.home/data/ab/%s.5fa13189.partial" % HEX, days=9)
            self.copy()
            self.assertIn("nothing is deleted there", self.said)
            self.assertEqual(len(self.at_place(*old, *new, *others, *gone)), 12)
            shutil.rmtree(self.there + "/gone.home")
        self.assertEqual((self.copy(), self.good()), (0, True), self.said)
        self.assertEqual(self.at_place(*old, *new, *others), [*new, *others], self.said)
        self.assertNotIn("half files", self.said)

    def test_half_files_count_in_no_look(self):
        """They are no backup of this store that is gone from here, no size of its data, and nothing a person's `fewer` covers."""
        self.store("sh3.home", list("abcd"))
        self.assertEqual(self.copy(), 0, self.said)
        half = self.left_unfinished(*("sh3.home/snapshots/%s.%08d.partial" % (HEX, i) for i in range(9)), "sh3.home/data/ab/%s.5fa13189.partial" % HEX)
        with open(os.path.join(self.there, half[-1]), "w") as f:
            f.write("x" * 9000)
        self.assertEqual((self.copy(), self.good()), (0, True), self.said)      # (9 snapshots and 9 kB more would be "less than half")
        self.assertEqual(self.at_place(*half), list(half))
        for n in half:
            os.utime(os.path.join(self.there, n), (1, 1))
        os.remove(self.data + "/sh3.home/snapshots/a")
        self.assertEqual(self.copy("fewer", "sh3.home"), 0, self.said)
        self.assertEqual((self.copy(), self.held("sh3.home")[-3:]), (0, ["b", "c", "d"]), self.said)
        self.assertEqual(self.at_place(*half), list(half), self.said)           # left out only
        self.assertEqual((self.copy(), self.at_place(*half)), (0, []), self.said)       # the night after it

    def lost(self):
        """This machine and its store: a new one knows nothing of the copy."""
        shutil.rmtree(self.data)
        os.makedirs(self.data)
        for n in glob.glob(self.dir + "/offsite-*") + glob.glob(self.dir + "/.pruning.*"):
            if re.search(r"/offsite-(first|last|listed|pending|state|shrunk|away|sending|cut|pruned.*)$|/[.]pruning[.]", n):
                os.remove(n)

    def more(self, text):
        """A backup as restic writes it: a pack, an index and a snapshot, each named by the SHA-256 of what it holds."""
        names = {}
        for what in ("data/01", "index", "snapshots"):
            body = "%s of %s" % (what, text)
            names[what] = "sh3.home/%s/%s" % (what, hashlib.sha256(body.encode()).hexdigest())
            os.makedirs(os.path.join(self.data, "sh3.home", what), exist_ok=True)
            with open(os.path.join(self.data, names[what]), "w") as f:
                f.write(body)
        return names

    def two_nights(self, step, left="half"):
        """One whole night, and one whose sending was cut off in the file of that step. -> its files; what is whole at the place of the store"""
        shutil.rmtree(self.there)
        os.makedirs(self.there)
        self.lost()
        self.store("sh3.home", list("abcd"))
        self.more("the first night")
        self.assertEqual(self.copy(), 0, self.said)
        new = self.more("the second night")
        self.fake_file("cut-off", new[step] + " " + left)
        self.assertEqual((self.copy(), self.good()), (1, True), self.said)      # (offsite-last is the first night's)
        os.remove(self.fake + "/cut-off")
        steps = list(new)
        whole = self.tree(self.data)
        for s in steps[steps.index(step):]:
            del whole[new[s]]
        self.assertEqual(self.at_place(*new.values()), [new[s] for s in steps[:steps.index(step) + 1]])
        return new, whole

    def comes_back(self, whole):
        by_hand = tempfile.mkdtemp(dir=self.tmp)
        self.assertEqual(self.copy("restore", "sh3.home", by_hand), 0, self.said)
        self.assertEqual({"sh3.home/" + n: x for n, x in self.tree(by_hand).items()}, whole)
        said = self.said
        self.lost()
        self.assertEqual(self.copy("first"), 0, self.said)
        self.assertEqual(self.tree(self.data), whole)
        return said

    def test_a_file_cut_off_under_its_real_name_stays_out(self):
        """To WebDAV rclone writes under the real name at once: what was cut off there stopped every restore (backlog 750)."""
        for step in ("data/01", "index", "snapshots"):
            for left in ("half", step[:2]):             # (the second: at the edge of a block, so it is decrypted, and short)
                with self.subTest(step + ", then lost: " + left):
                    new, whole = self.two_nights(step, left)
                    self.assertIn("left out, for its sending was cut off and no index or snapshot there needs it:\n  " + new[step][len("sh3.home/"):] + "\n", self.comes_back(whole))
                    self.assertIn("sh3.home: left out", self.said)
                    self.assertEqual(self.at_place(new[step]), [])
                    self.assertEqual(len(glob.glob(self.there + "/.gone/*/" + new[step])), 1)
                    self.assertEqual((self.copy(), self.good()), (0, True), self.said)
                    self.assertNotIn("left out", self.comes_back(whole))
        with self.subTest("a clean-up took it away before the next night"):
            new, whole = self.two_nights("data/01")
            self.pruned("sh3.home", None, *(n[len("sh3.home/"):] for n in new.values()))
            last = self.more("the third night")
            self.assertEqual((self.copy(), self.at_place(new["data/01"], last["data/01"])), (0, [last["data/01"]]), self.said)
            self.assertNotIn("left out", self.comes_back(self.tree(self.data)))
        with self.subTest("cut off again the next night"):
            new, whole = self.two_nights("data/01")
            self.fake_file("cut-off", new["data/01"] + " half")
            self.assertEqual(self.copy(), 1, self.said)
            os.remove(self.fake + "/cut-off")
            self.comes_back(whole)
        with self.subTest("and sent whole the night after"):
            new, _whole = self.two_nights("index")
            self.assertEqual(self.copy(), 0, self.said)
            self.assertNotIn("left out", self.comes_back(self.tree(self.data)))

    def test_no_store_comes_back_without_a_file_a_backup_may_need(self):
        def damage(name, text="half"):
            with open(os.path.join(self.there, name), "w") as f:
                f.write(text)

        def lost_there(new):                    # a pack of the first night went at the place, and its sending again was cut off
            pack = next(n for n in self.tree(self.data) if "/data/01/" in n and n != new["data/01"])
            os.remove(os.path.join(self.there, pack))
            self.fake_file("cut-off", pack + " half")
            self.assertNotEqual(self.copy(), 0, self.said)              # (which of the two it comes to first is the disk's order)
            os.remove(self.fake + "/cut-off")
            return pack

        def index_came(new):                    # (a server that lets nobody move a file)
            self.pruned("sh3.home", None, *(n[len("sh3.home/"):] for n in new.values()))
            last = self.more("the third night")
            self.fake_file("no-move", "")
            self.assertEqual(self.copy(), 1, self.said)
            self.assertEqual(self.at_place(last["index"], new["data/01"]), [last["index"], new["data/01"]])
            os.remove(self.fake + "/no-move")
            return new["data/01"]

        def first_nights(what):
            return lambda new: next(n for n in self.tree(self.data) if "/%s/" % what in n and n not in new.values() and len(n) > 70)

        def no_record(new):
            shutil.rmtree(self.there + "/.gone/sending")
            return new["data/01"]
        for why, step, which, text in (("no record of that night", "data/01", no_record, None), ("the connection breaks", "data/01", lambda new: new["data/01"], "half lost"),
                                       ("damaged there later: a pack", "data/01", first_nights("data/01"), "half"), ("an index", "index", first_nights("index"), "in"),
                                       ("a snapshot", "snapshots", first_nights("snapshots"), "sn"), ("a pack of the night whose index came", "snapshots", lambda new: new["data/01"], "half"),
                                       ("the config", "data/01", lambda new: "sh3.home/config", "half"), ("a pack an index names, sent again", "data/01", lost_there, None),
                                       ("an index came after it", "data/01", index_came, None)):
            with self.subTest(why):
                new, _whole = self.two_nights(step)
                name = which(new)
                if text:
                    damage(name, text)
                before = self.tree(self.there)
                self.assertNotEqual(self.copy("restore", "sh3.home", tempfile.mkdtemp(dir=self.tmp)), 0, self.said)
                self.assertIn("sh3.home: not whole", self.said)
                self.assertIn(name[len("sh3.home/"):], self.said.split("sh3.home: not whole")[1])
                self.lost()
                self.assertEqual(self.copy("first"), 1, self.said)
                self.assertIn("sh3.home: did not come back", self.said)
                self.assertFalse(os.path.exists(self.data + "/sh3.home"))
                self.assertEqual(self.tree(self.there), before)

    def refused(self, *names):
        """Neither by hand nor by itself, and the message names them."""
        before = self.tree(self.there)
        self.assertNotEqual(self.copy("restore", "sh3.home", tempfile.mkdtemp(dir=self.tmp)), 0, self.said)
        for n in names:
            self.assertIn(n[len("sh3.home/"):], self.said.split("sh3.home: not whole")[1])
        self.lost()
        self.assertEqual(self.copy("first"), 1, self.said)
        self.assertFalse(os.path.exists(self.data + "/sh3.home"))
        self.assertEqual(self.tree(self.there), before)

    def cut_sending(self, name, left="half"):
        self.fake_file("cut-off", name + " " + left)
        self.assertNotEqual(self.copy(), 0, self.said)
        os.remove(self.fake + "/cut-off")

    def record(self):
        names = sorted(os.listdir(self.there + "/.gone/sending"))
        with open(self.there + "/.gone/sending/" + names[-1]) as f:
            return f.read().splitlines()

    def test_new_is_only_what_never_was_whole_there(self):
        """Without this store's list (an update, or the first night was cut off) an index there may name a pack that was lost there."""
        first = self.two_nights("data/01")[0]
        self.assertEqual(self.copy(), 0, self.said)
        os.remove(os.path.join(self.dir, "offsite-listed"))
        os.remove(os.path.join(self.there, first["data/01"]))
        self.cut_sending(first["data/01"])
        self.assertFalse([x for x in self.record() if x.startswith("new sh3.home/data/")])
        self.refused(first["data/01"])
        with self.subTest("nothing of it is there yet"):
            shutil.rmtree(self.there)
            os.makedirs(self.there)
            self.lost()
            self.store("sh3.home", [])
            new = self.more("the first night")
            self.cut_sending(new["data/01"])
            self.assertIn("new " + new["data/01"], self.record())

    def test_a_night_that_ended_well_closes_the_record(self):
        for what, left in (("snapshots", "half"), ("snapshots", "sn"), ("index", "half")):
            with self.subTest(what + ": " + left):
                new = self.two_nights("data/01")[0]
                self.assertEqual((self.copy(), self.good()), (0, True), self.said)
                self.assertFalse([x for x in self.record() if x.startswith("new ")])
                self.assertFalse(os.path.exists(self.dir + "/offsite-sending"))
                if what == "index":                     # (a night with an index and no snapshot: a clean-up)
                    new = self.more("a clean-up")
                    os.remove(os.path.join(self.data, new["snapshots"]))
                    self.assertEqual((self.copy(), self.good()), (0, True), self.said)
                with open(os.path.join(self.there, new[what]), "w") as f:
                    f.write(left)
                self.refused(new[what])
        with self.subTest("it cannot be closed"):
            self.two_nights("data/01")
            self.fake_file("each", 'if [ -e "$FAKE/there/.gone/sending" ]; then touch "$FAKE/no-copyto"; fi\n')
            self.assertEqual((self.copy(), self.good()), (1, False), self.said)
            self.assertIn("the record of this night could not be closed at the other place", self.said)
            os.remove(self.fake + "/each")
            os.remove(self.fake + "/no-copyto")
            self.assertEqual((self.copy(), self.good()), (0, True), self.said)
            self.assertFalse([x for x in self.record() if x.startswith("new ")])

    def test_nothing_goes_there_without_its_record(self):
        unread = "sh3.home: what the other place says of its unfinished files could not be read: it counts as not restored. Try again."
        for how, code in (("no-copyto", None), ("record-cut", "1"), ("record-cut", "0")):
            with self.subTest(how, code=code):
                new, whole = self.two_nights("data/01")
                before = self.tree(self.there)
                late = self.more("the third night")
                self.fake_file(how, code or "")
                os.remove(self.fake + "/log")
                self.assertEqual((self.copy(), self.good()), (1, False), self.said)
                self.assertIn("the record of what this night sends could not be written at the other place: nothing goes there tonight", self.said)
                with open(self.fake + "/log") as f:
                    self.assertNotIn("copy /data", f.read())
                self.assertEqual(self.tree(self.there), before)
                os.remove(self.fake + "/" + how)
                self.assertEqual(self.at_place(*late.values()), [])
                self.comes_back(whole)                  # by the record of the night before, for nothing went there after it
        with self.subTest("the place is full, and has no word for it: what is past its days goes all the same"):
            self.two_nights("data/01")
            os.makedirs(self.there + "/.gone/2020-01-01")
            self.window("1G")
            self.fake_file("about", '{"total": 2000000000, "used": 1999000000, "free": 1000000}')
            self.fake_file("no-copyto", "")
            late = self.more("a backup that did not go")
            self.assertEqual(self.copy(), 8, self.said)
            self.assertIn("the other place is full", self.said)
            with open(self.dir + "/offsite-listed") as f:
                self.assertNotIn(late["data/01"], f.read())             # (the list has what may have gone)
            self.assertEqual(os.listdir(self.there + "/.gone"), ["sending"])
            for n in ("about", "no-copyto"):
                os.remove(self.fake + "/" + n)
            self.window()
        with self.subTest("a place that lets nobody delete keeps them all"):
            new, whole = self.two_nights("data/01")
            self.fake_file("no-delete", "")
            for night in range(3):
                self.cut_sending(new["data/01"])
            self.assertGreater(len(os.listdir(self.there + "/.gone/sending")), 3)
            self.comes_back(whole)
            with self.subTest("the newest one was cut off itself, and it is the one before that counts"):
                last = sorted(os.listdir(self.there + "/.gone/sending"))[-1]
                with open(self.there + "/.gone/sending/%08d" % (int(last) + 1), "w") as f:
                    f.write("half")
                self.comes_back(whole)
            for day in ("2020-01-01", "2020-01-02"):    # (.gone's own clean-up by days takes none of them)
                os.makedirs(self.there + "/.gone/" + day)
            self.assertEqual((self.copy(), self.good()), (0, True), self.said)
            self.assertFalse([d for d in os.listdir(self.there + "/.gone") if d.startswith("2020")])
            self.assertTrue(self.record())
        with self.subTest("a pack that goes there again is missing, and the record does not answer: no restore went through"):
            new = self.two_nights("data/01")[0]
            self.assertEqual(self.copy(), 0, self.said)
            self.damaged_there(new["data/01"])
            self.cut_sending(new["data/01"], "partial")
            os.remove(os.path.join(self.there, new["data/01"] + ".5fa13189.partial"))       # (cut off before its first byte: nothing else tells of it)
            self.fake_file("no-answer", "")
            by_hand = tempfile.mkdtemp(dir=self.tmp)
            self.assertEqual(self.copy("restore", "sh3.home", by_hand), 1, self.said)
            self.assertIn(unread, self.said)
            self.assertEqual({"sh3.home/" + n for n in self.tree(by_hand)}, set(self.tree(self.data)) - {new["data/01"]})     # (what came stays)
            self.lost()
            self.assertEqual(self.copy("first"), 1, self.said)
            self.assertIn(unread, self.said)
            self.assertFalse(os.path.exists(self.data + "/sh3.home"))
            os.remove(self.fake + "/no-answer")
            self.refused(new["data/01"])
        with self.subTest("the newest one does not answer: an older one says nothing"):
            new, whole = self.two_nights("data/01")
            self.fake_file("no-answer", "")
            before = self.tree(self.there)
            by_hand = tempfile.mkdtemp(dir=self.tmp)
            self.assertEqual(self.copy("restore", "sh3.home", by_hand), 1, self.said)
            self.assertIn(unread, self.said)
            self.lost()
            self.assertEqual(self.copy("first"), 1, self.said)
            self.assertIn(unread, self.said)
            self.assertFalse(os.path.exists(self.data + "/sh3.home"))
            self.assertEqual(self.tree(self.there), before)
            os.remove(self.fake + "/no-answer")
            self.assertEqual(self.copy("first"), 0, self.said)
            self.assertEqual(self.tree(self.data), whole)

    def test_a_backup_that_goes_there_during_a_restore_is_not_missed(self):
        """By hand, while a night runs. What is there only since rclone looked is no file that did not come."""
        for record in (True, False):
            with self.subTest(record=record):
                new, whole = self.two_nights("data/01")
                os.remove(os.path.join(self.there, new["data/01"]))
                if not record:
                    shutil.rmtree(self.there + "/.gone/sending")
                stage = tempfile.mkdtemp(dir=self.tmp)
                there, self.data = self.data, stage
                late = self.more("a backup meanwhile")
                self.data = there
                self.fake_file("while-back", "cp -r '%s'/. '%s'" % (stage, self.there))
                by_hand = tempfile.mkdtemp(dir=self.tmp)
                self.assertEqual(self.copy("restore", "sh3.home", by_hand), 0, self.said)
                self.assertEqual({"sh3.home/" + n: x for n, x in self.tree(by_hand).items()}, whole)
                self.assertEqual(self.at_place(*late.values()), list(late.values()))

        for record in (True, False):
            with self.subTest("and a pack that has to come does not", record=record):
                new = self.two_nights("data/01")[0]
                self.assertEqual(self.copy(), 0, self.said)
                self.damaged_there(new["data/01"])
                self.cut_sending(new["data/01"], "partial")
                if not record:
                    shutil.rmtree(self.there + "/.gone/sending")
                stage = tempfile.mkdtemp(dir=self.tmp)
                there, self.data = self.data, stage
                self.more("a backup meanwhile")
                self.data = there
                self.fake_file("while-back", "cp -r '%s'/. '%s'" % (stage, self.there))
                self.assertEqual(self.copy("restore", "sh3.home", tempfile.mkdtemp(dir=self.tmp)), 1, self.said)
                self.assertEqual(re.findall(r"^  (.*)$", self.said.split("sh3.home: not whole")[1], re.M), [new["data/01"][len("sh3.home/"):]])

    def test_a_file_that_came_on_the_second_try_is_whole(self):
        """rclone says that it could not decrypt a file, tries again and gets it. Its sum is its name: what was said before counts no more."""
        def both_there(new, *names):
            for n in names:
                shutil.copy(os.path.join(self.data, new[n]), os.path.join(self.there, new[n]))
        with self.subTest("a snapshot: it is not put aside"):
            new = self.two_nights("snapshots")[0]
            both_there(new, "snapshots")
            self.fake_file("second-try", new["snapshots"][len("sh3.home/"):])
            self.assertNotIn("left out", self.comes_back(self.tree(self.data)))
            self.assertNotIn("left out", self.said)
            self.assertFalse(os.path.exists(self.dir + "/offsite-cut"))
            self.assertEqual(self.at_place(new["snapshots"]), [new["snapshots"]])
        with self.subTest("an index: the pack it names has to come"):
            new = self.two_nights("index")[0]
            both_there(new, "index")
            os.remove(os.path.join(self.there, new["data/01"]))
            self.fake_file("second-try", new["index"][len("sh3.home/"):])
            self.refused(new["data/01"])
        os.remove(self.fake + "/second-try")

    def test_a_check_that_could_not_be_made_is_no_restore(self):
        for name, body in (("sha256sum", '[[ $# == 0 ]] && exec /usr/bin/sha256sum\n/usr/bin/sha256sum "$@" | tail -n +2'), ("sha256sum", "[[ $# == 0 ]] && exec /usr/bin/sha256sum\nexit 1"),
                           ("find", '/usr/bin/find "$@"; [[ " $* " != *" posix-extended "* ]]'), ("xargs", "cat >/dev/null; exit 127")):
            with self.subTest(name + " " + body[-20:]):
                whole = self.two_nights("data/01")[1]
                bin_ = tempfile.mkdtemp(dir=self.tmp)
                with open(bin_ + "/" + name, "w") as f:
                    f.write("#!/bin/bash\n" + body + "\n")
                os.chmod(bin_ + "/" + name, 0o755)
                with unittest.mock.patch.dict(os.environ, {"PATH": bin_ + ":" + os.environ["PATH"]}):
                    self.assertEqual(self.copy("restore", "sh3.home", self.tmp + "/not-checked"), 1, self.said)
                    self.assertIn("could not be read back whole here", self.said)
                    self.lost()
                    self.assertEqual(self.copy("first"), 1, self.said)
                self.assertFalse(os.path.exists(self.data + "/sh3.home"))
                self.assertEqual(self.copy("first"), 0, self.said)
                self.assertEqual(self.tree(self.data), whole)
        with self.subTest("a key"):
            key = "keys/" + hashlib.sha256(b"the key").hexdigest()
            for left in ("half", "the"):
                new = self.two_nights("data/01")[0]
                os.makedirs(self.data + "/sh3.home/keys", exist_ok=True)
                with open(self.data + "/sh3.home/" + key, "w") as f:
                    f.write("the key")
                self.cut_sending("sh3.home/" + key, left)
                self.assertFalse([x for x in self.record() if "/keys/" in x])
                self.refused("sh3.home/" + key)
        with self.subTest("many"):
            self.two_nights("data/01")
            names = [n for n in self.tree(self.there) if len(n) > 70 and "/01/" not in n]
            for i in range(7):
                names.append("sh3.home/data/02/%064d" % i)
                os.makedirs(self.there + "/sh3.home/data/02", exist_ok=True)
                with open(os.path.join(self.there, names[-1]), "w") as f:
                    f.write("no")
            self.assertEqual(self.copy("restore", "sh3.home", self.tmp + "/many"), 1, self.said)
            for n in names[-7:]:
                self.assertIn("\n  " + n[len("sh3.home/"):] + "\n", self.said.split("a backup may need them:")[1])

    def test_what_a_backup_made_during_a_night_is_new_the_next_night(self):
        def during(text):                       # a whole backup, made as the first step of a night begins
            stage = tempfile.mkdtemp(dir=self.tmp)
            data, self.data = self.data, stage
            names = self.more(text)
            self.data = data
            self.fake_file("hook", "cp -r '%s'/. '%s'" % (stage, data))
            return names
        for step in ("data/01", "index", "snapshots"):
            with self.subTest(step):
                self.two_nights("data/01")
                late = during("a backup during the night")
                self.assertEqual((self.copy(), self.good()), (0, True), self.said)
                self.assertEqual(self.at_place(*late.values()), [])     # (a night sends what its list has, and only that)
                self.cut_sending(late[step])
                whole = self.tree(self.data)
                for s in list(late)[list(late).index(step):]:
                    del whole[late[s]]
                self.comes_back(whole)
        with self.subTest("a repository that stayed out of the night"):
            self.two_nights("data/01")
            self.assertEqual(self.copy(), 0, self.said)
            with open(self.there + "/sh3.home/config", "w") as f:       # another one has the name there
                f.write("another")
            late = self.more("a backup that did not go")
            self.assertEqual(self.copy(), 1, self.said)
            self.assertIn("NOT in the copy: the backups of sh3.home", self.said)
            self.assertFalse([x for x in self.record() if x.startswith("new ")])
            with open(self.dir + "/offsite-listed") as f:
                self.assertNotIn(late["data/01"], f.read())
            shutil.copy(self.data + "/sh3.home/config", self.there + "/sh3.home/config")
            self.cut_sending(late["data/01"])
            whole = self.tree(self.data)
            for n in late.values():
                del whole[n]
            self.comes_back(whole)

    def damaged_there(self, name, text="no"):
        with open(os.path.join(self.there, name), "w") as f:
            f.write(text)

    def of_the_first_night(self, new, what):
        return next(n for n in self.tree(self.data) if "sh3.home/%s/" % what in n and n not in new.values() and len(n) > 70)

    def a_network_backup(self):
        with open(os.path.join(self.nets, "20261230T010000Z.age"), "w") as f:
            f.write(AGE + "a network backup")

    def test_the_first_night_before_the_first_backup_is_no_failure(self):
        """A new server's timer comes before its first backup: that night ended as failed (a lab, 30 Dec 2026)."""
        self.a_network_backup()
        for night in range(2):
            self.assertEqual(self.copy(), 0, self.said)
            self.assertIn("no backup is here yet: nothing to copy", self.said)
            self.assertFalse([n for n in os.listdir(self.dir) if n in ("offsite-state", "offsite-last", "offsite-listed", "offsite-sending")])
            self.assertEqual(os.listdir(self.there), ["network"])           # (the network's own backup goes there all the same)
        self.store("sh3.home", ["a"])
        self.assertEqual((self.copy(), self.state()["result"], self.good()), (0, "done", True), self.said)

    def test_an_empty_store_is_a_failure_when_anything_was_there(self):
        def fails(result="failed"):
            self.assertEqual(self.copy(), 1, self.said)
            self.assertNotIn("no backup is here yet", self.said)
            self.assertEqual((self.state()["result"], self.state()["complete"]), (result, ""), self.said)
            self.lost()
            shutil.rmtree(self.there)
            os.makedirs(self.there)
        with self.subTest("the store could not be listed whole"):
            self.command("find", '[[ " $* " != *"/snapshots/"* ]] || exit 1\nexec /usr/bin/find "$@"')
            fails()
            os.remove(self.fake + "/find")
        with self.subTest("it holds a file"):
            self.store("sh3.home", ["a"])
            self.assertEqual(self.copy(), 0, self.said)
            self.assertNotIn("no backup is here yet", self.said)
            self.lost()
            shutil.rmtree(self.there)
            os.makedirs(self.there)
        for there in (".gone/2026-12-01/sh3.home/config", ".gone/sending/00000001", "m1.home/config"):
            with self.subTest("at the other place: " + there):
                self.left_unfinished(there)
                fails()
        for how, broken in (("what is there cannot be listed", 'words[0] == "kiwi:" and "--dirs-only" not in a and "-R" not in a: sys.exit(1)'),
                            ("nor what is there under names", 'words[0] == "dav:kiwi" and "-R" not in a: sys.exit(1)'),
                            ("another key wrote what is there", 'words[0] == "dav:kiwi" and "-R" not in a: print("8h2kd0a1/")')):
            with self.subTest(how):
                self.fake_file("rt", RCLONE.replace('elif cmd == "lsf":', 'elif cmd == "lsf" and %s\nelif cmd == "lsf":' % broken))
                fails()
                self.fake_file("rt", RCLONE)
        for mark in ("offsite-last", "offsite-listed"):
            with self.subTest("a night was here before: " + mark):
                with open(os.path.join(self.dir, mark), "w") as f:
                    f.write("# checked\n")
                fails()
        with self.subTest("the newest network backup did not get there"):
            self.a_network_backup()
            self.fake_file("no-copyto", "")
            fails()
            os.remove(self.fake + "/no-copyto")

    def test_what_goes_there_again_has_to_come(self):
        """On SFTP a file has another name until it is whole. One that was damaged there is in .gone by then, and nothing has its name: with
        the store lost in that moment every restore had come back without it, and none said so (a review, 30 Dec 2026)."""
        for what in ("data/01", "index", "snapshots"):
            with self.subTest(what):
                new = self.two_nights("data/01")[0]
                self.assertEqual((self.copy(), self.good()), (0, True), self.said)
                name = self.of_the_first_night(new, what)
                self.damaged_there(name)
                self.cut_sending(name, "partial")
                self.assertEqual(self.at_place(name, name + ".5fa13189.partial"), [name + ".5fa13189.partial"])
                self.assertIn("again " + name, self.record())
                self.assertFalse([x for x in self.record() if x.startswith("new ")])
                self.refused(name)
        with self.subTest("a key"):
            self.two_nights("data/01")
            key = "sh3.home/keys/" + hashlib.sha256(b"the key").hexdigest()
            os.makedirs(self.data + "/sh3.home/keys")
            with open(os.path.join(self.data, key), "w") as f:
                f.write("the key")
            self.assertEqual((self.copy(), self.good()), (0, True), self.said)
            self.damaged_there(key)
            self.cut_sending(key, "partial")
            self.assertIn("again " + key, self.record())
            self.refused(key)
        with self.subTest("the night after it sends it"):
            new = self.two_nights("data/01")[0]
            self.assertEqual(self.copy(), 0, self.said)
            name = self.of_the_first_night(new, "data/01")
            os.remove(os.path.join(self.there, name))                   # (or somebody deleted it there)
            for night in range(2):
                self.cut_sending(name, "partial")
                self.assertIn("again " + name, self.record())
            self.assertEqual((self.copy(), self.good()), (0, True), self.said)
            self.assertFalse([x for x in self.record() if x.startswith(("new ", "again "))])
            self.comes_back(self.tree(self.data))
        with self.subTest("damaged there during the night that sent it"):
            self.two_nights("data/01")
            self.assertEqual(self.copy(), 0, self.said)
            late = self.more("the third night")
            self.fake_file("each", 'p="$FAKE/there/%s"; if [ -e "$p" ] && [ ! -e "$FAKE/cut-off" ]; then printf no > "$p"; echo "%s partial" > "$FAKE/cut-off"; fi\n' % ((late["data/01"],) * 2))
            self.assertEqual(self.copy(), 1, self.said)
            for n in ("each", "cut-off"):
                os.remove(self.fake + "/" + n)
            self.assertEqual(self.at_place(late["data/01"], late["index"]), [late["index"]], self.said)
            self.assertIn("again " + late["data/01"], self.record())
            self.refused(late["data/01"])

    def test_what_is_new_and_absent_is_asked_for_when_a_later_step_came(self):
        for step, gone, named in (("index", ["data/01"], ["data/01"]), ("snapshots", ["index"], ["index"]), ("snapshots", ["data/01", "index"], ["data/01", "index"])):
            with self.subTest(step + " came without " + " ".join(gone)):
                new = self.two_nights(step)[0]
                shutil.copy(os.path.join(self.data, new[step]), os.path.join(self.there, new[step]))
                for n in gone:
                    os.remove(os.path.join(self.there, new[n]))
                self.assertEqual([x for x in self.record() if x.startswith("new ")], ["new " + new[n] for n in new])
                self.refused(*(new[n] for n in named))
        with self.subTest("half of it is there"):
            new = self.two_nights("snapshots")[0]
            shutil.copy(os.path.join(self.data, new["snapshots"]), os.path.join(self.there, new["snapshots"]))
            os.remove(os.path.join(self.there, new["index"]))
            self.damaged_there(new["data/01"], "half")
            self.refused(new["index"], new["data/01"])

    def test_a_backup_that_ends_while_the_store_is_listed_is_not_listed_in_part(self):
        """find read the packs, a backup wrote its pack, its index and its snapshot, and find read those two: they went, and the pack did not."""
        self.command("find", """if [[ -e $FAKE/race && " $* " == *" -mindepth 2 "* && " $* " != *"%s"* ]]; then
    n=$(( $(cat "$FAKE/calls" 2>/dev/null) + 1 )); echo $n > "$FAKE/calls"
    if (( n == $(cat "$FAKE/at") )); then
        /usr/bin/find "$@" > "$FAKE/before"; bash "$FAKE/race"; rm "$FAKE/race"; /usr/bin/find "$@" > "$FAKE/after"
        grep -E '^[^/]+/data/' "$FAKE/before"; grep -vE '^[^/]+/data/' "$FAKE/after"; exit 0
    fi
fi
exec /usr/bin/find "$@"
""")
        for at in (1, 2, 3):
            with self.subTest("while look %d is made" % at):
                self.two_nights("data/01")
                self.assertEqual(self.copy(), 0, self.said)
                stage = tempfile.mkdtemp(dir=self.tmp)
                data, self.data = self.data, stage
                late = self.more("a backup during look %d" % at)
                self.data = data
                self.fake_file("calls", "0")
                self.fake_file("at", str(at))
                self.fake_file("race", "cp -r '%s'/. '%s'" % (stage, data))
                self.assertEqual((self.copy(), self.good()), (0, True), self.said)
                self.assertFalse(os.path.exists(self.fake + "/race"))
                there = [k for k in late if self.at_place(late[k])]
                self.assertIn(there, ([], ["data/01"], ["data/01", "index"], ["data/01", "index", "snapshots"]))
                whole = {n: x for n, x in self.tree(self.data).items() if n not in late.values() or self.at_place(n)}
                self.comes_back(whole)

    def test_the_record_of_a_repository_that_takes_no_part_stays_open(self):
        with self.subTest("it did not come back yet, and a night came first"):
            new, whole = self.two_nights("data/01")
            self.lost()
            name = next(n for n in whole if "/data/01/" in n)
            good = whole[name]
            self.damaged_there(name, "half lost")                       # (the connection breaks)
            self.assertEqual(self.copy("first"), 1, self.said)
            self.damaged_there(name, good.decode())
            self.store("m1.home", ["a"])
            for night in range(2):
                self.copy()
                self.assertIn("holds what this store has not (sh3.home)", self.said)
                self.assertEqual(sorted(x for x in self.record() if x.startswith("new ")), sorted("new " + n for n in new.values()))
            self.assertEqual(self.copy("bring-back", "sh3.home"), 0, self.said)
            shutil.rmtree(self.data + "/m1.home")
            self.assertEqual(self.tree(self.data), whole)
        for left, line in (("half", "new"), ("partial", "again")):
            with self.subTest("another repository has its name here for a night: " + line):
                new, whole = self.two_nights("data/01")
                name = new["data/01"]
                if line == "again":
                    self.assertEqual(self.copy(), 0, self.said)
                    self.damaged_there(name)
                    self.cut_sending(name, left)
                config = self.data + "/sh3.home/config"
                shutil.copy(config, self.tmp + "/config")
                with open(config, "w") as f:
                    f.write("another")
                self.assertEqual(self.copy(), 1, self.said)
                self.assertIn("NOT in the copy: the backups of sh3.home", self.said)
                self.assertIn(line + " " + name, self.record())
                shutil.copy(self.tmp + "/config", config)
                if line == "again":
                    self.refused(name)
                else:
                    self.comes_back(whole)
        with self.subTest("it is gone here and there"):
            new = self.two_nights("data/01")[0]
            self.assertEqual(self.copy(), 0, self.said)
            self.damaged_there(new["data/01"])
            self.cut_sending(new["data/01"], "partial")
            self.store("m1.home", ["a"])
            shutil.rmtree(self.data + "/sh3.home")
            self.assertEqual(self.copy("forget", "sh3.home"), 0, self.said)
            self.assertEqual((self.copy(), self.good()), (0, True), self.said)
            self.assertFalse([x for x in self.record() if "sh3.home" in x])
            shutil.rmtree(self.data + "/m1.home")
        with self.subTest("a prune on the way"):
            new = self.two_nights("data/01")[0]
            old = self.of_the_first_night(new, "index")
            self.fake_file("hook", "rm '%s'" % os.path.join(self.data, old))
            self.assertEqual(self.copy(), 1, self.said)
            self.assertIn("sh3.home changed here during the copy", self.said)
            self.assertIn("new " + new["snapshots"], self.record())
        with self.subTest("the record there does not answer: nothing takes its place"):
            self.two_nights("data/01")
            self.assertEqual((self.copy(), self.good()), (0, True), self.said)
            self.more("the third night")
            before = self.tree(self.there), os.listdir(self.there + "/.gone/sending")
            self.fake_file("no-answer", "")
            self.assertEqual((self.copy(), self.good()), (1, False), self.said)
            self.assertIn("what the copy at the other place holds could not be read", self.said)
            self.assertEqual((self.tree(self.there), os.listdir(self.there + "/.gone/sending")), before)
            os.remove(self.fake + "/no-answer")

    def test_a_repository_without_its_config_is_not_whole(self):
        for left in (None, ""):
            with self.subTest(left):
                self.two_nights("data/01")
                self.assertEqual(self.copy(), 0, self.said)
                os.remove(self.there + "/sh3.home/config")
                if left is not None:
                    self.damaged_there("sh3.home/config", left)
                self.refused("sh3.home/config")

    def test_a_part_of_a_repository_is_fetched_as_it_is(self):
        self.two_nights("data/01")
        self.pruned("sh3.home", None, "snapshots/a")
        self.assertEqual((self.copy(), self.good()), (0, True), self.said)
        gone = os.path.relpath(glob.glob(self.there + "/.gone/*/sh3.home/snapshots")[0], self.there)
        for name in ("sh3.home/snapshots", "sh3.home/data/ab/", gone):
            with self.subTest(name):
                d = tempfile.mkdtemp(dir=self.tmp)
                self.assertEqual(self.copy("restore", name, d), 0, self.said)
                self.assertEqual(self.tree(d), self.tree(os.path.join(self.there, name)))
                self.assertIn(name.rstrip("/") + ": a part of a repository is fetched as it is there, without the check that all of it came", self.said)
        self.assertNotEqual(self.copy("restore", "sh3.home/none", self.tmp + "/none"), 0, self.said)

    def test_a_half_file_that_cannot_be_put_aside_stops_no_later_restore(self):
        new, whole = self.two_nights("data/01")
        self.fake_file("no-move", "")
        self.comes_back(whole)
        self.assertIn("what a restore left out could not be put aside at the other place:\n  " + new["data/01"], self.said)
        self.more("the new store's first backup")
        self.assertEqual((self.copy(), self.good()), (0, True), self.said)
        self.assertEqual(self.at_place(new["data/01"]), [new["data/01"]])
        self.comes_back(self.tree(self.data))               # lost once more
        os.remove(self.fake + "/no-move")
        self.assertEqual((self.copy(), self.good()), (0, True), self.said)
        self.assertEqual(self.at_place(new["data/01"]), [])
        self.assertFalse(os.path.exists(self.dir + "/offsite-cut"))
        self.assertFalse([x for x in self.record() if x.startswith("cut ")])        # (or it could stay out for good)
        self.assertNotIn("left out", self.comes_back(self.tree(self.data)))

    def test_a_loss_after_a_first_night_that_was_cut_off(self):
        """No backup of it had been completed there: its packs, and perhaps no key. A store that took that for the repository could not be opened."""
        def first_night(step, stay=False):
            for d in (self.there, self.data):
                shutil.rmtree(d)
                os.makedirs(d)
            self.lost()
            self.store("sh3.home", [])
            new = self.more("the first night")
            self.cut_sending(new[step])
            if not stay:
                self.lost()
            return new
        for step in ("data/01", "index"):
            with self.subTest(step):
                first_night(step)
                there = self.tree(self.there + "/sh3.home")
                self.assertEqual(self.copy("first"), 0, self.said)
                self.assertIn("sh3.home: no backup of it had been completed at the other place yet, for its first copy was cut off: nothing to bring back", self.said)
                self.assertFalse(os.path.exists(self.data + "/sh3.home"))
                self.assertFalse(os.path.exists(self.there + "/sh3.home"))
                aside = glob.glob(self.there + "/.gone/*/sh3.home.*")
                self.assertEqual([self.tree(d) for d in aside], [there])
                self.assertEqual(self.copy("first"), 0, self.said)      # asked once
                self.store("sh3.home", ["a"])
                self.more("a new repository")
                self.assertEqual((self.copy(), self.good()), (0, True), self.said)
                self.comes_back(self.tree(self.data))
        with self.subTest("a place that lets nobody move it"):
            first_night("index")
            self.fake_file("no-move", "")
            self.assertEqual(self.copy("first"), 0, self.said)
            self.assertIn("sh3.home: it could not be put into .gone there: it stays as it is", self.said)
            os.remove(self.fake + "/no-move")
        with self.subTest("a snapshot is there"):
            first_night("snapshots")
            self.assertEqual(self.copy("first"), 0, self.said)
            self.assertTrue(os.path.exists(self.data + "/sh3.home/config"))
            self.assertIn("sh3.home: there is no backup in it: none was at the other place", self.said)
        with self.subTest("backups were there, and their snapshots are not any more"):
            whole = self.two_nights("data/01")[1]
            shutil.rmtree(self.there + "/sh3.home/snapshots")
            self.lost()
            self.assertEqual(self.copy("first"), 0, self.said)
            self.assertNotIn("no backup of it had been completed", self.said)
            self.assertEqual(self.tree(self.data), {n: x for n, x in whole.items() if "/snapshots/" not in n})
        with self.subTest("a pack of it is on its way again"):
            new = first_night("index", stay=True)
            shutil.copy(os.path.join(self.data, new["index"]), os.path.join(self.there, new["index"]))
            self.damaged_there(new["data/01"])
            self.cut_sending(new["data/01"], "partial")
            self.assertEqual([x.split("/")[0:2] for x in self.record() if x.startswith("again ")], [["again sh3.home", "data"]])
            self.lost()
            self.assertEqual(self.copy("first"), 0, self.said)
            self.assertIn("sh3.home: no backup of it had been completed at the other place yet", self.said)
        with self.subTest("no record"):
            first_night("index")
            shutil.rmtree(self.there + "/.gone")
            before = self.tree(self.there)
            self.assertEqual(self.copy("first"), 1, self.said)
            self.assertIn("sh3.home: not whole", self.said)
            self.assertEqual(self.tree(self.there), before)

    def test_restore_takes_a_relative_folder_and_names_only(self):
        whole = self.two_nights("data/01")[1]
        d = os.path.relpath(tempfile.mkdtemp(dir=self.tmp))
        self.assertEqual(self.copy("restore", "sh3.home/", d), 0, self.said)
        self.assertEqual({"sh3.home/" + n: x for n, x in self.tree(d).items()}, whole)
        for name in ("sh3#home", "sh3#home/snapshots", "sh3.home/.", "sh3.home//", "sh3.home///", "sh3.home/..", "sh3.home/x/../", "sh3.home/./snapshots",
                     "sh3.home/snapshots//", ".gone", "..", "../snapshots", ".gone/2026-12-30", ".gone/2026-12-30/.."):
            self.assertEqual(self.copy("restore", name, self.tmp + "/none"), 2, self.said)
            self.assertIn("not a name of a repository", self.said)

    def test_a_store_that_came_back_in_part_moves_nothing_there(self):
        with self.subTest("the power went before a pack was here"):
            self.rebuilt(*"abcdefgh")
            os.remove(self.data + "/sh3.home/data/ab/pack-a")
            for night in range(2):
                self.assertEqual((self.copy(), self.good()), (1, False), self.said)
                self.assertIn("files of these backups are missing here that no clean-up took away", self.said)
                self.nothing_went(night)
        with self.subTest("one of two did not come back"):
            self.store("m1.home", list("xyz"))
            self.rebuilt(*"abcdefgh")
            shutil.rmtree(self.data + "/m1.home")
            self.pruned("sh3.home", ["h"])
            for night in range(2):
                self.assertEqual(self.copy(), 0, self.said)
                self.assertIn("holds what this store has not (m1.home): nothing is deleted there", self.said)
                self.nothing_went(night)
        with self.subTest("the disk with the store went away"):
            shutil.rmtree(self.data)
            os.makedirs(self.data)
            for night in range(2):
                self.copy()
                self.assertIn("nothing is deleted there", self.said)
                self.nothing_went(night)

    def test_the_power_goes_while_a_store_comes_back(self):
        """Before the list, between the list and the name, after it: the list has more than is here then, and nothing of it is taken
        for pruned, not in a night before the next try either. The next try brings the rest."""
        with open(self.cuts, "w") as f:
            f.write('shopt -s extglob; cut_n=0; set -T\n'
                    "trap '[[ $BASH_SUBSHELL != 0 || \" ${FUNCNAME[*]-} \" != *\" came \"* && ! ( \" ${FUNCNAME[*]-} \" == *\" bring_back \"* &&"
                    " $BASH_COMMAND == @(came|mv|sync)* ) ]] || (( ++cut_n != CUT )) || kill -9 $$' DEBUG\n")
        between = 0
        for cut in range(1, 200):
            self.rebuilt(*"abcdefgh", back=False)
            rc = self.copy("first", cut=cut)
            if rc != -9:
                break
            listed = os.path.exists(os.path.join(self.dir, "offsite-listed"))
            between += listed and not os.path.isdir(self.data + "/sh3.home")
            for night in range(2):
                self.copy()
                self.nothing_went(cut, night)
            self.assertEqual(self.copy("first"), 0, (cut, self.said))
            self.assertEqual(self.tree(self.data + "/sh3.home"), self.tree(self.there + "/sh3.home"), (cut, self.said))
            self.assertEqual(self.copy(), 0, (cut, self.said))
            self.nothing_went(cut, "whole again")
        self.assertEqual(rc, 0, self.said)
        self.assertGreater(between, 0)

    def test_a_clean_up_before_the_first_copy_of_a_new_store_is_followed(self):
        self.rebuilt(*"abcdefgh")
        self.pruned("sh3.home", ["h"])
        self.assertEqual((self.copy(), self.held("sh3.home")), (0, ["h"]), self.said)
        self.assertEqual(os.listdir(self.there + "/sh3.home/data/ab"), ["pack-h"])
        self.assertEqual((self.copy(), self.held("sh3.home")), (0, ["h"]), self.said)

    def test_a_loss_before_the_first_copy_of_a_new_store_is_a_loss(self):
        self.rebuilt(*"abcdefgh")
        os.remove(self.data + "/sh3.home/data/ab/pack-a")
        self.assertEqual((self.copy(), self.held("sh3.home")), (1, list("abcdefgh")), self.said)
        self.assertIn("files of these backups are missing here that no clean-up took away", self.said)
        self.assertEqual(len(os.listdir(self.there + "/sh3.home/data/ab")), 8)

    def test_a_clean_up_that_took_most_of_the_data_is_no_loss(self):
        self.store("sh3.home", list("abcdefgh"))
        with open(self.data + "/sh3.home/data/ab/pack-a", "w") as f:
            f.write("a" * 30000)                                # (much more than the folders count on ext4)
        self.assertEqual(self.copy(), 0, self.said)
        self.pruned("sh3.home", None, "snapshots/a", "data/ab/pack-a")
        self.assertEqual((self.copy(), self.held("sh3.home")), (0, list("bcdefgh")), self.said)

    def test_fewer_is_about_all_the_place_has(self):
        """Also what an earlier store of this machine sent, which is in no list of this one."""
        for lists in ((), ("offsite-listed",)):
            with self.subTest(gone=lists):
                self.store("sh3.home", list("abcdefgh"))
                self.assertEqual(self.copy(), 0, self.said)
                self.store("sh3.home", ["h"])
                p = os.path.join(self.dir, "offsite-listed")
                with open(p) as f:
                    left = [x for x in f if not re.search("[a-g]\n", x) or x.endswith("config\n")]
                os.remove(p)
                if not lists:
                    with open(p, "w") as f:
                        f.writelines(left)
                self.assertEqual(self.copy(), 1, self.said)
                self.assertEqual(self.copy("fewer", "sh3.home"), 0, self.said)
                self.assertEqual((self.copy(), self.held("sh3.home")), (0, ["h"]), self.said)
                self.assertEqual(self.copy(), 0, self.said)
                shutil.rmtree(self.there + "/.gone")

    # ---- the review of 30 Dec 2026: what `fewer` may take there ------------------------------------
    def said_fewer(self, *left):
        """Eight backups there, `left` of them here, and a person said that it is on purpose."""
        self.store("sh3.home", list("abcdefgh"))
        self.assertEqual(self.copy(), 0, self.said)
        self.good()
        self.all_there = self.tree(self.there)
        self.store("sh3.home", left)
        self.assertEqual(self.copy("fewer", "sh3.home"), 0, self.said)

    def stub(self, name, first):
        """The command NAME, after `first` (bash; $real is the real one)."""
        self.command(name, 'real=%s\n%s\nexec "$real" "$@"' % (shutil.which(name), first))

    def test_a_list_cut_short_lets_nothing_go(self):
        for name, first, says in (
                ("find", '[[ " $* " != *" -mindepth 2 "* ]] || { "$real" "$@" | grep -v pack-h; exit 0; }', "files that were here when fewer was said are not here now"),
                ("comm", "[[ $1 != -12 ]] || exit 2", "what was here when fewer was said could not be read"),
                ("awk", "[[ $1 != -v || $2 != n=* ]] || exit 2", ""),
                ("sort", '[[ $1 != */wanted.raw ]] || exit 2', ""),
                ("sort", '[[ $1 != */gone.snapshots ]] || exit 2', ""),
                ("sed", "[[ $1 != 's# [0-9]*$##' ]] || exit 2", "could not be read"),
                ("tail", '[[ ${!#} != */offsite-fewer.sh3.home ]] || exit 2', "files that were here when fewer was said are not here now")):
            with self.subTest(name, first=first):
                self.said_fewer("h")
                self.stub(name, first)
                rc = self.copy()
                os.remove(os.path.join(self.fake, name))
                self.assertEqual((rc, self.good()), (1, False), self.said)
                self.assertIn(says, self.said)
                self.nothing_went(name)
                self.assertEqual((self.copy(), self.held("sh3.home")), (0, ["h"]), self.said)     # the word holds, and the next night does it
                self.assertFalse(glob.glob(os.path.join(self.dir, "offsite-fewer*")))
                shutil.rmtree(self.there + "/.gone")

    def test_a_word_that_no_longer_fits_covers_nothing_without_a_backup_there_either(self):
        """Packs and indexes went there, and the first backup did not: the word was not even looked at."""
        for how in ("a file is lost since", "cut short", "its first line alone"):
            with self.subTest(how):
                self.said_fewer(*"gh")
                shutil.rmtree(self.there + "/sh3.home/snapshots")
                self.all_there = self.tree(self.there)
                os.remove(os.path.join(self.dir, "offsite-listed"))
                word = os.path.join(self.dir, "offsite-fewer.sh3.home")
                if how != "a file is lost since":
                    with open(word) as f:
                        first = f.readline()
                    with open(word, "w") as f:
                        f.write(first if how == "its first line alone" else "manual sh3.home\n")
                else:
                    os.remove(self.data + "/sh3.home/data/ab/pack-g")
                self.assertEqual((self.copy(), self.good()), (1, False), self.said)
                self.assertIn("files that were here when fewer was said are not here now", self.said)
                self.nothing_went(how)
                os.remove(word)

    def test_fewer_does_not_cover_what_came_after_it(self):
        """A night that did not end keeps the word. The backup that night sent, and this store lost since, is not what it was about."""
        self.store("m1.home", list("xy"))
        self.said_fewer("h")
        shutil.move(self.data + "/m1.home", self.tmp + "/m1")   # nothing is deleted while one of the backups is missing here
        self.store("sh3.home", list("hi"))
        self.assertEqual(self.copy(), 0, self.said)
        self.assertIn("i", self.held("sh3.home"))
        self.good()
        shutil.move(self.tmp + "/m1", self.data + "/m1.home")
        self.store("sh3.home", ["h"])
        self.all_there = self.tree(self.there)
        for night in range(2):
            self.assertEqual((self.copy(), self.good()), (1, False), self.said)
            self.assertIn("sh3.home: files of these backups are missing here that no clean-up took away", self.said)
            self.nothing_went(night)
        word = os.path.join(self.dir, "offsite-fewer.sh3.home")
        with open(word) as f, open(word + "+goes") as g:
            before = f.read(), g.read()
        self.stub("sync", "[[ $1 != */.fewer.* ]] || exit 1")                    # it could not be written down: the first one as it was
        self.assertEqual(self.copy("fewer", "sh3.home"), 1, self.said)
        os.remove(os.path.join(self.fake, "sync"))
        with open(word) as f, open(word + "+goes") as g:
            self.assertEqual((f.read(), g.read()), before)
        self.assertEqual(glob.glob(os.path.join(self.dir, ".fewer*")), [])
        self.assertEqual(self.copy(), 1, self.said)
        self.nothing_went()
        self.assertEqual(self.copy("fewer", "sh3.home"), 0, self.said)           # said once more: that one too
        self.assertFalse(os.path.exists(word + "+goes"))
        with open(word + "+goes", "w") as f:                                    # (the power went before the list of the first word did)
            f.write(before[1])
        self.assertEqual((self.copy(), self.held("sh3.home")), (0, ["h"]), self.said)
        self.assertFalse(glob.glob(os.path.join(self.dir, "offsite-fewer*")))

    def test_what_a_night_sent_before_its_power_went_is_on_the_list(self):
        self.store("sh3.home", list("abcd"))
        self.assertEqual(self.copy(), 0, self.said)
        self.store("sh3.home", list("abcde"))
        with open(self.cuts, "w") as f:
            f.write("shopt -s extglob\n" + CUT.replace("@(put_away|end_moves)", "lacking"))
        self.assertEqual(self.copy(cut=1), -9, self.said)       # (e went there, and the run did not come to its end)
        self.assertIn("e", self.held("sh3.home"))
        self.good()
        self.all_there = self.tree(self.there)
        os.remove(self.data + "/sh3.home/data/ab/pack-e")
        self.assertEqual((self.copy(), self.good()), (1, False), self.said)
        self.assertIn("sh3.home: files of these backups are missing here that no clean-up took away", self.said)
        self.nothing_went()

    def test_fewer_is_about_one_machines_backups(self):
        for listed in (True, False):
            with self.subTest(listed=listed):
                self.store("m1.home", list("xyz"))
                self.said_fewer("h")
                os.remove(self.data + "/m1.home/data/ab/pack-x")
                if not listed:
                    os.remove(os.path.join(self.dir, "offsite-listed"))
                self.assertEqual(self.copy(), 1 if listed else 0, self.said)
                now = self.tree(self.there)
                self.assertIn("m1.home/data/ab/pack-x", now)
                self.assertEqual("sh3.home/data/ab/pack-a" in now, listed)      # (a loss anywhere: nothing goes at all)
                self.store("m1.home", list("xyz"))
                self.assertEqual((self.copy(), self.held("sh3.home"), self.held("m1.home")), (0, ["h"], list("xyz")), self.said)
                shutil.rmtree(self.there + "/.gone")

    def test_a_size_that_is_no_number_is_no_answer(self):
        self.store("sh3.home", list("abcdefgh"))
        self.assertEqual(self.copy(), 0, self.said)
        self.good()
        self.all_there = self.tree(self.there)
        self.pruned("sh3.home", list("abcdefg"))
        for size in ("-1 ab/pack-a", "? ab/pack-a", "7", "7 ab/pack-a\\n"):
            self.fake_file("rt", RCLONE.replace('elif cmd == "lsf":', '''elif cmd == "lsf" and words[0].endswith("/data"):
    print("%s"); sys.exit(0)
elif cmd == "lsf":''' % size))
            self.assertEqual((self.copy(), self.good()), (1, False), self.said)
            self.assertIn("what the copy has of it could not be read", self.said)
            self.nothing_went(size)

    def test_without_its_list_nothing_takes_its_name(self):
        """The list of what came back could not be written: the repository waits for the next try, which writes both."""
        for step in ('[[ $1 != */offsite-listed.* ]] || exit 1', '[[ $1 != */kn-backup-server || ! -s $1/offsite-listed || -e $FAKE/once ]] || { : > "$FAKE/once"; exit 1; }'):
            with self.subTest(step):
                self.rebuilt(*"abcdefgh", back=False)
                self.stub("sync", step)
                self.assertEqual(self.copy("first"), 1, self.said)
                os.remove(os.path.join(self.fake, "sync"))
                self.assertIn("sh3.home: the list of what came back could not be kept", self.said)
                self.assertFalse(os.path.exists(self.data + "/sh3.home"))
                self.assertTrue(os.path.getsize(os.path.join(self.dir, "offsite-pending")))
                self.assertEqual(self.copy("first"), 0, self.said)
                self.assertEqual(self.tree(self.data + "/sh3.home"), self.tree(self.there + "/sh3.home"))
                self.pruned("sh3.home", ["h"])
                self.assertEqual((self.copy(), self.held("sh3.home")), (0, ["h"]), self.said)

    # ---- the recovery review of 27 Dec 2026 ------------------------------------------------------
    def test_only_a_whole_permission_for_this_history_can_replace_the_copy(self):
        self.store("sh3.home", list("abcd"))
        self.assertEqual(self.copy(), 0, self.said)
        self.another("sh3.home", ["new"])
        for line in ("sh3.home\n", "sh3.home"):
            with open(os.path.join(self.dir, "offsite-fewer"), "w") as f:
                f.write(line)
            self.assertEqual((self.copy(), self.held("sh3.home")), (1, list("abcd")), self.said)
        self.assertEqual(self.copy("fewer", "sh3.home"), 0, self.said)
        with open(self.data + "/sh3.home/config", "w") as f:
            f.write("yet another history")
        self.assertEqual((self.copy(), self.held("sh3.home")), (1, list("abcd")), self.said)
        self.assertEqual(self.put_away(), [])

    def test_a_failed_permission_write_cannot_replace_the_copy(self):
        self.store("sh3.home", list("abcd"))
        self.assertEqual(self.copy(), 0, self.said)
        self.another("sh3.home", ["new"])
        for fail in ("exit 1", '[[ $1 != "%s" ]]' % self.dir):
            self.command("sync", fail)
            self.assertEqual(self.copy("fewer", "sh3.home"), 1, self.said)
            self.command("sync", "exit 0")
            self.assertEqual((self.copy(), self.held("sh3.home")), (1, list("abcd")), self.said)

    def test_a_permission_by_hand_does_not_cover_a_later_loss_of_data(self):
        self.store("sh3.home", list("abcdefgh"))
        self.assertEqual(self.copy(), 0, self.said)
        self.store("sh3.home", list("ab"))
        self.assertEqual(self.copy("fewer", "sh3.home"), 0, self.said)
        os.remove(self.data + "/sh3.home/data/ab/pack-a")
        self.assertEqual((self.copy(), self.held("sh3.home")), (1, list("abcdefgh")), self.said)
        self.assertEqual(len(os.listdir(self.there + "/sh3.home/data/ab")), 8)
        self.assertIn("sh3.home: files that were here when fewer was said are not here now. Nothing is deleted", self.said)
        self.assertIn("backup-offsite.sh restore sh3.home DIR; gone on purpose: say it once more, backup-offsite.sh fewer sh3.home", self.said)

    def test_a_prune_allows_only_the_snapshots_it_forgot(self):
        self.store("sh3.home", list("abcdefgh"))
        self.assertEqual(self.copy(), 0, self.said)
        self.pruned("sh3.home", list("abcdefg"))
        for left in ("ab", "abcdef"):
            self.store("sh3.home", list(left))                  # one extra lost is a loss too
            self.assertEqual((self.copy(), self.held("sh3.home")), (1, list("abcdefgh")), self.said)
            self.assertEqual(len(os.listdir(self.there + "/sh3.home/data/ab")), 8)
        self.store("sh3.home", list("abcdefg"))
        self.assertEqual((self.copy(), self.held("sh3.home")), (0, list("abcdefg")), self.said)
        self.store("sh3.home", ["a"])
        self.assertEqual((self.copy(), self.held("sh3.home")), (1, list("abcdefg")), self.said)

    def test_a_new_backup_takes_nothing_from_the_word_that_was_said(self):
        """Machines back up between the prune and the night's copy: every one of them took the word away, and nothing was cleaned."""
        for name, who in (("sh3.home", "the control node"), ("m1.home", "a person")):
            with self.subTest(who):
                self.store(name, list("abcdefgh"))
                self.assertEqual(self.copy(), 0, self.said)
                if who == "a person":
                    self.store(name, list("abcdefg"))
                    self.assertEqual(self.copy("fewer", name), 0, self.said)
                else:
                    self.pruned(name, list("abcdefg"))
                self.store(name, list("abcdefgi"))        # i is new
                self.assertEqual((self.copy(), self.held(name)), (0, list("abcdefgi")), self.said)
                self.assertFalse(glob.glob(os.path.join(self.dir, "offsite-fewer*")) + glob.glob(os.path.join(self.dir, "offsite-pruned*")))

    def test_a_prune_does_not_cover_lost_packs(self):
        self.store("sh3.home", list("abcdefgh"))
        self.assertEqual(self.copy(), 0, self.said)
        self.pruned("sh3.home", list("ab"))
        shutil.rmtree(self.data + "/sh3.home/data")
        self.assertEqual(self.copy(), 1, self.said)
        self.assertEqual(len(os.listdir(self.there + "/sh3.home/data/ab")), 8)
        self.assertEqual(self.held("sh3.home"), list("abcdefgh"))

    def new_store(self):
        self.store("sh3.home", list("abc"))
        shutil.move(self.data + "/sh3.home", self.there)
        self.pending = self.dir + "/offsite-pending"
        self.first = self.dir + "/offsite-first"

    def test_publication_sync_is_retried_without_replacing_the_repository(self):
        self.new_store()
        self.command("sync", '[[ $1 != "%s" ]]' % self.data)
        self.assertEqual(self.copy("first"), 1, self.said)
        with open(self.data + "/sh3.home/local", "w") as f:
            f.write("newer")
        self.assertEqual(self.copy("first"), 1, self.said)
        self.assertTrue(os.path.isfile(self.pending))
        self.assertFalse(os.path.exists(self.first))
        self.command("sync", "exit 0")
        self.assertEqual(self.copy("first"), 0, self.said)
        self.assertTrue(os.path.isfile(self.data + "/sh3.home/local"))

    def test_pending_wins_until_the_completion_sync_works(self):
        self.new_store()
        self.command("sync", '[[ $1 != "%s" || ! -e "%s" ]]' % (self.dir, self.first))
        for _ in range(2):
            self.assertEqual(self.copy("first"), 1, self.said)
            self.assertTrue(os.path.exists(self.pending))
            self.assertNotIn("they are back", self.said)
            self.assertFalse(os.path.exists(self.fake + "/started"))
        self.command("sync", "exit 0")
        self.assertEqual(self.copy("first"), 0, self.said)
        self.assertIn("they are back", self.said)
        self.assertFalse(os.path.exists(self.pending))
        self.assertEqual(self.copy("first"), 0, self.said)
        with open(self.fake + "/started") as f:
            self.assertEqual(f.read().splitlines(), ["start --no-block kn-backup.service"])

    @unittest.skipUnless(shutil.which("systemd-analyze"), "needs systemd-analyze condition")
    def test_pending_lets_the_first_job_run_even_with_both_marks(self):
        def starts():
            # systemd needs every ordinary condition and one of the ones with |. No running manager in this test.
            required, triggers = [], []
            with open(self.unit) as f:
                for line in f:
                    key, _, arg = line.strip().partition("=")
                    if key == "ConditionPathExists":
                        group = triggers if arg.startswith("|") else required
                        path = arg.lstrip("|")
                        group.append(os.path.exists(path.lstrip("!")) != path.startswith("!"))
                    if key == "ExecCondition":
                        required.append(subprocess.run(shlex.split(arg)).returncode == 0)
            return all(required) and (not triggers or any(triggers))

        self.assertTrue(starts())
        for mark in ("offsite-first", "offsite-last"):
            open(os.path.join(self.dir, mark), "w").close()
            self.assertFalse(starts())
        with open(os.path.join(self.dir, "offsite-pending"), "w") as f:
            f.write("sh3.home\n")
        self.assertTrue(starts())

    def test_an_existing_pack_without_a_config_is_left_for_recovery(self):
        self.new_store()
        d = self.data + "/sh3.home"
        os.makedirs(d)
        with open(d + "/pack", "w") as f:
            f.write("keep")
        for empty in (False, True):
            if empty:
                open(d + "/config", "w").close()
            self.assertEqual(self.copy("first"), 1, self.said)
            self.assertTrue(os.path.exists(self.pending))
            self.assertFalse(os.path.exists(self.first))
            with open(d + "/pack") as f:
                self.assertEqual(f.read(), "keep")

    def test_a_night_before_the_first_retry_cannot_cancel_recovery(self):
        self.new_store()
        self.flag("down")
        self.assertEqual(self.copy("first"), 1, self.said)
        self.flag("down", False)
        self.assertEqual(self.copy(), 1, self.said)
        self.assertFalse(self.good())
        self.assertEqual(self.state()["result"], "failed")
        self.assertEqual(self.copy("first"), 0, self.said)
        self.assertEqual(sorted(os.listdir(self.data + "/sh3.home/snapshots")), list("abc"))

    def test_forget_checks_again_after_it_has_the_lock(self):
        self.new_store()
        self.command("flock", 'mkdir -p "%s/sh3.home" && echo back > "%s/sh3.home/config"' % (self.data, self.data))
        self.assertEqual(self.copy("forget", "sh3.home"), 1, self.said)
        self.assertEqual(self.held("sh3.home"), list("abc"))

    def test_a_client_name_that_begins_with_a_dash_comes_back(self):
        from kiwimodules import modules, schema
        from kiwimodules.util import KiwiError
        clients = next(x for x in modules.discover().get("backup-server").settings if x.key == "clients")
        name = "-old.home"
        self.assertEqual(schema.coerce(clients, [name], "backup-server"), [name])
        self.store(name, list("abc"))
        self.assertEqual(self.copy(), 0, self.said)
        shutil.rmtree(self.data + "/" + name)
        self.good()
        self.assertEqual(self.copy("first"), 0, self.said)
        self.assertEqual(sorted(os.listdir(self.data + "/" + name + "/snapshots")), list("abc"))
        self.assertEqual(self.copy("fewer", name), 0, self.said)
        shutil.rmtree(self.data + "/" + name)
        self.assertEqual(self.copy("forget", name), 0, self.said)
        for bad in (".", ".."):
            with self.assertRaises(KiwiError):
                schema.coerce(clients, [bad], "backup-server")

    def test_another_clients_name_is_never_used_for_scratch_space(self):
        self.new_store()
        self.store(".sh3.home.incoming", ["keep"])
        self.assertEqual(self.copy("bring-back", "sh3.home"), 0, self.said)
        self.assertTrue(os.path.isfile(self.data + "/.sh3.home.incoming/snapshots/keep"))

    def test_only_the_offsite_copy_needs_the_name_of_its_archive(self):
        import contextlib
        import io
        from kiwimodules import cli
        node = {k: v for k, v in SH3["node"].items() if k in ("vpn_ip", "vpn-client", "reverse-proxy", "pub_iface")}
        node["modules"] = ["vpn-client", "reverse-proxy", "backup-server"]
        node["backup-server"] = {"clients": [".gone"]}
        self.render("local", dict(SH3, node=node))
        node["backup-server"].update(offsite_url="https://dav.example.org/kiwi", offsite_user="me", offsite_password="p")
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(["render", self.write("archive", dict(SH3, node=node)), "-o", self.tmp + "/archive.bundle"]), 1)
        self.assertIn(".gone", err.getvalue())
        self.assertEqual(self.copy("forget", ".gone"), 2, self.said)

    def test_a_prunes_word_holds_for_the_repository_it_pruned(self):
        """kiwi-server prune says "fewer" for a machine's repository when it forgets an app that moved away. Said for the name, it
        also let a new history of that name take the copy's place, and the copy's own went into .gone for good after 30 days."""
        self.store("sh3.home", list("abcdefgh"))
        self.assertEqual(self.copy(), 0, self.said)
        # forget removes snapshots. Packs can belong to the remaining snapshots too: losing most of those is a separate alarm.
        self.pruned("sh3.home", None, *["snapshots/" + s for s in "cdefgh"])
        self.assertEqual((self.copy(), self.held("sh3.home")), (0, list("ab")), self.said)
        self.another("sh3.home", ["new1"])                      # another repository of that name
        self.pruned("sh3.home")
        self.assertEqual((self.copy(), self.held("sh3.home")), (1, list("ab")), self.said)
        self.assertIn("NOT in the copy: the backups of sh3.home.", self.said)
        self.assertEqual(self.config("sh3.home"), "config of sh3.home")

    def test_changed_config_invalidates_the_prunes_word_even_when_the_copy_matches(self):
        self.store("sh3.home", list("abcdefgh"))
        self.assertEqual(self.copy(), 0, self.said)
        # all packs stay: the check of their size must not catch this for the config check
        self.pruned("sh3.home", None, *["snapshots/" + s for s in "bcdefgh"])
        for d in (self.data, self.there):
            with open(d + "/sh3.home/config", "w") as f:
                f.write("different")
        self.assertEqual((self.copy(), self.held("sh3.home")), (1, list("abcdefgh")), self.said)

    def test_what_comes_back_without_its_config_takes_no_name(self):
        """A repository without its config is none: published, a client would start one of its own over its packs."""
        os.makedirs(os.path.join(self.there, "sh3.home", "snapshots"))
        with open(os.path.join(self.there, "sh3.home", "snapshots", "a"), "w") as f:
            f.write("a")
        self.assertEqual(self.copy("first"), 1, self.said)
        self.assertFalse(os.path.exists(os.path.join(self.data, "sh3.home")), self.said)
        self.assertTrue(os.path.exists(os.path.join(self.dir, "offsite-pending")))     # (tried again in ten minutes)

    def test_the_list_of_what_comes_back_is_on_the_disk_before_the_first_one(self):
        """A power cut after the first repository took its name, the list not yet on the disk: the next try found a repository
        here and asked nothing; the others never came back."""
        self.store("sh3.home", list("abc"))
        self.store("m1.home", list("xy"))
        self.assertEqual(self.copy(), 0, self.said)
        shutil.rmtree(self.data)
        os.makedirs(self.data)
        os.remove(os.path.join(self.dir, "offsite-last"))
        bin_ = os.path.join(self.tmp, "bin")
        os.makedirs(bin_)
        with open(bin_ + "/sync", "w") as f:
            f.write('#!/bin/sh\necho "sync $*" >> "$FAKE/log"\n')
        os.chmod(bin_ + "/sync", 0o755)
        os.remove(self.fake + "/log")
        with unittest.mock.patch.dict(os.environ, {"PATH": bin_ + ":" + os.environ["PATH"]}):
            self.assertEqual(self.copy("first"), 0, self.said)
        with open(self.fake + "/log") as f:
            log = [ln.split()[:3] for ln in f if ln.startswith(("sync ", "copy kiwi:"))]
        pending, d = ["sync", self.dir + "/offsite-pending.new"], ["sync", self.dir]
        self.assertEqual(log[:2], [pending, d], log)
        for n in ("m1.home", "sh3.home"):
            i = log.index(["copy", "kiwi:" + n, "/back"])
            listed = [x if not x[1].startswith(self.dir + "/offsite-listed.") else "the list" for x in log[i + 1:i + 5]]
            self.assertEqual(listed, [["sync", "-f", self.data + "/." + n + ".incoming+"], "the list", d, ["sync", self.data]], log)
        self.assertEqual(log[-1], d, log)                       # offsite-first, before the list goes
        self.assertEqual(sorted(os.listdir(self.data)), ["m1.home", "sh3.home"])

    def test_a_copy_that_cannot_be_listed_is_not_said_to_hold_nothing(self):
        with open(os.path.join(self.fake, "down"), "w"):
            pass
        self.assertEqual(self.copy("bring-back"), 1, self.said)
        self.assertIn("could not be read", self.said)
        self.assertNotIn("holds nothing", self.said)

    def test_a_name_of_dots_is_no_repository(self):
        for d in (self.data, self.tmp):
            with open(os.path.join(d, "config"), "w") as f:
                f.write("a config")
        for n in ("..", "."):
            self.assertEqual(self.copy("bring-back", n), 1, self.said)
            self.assertIn("not a name of a repository", self.said)
            self.assertEqual(self.copy("forget", n), 2, self.said)
            self.assertEqual(self.copy("fewer", n), 2, self.said)

    def test_a_first_copy_larger_than_a_window_is_staged(self):
        """Three files a night: each night ends by the clock, is no failure and says what is there; the snapshots come last, and at
        the end the copy is whole (backlog 472)."""
        self.window()
        self.store("sh3.home", list("abcdefgh"))
        self.fake_file("clock", "3")
        nights = 0
        while not self.good():
            nights += 1
            self.assertEqual(self.copy(), 0, self.said)
            self.assertLess(nights, 10, self.said)
            st = self.state()
            if st["result"] == "clock":
                self.assertIn("the window ended at", self.said)
                self.assertLess(int(st["copied"]), int(st["total"]))
                packs = os.listdir(os.path.join(self.there, "sh3.home", "data", "ab"))
                self.assertTrue(not self.held("sh3.home") or len(packs) == 8, "a snapshot went there before its packs")
        self.assertEqual(nights, 5, self.said)              # (8 packs, then 8 snapshots and the config: 3 a night and step)
        self.assertEqual((self.state()["result"], self.held("sh3.home")), ("done", list("abcdefgh")))
        self.assertEqual(self.state()["copied"], self.state()["total"])

    def test_a_run_by_hand_outside_the_window_stops_as_early(self):
        with open(self.script) as f:
            script = f.read()
        later = (datetime.datetime.now() + datetime.timedelta(hours=3))
        script = re.sub(r"^start=.*$", "start=%s; until=%s; size=''" % (later.strftime("%H:%M"), (later + datetime.timedelta(minutes=30)).strftime("%H:%M")),
                        script, flags=re.M)
        with open(self.script, "w") as f:
            f.write(script)
        self.store("sh3.home", list("ab"))
        self.assertEqual(self.copy(), 0, self.said)
        with open(self.fake + "/log") as f:
            limit = [ln.split("--max-duration ")[1].split()[0] for ln in f if "--max-duration" in ln]
        self.assertTrue(limit and all(1700 < int(x[:-1]) <= 1800 for x in limit), limit)       # half an hour, not three and a half

    def test_a_full_place_stops_cleanly_and_says_so(self):
        """offsite_size: the copy stops before the place is full, with nothing half there, and says so; more room and it goes on."""
        self.store("sh3.home", list("abcdefgh"))
        self.window("1G")
        self.fake_file("about", '{"total":2000000000,"used":1999000000,"free":1000000}')     # (the place's own word: 1 MB free)
        self.assertEqual((self.copy(), self.good()), (8, False), self.said)        # (8: rclone's own number for it)
        self.assertIn("the other place is full", self.said)
        st = self.state()
        self.assertEqual((st["result"], st["size"], self.held("sh3.home")), ("full", str(10 ** 9), []))      # (G: as the providers sell it)
        os.remove(self.fake + "/about")
        self.assertEqual((self.copy(), self.good()), (0, True), self.said)
        self.assertEqual(self.state()["result"], "done")

    def test_a_place_fuller_than_it_said_is_full_too(self):
        """A WebDAV server that answers 507 on the way: a full place, not just a failure."""
        self.store("sh3.home", list("abcdefgh"))
        self.fake_file("quota", "40")
        self.assertEqual((self.copy(), self.good()), (8, False), self.said)
        self.assertEqual((self.state()["result"], self.held("sh3.home")), ("full", []))

    def test_the_room_left_is_the_limit(self):
        self.store("sh3.home", list("ab"))
        self.window("100G")
        self.assertEqual(self.copy(), 0, self.said)
        with open(self.fake + "/log") as f:
            room = {ln.split("--max-transfer ")[1].split()[0] for ln in f if "--max-transfer" in ln}
        self.assertTrue(all(r.endswith("B") for r in room), room)      # (a bare number is KiB to rclone)
        room = {int(r[:-1]) for r in room}
        most = 100 * 10 ** 9 - 100 * 10 ** 9 // 50              # (a 50th kept free: more than half a GB here; G as sold: 10^9)
        self.assertTrue(room and all(most - 1000 < x <= most for x in room), room)

    def test_the_newest_network_backups_go_there_first_and_three_stay(self):
        names = ["2026122%dT030000Z.age" % d for d in range(1, 6)]
        for n in names[:4] + ["fleet-x.tar", "notes.txt", "20261229T030000Z.age"]:
            with open(os.path.join(self.nets, n), "w") as f:
                f.write(AGE + n if n != "20261229T030000Z.age" else "a plain tar")     # (the last: not an age file, it stays here)
        self.store("sh3.home", list("ab"))
        self.assertEqual(self.copy(), 0, self.said)
        net = os.path.join(self.there, "network")
        self.assertEqual(sorted(os.listdir(net)), names[1:4])
        self.assertEqual((self.state()["networks"], self.state()["network"]), ("3", "ok"))
        with open(self.fake + "/log") as f:
            copies = [ln.split()[1] for ln in f if ln.startswith(("copy ", "sync ", "copyto "))]
        self.assertTrue(copies[0].startswith("/kiwi/network/"), copies)      # before the store's copy
        self.assertEqual(self.copy("list"), 0)
        self.assertEqual(self.said.split(), ["sh3.home/"])      # (the crypt layer does not see them)
        for n in os.listdir(self.nets):
            os.remove(os.path.join(self.nets, n))
        self.assertEqual(self.copy(), 0, self.said)             # none here: none deleted there
        self.assertEqual(sorted(os.listdir(net)), names[1:4])
        with open(os.path.join(self.nets, names[4]), "w") as f:
            f.write(AGE)
        self.assertEqual(self.copy(), 0, self.said)
        self.assertEqual(sorted(os.listdir(net)), names[2:])
        self.assertIn("sh3.home", os.listdir(self.there))       # (the store's sync deleted nothing of them, nor they of it)

    def test_newer_network_backups_stay_when_the_store_went_back(self):
        names = ["2026122%dT030000Z.age" % d for d in range(6)]
        net = os.path.join(self.there, "network")
        os.makedirs(net)
        for d, files in ((self.nets, names[1:4]), (net, [names[0]] + names[3:])):
            for n in files:
                with open(os.path.join(d, n), "w") as f:
                    f.write(AGE + n)
        self.store("sh3.home", ["a"])
        self.assertEqual(self.copy(), 0, self.said)
        self.assertEqual(sorted(os.listdir(net)), names[1:])
        for n in names[4:]:
            self.assertIn(n, self.said)

    def index(self, name, *ids):
        d = os.path.join(self.data, name, "index")
        os.makedirs(d, exist_ok=True)
        for i in ids:
            with open(os.path.join(d, i), "w") as f:
                f.write(i)

    def test_a_backup_that_ends_during_the_copy_waits_for_the_next_night(self):
        """The store as it was when the run began goes there: packs, then indexes, then snapshots. A backup that ends meanwhile
        (its packs, index and snapshot) would have its snapshot there beside packs still on the way when the window ends
        (a review of #467): its index and snapshot wait for the next night."""
        self.store("sh3.home", ["s1"])
        self.index("sh3.home", "i1")
        self.assertEqual(self.copy(), 0, self.said)
        r = os.path.join(self.data, "sh3.home")
        self.fake_file("hook", "echo pack-s2 > %s/data/ab/pack-s2; echo i2 > %s/index/i2; echo s2 > %s/snapshots/s2" % (r, r, r))
        self.assertEqual(self.copy(), 0, self.said)
        self.assertEqual(self.held("sh3.home"), ["s1"])
        self.assertEqual(sorted(os.listdir(os.path.join(self.there, "sh3.home", "index"))), ["i1"])
        self.assertEqual(self.copy(), 0, self.said)
        self.assertEqual(self.held("sh3.home"), ["s1", "s2"])
        self.assertEqual(sorted(os.listdir(os.path.join(self.there, "sh3.home", "index"))), ["i1", "i2"])

    def test_a_prune_during_the_copy_sends_no_snapshot_and_deletes_nothing(self):
        """A prune here while the copy runs deletes indexes and packs the run counted on: that repository's last whole state
        stays at the place tonight, and the next night takes the new one."""
        self.store("sh3.home", ["s1", "s2"])
        self.index("sh3.home", "i1")
        self.assertEqual(self.copy(), 0, self.said)
        r = os.path.join(self.data, "sh3.home")
        self.fake_file("hook", "bash %s pruning sh3.home; rm %s/snapshots/s1 %s/index/i1 %s/data/ab/pack-s1; echo i3 > %s/index/i3; bash %s forgot sh3.home; bash %s pruned sh3.home" %
                       (self.script, r, r, r, r, self.script, self.script))
        self.assertEqual(self.copy(), 1, self.said)
        self.assertIn("sh3.home changed here during the copy (a prune): its new backups go there next night", self.said)
        self.assertEqual(self.held("sh3.home"), ["s1", "s2"])
        self.assertEqual(sorted(os.listdir(os.path.join(self.there, "sh3.home", "index"))), ["i1"])
        self.assertTrue(os.path.exists(os.path.join(self.there, "sh3.home", "data", "ab", "pack-s1")))
        self.assertNotEqual(self.state()["result"], "done")
        self.assertEqual(self.copy(), 0, self.said)
        self.assertEqual(self.held("sh3.home"), ["s2"])
        self.assertEqual(sorted(os.listdir(os.path.join(self.there, "sh3.home", "index"))), ["i3"])

    def test_a_failure_before_the_copy_is_the_newest_word(self):
        """The state is written from the first moment: an account that could not be prepared is no "done" of last night (a review
        of #467); a command that is no copy writes none."""
        self.store("sh3.home", ["s1"])
        self.assertEqual(self.copy(), 0, self.said)
        self.assertEqual(self.state()["result"], "done")
        copied = self.state()["copied"]
        self.fake_file("no-obscure", "")
        self.assertEqual(self.copy(), 1, self.said)
        self.assertIn("could not be prepared", self.said)
        self.assertEqual((self.state()["result"], self.state()["copied"]), ("failed", copied))      # (the numbers of the last one)
        os.remove(os.path.join(self.fake, "no-obscure"))
        at = self.state()["at"]
        self.assertEqual(self.copy("list"), 0)
        self.assertEqual(self.state()["at"], at)

    def test_a_pinned_host_key_is_the_only_one(self):
        """An SFTP server's host key set in the settings: nothing is scanned, also when the file is not there (a review of #467),
        and the network backups go to the account's home for an address without a folder."""
        with open(self.script) as f:
            script = f.read()
        with open(self.script, "w") as f:
            f.write(re.sub(r"^pinned=.*$", "pinned=yes", script, count=1, flags=re.M))
        with open(os.path.join(self.dir, "offsite.env"), "w") as f:
            f.write("OFFSITE_URL=sftp://box.example:23\nOFFSITE_USER=u1\nOFFSITE_PASS=p\nOFFSITE_KEY=k\n")
        self.fake_file("ssh-keyscan", "")
        env_path = os.environ["PATH"]
        os.environ["PATH"] = self.fake + ":" + env_path
        try:
            self.assertEqual(self.copy(), 1, self.said)
            self.assertIn("the SFTP server's host key set in the settings is not here", self.said)
            self.assertFalse(os.path.exists(os.path.join(self.dir, "offsite-known_hosts")))
            with open(os.path.join(self.dir, "offsite-known_hosts"), "w") as f:
                f.write("[other.example]:23 ssh-ed25519 AAAA\n")
            with open(os.path.join(self.nets, "20261221T030000Z.age"), "w") as f:
                f.write(AGE)
            self.store("sh3.home", ["s1"])
            self.copy()
            with open(os.path.join(self.dir, "offsite-known_hosts")) as f:
                self.assertEqual(f.read(), "[other.example]:23 ssh-ed25519 AAAA\n")          # (nothing added: rclone refuses then)
            with open(self.fake + "/log") as f:
                self.assertIn("mkdir dav:network", f.read())                                 # (the account's home, not /network)
        finally:
            os.environ["PATH"] = env_path

    def test_a_network_backup_cut_off_at_the_place_is_put_aside_and_sent_again(self):
        """A WebDAV upload cut off half way leaves a short file under its name: it counts as nothing, it is put aside there (never
        written over: the upload writes into the name), sent again, and older ones go only once all that stay are equal there."""
        names = ["2026122%dT030000Z.age" % d for d in range(1, 6)]
        net = os.path.join(self.there, "network")
        os.makedirs(net)
        for n in names[:4]:
            with open(os.path.join(net, n), "w") as f:
                f.write(AGE + n)
        for n in names[2:]:
            with open(os.path.join(self.nets, n), "w") as f:
                f.write(AGE + n)
        with open(os.path.join(net, names[4]), "w") as f:
            f.write(AGE[:9])                                    # (cut off)
        self.store("sh3.home", list("ab"))
        self.fake_file("no-copyto", "")                         # the place takes nothing now
        self.assertEqual(self.copy(), 1, self.said)             # (the store's copy whole, the place alone not: no "done")
        self.assertEqual((self.state()["result"], self.state()["network"], self.state()["networks"]), ("failed", "missing", "2"))
        self.assertIn("the newest network backup (%s) is not whole at the other place: nothing of them deleted there" % names[4], self.said)
        aside = [n for n in os.listdir(net) if n.startswith(names[4] + ".")]
        self.assertEqual(len(aside), 1, os.listdir(net))
        with open(os.path.join(net, aside[0])) as f:
            self.assertEqual(f.read(), AGE[:9])                 # (kept, not written over)
        self.assertEqual(sorted(n for n in os.listdir(net) if n.endswith(".age")), names[:4])     # (nothing deleted)
        os.remove(os.path.join(self.fake, "no-copyto"))
        self.assertEqual(self.copy(), 0, self.said)
        self.assertEqual(sorted(n for n in os.listdir(net) if n.endswith(".age")), names[2:])
        with open(os.path.join(net, names[4])) as f:
            self.assertEqual(f.read(), AGE + names[4])
        self.assertEqual((self.state()["networks"], self.state()["network"], self.state()["result"]), ("3", "ok", "done"))

    def test_a_comparison_that_does_not_answer_changes_nothing_there(self):
        names = ["2026122%dT030000Z.age" % d for d in range(1, 4)]
        net = os.path.join(self.there, "network")
        os.makedirs(net)
        for n in names:
            for d in (net, self.nets):
                with open(os.path.join(d, n), "w") as f:
                    f.write(AGE + n)
        with open(os.path.join(self.nets, "20261224T030000Z.age"), "w") as f:
            f.write(AGE + "new")
        self.store("sh3.home", list("ab"))
        self.fake_file("no-check", "")
        self.assertEqual(self.copy(), 1, self.said)
        self.assertIn("could not be compared: nothing of them changed there", self.said)
        self.assertEqual((self.state()["result"], self.state()["network"]), ("failed", "missing"))     # (not done: unproven)
        self.assertEqual(sorted(os.listdir(net)), names)

    def test_older_ones_go_only_when_all_that_stay_are_whole_there(self):
        names = ["2026122%dT030000Z.age" % d for d in range(1, 7)]
        net = os.path.join(self.there, "network")
        os.makedirs(net)
        for n in names[:3]:
            with open(os.path.join(net, n), "w") as f:
                f.write(AGE + n)
        for n in names[3:]:
            with open(os.path.join(self.nets, n), "w") as f:
                f.write(AGE + n)
        self.store("sh3.home", list("ab"))
        self.fake_file("hook-copyto", names[4])                 # (the place takes that one cut off)
        self.copy()
        self.assertEqual(self.state()["network"], "ok")
        self.assertTrue(set(names[:3]) <= set(os.listdir(net)), os.listdir(net))   # (older ones kept: one that stays is not whole)
        os.remove(os.path.join(self.fake, "hook-copyto"))
        self.assertEqual(self.copy(), 0, self.said)
        self.assertEqual(sorted(n for n in os.listdir(net) if n.endswith(".age")), names[3:])

    def test_the_last_complete_copy_is_kept_across_runs_that_did_not_end_it(self):
        self.store("sh3.home", list("abcd"))
        self.window()
        self.fake_file("clock", "2")
        self.assertEqual(self.copy(), 0, self.said)
        first = self.state()
        self.assertEqual((first["result"], first["complete"]), ("clock", ""))
        self.assertEqual(first["begun"], first["at"])
        for _night in range(6):
            if self.state()["result"] == "done":
                break
            self.assertEqual(self.copy(), 0, self.said)
        done = self.state()
        self.assertEqual((done["result"], done["begun"]), ("done", first["begun"]))
        self.assertTrue(done["complete"])
        self.store("sh3.home", list("abcdefgh"))
        self.fake_file("clock", "1")
        self.assertEqual(self.copy(), 0, self.said)
        later = self.state()
        self.assertEqual((later["result"], later["complete"], later["begun"]), ("clock", done["complete"], first["begun"]))


if __name__ == "__main__":
    unittest.main()
