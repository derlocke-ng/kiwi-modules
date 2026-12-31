"""The backup script, whole, against a restic made up here (the outside review of 20 Dec 2026, B1-B3, backlog 245): what counts as a
good run, what a rebuilt machine does, and what a restore that breaks off leaves behind."""
import glob
import fcntl
import io
import json
import os
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "lib"))

import test_render  # noqa: E402
from kiwimodules import machine  # noqa: E402
from test_render import SH3  # noqa: E402

# The script calls Podman, Docker and systemctl. Each server is a folder and each snapshot is a JSON file. What a test
# wants to go wrong lies in $FAKE/fail: "down SERVER", "backup TAG", "partial TAG TEXT", "restore TAG", "pause CONTAINER",
# "stop SERVICE", "kill TAG" (the script is killed in the middle of that restore), "hiccup" (one listing gets no answer),
# "set CONTAINER" (no secret can be set in it), "kill-set CONTAINER" (the script is killed right after one was), "looks N" (the
# server says N times what a snapshot holds, then no more), "ls" (it does not list what a snapshot holds), "mask" (no unit can be
# masked), "sync -f" (a file system cannot be written to the disk; `sync`, below), "hang CONTAINER" (an inspect of it gets no answer)
FAKE = r'''#!/usr/bin/env -S python3 -IS
import json, os, shutil, sys, time
F = os.environ["FAKE"]
def log(*a):
    open(F + "/log", "a").write(" ".join(a) + "\n")
def fails(*what):
    try:
        for line in open(F + "/fail"):
            if line.split()[:len(what)] == list(what):
                return line.strip()
    except OSError:
        pass
    return ""
def state(name, new=None):
    p = F + "/containers.json"; d = json.load(open(p)) if os.path.exists(p) else {}
    if new:
        d[name] = new; json.dump(d, open(p, "w"))
    return d.get(name, "running")
me, a = os.path.basename(sys.argv[0]), sys.argv[1:]
if me == "systemctl":
    verb, units = a[0], [x for x in a[1:] if not x.startswith("-")]
    if verb == "list-unit-files":
        if fails("no-state"): sys.exit("Failed to connect to bus")
        for f in sorted(os.listdir(F)):
            if f.startswith("masked-"): print(f[7:] + ".service masked-runtime disabled")
        sys.exit(0)
    if verb == "show": print(fails("where", units[-1]).partition(" ")[2].partition(" ")[2]); sys.exit(0)
    if verb == "is-active":
        s = state(units[0][:-8]); print("active" if s != "stopped" else "inactive"); sys.exit(s == "stopped")
    log("systemctl", *a)
    if verb == "mask" and fails("mask"): sys.exit("Failed to mask unit: Access denied")
    if fails(verb, units[0]): sys.exit(1)
    for u in units:
        n = u[:-8] if u.endswith(".service") else u
        masked = os.path.exists(F + "/masked-" + n)
        if verb == "is-enabled" and n.endswith(".mount"): print("enabled"); sys.exit(0)
        if verb == "is-enabled": print("masked" if masked else "masked-runtime" if fails("runtime", n) else "generated"); sys.exit(masked)
        if verb == "unmask" and fails("kill-unmask"): os.kill(os.getppid(), 9); sys.exit(1)
        if verb == "stop" and not fails("stop", n): state(n, "stopped")
        if verb == "start" and u.endswith(".target"):
            for x in os.environ["STACK"].split():
                if not os.path.exists(F + "/masked-" + x) and state(x) == "stopped": state(x, "running"); log("started", x)
        elif verb in ("start", "restart"):
            if masked: sys.exit("Unit %s is masked." % u)
            state(n, "running"); log("started", n)
        if verb == "mask": open(F + "/masked-" + n, "w").close()
        if verb == "unmask" and masked: os.remove(F + "/masked-" + n)
    sys.exit(0)
if a[0] in ("pause", "unpause"):
    log(*a)
    if a[0] == "pause" and fails("hangup", a[1]): os.kill(os.getppid(), 1)
    if a[0] == "pause" and (fails("pause", a[1]) or state(a[1]) != "running"): sys.exit(1)
    state(a[1], "paused" if a[0] == "pause" else "running"); sys.exit(0)
if a[0] == "inspect":
    if fails("hang", a[-1]): time.sleep(90)
    name = a[-1]
    log("inspect", name)
    replies = fails("inspect", name).split()[2:]
    if replies:
        # Repeat the last reply if the script asks again.
        n = open(F + "/log").read().splitlines().count("inspect " + name)
        reply = replies[min(n, len(replies)) - 1]
        if reply == "error": sys.exit("Cannot connect to the runtime")
        if reply == "empty": sys.exit(0)
        if reply == "socket": sys.exit("Cannot connect: dial unix /run/%s.sock: no such file or directory" % me)
        if reply in ("missing", "missing-container", "missing-id", "missing-small", "timeout"):
            errors = {
                "missing": ("Error: No such object: %s", 'Error: no such object: "%s"'),
                "missing-container": ("Error: No such container: %s", 'Error: inspecting object: no such object: "%s"'),
                "missing-small": ("error: no such object: %s", "Error: no such container %s"),
                "missing-id": ("Error response from daemon: No such container: %s", 'Error: no container with name or ID "%s" found: no such container'),
            }
            docker, podman = errors.get(reply, errors["missing"])
            print((docker if me == "docker" else podman) % name, file=sys.stderr)
            if reply == "timeout": sys.exit(124)
            sys.exit(1 if me == "docker" else 125)
        if reply == "failed-exited": print("exited"); sys.exit(1)
        if reply == "warning": print("A warning", file=sys.stderr); print("exited"); sys.exit(0)
        print(reply); sys.exit(0)
    s = state(a[-1]); print({"running": "running", "paused": "paused"}.get(s, "exited") if "Status" in " ".join(a) else str(s == "running").lower()); sys.exit(0)
if a[0] == "volume":
    if not os.path.isdir(F + "/volumes/" + a[-1]): sys.exit(1)
    print(F + "/volumes/" + a[-1]); sys.exit(0)
if a[0] == "exec" and "NEW" in a:
    # a secret set where it lives: Paperless's passwords lie in its database's volume. The database takes any; the app
    # answers once the database has the one it logs in with (its settings: $FAKE/db), and changes its admin's only from OLD
    c, p, new, old = a[5], F + "/volumes/paperless_db/passwords", os.environ["NEW"], os.environ["OLD"]
    assert not {new, old} & set(a) and new != old, "a value on the command line, or the same one twice"
    log("set", c)
    if state(c) != "running" or fails("set", c): sys.exit(1)
    has = json.load(open(p))
    if c.endswith("-db"): has["db"] = new
    elif has["db"] != open(F + "/db").read(): sys.exit(1)
    elif has["admin"] == old: has["admin"] = new
    elif has["admin"] != new: sys.exit(77)
    json.dump(has, open(p, "w"))
    if fails("kill-set", c):
        import fcntl, signal
        with open(F + "/fail") as gate:
            os.kill(int(open(os.environ["KIWI_RESTORING"] + ".pid").read()), signal.SIGKILL)
            fcntl.flock(gate, fcntl.LOCK_SH)        # even on a quiet machine the command outlives the script
    sys.exit(0)
if a[0] == "exec":
    if "status" in a: print('{"installed":true,"maintenance":false,"needsDbUpgrade":false}')
    elif "files:scan" in a: log("scan"); sys.exit(bool(fails("scan")))
    else: print("dump")
    sys.exit(0)
assert a[0] == "run", a
vols, i = [], 1
while i < len(a) and "restic/restic" not in a[i]:
    if a[i] == "-v": vols.append(a[i + 1]); i += 1
    i += 1
r = a[i + 1:]
at = r.index("-r"); repo = r[at + 1]; r = r[:at] + r[at + 2:]
for o in ("--cacert", "--cache-dir"):
    k = r.index(o); r = r[:k] + r[k + 2:]
r = [x for x in r if x != "--no-lock"]
server, host = repo[len("rest:https://"):].strip("/").split("/")
d = "%s/servers/%s/%s" % (F, server, host)
if r[0] in ("cat", "init"): log(r[0], server)
if fails("down", server): sys.exit("restic: no answer")
def opt(name, many=False):
    got = [r[k + 1] for k, x in enumerate(r) if x == name]
    return got if many else (got or [""])[-1]
def real(path):       # where the machine keeps what is mounted there
    for v in vols:
        src, dst = v.split(":")[:2]
        if path == dst or path.startswith(dst + "/"):
            return (src if src[0] == "/" else F + "/volumes/" + src) + path[len(dst):]
cmd = r[0] if r[0] != "--json" else r[1]
if fails("real-restic") and cmd in ("snapshots", "ls"): os.execvp("restic", ["restic", *r])
if cmd == "cat": sys.exit(1 if fails("probe", server) else 0 if os.path.isdir(d) else 10)
if cmd == "init": os.makedirs(d, exist_ok=True); sys.exit(0)
if cmd == "unlock": sys.exit(0)
snaps = sorted((json.load(open(d + "/" + f)) for f in (os.listdir(d) if os.path.isdir(d) else [])), key=lambda s: (s["time"], s["n"]))
if cmd == "backup":
    tags = [t for x in opt("--tag", True) for t in x.split(",")]
    if fails("backup", tags[0] + "," + tags[1]): sys.exit("restic: the server closed the connection")
    paths, skip = [], False
    for x in r[1:]:
        if skip or x.startswith("--"): skip = not skip and x in ("--host", "--tag", "--time", "--exclude"); continue
        paths.append(x)
    files, stats = {}, {}
    for p in paths:
        for top, _d, names in os.walk(real(p)):
            for n in names:
                files[p + (top + "/" + n)[len(real(p)):]] = open(top + "/" + n, encoding="latin-1", newline="").read()
                stats[p + (top + "/" + n)[len(real(p)):]] = [os.stat(top + "/" + n).st_size, int(os.stat(top + "/" + n).st_mtime)]
    t = opt("--time")
    stamp = t.replace(" ", "T") + "Z" if t else time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + ".%09dZ" % (time.time_ns() % 10**9)
    n = len(snaps) + 1; sid = "%s%06x" % (tags[1][:2].replace("fr", "fa").replace("bu", "bb"), n)
    json.dump({"time": stamp, "tags": tags, "hostname": opt("--host"), "paths": paths, "id": sid * 8, "short_id": sid, "files": files, "stats": stats, "n": n}, open("%s/%s" % (d, sid), "w"))
    log("stored", tags[0] + "," + tags[1], sid)
    print("snapshot %s saved" % sid)
    why = fails("partial", tags[0] + "," + tags[1])
    if why: sys.stderr.write("error: %s\nWarning: at least one source file could not be read\n" % " ".join(why.split()[2:])); sys.exit(3)
    sys.exit(0)
if cmd == "rewrite":
    assert "--forget" not in r and opt("--new-host")
    for i, sid in enumerate(r[r.index("--new-host") + 2:], 1):
        s = next(s for s in snaps if s["short_id"] == sid)
        n = len(snaps) + i; new = "cc%06x" % n
        json.dump(dict(s, hostname=opt("--new-host"), tags=s["tags"] + ["rewrite"], original=s["id"], n=n, id=new * 8, short_id=new),
                  open("%s/%s" % (d, new), "w"))
    sys.exit(0)
if cmd == "ls":
    if fails("ls"): sys.exit("restic: no answer")
    if "--long" in r:
        sid, path = r[-2:]
        s = next(s for s in snaps if s["short_id"] == sid)
        log("tree", server, path)
        print("snapshot %s of [%s] at 2020-01-01 00:00:00 +0000 UTC by root@x filtered by [%s]:" % (sid, " ".join(s["paths"]), path))
        if path in s["paths"]: print("drwx------     0     0      0 2020-01-01 00:00:00 " + path)
        for f in s["files"]:
            size, when = s["stats"].get(f) or (0, 0)
            if f.startswith(path + "/"): print("%s     0     0 %6d %s %s" % (
                "Lrwxrwxrwx" if f.endswith("/link") else "drwx------" if f.endswith("/empty") else "-rw-------",
                size, time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(when)), f))
        if fails("late-hold"):
            base = os.path.dirname(os.path.dirname(path[len("/source"):]))
            os.makedirs(base + "/holds/" + s["tags"][0], exist_ok=True)
        if fails("late-dump"):
            open(path[len("/source"):] + "/new.sql", "w").close()
        if fails("late-old-dump"):
            new = path[len("/source"):] + "/new.sql"
            open(new, "w").write("new copy"); os.utime(new, (when, when))
        if fails("late-left"):
            import glob
            new = glob.glob(os.path.dirname(path[len("/source"):]) + "/.deleting.gone.*")[0] + "/new.sql"
            open(new, "w").write("new copy"); os.utime(new, (when, when))
        if fails("late-apply"): os.utime(os.path.dirname(os.path.dirname(os.path.dirname(path[len("/source"):]))) + "/backup.sh", (1, 1))
        sys.exit(1 if fails("failed-tree") else 0)
    s = next(s for s in snaps if s["short_id"] == r[1]); print(r[2])
    print("\n".join(f for f in s["files"] if f.startswith(r[2] + "/"))); sys.exit(0)
if cmd == "snapshots":
    if not os.path.isdir(d): sys.stderr.write("Fatal: repository does not exist\n"); sys.exit(10)
    if fails("hiccup") and not os.path.exists(F + "/hiccup"): open(F + "/hiccup", "w").close(); sys.exit("Fatal: unexpected EOF")
    tags, host = [set(x.split(",")) for x in opt("--tag", True)], opt("--host", True)
    if tags and fails("lookup"):
        open(F + "/lookup", "a").write("x")
        if os.path.getsize(F + "/lookup") == int(fails("lookup").split()[1]): sys.exit("restic: no answer")
    ids = [x for x in r if any(s["short_id"] == x for s in snaps)]
    if ids and fails("looks"):
        open(F + "/looks", "a").write("x")
        if os.path.getsize(F + "/looks") > int(fails("looks").split()[1]): sys.exit("restic: no answer")
    got = [s for s in snaps if (not tags or any(t <= set(s["tags"]) for t in tags)) and (not host or s["hostname"] in host) and (not ids or s["short_id"] in ids)]
    print(json.dumps([{k: v for k, v in s.items() if k not in ("files", "stats", "n")} for s in got], separators=(",", ":"))); sys.exit(0)
if cmd == "restore":
    s = next(s for s in snaps if s["short_id"] == r[1])
    kill = fails("kill", ",".join(s["tags"][:2]))
    bad = fails("restore", ",".join(s["tags"][:2])) or kill
    for v in vols:
        src, dst = v.split(":")[:2]
        if not dst.startswith("/restore"): continue
        home, inner = src if src[0] == "/" else F + "/volumes/" + src, dst[len("/restore"):]
        shutil.rmtree(home, ignore_errors=True); os.makedirs(home)
        for p, text in s["files"].items():
            if p.startswith(inner + "/") and not bad:
                os.makedirs(os.path.dirname(home + p[len(inner):]), exist_ok=True); open(home + p[len(inner):], "w", encoding="latin-1", newline="").write(text)
    if kill: import signal; os.kill(os.getppid(), signal.SIGKILL); sys.exit(1)
    log("restored", s["tags"][0] + "," + s["tags"][1], s["short_id"])
    sys.exit("restic: the server closed the connection" if bad else 0)
sys.exit("fake restic: " + " ".join(r))
'''


class BackupRuns(unittest.TestCase):
    write = test_render.TestRender.write
    render = test_render.TestRender.render

    def setUp(self):
        test_render.TestRender.setUp(self)
        self.fake, self.env, self.older = os.path.join(self.tmp, "fake"), {}, {}
        os.makedirs(os.path.join(self.fake, "bin"))
        self.fstab()
        for n in ("podman", "docker", "systemctl"):
            p = os.path.join(self.fake, "bin", n)
            with open(p, "w") as f:
                f.write(FAKE)
            os.chmod(p, 0o755)
        with open(os.path.join(self.fake, "bin", "sync"), "w") as f:      # (what is written to the disk, and in which order)
            f.write('#!/bin/bash\necho "sync $*" >> "$FAKE/log"\n! grep -qxF -e "sync $*" -e "sync ${1:-}" "$FAKE/fail" 2>/dev/null\n')
        os.chmod(os.path.join(self.fake, "bin", "sync"), 0o755)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def machine(self, name="sh3", modules=("vault", "paperless"), paperless=None, dns=None, runtime="podman", **backup):
        """A machine's own backup script, its apps' folders with a file in each. Two apps: one with a database, one with both."""
        self.docker = os.path.join(self.tmp, name)
        node = {k: v for k, v in SH3["node"].items() if k in ("vpn_ip", "vpn-client", "reverse-proxy", "pub_iface")}
        node.update(modules=["vpn-client", "reverse-proxy", *modules, "backup"], docker_dir=self.docker, runtime=runtime,
                    backup=dict({"server": "https://one.home"}, **backup), **({"paperless": paperless} if paperless else {}), **({"dns": dns} if dns else {}))
        self.made = getattr(self, "made", 0) + 1
        with mock.patch.object(machine.Secrets, "older_secrets", lambda _s, _h, _m, key: self.older.get(key, []), create=True):
            out = self.render("%s%d" % (name, self.made), dict(SH3, node=node))
        os.makedirs(os.path.join(self.docker, "kiwi", "backup"), exist_ok=True)
        with open(os.path.join(out, "kiwi", "backup.sh")) as f:
            script = f.read()
        given = os.path.join(out, "kiwi", "backup", "secrets")
        if os.path.exists(given):
            shutil.copy(given, os.path.join(self.docker, "kiwi", "backup", "secrets"))
        self.script = os.path.join(self.docker, "kiwi", "backup.sh")
        with open(self.script, "w") as f:
            f.write(script.replace("/run/kiwi-backup-from.", os.path.join(self.tmp, "from."))
                    .replace("TEST_PLACE=/var/tmp", "TEST_PLACE=" + self.tmp)
                    .replace("/etc/systemd/system/", self.fake + "/units/")
                    .replace("/etc/fstab", os.path.join(self.tmp, "fstab")))
        self.parts = {}
        for line in script.splitlines():
            for kind in ("FREEZE", "FROZEN", "BULK", "SERVICES"):
                if line.startswith(kind + "["):
                    value = shlex.split(line.split("=", 1)[1])[0]
                    self.parts[kind, line[len(kind) + 1:line.index("]")]] = value.split("\t") if value and kind in ("FROZEN", "BULK") else value.split()
        for (kind, _m), mounts in self.parts.items():
            for m in mounts if kind in ("FROZEN", "BULK") else ():
                os.makedirs(self.place(m), exist_ok=True)
        return self

    def place(self, mount):
        src = mount.split(":")[0]
        return src if src.startswith("/") else os.path.join(self.fake, "volumes", src)

    def put(self, text, *kinds):
        for (kind, m), mounts in self.parts.items():
            for x in mounts if kind in (kinds or ("FROZEN", "BULK")) else ():
                os.makedirs(self.place(x), exist_ok=True)
                with open(os.path.join(self.place(x), "data"), "w") as f:
                    f.write("%s of %s: %s" % (kind, m, text))

    def read(self, kind, m):
        p = os.path.join(self.place(self.parts[kind, m][0]), "data")
        if not os.path.exists(p):
            return None
        with open(p) as f:
            return f.read().split(": ")[1]

    def wrong(self, *lines):
        if os.path.exists(os.path.join(self.fake, "hiccup")):
            os.remove(os.path.join(self.fake, "hiccup"))
        with open(os.path.join(self.fake, "fail"), "w") as f:
            f.write("".join(x + "\n" for x in lines))

    def run_it(self, *argv, stdin=None):
        env = dict(os.environ, FAKE=self.fake, PATH=os.path.join(self.fake, "bin") + ":" + os.environ["PATH"],
                   KIWI_RESTORING=os.path.join(self.tmp, "restoring"),
                   STACK=" ".join(sorted({s for (k, _m), v in self.parts.items() if k == "SERVICES" for s in v})))
        env.update(self.env)
        with subprocess.Popen(["bash", self.script, *argv], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, env=env) as p:
            with open(env["KIWI_RESTORING"] + ".pid", "w") as f:
                f.write(str(p.pid))
            self.said = p.communicate(stdin or "", timeout=60)[0]
        return p.returncode

    def fstab(self, *lines, mounted=()):
        """The machine's /etc/fstab, and which of its mount points have their disk."""
        with open(os.path.join(self.tmp, "fstab"), "w") as f:
            f.write("".join(x + "\n" for x in lines))
        p = os.path.join(self.fake, "bin", "mountpoint")
        with open(p, "w") as f:
            f.write("#!/bin/bash\n[[ \" %s \" == *\" $2 \"* ]] || exit 32\n" % " ".join(mounted))
        os.chmod(p, 0o755)

    def service(self):
        """As systemd runs kn-backup.service: the conditions in processes of their own, then the backup."""
        self.assertEqual(self.run_it("set-secrets"), 0, self.said)
        return self.run_it("backup") if self.run_it("due") == 0 else None

    def mark(self, name):
        return os.path.exists(os.path.join(self.docker, "kiwi", "backup", name))

    def rebuilt(self):
        shutil.rmtree(os.path.join(self.docker, "kiwi", "backup"))
        os.makedirs(os.path.join(self.docker, "kiwi", "backup"))

    def stored(self):
        d = os.path.join(self.fake, "servers")
        return sorted(os.path.join(s, h, f) for s in (os.listdir(d) if os.path.isdir(d) else []) for h in os.listdir(os.path.join(d, s))
                      for f in os.listdir(os.path.join(d, s, h)))

    def log(self):
        p = os.path.join(self.fake, "log")
        if not os.path.exists(p):
            return []
        with open(p) as f:
            return f.read().splitlines()

    def test_review_restore_stop(self):
        self.machine().put("monday")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        for sig, rc in (("TERM", 143), ("INT", 143), ("HUP", 129)):
            with open(self.fake + "/stop", "w") as f:
                f.write("set -T; trap '[[ ! -e $KIWI_RESTORING ]] || { trap - DEBUG; kill -%s $$; }' DEBUG\n" % sig)
            self.env["BASH_ENV"] = self.fake + "/stop"
            self.assertEqual(self.run_it("restore", "vault"), rc, self.said)
            self.assertFalse(os.path.exists(self.tmp + "/restoring"))

    def test_review_skipped_hour(self):
        self.machine(at="02:30")
        last = self.docker + "/kiwi/backup/last-success"
        open(last, "w").close()
        os.utime(last, (10000, 10000))
        with open(self.fake + "/bin/date", "w") as f:
            f.write('#!/bin/bash\ncase "$*" in *02:30*) exit 1 ;; *03:30*) echo 19500 ;; *) echo 20000 ;; esac\n')
        os.chmod(f.name, 0o755)
        self.assertEqual(self.run_it("due"), 0, self.said)

    def test_review_missed_test(self):
        self.machine()
        d = self.docker + "/kiwi/backup"
        with open(d + "/restore-test.missed", "w") as f:
            f.write("old\n")
        with open(self.fake + "/bin/flock", "w") as f:
            f.write("#!/bin/sh\nexit 1\n")
        os.chmod(f.name, 0o755)
        with open(self.fake + "/bin/sync", "w") as f:
            f.write("#!/bin/sh\nexit 1\n")
        self.assertEqual(self.run_it("restore-test"), 1, self.said)
        with open(d + "/restore-test.missed") as f:
            self.assertEqual(f.read(), "old\n")

    def test_spaces_in_a_folder_survive_a_backup_and_restore(self):
        home = os.path.join(self.tmp, "our papers")
        self.machine(paperless={"store_dir": home}).put("monday")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.put("tuesday")
        self.assertEqual(self.run_it("restore", "paperless"), 0, self.said)
        self.assertEqual(self.read("BULK", "paperless"), "monday")

    def test_a_relative_folder_is_not_left_out_as_a_missing_volume(self):
        self.machine(paperless={"store_dir": "./docs"})
        for m in self.parts["BULK", "paperless"]:
            shutil.rmtree(self.place(m))
        self.assertEqual(self.run_it("backup"), 1, self.said)
        self.assertIn("absolute path", self.said)

    def test_a_slash_does_not_hide_an_empty_folder(self):
        self.machine(paperless={"store_dir": self.tmp + "/papers///"}).put("monday")
        self.assertNotIn("//", self.parts["BULK", "paperless"][0])
        self.assertEqual(self.run_it("backup"), 0, self.said)
        os.remove(os.path.join(self.place(self.parts["BULK", "paperless"][0]), "data"))
        self.assertEqual(self.run_it("backup"), 1, self.said)
        self.assertIn("its last backup has it", self.said)

    def test_a_restore_can_name_one_of_its_servers(self):
        self.machine(servers=["https://two.home"]).put("monday")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.put("tuesday")
        self.wrong("down one.home")
        self.assertEqual(self.run_it("restore", "paperless"), 1, self.said)
        self.assertEqual(self.run_it("restore", "--server", "https://other.home", "paperless"), 1, self.said)
        self.assertNotIn("cat other.home", self.log())
        self.assertEqual(self.run_it("restore", "--server", "https://two.home", "paperless"), 0, self.said)
        self.assertEqual(self.read("BULK", "paperless"), "monday")
        self.rebuilt()
        self.assertEqual(self.run_it("restore", "--server", "https://two.home", "--at", "now", "vault"), 0, self.said)
        self.assertFalse(self.mark("restored"))       # the other server may hold another app

    def test_a_restore_reports_a_failed_scan(self):
        self.machine(modules=["cloud"]).put("monday")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.wrong("scan")
        self.assertEqual(self.run_it("restore", "cloud"), 1, self.said)
        self.assertIn("scan", self.log())
        self.assertIn("nc_scan did not work", self.said)

    def test_new_history_keeps_the_old_marks_on_a_full_disk(self):
        self.machine()
        d = os.path.join(self.docker, "kiwi", "backup")
        for mark in ("held", "came-back"):
            open(os.path.join(d, mark), "w").close()
        self.wrong("sync " + d + "/new-history")
        self.assertEqual(self.run_it("backup", "--new"), 1, self.said)
        self.assertTrue(self.mark("held") and self.mark("came-back"))
        self.assertFalse(self.mark("new-history"))
        self.assertEqual(self.stored(), [])

    def test_a_mount_unit_also_needs_its_disk(self):
        self.machine().put("monday")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        os.mkdir(self.fake + "/units")
        open(self.fake + "/units/papers.mount", "w").close()
        self.wrong("where papers.mount " + self.place(self.parts["BULK", "paperless"][0]))
        self.put("tuesday")
        self.assertEqual(self.run_it("restore", "paperless"), 1, self.said)
        self.assertIn("papers.mount", self.said)
        self.assertEqual(self.read("BULK", "paperless"), "tuesday")
        self.assertEqual(self.run_it("backup"), 1, self.said)
        self.fstab(mounted=[self.place(self.parts["BULK", "paperless"][0])])
        self.assertEqual(self.run_it("backup"), 0, self.said)

    def test_a_hangup_during_pause_thaws_the_container(self):
        for runtime in ("podman", "docker"):
            with self.subTest(runtime=runtime):
                self.machine(modules=["vault"], runtime=runtime).put("monday")
                self.wrong("hangup kn-vault")
                self.assertEqual(self.run_it("backup"), 129, self.said)
                self.assertEqual(self.up("vault"), {"running"})

    def test_freeze_requires_a_pause_or_proof_that_the_container_is_down(self):
        sleep = Path(self.fake, "bin", "sleep")
        sleep.write_text('#!/bin/sh\necho "sleep $*" >> "$FAKE/log"\n')
        sleep.chmod(0o755)
        for runtime in ("podman", "docker"):
            self.machine(modules=["vault"], runtime=runtime).put("monday")
            for reply, rc, looks in (
                (None, 0, 0), ("exited", 0, 1), ("created", 0, 1), ("dead", 0, 1), ("missing", 0, 1), ("paused", 0, 1),
                ("warning", 0, 1), ("missing-container", 0, 1), ("missing-id", 0, 1), ("missing-small", 0, 1), ("stopped", 0, 1),
                ("configured", 0, 1), ("initialized", 0, 1), ("socket", 1, 2), ("timeout", 1, 1), ("failed-exited", 1, 2),
                ("error", 1, 2), ("empty", 1, 2), ("running", 1, 2), ("restarting", 1, 2),
                ("error exited", 0, 2), ("running paused", 0, 2), ("empty running", 1, 2),
            ):
                with self.subTest(runtime=runtime, reply=reply):
                    Path(self.fake, "log").write_text("")
                    if reply is None:
                        self.wrong("inspect kn-vault error")
                    else:
                        self.wrong("pause kn-vault", "inspect kn-vault " + reply)
                    self.assertEqual(self.run_it("backup"), rc, self.said)
                    log = self.log()
                    self.assertEqual(log.count("pause kn-vault"), 1)
                    self.assertEqual(log.count("inspect kn-vault"), looks, log)
                    if looks == 2:
                        self.assertRegex("\n".join(log), r"inspect kn-vault\nsleep [2-5]\ninspect kn-vault")
                    self.assertEqual("unpause kn-vault" in log, reply is None or reply.endswith("paused"))
                    self.assertEqual(any(x.startswith("stored vault,frozen") for x in log), rc == 0, log)
                    if rc:
                        self.assertIn("kn-vault could not be stopped for it", self.said)
                        self.assertIn("backup: one.home: failed: vault", self.said)

    def test_freeze_failure_keeps_the_last_good_copy_and_resumes_the_other_container(self):
        for runtime in ("podman", "docker"):
            with self.subTest(runtime=runtime):
                self.machine(modules=["firefox-sync", "vault"], runtime=runtime).put("good")
                self.wrong()
                self.assertEqual(self.run_it("backup"), 0, self.said)
                marks = [Path(self.docker, "kiwi", "backup", "last-success" + suffix) for suffix in ("", ".one.home")]
                for mark in marks:
                    os.utime(mark, (1, 1))
                old = set(self.stored())
                self.put("new")
                Path(self.fake, "log").write_text("")
                # The dump works before the database stops answering.
                self.wrong("pause kn-ffsync-db", "inspect kn-ffsync-db running error")
                self.assertEqual(self.run_it("backup"), 1, self.said)
                self.assertIn("backup: one.home: failed: firefox-sync", self.said)
                self.assertEqual(self.up("firefox-sync"), {"running"})
                self.assertEqual([mark.stat().st_mtime for mark in marks], [1, 1])
                self.assertTrue(old.issubset(self.stored()))
                added = [json.loads(Path(self.fake, "servers", p).read_text()) for p in set(self.stored()) - old]
                self.assertEqual({s["tags"][0] for s in added}, {"vault"})
                self.assertIn("sh3.home", {s["hostname"] for s in added})

    def test_freeze_does_not_hide_a_failed_dump(self):
        self.machine(modules=["paperless"]).put("monday")
        dump = Path(self.docker, "kiwi", "backup", "dumps", "paperless", "pg_dumpall.sql")
        dump.write_text("old")
        self.wrong("inspect kn-paperless-db error")
        self.assertEqual(self.run_it("backup"), 1, self.said)
        self.assertIn("did not say whether kn-paperless-db runs", self.said)
        self.assertEqual(dump.read_text(), "old")
        self.assertFalse(self.mark("last-success"))
        self.assertEqual({json.loads(Path(self.fake, "servers", p).read_text())["hostname"] for p in self.stored()}, {"sh3.home.pending"})
        Path(self.fake, "log").write_text("")
        self.wrong("inspect kn-paperless-db error running")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertEqual(dump.read_text(), "dump\n")

    def test_thaw_checks_again_when_inspect_fails(self):
        self.machine(modules=["vault", "git"])
        Path(self.fake, "containers.json").write_text(json.dumps({"kn-vault": "paused"}))
        self.wrong("inspect kn-vault error paused", "inspect kn-git empty")
        self.assertEqual(self.run_it("thaw"), 0, self.said)
        self.assertEqual(self.up("vault"), {"running"})
        self.assertIn("did not say whether kn-git is still frozen", self.said)
        self.assertNotIn("unpause kn-git", self.log())

    def test_a_server_that_refuses_the_database_is_spared_the_files(self):
        self.machine().put("monday")
        self.wrong("backup paperless,frozen")
        self.assertEqual(self.run_it("backup"), 1, self.said)
        self.assertFalse(any(x.startswith("stored paperless,bulk") for x in self.log()))
        self.assertEqual(self.up("paperless"), {"running"})

    def test_due_leaves_a_restore_alone(self):
        self.machine().put("monday")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.rebuilt()
        with open(os.path.join(self.docker, "kiwi", "backup", "lock"), "w") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            self.assertEqual(self.run_it("due"), 1, self.said)
            d = os.path.dirname(f.name)
            open(d + "/test-running", "w").close()
            self.assertEqual(self.run_it("due"), 0, self.said)          # a test gives way to a backup, only when one is due
            open(d + "/last-success", "w").close()
            self.assertEqual(self.run_it("due"), 1, self.said)
            os.remove(d + "/last-success")
            os.remove(d + "/test-running")
            self.assertFalse(self.mark("held"))
        self.assertEqual(self.run_it("due"), 0, self.said)
        self.assertTrue(self.mark("held"))

    def test_a_full_disk_keeps_the_previous_list_of_unset_secrets(self):
        self.given(1).put("monday")
        self.app(db="db-1", admin="admin-1")
        self.assertEqual(self.run_it("set-secrets"), 0, self.said)
        self.given(2)
        d = os.path.join(self.docker, "kiwi", "backup")
        with open(d + "/not-set", "w") as f:
            f.write("paperless admin_password unknown\n")
        self.env["KIWI_SET_WAIT"] = "0"
        self.wrong("set kn-paperless", "sync " + d + "/not-set.new")
        self.run_it("set-secrets")
        self.assertEqual(self.left(), ["paperless admin_password unknown"])
        self.assertIn("not-set", self.said)

    def test_a_backup_and_its_restore(self):
        """The control: what is stored comes back."""
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.assertTrue(self.mark("last-success"))
        self.put("tuesday")
        self.assertEqual(self.run_it("restore", "vault", "paperless"), 0, self.said)
        self.assertEqual({self.read(k, m) for (k, m), v in self.parts.items() if k in ("FROZEN", "BULK") and v}, {"monday"})


    # ---- a rebuilt machine ---------------------------------------------------------------------
    def away(self, server="one.home"):
        os.rename(os.path.join(self.fake, "servers", server), os.path.join(self.tmp, server))

    def back(self, server="one.home"):
        shutil.rmtree(os.path.join(self.fake, "servers", server), ignore_errors=True)
        os.rename(os.path.join(self.tmp, server), os.path.join(self.fake, "servers", server))

    # ---- the last local dumps of a removed app --------------------------------------------------
    def dump_machine(self, **settings):
        self.machine(modules=("vault",), **settings).put("today")
        self.base = Path(self.docker, "kiwi", "backup")
        (self.base / "own-history").touch()
        self.old = int(time.time()) - 90 * 86400

    def old_dump(self, app, server="one.home", host="sh3.home", files=None, size=0, older=0):
        """An old local copy and, unless server is empty, one frozen snapshot in the stand-in's repository: of `files` (dump.sql), each
        `size` bytes larger and `older` seconds older than here."""
        folder = self.base / "dumps" / app
        folder.mkdir(parents=True, exist_ok=True)
        copy = folder / "dump.sql"
        copy.write_text("last copy")
        os.utime(copy, (self.old, self.old))
        if server:
            repo = Path(self.fake, "servers", server, "sh3.home")
            repo.mkdir(parents=True, exist_ok=True)
            n = len(list(repo.iterdir())) + 1
            sid = "ab%06x" % n
            path = "/source" + str(folder)
            files = ("dump.sql",) if files is None else files
            snap = dict(time="2020-01-01T00:00:00Z", tags=[app, "frozen"], hostname=host, paths=[path],
                        id=sid * 8, short_id=sid, n=n, files={path + "/" + f: "last copy" for f in files},
                        stats={path + "/" + f: [len("last copy") + size, self.old - older] for f in files})
            (repo / sid).write_text(json.dumps(snap))
        return folder

    def test_removed_dumps_at_ninety_days_and_the_next_night(self):
        self.dump_machine()
        old = self.old_dump("old-app", files=("dump.sql", "sub/dump.sql"))
        self.old_dump("old-app", files=())       # a later snapshot has the folder alone
        (old / "sub").mkdir()
        (old / "sub" / "dump.sql").write_text("last copy")
        os.utime(old / "sub" / "dump.sql", (self.old, self.old))
        self.assertEqual(self.service(), 0, self.said)
        self.assertFalse(old.exists(), self.said)
        lines = [line for line in self.said.splitlines() if "old-app" in line]
        self.assertEqual(len(lines), 1, self.said)
        self.assertIn(time.strftime("%F", time.gmtime(self.old)), lines[0])
        self.assertLess(self.said.index("stored at"), self.said.index(lines[0]))
        os.utime(self.base / "last-success", (1, 1))
        self.assertEqual(self.service(), 0, self.said)
        self.assertNotRegex(self.said, r"old-app|not here or empty|gone or empty|missing")
        self.assertFalse(old.exists())

    def test_removed_dumps_after_paperless_leaves_the_machine(self):
        self.machine().put("today")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.machine(modules=("vault",))
        base = Path(self.docker, "kiwi", "backup")
        folder = base / "dumps/paperless"
        for f in folder.iterdir():
            os.utime(f, (1, 1))
        for f in Path(self.fake, "servers").glob("*/*/*"):      # (stored that long ago, too)
            s = json.loads(f.read_text())
            f.write_text(json.dumps(dict(s, stats={k: [v[0], 1] for k, v in s["stats"].items()})))
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertTrue((folder / "pg_dumpall.sql").exists())
        (base / "holds/paperless").rename(base / "saved-hold")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertFalse(folder.exists(), self.said)
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertNotRegex(self.said, r"paperless|not here or empty|gone or empty|missing")

    def test_removed_dumps_recheck_after_the_server_answers(self):
        self.dump_machine()
        folder = self.old_dump("gone")
        self.wrong("late-dump")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertTrue((folder / "new.sql").exists())
        (folder / "new.sql").unlink()
        self.wrong("late-old-dump")             # (one with an old time, as a copy keeps it)
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertEqual((folder / "new.sql").read_text(), "new copy")
        self.assertFalse(list(folder.parent.glob(".deleting.*")))
        (folder / "new.sql").unlink()
        self.wrong("late-hold")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertTrue((self.base / "holds/gone").exists())
        self.assertTrue(folder.exists())

    def test_removed_dumps_stay_while_in_use_or_new(self):
        self.dump_machine()
        marks = {"held": "holds/held", "importing": "to-import/importing", "incoming": "to-import/.incoming",
                 "moving": "not-back/.moving.from", "stopped": "not-back/stopped", "unmask": "not-back/.unmask.unmask"}
        for app, mark in marks.items():
            p = self.base / mark
            p.parent.mkdir(parents=True, exist_ok=True)
            if mark.startswith("not-back/"):
                p.touch()
            else:
                p.mkdir()
        kept = {app: self.old_dump(app) for app in [*marks, "vault", "young", "future"]}
        for app, stamp in (("young", self.old + 86400), ("future", int(time.time()) + 86400)):
            newer = kept[app] / "sub" / ".new"
            newer.parent.mkdir()
            newer.touch()
            os.utime(newer, (stamp, stamp))
            os.utime(kept[app], (1, 1))
        gone = self.old_dump("gone")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        for app, folder in kept.items():
            with self.subTest(app=app):
                self.assertEqual((folder / "dump.sql").read_text(), "last copy")
                self.assertFalse(any(line.endswith("/dumps/" + app) for line in self.log()))
        self.assertFalse(gone.exists())
        for app in ("held", "importing", "incoming", "moving"):
            self.assertTrue((self.base / marks[app]).exists())

    def test_removed_dumps_stay_while_a_unit_of_the_stack_is_masked(self):
        """What is gone names no units any more: one that is still held down may be the app's own, whatever it is called."""
        self.dump_machine()
        folder = self.old_dump("btcpay")
        for unit in ("kn-btcpay-nbxplorer", "nextcloud-aio-database"):
            mask = Path(self.fake, "masked-" + unit)
            mask.touch()
            self.assertEqual(self.run_it("backup"), 0, self.said)
            self.assertTrue(folder.exists(), unit)
            mask.unlink()
        Path(self.fake, "masked-bluetooth").touch()         # (not the stack's)
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertFalse(folder.exists(), self.said)

    def test_removed_dumps_stay_when_an_apply_came_or_a_mount_is_not_known(self):
        self.dump_machine()
        folder = self.old_dump("gone")
        self.wrong("late-apply")                # (another script: its list of apps may have this one)
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertTrue(folder.exists())
        self.wrong()
        mount = Path(self.fake, "bin", "mountpoint")
        before = mount.read_text() if mount.exists() else None
        mount.write_text("#!/bin/sh\nexit 1\n")            # (it could not look: 32 is "no mount")
        mount.chmod(0o755)
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertTrue(folder.exists())
        mount.unlink() if before is None else mount.write_text(before)
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertFalse(folder.exists(), self.said)

    def test_removed_dumps_an_interrupted_deletion_asks_everything_again(self):
        self.dump_machine()
        folder = self.old_dump("gone")
        left = folder.parent / (".deleting.gone.%s.%d" % (time.strftime("%F", time.gmtime(self.old)), folder.stat().st_ino))
        folder.rename(left)
        held = self.base / "holds/gone"
        held.mkdir(parents=True)                # the app came back meanwhile, and is held
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertEqual((left / "dump.sql").read_text(), "last copy")
        held.rmdir()
        self.wrong("late-left")                 # a file that no server has comes to it while one is asked
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertEqual((left / "new.sql").read_text(), "new copy")
        self.assertTrue((left / "dump.sql").exists())
        (left / "new.sql").unlink()
        self.wrong()
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertFalse(left.exists(), self.said)

    def test_removed_dumps_need_a_file_in_a_completed_backup_of_this_machine(self):
        self.dump_machine()
        kept = [self.old_dump("none", server=""), self.old_dump("empty", files=("empty", "link")),
                self.old_dump("other", host="else.home"), self.old_dump("partial", host="sh3.home.pending")]
        gone = self.old_dump("gone")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertFalse(gone.exists())
        for folder in kept:
            self.assertTrue(folder.is_dir(), folder)
            self.assertNotIn(folder.name, self.said)

    def test_removed_dumps_stay_on_an_error_or_an_unreadable_listing(self):
        self.dump_machine()
        folder = self.old_dump("gone")
        for failure in ("down one.home", "ls", "failed-tree"):
            with self.subTest(failure=failure):
                self.wrong(failure)
                self.assertEqual(self.run_it("backup"), int(failure.startswith("down")), self.said)
                self.assertTrue(folder.exists())
                self.assertNotIn("gone", self.said)
        self.wrong()
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertFalse(folder.exists())

    def test_removed_dumps_stay_when_the_server_has_another_copy(self):
        """The last night's backup did not reach a server, then the app went: what is stored is an older copy."""
        self.dump_machine()
        kept = [self.old_dump("older", older=86400), self.old_dump("larger", size=1), self.old_dump("part")]
        more = kept[2] / "globals.sql"          # one file of two
        more.write_text("roles")
        os.utime(more, (self.old, self.old))
        gone = self.old_dump("gone")            # (the same but for that)
        self.assertEqual(self.run_it("backup"), 0, self.said)
        for folder in kept:
            self.assertTrue((folder / "dump.sql").exists(), folder.name)
        self.assertFalse(gone.exists())
        self.assertEqual(self.said.count("was deleted"), 1)

    def test_removed_dumps_stay_when_a_program_gives_no_answer(self):
        self.dump_machine()
        folder = self.old_dump("part")
        more = folder / "globals.sql"
        more.write_text("roles")
        os.utime(more, (self.old, self.old))
        comm = Path(self.fake, "bin", "comm")       # (nothing said is no "nothing is missing")
        comm.write_text("#!/bin/sh\nexit 2\n")
        comm.chmod(0o755)
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertTrue(folder.exists())
        comm.unlink()
        gone = self.old_dump("gone")
        self.wrong("no-state")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertTrue(gone.exists())
        self.wrong()
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertEqual((folder.exists(), gone.exists()), (True, False))

    def test_removed_dumps_of_an_app_kept_ready_here_stay(self):
        self.dump_machine()
        folder, gone = self.old_dump("paperless"), self.old_dump("old-app")
        script = Path(self.script)
        text = script.read_text()
        self.assertEqual(text.count('" != *" $m "* ]] || return 1      # (also what'), 1)
        script.write_text(text.replace('" != *" $m "* ]] || return 1      # (also what', 'paperless " != *" $m "* ]] || return 1      # (also what'))
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertTrue(folder.exists())
        self.assertFalse(gone.exists())

    def test_removed_dumps_one_of_two_servers_is_enough(self):
        self.dump_machine(servers=["https://two.home"])
        folder = self.old_dump("gone", server="two.home")
        self.wrong("down one.home")
        self.assertEqual(self.run_it("backup"), 1, self.said)   # still report the failed backup
        self.assertFalse(folder.exists(), self.said)
        self.assertEqual(self.said.count("gone"), 1)

    def test_removed_dumps_only_after_the_nightly_backup(self):
        self.dump_machine()
        folder = self.old_dump("gone")
        for args in (("backup", "vault"), ("restore", "vault"), ("backup", "--new")):
            self.assertEqual(self.run_it(*args), 0, self.said)
            self.assertTrue(folder.exists(), args)
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertFalse(folder.exists())

    def test_removed_dumps_stay_during_the_automatic_restore(self):
        self.dump_machine()
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.rebuilt()
        folder = self.old_dump("gone")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertIn("restoring every module", self.said)
        self.assertTrue(folder.exists())
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertFalse(folder.exists())

    def test_removed_dumps_leave_links_and_unrelated_names_alone(self):
        self.dump_machine()
        root = self.base / "dumps"
        linked = self.old_dump("linked")
        outside = Path(self.tmp, "outside")
        linked.rename(outside)
        linked.symlink_to(outside)
        inside = self.old_dump("inside")
        (inside / "link").symlink_to(outside)
        empty = self.old_dump("empty")
        (empty / "dump.sql").unlink()
        mounted = self.old_dump("mounted")
        self.fstab(mounted=("mounted",))
        strange = [self.old_dump(app) for app in ("bad.name", "-bad", "bad name", ".gone", "bad[1]")]
        gone = self.old_dump("valid")
        elsewhere = Path(self.tmp, "elsewhere")
        root.rename(elsewhere)
        root.symlink_to(elsewhere)
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertTrue(gone.exists())
        root.unlink()
        elsewhere.rename(root)
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertTrue(linked.is_symlink())
        self.assertTrue((inside / "link").is_symlink())
        self.assertTrue(empty.is_dir())
        self.assertTrue(mounted.is_dir())
        self.assertEqual((outside / "dump.sql").read_text(), "last copy")
        self.assertTrue(all(f.is_dir() for f in strange))
        self.assertFalse(gone.exists())

    def test_removed_dumps_reject_an_empty_name_or_a_slash(self):
        self.dump_machine()
        folder = self.old_dump("gone")
        source = Path(self.script).read_text().split('exec 9>"$DIR/lock"')[0]
        source += '\nunused_dump() { echo "An invalid name reached the folder check." >&2; return 1; }\n'
        for app in ("", "gone/", "../backup", "gone/.."):
            result = subprocess.run(["bash", "-c", source + '\nexpire_dump "$1"\n', "_", app], capture_output=True)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (1, b"", b""), app)
            self.assertTrue(folder.is_dir())

    def test_removed_dumps_finish_an_interrupted_deletion(self):
        self.dump_machine()
        folder = self.old_dump("gone")
        decoy = folder.parent / ".deleting.other.2020-01-01.0"
        decoy.mkdir()
        remove = Path(self.fake, "bin", "rm")
        remove.write_text('#!/bin/bash\ncase "$*" in *gone*) kill -9 "$PPID"; exit 1 ;; esac\nexec /bin/rm "$@"\n')
        remove.chmod(0o755)
        self.run_it("backup")
        self.assertFalse(folder.exists())
        self.assertEqual(len(list(folder.parent.rglob("dump.sql"))), 1)
        remove.unlink()
        self.wrong("ls")                        # what is left goes only while a server is seen to have it
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertEqual(len(list(folder.parent.rglob("dump.sql"))), 1)
        self.wrong()
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertFalse(list(folder.parent.rglob("dump.sql")))
        self.assertTrue(decoy.is_dir())
        self.assertEqual(self.said.count("gone"), 1)

    @unittest.skipUnless(shutil.which("restic"), "The real restic is not installed.")
    def test_removed_dumps_with_real_restic(self):
        self.dump_machine()
        folder = self.old_dump("gone", server="")
        self.env.update(RESTIC_REPOSITORY=self.tmp + "/repo", RESTIC_PASSWORD="test", RESTIC_CACHE_DIR=self.tmp + "/cache")

        def restic(*args):
            subprocess.run(["restic", *args], env=dict(os.environ, **self.env), cwd=self.tmp, check=True, stdout=subprocess.PIPE)

        restic("init")
        # A relative source gives the tree the same /source prefix the container mounts.
        source = "source" + str(folder)
        tree = Path(self.tmp, source)
        tree.mkdir(parents=True)
        (tree / "empty").mkdir()
        (tree / "link").symlink_to(folder / "dump.sql")
        args = ("backup", "--host", "sh3.home", "--tag", "gone,frozen", source)
        restic(*args)
        self.wrong("real-restic")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertTrue(folder.exists())
        (tree / "dump.sql").write_text("last copy")
        restic(*args)           # (another time than here: not this copy)
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertTrue(folder.exists())
        os.utime(tree / "dump.sql", (self.old, self.old))
        restic(*args)
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertFalse(folder.exists(), self.said)

    def test_one_app_alone_before_its_new_version(self):
        """kiwi-stack asks for it before an apply brings an app another image (Immich 3 to 4: its data goes one way)."""
        self.machine().put("one")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        day = os.path.join(self.docker, "kiwi", "backup", "last-success")
        os.utime(day, (1, 1))
        self.put("two")
        time.sleep(1.1)                                         # (a run is known by its second)
        self.assertEqual(self.run_it("backup", "vault"), 0, self.said)
        self.assertIn("backup: vault stored at one.home", self.said)
        self.assertEqual(os.stat(day).st_mtime, 1)              # the day's run is still to come
        self.put("three")
        self.assertEqual(self.run_it("restore", "vault", "paperless"), 0, self.said)
        self.assertEqual({(m, self.read(k, m)) for (k, m), v in self.parts.items() if k in ("FROZEN", "BULK") and v},
                         {("vault", "two"), ("paperless", "one")})
        self.assertNotEqual(self.run_it("backup", "vault", "chess"), 0)
        self.assertIn("chess keeps nothing here", self.said)

    def test_a_rebuilt_machine_waits_for_its_backups_however_often_it_is_asked(self):
        """Its backup server was rebuilt too and has nothing yet: the unit's condition wrote down that it waits, and the backup
        right after, a process of its own, took that for "restore now", found nothing, called it done and stored the empty apps."""
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        before = self.stored()
        self.machine(had_backups=True).rebuilt()                # (the network knows by now that it had some)
        self.put("a fresh install")
        self.away()
        for _ in range(3):
            self.assertNotEqual(self.service(), 0, self.said)
            self.assertEqual((self.stored(), self.mark("restored"), self.mark("last-success"), self.mark("held")), ([], False, False, True))
        self.back()                                             # the offsite copy brought them back
        self.assertEqual(self.service(), 0, self.said)
        self.assertEqual((self.read("FROZEN", "vault") or self.read("BULK", "vault"), self.mark("held")), ("monday", False))
        self.assertGreater(len(self.stored()), len(before))     # and it goes on from there

    def test_an_app_restored_by_hand_does_not_speak_for_the_others(self):
        self.machine(restore="hold").put("monday")
        self.assertEqual(self.service(), 0, self.said)
        n = len(self.stored())
        self.rebuilt()
        self.put("a fresh install")
        self.assertNotEqual(self.service(), 0)
        self.assertEqual(self.run_it("restore", "vault"), 0, self.said)
        self.assertIn("paperless", self.said)                   # still to come
        self.assertNotEqual(self.service(), 0)
        self.assertEqual((len(self.stored()), self.mark("held")), (n, True))
        self.assertEqual(self.run_it("restore", "paperless"), 0, self.said)
        self.assertEqual((self.mark("held"), self.service()), (False, 0), self.said)

    def test_a_server_that_is_away_settles_nothing(self):
        self.machine(server="", servers=["https://one.home", "https://two.home"]).put("monday")
        self.assertEqual(self.service(), 0, self.said)
        n = len(self.stored())
        self.rebuilt()
        self.put("a fresh install")
        self.wrong("down two.home")
        self.assertEqual(self.run_it("restore", "vault"), 1, self.said)     # what it holds could be newer
        self.assertNotEqual(self.service(), 0)
        self.assertEqual(len(self.stored()), n)
        self.wrong()
        self.assertEqual(self.service(), 0, self.said)
        self.assertEqual(self.read("FROZEN", "paperless"), "monday")

    def test_a_new_machine_and_a_new_history_begin_at_once(self):
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        shutil.rmtree(os.path.join(self.fake, "servers"))
        self.machine(had_backups=True).rebuilt()
        self.put("monday")
        self.assertNotEqual(self.service(), 0)
        self.assertEqual(self.run_it("backup", "--new"), 0, self.said)
        self.assertEqual((self.mark("held"), self.mark("last-success")), (False, True))

    # ---- a run that is not whole ---------------------------------------------------------------
    def test_a_disk_that_cannot_be_read_fails_the_run(self):
        self.machine().put("monday")
        self.wrong("partial paperless,bulk read /data/x: input/output error")
        self.assertEqual(self.service(), 1, self.said)
        self.assertFalse(self.mark("last-success"))
        self.assertIn("paperless", self.said)
        self.wrong("partial paperless,bulk lstat /data/x: no such file or directory")      # went away while it was read: as ever
        self.assertEqual(self.service(), 0, self.said)

    def test_a_file_that_could_not_be_read_for_another_reason_fails_the_run(self):
        """Only a file that went away while it was read is every night's business; anything else fails the run, and so does one
        whose words could not be kept to be read (a review, 25 Dec 2026)."""
        self.machine().put("monday")
        self.wrong("partial paperless,bulk read /data/x: no data available")
        self.assertEqual(self.run_it("backup"), 1, self.said)
        self.wrong("partial paperless,bulk lstat /data/x: no such file or directory")
        said = os.path.join(self.docker, "kiwi", "backup", "said")
        os.mkdir(said)                                          # (it cannot be written: as on a full disk)
        self.assertEqual(self.run_it("backup"), 1, self.said)
        os.rmdir(said)
        self.assertEqual(self.run_it("backup"), 0, self.said)

    def test_a_listing_that_failed_is_no_empty_folder(self):
        """The folder is gone, and the server does not list what the last backup has in it: no answer, not "it had nothing"."""
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        home = self.place(self.parts["BULK", "paperless"][0])
        os.rename(home, home + ".disk")
        self.wrong("ls")
        self.assertEqual(self.run_it("backup"), 1, self.said)
        self.assertIn("did not say whether the last backup has it", self.said)
        self.assertEqual(len([x for x in self.log() if x.startswith("stored paperless,bulk")]), 1)

    def test_a_folder_that_is_gone_fails_the_run_and_is_not_stored_without_it(self):
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        n, home = len(self.stored()), self.place(self.parts["BULK", "paperless"][0])
        os.rename(home, home + ".disk")                         # its disk is not there
        for _ in range(2):                                      # nor at the try an hour later
            self.assertEqual(self.run_it("backup"), 1, self.said)
            self.assertIn(home, self.said)
        self.assertFalse([x for x in self.log() if x.startswith("stored paperless,bulk")][1:])
        os.makedirs(home)                                       # (what starts the stack makes it anew, empty)
        self.assertEqual(self.run_it("backup"), 1, self.said)
        self.wrong("hiccup")                                    # and no answer is not "it never had one"
        self.assertEqual(self.run_it("backup"), 1, self.said)
        self.wrong()
        self.assertEqual(self.run_it("backup"), 1, self.said)
        os.rmdir(home)
        os.rename(home + ".disk", home)
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertGreater(len(self.stored()), n)
        shutil.rmtree(home)
        os.makedirs(home)
        self.assertEqual(self.run_it("backup"), 1, self.said)
        self.assertEqual(self.run_it("emptied", "paperless"), 0, self.said)             # on purpose: once
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertFalse(self.mark("emptied/paperless"))
        self.assertEqual(self.run_it("backup"), 0, self.said)                           # the last backup has it empty now

    def test_a_disk_that_is_not_mounted_fails_the_run_also_when_the_app_wrote_into_the_bare_folder(self):
        self.machine().put("monday")
        home = self.place(self.parts["BULK", "paperless"][0])
        self.fstab("# a comment", "UUID=1 / xfs defaults 0 0", "/dev/mapper/data %s auto nofail 0 2" % self.tmp, mounted=[self.tmp])
        self.assertEqual(self.service(), 0, self.said)
        n = len(self.stored())
        self.put("a new, empty app", "BULK")
        for at in (self.tmp, home, home + "/photos"):                                   # above it, it, in it
            self.fstab("/dev/mapper/data %s auto nofail 0 2" % at.replace(" ", "\\040"))
            self.assertEqual(self.run_it("backup"), 1, self.said)
            self.assertIn("the disk of %s (/dev/mapper/data) is not mounted" % at, self.said)
            self.assertEqual(self.run_it("emptied", "paperless"), 0)                    # not what "emptied" is for
            self.assertEqual(self.run_it("backup"), 1, self.said)
        self.assertFalse([x for x in self.log() if x.startswith("stored paperless,bulk")][1:])
        self.fstab("/dev/mapper/data %s auto noauto 0 2" % home, "/dev/x %s-other auto nofail 0 2" % home, "/dev/y none swap sw 0 0")
        self.assertEqual(self.run_it("backup"), 0, self.said)                           # not meant to be there, or another's
        self.assertGreater(len(self.stored()), n)

    def test_nothing_is_restored_where_the_disk_is_not_mounted(self):
        """It would land on the system disk (backlog 251). The app is not touched, and the others come back."""
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.put("tuesday")
        home = self.place(self.parts["BULK", "paperless"][0])
        self.fstab("/dev/mapper/data %s auto nofail 0 2" % home)
        self.assertEqual(self.run_it("restore", "paperless", "vault"), 1, self.said)
        self.assertIn("paperless: the disk of %s (/dev/mapper/data) is not mounted" % home, self.said)
        self.assertEqual((self.read("BULK", "paperless"), self.read("FROZEN", "paperless"), self.read("FROZEN", "vault")), ("tuesday", "tuesday", "monday"))
        self.assertEqual((self.mark("not-back/paperless"), self.up("paperless")), (False, {"running"}))
        self.assertFalse([x for x in self.log() if x.startswith("systemctl stop") and "paperless" in x], self.log())
        self.fstab("/dev/mapper/data %s auto nofail 0 2" % home, mounted=[home])
        self.assertEqual(self.run_it("restore", "paperless"), 0, self.said)
        self.assertEqual(self.read("BULK", "paperless"), "monday")

    def test_a_folder_that_never_was_is_only_said(self):
        self.machine().put("monday")
        shutil.rmtree(self.place(self.parts["BULK", "paperless"][-1]))
        self.assertEqual(self.service(), 0, self.said)
        self.assertIn("is missing, left out", self.said)

    def test_a_database_that_is_down_says_how_old_its_dump_is(self):
        self.machine().put("monday")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        first = set(self.stored())
        db = self.parts["FREEZE", "paperless"][0]
        with open(os.path.join(self.fake, "containers.json"), "w") as f:
            json.dump({db: "stopped"}, f)
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertTrue(os.path.isfile(os.path.join(self.docker, "kiwi", "backup", "dumps", "paperless", "pg_dumpall.sql")))
        dumps = set()
        for name in self.stored():
            with open(os.path.join(self.fake, "servers", name)) as f:
                snap = json.load(f)
            if snap["tags"][:2] == ["paperless", "frozen"] and "rewrite" in snap["tags"]:
                dumps.add((name in first, any(p.endswith("/pg_dumpall.sql") for p in snap["files"])))
        self.assertEqual(dumps, {(True, True), (False, False)})
        self.assertRegex(self.said, re.escape(db) + r" is not running: its dump of \d{4}-\d\d-\d\d \d\d:\d\d UTC is kept")

    def test_a_database_that_cannot_be_stopped_is_not_stored_while_it_writes(self):
        self.machine().put("monday")
        self.wrong("pause " + self.parts["FREEZE", "paperless"][0])
        self.assertEqual(self.service(), 1, self.said)
        self.assertFalse([x for x in self.log() if x.startswith("stored paperless,frozen")])

    def test_two_broken_runs_are_not_one_whole_run(self):
        """Run A stored the database and not the files, run B the files and not the database: a restore called them one run."""
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)                          # a whole one, older
        self.put("tuesday")
        self.wrong("backup paperless,bulk")
        time.sleep(1.1)                                                         # (a run is known by its second)
        self.assertEqual(self.run_it("backup"), 1)
        self.put("wednesday")
        self.wrong("backup paperless,frozen")
        time.sleep(1.1)
        self.assertEqual(self.run_it("backup"), 1)
        self.wrong()
        self.assertEqual(self.run_it("restore", "paperless"), 0, self.said)
        self.assertEqual((self.read("FROZEN", "paperless"), self.read("BULK", "paperless")), ("monday", "monday"), self.said)

    def test_parts_with_different_times_do_not_make_a_run(self):
        """Even a fraction of a second apart, two snapshots can be from different runs: taken, where there is nothing better, and said."""
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        d = os.path.join(self.fake, "servers", "one.home", "sh3.home")
        for i, f in enumerate(sorted(os.listdir(d), key=lambda f: f[2:])):
            with open(os.path.join(d, f)) as fh:
                snap = json.load(fh)
            snap["time"] = "2026-12-01T03:00:%02d.123456789Z" % i
            with open(os.path.join(d, f), "w") as fh:
                json.dump(snap, fh)
        self.put("tuesday")
        self.assertEqual(self.run_it("restore", "paperless"), 0, self.said)
        self.assertNotIn("of one run from", self.said)
        self.assertIn("no complete backup", self.said)
        self.assertEqual((self.read("FROZEN", "paperless"), self.read("BULK", "paperless")), ("monday", "monday"))

    def test_backups_made_before_the_completed_record_come_back(self):
        """An update of Kiwi must not take away a single backup: those from before carry no record that the run went through."""
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        d = os.path.join(self.fake, "servers", "one.home", "sh3.home")
        for f in os.listdir(d):
            with open(os.path.join(d, f)) as fh:
                snap = json.load(fh)
            if "rewrite" in snap["tags"]:
                os.remove(os.path.join(d, f))
                continue
            snap["hostname"], snap["time"] = "sh3.home", snap["time"].split(".")[0] + "Z"
            with open(os.path.join(d, f), "w") as fh:
                json.dump(snap, fh)
        self.rebuilt()
        self.put("a fresh install")
        self.assertEqual(self.service(), 0, self.said)
        self.assertNotIn("no complete backup", self.said)
        self.assertEqual({self.read("FROZEN", "paperless"), self.read("BULK", "paperless"), self.read("FROZEN", "vault")},
                         {"monday"}, self.said)

    def test_an_app_with_a_file_that_can_never_be_read_still_comes_back(self):
        """Its run never goes through, and what was stored of it is all there is."""
        self.machine().put("monday")
        self.wrong("partial paperless,bulk open /data/x: input/output error")
        self.assertEqual(self.run_it("backup"), 1, self.said)
        self.rebuilt()
        self.put("a fresh install")
        self.wrong()
        self.assertEqual(self.service(), 0, self.said)
        self.assertIn("paperless: no complete backup of it", self.said)
        self.assertEqual((self.read("FROZEN", "paperless"), self.read("BULK", "paperless")), ("monday", "monday"), self.said)

    def test_the_time_a_list_shows_brings_back_the_backup_of_that_second(self):
        """The list has whole seconds, a run its nanoseconds: asked for with the list's time, the day before was taken."""
        self.machine().put("monday")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        time.sleep(1.1)
        self.put("tuesday")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertEqual(self.run_it("snapshots", "--json", "paperless"), 0, self.said)
        newest = max(x["time"] for x in json.loads(self.said.split("\t", 1)[1]))
        self.assertEqual(self.run_it("restore", "--at", newest[:19] + "Z", "paperless"), 0, self.said)
        self.assertEqual((self.read("FROZEN", "paperless"), self.read("BULK", "paperless")), ("tuesday", "tuesday"), self.said)

    def test_an_emptied_folder_does_not_follow_a_first_backup_that_was_not_whole(self):
        self.machine().put("monday")
        self.wrong("partial paperless,bulk open /data/x: input/output error")
        self.assertEqual(self.run_it("backup"), 1, self.said)
        self.wrong()
        for x in self.parts["BULK", "paperless"]:
            shutil.rmtree(self.place(x))
            os.makedirs(self.place(x))
        self.assertEqual(self.run_it("backup"), 1, self.said)
        self.assertIn("its last backup has it", self.said)

    def test_an_app_whose_second_folder_never_was_there_is_backed_up(self):
        """Left out and said, as before: its run failed every night for a folder nobody ever had."""
        self.machine().put("monday", "FROZEN")
        for x in self.parts["BULK", "paperless"]:
            shutil.rmtree(self.place(x), ignore_errors=True)
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertIn("left out", self.said)
        self.put("tuesday", "FROZEN")
        self.assertEqual(self.run_it("restore", "paperless"), 0, self.said)
        self.assertEqual(self.read("FROZEN", "paperless"), "monday", self.said)

    def test_an_app_that_never_had_a_whole_backup_is_listed(self):
        self.machine().put("monday")
        self.wrong("partial paperless,bulk open /data/x: input/output error")
        self.assertEqual(self.run_it("backup"), 1, self.said)
        self.wrong()
        self.assertEqual(self.run_it("snapshots", "--json"), 0, self.said)
        got = [(x["tags"][0], x["hostname"]) for x in json.loads(self.said.split("\t", 1)[1])]
        self.assertEqual({h for m, h in got if m == "paperless"}, {"sh3.home.pending"}, self.said)
        self.assertEqual({h for m, h in got if m == "vault"}, {"sh3.home"}, self.said)         # (its pending ones are not a second line)
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertEqual(self.run_it("snapshots", "--json"), 0, self.said)
        self.assertEqual({x["hostname"] for x in json.loads(self.said.split("\t", 1)[1])}, {"sh3.home"}, self.said)

    def test_the_list_names_an_app_whose_name_the_machine_has_too(self):
        """Its only copy, of a run that did not go through, was left out: the machine's name in the others passed for it."""
        self.machine().put("monday")
        with open(self.script) as f:
            text = f.read()
        self.assertIn("\nHOST=sh3.home\n", text)
        with open(self.script, "w") as f:
            f.write(text.replace("\nHOST=sh3.home\n", "\nHOST=paperless\n"))
        self.wrong("partial paperless,bulk open /data/x: input/output error")
        self.assertEqual(self.run_it("backup"), 1, self.said)
        self.wrong()
        self.assertEqual(self.run_it("snapshots", "--json"), 0, self.said)
        got = {(x["tags"][0], x["hostname"]) for x in json.loads(self.said.split("\t", 1)[1])}
        self.assertIn(("paperless", "paperless.pending"), got, self.said)
        self.assertIn(("vault", "paperless"), got, self.said)

    def test_an_app_that_is_back_and_does_not_start_is_not_restored_again(self):
        """Its data is whole. The next automatic restore put last night's over what it, or a person, had written since."""
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.rebuilt()
        self.put("a fresh install")
        self.wrong("start " + self.parts["SERVICES", "paperless"][-1] + ".service")
        self.assertEqual(self.run_it("restore", "paperless"), 1, self.said)
        self.assertIn("paperless: could not start it", self.said)
        self.assertFalse(self.mark("not-back/paperless"))
        self.put("written since")
        self.wrong()
        self.service()
        self.assertEqual((self.read("FROZEN", "paperless"), self.read("BULK", "paperless")), ("written since", "written since"), self.said)

    def test_a_new_app_without_a_backup_does_not_keep_the_others_away(self):
        self.machine(modules=("vault",)).put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.machine()                                       # paperless is new: nothing of it is stored yet
        self.rebuilt()
        self.put("a fresh install")
        self.assertEqual(self.run_it("restore", "paperless", "vault"), 0, self.said)
        self.assertIn("nothing stored yet", self.said)
        self.assertEqual(self.read("BULK", "paperless"), "a fresh install")
        self.assertEqual(self.read("FROZEN", "vault"), "monday", self.said)

    # ---- a restore that breaks off -------------------------------------------------------------
    def test_an_app_whose_restore_broke_off_stays_down(self):
        """Half of its files there and started again, a Nextcloud tells every computer that the rest was deleted."""
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        mine, others = self.parts["SERVICES", "paperless"], self.parts["SERVICES", "vault"]
        self.wrong("restore paperless,bulk")
        self.assertEqual(self.run_it("restore", "vault", "paperless"), 1, self.said)
        up = [x.split()[1] for x in self.log() if x.startswith("started ")]
        self.assertEqual([s for s in mine if s in up], [], self.said)
        self.assertEqual([s for s in others if s not in up], [])
        self.assertTrue(self.mark("not-back/paperless"))
        self.assertEqual(self.run_it("backup"), 1, self.said)                   # and its half is not stored over the good ones
        self.assertFalse([x for x in self.log() if x.startswith("stored paperless")][2:])
        self.wrong()
        self.assertEqual(self.run_it("restore", "paperless"), 0, self.said)     # tried again: back, and up
        up = [x.split()[1] for x in self.log() if x.startswith("started ")]
        self.assertEqual([s for s in mine if s not in up], [])
        self.assertEqual((self.mark("not-back/paperless"), self.run_it("backup")), (False, 0), self.said)

    def test_a_second_try_leaves_alone_what_came_back_at_the_first(self):
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.rebuilt()
        self.put("a fresh install")
        self.wrong("restore paperless,bulk")
        self.assertEqual(self.service(), 1, self.said)
        self.assertEqual(self.read("FROZEN", "vault"), "monday")
        self.put("used since")                                  # vault is up, and somebody works with it
        self.wrong()
        self.assertEqual(self.service(), 0, self.said)          # an hour later
        self.assertEqual((self.read("FROZEN", "vault"), self.read("BULK", "paperless")), ("used since", "monday"), self.said)

    def test_a_power_cut_while_the_next_app_comes_back(self):
        """An app that came back is written down before it starts: a power cut while the next one comes back leaves what was made
        with it since (a review, 25 Dec 2026)."""
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.rebuilt()
        self.put("a fresh install")
        self.wrong("kill paperless,bulk")
        self.assertNotEqual(self.service(), 0)
        self.assertEqual(self.read("FROZEN", "vault"), "monday")
        with open(os.path.join(self.place(self.parts["FROZEN", "vault"][0]), "data"), "w") as f:
            f.write("FROZEN of vault: used since")
        self.wrong()
        self.assertEqual(self.service(), 0, self.said)
        self.assertEqual((self.read("FROZEN", "vault"), self.read("BULK", "paperless")), ("used since", "monday"), self.said)

    def test_a_power_cut_at_the_end_of_the_restore(self):
        """The mark that the machine is whole again comes before its list of what came back goes."""
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.rebuilt()
        self.put("a fresh install")
        cut = os.path.join(self.tmp, "cut.sh")
        with open(cut, "w") as f:
            f.write('set -T; trap \'[[ $BASH_COMMAND != "touch \\"\\$DIR/restored\\""* ]] || kill -9 $$\' DEBUG\n')
        self.env = {"BASH_ENV": cut}
        self.assertNotEqual(self.service(), 0)
        self.assertFalse(self.mark("restored"))
        self.env = {}
        self.put("used since")
        self.assertEqual(self.service(), 0, self.said)
        self.assertEqual({self.read(k, m) for (k, m), v in self.parts.items() if k in ("FROZEN", "BULK") and v}, {"used since"})

    def test_a_restore_that_did_not_begin_changes_nothing(self):
        """The server is asked what the snapshot holds and does not answer: nothing was touched, the app starts as it was."""
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.put("tuesday")
        for f in os.listdir(os.path.join(self.fake, "servers", "one.home", "sh3.home")):
            p = os.path.join(self.fake, "servers", "one.home", "sh3.home", f)
            with open(p) as fh:
                snap = json.load(fh)
            snap["paths"] = ["/somewhere/else"]
            with open(p, "w") as fh:
                json.dump(snap, fh)
        self.assertEqual(self.run_it("restore", "paperless"), 1, self.said)
        self.assertEqual((self.read("FROZEN", "paperless"), self.mark("not-back/paperless")), ("tuesday", False))
        self.assertFalse([x for x in self.log() if "stop" in x])            # not even stopped

    def test_an_app_that_left_while_it_was_kept_down_leaves_nothing_behind(self):
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.wrong("restore paperless,bulk")
        self.assertEqual(self.run_it("restore", "paperless"), 1)
        self.assertTrue(os.path.exists(os.path.join(self.fake, "masked-kn-paperless")))
        self.wrong()
        with open(self.script) as f:
            gone = "\n".join(x for x in f.read().splitlines() if "[paperless]=" not in x).replace("MODULES=(reverse-proxy vault paperless)", "MODULES=(reverse-proxy vault)")
        with open(self.script, "w") as f:
            f.write(gone)
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertFalse(os.path.exists(os.path.join(self.fake, "masked-kn-paperless")))

    def boot(self):
        """The machine starts again: every unit that is not masked."""
        env = dict(os.environ, FAKE=self.fake, STACK=" ".join(sorted({s for (k, _m), v in self.parts.items() if k == "SERVICES" for s in v})))
        subprocess.run([os.path.join(self.fake, "bin", "systemctl"), "start", "kiwi-stack.target"], env=env, check=True)

    def up(self, m):
        with open(os.path.join(self.fake, "containers.json")) as f:
            now = json.load(f)
        return {now.get(s, "running") for s in self.parts["SERVICES", m]}

    def test_a_power_cut_before_unmask_leaves_only_the_persons_masks(self):
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        units = self.parts["SERVICES", "paperless"]
        masks = [os.path.join(self.fake, "masked-" + s) for s in units]
        open(masks[-1], "w").close()                            # already masked before the restore
        self.wrong("kill-unmask")
        self.assertEqual(self.run_it("restore", "paperless"), -9, self.said)
        self.assertFalse(self.mark("not-back/paperless"))
        self.assertTrue(all(os.path.exists(p) for p in masks))
        self.wrong()
        self.put("written since")
        self.boot()
        self.assertEqual(self.up("paperless"), {"stopped"})
        self.assertIsNone(self.service())                        # the next backup is not due yet, and still they come up
        self.assertEqual([p for p in masks if os.path.exists(p)], masks[-1:])
        self.assertEqual(self.read("BULK", "paperless"), "written since")
        self.assertEqual(self.up("paperless"), {"running", "stopped"})
        open(masks[0], "w").close()                             # a person masks it later
        self.assertIsNone(self.service())
        self.assertTrue(os.path.exists(masks[0]))

    def test_a_restore_leaves_a_masked_service_alone_and_says_no_fault(self):
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        mask = os.path.join(self.fake, "masked-" + self.parts["SERVICES", "paperless"][-1])
        open(mask, "w").close()
        self.assertEqual(self.run_it("restore", "paperless"), 0, self.said)
        self.assertTrue(os.path.exists(mask))
        self.wrong("restore paperless,bulk")
        self.assertEqual(self.run_it("restore", "paperless"), 1, self.said)
        self.assertEqual(self.run_it("start-anyway", "paperless"), 0, self.said)
        self.assertTrue(os.path.exists(mask))

    def test_a_mark_from_before_the_list_of_masks_lets_every_service_up(self):
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.wrong("restore paperless,bulk")
        self.assertEqual(self.run_it("restore", "paperless"), 1, self.said)
        units = self.parts["SERVICES", "paperless"]
        masks = [os.path.join(self.fake, "masked-" + s) for s in units]
        self.assertTrue(all(os.path.exists(p) for p in masks))
        lists = [f for f in glob.glob(self.tmp + "/**/not-back/.paperless.unmask", recursive=True)]
        self.assertEqual(len(lists), 1)
        os.remove(lists[0])
        self.wrong()
        self.assertEqual(self.run_it("restore", "paperless"), 0, self.said)
        self.assertFalse([p for p in masks if os.path.exists(p)])
        self.assertEqual(self.up("paperless"), {"running"})

    def test_a_mask_until_the_next_start_is_none_that_holds_a_half_restore_down(self):
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        unit = self.parts["SERVICES", "paperless"][0]
        self.wrong("runtime " + unit, "restore paperless,bulk")
        self.assertEqual(self.run_it("restore", "paperless"), 1, self.said)
        self.assertTrue(os.path.exists(os.path.join(self.fake, "masked-" + unit)))
        self.wrong("runtime " + unit)
        self.assertEqual(self.run_it("restore", "paperless"), 0, self.said)
        self.assertFalse(os.path.exists(os.path.join(self.fake, "masked-" + unit)))

    def test_a_start_that_failed_after_the_power_cut_is_tried_again(self):
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.wrong("kill-unmask")
        self.assertEqual(self.run_it("restore", "paperless"), -9, self.said)
        self.boot()
        self.wrong("start %s.service" % self.parts["SERVICES", "paperless"][0])
        self.service()
        self.assertTrue(self.mark("not-back/.paperless.unmask"))
        self.assertIn("stopped", self.up("paperless"))
        self.wrong()
        self.service()
        self.assertEqual((self.up("paperless"), self.mark("not-back/.paperless.unmask")), ({"running"}, False))

    def test_a_try_from_another_machine_that_never_began_leaves_the_first_as_it_was(self):
        """Its machine's name stayed: the restore that had begun was refused as one of an app that moves here."""
        self.machine().put("monday")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.other("m1.home", "newer")
        self.wrong("restore paperless,bulk")
        self.assertEqual(self.run_it("restore", "paperless"), 1, self.said)
        with open(self.fake + "/bin/sync") as f:
            real = f.read()
        with open(self.fake + "/bin/sync", "w") as f:           # the disk is full at the second of the two notes
            f.write(real.split("\n")[0] + '\ncase $* in *.paperless.new) echo x >> "$FAKE/notes"; [ "$(grep -c . "$FAKE/notes")" != 3 ] || exit 1 ;; esac\n'
                    + "\n".join(real.split("\n")[1:]))
        self.wrong()
        self.assertEqual(self.run_it("restore", "--from", "m1.home", "paperless", stdin=self.ENV), 1, self.said)
        self.assertFalse(self.mark("not-back/.paperless.from"), self.said)
        with open(self.fake + "/bin/sync", "w") as f:
            f.write(real)
        self.assertEqual(self.run_it("restore", "paperless"), 0, self.said)
        self.assertEqual(self.read("BULK", "paperless"), "monday")

    def test_a_named_restore_leaves_an_interrupted_move_to_its_source(self):
        self.machine().put("older")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.other("m1.home", "newer")
        self.wrong("restore paperless,bulk")
        self.assertEqual(self.run_it("restore", "--from", "m1.home", "paperless", stdin=self.ENV), 1, self.said)
        self.wrong()
        self.assertEqual(self.run_it("restore", "paperless"), 1, self.said)
        self.assertEqual((self.read("FROZEN", "paperless"), self.up("paperless")), ("newer", {"stopped"}))
        self.assertTrue(self.mark("not-back/.paperless.from"))
        self.assertEqual(self.run_it("restore", "--from", "m1.home", "paperless", stdin=self.ENV), 0, self.said)
        self.assertEqual(self.read("BULK", "paperless"), "newer")

    def test_a_power_cut_in_the_middle_leaves_it_down(self):
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.put("tuesday")
        self.wrong("kill paperless,bulk")
        self.assertNotEqual(self.run_it("restore", "paperless"), 0)
        self.wrong()
        self.boot()
        self.assertEqual((self.up("paperless"), self.up("vault")), ({"stopped"}, {"running"}))
        n = len([x for x in self.log() if x.startswith("stored paperless")])
        self.assertEqual(self.run_it("backup"), 1, self.said)
        self.assertEqual(len([x for x in self.log() if x.startswith("stored paperless")]), n)
        self.assertEqual(self.run_it("restore", "paperless"), 0, self.said)
        self.assertEqual((self.up("paperless"), self.read("BULK", "paperless")), ({"running"}, "monday"))

    def test_where_it_cannot_be_marked_nothing_is_restored(self):
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.put("tuesday")
        with open(os.path.join(self.docker, "kiwi", "backup", "not-back"), "w"):         # (no folder can be made there: as on a full disk)
            pass
        self.assertEqual(self.run_it("restore", "paperless"), 1, self.said)
        self.assertEqual((self.read("FROZEN", "paperless"), self.up("paperless")), ("tuesday", {"running"}), self.said)

    def test_a_folder_that_was_moved_is_found_out_before_anything_is_touched(self):
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        with open(self.script) as f:
            s = f.read()
        for m in self.parts["BULK", "paperless"]:
            s = s.replace(m, m.replace("kn-paperless", "kn-paperless-new"))
        with open(self.script, "w") as f:
            f.write(s)
        self.put("tuesday")
        self.assertEqual(self.run_it("restore", "paperless"), 1, self.said)
        self.assertEqual((self.read("FROZEN", "paperless"), self.up("paperless"), self.mark("not-back/paperless")), ("tuesday", {"running"}, False), self.said)

    # ---- whose data is the newest --------------------------------------------------------------
    def other(self, host, text):
        """The same apps' backups as another machine made them, a moment ago."""
        s = os.path.join(self.fake, "servers", "one.home")
        shutil.copytree(os.path.join(s, "sh3.home"), os.path.join(s, host))
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        for f in os.listdir(os.path.join(s, host)):
            p = os.path.join(s, host, f)
            with open(p) as fh:
                d = json.load(fh)
            d.update(hostname=d["hostname"].replace("sh3.home", host), time=stamp,
                     files={k: v.split(": ")[0] + ": " + text for k, v in d["files"].items()})
            with open(p, "w") as fh:
                json.dump(d, fh)

    ENV = "RESTIC_PASSWORD=x\nRESTIC_REST_PASSWORD=y\n"

    def test_an_app_that_moved_to_a_rebuilt_machine_is_not_overwritten_with_its_old_self(self):
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)          # it ran here once
        self.other("m1.home", "a week later")
        self.rebuilt()
        self.put("a fresh install")
        self.assertEqual(self.run_it("restore", "--from", "m1.home", "--after", str(int(time.time()) - 3600), "paperless", stdin=self.ENV), 0, self.said)
        self.assertEqual(self.read("BULK", "paperless"), "a week later")
        self.assertEqual(self.service(), 0, self.said)          # the night after: the others come back, this one stays
        self.assertEqual((self.read("FROZEN", "paperless"), self.read("BULK", "paperless"), self.read("FROZEN", "vault")),
                         ("a week later", "a week later", "monday"), self.said)

    def test_a_move_that_broke_off_does_not_point_at_the_older_copy(self):
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.other("m1.home", "a week later")
        self.wrong("restore paperless,bulk")
        self.assertEqual(self.run_it("restore", "--from", "m1.home", "paperless", stdin=self.ENV), 1, self.said)
        self.assertIn("Its data is still on m1.home", self.said)
        source = os.path.join(self.docker, "kiwi", "backup", "not-back", ".paperless.from")
        with open(source) as f:                                 # (kiwi-server's Restore again reads whose backups it takes)
            self.assertEqual(f.read(), "m1.home\n")
        self.wrong()
        self.assertEqual(self.run_it("restore", "--from", "m1.home", "paperless", stdin=self.ENV), 0, self.said)
        self.assertEqual((self.read("BULK", "paperless"), os.path.exists(source)), ("a week later", False))

    def test_a_move_takes_every_part_or_nothing(self):
        """A move takes every part of the app from the backup made after it stopped, or nothing (a review, 25 Dec 2026)."""
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.other("m1.home", "a week later")
        d = os.path.join(self.fake, "servers", "one.home", "m1.home")
        for f in os.listdir(d):
            with open(os.path.join(d, f)) as fh:
                if json.load(fh)["tags"][:2] == ["paperless", "bulk"]:
                    os.remove(os.path.join(d, f))
        self.put("tuesday")
        self.assertEqual(self.run_it("restore", "--from", "m1.home", "--after", str(int(time.time()) - 3600), "paperless", stdin=self.ENV), 1, self.said)
        self.assertIn("nothing was restored", self.said)
        self.assertEqual((self.read("FROZEN", "paperless"), self.read("BULK", "paperless")), ("tuesday", "tuesday"))

    def test_a_rebuilt_machine_does_not_fill_it_with_the_older_copy(self):
        """The nightly run of a machine that restores what it had: not the app that was moving here when it broke off."""
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.other("m1.home", "a week later")
        self.rebuilt()
        self.put("a fresh install")
        self.wrong("restore paperless,bulk")
        self.assertEqual(self.run_it("restore", "--from", "m1.home", "paperless", stdin=self.ENV), 1, self.said)
        self.wrong()
        self.assertEqual(self.service(), 1, self.said)                      # (nothing is backed up while it is not whole)
        self.assertIn("paperless stays down: it was moving here, and its data is on m1.home", self.said)
        self.assertNotEqual(self.read("BULK", "paperless"), "monday")
        self.assertTrue(self.mark("not-back/paperless"))
        self.assertEqual(self.read("FROZEN", "vault"), "monday")            # the others are back

    def test_no_message_names_the_command_that_takes_the_older_copy(self):
        """An app that was moving here: `kiwi-stack restore` would put this machine's own copy of it in, from before the move."""
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.other("m1.home", "a week later")
        self.wrong("restore paperless,bulk")
        self.assertEqual(self.run_it("restore", "--from", "m1.home", "paperless", stdin=self.ENV), 1, self.said)
        self.wrong()
        self.assertEqual(self.run_it("backup"), 1, self.said)
        self.assertIn("paperless: its last restore broke off", self.said)
        self.assertIn("its data is on m1.home", self.said)
        self.assertNotIn("kiwi-stack restore paperless", self.said)
        self.rebuilt()                                          # the same on a machine that is not whole yet
        self.put("a fresh install")
        self.wrong("restore paperless,bulk")
        self.assertEqual(self.run_it("restore", "--from", "m1.home", "paperless", stdin=self.ENV), 1, self.said)
        self.wrong()
        self.assertEqual(self.service(), 1, self.said)
        self.assertIn("not whole yet", self.said)
        self.assertNotRegex(self.said, r"kiwi-stack restore [a-z -]*paperless")
        with open(os.path.join(self.docker, "kiwi", "backup", "held")) as f:
            self.assertIn("m1.home", f.read())

    def test_a_power_cut_before_the_mark_holds_nothing_up(self):
        """The machine it was moving from is written down first: without the mark nothing of the app was touched yet."""
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.other("m1.home", "a week later")
        self.rebuilt()
        self.put("a fresh install")
        os.makedirs(os.path.join(self.docker, "kiwi", "backup", "not-back"))
        with open(os.path.join(self.docker, "kiwi", "backup", "not-back", ".paperless.from"), "w") as f:
            f.write("m1.home\n")
        self.assertEqual(self.service(), 0, self.said)
        self.assertEqual((self.read("BULK", "paperless"), self.read("FROZEN", "vault")), ("monday", "monday"), self.said)
        self.assertFalse(self.mark("not-back/.paperless.from"))

    def test_a_second_try_that_cannot_be_marked_leaves_the_mark_of_the_first(self):
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.other("m1.home", "a week later")
        self.wrong("restore paperless,bulk")
        self.assertEqual(self.run_it("restore", "--from", "m1.home", "paperless", stdin=self.ENV), 1, self.said)
        self.wrong()
        os.makedirs(os.path.join(self.docker, "kiwi", "backup", "not-back", ".paperless.new"))          # (no file can be written: a full disk)
        self.assertEqual(self.run_it("restore", "--from", "m1.home", "paperless", stdin=self.ENV), 1, self.said)
        self.assertIn("could not be marked", self.said)
        self.assertEqual((self.mark("not-back/paperless"), self.mark("not-back/.paperless.from")), (True, True))
        self.assertEqual(self.run_it("restore", "paperless"), 1, self.said)                              # (nor by its own copy)
        self.assertEqual((self.mark("not-back/paperless"), self.mark("not-back/.paperless.from")), (True, True))

    def test_who_starts_it_anyway_keeps_what_they_do_with_it(self):
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.rebuilt()
        self.put("a fresh install")
        self.wrong("restore paperless,bulk")
        self.assertEqual(self.service(), 1, self.said)
        self.assertEqual(self.run_it("start-anyway", "paperless"), 0, self.said)
        self.put("a day's work")
        self.wrong()
        self.assertEqual(self.service(), 0, self.said)
        self.assertEqual(self.read("BULK", "paperless"), "a day's work", self.said)

    def test_a_first_run_that_was_not_whole_is_no_rebuilt_machine(self):
        """An hour later it took its own first snapshots for those of a lost self, and put them over what was made since."""
        for what in ("partial paperless,bulk open /data/x: permission denied", "backup paperless,bulk"):
            shutil.rmtree(os.path.join(self.fake, "servers"), ignore_errors=True)
            self.machine()
            self.rebuilt()
            self.put("monday")
            self.wrong(what)
            self.assertEqual(self.service(), 1, self.said)
            self.put("used since")
            self.wrong()
            self.assertEqual(self.service(), 0, self.said)
            self.assertEqual(self.read("BULK", "paperless"), "used since", self.said)

    def test_a_server_without_a_repository_holds_nothing_up(self):
        self.machine(server="", servers=["https://one.home", "https://two.home"]).put("monday")
        self.assertEqual(self.service(), 0, self.said)
        shutil.rmtree(os.path.join(self.fake, "servers", "two.home"))                   # rebuilt, and empty
        self.rebuilt()
        self.put("a fresh install")
        self.assertEqual(self.service(), 0, self.said)
        self.assertEqual(self.read("BULK", "paperless"), "monday", self.said)
        self.assertEqual(sorted({x.split("/")[0] for x in self.stored()}), ["one.home", "two.home"])

    def test_the_server_that_is_silent_is_named(self):
        self.machine(server="", servers=["https://one.home", "https://two.home"]).put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.wrong("down two.home")
        self.assertEqual(self.run_it("restore", "vault"), 1)
        self.assertIn("the backup server two.home did not answer", self.said)

    def test_a_success_from_the_future_does_not_end_the_backups(self):
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.assertEqual(self.run_it("due"), 1)
        t = time.time() + 400 * 86400
        os.utime(os.path.join(self.docker, "kiwi", "backup", "last-success"), (t, t))
        self.assertEqual(self.run_it("due"), 0, self.said)

    def test_a_person_may_start_it_all_the_same(self):
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.wrong("restore paperless,bulk")
        self.assertEqual(self.run_it("restore", "paperless"), 1)
        self.assertEqual(self.run_it("start-anyway", "paperless"), 0, self.said)
        up = [x.split()[1] for x in self.log() if x.startswith("started ")]
        self.assertEqual([s for s in self.parts["SERVICES", "paperless"] if s not in up], [])
        self.assertFalse(self.mark("not-back/paperless"))

    # ---- service secrets that are newer than the backup ----------------------------------------
    # ---- the recovery review of 27 Dec 2026 ------------------------------------------------------
    def test_a_move_stays_down_until_it_is_written_down_and_released(self):
        self.machine().put("older")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.other("m1.home", "newer")
        self.rebuilt()
        d = os.path.join(self.docker, "kiwi", "backup")
        source = os.path.join(d, "not-back", ".paperless.from")
        # Fail only the sync after removal, or one removal after the other has worked.
        with open(self.fake + "/bin/sync", "w") as f:
            f.write('#!/bin/bash\necho "sync $*" >> "$FAKE/log"\n! grep -qxF -- "sync $*" "$FAKE/fail"\n')
        with open(self.fake + "/bin/rm", "w") as f:
            f.write('#!/bin/bash\nfor a; do if [[ $a == */.paperless.from ]] && grep -qx rm "$FAKE/fail"; then exit 1; fi; done\nexec /bin/rm "$@"\n')
        os.chmod(self.fake + "/bin/rm", 0o755)
        for fail, step in (("sync %s/not-back" % d, "disk"), ("sync %s/came-back %s" % (d, d), "came-back"), ("rm", "mark"),
                           ("unmask kn-paperless.service", "unmask"), ("start kn-paperless.service", "start")):
            with self.subTest(fail=fail):
                self.wrong(fail)
                self.assertEqual(self.run_it("restore", "--from", "m1.home", "paperless", stdin=self.ENV), 1, self.said)
                self.assertRegex(self.said, "paperless.*" + step)
                self.boot()
                self.assertEqual((self.up("paperless"), self.mark("not-back/paperless")), ({"stopped"}, True))
                with open(source) as f:
                    self.assertEqual(f.read(), "m1.home\n")
                self.wrong()
                self.assertEqual(self.run_it("backup"), 1, self.said)
                self.assertFalse(self.mark("restored"))
                self.assertEqual(self.read("BULK", "paperless"), "newer")
        # A full disk can leave half a name at the end of the list. The next name must stand on its own.
        with open(d + "/came-back", "w") as f:
            f.write("vault\npaper")
        self.assertEqual(self.run_it("restore", "--from", "m1.home", "paperless", stdin=self.ENV), 0, self.said)
        self.assertEqual((self.up("paperless"), os.path.exists(source)), ({"running"}, False))
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertEqual(self.read("BULK", "paperless"), "newer")

    def test_start_anyway_must_record_the_app_before_it_starts(self):
        self.machine().put("older")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.other("m1.home", "newer")
        self.rebuilt()
        self.wrong("restore paperless,bulk")
        self.assertEqual(self.run_it("restore", "--from", "m1.home", "paperless", stdin=self.ENV), 1)
        self.put("kept")
        self.wrong("sync " + self.docker + "/kiwi/backup/came-back")
        self.assertEqual(self.run_it("start-anyway", "paperless"), 1, self.said)
        self.assertEqual((self.up("paperless"), self.mark("not-back/.paperless.from")), ({"stopped"}, True))
        self.wrong()
        self.assertEqual(self.run_it("start-anyway", "paperless"), 0, self.said)
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertEqual(self.read("BULK", "paperless"), "kept")

    def test_a_silent_server_does_not_hide_another_servers_backups(self):
        self.machine(servers=["https://two.home", "https://three.home"]).put("older")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.rebuilt()
        self.wrong("down one.home")
        os.remove(self.fake + "/log")
        self.assertEqual(self.run_it("backup"), 1, self.said)
        self.assertTrue(self.mark("held"))
        log = self.log()
        held = self.docker + "/kiwi/backup/held"
        self.assertLess(log.index("sync %s %s" % (held, os.path.dirname(held))), log.index("cat three.home"), log)
        self.assertFalse(any(x.startswith("restored ") for x in log))
        self.wrong()
        shutil.rmtree(self.fake + "/servers")
        self.assertEqual(self.run_it("backup"), 1, self.said)
        self.assertFalse(self.mark("own-history"))

    def test_an_open_mark_outweighs_newer_files_and_an_earlier_return(self):
        self.machine().put("whole")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.rebuilt()
        self.assertEqual(self.run_it("restore", "vault"), 0, self.said)
        self.wrong("restore vault,frozen")
        self.assertEqual(self.run_it("restore", "vault"), 1, self.said)
        self.put("half")
        newer = os.path.join(self.place(self.parts["FROZEN", "vault"][0]), "data")
        with open(self.script) as f:
            script = f.read()
        with open(self.script, "w") as f:
            f.write(script.replace('NOT_OVER[vault]=""', 'NOT_OVER[vault]="%s"' % newer))
        self.wrong()
        self.assertEqual(self.run_it("restore", "paperless"), 0, self.said)
        self.assertEqual((self.mark("restored"), self.mark("held")), (False, True))
        self.env["KIWI_RESTORE_ALL"] = "1"
        self.assertEqual(self.run_it("restore", "vault"), 0, self.said)
        self.assertEqual((self.mark("not-back/vault"), self.read("FROZEN", "vault")), (False, "whole"))
        self.env.clear()
        self.rebuilt()
        self.wrong("restore vault,frozen")
        self.assertEqual(self.run_it("restore", "vault"), 1, self.said)
        self.put("half")
        self.wrong()
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertEqual((self.mark("not-back/vault"), self.read("FROZEN", "vault")), (False, "whole"))

    def test_restore_all_never_takes_an_interrupted_moves_older_copy(self):
        self.machine().put("older")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.other("m1.home", "newer")
        self.rebuilt()
        self.wrong("restore paperless,bulk")
        self.assertEqual(self.run_it("restore", "--from", "m1.home", "paperless", stdin=self.ENV), 1)
        self.wrong()
        self.env["KIWI_RESTORE_ALL"] = "1"
        self.assertEqual(self.run_it("restore", "paperless"), 1, self.said)
        self.assertEqual((self.mark("not-back/.paperless.from"), self.read("FROZEN", "paperless")), (True, "newer"))

    def test_a_failed_backup_never_takes_the_place_of_a_good_one(self):
        self.machine().put("good")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        time.sleep(1.1)
        self.put("incomplete")
        self.wrong("partial paperless,bulk read /data/x: input/output error", "partial vault,frozen read /data/y: permission denied")
        self.assertEqual(self.run_it("backup"), 1, self.said)
        self.wrong()
        self.rebuilt()
        self.assertEqual(self.run_it("restore", "vault", "paperless"), 0, self.said)
        self.assertEqual((self.read("FROZEN", "vault"), self.read("BULK", "paperless"), self.read("FROZEN", "paperless")), ("good",) * 3)
        # Restic keeps the newest of each host and set of tags. No failed part takes a good one's slot.
        groups = {}
        for path in self.stored():
            with open(os.path.join(self.fake, "servers", path)) as f:
                s = json.load(f)
            key = s["hostname"], tuple(sorted(s["tags"]))
            groups.setdefault(key, set()).update(x.split(": ")[-1] for x in s["files"].values() if ": " in x)
        self.assertFalse(any("incomplete" in values for (host, tags), values in groups.items() if host == "sh3.home"), groups)

    def test_a_probe_error_does_not_initialize_an_existing_repository(self):
        self.machine(servers=["https://two.home"]).put("good")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertIn("init one.home", self.log())
        os.remove(self.fake + "/log")
        self.wrong("probe one.home")
        self.assertEqual(self.run_it("backup"), 1, self.said)
        self.assertNotIn("init one.home", self.log())
        self.assertIn("stored at two.home", self.said)

    def test_a_server_that_does_not_answer_is_no_new_history(self):
        """Rebuilt while its backup server did not answer, and the network had no word of its backups: the first run called
        it a new machine (own-history), and once the server answered its empty apps were the newest backups."""
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.rebuilt()
        self.put("a fresh install")
        self.wrong("down one.home")
        self.assertNotEqual(self.service(), 0, self.said)
        self.assertFalse(self.mark("own-history"), self.said)
        self.assertIn("did not say what it holds", self.said)
        self.wrong()
        self.assertEqual(self.service(), 0, self.said)
        self.assertEqual((self.read("FROZEN", "vault"), self.read("BULK", "paperless")), ("monday", "monday"), self.said)

    def test_restore_all_by_hand_leaves_what_came_another_way(self):
        """kiwi-server's Restore all names the apps: the machine keeps one whose data came another way and is newer (not_over:
        the control node's network data), as its own restore after a rebuild does."""
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.put("tuesday")
        newer = os.path.join(self.tmp, "network-data")
        with open(newer, "w"):
            pass
        with open(self.script) as f:
            script = f.read()
        self.assertIn('NOT_OVER[vault]=""', script)
        with open(self.script, "w") as f:
            f.write(script.replace('NOT_OVER[vault]=""', 'NOT_OVER[vault]="%s"' % newer))
        self.env["KIWI_RESTORE_ALL"] = "1"
        self.assertEqual(self.run_it("restore", "vault", "paperless"), 0, self.said)
        self.assertIn("vault is left as it is", self.said)
        self.assertEqual((self.read("FROZEN", "vault"), self.read("FROZEN", "paperless")), ("tuesday", "monday"))
        del self.env["KIWI_RESTORE_ALL"]
        self.assertEqual(self.run_it("restore", "vault"), 0, self.said)        # by its name it is restored
        self.assertEqual(self.read("FROZEN", "vault"), "monday")

    def test_only_a_whole_cluster_dump_is_whole(self):
        self.machine()
        with open(self.script) as f:
            func = re.search(r"^dump_whole\(\) \{.*?^\}$", f.read(), re.S | re.M).group(0)
        head, end = "-- PostgreSQL database cluster dump\n", "-- PostgreSQL database cluster dump complete\n"

        def whole(name, text):
            return subprocess.run(["bash", "-c", func + '\ndump_whole "$1"', "x", name], input=text, text=True).returncode
        for text in ("an error, not a dump\n", head + "SET x;\n", end, end + head):
            self.assertEqual(whole("pg_dumpall.sql", text), 1, text)
        self.assertEqual(whole("pg_dumpall.sql", head + "SET x;\n" + end), 0)
        self.assertEqual(whole("other.sql", "SELECT 1;\n"), 0)                 # (another kind of dump: as before)

    def test_a_second_try_whose_units_cannot_be_masked_keeps_the_mark_of_the_first(self):
        """The mark of the first try went with the failed mask: its app, with half of its data, could start."""
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.wrong("restore paperless,bulk")
        self.assertEqual(self.run_it("restore", "paperless"), 1, self.said)
        self.assertTrue(self.mark("not-back/paperless"))
        self.wrong("mask")
        self.assertEqual(self.run_it("restore", "paperless"), 1, self.said)
        self.assertTrue(self.mark("not-back/paperless"), self.said)
        self.assertEqual(self.run_it("backup"), 1, self.said)                   # and its half is still not stored

    def test_the_mark_and_what_came_back_reach_the_disk_in_turn(self):
        """The mark's name before the first file is put back; what came back before the mark goes, and the mark gone before the
        app starts: a power cut leaves neither an app unmarked on half of its data nor a mark over new work."""
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.rebuilt()      # (a machine with a history of its own keeps no list of what came back)
        os.remove(os.path.join(self.fake, "log"))
        self.assertEqual(self.run_it("restore", "paperless"), 0, self.said)
        d = os.path.join(self.docker, "kiwi", "backup")
        log = self.log()
        marked = log.index("sync %s/not-back %s" % (d, d))
        put = [i for i, x in enumerate(log) if x.startswith("restored paperless")]
        flushed = [i for i, x in enumerate(log) if x.startswith("sync -f ")]
        up = log.index("sync %s/not-back" % d)
        started = min(i for i, x in enumerate(log) if x.startswith("started "))
        self.assertTrue(put and flushed, log)
        self.assertLess(marked, min(put))
        for i, kind in enumerate(("FROZEN", "BULK")):
            for mount in self.parts[kind, "paperless"]:
                self.assertIn("sync -f " + self.place(mount), log[put[i] + 1:up], log)
        recorded = log.index("sync %s/came-back %s" % (d, d))
        self.assertLess(max(flushed), recorded)
        self.assertLess(recorded, up)
        self.assertLess(up, started)

    def test_what_cannot_be_written_to_the_disk_stays_down(self):
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        self.wrong("sync -f")
        self.assertEqual(self.run_it("restore", "paperless"), 1, self.said)
        self.assertIn("could not be written to the disk", self.said)
        self.assertTrue(self.mark("not-back/paperless"))
        up = [x.split()[1] for x in self.log() if x.startswith("started ")]
        self.assertEqual([s for s in self.parts["SERVICES", "paperless"] if s in up], [])

    def last_weeks_results(self):
        p = os.path.join(self.docker, "kiwi", "backup", "restore-test")
        with open(p, "w") as f:                                 # (last week's: both passed)
            f.write("1 vault ok 0 1 a server 1 1 restored -\n1 paperless ok 0 1 a,b server 1 1 restored whole\n")
        return p

    def test_a_server_that_does_not_answer_during_the_test_is_written_down(self):
        """It said so and left last week's pass standing: the report saw a tested backup."""
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        p = self.last_weeks_results()
        self.wrong("hiccup")
        self.assertEqual(self.run_it("restore-test"), 2, self.said)
        with open(p) as f:
            self.assertEqual(len([x for x in f.read().splitlines() if " failed " in x and "did not answer" in x]), 1, self.said)
        # Both parts were looked up, and neither was there. Only the second lookup inside unpaired fails.
        shutil.rmtree(os.path.join(self.fake, "servers", "one.home", "sh3.home"))
        os.makedirs(os.path.join(self.fake, "servers", "one.home", "sh3.home"))
        self.wrong("lookup 4")
        self.assertEqual(self.run_it("restore-test", "paperless"), 2, self.said)
        with open(p) as f:
            self.assertRegex(f.read(), "paperless failed .*did not answer")

    def test_a_test_result_that_cannot_be_written_fails_the_test(self):
        self.machine().put("monday")
        self.assertEqual(self.service(), 0, self.said)
        os.makedirs(self.last_weeks_results() + ".new")                      # (nothing can be written there: a full disk, say)
        self.wrong("down one.home")
        self.assertEqual(self.run_it("restore-test"), 1, self.said)
        self.assertIn("could not be written", self.said)

    def given(self, n, known=True, **more):
        """The machine with service secrets number n, as an apply brings them: with those from before, when the network knows them."""
        self.older = {k: ["%s-%d" % (w, x) for x in range(n - 1, 0, -1)] for k, w in (("db_password", "db"), ("admin_password", "admin"))
                      } if known else {}
        self.machine(paperless={"db_password": "db-%d" % n, "admin_password": "admin-%d" % n}, **more)
        with open(os.path.join(self.fake, "db"), "w") as f:
            f.write("db-%d" % n)
        return self

    def app(self, **has):
        """What Paperless's database holds: its own password and its admin's."""
        p = os.path.join(self.fake, "volumes", "paperless_db", "passwords")
        if has:
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                json.dump(has, f)
        with open(p) as f:
            return json.load(f)

    NOW = {"db": "db-2", "admin": "admin-2"}

    def rotated(self):
        """A backup with the first secrets, then a rotation: the app and the machine have the second ones."""
        self.given(1).put("monday")
        self.app(db="db-1", admin="admin-1")
        self.assertEqual(self.run_it("set-secrets"), 0, self.said)
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.given(2).app(**self.NOW)
        self.assertEqual(self.run_it("set-secrets"), 0, self.said)

    def test_an_app_from_before_a_rotation_gets_the_secrets_in_force(self):
        self.rotated()
        self.assertEqual(self.run_it("restore", "paperless"), 0, self.said)
        self.assertEqual((self.app(), self.read("BULK", "paperless")), (self.NOW, "monday"), self.said)
        self.assertNotRegex(self.said, "(db|admin)-[12]")               # no value in what it says
        n = len([x for x in self.log() if x.startswith("set ")])
        self.assertEqual(self.run_it("set-secrets"), 0, self.said)      # done: nothing is set again at the next start
        self.assertEqual(len([x for x in self.log() if x.startswith("set ")]), n)

    def test_a_backup_holds_no_password(self):
        """What it says about the secrets is a sum of the one the data has, which differs from app to app and key to key."""
        self.rotated()
        self.assertEqual(self.run_it("backup"), 0, self.said)
        said = []
        for d, _dirs, files in os.walk(os.path.join(self.fake, "servers")):
            for f in files:
                with open(os.path.join(d, f)) as fh:
                    said += [v for k, v in json.load(fh)["files"].items() if k.endswith("/holds/paperless/secrets")]
        self.assertEqual(len(set(said)), 2)
        for text in said:
            lines = [x.split() for x in text.splitlines()]
            self.assertEqual([k for k, _v in lines], ["admin_password", "db_password"])
            self.assertTrue(all(re.fullmatch("[0-9a-f]{32}", v) for _k, v in lines), text)
        self.assertEqual(len({v for text in said for v in text.split()[1::2]}), 4)
        given = os.path.join(self.docker, "kiwi", "backup", "secrets")
        self.assertNotIn(given, " ".join(" ".join(x) for k, x in self.parts.items() if k[0] in ("BULK", "FROZEN")))

    def test_a_restore_with_the_same_secrets_sets_nothing(self):
        self.given(1).put("monday")
        self.app(db="db-1", admin="admin-1")
        self.assertEqual(self.service(), 0, self.said)
        self.assertEqual(self.run_it("restore", "vault", "paperless"), 0, self.said)
        self.assertEqual([x for x in self.log() if x.startswith("set ")], [])

    def test_a_rebuilt_machine_from_before_a_rotation(self):
        self.rotated()
        self.rebuilt()
        self.given(2).put("a fresh install")
        self.app(**self.NOW)
        self.assertEqual(self.service(), 0, self.said)
        self.assertEqual((self.app(), self.read("BULK", "paperless")), (self.NOW, "monday"), self.said)

    def test_an_app_that_moved_here_with_backups_from_before_a_rotation(self):
        self.given(1, name="m1").put("monday")
        self.app(db="db-1", admin="admin-1")
        self.assertEqual(self.service(), 0, self.said)
        # (a move finds the folders at the same paths on both machines)
        d = os.path.join(self.fake, "servers", "one.home")
        host, = os.listdir(d)
        old = self.docker
        self.given(2).put("empty")
        self.app(**self.NOW)
        for f in os.listdir(os.path.join(d, host)):
            p = os.path.join(d, host, f)
            with open(p) as fh:
                text = fh.read()
            with open(p, "w") as fh:
                fh.write(text.replace(old, self.docker).replace(host, "m1.home"))
        os.rename(os.path.join(d, host), os.path.join(d, "m1.home"))
        self.assertEqual(self.run_it("restore", "--from", "m1.home", "paperless", stdin=self.ENV), 0, self.said)
        self.assertEqual((self.app(), self.read("BULK", "paperless")), (self.NOW, "monday"), self.said)

    def test_a_power_cut_while_the_secrets_are_set(self):
        for where, admin in (("kn-paperless-db", "admin-1"), ("kn-paperless", "admin-2")):
            self.rotated()
            self.wrong("kill-set " + where)
            with open(os.path.join(self.fake, "fail")) as gate:
                fcntl.flock(gate, fcntl.LOCK_EX)
                self.assertEqual(self.run_it("restore", "paperless"), -9, self.said)
                self.assertEqual(self.app(), {"db": "db-2", "admin": admin})
            # A power cut takes podman and timeout with it. Both inherit the lock, and set-secrets steps aside while it is held.
            subprocess.run(["flock", "-w", "5", os.path.join(self.docker, "kiwi", "backup", "lock"), "true"], check=True)
            n = len(self.log())
            self.wrong()
            self.assertEqual(self.run_it("set-secrets"), 0, self.said)          # the next start of the stack
            self.assertEqual((self.app(), self.read("BULK", "paperless")), (self.NOW, "monday"), self.said)
            self.assertIn("set kn-paperless", self.log()[n:])    # even when the cut came just after the admin's was set

    def test_a_power_cut_while_the_data_comes_back(self):
        self.rotated()
        self.wrong("kill paperless,frozen")
        self.assertEqual(self.run_it("restore", "paperless"), -9, self.said)
        self.wrong()
        self.assertEqual(self.run_it("set-secrets"), 0, self.said)              # (it stays down: nothing to set)
        self.assertTrue(self.mark("not-back/paperless"))
        self.assertEqual(self.run_it("restore", "paperless"), 0, self.said)     # started again
        self.assertEqual((self.app(), self.read("BULK", "paperless")), (self.NOW, "monday"), self.said)

    def test_an_app_that_takes_no_secret_now_gets_it_later(self):
        self.rotated()
        self.env["KIWI_SET_WAIT"] = "1"
        self.wrong("set kn-paperless-db")
        self.assertEqual(self.run_it("restore", "paperless"), 1, self.said)
        self.assertIn("paperless: not every service secret in force is set in it yet", self.said)
        self.assertEqual(self.read("BULK", "paperless"), "monday")
        self.assertEqual(self.run_it("set-secrets"), 0, self.said)              # (it never keeps the backup from running)
        self.wrong()
        self.assertTrue(self.mark("not-set"))                                   # kiwi-server shows which app waits
        self.assertEqual(self.run_it("backup"), 0, self.said)                   # a backup in between knows what the data holds
        self.assertEqual(self.run_it("set-secrets"), 0, self.said)
        self.assertEqual((self.app(), self.mark("not-set")), (self.NOW, False), self.said)

    def test_an_admin_with_a_password_of_their_own_keeps_it_and_is_named(self):
        self.given(1).put("monday")
        self.app(db="db-1", admin="admin-1")
        self.assertEqual(self.run_it("set-secrets"), 0, self.said)
        self.app(db="db-1", admin="their own")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.given(2)
        self.assertEqual(self.run_it("restore", "paperless"), 0, self.said)
        self.assertEqual(self.app(), {"db": "db-2", "admin": "their own"}, self.said)
        self.assertIn("paperless: its admin_password is none that the network had", self.said)
        self.assertEqual(self.left(), ["paperless admin_password unknown"])
        for _ in range(2):
            self.assertEqual(self.run_it("set-secrets"), 0, self.said)          # said once
            self.assertNotIn("none that the network had", self.said)
        self.assertEqual((self.left(), self.app()["admin"]), (["paperless admin_password unknown"], "their own"))

    def test_a_password_of_then_that_comes_back_is_named(self):
        """A person had given the admin another password when the backup was made, and the network's one was set in the app since."""
        self.given(1).put("monday")
        self.app(db="db-1", admin="admin-1")
        self.assertEqual(self.run_it("set-secrets"), 0, self.said)
        self.app(db="db-1", admin="of somebody who left")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.given(2).app(**self.NOW)
        self.assertEqual(self.run_it("set-secrets"), 0, self.said)
        self.assertFalse(self.mark("not-set"))
        self.assertEqual(self.run_it("restore", "paperless"), 0, self.said)
        self.assertEqual(self.left(), ["paperless admin_password unknown"])
        self.assertIn("Set the one the network shows in the app", self.said)
        self.app(**self.NOW)                                                    # a person does
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertFalse(self.mark("not-set"), self.said)

    def test_a_restore_that_meets_a_rotation(self):
        """The restore sets what the machine's files say; an apply that brings newer ones sets those."""
        self.rotated()
        self.assertEqual(self.run_it("restore", "paperless"), 0, self.said)
        self.given(3)
        self.assertEqual(self.run_it("set-secrets"), 0, self.said)
        self.assertEqual(self.app(), {"db": "db-3", "admin": "admin-3"}, self.said)

    def left(self):
        with open(os.path.join(self.docker, "kiwi", "backup", "not-set")) as f:
            return f.read().splitlines()

    def silent(self):
        """The copies there are do not say what they hold."""
        d = os.path.join(self.fake, "servers", "one.home")
        for host in os.listdir(d):
            for f in os.listdir(os.path.join(d, host)):
                with open(os.path.join(d, host, f)) as fh:
                    s = json.load(fh)
                s["paths"] = [x for x in s["paths"] if "/holds/" not in x]
                s["files"] = {k: v for k, v in s["files"].items() if "/holds/" not in k}
                with open(os.path.join(d, host, f), "w") as fh:
                    json.dump(s, fh)

    def test_a_copy_that_does_not_say_what_it_holds(self):
        self.rotated()
        self.silent()
        self.assertEqual(self.run_it("restore", "paperless"), 0, self.said)
        self.assertEqual((self.app(), self.mark("not-set")), (self.NOW, False), self.said)

    def test_an_admin_password_the_network_never_had_is_named_until_it_is_set(self):
        """The database takes the secret all the same. An app that waits is one thing, a password that nobody knows another."""
        self.rotated()
        self.silent()
        self.given(2, known=False)
        self.assertEqual(self.run_it("restore", "paperless"), 0, self.said)
        self.assertEqual(self.app(), {"db": "db-2", "admin": "admin-1"}, self.said)
        self.assertIn("paperless: its admin_password is none that the network had", self.said)
        self.assertEqual(self.said.count("none that the network had"), 1, self.said)
        self.assertEqual(self.left(), ["paperless admin_password unknown"])
        self.assertEqual(self.run_it("backup", "vault"), 0, self.said)          # (one that does not look at it)
        self.assertEqual(self.left(), ["paperless admin_password unknown"])
        self.assertEqual(self.run_it("set-secrets"), 0, self.said)
        self.assertEqual(self.left(), ["paperless admin_password unknown"])
        self.app(db="db-2", admin="admin-2")                                    # a person sets the one the network shows
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertFalse(self.mark("not-set"), self.said)

    def test_who_starts_it_anyway_gets_the_secrets_too(self):
        """Broken off while what says which secrets it has was taken away: not known, not "the ones in force"."""
        self.rotated()
        self.wrong("kill paperless,frozen")
        self.assertEqual(self.run_it("restore", "paperless"), -9, self.said)
        self.wrong()
        self.assertFalse(self.mark("holds/paperless/secrets"))
        self.app(db="db-1", admin="admin-1")                # (its database's files were through)
        self.assertEqual(self.run_it("start-anyway", "paperless"), 0, self.said)
        self.assertEqual((self.app(), self.mark("not-set")), (self.NOW, False), self.said)

    def test_an_apply_during_the_last_part_of_a_restore(self):
        """The apply's set-secrets finds the lock taken: the restore sets what is in force at its end."""
        self.rotated()
        self.env["NEXT"] = given = os.path.join(self.tmp, "given")
        os.makedirs(given)
        self.given(3)
        for p in (os.path.join(self.docker, "kiwi", "backup", "secrets"), os.path.join(self.fake, "db")):
            shutil.copy(p, given)
        self.given(2)
        with open(self.script) as f:
            script = f.read()
        a = "after_restore() {"
        self.assertEqual(script.count(a), 1)
        with open(self.script, "w") as f:       # (Nextcloud looks through its files there: minutes)
            f.write(script.replace(a, a + ' cp "$NEXT/secrets" "$DIR/secrets"; cp "$NEXT/db" "$FAKE/db"; bash "$0" set-secrets; '))
        self.assertEqual(self.run_it("restore", "paperless"), 0, self.said)
        self.assertEqual(self.app(), {"db": "db-3", "admin": "admin-3"}, self.said)

    def test_a_restore_that_touched_nothing_changes_nothing_of_it(self):
        """An admin with a password of their own, and a server that gives no data: nobody is asked for a password."""
        self.rotated()
        self.app(db="db-2", admin="their own")
        said = os.path.join(self.docker, "kiwi", "backup", "holds", "paperless", "secrets")
        with open(said) as f:
            before = f.read()
        self.wrong("looks 2")
        self.assertEqual(self.run_it("restore", "paperless"), 1, self.said)
        with open(said) as f:
            self.assertEqual((f.read(), self.mark("not-set")), (before, False), self.said)

    def test_what_is_written_down_is_roots_alone(self):
        self.rotated()
        d = os.path.join(self.docker, "kiwi", "backup", "holds")
        self.assertEqual({os.stat(os.path.join(d, *x)).st_mode & 0o777 for x in ((), ("paperless",))}, {0o700})
        self.assertEqual(os.stat(os.path.join(d, "paperless", "secrets")).st_mode & 0o777, 0o600)


# ---- Pi-hole's typed-in lists (backlog 581) ----------------------------------------------------
# A Pi-hole whose commands run for real, with a folder of its own for /etc/pihole: what the script has the container do is tried,
# and the zip it writes is read by python's zipfile. busybox's flock knows no -w. What goes wrong ($FAKE/fail): "pihole away" (no
# name is answered), "pihole export", "pihole short" (an export without its settings), "pihole term" (what asks for the export is ended);
# "pihole refuse", "pihole lists" (it refuses only the lists), "pihole gone" (the container goes away when only the settings are in),
# "pihole half" (the power goes there), "pihole typing" (somebody types while the import waits for the lock), "pihole fetch" (the power
# goes when the blocklists are asked for)
PIHOLE = r'''#!/usr/bin/env -S python3 -IS
import json, os, re, shutil, signal, sqlite3, sys, zipfile
F = os.environ["FAKE"]; P = F + "/etc-pihole"; me, a = os.path.basename(sys.argv[0]), sys.argv[1:]
def fails(what):
    return os.path.exists(F + "/fail") and what in open(F + "/fail").read().splitlines()
def items(text):    # {(section, key): its lines}
    out, section, key = {}, "", None
    for line in text.splitlines():
        if re.match(r"\[.*\]$", line): section, key = line, None
        elif re.match(r" *\w+ = ", line): key = (section, line.split(" = ")[0].strip()); out[key] = line
        elif key and re.match(r' *("|\])', line): out[key] += "\n" + line
    return out
def log(what): open(F + "/log", "a").write(what + "\n")
def end(what, sig=signal.SIGKILL): os.kill(int(open(F + "/exec-pid" if what == "sh" else os.environ["KIWI_RESTORING"] + ".pid").read()), sig)
if me == "sleep": sys.exit(0)
if me == "dig": sys.exit(9 if fails("pihole away") else 0)
if me == "flock":
    assert a[0] == "-n", "busybox: unrecognized option"
    if fails("pihole typing"): d = sqlite3.connect(P + "/gravity.db"); d.execute("insert into domainlist values ('while.waiting')"); d.commit()
    os.execv("/usr/bin/flock", ["flock"] + a)
if me == "pihole":
    assert a == ["-g"]; log("pihole -g")
    if fails("pihole fetch"): end("script")
    sys.exit(0)
if me == "unzip":
    z = zipfile.ZipFile(a[1])
    for n in a[2:]: z.extract(n)
    sys.exit(0)
if a[0] == "sqlite3":
    for row in sqlite3.connect(a[1]).execute(a[2]): print("|".join(map(str, row)))
elif a[0] == "--config":
    section, key = a[1].rsplit(".", 1)
    got = re.findall(r'^ *"(.*)",?$', items(open(P + "/pihole.toml").read()).get(("[%s]" % section, key), ""), re.M)
    print("[ %s ]" % ", ".join(got) if got else "[]")
elif a == ["--teleporter"]:
    print("5 FTLCONF environment variables found"); log("pihole exported")
    if fails("pihole export"): print("Failed to create Teleporter ZIP file"); sys.exit(1)
    with zipfile.ZipFile("pi-hole_x_teleporter.zip", "w", zipfile.ZIP_DEFLATED) as z:
        for n in ("pihole.toml", "gravity.db", "dhcp.leases", "pihole-FTL.db")[fails("pihole short"):]: z.write(P + "/" + n, "etc/pihole/" + n)
    if fails("pihole term"): end("sh", signal.SIGTERM)
elif a[0] == "--teleporter":
    z = zipfile.ZipFile(a[1]); assert z.testzip() is None and z.namelist() == ["etc/pihole/pihole.toml", "etc/pihole/gravity.db"], z.namelist()
    if fails("pihole refuse"): print("Failed to read Teleporter ZIP file"); sys.exit(1)
    now, new = items(open(P + "/pihole.toml").read()), items(z.read("etc/pihole/pihole.toml").decode())
    now.update({k: v for k, v in new.items() if "(env)" not in now.get(k, "")}); text = ""
    for s in dict.fromkeys(k[0] for k in now): text += "\n".join([s] + [v for k, v in now.items() if k[0] == s]) + "\n"
    open(P + "/pihole.toml", "w").write(text)
    if fails("pihole gone") or fails("pihole half"): end("sh")
    if fails("pihole half"): end("script")
    if fails("pihole gone") or fails("pihole half") or fails("pihole lists"): print("Failed to insert into disk database table"); sys.exit(1)
    open(P + "/gravity.db", "wb").write(z.read("etc/pihole/gravity.db")); log("pihole took it")
else: sys.exit("pihole-FTL: " + " ".join(a))
'''
TOML = """# Pi-hole configuration file (v6.9.1)
[dns]
  # Upstream DNS Servers
  upstreams = [
    "10.8.0.1#5335"
  ] ### CHANGED (env), default = []
  hosts = [%s] ### CHANGED, default = []
  cnameRecords = []
  dnssec = %s
  listeningMode = "ALL" ### CHANGED (env), default = "LOCAL"
[dhcp]
  hosts = []
[webserver.api]
  # API password hash
  pwhash = "$BALLOON-SHA256$the-password" ### CHANGED, default = ""
  totp_secret = "%s"
  app_pwhash = ""
"""


class PiholeLists(unittest.TestCase):
    write, render, tearDown = BackupRuns.write, BackupRuns.render, BackupRuns.tearDown
    machine, place, put, read = BackupRuns.machine, BackupRuns.place, BackupRuns.put, BackupRuns.read
    wrong, run_it, fstab, service = BackupRuns.wrong, BackupRuns.run_it, BackupRuns.fstab, BackupRuns.service
    mark, rebuilt, stored, log = BackupRuns.mark, BackupRuns.rebuilt, BackupRuns.stored, BackupRuns.log

    def setUp(self):
        BackupRuns.setUp(self)
        self.env["KIWI_PIHOLE_WAIT"] = "0"
        p = os.path.join(self.fake, "bin", "podman")
        with open(p) as f:
            text = f.read()
        a = 'if a[0] == "exec" and "NEW" in a:\n'
        self.assertEqual(text.count(a), 1)
        with open(p, "w") as f:
            f.write(text.replace(a, 'if a[0] == "exec" and "kn-pihole" in a:\n'
                                    '    if state("kn-pihole") != "running": sys.exit("no container is running")\n'
                                    '    os.environ.update(PATH=F + "/in-pihole:" + os.environ["PATH"], TMPDIR=F + "/in-tmp"); c = a[a.index("kn-pihole") + 1:]\n'
                                    '    open(F + "/exec-pid", "w").write(str(os.getpid()))\n'
                                    '    if any("pihole -g" in x for x in a) and os.path.exists("/proc/self/fd/9"): log("exec with the lock")\n'
                                    '    os.execvp(c[0], [x.replace("/etc/pihole", F + "/etc-pihole") if n < 3 or x.startswith("/etc/") else x for n, x in enumerate(c)])\n' + a))
        for d in ("etc-pihole", "in-pihole", "in-tmp"):
            os.makedirs(os.path.join(self.fake, d))
        for n in ("dig", "flock", "pihole", "pihole-FTL", "sleep", "unzip"):
            with open(os.path.join(self.fake, "in-pihole", n), "w") as f:
                f.write(PIHOLE)
            os.chmod(os.path.join(self.fake, "in-pihole", n), 0o755)
        self.pihole()

    def etc(self, name):
        return os.path.join(self.fake, "etc-pihole", name)

    def pihole(self, hosts=(), deny=(), clients=(), lists=(), secret="", dnssec="false"):
        """What is typed into the machine's Pi-hole: no arguments, a fresh one with its default blocklist."""
        with open(self.etc("pihole.toml"), "w") as f:
            f.write(TOML % ("".join('\n    "%s",' % h for h in hosts).rstrip(",") + ("\n  " if hosts else ""), dnssec, secret))
        for n in ("gravity.db", "pihole-FTL.db"):
            if os.path.exists(self.etc(n)):
                os.remove(self.etc(n))
        d = sqlite3.connect(self.etc("gravity.db"))
        d.executescript('create table "group" (id, name); insert into "group" values (0, "Default"); create table domainlist (domain);'
                        "create table client (ip); create table adlist (address, comment);")
        d.execute("insert into adlist values ('https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts', 'Added during install')")
        d.executemany("insert into domainlist values (?)", [(x,) for x in deny])
        d.executemany("insert into client values (?)", [(x,) for x in clients])
        d.executemany("insert into adlist values (?, ?)", [(x, "Added during install") for x in lists])
        d.commit()
        d.close()
        if os.path.exists(self.etc("kiwi-import")):
            os.remove(self.etc("kiwi-import"))
        for n, text in (("pihole-FTL.db", "aa:bb:cc:dd:ee:ff"), ("dhcp.leases", "aa:bb:cc:dd:ee:ff"), ("gravity.lock", "")):
            with open(self.etc(n), "w") as f:
                f.write(text)

    def deny(self, *names):
        """Typed in now, beside what is there."""
        d = sqlite3.connect(self.etc("gravity.db"))
        d.executemany("insert into domainlist values (?)", [(x,) for x in names])
        d.commit()
        d.close()

    def typed(self, files=None):
        """(its local names, what it denies), as Pi-hole holds them now, or as they are in these files of a copy."""
        db = self.etc("gravity.db")
        if files is not None:
            db = os.path.join(self.tmp, "kept.db")
            with open(db, "wb") as f:
                f.write(files["gravity.db"])
            text = files["pihole.toml"].decode()
        else:
            with open(self.etc("pihole.toml")) as f:
                text = f.read()
        hosts = re.search(r"^\[dns\].*?^  hosts = \[(.*?)\]", text, re.S | re.M).group(1)
        d = sqlite3.connect(db)
        deny = [x for (x,) in d.execute("select domain from domainlist")]
        d.close()
        return re.findall('"(.*?)"', hosts), deny

    def kept(self):
        """The two files of dns in its newest snapshot, None without one."""
        found = []
        for p in self.stored():
            with open(os.path.join(self.fake, "servers", p)) as f:
                s = json.load(f)
            if s["tags"][0] == "dns" and s["hostname"] == "sh3.home":
                found.append((s["n"], s["files"]))
        if not found:
            return None
        files = {os.path.basename(k): v for k, v in max(found, key=lambda x: x[0])[1].items()}
        self.assertEqual(list(files), ["pihole.tar"])
        with tarfile.open(fileobj=io.BytesIO(files["pihole.tar"].encode("latin-1"))) as t:
            return {n: t.extractfile(n).read() for n in t.getnames()}

    def waits(self):
        d = os.path.join(self.docker, "kiwi", "backup", "to-import")
        return sorted(os.listdir(d)) if os.path.isdir(d) else []

    def two(self, **backup):
        self.machine(modules=("vault", "dns"), dns={"pihole_password": "golden-pihole"}, **backup)
        self.put("monday")
        shutil.rmtree(os.path.join(self.docker, "kiwi", "backup", "dumps", "dns"), ignore_errors=True)       # (put's own file)
        return self

    def undisturbed(self):
        """No container or unit of Pi-hole was stopped, started or masked."""
        self.assertEqual([x for x in self.log() if re.match("(systemctl|started) .*kn-(pihole|dns-up)", x)], [])

    def test_what_a_person_typed_comes_back(self):
        self.two().pihole(hosts=["10.0.0.7 printer.home"], deny=["bad.example"], clients=["10.0.0.50"], dnssec="true")
        self.assertEqual(self.service(), 0, self.said)
        d = os.path.join(self.docker, "kiwi", "backup", "dumps", "dns")
        self.assertEqual(os.listdir(d), ["pihole.tar"])
        self.assertEqual(os.stat(os.path.join(d, "pihole.tar")).st_mode & 0o777, 0o600)
        self.assertEqual(sorted(self.kept()), ["gravity.db", "pihole.toml"])
        toml = self.kept()["pihole.toml"].decode()
        self.assertIn('"10.0.0.7 printer.home"', toml)
        self.assertIn("dnssec = true", toml)
        for gone in ("pwhash", "the-password", "totp_secret", "(env)", "upstreams = ", "5335", "listeningMode"):
            self.assertNotIn(gone, toml)
        self.pihole(hosts=["10.0.0.9 other.home"], deny=["later.example"], secret="THEIRS")
        self.assertEqual(self.run_it("restore", "dns"), 0, self.said)
        self.assertEqual(self.typed(), (["10.0.0.7 printer.home"], ["bad.example"]), self.said)
        with open(self.etc("pihole.toml")) as f:
            now = f.read()
        for stays in ("$the-password", 'totp_secret = "THEIRS"', '"10.8.0.1#5335"'):
            self.assertIn(stays, now)
        until = time.time() + 20                # (the container fetches by itself: the restore does not wait for it)
        while "pihole -g" not in self.log() and time.time() < until:
            time.sleep(0.1)
        self.assertEqual([x for x in self.log() if x.startswith(("pihole", "exec"))], ["pihole exported", "pihole took it", "pihole -g"])
        self.undisturbed()
        self.assertNotIn("systemctl start kiwi-stack.target", self.log())       # (nothing was stopped for it)
        self.assertEqual(self.waits(), [])

    def test_restore_all_goes_over_nothing_typed_in(self):
        self.two().pihole(hosts=["10.0.0.7 printer.home"], deny=["bad.example"])
        self.assertEqual(self.service(), 0, self.said)
        self.env["KIWI_RESTORE_ALL"] = "1"
        for what in ({"deny": ["new.example"]}, {"hosts": ["10.0.0.9 new.home"]}, {"clients": ["10.0.0.51"]}, {"lists": ["https://lists.example/a"]},
                     {"lists": ["https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling/hosts"]}):
            self.pihole(**what)
            before = self.typed()
            self.assertEqual(self.run_it("restore", "vault", "dns"), 0, self.said)
            self.assertEqual(self.typed(), before, what)
            self.assertIn("dns is left as it is", self.said)
        self.pihole()
        self.wrong("pihole typing")                 # (while the import waits for the lock: asked after that)
        self.assertEqual(self.run_it("restore", "vault", "dns"), 0, self.said)
        self.assertEqual(self.typed(), ([], ["while.waiting"]), self.said)
        self.wrong()
        self.pihole(dnssec="true")                  # (a setting alone does not count)
        self.assertEqual(self.run_it("restore", "vault", "dns"), 0, self.said)
        self.assertEqual(self.typed(), (["10.0.0.7 printer.home"], ["bad.example"]), self.said)
        self.undisturbed()

    def test_a_rebuilt_machine_gets_them_back_and_waits_for_nothing(self):
        self.two().pihole(deny=["bad.example"])
        self.assertEqual(self.service(), 0, self.said)
        self.rebuilt()
        self.pihole()
        self.wrong("pihole away")
        self.assertEqual(self.service(), 0, self.said)              # the other app is back, and is backed up again
        self.assertTrue(self.mark("last-success"), self.said)
        self.assertEqual(self.typed(), ([], []))
        self.assertEqual(self.typed(self.kept()), ([], ["bad.example"]))    # the newest backup is still the one with the lists
        self.wrong()
        self.assertEqual(self.run_it("set-secrets"), 0, self.said)  # the next start of the stack
        self.assertEqual(self.typed(), ([], ["bad.example"]), self.said)
        self.undisturbed()

    def test_an_empty_inspect_reply_does_not_mean_pihole_stopped(self):
        self.two().pihole(deny=["bad.example"])
        self.wrong("inspect kn-pihole empty")
        self.assertEqual(self.service(), 0, self.said)
        self.assertIn("did not say whether kn-pihole runs", self.said)
        self.assertIsNone(self.kept())

    def test_a_pihole_that_says_nothing_costs_the_others_no_backup(self):
        self.two().pihole(deny=["bad.example"])
        self.wrong("pihole export")
        self.assertEqual(self.service(), 0, self.said)
        self.assertIn("the rest goes on", self.said)
        self.assertTrue(self.mark("last-success"))
        self.assertIsNone(self.kept())
        self.wrong()
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertIsNotNone(self.kept())
        with open(os.path.join(self.fake, "containers.json"), "w") as f:
            json.dump({"kn-pihole": "stopped"}, f)
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertRegex(self.said, r"kn-pihole is not running: its lists of \d{4}-.* are kept")

    def cut(self, *argv):
        """A run that the power ends. That ends what it started as well; here a killed script's child can hold its lock a moment longer."""
        self.run_it(*argv)
        subprocess.run(["flock", "-w", "20", os.path.join(self.docker, "kiwi", "backup", "lock"), "true"], check=True)

    def test_a_cut_in_the_middle_goes_on_and_a_refusal_changes_nothing(self):
        self.two().pihole(hosts=["10.0.0.7 printer.home"], deny=["bad.example"])
        self.assertEqual(self.service(), 0, self.said)
        self.pihole(deny=["new.example"])
        self.wrong("pihole refuse")
        self.assertEqual(self.run_it("restore", "dns"), 1, self.said)
        self.assertEqual(self.typed(), ([], ["new.example"]))
        self.wrong()
        self.assertEqual(self.run_it("set-secrets"), 0, self.said)  # (nobody waits for it any more)
        self.assertEqual(self.typed(), ([], ["new.example"]), self.said)
        self.pihole()
        self.wrong("pihole half")                                   # the power goes with only its settings back
        self.env["KIWI_RESTORE_ALL"] = "1"
        self.cut("restore", "dns")
        self.assertEqual(self.typed(), (["10.0.0.7 printer.home"], []), self.said)
        self.wrong()
        del self.env["KIWI_RESTORE_ALL"]
        self.assertEqual(self.run_it("set-secrets"), 0, self.said)
        self.assertEqual(self.typed(), (["10.0.0.7 printer.home"], ["bad.example"]), self.said)
        self.wrong("pihole fetch")                                  # and with all of it back: it is over
        self.cut("restore", "dns")
        self.wrong()
        self.pihole(deny=["new.example"])
        self.assertEqual(self.run_it("set-secrets"), 0, self.said)
        self.assertEqual(self.typed(), ([], ["new.example"]), self.said)

    # ---- what the two outside reviews of 28 Dec 2026 found ----
    def test_the_two_files_are_of_one_export_or_none_is_stored(self):
        self.two().pihole(deny=["bad.example"])
        self.wrong("pihole short")                                  # an export without the settings
        self.assertEqual(self.service(), 0, self.said)
        self.assertIsNone(self.kept(), self.said)
        self.wrong()
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertEqual(self.log().count("pihole exported"), 2)    # (one a run)
        self.pihole(hosts=["10.0.0.9 later.home"], deny=["later.example"])
        self.wrong("pihole short")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertEqual(self.typed(self.kept()), ([], ["bad.example"]))    # (yesterday's, both of them)

    def test_no_way_to_write_a_secret_gets_it_into_the_backup(self):
        self.two().pihole()
        with open(self.etc("pihole.toml"), "a") as f:
            f.write('pwhash="SECRET1"\nappPwHash = "SECRET2"\n"totp_secret"\t=\t"SECRET3" # its = sign\nold_hashes = [\n  "SECRET4",\n  "SECRET5" ]\n'
                    "webserver.api.app_password='SECRET6'\napi = { pwhash = \"SECRET7\", x = 1 }\nTOTP_SECRETS=[ \"SECRET8\",\n\"SECRET9\" ]\n"
                    'regex = [ "a[b", "password = c ### CHANGED (env)",\n  "]" ]\nafter = "stays"\nforced = [ "x",\n  "y" ] ### CHANGED (env), default = []\n')
        self.assertEqual(self.service(), 0, self.said)
        toml = self.kept()["pihole.toml"].decode()
        self.assertNotIn("SECRET", toml)
        self.assertNotIn("forced", toml)
        self.assertTrue(toml.endswith('regex = [ "a[b", "password = c ### CHANGED (env)",\n  "]" ]\nafter = "stays"\n'), toml)

    def test_an_import_that_broke_off_goes_on_and_one_that_was_refused_does_not(self):
        both = (["10.0.0.7 printer.home"], ["bad.example"])
        self.two().pihole(hosts=both[0], deny=both[1])
        self.assertEqual(self.service(), 0, self.said)
        every = {"KIWI_RESTORE_ALL": "1"}
        for again in ("set-secrets",), ("restore", "dns"):
            self.pihole()
            self.wrong("pihole gone")                               # Restore all: the container goes away with the settings in
            self.env.update(every)
            self.assertEqual(self.run_it("restore", "dns"), 0, self.said)
            self.assertEqual((self.typed(), self.waits()), ((both[0], []), ["dns"]), self.said)
            self.wrong()
            self.assertEqual(self.run_it(*again), 0, self.said)     # (at the next start, or with another Restore all)
            self.assertEqual((self.typed(), self.waits()), (both, []), self.said)
        self.pihole()
        self.wrong("pihole lists")                                  # it takes the settings and says no to the lists: over
        self.assertEqual(self.run_it("restore", "dns"), 0, self.said)
        self.assertIn("kiwi-stack restore dns", self.said)
        self.assertEqual((self.typed(), self.waits()), ((both[0], []), []))
        self.env.pop("KIWI_RESTORE_ALL")
        for why in "pihole gone", "pihole away":                    # by name: it goes on as well
            self.pihole()
            self.wrong(why)
            self.assertEqual(self.run_it("restore", "dns"), 1, self.said)
            self.assertEqual(self.waits(), [".dns.began", "dns"], self.said)
            self.wrong()
            self.deny("typed.meanwhile")
            self.assertEqual(self.run_it("set-secrets"), 0, self.said)
            self.assertEqual((self.typed(), self.waits()), (both, []), self.said)
        self.pihole()                                               # a Restore all does not take the mark of a copy that waits
        self.wrong("pihole away")
        self.assertEqual(self.run_it("restore", "dns"), 1, self.said)
        self.env.update(every)
        self.assertEqual(self.run_it("restore", "dns"), 0, self.said)
        self.assertEqual(self.waits(), [".dns.began", "dns"], self.said)

    def test_a_refused_restore_by_name_is_no_app_that_came_back(self):
        self.two(restore="hold").pihole(deny=["bad.example"])
        self.assertEqual(self.service(), 0, self.said)
        self.rebuilt()
        self.pihole()
        self.assertEqual(self.run_it("restore", "vault"), 0, self.said)
        self.wrong("pihole refuse")
        self.assertEqual(self.run_it("restore", "dns"), 1, self.said)
        self.wrong()
        self.assertFalse(self.mark("restored"), self.said)
        self.assertEqual(self.run_it("backup"), 1, self.said)       # (its empty lists are not the newest backup)
        self.assertEqual(self.typed(self.kept()), ([], ["bad.example"]))
        self.assertEqual(self.run_it("restore", "dns"), 0, self.said)
        self.assertEqual(self.typed(), ([], ["bad.example"]))
        self.assertTrue(self.mark("restored"), self.said)

    def test_a_restore_to_before_its_first_backup_holds_nothing_up(self):
        self.two().pihole(deny=["bad.example"])
        self.wrong("pihole export")
        self.assertEqual(self.service(), 0, self.said)              # (vault alone)
        time.sleep(1.1)
        then = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
        time.sleep(1.1)
        self.wrong()
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.rebuilt()
        self.pihole()
        self.env["KIWI_RESTORE_ALL"] = "1"
        self.assertEqual(self.run_it("restore", "--at", then, "vault", "dns"), 0, self.said)
        self.assertEqual((self.typed(), self.mark("restored"), self.mark("held")), (([], []), True, False), self.said)

    def test_the_lock_of_the_blocklists_is_waited_for_and_nothing_is_left_behind(self):
        self.two().pihole(deny=["bad.example"])
        with open(self.etc("gravity.lock"), "a") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            self.assertEqual(self.service(), 0, self.said)
            self.assertNotIn("pihole exported", self.log())         # not beside it either
            self.assertIn("still being fetched", self.said)
        self.wrong("pihole term")
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertIsNone(self.kept(), self.said)
        self.assertEqual(os.listdir(os.path.join(self.fake, "in-tmp")), [])     # (the whole export, secrets and all)

    def test_a_runtime_that_does_not_answer_holds_nobody_up(self):
        self.two().pihole(deny=["bad.example"])
        self.env["KIWI_INSPECT_LIMIT"] = "1"
        self.wrong("hang kn-pihole")
        self.assertEqual(self.service(), 0, self.said)
        self.assertIn("did not say whether kn-pihole runs", self.said)
        self.assertIsNone(self.kept())
        self.wrong()
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.pihole()
        self.wrong("pihole away")
        self.assertEqual(self.run_it("restore", "dns"), 1, self.said)
        self.env["KIWI_PIHOLE_WAIT"] = "25"                         # the start of the stack waits for it, the night does not
        began = time.monotonic()
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertLess(time.monotonic() - began, 15)
        # a database it says nothing about is none that stands still
        self.machine(name="db", modules=("paperless",)).put("monday")
        self.wrong("hang kn-paperless-db", "pause kn-paperless-db")
        self.assertEqual(self.run_it("backup"), 1, self.said)
        self.assertIn("kn-paperless-db could not be stopped for it", self.said)
        self.assertNotIn("paperless,frozen", " ".join(self.log()))

    def test_a_cut_at_the_end_leaves_no_half_copy_that_waits(self):
        self.two().pihole(deny=["bad.example"])
        self.assertEqual(self.service(), 0, self.said)
        p = os.path.join(self.fake, "bin", "rm")
        with open(p, "w") as f:                     # (the power goes while the copy is removed, with one file of it gone)
            f.write('#!/bin/bash\nfor d; do :; done\nif [[ $d =~ /to-import/dns(\\.old)?$ && -d $d ]]; then /bin/rm -f "$d"/pihole.tar "$d"/gravity.db; '
                    'kill -9 "$(cat "$KIWI_RESTORING.pid")"; exit 1; fi\nexec /bin/rm "$@"\n')
        os.chmod(p, 0o755)
        self.run_it("restore", "dns")
        os.remove(p)
        self.pihole(deny=["new.example"])
        self.assertEqual(self.run_it("set-secrets"), 0, self.said)
        self.assertNotIn("not whole", self.said)    # (nothing half is there to go in)
        self.assertEqual(self.run_it("backup"), 0, self.said)
        self.assertEqual((self.typed(self.kept()), self.waits()), (([], ["new.example"]), []), self.said)

    def test_a_zip_of_a_big_file_on_a_slow_machine(self):
        """The writer of a pipe whose reader has enough ended with SIGPIPE, which fails under pipefail (a review, 28 Dec 2026)."""
        self.two()
        with open(self.script) as f:
            script = f.read()
        funcs = "\n".join(re.search(r"^%s\(\) \{.*?^\}$" % n, script, re.S | re.M).group(0) for n in ("zip_of", "le"))
        slow = os.path.join(self.fake, "bin", "tail")
        with open(slow, "w") as f:                  # its last eight bytes come later
            f.write("#!%s\nimport subprocess, sys, time\no = subprocess.run(['/usr/bin/tail'] + sys.argv[1:], stdin=sys.stdin, stdout=subprocess.PIPE).stdout\n"
                    "w = sys.stdout.buffer\nw.write(o[:-8]); w.flush(); time.sleep(0.3); w.write(o[-8:]); w.flush()\n" % sys.executable)
        os.chmod(slow, 0o755)
        big, small = os.path.join(self.tmp, "big"), os.path.join(self.tmp, "small")
        with open(big, "wb") as f:
            f.write(os.urandom(300000))
        with open(small, "w") as f:
            f.write("x")
        out = os.path.join(self.tmp, "zip")
        r = subprocess.run(["bash", "-c", "set -uo pipefail\n%s\nzip_of \"$@\"" % funcs, "x", out, "etc/pihole", big, small], capture_output=True, text=True,
                           env=dict(os.environ, PATH=os.path.join(self.fake, "bin") + ":" + os.environ["PATH"]))
        self.assertEqual(r.returncode, 0, r.stderr)
        with zipfile.ZipFile(out) as z, open(big, "rb") as f:
            self.assertIsNone(z.testzip())
            self.assertEqual((z.read("etc/pihole/big"), z.read("etc/pihole/small")), (f.read(), b"x"))

    def test_no_restore_test_and_no_new_version_waits_for_it(self):
        self.two().pihole(deny=["bad.example"])
        self.assertEqual(self.service(), 0, self.said)
        self.assertEqual(self.parts["SERVICES", "dns"] + self.parts["FREEZE", "dns"], [])
        self.run_it("restore-test")
        self.run_it("restore-test")
        with open(os.path.join(self.docker, "kiwi", "backup", "restore-test")) as f:
            self.assertEqual({x.split()[1] for x in f}, {"vault"})
        self.assertEqual(self.run_it("restore-test", "dns"), 1, self.said)


if __name__ == "__main__":
    unittest.main()
