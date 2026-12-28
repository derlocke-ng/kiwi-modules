"""The backup server's backup-open.sh (Open files… on the control page), with a stand-in for the container runtime: what it takes,
what it hands to restic, and what it refuses before restic runs. With the real restic: tests/apps/backup-open.sh."""
import fcntl
import json
import os
import shutil
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "lib"))

import test_render  # noqa: E402
from test_render import SH3  # noqa: E402

RT = r'''#!/usr/bin/env -S python3 -IS
import json, os, sys
F, a = os.path.dirname(os.path.abspath(__file__)), sys.argv[1:]
said = {"args": a, "in": sys.stdin.buffer.read().decode() if a[0] == "run" else "", "env": sorted(os.environ)}
open(F + "/log", "a").write(json.dumps(said) + "\n")
if a[0] == "image": sys.exit(1 if os.path.exists(F + "/no-image") else 0)
if a[0] == "run": sys.stdout.write("what restic says\n"); sys.stderr.write("its error\n"); sys.exit(int(open(F + "/rc").read()) if os.path.exists(F + "/rc") else 0)
'''
RESTIC = r'''#!/usr/bin/env -S python3 -IS
import json, os, sys
a = sys.argv[1:]
open(os.path.dirname(os.path.abspath(__file__)) + "/each", "a").write(json.dumps([a, sys.stdin.read(), sorted(os.environ)]) + "\n")
if a[-1].endswith("/broken"): sys.stdout.write("hal"); sys.exit(1)
sys.stdout.write("<%s>" % a[-1])
'''
ID = "6e3d189cecfeb2819e987910dddcc56d396938c23eefc45b20989f81a590ffc6"
P = "/source/home/user/docker/knnc-data/alex/files"


class TestBackupOpen(unittest.TestCase):
    write = test_render.TestRender.write
    render = test_render.TestRender.render

    def setUp(self):
        test_render.TestRender.setUp(self)
        self.data, self.rt = os.path.join(self.tmp, "store"), os.path.join(self.tmp, "fake", "rt")
        os.makedirs(os.path.join(self.data, "lime.home", "locks"))
        os.makedirs(os.path.dirname(self.rt))
        with open(self.rt, "w") as f:
            f.write(RT)
        os.chmod(self.rt, 0o755)
        node = {k: v for k, v in SH3["node"].items() if k in ("vpn_ip", "vpn-client", "reverse-proxy", "pub_iface")}
        node["modules"] = ["vpn-client", "reverse-proxy", "backup-server"]
        node["backup-server"] = {"clients": ["lime.home"], "data_dir": self.data}
        self.out = self.render("open", dict(SH3, node=node))
        with open(os.path.join(self.out, "kiwi", "backup-open.sh")) as f:
            script = f.read()
        self.assertRegex(script, r"(?m)^rt=(podman|docker)$")
        self.script = os.path.join(self.tmp, "open.sh")
        with open(self.script, "w") as f:
            f.write(script.replace("rt=podman\n", "rt=%s\n" % self.rt).replace("rt=docker\n", "rt=%s\n" % self.rt))

    def open(self, mode, host="lime.home", ident="", path="", rest="the password\n", raw=None, **env):
        data = raw if raw is not None else ("%s\0%s\0%s\0%s" % (host, ident, path, rest)).encode()
        return subprocess.run(["bash", self.script] + mode.split(), input=data, capture_output=True, env=dict(os.environ, KIWI_RUN=self.tmp, **env), timeout=60)

    def ran(self):
        """What the runtime was called with, call by call."""
        log = os.path.join(os.path.dirname(self.rt), "log")
        if not os.path.exists(log):
            return []
        with open(log) as f:
            return [json.loads(x) for x in f]

    def test_what_restic_is_asked_in_each_mode(self):
        """After the image: the repository read-only but for its locks, no network, no log, nothing pulled; the path as one
        argument after --, and the password on standard input alone."""
        odd = P + "/it's \"$(id)\" -x"
        want = {"snapshots": ["snapshots", "--json", "--host", "lime.home"], "ls": ["ls", "--json", "--", ID, odd],
                "tree": ["ls", "--json", "--recursive", "--", ID, odd, P + "/b"]}
        paths = {"ls": odd, "tree": odd + "\0" + P + "/b\0"}
        for mode, args in want.items():
            shutil.rmtree(os.path.join(os.path.dirname(self.rt), "log"), True)
            before = len(self.ran())
            r = self.open(mode, ident="" if mode == "snapshots" else ID, path=paths.get(mode, ""))
            self.assertEqual((r.returncode, r.stdout, r.stderr), (0, b"what restic says\n", b"its error\n"), mode)
            calls = self.ran()[before:]
            run = next(c for c in calls if c["args"][0] == "run")
            at = run["args"].index("docker.io/restic/restic:0.20.0")
            self.assertEqual(run["args"][at + 1:], ["-r", "/repo", "--no-cache", "--retry-lock", "15s"] + args)
            opts, repo = run["args"][:at], os.path.join(self.data, "lime.home")
            self.assertEqual([opts[i + 1] for i, x in enumerate(opts) if x == "-v"], [repo + ":/repo:ro", repo + "/locks:/repo/locks"])
            for x in ("--rm", "-i", "--pull=never"):
                self.assertIn(x, opts)
            for pair in (["--network", "none"], ["--log-driver", "none"]):
                self.assertEqual(opts[opts.index(pair[0]) + 1], pair[1])
            self.assertEqual(run["in"], "the password\n")
            self.assertNotIn("the password", json.dumps([c["args"] + c["env"] for c in calls]))
            # (however it ends, the container ends by its name)
            name = opts[opts.index("--name") + 1]
            self.assertEqual([c["args"] for c in calls[-2:]], [["stop", "-t", "10", name], ["rm", "-f", name]])

    def test_the_bytes_of_several_paths_in_one_container(self):
        """data: the shell in the container runs restic once a path, the password on the standard input of each; a line after each
        path that was read to its end, and nothing more after one that was not."""
        restic = os.path.join(self.tmp, "fake", "restic")
        with open(restic, "w") as f:
            f.write(RESTIC)
        os.chmod(restic, 0o755)
        odd = P + "/it's \"$(id)\" -x"

        def data(*paths):
            r = self.open("data", ident=ID, path="\0".join(paths) + "\0")
            self.assertEqual(r.returncode, 0, r.stderr)
            run = [c for c in self.ran() if c["args"][0] == "run"][-1]
            self.assertEqual(run["in"], "the password\n")
            args = run["args"]
            self.assertEqual(args[args.index("--entrypoint") + 1], "sh")
            self.assertNotIn("the password", json.dumps(args))
            inner = args[args.index("docker.io/restic/restic:0.20.0") + 1:]
            return subprocess.run(["sh"] + inner, input=b"the password\n", capture_output=True, timeout=30,
                                  env=dict(os.environ, PATH=os.path.dirname(restic) + ":" + os.environ["PATH"]))
        r = data("f" + odd, "d" + P + "/a:b", "f" + P + "/c")
        end = "\nkiwi-part-end\n"
        self.assertEqual((r.returncode, r.stdout.decode()), (0, "<%s>%s</>%s<%s>%s" % (odd, end, end, P + "/c", end)))
        with open(os.path.join(self.tmp, "fake", "each")) as f:
            calls = [json.loads(x) for x in f]
        glob = ["-r", "/repo", "--no-cache", "--retry-lock", "15s", "dump"]
        self.assertEqual([c[0] for c in calls], [glob + ["--", ID, odd], glob + ["--archive", "tar", "--", ID + ":" + P + "/a:b", "/"], glob + ["--", ID, P + "/c"]])
        self.assertEqual({c[1] for c in calls}, {"the password\n"})
        self.assertNotIn("the password", json.dumps([[c[0], c[2]] for c in calls]))
        r = data("f" + P + "/a", "f" + P + "/broken", "f" + P + "/c")
        self.assertEqual((r.returncode, r.stdout.decode()), (1, "<%s>%shal" % (P + "/a", end)))

    def test_restics_own_status_comes_through(self):
        for rc in (1, 10, 11, 12):
            with open(os.path.join(os.path.dirname(self.rt), "rc"), "w") as f:
                f.write(str(rc))
            self.assertEqual(self.open("snapshots").returncode, rc)

    def test_what_is_no_request_never_reaches_restic(self):
        long = P + "/" + "a" * (4097 - len(P) - 1)
        self.assertEqual(len(long), 4097)
        for what, args in {
                "mode": ("prune",), "no mode": ("",), "two words": ("ls more", "lime.home", ID, P),
                "a short id": ("ls", "lime.home", ID[:8], P), "latest": ("ls", "lime.home", "latest", P), "capitals": ("ls", "lime.home", ID.upper(), P),
                "a line after the id": ("ls", "lime.home", ID[:-1] + "\n", P), "no id": ("ls", "lime.home", "", P),
                "an id for snapshots": ("snapshots", "lime.home", ID, ""), "a path for snapshots": ("snapshots", "lime.home", "", P),
                "up": ("ls", "../lime.home", ID, P), "a folder in it": ("ls", "lime.home/locks", ID, P), "a dot": ("ls", ".", ID, P), "no name": ("ls", "", ID, P),
                "an option": ("ls", "-x", ID, P), "a hidden one": ("ls", ".gone", ID, P),
                "relative": ("ls", "lime.home", ID, "source"), "no path": ("ls", "lime.home", ID, ""), "all of it": ("ls", "lime.home", ID, "/"),
                "..": ("ls", "lime.home", ID, P + "/../../x"), ".. last": ("ls", "lime.home", ID, P + "/.."), ".": ("ls", "lime.home", ID, P + "/./x"),
                "//": ("ls", "lime.home", ID, P + "//x"), "a slash last": ("ls", "lime.home", ID, P + "/"), "a line": ("ls", "lime.home", ID, P + "/a\nb"),
                "too long": ("ls", "lime.home", ID, long),
                "the old modes": ("file", "lime.home", ID, P), "one that is not ended": ("tree", "lime.home", ID, P), "none": ("tree", "lime.home", ID, ""),
                "the second goes up": ("tree", "lime.home", ID, P + "\0" + P + "/../x\0"), "neither file nor folder": ("data", "lime.home", ID, P + "\0"),
                "a file that goes up": ("data", "lime.home", ID, "f" + P + "/..\0"), "f and no path": ("data", "lime.home", ID, "f\0"),
                "too many": ("tree", "lime.home", ID, (P + "/x\0") * 1001), "too much": ("tree", "lime.home", ID, (long[:-1] + "\0") * 300)}.items():
            r = self.open(*args)
            self.assertEqual(r.returncode, 64, "%s: %s" % (what, r.stderr))
            self.assertNotIn(b"the password", r.stdout + r.stderr)
        for raw in (b"", b"lime.home", b"lime.home\0" + ID.encode(), b"lime.home\0" + ID.encode() + b"\0" + P.encode()):
            self.assertEqual(self.open("ls", raw=raw).returncode, 64)
        self.assertEqual([c for c in self.ran() if c["args"][0] == "run"], [])
        self.assertEqual(self.open("ls", ident=ID, path=long[:-1]).returncode, 0)       # (4096 bytes are fine)

    def test_one_look_at_a_time_and_a_download_beside_it(self):
        with open(os.path.join(self.tmp, "kiwi-backup-open.lock"), "w") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            self.assertEqual(self.open("data", ident=ID, path="f" + P + "/x\0").returncode, 0)
            with open(self.script) as f:
                script = f.read()
            with open(self.script, "w") as f:
                f.write(script.replace("flock -w 20 9", "flock -w 1 9"))
            self.assertEqual(self.open("ls", ident=ID, path=P).returncode, 75)
        self.assertEqual(self.open("ls", ident=ID, path=P).returncode, 0)

    def test_only_a_repository_of_its_own_data_directory(self):
        elsewhere = os.path.join(self.tmp, "elsewhere")
        os.makedirs(os.path.join(elsewhere, "locks"))
        os.symlink(elsewhere, os.path.join(self.data, "linked.home"))
        os.makedirs(os.path.join(self.data, "bare.home"))
        os.makedirs(os.path.join(self.data, "odd.home"))
        os.symlink(elsewhere, os.path.join(self.data, "odd.home", "locks"))
        for host in ("quince.home", "linked.home", "bare.home", "odd.home"):
            self.assertEqual(self.open("snapshots", host).returncode, 10, host)
        self.assertEqual([c for c in self.ran() if c["args"][0] == "run"], [])

    def test_its_disk_or_its_image_is_not_there(self):
        fstab = os.path.join(self.tmp, "fstab")
        with open(fstab, "w") as f:
            f.write("# a comment\nUUID=1 / ext4 defaults 0 0\nUUID=2 %s xfs defaults,nofail 0 0\n" % self.data)
        r = self.open("snapshots", KIWI_FSTAB=fstab)
        self.assertEqual((r.returncode, b"is not mounted" in r.stderr), (66, True), r.stderr)
        open(os.path.join(os.path.dirname(self.rt), "no-image"), "w").close()
        self.assertEqual(self.open("snapshots").returncode, 67)
        self.assertEqual([c for c in self.ran() if c["args"][0] == "run"], [])

    def test_its_image_is_one_of_the_stacks(self):
        """Pulled at the apply and kept by the prune: when a backup is opened, nothing has to answer but this server."""
        found = [f for f in os.listdir(self.out) if os.path.isfile(os.path.join(self.out, f)) and any(
            "KS_STACK_IMAGES" in x and "docker.io/restic/restic:0.20.0" in x for x in open(os.path.join(self.out, f), errors="replace"))]
        self.assertEqual(len(found), 1, os.listdir(self.out))


if __name__ == "__main__":
    unittest.main()
