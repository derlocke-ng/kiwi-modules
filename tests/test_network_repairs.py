"""Network settings, rendered services and host scripts."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_render as render  # noqa: E402
from kiwimodules import modules  # noqa: E402
from kiwimodules.util import KiwiError  # noqa: E402


DASH = shutil.which("dash") or "sh"       # (Debian's sh, where there is one)


class Network(unittest.TestCase):
    setUp, tearDown, write, stack_of = (render.TestRender.setUp, render.TestRender.tearDown,
                                       render.TestRender.write, render.TestRender.stack_of)

    @classmethod
    def setUpClass(cls):
        cls.renderer = modules.Renderer()

    def stack(self, apps, master=False, **kw):
        cfg = {"vpn-server": {}} if master else {}
        cfg.update(apps)
        spec = modules.StackSpec("master" if master else "node", "box.home", list(cfg), domain="home",
                                 vpn_ip="10.8.0.1" if master else "10.8.0.25", module_config=cfg, **kw)
        return self.renderer.render(spec)

    def test_a_stopped_standalone_ring_is_kept_ready(self):
        tang = dict(rings={"a": "7500", "b": "7501"}, stopped=["a"])
        for runtime in ("podman", "docker"):
            for master in (False, True):
                for machine_file in (True, False):
                    with self.subTest(runtime=runtime, master=master, machine_file=machine_file):
                        if machine_file:
                            _, bundle = self.warnings({"tang": tang}, master, runtime)
                        else:
                            bundle = self.stack({"tang": tang}, master, runtime=runtime)
                        prefix = "km-tang-" if master else "kn-tang-"
                        name = prefix + "a"
                        self.assertEqual(bundle.ready_services, [name])
                        self.assertNotIn(name, bundle.services)
                        self.assertIn(prefix + "b", bundle.services)
                        service = bundle.compose["services"][name]
                        self.assertEqual(service["profiles"], [modules.READY])
                        self.assertEqual(service["restart"], "no")
                        if runtime == "podman":
                            unit = bundle.quadlets[name + ".container"]
                            self.assertIn("Restart=no", unit)
                            self.assertNotIn("WantedBy=", unit)

    def test_a_tang_server_that_is_switched_off_runs_on(self):
        """kiwi-server backlog 775: it answers nobody because its list is empty (kiwi-server's tangkeys.py). It was left out of what an
        apply starts, so after the next one Unlock disk found no container to open a disk with."""
        class Fleet:
            def has_seed(self):
                return False

        for runtime in ("podman", "docker"):
            for master in (False, True):
                tang = {"rings": {"a": "7500", "b": "7501"}, "public": {} if master else {"a": "7590"}}
                on, off = (self.stack({"tang": dict(tang, **more)}, master, runtime=runtime, secrets=Fleet())
                           for more in ({}, {"stopped": ["a"]}))
                names = [("km" if master else "kn") + "-tang-" + n for n in ("a", "b") + (() if master else ("a-public",))]
                for name in names:
                    self.assertIn(name, off.services)
                    self.assertEqual(off.compose["services"][name]["restart"], "unless-stopped")
                    if runtime == "podman":
                        self.assertIn("WantedBy=", off.quadlets[name + ".container"])
                self.assertEqual(off.ready_services, on.ready_services)
                self.assertEqual((off.compose, off.quadlets, off.files), (on.compose, on.quadlets, on.files))

    def test_openvpn_login(self):
        env = dict(OPENVPN_PASSWORD="tw$o$$ # one", OPENVPN_USER="u", LOG_LEVEL="debug")
        for runtime in ("podman", "docker"):
            b = self.stack({"vpn-client": dict(vpn_provider="protonvpn", vpn_type="openvpn", extra_env=env)}, runtime=runtime)
            self.assertEqual(b.files["docker-compose.yml"][1], 0o600)
            if runtime == "podman":
                unit = b.quadlets["kn-vpn-client.container"]
                self.assertNotIn("OPENVPN_PASSWORD=", unit)
                self.assertNotIn("OPENVPN_USER=", unit)
                self.assertIn("LOG_LEVEL=debug", unit)
                text, mode = b.files["kiwi/env/kn-vpn-client.env"]
                self.assertEqual(mode, 0o600)
                self.assertEqual(set(text.splitlines()), {"OPENVPN_USER=u", "OPENVPN_PASSWORD=tw$o$$ # one"})

    def test_mesh_exit(self):
        for runtime in ("podman", "docker"):
            cfg = {"vpn-client": render.MACHINES["gate"]["master"]["vpn-client"], "mesh": {}}
            b = self.stack(cfg, runtime=runtime, files={"mesh/config_a": b"wg"})
            self.assertEqual((b.mesh_via, b.mesh_subnet), ("", "10.8.0.0/16"))
            self.assertNotIn("kiwi-stack mesh-route", "".join(b.quadlets.values()))

    def test_link_address(self):
        partner = dict(mesh="10.8.0.0/16", endpoint="example.org", public_key="key", domain="office",
                       dns="10.8.0.1", seen_as=dict(mesh="10.209.0.0/16", link="10.209.0.2"))
        for expected in ("10.209.0.1", "10.209.0.8"):
            b = self.stack({"vpn-server": dict(federation={"office": partner})}, True)
            self.assertEqual(json.loads(b.files["km-vpn-server/fed-link/fed-link.json"][0])[0]["at"], expected)
            partner["seen_as"]["dns"] = "10.209.0.8"

    def test_relay_prefix(self):
        b = self.stack({"dns": {}, "dhcp-relay": dict(follow="192.168.2.70/24")})
        script = b.files["kn-dhcphelper/follow.sh"][0]
        self.assertIn('VIP="192.168.2.70"', script)
        self.assertIn('grep -Fq " $VIP/"', script)

    def test_dns_check(self):
        for listen in ("192.168.1.30", "0.0.0.0", ""):
            b = self.stack({"dns": dict(listen=listen), "vip": dict(address="192.168.1.70/24", password="pairpass")})
            env = b.compose["services"]["kn-vip"]["environment"]
            script = (HERE.parent / "images/keepalived/start.sh").read_text().split("mkdir -p")[0]
            result = subprocess.run(["sh", "-ec", script + 'echo "$checks"'], check=True, capture_output=True,
                                    text=True, env=dict(env, VIP_INTERFACE="lan"))
            self.assertIn("@" + (listen if listen.startswith("192.") else "127.0.0.1") + " localhost A", result.stdout)

    def test_backup_keeps_tunnels_running(self):
        b = self.stack({"backup": dict(servers=["https://backup.home"])}, True)
        script = b.files["kiwi/backup.sh"][0]
        self.assertIn('FREEZE[vpn-server]=""', script)
        self.assertIn("FROZEN[vpn-server]=/home/user/docker/km-vpn-server:", script)

    def test_cache_address_write(self):
        script = self.stack({"cache": {}}, docker_dir=self.tmp).files["kn-cache/lan.sh"][0]
        f = Path(self.tmp, "kn-cache/lan/address")
        f.parent.mkdir(parents=True)
        f.write_text("192.168.1.10\n")
        code = 'ip() { :; }; printf() { echo partial; return 1; }\n'
        r = subprocess.run(["bash", "-c", code + script])
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(f.read_text(), "192.168.1.10\n")
        self.assertEqual(list(f.parent.iterdir()), [f])

    def test_dynamic_ignore(self):
        apps = {"fail2ban": {"ignore": ["192.0.2.8/32"]}}
        script = self.stack(apps, True, dns_records=[("10.8.0.2", "a.home")]).files["kiwi/fail2ban-own.sh"][0]
        state = Path(self.tmp, "state")
        state.write_text("192.0.2.7 192.0.2.8 @1")
        client = Path(self.tmp, "fail2ban-client")
        client.write_text('#!/bin/sh\nif [ "$1" = status ]; then echo "Jail list: sshd, nginx"; else echo "$*" >> "$T/log"; fi\n')
        client.chmod(0o755)
        stub = '''podman() {
    case "$1 $2" in
        inspect*) echo 1 ;;
        "exec -i") shift 3; "$@" ;;
        *) echo header; echo "key psk 192.0.2.9:51820 10.8.0.2/32" ;;
    esac
}
'''
        subprocess.run([DASH, "-c", stub + script.replace("/run/kiwi-fail2ban-own", str(state))],
                       env=dict(os.environ, T=self.tmp, PATH=self.tmp + ":" + os.environ["PATH"]), check=True)
        log = Path(self.tmp, "log").read_text()
        for jail in ("sshd", "nginx"):
            self.assertIn("set %s delignoreip 192.0.2.7" % jail, log)
            self.assertIn("set %s addignoreip 192.0.2.9" % jail, log)
        self.assertNotIn("delignoreip 192.0.2.8", log)

    def test_expired_ignore_retry(self):
        script = self.stack({"fail2ban": {}}, True, dns_records=[("10.8.0.2", "a.home")]).files["kiwi/fail2ban-own.sh"][0]
        state = Path(self.tmp, "state")
        state.write_text("192.0.2.7 @1")
        client = Path(self.tmp, "fail2ban-client")
        client.write_text('''#!/bin/sh
echo "$*" >> "$T/log"
case "$*" in
    status) echo "Jail list: sshd, nginx, git" ;;
    *delignoreip*) exit 255 ;;
    "get nginx ignoreip") [ ! -e "$T/retry" ] && echo "|- 192.0.2.7" || : ;;
esac
''')
        client.chmod(0o755)
        stub = '''podman() {
    case "$1 $2" in
        inspect*) echo 1 ;;
        "exec -i") shift 3; "$@" ;;
        *) echo header; echo "key psk $NEW:51820 10.8.0.2/32" ;;
    esac
}
'''
        for new in ("192.0.2.9", "192.0.2.10"):
            result = subprocess.run([DASH, "-c", stub + script.replace("/run/kiwi-fail2ban-own", str(state))],
                                    env=dict(os.environ, NEW=new, T=self.tmp, PATH=self.tmp + ":" + os.environ["PATH"]))
            log = Path(self.tmp, "log").read_text()
            for jail in ("sshd", "nginx", "git"):
                for action in ("addignoreip", "unbanip"):
                    self.assertIn("set %s %s %s" % (jail, action, new), log)
            Path(self.tmp, "retry").touch()
        self.assertEqual(result.returncode, 0)
        self.assertEqual(state.read_text(), "192.0.2.10 @1")
        self.assertEqual(log.count("set nginx delignoreip 192.0.2.7"), 2)
        self.assertIn("set sshd delignoreip 192.0.2.9", log)

    def test_web_jail_ports(self):
        for runtime in ("podman", "docker"):
            proxy = dict(network_mode="vpn-server", exposed=dict(ports=None, names={"public.example.org": "10.8.0.3"}))
            b = self.stack({"reverse-proxy": proxy, "fail2ban": {}}, True, runtime=runtime)
            text = b.files["km-fail2ban/config/fail2ban/jail.d/kiwi.local"][0]
            for jail in ("nginx-http-auth", "kiwi-nginx-probe", "nginx-limit-req", "kiwi-nginx-refused", "kiwi-nginx-door"):
                block = text.split("[%s]" % jail)[1].split("\n[")[0]
                self.assertIn("chain    = FORWARD", block)
                self.assertIn("port     = http,https" + (",10080,10443" if runtime == "docker" else "") + "\n", block)
            for port in ("10080", "10443") if runtime == "docker" else ("80", "443"):
                self.assertTrue(any(p.endswith(":" + port + "/tcp") for p in b.compose["services"]["km-vpn-server"]["ports"]))

            node = self.stack({"reverse-proxy": dict(exposed=proxy["exposed"]), "git": {}, "fail2ban": {}},
                              runtime=runtime, files={"vpn-client/wireguard_config": b"wg"})
            app = node.files["kn-fail2ban/config/fail2ban/jail.d/kiwi.local"][0].split("[kiwi-git]")[1].split("\n[")[0]
            self.assertIn("port     = http,https" + (",10080,10443" if runtime == "docker" else "") + "\n", app)

    def test_onion_service_name(self):
        name = "my app's *=one"
        keys = {name: dict(address="open.onion", public="AA==", secret="AA==", clients={}),
                "my private": dict(address="private.onion", public="AA==", secret="AA==", clients={"a": "key"})}
        warnings, b = self.warnings({"onion": dict(keys=keys)})
        self.assertIn("onion.keys service name", warnings)
        script = b.files["kn-onion/etc/start.sh"][0].replace("/var/lib/tor", self.tmp)
        old = Path(self.tmp, "onion/my")
        old.mkdir(parents=True)
        (old / "hs_ed25519_secret_key").touch()
        stub = '''chown() { :; }
sleep() { [ "$1" = 0 ] || exit 0; }
kill() { [ "$1" = -0 ]; }
'''
        tool = Path(self.tmp, "su-exec")
        tool.write_text('#!/bin/sh\nfor url; do :; done\necho "$url" >> "$T/curls"\necho 200\n')
        tool.chmod(0o755)
        check = script[:script.index("su-exec tor tor")] + "tor=1\n" + script[script.index("# The self-check:"):script.index(") &") + 1]
        subprocess.run([DASH, "-c", stub + check], timeout=5, check=True,
                       env=dict(os.environ, KIWI_FIRST="0", T=self.tmp, PATH=self.tmp + ":" + os.environ["PATH"]))
        self.assertFalse(old.exists())
        self.assertTrue(Path(self.tmp, "onion", name, "hs_ed25519_secret_key").exists())
        self.assertEqual(Path(self.tmp, "curls").read_text(), "http://open.onion/\n")
        self.assertIn(name + " open.onion 200 ", Path(self.tmp, "kiwi-check").read_text())

    def test_scalar_settings(self):
        fed = dict(allow="10.77.0.0/16", deny="10.88.0.0/16", names={"vault.box.home": dict(allow="10.77.0.2", deny="10.77.0.0/16")})
        apps = {"reverse-proxy": dict(federation=fed), "vault": {}, "dns": {}, "dhcp-relay": dict(follow=123)}
        b = self.stack(apps, files={"vpn-client/wireguard_config": b"wg"})
        self.assertIn('VIP="123"', b.files["kn-dhcphelper/follow.sh"][0])
        nginx = b.files["kn-nginx/nginx.conf"][0]
        self.assertIn("allow 10.77.0.2;", nginx)
        self.assertIn("deny 10.77.0.0/16;", nginx)
        self.assertNotIn("allow 1;", nginx)

    def test_bad_lan_group_alone(self):
        rules = ["192.168.1.0/24 to 10.8.0.5 " + p for p in ("tcp", "tcp:70000", "tcp:443", "udp:53")]
        warnings, b = self.warnings({"gateway": dict(lan_groups=rules + ["192.168.1.0/24 drop"])})
        for r in rules[:2]:
            self.assertIn(r, warnings)
        commands = [s for s in b.files["kiwi/gw.sh"][0].splitlines() if s.startswith("-A KIWI_GW_LAN")]
        self.assertEqual([s.split(" -d ")[-1] for s in commands],
                         ["10.8.0.5 -p tcp --dport 443 -j RETURN", "10.8.0.5 -p udp --dport 53 -j RETURN",
                          "-A KIWI_GW_LAN -s 192.168.1.0/24 -j DROP"])

    def test_unknown_docker_proxy_namespace(self):
        b = self.stack({"reverse-proxy": dict(network_mode="missing")}, runtime="docker", dns_records=[("10.8.0.25", "a.box.home")])
        self.assertIn(("127.0.0.1", "a.box.home"), b.hosts)

    def test_ignore_at_home(self):
        for home, ignore in ((True, True), (True, False), (False, True)):
            b = self.stack({"fail2ban": dict(ignore_home=ignore)}, True, at_home=home)
            jail = b.files["km-fail2ban/config/fail2ban/jail.d/kiwi.local"][0]
            self.assertEqual("192.168.0.0/16" in jail, home and ignore)

    def forwarded(self, runtime):
        ports = [dict(port=5222, to="10.8.0.3:5222"), dict(port=9999, proto="udp", to="10.8.0.3:9999")]
        return self.stack({"reverse-proxy": dict(network_mode="vpn-server", exposed=dict(ports=ports, names={"public.example.org": "10.8.0.3"})),
                           "fail2ban": {}}, True, runtime=runtime)

    def test_log_order(self):
        for runtime in ("podman", "docker"):
            b = self.forwarded(runtime)
            unit = b.units["kn-sshd-log.service"]
            self.assertIn("Before=kiwi-stack.service", unit)
            for log in ("sshd.log", "access.log", "error.log"):
                self.assertIn(log, unit.split("\nExecStart=")[0])
            if runtime == "podman":
                self.assertIn("After=kn-sshd-log.service", b.quadlets["km-fail2ban.container"])

    def test_forwarded_ports(self):
        jail = self.forwarded("docker").files["km-fail2ban/config/fail2ban/jail.d/kiwi.local"][0]
        door = jail.split("[kiwi-nginx-door]")[1].split("[recidive]")[0]
        self.assertIn("http,https,5222", door)
        self.assertIn("10080,10443", door)
        self.assertIn("9999", door)
        self.assertIn("protocol=udp", door)
        self.assertNotIn("allports", door)

    def test_removed_ssh_limit(self):
        unit = self.stack({"fail2ban": {}}).units["kn-sshd-log.service"]
        cleanup = "\n".join(line[5:] for line in unit.splitlines() if line.startswith("Gone="))
        stub = '''rules() {
    if [ "$2" = -S ]; then
        echo "-A INPUT -m hashlimit --hashlimit-name kiwi_ssh -j DROP"
        echo "-A INPUT -m hashlimit --hashlimit-name kiwi_ssh2 -j DROP"
    else echo "$@"; fi
}
iptables() { rules v4 "$@"; }
ip6tables() { rules v6 "$@"; }
'''
        result = subprocess.run(["bash", "-c", stub + cleanup], check=True, text=True, capture_output=True)
        self.assertNotIn("kiwi_ssh2", result.stdout)
        for family in ("v4", "v6"):
            self.assertIn(family + " -D INPUT", result.stdout)

    def test_tap_limit(self):
        b = self.stack({"reverse-proxy": dict(public=True, via="10.8.0.1"), "git": dict(git_hostname="git.example.org"),
                        "fail2ban": {}}, docker_dir=self.tmp, files={"vpn-client/wireguard_config": b"wg"})
        path = Path(self.tmp, "kn-fail2ban/apps/git.log")
        path.parent.mkdir(parents=True)
        path.write_bytes(b"x" * (5 << 20))
        tap = b.files["kiwi/f2b-tap.sh"][0].split("\ntap git ")[0]
        stub = 'podman() { echo login; }; sleep() { exit 0; }\n'
        subprocess.run([DASH, "-c", stub + tap + '\ntap git git "" login'], timeout=3, check=True)
        self.assertEqual(path.stat().st_size, 6)
        self.assertEqual(path.read_bytes(), b"login\n")

    def test_mesh_write(self):
        script = self.stack({"mesh": {}}, files={"mesh/config_a": b"wg"}).files["kiwi/mesh.sh"][0]
        put = script[script.index("put() {"):script.index("own=$(address) || own=''", script.index("put() {"))]
        target = Path(self.tmp, "key")
        target.write_text("original")
        stub = 'install() { echo partial > "${@: -1}"; return 1; }\n'
        r = subprocess.run(["bash", "-ec", stub + put + 'put "$1" 0640 root <<<new', "bash", str(target)],
                           env=dict(os.environ, TMPDIR=self.tmp))
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(target.read_text(), "original")
        self.assertEqual(list(Path(self.tmp).glob("key.*")), [])
        self.assertEqual(list(Path(self.tmp).glob("tmp.*")), [])

    def test_mesh_retries_key_and_reload(self):
        out = render.TestRender.render(self, "one", dict(render.SH3, node={"modules": ["mesh"]}))
        run = Path(self.tmp, "run")
        apply = render.TestRender._run_mesh
        net = Path(apply(self, out, str(run)))
        (run / "sys/kiwi-mesh-a").mkdir(parents=True)
        (net / "kiwi-mesh-a.key").write_text("old")
        stand = {"ip": 'echo "$*" >> "$T/ip"; [[ "$1 $2" == "link delete" || "$1 $2" == "rule add" ]]',
                 "networkctl": 'echo "$*" >> "$T/ctl"; [[ $1 != reload || ! -e $T/full ]]'}
        fail = '[[ ${@: -1} != *.network.* ]] && cp "${@: -2:1}" "${@: -1}"'
        env = dict(KIWI_MESH_SYS=str(run / "sys"))
        apply(self, out, str(run), dict(stand, install=fail), code=1, **env)
        self.assertNotEqual((net / "kiwi-mesh-a.key").read_text(), "old")
        self.assertNotIn("link delete kiwi-mesh-a", (run / "ip").read_text())
        (run / "full").touch()
        apply(self, out, str(run), stand, code=1, **env)
        self.assertIn("link delete kiwi-mesh-a", (run / "ip").read_text())
        (run / "full").unlink()
        for _ in range(2):
            apply(self, out, str(run), stand, **env)
        self.assertEqual((run / "ctl").read_text().split().count("reload"), 2)

    def test_mesh_retire_b(self):
        data = dict(render.SH3, node={"modules": ["mesh"]})
        out = render.TestRender.render(self, "one", data)
        run = Path(self.tmp, "run")
        net = run / "network"
        net.mkdir(parents=True)
        for ext in ("netdev", "network"):
            (net / ("50-kiwi-mesh-b." + ext)).touch()
        stand = {"networkctl": 'echo "$*" >> "$T/ctl"'}
        render.TestRender._run_mesh(self, out, str(run), stand)
        self.assertNotIn("link delete kiwi-mesh-b", (run / "ip").read_text())
        watch = render.TestRender._watch
        lines, _ = watch(self, out, str(run), 1, {})
        self.assertNotIn("ip link delete kiwi-mesh-b", lines)
        # Bash 4.4 has neither clock variable.
        path = Path(out, "kiwi/mesh.sh")
        path.write_text(path.read_text().replace("set -euo pipefail", "unset EPOCHSECONDS EPOCHREALTIME\nset -euo pipefail"))
        (run / "plan.10.8.0.1").write_text("here\n")
        lines, _ = watch(self, out, str(run), 1, {})
        self.assertIn("ip link delete kiwi-mesh-b", lines)
        self.assertNotIn("link delete kiwi-mesh-a", (run / "ip").read_text())
        (run / "ctl").write_text("")
        (net / "50-kiwi-mesh-b.netdev").touch()
        render.TestRender._run_mesh(self, out, str(run), stand)
        self.assertIn("reload", (run / "ctl").read_text())

    def gateway(self, mesh=True, iface="lan0", proxy=True):
        cfg = {"gateway": {"lan_groups": ["192.168.1.0/24 to 10.8.0.25 tcp:443", "192.168.1.0/24 drop"]},
               "mesh" if mesh else "vpn-client": {}}
        if proxy:
            cfg["reverse-proxy"] = {}
        return self.stack(cfg, pub_iface=iface, files={"mesh/config_a": b"wg", "vpn-client/wireguard_config": b"wg"})

    def run_gateway(self, script, action="start", code=0, **env):
        stub = '''ip() {
    echo "ip $*" >>"$T/log"
    case "$*" in
        "link show kiwi-mesh-a") return 0 ;;
        "-o route show "*) [ -z "$BR" ] || echo "172.128.0.0/24 dev $BR" ;;
        "rule show pref 32710 table 128") echo "${LEGACY:-}" ;;
        "rule show pref 32700 iif eth0.10 "*) echo "32700: from all to 192.0.2.1 iif eth0.10 ipproto udp dport 51820 lookup main" ;;
        "rule show pref 32705") echo "32705: from all fwmark 0x4b000000/0xff000000 iif eth0.10 lookup main suppress_prefixlength 0" ;;
        *) return 1 ;;
    esac
}
iptables() {        # (the groups' chain is remembered: $T/in is what a commit put there)
    echo "iptables $*" >>"$T/log"
    [[ -z ${LOCK:-} ]] || return 4
    case "$*" in
        *"-C FORWARD -j KIWI_GW_IN") [ -e "$T/in" ] ;;
        *"-S KIWI_GW_IN") cat "$T/in" 2>/dev/null | grep -e "-A KIWI_GW_IN" ;;
        *"-D FORWARD -j KIWI_GW_IN") rm -f "$T/in" ;;
        *"-C FORWARD -j KIWI_GW_GUARD") [ -e "$T/guard" ] ;;
        *"-D FORWARD -j KIWI_GW_GUARD") rm -f "$T/guard" ;;
        *"-C "*) return 1 ;;
    esac
}
iptables-restore() {
    local t; t=$(cat)
    [[ -z ${LOCK:-} ]] || { echo "Another app is currently holding the xtables lock" >&2; return 4; }
    if [[ -n $REFUSE && $t =~ $REFUSE ]]; then echo "iptables-restore: refused" >&2; return 1; fi
    echo "$t" >>"$T/log"
    [[ $t != *":KIWI_GW_IN "* ]] || echo "$t" > "$T/in"
    [[ $t != *":KIWI_GW_GUARD "* ]] || echo "$t" > "$T/guard"
}
nft() { echo "nft $*" >>"$T/log"; [ "$1" != -f ] || cat >>"$T/log"; }
wg() { echo "kiwi-mesh-a key 192.0.2.1:51820"; }
ping() { echo "ping $*" >>"$T/log"; return 1; }
sleep() { looked=$((${looked:-0} + 1)); [[ $looked -le ${LOOKS:-1} ]]; }
systemctl() {
    echo "systemctl $*" >>"$T/log"
    case "$1" in
        list-jobs) echo "$JOB" ;;
        is-enabled) [ "$ON" = yes ] ;;
        is-active) [ "$FW" = yes ] ;;
    esac
}
export -f ip iptables iptables-restore nft systemctl
'''
        log = Path(self.tmp, "log")
        log.write_text("")
        e = dict(os.environ, T=self.tmp, KIWI_GW_IPV4_CONF=self.tmp, KIWI_GW_STATE=self.tmp + "/state",
                 BR="", JOB="", FW="", ON="", REFUSE="", PATH=self.tmp + ":" + os.environ["PATH"])
        e.update(env)
        # (only against a script that hangs: 40 looks of the watch take 1 s alone and over 10 s beside 23 other tests)
        r = subprocess.run(["bash", "-c", stub + script.replace("/var/lib/kiwi-gateway", e["KIWI_GW_STATE"]), "bash", action],
                           timeout=60, capture_output=True, text=True, env=e)
        self.assertEqual(r.returncode, code, r.stdout + r.stderr)
        self.said = r.stdout + r.stderr
        return log.read_text()

    def test_gateway_no_bridge(self):
        for mesh in (False, True):
            script = self.gateway(mesh).files["kiwi/gw.sh"][0]
            log = self.run_gateway(script, "stop")
            self.assertIn("route flush table 128", log)
            self.assertNotIn("-o  ", log)
        log = self.run_gateway(self.gateway(proxy=False).files["kiwi/gw.sh"][0])
        self.assertIn("route replace table 128 default dev kiwi-mesh-a", log)
        self.assertNotIn("-o  ", log)

    def test_gateway_late_bridge(self):
        b = self.gateway()
        script = b.files["kiwi/gw.sh"][0]
        self.assertIn("Restart=on-failure", b.units["kn-gateway.service"])
        log = self.run_gateway(script)
        self.assertIn("hook forward", log)
        log = self.run_gateway(script, "watch", BR="podman1", code=1)
        self.assertIn("iptables -C FORWARD -i lan0 -o podman1", log)
        self.assertNotIn("nft delete", log)
        log = self.run_gateway(script, BR="podman1")
        for rule in ("INPUT -i podman1", "FORWARD -i podman1 -o lan0", "FORWARD -i lan0 -o podman1"):
            self.assertIn("iptables -I " + rule, log)

    @staticmethod
    def guard_command(unit, key):
        return json.loads(next(s.split("-c ", 1)[1] for s in unit.splitlines() if s.startswith(key + "=")))

    def test_gateway_guard(self):
        b = self.gateway()
        unit = b.units["kn-gateway-guard.service"]
        self.assertIn("Before=network-pre.target", unit)
        self.assertIn("After=local-fs.target nftables.service ufw.service", unit)
        self.assertNotIn("After=firewalld", unit)
        self.assertIn("PartOf=kn-gateway.service", unit)
        self.assertNotIn("WantedBy=multi-user.target", unit)
        self.assertIn("Requires=kn-gateway-guard.service", b.units["kn-gateway.service"])
        command = self.guard_command(unit, "ExecStart")
        log = self.run_gateway(command, PUB_IFACE="lan0", DOCKER_SUBNET="172.128.0.0/24")
        self.assertIn("type filter hook forward priority -10", log)
        self.assertIn('iifname != "lan0" return', log)
        self.assertIn("ip daddr 172.128.0.0/24 ct state new ct status & dnat == 0 drop", log)
        self.assertIn('oifname != "lan0" return\ndrop', log)
        self.assertNotIn("*mangle", log)
        script = b.files["kiwi/gw.sh"][0]
        for cmd in (self.guard_command(unit, "ExecStop"), script):
            log = self.run_gateway(cmd, "stop", JOB="1 kn-gateway.service restart running")
            self.assertNotIn("nft delete", log)
            self.assertNotIn("route flush table 128", log)
            # the machine goes down, or Docker is updated: the gateway is stopped and still enabled
            log = self.run_gateway(cmd, "stop", ON="yes")
            self.assertNotIn("nft delete", log)
            self.assertNotIn("route flush table 128", log)
        # with automatic detection the card of the last start
        auto = self.guard_command(self.gateway(iface="").units["kn-gateway-guard.service"], "ExecStart")
        self.assertEqual(self.run_gateway(auto, PUB_IFACE="", DOCKER_SUBNET="172.128.0.0/24"), "")
        self.run_gateway(script, BR="br0")
        self.assertIn('iifname != "lan0" return', self.run_gateway(auto, PUB_IFACE="", DOCKER_SUBNET="172.128.0.0/24"))
        log = self.run_gateway(script, BR="br0")
        self.assertNotIn("route flush table 128", log)
        self.assertNotIn("nft delete", log)
        self.assertIn("ip daddr 192.0.2.1 udp dport 51820 return\ndrop", log)
        self.assertIn("--comment kiwi-gw-endpoint -j ACCEPT", log)
        log = self.run_gateway(script.replace("nft list tables", "false"), BR="br0")
        self.assertIn("*mangle\n:KIWI_GW_GUARD", log)
        self.assertIn("-I FORWARD 1 -j KIWI_GW_GUARD", log)
        self.assertIn("--ctstate NEW -m conntrack ! --ctstate DNAT -j DROP", log)
        self.assertIn('--dport 51820 -j RETURN\n-A KIWI_GW_GUARD -i "lan0" -o "lan0" -j DROP\nCOMMIT', log)

    def test_gateway_upgrade(self):
        script = self.gateway().files["kiwi/gw.sh"][0]
        log = self.run_gateway(script, BR="br0", LEGACY="32710: from all iif eth0.10 [detached] lookup 128")
        self.assertLess(log.index("hook forward"), log.index("-D FORWARD -i eth0.10 -o eth0.10 -j DROP"))
        self.assertIn("ip rule del pref 32710 iif eth0.10 table 128", log)
        self.assertIn("ip rule add pref 32710 iif lan0 table 128", log)
        self.assertNotIn("-D FORWARD -i lan0 -o lan0 -j DROP", log)
        # nothing here is from an earlier gateway: rules of the same form are the admin's own
        shutil.rmtree(Path(self.tmp, "state"))
        self.assertNotIn("iptables -D FORWARD", self.run_gateway(script, BR="br0"))

    def test_gateway_waits_with_its_rules(self):
        """While the VPN client does not answer yet, a group of the home network is still held to its rules."""
        script = self.gateway(mesh=False).files["kiwi/gw.sh"][0]
        log = self.run_gateway(script, code=1, BR="br0")
        self.assertIn("ping -c 1", log)
        self.assertLess(log.index("-A KIWI_GW_LAN"), log.index("ping -c 1"))
        self.assertNotIn("iptables -D FORWARD", log)
        self.assertNotIn("iptables -I FORWARD", log)
        self.assertIn("hook forward", log)

    @staticmethod
    def guards(log):
        """How each guard of a run, in turn, closes the VPN for the LAN: for what has no mark of the groups' chain, for all, or not."""
        said = [re.findall(r"^ip daddr 10\.8\.0\.0/16 (.*)$", x.split("}; }")[0], re.M) for x in log.split("table inet kiwi_gateway { chain lan")[1:]]
        return [{"meta mark & 0x2000 == 0 drop": "unmarked", "drop": "shut"}[x[0]] if x else "" for x in said]

    def held(self):
        """The groups' chain in the kernel: its ways in, its rules."""
        text = Path(self.tmp, "in").read_text().splitlines() if Path(self.tmp, "in").exists() else []
        return [[x.split(w)[1] for x in text if x.startswith(w)] for w in ("-A KIWI_GW_IN ", "-A KIWI_GW_LAN -s ")]

    def test_lan_group_without_its_drop(self):
        """The kernel refuses the rule that holds a group of the home network to what it was given: the group kept all of the VPN (a
        review, 29 Dec 2026). The VPN is closed for the LAN then, by the guard and not by the machine's own firewall; the rest goes on."""
        for mesh in (True, False):
            script = self.gateway(mesh).files["kiwi/gw.sh"][0].replace("ping -c 1 -W 2", "true")
            state = Path(self.tmp, "state/firewall.state")
            for before in (False, True):                                    # the first start, and one over rules that stood
                log = self.run_gateway(script, BR="br0", REFUSE="-s 192.168.1.0/24 -j DROP")
                self.assertEqual((self.guards(log)[0], self.guards(log)[-1]), ("unmarked", "shut"))
                self.assertIn("ip daddr 172.128.0.", log.split("ct original ip daddr 10.8.0.25 drop")[0].splitlines()[-1])
                self.assertEqual(self.held(), [[], []])
                self.assertRegex(state.read_text(), r"^closed \d+\n$")
                self.assertIn("The VPN is closed for the LAN until they stand. Its Internet and SSH to this machine go on.", self.said)
                self.assertIn("iptables-restore: refused", self.said)
                self.assertIn("-j MASQUERADE", log)                         # (the Internet)
                self.assertNotIn("INPUT -i lan0", log)
                log = self.run_gateway(script, "watch", REFUSE="-j DROP")
                self.assertEqual((self.guards(log)[-1], self.said), ("shut", ""))
                log = self.run_gateway(script, "watch")
                self.assertEqual(self.guards(log)[-1], "unmarked")
                self.assertRegex(state.read_text(), r"^open \d+\n$")
                self.assertIn("The rules of the LAN groups stand", self.said)
                self.assertEqual(self.held()[1], ["192.168.1.0/24 -m conntrack --ctorigdst 10.8.0.25 -p tcp --dport 443 -j RETURN",
                                                  "192.168.1.0/24 -j DROP"])
            self.run_gateway(script, "stop")
            self.assertEqual((self.held(), Path(self.tmp, "state").exists()), ([[], []], False))

    def test_lan_groups_and_a_firewall_that_takes_nothing(self):
        """A lock that somebody keeps: each try waits for seconds, so there are two and not one for each rule. The guard is nftables'."""
        script = self.gateway().files["kiwi/gw.sh"][0].replace("iptables-restore -w 5", "locked")
        script = 'locked() { cat > /dev/null; echo "iptables-restore -w 5" >> "$T/log"; echo "another app is holding the xtables lock" >&2; return 4; }\n' + script
        log = self.run_gateway(script, BR="br0")
        before = log[:log.index("systemctl is-active")]
        self.assertEqual((before.count("iptables-restore -w 5"), self.guards(log)[-1]), (2, "shut"))
        self.assertIn("another app is holding the xtables lock", self.said)

    def test_lan_groups_stay_over_a_restart(self):
        """First closed, then the groups' rules in one commit, then what lets the LAN in; at a restart and an apply the way into their
        chain never goes."""
        script = self.gateway(mesh=False).files["kiwi/gw.sh"][0].replace("ping -c 1 -W 2", "true")
        log = self.run_gateway(script, BR="br0")
        self.assertEqual(set(self.guards(log)), {"unmarked"})
        self.assertLess(log.index("ip daddr 10.8.0.0/16 meta mark"), log.index("-A KIWI_GW_LAN"))
        self.assertLess(log.index("-A KIWI_GW_LAN"), log.index("-I FORWARD -i lan0"))
        ways = ['-i "lan0" -d 10.8.0.0/16 -j ',
                '-i "lan0" -d %s -m conntrack --ctstate DNAT --ctorigdst 10.8.0.25 -j ' % re.search(r'PROXY_IP="(.*)"', script)[1]]
        ways = [w + to for w in ways for to in ("KIWI_GW_LAN", "MARK --set-xmark 0x2000/0x2000")]
        self.assertEqual(self.held()[0][:4], ways)
        log = self.run_gateway(script, BR="br0")
        self.assertEqual(set(self.guards(log)), {"unmarked"})
        self.assertNotIn("iptables -w 5 -t mangle -D FORWARD -j KIWI_GW_IN", log)
        self.assertIn("COMMIT", log.split("\n-D FORWARD -j KIWI_GW_IN\n-I FORWARD 1 -j KIWI_GW_IN\n")[1][:7])
        # another card: that of before is held too, as long as its routes are there
        new = script.replace('PUB_IFACE="lan0"', 'PUB_IFACE="lan1"', 1)
        self.run_gateway(new, BR="br0", code=0)
        log = Path(self.tmp, "log").read_text()
        self.assertLess(log.index('-i "lan0" -d 10.8.0.0/16'), log.index("rule del pref 32710 iif lan0"))
        self.assertEqual(self.held()[0][:4], [x.replace("lan0", "lan1") for x in ways])
        # no groups any more: nothing of it stays
        none = self.stack({"gateway": {}, "vpn-client": {}}, pub_iface="lan1", files={"vpn-client/wireguard_config": b"wg"})
        self.assertEqual(set(self.guards(self.run_gateway(none.files["kiwi/gw.sh"][0].replace("ping -c 1 -W 2", "true"), BR="br0"))), {""})
        self.assertEqual(self.held(), [[], []])
        self.assertFalse(Path(self.tmp, "state/firewall.state").exists())

    def test_lan_groups_at_boot(self):
        """The guard's unit runs long before gw.sh: the VPN is closed for all of the LAN that did not go through the groups' chain."""
        unit = self.gateway().units["kn-gateway-guard.service"]
        env = dict(re.findall(r'"(VPN_RANGES|OWN_MESH_IP|PROXY_IP|DOCKER_SUBNET)=([^"]*)"', unit), PUB_IFACE="lan0")
        self.assertEqual((env["VPN_RANGES"], env["OWN_MESH_IP"]), ("10.8.0.0/16", "10.8.0.25"))
        command = self.guard_command(unit, "ExecStart")
        self.assertEqual(self.guards(self.run_gateway(command, **env)), ["unmarked"])
        log = self.run_gateway(command, **dict(env, VPN_RANGES=""))             # (no groups)
        self.assertEqual((self.guards(log), "0x2000" in log), ([""], False))
        for there in (False, True):                                             # without nftables. The groups' chain stays the first
            if there:
                Path(self.tmp, "in").write_text("")
            log = self.run_gateway(command.replace("nft list tables", "false"), **env)
            self.assertIn('-A KIWI_GW_GUARD -i "lan0" -d 10.8.0.0/16 -m mark --mark 0/0x2000 -j DROP\n', log)
            self.assertIn("-m conntrack --ctorigdst 10.8.0.25 -m mark --mark 0/0x2000 -j DROP\n", log)
            self.assertEqual("-I FORWARD 1 -j KIWI_GW_GUARD\n-D FORWARD -j KIWI_GW_IN\n-I FORWARD 1 -j KIWI_GW_IN\n" in log, there)
        # a lock that somebody keeps: it is not known whether the jump is there, and a second one would stay for good
        log = self.run_gateway(command.replace("nft list tables", "false"), code=1, LOCK="1", **env)
        self.assertIn("iptables -w 5 -t mangle -C FORWARD -j KIWI_GW_GUARD", log)
        self.assertNotIn("*mangle", log)

    def test_lan_groups_and_a_lock(self):
        """Somebody keeps the xtables lock: the watch leaves what stands and opens nothing; at an apply the VPN is closed until the new
        rules are in, by the watch then."""
        script = self.gateway(mesh=False).files["kiwi/gw.sh"][0].replace("ping -c 1 -W 2", "true")
        self.run_gateway(script, BR="br0")
        held = self.held()
        log = self.run_gateway(script, "watch", LOCK="1")
        self.assertEqual((self.guards(log), self.held(), self.said), ([], held, ""))
        new = script.replace("--dport 443", "--dport 444")
        log = self.run_gateway(new.replace("\nremember || exit 1", "\nexit 0"), BR="br0", LOCK="1")
        self.assertEqual((self.guards(log)[-1], self.held()), ("shut", held))
        self.assertIn("xtables lock", self.said)
        self.assertRegex(Path(self.tmp, "state/firewall.state").read_text(), r"^closed \d+\n$")
        self.assertEqual(self.guards(self.run_gateway(new, "watch", LOCK="1")), [])
        self.assertEqual(self.guards(self.run_gateway(new, "watch"))[-1], "unmarked")
        self.assertIn("--dport 444", self.held()[1][0])

    def test_lan_groups_and_a_firewalld_reload(self):
        """With its iptables backend a reload of firewalld takes out every rule of iptables. The guard is there all the time, closed for
        what did not go through the groups' chain; without nftables it is put back at once."""
        self.firewall()
        tool = Path(self.tmp, "firewall-cmd")
        tool.write_text(tool.read_text().replace('--reload) ', '--reload) rm -f "$T/in"; '))
        script = self.gateway(mesh=False).files["kiwi/gw.sh"][0].replace("ping -c 1 -W 2", "true")
        for nft in (True, False):
            log = self.run_gateway(script if nft else script.replace("nft list tables", "false"), BR="br0", FW="yes")
            before, after = log.split("fw -q --reload\n")
            self.assertEqual(self.guards(before)[-1:], ["unmarked"] if nft else [])
            first = [x for x in after.splitlines() if not x.startswith("iptables -w 5 -t mangle -C ")][:3]
            self.assertIn("nft list tables" if nft else "*mangle", first[0])
            self.assertIn("-j KIWI_GW_GUARD" if not nft else "nft -f -", "\n".join(first))
            self.assertLess(after.index("-A KIWI_GW_LAN"), after.index("iptables -I FORWARD"))
            self.assertEqual(len(self.held()[1]), 2)
            self.run_gateway(script, "stop", FW="yes")
            for d in ("live", "saved"):
                for f in Path(self.tmp, d).iterdir():
                    f.unlink()

    def test_the_guard_of_a_start_without_nftables(self):
        """At boot nft did not answer yet and the guard went into iptables; the one of nft came beside it a moment later, and the VPN stayed
        closed for good (a review, 29 Dec 2026). It goes when the other stands, and no guard takes the mark from the next one."""
        b = self.gateway()
        script = b.files["kiwi/gw.sh"][0].replace("ping -c 1 -W 2", "true")
        unit = b.units["kn-gateway-guard.service"]
        env = dict(re.findall(r'"(VPN_RANGES|OWN_MESH_IP|PROXY_IP|DOCKER_SUBNET)=([^"]*)"', unit), PUB_IFACE="lan0")
        self.run_gateway(self.guard_command(unit, "ExecStart").replace("nft list tables", "false"), **env)
        guard = Path(self.tmp, "guard")
        self.assertIn("-m mark --mark 0/0x2000 -j DROP", guard.read_text())
        self.assertNotIn("--set-xmark", guard.read_text())
        log = self.run_gateway(script, BR="br0")
        self.assertLess(log.index("hook forward"), log.index("iptables -w 5 -t mangle -D FORWARD -j KIWI_GW_GUARD"))
        self.assertIn("iptables -w 5 -t mangle -X KIWI_GW_GUARD", log)
        self.assertFalse(guard.exists())
        self.assertNotIn("-D FORWARD -j KIWI_GW_GUARD", self.run_gateway(script, "watch"))

    def test_an_apply_on_a_full_disk(self):
        """The new record could not be written after what stood was taken out: with FORWARD's policy DROP the LAN had no Internet (a
        review, 29 Dec 2026)."""
        script = self.gateway().files["kiwi/gw.sh"][0].replace("ping -c 1 -W 2", "true")
        self.run_gateway(script, BR="br0")
        record = Path(self.tmp, "state/remove.sh")
        before = record.read_text()
        new = Path(self.tmp, "state/remove.sh.new")
        new.symlink_to("/dev/full")
        log = self.run_gateway(script, BR="br0", code=1)
        for gone in ("iptables -D FORWARD", "iptables -t nat -D", "ip route flush", "ip rule del"):
            self.assertNotIn(gone, log)
        self.assertEqual((record.read_text(), os.path.lexists(new)), (before, False))
        self.assertIn("iptables -D FORWARD", self.run_gateway(script, BR="br0"))

    def test_lan_group_rules_come_back_one_by_one(self):
        """Two rules refused, one of them taken again: it goes in although the whole list does not (a review, 29 Dec 2026). The tries of
        each rule by itself get rarer."""
        groups = ["192.168.1.0/24 to 10.8.0.30 tcp:443,tcp:22", "192.168.1.0/24 drop"]
        script = self.stack({"gateway": {"lan_groups": groups}, "mesh": {}}, pub_iface="lan0", files={"mesh/config_a": b"wg"}).files["kiwi/gw.sh"][0]
        self.run_gateway(script, BR="br0", REFUSE="--dport (443|22) ")
        self.assertEqual(self.held()[1], ["192.168.1.0/24 -j DROP"])
        log = self.run_gateway(script, "watch", REFUSE="--dport 443 ")
        self.assertEqual(self.held()[1], ["192.168.1.0/24 -d 10.8.0.30 -p tcp --dport 22 -j RETURN", "192.168.1.0/24 -j DROP"])
        log = self.run_gateway(script, "watch", REFUSE="--dport 443 ", LOOKS="40")
        self.assertEqual((log.count("-X KIWI_GW_TRY"), self.said), (6, ""))     # 1, 2, 4, 8, 16, 32
        # nothing at all goes in for a moment: what stands stays
        held = self.held()
        log = self.run_gateway(script, "watch", REFUSE=".")
        self.assertEqual((self.held(), set(self.guards(log))), (held, {"unmarked"}))

    def test_lan_groups_and_a_full_disk(self):
        """No half file stays and none of before, which would be wrong now; the same line comes once, not every 30 seconds."""
        script = self.gateway().files["kiwi/gw.sh"][0].replace("ping -c 1 -W 2", "true")
        self.run_gateway(script, BR="br0")
        state, new = Path(self.tmp, "state/firewall.state"), Path(self.tmp, "state/firewall.state.new")
        new.symlink_to("/dev/full")
        self.run_gateway(script.replace("--dport 443", "--dport 444"), "watch", REFUSE="--dport 444")
        self.assertEqual((os.path.lexists(new), state.exists()), (False, False))
        self.assertNotIn("No space left", self.said)
        new.mkdir()
        for refuse, line in (("--dport 444", "left out a rule of group:192.168.1.0/24"), ("-j DROP", "The VPN is closed for the LAN")):
            Path(self.tmp, "in").unlink()
            log = self.run_gateway(script.replace("--dport 443", "--dport 444"), "watch", REFUSE=refuse, LOOKS="4")
            self.assertEqual((self.said.count("[kiwi-gw]"), self.said.count(line)), (1, 1), self.said)
            if "444" in refuse:
                self.assertEqual(log.count("-X KIWI_GW_TRY"), 3)
            Path(self.tmp, "in").touch()

    def test_lan_group_without_one_rule(self):
        """One rule refused: what it gives stays closed, the rest of the group's rules and the other groups work, the machine says so,
        and the watch puts the rule in as soon as the kernel takes it. The state file is for others to read: full disk or damaged, the
        tries go on."""
        two = ["192.168.1.0/24 to 10.8.0.30 tcp:443,tcp:22", "192.168.1.0/24 drop", "192.168.2.0/24 to 10.8.0.30 tcp:22", "192.168.2.0/24 drop"]
        script = self.stack({"gateway": {"lan_groups": two}, "mesh": {}}, pub_iface="lan0", files={"mesh/config_a": b"wg"}).files["kiwi/gw.sh"][0]
        state, new = Path(self.tmp, "state/firewall.state"), Path(self.tmp, "state/firewall.state.new")
        ssh = "-d 10.8.0.30 -p tcp --dport 22 -j RETURN"
        some = ["192.168.1.0/24 " + ssh, "192.168.1.0/24 -j DROP", "192.168.2.0/24 " + ssh, "192.168.2.0/24 -j DROP"]
        for broken in ("", "damaged", "full"):
            log = self.run_gateway(script, BR="br0", REFUSE="192.168.1.0/24 -d 10.8.0.30 -p tcp --dport 443")
            self.assertEqual((self.held()[1], self.guards(log)[-1]), (some, "unmarked"))
            self.assertIn("iptables -w 5 -t mangle -X KIWI_GW_TRY", log)
            self.assertIn("The firewall left out a rule of group:192.168.1.0/24. What it allows stays closed: "
                          "192.168.1.0/24 -d 10.8.0.30 -p tcp --dport 443 -j RETURN", self.said)
            self.assertIn("iptables-restore: refused", self.said)
            self.assertRegex(state.read_text(), r"^open \d+ groups=192.168.1.0/24\n$")
            if broken == "damaged":
                state.write_text("open\n")
            if broken == "full":
                state.unlink()
                new.mkdir()
            self.run_gateway(script, "watch", REFUSE="--dport 443")
            self.assertEqual(self.held()[1], some)
            if broken != "full":
                self.assertRegex(state.read_text(), r"^open \d+ groups=192.168.1.0/24\n$")
            log = self.run_gateway(script, "watch")
            self.assertEqual((len(self.held()[1]), set(self.guards(log))), (5, {"unmarked"}))
            if broken == "full":
                new.rmdir()
            log = self.run_gateway(script, "watch")
            self.assertNotIn("-A KIWI_GW_LAN", log)                     # (nothing to do)
            self.assertRegex(state.read_text(), r"^open \d+\n$")
        Path(self.tmp, "in").unlink()                                   # something else took the chain out
        self.run_gateway(script, "watch")
        self.assertEqual(len(self.held()[1]), 5)

    def test_gateway_change_and_stop(self):
        old = self.gateway(iface="eth0.10").files["kiwi/gw.sh"][0]
        new = self.gateway(iface="eth0").files["kiwi/gw.sh"][0]
        self.run_gateway(old, BR="br0")
        log = self.run_gateway(new, BR="br1")
        self.assertLess(log.index('iifname != "eth0"'), log.index("route flush table 128"))
        self.assertIn("iptables -D FORWARD -i eth0.10 -o br0", log)
        self.assertNotIn("nft delete", log)
        for pref in ("32700", "32705", "32710"):
            self.assertIn("ip rule del pref " + pref + " iif eth0.10 ", log)
            self.assertIn("ip rule add pref " + pref + " iif eth0 ", log)
        # Taken off, after a new bundle replaced gw.sh and the bridge disappeared.
        log = self.run_gateway(old, "stop")
        self.assertIn("route flush table 128", log)
        self.assertIn("iptables -D FORWARD -i eth0 -o br1", log)
        self.assertIn("nft delete table inet kiwi_gateway", log)
        self.assertFalse(Path(self.tmp, "state").exists())

    def test_gateway_failed_start_removal(self):
        b = self.gateway(mesh=False)
        script = b.files["kiwi/gw.sh"][0]
        guard = b.units["kn-gateway-guard.service"]
        for cmd in (self.guard_command(guard, "ExecStop"), *[next(s[5:] for s in u.splitlines() if s.startswith("Gone="))
                                                           for u in (guard, b.units["kn-gateway.service"])]):
            self.run_gateway(script, code=1)
            log = self.run_gateway(script, "stop", SERVICE_RESULT="exit-code")
            self.assertNotIn("nft delete", log)
            log = self.run_gateway(cmd, "stop")
            self.assertIn("nft delete table inet kiwi_gateway", log)
            self.assertIn("-D FORWARD -j KIWI_GW_GUARD", log)
            self.assertIn("route flush table 128", log)
            self.assertFalse(Path(self.tmp, "state").exists())

    def firewall(self):
        tool = Path(self.tmp, "firewall-cmd")
        tool.write_text('''#!/bin/bash
echo "fw $*" >> "$T/log"
[[ ! -e $T/down ]] || exit 252
d=$T/live
[[ $* != *--permanent* ]] || d=$T/saved
case ${!#} in
    --get-policies) if [[ -e $d/policy ]]; then echo kiwi-lan-gateway; fi ;;
    --new-policy=*) touch "$d/policy" ;;
    --delete-policy=*) rm -f "$d/policy" "$d/zone" ;;
    --list-ingress-zones) cat "$d/zone" 2>/dev/null || : ;;
    --add-ingress-zone=*) echo "${!#}" | cut -d= -f2 > "$d/zone" ;;
    --remove-ingress-zone=*) rm -f "$d/zone" ;;
    --get-target) echo ACCEPT ;;
    --list-egress-zones) echo ANY ;;
    --remove-egress-zone=*) [[ ! -e $T/busy ]] || exit 9; touch "$T/disconnected" ;;
    --get-zone-of-interface=kiwi-mesh-site) cat "$d/site" 2>/dev/null || exit 2 ;;
    --get-zone-of-interface=lan0) echo home ;;
    --get-zone-of-interface=lan1) echo work ;;
    --add-interface=*) echo trusted > "$d/site" ;;
    --query-interface=*) grep -qx trusted "$d/site" 2>/dev/null ;;
    --remove-interface=*) rm -f "$d/site" ;;
    --query-source=*) [[ -e $d/source ]] ;;
    --add-source=*) touch "$d/source" ;;
    --remove-source=*) rm -f "$d/source" ;;
    --reload) cp "$T/saved/"* "$T/live/" ;;
    --query-egress-zone=*|--add-egress-zone=*|--set-target=*) ;;
    *) exit 9 ;;
esac
''')
        tool.chmod(0o755)
        dirs = [Path(self.tmp, name) for name in ("live", "saved")]
        for d in dirs:
            d.mkdir()
        return dirs

    def test_gateway_firewalld_upgrade(self):
        dirs = self.firewall()
        for d in dirs:
            (d / "policy").touch()
            (d / "zone").write_text("home")
            (d / "site").write_text("trusted")
        b = self.gateway(iface="lan1")
        log = self.run_gateway(b.files["kiwi/gw.sh"][0], BR="br0", FW="yes")
        self.assertNotIn("--reload", log)
        for d in dirs:
            self.assertEqual((d / "zone").read_text().strip(), "work")
        state = Path(self.tmp, "state")
        for marker in ("policy", "site", "site--permanent"):
            self.assertTrue((state / marker).exists())
        # Gone, with no bundle and the firewall down. A later failure in the runtime policy must not lose the record.
        down = Path(self.tmp, "down")
        down.touch()
        gone = next(s[5:] for s in b.units["kn-gateway.service"].splitlines() if s.startswith("Gone="))
        log = self.run_gateway(gone)
        self.assertIn("systemctl enable " + str(state / "kiwi-gateway-remove.service"), log)
        self.assertIn("systemctl start --no-block kiwi-gateway-remove.service", log)
        down.unlink()
        busy = Path(self.tmp, "busy")
        busy.touch()
        retry = '/bin/bash "$KIWI_GW_STATE/remove.sh" retry'
        log = self.run_gateway(retry, code=1)
        self.assertNotIn("--delete-policy", log)
        self.assertTrue((state / "policy").exists())
        busy.unlink()
        log = self.run_gateway(retry)
        self.assertIn("systemctl disable kiwi-gateway-remove.service", log)
        self.assertTrue(Path(self.tmp, "disconnected").exists())
        self.assertFalse((dirs[1] / "policy").exists())
        self.assertFalse(state.exists())
        for d in dirs:
            self.assertFalse((d / "site").exists())
            self.assertFalse((d / "source").exists())

    def test_gateway_firewalld_runtime_zone(self):
        live, saved = self.firewall()
        (live / "site").write_text("work")
        script = self.gateway().files["kiwi/gw.sh"][0]
        log = self.run_gateway(script, BR="br0", FW="yes")
        self.assertNotIn("--reload", log)
        self.assertNotIn("--add-interface", log)
        self.run_gateway(script, "stop", FW="yes")
        self.assertEqual((live / "site").read_text(), "work")
        self.assertFalse((saved / "site").exists())

    def test_gateway_firewalld_hand_set(self):
        dirs = self.firewall()
        script = self.gateway().files["kiwi/gw.sh"][0]
        for zone in ("work", "trusted", ""):
            for d in dirs:
                if zone:
                    (d / "site").write_text(zone)
                else:
                    (d / "site").unlink()
                (d / "source").touch()
            log = self.run_gateway(script, BR="br0", FW="yes")
            self.assertNotIn("--change-interface", log)
            self.assertEqual("--add-interface" in log, not zone)
            if not zone:                 # changed after the apply
                for d in dirs:
                    (d / "site").write_text("work")
            log = self.run_gateway(script, "stop", FW="yes")
            self.assertNotIn("--remove-interface", log)
            self.assertNotIn("--remove-source", log)
            for d in dirs:
                self.assertEqual((d / "site").read_text(), zone or "work")
            self.assertFalse(Path(self.tmp, "state").exists())

    def test_gateway_local_proxy(self):
        for mesh in (True, False):
            script = self.gateway(mesh).files["kiwi/gw.sh"][0]
            self.assertIn('"$PROXY_IP -m conntrack --ctstate DNAT --ctorigdst $OWN_MESH_IP"', script)
            self.assertIn("--ctorigdst 10.8.0.25 -p tcp --dport 443 -j RETURN", script)

    def warnings(self, apps, master=False, runtime="podman"):
        if master:
            gate = render.MACHINES["gate"]
            cfg = dict(gate["master"])
            cfg.update(apps)
            cfg["vpn-server"] = dict(gate["master"]["vpn-server"], **apps.get("vpn-server", {}))
            data = dict(gate, master=dict(cfg, modules=list(cfg)))
        else:
            cfg = {"vpn-client": {}, "reverse-proxy": render.TLS, **apps}
            data = dict(render.SH3, node=dict(cfg, modules=list(cfg)))
        m, b = self.stack_of(data, runtime=runtime)
        return "\n".join(m.warnings), b

    def test_pxe_dhcp(self):
        warnings, b = self.warnings({"dns": dict(dhcp_enabled=True, dhcp_start="300.1.1.1"), "dhcp-relay": {}, "netboot": {}})
        for key in ("dns.dhcp_start", "300.1.1.1", "dns.dhcp_end", "dns.dhcp_router", "netboot.address"):
            self.assertIn(key, warnings)
        self.assertNotIn("67/udp", warnings)
        self.assertEqual(b.compose["services"]["kn-netboot"]["environment"]["NETBOOT_DHCP"], "pihole")

    def test_netboot_settings(self):
        warnings, _ = self.warnings({"netboot": dict(http_port=65536, https_port=65536, tls_privkey=render.TLS["tls_privkey"])})
        for word in ("http_port", "https_port", "different", "tls_fullchain"):
            self.assertIn(word, warnings)

    def test_dns_records(self):
        warnings, _ = self.warnings({"dns": dict(extra_records={"one two": "192.0.2.1", "bad": "300.0.0.1", "ok": "2001:db8::1"})})
        self.assertIn("one two", warnings)
        self.assertIn("300.0.0.1", warnings)
        self.assertNotIn("2001:db8", warnings)

    def test_phone_overlap(self):
        link = dict(mesh="10.8.0.0/16", endpoint="example.org", public_key="key", domain="office",
                    dns="10.8.0.1", seen_as=dict(mesh="10.209.0.0/16", link="10.209.0.2"))
        warnings, _ = self.warnings({"vpn-server": dict(phones_subnet="10.209.0.0/17", federation={"office": link})}, True)
        for word in ("office", "10.209.0.0/16", "10.209.0.0/17"):
            self.assertIn(word, warnings)

    def test_ring_ports(self):
        warnings, _ = self.warnings({"tang": dict(rings={"a": "443", "b": "70000"}),
                                     "vpn-server": dict(local_rings={"c": "70002"})}, True)
        for word in ("tang.rings", "70000", "local_rings", "70002", "443/tcp", "reverse-proxy"):
            self.assertIn(word, warnings)

    def test_a_forward_to_no_port_is_refused(self):
        """The firewall takes no rule for it, and the whole VPN server stayed closed."""
        for relay in ({"0": "10.8.0.2:7500"}, {"70001": "10.8.0.2:7500"}, {"7500": "10.8.0.2:70001"}, {"7500": "10.8.0.2:0"}):
            with self.subTest(relay=relay), self.assertRaisesRegex(KiwiError, "unlock_relay.*1 to 65535"):
                self.warnings({"vpn-server": dict(unlock_relay=relay)}, True)
        self.warnings({"vpn-server": dict(unlock_relay={"7500": "10.8.0.2:65535"})}, True)

    def test_public_tang_ports_are_checked_before_rendering(self):
        for port in ("0", "65536", "70005"):
            for name, cfg in (("tang", dict(public={"infra": port})),
                              ("vpn-server", dict(unlock_public={port: "10.8.0.2:7590"})),
                              ("vpn-server", dict(unlock_public={"7700": "10.8.0.2:" + port}))):
                with self.subTest(cfg=cfg), self.assertRaisesRegex(KiwiError, "1 to 65535"):
                    self.warnings({name: cfg}, name == "vpn-server")
        for port in ("1", "65535"):
            self.warnings({"tang": dict(public={"infra": port})})
            self.warnings({"vpn-server": dict(unlock_public={port: "10.8.0.2:" + port})}, True)

    def test_a_public_port_cannot_reuse_a_home_ring(self):
        for port in ("7500", "07500", 7500):
            with self.subTest(port=port), self.assertRaisesRegex(KiwiError, "tang.public.*7500"):
                self.stack({"tang": dict(rings={"a": "7500", "b": "7501"}, public={"b": port}, stopped=["a"])})
            for config in (dict(local_rings={"a": "7500"}, unlock_public={port: "10.8.0.2:7590"}),
                           dict(unlock_relay={"7500": "10.8.0.2:7500"}, unlock_public={port: "10.8.0.2:7590"}),
                           dict(unlock_relay={"7600": "10.8.0.2:7500"}, unlock_public={"7700": "10.8.0.2:%s" % port})):
                with self.subTest(config=config), self.assertRaisesRegex(KiwiError, "unlock_public"):
                    self.stack({"vpn-server": config}, True)

    def test_host_port_overlap(self):
        for runtime in ("podman", "docker"):
            warnings, _ = self.warnings({"turn": dict(port=51820)}, True, runtime)
            for word in ("51820/udp", "turn", "vpn-server"):
                self.assertIn(word, warnings)
            warnings, _ = self.warnings({"netboot": dict(http_port=443)}, runtime=runtime)
            self.assertIn("443/tcp", warnings)

    def test_turn_limits(self):
        limits = dict(user_quota=-1, total_quota=-2, session_kbps=-3, total_mbps=-4)
        warnings, _ = self.warnings({"turn": limits}, True)
        for key in limits:
            self.assertIn("turn." + key, warnings)

    def test_vip_settings(self):
        warnings, _ = self.warnings({"vip": dict(address="192.168.300.0/35", interface="lan 1", peers=["192.0.2.300"],
                                                  check_ping=["bad address", "gateway.home"], password="kiwi")})
        for key in ("address", "router_id", "peers", "interface", "check_ping", "password"):
            self.assertIn("vip." + key, warnings)
        self.assertNotIn("gateway.home", warnings)

    def test_jail_settings(self):
        bad = dict(ssh_port=70000, ratelimit=-1, maxretry=0, findtime="never", bantime="oops", bantime_max="wrong", ignore=["10.1.2.999"])
        warnings, _ = self.warnings({"fail2ban": bad})
        for key in bad:
            self.assertIn("fail2ban." + key, warnings)
        warnings, _ = self.warnings({"fail2ban": dict(ignore=["192.0.2.0/24", "2001:db8::1", "host.home"], bantime="-1", findtime="1h 30m")})
        self.assertNotIn("fail2ban.", warnings)

    def test_lan_rules(self):
        warnings, b = self.warnings({"gateway": dict(lan_groups=["192.0.2.0/24 to 10.8.0.3 tcp:70000", "a'b drop"])})
        self.assertIn("gateway.lan_groups", warnings)
        self.assertIn("70000", warnings)
        subprocess.run(["bash", "-n"], input=b.files["kiwi/gw.sh"][0], text=True, check=True)

    def test_lan_ranges(self):
        for bad in ("10.8.0.0/16 -j ACCEPT", "$(id)", "10.8.0.0/33", "vpn.home"):
            with self.assertRaisesRegex(modules.KiwiError, "gateway.vpn_subnet must be one IPv4 network"):
                self.stack({"gateway": dict(vpn_subnet=bad), "mesh": {}}, pub_iface="lan0", files={"mesh/config_a": b"wg"})
        # what iptables takes is taken: as a prefix, which nft needs
        for given, is_ in (("10.8.0.0/255.255.0.0", "10.8.0.0/16"), ("10.8.0.25/16", "10.8.0.0/16"), ("10.8.0.0/17,10.8.128.0/255.255.128.0",
                                                                                                  "10.8.0.0/17,10.8.128.0/17")):
            b = self.stack({"gateway": dict(vpn_subnet=given, lan_groups=["192.0.2.0/24 drop"]), "mesh": {}}, pub_iface="lan0",
                           files={"mesh/config_a": b"wg"})
            ranges = " ".join(dict.fromkeys(is_.split(",") + ["10.8.0.0/16"]))
            self.assertIn('\nVPN_SUBNET="%s"\n' % is_, b.files["kiwi/gw.sh"][0])
            self.assertIn('\nVPN_RANGES="%s"\n' % ranges, b.files["kiwi/gw.sh"][0])
            self.assertIn('"VPN_RANGES=%s"' % ranges, b.units["kn-gateway-guard.service"])
        warnings, _ = self.warnings({"gateway": dict(lan_groups=["192.0.2.0/24 to 10.8.0.3 tcp:022", "192.0.2.0/24 to 10.8.0.3 tcp:22"])})
        self.assertIn("tcp:022", warnings)                              # (iptables reads an octal number)
        self.assertNotIn("tcp:22", warnings)

    def test_onion_keys(self):
        keys = {"special name": dict(address="name.onion", public="AA==", secret="test'key", clients={"a b": "word'key"})}
        warnings, b = self.warnings({"onion": dict(keys=keys)})
        for word in ("onion.keys", "address", "secret", "client", "name"):
            self.assertIn(word, warnings)
        self.assertNotIn("test'key", warnings)
        subprocess.run([DASH, "-n"], input=b.files["kn-onion/etc/start.sh"][0], text=True, check=True)

    def test_a_master_without_the_socks_names_fetches_them_soon_after_a_boot(self):
        """A master in RAM boots without the file; on a disk it is there, and nothing is fetched twice."""
        b = self.stack({"dns": dict(mullvad_socks=True)}, master=True, docker_dir="/srv/stack")
        self.assertIn("OnBootSec=1min\n", b.units["km-mullvad-socks-first.timer"])
        self.assertNotIn("Randomized", b.units["km-mullvad-socks-first.timer"])
        first = b.units["km-mullvad-socks-first.service"]
        script = b.files["kiwi/mullvad-socks.sh"][0]
        path = re.search(r"dir='(.*)'", script).group(1) + "/" + re.search(r"(?m)^hosts=(.*)$", script).group(1)
        self.assertIn("ConditionPathExists=!%s\n" % path, first)
        self.assertIn(re.search(r"ExecStart=/usr/bin/systemctl start (.*)", first).group(1), b.units)
        self.assertFalse([u for u in self.stack({"dns": dict(mullvad_socks=False)}, master=True).units if "mullvad" in u])

    def test_both_folders_of_the_image_cache_share_its_size(self):
        for size, half in (("20g", 10240), ("5g", 2560), ("300m", 150), ("1m", 1)):
            conf = self.stack({"cache": dict(files_size=size)}).files["kn-cache/files-nginx.conf"][0]
            self.assertTrue(conf.startswith("# The install images"))
            self.assertEqual(re.findall("max_size=([^ ]+)", conf), ["%dm" % half] * 2)
        for size in ("", "0g", "00m"):                      # nothing kept: the images of today went at the next start
            with self.subTest(size=size):
                with self.assertRaisesRegex(KiwiError, "cache.files_size is empty or 0"):
                    self.stack({"cache": dict(files_size=size)})
                self.stack({"cache": dict(files_size=size, files=False)})
                with self.assertRaisesRegex(KiwiError, "cache.apt_size is empty or 0"):
                    self.stack({"cache": dict(apt_size=size)})
                self.stack({"cache": dict(apt_size=size, apt=False)})
        self.assertIn("max_size=7g ", self.stack({"cache": dict(apt_size="7g")}).files["kn-cache/apt-nginx.conf"][0])

    def test_the_caches_ask_the_networks_dns(self):
        for runtime in ("podman", "docker"):
            b = self.stack({"cache": {}, "reverse-proxy": {}}, runtime=runtime)
            server = re.search(r"resolver (\S+) valid", b.files["kn-nginx/nginx.conf"][0]).group(1)
            for name in ("files", "apt"):
                self.assertEqual(re.findall(r"resolver ([^;]*) valid", b.files["kn-cache/%s-nginx.conf" % name][0]), [server])

    def test_empty_registry_list(self):
        warnings, b = self.warnings({"cache": dict(registries=[])})
        self.assertIn("cache.registries", warnings)
        self.assertIn("kn-cache-files", b.services)
        # its site asks a container that runs, which says 404 for a registry: not a mirror that is not there (502 each time)
        for apps, server in ((dict(registries=[]), "files:8080"), (dict(registries=[], files=False), "apt:3142"), ({}, "docker:5000"),
                             (dict(registries=["quay.io"]), "quay:5000")):
            b = self.stack({"cache": apps, "reverse-proxy": {}})
            name, _, port = server.partition(":")
            self.assertIn("set $backend http://kn-cache-%s;" % server, b.files["kn-nginx/nginx.conf"][0])
            self.assertIn("kn-cache-" + name, b.services)
