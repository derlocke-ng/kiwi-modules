"""Network settings, rendered services and host scripts."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_render as render  # noqa: E402
from kiwimodules import modules  # noqa: E402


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

    def test_stopped_ring(self):
        for runtime in ("podman", "docker"):
            for master in (False, True):
                b = self.stack({"tang": dict(rings={"a": "7500", "b": "7501"}, stopped=["a"])}, master, runtime=runtime)
                name = ("km" if master else "kn") + "-tang-"
                rings = b.compose["services"]
                self.assertEqual(rings[name + "a"]["restart"], "no")
                self.assertIn(name + "a", b.ready_services)
                self.assertIn(name + "b", b.services)
                self.assertNotIn(name + "a", b.services)
                if runtime == "podman":
                    self.assertNotIn("WantedBy=", b.quadlets[name + "a.container"])
                    self.assertIn("WantedBy=", b.quadlets[name + "b.container"])
                if not master:
                    self.assertEqual(rings[name + "a"]["ports"], ["7500:7500"])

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
            b = self.stack({"dns": dict(listen=listen), "vip": dict(address="192.168.1.70/24")})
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

    def gateway(self, mesh=True):
        cfg = {"gateway": {"lan_groups": ["192.168.1.0/24 to 10.8.0.25 tcp:443", "192.168.1.0/24 drop"]},
               "reverse-proxy": {}, "mesh" if mesh else "vpn-client": {}}
        return self.stack(cfg, pub_iface="lan0", files={"mesh/config_a": b"wg", "vpn-client/wireguard_config": b"wg"})

    def run_gateway(self, script, action, enabled=True):
        stub = '''ip() {
    echo "ip $*" >>"$T/log"
    case "$*" in "link show kiwi-mesh-a") return 0 ;; *) return 1 ;; esac
}
iptables() { echo "iptables $*" >>"$T/log"; [ "$1" != -C ]; }
wg() { :; }
systemctl() { [ "$1" = is-enabled ] && echo enabled; }
'''
        if not enabled:
            stub += "systemctl() { return 1; }\n"
        log = Path(self.tmp, "log")
        log.write_text("")
        r = subprocess.run(["bash", "-c", stub + script, "bash", action], timeout=10, capture_output=True, text=True,
                           env=dict(os.environ, T=self.tmp, KIWI_GW_IPV4_CONF=self.tmp))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return log.read_text()

    def test_gateway_no_bridge(self):
        for mesh in (False, True):
            script = self.gateway(mesh).files["kiwi/gw.sh"][0]
            log = self.run_gateway(script, "stop", enabled=False)
            self.assertIn("route flush table 128", log)
            self.assertNotIn("-o  ", log)
            if mesh:
                log = self.run_gateway(script, "start")
                self.assertIn("route replace table 128 default dev kiwi-mesh-a", log)
                self.assertNotIn("-o  ", log)

    def test_gateway_guard(self):
        b = self.gateway()
        self.assertIn("kn-gateway-guard.service", b.units)
        unit = b.units["kn-gateway-guard.service"]
        self.assertIn("Before=network-pre.target", unit)
        self.assertIn("--ctstate DNAT", unit)
        script = b.files["kiwi/gw.sh"][0]
        for action in ("stop", "start"):
            log = self.run_gateway(script, action)
            self.assertNotIn("route flush table 128", log)
            self.assertNotIn("rule del pref 32700", log)
            self.assertNotIn("-D FORWARD -i lan0 -o lan0 -j DROP", log)
            self.assertNotIn("-D FORWARD -i lan0 -d 172.128.0.0/24 -m conntrack", log)
        self.assertIn("--delete-policy=kiwi-lan-gateway", b.units["kn-gateway.service"])
        self.assertIn("--remove-interface=kiwi-mesh-site", b.units["kn-gateway.service"])

    def test_gateway_local_proxy(self):
        for mesh in (True, False):
            script = self.gateway(mesh).files["kiwi/gw.sh"][0]
            self.assertIn('--ctstate DNAT --ctorigdst "$OWN_MESH_IP" -j KIWI_GW_LAN', script)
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
                                     "vpn-server": dict(unlock_relay={"0": "10.8.0.2:70001"}, local_rings={"c": "70002"})}, True)
        for word in ("tang.rings", "70000", "unlock_relay", "70001", "local_rings", "70002", "443/tcp", "reverse-proxy"):
            self.assertIn(word, warnings)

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
                                                  check_ping=["bad address", "gateway.home"])})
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

    def test_onion_keys(self):
        keys = {"special name": dict(address="name.onion", public="AA==", secret="test'key", clients={"a b": "word'key"})}
        warnings, b = self.warnings({"onion": dict(keys=keys)})
        for word in ("onion.keys", "address", "secret", "client", "name"):
            self.assertIn(word, warnings)
        self.assertNotIn("test'key", warnings)
        subprocess.run([DASH, "-n"], input=b.files["kn-onion/etc/start.sh"][0], text=True, check=True)

    def test_empty_registry_list(self):
        warnings, b = self.warnings({"cache": dict(registries=[])})
        self.assertIn("cache.registries", warnings)
        self.assertIn("kn-cache-files", b.services)
