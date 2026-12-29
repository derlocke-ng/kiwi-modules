#!/bin/bash
# Drill: who gets to the admin pages of a node behind two masters. The module's own nginx image with its rendered settings, and a real
# ejabberd behind it. Made up, in network namespaces of its own: a lab machine, as root.
#   tests/live/admin-pages.sh [WORKDIR]      (the checkout is the folder it is run from; podman, iproute2, python3 with PyYAML and Jinja2)
# Checked: a stranger behind a master, a stranger at the machine itself, one with an address of the containers' range, a forged PROXY line,
# paths that nginx and ejabberd read differently, Tor; and that the VPN and the LAN still get in. RANDOM_PATHS=3000 more paths are made up.
set -eu
src=$PWD; D=${1:-/work/admin-pages}; umask 022; mkdir -p "$D"; D=$(mktemp -d "$D/run-XXXXXX"); n=kiwi-admin-$$
end() { podman rm -f -i -v -t 0 $n-nginx $n-app >/dev/null 2>&1 || true; kill $(jobs -p) 2>/dev/null || true; ip netns del $n 2>/dev/null || true; ip netns del $n-be 2>/dev/null || true; }
trap end EXIT
cat > "$D/render.py" <<'P'
import os, sys
src, d = sys.argv[1:3]
sys.path.insert(0, src + "/lib")
for k in [k for k in os.environ if k.startswith("KIWI_")]: del os.environ[k]
from kiwimodules import modules
cfg = {"vpn-client": {"vpn_provider": "mullvad", "wireguard_private_key": "made-up", "wireguard_addresses": "10.66.1.2/32"}, "paperless": {}, "vault": {"vault_domain": "https://vault.example.org"}, "portainer": {"portainer_hostname": "containers.example.org"},
       "xmpp": {"xmpp_domain": "chat.example.org"},
       "reverse-proxy": {"public": True, "via": ["10.8.0.1", "10.8.0.2"], "rate_limit": 0, "onion": {"chat.example.org": "chat.onion"}}}
b = modules.Renderer().render(modules.StackSpec("node", "box.home", list(cfg), domain="home", vpn_ip="10.8.0.25", module_config=cfg, docker_dir=d))
open(d + "/nginx.conf", "w").write(b.files["km-nginx/nginx.conf"][0] if "km-nginx/nginx.conf" in b.files else b.files["kn-nginx/nginx.conf"][0])
print(next(s["image"] for k, s in b.compose["services"].items() if k.endswith("-nginx")), next(s["image"] for k, s in b.compose["services"].items() if k.endswith("-xmpp")))
P
read -r nginx ejabberd < <(${PY:-python3} "$D/render.py" "$src" "$D")
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3 -subj /CN=lab.example.org -keyout "$D/k.pem" -out "$D/c.pem" 2>/dev/null; chmod 644 "$D"/*.pem
mkdir "$D/banned" "$D/acme"; for h in $(grep -oE '/etc/nginx/acme/[^/]+' "$D/nginx.conf" | sort -u | sed 's|.*/||'); do mkdir "$D/acme/$h"; cp "$D/c.pem" "$D/acme/$h/fullchain.pem"; cp "$D/k.pem" "$D/acme/$h/privkey.pem"; done
printf '%s\n' 'hosts: [chat.example.org]' 'listen:' '  - {port: 5280, ip: "::", module: ejabberd_http, request_handlers: {/upload: mod_http_upload, /admin: ejabberd_web_admin}}' 'modules: {mod_http_upload: {}}' > "$D/ejabberd.yml"
cat > "$D/lab.py" <<'P'
"""dns IP | be | ask PORT-FILE: names of the stack, a stand-in for the other apps, and the questions."""
import http.server, os, random, socket, ssl, sys, threading
from concurrent.futures import ThreadPoolExecutor
if sys.argv[1] == "dns":
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((sys.argv[2], 53))
    while True:
        q, a = s.recvfrom(2048)
        s.sendto(q[:2] + b"\x81\x80\0\1\0\1\0\0\0\0" + q[12:q.index(b"\0", 12) + 5] + b"\xc0\x0c\0\1\0\1\0\0\0\x1e\0\4" + socket.inet_aton("172.31.250.2"), a)
if sys.argv[1] == "be":
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self): self.send_response(200); self.end_headers(); self.wfile.write(b"THE APP")
        def log_message(self, *a): pass
    for p in (80, 8000, 9000): threading.Thread(target=http.server.ThreadingHTTPServer(("172.31.250.2", p), H).serve_forever).start()
    threading.Event().wait()
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
def ask(src, port, name, path="/", proxy=None):
    s = socket.socket(); s.settimeout(5)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((src, 0)); s.connect(("172.31.250.1", port))
        if proxy: s.sendall(("PROXY TCP4 %s 192.0.2.1 4000 443\r\n" % proxy).encode())
        if port != 8043: s = ctx.wrap_socket(s, server_hostname=name)
        s.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (path, name)).encode("latin1")); d = b""
        while True:
            x = s.recv(65536)
            if not x: break
            d += x
    except OSError: d = b""
    finally: s.close()
    t = d.decode("latin1").lower()
    return "cut" if not t else "in" if "the app" in t or "www-authenticate" in t or "location: https://chat.example.org/admin" in t or "location: http://chat.onion/admin" in t else t.split()[1]
bad = 0
def check(what, got, want):
    global bad; ok = got in want; bad += not ok; print("%s %s: %s" % ("ok   " if ok else "WRONG", what, got))
INET, VPN, LAN, M1, M2 = "198.51.100.7", "10.8.0.50", "192.168.1.50", "10.8.0.1", "10.8.0.2"
OUT = ("403", "cut", "400")
for name, path in (("containers.example.org", "/"), ("chat.example.org", "/admin/"), ("vault.example.org", "/admin")):
    for m in (M1, M2):
        check("%s%s, a stranger through %s" % (name, path, m), ask(m, 8443, name, path, INET), OUT)
        check("%s%s, the VPN through %s" % (name, path, m), ask(m, 8443, name, path, VPN), ("in",))
        check("%s%s, a stranger with an address of the containers' range through %s" % (name, path, m), ask(m, 8443, name, path, "172.128.0.9"), OUT)
    check("%s%s, a stranger at the machine" % (name, path), ask(INET, 443, name, path), OUT)
    check("%s%s, the VPN at the machine" % (name, path), ask(VPN, 443, name, path), ("in",))
    for who in (VPN, LAN, "172.128.0.77"): check("%s%s, a forged PROXY line from %s" % (name, path, who), ask(who, 8443, name, path, VPN), ("cut",))
check("containers.example.org, the LAN", ask(LAN, 443, "containers.example.org"), ("in",))
check("vault.example.org, a stranger", ask(M1, 8443, "vault.example.org", "/", INET), ("in",))
check("paperless.box.home, a stranger at the machine", ask(INET, 443, "paperless.box.home"), OUT)
check("paperless.box.home, the LAN", ask(LAN, 443, "paperless.box.home"), ("in",))
paths = ["//admin/", "/%61dmin/", "/%2fadmin/", "/x/../admin/", "/x/..%2fadmin/", "/x#/../admin", "/x#/../admin/", "/upload/x#/../../admin/", "/x%23/../admin/", "/%252e%252e/admin/", "/Admin/", "/x?/../admin/"]
for p in paths:
    check("chat.example.org %s, a stranger" % p, ask(M1, 8443, "chat.example.org", p, INET), OUT + ("404",))
    check("chat.onion %s, over Tor" % p, ask("172.31.250.1", 8043, "chat.onion", p), OUT + ("404",))
N = int(os.environ.get("RANDOM_PATHS", 0))
if N:
    random.seed(652); bits = ["/", "/../", "/..", "admin", "/admin/", "#", "#/", "x", "/x", "%2e%2e", "/%2e%2e/", "%2f", "%23", "%23/", "?", "%3f", "\\", "%5c", ";", "/.", "//", "%252e%252e", "%00", "upload"]
    ps = sorted({"/" + "".join(random.choice(bits) for _ in range(random.randint(2, 7))) + random.choice(["", "/", "/admin/"]) for _ in range(N)})
    with ThreadPoolExecutor(12) as ex: got = [p for p, r in zip(ps, ex.map(lambda p: ask(M1, 8443, "chat.example.org", p, INET), ps)) if r == "in"]
    check("%d made-up paths, a stranger: how many get to ejabberd's admin page" % len(ps), str(len(got)), ("0",)); print("     ", got[:5])
sys.exit(bool(bad))
P
for x in $n $n-be; do ip netns add $x; ip -n $x link set lo up; done
ip -n $n link add ve0 type veth peer name ve0 netns $n-be; ip -n $n link set ve0 up; ip -n $n-be link set ve0 up; ip -n $n addr add 172.31.250.1/24 dev ve0; ip -n $n-be addr add 172.31.250.2/24 dev ve0
dns=$(grep -oE 'resolver [0-9.]+' "$D/nginx.conf" | head -n 1 | cut -d' ' -f2)
for a in 198.51.100.7 10.8.0.1 10.8.0.2 10.8.0.50 192.168.1.50 172.128.0.9 172.128.0.77 "$dns"; do ip -n $n addr add "$a/32" dev lo 2>/dev/null || true; done
ip netns exec $n python3 "$D/lab.py" dns "$dns" & ip netns exec $n-be python3 "$D/lab.py" be &
podman run -d --name $n-app --network "ns:/run/netns/$n-be" -v "$D/ejabberd.yml:/opt/ejabberd/conf/ejabberd.yml:ro,z" "$ejabberd" >/dev/null
hosts=(); for h in $(grep -ohE 'k[nm]-[a-z-]+' "$D/nginx.conf" | sort -u); do hosts+=(--add-host "$h:172.31.250.2"); done
own=(); for f in fullchain:c privkey:k onion-fullchain:c onion-privkey:k; do own+=(-v "$D/${f#*:}.pem:/etc/nginx/${f%:*}.pem:ro,z"); done
podman run -d --name $n-nginx --network "ns:/run/netns/$n" "${hosts[@]}" "${own[@]}" -v "$D/nginx.conf:/etc/nginx/nginx.conf:ro,z" -v "$D/acme:/etc/nginx/acme:ro,z" -v "$D/banned:/etc/nginx/banned:ro,z" "$nginx" >/dev/null
for _ in $(seq 60); do ip netns exec $n curl -s -o /dev/null -m 1 http://172.31.250.2:5280/ && ip netns exec $n curl -sk -o /dev/null -m 1 https://172.31.250.1/x && break || [ $? = 52 ] && break; sleep 1; done
sleep 2; ip netns exec $n python3 "$D/lab.py" ask && echo "all as it should be" || { echo "something is WRONG"; exit 1; }
