#!/usr/bin/env python3
"""Netboot for the kiwi network's netboot module (kiwi-server docs/design/local-first.md, 2).

    netboot.py serve       proxy DHCP and TFTP (dnsmasq) and the HTTP server; the container's command
    netboot.py put MAC     a machine's installer, a tar from kiwi-server on stdin: it waits for a reinstall
    netboot.py drop MAC    it waits no more
    netboot.py list        what waits, and what happened lately (JSON)

Proxy DHCP hands out no addresses (the LAN's router does that) and answers only the network boot (PXE)
of a machine that waits for a reinstall: every other device on the LAN never hears from it. Firmware
without iPXE gets iPXE by TFTP; iPXE asks the HTTP server for /m/<its MAC>, which gives it its boot
script, its kernel and initrds. The machine's own file (its Ignition or preseed, with secrets) is in
RAM only, goes only to the address whose MAC it is (the neighbour table), and only once: then the
machine waits no more and starts from its disk from now on. The installers' shared files (kernel,
initrd, root file system) are fetched once onto the disk, checked against their checksums.
"""
import hashlib
import http.server
import ipaddress
import json
import os
import re
import shutil
import signal
import socketserver
import subprocess
import sys
import tarfile
import threading
import time
import urllib.parse
import urllib.request

RUN = os.environ.get("NETBOOT_RUN", "/run/netboot")       # RAM: what waits (its files hold secrets)
DATA = os.environ.get("NETBOOT_DATA", "/data")            # disk: the shared files, fetched once
TFTP = os.environ.get("NETBOOT_TFTP", "/srv/tftp")        # iPXE for firmware without it
MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")
EVENTS_KEPT = 200
_EVENTS = threading.Lock()


def say(text):
    print("netboot: " + text, file=sys.stderr, flush=True)


def norm_mac(mac):
    m = str(mac or "").strip().lower().replace("-", ":")
    if not MAC.match(m):
        raise ValueError("not a MAC address: %r" % mac)
    return m


def machines_dir():
    return os.path.join(RUN, "machines")


def piece_dir(mac):
    return os.path.join(machines_dir(), norm_mac(mac))


def read_piece(mac, now=None):
    """What waits for this MAC: its piece.json, or None (nothing, or past its time)."""
    try:
        with open(os.path.join(piece_dir(mac), "piece.json")) as f:
            piece = json.load(f)
    except (OSError, ValueError):
        return None
    if piece.get("expires") and float(piece["expires"]) < (now if now is not None else time.time()):
        return None
    return piece


def waiting(now=None):
    """MAC -> piece of every machine that waits for a reinstall."""
    out = {}
    try:
        names = os.listdir(machines_dir())
    except OSError:
        return out
    for n in sorted(names):
        if MAC.match(n):
            p = read_piece(n, now)
            if p is not None:
                out[n] = p
    return out


def event(what, mac="", name="", detail=""):
    os.makedirs(RUN, mode=0o700, exist_ok=True)
    line = json.dumps({"t": int(time.time()), "what": what, "mac": mac, "name": name, "detail": detail})
    p = os.path.join(RUN, "events.jsonl")
    with _EVENTS:
        try:
            with open(p) as f:
                lines = f.read().splitlines()[-(EVENTS_KEPT - 1):]
        except OSError:
            lines = []
        with open(p + ".new.%d" % os.getpid(), "w") as f:
            f.write("\n".join(lines + [line]) + "\n")
        os.replace(p + ".new.%d" % os.getpid(), p)


def events():
    try:
        with open(os.path.join(RUN, "events.jsonl")) as f:
            return [json.loads(x) for x in f.read().splitlines() if x.strip()]
    except (OSError, ValueError):
        return []


# ---- the LAN ----------------------------------------------------------------------------

def lan(interface=""):
    """(interface, address, network) on the LAN: the interface given, else the one of the default route."""
    if not interface:
        out = subprocess.run(["ip", "-o", "-4", "route", "show", "default"], capture_output=True, text=True).stdout
        m = re.search(r"\bdev (\S+)", out)
        if not m:
            raise SystemExit("netboot: no default route: give the LAN interface (netboot.interface)")
        interface = m.group(1)
    out = subprocess.run(["ip", "-o", "-4", "addr", "show", "dev", interface, "scope", "global"],
                         capture_output=True, text=True).stdout
    m = re.search(r"\binet (\S+)", out)
    if not m:
        raise SystemExit("netboot: %s has no IPv4 address" % interface)
    itf = ipaddress.ip_interface(m.group(1))
    return interface, str(itf.ip), itf.network


def dnsmasq_conf(interface, address, network, port, macs, tftp=TFTP):
    """Proxy DHCP for the MACs that wait, nothing for anybody else; iPXE by TFTP to firmware without it,
    the boot script over HTTP to iPXE."""
    base = "http://%s:%d/boot.ipxe" % (address, port)
    L = ["# kiwi netboot: proxy DHCP and TFTP. No addresses (the router hands them out), no DNS.",
         "port=0",
         "interface=%s" % interface,
         "bind-interfaces",
         "user=nobody",
         "dhcp-range=%s,proxy,%s" % (network.network_address, network.netmask),
         "log-dhcp",
         "enable-tftp",
         "tftp-root=%s" % tftp,
         "dhcp-userclass=set:ipxe,iPXE",
         "dhcp-match=set:ipxe,175"]
    L += ["dhcp-mac=set:install,%s" % m for m in macs]
    # everybody else gets no answer at all: without this, dnsmasq offered every PXE client of the LAN an empty
    # boot menu (UEFI firmware said "Remote boot cancelled", iPXE "Nothing to boot")
    L += ["dhcp-ignore=tag:!install"]
    L += ["tag-if=set:chain,tag:install,tag:!ipxe",
          "tag-if=set:script,tag:install,tag:ipxe"]
    for csa in ("x86PC", "X86-64_EFI", "BC_EFI"):
        first = "undionly.kpxe" if csa == "x86PC" else "snponly.efi"
        L += ['pxe-service=tag:chain,%s,"kiwi netboot",%s' % (csa, first),
              'pxe-service=tag:script,%s,"kiwi netboot",%s' % (csa, base)]
    return "\n".join(L) + "\n"


def boot_script(base):
    """What every iPXE gets first: on to the script of its own MAC; nothing there: from its disk."""
    return "#!ipxe\nchain %s/m/${netX/mac} || exit\n" % base


def from_disk(mac):
    return "#!ipxe\necho kiwi netboot: %s waits for no reinstall: it starts from its disk\nexit\n" % mac


def neighbour_mac(ip, table="/proc/net/arp"):
    """The MAC the LAN knows for this address, from the neighbour table; '' when there is none."""
    try:
        with open(table) as f:
            rows = f.read().splitlines()[1:]
    except OSError:
        return ""
    for row in rows:
        f = row.split()
        if len(f) >= 4 and f[0] == ip and f[2] != "0x0":
            return f[3].lower()
    return ""


def route(path):
    """('boot',) | ('script', mac) | ('file', mac, name) | ('shared', rel) | None for a request path."""
    path = urllib.parse.unquote(urllib.parse.urlsplit(path).path)
    if path == "/boot.ipxe":
        return ("boot",)
    m = re.fullmatch(r"/m/([0-9A-Fa-f:-]{17})(?:/([^/]+))?", path)
    if m:
        mac = norm_mac(m.group(1))
        if m.group(2) is None:
            return ("script", mac)
        return ("file", mac, m.group(2)) if NAME.match(m.group(2)) else None
    if path.startswith("/files/"):
        rel = os.path.normpath(path[len("/files/"):])
        if rel.startswith("..") or rel.startswith("/") or "\x00" in rel:
            return None
        return ("shared", rel)
    return None


def shared_path(url):
    """Where a shared file is kept and served: files/<server>/<its path>, as the cache module keeps them."""
    u = urllib.parse.urlsplit(url)
    return os.path.normpath(os.path.join(u.netloc, u.path.lstrip("/")))


# ---- fetched once -------------------------------------------------------------------------

def fetch_once(url, sha256, dest, out=sys.stderr):
    """`url` to `dest`, checked against its SHA-256; one already there with that checksum is kept."""
    mark = dest + ".sha256"
    try:
        with open(mark) as f:
            if f.read().strip() == sha256 and os.path.isfile(dest):
                return False
    except OSError:
        pass
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    h, n, part = hashlib.sha256(), 0, dest + ".part"
    print("fetching %s" % url, file=out, flush=True)
    req = urllib.request.Request(url, headers={"User-Agent": "kiwi-netboot"})
    with urllib.request.urlopen(req, timeout=60) as r, open(part, "wb") as f:
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
            f.write(chunk)
            n += len(chunk)
    if h.hexdigest() != sha256:
        os.unlink(part)
        raise SystemExit("netboot: %s: checksum mismatch (download corrupted?)" % url)
    os.replace(part, dest)
    with open(mark, "w") as f:
        f.write(sha256 + "\n")
    print("fetched %s (%d MB)" % (os.path.basename(dest), n >> 20), file=out, flush=True)
    return True


# ---- put, drop, list -----------------------------------------------------------------------

def tell_server():
    try:
        with open(os.path.join(RUN, "server.pid")) as f:
            os.kill(int(f.read().strip()), signal.SIGHUP)
    except (OSError, ValueError):
        pass


def put(mac, stream, out=sys.stderr):
    """A machine's installer from kiwi-server: boot.ipxe, piece.json and its own files in a tar. The shared
    files it names are fetched first; then it waits for its reinstall."""
    mac = norm_mac(mac)
    os.makedirs(machines_dir(), mode=0o700, exist_ok=True)
    new = os.path.join(machines_dir(), "." + mac + ".new")
    shutil.rmtree(new, ignore_errors=True)
    os.mkdir(new, 0o700)
    try:
        with tarfile.open(fileobj=stream, mode="r|*") as t:
            for m in t:
                if not m.isfile() or not NAME.match(m.name):
                    raise SystemExit("netboot: %r: only plain files in the tar" % m.name)
                src = t.extractfile(m)
                with open(os.path.join(new, m.name), "wb") as f:
                    shutil.copyfileobj(src, f)
                os.chmod(os.path.join(new, m.name), 0o600)
        with open(os.path.join(new, "piece.json")) as f:
            piece = json.load(f)
        if not os.path.isfile(os.path.join(new, "boot.ipxe")):
            raise SystemExit("netboot: no boot.ipxe in the tar")
        for name in piece.get("files") or []:
            if not NAME.match(name) or not os.path.isfile(os.path.join(new, name)):
                raise SystemExit("netboot: %s is named but not in the tar" % name)
        for f in piece.get("fetch") or []:
            fetch_once(f["url"], f["sha256"], os.path.join(DATA, "files", shared_path(f["url"])), out)
        old = os.path.join(machines_dir(), mac)
        shutil.rmtree(old, ignore_errors=True)
        os.replace(new, old)
    finally:
        shutil.rmtree(new, ignore_errors=True)
    event("waits", mac, piece.get("name", ""), piece.get("kind", ""))
    tell_server()
    print("%s (%s) waits for its reinstall" % (piece.get("name") or mac, mac), file=out, flush=True)


def drop(mac, why="dropped"):
    mac = norm_mac(mac)
    piece = read_piece(mac, now=0) or {}
    shutil.rmtree(piece_dir(mac), ignore_errors=True)
    event(why, mac, piece.get("name", ""))
    tell_server()


def listing(now=None):
    w = waiting(now)
    return {"waiting": [{"mac": m, "name": p.get("name", ""), "kind": p.get("kind", ""), "since": p.get("made", 0),
                         "expires": p.get("expires", 0)} for m, p in w.items()],
            "events": events()[-50:]}


# ---- serve ---------------------------------------------------------------------------------

class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "kiwi-netboot"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        say("%s %s" % (self.client_address[0], fmt % args))

    head = False

    def send_text(self, text, code=200):
        body = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not self.head:
            self.wfile.write(body)

    def send_file(self, path):
        """The file; True when all of it went (a HEAD request: never, nothing went)."""
        size = os.path.getsize(path)
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(size))
        self.end_headers()
        if self.head:
            return False
        with open(path, "rb") as f:
            sent = self.connection.sendfile(f) if size else 0
        return sent == size

    def do_HEAD(self):
        # the CoreOS live system asks for its root file system's size first
        self.head = True
        try:
            self.do_GET()
        finally:
            self.head = False

    def do_GET(self):
        try:
            r = route(self.path)
        except ValueError:
            r = None
        if r is None:
            return self.send_text("not here\n", 404)
        base = self.server.base
        if r[0] == "boot":
            return self.send_text(boot_script(base))
        if r[0] == "shared":
            p = os.path.join(DATA, "files", r[1])
            if not os.path.isfile(p) or not os.path.isfile(p + ".sha256"):
                return self.send_text("not fetched\n", 404)
            self.send_file(p)
            return None
        mac = r[1]
        piece = read_piece(mac)
        if piece is None:
            return self.send_text(from_disk(mac)) if r[0] == "script" else self.send_text("nothing waits\n", 404)
        seen = neighbour_mac(self.client_address[0])
        if seen != mac:
            event("refused", mac, piece.get("name", ""), "%s asked, its MAC is %s" % (self.client_address[0], seen or "unknown"))
            return self.send_text("not yours\n", 403)
        if r[0] == "script":
            with open(os.path.join(piece_dir(mac), "boot.ipxe")) as f:
                text = f.read().replace("@BASE@", base)
            if not self.head:
                event("script", mac, piece.get("name", ""), self.client_address[0])
            return self.send_text(text)
        if r[2] not in (piece.get("files") or []):
            return self.send_text("not here\n", 404)
        whole = self.send_file(os.path.join(piece_dir(mac), r[2]))
        if whole and r[2] in (piece.get("once") or []):
            # its installer has what it needs: it waits no more and starts from its disk from now on
            drop(mac, "fetched")
            say("%s (%s): its installer fetched %s: it waits no more" % (piece.get("name") or mac, mac, r[2]))
        return None


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def serve(interface="", port=8067):
    interface, address, network = lan(interface)
    os.makedirs(machines_dir(), mode=0o700, exist_ok=True)
    os.makedirs(os.path.join(DATA, "files"), exist_ok=True)
    with open(os.path.join(RUN, "server.pid"), "w") as f:
        f.write("%d\n" % os.getpid())
    httpd = Server((address, port), Handler)
    httpd.base = "http://%s:%d" % (address, port)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    say("on %s (%s, LAN %s): HTTP at %s" % (interface, address, network, httpd.base))
    wake = threading.Event()
    stop = []
    signal.signal(signal.SIGHUP, lambda *_: wake.set())
    signal.signal(signal.SIGTERM, lambda *_: (stop.append(1), wake.set()))
    signal.signal(signal.SIGINT, lambda *_: (stop.append(1), wake.set()))
    conf = os.path.join(RUN, "dnsmasq.conf")
    proc, macs = None, None
    while not stop:
        now = sorted(waiting())
        for m in os.listdir(machines_dir()):        # past their time: their secrets go
            if MAC.match(m) and m not in now:
                drop(m, "expired")
        if now != macs or proc is None or proc.poll() is not None:
            if proc is not None and proc.poll() is None:
                proc.terminate()
                proc.wait(10)
            with open(conf, "w") as f:
                f.write(dnsmasq_conf(interface, address, network, port, now))
            proc = subprocess.Popen(["dnsmasq", "--keep-in-foreground", "--log-facility=-", "--conf-file=" + conf])
            if now != macs:
                say("waiting for a reinstall: %s" % (", ".join(now) or "nobody"))
            macs = now
        wake.wait(30)
        wake.clear()
    if proc is not None and proc.poll() is None:
        proc.terminate()
    httpd.shutdown()


def main(argv):
    cmd = argv[1] if len(argv) > 1 else "serve"
    if cmd == "serve":
        serve(os.environ.get("NETBOOT_INTERFACE") or "", int(os.environ.get("NETBOOT_PORT") or 8067))
    elif cmd == "put" and len(argv) == 3:
        put(argv[2], sys.stdin.buffer)
    elif cmd == "drop" and len(argv) == 3:
        drop(argv[2])
    elif cmd == "list":
        print(json.dumps(listing(), indent=1))
    else:
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
