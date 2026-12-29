#!/usr/bin/env python3
"""Netboot for the kiwi network's netboot module (kiwi-server docs/design/local-first.md, 2).

    netboot.py serve       proxy DHCP and TFTP (dnsmasq), the HTTP and HTTPS servers; the container's command
    netboot.py put MAC     a machine's installer, a tar from kiwi-server on stdin: it waits for a reinstall
    netboot.py drop MAC    it waits no more
    netboot.py list        what waits, and what happened lately (JSON)
    netboot.py lines       the same as lines for the machine agent's report (kiwi-netboot waits|fetched ...)

Proxy DHCP hands out no addresses (the LAN's router does that) and answers only the network boot (PXE)
of a machine that waits for a reinstall: every other device on the LAN never hears from it. Where
Pi-hole is the LAN's DHCP server on this machine (NETBOOT_DHCP=pihole), Pi-hole answers instead: this
writes the waiting machines into a file Pi-hole's dnsmasq reads (dhcp-hostsdir) and runs TFTP only.

UEFI firmware gets its operating system's signed loaders by TFTP, shim and GRUB (Fedora's out of
Fedora CoreOS's own root file system, Debian's from its netboot installer): they start with Secure
Boot on and off. BIOS firmware gets iPXE. GRUB and iPXE then fetch only public files over HTTP: the
kernel, the initrds and a small initrd with the network's CA certificate and where its own file is.
The machine's own file (its Ignition or preseed, with secrets) the installer itself fetches over
HTTPS, its certificate checked against that CA. That file is in RAM only, goes only to the address
whose MAC it is (the neighbour table), and only once: then the machine waits no more and starts from
its disk from now on. The installers' shared files are fetched once onto the disk, checked against
their checksums.
"""
import hashlib
import http.server
import ipaddress
import json
import math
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
DATA = os.environ.get("NETBOOT_DATA", "/data")            # disk: the shared files, fetched once; tls/
TFTP = os.environ.get("NETBOOT_TFTP", "/srv/tftp")        # iPXE and the signed loaders: public files only
# the signed loaders of each operating system, where its GRUB looks for its grub.cfg on the TFTP server
LOADERS = {
    "fedora": {"dir": "fedora", "shim": "shimx64.efi", "grub": "grubx64.efi", "cfg": "EFI/fedora/grub.cfg"},     # its prefix
    "debian": {"dir": "debian-installer/amd64", "shim": "bootnetx64.efi", "grub": "grubx64.efi",
               "cfg": "debian-installer/amd64/grub/grub.cfg"},
}
MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")
EVENTS_KEPT = 200
HOURS = 24          # a machine waits for its reinstall a day at most, whatever its installer says: its secrets are here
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


def event(what, mac="", name="", detail="", pid="", peer=""):
    os.makedirs(RUN, mode=0o700, exist_ok=True)
    line = json.dumps({"t": int(time.time()), "what": what, "mac": mac, "name": name, "detail": detail, "id": pid,
                       "peer": peer})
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


def dnsmasq_conf(interface, address, network, port, macs, tftp=TFTP, dhcp="proxy"):
    """Proxy DHCP for the MACs that wait, nothing for anybody else, and TFTP: iPXE to BIOS firmware, the
    machine's operating system's signed loaders (shim, GRUB) to UEFI firmware, the boot script over HTTP
    to iPXE. `macs`: {MAC: loader}. dhcp "pihole": TFTP only, Pi-hole's DHCP answers (pihole_hosts)."""
    base = "http://%s:%d/boot.ipxe" % (address, port)
    L = ["# kiwi netboot: %s. No addresses (the router hands them out), no DNS." % (
             "proxy DHCP and TFTP" if dhcp == "proxy" else "TFTP only: Pi-hole's DHCP answers the network boot"),
         "port=0",
         "interface=%s" % interface,
         "bind-interfaces",
         "user=nobody",
         "enable-tftp",
         "tftp-root=%s" % tftp]
    if dhcp != "proxy":
        return "\n".join(L) + "\n"
    L += ["dhcp-range=%s,proxy,%s" % (network.network_address, network.netmask),
          "log-dhcp",
          "dhcp-userclass=set:ipxe,iPXE",
          "dhcp-match=set:ipxe,175"]
    for m in sorted(macs):
        L += ["dhcp-mac=set:install,%s" % m]
        if macs[m] in LOADERS:
            L += ["dhcp-mac=set:%s,%s" % (macs[m], m)]
    # everybody else gets no answer at all: without this, dnsmasq offered every PXE client of the LAN an empty
    # boot menu (UEFI firmware said "Remote boot cancelled", iPXE "Nothing to boot")
    L += ["dhcp-ignore=tag:!install",
          "tag-if=set:firmware,tag:install,tag:!ipxe",
          "tag-if=set:script,tag:install,tag:ipxe"]
    L += ["tag-if=set:efi-%s,tag:firmware,tag:%s" % (n, n) for n in sorted(LOADERS)]
    L += ['pxe-service=tag:firmware,x86PC,"kiwi netboot",undionly.kpxe']
    for csa in ("x86PC", "X86-64_EFI", "BC_EFI"):
        L += ['pxe-service=tag:script,%s,"kiwi netboot",%s' % (csa, base)]
    for n in sorted(LOADERS):           # UEFI: shim, signed by Microsoft, then its GRUB: Secure Boot on or off
        for csa in ("X86-64_EFI", "BC_EFI"):
            L += ['pxe-service=tag:efi-%s,%s,"kiwi netboot",%s/%s' % (n, csa, LOADERS[n]["dir"], LOADERS[n]["shim"])]
    return "\n".join(L) + "\n"


def pihole_hosts(macs):
    """Pi-hole's DHCP answers: the waiting MACs with their tags, for its dhcp-hostsdir (each line the value of a
    dhcp-host option, without its name). The lines that turn the tags into a boot file are in Pi-hole's own
    configuration (the dns app)."""
    return "".join("%s,set:kiwi-install%s\n" % (m, ",set:kiwi-%s" % macs[m] if macs[m] in LOADERS else "")
                   for m in sorted(macs))


def boot_script(base):
    """What every iPXE gets first: on to the script of its own MAC; nothing there: from its disk."""
    return "#!ipxe\nchain %s/m/${netX/mac} || exit\n" % base


def grub_config(grub):
    """What every GRUB reads first from the TFTP server: on to the script of its own MAC over HTTP. Again a few
    times: right after a warm restart GRUB's first HTTP request went nowhere (lab, 8 Dec 2026); without an answer
    it leaves to the firmware, which starts the next boot option (the disk), never a prompt that waits forever."""
    return ("set timeout=0\necho 'kiwi netboot: the script of '${net_default_mac}\n"
            "for try in 1 2 3 4 5 6; do\n"
            "    configfile %s/m/${net_default_mac}/grub.cfg\n"
            "    echo 'kiwi netboot: no answer yet, again in 5 seconds'\n"
            "    sleep 5\n"
            "done\n"
            "echo 'kiwi netboot: the netboot node does not answer: on to the next boot option'\n"
            "exit\n" % grub)


def from_disk(mac):
    return "#!ipxe\necho kiwi netboot: %s waits for no reinstall: it starts from its disk\nexit\n" % mac


def grub_from_disk(mac):
    return "echo 'kiwi netboot: %s waits for no reinstall: it starts from its disk'\nexit\n" % mac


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


def shared_file(url):
    return os.path.join(DATA, "files", shared_path(url))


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


# ---- the signed loaders ----------------------------------------------------------------------

def cpio_member(path, wanted):
    """(offset of its data, its name) of the first member of a newc cpio whose name ends in one of `wanted`."""
    with open(path, "rb") as f:
        off = 0
        while True:
            h = f.read(110)
            if len(h) < 110 or h[:6] not in (b"070701", b"070702"):
                return None
            namesize, size = int(h[94:102], 16), int(h[54:62], 16)
            name = f.read(namesize)[:-1].decode(errors="replace")
            off += 110 + namesize
            off += -off % 4
            f.seek(off)
            if name == "TRAILER!!!":
                return None
            if name.endswith(tuple(wanted)):
                return off, name
            off += size
            off += -off % 4
            f.seek(off)


def erofs_ls(image, offset, path):
    """[(name, type)] of a folder in an EROFS image (dump.erofs); type 2 is a folder."""
    r = subprocess.run(["dump.erofs", "--offset=%d" % offset, "--ls", "--path=" + path, image],
                       capture_output=True, text=True)
    out = []
    for line in r.stdout.splitlines():
        f = line.split()
        if len(f) == 3 and f[0].isdigit() and f[1].isdigit() and f[2] not in (".", ".."):
            out.append((f[2], int(f[1])))
    return out


def fedora_loader(rootfs, dest):
    """shimx64.efi and grubx64.efi, signed for Secure Boot, out of Fedora CoreOS's live root file system: the
    ones its own install media start with. Kept in `dest`, taken out once."""
    names = ("shimx64.efi", "grubx64.efi")
    if all(os.path.isfile(os.path.join(dest, n)) for n in names):
        return dest
    found = cpio_member(rootfs, ("root.erofs",))
    if not found:
        raise SystemExit("netboot: %s holds no EROFS root file system: its signed loaders are not found" % rootfs)
    off = found[0]
    osdir = next((n for n, t in erofs_ls(rootfs, off, "/ostree/deploy") if t == 2), None)
    dep = "/ostree/deploy/%s/deploy" % osdir
    tree = next((n for n, t in erofs_ls(rootfs, off, dep) if t == 2), None) if osdir else None
    if not tree:
        raise SystemExit("netboot: no deployment in %s" % rootfs)
    usr = "%s/%s/usr/lib" % (dep, tree)
    want = {}
    for kind, name in (("shim", "shimx64.efi"), ("grub2", "grubx64.efi")):
        for v, t in erofs_ls(rootfs, off, "%s/efi/%s" % (usr, kind)):       # usr/lib/efi/<kind>/<version>/EFI/fedora
            if t == 2:
                want[name] = "%s/efi/%s/%s/EFI/fedora/%s" % (usr, kind, v, name)
        want.setdefault(name, "%s/bootupd/updates/EFI/fedora/%s" % (usr, name))   # older: bootupd's copy
    os.makedirs(dest, exist_ok=True)
    for name, src in want.items():
        with open(os.path.join(dest, name + ".part"), "wb") as f:
            r = subprocess.run(["dump.erofs", "--offset=%d" % off, "--cat", "--path=" + src, rootfs], stdout=f,
                               stderr=subprocess.PIPE)
        if r.returncode != 0 or os.path.getsize(os.path.join(dest, name + ".part")) < 4096:
            os.unlink(os.path.join(dest, name + ".part"))
            raise SystemExit("netboot: %s not found in %s" % (src, rootfs))
        os.replace(os.path.join(dest, name + ".part"), os.path.join(dest, name))
    return dest


def place_loader(piece, tftp=TFTP):
    """The machine's signed loaders onto the TFTP server, where its firmware asks for them."""
    loader, efi = piece.get("loader"), piece.get("efi") or {}
    if loader not in LOADERS:
        return
    L = LOADERS[loader]
    if loader == "fedora":
        src = fedora_loader(shared_file(efi["rootfs"]), os.path.join(DATA, "loaders", "fedora",
                                                                         hashlib.sha256(efi["rootfs"].encode()).hexdigest()[:16]))
        files = {L["shim"]: os.path.join(src, "shimx64.efi"), L["grub"]: os.path.join(src, "grubx64.efi")}
    else:
        files = {L["shim"]: shared_file(efi["shim"]), L["grub"]: shared_file(efi["grub"])}
    d = os.path.join(tftp, L["dir"])
    os.makedirs(d, mode=0o755, exist_ok=True)
    for name, src in files.items():
        shutil.copyfile(src, os.path.join(d, name + ".new"))
        os.chmod(os.path.join(d, name + ".new"), 0o644)
        os.replace(os.path.join(d, name + ".new"), os.path.join(d, name))


def write_grub_configs(grub, tftp=TFTP):
    for L in LOADERS.values():
        p = os.path.join(tftp, L["cfg"])
        os.makedirs(os.path.dirname(p), mode=0o755, exist_ok=True)
        with open(p, "w") as f:
            f.write(grub_config(grub))
        os.chmod(p, 0o644)


# ---- put, drop, list -----------------------------------------------------------------------

def tls_files():
    d = os.environ.get("NETBOOT_TLS") or os.path.join(DATA, "tls")
    return os.path.join(d, "fullchain.pem"), os.path.join(d, "privkey.pem")


def tell_server():
    try:
        with open(os.path.join(RUN, "server.pid")) as f:
            os.kill(int(f.read().strip()), signal.SIGHUP)
    except (OSError, ValueError):
        pass


def own_https():
    """The HTTPS address this node serves the machines' own files at, as the server wrote it down; None before."""
    try:
        with open(os.path.join(RUN, "https")) as f:
            return f.read().strip() or None
    except OSError:
        return None


def until(piece, now=None):
    """When it waits no more: its installer's time (expires), at most a day from now. None, not a number, NaN,
    infinite, or over already: refused."""
    now = time.time() if now is None else now
    try:
        e = float(piece.get("expires"))
    except (TypeError, ValueError):
        e = float("nan")
    if not math.isfinite(e):
        raise SystemExit("netboot: the installer says no time it waits until (expires: %r): refused" % piece.get("expires"))
    if e <= now:
        raise SystemExit("netboot: the installer's time is over already: refused")
    return int(min(e, now + HOURS * 3600))


def put(mac, stream, out=sys.stderr):
    """A machine's installer from kiwi-server: its scripts, piece.json and its own files in a tar. The shared
    files it names are fetched first, its signed loaders put where its firmware asks; then it waits, a day at
    most. One that does not come takes the one before it for this MAC with it: the machine never installs
    itself with an installer older than the newest it was given."""
    mac = norm_mac(mac)
    os.makedirs(machines_dir(), mode=0o700, exist_ok=True)
    new = os.path.join(machines_dir(), "." + mac + ".new")
    shutil.rmtree(new, ignore_errors=True)
    os.mkdir(new, 0o700)
    done = False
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
        piece["expires"] = until(piece)
        with open(os.path.join(new, "piece.json"), "w") as f:
            json.dump(piece, f)
        for script in ("boot.ipxe", "grub.cfg"):
            if not os.path.isfile(os.path.join(new, script)):
                raise SystemExit("netboot: no %s in the tar" % script)
        for name in (piece.get("public") or []) + (piece.get("secret") or []):
            if not NAME.match(name) or name in ("piece.json", "boot.ipxe", "grub.cfg") \
                    or not os.path.isfile(os.path.join(new, name)):
                raise SystemExit("netboot: %s is named but not in the tar" % name)
        if piece.get("secret"):
            # its own file goes over HTTPS only: without a certificate here, or made for another address, it never would
            if not all(os.path.isfile(p) for p in tls_files()):
                raise SystemExit("netboot: no TLS certificate here (%s): the machine's own file goes over HTTPS only"
                                 % tls_files()[0])
            here = own_https()
            if here and piece.get("https") and piece["https"] != here:
                raise SystemExit("netboot: this installer fetches its own file from %s, this node serves it at %s"
                                 % (piece["https"], here))
        for f in piece.get("fetch") or []:
            try:
                fetch_once(f["url"], f["sha256"], shared_file(f["url"]), out)
            except OSError as e:
                raise SystemExit("netboot: %s could not be fetched: %s" % (f["url"], e))
        place_loader(piece)
        clear(mac)
        os.replace(new, piece_dir(mac))
        done = True
    finally:
        shutil.rmtree(new, ignore_errors=True)
        if not done and os.path.isdir(piece_dir(mac)):
            drop(mac, "dropped", "its new installer did not come")
    event("waits", mac, piece.get("name", ""), piece.get("kind", ""), piece.get("id", ""))
    tell_server()
    print("%s (%s) waits for its reinstall" % (piece.get("name") or mac, mac), file=out, flush=True)


def clear(mac):
    """Its folder goes: out of the way in one step first, then file by file. In place, a request that came between the note of
    what went and piece.json was the first one again, and got the machine's own file a second time."""
    mac = norm_mac(mac)
    if not os.path.isdir(piece_dir(mac)):
        return
    # (a name nobody has, not a folder made for it: with the disk full it goes as well)
    aside = os.path.join(machines_dir(), ".%s.gone.%s" % (mac, os.urandom(6).hex()))
    try:
        os.rename(piece_dir(mac), aside)
    except FileNotFoundError:       # (somebody else was first)
        return
    shutil.rmtree(aside, ignore_errors=True)


def tidy(now):
    """What waits no more (`now`: the MACs that do) goes with its secrets, and what a removal that was cut off left."""
    for m in os.listdir(machines_dir()):
        if MAC.match(m) and m not in now:
            drop(m, "expired")
        elif ".gone." in m:
            shutil.rmtree(os.path.join(machines_dir(), m), ignore_errors=True)


def drop(mac, why="dropped", detail=""):
    mac = norm_mac(mac)
    piece = read_piece(mac, now=0) or {}
    # said first, then gone: whoever sees it no longer waiting finds why (CI, 13 Dec 2026: the test read the events in
    # the moment between the two, twice in a day)
    what = (why, mac, piece.get("name", ""), detail, piece.get("id", ""))
    try:
        event(*what)
    except OSError:         # (the memory is full: its folder, with its secrets, goes all the same, and makes room for the note)
        clear(mac)
        try:
            event(*what)
        except OSError as e:
            say("%s (%s) waits no more (%s), which could not be noted: %s" % (what[2] or mac, mac, why, e))
    clear(mac)
    tell_server()


def listing(now=None):
    w = waiting(now)
    return {"waiting": [{"mac": m, "name": p.get("name", ""), "kind": p.get("kind", ""), "id": p.get("id", ""),
                         "since": p.get("made", 0), "expires": p.get("expires", 0)} for m, p in w.items()],
            "events": events()[-50:]}


def lines(now=None, days=2):
    """For the machine agent's report: what waits here, whose installer went lately, and who asked for a machine's own
    file that was not theirs or no longer there (again, refused: with the address that asked)."""
    now = time.time() if now is None else now
    out = ["kiwi-netboot waits %s %s %s" % (m, p.get("id") or "-", p.get("name") or "-") for m, p in waiting(now).items()]
    lately = [e for e in events() if now - e.get("t", 0) < days * 86400]
    out += ["kiwi-netboot fetched %s %s %s %d" % (e.get("mac"), e.get("id") or "-", e.get("name") or "-", e.get("t", 0))
            for e in lately if e.get("what") == "fetched"]
    out += ["kiwi-netboot %s %s %s %s %d %s" % (e["what"], e.get("mac"), e.get("id") or "-", e.get("name") or "-",
                                                e.get("t", 0), e.get("peer") or "-")
            for e in lately if e.get("what") in ("again", "refused") and e.get("mac")]
    return out


def went_lately(mac, now=None, days=1):
    """The event of `mac`'s installer that went whole (fetched) within `days`, newest; None. (One that broke off went
    to nobody whole: its own installer asking again is no sign of somebody else.)"""
    now = time.time() if now is None else now
    went = [e for e in events() if e.get("mac") == mac and e.get("what") == "fetched" and now - e.get("t", 0) < days * 86400]
    return went[-1] if went else None


def said_lately(what, mac, now=None, seconds=3600):
    """Was `what` said of `mac` within `seconds`? (A device that keeps asking is one event an hour, not one a request.)"""
    now = time.time() if now is None else now
    return any(e.get("mac") == mac and e.get("what") == what and now - e.get("t", 0) < seconds for e in events())


# ---- serve ---------------------------------------------------------------------------------

_WENT = threading.Lock()


def claim(mac, name, piece):
    """One of its own files is taken before a byte of it goes, under a lock: (True, whether it was the last of its
    own files) for the first request; (False, False) for every one after it, one at the same time too, and when
    it cannot be written down (then it goes to nobody)."""
    with _WENT:
        p = os.path.join(piece_dir(mac), "went")
        try:
            with open(p) as f:
                done = set(f.read().split())
        except OSError:
            done = set()
        if name in done:
            return False, False
        done.add(name)
        try:
            with open(p, "w") as f:
                f.write("\n".join(sorted(done)) + "\n")
        except OSError:
            return False, False
        return True, set(piece.get("secret") or []) <= done


def claimed(mac, name):
    try:
        with open(os.path.join(piece_dir(mac), "went")) as f:
            return name in f.read().split()
    except OSError:
        return False


class Handler(http.server.BaseHTTPRequestHandler):
    """HTTP: the scripts, the public files and the shared ones. Never a machine's own file."""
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
            sent = self.connection.sendfile(f) if size else 0      # (over TLS: in pieces, as Python does it)
        return sent == size

    def do_HEAD(self):
        # the CoreOS live system asks for its root file system's size first
        self.head = True
        try:
            self.do_GET()
        finally:
            self.head = False

    def route(self):
        try:
            return route(self.path)
        except ValueError:
            return None

    def do_GET(self):
        r = self.route()
        if r is None:
            return self.send_text("not here\n", 404)
        base, grub = self.server.base, self.server.grub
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
        script = r[0] == "script" or r[2] == "grub.cfg"
        if piece is None:
            if not script:
                return self.send_text("nothing waits\n", 404)
            return self.send_text(from_disk(mac) if r[0] == "script" else grub_from_disk(mac))
        if script:
            name = "boot.ipxe" if r[0] == "script" else "grub.cfg"
            with open(os.path.join(piece_dir(mac), name)) as f:
                text = f.read().replace("@BASE@", base).replace("@GRUB@", grub)
            if not self.head:
                event("script", mac, piece.get("name", ""), "%s %s" % (self.client_address[0], name), piece.get("id", ""))
            return self.send_text(text)
        if r[2] in (piece.get("secret") or []):
            return self.send_text("over HTTPS only\n", 404)
        if r[2] not in (piece.get("public") or []):
            return self.send_text("not here\n", 404)
        self.send_file(os.path.join(piece_dir(mac), r[2]))
        return None


class SecretHandler(Handler):
    """HTTPS: a machine's own files, only to the address whose MAC it is, each once: taken before it is sent, so
    that no second request gets it, one at the same time neither."""

    def handle(self):
        # The worker waits for TLS. The listener can take the next installer.
        self.connection.settimeout(30)
        try:
            self.connection.do_handshake()
        except OSError:
            return
        self.connection.settimeout(None)
        super().handle()

    def log_message(self, fmt, *args):
        say("%s https %s" % (self.client_address[0], fmt % args))

    def do_GET(self):
        r = self.route()
        if r is None or r[0] != "file":
            return self.send_text("not here\n", 404)
        mac = r[1]
        piece = read_piece(mac)
        if piece is None:
            went = None if self.head else went_lately(mac)
            if went is not None:
                # its installer went already: the machine whose MAC it is asks only once. A second one is somebody
                # else, or the machine itself after somebody else took its file (the scan of 20 Dec 2026): said
                peer = self.client_address[0]
                if not said_lately("again", mac):
                    event("again", mac, went.get("name", ""), "%s (MAC %s) asked for %s after it went" % (
                        peer, neighbour_mac(peer) or "unknown", r[2]), went.get("id", ""), peer=peer)
                return self.send_text("fetched already\n", 410)
            return self.send_text("nothing waits\n", 404)
        if r[2] not in (piece.get("secret") or []):
            return self.send_text("not here\n", 404)
        seen = neighbour_mac(self.client_address[0])
        if seen != mac:
            event("refused", mac, piece.get("name", ""), "%s asked, its MAC is %s" % (self.client_address[0], seen or "unknown"),
                  piece.get("id", ""), peer=self.client_address[0])
            return self.send_text("not yours\n", 403)
        if self.head:               # a look takes nothing
            if claimed(mac, r[2]):
                return self.send_text("fetched already\n", 410)
            return self.send_file(os.path.join(piece_dir(mac), r[2]))
        first, last = claim(mac, r[2], piece)
        if not first:               # once: a second request, also one at the same time, gets nothing
            event("again", mac, piece.get("name", ""), "%s asked for %s again: refused" % (self.client_address[0], r[2]),
                  piece.get("id", ""), peer=self.client_address[0])
            return self.send_text("fetched already\n", 410)
        try:
            whole = self.send_file(os.path.join(piece_dir(mac), r[2]))
        except OSError as e:        # the installer broke off (a reset, a broken pipe; TLS errors are OSErrors too)
            whole = False
            self.close_connection = True
            say("%s (%s): %s broke off: %s" % (piece.get("name") or mac, mac, r[2], e))
        if not whole:
            # it went in part: the installer cannot do without it, and it never goes again
            drop(mac, "broken", "%s did not go whole" % r[2])
            say("%s (%s): %s did not go whole: it waits no more" % (piece.get("name") or mac, mac, r[2]))
        elif last:
            # its installer has what it needs: it waits no more and starts from its disk from now on
            drop(mac, "fetched")
            say("%s (%s): its installer fetched its own files: it waits no more" % (piece.get("name") or mac, mac))
        return None


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def https_server(address, port, cert, key):
    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    httpd = Server((address, port), SecretHandler)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True, do_handshake_on_connect=False)
    return httpd


def serve(interface="", port=8067, https_port=8443, dhcp="proxy", hosts_dir=""):
    interface, address, network = lan(interface)
    os.makedirs(machines_dir(), mode=0o700, exist_ok=True)
    os.makedirs(os.path.join(DATA, "files"), exist_ok=True)
    with open(os.path.join(RUN, "server.pid"), "w") as f:
        f.write("%d\n" % os.getpid())
    httpd = Server((address, port), Handler)
    httpd.base = "http://%s:%d" % (address, port)
    httpd.grub = "(http,%s:%d)" % (address, port)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    write_grub_configs(httpd.grub)
    cert, key = tls_files()
    https = "https://%s:%d" % (address, https_port)
    if os.path.isfile(cert) and os.path.isfile(key):
        secure = https_server(address, https_port, cert, key)
        secure.base, secure.grub = httpd.base, httpd.grub
        threading.Thread(target=secure.serve_forever, daemon=True).start()
        with open(os.path.join(RUN, "https"), "w") as f:
            f.write(https + "\n")
        say("on %s (%s, LAN %s): HTTP at %s, HTTPS at %s; DHCP: %s" % (interface, address, network, httpd.base, https,
                                                                   "proxy" if dhcp == "proxy" else "Pi-hole's"))
    else:
        say("on %s (%s, LAN %s): HTTP at %s; no TLS certificate (%s): no installer with secrets can be served"
            % (interface, address, network, httpd.base, cert))
    wake = threading.Event()
    stop = []
    signal.signal(signal.SIGHUP, lambda *_: wake.set())
    signal.signal(signal.SIGTERM, lambda *_: (stop.append(1), wake.set()))
    signal.signal(signal.SIGINT, lambda *_: (stop.append(1), wake.set()))
    conf = os.path.join(RUN, "dnsmasq.conf")
    proc, macs = None, None
    while not stop:
        now = {m: p.get("loader") or "" for m, p in waiting().items()}
        tidy(now)
        if dhcp != "proxy" and now != macs and hosts_dir:
            os.makedirs(hosts_dir, exist_ok=True)
            p, tmp = os.path.join(hosts_dir, "kiwi-netboot"), os.path.join(hosts_dir, ".kiwi-netboot.new")
            with open(tmp, "w") as f:               # (a dot file: dnsmasq reads none of those)
                f.write(pihole_hosts(now))
            os.chmod(tmp, 0o644)
            os.replace(tmp, p)                      # Pi-hole's dnsmasq reads it again by itself (inotify)
        if now != macs or proc is None or proc.poll() is not None:
            if proc is not None and proc.poll() is None:
                proc.terminate()
                proc.wait(10)
            with open(conf, "w") as f:
                f.write(dnsmasq_conf(interface, address, network, port, now, dhcp=dhcp))
            proc = subprocess.Popen(["dnsmasq", "--keep-in-foreground", "--log-facility=-", "--conf-file=" + conf])
            if now != macs:
                say("waiting for a reinstall: %s" % (", ".join(sorted(now)) or "nobody"))
            macs = now
        wake.wait(30)
        wake.clear()
    if proc is not None and proc.poll() is None:
        proc.terminate()
    httpd.shutdown()


def main(argv):
    cmd = argv[1] if len(argv) > 1 else "serve"
    if cmd == "serve":
        serve(os.environ.get("NETBOOT_INTERFACE") or "", int(os.environ.get("NETBOOT_PORT") or 8067),
              int(os.environ.get("NETBOOT_HTTPS_PORT") or 8443), os.environ.get("NETBOOT_DHCP") or "proxy",
              os.environ.get("NETBOOT_HOSTS_DIR") or "")
    elif cmd == "put" and len(argv) == 3:
        put(argv[2], sys.stdin.buffer)
    elif cmd == "drop" and len(argv) == 3:
        drop(argv[2])
    elif cmd == "list":
        print(json.dumps(listing(), indent=1))
    elif cmd == "lines":
        for line in lines():
            print(line)
    else:
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
