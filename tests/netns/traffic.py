"""Packets for the drills of this folder: `send` them all the time, `sink` counts what arrives, `reach` asks once."""
import os, socket, struct, sys, time
def send(flows):        # ADDRESS/PROTO/PORT, again and again
    flows = [f.split("/") for f in flows]; u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.setblocking(False)
    while True:
        while os.path.exists(os.environ.get("HOLD", "")): time.sleep(0.004)     # (here no socket is open: of a stopped process the kernel sends a SYN again)
        for a, proto, port in flows:
            try:
                if proto == "udp": u.sendto(b"x", (a, int(port)))
                else:
                    t = socket.socket(); t.setblocking(False); t.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)); t.connect_ex((a, int(port))); t.close()
            except OSError: pass
        time.sleep(0.004)
def sink(path):         # what arrives here: a line "SOURCE PROTO PORT COUNT LONGEST-PAUSE-IN-MS"
    socks = {socket.socket(socket.AF_INET, socket.SOCK_RAW, p): n for p, n in ((socket.IPPROTO_UDP, "udp"), (socket.IPPROTO_TCP, "tcp"))}
    import select
    got, wrote = {}, 0
    for s in socks: s.setblocking(False)
    while True:
        for s in select.select(list(socks), [], [], 0.05)[0]:
            for _ in range(200):
                try: d, (src, _p) = s.recvfrom(2048)
                except BlockingIOError: break
                h = (d[0] & 15) * 4; port = struct.unpack("!H", d[h + 2:h + 4])[0]
                if socks[s] == "tcp" and d[h + 13] & 0x12 != 2: continue            # (the SYN alone)
                n = time.monotonic(); e = got.setdefault((src, socks[s], port), [0, n, 0])
                e[0] += 1; e[2] = max(e[2], n - e[1]); e[1] = n
        if time.monotonic() - wrote > 0.05:
            wrote = time.monotonic()
            with open(path + ".new", "w") as f: f.write("".join("%s %s %d %d %d\n" % (*k, v[0], v[2] * 1000) for k, v in got.items()))
            os.rename(path + ".new", path)
            if os.path.exists(path + ".reset"): os.unlink(path + ".reset"); got = {k: [v[0], v[1], 0] for k, v in got.items()}
def reach(a, port):     # TCP: does it answer within a second?
    try: socket.create_connection((a, int(port)), 1).close(); print("yes")
    except OSError: print("no")
{"send": lambda *f: send(f), "sink": sink, "reach": reach}[sys.argv[1]](*sys.argv[2:])
