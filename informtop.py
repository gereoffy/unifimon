#!/usr/bin/env python3
"""informtop - UniFi inform csomagok passziv figyelese: AP-nkenti kliensszam SSID szerint.

Csak olvas: raw sockettel hallgatja a 8080-as portot, a kulcsokat a controller
MongoDB-jebol keri le EGYSZER, indulaskor (utana nem nyul hozza), es csak a
memoriaban tartja. Ujonnan adoptalt AP utan inditsd ujra. Root kell hozza.

  informtop.py -i eth0                 helyben futo controller
  informtop.py -i br-unifi --lxc unifi     controller LXC-ben
  informtop.py -i eth0 --once 60       60 mp gyujtes, egy tablazat, kilep
  informtop.py -i eth0 --json          informonkent egy JSON sor
"""
import argparse, ctypes, ctypes.util, hashlib, json, re, select, shutil
import socket, struct, subprocess, sys, time, zlib

MAXBODY = 8 << 20
MAXJSON = 32 << 20
DEFKEY = hashlib.md5(b"ubnt").digest()      # adoptalas elotti kozos kulcs

# ---------- AES a rendszer libcryptojaval ----------
C = ctypes.CDLL(ctypes.util.find_library("crypto") or "libcrypto.so")
_vp, _cp, _i = ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int
_ip = ctypes.POINTER(_i)
for _n, _r, _a in (
        ("EVP_CIPHER_CTX_new", _vp, []), ("EVP_CIPHER_CTX_free", None, [_vp]),
        ("EVP_aes_128_gcm", _vp, []), ("EVP_aes_128_cbc", _vp, []),
        ("EVP_CIPHER_CTX_ctrl", _i, [_vp, _i, _i, _vp]),
        ("EVP_DecryptInit_ex", _i, [_vp, _vp, _vp, _cp, _cp]),
        ("EVP_DecryptUpdate", _i, [_vp, _vp, _ip, _cp, _i]),
        ("EVP_DecryptFinal_ex", _i, [_vp, _vp, _ip])):
    _f = getattr(C, _n); _f.restype = _r; _f.argtypes = _a


def aes(data, key, iv, aad=None):
    """aad megadva: GCM (a tag az adat vegen), kulonben CBC."""
    ctx = C.EVP_CIPHER_CTX_new()
    try:
        n = _i(0)
        if aad is not None:
            data, tag = data[:-16], data[-16:]
            ok = (C.EVP_DecryptInit_ex(ctx, C.EVP_aes_128_gcm(), None, None, None) == 1
                  and C.EVP_CIPHER_CTX_ctrl(ctx, 0x9, len(iv), None) == 1
                  and C.EVP_DecryptInit_ex(ctx, None, None, key, iv) == 1
                  and C.EVP_DecryptUpdate(ctx, None, ctypes.byref(n), aad, len(aad)) == 1)
        else:
            ok = C.EVP_DecryptInit_ex(ctx, C.EVP_aes_128_cbc(), None, key, iv) == 1
        out = ctypes.create_string_buffer(len(data) + 32)
        if not ok or C.EVP_DecryptUpdate(ctx, out, ctypes.byref(n), data, len(data)) != 1:
            raise ValueError("AES hiba")
        total = n.value
        if aad is not None:
            t = ctypes.create_string_buffer(tag, 16)
            C.EVP_CIPHER_CTX_ctrl(ctx, 0x11, 16, t)
        if C.EVP_DecryptFinal_ex(ctx, ctypes.byref(out, total), ctypes.byref(n)) != 1:
            raise ValueError("rossz kulcs vagy serult csomag")
        return out.raw[:total + n.value]
    finally:
        C.EVP_CIPHER_CTX_free(ctx)


def unsnappy(b):
    pos = size = shift = 0
    while True:
        c = b[pos]; pos += 1
        size |= (c & 127) << shift; shift += 7
        if c < 128:
            break
        if shift > 35:
            raise ValueError("snappy fejlec")
    if size > MAXJSON:
        raise ValueError("snappy meret")
    out = bytearray()
    while pos < len(b):
        t = b[pos]; pos += 1
        k = t & 3
        if k == 0:
            n = t >> 2
            if n >= 60:
                x = n - 59
                n = int.from_bytes(b[pos:pos + x], "little"); pos += x
            n += 1
            out += b[pos:pos + n]; pos += n
        else:
            if k == 1:
                n = ((t >> 2) & 7) + 4
                off = ((t >> 5) << 8) | b[pos]; pos += 1
            else:
                x = 2 if k == 2 else 4
                n = (t >> 2) + 1
                off = int.from_bytes(b[pos:pos + x], "little"); pos += x
            if not 0 < off <= len(out):
                raise ValueError("snappy offset")
            s = len(out) - off
            if off >= n:
                out += out[s:s + n]
            else:
                out += (bytes(out[s:]) * (n // off + 1))[:n]
        if len(out) > size:
            raise ValueError("snappy hossz")
    if len(out) != size:
        raise ValueError("snappy hossz")
    return bytes(out)


def header(p):
    if len(p) < 40 or p[:4] != b"TNBU":
        raise ValueError("nem inform csomag")
    flags, = struct.unpack(">H", p[14:16])
    ln, = struct.unpack(">I", p[36:40])
    return p[8:14].hex(":"), flags, p[16:32], p[40:40 + ln]


def decode(p, keys):
    _, flags, iv, data = header(p)
    if flags & 1:
        for k in keys:
            try:
                d = aes(data, k, iv, p[:40] if flags & 8 else None)
                break
            except ValueError:
                pass
        else:
            raise KeyError("nincs jo kulcs")
        data = d
    if flags & 4:
        data = unsnappy(data)
    elif flags & 2:
        data = zlib.decompressobj().decompress(data, MAXJSON)
    return json.loads(data.decode("utf-8", "replace"))


# ---------- kulcsok es nevek a controller adatbazisabol ----------
JS = ('var s={};db.site.find().forEach(function(x){s[x._id.str||x._id.toString()]=x.desc||x.name});'
      'var r=[];db.device.find({},{mac:1,name:1,type:1,x_authkey:1,site_id:1,model:1}).forEach('
      'function(d){r.push([d.mac,d.name||"",d.type||"",d.x_authkey||"",s[d.site_id]||"",d.model||""])});'
      'var w=[];db.wlanconf.find({},{name:1}).forEach(function(x){w.push(x.name)});'
      'print("@@"+JSON.stringify({d:r,w:w}))')


def load_db(a):
    pre = ["lxc-attach", "-n", a.lxc, "--"] if a.lxc else []
    shells = ["mongosh", "mongo"] if a.lxc else [s for s in ("mongosh", "mongo") if shutil.which(s)]
    err = "nincs mongosh/mongo parancs"
    for sh in shells:
        try:
            r = subprocess.run(pre + [sh, "--quiet", "--port", str(a.mongo_port), "ace", "--eval", JS],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, timeout=180)
        except (OSError, subprocess.TimeoutExpired) as e:
            err = type(e).__name__; continue
        m = re.search(r"^@@(.*)$", r.stdout.decode("utf-8", "replace"), re.M)
        if m:
            o = json.loads(m.group(1))
            return {clean(x) for x in o["w"] if x}, {x[0].lower(): dict(name=x[1], type=x[2], site=x[4], model=x[5],
                                       key=bytes.fromhex(x[3]) if re.fullmatch("[0-9a-fA-F]{32}", x[3]) else None)
                    for x in o["d"] if x[0]}
        err = "%s kilepesi kod %d" % (sh, r.returncode)     # kimenetet nem irunk ki, kulcs lehet benne
    raise RuntimeError(err)


# ---------- csomagfogas, TCP osszerakas ----------
def open_sock(iface, port):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))   # ETH_P_ALL: a kimeno csomag is kell
    prog = [(0x28, 0, 0, 0xfffff000), (0x15, 0, 8, 0x0800),  # IPv4
            (0x30, 0, 0, 9), (0x15, 0, 6, 6),               # TCP
            (0x28, 0, 0, 6), (0x45, 4, 0, 0x1fff),          # nem toredek
            (0xb1, 0, 0, 0), (0x48, 0, 0, 2), (0x15, 0, 1, port),
            (0x06, 0, 0, 0x40000), (0x06, 0, 0, 0)]
    raw = ctypes.create_string_buffer(b"".join(struct.pack("HBBI", *x) for x in prog))
    s.setsockopt(socket.SOL_SOCKET, 26, struct.pack("HL", len(prog), ctypes.addressof(raw)))
    for opt in (33, socket.SO_RCVBUF):                      # SO_RCVBUFFORCE
        try:
            s.setsockopt(socket.SOL_SOCKET, opt, 16 << 20); break
        except OSError:
            pass
    s.bind((iface, 3))
    return s


class Stream:
    __slots__ = ("next", "buf", "segs", "t")

    def __init__(self, nxt):
        self.next, self.buf, self.segs, self.t = nxt, bytearray(), {}, time.time()


class Reasm:
    def __init__(self):
        self.st, self.lost = {}, 0

    def feed(self, pkt):
        """IP csomag -> [(forras ip, inform torzs), ...]"""
        ihl = (pkt[0] & 15) * 4
        tot, = struct.unpack(">H", pkt[2:4])
        if tot:
            pkt = pkt[:tot]
        if len(pkt) < ihl + 20:
            return []
        seq, = struct.unpack(">I", pkt[ihl + 4:ihl + 8])
        fl = pkt[ihl + 13]
        data = pkt[ihl + (pkt[ihl + 12] >> 4) * 4:]
        key = pkt[12:20] + pkt[ihl:ihl + 4]
        if fl & 2:
            self.st[key] = Stream((seq + 1) & 0xffffffff)
            return []
        s = self.st.get(key)
        if data and data[:5] == b"POST " and (s is None or (not s.buf and seq != s.next and
                                              (seq - s.next) & 0xffffffff < 1 << 31)):
            s = self.st[key] = Stream(seq)
        if s is None:
            return []
        s.t = time.time()
        if data:
            old = s.segs.get(seq)
            if old is None or len(old) < len(data):
                s.segs[seq] = data
        moved = True
        while moved and s.segs:
            moved = False
            for q in list(s.segs):
                d = (s.next - q) & 0xffffffff
                if d < 1 << 31:
                    seg = s.segs.pop(q)
                    if d < len(seg):
                        s.buf += seg[d:]
                        s.next = (q + len(seg)) & 0xffffffff
                        moved = True
        out = self.http(s, socket.inet_ntoa(pkt[12:16]))
        if fl & 5 and not s.segs or len(s.segs) > 4000 or len(s.buf) > MAXBODY:
            if s.buf or s.segs:
                self.lost += 1
            self.st.pop(key, None)
        return out

    @staticmethod
    def http(s, src):
        out = []
        while True:
            e = s.buf.find(b"\r\n\r\n")
            if e < 0:
                return out
            h = bytes(s.buf[:e])
            m = re.search(rb"\r\ncontent-length:\s*(\d+)", h, re.I)
            n = int(m.group(1)) if m else 0
            if len(s.buf) < e + 4 + n:
                return out
            if re.match(rb"POST \S*/inform", h):
                out.append((src, bytes(s.buf[e + 4:e + 4 + n])))
            del s.buf[:e + 4 + n]

    def expire(self):
        t = time.time() - 60
        for k in [k for k, s in self.st.items() if s.t < t]:
            s = self.st.pop(k)
            if s.buf or s.segs:
                self.lost += 1


# ---------- kiertekeles, megjelenites ----------
def clean(x):
    return "".join(c if c.isprintable() else "?" for c in str(x))


def summarize(j, wlans=None):
    """wlans: a controllerben felvett SSID-k; ami nincs koztuk (mesh, belso), kimarad"""
    ssid, band = {}, {}
    for v in j.get("vap_table") or []:
        name = clean(v.get("essid") or "")
        if not name or (wlans and name not in wlans) or name.startswith("vwire-") or v.get("usage") in ("uplink", "downlink"):
            continue
        st = v.get("sta_table")
        n = len(st) if isinstance(st, list) else int(v.get("num_sta") or 0)
        ssid[name] = ssid.get(name, 0) + n
        b = {"ng": "2.4G", "na": "5G", "6e": "6G"}.get(v.get("radio"), "?")
        band[b] = band.get(b, 0) + n
    return ssid, band


def walk(o, rx, path=""):
    """a rx-re illeszkedo nevu mezok (utvonal, ertek) az inform JSON-bol"""
    for k, v in (o.items() if isinstance(o, dict) else enumerate(o)):
        p = "%s.%s" % (path, k) if path else str(k)
        if isinstance(k, str) and rx.search(k):
            yield p, v
        elif isinstance(v, (dict, list)):
            yield from walk(v, rx, p)


def cut(s, n):
    return s if len(s) <= n else s[:n - 1] + "~"


def render(aps, db, stat, a):
    now = time.time()
    L = []
    rows = [x for x in aps.values() if x["ap"]]
    names = sorted({s for r in rows for s in r["ssid"]})
    multi = len({d["site"] for d in db.values()}) > 1
    bands = [b for b in ("2.4G", "5G", "6G", "?") if any(b in r["band"] for r in rows)]
    total = sum(sum(r["ssid"].values()) for r in rows)
    known = [m for m, d in db.items() if d["type"] == "uap"]
    L.append("%s   AP: %d latott / %d az adatbazisban   kliens: %d" % (
        time.strftime("%H:%M:%S"), len(rows), len(known), total))
    L.append("")
    w = [max(6, min(16, len(s))) for s in names]
    fmt = lambda n, ip, age, cs, tot, bs: ("%-28s %-15s %6s " % (cut(n, 28), ip, age)
        + " ".join("%*s" % (x, cut(str(c), x)) for x, c in zip(w, cs)) + " %6s" % tot
        + "".join(" %5s" % b for b in bs)).rstrip()
    L.append(fmt("AP", "forras IP", "kora", names, "ossz", bands))
    key = (lambda r: (-sum(r["ssid"].values()), r["name"])) if a.sort == "kliens" else (lambda r: (r["site"], r["name"]))
    for r in sorted(rows, key=key):
        age = now - r["t"]
        n = (r["site"] + "/" if multi and r["site"] else "") + r["name"]
        L.append(fmt(n, r["ip"], "%d%s" % (age, "!" if age > max(200, 3 * r["iv"]) else "s"),
                     [r["ssid"].get(s, "-") for s in names], sum(r["ssid"].values()),
                     [r["band"].get(b, "-") for b in bands]))
    L.append(fmt("OSSZESEN", "", "", [sum(r["ssid"].get(s, 0) for r in rows) for s in names], total,
                 [sum(r["band"].get(b, 0) for r in rows) for b in bands]))
    miss = sorted(clean(db[m]["name"] or m) for m in known if m not in aps)
    if miss:
        L.append("")
        L.append("Inditas ota nem jelentkezett (%d): %s" % (len(miss), ", ".join(miss[:12]) + (" ..." if len(miss) > 12 else "")))
    if stat["nokey"] or stat["bad"] or stat["lost"] or stat["drop"]:
        L.append("Kulcs nelkul: %(nokey)d  hibas: %(bad)d  hianyos TCP: %(lost)d  eldobott csomag: %(drop)d" % stat)
    return "\n".join(L)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-i", "--iface", required=True, help="halozati interfesz")
    p.add_argument("--lxc", help="LXC kontener neve, ha abban fut a controller")
    p.add_argument("--port", type=int, default=8080, help="inform port (8080)")
    p.add_argument("--mongo-port", type=int, default=27117)
    p.add_argument("--once", type=int, metavar="MP", help="ennyi mp utan egy tablazat, es kilep")
    p.add_argument("--refresh", type=float, default=2, help="kepernyofrissites, mp")
    p.add_argument("--sort", choices=("kliens", "nev"), default="kliens")
    p.add_argument("--all-ssid", action="store_true", help="a mesh/belso SSID-k is latszanak")
    p.add_argument("--vap", action="store_true", help="kiirja a controllerben nem szereplo (mesh/belso) SSID-k adatait")
    p.add_argument("--find", metavar="REGEX", help="az illeszkedo nevu inform mezok kiirasa, pl. --find temperature")
    p.add_argument("--json", action="store_true", help="informonkent egy JSON sor")
    a = p.parse_args()
    rx = re.compile(a.find, re.I) if a.find else None
    wlans, db = load_db(a)
    if a.all_ssid:
        wlans = None
    start = tdraw = texp = time.time()
    sock, ra, aps = open_sock(a.iface, a.port), Reasm(), {}
    stat = dict(nokey=0, bad=0, lost=0, drop=0, inform=0)
    while True:
        now = time.time()
        if select.select([sock], [], [], 0.5)[0]:
            for src, body in ra.feed(sock.recv(262144)):
                now = time.time()
                try:
                    mac = header(body)[0]
                    d = db.get(mac)
                    try:
                        j = decode(body, [k for k in ((d or {}).get("key"), DEFKEY) if k])
                    except KeyError:
                        stat["nokey"] += 1
                        continue
                    ssid, band = summarize(j, wlans)
                    if rx:
                        hits = ["%s=%s" % (k, clean(json.dumps(v))[:200]) for k, v in walk(j, rx)]
                        print(clean(j.get("model")), clean((d or {}).get("name") or mac), "  ".join(hits) or "-", flush=True)
                    if a.vap:
                        for v in j.get("vap_table") or []:
                            if clean(v.get("essid") or "") not in (wlans or ()):
                                print(clean((d or {}).get("name") or mac), {k: v.get(k) for k in ("essid", "name", "usage", "radio", "up", "state", "num_sta")}, flush=True)
                    old = aps.get(mac)
                    # rovid (vap_table nelkuli) inform ne nullazza a szamokat
                    full = "vap_table" in j
                    if old and not full:
                        ssid, band = old["ssid"], old["band"]
                    aps[mac] = dict(name=clean((d or {}).get("name") or j.get("hostname") or mac),
                                    site=clean((d or {}).get("site") or ""), ip=src, t=now,
                                    iv=now - old["t"] if old else 30, ssid=ssid, band=band,
                                    ap=full or bool(old and old["ap"]))
                    stat["inform"] += 1
                    if a.json:
                        r = aps[mac]
                        print(json.dumps(dict(ts=round(now, 1), mac=mac, name=r["name"], site=r["site"], src=src,
                                              model=j.get("model"), version=j.get("version"), uptime=j.get("uptime"),
                                              ssid=ssid, band=band, total=sum(ssid.values())), ensure_ascii=False), flush=True)
                except (ValueError, IndexError, TypeError, AttributeError, zlib.error):
                    stat["bad"] += 1
        if now - texp > 10:
            ra.expire(); texp = now
        done = a.once and now - start >= a.once
        if done or (not a.once and now - tdraw >= a.refresh):
            tdraw = now
            stat["lost"] = ra.lost
            stat["drop"] += struct.unpack("II", sock.getsockopt(263, 6, 8))[1]
            if not (a.json or a.vap or a.find):
                sys.stdout.write(("" if a.once else "\033[H\033[2J") + render(aps, db, stat, a) + "\n")
                sys.stdout.flush()
            if done:
                return


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
    except (RuntimeError, OSError) as e:
        sys.exit("informtop: %s" % e)
