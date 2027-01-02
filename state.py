"""Eszkozok, kliensek, esemenyek pillanatnyi allapota az inform JSON-okbol. Csak memoriaban."""
import collections, json, logging, re, statistics, time

from inform import clean
from oui import Oui

log = logging.getLogger("state")
BAND = {"ng": "2.4", "na": "5", "6e": "6"}
MAXMACS = 64            # ennel tobb MAC egy porton: csak a darabszam erdekes


def num(x, d=None):
    try:
        f = float(x)
        return int(f) if f == int(f) else round(f, 2)
    except (TypeError, ValueError, OverflowError):
        return d


def txt(x):
    return clean(x)[:128] if x not in (None, "") else None


def dur(s):
    return "%d s" % s if s < 100 else "%d min" % (s / 60) if s < 6000 else "%.1f h" % (s / 3600) if s < 172800 else "%d days" % (s / 86400)


def since(old, oldup, now, up):
    """Az indulas (csatlakozas) ideje, old, oldup: az elozo ertekek. Az uzemido egesz mp, es nem egyszerre jon mindenkitol (a switchek
    MAC tablaja 15 mp-et is keshet): csak korabbi idopontra javitunk, vagy ha ujraindult, kulonben a sorrend allandoan valtozna"""
    if up is None:
        return old
    t = now - up
    return t if old is None or t < old - 3 or (t > old + 3 and up < (oldup or 0)) else old


def gen(s):
    for k, n in (("is_11be", 7), ("is_11ax", 6), ("is_11ac", 5), ("is_11n", 4)):
        if s.get(k):
            return n
    return None


def rates(old, t, tx, rx):
    """bajt/s az elozo minta ota; elso mintanal, hianyzo szamlalonal vagy szamlalo-nullazasnal None"""
    if old and old["_n"] and None not in (tx, rx, *old["_n"]):
        t0, tx0, rx0 = old["_n"]
        if t - t0 >= 1 and tx >= tx0 and rx >= rx0:
            return round((tx - tx0) / (t - t0)), round((rx - rx0) / (t - t0))
        if t - t0 < 1:
            return old["dn" if "dn" in old else "tx"], old["ul" if "ul" in old else "rx"]     # kliens, ill. switch port
    return None, None


class State:
    def __init__(self, voice=None, ip_to_name=None, is_phone=None):
        """voice: a telefonok (tagged) VLAN-ja; a ket fuggveny a local.py-bol jon, lasd local.example.py"""
        self.voice, self.oui = voice, Oui()
        self.hooks = {"ip_to_name": ip_to_name, "is_phone": is_phone}
        self.models = {}                    # tipuskod -> rendes nev, ahogy az eszkozok kuldik
        self.db, self.wlans = {}, {}        # wlans: ssid -> hitelesites (wpaeap, wpapsk, open)
        self.devs, self.clients = {}, {}
        self.of = collections.defaultdict(set)      # eszkoz MAC -> rajta levo kliensek MAC-jei
        self.events = collections.deque(maxlen=1000)
        self.portev = collections.deque(maxlen=300)     # a portvaltozasok kulon is: a sok wifis esemeny kiszoritana oket
        self.newev, self.dirty = [], set()
        self.vaps = {}                              # AP MAC -> {vap neve: (ssid, sav)}
        self.fullup = {}                    # eszkoz MAC -> uzemido az utolso teljes informban
        self.cr, self.poked = {}, {}        # eszkoz MAC -> (ip, udp port), ahol azonnali jelentkezesre kerheto; mikor kertuk
        self.fresh = {}                     # (switch MAC, port) -> [utolso linkvaltozas ideje, {azota latott MAC: volt-e IP-je}]
        self.portlog, self.muted = collections.defaultdict(collections.deque), collections.Counter()
        self.restarts = collections.defaultdict(collections.deque)      # eszkoz MAC -> ujraindulasok ideje (24 ora)
        self.gaps = collections.defaultdict(lambda: collections.deque(maxlen=5))    # az utolso teljes informok kozti idok
        self.resets = {}                            # switch MAC -> folyamatban levo port reset (a proxy.py-e)
        self.known = collections.OrderedDict()      # kliens MAC -> utolso ismert (nev, azonosito, ip), a naplohoz

    # ---------- adatbazis ----------
    def set_db(self, wlans, db):
        self.wlans, self.db = wlans, db
        for mac, d in db.items():
            x = self.devs.get(mac) or self.blank(mac)
            x.update(name=d["name"] or mac, site=d["site"], type=d["type"], model=d["model"], ip=x["ip"] or d["ip"],
                     ls=d.get("seen"), lc=d.get("conn"))       # a controller szerint: [utolso jelentkezes, pontossaga]; utolso csatlakozas
            self.dirty.add(mac)

    def blank(self, mac):
        x = self.devs[mac] = dict(mac=mac, name=mac, site="", type="", model="", ip="", ver=None, up=None, t0=None, t=None, ls=None, lc=None,
                                  tf=None, iv=90, cpu=None, mem=None, temp=None, sat=None, n=0, ssid={}, radios=[],
                                  ports=[], upl=None)
        return x

    def name(self, mac):
        return (self.devs.get(mac) or {}).get("name") or mac

    # ---------- inform ----------
    def on_inform(self, ip, mac, j, iv=None):
        now = time.time()
        d = self.devs.get(mac) or self.blank(mac)
        self.check_restart(now, mac, d, j)
        d["t"], d["ip"] = now, txt(j.get("ip")) or ip
        g = self.gaps[mac]
        if num(j.get("connect_request_port")):
            self.cr[mac] = (str(j.get("connect_request_ip") or d["ip"]), num(j["connect_request_port"]))
        if d["tf"] and not j.get("inform_as_notif") and now - self.poked.get(mac, -99) > 35:    # a sajat uteme erdekel
            g.append(now - d["tf"])
        d["iv"] = max(iv or 90, min(90, round(statistics.median(g))) if g else 0)   # a 7.4.1-es switchek 30 mp-nel surubben nem jonnek
        d["ver"] = txt(j.get("version")) or d["ver"]
        d["up"] = num(j.get("uptime"), d["up"])
        d["model"] = d["model"] or txt(j.get("model")) or ""
        name = txt(j.get("model_display"))
        if name and self.models.get(d["model"]) != name:
            self.models[d["model"]] = name
            self.dirty.update(m for m, x in self.devs.items() if x["model"] == d["model"])
        if d["name"] == mac and j.get("hostname"):
            d["name"] = txt(j["hostname"])
        self.dirty.add(mac)
        if j.get("inform_as_notif"):
            self.event(now, mac, d, j)
            return
        d["t0"] = since(d["t0"], self.fullup.get(mac), now, num(j.get("uptime")))      # esemenybol nem: az keshet
        self.fullup[mac] = d["up"]
        s = j.get("system-stats") or {}
        d["cpu"], d["mem"] = num(s.get("cpu"), d["cpu"]), num(s.get("mem"), d["mem"])
        t = [num(x.get("value")) for x in j.get("temperatures") or [] if num(x.get("value"))]
        d["temp"] = max(t) if t else num(j.get("general_temperature")) or None
        if "vap_table" in j:
            d["tf"], d["type"] = now, d["type"] or "uap"
            self.ap(now, mac, d, j)
        if "port_table" in j and d["type"] != "uap":
            d["tf"], d["type"] = now, d["type"] or "usw"
            self.switch(now, mac, d, j)

    def to_poke(self, now, watched=()):
        """melyik switcheket kerjuk azonnali jelentkezesre: a bongeszoben nyitottat folyamatosan (2 mp-cel az elozo teljes
        jelentes utan), a tobbit csak 4 mp-cel azelott, hogy a feluleten "late" lenne (1,5 * iv + 10 mp, lasd app.js health),
        es amig "offline" nem lesz; valasz nelkul 5 mp-enkent ujra. Elobb 3 sajat jelentkezest megvar, kulonben a
        lassabb utemu (regi firmware-u) switchek utemet sosem ismerne meg, es allandoan boknie kellene oket"""
        out = []
        for mac, d in self.devs.items():
            if d["type"] != "usw" or not d["t"] or mac not in self.cr:
                continue
            last, tf, age = self.poked.get(mac, 0), d["tf"] or 0, now - d["t"]
            if mac in watched:
                go = now - tf >= 2 and tf > last or now - last >= 5
            else:
                go = len(self.gaps.get(mac, ())) >= 3 and d["iv"] * 1.5 + 6 <= age < d["iv"] * 3 + 10 and now - last >= 5
            if go:
                self.poked[mac] = now
                out.append((mac, round(age) if mac not in watched and last < d["t"] else None))
        return out

    def check_restart(self, now, mac, d, j):
        """ujraindult, ha az uzemideje rovidebb, mint az elozo jelentkezese ota eltelt ido (egy keson
        megerkezo regi inform ezt nem teljesiti)"""
        up = num(j.get("uptime"))
        if up is None or d["up"] is None or d["t"] is None or up >= d["up"] or up > now - d["t"] + 5:
            return
        ver = txt(j.get("version"))
        why = "restarted after %s uptime, silent for %s" % (dur(d["up"]), dur(now - d["t"]))
        if ver and d["ver"] and ver != d["ver"]:
            why += ", upgrade: %s → %s" % (d["ver"], ver)
        self.restarts[mac].append(now)
        self.log(dict(t=now, ap=mac, apn=d["name"], type="restart", m=mac, hn=d["name"], id=None, ip=d["ip"], s=None, b=None, rssi=None, why=why))

    def log(self, e):
        self.events.append(e)
        self.newev.append(e)
        if e["type"].startswith("port_"):
            self.portev.append(e)

    # ---------- helyi nevek ----------
    def hook(self, name, default, *args):
        """a local.py fuggvenye; ha hibas, naplozzuk es kikapcsoljuk, hogy a feldolgozast ne akassza meg"""
        f = self.hooks[name]
        if f:
            try:
                return f(*args)
            except Exception:
                log.exception("local.py %s%r failed, switched off", name, args)
                self.hooks[name] = None
        return default

    def local_name(self, ip):
        return txt(self.hook("ip_to_name", None, ip)) if ip else None

    def phone(self, mac, ip, vlans):
        return self.voice is not None and self.voice in vlans and bool(self.hook("is_phone", True, mac, ip))

    def vlans(self, l):
        """elol a nativ (untagged) VLAN, a telefonoke (tagged) a vegen: igy rendezni is lehet ra"""
        return sorted({v for v in l if v is not None}, key=lambda v: (v == self.voice, v))

    # ---------- kliensek nyilvantartasa ----------
    def drop(self, m):
        c = self.clients.pop(m, None)
        if c:
            self.of[c["ap"]].discard(m)
            self.dirty.add(c["ap"])
        return c

    def put(self, now, c):
        old = self.drop(c["m"]) or {}
        c["t0"] = since(old.get("t0"), old.get("up"), now, c["up"])
        c["v"], c["nm"] = self.oui.get(c["m"]), self.local_name(c["ip"])
        self.clients[c["m"]] = c
        self.of[c["ap"]].add(c["m"])

    def expire(self, now):
        """a kiesett eszkoz kliensei: amint a feluleten "offline" lesz (3 * iv + 10 mp, lasd app.js health), nem tudunk roluk
        semmit. Kulonben orokre ott maradnanak, es a switch mogotti gepet egy tavolabbi switch sem vehetne at"""
        for mac, ms in list(self.of.items()):
            if ms and now - self.devs[mac]["t"] >= self.devs[mac]["iv"] * 3 + 10:
                for m in list(ms):
                    self.drop(m)

    def remember(self, m):
        """nev, azonosito, IP megjegyzese lecsatlakozas utanra is; ami most hianyzik, az a regi marad"""
        c, old = self.clients[m], self.known.pop(m, (None, None, None))
        self.known[m] = tuple(new or o for new, o in zip((c["hn"], c["id"], c["ip"]), old))
        if len(self.known) > 50000:
            self.known.popitem(last=False)

    # ---------- AP ----------
    def ap(self, now, mac, d, j):
        ssid, radios, seen = {}, {}, set()
        self.vaps[mac] = {v.get("name"): (clean(v.get("essid") or ""), BAND.get(v.get("radio"), "?")) for v in j.get("vap_table") or []}
        for r in j.get("radio_table") or []:
            a = r.get("athstats") or {}
            radios[r.get("name")] = dict(name=r.get("name"), b=BAND.get(r.get("radio"), "?"), ch=None, bw=None, pw=None, n=0,
                                         cu=num(a.get("cu_total")), sat=None)
        for v in j.get("vap_table") or []:
            r = radios.get(v.get("radio_name"))
            if r:
                r.update(ch=num(v.get("channel")), bw=num(v.get("bw")), pw=num(v.get("tx_power")))
            essid = clean(v.get("essid") or "")
            if v.get("usage") in ("uplink", "downlink") or essid.startswith("vwire-") or (self.wlans and essid not in self.wlans):
                continue
            ssid.setdefault(essid, 0)
            for s in v.get("sta_table") or []:
                m = str(s.get("mac") or "").lower()
                if not m:
                    continue
                up = num(s.get("uptime"), 0)
                old = self.clients.get(m)
                if old and old["ap"] != mac and not old["w"] and old["_a"] > now - up + 5:
                    continue        # azota mar egy masik AP-ra csatlakozott, itt csak beragadt
                tx, rx = num(s.get("tx_bytes")), num(s.get("rx_bytes"))
                dn, ul = rates(old if old and old["ap"] == mac else None, now, tx, rx)
                sig = num(s.get("signal"))
                self.put(now, dict(m=m, ap=mac, w=0, s=essid, b=BAND.get(v.get("radio"), "?"), ch=num(v.get("channel")),
                              ip=txt(s.get("ip")), hn=txt(s.get("hostname")), id=txt(s.get("1x_identity")),
                              sig=sig if sig and sig < 0 else None, tx=num(s.get("tx_rate")), rx=num(s.get("rx_rate")),
                              dn=dn, ul=ul, up=up, vl=num(s.get("vlan_id")), sat=num(s.get("satisfaction")),
                              g=gen(s), port=None, _a=now - up, _n=(now, tx, rx), _r=v.get("radio_name")))
                seen.add(m)
                self.remember(m)
        for m in self.of[mac] - seen:
            self.drop(m)
        d["ssid"] = ssid
        d["radios"] = sorted(radios.values(), key=lambda r: float(r["b"]) if r["b"] != "?" else 9)
        sat = num(j.get("satisfaction"))
        d["sat"] = sat if sat is not None and sat >= 0 else None
        for l in j.get("lldp_table") or []:
            if l.get("is_wired"):
                sw = str(l.get("chassis_id") or "").lower()
                d["upl"] = dict(mac=sw if sw in self.db else None, name=txt(self.name(sw)),
                                port=txt(l.get("port_descr") or l.get("port_id")))
                break

    # ---------- switch ----------
    def switch(self, now, mac, d, j):
        old = {p["i"]: p for p in d["ports"]}
        names = {k: v for k, v in ((self.db.get(mac) or {}).get("ports") or {}).items() if not re.fullmatch(r"(?i)port \d+", v)}
        nbm = {}                    # ugyanannak a MAC-je
        nb, lldp, ips = {}, {}, {}  # szomszedos UniFi eszkoz neve; barmi mas (telefon, munkaallomas) LLDP azonositoja
        for l in j.get("lldp_table") or []:
            i, c = num(l.get("local_port_idx")), str(l.get("chassis_id") or "").lower()
            if c in self.db:
                nb[i], nbm[i] = txt(self.name(c)), c
            else:
                lldp[i] = txt(c)
                ip = [x for x in [c] + (l.get("mgmt_ips") or []) if re.fullmatch(r"\d+(\.\d+){3}", str(x)) and x != "0.0.0.0"]
                for m in (c, str(l.get("port_id") or "").lower().replace("-", ":")):
                    if ip and re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", m):
                        ips[m] = ip[0]      # a telefonok az IP-juket LLDP-ben is elmondjak, a MAC tablaban sokszor nincs ott
            if i is not None and not names.get(str(i)) and not re.fullmatch(r"(local )?port \d+|eth\d+|-|", str(l.get("local_port_name") or "").lower()):
                names = dict(names, **{str(i): txt(l["local_port_name"])})
        ports, seen, wired = [], set(), {}
        for p in j.get("port_table") or []:
            i, macs = num(p.get("port_idx")), p.get("mac_table") or []
            n = num(p.get("mac_table_count"), len(macs))
            tx, rx = num(p.get("tx_bytes")), num(p.get("rx_bytes"))
            dn, ul = rates(old.get(i), now, tx, rx)
            known = sorted({m for m in (str(x.get("mac") or "").lower() for x in macs) if m in self.db})     # VLAN-onkent kulon sor
            if i not in nb and len(known) == 1 and not p.get("is_uplink"):
                nb[i], nbm[i] = txt(self.name(known[0])), known[0]
            up = bool(p.get("up"))
            if i in old and (num(j.get("uptime")) or 0) > 180:      # ujraindulas utan minden port valtozik: nem erdekes
                self.port_event(now, mac, d, old[i], up, num(p.get("speed")), num(p.get("link_down_count")), names.get(str(i)) or txt(p.get("name")), nb.get(i), nbm.get(i))
                if (mac, i) in self.fresh and up and not p.get("is_uplink"):
                    self.port_devices(now, mac, d, i, nb.get(i), nbm.get(i), macs, ips)
            ports.append(dict(i=i, name=names.get(str(i)) or txt(p.get("name")), up=up, en=p.get("enable") is not False,
                              sp=num(p.get("speed")) if up else 0, fd=bool(p.get("full_duplex")), upl=bool(p.get("is_uplink")),
                              poe=num(p.get("poe_power")) if p.get("poe_good") else None, tx=dn, rx=ul,
                              err=(num(p.get("rx_errors"), 0) + num(p.get("tx_errors"), 0)), n=n, nb=nb.get(i),
                              stp=txt(p.get("stp_state")), media=txt(p.get("media")), ldc=num(p.get("link_down_count")), lldp=lldp.get(i),
                              sfp=txt(" ".join(str(p.get(k) or "") for k in ("sfp_vendor", "sfp_part")).strip())
                              if p.get("sfp_found") else None, _n=(now, tx, rx), _nb=nbm.get(i), _kn=len(known)))
            if p.get("is_uplink") or nb.get(i) or known or n > MAXMACS:
                continue            # UniFi eszkoz van mogotte: a kliensei ott latszanak
            for x in sorted(macs, key=lambda x: not x.get("ip")):       # telefon tobb VLAN-ban is latszik: az IP-s az elso
                m = str(x.get("mac") or "").lower()
                if m:
                    wired.setdefault(m, (i, n, x, []))[3].append(num(x.get("vlan")))
        for m, (i, n, x, vlans) in wired.items():
            vlans = self.vlans(vlans)
            c = self.clients.get(m)
            if c and (not c["w"] or (c["ap"] != mac and c["_n1"] <= n)):
                continue            # wifis kliens, vagy egy kozelebbi switch porton mar latszik
            ip = txt(x.get("ip")) or ips.get(m)
            self.put(now, dict(m=m, ap=mac, w=1, s=None, b=None, ch=None, ip=ip, hn=txt(x.get("hostname")), id=None,
                          sig=None, tx=None, rx=None, dn=None, ul=None, up=num(x.get("uptime")), vl=vlans[0] if vlans else None, vls=vlans,
                          ph=self.phone(m, ip, vlans), pn=names.get(str(i)), sat=None, g=None, port=i, _a=now, _n=None, _n1=n))
            seen.add(m)
        for m in self.of[mac] - seen:
            self.drop(m)
        d["ports"] = sorted(ports, key=lambda p: p["i"] or 0)

    def port_event(self, now, mac, d, o, up, speed, ldc, name, nb, nbm):
        """linkvaltozas; a szamlalobol az is latszik, ami ket jelentes kozott szakadt meg es jott vissza.
        Az IP a porton levo ismert eszkoze, kulonben nincs: a switche felrevezeto lenne, nem o a hibas"""
        lost = max(0, (ldc or 0) - (o["ldc"] or 0)) if o["ldc"] is not None else 0
        if up == o["up"] and not lost and (not up or speed == o["sp"]):
            return
        sp = "%gG" % (speed / 1000) if speed and speed >= 1000 else "%sM" % speed
        if up and not o["up"]:
            typ, why = "port_up", "link up, %s" % sp + (", lost %d× meanwhile" % lost if lost > 1 else "")
        elif o["up"] and not up:
            typ, why = "port_down", "link down" + (" (%d×)" % lost if lost > 1 else "")
        elif up:
            typ, why = "port_flap", "link lost %d×, now up, %s" % (lost, sp) if lost else "speed changed, now %s" % sp
        else:
            typ, why = "port_flap", "link came up and was lost %d×, now down" % lost
        key = mac, o["i"]
        q = self.portlog[key]
        while q and q[0] < now - 600:
            q.popleft()
        if len(q) >= 10:                # allandoan szakadozo port: ne arassza el a naplot
            self.muted[key] += max(1, lost)
            return
        q.append(now)
        self.fresh[key] = [now, {}]
        skipped = self.muted.pop(key, 0)
        why = " – ".join(x for x in (why, name, nb or o["nb"]) if x) + (" (%d more since then, not logged)" % skipped if skipped else "")
        self.log(dict(t=now, ap=mac, apn=d["name"], type=typ, m=mac, hn="%s/%s" % (d["name"], o["i"]), id=None, s=None, b=None, rssi=None,
                      ip=(self.devs.get(nbm or o["_nb"]) or {}).get("ip") or None, why=why, port=o["i"]))

    def can_reset(self, p):
        """a port milyen resetje kerheto; uplinken es masik switch (vagy tobb UniFi eszkoz) fele semmi: egy egesz ag esne ki"""
        if p["upl"] or p["_kn"] > 1 or (self.devs.get(p["_nb"]) or {}).get("type") not in (None, "", "uap"):
            return []
        return ["link"] * p["up"] + ["poe"] * (p["poe"] is not None)

    def reset_event(self, mac, i, kind, why):
        d = self.devs.get(mac) or self.blank(mac)
        p = next((p for p in d["ports"] if p["i"] == i), {})
        self.dirty.add(mac)
        self.log(dict(t=time.time(), ap=mac, apn=d["name"], type="port_reset", m=mac, hn="%s/%s" % (d["name"], i), id=None, ip=None, s=None, b=None,
                      rssi=None, why=" – ".join(x for x in (kind + " reset " + why, p.get("name"), p.get("nb")) if x), port=i))

    def port_devices(self, now, mac, d, i, nb, nbm, macs, ips):
        """linkvaltozas utan 3 percig: mi jelent meg a porton (egy sor eszkozonkent, meg egy, ha az IP-je is kiderul)"""
        t, seen = self.fresh[mac, i]
        if now - t > 180:
            del self.fresh[mac, i]
            return
        by = {}
        for x in macs:
            m = str(x.get("mac") or "").lower()
            if m in self.clients and not self.clients[m]["w"]:
                continue                # AP mogotti wifis kliens
            if m in self.db and not nb:
                nb, nbm = self.name(m), m
            e = by.setdefault(m, [None, []])
            e[0] = e[0] or txt(x.get("ip")) or ips.get(m)
            e[1].append(num(x.get("vlan")))

        def out(m, ip, why):
            self.log(dict(t=now, ap=mac, apn=d["name"], type="port_dev", m=m, hn="%s/%s" % (d["name"], i), id=None, ip=ip, s=None, b=None, rssi=None, why=why, port=i))
        if nb:
            if nbm not in seen:
                seen[nbm] = True
                out(nbm, (self.devs.get(nbm) or {}).get("ip"), "appeared: " + nb)
        elif len(by) > 5:
            if "sok" not in seen:
                seen["sok"] = True
                out(mac, None, "%d devices appeared" % len(by))
        else:
            for m, (ip, vlans) in by.items():
                if m and (m not in seen or (ip and not seen[m])):
                    v = self.oui.get(m)
                    out(m, ip, ", ".join(x for x in (("now has an IP: " if m in seen else "appeared: ") + m + (" (%s)" % v if v else ""),
                                                     self.local_name(ip), ip, "VLAN " + ", ".join(map(str, self.vlans(vlans)))) if x))
                    seen[m] = bool(ip)

    # ---------- esemenyek ----------
    def event(self, now, mac, d, j):
        p = j.get("notif_payload")
        try:
            p = json.loads(p) if isinstance(p, str) else p
        except ValueError:
            return
        if not isinstance(p, dict) or not p.get("event_type"):
            return
        m, typ = str(p.get("mac") or "").lower(), str(p["event_type"])
        c = self.clients.get(m)
        why = []
        for k, s in (("wpa_auth_failures", "WPA auth failure"), ("auth_failures", "auth failure"),
                     ("ip_failures", "got no IP address"), ("dhcp_noresp", "no DHCP response"), ("dns_timeouts", "DNS timeout")):
            if num(p.get(k), 0):
                why.append("%s ×%d" % (s, num(p[k])))
        if p.get("radius_auth_status") == "failure":
            why.append("rejected by RADIUS")
        if num(p.get("assoc_status"), 0):
            why.append("assoc status %d" % num(p["assoc_status"]))
        for k, s in (("sta_dc_reason", ""), ("deauth_reason", "deauth code "), ("disassoc_reason", "disassoc code ")):
            if p.get(k):
                why.append(s + txt(p[k]))
        hn, ident, ip = self.known.get(m, (None, None, None))
        ssid, band = self.vaps.get(mac, {}).get(p.get("vap"), (None, None))
        e = dict(t=now, ap=mac, apn=d["name"], type=txt(typ), m=m, hn=hn, id=ident, ip=ip, s=ssid, b=band, rssi=num(p.get("avg_rssi")),
                 why=", ".join(why))
        self.log(e)
        if typ == "sta_leave" and c and c["ap"] == mac and not c["w"]:
            self.drop(m)

    # ---------- kimenet a bongeszonek ----------
    @staticmethod
    def pub(x):
        return {k: v for k, v in x.items() if k[0] != "_"}

    def device(self, mac):
        """a kliensszamok mindig a pillanatnyi klienslistabol, hogy ne terjenek el egymastol"""
        d, cl = dict(self.devs[mac]), [self.clients[m] for m in self.of[mac]]
        essid, radio = (collections.Counter(c.get(k) for c in cl) for k in ("s", "_r"))
        d["mn"] = self.models.get(d["model"]) or d["model"]
        d["n"] = len(cl)
        r = self.restarts[mac]
        while r and r[0] < time.time() - 86400:
            r.popleft()
        d["rs"], d["rsl"] = len(r), r[-1] if r else None
        d["ssid"] = {s: essid[s] for s in d["ssid"]}
        d["radios"] = [dict(r, n=radio[r["name"]]) for r in d["radios"]]
        d["ports"] = [dict(self.pub(p), rst=self.can_reset(p)) for p in d["ports"]]
        r = self.resets.get(mac)
        d["rst"] = [r.port, r.kind] if r else None
        return dict(d=d, c=[self.pub(c) for c in cl])

    def recent(self):
        """az utolso esemenyek egy most csatlakozo bongeszonek. Ami meg a kovetkezo delta()-ra var, az abban megy ki, es itt
        kimarad: kulonben ketszer kapna meg"""
        ev = list(self.events)
        ev = ev[:max(0, len(ev) - len(self.newev))][-300:]
        t = ev[0]["t"] if ev else 0
        return [e for e in self.portev if e["t"] < t] + ev

    def full(self):
        return dict(devs=[self.device(m) for m in self.devs], events=self.recent())

    def delta(self):
        out = dict(devs=[self.device(m) for m in self.dirty if m in self.devs], events=self.newev)
        self.dirty, self.newev = set(), []
        return out if out["devs"] or out["events"] else None
