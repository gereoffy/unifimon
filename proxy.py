"""Inform proxy az eszkozok es az igazi controller kozott.

Elv: ami bizonytalan, az valtozatlanul megy tovabb. A proxy csak ket dolgot tesz:
  - a controller idoszakos noop valaszaban lejjebb veszi az interval erteket,
  - az igy keletkezo EXTRA informokra maga valaszol, a controller utolso noop-ja alapjan.
Esemeny, konfiguracio, parancs, adoptalas, firmware letoltes, ismeretlen forgalom: mind atmegy.
A controller adatkereseit (kliens ujjlenyomat, extra blokkok) a proxy visszatartja, es csak az esedekes
inform elotti utolso valaszban adja at az eszkoznek: igy a kert adat pont a tovabbitott informban erkezik.

Kivetel a feluletrol kert PoE es link reset (Proxy.work): ezt a proxy adja a switchnek, a controller nem tud rola.
A controller konfigja nem valtozik, a kovetkezo provision mindent a helyere tesz.
"""
import asyncio, collections, logging, re, time

from inform import DEFKEY, MAXBODY, content_length, decode, encode, header

log = logging.getLogger("proxy")
IOERR = (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError)
WATCH = ("cfgversion", "cfgversion_effective", "cfgversion_saved", "version", "ip", "state", "default",
         "isolated", "locating", "inform_url", "ssh_sdp_offer_id", "ssh_session_table")     # az utolso ketto: Debug ablak
ASK = ("include_blocks", "fingerprint")      # a noop-ban: ezt kerjuk a kovetkezo informba
ONCE = {"pathmon"}                            # egyszeri adat az informban: sosem lesz "megszokott" mezo
RESET_WAIT = 60                               # a link reset egy-egy lepesere ennyit varunk, utana visszakapcsolas
RESET_START = 90                              # eddig kell elindulnia; a regi switchek csak 30 mp-enkent jelentkeznek
LOCAL_HEAD = b"HTTP/1.1 200 \r\nContent-Type: application/x-binary\r\nContent-Length: %d\r\n\r\n"


def watched(j):
    """amirol a controllernek azonnal tudnia kell: konfigverzio, allapot, terminal, es a radiok tenyleges beallitasa"""
    radios = {tuple(str(v.get(k)) for k in ("radio_name", "channel", "bw", "tx_power", "up")) for v in j.get("vap_table") or []}
    return [j.get(k) for k in WATCH], radios


def resize(head, n):
    return re.sub(rb"(?i)(\r\ncontent-length:\s*)\d+", lambda m: m.group(1) + b"%d" % n, head)


def port_off(cfg, n):
    """a switch konfigja ugy, hogy az n. port le van tiltva; None, ha nincs benne ilyen port"""
    pre = "switch.port.%d." % n
    ls = [l for l in cfg.split("\n") if not l.startswith(pre + "status=")]
    i = next((i for i, l in enumerate(ls) if l.startswith(pre)), None)
    if i is None:
        return None
    ls.insert(i + 1, pre + "status=disabled")
    return "\n".join(ls)


class Reset:
    """egy switchport folyamatban levo PoE vagy link resetje; switchenkent egyszerre egy.
    A link reset lepesei: start -> (letiltva) off -> (eredeti konfig visszaadva) on -> kesz; ha az unifimon kozben
    leallt, akkor resume -> on -> kesz"""
    __slots__ = ("port", "kind", "who", "step", "t", "toff", "busy", "missed")

    def __init__(self, port, kind, who=None, step="start"):
        self.port, self.kind, self.who, self.step = port, kind, who, step
        self.t, self.toff, self.busy, self.missed = time.time(), None, False, False


class Dev:
    __slots__ = ("noop", "due", "ask", "watch", "keys", "last", "step")

    def __init__(self, step):
        self.last, self.step = None, step       # utolso idoszakos inform; az eszkoz tenyleges uteme (regi switch: 30 mp)
        self.noop = None        # a controller utolso idoszakos noop valasza (sablon)
        self.due = 0            # ekkor esedekes a kovetkezo tovabbitas
        self.ask = {}           # a controller altal kert extra adatok, amig at nem adjuk az eszkoznek
        self.watch = None
        self.keys = frozenset()


class Proxy:
    def __init__(self, upstream, interval, keys_of, on_inform, on_unknown=lambda mac: None,
                 on_reset=lambda mac, r, why, end: None):
        """keys_of(mac) -> kulcsok; on_inform(ip, mac, json, varhato intervallum); on_reset(mac, Reset, mi tortent, vege-e)"""
        self.up, self.interval = upstream, interval
        self.keys_of, self.on_inform, self.on_unknown = keys_of, on_inform, on_unknown
        self.on_reset, self.resets = on_reset, {}       # switch MAC -> Reset
        self.devs = collections.defaultdict(lambda: Dev(interval))
        self.stat = collections.Counter()
        self.fields = collections.Counter()     # melyik uj mezo miatt kellett tovabbitani

    async def start(self, host, port):
        return await asyncio.start_server(self.client, host, port, limit=1 << 16)

    # ---------- kapcsolatok ----------
    async def client(self, r, w):
        ip = (w.get_extra_info("peername") or ("?",))[0]
        try:
            while True:
                try:
                    head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 120)
                except asyncio.IncompleteReadError as e:
                    if e.partial:
                        self.stat["truncated"] += 1
                    return
                n = content_length(head)
                if not re.match(rb"POST /inform[ ?]", head) or n is None or n > MAXBODY or b"\r\nexpect:" in head.lower():
                    self.stat["other http"] += 1
                    return await self.splice(r, w, head)
                body = await asyncio.wait_for(r.readexactly(n), 60)
                resp = await self.inform(ip, head, body)
                if resp is None:
                    return      # mintha a controller nem valaszolt volna: az eszkoz ujraprobalja
                w.write(resp)
                await w.drain()
                if re.search(rb"\r\nconnection:\s*close", head, re.I):
                    return
        except IOERR as e:
            self.stat["connection error"] += 1
            log.debug("%s: %r", ip, e)
        finally:
            w.close()

    async def splice(self, r, w, first):
        """nem inform (pl. firmware letoltes): nyers atkotes a controllerhez"""
        ur, uw = await asyncio.wait_for(asyncio.open_connection(*self.up), 10)

        async def pump(a, b):
            try:
                while True:
                    d = await a.read(65536)
                    if not d:
                        break
                    b.write(d)
                    await b.drain()
                if b.can_write_eof():
                    b.write_eof()
            except OSError:
                b.close()
        try:
            uw.write(first)
            await asyncio.gather(pump(r, uw), pump(ur, w))
        finally:
            uw.close()

    async def forward(self, head, body):
        """-> (valasz fejlec, valasz torzs) valtozatlanul a controllertol"""
        r, w = await asyncio.wait_for(asyncio.open_connection(*self.up), 5)
        try:
            w.write(head + body)
            await w.drain()
            h = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 60)
            n = content_length(h)
            if n is not None:
                b = await asyncio.wait_for(r.readexactly(n), 60)
            elif re.match(rb"HTTP/1.[01] (204|304)", h):
                b = b""
            else:               # chunked vagy kapcsolatzarasig tarto valasz: egyszeru Content-Length-re alakitjuk
                b = await asyncio.wait_for(self.read_rest(r, h), 60)
                h = re.sub(rb"(?i)\r\n(transfer-encoding|connection):[^\r]*", b"", h)
                h = h[:-2] + b"Content-Length: %d\r\n\r\n" % len(b)
            return h, b
        finally:
            w.close()

    @staticmethod
    async def read_rest(r, h):
        if not re.search(rb"(?i)\r\ntransfer-encoding:\s*chunked", h):
            return await r.read(MAXBODY)
        out = b""
        while True:
            n = int((await r.readuntil(b"\r\n")).split(b";")[0], 16)
            d = await r.readexactly(n + 2)
            if n == 0:
                return out
            out += d[:-2]

    # ---------- dontes ----------
    def why_forward(self, d, j, watch, key, now):
        """miert kell ezt az informot a controllernek is megkapnia; None: nem kell. watch: watched(j)"""
        if key is None or key == DEFKEY or j.get("default"):
            return "not adopted"
        if j.get("inform_as_notif"):
            return "event"
        if d.noop is None:
            return "no template"
        if now + d.step / 2 >= d.due:
            return "due"
        if watch != d.watch:
            return "state change"
        new = j.keys() - d.keys
        if new:
            self.fields.update(new)
            return "new field"
        return None

    async def inform(self, ip, head, body):
        self.stat["inform"] += 1
        now = time.time()
        try:
            mac = header(body)[0]
            j, key = decode(body, self.keys_of(mac))
            if not isinstance(j, dict):
                raise ValueError("nem objektum")
            watch = watched(j)                  # itt derul ki, ha a tartalma nem olyan szerkezetu, amilyenre a dontes szamit
        except Exception as e:                  # barmi baj: valtozatlanul tovabb
            self.stat["undecodable"] += 1
            if isinstance(e, KeyError):
                self.on_unknown(mac)
            return await self.passthru(head, body)
        d = self.devs[mac]
        notif = bool(j.get("inform_as_notif"))
        if not notif:
            d.step = min(90, max(self.interval, now - d.last)) if d.last else self.interval
            d.last = now
        why, out = self.why_forward(d, j, watch, key, now), None
        if mac in self.resets and why not in ("not adopted", "event"):
            out = await self.work(self.resets[mac], d, mac, j, key, head, body, now)
        if out is not None:
            self.stat["port reset"] += 1
        elif why is None:
            out = self.local(d, key, body)
        else:
            self.stat["forwarded: " + why] += 1
            try:
                h, b = await self.forward(head, body)
            except IOERR + (ValueError,) as e:
                self.stat["controller error"] += 1
                log.warning("the controller does not answer: %r", e)
                if why == "due":           # az allapotkijelzes controller nelkul is eljen; legkozelebb ujra probaljuk
                    out = self.local(d, key, body)
            else:
                out = self.answer(d, j, watch, key, notif, h, b, now)
        try:
            self.on_inform(ip, mac, j, self.interval if d.noop else None)
        except Exception:
            log.exception("state processing: %s", mac)
        return out

    async def passthru(self, head, body):
        try:
            h, b = await self.forward(head, body)
            return h + b
        except IOERR + (ValueError,):
            self.stat["controller error"] += 1
            return None

    def reply(self, d):
        """a sablon a mi intervallumunkkal; ha a kovetkezo inform mar esedekes lesz, a controller kereseivel"""
        ask = d.ask if time.time() + d.step * 1.5 >= d.due else {}
        return {**d.noop, **ask, "interval": self.interval}

    def local(self, d, key, body):
        self.stat["local answer"] += 1
        o = self.reply(d)
        if "server_time_in_utc" in o:
            ms = int(time.time() * 1000)
            o["server_time_in_utc"] = str(ms) if isinstance(o["server_time_in_utc"], str) else ms
        b = encode(o, key, body)
        return LOCAL_HEAD % len(b) + b

    def answer(self, d, j, watch, key, notif, h, b, now):
        """a controller valaszanak feldolgozasa; csak az idoszakos noop interval mezojet irjuk at. watch: watched(j)"""
        raw = h + b
        try:
            o, k = decode(b, [key])
        except Exception:
            o = None
        if not isinstance(o, dict) or o.get("_type") != "noop":
            if o is not None or not notif:
                d.noop = None                   # parancs/konfig/hiba jott: utana megint a controller valaszol
                self.stat["controller: " + str((o or {}).get("_type", "other"))] += 1
            return raw
        iv = o.get("interval")
        if not isinstance(iv, int) or iv < 1:
            return raw                          # az esemenyre adott noop-ban nincs interval
        if notif:                               # a controller megbokte az eszkozt ("stun"), es iv mp mulva teljes informot ker
            d.due = min(d.due, now + iv)
            return raw
        d.keys = d.keys | (frozenset(j) - ONCE)
        d.ask = {f: o[f] for f in ASK if o.get(f)}
        d.noop = {k: [] if k in ASK else v for k, v in o.items()}
        d.due = now + iv
        d.watch = watch
        if iv <= self.interval:
            return raw
        nb = encode(self.reply(d), k, b)
        return resize(h, len(nb)) + nb

    # ---------- PoE es link reset ----------
    async def work(self, r, d, mac, j, key, head, body, now):
        """a reset kovetkezo lepese -> valasz a switchnek; None: nincs teendo, az inform a szokasos uton megy"""
        ports = j.get("port_table")
        p = next((p for p in ports if isinstance(p, dict) and p.get("port_idx") == r.port), None) if isinstance(ports, list) else None
        if p is None or r.busy:
            return None
        if r.step == "start" and p.get("is_uplink"):
            return self.end_reset(mac, "failed: this is the uplink")
        if r.kind == "poe":
            o = dict(_type="cmd", cmd="power-cycle", port=r.port, server_time_in_utc=str(int(now * 1000)))
            self.end_reset(mac, "sent")
            b = encode(o, key, body)
            return LOCAL_HEAD % len(b) + b
        enabled = p.get("enable", p.get("up")) is not False
        if r.step == "off":
            if enabled and now - r.t < RESET_WAIT:
                return None
            r.missed = enabled
        elif r.step == "on":
            if enabled:
                return self.end_reset(mac, "failed: the switch did not turn the port off" if r.missed else
                                      "done, port enabled again" + (" after %d s" % (now - r.toff) if r.toff else ""))
            if now - r.t < RESET_WAIT:
                return None
            log.warning("%s: port %d is still off, sending the configuration again", mac, r.port)
        r.busy = True
        try:
            return await self.config(r, d, mac, j, key, head, body, now)
        except IOERR + (ValueError, KeyError) as e:         # a kovetkezo informnal ujra; az uzenetben nem lehet titok
            log.warning("%s: port reset, no configuration from the controller: %s", mac, type(e).__name__)
            return None
        finally:
            r.busy = False

    async def config(self, r, d, mac, j, key, head, body, now):
        """A controller elkuldi a teljes konfigot, ha az inform szerint mas fut a switchen. A switch ezt kapja meg: elobb a
        letiltott porttal, masodszor valtozatlanul. A konfigban jelszavak is vannak: sem naploba, sem fajlba nem kerulhet."""
        req = encode({**j, "cfgversion": "0" * 16}, key, body)
        h, b = await self.forward(resize(head, len(req)), req)
        o, k = decode(b, [key])
        if not isinstance(o, dict) or o.get("_type") != "setparam" or not isinstance(o.get("system_cfg"), str):
            return self.answer(d, j, watched(j), key, False, h, b, now)     # mas varakozott a sorban: az is menjen at, aztan ujra
        d.noop = None
        if r.step == "start":
            cfg = port_off(o["system_cfg"], r.port)
            if cfg is None:
                self.end_reset(mac, "failed: the configuration has no such port")
                return h + b
            b = encode({**o, "system_cfg": cfg}, k, b)
            h = resize(h, len(b))
            r.step, r.toff = "off", now
            self.on_reset(mac, r, "started, port disabled", False)
        else:
            r.step = "on"
        r.t = now
        return h + b

    def end_reset(self, mac, why):
        self.on_reset(mac, self.resets.pop(mac), why, True)

    def expire_resets(self, now):
        """ami el sem indult (nem jelentkezik a switch, nem valaszol a controller); a mar letiltott portot nem adjuk fel"""
        for mac, r in list(self.resets.items()):
            if r.step == "start" and now - r.t > RESET_START and not r.busy:
                self.end_reset(mac, "failed: no answer for %d s" % RESET_START)
