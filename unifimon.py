#!/usr/bin/env python3
"""unifimon - near real-time UniFi status page with an inform proxy.

The devices report to the real controller on port 8080; redirect.sh diverts this traffic here.
The proxy processes every report for the page, asks for more frequent ones, and passes on to the
controller only what it needs (see proxy.py).

  unifimon.py --proxy 8081 --interval 10 --listen 127.0.0.1:8090
By default the page is reachable locally only; any other address needs --auth-file or --no-auth.
Defaults for the options and your own device names can be given in local.py, see local.example.py.
"""
import argparse, asyncio, base64, functools, hmac, importlib.util, json, logging, os, socket, time

import tornado.web
import tornado.websocket

from evlog import EventLog
from inform import DEFKEY, load_db
from proxy import Proxy, Reset
from state import State

HERE = os.path.dirname(os.path.abspath(__file__))
log = logging.getLogger("unifimon")
POKE = b"\x88\x88" + bytes(18)          # a controller ezzel az UDP csomaggal keri az eszkozt azonnali jelentkezesre
MAXQUEUE = 64 << 20                     # ennyi meg el nem kuldott adatnal (tomorites elott) tul lassu a bongeszo


def load_local(path=os.path.join(HERE, "local.py")):
    """a local.py modul, vagy None, ha nincs ilyen fajl"""
    if not os.path.exists(path):
        return None
    spec = importlib.util.spec_from_file_location("local", path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def local_defaults(p, m):
    """a local.py nagybetus valtozoi a kapcsolok alapertekei; ami nem kapcsolo (pl. sajat tabla), az nem szamit"""
    dest = {x.dest for x in p._actions}
    p.set_defaults(**{k.lower(): v for k, v in vars(m).items() if k.isupper() and k.lower() in dest})


class Monitor:
    def __init__(self, a, local=None):
        self.a, self.state = a, State(a.voice_vlan, getattr(local, "ip_to_name", None), getattr(local, "is_phone", None))
        self.state.oui.path = a.oui
        self.evlog = EventLog(a.event_log, a.tz) if a.event_log else None
        host, port = a.upstream.rsplit(":", 1)
        self.proxy = Proxy((host, int(port)), a.interval, self.keys, self.state.on_inform, self.want_reload, self.on_reset)
        self.state.resets = self.proxy.resets
        self.pending = os.path.join(os.path.dirname(a.event_log), "port-reset.json") if a.event_log else None
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.setblocking(False)
        self.sockets, self.tload, self.loading, self.start = set(), 0, None, time.time()

    # ---------- adatbazis ----------
    async def reload(self):
        self.tload = time.time()
        try:
            await asyncio.to_thread(self.state.oui.load)
        except OSError as e:
            log.warning("vendor list: %s", e)
        self.state.set_db(*await asyncio.to_thread(load_db, self.a.mongo_port, self.a.lxc))

    def want_reload(self, mac=None):
        """ismeretlen eszkoz vagy rossz kulcs: ujraolvasas, legfeljebb percenkent"""
        if time.time() - self.tload > 60 and (self.loading is None or self.loading.done()):
            self.tload = time.time()
            self.loading = asyncio.ensure_future(self.try_reload())

    async def try_reload(self):
        try:
            await self.reload()
        except Exception as e:
            log.warning("reloading the database: %s", e)

    def keys(self, mac):
        k = (self.state.db.get(mac) or {}).get("key")
        return [k, DEFKEY] if k else [DEFKEY]

    # ---------- PoE es link reset ----------
    def save_resets(self):
        """a link resetek kozben letiltott portok fajlban is: ha az unifimon leall, indulaskor visszakapcsolja oket"""
        if not self.pending:
            return
        o = {mac: r.port for mac, r in self.proxy.resets.items() if r.kind == "link"}
        if o:
            with open(self.pending + ".tmp", "w") as f:
                json.dump(o, f)
            os.replace(self.pending + ".tmp", self.pending)
        elif os.path.exists(self.pending):
            os.remove(self.pending)

    def resume_resets(self):
        try:
            with open(self.pending) as f:
                o = {str(mac): int(port) for mac, port in json.load(f).items()}
        except FileNotFoundError:
            return
        except (OSError, ValueError, TypeError, AttributeError) as e:
            return log.error("%s: %s", self.pending, e)
        for mac, port in o.items():
            log.warning("port reset interrupted, turning it on again: %s/%d", self.state.name(mac), port)
            self.proxy.resets[mac] = Reset(port, "link", step="resume")

    def reset(self, mac, port, kind, who):
        """-> hibauzenet, vagy None, ha elindult; a switch a kovetkezo jelentkezesekor kapja meg (Proxy.work)"""
        d = self.state.devs.get(mac) or {}
        p = next((p for p in d.get("ports") or [] if p["i"] == port), None)
        if not p or kind not in self.state.can_reset(p):
            return "This port cannot be reset now."
        if mac in self.proxy.resets:
            return "Another reset is still running on this switch."
        self.proxy.resets[mac] = Reset(p["i"], kind, who)
        try:
            self.save_resets()
        except OSError as e:
            del self.proxy.resets[mac]
            log.error("%s: %s", self.pending, e)
            return "The server cannot write its state file."
        log.info("%s reset: %s/%d, requested from %s", kind, d["name"], p["i"], who)
        self.state.dirty.add(mac)
        return None

    def on_reset(self, mac, r, why, end):
        if r.who and why.startswith(("sent", "started")):
            why += ", requested from " + r.who
        self.state.reset_event(mac, r.port, "PoE" if r.kind == "poe" else r.kind, why)
        if end:
            try:
                self.save_resets()
            except OSError as e:
                log.error("%s: %s", self.pending, e)

    # ---------- bongeszok ----------
    def status(self):
        return dict(now=time.time(), start=self.start, proxy=dict(self.proxy.stat, interval=self.a.interval),
                    eap=[n for n, sec in self.state.wlans.items() if sec == "wpaeap"],
                    new_fields=dict(self.proxy.fields.most_common(20)))

    def poke(self):
        """azonnali jelentkezes kerese a switchektol (State.to_poke); -> van-e a bongeszoben nyitott switch"""
        watched = {s.watch for s in self.sockets if s.watch} | set(self.proxy.resets)
        for mac, age in self.state.to_poke(time.time(), watched):
            if age is not None:
                log.info("poke before it gets late: %s, last report %d s ago", self.state.name(mac), age)
            try:
                self.udp.sendto(POKE, self.state.cr[mac])
            except OSError as e:
                log.debug("poke %s: %r", mac, e)
        return bool(watched)

    async def pusher(self):
        n = 0
        while True:
            await asyncio.sleep(0.5)
            if not self.poke():
                await asyncio.sleep(0.5)
            notify("WATCHDOG=1")
            self.proxy.expire_resets(time.time())
            self.state.expire(time.time())
            if time.time() - self.tload > 900:      # atnevezes, uj SSID, portnev a controllerben
                self.want_reload()
            n += 1
            d = self.state.delta()
            if d and d["events"] and self.evlog:
                self.evlog.write(d["events"])
            if n % 5 == 0:              # legalabb 5 mp-enkent, nyitott switchnel 2,5
                d = dict(d or {}, status=self.status())
            if d and self.sockets:
                msg = json.dumps(dict(d, now=time.time()), ensure_ascii=False, separators=(",", ":"))
                for s in list(self.sockets):
                    s.push(msg)


def notify(msg):
    """systemd sd_notify; systemd nelkul nem csinal semmit"""
    addr = os.environ.get("NOTIFY_SOCKET")
    if addr:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.connect("\0" + addr[1:] if addr[0] == "@" else addr)
            s.send(msg.encode())


# ---------- web ----------
class Auth:
    """HTTP Basic, ha van --auth-file"""

    def initialize(self, mon, auth):
        self.mon, self.auth = mon, auth

    def prepare(self):
        if not self.auth:
            return
        h = self.request.headers.get("Authorization", "")
        try:
            got = base64.b64decode(h[6:]) if h[:6].lower() == "basic " else b""
        except ValueError:
            got = b""
        if not hmac.compare_digest(got, self.auth):
            self.set_status(401)
            self.set_header("WWW-Authenticate", 'Basic realm="unifimon"')
            self.finish()

    def set_default_headers(self):
        self.set_header("Content-Security-Policy", "default-src 'self'; img-src data:; connect-src 'self' ws: wss:; frame-ancestors 'none'")
        self.set_header("X-Content-Type-Options", "nosniff")
        self.set_header("Cache-Control", "no-cache")


class Page(Auth, tornado.web.RequestHandler):
    FILES = {"": ("index.html", "text/html"), "app.js": ("app.js", "text/javascript"), "style.css": ("style.css", "text/css")}

    def get(self, name):
        f, typ = self.FILES[name]
        self.set_header("Content-Type", typ + "; charset=utf-8")
        with open(os.path.join(HERE, "static", f), "rb") as fh:
            self.write(fh.read())


class Api(Auth, tornado.web.RequestHandler):
    def get(self, what):
        self.write(self.mon.status() if what == "status" else dict(self.mon.state.full(), now=time.time()))


class Socket(Auth, tornado.websocket.WebSocketHandler):
    def get_compression_options(self):
        return {}

    def open(self):
        self.queued, self.finding, self.watch = 0, False, None
        self.push(json.dumps(dict(self.mon.state.full(), full=1, status=self.mon.status(), now=time.time()),
                             ensure_ascii=False, separators=(",", ":")))
        self.mon.sockets.add(self)

    def push(self, msg):
        if self.queued > MAXQUEUE:
            return self.close()             # tul lassu bongeszo: ujracsatlakozik, es friss teljes allapotot kap
        try:
            f = asyncio.ensure_future(self.write_message(msg))
        except tornado.websocket.WebSocketClosedError:
            return self.on_close()
        self.queued += len(msg)
        f.add_done_callback(functools.partial(self.sent, len(msg)))

    def sent(self, n, f):
        """kiment (vagy a kapcsolattal egyutt elveszett) n karakter"""
        self.queued -= n
        if not f.cancelled():
            f.exception()

    async def on_message(self, m):
        """{"watch": switch MAC vagy null}: nyitott panel; {"reset": [switch MAC, port, "link" vagy "poe"]};
        {"find": szoveg, "days": napok}: kereses a naploban, egyszerre egy"""
        try:
            o = json.loads(m)
            if "watch" in o:
                self.watch = o["watch"] if o["watch"] in self.mon.state.devs else None
                return
            if "reset" in o:
                mac, port, kind = o["reset"]
                err = self.mon.reset(mac, port, kind, self.request.remote_ip)
                return self.push(json.dumps(dict(note=err, now=time.time()))) if err else None
            q, days = str(o["find"])[:200], min(31, max(1, int(o.get("days", 1))))
        except (ValueError, KeyError, TypeError):
            return
        if not self.mon.evlog or self.finding:
            return
        self.finding = True
        try:
            rows, more = await asyncio.wait_for(self.mon.evlog.search(q, days), 60)
            out = dict(found=rows, more=more)
        except asyncio.TimeoutError:
            out = dict(found=[], error="the search did not finish in 60 s, try fewer days")
        except (OSError, ValueError) as e:
            log.warning("search: %r", e)
            out = dict(found=[], error="the search failed")
        finally:
            self.finding = False
        self.push(json.dumps(dict(out, q=q, days=days, now=time.time()), ensure_ascii=False))

    def on_close(self):
        self.mon.sockets.discard(self)


async def main(a, local=None):
    host, port = a.listen.rsplit(":", 1)
    auth = None
    if a.auth_file:
        with open(a.auth_file, "rb") as f:
            auth = f.read().strip()
        if b":" not in auth:
            raise SystemExit("--auth-file must contain one line: user:password")
    elif host not in ("127.0.0.1", "localhost", "::1") and not a.no_auth:
        raise SystemExit("the page shows personal data: a non-local address needs --auth-file or --no-auth")
    mon = Monitor(a, local)
    try:
        await mon.reload()
    except RuntimeError as e:           # kulcsok nelkul mindent valtozatlanul tovabbit, es kesobb ujra probalja
        log.error("%s", e)
    if mon.evlog:                       # az elmult 24 ora ujraindulasai a sajat naplobol
        try:
            for t, mac in await asyncio.to_thread(mon.evlog.restarts, time.time() - 86400):
                mon.state.restarts[mac].append(t)
        except OSError as e:
            log.warning("reading the event log: %s", e)
        mon.resume_resets()
    arg = dict(mon=mon, auth=auth)
    app = tornado.web.Application([(r"/(app\.js|style\.css|)", Page, arg), (r"/api/(state|status)", Api, arg), (r"/ws", Socket, arg)],
                                  compress_response=True, websocket_ping_interval=30)
    app.listen(int(port), host)
    log.info("web page: http://%s:%s/  devices in the database: %d", host, port, len(mon.state.db))
    srv = await mon.proxy.start(a.proxy_bind, a.proxy)
    log.info("inform proxy: %s:%d -> %s, interval %d s", a.proxy_bind, a.proxy, a.upstream, a.interval)
    notify("READY=1")
    await asyncio.gather(mon.pusher(), srv.serve_forever())


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--lxc", help="name of the LXC container the controller's database runs in, if any")
    p.add_argument("--mongo-port", type=int, default=27117)
    p.add_argument("--proxy", type=int, metavar="PORT", default=8081, help="port of the inform proxy (8081)")
    p.add_argument("--proxy-bind", default="0.0.0.0")
    p.add_argument("--upstream", default="127.0.0.1:8080", help="inform address of the real controller")
    p.add_argument("--interval", type=int, default=10, help="devices should report every this many seconds (10)")
    p.add_argument("--listen", default="127.0.0.1:8090", help="address of the web page")
    p.add_argument("--auth-file", help="one line: user:password")
    p.add_argument("--no-auth", action="store_true", help="no password on a non-local address: only on a closed management network")
    p.add_argument("--voice-vlan", type=int, metavar="ID", help="VLAN of the IP phones")
    oui = os.path.join(HERE, "macvendor.txt")
    p.add_argument("--oui", metavar="FILE", default=oui if os.path.exists(oui) else None,
                   help="MAC vendor list (macvendor.txt); changes are picked up within 15 minutes")
    p.add_argument("--event-log", metavar="FILE", help="event log, tab-separated; for rotation see unifimon.logrotate. The state of a port reset is kept next to it")
    p.add_argument("--tz", default="Europe/Budapest", help="time zone of the event log (Europe/Budapest)")
    p.add_argument("-v", "--verbose", action="store_true")
    local = load_local()
    if local:
        local_defaults(p, local)
    a = p.parse_args()
    if a.interval < 5:
        p.error("reports more often than every 5 s are needless load for the devices")
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    logging.getLogger("tornado.access").setLevel(logging.WARNING)
    try:
        asyncio.run(main(a, local))
    except KeyboardInterrupt:
        pass
