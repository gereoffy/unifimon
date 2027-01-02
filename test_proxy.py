#!/usr/bin/env python3
"""A proxy es az allapotkezeles tesztje al-controllerrel es al-AP-val, halozat nelkul (localhost).
Futtatas: python3 -m unittest -v test_proxy"""
import argparse, asyncio, gzip, importlib.util, json, os, struct, tempfile, time, unittest
from unittest import mock

import tornado.httpserver, tornado.testing, tornado.web, tornado.websocket

from evlog import COLS, EventLog, norm
from inform import DEFKEY, content_length, decode, encode, unsnappy
from oui import Oui
from proxy import RESET_START, RESET_WAIT, Proxy, Reset, port_off
from state import State
from unifimon import Monitor, Socket

_spec = importlib.util.spec_from_file_location("local_example", os.path.join(os.path.dirname(os.path.abspath(__file__)), "local.example.py"))
EXAMPLE = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(EXAMPLE)
KEY, MAC, AP2 = bytes(range(16)), "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"
NOOP = dict(_type="noop", interval=70, server_time_in_utc="1000", include_blocks=[], fingerprint=[], live_update=False)


def like(flags=9, mac=MAC):
    return b"TNBU" + bytes(4) + bytes.fromhex(mac.replace(":", "")) + struct.pack(">H", flags) + bytes(16) + b"\0\0\0\1" + bytes(4)


def inform(key=KEY, flags=9, **kw):
    return encode(dict(dict(mac=MAC, cfgversion="c1", version="6.0", ip="10.0.0.1", vap_table=[]), **kw), key, like(flags))


class Controller:
    """al-controller: amit a self.reply mond, azt valaszolja; a kapott torzseket gyujti"""

    def __init__(self):
        self.got, self.reply = [], lambda j, body: (200, encode(NOOP, KEY, body))

    async def start(self):
        self.srv = await asyncio.start_server(self.client, "127.0.0.1", 0)
        return self.srv.sockets[0].getsockname()

    async def client(self, r, w):
        head = await r.readuntil(b"\r\n\r\n")
        if head.startswith(b"GET /dl/"):
            w.write(b"HTTP/1.1 200 \r\nContent-Length: 300000\r\n\r\n" + b"F" * 300000)
        else:
            body = await r.readexactly(content_length(head))
            self.got.append((head, body))
            try:
                j = decode(body, [KEY, DEFKEY])[0]
            except (KeyError, ValueError):
                j = None
            code, b = self.reply(j, body)
            w.write(b"HTTP/1.1 %d \r\nContent-Type: application/x-binary\r\nContent-Length: %d\r\nDate: x\r\n\r\n" % (code, len(b)) + b)
        await w.drain()
        w.close()


class ProxyBase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.c, self.seen, self.unknown = Controller(), [], []
        up = await self.c.start()
        self.p = Proxy(up, 10, lambda mac: [KEY, DEFKEY], lambda *a: self.seen.append(a), self.unknown.append)
        self.srv = await self.p.start("127.0.0.1", 0)
        self.addr = self.srv.sockets[0].getsockname()

    async def asyncTearDown(self):
        self.srv.close()
        self.c.srv.close()

    async def raw(self, data):
        r, w = await asyncio.open_connection(*self.addr)
        w.write(data)
        out = await asyncio.wait_for(self.answer(r), 5)
        w.close()
        return out

    @staticmethod
    async def answer(r):
        try:
            h = await r.readuntil(b"\r\n\r\n")
        except asyncio.IncompleteReadError:
            return None, b""
        return h, await r.readexactly(content_length(h))

    async def post(self, body):
        return await self.raw(b"POST /inform HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n" % len(body) + body)


class ProxyTest(ProxyBase):
    async def test_interval_atiras_es_helyi_valasz(self):
        req = inform()
        h, b = await self.post(req)
        self.assertEqual(self.c.got[0][1], req)                                 # a controller az eredeti bajtokat kapja
        self.assertEqual(decode(b, [KEY])[0], dict(NOOP, interval=10))          # csak az interval valtozott
        self.assertIn(b"Date: x", h)
        h, b = await self.post(inform())
        o = decode(b, [KEY])[0]
        self.assertEqual(len(self.c.got), 1)                                    # a masodikat a proxy valaszolta meg
        self.assertEqual(o["interval"], 10)
        self.assertLess(abs(int(o["server_time_in_utc"]) / 1000 - time.time()), 5)
        self.assertEqual(len(self.seen), 2)                                     # de az allapotba mindketto bekerult

    async def test_esedekeskor_tovabbmegy(self):
        await self.post(inform())
        self.p.devs[MAC].due = time.time() + 4
        await self.post(inform())
        self.assertEqual(len(self.c.got), 2)

    async def test_ami_mindig_tovabbmegy(self):
        await self.post(inform())
        n = 1
        for kw in (dict(inform_as_notif=True, notif_reason="event"), dict(cfgversion="c2"),
                   dict(vap_table=[dict(radio_name="ra0", channel=13)]), dict(pathmon=[1]), dict(default=True)):
            await self.post(inform(**kw))
            n += 1
            self.assertEqual(len(self.c.got), n, kw)
            await self.post(inform())           # allapotvaltozas utan az eredetire visszaallas is valtozas lehet
            n = len(self.c.got)

    async def test_kert_adat(self):
        fp = [{"mac": "x"}]
        self.c.reply = lambda j, b: (200, encode(dict(NOOP, include_blocks=["pathmon"], fingerprint=fp), KEY, b))
        for _ in range(3):                                                      # minden valaszban ker: ettol meg nem megy tobb tovabb
            _, b = await self.post(inform())
            o = decode(b, [KEY])[0]
            self.assertEqual((o["include_blocks"], o["fingerprint"], len(self.c.got)), ([], [], 1))
        self.p.devs[MAC].due = time.time() + 12                                 # a kovetkezo inform mar esedekes lesz
        _, b = await self.post(inform())
        o = decode(b, [KEY])[0]
        self.assertEqual((o["include_blocks"], o["fingerprint"], o["interval"], len(self.c.got)), (["pathmon"], fp, 10, 1))
        self.p.devs[MAC].due = time.time() + 2
        await self.post(inform(pathmon=[1], fingerprint=fp))
        self.assertEqual(len(self.c.got), 2)                                    # a kert adat ebben er a controllerhez
        self.assertIn("pathmon", decode(self.c.got[1][1], [KEY])[0])
        self.p.devs[MAC].due = time.time() + 60
        for n, kw in ((2, {}), (2, dict(fingerprint=fp)), (3, dict(pathmon=[1])), (4, dict(pathmon=[1])), (4, {})):
            await self.post(inform(**kw))                                       # kesobb is feltunik, ha soron kivul jon
            self.assertEqual(len(self.c.got), n, kw)

    async def test_lassu_utemu_switch(self):
        await self.post(inform())
        d = self.p.devs[MAC]
        d.ask, d.last, d.due = {"include_blocks": ["pathmon"]}, d.last - 30, time.time() + 40
        _, b = await self.post(inform())                                        # 30 mp mulva jon legkozelebb, akkor mar esedekes
        self.assertEqual((decode(b, [KEY])[0]["include_blocks"], len(self.c.got)), (["pathmon"], 1))
        d.last, d.due = d.last - 30, time.time() + 10
        await self.post(inform())
        self.assertEqual(len(self.c.got), 2)

    async def test_rovid_controller_intervallum(self):
        self.c.reply = lambda j, b: (200, encode(dict(NOOP, interval=12, include_blocks=["pathmon"]), KEY, b))
        _, b = await self.post(inform())                                        # a kovetkezo mar esedekes: a keres azonnal megy
        self.assertEqual(decode(b, [KEY])[0]["include_blocks"], ["pathmon"])

    async def test_parancs_bajtra_azonos(self):
        await self.post(inform())
        sent = []
        self.c.reply = lambda j, b: (200, sent.append(encode(dict(_type="setparam", mgmt_cfg="x"), KEY, b)) or sent[-1])
        _, b = await self.post(inform(cfgversion="c0"))
        self.assertEqual(b, sent[0])
        await self.post(inform(cfgversion="c0"))                                # parancs utan ujra a controller valaszol
        self.assertEqual(len(self.c.got), 3)

    async def test_esemeny_noop_nem_sablon(self):
        self.c.reply = lambda j, b: (200, encode(dict(_type="noop", server_time_in_utc="1"), KEY, b))
        await self.post(inform(inform_as_notif=True))
        self.assertIsNone(self.p.devs[MAC].noop)

    async def test_controller_bokese(self):
        """a megbokott eszkoz elobb egy "stun" jelzest kuld, ra a controller azonnali teljes informot ker: azt meg is kell kapnia"""
        await self.post(inform())
        old, self.c.reply = self.c.reply, lambda j, b: (200, encode(dict(NOOP, interval=1), KEY, b))
        _, b = await self.post(inform(inform_as_notif=True, notif_reason="stun"))
        self.assertEqual((decode(b, [KEY])[0]["interval"], len(self.c.got)), (1, 2))
        self.c.reply = old
        await self.post(inform())
        self.assertEqual(len(self.c.got), 3)
        await self.post(inform())
        self.assertEqual(len(self.c.got), 3)                                    # utana minden a regi: helyi valasz

    async def test_debug_ablak(self):
        offer = dict(ssh_sdp_offer_id="u1", ssh_sdp_offer="x")
        for n, kw in ((1, {}), (2, offer), (2, offer), (3, {}), (3, {}), (4, dict(offer, ssh_sdp_offer_id="u2")), (4, dict(offer, ssh_sdp_offer_id="u2"))):
            await self.post(inform(**kw))                                       # a masodik terminal ajanlata se varjon
            self.assertEqual(len(self.c.got), n, kw)

    async def test_ismeretlen_kulcs_es_404(self):
        self.c.reply = lambda j, b: (404, b"")
        req = inform(key=b"x" * 16)
        h, b = await self.post(req)
        self.assertTrue(h.startswith(b"HTTP/1.1 404"))
        self.assertEqual(self.c.got[0][1], req)
        self.assertEqual(self.unknown, [MAC])
        h, _ = await self.post(b"szemet")
        self.assertTrue(h.startswith(b"HTTP/1.1 404"))

    async def test_varatlan_szerkezet(self):
        """ami dekodolhato, de nem olyan, amilyenre a dontes szamit, az is valtozatlanul megy tovabb, es a valasz is"""
        await self.post(inform())
        for kw in (dict(vap_table=["x"]), dict(vap_table=7)):
            req = inform(**kw)
            _, b = await self.post(req)
            self.assertEqual((self.c.got[-1][1], decode(b, [KEY])[0]), (req, NOOP), kw)
        self.assertEqual((len(self.c.got), len(self.seen)), (3, 1))

    async def test_adoptalatlan_eszkoz(self):
        self.c.reply = lambda j, b: (200, encode(NOOP, DEFKEY, b))
        for _ in range(2):
            await self.post(inform(key=DEFKEY, flags=1))                        # CBC, kozos kulcs
        self.assertEqual(len(self.c.got), 2)

    async def test_controller_leall(self):
        await self.post(inform())
        self.c.srv.close()
        await self.c.srv.wait_closed()
        self.p.devs[MAC].due = 0
        _, b = await self.post(inform())
        self.assertEqual(decode(b, [KEY])[0]["interval"], 10)                   # az idoszakos inform kap valaszt
        h, _ = await self.post(inform(inform_as_notif=True))
        self.assertIsNone(h)                                                    # az esemeny nem vesz el csendben
        self.assertEqual(len(self.seen), 3)

    async def test_firmware_letoltes_atmegy(self):
        h, b = await self.raw(b"GET /dl/firmware/x HTTP/1.1\r\nHost: x\r\n\r\n")
        self.assertEqual(b, b"F" * 300000)

    async def test_keepalive(self):
        r, w = await asyncio.open_connection(*self.addr)
        for _ in range(3):
            b = inform()
            w.write(b"POST /inform HTTP/1.1\r\nContent-Length: %d\r\n\r\n" % len(b) + b)
            self.assertIsNotNone((await self.answer(r))[0])
        w.close()


CFG = "\n".join(["unifi.key=titok", *("switch.port.%d.%s" % (n, x) for n in (1, 7, 17) for x in ("name=P%d" % n, "pvid=5")), "vege=á", ""])
OFF = CFG.replace("switch.port.7.name=P7\n", "switch.port.7.name=P7\nswitch.port.7.status=disabled\n")


class ResetTest(ProxyBase):
    """PoE es link reset: a switch a proxytol kapja, a controller csak annyit lat, hogy egyszer mas konfigverziot jelentett"""
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.ev = []
        self.p.on_reset = lambda mac, r, why, end: self.ev.append((mac, r.port, r.kind, why, end))
        self.c.reply = lambda j, b: (200, encode(NOOP if j["cfgversion"] == "c1" else dict(_type="setparam", cfgversion="c1", system_cfg=CFG), KEY, b))

    async def sw(self, port=7, **kw):
        """a switch jelentkezik -> mit kapott valaszul"""
        h, b = await self.post(inform(port_table=[dict(dict(port_idx=port, enable=True, up=True), **kw)]))
        return decode(b, [KEY])[0] if h else None

    def start(self, kind, **kw):
        self.p.resets[MAC] = Reset(7, kind, "x", **kw)

    def sent(self):
        return [decode(b, [KEY])[0]["cfgversion"] for _, b in self.c.got]

    async def test_link_reset(self):
        await self.sw()
        self.start("link")
        o = await self.sw()
        self.assertEqual((o["_type"], o["cfgversion"], o["system_cfg"]), ("setparam", "c1", OFF))
        self.assertEqual((await self.sw())["_type"], "noop")                    # meg nem hajtotta vegre: varunk
        self.assertEqual((await self.sw(enable=False, up=False))["system_cfg"], CFG)
        self.assertEqual((await self.sw(enable=False, up=False))["_type"], "noop")
        self.assertIn(MAC, self.p.resets)
        self.assertEqual((await self.sw(up=False))["_type"], "noop")            # engedelyezve van, a linkre nem varunk
        self.assertEqual(self.p.resets, {})
        self.assertEqual(self.ev, [(MAC, 7, "link", "started, port disabled", False), (MAC, 7, "link", "done, port enabled again after 0 s", True)])
        self.assertEqual(self.sent(), ["c1", "0" * 16, "c1", "0" * 16, "c1"])   # a kertek, es utanuk egy-egy rendes inform
        self.assertEqual(self.seen[-1][2]["cfgversion"], "c1")

    async def test_poe_reset(self):
        await self.sw()
        self.start("poe")
        await self.post(inform(inform_as_notif=True))                           # esemenyre nem ezt valaszoljuk
        self.assertIn(MAC, self.p.resets)
        o = await self.sw()
        self.assertEqual((o["_type"], o["cmd"], o["port"]), ("cmd", "power-cycle", 7))
        self.assertEqual((self.ev, self.p.resets, (await self.sw())["_type"]), ([(MAC, 7, "poe", "sent", True)], {}, "noop"))

    async def test_nem_kapcsol_le(self):
        self.start("link")
        await self.sw()
        self.p.resets[MAC].t -= RESET_WAIT
        self.assertEqual((await self.sw())["system_cfg"], CFG)                  # akkor is visszaadjuk az eredetit
        await self.sw()
        self.assertEqual((self.ev[-1][3:], self.p.resets), (("failed: the switch did not turn the port off", True), {}))

    async def test_visszakapcsolas_amig_nem_sikerul(self):
        self.start("link", step="resume")                                       # ujrainditas utan: egybol az eredeti konfig
        self.c.srv.close()
        await self.c.srv.wait_closed()
        with self.assertLogs("proxy", "WARNING"):
            self.assertIsNone(await self.sw(enable=False, up=False))            # a controller epp nem megy
        self.c.srv = await asyncio.start_server(self.c.client, *self.p.up)
        self.assertEqual((await self.sw(enable=False, up=False))["system_cfg"], CFG)
        self.p.resets[MAC].t -= RESET_WAIT
        with self.assertLogs("proxy", "WARNING"):
            self.assertEqual((await self.sw(enable=False, up=False))["system_cfg"], CFG)
        self.p.expire_resets(time.time() + 9999)                                # letiltott portot nem adunk fel
        self.assertIn(MAC, self.p.resets)
        await self.sw()
        self.assertEqual(self.ev, [(MAC, 7, "link", "done, port enabled again", True)])

    async def test_mas_parancs_varakozik(self):
        cmd = dict(_type="cmd", cmd="locate")
        q = [cmd]
        old, self.c.reply = self.c.reply, lambda j, b: (200, encode(q.pop(), KEY, b)) if q else old(j, b)
        self.start("link")
        self.assertEqual(await self.sw(), cmd)                                  # a controller parancsa nem veszhet el
        self.assertEqual((await self.sw())["system_cfg"], OFF)

    async def test_nem_indul(self):
        self.start("link")
        self.assertEqual((await self.sw(is_uplink=True))["_type"], "noop")
        self.start("link")
        self.p.resets[MAC].port = 9
        self.assertEqual((await self.sw(port=9))["system_cfg"], CFG)            # nincs ilyen a konfigban
        self.start("poe")
        self.p.expire_resets(time.time() + RESET_START - 5)
        self.assertEqual(len(self.ev), 2)
        self.p.expire_resets(time.time() + RESET_START + 5)
        self.assertEqual([e[3] for e in self.ev], ["failed: this is the uplink", "failed: the configuration has no such port", "failed: no answer for 90 s"])

    async def test_varatlan_port_table(self):
        await self.sw()
        self.start("poe")
        for ports in (["x"], 7):                                                # a reset var, az inform a szokasos uton megy
            _, b = await self.post(inform(port_table=ports))
            self.assertEqual((decode(b, [KEY])[0]["_type"], list(self.p.resets)), ("noop", [MAC]), ports)

    def test_port_off(self):
        self.assertEqual(port_off(OFF.replace("disabled", "enabled"), 7), OFF)
        self.assertIsNone(port_off(CFG, 2))


class CodecTest(unittest.TestCase):
    def test_oda_vissza(self):
        for flags in (0, 1, 9):
            for n in range(0, 40):
                o = dict(a="á" * n)
                self.assertEqual(decode(encode(o, KEY, like(flags)), [os.urandom(16), KEY])[0], o)

    def test_snappy(self):
        self.assertEqual(unsnappy(b"\x0a\x04ab\x1e\x02\x00"), b"ab" * 5)


class StateTest(unittest.TestCase):
    def setUp(self):
        self.s = State()
        dev = lambda n, t: dict(name=n, type=t, site="S", model="M", ip="", ports={}, key=KEY)
        self.s.set_db({"eduroam": "wpaeap"}, {MAC: dev("AP1", "uap"), AP2: dev("AP2", "uap"), "sw": dev("SW", "usw")})

    def ap(self, mac, *stas):
        self.s.on_inform("1.1.1.1", mac, dict(radio_table=[dict(name="ra0", radio="na", athstats=dict(cu_total=40))], vap_table=[
            dict(essid="eduroam", usage="user", radio="na", radio_name="ra0", channel=36, bw=80, sta_table=list(stas)),
            dict(essid="vwire-1", usage="downlink", radio="na", sta_table=[dict(mac="m:e:s:h")])]))

    def test_roaming(self):
        self.ap(MAC, dict(mac="C1", uptime=500))
        self.ap(AP2, dict(mac="C1", uptime=5))
        self.ap(MAC, dict(mac="C1", uptime=510))                # a regi AP-n beragadt bejegyzes nem viszi vissza
        self.assertEqual(self.s.clients["c1"]["ap"], AP2)
        self.assertEqual([self.s.device(m)["d"]["n"] for m in (MAC, AP2)], [0, 1])
        self.assertEqual([(d["ssid"], d["radios"][0]["n"]) for d in (self.s.device(m)["d"] for m in (MAC, AP2))],
                         [({"eduroam": 0}, 0), ({"eduroam": 1}, 1)])
        self.assertEqual(len(self.s.clients), 1)
        json.dumps(self.s.full())

    def test_eltunt_kliens_es_leave(self):
        self.ap(MAC, dict(mac="c1", uptime=1), dict(mac="c2", uptime=1))
        self.ap(MAC, dict(mac="c2", uptime=9))
        self.assertEqual(set(self.s.clients), {"c2"})
        self.s.on_inform("", MAC, dict(inform_as_notif=True, notif_reason="event", notif_payload=json.dumps(dict(event_type="sta_leave", mac="c2"))))
        self.assertEqual(self.s.clients, {})
        self.assertEqual(self.s.events[-1]["type"], "sta_leave")
        self.assertEqual(self.s.devs[MAC]["radios"][0]["cu"], 40)       # az esemeny nem torli a radio adatokat

    def test_kiesett_eszkoz_kliensei(self):
        """ha egy eszkoz elhallgat, a kliensei addig maradnak, amig a feluleten "offline" nem lesz (itt 3 * 90 + 10 mp)"""
        with mock.patch("state.time.time") as t:
            t.return_value = 1798644000
            self.ap(MAC, dict(mac="c1", uptime=5))
            self.ap(AP2, dict(mac="c2", uptime=5))
            self.s.on_inform("", "sw", dict(port_table=[dict(port_idx=1, up=True, mac_table=[dict(mac="w1", vlan=1)])]))
            t.return_value += 270
            self.ap(AP2, dict(mac="c2", uptime=275))
            self.s.delta()
            self.s.expire(t.return_value + 9)
            self.assertEqual((set(self.s.clients), self.s.delta()), ({"c1", "c2", "w1"}, None))
            self.s.expire(t.return_value + 10)
            self.assertEqual(set(self.s.clients), {"c2"})                       # aki jelentkezik, annak a kliensei maradnak
            self.assertEqual({(x["d"]["mac"], x["d"]["n"], len(x["c"])) for x in self.s.delta()["devs"]}, {(MAC, 0, 0), ("sw", 0, 0)})

    def test_vezetekes(self):
        port = lambda i, *m, **k: dict(k, port_idx=i, up=True, speed=1000, mac_table=[dict(mac=x, vlan=1) for x in m])
        self.ap(MAC, dict(mac="c1", uptime=1))
        self.s.on_inform("", "sw", dict(port_table=[port(1, "w1"), port(2, MAC, "c1", "c9"), port(3, "x1", is_uplink=True)]))
        self.assertEqual({k for k, c in self.s.clients.items() if c["w"]}, {"w1"})
        self.assertEqual(self.s.devs["sw"]["ports"][1]["nb"], "AP1")

    def test_esemeny_nevvel_lecsatlakozas_utan_is(self):
        self.s.on_inform("", MAC, dict(vap_table=[dict(name="ra1", essid="eduroam", usage="user", radio="na", sta_table=[
            dict(mac="c1", uptime=1, hostname="Galaxy", ip="10.0.0.5", **{"1x_identity": "x@example.org"})])]))
        ev = lambda t: self.s.on_inform("", MAC, dict(inform_as_notif=True, notif_payload=json.dumps(dict(event_type=t, mac="C1", vap="ra1"))))
        ev("sta_leave")
        ev("failure")
        for e in self.s.events:
            self.assertEqual([e[k] for k in ("m", "hn", "id", "ip", "s", "b", "apn")], ["c1", "Galaxy", "x@example.org", "10.0.0.5", "eduroam", "5", "AP1"])

    def test_ip_lldp_bol(self):
        l = lambda i, c, p, *m: dict(local_port_idx=i, chassis_id=c, port_id=p, mgmt_ips=list(m))
        self.s.on_inform("", "sw", dict(lldp_table=[l(1, "10.0.0.7", "C0:74:AD:00:00:01"), l(2, "d0:00:00:00:00:02", "eth0", "10.0.0.8"), l(3, "0.0.0.0", "c0:74:ad:00:00:03")],
            port_table=[dict(port_idx=i, up=True, mac_table=[dict(mac=m, vlan=1)]) for i, m in ((1, "c0:74:ad:00:00:01"), (2, "d0:00:00:00:00:02"), (3, "c0:74:ad:00:00:03"))]))
        self.assertEqual([c["ip"] for c in sorted(self.s.clients.values(), key=lambda c: c["port"])], ["10.0.0.7", "10.0.0.8", None])

    def test_tenyleges_utem(self):
        with mock.patch("state.time.time") as t:
            for at in (0, 75, 105, 135, 165, 166, 195):
                t.return_value = 1798644000 + at
                self.s.on_inform("", "sw", dict(port_table=[], **({"inform_as_notif": True} if at == 166 else {})), 10)
            self.assertEqual(self.s.devs["sw"]["iv"], 30)
            for at in range(200, 260, 10):
                t.return_value = 1798644000 + at
                self.s.on_inform("", "sw", dict(port_table=[]), 10)
            self.assertEqual(self.s.devs["sw"]["iv"], 10)

    def test_ket_jelentes_egy_mp_en_belul(self):
        """bokes utan elofordul: a port sebessege az elozo mintaebol marad"""
        with mock.patch("state.time.time") as t:
            for at, tx in ((0, 0), (10, 1000), (10.5, 1010)):
                t.return_value = 1798644000 + at
                self.s.on_inform("", "sw", dict(port_table=[dict(port_idx=1, up=True, tx_bytes=tx, rx_bytes=tx * 2)]))
                p = self.s.devs["sw"]["ports"][0]
            self.assertEqual((p["tx"], p["rx"]), (100, 200))

    def test_hianyzo_szamlalo(self):
        """ha egy jelentesbol kimarad a bajtszamlalo, a kovetkezok nem akadhatnak el rajta"""
        with mock.patch("state.time.time") as t:
            for at, kw in ((0, {}), (10, dict(tx_bytes=1000, rx_bytes=2000)), (20, dict(tx_bytes=3000, rx_bytes=2500))):
                t.return_value = 1798644000 + at
                self.ap(MAC, dict(mac="c1", uptime=at + 1, **kw))
                self.s.on_inform("", "sw", dict(port_table=[dict(port_idx=1, up=True, **kw)]))
                c, p = self.s.clients["c1"], self.s.devs["sw"]["ports"][0]
                self.assertEqual((c["dn"], c["ul"], p["tx"], p["rx"]), (200, 50, 200, 50) if at == 20 else (None,) * 4)

    def test_bokes_keses_elott(self):
        t0 = 1798644000
        with mock.patch("state.time.time") as t:
            for at in range(0, 60, 10):
                t.return_value = t0 + at
                self.s.on_inform("10.0.0.9", "sw", dict(port_table=[], connect_request_ip="10.0.0.9", connect_request_port="5000"), 10)
                self.s.on_inform("10.0.0.8", "ap", dict(vap_table=[], connect_request_ip="10.0.0.8", connect_request_port="5000"), 10)
        poked = [at - 50 for at in range(50, 200) if self.s.to_poke(t0 + at)]
        self.assertEqual(poked, [21, 26, 31, 36])               # 25 mp-nel lenne "late", 40-nel "offline"; az AP-t nem boki
        with mock.patch("state.time.time", return_value=t0 + 200):
            self.s.on_inform("10.0.0.9", "sw", dict(port_table=[]), 10)
        self.assertEqual([at for at in range(201, 214) if self.s.to_poke(t0 + at, {"sw"})], [201, 206, 211])   # nyitott panel
        with mock.patch("state.time.time", return_value=t0 + 220):
            self.s.on_inform("10.0.0.9", "sw", dict(port_table=[]), 10)
        self.assertEqual([self.s.to_poke(t0 + at) for at in (240, 241, 242, 246)], [[], [("sw", 21)], [], [("sw", None)]])     # naplosor csak az elsonel

    def test_bokes_a_lassu_utemut_nem_zavarja(self):
        t0, poked = 1798644000, []
        with mock.patch("state.time.time") as t:
            for at in range(0, 400):
                t.return_value = t0 + at
                if at % 30 == 0:
                    self.s.on_inform("10.0.0.9", "sw", dict(port_table=[], connect_request_ip="10.0.0.9", connect_request_port="5000"), 10)
                poked += self.s.to_poke(t0 + at)
        self.assertEqual((poked, self.s.devs["sw"]["iv"]), ([], 30))

    def test_portesemenyek(self):
        with mock.patch("state.time.time") as t:
            def inf(at, up, ldc, sp=1000, uptime=9999, i=3):
                t.return_value = 1798644000 + at
                self.s.on_inform("", "sw", dict(uptime=uptime + at, port_table=[dict(port_idx=i, up=up, speed=sp if up else 0, link_down_count=ldc, name="vp1")]))
            ev = lambda: [(e["type"], e["hn"], e["why"]) for e in self.s.events]
            inf(0, True, 5); inf(10, True, 5)
            self.assertEqual(ev(), [])
            inf(20, True, 6); inf(30, False, 7); inf(40, True, 7, 100); inf(50, True, 7, 1000)
            self.assertEqual(ev(), [("port_flap", "SW/3", "link lost 1×, now up, 1G – vp1"), ("port_down", "SW/3", "link down – vp1"),
                                    ("port_up", "SW/3", "link up, 100M – vp1"), ("port_flap", "SW/3", "speed changed, now 1G – vp1")])
            self.assertEqual((self.s.events[-1]["port"], self.s.events[-1]["m"]), (3, "sw"))
            for k in range(20):
                inf(60 + k, True, 8 + k)
            self.assertEqual(len(self.s.events), 10)                # 10 percenkent legfeljebb 10 sor portonkent
            inf(900, True, 28)
            self.assertIn("(14 more since then, not logged)", ev()[-1][2])
            n = len(self.s.events)
            t.return_value += 60
            self.s.on_inform("", "sw", dict(uptime=20, port_table=[dict(port_idx=3, up=False, link_down_count=0)]))
            self.assertEqual([e["type"] for e in list(self.s.events)[n:]], ["restart"])         # ujrainduláskor a portok nem kulon esemenyek
            EventLog("x").line(self.s.events[0])

    def test_portesemeny_ip(self):
        """a port esemenyenel sosem a switch cime all: a szomszede, vagy ha nem ismert, semmi"""
        with mock.patch("state.time.time") as t:
            def inf(at, up, ldc, lldp):
                t.return_value = 1798644000 + at
                self.s.on_inform("10.0.0.2", "sw", dict(uptime=9999 + at, lldp_table=[dict(local_port_idx=3, chassis_id=MAC)] if lldp else [],
                                                        port_table=[dict(port_idx=i, up=up, speed=1000, link_down_count=ldc) for i in (3, 4)]))
            t.return_value = 1798644000
            self.s.on_inform("10.0.0.1", MAC, dict(vap_table=[]))
            inf(1, True, 0, True); inf(11, False, 1, False); inf(21, True, 1, True)
        self.assertEqual([(e["type"], e["hn"], e["ip"]) for e in self.s.events if e["type"] != "port_dev"],
                         [("port_down", "SW/3", "10.0.0.1"), ("port_down", "SW/4", None), ("port_up", "SW/3", "10.0.0.1"), ("port_up", "SW/4", None)])
        self.assertEqual(EventLog("x").line(self.s.events[1]).split("\t")[COLS.index("ip")], "-")

    def test_porton_megjelent_eszkoz(self):
        self.s.voice, self.s.hooks["ip_to_name"] = 100, EXAMPLE.ip_to_name
        self.s.oui = mock.Mock(get=lambda m: "Grandstream" if m.startswith("c0") else None)
        with mock.patch("state.time.time") as t:
            def inf(at, up, ldc, *macs, i=3, lldp=()):
                t.return_value = 1798644000 + at
                self.s.on_inform("", "sw", dict(uptime=9999 + at, lldp_table=list(lldp), port_table=[
                    dict(port_idx=i, up=up, speed=1000, link_down_count=ldc, mac_table=[dict(mac=m, vlan=v, ip=ip) for m, v, ip in macs])]))
            tel = "c0:74:ad:00:00:01"
            inf(0, True, 1, ("aa:00:00:00:00:01", 37, None))
            inf(10, True, 1, ("aa:00:00:00:00:02", 37, None))                   # nem volt linkvaltozas: nem erdekes
            inf(20, False, 2)
            inf(30, True, 2)
            inf(33, True, 2, (tel, 37, None))
            inf(36, True, 2, (tel, 37, None))
            inf(39, True, 2, (tel, 37, None), (tel, 100, "10.20.7.9"))
            inf(42, True, 2, (tel, 37, None), (tel, 100, "10.20.7.9"))
            inf(300, True, 2, (tel, 100, "10.20.7.9"), ("aa:00:00:00:00:03", 37, None))     # 3 perc utan mar nem
            self.assertEqual([(e["m"], e["why"]) for e in self.s.events if e["type"] == "port_dev"], [
                (tel, "appeared: %s (Grandstream), VLAN 37" % tel),
                (tel, "now has an IP: %s (Grandstream), phone 7009, 10.20.7.9, VLAN 37, 100" % tel)])
            inf(400, True, 3, *(("aa:00:00:00:01:%02x" % k, 5, None) for k in range(9)))
            self.assertEqual(self.s.events[-1]["why"], "9 devices appeared")
            inf(500, False, 4)
            inf(510, True, 4, (AP2, 1, None), ("aa:00:00:00:00:05", 38, None), lldp=[dict(local_port_idx=3, chassis_id=AP2)])
            self.assertEqual((self.s.events[-1]["m"], self.s.events[-1]["why"]), (AP2, "appeared: AP2"))
            n = len(self.s.events)                                              # AP portja: a kliensei nem kapnak sort, akkor sem, ha az AP meg nem latszik
            self.ap(MAC, dict(mac="aa:00:00:00:00:77", uptime=5))
            inf(520, True, 4, (AP2, 1, None), *(("aa:00:00:00:02:%02x" % k, 5, None) for k in range(4)))
            inf(530, False, 5)
            inf(540, True, 5, ("aa:00:00:00:00:77", 38, None))
            inf(550, True, 5, ("aa:00:00:00:00:77", 38, None), (MAC, 1, None), (AP2, 1, None))
            self.assertEqual([(e["type"], e["why"].split(" –")[0]) for e in list(self.s.events)[n:]], [("port_down", "link down"), ("port_up", "link up, 1G"), ("port_dev", "appeared: AP1")])

    def test_portesemenyek_megmaradnak(self):
        for i in range(1200):
            self.s.log(i, MAC, "port_up" if i in (3, 500, 1190) else "failure", "")
        self.s.delta()
        r = self.s.full()["events"]
        self.assertEqual((len(r), [x["t"] for x in r if x["type"] == "port_up"], r == sorted(r, key=lambda x: x["t"])), (302, [3, 500, 1190], True))

    def test_esemeny_minden_mezoje_megvan(self):
        """egy hianyzo mezon a naplo irasa, azzal egyutt az egesz szolgaltatas megallna"""
        self.s.log(1798644000, MAC, "uj", "ok")
        self.s.log(1798644000, MAC, "uj", "ok", 0, m="c1", ip="10.0.0.1")
        l = [EventLog("x").line(e).rstrip("\n").split("\t") for e in self.s.events]
        self.assertEqual(l, [["2026-12-30 16:20:00", "uj", MAC, "-", "-", "-", "-", "-", "AP1", "-", "ok"],
                             ["2026-12-30 16:20:00", "uj", "c1", "AP1/0", "-", "10.0.0.1", "-", "-", "AP1", "-", "ok"]])
        self.assertEqual([e.get("port") for e in self.s.events], [None, 0])

    def test_esemeny_csak_egyszer(self):
        """a most csatlakozo bongeszo teljes allapotaban nincs benne, ami a kovetkezo valtozasokkal ugyis megerkezik"""
        ev = lambda i: self.s.on_inform("", MAC, dict(inform_as_notif=True, notif_payload=json.dumps(dict(event_type="failure", mac="c%d" % i))))
        m = lambda o: [e["m"] for e in o["events"]]
        ev(1)
        self.s.delta()
        ev(2)
        self.assertEqual((m(self.s.full()), m(self.s.delta()), m(self.s.full())), (["c1"], ["c2"], ["c1", "c2"]))

    def test_tipusnev(self):
        for m in (MAC, AP2):
            self.s.devs[m]["model"] = "U7PG2"
        self.s.devs["sw"]["model"] = "US48PRO"
        mn = lambda: [self.s.device(m)["d"]["mn"] for m in (MAC, AP2, "sw")]
        self.assertEqual(mn(), ["U7PG2", "U7PG2", "US48PRO"])      # amig egy ilyen eszkoz sem jelentkezett: a gyartoi kod
        self.s.dirty.clear()
        self.s.on_inform("", MAC, dict(model_display="UAP-AC-Pro-Gen2"))
        self.assertEqual((mn()[:2], self.s.dirty), (["UAP-AC-Pro-Gen2"] * 2, {MAC, AP2}))       # a hallgato AP2 is megkapja
        self.assertEqual(mn()[2], "US48PRO")

    def test_gyarto(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "v.txt")
            with open(p, "wb") as f:
                f.write("00:1B:C5\t2016\tIEEE Registration Authority\n00:1B:C5:00:0\t2016\tConverging\n00:17:0\t2005\tRossz\nAA:BB:CC:D\t2020\t\tKicsi\n"
                        "02:00:01\t1999\tRegi\nC0:74:AD\t2020\tGrandstream\nhibas sor\n".encode() + b"00:17:03\t2005\tK\xe4gi\n")
            o = Oui(p)
            self.assertEqual((o.load(), o.load()), (True, False))
        self.assertEqual([o.get(m) for m in ("00:1b:c5:00:01:02", "00:1b:c5:ff:01:02", "C0:74:ad:01:02:03", "00:17:03:00:00:00", "02:00:01:00:00:00", "nem mac", "12:34:56:78:9a:bc")],
                         ["Converging", None, "Grandstream", "Kägi", None, None, None])
        self.s.oui = o
        self.ap(MAC, dict(mac="C0:74:AD:01:02:03", uptime=5))
        self.assertEqual(self.s.device(MAC)["c"][0]["v"], "Grandstream")

    def test_uzemido_sorrendje(self):
        """ket AP 1 mp elteressel indult, a jelenteseik felvaltva jonnek: az indulas ideje nem valtozhat tole"""
        with mock.patch("state.time.time") as t:
            seen = set()
            for k in range(12):
                for mac, boot, off in ((MAC, 1000.4, 0), (AP2, 1001.2, 6.3)):
                    t.return_value = 5000 + 10.05 * k + off
                    self.s.on_inform("", mac, dict(uptime=int(t.return_value - boot), vap_table=[dict(essid="eduroam", radio="na", radio_name="ra0", channel=36, sta_table=[
                        dict(mac="c" + mac, uptime=int(t.return_value - boot))])]))
                seen.add(tuple(self.s.devs[m]["t0"] for m in (MAC, AP2)) + tuple(self.s.clients["c" + m]["t0"] for m in (MAC, AP2)))
            self.assertEqual(len(seen), 1)
            self.s.on_inform("", MAC, dict(uptime=10, inform_as_notif=True))            # keson jovo esemeny nem szamit
            self.assertEqual(self.s.devs[MAC]["t0"], min(seen)[0])
            self.s.on_inform("", MAC, dict(uptime=30, vap_table=[]))                    # ujraindult
            self.assertEqual(self.s.devs[MAC]["t0"], t.return_value - 30)
            self.s.set_db({}, dict(self.s.db, sw=dict(self.s.db["sw"], seen=[1700000000, "day"], conn=1690000000)))
            self.assertEqual([self.s.device("sw")["d"][k] for k in ("t", "ls", "lc")], [None, [1700000000, "day"], 1690000000])
            T = []                                                                      # a switch MAC tablaja kesve frissul
            for now, up in ((9000, 480), (9007, 480), (9013, 480), (9020, 500), (9027, 500), (9035, 5), (9045, 15)):
                t.return_value = now
                self.s.on_inform("", "sw", dict(port_table=[dict(port_idx=1, up=True, mac_table=[dict(mac="pc", uptime=up)])]))
                T.append(self.s.clients["pc"]["t0"])
            self.assertEqual(T, [8520] * 5 + [9030] * 2)

    def test_ujraindulas(self):
        with mock.patch("state.time.time") as t:
            def inf(at, up, **kw):
                t.return_value = 1798644000 + at
                self.s.on_inform("", MAC, dict(dict(uptime=up, version="6.6"), **kw))
            inf(0, 1000)
            inf(10, 1010)
            inf(12, 1005, inform_as_notif=True)             # kesve erkezo, regebbi uzemideju inform: nem ujraindulas
            inf(20, 1020)
            inf(140, 74)
            inf(150, 84)
            inf(400, 60, version="6.7")
            self.assertEqual([(e["type"], e["m"], e["hn"]) for e in self.s.events], [("restart", MAC, "AP1")] * 2)
            self.assertEqual(self.s.events[0]["why"], "restarted after 17 min uptime, silent for 2 min")
            self.assertIn("upgrade: 6.6 → 6.7", self.s.events[1]["why"])
            d = self.s.device(MAC)["d"]
            self.assertEqual((d["rs"], d["rsl"]), (2, 1798644400))
            t.return_value = 1798644000 + 86400 + 200
            self.assertEqual(self.s.device(MAC)["d"]["rs"], 1)
            l = [EventLog("x").line(e) for e in self.s.events]
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "events.tsv")
            for f, x in ((p + "-2026-12-29", l[0]), (p, l[1])):
                with open(f, "w", encoding="utf-8") as h:
                    h.write("\t".join(COLS) + "\n" + x)
            self.assertEqual(EventLog(p).restarts(0), [(1798644140, MAC), (1798644400, MAC)])
            self.assertEqual(EventLog(p).restarts(1798644200), [(1798644400, MAC)])

    def test_telefon_es_lldp(self):
        self.s.voice, self.s.hooks = 100, dict(ip_to_name=EXAMPLE.ip_to_name, is_phone=EXAMPLE.is_phone)
        t = [dict(mac="p1", vlan=37), dict(mac="P1", vlan=100, ip="10.20.7.1"), dict(mac="pc1", vlan=37)]
        self.s.on_inform("", "sw", dict(lldp_table=[
            dict(local_port_idx=6, chassis_id="10.20.7.1", port_id="p1", local_port_name="vp12 iroda"),
            dict(local_port_idx=7, chassis_id="de:ll", local_port_name="Port 7"), dict(local_port_idx=8, chassis_id=MAC)],
            port_table=[dict(port_idx=6, up=True, mac_table=t), dict(port_idx=7, up=True, mac_table=[dict(mac="de:ll", vlan=5)]),
                        dict(port_idx=8, up=True, mac_table=[dict(mac="wifis", vlan=5)]),
                        dict(port_idx=9, up=True, mac_table=[dict(mac=MAC, vlan=1), dict(mac=AP2, vlan=1), dict(mac="tavoli", vlan=5)])]))
        c = {m: (x["port"], x["ph"], x["vls"], x["ip"], x["pn"], x["nm"]) for m, x in self.s.clients.items()}
        self.assertEqual(c, {"p1": (6, True, [37, 100], "10.20.7.1", "vp12 iroda", "phone 7001"), "pc1": (6, False, [37], None, "vp12 iroda", None),
                             "de:ll": (7, False, [5], None, None, None)})
        self.assertEqual((self.s.clients["p1"]["vl"], self.s.vlans([100, 120, None, 37, 120]), self.s.vlans([])), (37, [37, 120, 100], []))

    def test_melyik_port_resetelheto(self):
        self.s.set_db({}, dict(self.s.db, s2=dict(name="SW2", type="usw", site="S", model="M", ip="", ports={}, key=KEY)))
        t = lambda i, *m, **k: dict(k, port_idx=i, up=k.get("up", True), mac_table=[dict(mac=x, vlan=1) for x in m])
        self.s.on_inform("", "sw", dict(port_table=[
            t(1, "p1"), t(2, "p2", poe_good=True, poe_power="2.5"), t(3, up=False, poe_good=True, poe_power="1"), t(4, up=False), t(5, MAC, poe_good=True, poe_power="9"),
            t(6, "s2"), t(7, MAC, AP2), t(8, "x", is_uplink=True)]))
        self.assertEqual([p["rst"] for p in self.s.device("sw")["d"]["ports"]], [["link"], ["link", "poe"], ["poe"], [], ["link", "poe"], [], [], []])

    def test_unifi_eszkoz_tobb_vlanban(self):
        """a MAC tablaban VLAN-onkent kulon sor van: ettol meg egy eszkoz van a porton, nem ketto"""
        self.s.on_inform("", "sw", dict(port_table=[dict(port_idx=5, up=True, poe_good=True, poe_power="9",
                                                         mac_table=[dict(mac=MAC, vlan=1), dict(mac=MAC, vlan=5)])]))
        p = self.s.device("sw")["d"]["ports"][0]
        self.assertEqual((p["nb"], p["rst"], self.s.clients), ("AP1", ["link", "poe"], {}))

    def test_azonos_nevu_szomszedok(self):
        """a bongeszo a MAC alapjan tudja, melyikrol van szo"""
        self.s.set_db({}, {m: dict(d, name="AP") for m, d in self.s.db.items()})
        self.s.on_inform("", "sw", dict(lldp_table=[dict(local_port_idx=2, chassis_id=AP2.upper())], port_table=[
            dict(port_idx=1, up=True, mac_table=[dict(mac=MAC, vlan=1)]), dict(port_idx=2, up=True), dict(port_idx=3, up=True, mac_table=[dict(mac="w1", vlan=1)])]))
        self.assertEqual([(p["nb"], p["nbm"]) for p in self.s.device("sw")["d"]["ports"]], [("AP", MAC), ("AP", AP2), (None, None)])

    def test_reset_kerese_es_potlasa(self):
        with tempfile.TemporaryDirectory() as d:
            a = argparse.Namespace(voice_vlan=None, oui=None, event_log=os.path.join(d, "events.tsv"), tz="Europe/Budapest", upstream="127.0.0.1:1", interval=10)

            def mon():
                m = Monitor(a)
                self.addCleanup(m.udp.close)
                m.state.set_db({}, self.s.db)
                m.state.on_inform("", "sw", dict(port_table=[dict(port_idx=i, up=True, is_uplink=i == 2, poe_good=True, poe_power="3") for i in (1, 2)]))
                m.resume_resets()
                return m
            m, f = mon(), os.path.join(d, "port-reset.json")
            bad = [m.reset(*x, "x") for x in (("sw", 2, "link"), ("sw", 3, "link"), ("nincs", 1, "link"), (MAC, 1, "link"), ("sw", 1, "mas"), ("sw", "1", "poe"))]
            self.assertEqual((set(bad), m.proxy.resets, os.listdir(d)), ({"This port cannot be reset now."}, {}, []))
            self.assertIsNone(m.reset("sw", 1, "link", "10.0.0.5"))
            self.assertEqual(m.reset("sw", 1, "poe", "x"), "Another reset is still running on this switch.")
            self.assertEqual(m.state.device("sw")["d"]["rst"], [1, "link"])
            with self.assertLogs("unifimon", "WARNING"):
                m = mon()                                       # kozben leallt: indulaskor potolja
            r = m.proxy.resets["sw"]
            self.assertEqual((r.port, r.kind, r.step, os.listdir(d)), (1, "link", "resume", ["port-reset.json"]))
            m.proxy.end_reset("sw", "done, port enabled again")
            self.assertEqual((os.listdir(d), m.state.device("sw")["d"]["rst"]), ([], None))
            self.assertIsNone(m.reset("sw", 1, "poe", "10.0.0.5"))
            m.proxy.end_reset("sw", "sent")
            self.assertEqual([(e["type"], e["hn"], e["port"], e["why"]) for e in m.state.events], [
                ("port_reset", "SW/1", 1, "link reset done, port enabled again"), ("port_reset", "SW/1", 1, "PoE reset sent, requested from 10.0.0.5")])
            with open(f, "w") as h:
                h.write("[1")
            with self.assertLogs("unifimon", "ERROR"):
                self.assertEqual(mon().proxy.resets, {})        # serult fajl: nem akadhat el rajta az indulas

    def test_local_py(self):
        f = EXAMPLE
        self.assertEqual([f.ip_to_name(i) for i in ("10.20.0.2", "10.20.7.123", "10.20.7.9", "10.20.0.9", "10.1.7.9", None)],
                         ["PBX", "phone 7123", "phone 7009", None, None, None])
        self.assertEqual([State().phone("aa", None, [100, None]), State(100).phone("aa", None, [100]), State(100).phone("aa", None, [1, None])],
                         [False, True, False])
        self.s.voice, self.s.hooks = 100, dict(ip_to_name=lambda ip: 1 / 0, is_phone=f.is_phone)
        self.assertEqual([self.s.phone(m, ip, [37, 100]) for m, ip in (("c0:74:ad:00:00:01", None), ("aa", "10.20.7.9"), ("aa", "10.20.0.2"))],
                         [True, True, False])
        with self.assertLogs("state", "ERROR") as c:            # hibas local.py: egyszer szol, es minden megy tovabb
            for i in range(3):
                self.ap(MAC, dict(mac="c1", uptime=5, ip="10.0.0.%d" % i))
        self.assertEqual((len(c.output), self.s.clients["c1"]["nm"], self.s.clients["c1"]["ip"]), (1, None, "10.0.0.2"))


class WebTest(unittest.IsolatedAsyncioTestCase):
    async def test_lassu_bongeszo(self):
        """aki nem olvas, annal gyulik a kuldenivalo, es lezarjuk; aki olvas, annal elfogy"""
        mon = mock.Mock(sockets=set())
        mon.state.full.return_value, mon.status.return_value = {}, {}
        sock, port = tornado.testing.bind_unused_port()
        srv = tornado.httpserver.HTTPServer(tornado.web.Application([("/ws", Socket, dict(mon=mon, auth=None))]))
        srv.add_sockets([sock])
        self.addCleanup(srv.stop)
        url = "ws://127.0.0.1:%d/ws" % port
        good = await tornado.websocket.websocket_connect(url)
        a, = mon.sockets
        slow = await tornado.websocket.websocket_connect(url)
        b, = mon.sockets - {a}
        await good.read_message()
        msg = os.urandom(1 << 19).hex()                 # 1 MB, a tomorites sem viszi 500 kB ala
        with mock.patch("unifimon.MAXQUEUE", 8 << 20), mock.patch.object(a, "close") as ca, mock.patch.object(b, "close") as cb:
            for i in range(40):
                a.push(msg)
                b.push(msg)
                self.assertEqual(len(await asyncio.wait_for(good.read_message(), 5)), len(msg))
                if cb.called:
                    break
            await asyncio.sleep(.05)
            self.assertEqual((ca.called, a.queued, cb.called, b.queued > 0), (False, 0, True, True))
        b.ws_connection.stream.close()                  # megszakadt: ami nem ment ki, az sem szamit tovabb
        await asyncio.sleep(.05)
        self.assertEqual((b.queued, mon.sockets), (0, {a}))
        b.push(msg)
        self.assertEqual(b.queued, 0)
        good.close()
        slow.close()


class EventLogTest(unittest.IsolatedAsyncioTestCase):
    def ev(self, i, **kw):
        return dict(dict(t=1798644000 + i, type="failure", m="aa:bb:cc:dd:ee:%02x" % i, hn=None, id=None, ip=None, s="eduroam", b="5", apn="AP1", rssi=-70, why=""), **kw)

    async def test_naplo(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "events.tsv")
            l = EventLog(p)
            l.write([self.ev(1), self.ev(2, hn="Árvíz\t=gépe\n", id="valaki@example.org")])
            os.rename(p, p + "-2026-12-28")                             # logrotate: atnevez, majd a regebbit tomoriti
            with open(p + "-2026-12-28", "rb") as f, gzip.open(p + "-2026-12-28.gz", "wb") as g:
                g.write(f.read())
            os.remove(p + "-2026-12-28")
            l.write([self.ev(3)])
            os.rename(p, p + "-2026-12-29")
            l.write([self.ev(4), self.ev(5)])
            with open(p, encoding="utf-8") as f:
                L = [x.rstrip("\n").split("\t") for x in f]
            self.assertEqual((tuple(L[0]), len(L), {len(x) for x in L}), (COLS, 3, {len(COLS)}))
            self.assertEqual(L[1][:4], ["2026-12-30 16:20:04", "failure", "aa:bb:cc:dd:ee:04", "-"])
            macs = lambda r: [x[2][-1] for x in r[0]]
            self.assertEqual(macs(await l.search("EDUROAM", 1)), ["5", "4"])
            self.assertEqual(macs(await l.search("eduroam", 2)), ["5", "4", "3"])
            self.assertEqual(macs(await l.search("eduroam ap1", 31)), ["5", "4", "3", "2", "1"])
            self.assertEqual((macs(await l.search("eduroam", 31, 3)), (await l.search("eduroam", 31, 3))[1]), (["5", "4", "3"], True))
            r = await l.search("AABB.CCDD.EE02", 31)
            self.assertEqual((macs(r), r[0][0][3]), (["2"], "Árvíz?=gépe?"))
            self.assertEqual((await l.search("-rf .*", 31))[0], [])     # a keresett szoveg nem kapcsolo es nem regex
            self.assertEqual((await l.search("hostname", 31))[0], [])
            with open(p, "a", encoding="utf-8") as f:            # a forditas elotti naplok fejlece sem talalat
                f.write("ido\tesemeny\tmac\teszkoznev\n")
            self.assertEqual((await l.search("eszkoznev", 31))[0], [])
            self.assertEqual((await l.search("ÁRVÍZ", 31))[0], r[0])
            for q in ('$(touch %s/x)' % d, '"; touch %s/x; "' % d, "`touch %s/x`" % d, "eduroam '$HOME'"):
                self.assertEqual((await l.search(q, 31))[0], [])        # shell kodkent sem futhat le
            self.assertFalse(os.path.exists(os.path.join(d, "x")))

    async def test_nem_irhato(self):
        with self.assertLogs("evlog", "ERROR") as c:
            l = EventLog("/nincs/ilyen/x.tsv")
            l.write([self.ev(1)])
            l.write([self.ev(1)])
        self.assertEqual(len(c.output), 1)

    def test_mac_irasmodok(self):
        for q in ("AA-BB-CC-DD-EE-01", "aabb.ccdd.ee01", "aabbccddee01", "aa:bb:cc:dd:ee:01"):
            self.assertEqual(norm(q), ["aa:bb:cc:dd:ee:01"])
        self.assertEqual(norm("A.12 Iroda-gep"), ["a.12", "iroda-gep"])


if __name__ == "__main__":
    unittest.main()
