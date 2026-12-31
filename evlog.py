"""Kliens esemenyek naploja: tabulatorral tagolt fajl, naponta rotalva (logrotate), kereses a regiekben is.

Kereses parancssorbol, pl.:  zgrep -hi 'aa:bb:cc:dd:ee:ff' /var/log/unifimon/events.tsv*
"""
import asyncio, datetime, glob, logging, os, re, signal, zoneinfo

from inform import clean

COLS = ("time", "event", "mac", "hostname", "identity", "ip", "ssid", "band", "ap", "signal", "details")
log = logging.getLogger("evlog")


def norm(q):
    """keresett szavak; a MAC barmilyen irasmoddal megadhato (AA-BB-.., aabb.ccdd.eeff)"""
    out = []
    for w in q.split()[:8]:
        h = re.sub(r"[-:.]", "", w)
        mac = re.fullmatch(r"(?i)(([0-9a-f]{2}[-:]){5}[0-9a-f]{2}|([0-9a-f]{4}\.){2}[0-9a-f]{4}|[0-9a-f]{12})", w)
        out.append(":".join(h[i:i + 2] for i in range(0, 12, 2)).lower() if mac else w.lower())
    return out


class EventLog:
    def __init__(self, path, tz="Europe/Budapest"):
        self.path, self.tz, self.f, self.bad = path, zoneinfo.ZoneInfo(tz), None, False

    def line(self, e):
        t = datetime.datetime.fromtimestamp(e["t"], self.tz).strftime("%Y-%m-%d %H:%M:%S")
        v = (t, e["type"], e["m"], e["hn"], e["id"], e["ip"], e["s"], e["b"], e["apn"], e["rssi"], e["why"])
        return "\t".join("-" if x in (None, "") else clean(x) for x in v) + "\n"

    def write(self, events):
        """a logrotate atnevezese utan magatol uj fajlt nyit; irasi hiba nem allithatja meg a proxyt"""
        try:
            try:
                same = self.f and os.stat(self.path).st_ino == os.fstat(self.f.fileno()).st_ino
            except FileNotFoundError:
                same = False
            if not same:
                if self.f:
                    self.f.close()
                self.f = os.fdopen(os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640), "a", encoding="utf-8")
            if os.fstat(self.f.fileno()).st_size == 0:
                self.f.write("\t".join(COLS) + "\n")
            self.f.writelines(map(self.line, events))
            self.f.flush()
            self.bad = False
        except OSError as e:
            if not self.bad:
                log.error("cannot write the event log: %s", e)
            self.bad, self.f = True, None

    def files(self, days):
        """a legfrissebbel kezdve"""
        old = sorted(glob.glob(glob.escape(self.path) + "-*"), reverse=True)
        return ([self.path] if os.path.exists(self.path) else []) + old[:max(0, days - 1)]

    def restarts(self, since):
        """-> [(ido, eszkoz MAC), ...] a naplobol, hogy az unifimon ujrainditasa utan is meglegyen a 24 oras szam"""
        out = []
        for path in reversed(self.files(2)):
            if path.endswith(".gz"):
                continue
            with open(path, encoding="utf-8", errors="replace") as f:
                for l in f:
                    if "\trestart\t" in l:
                        v = l.split("\t")
                        try:
                            t = datetime.datetime.strptime(v[0], "%Y-%m-%d %H:%M:%S").replace(tzinfo=self.tz).timestamp()
                        except ValueError:
                            continue
                        if v[1] == "restart" and t >= since:
                            out.append((t, v[2]))
        return out

    async def search(self, q, days=1, limit=1000):
        """-> (sorok a legfrissebbel kezdve, volt-e tobb); csucsidoben egy nap tobb millio sor: a szures teljesen kulon,
        alacsony prioritasu folyamatokban fut, a proxyval kozos folyamat csak a vegeredmenyt (legfeljebb limit sort) olvassa"""
        words, rows = sorted(norm(q), key=len, reverse=True), []
        if not words:
            return [], False
        for path in self.files(days):
            # a szavak pozicionalis parameterek ($3, $4...), a shell nem ertelmezi oket
            sh = '%s -h -a -i -F -e "$3" -- "$1"' % ("zgrep" if path.endswith(".gz") else "grep")
            sh += "".join(' | grep -a -i -F -e "${%d}"' % (k + 4) for k in range(len(words) - 1)) + ' | tail -n "$2"'
            p = await asyncio.create_subprocess_exec("nice", "-n", "15", "sh", "-c", sh, "sh", path, str(limit + 1 - len(rows)), *words,
                                                     stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
                                                     env=dict(os.environ, LC_ALL="C.UTF-8"), start_new_session=True)
            try:
                out = (await p.communicate())[0].decode("utf-8", "replace")
            finally:
                if p.returncode is None:        # megszakitott kereses: az egesz csovezetek alljon le
                    try:
                        os.killpg(p.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    await p.wait()
            rows += [l.split("\t") for l in reversed(out.splitlines()) if l[:1].isdigit()]        # a fejlec nem kell
            if len(rows) > limit:
                return rows[:limit], True
        return rows, False
