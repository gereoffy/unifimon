"""MAC -> gyarto a macvendor.txt-bol (prefix <TAB> ev <TAB> nev; 24, 28 es 36 bites IEEE kiosztasok)."""
import os, re

from inform import clean

NONAME = {"Private", "IEEE Registration Authority"}     # a kiosztas nem mond gyartot


class Oui:
    def __init__(self, path=None):
        self.path, self.mtime, self.names = path, None, {}

    def load(self):
        """csak akkor olvas, ha a fajl valtozott; -> True, ha uj adat van"""
        if not self.path:
            return False
        mtime = os.path.getmtime(self.path)
        if mtime == self.mtime:
            return False
        names = {}
        with open(self.path, "rb") as f:
            for l in f:
                try:
                    s = l.decode("utf-8")
                except UnicodeDecodeError:
                    s = l.decode("latin-1")
                v = [x for x in s.rstrip("\r\n").split("\t") if x]
                if len(v) >= 3 and v[2] not in NONAME:
                    names[re.sub("[^0-9a-f]", "", v[0].lower())] = clean(v[2].strip())[:60]
        self.names, self.mtime = names, mtime
        return True

    def get(self, mac):
        """None, ha ismeretlen, vagy a cim nem gyari (veletlen/privat MAC, virtualis gep)"""
        h = mac.replace(":", "").lower()
        try:
            if int(h[:2], 16) & 2:
                return None
        except ValueError:
            return None
        return self.names.get(h[:9]) or self.names.get(h[:7]) or self.names.get(h[:6])
