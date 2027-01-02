"""UniFi inform protokoll: kodolas/dekodolas, kulcsok a controller MongoDB-jebol."""
import hashlib, json, os, re, struct, subprocess, zlib

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAXBODY = 8 << 20
MAXJSON = 32 << 20
DEFKEY = hashlib.md5(b"ubnt").digest()      # adoptalas elotti kozos kulcs
ENC, ZLIB, SNAPPY, GCM = 1, 2, 4, 8


def clean(x):
    return "".join(c if c.isprintable() else "?" for c in str(x))


# ---------- csomagformatum ----------
def unsnappy(b):
    pos = size = shift = 0
    while True:
        c = b[pos]; pos += 1
        size |= (c & 127) << shift; shift += 7
        if c < 128:
            break
        if shift > 35:
            raise ValueError("snappy header")
    if size > MAXJSON:
        raise ValueError("snappy size")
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
            raise ValueError("snappy length")
    if len(out) != size:
        raise ValueError("snappy length")
    return bytes(out)


def header(p):
    """-> (mac, flags, iv, adat)"""
    if len(p) < 40 or p[:4] != b"TNBU":
        raise ValueError("not an inform packet")
    flags, = struct.unpack(">H", p[14:16])
    ln, = struct.unpack(">I", p[36:40])
    if len(p) < 40 + ln:
        raise ValueError("truncated inform packet")
    return p[8:14].hex(":"), flags, p[16:32], p[40:40 + ln]


def _cbc(key, iv, data, decrypt):
    c = Cipher(algorithms.AES(key), modes.CBC(iv), default_backend())
    f = c.decryptor() if decrypt else c.encryptor()
    return f.update(data) + f.finalize()


def _parse(data, flags):
    if flags & SNAPPY:
        data = unsnappy(data)
    elif flags & ZLIB:
        data = zlib.decompressobj().decompress(data, MAXJSON)
    return json.loads(data.decode("utf-8", "replace"))


def decode(p, keys):
    """-> (json objektum, a mukodo kulcs vagy None); KeyError ha egyik kulcs sem jo"""
    _, flags, iv, data = header(p)
    if not flags & ENC:
        return _parse(data, flags), None
    for k in keys:
        if flags & GCM:
            try:
                d = AESGCM(k).decrypt(iv, data, p[:40])
            except InvalidTag:
                continue
            return _parse(d, flags), k
        try:                    # CBC: nincs hitelesites, a rossz kulcs neha csak a tartalmon bukik ki
            d = _cbc(k, iv, data, True)
            if 1 <= d[-1] <= 16 and d[-d[-1]:] == d[-1:] * d[-1]:
                return _parse(d[:-d[-1]], flags), k
        except (ValueError, IndexError, zlib.error):
            pass
    raise KeyError("no matching key")


def encode(obj, key, like):
    """obj titkositasa; a fejlec (verzio, MAC, GCM/CBC) a `like` csomagot koveti, tomorites nelkul"""
    data = json.dumps(obj, separators=(",", ":")).encode()
    flags = struct.unpack(">H", like[14:16])[0] & (ENC | GCM)
    iv = os.urandom(16)
    if flags & GCM:
        ln = len(data) + 16
    elif flags & ENC:
        n = 16 - len(data) % 16
        data += bytes([n]) * n
        ln = len(data)
    else:
        ln = len(data)
    head = like[:14] + struct.pack(">H", flags) + iv + like[32:36] + struct.pack(">I", ln)
    if flags & GCM:
        data = AESGCM(key).encrypt(iv, data, head)
    elif flags & ENC:
        data = _cbc(key, iv, data, False)
    return head + data


# ---------- eszkozok, kulcsok, SSID-k a controller adatbazisabol ----------
# utolso jelentkezes: a last_seen a controller ujrainditasakor elveszik, ezert a havi, napi, oras statisztika utolso rekordja is
# kell hozza; csak az indexbol olvassuk (kb. 0,1 mp), es ha nincs ilyen, akkor kimarad
JS = ('var N=function(x){return x==null?null:typeof x==="number"?x:Number(String(x).replace(/[^0-9]/g,""))},z={};'
      'try{[["monthly","month"],["daily","day"],["hourly","hour"]].forEach(function(c){db.getSiblingDB("ace_stat").getCollection("stat_"+c[0])'
      '.aggregate([{$match:{o:{$in:["ap","sw"]},datetime:{$gt:new Date(0)}}},{$project:{_id:0,oid:1,datetime:1}},{$group:{_id:"$oid",t:{$max:"$datetime"}}}],'
      '{hint:"datetime_1_o_1_site_id_1_oid_1",maxTimeMS:5000}).forEach(function(x){z[x._id]=[x.t.getTime()/1000,c[1]]})})}catch(e){}'
      'var s={};db.site.find().forEach(function(x){s[x._id.str||x._id.toString()]=x.desc||x.name});'
      'var r=[];db.device.find({},{mac:1,name:1,type:1,x_authkey:1,site_id:1,model:1,ip:1,port_overrides:1,last_seen:1,connected_at:1}).forEach('
      'function(d){var p={};(d.port_overrides||[]).forEach(function(o){if(o.name)p[o.port_idx]=o.name});'
      'r.push([d.mac,d.name||"",d.type||"",d.x_authkey||"",s[d.site_id]||"",d.model||"",d.ip||"",p,d.last_seen?[N(d.last_seen),null]:z[d.mac]||null,N(d.connected_at)])});'
      'var w=[];db.wlanconf.find({},{name:1,security:1}).forEach(function(x){w.push([x.name,x.security||""])});'
      'print("@@"+JSON.stringify({d:r,w:w}))')


def load_db(port=27117, lxc=None):
    """-> ({ssid: hitelesites modja}, {mac: eszkoz}); blokkol, szalban hivando"""
    err = "no mongosh or mongo command"
    for sh in ("mongosh", "mongo"):
        cmd = (["lxc-attach", "-n", lxc, "--"] if lxc else []) + [sh, "--quiet", "--port", str(port), "ace", "--eval", JS]
        try:
            r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               stdin=subprocess.DEVNULL, timeout=60)
        except (OSError, subprocess.TimeoutExpired) as e:
            err = type(e).__name__
            continue
        m = re.search(r"^@@(.*)$", r.stdout.decode("utf-8", "replace"), re.M)
        if m:
            o = json.loads(m.group(1))
            return ({clean(n): sec for n, sec in o["w"] if n},
                    {x[0].lower(): dict(name=clean(x[1]), type=x[2], site=clean(x[4]), model=clean(x[5]), ip=clean(x[6]),
                                        ports={str(k): clean(v) for k, v in x[7].items()}, seen=x[8], conn=x[9],
                                        key=bytes.fromhex(x[3]) if re.fullmatch("[0-9a-fA-F]{32}", x[3]) else None)
                     for x in o["d"] if x[0]})
        err = "%s exit code %d" % (sh, r.returncode)     # kimenetet nem irunk ki, kulcs lehet benne
    raise RuntimeError("database: " + err)


def content_length(head):
    m = re.search(rb"\r\ncontent-length:\s*(\d+)", head, re.I)
    return int(m.group(1)) if m else None
