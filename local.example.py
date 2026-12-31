"""Settings and names of your own network. Copy this file to local.py and edit it.

local.py is ignored by git. Everything in it is optional, and so is the file itself. After a change:
systemctl restart unifimon

Upper-case variables are the defaults of the command line options: LISTEN = --listen, VOICE_VLAN = --voice-vlan etc.
(full list: unifimon.py --help). An option given on the command line wins.
"""
import re

# Address of the web page. It shows personal data, so a non-local address needs a password (AUTH_FILE), or an explicit
# statement that the network is closed (NO_AUTH = True).
LISTEN = "127.0.0.1:8090"
# AUTH_FILE = "/etc/unifimon.auth"      # one line: user:password; the unifimon user must be able to read it
# NO_AUTH = True

# TZ = "Europe/Budapest"                # time zone of the event log
# LXC = "unifi"                         # if the controller runs in an LXC container; see also the note in unifimon.service

VOICE_VLAN = 100                        # VLAN of the IP phones; without it there is no phone view

# known devices whose own name is not good enough
NAMES = {
    "10.20.0.2": "PBX",
}

def extension(ip):
    """extension number of a phone from its address; here 10.20.x.yyy -> xyyy (10.20.7.123 -> 7123, 10.20.7.9 -> 7009)"""
    m = re.fullmatch(r"10\.20\.([1-9])\.(\d+)", ip or "")
    return m and "%s%03d" % (m[1], int(m[2]))

def ip_to_name(ip):
    """your own name for a client by its IP address, or None; shown instead of the client's hostname, and searchable"""
    if ip in NAMES:
        return NAMES[ip]
    ext = extension(ip)
    return "phone " + ext if ext else None

def is_phone(mac, ip):
    """is this device in VOICE_VLAN really a phone (servers, gateways, switches may be there too); mac: lower case, with colons"""
    return mac.startswith("c0:74:ad") or bool(extension(ip))        # Grandstream, or has an extension
