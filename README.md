# unifimon

A fast, near real-time status page for a self-hosted UniFi Network controller.

On a larger site the controller's own UI can lag minutes behind reality. unifimon sits between the
devices and the controller as an *inform proxy*: it reads every status report the access points and
switches send, asks them to report every 10 seconds instead of every 60–90, and shows the result on a
small web page that updates by itself. Adoption, configuration and upgrades stay in the original controller.

> Not affiliated with or endorsed by Ubiquiti. UniFi is a trademark of Ubiquiti Inc. The inform protocol is
> undocumented, and a controller or firmware update may break this at any time. Use it at your own risk.

The code comments are in Hungarian.

![Access point list](screenshots/access-points.png)

![Wi-Fi client list, sorted by download traffic](screenshots/wifi-clients.png)

![Switch panel with a port that has just come up](screenshots/switch.png)

*All names, addresses and devices in the pictures are made up.*

## What it shows

- **Access points and switches:** state, age of the last report, clients, channels, channel utilisation,
  CPU, memory, uptime, restarts in the last 24 hours, and the switch port each AP hangs on.
- **Switch ports:** link, speed, PoE, traffic, errors, and what is connected. While a switch panel is open
  the switch is asked for a fresh report about every 3 seconds, which is handy when plugging cables.
- **Port reset:** two buttons in the switch panel, see [below](#port-reset).
- **Clients:** Wi-Fi and wired, with 802.1X identity, signal, rates, VLAN, IP and MAC vendor.
- **Events:** joins, failures, roaming, port link changes, device restarts. They are also written to a
  tab-separated log file that can be searched from the page or with `zgrep`.

## How it works

![Architecture: access points and switches report to the unifimon proxy every 10 seconds, and the proxy forwards only a part of the reports to the UniFi controller](screenshots/architecture.svg)

The dots are reports. The devices send many more of them than before, but the controller still gets only about as
many as it would without unifimon: on a quiet day roughly three out of four are answered by the proxy.
The *poke* is the small UDP packet the controller itself uses to ask for an immediate report. unifimon sends it to a
switch while its panel is open, and when its next report is about to be late.

The rule is: *when in doubt, forward it unchanged.* The proxy does only two things of its own:

1. It lowers the `interval` field in the controller's periodic `noop` answers.
2. It answers the extra reports this creates, based on the controller's last `noop`.

Events, configuration, commands, adoption, firmware downloads, state changes and anything it cannot decode
go to the controller byte for byte, so the controller's load does not grow with the faster reporting.
The one exception is the [port reset](#port-reset), which is sent only when somebody presses the button.
Device keys are read from the controller's MongoDB at runtime and kept in memory only.

The redirect rule is tied to the service. If unifimon stops, crashes or hangs, systemd removes the rule and the
devices talk to the controller directly again.

## Port reset

unifimon is a monitor, and it does not change the configuration. Two short, temporary actions are still available for
each switch port, after a confirmation:

- **PoE reset** cuts the power of the port for a few seconds, which restarts the connected device.
- **Link reset** turns the port off and on again. The link is down for about 15–45 seconds. It is useful for making a
  printer ask for a new DHCP address after its port was moved to another VLAN. A device with a static address does
  not do this, of course.

The proxy sends them to the switch in the answer to its next report; the controller does not know about them, and its
settings stay as they are. There is no command for a link reset, so the proxy asks the controller for the current
configuration of the switch, sends it with that one port disabled, and then sends the original. If unifimon stops in
between, it turns the port on again when it starts. For this it needs the event log (`--event-log`), because it
keeps a small state file next to it.

There are no buttons on uplinks and on ports that lead to another UniFi switch. Every reset is written to the event log with
the address it was requested from. Anyone who can open the page can press the buttons. Tested on USW-Pro-48-PoE
with firmware 7.6.11.

## Requirements

- Linux host running the UniFi Network application (or its LXC container), root access, `iptables`, systemd
- Python 3.9+, `tornado`, `cryptography`
- `mongosh` or `mongo` on the same host, to read the controller's database

Tested with UniFi Network 10.6.109 on Ubuntu 22.04, with about 160 devices: AP firmware 6.6 and 6.7,
switch firmware 7.4 and 7.6. Adopting a new device through the proxy has not been tested yet.

## Install

```sh
sudo apt install python3-tornado python3-cryptography
sudo git clone <this repository> /opt/unifimon
cd /opt/unifimon
sudo useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin unifimon
sudo cp local.example.py local.py              # then edit it
sudo cp unifimon.service /etc/systemd/system/
sudo cp unifimon.logrotate /etc/logrotate.d/unifimon
```

Start with a single, unimportant access point:

```sh
echo 'REDIRECT_IPS="192.0.2.10"' | sudo tee /etc/default/unifimon
sudo systemctl daemon-reload
sudo systemctl enable --now unifimon
```

The page is at <http://127.0.0.1:8090/> on the server. If the device behaves well both there and in the
controller, add more addresses (separated by spaces), or set `REDIRECT_IPS=all` for every device, and restart
the service. With an empty `REDIRECT_IPS` nothing is redirected. If the devices do not arrive on `eth0`,
also set `IFACE=` in the same file.

`sudo ./redirect.sh status` shows the active rule; `sudo ./redirect.sh off` removes it immediately.

## Settings: `local.py`

Everything specific to your site goes into `local.py`, which git ignores. See
[local.example.py](local.example.py):

- **Upper-case variables** are defaults for the command line options: `LISTEN` is `--listen`, `VOICE_VLAN` is
  `--voice-vlan`, and so on. `unifimon.py --help` lists them all.
- **`ip_to_name(ip)`** returns your own name for an address, or `None`. The example turns the address of an IP
  phone into its extension number.
- **`is_phone(mac, ip)`** decides which devices in the voice VLAN are really phones.

## Security

The page shows personal data: user identities, device names, MAC addresses and where people are connected.
Whoever can open it can also [reset switch ports](#port-reset).

- By default it listens on `127.0.0.1` only. For any other address you must set `AUTH_FILE`
  (one line, `user:password`), or state explicitly with `NO_AUTH = True` that the network is closed.
- The service runs as the unprivileged user `unifimon`. Only the iptables rule is set and removed as root.
- The password travels over plain HTTP. Outside a trusted network, put a TLS reverse proxy or a VPN in front.
- The event log holds the same personal data for 30 days. Adjust `rotate` and `maxage` in `unifimon.logrotate`
  to your own retention rules.

## Files

| File | Purpose |
|---|---|
| `unifimon.py` | main program: web server, database reload, push to browsers |
| `proxy.py` | the inform proxy, its forwarding rules, and the port reset |
| `inform.py` | inform packet format, encryption, reading keys from the database |
| `state.py` | current state of devices, ports, clients and events |
| `evlog.py` | event log and search |
| `oui.py`, `macvendor.txt` | MAC vendor lookup (prefix, year, name); names from the public IEEE registries |
| `static/` | the web page, plain JavaScript without a build step |
| `redirect.sh` | the iptables rule |
| `informtop.py` | separate, read-only command line tool: clients per AP and SSID by listening passively |

Model names come from the devices themselves. Until a device of a given model has reported, its model code is shown
(`US48PRO` instead of `USW-Pro-48-PoE`).

## Tests

```sh
python3 -m unittest test_proxy
```

They run on localhost with a fake controller and fake devices; no UniFi hardware is needed.

## License

[MIT](LICENSE)
