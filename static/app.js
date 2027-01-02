"use strict";
// A hosztnevek, SSID-k, azonositok a kliensektol jonnek: mindent textContent-tel irunk ki, HTML-kent soha.
const $ = id => document.getElementById(id);
const devs = new Map(), clients = new Map(), byDev = new Map();
let found = null;       // keresés eredménye az eseménynaplóban, vagy null: élő események
let ws = null, events = [], status = {}, skew = 0, tab = "ap", flt = null, sel = null, sort = {}, limit = 300, dirty = true, live = false, lastMsg = 0;

function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const k in attrs || {}) k.startsWith("on") ? e.addEventListener(k.slice(2), attrs[k]) : attrs[k] != null && e.setAttribute(k, attrs[k]);
  for (const k of kids.flat(Infinity)) if (k != null) e.append(k);
  return e;
}
const now = () => Date.now() / 1000 + skew;
const dur = s => s == null ? "–" : s < 100 ? Math.round(s) + " s" : s < 5940 ? Math.round(s / 60) + " min" : s < 172800 ? (s / 3600).toFixed(1) + " h" : Math.round(s / 86400) + " d";
// üzemidő az indulás idejéből (t0), hogy a rendezés ne függjön attól, ki mikor jelentkezett; offline eszköznél az utolsó ismert
let tick = 0;
const upt = x => x.t0 == null ? null : (x.iv && health(x)[0] === "off" ? x.t : tick) - x.t0;
const stamp = t => new Date(t * 1000).toLocaleDateString("en-GB", { weekday: "short" }) + " " + new Date(t * 1000).toLocaleString("sv-SE");   // Thu 2026-12-31 00:29:05
// vezetékesnél ez csak a MAC tábla bejegyzésének kora: a switch bármelyik portjának linkváltozása után mindenkié elölről indul
const uptCell = x => x.t0 ? el("span", { "data-tip": x.w ? `in the switch's MAC table since ${stamp(x.t0)}; a link change on any port of the switch may restart it` : `${x.iv ? "started" : "connected"} ${stamp(x.t0)}` }, dur(upt(x))) : "–";
const uptLine = x => x.t0 ? [dur(upt(x)), el("span", { class: "dim" }, `  ${x.w ? "in the MAC table " : ""}since ${stamp(x.t0)}`)] : "–";
// Utolsó jelentkezés: amióta az unifimon fut, pontosan; előtte a controller adatbázisából (d.ls), ott lehet csak órára, napra, hónapra pontos
const seenAt = d => d.t || (d.ls ? d.ls[0] : null);
function seenText(d) {
  if (d.t) return stamp(d.t);
  if (!d.ls) return "unknown" + (d.lc ? ", last connected " + stamp(d.lc) : "");
  const [t, p] = d.ls, iso = new Date(t * 1000).toISOString();
  return p === "month" ? iso.slice(0, 7) : p === "day" ? iso.slice(0, 10) : p === "hour" ? `${stamp(t).slice(0, -6)}:00–${stamp(t + 3600).slice(-8, -6)}:00` : stamp(t);
}
const age = d => seenAt(d) == null ? (d.lc ? el("span", { "data-tip": "last seen: " + seenText(d) }, "–") : "–")
  : health(d)[0] !== "off" && d.t ? dur(now() - d.t) : el("span", { "data-tip": "last seen: " + seenText(d) }, (!d.t && /day|month/.test(d.ls[1]) ? "~" : "") + dur(now() - seenAt(d)));
const bps = b => { if (b == null) return "–"; b *= 8; return b < 1e3 ? "0" : b < 1e6 ? (b / 1e3).toFixed(0) + " k" : b < 1e9 ? (b / 1e6).toFixed(1) + " M" : (b / 1e9).toFixed(2) + " G"; };
const link = k => k == null ? "–" : (k / 1000).toFixed(0);
const speed = m => !m ? "–" : m >= 1000 ? m / 1000 + "G" : m + "M";
const nn = v => v == null ? "–" : v;

function health(d) {
  if (!d.t) return now() - status.start < 200 ? ["", "waiting"] : ["off", "offline"];   // indulás után 1-2 percig még jöhet
  const age = now() - d.t;
  return age < d.iv * 1.5 + 10 ? ["ok", "online"] : age < d.iv * 3 + 10 ? ["late", "late"] : ["off", "offline"];
}
const dot = d => { const [c, t] = health(d); return el("span", { class: "dot " + c, "data-tip": t }); };
const hrank = d => ({ off: 0, late: 1, "": 2, ok: 3 })[health(d)[0]];
const bar = (v, max) => v == null ? "–" : el("span", {}, el("span", { class: "bar" }, barFill(v, max)), el("span", { class: "pct" }, String(v)));
function barFill(v, max) { const i = document.createElement("i"); i.style.width = Math.max(0, Math.min(100, v / max * 100)) + "%"; return i; }
const restarts = d => d.rs >= 3 ? "⚠ " + d.rs : d.rs || "–";      // újraindulás az elmúlt 24 órában
const devName = m => (devs.get(m) || {}).name || m;
// switchport jelölése: switchnév/portszám ("local Port 42" -> 42)
const swp = d => d.upl ? d.upl.name + ((/\d+$/.exec(d.upl.port) || [d.upl.port]).map(p => p ? "/" + p : "")[0]) : null;
const wport = c => `${devName(c.ap)}/${c.port}`;
// a listákban a switchportra kattintva a switch panelje nyílik meg, nem a soré
const swLink = (mac, text) => el("a", { onclick: e => { e.stopPropagation(); sel = mac; dirty = true; render(); } }, text);
const vend = c => c.v ? `(${c.v})` : null;         // zárójelben a gyártó: ez nem az eszköz neve
// nm: a szerveren a local.py ip_to_name() adta helyi név
const cname = c => c.nm || c.hn || c.id || (c.ph ? "phone " + (c.ip || c.m) : vend(c) || c.m);
const cell = (c, name) => name === vend(c) ? el("span", { class: "dim", "data-tip": `${c.v}, ${c.m}` }, name) : name;
const radio = (d, b) => d.radios.find(r => r.b === b && r.ch) || null;
// csatorna/szélesség; rendezés a csatorna száma szerint, azon belül a szélesség dönt
const chan = b => [b + "G", d => { const r = radio(d, b); return r && r.ch * 1000 + (r.bw || 0); }, d => { const r = radio(d, b); return r ? `${r.ch}/${nn(r.bw)}` : "–"; }];
const cu = (d, b) => { const r = d.radios.find(r => r.b === b); return r ? r.cu : null; };
const pct = v => v == null ? "–" : Math.round(v) + "%";
// két sáv egymás alatt, szám nélkül; a pontos érték a tooltipben, a sorrend és a szín a fejlécében.
const bars = (list, colors) => list.every(([, v]) => v == null) ? "–" : el("span", { class: "bars " + colors, "data-tip": list.map(([n, v]) => `${n}: ${pct(v)}`).join("   ") },
  ...list.slice(0, 2).map(([, v]) => el("span", { class: "bar" }, barFill(v || 0, 100))));
const loads = ["CPU/Mem", d => d.cpu, d => bars([["CPU", d.cpu], ["Memory", d.mem]], "two"), 0, "top: CPU (green), bottom: memory (purple)"];
const sum = (a, f) => a.reduce((s, x) => s + (f(x) || 0), 0);

// oszlop: [cim, rendezesi ertek, megjelenites (alapbol maga az ertek), jobbra igazitva, a fejlec tooltipje]
const COLS = {
  ap: [
    ["AP", d => d.name, d => [dot(d), d.name]], ["State", hrank, d => health(d)[1]],
    ["Age", d => seenAt(d) ? -seenAt(d) : -1e12, age, 1, "time since the last report"],
    ["Clients", d => d.n, null, 1], chan("2.4"), chan("5"),
    ["2.4/5G", d => { const v = d.radios.map(r => r.cu).filter(x => x != null); return v.length ? Math.max(...v) : null; },
      d => bars([["2.4G", cu(d, "2.4")], ["5G", cu(d, "5")], ...(cu(d, "6") == null ? [] : [["6G", cu(d, "6")]])], "one"), 0, "channel utilisation, top: 2.4G (blue), bottom: 5G (orange)"],
    loads, ["Uptime", upt, uptCell, 1],
    ["Restarts", d => d.rs, restarts, 1, "in the last 24 hours"], ["Switch/port", swp, d => d.upl && d.upl.mac ? swLink(d.upl.mac, swp(d)) : nn(swp(d))],
    ["Model", d => d.mn], ["IP", d => ipn(d.ip), d => d.ip], ["Version", d => d.ver]],
  sw: [
    ["Switch", d => d.name, d => [dot(d), d.name]], ["State", hrank, d => health(d)[1]],
    ["Age", d => seenAt(d) ? -seenAt(d) : -1e12, age, 1, "time since the last report"],
    ["Ports", d => d.ports.filter(p => p.up).length, d => `${d.ports.filter(p => p.up).length} / ${d.ports.length}`, 1],
    ["PoE W", d => sum(d.ports, p => p.poe), d => sum(d.ports, p => p.poe).toFixed(1), 1],
    ["Clients", d => d.n, null, 1], loads, ["°C", d => d.temp, null, 1],
    ["Uptime", upt, uptCell, 1], ["Restarts", d => d.rs, restarts, 1, "in the last 24 hours"], ["Model", d => d.mn], ["IP", d => ipn(d.ip), d => d.ip], ["Version", d => d.ver]],
  cl: [
    ["Client", c => c.nm || c.hn || vend(c) || c.m, c => cell(c, c.nm || c.hn || vend(c) || c.m)], ["Identity", c => c.id], ["SSID", c => c.s], ["AP", c => devName(c.ap)],
    ["Band", c => c.b, c => `${c.b}G`], ["Ch.", c => c.ch, null, 1], ["Wi-Fi", c => c.g, null, 1],
    ["Signal", c => c.sig, null, 1, "dBm"], ["Down", c => c.dn, c => bps(c.dn), 1, "current traffic to the client, bit/s"], ["Up", c => c.ul, c => bps(c.ul), 1, "current traffic from the client, bit/s"],
    ["Exp%", c => c.sat, null, 1, "Wi-Fi experience score reported by the AP"],
    ["Uptime", upt, uptCell, 1], ["VLAN", c => c.vl, null, 1], ["IP", c => ipn(c.ip), c => nn(c.ip)], ["MAC", c => c.m]],
  wd: [
    ["Client", cname, c => cell(c, cname(c))], ["Switch/port", wport, c => swLink(c.ap, wport(c))], ["Port name", c => c.pn], ["Type", c => c.ph ? "phone" : null], ["VLAN", c => c.vls.join(", "), null, 1, "untagged first, then tagged (voice)"],
    ["IP", c => ipn(c.ip), c => nn(c.ip)], ["MAC", c => c.m], ["Uptime", upt, uptCell, 1]],
  ev: [
    ["Time", e => e.t, e => typeof e.t === "string" ? e.t : new Date(e.t * 1000).toLocaleTimeString("en-GB")], ["Event", e => e.type, e => EV[e.type] || e.type],
    ["MAC", e => e.m], ["Hostname", e => e.hn], ["Identity", e => e.id], ["AP", e => e.apn], ["SSID", e => e.s], ["Band", e => e.b, e => e.b ? e.b + "G" : "–"], ["Signal", e => e.rssi, null, 1, "dBm"], ["Details", e => e.why], ["IP", e => e.ip]],
};
const EV = { restart: "↻ restart", port_down: "↓ port down", port_up: "↑ port up", port_flap: "⇅ port flapping", port_dev: "+ device on port", port_reset: "↻ port reset", failure: "✕ failed", "soft failure": "! soft failure", success: "connected", association: "associating", sta_leave: "disconnected", sta_roam: "roamed", fixup: "recovered", "dns timeout": "! DNS timeout" };
const DEFSORT = { ap: [3, -1], sw: [0, 1], cl: [0, 1], wd: [1, 1], ev: [0, -1] };
const ipn = ip => ip ? ip.split(".").reduce((a, x) => a * 256 + +x, 0) : null;

const byMac = (x, y) => (x.mac || x.m) < (y.mac || y.m) ? -1 : 1;
function rows() {
  tick = now();         // egy rajzoláson belül mindenkinek ugyanaz a „most”
  const site = $("site").value, q = $("q").value.trim().toLowerCase();
  const okSite = m => !site || (devs.get(m) || {}).site === site;
  let r, text;
  if (tab === "cl" || tab === "wd") { r = [...clients.values()].filter(c => !!c.w === (tab === "wd") && okSite(c.ap) && matches(c, flt)); text = c => [c.m, c.hn, c.v, c.id, c.ip, c.s, c.pn, c.ph ? "phone" : null, c.nm, c.w ? wport(c) : devName(c.ap), c.w ? c.vls.join(" ") : c.vl]; }
  else if (tab === "ev" && found) { r = found.rows.filter(e => !flt || isPort(e)); text = () => []; }
  else if (tab === "ev") { r = events.filter(e => okSite(e.ap) && (!flt || isPort(e))); text = e => [e.m, e.hn, e.id, e.ip, e.s, e.type, EV[e.type], e.why, e.apn]; }
  else { const t = tab === "ap" ? "uap" : "usw"; r = [...devs.values()].filter(d => d.type === t && okSite(d.mac)); text = d => [d.name, d.mac, d.ip, d.model, d.mn, d.ver, swp(d), health(d)[1], ...Object.keys(d.ssid)]; }
  if (q && !(tab === "ev" && found)) r = r.filter(x => q.split(/\s+/).every(w => text(x).some(v => v != null && String(v).toLowerCase().includes(w))));
  const [i, dir] = sort[tab] || DEFSORT[tab], key = COLS[tab][i][1], num = v => v == null || v === "";
  const cmp = (a, b) => num(a) || num(b) ? num(a) - num(b) : dir * (typeof a === "string" ? a.localeCompare(b, undefined, { numeric: true }) : a - b);
  return r.map(x => [key(x), x]).sort(([a, x], [b, y]) => cmp(a, b) || (tab === "ev" ? 0 : byMac(x, y))).map(x => x[1]);     // egyformáknál a MAC dönt, hogy ne cserélődjenek
}

function table(cols, data, onclick, onsort, cur) {
  const h = cols.map((c, i) => el("th", { class: c[3] ? "r" : null, "data-tip": c[4], onclick: onsort && (() => onsort(i)) }, c[0], cur && cur[0] === i ? (cur[1] > 0 ? " ▲" : " ▼") : ""));
  const b = data.map(x => el("tr", { class: onclick && sel && sel === (x.mac || x.m) ? "sel" : null, onclick: onclick && (() => onclick(x)) },
    cols.map(c => { const v = c[2] ? c[2](x) : nn(c[1](x)); return el("td", { class: c[3] ? "r" : null, "data-tip": typeof v === "string" && v.length > 18 ? v : null }, v); })));
  return el("table", {}, el("thead", {}, el("tr", {}, h)), el("tbody", {}, b));
}

// A csempék a navigáció: mindegyik egy nézet, esetleg szűrővel ([mező, érték]); a cím # utáni részében is ott van.
function show(t, f, push = true) {
  tab = t; flt = f || null; found = null; limit = 300; sel = null; dirty = true;
  hideTip();
  $("list").scrollTop = 0;
  getSelection().removeAllRanges();
  if (push) history.pushState(null, "", "#" + [t, ...(flt || [])].map(encodeURIComponent).join("/"));
  render();
}
function fromHash() {
  const [t, k, v] = location.hash.slice(1).split("/").map(decodeURIComponent);
  if (COLS[t]) show(t, ["b", "s", "ph", "port"].includes(k) && v ? [k, v] : null, false);
}
const matches = (x, f) => !f || String(x[f[0]]) === f[1];

const tileEls = new Map();
function tiles() {
  const site = $("site").value, ok = m => !site || (devs.get(m) || {}).site === site;
  const D = [...devs.values()].filter(d => ok(d.mac)), ap = D.filter(d => d.type === "uap"), sw = D.filter(d => d.type === "usw");
  const alive = a => a.filter(d => d.t && health(d)[0] !== "off").length, C = [...clients.values()].filter(c => ok(c.ap)), wl = C.filter(c => !c.w), wd = C.filter(c => c.w);
  const n = (a, ...f) => a.filter(c => matches(c, f)).length;
  // az SSID-k sorrendje ne a kliensszámtól függjön, különben elugranának a kattintás elől
  const on = {};
  for (const d of ap) for (const s in d.ssid) on[s] = (on[s] || 0) + 1;
  const ssids = Object.keys(on).sort((a, b) => on[b] - on[a] || a.localeCompare(b)).slice(0, 8);
  const ev = events.filter(e => ok(e.ap) && e.t > now() - 300), span = ev.length ? Math.max(1, Math.min(5, (now() - ev[0].t) / 60)) : 1;
  const cur = [tab, ...(flt || [])].join("/");
  const T = [["ap", null, `${alive(ap)} / ${ap.length}`, "APs online"], ["sw", null, `${alive(sw)} / ${sw.length}`, "Switches online"], ["cl", null, wl.length, "Wi-Fi clients"],
    ...["2.4", "5", "6"].map(b => ["cl", ["b", b], n(wl, "b", b), b + " GHz"]), ...ssids.map(s => ["cl", ["s", s], n(wl, "s", s), s]),
    ["wd", null, wd.length, "Wired clients"], ...(cur === "wd/ph/true" || wd.some(c => c.ph) ? [["wd", ["ph", "true"], n(wd, "ph", "true"), "Phones"]] : []), ["ev", null, Math.round(ev.length / span), "Events / min"]];
  const box = $("tiles"), keys = [];
  for (const [t, f, v, label] of T) {
    const key = [t, ...(f || [])].join("/");
    let e = tileEls.get(key);
    if (!e) tileEls.set(key, e = el("button", { class: "tile", type: "button", onclick: () => show(t, f) }, el("b"), el("span", {}, label)));
    if (e.firstChild.textContent !== String(v)) e.firstChild.textContent = v;
    e.setAttribute("aria-pressed", String(key === cur || t === "ev" && tab === "ev"));
    keys.push(key);
  }
  if (box.dataset.k !== keys.join("|")) { box.dataset.k = keys.join("|"); box.replaceChildren(...keys.map(k => tileEls.get(k))); }
}

const dl = o => el("dl", {}, Object.entries(o).filter(([, v]) => v != null && v !== "").map(([k, v]) => [el("dt", {}, k), el("dd", {}, v)]));
const portClass = p => "port" + (p.up ? " up" : "") + (p.up && p.sp < 1000 ? " slow" : p.up && p.sp >= 10000 ? " fast" : "") + (p.upl ? " upl" : "") + (p.en ? "" : " dis");
const pname = p => /^SFP[_+ ]*\d+$/i.test(p.name || "") ? null : p.name;       // az "SFP_ 4" csak gyári felirat
const legend = () => el("span", { class: "legend" }, [["port up fast", "10G"], ["port up", "1G / 2.5G"], ["port up slow", "10/100M"], ["port", "no link"], ["port dis", "disabled"], ["port up upl", "uplink", "↑"], ["port up chg", "came up within 1 min"], ["port chg gone", "went down"]]
  .map(([c, t, x]) => el("span", {}, el("span", { class: c }, x || "1"), t)));
// portlistában: a név, vagy ha nincs, a MAC és utána zárójelben a gyártó
const label = c => cname(c) === vend(c) ? c.m : cname(c);
const extra = c => [label(c) === c.m ? vend(c) : null, c.ip && !label(c).includes(c.ip) ? c.ip : null].filter(Boolean);
const portClients = (d, i) => [...(byDev.get(d.mac) || [])].map(m => clients.get(m)).filter(c => c && c.port === i)
  .sort((a, b) => label(a).localeCompare(label(b), undefined, { numeric: true }));

const neighbour = p => devs.get(p.nbm);       // MAC szerint: több eszköznek is lehet ugyanaz a neve

function connected(d, p) {       // mi van a porton, soronként egy eszköz
  const cl = portClients(d, p.i), x = neighbour(p);
  const on = p.nb ? [p.nb + (x ? ` (${x.mn}, ${health(x)[1]}, ${x.n} clients)` : "")]
    : cl.slice(0, 20).map(c => [label(c), ...extra(c), "VLAN " + c.vls.join(", "), label(c).includes(c.m) ? null : c.m].filter(Boolean).join(" · "));
  if (cl.length > 20) on.push(`(and ${cl.length - 20} more)`);
  return on.length ? on : [p.lldp || (p.n ? p.n + " MAC addresses" : null)].filter(Boolean);
}

function portTip(d, p) {
  const on = connected(d, p);
  return [el("b", {}, `${d.name}/${p.i}`, pname(p) ? " – " + pname(p) : ""), dl({
    Link: !p.en ? "disabled" : !p.up ? "no link" : speed(p.sp) + (p.fd ? "" : ", half duplex!") + (p.upl ? ", uplink" : "") + (p.sp < 1000 ? " (slow)" : ""),
    Connected: on.length ? el("div", {}, on.map(t => el("div", {}, t))) : null,
    "Traffic out / in": p.up ? `${bps(p.tx)} / ${bps(p.rx)} bit/s` : null, PoE: p.poe ? p.poe + " W" : null, SFP: p.sfp,
    STP: p.up && p.stp !== "forwarding" ? p.stp : null, Errors: p.err || null, "Link losses": p.ldc || null })];
}

// Port reset: a gomb csak ott van, ahol a szerver engedi (p.rst); mindig rákérdezünk. d.rst: ami éppen folyik a switchen.
const RESET = {
  link: ["Link reset", "The port is turned off, then on again. There is no link for about 15–45 seconds; most DHCP clients then ask for an address again."],
  poe: ["PoE reset", "The power of the port is cut for a few seconds, so the connected device restarts."],
};
function popup(...kids) {
  const box = $("ask");
  box.replaceChildren(...kids);
  if (!box.open) box.showModal();
}
const closeBtn = text => el("button", { type: "button", onclick: () => $("ask").close() }, text);
const note = text => popup(el("p", {}, text), el("div", { class: "btns" }, closeBtn("OK")));
function askReset(d, p, kind) {
  const [name, what] = RESET[kind], on = connected(d, p);
  popup(el("h2", {}, `${name}: ${d.name}/${p.i}`, pname(p) ? " – " + pname(p) : ""), el("p", {}, what),
    dl({ Connected: el("div", {}, on.length ? on.map(t => el("div", {}, t)) : "nothing known") }),
    el("div", { class: "btns" }, closeBtn("Cancel"), el("button", { type: "button", class: "go", onclick: () => {
      $("ask").close();
      if (!live || ws.readyState !== 1) return note("No connection to the server.");
      ws.send(JSON.stringify({ reset: [d.mac, p.i, kind] }));
    } }, name)));
}
const resets = d => p => d.rst && d.rst[0] === p.i ? el("span", { class: "dim" }, RESET[d.rst[1]][0] + "…")
  : p.rst.map(k => el("button", { type: "button", class: "rst", disabled: d.rst ? "" : null, "data-tip": RESET[k][0], onclick: () => askReset(d, p, k) }, k === "poe" ? "PoE" : k));

// Saját tooltip: a böngészőé eltűnik, amikor a panel újrarajzolódik, ez viszont a helyén marad, és frissül is.
let tipKey = null;
function fillTip(port, text) {
  const d = port && devs.get(sel), p = d && d.ports.find(p => p.i === port);
  if (port ? !p : !text) return hideTip();
  $("tip").replaceChildren(...(port ? portTip(d, p) : [text]));
}
function hideTip() { tipKey = null; $("tip").hidden = true; }
function hover(e) {
  if (e.type !== "pointerover") lastActive = Date.now();      // pointerover álló egérnél, újrarajzolás után is jön: frissíti a tooltipet
  const t = e.target.closest && e.target.closest("[data-port],[data-tip]");
  if (!t) return tipKey && hideTip();
  const key = t.dataset.port ? "p" + t.dataset.port : t.dataset.tip, box = $("tip");
  if (key === tipKey) return;
  tipKey = key; box.hidden = false;
  fillTip(+t.dataset.port || null, t.dataset.tip);
  const r = t.getBoundingClientRect(), b = box.getBoundingClientRect();
  box.style.left = Math.max(4, Math.min(r.left, innerWidth - b.width - 8)) + "px";
  box.style.top = (r.bottom + 6 + b.height > innerHeight && r.top > b.height + 6 ? r.top - b.height - 6 : r.bottom + 6) + "px";
}

// Nyitott switch panelnél a szerver kb. 3 mp-enként friss jelentést kér a switchtől; rejtett lapnál vagy fél óra tétlenség után nem.
let watching = null, lastActive = Date.now();
function syncWatch() {
  const w = (devs.get(sel) || {}).type === "usw" && !document.hidden && Date.now() - lastActive < 18e5 ? sel : null;
  if (w !== watching && ws && ws.readyState === 1) { ws.send(JSON.stringify({ watch: w })); watching = w; }
}
const changed = (d, i) => events.some(e => e.port === i && e.ap === d.mac && now() - e.t < 60);

function detail() {
  const box = $("detail"), d = devs.get(sel), c = clients.get(sel);
  box.hidden = !d && !c;
  box.className = d && d.type === "usw" ? "wide" : "";
  if (box.hidden) return /^p\d+$/.test(tipKey || "") ? hideTip() : null;       // a táblázat tooltipje maradjon
  const go = m => () => { sel = m; dirty = true; };
  const out = [el("button", { class: "close", "aria-label": "Close", onclick: go(null) }, "×")];
  if (c) {
    out.push(el("h2", {}, cname(c)), dl({ MAC: c.m, Vendor: c.v, IP: c.ip, Identity: c.id, [c.w ? "Switch/port" : "AP"]: el("a", { onclick: go(c.ap) }, c.w ? wport(c) : devName(c.ap)), "SSID": c.s,
      Band: c.w ? "wired" : `${c.b} GHz, channel ${nn(c.ch)}`, "Wi-Fi": c.g, Signal: c.sig && c.sig + " dBm", "Link rate down / up": c.w ? null : `${link(c.tx)} / ${link(c.rx)} Mbps`,
      "Traffic down / up": c.w ? null : `${bps(c.dn)} / ${bps(c.ul)} bit/s`, Experience: c.sat != null ? c.sat + " %" : null, Uptime: uptLine(c), VLAN: c.w ? c.vls.join(", ") : c.vl, Type: c.ph ? "IP phone" : null, "Port name": c.pn }));
    const ev = events.filter(e => e.m === c.m).slice(-20).reverse();
    if (ev.length) out.push(el("h3", {}, "Events"), table(COLS.ev.filter(c => ["Time", "Event", "AP", "Details"].includes(c[0])), ev));
  } else {
    out.push(el("h2", {}, dot(d), d.name), dl({ State: health(d)[1], "Last inform": health(d)[0] === "off" || !d.t ? [seenText(d), seenAt(d) ? el("span", { class: "dim" }, `  ${dur(now() - seenAt(d))} ago`) : null] : dur(now() - d.t) + (watching === d.mac ? " ago (live)" : ` ago (about every ${d.iv} s)`), Model: d.mn === d.model ? d.model : `${d.mn} (${d.model})`, IP: d.ip, MAC: d.mac, Site: d.site,
      Version: d.ver, Uptime: uptLine(d), "Restarts in 24 h": d.rs ? `${d.rs}, last one ${dur(now() - d.rsl)} ago` : null, "CPU / memory": d.cpu != null ? `${pct(d.cpu)} / ${pct(d.mem)}` : null, Temperature: d.temp && d.temp + " °C",
      "Switch/port": d.upl && (d.upl.mac ? el("a", { onclick: go(d.upl.mac) }, swp(d)) : swp(d)),
      SSID: Object.entries(d.ssid).map(([k, v]) => `${k}: ${v}`).join(", ") }));
    if (d.radios.length) out.push(el("h3", {}, "Radios"), table([["Band", r => r.b + " GHz"], ["Channel", r => r.ch, null, 1], ["Width", r => r.bw, null, 1], ["TX dBm", r => r.pw, null, 1], ["Utilisation %", r => r.cu, r => bar(r.cu, 100), 1], ["Clients", r => r.n, null, 1]], d.radios));
    if (d.ports.length && d.type === "usw") {
      const on = p => {       // eszközönként egy sor; névre kattintva megnyílik
        const x = neighbour(p), cl = p.nb ? [] : portClients(d, p.i), max = 5;
        if (p.nb) return x ? el("a", { onclick: go(x.mac) }, p.nb) : p.nb;
        if (!cl.length) return p.lldp || p.sfp || "–";
        return cl.slice(0, max).map(c => el("div", {}, el("a", { onclick: go(c.m) }, label(c)),
          el("span", { class: "dim" }, extra(c).map(t => "  " + t)))).concat(cl.length > max ? el("div", { class: "dim", "data-port": p.i }, `(and ${cl.length - max} more)`) : []);
      };
      out.push(el("h3", {}, "Ports"), el("div", { class: "ports" }, d.ports.map(p => el("div", { class: portClass(p) + (changed(d, p.i) ? p.up ? " chg" : " chg gone" : ""), "data-port": p.i }, (p.upl ? "↑" : "") + p.i))));
      const pe = events.filter(e => e.port && e.ap === d.mac).slice(-8).reverse();
      if (pe.length) out.push(el("div", { class: "pevents" }, pe.map(e => el("div", { class: now() - e.t < 60 ? "new" : null }, `${new Date(e.t * 1000).toLocaleTimeString("en-GB")}  ${e.hn}  ${e.why}`))));
      out.push(table([["#", p => p.i, null, 1], ["Name", pname], ["Link", p => p.sp, p => (p.upl ? "↑ " : "") + speed(p.sp) + (p.up && !p.fd ? " half!" : "")], ["Connected", p => p.nb, on], ["Out", p => p.tx, p => bps(p.tx), 1], ["In", p => p.rx, p => bps(p.rx), 1],
        ["PoE W", p => p.poe, null, 1], ["MAC", p => p.n, null, 1], ["Errors", p => p.err, null, 1], ["Reset", null, resets(d)]],
        d.ports.filter(p => p.up || p.rst.length || d.rst && d.rst[0] === p.i)));
    }
    const cl = [...(byDev.get(d.mac) || [])].map(m => clients.get(m)).filter(Boolean).sort((a, b) => cname(a).localeCompare(cname(b), undefined, { numeric: true }) || byMac(a, b));
    if (cl.length) out.push(el("h3", {}, `Clients (${cl.length})`), table([["Client", cname, c => el("a", { onclick: go(c.m) }, cname(c))], ...(d.type === "usw" ? [["Port", c => c.port, null, 1], ["Port name", c => c.pn], ["VLAN", c => c.vls.join(", ")], ["IP", c => c.ip], ["MAC", c => c.m]] : [["SSID", c => c.s], ["Band", c => c.b], ["Signal", c => c.sig, null, 1], ["Down", c => c.dn, c => bps(c.dn), 1], ["Up", c => c.ul, c => bps(c.ul), 1], ["IP", c => c.ip]])], cl));
  }
  const y = box.scrollTop;
  box.replaceChildren(...out);
  box.scrollTop = y;
  if (tipKey && tipKey[0] === "p" && +tipKey.slice(1)) fillTip(+tipKey.slice(1));
}

const showX = () => { $("qx").hidden = !$("q").value && !(tab === "ev" && found); };

function render() {
  syncWatch(); showX();
  if (document.hidden || String(getSelection())) return;      // kijeloles kozben ne irjuk felul a tablat
  dirty = false;
  const sites = [...new Set([...devs.values()].map(d => d.site).filter(Boolean))].sort(), s = $("site");
  if (s.dataset.k !== sites.join("|")) {
    const v = s.value;
    s.dataset.k = sites.join("|"); s.hidden = sites.length < 2;
    s.replaceChildren(el("option", { value: "" }, "all sites"), ...sites.map(x => el("option", { value: x }, x)));
    s.value = sites.includes(v) ? v : "";
  }
  tiles();
  const r = rows(), cur = sort[tab] || DEFSORT[tab], box = $("list"), y = box.scrollTop, x = box.scrollLeft;
  // amire a csempe szűr, az minden sorban ugyanaz lenne: azt az oszlopot nem mutatjuk
  const all = COLS[tab], noId = flt && flt[0] === "s" && status.eap && !status.eap.includes(flt[1]);     // 802.1X nélkül nincs azonosító
  const ports = tab === "ev" && flt, skip = ports ? ["Identity", "AP", "SSID", "Band", "Signal"] : !flt ? [] : [{ s: "SSID", b: "Band", ph: "Type" }[flt[0]], noId ? "Identity" : null];
  const idx = all.map((c, i) => i).filter(i => !skip.includes(all[i][0])), cols = idx.map(i => ports && all[i][0] === "Hostname" ? ["Switch/port", ...all[i].slice(1)] : all[i]);
  const t = table(cols, r.slice(0, limit), v => { const m = v.mac || v.m; sel = sel === m ? null : m; dirty = true; render(); },
    k => { const i = idx[k]; sort[tab] = [i, cur[0] === i ? -cur[1] : all[i][3] || all[i][4] ? -1 : 1]; dirty = true; render(); }, [idx.indexOf(cur[0]), cur[1]]);
  box.dataset.tab = tab;
  box.replaceChildren(t);
  $("count").textContent = r.length + (r.length === 1 ? " row" : " rows");
  if (r.length > limit) box.append(el("div", { class: "more" }, `Showing ${limit} of ${r.length} rows. `, el("a", { onclick: () => { limit += 1000; dirty = true; render(); } }, "Show more")));
  else if (!r.length) box.append(el("div", { class: "more" }, $("q").value || flt ? "Nothing found." : "No data yet; the first reports arrive within 1–2 minutes."));
  if (tab === "ev" && found) box.prepend(el("div", { class: "more" }, found.busy ? `Searching for “${found.q}”…` : found.error ? found.error + ". " : `Log search “${found.q}”, ${found.days > 1 ? found.days + " days" : "today"}: ${found.rows.length} events${found.more ? " (latest only)" : ""}. `,
    el("a", { onclick: () => { found = null; dirty = true; render(); } }, "Back to live events")));
  $("find").hidden = tab !== "ev"; $("ports").checked = !!ports;
  box.scrollTop = y; box.scrollLeft = x;
  detail();
  const f = o => Object.entries(o || {}).filter(([, v]) => v).map(([k, v]) => `${k.replace("_", " ")}: ${v}`).join("  ·  ");
  const sw = (devs.get(sel) || {}).type === "usw";
  $("foot").replaceChildren(el("span", {}, "Proxy – " + f(status.proxy)), ...(sw ? [legend()] : []));
}

const isPort = e => /^port_/.test(e.type);
function trim(a) {      // portváltozásból az utolsó 300, minden másból az utolsó 1000 marad
  if (a.length < 1400) return a;
  const keep = new Set([...a.filter(isPort).slice(-300), ...a.filter(e => !isPort(e)).slice(-1000)]);
  return a.filter(e => keep.has(e));
}

function apply(m) {
  skew = m.now - Date.now() / 1000;
  lastMsg = Date.now();
  if (m.full) { devs.clear(); clients.clear(); byDev.clear(); events = []; }
  for (const { d, c } of m.devs || []) {
    devs.set(d.mac, d);
    for (const k of byDev.get(d.mac) || []) if ((clients.get(k) || {}).ap === d.mac) clients.delete(k);
    byDev.set(d.mac, new Set(c.map(x => x.m)));
    for (const x of c) clients.set(x.m, x);
  }
  if (m.found) return gotFound(m);
  if (m.note) return note(m.note);
  if (m.events) events = trim(events.concat(m.events));
  if (m.status) status = m.status;
  dirty = true;
  if (watching && (m.devs || []).some(x => x.d.mac === watching) && !held) render();       // élő követésnél ne várjon a következő mp-re
}

function search() {
  const q = $("q").value.trim();
  if (!q && !flt || !ws || ws.readyState !== 1) return $("q").focus();
  found = { q: q || "all switch ports", days: +$("days").value, rows: [], busy: true };
  ws.send(JSON.stringify({ find: (q + (flt ? " port_" : "")).trim(), days: found.days }));
  dirty = true; render();
}
function gotFound(m) {
  const v = x => x === "-" ? null : x;
  found = { q: m.q.replace(/ ?port_$/, "") || "all switch ports", days: m.days, more: m.more, error: m.error, rows: m.found.map(r => { const [t, type, m, hn, id, ip, s, b, apn, rssi, why] = r.map(v); return { t, type, m, hn, id, ip, s, b, apn, rssi: rssi && +rssi, why }; }) };
  dirty = true;
}

let tried = 0;          // az utolsó kapcsolódás ideje
function connect() {
  const s = ws = new WebSocket(location.origin.replace(/^http/, "ws") + "/ws");
  tried = Date.now(); watching = null;
  if (found && found.busy) found = null;        // a régi kapcsolaton kért keresésre már nem jön válasz
  s.onmessage = e => { if (s === ws) { live = true; apply(JSON.parse(e.data)); } };
  s.onclose = () => { if (s === ws) { live = false; setTimeout(() => { if (s === ws) connect(); }, 2000); } };
}
$("q").addEventListener("input", () => { limit = 300; showX(); render(); });
$("qx").addEventListener("click", () => { $("q").value = ""; found = null; limit = 300; hideTip(); showX(); render(); $("q").focus(); });
$("q").addEventListener("keydown", e => { if (e.key === "Enter" && tab === "ev") search(); });
$("go").addEventListener("click", search);
$("ports").addEventListener("change", e => {
  flt = e.target.checked ? ["port", "1"] : null;
  history.replaceState(null, "", flt ? "#ev/port/1" : "#ev");
  dirty = true;
  if (found) search(); else render();
});
$("site").addEventListener("change", render);
addEventListener("popstate", fromHash);
for (const t of ["pointermove", "pointerdown", "pointerover"]) document.addEventListener(t, hover);
document.documentElement.addEventListener("pointerleave", hideTip);
for (const t of ["wheel", "touchmove"]) document.addEventListener(t, hideTip, { passive: true });     // scroll nem jó: az újrarajzolás is kiváltja
// lenyomott egérgomb alatt nem rajzoljuk újra a táblát, különben elveszne a kattintás
let held = false;
addEventListener("pointerdown", () => { held = true; }, true);
for (const t of ["pointerup", "pointercancel", "blur"]) addEventListener(t, () => setTimeout(() => { held = false; }, 50), true);
document.addEventListener("visibilitychange", render);
document.addEventListener("keydown", e => { if (e.key === "Escape" && sel && !$("ask").open) { sel = null; render(); } });
setInterval(() => {
  const ok = live && Date.now() - lastMsg < 15000;
  $("conn").textContent = ok ? "● live" : "○ no connection to the server, retrying…";
  // némán megszakadt kapcsolatnál (tűzfal, VPN, alvó gép) nincs onclose; a szerver legalább 5 mp-enként küld valamit
  if (!ok && Date.now() - Math.max(lastMsg, tried) > 15000) { const old = ws; live = false; connect(); old.close(); }
  if (!held && (dirty || Date.now() % 5000 < 1000)) render();
}, 1000);
fromHash();
connect();
