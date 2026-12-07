#!/usr/bin/env python3
"""
WiFiWatch - admin dashboard for YOUR hotspot: see who is connected, track usage, block devices and apps,
limit speed, require registration, cap the number of people. Only use it on a network you own.

  Linux hotspot (real blocking):
      sudo nmcli device wifi hotspot ifname wlan0 ssid MyHotspot password 12345678
      sudo python3 wifiwatch.py
  It finds the hotspot's own address (for example 10.42.0.1), serves the dashboard there and prints an admin
  password. Open http://<that address>:8080 from any device connected to the hotspot.

  Windows hotspot (Settings > Network > Mobile hotspot), in an Administrator PowerShell:
      py -m pip install pydivert
      py wifiwatch.py

  Hotspot on a Linux/OpenWrt router:   python3 wifiwatch.py --router root@192.168.1.1
Needs only Python 3.8+ (standard library).
"""
import argparse, urllib.parse, base64, copy, hashlib, hmac, random, secrets, ipaddress, json, os, platform, re, shlex, shutil, socket, subprocess, threading, time, uuid
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
INDEX = os.path.join(HERE, "index.html")
DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wifiwatch_data.json")
OS = platform.system()
MAC_RE = re.compile(r"(?:[0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2}")
IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
OUI = {"b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi", "08:00:27": "VirtualBox",
       "00:50:56": "VMware", "3c:5a:b4": "Google", "00:17:88": "Philips Hue", "18:b4:30": "Nest"}
lock = threading.RLock()
cond = threading.Condition(lock)
DEF_SEGS = {"Trusted": {"lan": "all", "filter": "off", "down": 0, "up": 0}, "Kids": {"lan": "segment", "filter": "family", "down": 0, "up": 0},
            "Guests": {"lan": "none", "filter": "malware", "down": 10, "up": 5}, "IoT": {"lan": "none", "filter": "off", "down": 0, "up": 0}}
DNS_FILTER = {"malware": "1.1.1.2", "family": "1.1.1.3"}  # Cloudflare: malware / malware + adult
S = {"devices": {}, "events": [], "last_scan": 0, "scanning": False, "ver": 0, "enforced": False, "strict": False, "segments": copy.deepcopy(DEF_SEGS), "hist": [], "cap": {"max": 0, "down": 0, "up": 0}, "slots": {}}
PREV = {}
CFG = {}


def run(cmd, timeout=15):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.stdout + p.stderr, p.returncode
    except Exception as e:
        return str(e), 1


def norm(m):
    return ":".join(p.zfill(2) for p in re.split(r"[:-]", m.lower()))


def vendor(mac):
    if int(mac[:2], 16) & 2:
        return "Private/random MAC"
    return OUI.get(mac[:8], "Unknown")


def save():
    if CFG.get("demo"):
        return
    with lock:
        try:
            with open(DB, "w") as f:
                json.dump({"devices": S["devices"], "events": S["events"], "strict": S["strict"], "segments": S["segments"], "cap": S["cap"], "slots": S["slots"]}, f)
        except OSError:
            pass


def bump():
    with cond:
        S["ver"] += 1
        cond.notify_all()


def event(mac, kind, text):
    S["events"].insert(0, {"t": time.time(), "mac": mac, "kind": kind, "text": text})
    del S["events"][300:]
    bump()


def can_enforce():
    return CFG.get("mode", "none") != "none" or bool(CFG.get("demo"))


def is_held(d):
    """Registration required and this device is not registered (the computer running WiFiWatch and the gateway are exempt)."""
    return bool(S["strict"] and not d.get("registered") and not d.get("self") and not d.get("system"))


def eff(d):
    """(lan access, content filter) for a device: its own filter setting, else its segment's."""
    seg = S["segments"].get(d.get("segment")) or S["segments"]["Trusted"]
    f = d.get("filter") or "inherit"
    return seg["lan"], (seg["filter"] if f == "inherit" else f)


def exempt(d):
    return bool(d.get("self") or d.get("system"))


def is_full(d):
    """Hotspot is full and this device has no seat (it can join the WiFi but gets no internet)."""
    return bool(int(S["cap"].get("max") or 0) > 0 and not exempt(d) and not d["blocked"] and not is_held(d)
                and not is_over(d) and d["mac"] not in S["slots"])


def share_n():
    """How many devices currently share the hotspot speed."""
    return max(1, sum(1 for d in S["devices"].values() if d["online"] and not exempt(d) and not d["blocked"]
                      and not is_held(d) and not is_over(d) and not is_full(d)))


def eff_limit(d):
    """Speed limit in Mbps: the device's own limit, else its segment's, else its share of the hotspot total."""
    own = d.get("limit") or {}
    if any(own.values()):
        return own
    seg = S["segments"].get(d.get("segment")) or S["segments"]["Trusted"]
    lim = {"down": seg.get("down", 0), "up": seg.get("up", 0)}
    if any(lim.values()):
        return lim
    c = S["cap"]
    if c.get("down") or c.get("up"):
        n = share_n()
        return {"down": round(c["down"] / n, 2) if c.get("down") else 0, "up": round(c["up"] / n, 2) if c.get("up") else 0}
    return lim


def update_slots(now):
    """Seats: first come, first served. Reserved devices keep a seat; a seat is held 2 minutes after a device leaves."""
    cap, devs = int(S["cap"].get("max") or 0), S["devices"]
    if cap <= 0:
        S["slots"] = {}
        return
    ok = lambda d: not exempt(d) and not d["blocked"] and not is_held(d) and not is_over(d)
    slots = {m: t for m, t in S["slots"].items() if m in devs and ok(devs[m])
             and (devs[m].get("vip") or devs[m]["online"] or now - devs[m]["last_seen"] <= 120)}
    want = sorted((d for d in devs.values() if ok(d) and (d.get("vip") or d["online"])),
                  key=lambda d: (not d.get("vip"), not d.get("registered"), d.get("joined", 0)))
    for d in want:
        if d["mac"] in slots:
            continue
        if len(slots) >= cap and d.get("vip"):  # a reserved seat bumps the newest non-reserved guest
            guests = sorted((m for m in slots if not devs[m].get("vip")), key=lambda m: -slots[m])
            if guests:
                del slots[guests[0]]
        if len(slots) < cap:
            slots[d["mac"]] = now
    while len(slots) > cap:
        del slots[max(slots, key=lambda m: (not devs[m].get("vip"), slots[m]))]
    S["slots"] = slots


def cap_changed():
    """True when seats or the number of devices sharing the speed changed, so rules must be rebuilt."""
    sig = (tuple(sorted(S["slots"])), tuple(sorted(m for m, d in S["devices"].items() if d["online"] and not exempt(d))))
    changed = sig != S.get("cap_sig")
    S["cap_sig"] = sig
    c = S["cap"]
    return bool(changed and (c.get("max") or c.get("down") or c.get("up")))


def is_over(d):
    """Daily data limit reached (download + upload since midnight)."""
    q = float(d.get("quota") or 0)
    return bool(q > 0 and not d.get("self") and not d.get("system") and d.get("day_rx", 0) + d.get("day_tx", 0) >= q * 1e9)


def mbps(v):
    try:
        return max(0.0, min(1000.0, float(v or 0)))
    except (TypeError, ValueError):
        return 0.0


def gateways():
    out, _ = run(["ip", "route", "show", "default"]) if OS == "Linux" and shutil.which("ip") else run(["route", "-n", "get", "default"])
    g = set(re.findall(r"(?:via|gateway:)\s+(\d+\.\d+\.\d+\.\d+)", out))
    if CFG.get("router"):
        g.add(CFG["router"].split("@")[-1])
    return g


def label(d):
    return d.get("name") or d.get("host") or d["ip"] or d["mac"]


# ---------- scanning ----------
HOTSPOT_IPS = ("10.42.0.1", "192.168.137.1", "192.168.2.1", "192.168.43.1", "192.168.12.1", "172.20.10.1")


def local_ips():
    """This computer's IPv4 addresses as (interface, ip, prefix)."""
    res = []
    if OS == "Linux" and shutil.which("ip"):
        out, _ = run(["ip", "-o", "-4", "addr", "show"])
        res = [(m.group(1), m.group(2), int(m.group(3))) for m in re.finditer(r"^\d+:\s+(\S+)\s+inet (\d+\.\d+\.\d+\.\d+)/(\d+)", out, re.M)]
    else:
        out, _ = run(["ipconfig"] if OS == "Windows" else ["ifconfig"])
        res = [("", ip, 24) for ip in IP_RE.findall(out)]
    return res


def find_hotspot():
    """The hotspot's own address: --hotspot-ip, else a WiFi interface in access-point mode, else a well-known hotspot address."""
    ips, want = local_ips(), CFG.get("hotspot_ip")
    if want:
        return next(((i, ip, p) for i, ip, p in ips if ip == want), ("", want, 24))
    ap = set()
    if OS == "Linux" and shutil.which("iw"):
        out, _ = run(["iw", "dev"])
        for blk in re.split(r"\n\s*Interface\s+", out)[1:]:
            if re.search(r"type AP\b", blk):
                ap.add(blk.split()[0])
    return next(((i, ip, p) for i, ip, p in ips if i in ap), None) or next(((i, ip, p) for i, ip, p in ips if ip in HOTSPOT_IPS), None)


def local_net():
    hs = CFG.get("hs")
    if hs:  # watch the hotspot's own network, not the one the hotspot gets its internet from
        net = ipaddress.ip_network(CFG.get("subnet") or f"{hs[1]}/{hs[2] if hs[2] >= 22 else 24}", strict=False)
        return net, hs[1]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))  # no packet is sent
        ip = s.getsockname()[0]
    except OSError:
        ip = "127.0.0.1"
    finally:
        s.close()
    net = ipaddress.ip_network(CFG.get("subnet") or f"{ip}/24", strict=False)
    return net, ip


def ping(ip):
    if OS == "Windows":
        cmd = ["ping", "-n", "1", "-w", "800", ip]
    elif OS == "Darwin":
        cmd = ["ping", "-c", "1", "-W", "800", ip]
    else:
        cmd = ["ping", "-c", "1", "-W", "1", ip]
    run(cmd, 4)


def neighbors(net):
    if OS == "Linux" and shutil.which("ip"):
        out, _ = run(["ip", "neigh"])
    else:
        out, ps_rc = ("", 1)
        if OS == "Windows":  # like Linux: only count devices whose address the system just confirmed
            out, ps_rc = run(["powershell", "-NoProfile", "-Command",
                              "Get-NetNeighbor -AddressFamily IPv4 | ForEach-Object { \"$($_.IPAddress) $($_.LinkLayerAddress) $($_.State)\" }"])
        if ps_rc or not out.strip():
            out, ps_rc = run(["arp", "-a"] if OS == "Windows" else ["arp", "-an"])
            ps_rc = 1
    found = {}
    use_ip = (OS == "Linux" and shutil.which("ip")) or (OS == "Windows" and not ps_rc)
    for line in out.splitlines():
        if re.search(r"FAILED|INCOMPLETE", line, re.I):
            continue
        if use_ip and not re.search(r"\b(REACHABLE|PERMANENT)\b", line, re.I):
            continue
        ip, mac = IP_RE.search(line), MAC_RE.search(line)
        if not (ip and mac):
            continue
        try:
            if ipaddress.ip_address(ip.group(1)) not in net:
                continue
        except ValueError:
            continue
        m = norm(mac.group(0))
        if int(m[:2], 16) & 1:  # multicast/broadcast
            continue
        found[m] = ip.group(1)
    return found


def resolve(mac, ip):
    try:
        host = socket.gethostbyaddr(ip)[0].split(".")[0]
    except Exception:
        host = ""
    with lock:
        if mac in S["devices"]:
            S["devices"][mac]["host"] = host


def scan_once(full=True):
    if S["scanning"]:
        return
    S["scanning"] = True
    try:
        net, my_ip = local_net()
        hosts = [str(h) for h in net.hosts()][:1024] if full else [d["ip"] for d in list(S["devices"].values())]
        with ThreadPoolExecutor(64) as ex:
            list(ex.map(ping, hosts))
        seen = neighbors(net)
        me = norm(":".join(f"{(uuid.getnode() >> s) & 0xff:02x}" for s in range(40, -1, -8)))
        me = CFG.get("hs_mac") or me
        seen[me] = my_ip
        S["my_ip"] = my_ip
        now = time.time()
        need_apply, gw = False, gateways()
        with lock:
            for mac, ip in seen.items():
                d = S["devices"].get(mac)
                if d is None:
                    d = S["devices"][mac] = {"mac": mac, "ip": ip, "name": "", "host": "", "vendor": vendor(mac),
                                             "first_seen": now, "last_seen": now, "online": False, "blocked": False,
                                             "self": mac == me, "apps": [], "registered": False, "owner": "", "limit": {}, "rx": 0, "tx": 0, "segment": "Trusted", "filter": "inherit", "sites": [], "quota": 0, "day": "", "day_rx": 0, "day_tx": 0, "vip": False, "joined": now}
                    event(mac, "new", f"New device joined ({ip})" + (", held: not registered" if S["strict"] else ""))
                    need_apply = need_apply or S["strict"]
                    threading.Thread(target=resolve, args=(mac, ip), daemon=True).start()
                elif not d["online"]:
                    event(mac, "join", f"{label(d)} connected ({ip})")
                if not d.get("host"):
                    threading.Thread(target=resolve, args=(mac, ip), daemon=True).start()
                if d["ip"] != ip and CFG["mode"] != "none":
                    need_apply = True
                if not d["online"]:
                    d["joined"] = now
                d.update(ip=ip, last_seen=now, online=True, miss=0, system=ip in gw)
            for mac, d in S["devices"].items():
                if mac not in seen and d["online"]:
                    d["miss"] = d.get("miss", 0) + 1
                    if d["miss"] >= 2:  # two misses in a row, so one lost ping does not flap
                        d["online"] = False
                        event(mac, "leave", f"{label(d)} disconnected")
            update_slots(now)
            need_apply = need_apply or cap_changed()
            S["last_scan"] = now
            S["subnet"] = str(net)
        if need_apply and CFG["mode"] != "none":
            apply_rules()
        bump()
        save()
    finally:
        S["scanning"] = False


def scan_loop():
    n = 0
    while True:
        try:
            scan_once(full=(n % 10 == 0))  # quick check every few seconds, full sweep every 10th
            if n % 10 == 0 and CFG["mode"] != "none":
                verify_rules()
            if n % 20 == 5 and CFG["mode"] != "none" and resolve_apps():
                apply_rules()
        except Exception as e:
            print("scan error:", e)
        n += 1
        time.sleep(CFG["interval"])


# ---------- blocking ----------
# Per-app blocking matches the website name (TLS SNI / HTTP Host) of traffic from one device.
APPS = {
    "YouTube": ["youtube.com", "youtu.be", "youtube-nocookie.com", "youtubekids.com", "googlevideo.com", "ytimg.com", "ggpht.com",
                "youtubei.googleapis.com", "youtube.googleapis.com"],
    "Google": ["google.com", "google.co.id", "gmail.com", "googlemail.com", "googleusercontent.com", "gstatic.com", "googleapis.com",
               "gvt1.com", "gvt2.com", "withgoogle.com", "goo.gl", "g.co"],
    "Netflix": ["netflix.com", "netflix.net", "nflxvideo.net", "nflximg.net", "nflximg.com", "nflxext.com", "nflxso.net", "nflxsearch.net"],
    "WhatsApp": ["whatsapp.net", "whatsapp.com", "wa.me", "whatsapp.biz"],
    "Instagram": ["instagram.com", "cdninstagram.com", "instagr.am", "ig.me", "fbcdn.net"],
    "Facebook": ["facebook.com", "facebook.net", "fb.com", "fb.me", "fbcdn.net", "fbsbx.com", "messenger.com"],
    "TikTok": ["tiktok.com", "tiktokv.com", "tiktokv.us", "tiktokcdn.com", "tiktokcdn-us.com", "tiktokcdn-eu.com", "tiktokw.us", "tik-tokapi.com",
               "byteoversea.com", "ibytedtos.com", "ibyteimg.com", "byteimg.com", "muscdn.com", "musical.ly", "snssdk.com", "sgsnssdk.com",
               "bytedance.com", "bytedance.net"],
    "X / Twitter": ["twitter.com", "x.com", "t.co", "twimg.com", "twttr.com", "pscp.tv"],
    "Telegram": ["telegram.org", "telegram.me", "telegram.dog", "t.me", "telesco.pe", "telegra.ph", "tdesktop.com", "cdn-telegram.org"],
    "Discord": ["discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", "discordcdn.com", "discord.new", "dis.gd"],
    "Spotify": ["spotify.com", "scdn.co", "spotifycdn.com", "spotifycdn.net", "spoti.fi", "pscdn.co", "tospotify.com", "spotilocal.com"],
    "Roblox": ["roblox.com", "rbxcdn.com", "robloxlabs.com", "roblox.link"],
    "Steam": ["steampowered.com", "steamcontent.com", "steamstatic.com", "steamcommunity.com", "valvesoftware.com"],
}
# Never blocked by an app rule: the checks phones use to decide the WiFi is working (blocking them makes the phone drop the WiFi).
ALWAYS_ALLOW = ["connectivitycheck.gstatic.com", "connectivitycheck.android.com", "clients3.google.com", "captive.apple.com",
                "msftconnecttest.com", "detectportal.firefox.com"]
# Encrypted-DNS servers: blocked while a device has app rules, so its lookups stay visible and blockable.
DOH_HOSTS = ["dns.google", "cloudflare-dns.com", "one.one.one.one", "dns.quad9.net", "doh.opendns.com", "dns.adguard.com",
             "dns.nextdns.io", "doh.cleanbrowsing.org"]
# WhatsApp and Telegram chat do not show a website name, so they are also blocked by address.
APP_HOSTS = {"WhatsApp": ["g.whatsapp.net", "c.whatsapp.net", "v.whatsapp.net", "e1.whatsapp.net", "e2.whatsapp.net", "e3.whatsapp.net",
                          "web.whatsapp.com", "mmg.whatsapp.net", "media.fcgk1-1.fna.whatsapp.net", "pps.whatsapp.net", "static.whatsapp.net"]}
META_NETS = ["31.13.24.0/21", "31.13.64.0/18", "45.64.40.0/22", "66.220.144.0/20", "69.63.176.0/20", "69.171.224.0/19", "74.119.76.0/22",
             "102.132.96.0/20", "103.4.96.0/22", "129.134.0.0/16", "157.240.0.0/16", "173.252.64.0/18", "179.60.192.0/22",
             "185.60.216.0/22", "185.89.218.0/23", "204.15.20.0/22"]  # Meta (WhatsApp, Facebook, Instagram) server ranges
APP_NETS = {"WhatsApp": META_NETS, "Roblox": ["128.116.0.0/17"], "Telegram": ["149.154.160.0/20", "91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22", "91.108.56.0/22", "185.76.151.0/24"]}
APP_IPS = {}  # addresses found by resolve_apps()


def app_ips(d):
    return sorted(set().union(*[APP_IPS.get(a, set()) for a in d.get("apps") or []]))


def app_nets(d):
    return [c for a in d.get("apps") or [] for c in APP_NETS.get(a, [])]


def resolve_apps():
    """Look up the current addresses of apps listed in APP_HOSTS. True if something new was found."""
    with lock:
        wanted = {a for d in S["devices"].values() for a in (d.get("apps") or []) if a in APP_HOSTS}
    changed = False
    for app in wanted:
        found = set()
        for h in APP_HOSTS[app]:
            try:
                found |= {x[4][0] for x in socket.getaddrinfo(h, None, socket.AF_INET)}
            except OSError:
                pass
        new = APP_IPS.get(app, set()) | found  # keep old addresses too: these services rotate between a few
        if len(new) > 400:
            new = found
        if new != APP_IPS.get(app):
            APP_IPS[app], changed = new, True
    return changed


CHAIN, NAT = "WIFIWATCH", "WIFIWATCH_NAT"


def build_script(devs):
    pre = [f"iptables -N {CHAIN} 2>/dev/null", f"iptables -F {CHAIN}"]
    pre += [f"iptables -C {c} -j {CHAIN} 2>/dev/null || iptables -I {c} 1 -j {CHAIN}" for c in ("FORWARD", "INPUT")]
    pre += [f"iptables -t nat -N {NAT} 2>/dev/null", f"iptables -t nat -F {NAT}",
            f"iptables -t nat -C PREROUTING -j {NAT} 2>/dev/null || iptables -t nat -I PREROUTING 1 -j {NAT}"]
    adds, nat, ct = [], [], []
    A, N = ["-A", CHAIN], ["-A", NAT]
    subnet = S.get("subnet")
    safe = sorted(gateways() | ({S["my_ip"]} if S.get("my_ip") else set()))  # always reachable: gateway / this machine
    peers_of = {}
    for d in devs:
        peers_of.setdefault(d.get("segment") or "Trusted", []).append(d["ip"])
    seg_on = False
    for d in devs:
        if d.get("self") or d.get("system"):
            continue
        mac, ip = d["mac"], d["ip"]
        who = ["-m", "mac", "--mac-source", mac]
        kill = f"conntrack -D -s {ip} 2>/dev/null; conntrack -D -d {ip} 2>/dev/null"  # cut live connections
        if d["blocked"] or is_held(d) or is_over(d) or is_full(d):
            adds.append(A + who + ["-j", "DROP"])
            ct.append(kill)
            continue
        lan, flt = eff(d)
        adds += [A + who, A + ["-d", ip]]  # no target: these only count upload / download bytes
        lim, h = eff_limit(d), hashlib.md5(mac.encode()).hexdigest()[:8]
        for key, tag, match, hmode in (("up", "u", who, "srcip"), ("down", "d", ["-d", ip], "dstip")):
            mbps = float(lim.get(key) or 0)
            if mbps > 0:  # policing: packets above the rate are dropped, TCP slows down
                k = max(1, int(mbps * 122))
                adds.append(A + match + ["-m", "hashlimit", "--hashlimit-above", f"{k}kb/s", "--hashlimit-burst", str(max(20000, k * 1024)),
                                         "--hashlimit-mode", hmode, "--hashlimit-name", tag + h, "-j", "DROP"])
        if flt in DNS_FILTER:  # content moderation: force this device's DNS to a filtering resolver, block DNS-over-TLS
            for proto in ("udp", "tcp"):
                nat.append(N + ["-p", proto, "--dport", "53"] + who + ["-j", "DNAT", "--to-destination", DNS_FILTER[flt] + ":53"])
                adds.append(A + ["-p", proto, "--dport", "853"] + who + ["-j", "DROP"])
        if d.get("apps") and d.get("only"):
            # "Allow only" mode: RETURN lets matching traffic continue to the normal firewall rules, everything else is dropped
            adds += [A + who + ["-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "RETURN"],
                     A + ["-p", "udp", "-m", "multiport", "--dports", "53,67,68,123"] + who + ["-j", "RETURN"],
                     A + ["-p", "tcp", "--dport", "53"] + who + ["-j", "RETURN"],
                     A + ["-p", "icmp"] + who + ["-j", "RETURN"]]
            for app in d["apps"]:
                for dom in APPS.get(app, []):
                    adds.append(A + ["-p", "tcp", "-m", "multiport", "--dports", "80,443"] + who +
                                ["-m", "string", "--string", dom, "--algo", "bm", "-j", "RETURN"])
            adds.append(A + who + ["-j", "DROP"])
            ct.append(kill)
            continue
        doms = [dom for app in d.get("apps") or [] for dom in APPS.get(app, [])] + list(d.get("sites") or [])
        if doms:
            # QUIC (udp/443) hides the site name, so drop it to force apps back to TCP
            adds.append(A + ["-p", "udp", "--dport", "443"] + who + ["-j", "DROP"])
            for dom in ALWAYS_ALLOW:
                adds.append(A + ["-p", "tcp", "-m", "multiport", "--dports", "80,443"] + who +
                            ["-m", "string", "--string", dom, "--algo", "bm", "-j", "RETURN"])
            for dom in [x for x in doms if len(x) >= 8]:  # a substring match on "x.com" would also hit "netflix.com"
                adds.append(A + ["-p", "tcp", "-m", "multiport", "--dports", "80,443"] + who +
                            ["-m", "string", "--string", dom, "--algo", "bm", "-j", "DROP"])
            for target in app_ips(d) + app_nets(d):
                adds.append(A + who + ["-d", target, "-j", "DROP"])
            ct.append(kill)
        if lan != "all" and subnet:  # segmentation: keep this device away from the rest of the LAN
            keep = safe + ([p for p in peers_of.get(d.get("segment") or "Trusted", []) if p != ip] if lan == "segment" else [])
            adds += [A + who + ["-d", x, "-j", "RETURN"] for x in keep]
            adds.append(A + who + ["-d", subnet, "-j", "DROP"])
            seg_on = True
    if seg_on:  # needed so traffic between devices on the same bridge passes through iptables
        pre.append("modprobe br_netfilter 2>/dev/null; sysctl -qw net.bridge.bridge-nf-call-iptables=1 2>/dev/null")
    rules = " && ".join(["iptables " + shlex.join(x) for x in adds] + ["iptables -t nat " + shlex.join(x) for x in nat]) or "true"
    return "; ".join(pre) + f"; ({rules}); rc=$?; " + "; ".join(ct + ["true"]) + "; exit $rc", len(adds), len(nat)


def sh(script, timeout=30):
    if CFG["mode"] == "router":
        return run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", CFG["router"], script], timeout)
    return run(["sh", "-c", script], timeout)


def check(n, nn):
    """Ask the firewall itself: jumps exist and exactly the expected number of rules are loaded."""
    cmd = f"iptables -C FORWARD -j {CHAIN} && iptables -C INPUT -j {CHAIN} && iptables -S {CHAIN}"
    if nn:
        cmd += f" && echo --- && iptables -t nat -C PREROUTING -j {NAT} && iptables -t nat -S {NAT}"
    out, rc = sh(cmd, 15)
    if rc:
        return False
    f, _, nt = out.partition("---")
    return sum(l.startswith(f"-A {CHAIN} ") for l in f.splitlines()) == n and (not nn or sum(l.startswith(f"-A {NAT} ") for l in nt.splitlines()) == nn)


def apply_rules():
    """Rebuild the firewall chain from the current state, then verify it is really loaded."""
    if CFG["mode"] == "none":
        S["enforced"] = False
        return True, ""
    if CFG["mode"] == "windivert":
        return win_apply()
    with lock:
        devs = [dict(d) for d in S["devices"].values()]
    script, n, nn = build_script(devs)
    out, rc = sh(script)
    if rc:
        S["enforced"] = False
        return False, "Firewall rule failed: " + out.strip()[-200:] + " (app blocking needs the iptables 'string' module)"
    S["enforced"] = check(n, nn)
    if not S["enforced"]:
        return False, "Rules were sent but the firewall does not show them. Not blocked."
    return True, ""


def verify_rules():
    """Self-heal: if rules vanished (router reboot, flush), put them back."""
    if CFG["mode"] == "windivert":
        win_apply()
        return
    with lock:
        devs = [dict(d) for d in S["devices"].values()]
    if not check(*build_script(devs)[1:]):
        apply_rules()
        bump()


def update_device(mac, **ch):
    keys = ("blocked", "apps", "only", "registered", "owner", "limit", "segment", "filter", "sites", "quota", "vip")
    with lock:
        d = S["devices"][mac]
        old = {k: copy.deepcopy(d.get(k)) for k in keys}
        old_slots = dict(S["slots"])
        d.update(ch)
        d["only"] = bool(d.get("only")) and bool(d.get("apps"))
        update_slots(time.time())
        if set(d.get("apps") or []) & set(APP_HOSTS) and old["apps"] != d["apps"]:
            resolve_apps()
        if not can_enforce() and any((old[k] or None) != (d.get(k) or None) for k in ("blocked", "apps", "only", "limit", "segment", "filter", "sites", "quota")):
            d.update(old)
            S["slots"] = old_slots
            return False, CFG.get("why") or "Blocking is not available here."
        if CFG["mode"] == "windivert" and d.get("filter") in DNS_FILTER:
            d.update(old)
            S["slots"] = old_slots
            return False, WIN_NOFILTER
    ok, err = apply_rules()
    with lock:
        if not ok:
            d.update(old)
            S["slots"] = old_slots
            return False, err
        n = label(d)
        if old["blocked"] != d["blocked"]:
            event(mac, "block" if d["blocked"] else "unblock", f"{n} {'blocked' if d['blocked'] else 'unblocked'}")
        if (old["apps"], bool(old["only"])) != (d["apps"], d["only"]):
            event(mac, "block" if d["apps"] else "unblock", f"{n}: " + (("allowed ONLY " if d["only"] else "blocked ") + ", ".join(d["apps"]) if d["apps"] else "app rules cleared"))
        if bool(old["registered"]) != bool(d.get("registered")):
            event(mac, "join" if d["registered"] else "unblock", f"{n} " + ("registered" + (f" to {d['owner']}" if d.get("owner") else "") if d["registered"] else "unregistered"))
        if bool(old["vip"]) != bool(d.get("vip")):
            event(mac, "unblock", f"{n}: reserved seat " + ("on" if d.get("vip") else "off"))
        if (old["quota"] or 0) != (d.get("quota") or 0):
            event(mac, "unblock", f"{n}: daily data limit " + (f"{d['quota']:g} GB" if d.get("quota") else "removed"))
        if old["segment"] != d.get("segment"):
            event(mac, "unblock", f"{n} moved to segment {d.get('segment')}")
        if (old["filter"], old["sites"] or []) != (d.get("filter"), d.get("sites") or []):
            event(mac, "block", f"{n}: content filter {d.get('filter')}" + (f", {len(d['sites'])} custom site(s) blocked" if d.get("sites") else ""))
        if (old["limit"] or {}) != (d.get("limit") or {}):
            lim = d.get("limit") or {}
            event(mac, "unblock", f"{n}: speed limit " + (f"down {lim.get('down') or 'none'} / up {lim.get('up') or 'none'} Mbps" if any(lim.values()) else "removed"))
    save()
    bump()
    if CFG["mode"] == "none":
        return True, "Saved. Blocking, speed limits and app rules are NOT enforced: watchlist mode (needs a gateway or --router)"
    return True, ("Applied now by the Windows engine" if CFG["mode"] == "windivert" else "Applied and verified on the firewall")


def set_strict(flag, register_known=False):
    if not can_enforce():
        return False, CFG.get("why") or "Blocking is not available here."
    with lock:
        old = (S["strict"], {m: d.get("registered") for m, d in S["devices"].items()})
        if register_known:
            for d in S["devices"].values():
                d["registered"] = True
        S["strict"] = flag
    ok, err = apply_rules()
    with lock:
        if not ok:
            S["strict"] = old[0]
            for m, r in old[1].items():
                S["devices"][m]["registered"] = r
            return False, err
        event("", "block" if flag else "unblock", "Registration required ON: unregistered devices are blocked" if flag else "Registration required OFF")
    save()
    bump()
    note = " (NOT enforced: watchlist mode)" if CFG["mode"] == "none" else ""
    return True, ("Registration is ON" + note) if flag else "Registration is OFF"


def set_cap(maxd, down, up):
    if not can_enforce():
        return False, CFG.get("why") or "Blocking is not available here."
    with lock:
        old = (dict(S["cap"]), dict(S["slots"]))
        S["cap"] = {"max": max(0, min(250, int(maxd or 0))), "down": mbps(down), "up": mbps(up)}
        update_slots(time.time())
    ok, err = apply_rules()
    with lock:
        if not ok:
            S["cap"], S["slots"] = old
            return False, err
        c = S["cap"]
        event("", "unblock", "Hotspot limit: " + (f"max {c['max']} devices" if c["max"] else "no device limit") +
              (f", {c['down']:g} down / {c['up']:g} up Mbps shared" if c["down"] or c["up"] else ""))
    save()
    bump()
    return True, "Hotspot limit saved" + (" (NOT enforced: watchlist mode)" if CFG["mode"] == "none" else " and applied")


def set_segments(segs):
    if not can_enforce():
        return False, CFG.get("why") or "Blocking is not available here."
    if CFG["mode"] == "windivert" and any(v["lan"] != "all" or v["filter"] != "off" for v in segs.values()):
        return False, "On Windows, segments can only set speed limits. Device isolation and content filter levels need a Linux gateway or router."
    with lock:
        old = (S["segments"], {m: d.get("segment") for m, d in S["devices"].items()})
        S["segments"] = segs
        for d in S["devices"].values():
            if d.get("segment") not in segs:
                d["segment"] = "Trusted"
    ok, err = apply_rules()
    with lock:
        if not ok:
            S["segments"] = old[0]
            for m, g in old[1].items():
                S["devices"][m]["segment"] = g
            return False, err
        event("", "unblock", "Segments updated: " + ", ".join(segs))
    save()
    bump()
    return True, "Segments saved" + (" (NOT enforced: watchlist mode)" if CFG["mode"] == "none" else " and applied")


def ingest(entries, now):
    """entries: [(device, "up" or "down", cumulative bytes)] -> live speeds, totals, history, daily data limit."""
    with lock:
        dt = max(0.5, now - PREV.get("t", now - 2))
        PREV["t"] = now
        seen, today = set(), time.strftime("%Y-%m-%d")
        for d in S["devices"].values():
            if d.get("day") != today:  # new day: daily counters start again
                d.update(day=today, day_rx=0, day_tx=0)
        for dev, kind, total in entries:
            bps, tot, dk = ("up_bps", "tx", "day_tx") if kind == "up" else ("down_bps", "rx", "day_rx")
            key = (dev["mac"], kind)
            prev = PREV.get(key)
            PREV[key] = total
            delta = 0 if prev is None else (total - prev if total >= prev else total)  # counters restart when rules are rebuilt
            dev[bps], dev[tot] = delta * 8 / dt, dev.get(tot, 0) + delta
            dev[dk] = dev.get(dk, 0) + delta
            seen.add(key)
        for d in S["devices"].values():
            for kind, bps in (("up", "up_bps"), ("down", "down_bps")):
                if (d["mac"], kind) not in seen:
                    d[bps] = None
        if now - PREV.get("h", 0) >= 10:  # one history point every 10 s, keep the last hour
            PREV["h"] = now
            S["hist"].append([now, sum(d.get("down_bps") or 0 for d in S["devices"].values()), sum(d.get("up_bps") or 0 for d in S["devices"].values())])
            del S["hist"][:-360]
        over = {m for m, d in S["devices"].items() if is_over(d)}
        before = S.get("over_set", set())
        changed = over != before
        for m in over - before:
            event(m, "block", f"{label(S['devices'][m])} reached its daily data limit, cut off until midnight")
        S["over_set"] = over
    if changed:
        apply_rules()
    bump()


def sample():
    """Read the firewall byte counters (Linux)."""
    out, rc = sh("iptables-save -c 2>/dev/null | grep -- '-A " + CHAIN + " '", 10)
    if rc:
        return
    with lock:
        by_ip, entries = {d["ip"]: d for d in S["devices"].values()}, []
        for line in out.splitlines():
            m = re.match(r"\[(\d+):(\d+)\] -A " + CHAIN + r" (.*)$", line.strip())
            if not m:
                continue
            total, rest = int(m.group(2)), m.group(3).strip()
            mm = re.fullmatch(r"-m mac --mac-source ([0-9a-f:]{17})", rest)
            md = re.fullmatch(r"-d (\d+\.\d+\.\d+\.\d+)(?:/32)?", rest)
            dev, kind = (S["devices"].get(mm.group(1)), "up") if mm else (by_ip.get(md.group(1)), "down") if md else (None, "")
            if dev:
                entries.append((dev, kind, total))
    ingest(entries, time.time())


def sample_win():
    """Read what the Windows packet engine has counted."""
    st = WIN["st"]["stats"]
    with lock:
        devs = [d for d in S["devices"].values() if not exempt(d)]
    entries = []
    for d in devs:
        c = st.get(d["ip"]) or {"rx": 0, "tx": 0, "drop": 0}
        d["dropped"] = c["drop"]
        d["hits"] = top_hits(d["ip"])
        entries += [(d, "up", c["tx"]), (d, "down", c["rx"])]
    ingest(entries, time.time())


def sampler_loop():
    while True:
        try:
            if CFG["mode"] == "windivert":
                sample_win()
            elif CFG["mode"] != "none":
                sample()
        except Exception as e:
            print("sample error:", e)
        time.sleep(2)


def demo_loop():
    while True:
        with lock:
            for d in S["devices"].values():
                if d["online"] and not d["blocked"] and not is_held(d) and not is_over(d) and not is_full(d):
                    base = {"Living room TV": 4e6, "Dina's iPhone": 1.5e6}.get(d["name"], 2e5)
                    d["down_bps"], d["up_bps"] = base * random.uniform(.4, 1.3), base * random.uniform(.03, .2)
                    d["rx"], d["tx"] = d.get("rx", 0) + d["down_bps"] / 4, d.get("tx", 0) + d["up_bps"] / 4
                    d["day_rx"], d["day_tx"] = d.get("day_rx", 0) + d["down_bps"] / 4, d.get("day_tx", 0) + d["up_bps"] / 4
                else:
                    d["down_bps"] = d["up_bps"] = None
            now = time.time()
            if now - PREV.get("h", 0) >= 10:
                PREV["h"] = now
                S["hist"].append([now, sum(d.get("down_bps") or 0 for d in S["devices"].values()), sum(d.get("up_bps") or 0 for d in S["devices"].values())])
                del S["hist"][:-360]
        bump()
        time.sleep(2)


# ---------- web ----------
def snapshot(you=None):
    with lock:
        devs = sorted((dict(d, held=is_held(d), lan_eff=eff(d)[0], filter_eff=eff(d)[1], limit_eff=eff_limit(d), over=is_over(d), full=is_full(d)) for d in S["devices"].values()),
                      key=lambda d: (not d["online"], tuple(int(x) for x in d["ip"].split("."))))
        return {"devices": devs, "events": S["events"][:60], "last_scan": S["last_scan"], "scanning": S["scanning"],
                "mode": CFG["mode"], "apps": list(APPS), "subnet": S.get("subnet", ""), "enforced": S["enforced"], "strict": S["strict"], "segments": copy.deepcopy(S["segments"]), "hist": list(S["hist"]), "cap": dict(S["cap"]), "seats": len(S["slots"]), "share_n": share_n(), "you": you, "why": CFG.get("why", ""), "caps": CFG.get("caps", {}), "engine": engine_status()}


FAILS = {}


def device_at(ip):
    with lock:
        return next((d for d in S["devices"].values() if d["ip"] == ip), None)


class H(BaseHTTPRequestHandler):
    def me(self):
        return device_at(self.client_address[0])

    def protect(self, **keys):
        who = self.me()
        if who:
            with lock:
                who.update(keys)

    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="application/json"):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(b)

    def authed(self):
        pw = CFG.get("password")
        if not pw:
            return True
        ip = self.client_address[0]
        bad, until = FAILS.get(ip, (0, 0))
        if until > time.time():  # too many wrong passwords: wait a minute
            self.send_response(429)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return False
        try:
            given = base64.b64decode(self.headers.get("Authorization", "").split(" ", 1)[1]).decode().split(":", 1)[1]
            if hmac.compare_digest(given, pw):
                FAILS.pop(ip, None)
                return True
        except Exception:
            pass
        if self.headers.get("Authorization"):
            FAILS[ip] = (bad + 1, time.time() + 60 if bad + 1 >= 5 else 0)
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="WiFiWatch"')
        self.send_header("Content-Length", "0")
        self.end_headers()
        return False

    def do_GET(self):
        if not self.authed():
            return
        if self.path == "/api/state":
            self.send(200, json.dumps(snapshot(self.client_address[0])))
        elif self.path == "/api/stream":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            seen = -1
            try:
                while True:
                    with cond:
                        if S["ver"] == seen:
                            cond.wait(15)
                        v = S["ver"]
                    if v != seen:
                        seen = v
                        self.wfile.write(b"data: " + json.dumps(snapshot(self.client_address[0])).encode() + b"\n\n")
                    else:
                        self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
            except OSError:
                pass
        elif self.path.startswith("/api/names"):
            mac = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query).get("mac", [""])[0]
            d = S["devices"].get(mac)
            ip = d["ip"] if d else None
            seen = sorted(WIN["st"].get("names", {}).get(ip, {}).items(), key=lambda kv: -kv[1])[:60] if ip else []
            self.send(200, json.dumps({"seen": seen, "blocked": top_hits(ip, 20) if ip else []}))
        elif self.path in ("/", "/index.html"):
            try:
                with open(INDEX, "rb") as f:
                    self.send(200, f.read(), "text/html; charset=utf-8")
            except OSError:
                self.send(500, "index.html not found next to wifiwatch.py", "text/plain")
        else:
            self.send(404, "{}")

    def do_POST(self):
        if not self.authed():
            return
        if not self.headers.get("Content-Type", "").startswith("application/json"):
            return self.send(400, '{"ok":false,"msg":"JSON only"}')
        try:
            data = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        except ValueError:
            return self.send(400, '{"ok":false,"msg":"bad JSON"}')
        mac = data.get("mac", "")
        if self.path == "/api/scan":
            threading.Thread(target=scan_once, daemon=True).start()
            return self.send(200, '{"ok":true}')
        if self.path == "/api/cap":
            try:
                if float(data.get("max") or 0) > 0:
                    self.protect(vip=True)  # the admin device always keeps a seat
            except (TypeError, ValueError):
                pass
            ok, msg = set_cap(data.get("max"), data.get("down"), data.get("up"))
            return self.send(200, json.dumps({"ok": ok, "msg": msg}))
        if self.path == "/api/segments":
            segs = {}
            for name, v in (data.get("segments") or {}).items():
                name = str(name).strip()[:20]
                if name and isinstance(v, dict):
                    segs[name] = {"lan": v.get("lan") if v.get("lan") in ("all", "segment", "none") else "all",
                                  "filter": v.get("filter") if v.get("filter") in ("off", "malware", "family") else "off",
                                  "down": mbps(v.get("down")), "up": mbps(v.get("up"))}
            segs.setdefault("Trusted", {"lan": "all", "filter": "off"})
            ok, msg = set_segments(segs)
            return self.send(200, json.dumps({"ok": ok, "msg": msg}))
        if self.path == "/api/policy":
            if data.get("strict"):
                self.protect(registered=True)  # never hold the device the admin is using
            ok, msg = set_strict(bool(data.get("strict")), bool(data.get("register_known")))
            return self.send(200, json.dumps({"ok": ok, "msg": msg}))
        if mac not in S["devices"]:
            return self.send(404, '{"ok":false,"msg":"unknown device"}')
        if self.path == "/api/rename":
            with lock:
                S["devices"][mac]["name"] = str(data.get("name", ""))[:40]
                bump()
            save()
            return self.send(200, '{"ok":true}')
        if self.path == "/api/block":
            who = self.me()
            if who and who["mac"] == mac and data.get("blocked"):
                return self.send(200, '{"ok":false,"msg":"That is the device you are using. Blocking it would lock you out."}')
            if S["devices"][mac].get("self"):
                return self.send(200, '{"ok":false,"msg":"You cannot block the computer running WiFiWatch"}')
            ok, msg = update_device(mac, blocked=bool(data.get("blocked")))
            return self.send(200, json.dumps({"ok": ok, "msg": msg}))
        if self.path == "/api/manage":
            dev = S["devices"][mac]
            who = self.me()
            if who and who["mac"] == mac and data.get("only") and data.get("apps"):
                return self.send(200, '{"ok":false,"msg":"That is the device you are using. Allow-only mode could lock you out."}')
            if dev.get("self") or dev.get("system"):
                return self.send(200, '{"ok":false,"msg":"This computer and the gateway cannot be managed"}')
            def num(v):
                try:
                    return max(0.0, min(1000.0, float(v or 0)))
                except (TypeError, ValueError):
                    return 0.0
            lim = {"down": num((data.get("limit") or {}).get("down")), "up": num((data.get("limit") or {}).get("up"))}
            apps = [x for x in data.get("apps", []) if x in APPS]
            seg = data.get("segment") if data.get("segment") in S["segments"] else dev.get("segment", "Trusted")
            flt = data.get("filter") if data.get("filter") in ("inherit", "off", "malware", "family") else "inherit"
            sites = sorted({re.sub(r"^https?://|^www\.|[/:?#].*$", "", x.strip().lower()) for x in (data.get("sites") or []) if isinstance(x, str)})
            sites = [x for x in sites if re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,60}\.[a-z]{2,}", x)][:30]
            ok, msg = update_device(mac, registered=bool(data.get("registered")), owner=str(data.get("owner", ""))[:30],
                                    apps=apps, only=bool(data.get("only")) and bool(apps), limit=lim if any(lim.values()) else {},
                                    segment=seg, filter=flt, sites=sites, quota=num(data.get("quota")), vip=bool(data.get("vip")))
            return self.send(200, json.dumps({"ok": ok, "msg": msg}))
        if self.path == "/api/apps":
            if S["devices"][mac].get("self"):
                return self.send(200, '{"ok":false,"msg":"You cannot block apps on the computer running WiFiWatch"}')
            ok, msg = update_device(mac, apps=[x for x in data.get("apps", []) if x in APPS], only=bool(data.get("only")))
            return self.send(200, json.dumps({"ok": ok, "msg": msg}))
        self.send(404, "{}")


# ---------- Windows engine (WinDivert) ----------
# Every packet your hotspot forwards passes through win_verdict(), which says forward or drop.
WIN = {"run": False, "alive": False, "err": "", "errors": 0, "last_err": "", "dns_alive": False, "P": {"pol": {}, "clients": set()}, "st": {"flows": {}, "buckets": {}, "stats": {}, "syn": set(), "seen": {"up": 0, "down": 0, "other": 0, "v6": 0, "dns": 0}, "names": {}, "hits": {}}}
WIN_NOFILTER = "Content filter levels (malware / adult) need a Linux gateway or router. On Windows use 'Also block these sites'."


def tls_sni(p):
    """Website name inside a TLS ClientHello, else None."""
    if len(p) < 50 or p[0] != 22 or p[5] != 1:
        return None
    try:
        i = 43
        i += 1 + p[i]
        i += 2 + int.from_bytes(p[i:i + 2], "big")
        i += 1 + p[i]
        end = i + 2 + int.from_bytes(p[i:i + 2], "big")
        i += 2
        while i + 4 <= end and i + 4 <= len(p):
            et, el = int.from_bytes(p[i:i + 2], "big"), int.from_bytes(p[i + 2:i + 4], "big")
            i += 4
            if et == 0 and el >= 5:
                n = int.from_bytes(p[i + 3:i + 5], "big")
                return p[i + 5:i + 5 + n].decode("ascii", "ignore").lower()
            i += el
    except (IndexError, ValueError):
        return None
    return None


def http_host(p):
    m = re.search(rb"\r\nHost:[ \t]*([^\r\n:]+)", p, re.I)
    return m.group(1).decode("ascii", "ignore").strip().lower() if m else None


def dom_match(host, doms):
    return any(host == d or host.endswith("." + d) for d in doms)


def bucket_ok(buckets, key, bps, nbytes, now):
    """Token bucket: True if the packet fits under the speed limit (bits per second)."""
    cap = max(bps / 8 * 0.25, 3000)
    b = buckets.setdefault(key, [cap, now])
    b[0] = min(cap, b[0] + (now - b[1]) * bps / 8)
    b[1] = now
    if b[0] >= nbytes:
        b[0] -= nbytes
        return True
    return False


def cidr_int(c):
    n = ipaddress.ip_network(c)
    return int(n.network_address), int(n.netmask)


def in_nets(ip, nets):
    try:
        n = int(ipaddress.ip_address(ip))
    except ValueError:
        return False
    return any(n & m == a for a, m in nets)


def dns_qname(q):
    """The name asked for in a DNS query, else None."""
    if len(q) < 17:
        return None
    i, labels = 12, []
    while i < len(q) and q[i]:
        n = q[i]
        if n >= 64 or i + 1 + n > len(q):
            return None
        labels.append(q[i + 1:i + 1 + n].decode("ascii", "ignore"))
        i += 1 + n
    return ".".join(labels).lower() or None


def dns_nxdomain(q):
    """An answer saying "this name does not exist", built from the query."""
    i = 12
    while i < len(q) and q[i]:
        i += 1 + q[i]
    end = i + 5
    return q[:2] + b"\x81\x83" + q[4:6] + b"\x00" * 6 + q[12:end] if end <= len(q) else None


def blocked_host(host, doms):
    return dom_match(host, doms) and not dom_match(host, ALWAYS_ALLOW)


def note_name(st, client, name):
    d = st.setdefault("names", {}).setdefault(client, {})
    d[name] = d.get(name, 0) + 1
    if len(d) > 400:
        del d[next(iter(d))]


def note_hit(st, client, name):
    d = st.setdefault("hits", {}).setdefault(client, {})
    d[name] = d.get(name, 0) + 1
    if len(d) > 200:
        del d[next(iter(d))]


def top_hits(ip, n=3):
    return sorted(WIN["st"].get("hits", {}).get(ip, {}).items(), key=lambda kv: -kv[1])[:n]


def win_dns_decide(P, st, client, payload):
    """DNS query from a hotspot device to this PC. Returns a "does not exist" answer if the name is blocked, else None."""
    if client not in P["clients"]:
        return None
    name = dns_qname(payload)
    if not name:
        return None
    st.setdefault("seen", {}).setdefault("dns", 0)
    st["seen"]["dns"] += 1
    note_name(st, client, name)
    p = P["pol"].get(client)
    if p and p.get("doms") and blocked_host(name, p["doms"]):
        st["stats"].setdefault(client, {"rx": 0, "tx": 0, "drop": 0})["drop"] += 1
        note_hit(st, client, name)
        return dns_nxdomain(payload)
    return None


def win_verdict(P, st, src, dst, proto, sport, dport, payload, size, now, syn=False):
    """True = let the packet through, False = drop it. Also counts traffic per hotspot device."""
    clients = P["clients"]
    seen = st.setdefault("seen", {"up": 0, "down": 0, "other": 0})
    client = src if src in clients else dst if dst in clients else None
    if client is None:
        seen["other"] += 1
        return True
    up = client == src
    seen["up" if up else "down"] += 1
    c = st["stats"].setdefault(client, {"rx": 0, "tx": 0, "drop": 0})
    p = P["pol"].get(client)
    host = None  # the website name this packet reveals (TLS name, web request or DNS question)
    if up and payload:
        if proto == 6 and dport in (80, 443):
            host = tls_sni(payload) if dport == 443 else http_host(payload)
        elif proto == 17 and dport == 53:
            host = dns_qname(payload)
        if host:
            note_name(st, client, host)
    if p:
        if p.get("drop"):
            c["drop"] += 1
            return False
        cport, rip, rport = (sport, dst, dport) if up else (dport, src, sport)
        fk = (client, cport, rip, rport, proto)
        flows = st["flows"]
        if flows.get(fk) == "deny":
            c["drop"] += 1
            return False
        ips, nets = p.get("ips"), p.get("nets")
        if (ips and rip in ips) or (nets and in_nets(rip, nets)):
            c["drop"] += 1
            note_hit(st, client, rip)
            return False
        only, doms = p.get("only"), p.get("doms")
        if up and (only is not None or doms) and dport == 853:  # DNS-over-TLS would hide the names being looked up
            c["drop"] += 1
            return False
        if proto == 6 and (only is not None or doms or ips or nets):
            sf = st.setdefault("syn", set())
            if syn and up:
                sf.add(fk)
                if len(sf) > 200000:
                    sf.clear()
            elif fk not in sf and fk not in flows:
                c["drop"] += 1  # this connection was already open before the rule: cut it so the app reconnects and is checked
                return False
        if up and proto == 6 and host and (only is not None or doms):
            bad = (not dom_match(host, only)) if only is not None else (blocked_host(host, doms) or dom_match(host, DOH_HOSTS))
            flows[fk] = "deny" if bad else "allow"
            if len(flows) > 20000:
                flows.clear()
            if bad:
                c["drop"] += 1
                note_hit(st, client, host)
                return False
        if up and proto == 17 and dport == 53 and host and doms and blocked_host(host, doms):  # query sent to another DNS server
            c["drop"] += 1
            note_hit(st, client, host)
            return False
        if up and proto == 17 and dport == 443 and (only is not None or doms):  # QUIC hides the site name: force TCP
            c["drop"] += 1
            return False
        if up and only is not None and not (proto == 1 or (proto == 6 and dport in (80, 443, 53)) or (proto == 17 and dport in (53, 67, 68, 123))):
            c["drop"] += 1  # allow-only mode: nothing but web, DNS, DHCP, time and ping
            return False
        bps = p.get("up_bps" if up else "down_bps")
        if bps and not bucket_ok(st["buckets"], (client, up), bps, size, now):
            c["drop"] += 1
            return False
    c["tx" if up else "rx"] += size
    return True


def win_policy(devs):
    pol = {}
    for d in devs:
        if exempt(d):
            continue
        if d["blocked"] or is_held(d) or is_over(d) or is_full(d):
            pol[d["ip"]] = {"drop": True}
            continue
        lim, p = eff_limit(d), {}
        if lim.get("down"):
            p["down_bps"] = float(lim["down"]) * 1e6
        if lim.get("up"):
            p["up_bps"] = float(lim["up"]) * 1e6
        if d.get("apps") and d.get("only"):
            p["only"] = [x for a in d["apps"] for x in APPS.get(a, [])]
        else:
            doms = [x for a in d.get("apps") or [] for x in APPS.get(a, [])] + list(d.get("sites") or [])
            if doms:
                p["doms"] = doms
                ips, nets = app_ips(d), app_nets(d)
                if ips:
                    p["ips"] = set(ips)
                if nets:
                    p["nets"] = [cidr_int(x) for x in nets]
        if p:
            pol[d["ip"]] = p
    return pol


def win_apply():
    with lock:
        devs = [dict(d) for d in S["devices"].values()]
    WIN["P"] = {"pol": win_policy(devs), "clients": {d["ip"] for d in devs if not exempt(d)}}
    S["enforced"] = bool(WIN["alive"])
    if not WIN["alive"]:
        return False, "The Windows packet engine is not running: " + (WIN["err"] or "still starting")
    return True, ""


def win_worker():
    import pydivert
    while WIN["run"]:
        try:
            with pydivert.WinDivert("ip or ipv6", layer=pydivert.Layer.NETWORK_FORWARD) as h:
                WIN["alive"], WIN["err"] = True, ""
                for pkt in h:
                    try:
                        if pkt.ipv6:  # apps would use IPv6 to slip past IPv4 rules: while any rule exists, make them fall back to IPv4
                            WIN["st"]["seen"]["v6"] = WIN["st"]["seen"].get("v6", 0) + 1
                            if WIN["P"]["pol"]:
                                continue
                            h.send(pkt)
                            continue
                        proto = 6 if pkt.tcp else 17 if pkt.udp else 1 if pkt.icmpv4 else 0
                        ok = win_verdict(WIN["P"], WIN["st"], pkt.src_addr, pkt.dst_addr, proto, pkt.src_port or 0, pkt.dst_port or 0,
                                         (pkt.payload or b"") if proto in (6, 17) else b"", len(pkt.raw), time.time(), bool(pkt.tcp and pkt.tcp.syn))
                    except Exception as e:
                        WIN["errors"] += 1
                        WIN["last_err"] = repr(e)
                        ok = True  # never break the hotspot because of a parsing problem
                    if ok:
                        h.send(pkt)
        except Exception as e:
            WIN["alive"], WIN["err"] = False, str(e)
            time.sleep(2)


def engine_status():
    if CFG.get("mode") != "windivert":
        return None
    sn = WIN["st"].get("seen", {})
    return {"alive": WIN["alive"], "err": WIN["err"], "up": sn.get("up", 0), "down": sn.get("down", 0), "other": sn.get("other", 0), "v6": sn.get("v6", 0),
            "dropped": sum(c["drop"] for c in list(WIN["st"]["stats"].values())),
            "dns_alive": WIN["dns_alive"], "dns": sn.get("dns", 0), "errors": WIN["errors"], "last_err": WIN["last_err"]}


def win_dns_worker():
    """Answers "no such name" to DNS questions from hotspot devices about blocked names (this PC is their DNS server)."""
    import pydivert
    while WIN["run"]:
        try:
            with pydivert.WinDivert("inbound and udp.DstPort == 53", layer=pydivert.Layer.NETWORK) as h:
                WIN["dns_alive"] = True
                for pkt in h:
                    reply = None
                    try:
                        reply = win_dns_decide(WIN["P"], WIN["st"], pkt.src_addr, pkt.payload or b"")
                    except Exception as e:
                        WIN["errors"] += 1
                        WIN["last_err"] = repr(e)
                    if reply:
                        try:
                            pkt.payload = reply
                            pkt.src_addr, pkt.dst_addr = pkt.dst_addr, pkt.src_addr
                            pkt.src_port, pkt.dst_port = pkt.dst_port, pkt.src_port
                            pkt.direction = pydivert.Direction.OUTBOUND
                        except Exception as e:
                            WIN["errors"] += 1
                            WIN["last_err"] = repr(e)
                            continue
                    h.send(pkt)
        except Exception as e:
            WIN["dns_alive"], WIN["last_err"] = False, repr(e)
            time.sleep(5)


def win_ready():
    """Can the Windows engine run? Returns (ok, reason)."""
    try:
        import ctypes
        if not ctypes.windll.shell32.IsUserAnAdmin():
            return False, "Run as Administrator: right-click PowerShell, choose Run as administrator, then start WiFiWatch again."
    except Exception:
        pass
    try:
        import pydivert
    except ImportError:
        return False, "Install the packet engine once, in an Administrator PowerShell: py -m pip install pydivert   then start WiFiWatch again."
    try:
        h = pydivert.WinDivert("false", layer=pydivert.Layer.NETWORK_FORWARD)
        h.open()
        h.close()
    except Exception as e:
        return False, f"The WinDivert driver could not start ({e}). Run as Administrator; some antivirus programs block it."
    return True, ""


def selftest():
    """Ask the firewall which features really work here."""
    T = "WWTEST"
    sh("modprobe xt_mac xt_string xt_hashlimit xt_multiport xt_conntrack 2>/dev/null; true", 15)
    res = {}
    out, rc = sh(f"iptables -N {T} 2>/dev/null; iptables -F {T} && echo ok", 15)
    res["iptables"] = rc == 0 and "ok" in out
    if not res["iptables"]:
        return res
    for k, rule in (("mac", "-m mac --mac-source 00:00:00:00:00:01 -j RETURN"),
                    ("hashlimit", "-m hashlimit --hashlimit-above 100kb/s --hashlimit-mode srcip --hashlimit-name wwt -j RETURN"),
                    ("string", "-p tcp -m string --string example.com --algo bm -j RETURN"),
                    ("conntrack", "-m conntrack --ctstate ESTABLISHED -j RETURN")):
        res[k] = sh(f"iptables -F {T}; iptables -A {T} {rule}", 10)[1] == 0
    res["nat"] = sh("N=WWTESTNAT; iptables -t nat -N $N 2>/dev/null; iptables -t nat -F $N; iptables -t nat -A $N -p udp --dport 53 -j DNAT --to-destination 1.1.1.3:53; r=$?; iptables -t nat -F $N; iptables -t nat -X $N 2>/dev/null; exit $r", 10)[1] == 0
    res["conntrack_tool"] = sh("command -v conntrack >/dev/null", 5)[1] == 0
    sh(f"iptables -F {T}; iptables -X {T}", 10)
    return res


def pick_mode(a):
    CFG["why"], CFG["caps"] = "", {}
    if a.no_block:
        CFG["mode"], CFG["why"] = "none", "WiFiWatch was started with --no-block, so it never changes the firewall."
    elif a.router:
        CFG["mode"] = "router"
    elif OS == "Linux" and hasattr(os, "geteuid") and os.geteuid() != 0:
        CFG["mode"], CFG["why"] = "none", "Run WiFiWatch with sudo so it may change the firewall: sudo python3 wifiwatch.py"
    elif OS == "Linux" and not shutil.which("iptables"):
        CFG["mode"], CFG["why"] = "none", "iptables is not installed. Install it (sudo apt install iptables) and start again."
    elif OS == "Linux":
        CFG["mode"] = "iptables"
    elif OS == "Windows":
        ok, why = win_ready()
        CFG["mode"], CFG["why"] = ("windivert", "") if ok else ("none", why)
        if ok:
            CFG["caps"] = {"packet engine": True, "block devices": True, "speed limits": True, "app + site blocking": True,
                           "content filter levels": False, "device isolation": False}
    else:
        CFG["mode"], CFG["why"] = "none", (f"{OS} cannot block devices from here. Real blocking needs a Linux hotspot (a Linux laptop or "
                                           "Raspberry Pi) or a router running Linux/OpenWrt: python3 wifiwatch.py --router root@192.168.1.1")
    if CFG["mode"] in ("iptables", "router"):
        caps = CFG["caps"] = selftest()
        if not caps.get("iptables"):
            CFG["mode"], CFG["why"] = "none", ("Cannot run iptables on the router over SSH. Check the SSH key login and that iptables exists."
                                               if a.router else "iptables does not work on this machine.")
        elif not caps.get("mac"):
            CFG["mode"], CFG["why"] = "none", "This firewall cannot match MAC addresses (module xt_mac), so devices cannot be blocked."


def main():
    ap = argparse.ArgumentParser(description="WiFiWatch: see, track and block devices on your WiFi")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--host", help="address to serve on (default: your hotspot address if found, else 0.0.0.0)")
    ap.add_argument("--hotspot-ip", help="your hotspot address, e.g. 10.42.0.1 (default: auto-detect)")
    ap.add_argument("--password", help="admin password (any username). If you do not set one, a random one is made and printed")
    ap.add_argument("--subnet", help="e.g. 192.168.1.0/24 (default: auto /24)")
    ap.add_argument("--interval", type=int, default=3, help="seconds between quick scans (full sweep every 10th)")
    ap.add_argument("--router", help="user@host of a Linux/OpenWrt router; blocks via SSH iptables")
    ap.add_argument("--demo", action="store_true", help="show fake devices to preview the dashboard")
    ap.add_argument("--no-block", action="store_true", help="never touch any firewall")
    a = ap.parse_args()
    if OS == "Windows" and a.interval < 5:
        a.interval = 5  # Windows starts PowerShell for every scan, so scan a little slower
    CFG.update(subnet=a.subnet, interval=a.interval, router=a.router, demo=a.demo, password=a.password, hotspot_ip=a.hotspot_ip)
    if not a.demo:
        pick_mode(a)
    CFG["hs"] = None if a.demo else find_hotspot()
    if CFG["hs"] and OS == "Linux" and CFG["hs"][0]:
        try:
            CFG["hs_mac"] = norm(open(f"/sys/class/net/{CFG['hs'][0]}/address").read().strip())
        except OSError:
            pass
    if a.demo:
        CFG["mode"], CFG["why"] = "none", "Demo mode: nothing is really blocked."
        now = time.time()
        rows = [("Dina's iPhone", "192.168.1.12", "f2:3a:9c:11:5b:07", 0, 1, 0, 0), ("Living room TV", "192.168.1.20", "3c:5a:b4:22:10:9e", 3, 1, 0, 0),
                ("Work laptop", "192.168.1.31", "a4:83:e7:5d:01:c2", 9, 1, 0, 1), ("", "192.168.1.47", "9e:11:6a:c4:70:2d", 0.01, 1, 0, 0),
                ("Raspberry Pi", "192.168.1.5", "dc:a6:32:08:4f:11", 40, 1, 0, 0), ("Neighbour?", "192.168.1.88", "6a:b2:0d:90:fe:33", 2, 0, 1, 0),
                ("Old tablet", "192.168.1.60", "00:17:88:ab:cd:ef", 20, 0, 0, 0)]
        for n, ip, mac, days, on, blk, me in rows:
            S["devices"][mac] = {"mac": mac, "ip": ip, "name": n, "host": "", "vendor": vendor(mac), "first_seen": now - days * 86400,
                                 "last_seen": now - (0 if on else 5400), "online": bool(on), "blocked": bool(blk), "self": bool(me), "apps": []}
        S["events"] = [{"t": now - 30, "mac": "9e:11:6a:c4:70:2d", "kind": "new", "text": "New device joined (192.168.1.47)"},
                       {"t": now - 600, "mac": "x", "kind": "join", "text": "Dina's iPhone connected (192.168.1.12)"},
                       {"t": now - 5400, "mac": "x", "kind": "leave", "text": "Old tablet disconnected"},
                       {"t": now - 7200, "mac": "x", "kind": "block", "text": "Neighbour? blocked"}]
        for d in S["devices"].values():
            d.update(registered=d["name"] in ("Dina's iPhone", "Living room TV", "Work laptop", "Raspberry Pi"), owner="", limit={}, rx=int(1e8), tx=int(2e7), system=False)
        S["devices"]["f2:3a:9c:11:5b:07"].update(owner="Dina", rx=int(2.4e9), tx=int(3e8))
        S["devices"]["3c:5a:b4:22:10:9e"].update(owner="Family", limit={"down": 5, "up": 1}, rx=int(1.1e10))
        S["strict"] = True
        for d in S["devices"].values():
            d.update(segment="Trusted", filter="inherit", sites=[])
        for m, g in (("f2:3a:9c:11:5b:07", "Kids"), ("dc:a6:32:08:4f:11", "IoT"), ("00:17:88:ab:cd:ef", "Guests")):
            S["devices"][m]["segment"] = g
        S["devices"]["f2:3a:9c:11:5b:07"]["sites"] = ["example-games.com"]
        today = time.strftime("%Y-%m-%d")
        S["devices"]["f2:3a:9c:11:5b:07"].update(quota=3, day=today, day_rx=2.2e9, day_tx=2e8)
        S["devices"]["3c:5a:b4:22:10:9e"].update(quota=20, day=today, day_rx=4e9, day_tx=3e8)
        S["devices"]["dc:a6:32:08:4f:11"].update(quota=1, day=today, day_rx=1.0e9, day_tx=5e7)
        S["hist"] = [[now - (90 - i) * 10, 2.5e6 + 2.5e5 * abs(i % 30 - 15) + random.uniform(-3e5, 3e5), 3e5 + random.uniform(-8e4, 8e4)] for i in range(90)]
        S["over_set"] = {"dc:a6:32:08:4f:11"}
        S["cap"] = {"max": 2, "down": 20, "up": 4}
        S["slots"] = {"f2:3a:9c:11:5b:07": now, "3c:5a:b4:22:10:9e": now}
        S["devices"]["f2:3a:9c:11:5b:07"]["vip"] = True
        S["devices"]["f2:3a:9c:11:5b:07"]["apps"] = ["TikTok", "YouTube"]
        S.update(last_scan=now, subnet="192.168.1.0/24")
    elif os.path.exists(DB):
        try:
            with open(DB) as f:
                j = json.load(f)
            S["devices"], S["events"], S["strict"] = j["devices"], j["events"], j.get("strict", False)
            S["segments"] = j.get("segments") or copy.deepcopy(DEF_SEGS)
            S["segments"].setdefault("Trusted", {"lan": "all", "filter": "off"})
            S["cap"] = j.get("cap") or S["cap"]
            S["slots"] = j.get("slots") or {}
            for d in S["devices"].values():
                d["online"] = False
                for k, v in (("apps", []), ("registered", False), ("owner", ""), ("limit", {}), ("rx", 0), ("tx", 0), ("segment", "Trusted"), ("filter", "inherit"), ("sites", []), ("quota", 0), ("day", ""), ("day_rx", 0), ("day_tx", 0), ("vip", False)):
                    d.setdefault(k, v)
                d.setdefault("joined", d.get("first_seen", 0))
        except Exception:
            pass
    if CFG["mode"] == "windivert":
        for sg in S["segments"].values():
            sg.update(lan="all", filter="off")  # on Windows segments only carry speed limits
        WIN["run"] = True
        threading.Thread(target=win_worker, daemon=True).start()
        threading.Thread(target=win_dns_worker, daemon=True).start()
        for _ in range(40):
            if WIN["alive"]:
                break
            time.sleep(0.1)
    S["over_set"] = {m for m, d in S["devices"].items() if is_over(d)}
    if CFG["mode"] != "none" and not a.demo:
        apply_rules()
    if not a.demo:
        threading.Thread(target=scan_loop, daemon=True).start()
        threading.Thread(target=sampler_loop, daemon=True).start()
    else:
        threading.Thread(target=demo_loop, daemon=True).start()
    hs = CFG.get("hs")
    host = a.host or (hs[1] if hs else "0.0.0.0")
    pw = a.password or (None if a.demo or host == "127.0.0.1" else secrets.token_urlsafe(6)[:8])
    CFG["password"] = pw
    caps = CFG.get("caps") or {}
    print("WiFiWatch is running. Ctrl+C to stop.\n")
    if CFG["mode"] == "none" and not a.demo:
        print(f"  Blocking : NOT AVAILABLE. {CFG['why']}")
    elif not a.demo:
        print(f"  Blocking : REAL ({CFG['mode']}). Features: " + ", ".join(f"{k} {'ok' if v else 'MISSING'}" for k, v in caps.items()))
        if CFG["mode"] != "windivert" and (not caps.get("hashlimit") or not caps.get("string") or not caps.get("nat")):
            print("             A missing feature only disables its function (speed limits / app + site blocking / content filter).")
            print("             On OpenWrt: opkg install iptables-mod-hashlimit iptables-mod-filter iptables-mod-conntrack-extra conntrack")
    if hs:
        print(f"  Hotspot  : {(hs[0] + ' ') if hs[0] else ''}address {hs[1]}  (watching {local_net()[0]})")
    elif not a.demo:
        print("  Hotspot  : none found, so your normal network is watched. Start the hotspot first, or use --hotspot-ip ADDRESS.")
    shown = (hs[1] if hs else local_net()[1]) if host == "0.0.0.0" else host
    print(f"  Admin page, open it from any device on the hotspot:  http://{shown}:{a.port}")
    print(f"  On this computer:                                    http://127.0.0.1:{a.port}")
    if pw and not a.password:
        print(f"  Admin password (any username): {pw}")
    if CFG["mode"] == "windivert":  # let the hotspot's devices reach this page through Windows Firewall
        if run(["netsh", "advfirewall", "firewall", "show", "rule", f"name=WiFiWatch {a.port}"])[1]:
            run(["netsh", "advfirewall", "firewall", "add", "rule", f"name=WiFiWatch {a.port}", "dir=in", "action=allow",
                 "protocol=TCP", f"localport={a.port}", "profile=any"])
        print("  Windows engine: every packet your hotspot forwards passes through WiFiWatch. Press Ctrl+C to stop and release them.")
    try:
        srv = ThreadingHTTPServer((host, a.port), H)
        if host not in ("127.0.0.1", "0.0.0.0"):
            threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", a.port), H).serve_forever, daemon=True).start()
        srv.serve_forever()
    except OSError as e:
        print(f"Cannot start the server on {host}:{a.port}: {e}\n  Is the hotspot running, and is {host} really its address? Try --hotspot-ip ADDRESS, or --host 0.0.0.0.")
    except KeyboardInterrupt:
        print("\nBye")


if __name__ == "__main__":
    main()