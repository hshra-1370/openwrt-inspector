#!/usr/bin/env python3
"""
OpenWrt LAN Website Monitor & Wildcard Site Blocker Service.
Runs as a procd service on OpenWrt using Python 3 standard library only.

Features:
- Kernel cBPF-filtered passive sniffer on br-lan capturing:
  * DNS queries (UDP/53 IPv4 & IPv6)
  * Multi-segment HTTPS TLS ClientHello SNI (TCP/443, incl. X25519MLKEM768)
  * QUIC Initial SNI (UDP/443, RFC 9001 via OpenSSL libcrypto)
  * Plaintext HTTP Host headers (TCP/80)
- Per-device or global wildcard website blocker (*.porn.*, *casino*, domain.com):
  * Local DNS sinkhole proxy (UDP + TCP on 192.168.10.1:5355 via nftables dstnat -5) returning NXDOMAIN
  * Active flow killer on HTTPS/HTTP/QUIC via nftables 4-tuple reject/drop + raw TCP RST
- SQLite WAL storage with batched writes (12s interval) to protect OpenWrt flash.
- Integrates live device names/models/aliases from /opt/tg-router-bot/state.json.
- Serves a local-only Persian RTL web dashboard & JSON/CSV API on 192.168.10.1:8080.
"""

import csv
import ctypes
import hashlib
import hmac
import io
import ipaddress
import json
import logging
import os
import re
import secrets
import selectors
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
CONFIG_PATH = BASE_DIR / "config.json"
DEFAULT_DB_PATH = BASE_DIR / "traffic.db"
TG_BOT_STATE_PATH = Path("/opt/tg-router-bot/state.json")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    stream=sys.stdout,
)
logger = logging.getLogger("lan-traffic-web")


def run_cmd(cmd: List[str], timeout: int = 4, stdin_text: Optional[str] = None) -> str:
    try:
        res = subprocess.run(
            cmd,
            input=stdin_text,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=timeout,
            check=False,
        )
        return res.stdout or ""
    except Exception:
        return ""


def normalize_mac(mac: str) -> str:
    return mac.strip().lower()


def is_valid_unicast_mac(mac: str) -> bool:
    if not re.match(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", mac):
        return False
    if mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return False
    try:
        return not bool(int(mac.split(":")[0], 16) & 0x01)
    except Exception:
        return False


def get_iface_mac(iface: str) -> str:
    try:
        p = Path(f"/sys/class/net/{iface}/address")
        if p.exists():
            return normalize_mac(p.read_text(encoding="utf-8").strip())
    except Exception:
        pass
    return ""


# ---------------------------------------------------------------------------
# Domain Normalization, Root Domain Grouping & Service Labels
# ---------------------------------------------------------------------------

MULTI_PART_TLDS: Set[str] = {
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "ac.ir", "co.ir", "org.ir", "net.ir", "gov.ir", "sch.ir", "id.ir",
    "com.tr", "org.tr", "net.tr", "gov.tr", "edu.tr",
    "com.au", "net.au", "org.au", "edu.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp",
    "com.cn", "net.cn", "org.cn", "gov.cn",
    "com.br", "co.in", "co.kr", "com.sg", "com.hk",
}

NOISE_EXACT: Set[str] = {
    "localhost", "wpad", "isatap",
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "captive.apple.com",
    "www.msftconnecttest.com",
    "msftconnecttest.com",
    "dns.msftncsi.com",
    "www.msftncsi.com",
    "detectportal.firefox.com",
    "nmcheck.gnome.org",
    "networkcheck.kde.org",
    "connectivitycheck.platform.hicloud.com",
    "clients1.google.com",
    "clients2.google.com",
    "clients3.google.com",
    "clients4.google.com",
    "mtalk.google.com",
    "alt1-mtalk.google.com",
    "alt2-mtalk.google.com",
    "push.apple.com",
    "gs-loc.apple.com",
    "gsp-ssl.ls.apple.com",
    "bag.itunes.apple.com",
    "init.itunes.apple.com",
    "mesu.apple.com",
    "ocsp.apple.com",
    "ocsp2.apple.com",
    "crl.apple.com",
    "time.apple.com",
    "time.windows.com",
    "time.google.com",
    "time.cloudflare.com",
    "safebrowsing.googleapis.com",
    "safebrowsing.google.com",
    "app-measurement.com",
    "firebaseinstallations.googleapis.com",
    "firebaselogging-pa.googleapis.com",
    "doubleclick.net",
    "google-analytics.com",
    "www.google-analytics.com",
    "ssl.google-analytics.com",
    "googlesyndication.com",
    "googletagmanager.com",
    "resolver.msg.xiaomi.net",
    "tracking.miui.com",
    "sdkconfig.ad.xiaomi.com",
    "data.mistat.xiaomi.com",
    "settings-win.data.microsoft.com",
    "v10.events.data.microsoft.com",
    "telemetry.microsoft.com",
}

NOISE_SUFFIXES: Tuple[str, ...] = (
    ".local",
    ".lan",
    ".arpa",
    ".internal",
    ".home",
    ".ntp.org",
    ".pool.ntp.org",
    ".doubleclick.net",
    ".googlesyndication.com",
    ".googleadservices.com",
    ".push.apple.com",
    ".crashlytics.com",
    ".telemetry.mozilla.org",
    ".events.data.microsoft.com",
    ".dns.google",
)

SERVICE_LABELS: Dict[str, str] = {
    "google.com": "Google",
    "youtube.com": "YouTube",
    "youtu.be": "YouTube",
    "googlevideo.com": "YouTube (Video)",
    "ytimg.com": "YouTube",
    "instagram.com": "Instagram",
    "cdninstagram.com": "Instagram",
    "facebook.com": "Facebook",
    "fbcdn.net": "Facebook / Instagram",
    "whatsapp.com": "WhatsApp",
    "whatsapp.net": "WhatsApp",
    "telegram.org": "Telegram",
    "t.me": "Telegram",
    "telegra.ph": "Telegram",
    "tdesktop.com": "Telegram",
    "x.com": "X (Twitter)",
    "twitter.com": "X (Twitter)",
    "twimg.com": "X (Twitter)",
    "tiktok.com": "TikTok",
    "tiktokcdn.com": "TikTok",
    "openai.com": "OpenAI / ChatGPT",
    "chatgpt.com": "ChatGPT",
    "oaistatic.com": "ChatGPT",
    "deepseek.com": "DeepSeek",
    "anthropic.com": "Claude (Anthropic)",
    "claude.ai": "Claude",
    "gemini.google.com": "Gemini",
    "opera.com": "Opera",
    "anydesk.com": "AnyDesk",
    "dropbox.com": "Dropbox",
    "github.com": "GitHub",
    "githubusercontent.com": "GitHub",
    "gitlab.com": "GitLab",
    "stackoverflow.com": "Stack Overflow",
    "reddit.com": "Reddit",
    "redd.it": "Reddit",
    "wikipedia.org": "Wikipedia",
    "wikimedia.org": "Wikipedia",
    "spotify.com": "Spotify",
    "scdn.co": "Spotify",
    "netflix.com": "Netflix",
    "nflxvideo.net": "Netflix",
    "apple.com": "Apple",
    "icloud.com": "iCloud",
    "microsoft.com": "Microsoft",
    "live.com": "Microsoft",
    "office.com": "Microsoft Office",
    "linkedin.com": "LinkedIn",
    "discord.com": "Discord",
    "discordapp.com": "Discord",
    "twitch.tv": "Twitch",
    "pinterest.com": "Pinterest",
    "amazon.com": "Amazon",
    "digikala.com": "دیجی‌کالا",
    "dkstatics.com": "دیجی‌کالا",
    "aparat.com": "آپارات",
    "varzesh3.com": "ورزش۳",
    "divar.ir": "دیوار",
    "divarcdn.com": "دیوار",
    "snapp.ir": "اسنپ",
    "snappfood.ir": "اسنپ‌فود",
    "tapsi.ir": "تپسی",
    "torob.com": "ترب",
    "bale.ai": "بله",
    "ble.ir": "بله",
    "eitaa.com": "ایتا",
    "rubika.ir": "روبیکا",
    "filimo.com": "فیلیمو",
    "namava.ir": "نماوا",
    "telewebion.com": "تلوبیون",
    "shaparak.ir": "شاپرک",
    "1e100.net": "Google",
}


def sanitize_host(host: str) -> str:
    h = host.strip().lower().rstrip(".")
    if ":" in h and not h.startswith("["):
        h = h.split(":", 1)[0]
    if not h or len(h) > 253:
        return ""
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", h):
        return ""
    if not re.match(r"^[a-z0-9._-]+$", h) or "." not in h:
        return ""
    return h


def extract_root_domain(host: str) -> str:
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def is_noise_domain(host: str, root: str) -> bool:
    if host in NOISE_EXACT or root in NOISE_EXACT:
        return True
    for suf in NOISE_SUFFIXES:
        if host.endswith(suf):
            return True
    if host.startswith("_"):
        return True
    return False


def get_service_label(host: str, root: str) -> str:
    if host in SERVICE_LABELS:
        return SERVICE_LABELS[host]
    if root in SERVICE_LABELS:
        return SERVICE_LABELS[root]
    if "instagram" in host:
        return "Instagram"
    return ""


# ---------------------------------------------------------------------------
# Wildcard Block Pattern Validation & Compilation
# ---------------------------------------------------------------------------

def normalize_block_pattern(raw: str) -> Tuple[Optional[str], Optional[str]]:
    """
    Normalize and validate a user-entered domain/wildcard pattern.
    Accepts domains (instagram.com), wildcards (*.porn.*, *casino*, *.tiktok.com),
    or pasted URLs (https://www.example.com/path -> www.example.com).
    Returns (normalized_pattern, error_message_fa).
    """
    p = (raw or "").strip().lower()
    if "://" in p:
        p = p.split("://", 1)[1]
    p = p.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if ":" in p:
        p = p.split(":", 1)[0]
    p = p.strip().rstrip(".")
    while "**" in p:
        p = p.replace("**", "*")

    if not p:
        return None, "الگوی دامنه نمی‌تواند خالی باشد."
    if len(p) > 200:
        return None, "طول الگو بیش از حد مجاز است."
    if not re.match(r"^[a-z0-9*._-]+$", p):
        return None, "فقط حروف انگلیسی، اعداد، نقطه، خط‌تیره و ستاره (*) مجاز است."
    # Must contain at least 2 non-wildcard characters to avoid blocking the whole internet
    core = p.replace("*", "").replace(".", "").replace("-", "").replace("_", "")
    if len(core) < 2:
        return None, "الگو بیش از حد کلی است (حداقل ۲ کاراکتر واقعی نام سایت لازم است)."
    if p in ("localhost", "openwrt", "openwrt.lan"):
        return None, "امکان مسدودسازی دامنه محلی روتر وجود ندارد."
    return p, None


def compile_block_regex(pattern: str) -> re.Pattern:
    """
    Compile a normalized pattern to a domain regex:
    - 'example.com' -> matches 'example.com' and '*.example.com'
    - '*.porn.*'    -> matches 'www.porn.com', 'porn.com', 'a.b.porn.org', etc.
    - '*casino*'    -> matches any domain containing 'casino'
    """
    if "*" not in pattern:
        esc = re.escape(pattern)
        return re.compile(rf"^(?:.+\.)?{esc}$", re.I)

    # Smart handling for leading '*.' so '*.porn.*' also matches bare 'porn.com'
    if pattern.startswith("*."):
        rest = pattern[2:]
        esc_full = re.escape(pattern).replace(r"\*", ".*")
        esc_rest = re.escape(rest).replace(r"\*", ".*")
        return re.compile(rf"^(?:{esc_full}|{esc_rest})$", re.I)

    esc = re.escape(pattern).replace(r"\*", ".*")
    return re.compile(rf"^{esc}$", re.I)


# ---------------------------------------------------------------------------
# Kernel cBPF Assembler & Passive DNS/TLS-SNI/QUIC/HTTP Sniffer
# ---------------------------------------------------------------------------

def _compile_bpf(instructions: List[Tuple]) -> bytes:
    labels: Dict[str, int] = {}
    code_list: List[Tuple] = []
    for item in instructions:
        if item[0] == "label":
            labels[item[1]] = len(code_list)
        else:
            code_list.append(item)

    def rel(target: Optional[str], idx: int) -> int:
        if target is None:
            return 0
        off = labels[target] - (idx + 1)
        if not (0 <= off <= 255):
            raise ValueError(f"BPF jump out of range: {target} ({off})")
        return off

    out = bytearray()
    for idx, insn in enumerate(code_list):
        op = insn[0]
        if op == "ldh":
            out += struct.pack("HBBI", 0x28, 0, 0, insn[1])
        elif op == "ldb":
            out += struct.pack("HBBI", 0x30, 0, 0, insn[1])
        elif op == "ldx_msh":
            out += struct.pack("HBBI", 0xB1, 0, 0, insn[1])
        elif op == "ldh_x":
            out += struct.pack("HBBI", 0x48, 0, 0, insn[1])
        elif op == "ldb_x":
            out += struct.pack("HBBI", 0x50, 0, 0, insn[1])
        elif op == "ldw_x":
            out += struct.pack("HBBI", 0x40, 0, 0, insn[1])
        elif op == "and_k":
            out += struct.pack("HBBI", 0x54, 0, 0, insn[1])
        elif op == "rsh_k":
            out += struct.pack("HBBI", 0x74, 0, 0, insn[1])
        elif op == "add_x":
            out += struct.pack("HBBI", 0x0C, 0, 0, 0)
        elif op == "tax":
            out += struct.pack("HBBI", 0x07, 0, 0, 0)
        elif op == "jeq":
            out += struct.pack("HBBI", 0x15, rel(insn[2], idx), rel(insn[3], idx), insn[1])
        elif op == "jgt":
            out += struct.pack("HBBI", 0x25, rel(insn[2], idx), rel(insn[3], idx), insn[1])
        elif op == "jge":
            out += struct.pack("HBBI", 0x35, rel(insn[2], idx), rel(insn[3], idx), insn[1])
        elif op == "jset":
            out += struct.pack("HBBI", 0x45, rel(insn[2], idx), rel(insn[3], idx), insn[1])
        elif op == "jmp":
            off = labels[insn[1]] - (idx + 1)
            if off < 0:
                raise ValueError(f"Negative BPF jump: {insn[1]}")
            out += struct.pack("HBBI", 0x05, 0, 0, off)
        elif op == "ret":
            out += struct.pack("HBBI", 0x06, 0, 0, insn[1])
        else:
            raise ValueError(f"Unknown BPF op: {op}")
    return bytes(out)


def build_web_traffic_bpf() -> bytes:
    """
    Kernel cBPF filter accepting only:
      - IPv4 UDP dst port 53 (DNS queries)
      - IPv4 UDP dst port 443 with QUIC Long Header Initial (>=1200 bytes)
      - IPv4 TCP dst port 443 with TLS ClientHello start (0x16...0x01) OR small continuation (<1480 bytes, >60 bytes)
      - IPv4 TCP dst port 80 starting with HTTP GET / POST / HEAD
      - IPv6 UDP dst port 53 or QUIC Long Header on dst port 443
    """
    prog: List[Tuple] = [
        ("ldh", 12),
        ("jeq", 0x0800, "ipv4", None),
        ("jeq", 0x86DD, "ipv6", "reject"),

        ("label", "ipv4"),
        ("ldh", 20),
        ("jset", 0x1FFF, "reject", None),
        ("ldb", 23),
        ("jeq", 17, "udp4", None),
        ("jeq", 6, "tcp4", "reject"),

        ("label", "udp4"),
        ("ldx_msh", 14),
        ("ldh_x", 14),  # UDP src port (DNS answers)
        ("jeq", 53, "accept", None),
        ("ldh_x", 16),  # UDP dst port
        ("jeq", 53, "accept", None),
        ("jeq", 443, "quic4", "reject"),

        ("label", "quic4"),
        ("ldh", 16),
        ("jge", 1200, None, "reject"),
        ("ldb_x", 22),
        ("and_k", 0xC0),
        ("jeq", 0xC0, "accept", "reject"),

        ("label", "tcp4"),
        ("ldx_msh", 14),
        ("ldh_x", 16),  # TCP dst port
        ("jeq", 443, "tls4", None),
        ("jeq", 80, "http4", "reject"),

        ("label", "tls4"),
        ("ldb_x", 26),
        ("and_k", 0xF0),
        ("rsh_k", 2),
        ("add_x",),
        ("tax",),
        ("ldb_x", 14),
        ("jeq", 0x16, "tls_chk_hs", "tls_cont"),

        ("label", "tls_chk_hs"),
        ("ldb_x", 19),
        ("jeq", 0x01, "accept", "tls_cont"),

        ("label", "tls_cont"),
        ("ldh", 16),
        ("jgt", 60, None, "reject"),
        ("jge", 1480, "reject", "accept"),

        ("label", "http4"),
        ("ldb_x", 26),
        ("and_k", 0xF0),
        ("rsh_k", 2),
        ("add_x",),
        ("tax",),
        ("ldw_x", 14),
        ("jeq", 0x47455420, "accept", None),
        ("jeq", 0x504F5354, "accept", None),
        ("jeq", 0x48454144, "accept", "reject"),

        ("label", "ipv6"),
        ("ldb", 20),
        ("jeq", 17, None, "reject"),
        ("ldh", 54),
        ("jeq", 53, "accept", None),
        ("ldh", 56),
        ("jeq", 53, "accept", None),
        ("jeq", 443, "quic6", "reject"),

        ("label", "quic6"),
        ("ldb", 62),
        ("and_k", 0xC0),
        ("jeq", 0xC0, "accept", "reject"),

        ("label", "accept"),
        ("ret", 65535),
        ("label", "reject"),
        ("ret", 0),
    ]
    return _compile_bpf(prog)


def parse_dns_name(data: bytes, offset: int) -> Tuple[str, int]:
    labels: List[str] = []
    jumped = False
    orig_off = offset
    seen: Set[int] = set()
    n = len(data)
    while offset < n:
        if offset in seen:
            break
        seen.add(offset)
        ln = data[offset]
        if ln == 0:
            if not jumped:
                orig_off = offset + 1
            break
        if (ln & 0xC0) == 0xC0:
            if offset + 1 >= n:
                break
            ptr = ((ln & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                orig_off = offset + 2
            offset = ptr
            jumped = True
        else:
            offset += 1
            if offset + ln > n:
                break
            labels.append(data[offset : offset + ln].decode("utf-8", "replace"))
            offset += ln
    return ".".join(labels), orig_off


def parse_dns_query_host(payload: bytes) -> str:
    if len(payload) < 13:
        return ""
    flags, qdcount = struct.unpack(">HH", payload[2:6])
    if (flags & 0x8000) != 0 or qdcount == 0:
        return ""
    qname, _ = parse_dns_name(payload, 12)
    return sanitize_host(qname)


def parse_dns_response_ips(payload: bytes) -> Tuple[str, List[str]]:
    """Extract (question_host, [resolved_ipv4_or_ipv6, ...]) from a DNS response packet."""
    n = len(payload)
    if n < 17:
        return "", []
    flags, qdcount, ancount = struct.unpack(">HHH", payload[2:8])
    if (flags & 0x8000) == 0 or (flags & 0x000F) != 0 or qdcount == 0 or ancount == 0:
        return "", []
    offset = 12
    qname = ""
    for i in range(min(qdcount, 8)):
        name, next_off = parse_dns_name(payload, offset)
        if i == 0:
            qname = sanitize_host(name)
        offset = next_off + 4
        if offset > n:
            return qname, []
    if not qname:
        return "", []
    ips: List[str] = []
    for _ in range(min(ancount, 32)):
        if offset >= n:
            break
        _, next_off = parse_dns_name(payload, offset)
        if next_off + 10 > n:
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", payload[next_off : next_off + 10])
        rdata_off = next_off + 10
        offset = rdata_off + rdlen
        if offset > n:
            break
        if rtype == 1 and rdlen == 4:
            ips.append(socket.inet_ntoa(payload[rdata_off:offset]))
        elif rtype == 28 and rdlen == 16:
            ips.append(socket.inet_ntop(socket.AF_INET6, payload[rdata_off:offset]))
    return qname, ips


def build_dns_nxdomain_reply(query: bytes) -> Optional[bytes]:
    """Build a valid RFC 1035 NXDOMAIN response from a DNS query packet."""
    if len(query) < 13:
        return None
    txid = query[0:2]
    req_flags, qdcount = struct.unpack(">HH", query[2:6])
    if (req_flags & 0x8000) != 0 or qdcount == 0:
        return None
    rd = req_flags & 0x0100
    # QR=1(0x8000) | AA=1(0x0400) | RD | RA=1(0x0080) | RCODE=3 NXDOMAIN
    resp_flags = 0x8483 | rd
    _, q_end = parse_dns_name(query, 12)
    if q_end + 4 > len(query):
        return None
    question = query[12 : q_end + 4]
    return txid + struct.pack(">HHHHH", resp_flags, 1, 0, 0, 0) + question


def resolve_domain_ips_via_dns(host: str, dns_ip: str = "127.0.0.1", dns_port: int = 2004) -> Tuple[List[str], List[str]]:
    """Query upstream dnsmasq directly for A and AAAA records of a domain."""
    v4: List[str] = []
    v6: List[str] = []
    q_labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in host.strip(".").split(".") if p) + b"\x00"
    for qtype in (1, 28):
        pkt = struct.pack(">HHHHHH", 0x4242 + qtype, 0x0100, 1, 0, 0, 0) + q_labels + struct.pack(">HH", qtype, 1)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1.2)
        try:
            s.sendto(pkt, (dns_ip, dns_port))
            resp, _ = s.recvfrom(4096)
            if len(resp) < 12:
                continue
            _id, _fl, qd, an, _ns, _ar = struct.unpack(">HHHHHH", resp[:12])
            off = 12
            for _ in range(qd):
                _, off = parse_dns_name(resp, off)
                off += 4
            for _ in range(an):
                if off >= len(resp):
                    break
                _, off = parse_dns_name(resp, off)
                if off + 10 > len(resp):
                    break
                rtype, _rcls, _ttl, rdlen = struct.unpack(">HHIH", resp[off : off + 10])
                off += 10
                if off + rdlen > len(resp):
                    break
                rdata = resp[off : off + rdlen]
                off += rdlen
                if rtype == 1 and rdlen == 4:
                    v4.append(socket.inet_ntoa(rdata))
                elif rtype == 28 and rdlen == 16:
                    v6.append(socket.inet_ntop(socket.AF_INET6, rdata))
        except Exception:
            pass
        finally:
            s.close()
    return v4, v6


SHARED_CDN_NETS = (
    ipaddress.ip_network("104.16.0.0/12"),    # Cloudflare
    ipaddress.ip_network("172.64.0.0/13"),    # Cloudflare
    ipaddress.ip_network("162.158.0.0/15"),   # Cloudflare
    ipaddress.ip_network("188.114.96.0/20"),  # Cloudflare
    ipaddress.ip_network("151.101.0.0/16"),   # Fastly
    ipaddress.ip_network("142.250.0.0/15"),   # Google
    ipaddress.ip_network("172.217.0.0/16"),   # Google
    ipaddress.ip_network("216.58.192.0/19"),  # Google
)


def is_shared_cdn_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
            return True
        if ip_obj.version == 4:
            return any(ip_obj in net for net in SHARED_CDN_NETS)
    except Exception:
        return True
    return False


BYPASS_DOH_HOSTS: Set[str] = {
    "mask.icloud.com",
    "mask-h2.icloud.com",
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "one.one.one.one",
    "dns.quad9.net",
    "doh.opendns.com",
    "dns.adguard-dns.com",
    "dns.nextdns.io",
}

BYPASS_DOH_IPS_V4: Tuple[str, ...] = (
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
)


def extract_tls_sni(payload: bytes, has_record_hdr: bool = True) -> str:
    if has_record_hdr:
        if len(payload) < 44 or payload[0] != 0x16 or payload[5] != 0x01:
            return ""
        pos = 43
    else:
        if len(payload) < 39 or payload[0] != 0x01:
            return ""
        pos = 38

    if pos >= len(payload):
        return ""
    pos += 1 + payload[pos]
    if pos + 2 > len(payload):
        return ""
    cs_len = struct.unpack(">H", payload[pos : pos + 2])[0]
    pos += 2 + cs_len
    if pos + 1 > len(payload):
        return ""
    cm_len = payload[pos]
    pos += 1 + cm_len
    if pos + 2 > len(payload):
        return ""
    ext_len = struct.unpack(">H", payload[pos : pos + 2])[0]
    pos += 2
    end = min(len(payload), pos + ext_len)
    while pos + 4 <= end:
        etype, elen = struct.unpack(">HH", payload[pos : pos + 4])
        pos += 4
        if pos + elen > end:
            break
        if etype == 0 and elen >= 5:
            list_len = struct.unpack(">H", payload[pos : pos + 2])[0]
            if elen >= 5 and list_len >= 3 and payload[pos + 2] == 0:
                sni_len = struct.unpack(">H", payload[pos + 3 : pos + 5])[0]
                if pos + 5 + sni_len <= pos + elen:
                    raw = payload[pos + 5 : pos + 5 + sni_len].decode("utf-8", "replace")
                    return sanitize_host(raw)
        pos += elen
    return ""


class _QuicCrypto:
    """Minimal OpenSSL libcrypto wrapper for QUIC Initial (RFC 9001) SNI decryption."""

    QUIC_V1_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
    QUIC_V2_SALT = bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9")

    def __init__(self) -> None:
        self.lib = None
        for path in ("/usr/lib/libcrypto.so.3", "libcrypto.so.3", "libcrypto.so.1.1"):
            try:
                lib = ctypes.CDLL(path)
                lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
                lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
                lib.EVP_aes_128_ecb.restype = ctypes.c_void_p
                lib.EVP_aes_128_gcm.restype = ctypes.c_void_p
                lib.EVP_EncryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
                lib.EVP_EncryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int]
                lib.EVP_DecryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
                lib.EVP_DecryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int]
                lib.EVP_DecryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
                lib.EVP_CIPHER_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
                self.lib = lib
                break
            except Exception:
                continue

    def _aes128_ecb_mask(self, key: bytes, sample: bytes) -> bytes:
        if not self.lib or len(sample) < 16:
            return b""
        ctx = self.lib.EVP_CIPHER_CTX_new()
        try:
            self.lib.EVP_EncryptInit_ex(ctx, self.lib.EVP_aes_128_ecb(), None, key, None)
            out = ctypes.create_string_buffer(32)
            outl = ctypes.c_int(0)
            self.lib.EVP_EncryptUpdate(ctx, out, ctypes.byref(outl), sample[:16], 16)
            return out.raw[:16]
        finally:
            self.lib.EVP_CIPHER_CTX_free(ctx)

    def _aes128_gcm_decrypt(self, key: bytes, iv: bytes, aad: bytes, ct: bytes, tag: bytes) -> bytes:
        if not self.lib:
            return b""
        ctx = self.lib.EVP_CIPHER_CTX_new()
        try:
            if not self.lib.EVP_DecryptInit_ex(ctx, self.lib.EVP_aes_128_gcm(), None, None, None):
                return b""
            self.lib.EVP_CIPHER_CTX_ctrl(ctx, 0x9, len(iv), None)
            if not self.lib.EVP_DecryptInit_ex(ctx, None, None, key, iv):
                return b""
            outl = ctypes.c_int(0)
            if aad:
                self.lib.EVP_DecryptUpdate(ctx, None, ctypes.byref(outl), aad, len(aad))
            out = ctypes.create_string_buffer(len(ct) + 16)
            if not self.lib.EVP_DecryptUpdate(ctx, out, ctypes.byref(outl), ct, len(ct)):
                return b""
            pt_len = outl.value
            tag_buf = ctypes.create_string_buffer(tag)
            self.lib.EVP_CIPHER_CTX_ctrl(ctx, 0x11, len(tag), tag_buf)
            fin_len = ctypes.c_int(0)
            if self.lib.EVP_DecryptFinal_ex(ctx, ctypes.byref(out, pt_len), ctypes.byref(fin_len)) != 1:
                return b""
            return out.raw[: pt_len + fin_len.value]
        finally:
            self.lib.EVP_CIPHER_CTX_free(ctx)

    @staticmethod
    def _hkdf_expand_label(secret: bytes, label: bytes, length: int) -> bytes:
        full = b"tls13 " + label
        info = struct.pack(">HB", length, len(full)) + full + b"\x00"
        t = b""
        okm = b""
        c = 1
        while len(okm) < length:
            t = hmac.new(secret, t + info + bytes([c]), hashlib.sha256).digest()
            okm += t
            c += 1
        return okm[:length]

    @staticmethod
    def _read_varint(buf: bytes, off: int) -> Tuple[int, int]:
        if off >= len(buf):
            return 0, -1
        b0 = buf[off]
        prefix = b0 >> 6
        ln = 1 << prefix
        if off + ln > len(buf):
            return 0, -1
        val = b0 & 0x3F
        for i in range(1, ln):
            val = (val << 8) | buf[off + i]
        return val, off + ln

    def extract_initial_crypto_chunks(self, pkt: bytes) -> List[Tuple[int, bytes]]:
        if not self.lib or len(pkt) < 64:
            return []
        flags = pkt[0]
        if (flags & 0xC0) != 0xC0:
            return []
        ver = struct.unpack(">I", pkt[1:5])[0]
        pkt_type = (flags >> 4) & 0x03
        if ver == 0x00000001 and pkt_type == 0:
            salt, l_key, l_iv, l_hp = self.QUIC_V1_SALT, b"quic key", b"quic iv", b"quic hp"
        elif ver == 0x6B3343CF and pkt_type == 1:
            salt, l_key, l_iv, l_hp = self.QUIC_V2_SALT, b"quicv2 key", b"quicv2 iv", b"quicv2 hp"
        else:
            return []

        off = 5
        dcid_len = pkt[off]
        off += 1
        if dcid_len > 20 or off + dcid_len >= len(pkt):
            return []
        dcid = pkt[off : off + dcid_len]
        off += dcid_len

        scid_len = pkt[off]
        off += 1
        if scid_len > 20 or off + scid_len >= len(pkt):
            return []
        off += scid_len

        tok_len, off = self._read_varint(pkt, off)
        if off < 0 or off + tok_len >= len(pkt):
            return []
        off += tok_len

        rem_len, off = self._read_varint(pkt, off)
        if off < 0 or rem_len < 20:
            return []
        pn_off = off
        pkt_end = min(len(pkt), pn_off + rem_len)
        sample_off = pn_off + 4
        if sample_off + 16 > pkt_end:
            return []

        init_sec = hmac.new(salt, dcid, hashlib.sha256).digest()
        c_sec = self._hkdf_expand_label(init_sec, b"client in", 32)
        key = self._hkdf_expand_label(c_sec, l_key, 16)
        iv = self._hkdf_expand_label(c_sec, l_iv, 12)
        hp = self._hkdf_expand_label(c_sec, l_hp, 16)

        mask = self._aes128_ecb_mask(hp, pkt[sample_off : sample_off + 16])
        if not mask:
            return []

        unmasked_flags = flags ^ (mask[0] & 0x0F)
        pn_len = (unmasked_flags & 0x03) + 1
        if pn_off + pn_len + 16 > pkt_end:
            return []

        pn_bytes = bytes(pkt[pn_off + i] ^ mask[1 + i] for i in range(pn_len))
        pn_val = int.from_bytes(pn_bytes, "big")
        nonce = bytes(iv[i] ^ (((pn_val >> (8 * (11 - i))) & 0xFF) if i >= 8 else 0) for i in range(12))

        aad = bytes([unmasked_flags]) + pkt[1:pn_off] + pn_bytes
        ct_and_tag = pkt[pn_off + pn_len : pkt_end]
        if len(ct_and_tag) <= 16:
            return []
        pt = self._aes128_gcm_decrypt(key, nonce, aad, ct_and_tag[:-16], ct_and_tag[-16:])
        if not pt:
            return []

        chunks: List[Tuple[int, bytes]] = []
        p = 0
        while p < len(pt):
            ftype = pt[p]
            p += 1
            if ftype in (0x00, 0x01):
                continue
            elif ftype == 0x06:
                c_off, p = self._read_varint(pt, p)
                if p < 0:
                    break
                c_len, p = self._read_varint(pt, p)
                if p < 0 or p + c_len > len(pt):
                    break
                chunks.append((c_off, pt[p : p + c_len]))
                p += c_len
            else:
                break
        return chunks


QUIC_CRYPTO = _QuicCrypto()


def extract_http_host(payload: bytes) -> str:
    if not payload.startswith((b"GET ", b"POST ", b"HEAD ")):
        return ""
    head = payload[:1500].decode("latin-1", "replace")
    m = re.search(r"(?im)^Host:\s*([^\r\n]+)", head)
    if not m:
        return ""
    return sanitize_host(m.group(1))


def _ip_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_raw_tcp_rst_frame(
    router_mac_bytes: bytes,
    client_mac_bytes: bytes,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    seq: int,
    ack: int,
) -> bytes:
    """Build an Ethernet + IPv4 + TCP RST/ACK frame to terminate a blocked flow immediately."""
    src_b = socket.inet_aton(src_ip)
    dst_b = socket.inet_aton(dst_ip)
    eth = client_mac_bytes + router_mac_bytes + b"\x08\x00"

    ip_no_ck = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 40, 0, 0x4000, 64, 6, 0, src_b, dst_b)
    ip_ck = _ip_checksum(ip_no_ck)
    ip_hdr = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 40, 0, 0x4000, 64, 6, ip_ck, src_b, dst_b)

    tcp_no_ck = struct.pack(">HHIIHHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, (5 << 12) | 0x14, 0, 0, 0)
    pseudo = src_b + dst_b + struct.pack(">BBH", 0, 6, 20) + tcp_no_ck
    tcp_ck = _ip_checksum(pseudo)
    tcp_hdr = struct.pack(">HHIIHHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, (5 << 12) | 0x14, 0, 0, tcp_ck)
    return eth + ip_hdr + tcp_hdr


# ---------------------------------------------------------------------------
# SQLite Storage (Traffic History + Block Rules + Blocked Events)
# ---------------------------------------------------------------------------

class TrafficStore:
    def __init__(self, db_path: Path, flush_interval: float = 12.0, retention_days: int = 14):
        self.db_path = db_path
        self.flush_interval = flush_interval
        self.retention_days = retention_days
        self.lock = threading.RLock()
        self.pending_stats: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self.pending_bytes: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self.pending_events: List[Tuple[int, str, str, str, str, str, int]] = []
        self.recent_dedup: Dict[Tuple[str, str], int] = {}
        self._last_flush = time.time()
        self._last_prune = time.time()

        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=10.0)
        self.conn.row_factory = sqlite3.Row
        with self.lock:
            self.conn.execute("PRAGMA journal_mode=WAL;")
            self.conn.execute("PRAGMA synchronous=NORMAL;")
            self.conn.execute("PRAGMA busy_timeout=5000;")
            self._init_schema()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS site_stats (
                mac TEXT NOT NULL,
                host TEXT NOT NULL,
                root_domain TEXT NOT NULL,
                proto TEXT NOT NULL,
                hits INTEGER NOT NULL DEFAULT 1,
                first_seen INTEGER NOT NULL,
                last_seen INTEGER NOT NULL,
                last_ip TEXT NOT NULL DEFAULT '',
                is_noise INTEGER NOT NULL DEFAULT 0,
                tx_bytes INTEGER NOT NULL DEFAULT 0,
                rx_bytes INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (mac, host)
            );
            CREATE INDEX IF NOT EXISTS idx_stats_last_seen ON site_stats(last_seen DESC);
            CREATE INDEX IF NOT EXISTS idx_stats_root ON site_stats(root_domain);

            CREATE TABLE IF NOT EXISTS visit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                mac TEXT NOT NULL,
                ip TEXT NOT NULL,
                host TEXT NOT NULL,
                root_domain TEXT NOT NULL,
                proto TEXT NOT NULL,
                is_noise INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_events_ts ON visit_events(ts DESC);
            CREATE INDEX IF NOT EXISTS idx_events_mac_ts ON visit_events(mac, ts DESC);

            CREATE TABLE IF NOT EXISTS block_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                pattern TEXT NOT NULL,
                target_mac TEXT NOT NULL DEFAULT 'all',
                enabled INTEGER NOT NULL DEFAULT 1,
                note TEXT NOT NULL DEFAULT '',
                hit_count INTEGER NOT NULL DEFAULT 0,
                last_blocked_ts INTEGER NOT NULL DEFAULT 0,
                created_ts INTEGER NOT NULL
            );
            CREATE UNIQUE INDEX IF NOT EXISTS idx_block_unique ON block_rules(pattern, target_mac);

            CREATE TABLE IF NOT EXISTS blocked_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                mac TEXT NOT NULL,
                ip TEXT NOT NULL,
                host TEXT NOT NULL,
                pattern TEXT NOT NULL,
                proto TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_blocked_ts ON blocked_events(ts DESC);

            CREATE TABLE IF NOT EXISTS device_policies (
                mac TEXT PRIMARY KEY,
                blocked_all INTEGER NOT NULL DEFAULT 0,
                down_kbps INTEGER NOT NULL DEFAULT 0,
                up_kbps INTEGER NOT NULL DEFAULT 0,
                note TEXT NOT NULL DEFAULT '',
                updated_ts INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS auth_sessions (
                token_hash TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                created_ts INTEGER NOT NULL,
                expires_ts INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_sessions_exp ON auth_sessions(expires_ts);
            """
        )
        cols = {str(r["name"]) for r in self.conn.execute("PRAGMA table_info(site_stats)").fetchall()}
        if "tx_bytes" not in cols:
            self.conn.execute("ALTER TABLE site_stats ADD COLUMN tx_bytes INTEGER NOT NULL DEFAULT 0;")
        if "rx_bytes" not in cols:
            self.conn.execute("ALTER TABLE site_stats ADD COLUMN rx_bytes INTEGER NOT NULL DEFAULT 0;")
        self.conn.commit()

    def record(self, mac: str, ip: str, host: str, proto: str, ts: Optional[int] = None) -> None:
        h = sanitize_host(host)
        if not h or not is_valid_unicast_mac(mac):
            return
        now_ts = int(ts if ts is not None else time.time())
        root = extract_root_domain(h)
        noise = 1 if is_noise_domain(h, root) else 0

        with self.lock:
            key = (mac, h)
            st = self.pending_stats.get(key)
            if st is None:
                self.pending_stats[key] = {
                    "root": root,
                    "proto": proto,
                    "hits": 1,
                    "first_seen": now_ts,
                    "last_seen": now_ts,
                    "last_ip": ip,
                    "is_noise": noise,
                }
            else:
                st["hits"] += 1
                if now_ts >= st["last_seen"]:
                    st["last_seen"] = now_ts
                    if ip:
                        st["last_ip"] = ip
                    if proto in ("HTTPS", "QUIC", "HTTP") or st["proto"] == "DNS":
                        st["proto"] = proto

            prev_ts = self.recent_dedup.get(key, 0)
            if now_ts - prev_ts >= 60:
                self.recent_dedup[key] = now_ts
                self.pending_events.append((now_ts, mac, ip, h, root, proto, noise))

            if len(self.recent_dedup) > 6000:
                cutoff = now_ts - 120
                self.recent_dedup = {k: v for k, v in self.recent_dedup.items() if v >= cutoff}

    def record_bytes(self, mac: str, host: str, tx_bytes: int, rx_bytes: int, ts: Optional[int] = None) -> None:
        if tx_bytes <= 0 and rx_bytes <= 0:
            return
        h = sanitize_host(host)
        if not h or not is_valid_unicast_mac(mac):
            return
        now_ts = int(ts if ts is not None else time.time())
        root = extract_root_domain(h)
        noise = 1 if is_noise_domain(h, root) else 0
        tx = max(0, int(tx_bytes))
        rx = max(0, int(rx_bytes))
        with self.lock:
            key = (mac, h)
            cur = self.pending_bytes.get(key)
            if cur is None:
                self.pending_bytes[key] = {
                    "root": root,
                    "is_noise": noise,
                    "tx": tx,
                    "rx": rx,
                    "last_seen": now_ts,
                }
            else:
                cur["tx"] += tx
                cur["rx"] += rx
                if now_ts >= cur["last_seen"]:
                    cur["last_seen"] = now_ts

    def flush_if_due(self, force: bool = False) -> None:
        now = time.time()
        with self.lock:
            if not self.pending_stats and not self.pending_bytes and not self.pending_events:
                return
            if not force and (now - self._last_flush) < self.flush_interval and len(self.pending_events) < 200:
                return
            stats_items = list(self.pending_stats.items())
            bytes_items = list(self.pending_bytes.items())
            events_items = list(self.pending_events)
            self.pending_stats.clear()
            self.pending_bytes.clear()
            self.pending_events.clear()
            self._last_flush = now

            try:
                with self.conn:
                    for (mac, host), st in stats_items:
                        self.conn.execute(
                            """
                            INSERT INTO site_stats (mac, host, root_domain, proto, hits, first_seen, last_seen, last_ip, is_noise)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(mac, host) DO UPDATE SET
                                hits = site_stats.hits + excluded.hits,
                                last_seen = MAX(site_stats.last_seen, excluded.last_seen),
                                last_ip = CASE WHEN excluded.last_ip != '' THEN excluded.last_ip ELSE site_stats.last_ip END,
                                proto = CASE
                                    WHEN excluded.proto IN ('HTTPS', 'QUIC', 'HTTP') THEN excluded.proto
                                    ELSE site_stats.proto
                                END
                            """,
                            (
                                mac,
                                host,
                                st["root"],
                                st["proto"],
                                st["hits"],
                                st["first_seen"],
                                st["last_seen"],
                                st["last_ip"],
                                st["is_noise"],
                            ),
                        )
                    for (mac, host), bt in bytes_items:
                        self.conn.execute(
                            """
                            INSERT INTO site_stats (mac, host, root_domain, proto, hits, first_seen, last_seen, last_ip, is_noise, tx_bytes, rx_bytes)
                            VALUES (?, ?, ?, 'HTTPS', 0, ?, ?, '', ?, ?, ?)
                            ON CONFLICT(mac, host) DO UPDATE SET
                                tx_bytes = site_stats.tx_bytes + excluded.tx_bytes,
                                rx_bytes = site_stats.rx_bytes + excluded.rx_bytes,
                                last_seen = MAX(site_stats.last_seen, excluded.last_seen)
                            """,
                            (
                                mac,
                                host,
                                bt["root"],
                                bt["last_seen"],
                                bt["last_seen"],
                                bt["is_noise"],
                                bt["tx"],
                                bt["rx"],
                            ),
                        )
                    if events_items:
                        self.conn.executemany(
                            """
                            INSERT INTO visit_events (ts, mac, ip, host, root_domain, proto, is_noise)
                            VALUES (?, ?, ?, ?, ?, ?, ?)
                            """,
                            events_items,
                        )
            except Exception as exc:
                logger.warning("SQLite flush error: %s", exc)

            if (now - self._last_prune) >= 3600:
                self._prune_old(int(now))
                self._last_prune = now

    def _prune_old(self, now_ts: int) -> None:
        try:
            cutoff = now_ts - (self.retention_days * 86400)
            with self.conn:
                self.conn.execute("DELETE FROM visit_events WHERE ts < ?", (cutoff,))
                self.conn.execute("DELETE FROM site_stats WHERE last_seen < ?", (cutoff,))
                self.conn.execute("DELETE FROM blocked_events WHERE ts < ?", (cutoff,))
                self.conn.execute(
                    """
                    DELETE FROM visit_events WHERE id IN (
                        SELECT id FROM visit_events ORDER BY ts DESC LIMIT -1 OFFSET 100000
                    )
                    """
                )
                self.conn.execute(
                    """
                    DELETE FROM blocked_events WHERE id IN (
                        SELECT id FROM blocked_events ORDER BY ts DESC LIMIT -1 OFFSET 10000
                    )
                    """
                )
        except Exception as exc:
            logger.debug("Prune error: %s", exc)

    def clear_history(self, mac: Optional[str] = None) -> None:
        with self.lock:
            self.pending_stats.clear()
            self.pending_bytes.clear()
            self.pending_events.clear()
            self.recent_dedup.clear()
            with self.conn:
                if mac:
                    self.conn.execute("DELETE FROM visit_events WHERE mac = ?", (mac,))
                    self.conn.execute("DELETE FROM site_stats WHERE mac = ?", (mac,))
                else:
                    self.conn.execute("DELETE FROM visit_events")
                    self.conn.execute("DELETE FROM site_stats")

    # ---- Block Rules CRUD ----

    def list_block_rules(self) -> List[Dict[str, Any]]:
        with self.lock:
            return [
                dict(r)
                for r in self.conn.execute(
                    "SELECT id, pattern, target_mac, enabled, note, hit_count, last_blocked_ts, created_ts FROM block_rules ORDER BY id DESC"
                ).fetchall()
            ]

    def add_block_rule(self, pattern: str, target_mac: str = "all", note: str = "") -> Dict[str, Any]:
        now_ts = int(time.time())
        tmac = "all" if not target_mac or target_mac.lower() == "all" else normalize_mac(target_mac)
        with self.lock:
            with self.conn:
                cur = self.conn.execute(
                    """
                    INSERT INTO block_rules (pattern, target_mac, enabled, note, hit_count, last_blocked_ts, created_ts)
                    VALUES (?, ?, 1, ?, 0, 0, ?)
                    ON CONFLICT(pattern, target_mac) DO UPDATE SET
                        enabled = 1,
                        note = CASE WHEN excluded.note != '' THEN excluded.note ELSE block_rules.note END
                    """,
                    (pattern, tmac, note.strip(), now_ts),
                )
                row = self.conn.execute(
                    "SELECT id, pattern, target_mac, enabled, note, hit_count, last_blocked_ts, created_ts FROM block_rules WHERE pattern = ? AND target_mac = ?",
                    (pattern, tmac),
                ).fetchone()
            return dict(row) if row else {"id": cur.lastrowid, "pattern": pattern, "target_mac": tmac, "enabled": 1}

    def toggle_block_rule(self, rule_id: int, enabled: bool) -> bool:
        with self.lock:
            with self.conn:
                cur = self.conn.execute(
                    "UPDATE block_rules SET enabled = ? WHERE id = ?",
                    (1 if enabled else 0, int(rule_id)),
                )
                return cur.rowcount > 0

    def delete_block_rule(self, rule_id: int) -> bool:
        with self.lock:
            with self.conn:
                cur = self.conn.execute("DELETE FROM block_rules WHERE id = ?", (int(rule_id),))
                return cur.rowcount > 0

    def record_blocked_hit(self, rule_id: int, pattern: str, mac: str, ip: str, host: str, proto: str) -> None:
        now_ts = int(time.time())
        with self.lock:
            try:
                with self.conn:
                    self.conn.execute(
                        "UPDATE block_rules SET hit_count = hit_count + 1, last_blocked_ts = ? WHERE id = ?",
                        (now_ts, rule_id),
                    )
                    self.conn.execute(
                        "INSERT INTO blocked_events (ts, mac, ip, host, pattern, proto) VALUES (?, ?, ?, ?, ?, ?)",
                        (now_ts, mac, ip, host, pattern, proto),
                    )
            except Exception as exc:
                logger.debug("record_blocked_hit error: %s", exc)

    def list_blocked_events(self, limit: int = 80) -> List[Dict[str, Any]]:
        limit = max(10, min(limit, 500))
        with self.lock:
            return [
                dict(r)
                for r in self.conn.execute(
                    "SELECT id, ts, mac, ip, host, pattern, proto FROM blocked_events ORDER BY ts DESC, id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            ]

    def clear_blocked_events(self) -> None:
        with self.lock:
            with self.conn:
                self.conn.execute("DELETE FROM blocked_events")

    def list_device_policies(self) -> Dict[str, Dict[str, Any]]:
        with self.lock:
            rows = self.conn.execute(
                "SELECT mac, blocked_all, down_kbps, up_kbps, note, updated_ts FROM device_policies"
            ).fetchall()
        out: Dict[str, Dict[str, Any]] = {}
        for r in rows:
            m = normalize_mac(r["mac"])
            if not is_valid_unicast_mac(m):
                continue
            out[m] = {
                "mac": m,
                "blocked_all": bool(r["blocked_all"]),
                "down_kbps": max(0, int(r["down_kbps"] or 0)),
                "up_kbps": max(0, int(r["up_kbps"] or 0)),
                "note": str(r["note"] or ""),
                "updated_ts": int(r["updated_ts"] or 0),
            }
        return out

    def upsert_device_policy(
        self,
        mac: str,
        blocked_all: bool,
        down_kbps: int,
        up_kbps: int,
        note: str = "",
    ) -> Dict[str, Any]:
        nm = normalize_mac(mac)
        now_ts = int(time.time())
        blk = 1 if blocked_all else 0
        down_val = max(0, int(down_kbps))
        up_val = max(0, int(up_kbps))
        note_clean = note.strip()[:120]
        if blk == 0 and down_val == 0 and up_val == 0:
            self.delete_device_policy(nm)
            return {
                "mac": nm,
                "blocked_all": False,
                "down_kbps": 0,
                "up_kbps": 0,
                "note": "",
                "updated_ts": now_ts,
            }
        with self.lock:
            with self.conn:
                self.conn.execute(
                    """
                    INSERT INTO device_policies (mac, blocked_all, down_kbps, up_kbps, note, updated_ts)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(mac) DO UPDATE SET
                        blocked_all = excluded.blocked_all,
                        down_kbps = excluded.down_kbps,
                        up_kbps = excluded.up_kbps,
                        note = excluded.note,
                        updated_ts = excluded.updated_ts
                    """,
                    (nm, blk, down_val, up_val, note_clean, now_ts),
                )
        return {
            "mac": nm,
            "blocked_all": bool(blk),
            "down_kbps": down_val,
            "up_kbps": up_val,
            "note": note_clean,
            "updated_ts": now_ts,
        }

    def delete_device_policy(self, mac: str) -> bool:
        nm = normalize_mac(mac)
        with self.lock:
            with self.conn:
                cur = self.conn.execute("DELETE FROM device_policies WHERE mac = ?", (nm,))
                return cur.rowcount > 0

    def create_session(self, token_hash: str, username: str, ttl_sec: int = 604800) -> int:
        now_ts = int(time.time())
        exp_ts = now_ts + max(300, int(ttl_sec))
        with self.lock:
            with self.conn:
                self.conn.execute("DELETE FROM auth_sessions WHERE expires_ts <= ?", (now_ts,))
                self.conn.execute(
                    "INSERT INTO auth_sessions (token_hash, username, created_ts, expires_ts) VALUES (?, ?, ?, ?)",
                    (token_hash, username, now_ts, exp_ts),
                )
        return exp_ts

    def get_session(self, token_hash: str) -> Optional[Dict[str, Any]]:
        now_ts = int(time.time())
        with self.lock:
            row = self.conn.execute(
                "SELECT token_hash, username, created_ts, expires_ts FROM auth_sessions WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
            if not row:
                return None
            if int(row["expires_ts"]) <= now_ts:
                with self.conn:
                    self.conn.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (token_hash,))
                return None
            return dict(row)

    def delete_session(self, token_hash: str) -> None:
        with self.lock:
            with self.conn:
                self.conn.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (token_hash,))

    def query_overview(
        self,
        hours: int = 24,
        mac: str = "",
        q: str = "",
        hide_noise: bool = True,
        mode: str = "sites",
        limit: int = 250,
        top_mac: str = "",
        top_sort: str = "hits",
    ) -> Dict[str, Any]:
        self.flush_if_due(force=True)
        now_ts = int(time.time())
        min_ts = (now_ts - hours * 3600) if hours > 0 else 0
        limit = max(10, min(limit, 1000))
        q_clean = q.strip().lower()

        with self.lock:
            dev_where = ["1=1"]
            dev_params: List[Any] = []
            if min_ts > 0:
                dev_where.append("last_seen >= ?")
                dev_params.append(min_ts)
            if hide_noise:
                dev_where.append("is_noise = 0")

            per_dev_rows = self.conn.execute(
                f"""
                SELECT mac,
                       COUNT(DISTINCT root_domain) AS unique_sites,
                       SUM(hits) AS total_hits,
                       COALESCE(SUM(tx_bytes), 0) AS tx_bytes,
                       COALESCE(SUM(rx_bytes), 0) AS rx_bytes,
                       MAX(last_seen) AS last_seen
                FROM site_stats
                WHERE {' AND '.join(dev_where)}
                GROUP BY mac
                """,
                dev_params,
            ).fetchall()
            per_dev = {r["mac"]: dict(r) for r in per_dev_rows}

            common_where = ["1=1"]
            common_params: List[Any] = []
            if mac:
                common_where.append("mac = ?")
                common_params.append(mac)
            if hide_noise:
                common_where.append("is_noise = 0")
            if q_clean:
                common_where.append("(host LIKE ? OR root_domain LIKE ?)")
                like = f"%{q_clean}%"
                common_params.extend([like, like])

            stats_where = list(common_where)
            stats_params = list(common_params)
            if min_ts > 0:
                stats_where.append("last_seen >= ?")
                stats_params.append(min_ts)
            stats_where_sql = " AND ".join(stats_where)

            if mode == "timeline":
                events_where = list(common_where)
                events_params = list(common_params)
                if min_ts > 0:
                    events_where.append("ts >= ?")
                    events_params.append(min_ts)
                events_where_sql = " AND ".join(events_where)
                rows = [
                    dict(r)
                    for r in self.conn.execute(
                        f"""
                        SELECT id, ts, mac, ip, host, root_domain, proto, is_noise
                        FROM visit_events
                        WHERE {events_where_sql}
                        ORDER BY ts DESC, id DESC
                        LIMIT ?
                        """,
                        events_params + [limit],
                    ).fetchall()
                ]
            else:
                rows = [
                    dict(r)
                    for r in self.conn.execute(
                        f"""
                        SELECT mac,
                               root_domain,
                               GROUP_CONCAT(DISTINCT host) AS hosts,
                               COALESCE(MAX(CASE WHEN host = root_domain OR host = ('www.' || root_domain) THEN host END), MAX(host)) AS primary_host,
                               SUM(hits) AS hits,
                               COALESCE(SUM(tx_bytes), 0) AS tx_bytes,
                               COALESCE(SUM(rx_bytes), 0) AS rx_bytes,
                               MIN(first_seen) AS first_seen,
                               MAX(last_seen) AS last_seen,
                               MAX(last_ip) AS last_ip,
                               MAX(CASE WHEN proto = 'HTTPS' THEN 'HTTPS' WHEN proto = 'QUIC' THEN 'QUIC' WHEN proto = 'HTTP' THEN 'HTTP' ELSE 'DNS' END) AS proto,
                               MIN(is_noise) AS is_noise
                        FROM site_stats
                        WHERE {stats_where_sql}
                        GROUP BY mac, root_domain
                        ORDER BY last_seen DESC
                        LIMIT ?
                        """,
                        stats_params + [limit],
                    ).fetchall()
                ]

            summary_row = self.conn.execute(
                f"""
                SELECT COUNT(DISTINCT root_domain) AS unique_sites,
                       COALESCE(SUM(hits), 0) AS total_hits,
                       COALESCE(SUM(tx_bytes), 0) AS total_tx_bytes,
                       COALESCE(SUM(rx_bytes), 0) AS total_rx_bytes,
                       COUNT(DISTINCT mac) AS active_macs
                FROM site_stats
                WHERE {stats_where_sql}
                """,
                stats_params,
            ).fetchone()

            top_where = ["is_noise = 0"]
            top_params: List[Any] = []
            if min_ts > 0:
                top_where.append("last_seen >= ?")
                top_params.append(min_ts)
            if top_mac:
                top_where.append("mac = ?")
                top_params.append(top_mac)
            top_where_sql = " AND ".join(top_where)
            top_total_row = self.conn.execute(
                f"""
                SELECT COALESCE(SUM(hits), 0) AS total_hits,
                       COALESCE(SUM(tx_bytes), 0) AS total_tx_bytes,
                       COALESCE(SUM(rx_bytes), 0) AS total_rx_bytes
                FROM site_stats WHERE {top_where_sql}
                """,
                top_params,
            ).fetchone()
            top_total_hits = int(top_total_row["total_hits"] or 0) if top_total_row else 0
            top_total_tx = int(top_total_row["total_tx_bytes"] or 0) if top_total_row else 0
            top_total_rx = int(top_total_row["total_rx_bytes"] or 0) if top_total_row else 0
            top_total_bytes = top_total_tx + top_total_rx
            order_clause = (
                "(COALESCE(SUM(tx_bytes), 0) + COALESCE(SUM(rx_bytes), 0)) DESC, SUM(hits) DESC, MAX(last_seen) DESC"
                if top_sort == "bytes"
                else "SUM(hits) DESC, (COALESCE(SUM(tx_bytes), 0) + COALESCE(SUM(rx_bytes), 0)) DESC, MAX(last_seen) DESC"
            )
            top_domains = [
                dict(r)
                for r in self.conn.execute(
                    f"""
                    SELECT root_domain,
                           SUM(hits) AS hits,
                           COALESCE(SUM(tx_bytes), 0) AS tx_bytes,
                           COALESCE(SUM(rx_bytes), 0) AS rx_bytes,
                           COUNT(DISTINCT mac) AS device_count,
                           MAX(last_seen) AS last_seen
                    FROM site_stats
                    WHERE {top_where_sql}
                    GROUP BY root_domain
                    ORDER BY {order_clause}
                    LIMIT 8
                    """,
                    top_params,
                ).fetchall()
            ]

        db_size_kb = round(self.db_path.stat().st_size / 1024, 1) if self.db_path.exists() else 0.0
        return {
            "per_device": per_dev,
            "rows": rows,
            "top_domains": top_domains,
            "top_total_hits": top_total_hits,
            "top_total_tx_bytes": top_total_tx,
            "top_total_rx_bytes": top_total_rx,
            "top_total_bytes": top_total_bytes,
            "summary": {
                "unique_sites": int(summary_row["unique_sites"] or 0) if summary_row else 0,
                "total_hits": int(summary_row["total_hits"] or 0) if summary_row else 0,
                "total_tx_bytes": int(summary_row["total_tx_bytes"] or 0) if summary_row else 0,
                "total_rx_bytes": int(summary_row["total_rx_bytes"] or 0) if summary_row else 0,
                "total_bytes": (
                    int(summary_row["total_tx_bytes"] or 0) + int(summary_row["total_rx_bytes"] or 0)
                    if summary_row
                    else 0
                ),
                "active_macs": int(summary_row["active_macs"] or 0) if summary_row else 0,
                "db_size_kb": db_size_kb,
            },
        }

    def close(self) -> None:
        self.flush_if_due(force=True)
        with self.lock:
            self.conn.close()


# ---------------------------------------------------------------------------
# Device Directory (Reads tg-router-bot state + live DHCP/ARP/Wi-Fi)
# ---------------------------------------------------------------------------

class DeviceDirectory:
    def __init__(self, bot_state_path: Path, iface: str = "br-lan"):
        self.bot_state_path = bot_state_path
        self.iface = iface
        self.lock = threading.RLock()
        self.ip_to_mac: Dict[str, str] = {}
        self._last_refresh = 0.0
        self._cached_devices: Dict[str, Dict[str, Any]] = {}

    def refresh_if_needed(self, force: bool = False) -> Dict[str, Dict[str, Any]]:
        now = time.time()
        with self.lock:
            if not force and (now - self._last_refresh) < 5.0 and self._cached_devices:
                return {k: dict(v) for k, v in self._cached_devices.items()}

            devices: Dict[str, Dict[str, Any]] = {}

            if self.bot_state_path.exists():
                try:
                    raw = json.loads(self.bot_state_path.read_text(encoding="utf-8", errors="replace"))
                    for mac_raw, info in (raw.get("known_devices") or {}).items():
                        mac = normalize_mac(mac_raw)
                        if not is_valid_unicast_mac(mac):
                            continue
                        devices[mac] = {
                            "mac": mac,
                            "name": info.get("model") or info.get("hostname") or "دستگاه ناشناس",
                            "alias": info.get("alias", ""),
                            "hostname": info.get("hostname", ""),
                            "ip": info.get("ip", ""),
                            "os_guess": info.get("os_guess", ""),
                            "conn_type": info.get("conn_type", ""),
                            "last_seen": info.get("last_seen", ""),
                            "online": False,
                            "signal": None,
                        }
                        if info.get("ip"):
                            self.ip_to_mac[info["ip"]] = mac
                except Exception as exc:
                    logger.debug("Error reading bot state.json: %s", exc)

            lease_path = Path("/tmp/dhcp.leases")
            if lease_path.exists():
                try:
                    for line in lease_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                        parts = line.split()
                        if len(parts) >= 4:
                            mac = normalize_mac(parts[1])
                            ip = parts[2].strip()
                            host = "" if parts[3].strip() == "*" else parts[3].strip()
                            if ip:
                                self.ip_to_mac[ip] = mac
                            dev = devices.setdefault(
                                mac,
                                {
                                    "mac": mac,
                                    "name": host or "دستگاه ناشناس",
                                    "alias": "",
                                    "hostname": host,
                                    "ip": ip,
                                    "os_guess": "",
                                    "conn_type": "",
                                    "last_seen": "",
                                    "online": False,
                                    "signal": None,
                                },
                            )
                            if ip:
                                dev["ip"] = ip
                            if host and not dev.get("hostname"):
                                dev["hostname"] = host
                                if dev["name"] == "دستگاه ناشناس":
                                    dev["name"] = host
                except Exception:
                    pass

            for line in run_cmd(["ip", "-4", "neigh", "show", "dev", self.iface]).splitlines():
                parts = line.split()
                if len(parts) >= 4 and "lladdr" in parts:
                    ip = parts[0]
                    mac = normalize_mac(parts[parts.index("lladdr") + 1])
                    if is_valid_unicast_mac(mac):
                        self.ip_to_mac[ip] = mac
                        if mac in devices and not devices[mac].get("ip"):
                            devices[mac]["ip"] = ip
                        if parts[-1].upper() in ("REACHABLE", "DELAY", "PROBE"):
                            devices.setdefault(
                                mac,
                                {
                                    "mac": mac,
                                    "name": "دستگاه ناشناس",
                                    "alias": "",
                                    "hostname": "",
                                    "ip": ip,
                                    "os_guess": "",
                                    "conn_type": "wired",
                                    "last_seen": "",
                                    "online": True,
                                    "signal": None,
                                },
                            )

            for line in run_cmd(["ubus", "list"]).splitlines():
                obj = line.strip()
                if not obj.startswith("hostapd."):
                    continue
                raw_clients = run_cmd(["ubus", "call", obj, "get_clients"])
                if not raw_clients:
                    continue
                try:
                    parsed = json.loads(raw_clients)
                    for mac_raw, cinfo in (parsed.get("clients") or {}).items():
                        if not (cinfo.get("authorized") or cinfo.get("assoc")):
                            continue
                        mac = normalize_mac(mac_raw)
                        dev = devices.setdefault(
                            mac,
                            {
                                "mac": mac,
                                "name": "دستگاه ناشناس",
                                "alias": "",
                                "hostname": "",
                                "ip": "",
                                "os_guess": "",
                                "conn_type": "wifi",
                                "last_seen": "",
                                "online": True,
                                "signal": cinfo.get("signal"),
                            },
                        )
                        dev["online"] = True
                        dev["conn_type"] = "wifi"
                        dev["signal"] = cinfo.get("signal")
                except Exception:
                    pass

            self._cached_devices = devices
            self._last_refresh = now
            return {k: dict(v) for k, v in devices.items()}

    def lookup_mac_cached(self, ip: str) -> str:
        clean_ip = ip.split("%", 1)[0]
        with self.lock:
            return self.ip_to_mac.get(clean_ip, "")

    def lookup_mac(self, ip: str) -> str:
        clean_ip = ip.split("%", 1)[0]
        with self.lock:
            mac = self.ip_to_mac.get(clean_ip, "")
        if mac:
            return mac
        # Fallback read from ip neigh (IPv4 or IPv6) if IP was seen before directory refreshed
        fam_flag = "-6" if ":" in clean_ip else "-4"
        for line in run_cmd(["ip", fam_flag, "neigh", "show", "to", clean_ip, "dev", self.iface]).splitlines():
            parts = line.split()
            if "lladdr" in parts:
                m = normalize_mac(parts[parts.index("lladdr") + 1])
                if is_valid_unicast_mac(m):
                    self.bind_ip(m, clean_ip)
                    return m
        return ""

    def bind_ip(self, mac: str, ip: str) -> None:
        if mac and ip:
            with self.lock:
                self.ip_to_mac[ip] = mac


# ---------------------------------------------------------------------------
# Wildcard Blocker + nftables Enforcement + DNS Sinkhole Proxy
# ---------------------------------------------------------------------------

class BlockManager:
    """Compiled rule cache + nftables table inet lan_blocker enforcement."""

    NFT_TABLE = "lan_blocker"

    def __init__(
        self,
        store: TrafficStore,
        iface: str,
        dns_proxy_port: int = 5355,
        upstream_dns_ip: str = "127.0.0.1",
        upstream_dns_port: int = 2004,
        apply_nft: bool = True,
    ):
        self.store = store
        self.iface = iface
        self.dns_proxy_port = dns_proxy_port
        self.upstream_dns_ip = upstream_dns_ip
        self.upstream_dns_port = upstream_dns_port
        self.apply_nft = apply_nft
        self.lock = threading.RLock()
        self.compiled_rules: List[Tuple[int, str, str, re.Pattern]] = []
        self._dedup_block_log: Dict[Tuple[str, str], float] = {}
        self._resolved_cache: Dict[Tuple[str, str], float] = {}
        self.reload_rules()

    def reload_rules(self) -> None:
        rows = self.store.list_block_rules()
        compiled: List[Tuple[int, str, str, re.Pattern]] = []
        for r in rows:
            if not r.get("enabled"):
                continue
            try:
                rx = compile_block_regex(r["pattern"])
                compiled.append((int(r["id"]), r["pattern"], r["target_mac"], rx))
            except Exception as exc:
                logger.warning("Failed to compile block pattern %r: %s", r.get("pattern"), exc)
        with self.lock:
            self.compiled_rules = compiled
            self._resolved_cache.clear()
            has_active = len(compiled) > 0
        if self.apply_nft:
            self.sync_nftables(has_active, reset_sets=True)
            if has_active:
                threading.Thread(target=self._preblock_known_hosts, daemon=True).start()

    def has_active_rules(self) -> bool:
        with self.lock:
            return len(self.compiled_rules) > 0

    def has_rules_for_mac(self, mac: str) -> bool:
        nm = normalize_mac(mac) if mac else ""
        with self.lock:
            return any(t == "all" or t == nm for _id, _p, t, _rx in self.compiled_rules)

    def match(self, mac: str, host: str) -> Optional[Tuple[int, str, str]]:
        h = sanitize_host(host)
        if not h:
            return None
        nm = normalize_mac(mac) if mac else ""
        with self.lock:
            for rule_id, pat, target_mac, rx in self.compiled_rules:
                if target_mac != "all" and target_mac != nm:
                    continue
                if rx.match(h):
                    return rule_id, pat, target_mac
        return None

    def log_blocked_attempt(self, rule_id: int, pat: str, mac: str, ip: str, host: str, proto: str) -> None:
        now = time.time()
        key = (mac or ip, host)
        with self.lock:
            prev = self._dedup_block_log.get(key, 0.0)
            if (now - prev) < 10.0:
                return
            self._dedup_block_log[key] = now
            if len(self._dedup_block_log) > 2000:
                cutoff = now - 30.0
                self._dedup_block_log = {k: v for k, v in self._dedup_block_log.items() if v >= cutoff}
        self.store.record_blocked_hit(rule_id, pat, mac or "unknown", ip, host, proto)

    def _get_target_scope(self) -> Tuple[bool, Set[str]]:
        with self.lock:
            has_all = any(t == "all" for _id, _p, t, _rx in self.compiled_rules)
            macs = {t for _id, _p, t, _rx in self.compiled_rules if t != "all"}
            return has_all, macs

    def sync_nftables(self, enable_blocker: bool, reset_sets: bool = False) -> None:
        if not self.apply_nft:
            return
        if not enable_blocker:
            run_cmd(["nft", "delete", "table", "inet", self.NFT_TABLE])
            return

        has_all, target_macs = self._get_target_scope()
        doh_ips = ", ".join(BYPASS_DOH_IPS_V4)
        doh_rules: List[str] = []
        if has_all:
            doh_rules.append(f'        iifname "{self.iface}" tcp dport 853 drop')
            doh_rules.append(f'        iifname "{self.iface}" udp dport 853 drop')
            doh_rules.append(f'        iifname "{self.iface}" ip daddr {{ {doh_ips} }} tcp dport 443 drop')
            doh_rules.append(f'        iifname "{self.iface}" ip daddr {{ {doh_ips} }} udp dport 443 drop')
        elif target_macs:
            mac_set = ", ".join(sorted(target_macs))
            doh_rules.append(f'        iifname "{self.iface}" ether saddr {{ {mac_set} }} tcp dport 853 drop')
            doh_rules.append(f'        iifname "{self.iface}" ether saddr {{ {mac_set} }} udp dport 853 drop')
            doh_rules.append(f'        iifname "{self.iface}" ether saddr {{ {mac_set} }} ip daddr {{ {doh_ips} }} tcp dport 443 drop')
            doh_rules.append(f'        iifname "{self.iface}" ether saddr {{ {mac_set} }} ip daddr {{ {doh_ips} }} udp dport 443 drop')

        doh_block_str = "\n".join(doh_rules)
        script = (
            f"table inet {self.NFT_TABLE} {{\n"
            f"    set block_mac_ip4 {{\n"
            f"        type ether_addr . ipv4_addr\n"
            f"        flags timeout\n"
            f"    }}\n"
            f"    set block_mac_ip6 {{\n"
            f"        type ether_addr . ipv6_addr\n"
            f"        flags timeout\n"
            f"    }}\n"
            f"    set block_all_ip4 {{\n"
            f"        type ipv4_addr\n"
            f"        flags timeout\n"
            f"    }}\n"
            f"    set block_all_ip6 {{\n"
            f"        type ipv6_addr\n"
            f"        flags timeout\n"
            f"    }}\n"
            f"    set block_tcp4 {{\n"
            f"        type ipv4_addr . inet_service . ipv4_addr . inet_service\n"
            f"        flags timeout\n"
            f"    }}\n"
            f"    set block_udp4 {{\n"
            f"        type ipv4_addr . inet_service . ipv4_addr . inet_service\n"
            f"        flags timeout\n"
            f"    }}\n"
            f"    chain raw_pre {{\n"
            f"        type filter hook prerouting priority raw - 5; policy accept;\n"
            f'        iifname "{self.iface}" ether saddr . ip daddr @block_mac_ip4 drop\n'
            f'        iifname "{self.iface}" ether saddr . ip6 daddr @block_mac_ip6 drop\n'
            f'        iifname "{self.iface}" ip daddr @block_all_ip4 drop\n'
            f'        iifname "{self.iface}" ip6 daddr @block_all_ip6 drop\n'
            f"{doh_block_str}\n"
            f"    }}\n"
            f"    chain filter_pre {{\n"
            f"        type filter hook prerouting priority mangle - 5; policy accept;\n"
            f"        ip saddr . tcp sport . ip daddr . tcp dport @block_tcp4 reject with tcp reset\n"
            f"        ip saddr . udp sport . ip daddr . udp dport @block_udp4 drop\n"
            f"    }}\n"
            f"    chain dstnat {{\n"
            f"        type nat hook prerouting priority dstnat - 5; policy accept;\n"
            f'        iifname "{self.iface}" meta nfproto ipv4 udp dport 53 redirect to :{self.dns_proxy_port}\n'
            f'        iifname "{self.iface}" meta nfproto ipv4 tcp dport 53 redirect to :{self.dns_proxy_port}\n'
            f'        iifname "{self.iface}" meta nfproto ipv6 udp dport 53 redirect to :{self.dns_proxy_port}\n'
            f'        iifname "{self.iface}" meta nfproto ipv6 tcp dport 53 redirect to :{self.dns_proxy_port}\n'
            f"    }}\n"
            f"}}\n"
        )
        exists = run_cmd(["nft", "list", "table", "inet", self.NFT_TABLE])
        if reset_sets or not exists:
            if exists:
                run_cmd(["nft", "delete", "table", "inet", self.NFT_TABLE])
            run_cmd(["nft", "-f", "-"], stdin_text=script)
            logger.info("Activated nftables table inet %s (raw MAC/IP drop + DNS redirect).", self.NFT_TABLE)

    def block_ip_for_target(self, target_mac: str, dst_ip: str, timeout_sec: int = 1800) -> None:
        if not self.apply_nft or not dst_ip or is_shared_cdn_ip(dst_ip):
            return
        try:
            ip_obj = ipaddress.ip_address(dst_ip)
        except ValueError:
            return
        if target_mac == "all":
            sname = "block_all_ip6" if ip_obj.version == 6 else "block_all_ip4"
            elem = f"{{ {dst_ip} timeout {timeout_sec}s }}"
        else:
            sname = "block_mac_ip6" if ip_obj.version == 6 else "block_mac_ip4"
            elem = f"{{ {target_mac} . {dst_ip} timeout {timeout_sec}s }}"
        run_cmd(["nft", "add", "element", "inet", self.NFT_TABLE, sname, elem])

    def resolve_and_block_async(self, target_mac: str, host: str) -> None:
        if not self.apply_nft or not host:
            return
        now = time.time()
        key = (target_mac, host)
        with self.lock:
            if (now - self._resolved_cache.get(key, 0.0)) < 180.0:
                return
            self._resolved_cache[key] = now

        def _worker() -> None:
            v4, v6 = resolve_domain_ips_via_dns(host, self.upstream_dns_ip, self.upstream_dns_port)
            for ip in v4:
                self.block_ip_for_target(target_mac, ip)
            for ip6 in v6:
                self.block_ip_for_target(target_mac, ip6)

        threading.Thread(target=_worker, daemon=True).start()

    def _preblock_known_hosts(self) -> None:
        with self.lock:
            rules = list(self.compiled_rules)
        if not rules:
            return
        candidates: List[Tuple[str, str]] = []
        for _rid, pat, tmac, _rx in rules:
            if "*" not in pat:
                candidates.append((tmac, pat))
        try:
            with self.store.lock:
                rows = self.store.conn.execute("SELECT DISTINCT mac, host FROM site_stats").fetchall()
            for r in rows:
                rmac = r["mac"]
                rhost = r["host"]
                hit = self.match(rmac, rhost)
                if hit:
                    _rid, _pat, tmac = hit
                    candidates.append((tmac, rhost))
        except Exception:
            pass

        seen: Set[Tuple[str, str]] = set()
        for tmac, host in candidates[:80]:
            if (tmac, host) in seen:
                continue
            seen.add((tmac, host))
            v4, v6 = resolve_domain_ips_via_dns(host, self.upstream_dns_ip, self.upstream_dns_port)
            for ip in v4:
                self.block_ip_for_target(tmac, ip)
            for ip6 in v6:
                self.block_ip_for_target(tmac, ip6)

    def block_flow(self, proto: str, src_ip: str, sport: int, dst_ip: str, dport: int) -> None:
        if not self.apply_nft or ":" in src_ip or ":" in dst_ip:
            return
        set_name = "block_udp4" if proto == "QUIC" else "block_tcp4"
        elem = f"{{ {src_ip} . {sport} . {dst_ip} . {dport} timeout 120s }}"
        run_cmd(["nft", "add", "element", "inet", self.NFT_TABLE, set_name, elem])

    def cleanup_nftables(self) -> None:
        if self.apply_nft:
            run_cmd(["nft", "delete", "table", "inet", self.NFT_TABLE])


def kbps_to_nft_rate_and_burst(kbps: int) -> Tuple[int, int]:
    """Convert target Kbps limit into nftables (rate_kbytes_per_sec, burst_kbytes)."""
    kbytes = max(8, (int(kbps) + 4) // 8)
    burst = max(8, min(256, kbytes // 4))
    return kbytes, burst


class DevicePolicyManager:
    """
    Per-device full internet block and download/upload speed limiter using
    nftables table netdev lan_shaper on br-lan ingress (upload/block) and egress (download/block).
    Matching by L2 MAC ensures Passwall2/Xray proxied, IPv4/IPv6, and DHCP-reassigned clients stay enforced.
    """

    NFT_TABLE = "lan_shaper"

    def __init__(
        self,
        store: TrafficStore,
        iface: str,
        router_ip: str = "192.168.10.1",
        admin_port: int = 8080,
        apply_nft: bool = True,
    ):
        self.store = store
        self.iface = iface
        self.router_ip = router_ip
        self.admin_port = int(admin_port)
        self.apply_nft = apply_nft
        self.lock = threading.RLock()
        self.policies: Dict[str, Dict[str, Any]] = {}
        self.reload_policies()

    def reload_policies(self) -> None:
        loaded = self.store.list_device_policies()
        with self.lock:
            self.policies = loaded
        if self.apply_nft:
            self.sync_nftables()

    def has_active_policies(self) -> bool:
        with self.lock:
            return any(
                p.get("blocked_all") or p.get("down_kbps", 0) > 0 or p.get("up_kbps", 0) > 0
                for p in self.policies.values()
            )

    def get_policy(self, mac: str) -> Dict[str, Any]:
        nm = normalize_mac(mac) if mac else ""
        with self.lock:
            p = self.policies.get(nm)
            if p:
                return dict(p)
        return {
            "mac": nm,
            "blocked_all": False,
            "down_kbps": 0,
            "up_kbps": 0,
            "note": "",
            "updated_ts": 0,
        }

    def is_device_blocked(self, mac: str) -> bool:
        if not mac:
            return False
        return bool(self.get_policy(mac).get("blocked_all"))

    def build_nft_script(self) -> Optional[str]:
        with self.lock:
            blocked_macs: List[str] = []
            up_caps: List[Tuple[str, int]] = []
            down_caps: List[Tuple[str, int]] = []
            for m in sorted(self.policies.keys()):
                p = self.policies[m]
                if p.get("blocked_all"):
                    blocked_macs.append(m)
                else:
                    if int(p.get("up_kbps") or 0) > 0:
                        up_caps.append((m, int(p["up_kbps"])))
                    if int(p.get("down_kbps") or 0) > 0:
                        down_caps.append((m, int(p["down_kbps"])))

        if not blocked_macs and not up_caps and not down_caps:
            return None

        ingress_rules: List[str] = [
            "        ether type arp accept",
            "        icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept",
            "        udp sport 68 udp dport 67 accept",
            "        udp sport 546 udp dport 547 accept",
            f"        ip daddr {self.router_ip} tcp dport {{ 22, {self.admin_port} }} accept",
        ]
        egress_rules: List[str] = [
            "        ether type arp accept",
            "        icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept",
            "        udp sport 67 udp dport 68 accept",
            "        udp sport 547 udp dport 546 accept",
            f"        ip saddr {self.router_ip} tcp sport {{ 22, {self.admin_port} }} accept",
        ]

        set_block = ""
        if blocked_macs:
            elems = ", ".join(blocked_macs)
            set_block = f"    set blocked_macs {{\n        type ether_addr\n        elements = {{ {elems} }}\n    }}\n"
            ingress_rules.append("        ether saddr @blocked_macs drop")
            egress_rules.append("        ether daddr @blocked_macs drop")

        # Non-blocked devices keep fast LAN/DNS communication to router before speed caps
        ingress_rules.append(f"        ip daddr {self.router_ip} accept")
        ingress_rules.append("        ip6 daddr fe80::/10 accept")
        ingress_rules.append("        ip6 daddr ff00::/8 accept")
        for m, kbps in up_caps:
            rate_kb, burst_kb = kbps_to_nft_rate_and_burst(kbps)
            ingress_rules.append(
                f"        ether saddr {m} limit rate over {rate_kb} kbytes/second burst {burst_kb} kbytes drop"
            )

        egress_rules.append(f"        ip saddr {self.router_ip} accept")
        egress_rules.append("        ip6 saddr fe80::/10 accept")
        for m, kbps in down_caps:
            rate_kb, burst_kb = kbps_to_nft_rate_and_burst(kbps)
            egress_rules.append(
                f"        ether daddr {m} limit rate over {rate_kb} kbytes/second burst {burst_kb} kbytes drop"
            )

        in_body = "\n".join(ingress_rules)
        eg_body = "\n".join(egress_rules)
        return (
            f"table netdev {self.NFT_TABLE}\n"
            f"delete table netdev {self.NFT_TABLE}\n"
            f"table netdev {self.NFT_TABLE} {{\n"
            f"{set_block}"
            f"    chain ingress_lan {{\n"
            f'        type filter hook ingress device "{self.iface}" priority 0; policy accept;\n'
            f"{in_body}\n"
            f"    }}\n"
            f"    chain egress_lan {{\n"
            f'        type filter hook egress device "{self.iface}" priority 0; policy accept;\n'
            f"{eg_body}\n"
            f"    }}\n"
            f"}}\n"
        )

    def sync_nftables(self) -> None:
        if not self.apply_nft:
            return
        script = self.build_nft_script()
        if not script:
            run_cmd(["nft", "delete", "table", "netdev", self.NFT_TABLE])
            return
        try:
            res = subprocess.run(
                ["nft", "-f", "-"],
                input=script,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=6,
                check=False,
            )
            if res.returncode != 0:
                logger.warning("nftables sync error for %s: %s", self.NFT_TABLE, (res.stderr or "").strip())
            else:
                logger.info("Synced nftables table netdev %s (device policies).", self.NFT_TABLE)
        except Exception as exc:
            logger.warning("nftables sync exception for %s: %s", self.NFT_TABLE, exc)

    def cleanup_nftables(self) -> None:
        if self.apply_nft:
            run_cmd(["nft", "delete", "table", "netdev", self.NFT_TABLE])


class DNSFilterProxy:
    """
    Lightweight event-driven IPv4 + IPv6 UDP/TCP DNS sinkhole proxy (port 5355).
    Blocks domains matching BlockManager rules (plus DoH/Private Relay bypasses
    for devices with active rules) with NXDOMAIN; forwards allowed queries
    straight to Passwall2's dnsmasq (127.0.0.1:2004 / ::1:2004).
    """

    def __init__(
        self,
        listen_ip: str,
        listen_port: int,
        upstream_ip: str,
        upstream_port: int,
        blocker: BlockManager,
        directory: DeviceDirectory,
        store: TrafficStore,
        policy_mgr: Optional[DevicePolicyManager] = None,
        flow_tracker: Optional["FlowByteTracker"] = None,
    ):
        self.listen_ip = listen_ip
        self.listen_port = listen_port
        self.upstream_ip = upstream_ip
        self.upstream_port = upstream_port
        self.blocker = blocker
        self.directory = directory
        self.store = store
        self.policy_mgr = policy_mgr
        self.flow_tracker = flow_tracker
        self.stop_event = threading.Event()
        self.threads: List[threading.Thread] = []
        self._socks: List[socket.socket] = []

    def start(self) -> None:
        for name, target in (
            ("dns-proxy-udp", self._run_udp),
            ("dns-proxy-tcp4", lambda: self._run_tcp(socket.AF_INET, self.listen_ip, self.upstream_ip)),
            ("dns-proxy-tcp6", lambda: self._run_tcp(socket.AF_INET6, "::", "::1")),
        ):
            t = threading.Thread(target=target, name=name, daemon=True)
            t.start()
            self.threads.append(t)

    def stop(self) -> None:
        self.stop_event.set()
        for s in self._socks:
            try:
                s.close()
            except Exception:
                pass

    def _check_and_handle_query(self, raw_query: bytes, client_ip: str) -> Tuple[Optional[bytes], str]:
        qname = parse_dns_query_host(raw_query)
        mac = self.directory.lookup_mac(client_ip)
        if mac and self.policy_mgr and self.policy_mgr.is_device_blocked(mac):
            return build_dns_nxdomain_reply(raw_query), qname
        if qname:
            if mac:
                self.store.record(mac, client_ip, qname, "DNS")
            hit = self.blocker.match(mac, qname)
            if hit:
                rule_id, pat, target_mac = hit
                self.blocker.log_blocked_attempt(rule_id, pat, mac, client_ip, qname, "DNS")
                self.blocker.resolve_and_block_async(target_mac, qname)
                return build_dns_nxdomain_reply(raw_query), qname
            if qname in BYPASS_DOH_HOSTS and self.blocker.has_rules_for_mac(mac):
                return build_dns_nxdomain_reply(raw_query), qname
        return None, qname

    def _run_udp(self) -> None:
        sel = selectors.DefaultSelector()
        try:
            srv_v4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            srv_v4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv_v4.bind((self.listen_ip, self.listen_port))
            srv_v4.setblocking(False)
            self._socks.append(srv_v4)
            sel.register(srv_v4, selectors.EVENT_READ, data=("srv", 4))
        except Exception as exc:
            logger.error("Failed to start IPv4 UDP DNS filter proxy: %s", exc)
            return

        try:
            srv_v6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            srv_v6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv_v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            srv_v6.bind(("::", self.listen_port))
            srv_v6.setblocking(False)
            self._socks.append(srv_v6)
            sel.register(srv_v6, selectors.EVENT_READ, data=("srv", 6))
        except Exception as exc:
            logger.warning("IPv6 UDP DNS filter proxy disabled: %s", exc)

        logger.info("DNS filter proxy listening on %s:%d & [::]:%d (upstream %s:%d)", self.listen_ip, self.listen_port, self.listen_port, self.upstream_ip, self.upstream_port)

        pending: Dict[socket.socket, Tuple[socket.socket, Any, float]] = {}
        last_sweep = time.time()

        while not self.stop_event.is_set():
            try:
                events = sel.select(timeout=0.5)
            except Exception:
                break

            now = time.time()
            for key, _mask in events:
                kind, fam = key.data
                if kind == "srv":
                    srv_sock = key.fileobj
                    try:
                        data, client_addr = srv_sock.recvfrom(4096)
                    except OSError:
                        continue
                    nx_reply, _qname = self._check_and_handle_query(data, client_addr[0])
                    if nx_reply is not None:
                        try:
                            srv_sock.sendto(nx_reply, client_addr)
                        except OSError:
                            pass
                        continue
                    try:
                        if fam == 6:
                            up = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                            up.setblocking(False)
                            up.sendto(data, ("::1", self.upstream_port))
                        else:
                            up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                            up.setblocking(False)
                            up.sendto(data, (self.upstream_ip, self.upstream_port))
                        sel.register(up, selectors.EVENT_READ, data=("up", fam))
                        pending[up] = (srv_sock, client_addr, now)
                    except OSError:
                        try:
                            up.close()
                        except Exception:
                            pass
                else:
                    up = key.fileobj
                    info = pending.pop(up, None)
                    try:
                        sel.unregister(up)
                    except Exception:
                        pass
                    try:
                        resp, _ = up.recvfrom(4096)
                        if info:
                            info[0].sendto(resp, info[1])
                            if self.flow_tracker:
                                qname, ips = parse_dns_response_ips(resp)
                                if qname and ips:
                                    cmac = self.directory.lookup_mac_cached(info[1][0])
                                    if cmac:
                                        self.flow_tracker.register_dns_answer(cmac, qname, ips)
                    except OSError:
                        pass
                    finally:
                        try:
                            up.close()
                        except Exception:
                            pass

            if (now - last_sweep) >= 2.0:
                last_sweep = now
                stale = [u for u, (_s, _ca, ts) in pending.items() if (now - ts) > 5.0]
                for u in stale:
                    pending.pop(u, None)
                    try:
                        sel.unregister(u)
                    except Exception:
                        pass
                    try:
                        u.close()
                    except Exception:
                        pass

        for u in list(pending.keys()):
            try:
                u.close()
            except Exception:
                pass
        sel.close()

    def _run_tcp(self, family: int, bind_ip: str, up_ip: str) -> None:
        try:
            srv = socket.socket(family, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                srv.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            srv.bind((bind_ip, self.listen_port))
            srv.listen(32)
            srv.settimeout(1.0)
            self._socks.append(srv)
        except Exception as exc:
            logger.warning("Failed to start TCP DNS proxy (%s): %s", bind_ip, exc)
            return

        while not self.stop_event.is_set():
            try:
                conn, addr = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_tcp_client, args=(conn, addr[0], up_ip), daemon=True).start()

    def _handle_tcp_client(self, conn: socket.socket, client_ip: str, up_ip: str) -> None:
        conn.settimeout(4.0)
        try:
            hdr = conn.recv(2)
            if len(hdr) < 2:
                return
            qlen = struct.unpack(">H", hdr)[0]
            if qlen == 0 or qlen > 4096:
                return
            qbuf = bytearray()
            while len(qbuf) < qlen:
                chunk = conn.recv(qlen - len(qbuf))
                if not chunk:
                    return
                qbuf.extend(chunk)
            nx_reply, _ = self._check_and_handle_query(bytes(qbuf), client_ip)
            if nx_reply is not None:
                conn.sendall(struct.pack(">H", len(nx_reply)) + nx_reply)
                return

            with socket.create_connection((up_ip, self.upstream_port), timeout=4.0) as up:
                up.sendall(hdr + bytes(qbuf))
                rhdr = up.recv(2)
                if len(rhdr) < 2:
                    return
                rlen = struct.unpack(">H", rhdr)[0]
                rbuf = bytearray()
                while len(rbuf) < rlen:
                    chunk = up.recv(rlen - len(rbuf))
                    if not chunk:
                        break
                    rbuf.extend(chunk)
                conn.sendall(rhdr + bytes(rbuf))
                if self.flow_tracker and rbuf:
                    qname, ips = parse_dns_response_ips(bytes(rbuf))
                    if qname and ips:
                        cmac = self.directory.lookup_mac_cached(client_ip)
                        if cmac:
                            self.flow_tracker.register_dns_answer(cmac, qname, ips)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Passive Traffic Sniffer Thread
# ---------------------------------------------------------------------------

CONNTRACK_LINE_RE = re.compile(
    r"^\S+\s+\d+\s+\S+\s+(6|17)\s+\d+\s+"
    r"(?:[A-Z_]+\s+)?"
    r"src=(\S+)\s+dst=(\S+)\s+sport=(\d+)\s+dport=(\d+)\s+"
    r"packets=\d+\s+bytes=(\d+)\s+.*?"
    r"packets=\d+\s+bytes=(\d+)\b"
)


class FlowByteTracker:
    """
    Lightweight per-device, per-site upload/download byte counter using kernel nf_conntrack.
    Zero per-packet userspace copy: reads /proc/net/nf_conntrack every ~4s (<30ms on 4 cores)
    and attributes kernel orig/reply byte deltas to hosts mapped at TLS/QUIC/HTTP handshake.
    """

    CONTRACK_PATH = Path("/proc/net/nf_conntrack")
    ACCT_SYSCTL_PATH = Path("/proc/sys/net/netfilter/nf_conntrack_acct")

    def __init__(
        self,
        store: TrafficStore,
        directory: DeviceDirectory,
        router_ip: str = "192.168.10.1",
        poll_interval: float = 4.0,
    ):
        self.store = store
        self.directory = directory
        self.router_ip = router_ip
        self.poll_interval = max(2.0, float(poll_interval))
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.thread: Optional[threading.Thread] = None
        self.flow_hosts: Dict[Tuple[int, str, int, str, int], Tuple[str, str, float]] = {}
        self.ip_hosts: Dict[Tuple[str, str], Tuple[str, float]] = {}
        self.dns_global_hosts: Dict[str, Tuple[str, float]] = {}
        self.ptr_cache: Dict[str, Tuple[str, float]] = {}
        self._ptr_inflight: Set[str] = set()
        self.pending_unknown_bytes: Dict[Tuple[str, str], Tuple[int, int, float]] = {}
        self.prev_ct: Dict[Tuple[int, str, int, str, int], Tuple[int, int]] = {}
        self._seeded = False
        self._last_poll = 0.0
        self._ensure_kernel_acct()

    def _ensure_kernel_acct(self) -> None:
        try:
            if self.ACCT_SYSCTL_PATH.exists():
                cur = self.ACCT_SYSCTL_PATH.read_text(encoding="utf-8", errors="ignore").strip()
                if cur != "1":
                    self.ACCT_SYSCTL_PATH.write_text("1\n", encoding="utf-8")
                    logger.info("Enabled kernel net.netfilter.nf_conntrack_acct=1 for byte accounting.")
        except Exception as exc:
            logger.debug("Could not inspect/enable nf_conntrack_acct: %s", exc)

    def start(self) -> None:
        self.poll_once(force=True)
        self.thread = threading.Thread(target=self._run, name="flow-byte-tracker", daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.stop_event.set()

    def register_flow(
        self,
        proto_num: int,
        src_ip: str,
        sport: int,
        dst_ip: str,
        dport: int,
        mac: str,
        host: str,
    ) -> None:
        if not host or not mac or not src_ip or not dst_ip:
            return
        now = time.time()
        key = (int(proto_num), src_ip, int(sport), dst_ip, int(dport))
        pending_pair: Optional[Tuple[int, int, float]] = None
        with self.lock:
            self.flow_hosts[key] = (mac, host, now)
            self.ip_hosts[(mac, dst_ip)] = (host, now)
            pending_pair = self.pending_unknown_bytes.pop((mac, dst_ip), None)
        if pending_pair:
            self.store.record_bytes(mac, host, pending_pair[0], pending_pair[1], ts=int(now))

    def register_dns_answer(self, mac: str, host: str, ips: List[str]) -> None:
        if not host or not ips:
            return
        h = sanitize_host(host)
        if not h:
            return
        now = time.time()
        flushes: List[Tuple[str, int, int]] = []
        with self.lock:
            for ip in ips:
                if not ip:
                    continue
                self.dns_global_hosts[ip] = (h, now)
                if mac and is_valid_unicast_mac(mac):
                    self.ip_hosts[(mac, ip)] = (h, now)
                    pend = self.pending_unknown_bytes.pop((mac, ip), None)
                    if pend:
                        flushes.append((mac, pend[0], pend[1]))
        for pmac, tx_b, rx_b in flushes:
            self.store.record_bytes(pmac, h, tx_b, rx_b, ts=int(now))

    def _resolve_ptr_batch(self, ips: List[str]) -> None:
        for ip in ips:
            if self.stop_event.is_set():
                return
            host = ""
            try:
                old_to = socket.getdefaulttimeout()
            except Exception:
                old_to = None
            try:
                name = ""
                try:
                    # Run quick gethostbyaddr with bounded impact on background worker
                    name, _aliases, _ = socket.gethostbyaddr(ip)
                except Exception:
                    name = ""
                host = sanitize_host(name)
                if host.endswith(".in-addr.arpa") or host.endswith(".ip6.arpa"):
                    host = ""
            except Exception:
                host = ""
            now = time.time()
            flushes: List[Tuple[str, int, int]] = []
            with self.lock:
                self._ptr_inflight.discard(ip)
                self.ptr_cache[ip] = (host, now)
                if host:
                    for (pmac, pip) in [k for k in self.pending_unknown_bytes if k[1] == ip]:
                        pend = self.pending_unknown_bytes.pop((pmac, pip), None)
                        if pend:
                            flushes.append((pmac, pend[0], pend[1]))
            if host:
                for pmac, tx_b, rx_b in flushes:
                    self.store.record_bytes(pmac, host, tx_b, rx_b, ts=int(now))

    def _run(self) -> None:
        while not self.stop_event.wait(self.poll_interval):
            try:
                self.poll_once(force=True)
            except Exception as exc:
                logger.debug("FlowByteTracker poll error: %s", exc)

    def poll_if_due(self, min_interval: float = 1.5) -> None:
        if (time.time() - self._last_poll) >= min_interval:
            self.poll_once(force=False)

    def poll_once(self, force: bool = False) -> None:
        if not self.CONTRACK_PATH.exists():
            return
        now = time.time()
        if not force and (now - self._last_poll) < 1.5:
            return
        try:
            raw_lines = self.CONTRACK_PATH.read_text(encoding="utf-8", errors="ignore").splitlines()
        except Exception:
            return

        need_ptr: List[str] = []
        with self.lock:
            self._last_poll = now
            seen: Set[Tuple[int, str, int, str, int]] = set()
            is_seed = not self._seeded

            for line in raw_lines:
                m = CONNTRACK_LINE_RE.match(line)
                if not m:
                    continue
                proto_num = int(m.group(1))
                src_ip = m.group(2)
                dst_ip = m.group(3)
                sp = int(m.group(4))
                dp = int(m.group(5))
                if dst_ip == self.router_ip or dp == 53:
                    continue
                mac = self.directory.lookup_mac_cached(src_ip)
                if not mac:
                    continue

                b_orig = int(m.group(6))
                b_reply = int(m.group(7))
                ct_key = (proto_num, src_ip, sp, dst_ip, dp)
                seen.add(ct_key)

                prev = self.prev_ct.get(ct_key)
                self.prev_ct[ct_key] = (b_orig, b_reply)
                if is_seed:
                    # Pre-warm reverse PTR for pre-existing LAN flows cleanly
                    if dst_ip not in self.ptr_cache and dst_ip not in self._ptr_inflight and len(need_ptr) < 24:
                        self._ptr_inflight.add(dst_ip)
                        need_ptr.append(dst_ip)
                    continue

                if prev is None:
                    d_tx, d_rx = b_orig, b_reply
                else:
                    p_tx, p_rx = prev
                    d_tx = (b_orig - p_tx) if b_orig >= p_tx else b_orig
                    d_rx = (b_reply - p_rx) if b_reply >= p_rx else b_reply

                if d_tx <= 0 and d_rx <= 0:
                    continue

                host = ""
                fhit = self.flow_hosts.get(ct_key)
                if fhit is not None:
                    mac, host, _ = fhit
                else:
                    ihit = self.ip_hosts.get((mac, dst_ip))
                    if ihit is not None and (now - ihit[1]) < 900.0:
                        host = ihit[0]
                    else:
                        ghit = self.dns_global_hosts.get(dst_ip)
                        if ghit is not None and (now - ghit[1]) < 900.0:
                            host = ghit[0]
                        else:
                            phit = self.ptr_cache.get(dst_ip)
                            if phit is not None:
                                ttl = 1800.0 if phit[0] else 600.0
                                if (now - phit[1]) < ttl:
                                    host = phit[0]
                                else:
                                    del self.ptr_cache[dst_ip]
                            if not host and dst_ip not in self.ptr_cache and dst_ip not in self._ptr_inflight and len(need_ptr) < 16:
                                self._ptr_inflight.add(dst_ip)
                                need_ptr.append(dst_ip)

                if host:
                    self.store.record_bytes(mac, host, d_tx, d_rx, ts=int(now))
                else:
                    pk = (mac, dst_ip)
                    old_p = self.pending_unknown_bytes.get(pk)
                    if old_p is None:
                        if len(self.pending_unknown_bytes) < 300:
                            self.pending_unknown_bytes[pk] = (d_tx, d_rx, now)
                    else:
                        self.pending_unknown_bytes[pk] = (old_p[0] + d_tx, old_p[1] + d_rx, now)

            self._seeded = True
            self.prev_ct = {k: self.prev_ct[k] for k in seen if k in self.prev_ct}
            if len(self.flow_hosts) > 2000:
                cutoff_flow = now - 600.0
                self.flow_hosts = {
                    k: v for k, v in self.flow_hosts.items() if k in seen or v[2] >= cutoff_flow
                }
            if len(self.ip_hosts) > 3000:
                cutoff_ip = now - 900.0
                self.ip_hosts = {k: v for k, v in self.ip_hosts.items() if v[1] >= cutoff_ip}
            if len(self.dns_global_hosts) > 3000:
                cutoff_dns = now - 900.0
                self.dns_global_hosts = {k: v for k, v in self.dns_global_hosts.items() if v[1] >= cutoff_dns}
            if len(self.pending_unknown_bytes) > 150:
                cutoff_pend = now - 120.0
                self.pending_unknown_bytes = {k: v for k, v in self.pending_unknown_bytes.items() if v[2] >= cutoff_pend}

        if need_ptr:
            threading.Thread(target=self._resolve_ptr_batch, args=(need_ptr,), daemon=True).start()


class TrafficSniffer:
    SO_ATTACH_FILTER = 26

    def __init__(
        self,
        iface: str,
        store: TrafficStore,
        directory: DeviceDirectory,
        blocker: BlockManager,
        router_mac: str,
        flow_tracker: Optional[FlowByteTracker] = None,
    ):
        self.iface = iface
        self.store = store
        self.directory = directory
        self.blocker = blocker
        self.router_mac = normalize_mac(router_mac)
        self.router_mac_bytes = bytes.fromhex(self.router_mac.replace(":", "")) if self.router_mac else b"\x00" * 6
        self.flow_tracker = flow_tracker
        self.stop_event = threading.Event()
        self.thread: Optional[threading.Thread] = None
        self._sock: Optional[socket.socket] = None
        self.bpf_insns_count = 0
        self.captured_count = 0
        self._pending_tls: Dict[Tuple[str, int, str, int], Tuple[float, int, int, bytearray]] = {}
        self._pending_quic: Dict[Tuple[str, int, str, int], Tuple[float, Dict[int, bytes]]] = {}
        self._last_stream_prune = time.time()
        self._last_nft_check = time.time()

    def start(self) -> None:
        self.thread = threading.Thread(target=self._run, name="traffic-sniffer", daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass

    def _open_socket(self) -> socket.socket:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        sock.bind((self.iface, 0))
        sock.settimeout(1.0)
        bpf_bytes = build_web_traffic_bpf()
        self.bpf_insns_count = len(bpf_bytes) // 8
        buf = ctypes.create_string_buffer(bpf_bytes)
        fprog = struct.pack("HP", self.bpf_insns_count, ctypes.addressof(buf))
        sock.setsockopt(socket.SOL_SOCKET, self.SO_ATTACH_FILTER, fprog)
        return sock

    def _run(self) -> None:
        try:
            self._sock = self._open_socket()
            logger.info("BPF web traffic sniffer attached on %s (%d insns).", self.iface, self.bpf_insns_count)
        except Exception as exc:
            logger.error("Failed to open BPF socket on %s: %s", self.iface, exc)
            return

        while not self.stop_event.is_set():
            try:
                frame, _addr = self._sock.recvfrom(4096)
            except socket.timeout:
                self.store.flush_if_due()
                self._periodic_nft_check()
                continue
            except OSError:
                if self.stop_event.is_set():
                    break
                time.sleep(0.5)
                continue
            except Exception:
                continue

            try:
                self._process_frame(frame)
            except Exception as exc:
                logger.debug("Frame parse error: %s", exc)
            self.store.flush_if_due()

    def _periodic_nft_check(self) -> None:
        now = time.time()
        if (now - self._last_nft_check) < 30.0:
            return
        self._last_nft_check = now
        if self.blocker.has_active_rules():
            self.blocker.sync_nftables(True)

    def _enforce_if_blocked_flow(
        self,
        mac: str,
        client_mac_bytes: bytes,
        src_ip: str,
        sp: int,
        dst_ip: str,
        dp: int,
        host: str,
        proto: str,
        seq: int = 0,
        ack: int = 0,
        payload_len: int = 0,
    ) -> None:
        hit = self.blocker.match(mac, host)
        if not hit:
            return
        rule_id, pat, target_mac = hit
        self.blocker.log_blocked_attempt(rule_id, pat, mac, src_ip, host, proto)
        self.blocker.block_ip_for_target(target_mac, dst_ip, timeout_sec=1800)
        self.blocker.block_flow(proto, src_ip, sp, dst_ip, dp)
        if proto in ("HTTPS", "HTTP") and self._sock and ":" not in src_ip:
            try:
                rst = build_raw_tcp_rst_frame(
                    router_mac_bytes=self.router_mac_bytes,
                    client_mac_bytes=client_mac_bytes,
                    src_ip=dst_ip,
                    dst_ip=src_ip,
                    sport=dp,
                    dport=sp,
                    seq=ack,
                    ack=seq + payload_len,
                )
                self._sock.send(rst)
            except Exception:
                pass

    def _process_frame(self, frame: bytes) -> None:
        if len(frame) < 34:
            return
        dst_mac_bytes = frame[0:6]
        client_mac_bytes = frame[6:12]
        src_mac = ":".join(f"{b:02x}" for b in client_mac_bytes)
        if not is_valid_unicast_mac(src_mac):
            return

        eth_type = struct.unpack(">H", frame[12:14])[0]
        if src_mac == self.router_mac:
            # Inspect DNS answer packets sent by router (sp == 53) to populate client IP->host mapping
            if not self.flow_tracker:
                return
            dst_mac = ":".join(f"{b:02x}" for b in dst_mac_bytes)
            if not is_valid_unicast_mac(dst_mac):
                return
            if eth_type == 0x0800:
                ihl = (frame[14] & 0x0F) * 4
                if ihl >= 20 and len(frame) >= 14 + ihl + 8 and frame[23] == 17:
                    l4 = frame[14 + ihl :]
                    sp, _dp = struct.unpack(">HH", l4[:4])
                    if sp == 53:
                        dst_ip = socket.inet_ntoa(frame[30:34])
                        self.directory.bind_ip(dst_mac, dst_ip)
                        qname, ips = parse_dns_response_ips(l4[8:])
                        if qname and ips:
                            self.flow_tracker.register_dns_answer(dst_mac, qname, ips)
            elif eth_type == 0x86DD and len(frame) >= 62 and frame[20] == 17:
                l4 = frame[54:]
                sp, _dp = struct.unpack(">HH", l4[:4])
                if sp == 53:
                    dst_ip = socket.inet_ntop(socket.AF_INET6, frame[38:54])
                    self.directory.bind_ip(dst_mac, dst_ip)
                    qname, ips = parse_dns_response_ips(l4[8:])
                    if qname and ips:
                        self.flow_tracker.register_dns_answer(dst_mac, qname, ips)
            return

        if eth_type == 0x0800:
            ihl = (frame[14] & 0x0F) * 4
            if ihl < 20 or len(frame) < 14 + ihl + 8:
                return
            proto = frame[23]
            src_ip = socket.inet_ntoa(frame[26:30])
            dst_ip = socket.inet_ntoa(frame[30:34])
            if src_ip == "0.0.0.0":
                return
            self.directory.bind_ip(src_mac, src_ip)
            l4 = frame[14 + ihl :]
            if proto == 17:
                sp, dp = struct.unpack(">HH", l4[:4])
                payload = l4[8:]
                if dp == 53:
                    host = parse_dns_query_host(payload)
                    if host:
                        self.store.record(src_mac, src_ip, host, "DNS")
                        self.captured_count += 1
                elif dp == 443:
                    self._handle_quic(src_mac, client_mac_bytes, src_ip, sp, dst_ip, dp, payload)
            elif proto == 6 and len(l4) >= 20:
                sp, dp = struct.unpack(">HH", l4[:4])
                seq, ack = struct.unpack(">II", l4[4:12])
                doff = (l4[12] >> 4) * 4
                if doff >= 20 and len(l4) > doff:
                    payload = l4[doff:]
                    if dp == 443:
                        self._handle_tls(src_mac, client_mac_bytes, src_ip, sp, dst_ip, dp, seq, ack, payload)
                    elif dp == 80:
                        host = extract_http_host(payload)
                        if host:
                            self.store.record(src_mac, src_ip, host, "HTTP")
                            self.captured_count += 1
                            if self.flow_tracker:
                                self.flow_tracker.register_flow(6, src_ip, sp, dst_ip, dp, src_mac, host)
                            self._enforce_if_blocked_flow(
                                src_mac, client_mac_bytes, src_ip, sp, dst_ip, dp, host, "HTTP",
                                seq=seq, ack=ack, payload_len=len(payload),
                            )
        elif eth_type == 0x86DD and len(frame) >= 62:
            if frame[20] == 17:
                l4 = frame[54:]
                sp, dp = struct.unpack(">HH", l4[:4])
                payload = l4[8:]
                src_ip = socket.inet_ntop(socket.AF_INET6, frame[22:38])
                dst_ip = socket.inet_ntop(socket.AF_INET6, frame[38:54])
                if dp == 53:
                    host = parse_dns_query_host(payload)
                    if host:
                        self.store.record(src_mac, src_ip, host, "DNS")
                        self.captured_count += 1
                elif dp == 443:
                    self._handle_quic(src_mac, client_mac_bytes, src_ip, sp, dst_ip, dp, payload)

    def _prune_streams(self, now: float) -> None:
        if (now - self._last_stream_prune) < 5.0 and len(self._pending_tls) < 200 and len(self._pending_quic) < 200:
            return
        self._last_stream_prune = now
        cutoff = now - 3.0
        self._pending_tls = {k: v for k, v in self._pending_tls.items() if v[0] >= cutoff}
        self._pending_quic = {k: v for k, v in self._pending_quic.items() if v[0] >= cutoff}

    def _handle_tls(
        self, mac: str, client_mac_bytes: bytes, src_ip: str, sp: int, dst_ip: str, dp: int,
        seq: int, ack: int, payload: bytes,
    ) -> None:
        now = time.time()
        self._prune_streams(now)
        key = (src_ip, sp, dst_ip, dp)

        if len(payload) > 6 and payload[0] == 0x16 and payload[5] == 0x01:
            sni = extract_tls_sni(payload, has_record_hdr=True)
            if sni:
                self._pending_tls.pop(key, None)
                self.store.record(mac, src_ip, sni, "HTTPS")
                self.captured_count += 1
                if self.flow_tracker:
                    self.flow_tracker.register_flow(6, src_ip, sp, dst_ip, dp, mac, sni)
                self._enforce_if_blocked_flow(
                    mac, client_mac_bytes, src_ip, sp, dst_ip, dp, sni, "HTTPS",
                    seq=seq, ack=ack, payload_len=len(payload),
                )
                return
            rec_len = struct.unpack(">H", payload[3:5])[0]
            expected = 5 + rec_len
            if len(payload) < expected <= 8192:
                next_seq = (seq + len(payload)) & 0xFFFFFFFF
                self._pending_tls[key] = (now, next_seq, expected, bytearray(payload))
            return

        pend = self._pending_tls.get(key)
        if pend:
            _ts, next_seq, expected, buf = pend
            if seq == next_seq:
                buf.extend(payload)
                next_seq = (seq + len(payload)) & 0xFFFFFFFF
                sni = extract_tls_sni(bytes(buf), has_record_hdr=True)
                if sni:
                    del self._pending_tls[key]
                    self.store.record(mac, src_ip, sni, "HTTPS")
                    self.captured_count += 1
                    if self.flow_tracker:
                        self.flow_tracker.register_flow(6, src_ip, sp, dst_ip, dp, mac, sni)
                    self._enforce_if_blocked_flow(
                        mac, client_mac_bytes, src_ip, sp, dst_ip, dp, sni, "HTTPS",
                        seq=seq, ack=ack, payload_len=len(payload),
                    )
                elif len(buf) >= expected or len(buf) > 8192:
                    del self._pending_tls[key]
                else:
                    self._pending_tls[key] = (now, next_seq, expected, buf)

    def _handle_quic(
        self, mac: str, client_mac_bytes: bytes, src_ip: str, sp: int, dst_ip: str, dp: int, payload: bytes,
    ) -> None:
        chunks = QUIC_CRYPTO.extract_initial_crypto_chunks(payload)
        if not chunks:
            return
        now = time.time()
        self._prune_streams(now)
        key = (src_ip, sp, dst_ip, dp)

        if len(chunks) == 1 and chunks[0][0] == 0:
            sni = extract_tls_sni(chunks[0][1], has_record_hdr=False)
            if sni:
                self._pending_quic.pop(key, None)
                self.store.record(mac, src_ip, sni, "QUIC")
                self.captured_count += 1
                if self.flow_tracker:
                    self.flow_tracker.register_flow(17, src_ip, sp, dst_ip, dp, mac, sni)
                self._enforce_if_blocked_flow(mac, client_mac_bytes, src_ip, sp, dst_ip, dp, sni, "QUIC")
                return

        _ts, segs = self._pending_quic.get(key, (now, {}))
        for off, data in chunks:
            if off <= 8192:
                segs[off] = data
        assembled = bytearray()
        cursor = 0
        while cursor in segs:
            part = segs[cursor]
            assembled.extend(part)
            cursor += len(part)
            if len(assembled) > 8192:
                break
        if len(assembled) >= 40 and assembled[0] == 0x01:
            sni = extract_tls_sni(bytes(assembled), has_record_hdr=False)
            if sni:
                self._pending_quic.pop(key, None)
                self.store.record(mac, src_ip, sni, "QUIC")
                self.captured_count += 1
                if self.flow_tracker:
                    self.flow_tracker.register_flow(17, src_ip, sp, dst_ip, dp, mac, sni)
                self._enforce_if_blocked_flow(mac, client_mac_bytes, src_ip, sp, dst_ip, dp, sni, "QUIC")
                return
        self._pending_quic[key] = (now, segs)


# ---------------------------------------------------------------------------
# Web Authentication + Server + JSON/CSV API
# ---------------------------------------------------------------------------

DEFAULT_AUTH_USERNAME = "admin"
DEFAULT_AUTH_PASSWORD_HASH = (
    "pbkdf2_sha256$d8555eb36d2bbd95bc720db2ddbd3683$"
    "e6d14e1eed4d61ebb7bcd11b6175191f0f97eb5daa64d18b2000e1dd2d130478"
)


def hash_password(password: str, salt: Optional[str] = None) -> str:
    salt_val = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_val.encode("utf-8"), 120000).hex()
    return f"pbkdf2_sha256${salt_val}${dk}"


def verify_password(password: str, stored_hash: str) -> bool:
    if not password or not stored_hash:
        return False
    parts = stored_hash.split("$")
    if len(parts) == 3 and parts[0] == "pbkdf2_sha256":
        _, salt_val, expected_hex = parts
        actual_hex = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_val.encode("utf-8"), 120000).hex()
        return hmac.compare_digest(actual_hex, expected_hex)
    return hmac.compare_digest(password, stored_hash)


class AuthManager:
    """Cookie-based session auth backed by SQLite auth_sessions and per-IP failure throttling."""

    COOKIE_NAME = "lan_traffic_sid"

    def __init__(
        self,
        store: TrafficStore,
        username: str,
        password_hash: str,
        session_ttl_sec: int = 7 * 86400,
    ):
        self.store = store
        self.username = username or DEFAULT_AUTH_USERNAME
        self.password_hash = password_hash or DEFAULT_AUTH_PASSWORD_HASH
        self.session_ttl_sec = max(300, int(session_ttl_sec))
        self._lock = threading.Lock()
        self._failures: Dict[str, List[float]] = {}

    @staticmethod
    def hash_token(raw_token: str) -> str:
        return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    def _is_rate_limited(self, client_ip: str) -> bool:
        now = time.time()
        with self._lock:
            recent = [ts for ts in self._failures.get(client_ip, []) if (now - ts) < 120.0]
            self._failures[client_ip] = recent
            return len(recent) >= 5

    def _record_failure(self, client_ip: str) -> None:
        now = time.time()
        with self._lock:
            recent = [ts for ts in self._failures.get(client_ip, []) if (now - ts) < 120.0]
            recent.append(now)
            self._failures[client_ip] = recent

    def _clear_failures(self, client_ip: str) -> None:
        with self._lock:
            self._failures.pop(client_ip, None)

    def authenticate(self, username: str, password: str, client_ip: str) -> Tuple[Optional[str], Optional[str], int]:
        if self._is_rate_limited(client_ip):
            return None, "تلاش‌های ناموفق بیش از حد؛ لطفاً ۲ دقیقه دیگر دوباره امتحان کنید.", HTTPStatus.TOO_MANY_REQUESTS
        user_ok = hmac.compare_digest(username.strip(), self.username)
        pass_ok = verify_password(password, self.password_hash)
        if not (user_ok and pass_ok):
            self._record_failure(client_ip)
            return None, "نام کاربری یا رمز عبور اشتباه است.", HTTPStatus.UNAUTHORIZED
        self._clear_failures(client_ip)
        raw_token = secrets.token_urlsafe(32)
        self.store.create_session(self.hash_token(raw_token), self.username, ttl_sec=self.session_ttl_sec)
        return raw_token, None, HTTPStatus.OK

    def extract_token(self, headers: Any) -> str:
        cookie_hdr = headers.get("Cookie", "") if headers else ""
        if not cookie_hdr:
            return ""
        prefix = f"{self.COOKIE_NAME}="
        for chunk in cookie_hdr.split(";"):
            part = chunk.strip()
            if part.startswith(prefix):
                return part[len(prefix) :].strip().strip('"')
        return ""

    def get_session(self, headers: Any) -> Optional[Dict[str, Any]]:
        tok = self.extract_token(headers)
        if not tok:
            return None
        return self.store.get_session(self.hash_token(tok))

    def logout(self, headers: Any) -> None:
        tok = self.extract_token(headers)
        if tok:
            self.store.delete_session(self.hash_token(tok))


class WebServiceContext:
    def __init__(
        self,
        store: TrafficStore,
        directory: DeviceDirectory,
        sniffer: TrafficSniffer,
        blocker: BlockManager,
        policies: DevicePolicyManager,
        auth: AuthManager,
        flow_tracker: Optional[FlowByteTracker] = None,
        tz_offset_minutes: int = 210,
    ):
        self.store = store
        self.directory = directory
        self.sniffer = sniffer
        self.blocker = blocker
        self.policies = policies
        self.auth = auth
        self.flow_tracker = flow_tracker
        self.tz = timezone(timedelta(minutes=tz_offset_minutes))
        self.started_at = time.time()

    def format_ts(self, ts: int) -> str:
        if not ts:
            return "-"
        return datetime.fromtimestamp(ts, tz=self.tz).strftime("%Y-%m-%d %H:%M:%S")


def build_overview_payload(ctx: WebServiceContext, params: Dict[str, List[str]]) -> Dict[str, Any]:
    def get_arg(name: str, default: str = "") -> str:
        vals = params.get(name)
        return vals[0] if vals else default

    try:
        hours = int(get_arg("hours", "24"))
    except ValueError:
        hours = 24
    mac = normalize_mac(get_arg("mac", ""))
    top_mac_raw = normalize_mac(get_arg("top_mac", ""))
    top_mac = top_mac_raw if is_valid_unicast_mac(top_mac_raw) else ""
    top_sort = get_arg("top_sort", "bytes")
    if top_sort not in ("hits", "bytes"):
        top_sort = "hits"
    q = get_arg("q", "")
    hide_noise = get_arg("hide_noise", "1") != "0"
    mode = get_arg("mode", "sites")
    if mode not in ("sites", "timeline"):
        mode = "sites"
    try:
        limit = int(get_arg("limit", "250"))
    except ValueError:
        limit = 250

    if ctx.flow_tracker:
        ctx.flow_tracker.poll_if_due(min_interval=1.5)

    data = ctx.store.query_overview(
        hours=hours,
        mac=mac,
        q=q,
        hide_noise=hide_noise,
        mode=mode,
        limit=limit,
        top_mac=top_mac,
        top_sort=top_sort,
    )
    devs_map = ctx.directory.refresh_if_needed()

    all_macs: Set[str] = set(devs_map.keys()) | set(data["per_device"].keys())
    devices_list: List[Dict[str, Any]] = []
    for m in all_macs:
        d = devs_map.get(
            m,
            {
                "mac": m,
                "name": "دستگاه ناشناس",
                "alias": "",
                "hostname": "",
                "ip": "",
                "os_guess": "",
                "conn_type": "",
                "last_seen": "",
                "online": False,
                "signal": None,
            },
        )
        stat = data["per_device"].get(m, {})
        devices_list.append(
            {
                "mac": m,
                "name": d["name"],
                "ip": d.get("ip", ""),
                "online": bool(d.get("online", False)),
                "conn_type": d.get("conn_type", ""),
                "signal": d.get("signal"),
                "os_guess": d.get("os_guess", ""),
                "unique_sites": int(stat.get("unique_sites") or 0),
                "total_hits": int(stat.get("total_hits") or 0),
                "tx_bytes": int(stat.get("tx_bytes") or 0),
                "rx_bytes": int(stat.get("rx_bytes") or 0),
                "total_bytes": int(stat.get("tx_bytes") or 0) + int(stat.get("rx_bytes") or 0),
                "last_visit_ts": int(stat.get("last_seen") or 0),
                "last_visit_str": ctx.format_ts(int(stat.get("last_seen") or 0)),
                "policy": ctx.policies.get_policy(m),
            }
        )
    devices_list.sort(key=lambda x: (not x["online"], -x["last_visit_ts"], x["name"]))

    enriched_rows: List[Dict[str, Any]] = []
    for row in data["rows"]:
        rmac = row["mac"]
        dinfo = devs_map.get(rmac, {})
        dev_name = dinfo.get("name") or rmac
        host = row.get("primary_host") or row.get("host") or row["root_domain"]
        root = row["root_domain"]
        svc = get_service_label(host, root)
        is_blocked = ctx.blocker.match(rmac, host) is not None or ctx.blocker.match(rmac, root) is not None
        if mode == "timeline":
            ts = int(row["ts"])
            enriched_rows.append(
                {
                    "id": row["id"],
                    "ts": ts,
                    "time_str": ctx.format_ts(ts),
                    "mac": rmac,
                    "device_name": dev_name,
                    "ip": row.get("ip") or dinfo.get("ip", ""),
                    "root_domain": root,
                    "host": host,
                    "service_label": svc,
                    "proto": row["proto"],
                    "is_noise": bool(row["is_noise"]),
                    "is_blocked": is_blocked,
                }
            )
        else:
            last_seen = int(row["last_seen"])
            first_seen = int(row["first_seen"])
            hosts_raw = [x for x in (row.get("hosts") or "").split(",") if x]
            tx_b = int(row.get("tx_bytes") or 0)
            rx_b = int(row.get("rx_bytes") or 0)
            enriched_rows.append(
                {
                    "mac": rmac,
                    "device_name": dev_name,
                    "ip": row.get("last_ip") or dinfo.get("ip", ""),
                    "root_domain": root,
                    "host": host,
                    "subdomains": sorted(set(hosts_raw))[:12],
                    "service_label": svc,
                    "hits": int(row["hits"]),
                    "tx_bytes": tx_b,
                    "rx_bytes": rx_b,
                    "total_bytes": tx_b + rx_b,
                    "first_seen": first_seen,
                    "last_seen": last_seen,
                    "last_seen_str": ctx.format_ts(last_seen),
                    "proto": row["proto"],
                    "is_noise": bool(row["is_noise"]),
                    "is_blocked": is_blocked,
                }
            )

    top_total_hits = int(data.get("top_total_hits") or 0)
    top_total_bytes = int(data.get("top_total_bytes") or 0)
    top_domains_enriched: List[Dict[str, Any]] = []
    for td in data.get("top_domains") or []:
        rdom = td["root_domain"]
        hits_val = int(td["hits"] or 0)
        tx_val = int(td.get("tx_bytes") or 0)
        rx_val = int(td.get("rx_bytes") or 0)
        total_val = tx_val + rx_val
        hits_pct = round((hits_val / top_total_hits) * 100.0, 1) if top_total_hits > 0 else 0.0
        bytes_pct = round((total_val / top_total_bytes) * 100.0, 1) if top_total_bytes > 0 else 0.0
        share_pct = bytes_pct if (top_sort == "bytes" and top_total_bytes > 0) else hits_pct
        top_domains_enriched.append(
            {
                "root_domain": rdom,
                "service_label": get_service_label(rdom, rdom),
                "hits": hits_val,
                "tx_bytes": tx_val,
                "rx_bytes": rx_val,
                "total_bytes": total_val,
                "hits_pct": hits_pct,
                "bytes_pct": bytes_pct,
                "share_pct": share_pct,
                "device_count": int(td["device_count"] or 0),
                "last_seen_str": ctx.format_ts(int(td["last_seen"] or 0)),
            }
        )

    recent_blocked: List[Dict[str, Any]] = []
    for ev in ctx.store.list_blocked_events(limit=10)[:5]:
        dname = devs_map.get(ev["mac"], {}).get("name") or ev["mac"]
        recent_blocked.append(
            {
                "time_str": ctx.format_ts(int(ev["ts"])),
                "mac": ev["mac"],
                "device_name": dname,
                "host": ev["host"],
                "pattern": ev["pattern"],
                "proto": ev["proto"],
            }
        )

    return {
        "now": ctx.format_ts(int(time.time())),
        "uptime_sec": int(time.time() - ctx.started_at),
        "captured_packets": ctx.sniffer.captured_count,
        "blocker_active": ctx.blocker.has_active_rules(),
        "rule_count": len(ctx.blocker.compiled_rules),
        "shaper_active": ctx.policies.has_active_policies(),
        "summary": data["summary"],
        "top_mac": top_mac,
        "top_sort": top_sort,
        "top_total_bytes": top_total_bytes,
        "top_domains": top_domains_enriched,
        "recent_blocked": recent_blocked,
        "devices": devices_list,
        "rows": enriched_rows,
        "mode": mode,
    }


def build_rules_payload(ctx: WebServiceContext) -> Dict[str, Any]:
    devs_map = ctx.directory.refresh_if_needed()
    rules = []
    for r in ctx.store.list_block_rules():
        tmac = r["target_mac"]
        tname = "همه دستگاه‌ها" if tmac == "all" else (devs_map.get(tmac, {}).get("name") or tmac)
        rules.append(
            {
                "id": r["id"],
                "pattern": r["pattern"],
                "target_mac": tmac,
                "target_name": tname,
                "enabled": bool(r["enabled"]),
                "note": r["note"],
                "hit_count": int(r["hit_count"] or 0),
                "last_blocked_str": ctx.format_ts(int(r["last_blocked_ts"] or 0)),
            }
        )
    events = []
    for ev in ctx.store.list_blocked_events(limit=60):
        dname = devs_map.get(ev["mac"], {}).get("name") or ev["mac"]
        events.append(
            {
                "id": ev["id"],
                "time_str": ctx.format_ts(int(ev["ts"])),
                "mac": ev["mac"],
                "device_name": dname,
                "ip": ev["ip"],
                "host": ev["host"],
                "pattern": ev["pattern"],
                "proto": ev["proto"],
            }
        )
    return {
        "blocker_active": ctx.blocker.has_active_rules(),
        "rules": rules,
        "blocked_events": events,
    }


def build_policies_payload(ctx: WebServiceContext) -> Dict[str, Any]:
    devs_map = ctx.directory.refresh_if_needed()
    active: List[Dict[str, Any]] = []
    policies_map = ctx.store.list_device_policies()
    for mac, pol in sorted(policies_map.items()):
        d = devs_map.get(mac, {})
        active.append(
            {
                "mac": mac,
                "device_name": d.get("name") or mac,
                "ip": d.get("ip", ""),
                "online": bool(d.get("online", False)),
                "blocked_all": bool(pol.get("blocked_all")),
                "down_kbps": int(pol.get("down_kbps") or 0),
                "up_kbps": int(pol.get("up_kbps") or 0),
                "note": pol.get("note", ""),
                "updated_str": ctx.format_ts(int(pol.get("updated_ts") or 0)),
            }
        )
    return {
        "ok": True,
        "shaper_active": ctx.policies.has_active_policies(),
        "policies": active,
    }


def make_handler(ctx: WebServiceContext):
    class TrafficHTTPHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 15.0

        def log_message(self, format: str, *args: Any) -> None:
            logger.debug("HTTP %s - %s", self.address_string(), format % args)

        def _send_bytes(self, status: int, content_type: str, body: bytes, extra_headers: Optional[Dict[str, str]] = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Content-Type-Options", "nosniff")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, status: int, obj: Any) -> None:
            data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self._send_bytes(status, "application/json; charset=utf-8", data)

        def _read_json_body(self) -> Dict[str, Any]:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = 0
            raw = self.rfile.read(min(length, 8192)) if length > 0 else b"{}"
            try:
                parsed = json.loads(raw.decode("utf-8", "replace")) if raw else {}
                return parsed if isinstance(parsed, dict) else {}
            except Exception:
                return {}

        def _serve_static(self, filename: str, content_type: str) -> None:
            target = (STATIC_DIR / filename).resolve()
            if not str(target).startswith(str(STATIC_DIR.resolve())) or not target.exists():
                self._send_bytes(HTTPStatus.NOT_FOUND, "text/plain; charset=utf-8", b"Not Found")
                return
            self._send_bytes(HTTPStatus.OK, content_type, target.read_bytes())

        def _require_auth(self) -> Optional[Dict[str, Any]]:
            sess = ctx.auth.get_session(self.headers)
            if not sess:
                self._send_json(
                    HTTPStatus.UNAUTHORIZED,
                    {"ok": False, "authenticated": False, "error": "لطفاً ابتدا وارد حساب کاربری شوید."},
                )
                return None
            return sess

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            params = urllib.parse.parse_qs(parsed.query)

            if path == "/" or path == "/index.html":
                self._serve_static("index.html", "text/html; charset=utf-8")
            elif path == "/styles.css":
                self._serve_static("styles.css", "text/css; charset=utf-8")
            elif path == "/app.js":
                self._serve_static("app.js", "application/javascript; charset=utf-8")
            elif path == "/api/auth/me":
                sess = ctx.auth.get_session(self.headers)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "authenticated": bool(sess),
                        "username": sess["username"] if sess else "",
                    },
                )
            elif path == "/api/health":
                sess = ctx.auth.get_session(self.headers)
                payload: Dict[str, Any] = {"ok": True, "authenticated": bool(sess)}
                if sess:
                    payload["captured"] = ctx.sniffer.captured_count
                self._send_json(HTTPStatus.OK, payload)
            elif path == "/api/overview":
                if not self._require_auth():
                    return
                self._send_json(HTTPStatus.OK, build_overview_payload(ctx, params))
            elif path == "/api/rules":
                if not self._require_auth():
                    return
                self._send_json(HTTPStatus.OK, build_rules_payload(ctx))
            elif path == "/api/policies":
                if not self._require_auth():
                    return
                self._send_json(HTTPStatus.OK, build_policies_payload(ctx))
            elif path == "/api/export.csv":
                if not self._require_auth():
                    return
                payload = build_overview_payload(ctx, {**params, "limit": ["1000"]})
                buf = io.StringIO()
                buf.write("\ufeff")
                writer = csv.writer(buf)
                if payload["mode"] == "timeline":
                    writer.writerow(["زمان", "دستگاه", "مک‌آدرس", "آی‌پی", "سایت اصلی", "دامنه کامل", "سرویس", "پروتکل"])
                    for r in payload["rows"]:
                        writer.writerow([
                            r["time_str"], r["device_name"], r["mac"], r["ip"],
                            r["root_domain"], r["host"], r["service_label"], r["proto"],
                        ])
                else:
                    writer.writerow(["آخرین بازدید", "دستگاه", "مک‌آدرس", "آی‌پی", "سایت اصلی", "سرویس", "تعداد بازدید", "دانلود (بایت)", "آپلود (بایت)", "پروتکل", "زیردامنه‌ها"])
                    for r in payload["rows"]:
                        writer.writerow([
                            r["last_seen_str"], r["device_name"], r["mac"], r["ip"],
                            r["root_domain"], r["service_label"], r["hits"],
                            r.get("rx_bytes", 0), r.get("tx_bytes", 0), r["proto"],
                            " | ".join(r.get("subdomains") or []),
                        ])
                csv_bytes = buf.getvalue().encode("utf-8")
                self._send_bytes(
                    HTTPStatus.OK,
                    "text/csv; charset=utf-8",
                    csv_bytes,
                    {"Content-Disposition": 'attachment; filename="lan-traffic-history.csv"'},
                )
            else:
                self._send_bytes(HTTPStatus.NOT_FOUND, "text/plain; charset=utf-8", b"Not Found")

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            body = self._read_json_body()

            if path == "/api/login":
                uname = str(body.get("username", ""))
                pwd = str(body.get("password", ""))
                client_ip = self.client_address[0] if self.client_address else "unknown"
                token, err, status = ctx.auth.authenticate(uname, pwd, client_ip)
                if not token:
                    self._send_json(status, {"ok": False, "authenticated": False, "error": err or "ورود ناموفق بود."})
                    return
                cookie_val = (
                    f"{ctx.auth.COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax; "
                    f"Max-Age={ctx.auth.session_ttl_sec}"
                )
                data = json.dumps(
                    {"ok": True, "authenticated": True, "username": ctx.auth.username},
                    ensure_ascii=False,
                ).encode("utf-8")
                self._send_bytes(HTTPStatus.OK, "application/json; charset=utf-8", data, {"Set-Cookie": cookie_val})
                return

            if path == "/api/logout":
                ctx.auth.logout(self.headers)
                expired_cookie = f"{ctx.auth.COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
                data = json.dumps({"ok": True, "authenticated": False}, ensure_ascii=False).encode("utf-8")
                self._send_bytes(HTTPStatus.OK, "application/json; charset=utf-8", data, {"Set-Cookie": expired_cookie})
                return

            if not self._require_auth():
                return

            if path == "/api/clear":
                mac = normalize_mac(str(body.get("mac", "")))
                ctx.store.clear_history(mac=mac or None)
                self._send_json(HTTPStatus.OK, {"ok": True, "cleared_mac": mac or "all"})
            elif path == "/api/rules":
                pat, err = normalize_block_pattern(str(body.get("pattern", "")))
                if err or not pat:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": err or "الگو نامعتبر است."})
                    return
                target_mac = str(body.get("target_mac", "all")).strip().lower()
                if target_mac != "all" and not is_valid_unicast_mac(target_mac):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "مک‌آدرس دستگاه نامعتبر است."})
                    return
                note = str(body.get("note", ""))[:100]
                ctx.store.add_block_rule(pat, target_mac=target_mac, note=note)
                ctx.blocker.reload_rules()
                self._send_json(HTTPStatus.OK, {"ok": True, **build_rules_payload(ctx)})
            elif path == "/api/rules/toggle":
                try:
                    rid = int(body.get("id", 0))
                except (TypeError, ValueError):
                    rid = 0
                enabled = bool(body.get("enabled", True))
                ok = ctx.store.toggle_block_rule(rid, enabled)
                ctx.blocker.reload_rules()
                self._send_json(HTTPStatus.OK if ok else HTTPStatus.NOT_FOUND, {"ok": ok, **build_rules_payload(ctx)})
            elif path == "/api/rules/delete":
                try:
                    rid = int(body.get("id", 0))
                except (TypeError, ValueError):
                    rid = 0
                ok = ctx.store.delete_block_rule(rid)
                ctx.blocker.reload_rules()
                self._send_json(HTTPStatus.OK if ok else HTTPStatus.NOT_FOUND, {"ok": ok, **build_rules_payload(ctx)})
            elif path == "/api/rules/clear_logs":
                ctx.store.clear_blocked_events()
                self._send_json(HTTPStatus.OK, {"ok": True, **build_rules_payload(ctx)})
            elif path == "/api/policies":
                mac = normalize_mac(str(body.get("mac", "")))
                if not is_valid_unicast_mac(mac):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "مک‌آدرس دستگاه نامعتبر است."})
                    return
                blocked_all = bool(body.get("blocked_all", False))
                try:
                    down_kbps = int(body.get("down_kbps", 0) or 0)
                    up_kbps = int(body.get("up_kbps", 0) or 0)
                except (TypeError, ValueError):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "مقدار سرعت باید عدد صحیح باشد."})
                    return
                if down_kbps < 0 or down_kbps > 1000000 or up_kbps < 0 or up_kbps > 1000000:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "سرعت باید بین ۰ تا ۱,۰۰۰,۰۰۰ کیلوبیت بر ثانیه باشد."})
                    return
                if (0 < down_kbps < 64) or (0 < up_kbps < 64):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "حداقل سرعت مجاز ۶۴ کیلوبیت بر ثانیه است (یا برای قطع کامل اینترنت گزینه مسدودسازی کامل را انتخاب کنید)."})
                    return
                note = str(body.get("note", ""))[:120]
                saved = ctx.store.upsert_device_policy(mac, blocked_all, down_kbps, up_kbps, note)
                ctx.policies.reload_policies()
                self._send_json(HTTPStatus.OK, {"saved": saved, **build_policies_payload(ctx)})
            elif path == "/api/policies/delete":
                mac = normalize_mac(str(body.get("mac", "")))
                if not is_valid_unicast_mac(mac):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "مک‌آدرس دستگاه نامعتبر است."})
                    return
                ctx.store.delete_device_policy(mac)
                ctx.policies.reload_policies()
                self._send_json(HTTPStatus.OK, build_policies_payload(ctx))
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Not found"})

    return TrafficHTTPHandler


def load_config() -> Dict[str, Any]:
    defaults: Dict[str, Any] = {
        "listen_host": "192.168.10.1",
        "listen_port": 8080,
        "lan_iface": "br-lan",
        "dns_proxy_port": 5355,
        "upstream_dns_ip": "127.0.0.1",
        "upstream_dns_port": 2004,
        "db_path": str(DEFAULT_DB_PATH),
        "flush_interval": 12.0,
        "retention_days": 14,
        "timezone_offset_minutes": 210,
        "auth_username": DEFAULT_AUTH_USERNAME,
        "auth_password_hash": DEFAULT_AUTH_PASSWORD_HASH,
        "session_ttl_hours": 168,
    }
    if CONFIG_PATH.exists():
        try:
            loaded = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                defaults.update(loaded)
        except Exception as exc:
            logger.warning("Failed to read config.json: %s", exc)
    return defaults


def main() -> None:
    try:
        os.setpriority(os.PRIO_PROCESS, 0, 10)
    except Exception:
        pass

    cfg = load_config()
    iface = str(cfg["lan_iface"])
    listen_host = str(cfg["listen_host"])
    listen_port = int(cfg["listen_port"])
    dns_proxy_port = int(cfg["dns_proxy_port"])

    store = TrafficStore(
        db_path=Path(cfg["db_path"]),
        flush_interval=float(cfg["flush_interval"]),
        retention_days=int(cfg["retention_days"]),
    )
    directory = DeviceDirectory(TG_BOT_STATE_PATH, iface=iface)
    directory.refresh_if_needed(force=True)
    blocker = BlockManager(
        store=store,
        iface=iface,
        dns_proxy_port=dns_proxy_port,
        upstream_dns_ip=str(cfg["upstream_dns_ip"]),
        upstream_dns_port=int(cfg["upstream_dns_port"]),
        apply_nft=True,
    )
    policy_mgr = DevicePolicyManager(
        store=store,
        iface=iface,
        router_ip=listen_host,
        admin_port=listen_port,
        apply_nft=True,
    )
    flow_tracker = FlowByteTracker(
        store=store,
        directory=directory,
        router_ip=listen_host,
        poll_interval=4.0,
    )
    dns_proxy = DNSFilterProxy(
        listen_ip=listen_host,
        listen_port=dns_proxy_port,
        upstream_ip=str(cfg["upstream_dns_ip"]),
        upstream_port=int(cfg["upstream_dns_port"]),
        blocker=blocker,
        directory=directory,
        store=store,
        policy_mgr=policy_mgr,
        flow_tracker=flow_tracker,
    )
    sniffer = TrafficSniffer(
        iface=iface,
        store=store,
        directory=directory,
        blocker=blocker,
        router_mac=get_iface_mac(iface),
        flow_tracker=flow_tracker,
    )
    auth_hash = str(cfg.get("auth_password_hash") or DEFAULT_AUTH_PASSWORD_HASH)
    if cfg.get("auth_password"):
        auth_hash = str(cfg["auth_password"])
    if auth_hash == DEFAULT_AUTH_PASSWORD_HASH:
        logger.warning("Using fallback default password ('changeme'); please set auth_password_hash in config.json.")
    auth = AuthManager(
        store=store,
        username=str(cfg.get("auth_username") or DEFAULT_AUTH_USERNAME),
        password_hash=auth_hash,
        session_ttl_sec=int(cfg.get("session_ttl_hours", 168)) * 3600,
    )
    ctx = WebServiceContext(
        store=store,
        directory=directory,
        sniffer=sniffer,
        blocker=blocker,
        policies=policy_mgr,
        auth=auth,
        flow_tracker=flow_tracker,
        tz_offset_minutes=int(cfg["timezone_offset_minutes"]),
    )

    ThreadingHTTPServer.allow_reuse_address = True

    class QuietHTTPServer(ThreadingHTTPServer):
        def handle_error(self, request: Any, client_address: Any) -> None:
            exc_type, _exc_val, _tb = sys.exc_info()
            if exc_type in (ConnectionResetError, BrokenPipeError, TimeoutError):
                return
            super().handle_error(request, client_address)

    server = QuietHTTPServer((listen_host, listen_port), make_handler(ctx))

    def _shutdown(signum, _frame):
        logger.info("Received signal %s, shutting down...", signum)
        sniffer.stop()
        flow_tracker.stop()
        dns_proxy.stop()
        blocker.cleanup_nftables()
        policy_mgr.cleanup_nftables()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    dns_proxy.start()
    flow_tracker.start()
    sniffer.start()
    logger.info("LAN traffic web dashboard listening on http://%s:%d", listen_host, listen_port)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        sniffer.stop()
        flow_tracker.stop()
        dns_proxy.stop()
        blocker.cleanup_nftables()
        policy_mgr.cleanup_nftables()
        store.close()
        server.server_close()
        logger.info("lan-traffic-web stopped.")


if __name__ == "__main__":
    main()
