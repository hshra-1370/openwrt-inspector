#!/usr/bin/env python3
"""
OpenWrt Modular Telegram Bot & Network Monitor Service.
Runs as a procd service on OpenWrt using Python 3 standard library only.

Multi-layer device identification:
1. DHCP leases & static UCI hosts (/tmp/dhcp.leases, uci show dhcp)
2. IEEE OUI vendor database (/usr/share/arp-scan/ieee-oui.txt)
3. Kernel BPF-filtered passive sniffer on br-lan:
   - DHCPv4 options (Opt 12 Hostname, Opt 55 PRL fingerprint, Opt 60 Vendor Class, Opt 81 FQDN)
   - mDNS / Bonjour (IPv4 & IPv6 TXT records: rpMd, model, md, fn, ty, product, am)
   - SSDP / UPnP advertisements & M-SEARCH replies
   - Passive DNS query ecosystem profiling (Apple, Samsung, Xiaomi, Huawei, OPPO, Windows, LG, PlayStation, Tuya, ...)
   - Plaintext HTTP User-Agent model extraction (Samsung SM-*, Xiaomi/Redmi/POCO codes, OPPO/Realme, Dalvik, etc.)
4. Active LAN discovery on connect / missing details:
   - mDNS PTR/ANY queries
   - SSDP M-SEARCH + local XML device description fetch
   - NetBIOS NBSTAT (UDP 137)
   - Google Cast eureka_info (TCP 8008) & targeted LAN service port signatures (62078 lockdownd, 445/135, 5555, 631/9100, 554)
5. Custom user aliases (/rename) and detailed device inspection (/info).
"""

import ctypes
import html
import ipaddress
import json
import logging
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

BASE_DIR = Path(__file__).resolve().parent
CONFIG_PATH = BASE_DIR / "config.json"
STATE_PATH = BASE_DIR / "state.json"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    stream=sys.stdout,
)
logger = logging.getLogger("tg-router-bot")


def run_cmd(cmd: List[str], timeout: int = 5) -> str:
    try:
        res = subprocess.run(
            cmd,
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
        first_octet = int(mac.split(":")[0], 16)
        return not bool(first_octet & 0x01)
    except Exception:
        return False


def is_randomized_mac(mac: str) -> bool:
    try:
        first_octet = int(mac.split(":")[0], 16)
        return bool(first_octet & 0x02) and not bool(first_octet & 0x01)
    except Exception:
        return False


def format_duration(seconds: float) -> str:
    sec = max(0, int(seconds))
    days, rem = divmod(sec, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    parts: List[str] = []
    if days:
        parts.append(f"{days} روز")
    if hours:
        parts.append(f"{hours} ساعت")
    if minutes:
        parts.append(f"{minutes} دقیقه")
    if secs or not parts:
        parts.append(f"{secs} ثانیه")
    return " و ".join(parts)


def get_iface_mac(iface: str) -> str:
    try:
        p = Path(f"/sys/class/net/{iface}/address")
        if p.exists():
            return normalize_mac(p.read_text(encoding="utf-8").strip())
    except Exception:
        pass
    return ""


class Clock:
    def __init__(self, offset_minutes: int = 210):
        self.tz = timezone(timedelta(minutes=offset_minutes))

    def now_str(self) -> str:
        return datetime.now(self.tz).strftime("%Y-%m-%d %H:%M:%S")

    def time_str(self) -> str:
        return datetime.now(self.tz).strftime("%H:%M:%S")


class StateStore:
    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.RLock()
        self.data: Dict[str, Any] = {
            "subscribers": [],
            "last_update_id": 0,
            "known_devices": {},
        }
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            with self.path.open("r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                self.data.update(loaded)
        except Exception as exc:
            logger.warning("Failed to load state.json: %s", exc)

    def save(self) -> None:
        with self.lock:
            tmp = self.path.with_suffix(".tmp")
            try:
                with tmp.open("w", encoding="utf-8") as f:
                    json.dump(self.data, f, ensure_ascii=False, indent=2)
                tmp.replace(self.path)
            except Exception as exc:
                logger.warning("Failed to save state.json: %s", exc)

    def get_subscribers(self) -> List[int]:
        with self.lock:
            return list(self.data.get("subscribers", []))

    def add_subscriber(self, chat_id: int) -> bool:
        with self.lock:
            subs: List[int] = self.data.setdefault("subscribers", [])
            if chat_id not in subs:
                subs.append(chat_id)
                self.save()
                return True
            return False

    def remove_subscriber(self, chat_id: int) -> bool:
        with self.lock:
            subs: List[int] = self.data.setdefault("subscribers", [])
            if chat_id in subs:
                subs.remove(chat_id)
                self.save()
                return True
            return False

    def get_last_update_id(self) -> int:
        with self.lock:
            return int(self.data.get("last_update_id", 0))

    def set_last_update_id(self, update_id: int) -> None:
        with self.lock:
            if update_id > int(self.data.get("last_update_id", 0)):
                self.data["last_update_id"] = update_id
                self.save()

    def get_device(self, mac: str) -> Dict[str, Any]:
        with self.lock:
            return dict(self.data.setdefault("known_devices", {}).get(mac, {}))

    def update_device(
        self,
        mac: str,
        info: Dict[str, Any],
        clear_keys: Tuple[str, ...] = (),
    ) -> None:
        with self.lock:
            devices = self.data.setdefault("known_devices", {})
            existing = dict(devices.get(mac, {}))
            changed = False
            for k in clear_keys:
                if k in existing:
                    existing.pop(k, None)
                    changed = True
            for k, v in info.items():
                if v in (None, "", "*", [], {}):
                    continue
                if existing.get(k) != v:
                    existing[k] = v
                    changed = True
            if changed or mac not in devices:
                devices[mac] = existing
                self.save()

    def cleanup_stale_devices(self, identifier: "DeviceIdentifier") -> int:
        """Remove invalid or OS-conflicting cached ua_model entries from state.json."""
        cleaned = 0
        with self.lock:
            devices = self.data.setdefault("known_devices", {})
            for mac, info in list(devices.items()):
                if not isinstance(info, dict) or not info.get("ua_model"):
                    continue
                desc = identifier.describe_device(
                    mac,
                    hostname=info.get("hostname", ""),
                    fp=info,
                    cached=info,
                )
                if desc["ua_model"] != info.get("ua_model", ""):
                    updated = dict(info)
                    if desc["ua_model"]:
                        updated["ua_model"] = desc["ua_model"]
                    else:
                        updated.pop("ua_model", None)
                    if desc["model"]:
                        updated["model"] = desc["model"]
                    if desc["os_guess"]:
                        updated["os_guess"] = desc["os_guess"]
                    updated["id_rank"] = desc["id_rank"]
                    devices[mac] = updated
                    cleaned += 1
            if cleaned:
                self.save()
        return cleaned

    def set_device_alias(self, mac: str, alias: str) -> bool:
        with self.lock:
            devices = self.data.setdefault("known_devices", {})
            if mac not in devices:
                return False
            existing = dict(devices[mac])
            clean = alias.strip()
            if clean in ("-", "clear", "reset", "حذف"):
                existing.pop("alias", None)
            else:
                existing["alias"] = clean
            devices[mac] = existing
            self.save()
            return True

    def all_known_devices(self) -> Dict[str, Dict[str, Any]]:
        with self.lock:
            return {k: dict(v) for k, v in self.data.get("known_devices", {}).items()}


# ---------------------------------------------------------------------------
# Device Identification & Model Databases
# ---------------------------------------------------------------------------

APPLE_PRODUCT_MAP: Dict[str, str] = {
    # iPhone
    "iPhone8,1": "iPhone 6s",
    "iPhone8,2": "iPhone 6s Plus",
    "iPhone8,4": "iPhone SE (1st gen)",
    "iPhone9,1": "iPhone 7",
    "iPhone9,3": "iPhone 7",
    "iPhone9,2": "iPhone 7 Plus",
    "iPhone9,4": "iPhone 7 Plus",
    "iPhone10,1": "iPhone 8",
    "iPhone10,4": "iPhone 8",
    "iPhone10,2": "iPhone 8 Plus",
    "iPhone10,5": "iPhone 8 Plus",
    "iPhone10,3": "iPhone X",
    "iPhone10,6": "iPhone X",
    "iPhone11,2": "iPhone XS",
    "iPhone11,4": "iPhone XS Max",
    "iPhone11,6": "iPhone XS Max",
    "iPhone11,8": "iPhone XR",
    "iPhone12,1": "iPhone 11",
    "iPhone12,3": "iPhone 11 Pro",
    "iPhone12,5": "iPhone 11 Pro Max",
    "iPhone12,8": "iPhone SE (2nd gen)",
    "iPhone13,1": "iPhone 12 mini",
    "iPhone13,2": "iPhone 12",
    "iPhone13,3": "iPhone 12 Pro",
    "iPhone13,4": "iPhone 12 Pro Max",
    "iPhone14,4": "iPhone 13 mini",
    "iPhone14,5": "iPhone 13",
    "iPhone14,2": "iPhone 13 Pro",
    "iPhone14,3": "iPhone 13 Pro Max",
    "iPhone14,6": "iPhone SE (3rd gen)",
    "iPhone14,7": "iPhone 14",
    "iPhone14,8": "iPhone 14 Plus",
    "iPhone15,2": "iPhone 14 Pro",
    "iPhone15,3": "iPhone 14 Pro Max",
    "iPhone15,4": "iPhone 15",
    "iPhone15,5": "iPhone 15 Plus",
    "iPhone16,1": "iPhone 15 Pro",
    "iPhone16,2": "iPhone 15 Pro Max",
    "iPhone17,1": "iPhone 16 Pro",
    "iPhone17,2": "iPhone 16 Pro Max",
    "iPhone17,3": "iPhone 16",
    "iPhone17,4": "iPhone 16 Plus",
    "iPhone17,5": "iPhone 16e",
    "iPhone18,1": "iPhone 17 Pro",
    "iPhone18,2": "iPhone 17 Pro Max",
    "iPhone18,3": "iPhone 17",
    "iPhone18,4": "iPhone 17 Air",
    # iPad (common models)
    "iPad11,6": "iPad (8th gen)",
    "iPad11,7": "iPad (8th gen)",
    "iPad12,1": "iPad (9th gen)",
    "iPad12,2": "iPad (9th gen)",
    "iPad13,1": "iPad Air (4th gen)",
    "iPad13,2": "iPad Air (4th gen)",
    "iPad13,16": "iPad Air (5th gen)",
    "iPad13,17": "iPad Air (5th gen)",
    "iPad13,18": "iPad (10th gen)",
    "iPad13,19": "iPad (10th gen)",
    "iPad14,1": "iPad mini (6th gen)",
    "iPad14,2": "iPad mini (6th gen)",
    "iPad14,3": "iPad Pro 11-inch (4th gen)",
    "iPad14,4": "iPad Pro 11-inch (4th gen)",
    "iPad14,5": "iPad Pro 12.9-inch (6th gen)",
    "iPad14,6": "iPad Pro 12.9-inch (6th gen)",
    "iPad14,8": "iPad Air 11-inch (M2)",
    "iPad14,9": "iPad Air 11-inch (M2)",
    "iPad14,10": "iPad Air 13-inch (M2)",
    "iPad14,11": "iPad Air 13-inch (M2)",
    "iPad16,3": "iPad Pro 11-inch (M4)",
    "iPad16,4": "iPad Pro 11-inch (M4)",
    "iPad16,5": "iPad Pro 13-inch (M4)",
    "iPad16,6": "iPad Pro 13-inch (M4)",
    # Apple TV & HomePod
    "AppleTV6,2": "Apple TV 4K (1st gen)",
    "AppleTV11,1": "Apple TV 4K (2nd gen)",
    "AppleTV14,1": "Apple TV 4K (3rd gen)",
    "AudioAccessory1,1": "HomePod",
    "AudioAccessory5,1": "HomePod mini",
    "AudioAccessory6,1": "HomePod (2nd gen)",
}

ANDROID_MODEL_MAP: Dict[str, str] = {
    # Samsung Galaxy S / Note / Z / A series (prefix or exact)
    "SM-S938": "Samsung Galaxy S25 Ultra",
    "SM-S936": "Samsung Galaxy S25+",
    "SM-S931": "Samsung Galaxy S25",
    "SM-S928": "Samsung Galaxy S24 Ultra",
    "SM-S926": "Samsung Galaxy S24+",
    "SM-S921": "Samsung Galaxy S24",
    "SM-S721": "Samsung Galaxy S24 FE",
    "SM-S918": "Samsung Galaxy S23 Ultra",
    "SM-S916": "Samsung Galaxy S23+",
    "SM-S911": "Samsung Galaxy S23",
    "SM-S711": "Samsung Galaxy S23 FE",
    "SM-S908": "Samsung Galaxy S22 Ultra",
    "SM-S906": "Samsung Galaxy S22+",
    "SM-S901": "Samsung Galaxy S22",
    "SM-G998": "Samsung Galaxy S21 Ultra",
    "SM-G996": "Samsung Galaxy S21+",
    "SM-G991": "Samsung Galaxy S21",
    "SM-G990": "Samsung Galaxy S21 FE",
    "SM-G780": "Samsung Galaxy S20 FE",
    "SM-G781": "Samsung Galaxy S20 FE 5G",
    "SM-F956": "Samsung Galaxy Z Fold6",
    "SM-F946": "Samsung Galaxy Z Fold5",
    "SM-F741": "Samsung Galaxy Z Flip6",
    "SM-F731": "Samsung Galaxy Z Flip5",
    "SM-A556": "Samsung Galaxy A55 5G",
    "SM-A546": "Samsung Galaxy A54 5G",
    "SM-A536": "Samsung Galaxy A53 5G",
    "SM-A528": "Samsung Galaxy A52s 5G",
    "SM-A525": "Samsung Galaxy A52",
    "SM-A515": "Samsung Galaxy A51",
    "SM-A736": "Samsung Galaxy A73 5G",
    "SM-A725": "Samsung Galaxy A72",
    "SM-A356": "Samsung Galaxy A35 5G",
    "SM-A346": "Samsung Galaxy A34 5G",
    "SM-A336": "Samsung Galaxy A33 5G",
    "SM-A325": "Samsung Galaxy A32",
    "SM-A256": "Samsung Galaxy A25 5G",
    "SM-A245": "Samsung Galaxy A24",
    "SM-A235": "Samsung Galaxy A23",
    "SM-A165": "Samsung Galaxy A16",
    "SM-A166": "Samsung Galaxy A16 5G",
    "SM-A155": "Samsung Galaxy A15",
    "SM-A156": "Samsung Galaxy A15 5G",
    "SM-A145": "Samsung Galaxy A14",
    "SM-A146": "Samsung Galaxy A14 5G",
    "SM-A135": "Samsung Galaxy A13",
    "SM-A055": "Samsung Galaxy A05",
    "SM-A057": "Samsung Galaxy A05s",
    "SM-A065": "Samsung Galaxy A06",
    "SM-M546": "Samsung Galaxy M54 5G",
    "SM-M346": "Samsung Galaxy M34 5G",
    # Xiaomi / Redmi / POCO
    "2406APNFAG": "Xiaomi 14T",
    "2407FPN8EG": "Xiaomi 14T Pro",
    "23127PN0CG": "Xiaomi 14",
    "23116PN5BC": "Xiaomi 14 Pro",
    "23078PND5G": "Xiaomi 13T",
    "2306EPN60G": "Xiaomi 13T Pro",
    "2210132G": "Xiaomi 13",
    "22071212AG": "Xiaomi 12T",
    "22081212UG": "Xiaomi 12T Pro",
    "2201123G": "Xiaomi 12",
    "23129RAA4G": "Xiaomi Redmi Note 13",
    "23124RA7EO": "Xiaomi Redmi Note 13 4G",
    "2312DRA50G": "Xiaomi Redmi Note 13 Pro 5G",
    "23117RA68G": "Xiaomi Redmi Note 13 Pro 4G",
    "23090RA98G": "Xiaomi Redmi Note 13 Pro+ 5G",
    "24090RA29G": "Xiaomi Redmi Note 14 Pro 5G",
    "24117RN76G": "Xiaomi Redmi Note 14",
    "23021RAAEG": "Xiaomi Redmi Note 12",
    "23021RAA2Y": "Xiaomi Redmi Note 12",
    "23028RA60L": "Xiaomi Redmi Note 12",
    "22101316G": "Xiaomi Redmi Note 12 Pro 5G",
    "2209116AG": "Xiaomi Redmi Note 12 Pro 4G",
    "2201117TY": "Xiaomi Redmi Note 11",
    "2201117TG": "Xiaomi Redmi Note 11",
    "2201116TG": "Xiaomi Redmi Note 11 Pro",
    "2201116SG": "Xiaomi Redmi Note 11S",
    "M2101K6G": "Xiaomi Redmi Note 10 Pro",
    "M2101K7AG": "Xiaomi Redmi Note 10",
    "M2101K7BG": "Xiaomi Redmi Note 10S",
    "M2003J6B2G": "Xiaomi Redmi Note 9 Pro",
    "23053RN02A": "Xiaomi Redmi 12",
    "23053RN02Y": "Xiaomi Redmi 12",
    "23053RN02L": "Xiaomi Redmi 12",
    "23076RN8DY": "Xiaomi Redmi 12 5G",
    "24040RN64Y": "Xiaomi Redmi 13",
    "24049RN28L": "Xiaomi Redmi 13C",
    "23100RN82L": "Xiaomi Redmi 13C",
    "220333QAG": "Xiaomi Redmi 10C",
    "M2010J19CG": "Xiaomi Redmi 9T",
    "23129RN51X": "Xiaomi Redmi A3",
    "23028RN4DG": "Xiaomi Redmi A2",
    "24069PC21G": "POCO F6",
    "23113RKC6G": "POCO F6 Pro",
    "23049PCD8G": "POCO F5",
    "23013PC75G": "POCO F5 Pro",
    "23122PCD1G": "POCO X6 5G",
    "2311DRK48G": "POCO X6 Pro 5G",
    "22101320G": "POCO X5 Pro 5G",
    "22111317PG": "POCO X5 5G",
    "2201116PG": "POCO X4 Pro 5G",
    "M2102J20SG": "POCO X3 Pro",
    "21061110AG": "POCO X3 GT",
    "2312FPCA6G": "POCO M6 Pro",
    "2207117BPG": "POCO M5s",
}


# DHCP Option 55 Parameter Request List signatures (exact -> (os_name, brand_hint))
DHCP_OPT55_EXACT: Dict[str, Tuple[str, str]] = {
    "1,121,3,6,15,108,114,119,252": ("Apple iOS / macOS", "Apple"),
    "1,121,3,6,15,114,119,252": ("Apple iOS / macOS", "Apple"),
    "1,3,6,15,119,252": ("Apple iOS / macOS", "Apple"),
    "1,121,3,6,15,119,252": ("Apple iOS / macOS", "Apple"),
    "1,3,6,15,119,95,252,44,46": ("macOS", "Apple"),
    "1,121,3,6,15,119,252,95,44,46": ("macOS", "Apple"),
    "1,3,6,15,26,28,51,58,59,43": ("Android", ""),
    "1,3,6,15,26,28,51,58,59,43,108,114": ("Android", ""),
    "1,3,6,15,26,28,51,58,59,43,114": ("Android", ""),
    "1,3,6,15,26,28,51,58,59": ("Android", ""),
    "1,3,6,15,26,28,51,58,59,43,121": ("Android", ""),
    "1,3,6,15,31,33,43,44,46,47,119,121,249,252": ("Windows 10/11", "Microsoft"),
    "1,3,6,15,31,33,43,44,46,47,121,249,252": ("Windows", "Microsoft"),
    "1,15,3,6,44,46,47,31,33,121,249,43": ("Windows", "Microsoft"),
    "1,28,2,3,15,6,119,12,44,47,26,121,42": ("Linux", ""),
    "1,28,2,3,15,6,119,12,44,47,26,121,42,121,249,33,252": ("Linux", ""),
    "1,3,28,6": ("ESP / IoT", "Espressif"),
    "1,3,6,12,15,28,42": ("Embedded Linux / IoT", ""),
}


# DNS ecosystem signatures: domain suffix -> (brand, device_type_hint, weight)
DNS_BRAND_RULES: List[Tuple[str, str, str, int]] = [
    # Apple system domains (non-browser telemetry/captive/push)
    ("captive.apple.com", "Apple", "iOS / macOS", 5),
    ("gs-loc.apple.com", "Apple", "iOS / macOS", 5),
    ("gsp-ssl.ls.apple.com", "Apple", "iOS / macOS", 5),
    ("mesu.apple.com", "Apple", "iOS / macOS", 5),
    ("init.itunes.apple.com", "Apple", "iOS / macOS", 4),
    ("bag.itunes.apple.com", "Apple", "iOS / macOS", 4),
    ("gateway.icloud.com", "Apple", "iOS / macOS", 4),
    ("mask.icloud.com", "Apple", "iOS / macOS", 5),
    ("push.apple.com", "Apple", "iOS / macOS", 4),
    ("swscan.apple.com", "Apple", "macOS", 5),
    ("osxapps.itunes.apple.com", "Apple", "macOS", 5),
    # Xiaomi / Redmi / POCO / Mijia
    ("api.miui.com", "Xiaomi", "گوشی Xiaomi / Redmi / POCO", 5),
    ("tracking.miui.com", "Xiaomi", "گوشی Xiaomi / Redmi / POCO", 5),
    ("resolver.msg.xiaomi.net", "Xiaomi", "گوشی Xiaomi / Redmi / POCO", 5),
    ("sdkconfig.ad.xiaomi.com", "Xiaomi", "گوشی Xiaomi / Redmi / POCO", 5),
    ("data.mistat.xiaomi.com", "Xiaomi", "گوشی Xiaomi / Redmi / POCO", 5),
    ("micloud.xiaomi.net", "Xiaomi", "گوشی Xiaomi / Redmi / POCO", 4),
    ("api.io.mi.com", "Xiaomi", "دستگاه هوشمند Xiaomi (Mi Home)", 5),
    ("ot.io.mi.com", "Xiaomi", "دستگاه هوشمند Xiaomi (Mi Home)", 5),
    # Samsung (TV vs Phone)
    ("samsungqbe.com", "Samsung", "تلویزیون هوشمند Samsung", 5),
    ("samsungcloudsolution.net", "Samsung", "تلویزیون هوشمند Samsung", 4),
    ("samsungcloudsolution.com", "Samsung", "تلویزیون هوشمند Samsung", 4),
    ("ospserver.net", "Samsung", "گوشی/تبلت Samsung Galaxy", 5),
    ("samsungcloud.com", "Samsung", "گوشی/تبلت Samsung Galaxy", 4),
    ("samsungosp.com", "Samsung", "گوشی/تبلت Samsung Galaxy", 4),
    ("samsungapps.com", "Samsung", "Samsung", 3),
    ("samqaicdn.com", "Samsung", "Samsung", 3),
    # Huawei / Honor
    ("connectivitycheck.platform.hicloud.com", "Huawei / Honor", "گوشی Huawei / Honor", 5),
    ("hicloud.com", "Huawei / Honor", "گوشی Huawei / Honor", 4),
    ("dbankcloud.com", "Huawei / Honor", "Huawei / Honor", 4),
    ("hihonor.com", "Honor", "گوشی Honor", 4),
    # OPPO / Realme / OnePlus
    ("heytapmobile.com", "OPPO / Realme / OnePlus", "گوشی OPPO / Realme / OnePlus", 5),
    ("heytapdl.com", "OPPO / Realme / OnePlus", "گوشی OPPO / Realme / OnePlus", 5),
    ("coloros.com", "OPPO / Realme", "گوشی OPPO / Realme", 5),
    ("oppomobile.com", "OPPO", "گوشی OPPO", 5),
    ("allawnos.com", "OPPO / OnePlus", "گوشی OPPO / OnePlus", 5),
    # Vivo
    ("vivoglobal.com", "Vivo", "گوشی Vivo", 5),
    # Google / Android generic (lower weight than OEM domains)
    ("connectivitycheck.gstatic.com", "Android", "دستگاه Android", 2),
    ("connectivitycheck.android.com", "Android", "دستگاه Android", 2),
    ("mtalk.google.com", "Android", "دستگاه Android", 2),
    ("android.clients.google.com", "Android", "دستگاه Android", 2),
    # Microsoft / Windows
    ("msftconnecttest.com", "Microsoft", "Windows PC", 5),
    ("msftncsi.com", "Microsoft", "Windows PC", 5),
    ("settings-win.data.microsoft.com", "Microsoft", "Windows PC", 5),
    ("ctldl.windowsupdate.com", "Microsoft", "Windows PC", 4),
    # LG Smart TV
    ("lgtvcommon.com", "LG", "تلویزیون هوشمند LG (webOS)", 5),
    ("lgsmartad.com", "LG", "تلویزیون هوشمند LG (webOS)", 5),
    ("snu.lge.com", "LG", "تلویزیون هوشمند LG (webOS)", 5),
    ("lgappstv.com", "LG", "تلویزیون هوشمند LG (webOS)", 5),
    # Gaming Consoles
    ("playstation.net", "Sony", "کنسول Sony PlayStation", 5),
    ("sonyentertainmentnetwork.com", "Sony", "کنسول Sony PlayStation", 4),
    ("xboxlive.com", "Microsoft", "کنسول Xbox", 4),
    ("nintendo.net", "Nintendo", "کنسول Nintendo", 5),
    # Smart Home IoT
    ("tuyaeu.com", "Tuya", "دستگاه خانه هوشمند (Tuya IoT)", 5),
    ("tuyaus.com", "Tuya", "دستگاه خانه هوشمند (Tuya IoT)", 5),
    ("tuyacn.com", "Tuya", "دستگاه خانه هوشمند (Tuya IoT)", 5),
    ("espressif.com", "Espressif", "ماژول هوشمند ESP IoT", 5),
]


def lookup_apple_product(code: str) -> Optional[str]:
    if not code:
        return None
    c = code.strip()
    if c in APPLE_PRODUCT_MAP:
        return APPLE_PRODUCT_MAP[c]
    # Generic fallback for unknown newer identifiers
    m = re.match(r"^(iPhone|iPad|AppleTV|Watch|MacBookPro|MacBookAir|iMac|Macmini|MacStudio|MacPro|Mac)(\d+),(\d+)$", c)
    if m:
        family = m.group(1)
        if family.startswith("Mac"):
            return f"Mac ({c})"
        return f"{family} ({c})"
    return None


def lookup_android_model(code: str, allow_generic_name: bool = True) -> Tuple[Optional[str], Optional[str]]:
    """Returns (marketing_model, brand) if recognizable."""
    if not code:
        return None, None
    c = code.strip()
    if not c or c.upper() == "K":  # Chromium UA reduction placeholder
        return None, None
    up = c.upper()

    if up in ANDROID_MODEL_MAP:
        name = ANDROID_MODEL_MAP[up]
        return name, name.split()[0]

    # Samsung prefix match (e.g., SM-A546E -> SM-A546)
    m_sm = re.match(r"^(SM-[A-Z]\d{3})", up)
    if m_sm:
        pref = m_sm.group(1)
        if pref in ANDROID_MODEL_MAP:
            return ANDROID_MODEL_MAP[pref], "Samsung"
        return f"Samsung ({c})", "Samsung"

    # Xiaomi / Redmi / POCO model codes
    if re.match(r"^(2[1-9]\d{5,6}[A-Z0-9]{1,4}|M\d{4}[A-Z0-9]{2,5})$", up):
        return f"Xiaomi / Redmi / POCO ({c})", "Xiaomi"

    if re.match(r"^(CPH\d{4}|P[A-Z]{2,3}\d{2,3})$", up):
        return f"OPPO ({c})", "OPPO"

    if re.match(r"^RMX\d{4}$", up):
        return f"Realme ({c})", "Realme"

    if re.match(r"^Pixel\s+\d", c, re.I):
        return f"Google {c}", "Google"

    if allow_generic_name and re.match(r"^(Redmi|POCO|Xiaomi|Galaxy|OnePlus|HONOR|Huawei|Nokia|Motorola|Moto)\b", c, re.I):
        brand = c.split()[0].capitalize()
        return c, brand

    return None, None


_KNOWN_ANDROID_PRETTY_MODELS: Set[str] = set(ANDROID_MODEL_MAP.values())

_UA_NOISE_TOKENS: Set[str] = {
    "k", "u", "wv", "mobile", "tablet", "tv", "linux", "android", "darwin",
    "iphone", "ipad", "ipod", "ios", "macintosh", "macos", "windows",
    "unknown", "generic", "sdk", "emulator", "localhost", "null", "none",
    "undefined", "build", "rel", "release", "arm", "arm64", "arm64-v8a",
    "armeabi", "armeabi-v7a", "x86", "x86_64", "mips", "dalvik", "okhttp",
}


def _os_family(os_name: str) -> str:
    """Map an OS label to its coarse family ('apple', 'windows', 'android', or '')."""
    s = (os_name or "").strip().lower()
    if not s:
        return ""
    if s.startswith("apple") or s == "macos":
        return "apple"
    if s.startswith("windows"):
        return "windows"
    if s.startswith("android"):
        return "android"
    return ""


def is_valid_android_ua_model(raw_model: str) -> bool:
    """Validate an unmapped Android HTTP User-Agent model token and reject random/noise IDs."""
    if not raw_model:
        return False
    m = raw_model.strip()
    if len(m) < 3 or len(m) > 48:
        return False
    low = m.lower()
    if low in _UA_NOISE_TOKENS:
        return False
    if any(bad in low for bad in ("linux", "android", "iphone", "ipad", "windows", "darwin", "cfnetwork", "http", "build/")):
        return False
    if re.match(r"^[a-z]{2}(?:[-_][A-Za-z]{2,4})?$", m):
        return False
    if re.match(r"^\d+(?:[xX×]\d+)?$", m):
        return False
    if re.match(r"^[0-9a-fA-F]{8,}$", m):
        return False
    if any(ch in m for ch in ("=", ";", "{", "}", "<", ">", "\\", "\"", "'", "|")):
        return False
    if "/" in m and not re.match(r"^[A-Za-z0-9][A-Za-z0-9 _-]{1,24}/[A-Za-z0-9_-]{1,8}$", m):
        return False

    if " " in m:
        tokens = [t.strip("()[]") for t in m.split() if t.strip("()[]")]
        if not tokens or all(t.lower() in _UA_NOISE_TOKENS or t.isdigit() for t in tokens):
            return False
        for t in tokens:
            if re.match(r"^[A-Za-z0-9]{6,}$", t) and re.search(r"[a-z]", t) and re.search(r"[A-Z]", t) and re.search(r"\d", t):
                if not re.match(r"^(?:[A-Z][a-z]+|[A-Z]{2,5})\d+[A-Za-z0-9]{0,3}$", t):
                    return False
        return bool(re.search(r"[A-Za-z]{2}", m))

    if "-" in m or "_" in m:
        if not re.search(r"\d", m) or re.match(r"^[a-z]", m):
            return False
        return bool(re.match(r"^[A-Z0-9][A-Za-z0-9_-]{2,24}$", m))

    # Structured single-token model codes (e.g. V2244, A063, X6833B, LE2123, CK7n, 23043RP34G, Pixel8Pro)
    if re.match(r"^[A-Z]{1,5}\d{2,6}[A-Z0-9]{0,5}[a-z]?$", m):
        return True
    if re.match(r"^[A-Z]{2,4}\d{1,2}[a-z]?$", m):
        return True
    if re.match(r"^\d{4,7}[A-Z]{1,5}\d{0,2}[A-Z]{0,2}$", m):
        return True
    if re.match(r"^[A-Z][a-z]{2,10}(?:[A-Z][a-z]{2,10})?\d{1,3}[A-Za-z0-9]{0,6}$", m):
        return True
    return False


def _is_known_or_valid_android_model(model: str) -> bool:
    if not model:
        return False
    if model in _KNOWN_ANDROID_PRETTY_MODELS:
        return True
    if re.match(r"^(?:Samsung|Xiaomi / Redmi / POCO|OPPO|Realme) \(.+\)$", model):
        return True
    pretty, _ = lookup_android_model(model)
    if pretty:
        return True
    return is_valid_android_ua_model(model)


def resolve_os_context(
    hostname: str = "",
    open_ports: Any = (),
    dhcp_vci: str = "",
    dhcp_prl: str = "",
    dhcp_max_msg: Optional[int] = None,
    stored_os: str = "",
    ua_os: str = "",
    ua_model: str = "",
) -> Tuple[str, str]:
    """Resolve consistent (os_guess, ua_model), letting OS-stack clues override spoofed HTTP-UA."""
    ports = open_ports or ()
    is_ios_port = 62078 in ports
    dhcp_os = classify_dhcp_fingerprint(vci=dhcp_vci, prl=dhcp_prl, max_msg=dhcp_max_msg)

    if dhcp_os == "Apple iOS / macOS" and stored_os == "Apple iOS":
        stack_os = "Apple iOS"
    else:
        stack_os = dhcp_os or stored_os

    if is_ios_port and (_os_family(stack_os) != "apple" or stack_os == "Apple iOS / macOS"):
        stack_os = "Apple iOS"

    hlow = (hostname or "").strip().lower()
    if hlow in ("iphone", "ipad") or hlow.startswith(("iphone", "ipad")):
        if _os_family(stack_os) != "apple" or stack_os == "Apple iOS / macOS":
            stack_os = "Apple iOS"
    elif hlow.startswith(("macbook", "imac", "mac-mini", "macmini", "mac-studio", "macstudio", "mac-pro", "macpro")):
        if _os_family(stack_os) != "apple":
            stack_os = "macOS"
    elif hlow.startswith(("desktop-", "laptop-")) and _os_family(stack_os) != "windows":
        stack_os = "Windows PC"

    clean_ua_model = ua_model if _is_known_or_valid_android_model(ua_model) else ""
    stack_fam = _os_family(stack_os)
    ua_fam = _os_family(ua_os)

    if stack_fam and ua_fam and stack_fam != ua_fam:
        ua_os = ""
    if stack_fam in ("apple", "windows") or _os_family(ua_os) in ("apple", "windows"):
        clean_ua_model = ""

    return (ua_os or stack_os), clean_ua_model


# ---------------------------------------------------------------------------
# Kernel BPF Assembler + Passive LAN Sniffer (br-lan)
# ---------------------------------------------------------------------------

def _compile_bpf(instructions: List[Tuple]) -> bytes:
    """
    Minimal symbolic cBPF assembler.
    Supported ops:
      ("label", name)
      ("ldh", offset)
      ("ldb", offset)
      ("ldx_msh", offset)  # X = 4 * (pkt[offset] & 0x0f)
      ("ldh_x", offset)    # A = ntohs(pkt[X + offset])
      ("jeq", val, jt_label, jf_label)
      ("jgt", val, jt_label, jf_label)
      ("jset", val, jt_label, jf_label)
      ("jmp", label)
      ("ret", k)
    """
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
        elif op == "jeq":
            out += struct.pack("HBBI", 0x15, rel(insn[2], idx), rel(insn[3], idx), insn[1])
        elif op == "jgt":
            out += struct.pack("HBBI", 0x25, rel(insn[2], idx), rel(insn[3], idx), insn[1])
        elif op == "jset":
            out += struct.pack("HBBI", 0x45, rel(insn[2], idx), rel(insn[3], idx), insn[1])
        elif op == "jmp":
            off = labels[insn[1]] - (idx + 1)
            if off < 0:
                raise ValueError(f"Negative BPF jump to {insn[1]}")
            out += struct.pack("HBBI", 0x05, 0, 0, off)
        elif op == "ret":
            out += struct.pack("HBBI", 0x06, 0, 0, insn[1])
        else:
            raise ValueError(f"Unknown BPF op: {op}")
    return bytes(out)


def build_lan_monitor_bpf() -> bytes:
    """
    Accepts only LAN metadata / control traffic:
      - IPv4 UDP ports: dst 53 (DNS query), 67/68 (DHCP), 5353 (mDNS), 1900 (SSDP), 137 (NBNS), 3702 (WSD)
      - IPv4 TCP dst port 80 with IP total len > 60 (HTTP requests with payload)
      - IPv6 UDP ports: dst 53, 5353 (mDNS), 547 (DHCPv6), 1900 (SSDP)
    Drops all bulk HTTPS/QUIC/SMB/SSH traffic in the Linux kernel.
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
        ("ldh_x", 16),  # UDP dst port
        ("jeq", 53, "accept", None),
        ("jeq", 67, "accept", None),
        ("jeq", 68, "accept", None),
        ("jeq", 5353, "accept", None),
        ("jeq", 1900, "accept", None),
        ("jeq", 137, "accept", None),
        ("jeq", 3702, "accept", None),
        ("ldh_x", 14),  # UDP src port
        ("jeq", 67, "accept", None),
        ("jeq", 68, "accept", None),
        ("jeq", 5353, "accept", None),
        ("jeq", 1900, "accept", None),
        ("jeq", 137, "accept", None),
        ("jeq", 3702, "accept", "reject"),

        ("label", "tcp4"),
        ("ldx_msh", 14),
        ("ldh_x", 16),  # TCP dst port
        ("jeq", 80, None, "reject"),
        ("ldh", 16),  # IPv4 total length
        ("jgt", 60, "accept", "reject"),

        ("label", "ipv6"),
        ("ldb", 20),  # Next header
        ("jeq", 17, None, "reject"),
        ("ldh", 56),  # UDP dst port
        ("jeq", 53, "accept", None),
        ("jeq", 5353, "accept", None),
        ("jeq", 547, "accept", None),
        ("jeq", 1900, "accept", None),
        ("ldh", 54),  # UDP src port
        ("jeq", 5353, "accept", None),
        ("jeq", 1900, "accept", "reject"),

        ("label", "accept"),
        ("ret", 65535),
        ("label", "reject"),
        ("ret", 0),
    ]
    return _compile_bpf(prog)


class FingerprintStore:
    """Thread-safe in-memory evidence store populated by PassiveSniffer and ActiveProber."""

    def __init__(self, state: StateStore):
        self.state = state
        self.lock = threading.RLock()
        self.data: Dict[str, Dict[str, Any]] = {}
        self.ip_to_mac: Dict[str, str] = {}
        # Pre-seed from persisted state.json so restarts preserve learned evidence
        for mac, info in state.all_known_devices().items():
            entry: Dict[str, Any] = {}
            for key in (
                "hostname",
                "os_guess",
                "dhcp_vendor_class",
                "dhcp_prl",
                "dns_brand",
                "dns_hint",
                "mdns_model",
                "mdns_name",
                "ua_model",
                "ua_os",
                "ssdp_model",
                "ssdp_manufacturer",
                "ssdp_friendly",
                "netbios_name",
                "open_ports",
                "wifi_gen",
            ):
                if info.get(key):
                    entry[key] = info[key]
            if entry:
                _os, clean_ua = resolve_os_context(
                    hostname=entry.get("hostname", ""),
                    open_ports=entry.get("open_ports") or (),
                    dhcp_vci=entry.get("dhcp_vendor_class", ""),
                    dhcp_prl=entry.get("dhcp_prl", ""),
                    stored_os=entry.get("os_guess", ""),
                    ua_os=entry.get("ua_os", ""),
                    ua_model=entry.get("ua_model", ""),
                )
                if not clean_ua:
                    entry.pop("ua_model", None)
                self.data[mac] = entry
            if info.get("ip"):
                self.ip_to_mac[info["ip"]] = mac

    def bind_ip(self, mac: str, ip: str) -> None:
        if not mac or not ip:
            return
        with self.lock:
            self.ip_to_mac[ip] = mac

    def get_mac_for_ip(self, ip: str) -> Optional[str]:
        with self.lock:
            return self.ip_to_mac.get(ip)

    def get(self, mac: str) -> Dict[str, Any]:
        with self.lock:
            return dict(self.data.get(mac, {}))

    def merge(self, mac: str, updates: Dict[str, Any]) -> bool:
        if not mac or not is_valid_unicast_mac(mac):
            return False
        changed = False
        with self.lock:
            cur = self.data.setdefault(mac, {})
            cur_stack_os, _ = resolve_os_context(
                hostname=cur.get("hostname", ""),
                open_ports=cur.get("open_ports") or (),
                dhcp_vci=cur.get("dhcp_vendor_class", ""),
                dhcp_prl=cur.get("dhcp_prl", ""),
                dhcp_max_msg=cur.get("dhcp_max_msg"),
                stored_os=cur.get("os_guess", ""),
            )
            upd_stack_os, _ = resolve_os_context(
                hostname=updates.get("hostname", ""),
                open_ports=updates.get("open_ports") or (),
                dhcp_vci=updates.get("dhcp_vendor_class", ""),
                dhcp_prl=updates.get("dhcp_prl", ""),
                dhcp_max_msg=updates.get("dhcp_max_msg"),
                stored_os=updates.get("os_guess", ""),
            )
            auth_fam = _os_family(upd_stack_os) or _os_family(cur_stack_os)
            upd_ua_fam = _os_family(updates.get("ua_os", ""))

            for k, v in updates.items():
                if v in (None, "", [], {}):
                    continue
                if k == "dns_hits" and isinstance(v, dict):
                    hits = cur.setdefault("dns_hits", {})
                    for b, score in v.items():
                        hits[b] = max(hits.get(b, 0), score)
                    continue
                if k == "ua_os" and auth_fam and upd_ua_fam and upd_ua_fam != auth_fam:
                    continue
                if k == "ua_model":
                    if auth_fam in ("apple", "windows") or upd_ua_fam in ("apple", "windows"):
                        continue
                    if not _is_known_or_valid_android_model(str(v)):
                        continue
                if cur.get(k) != v:
                    cur[k] = v
                    changed = True

            # Purge previously captured Android HTTP-UA artifacts once Apple/Windows is confirmed
            final_fam = auth_fam or upd_ua_fam
            if final_fam in ("apple", "windows"):
                if "ua_model" in cur:
                    cur.pop("ua_model", None)
                    changed = True
                if cur.get("ua_os") and _os_family(cur["ua_os"]) != final_fam:
                    cur.pop("ua_os", None)
                    changed = True

            if updates.get("ip"):
                self.ip_to_mac[updates["ip"]] = mac
        return changed

    def record_dns_clue(self, mac: str, brand: str, hint: str, weight: int) -> None:
        if not mac or not is_valid_unicast_mac(mac):
            return
        with self.lock:
            cur = self.data.setdefault(mac, {})
            scores: Dict[str, int] = cur.setdefault("_dns_scores", {})
            scores[brand] = scores.get(brand, 0) + weight
            hints: Dict[str, str] = cur.setdefault("_dns_hints", {})
            # Keep strongest hint per brand
            prev_w = cur.setdefault("_dns_hint_w", {}).get(brand, 0)
            if weight >= prev_w:
                hints[brand] = hint
                cur["_dns_hint_w"][brand] = weight
            # Pick top-scoring brand (prefer specific OEMs over generic Android)
            best_brand, best_score = max(
                scores.items(),
                key=lambda kv: (kv[1] if kv[0] != "Android" else min(kv[1], 4), kv[0] != "Android"),
            )
            if best_score >= 2:
                cur["dns_brand"] = best_brand
                cur["dns_hint"] = hints.get(best_brand, best_brand)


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


def parse_dns_packet_qname(payload: bytes) -> Optional[str]:
    if len(payload) < 13:
        return None
    flags, qdcount = struct.unpack(">HH", payload[2:6])
    if (flags & 0x8000) != 0 or qdcount == 0:  # Must be query
        return None
    qname, _ = parse_dns_name(payload, 12)
    return qname.lower().strip(".") if qname else None


def parse_mdns_records(payload: bytes) -> Dict[str, Any]:
    """Extract hostname, Apple/Cast/Printer TXT model hints from an mDNS response."""
    result: Dict[str, Any] = {}
    if len(payload) < 12:
        return result
    _id, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", payload[:12])
    if (flags & 0x8000) == 0:  # Ignore pure queries
        return result
    off = 12
    for _ in range(min(qd, 32)):
        _, off = parse_dns_name(payload, off)
        off += 4
        if off > len(payload):
            return result

    txts: Dict[str, str] = {}
    host_candidates: List[str] = []
    for _ in range(min(an + ns + ar, 64)):
        if off >= len(payload):
            break
        name, off = parse_dns_name(payload, off)
        if off + 10 > len(payload):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", payload[off : off + 10])
        off += 10
        if off + rdlen > len(payload):
            break
        rdata = payload[off : off + rdlen]
        rdata_start = off
        off += rdlen

        if rtype in (1, 28) and name.lower().endswith(".local") and not name.startswith("_"):
            short = name[:-6]
            if short and short.lower() != "localhost" and not re.match(r"^[0-9a-f-]{20,}$", short, re.I):
                host_candidates.append(short)
        elif rtype == 33 and rdlen >= 6:  # SRV
            target, _ = parse_dns_name(payload, rdata_start + 6)
            if target.lower().endswith(".local") and not target.startswith("_"):
                short = target[:-6]
                if short and short.lower() != "localhost" and not re.match(r"^[0-9a-f-]{20,}$", short, re.I):
                    host_candidates.append(short)
        elif rtype == 16:  # TXT
            i = 0
            while i < len(rdata):
                ln = rdata[i]
                i += 1
                if i + ln > len(rdata):
                    break
                kv = rdata[i : i + ln].decode("utf-8", "replace")
                i += ln
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    k = k.strip()
                    v = v.strip()
                    if v:
                        txts[k] = v

    if host_candidates:
        result["mdns_name"] = host_candidates[0]

    # Interpret model fields in priority order
    for key in ("rpMd", "model", "am"):
        if key in txts:
            raw_m = txts[key]
            pretty = lookup_apple_product(raw_m)
            result["mdns_model"] = pretty or raw_m
            break

    if "mdns_model" not in result:
        if "md" in txts:  # Google Cast model
            fn = txts.get("fn", "")
            md = txts["md"]
            result["mdns_model"] = f"{fn} ({md})" if fn and md.lower() not in fn.lower() else (fn or md)
        elif "ty" in txts or "product" in txts:  # Printer IPP
            ty = txts.get("ty") or txts.get("product", "")
            ty = ty.strip("()")
            if ty:
                result["mdns_model"] = ty

    return result


def parse_dhcpv4_options(payload: bytes) -> Optional[Tuple[str, Dict[str, Any]]]:
    """Parse DHCPv4 packet options (12, 55, 57, 60, 81) and client MAC."""
    if len(payload) < 240:
        return None
    op = payload[0]
    htype = payload[1]
    hlen = payload[2]
    if op != 1 or htype != 1 or hlen != 6:  # BootRequest Ethernet
        return None
    if payload[236:240] != b"\x63\x82\x53\x63":  # Magic cookie
        return None
    client_mac = ":".join(f"{b:02x}" for b in payload[28:34])
    info: Dict[str, Any] = {}
    i = 240
    n = len(payload)
    while i < n:
        opt = payload[i]
        i += 1
        if opt == 0:
            continue
        if opt == 255:
            break
        if i >= n:
            break
        ln = payload[i]
        i += 1
        if i + ln > n:
            break
        val = payload[i : i + ln]
        i += ln
        if opt == 12:
            host = val.decode("utf-8", "replace").strip("\x00 ").strip()
            if host and host != "*":
                info["hostname"] = host
        elif opt == 81 and len(val) > 3:
            fqdn = val[3:].decode("utf-8", "replace").strip("\x00 .").strip()
            if fqdn and "hostname" not in info:
                info["hostname"] = fqdn.split(".")[0]
        elif opt == 60:
            vci = val.decode("utf-8", "replace").strip("\x00 ").strip()
            if vci:
                info["dhcp_vendor_class"] = vci
        elif opt == 55 and val:
            info["dhcp_prl"] = ",".join(str(b) for b in val)
        elif opt == 57 and len(val) == 2:
            info["dhcp_max_msg"] = struct.unpack(">H", val)[0]

    # Classify OS from Option 60 + Option 55
    os_guess = classify_dhcp_fingerprint(
        vci=info.get("dhcp_vendor_class", ""),
        prl=info.get("dhcp_prl", ""),
        max_msg=info.get("dhcp_max_msg"),
    )
    if os_guess:
        info["os_guess"] = os_guess
    return client_mac, info


def classify_dhcp_fingerprint(vci: str = "", prl: str = "", max_msg: Optional[int] = None) -> str:
    if vci:
        m = re.match(r"^android-dhcp-(\d+(?:\.\d+)?)", vci, re.I)
        if m:
            return f"Android {m.group(1)}"
        if "android" in vci.lower():
            return "Android"
        if vci.upper().startswith("MSFT"):
            return "Windows PC"
        if "dhcpcd" in vci.lower():
            return "Linux / Android"
        if "udhcp" in vci.lower():
            return "Embedded Linux / IoT"
        if "xbox" in vci.lower():
            return "Microsoft Xbox"

    if prl:
        if prl in DHCP_OPT55_EXACT:
            os_name, _ = DHCP_OPT55_EXACT[prl]
            if os_name == "Apple iOS / macOS" and max_msg == 1500 and "108" in prl.split(","):
                return "Apple iOS"
            return os_name
        opts = prl.split(",")
        if "249" in opts and "252" in opts and "44" in opts:
            return "Windows PC"
        if "119" in opts and "252" in opts and "108" in opts and "114" in opts:
            return "Apple iOS"
        if "119" in opts and "252" in opts and "43" not in opts:
            return "Apple iOS / macOS"
        if opts[:4] == ["1", "3", "6", "15"] and "26" in opts and "28" in opts and "51" in opts:
            return "Android"
    return ""


def parse_http_user_agent(payload: bytes) -> Dict[str, str]:
    """Extract User-Agent and device model/OS hints from plaintext HTTP request."""
    if not payload.startswith((b"GET ", b"POST ", b"HEAD ", b"PUT ", b"OPTIONS ")):
        return {}
    head = payload[:1500].decode("latin-1", "replace")
    m = re.search(r"(?im)^User-Agent:\s*([^\r\n]+)", head)
    if not m:
        return {}
    ua = m.group(1).strip()
    out: Dict[str, str] = {}

    if "CaptiveNetworkSupport" in ua or "iPhone" in ua or "iPad" in ua or ("CFNetwork/" in ua and "Darwin/" in ua):
        out["ua_os"] = "Apple iOS"
        return out
    if "Microsoft NCSI" in ua or "Windows NT" in ua:
        out["ua_os"] = "Windows PC"
        return out

    # Android Dalvik / Chrome / OkHttp model pattern: Android 13; SM-A546E Build/...
    m_and = re.search(r"Android\s+([\d.]+)\s*;\s*(?:U\s*;\s*)?(?:[a-z]{2}(?:[-_][A-Za-z]{2,4})?\s*;\s*)?([^;\)]+?)(?:\s+Build/|;|\))", ua)
    if m_and:
        ver = m_and.group(1).strip()
        raw_model = m_and.group(2).strip()
        out["ua_os"] = f"Android {ver}"
        pretty, _brand = lookup_android_model(raw_model)
        if pretty:
            out["ua_model"] = pretty
        elif is_valid_android_ua_model(raw_model):
            out["ua_model"] = raw_model
    elif "Dalvik/" in ua or "Android" in ua:
        out["ua_os"] = "Android"
    return out


class PassiveSniffer:
    """Kernel BPF-filtered raw packet sniffer on br-lan for zero-overhead LAN fingerprinting."""

    SO_ATTACH_FILTER = 26

    def __init__(self, iface: str, fingerprints: FingerprintStore, router_mac: str):
        self.iface = iface
        self.fingerprints = fingerprints
        self.router_mac = normalize_mac(router_mac)
        self.stop_event = threading.Event()
        self.thread: Optional[threading.Thread] = None
        self._sock: Optional[socket.socket] = None

    def start(self) -> None:
        self.thread = threading.Thread(target=self._run, name="lan-sniffer", daemon=True)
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
        bpf_bytes = build_lan_monitor_bpf()
        buf = ctypes.create_string_buffer(bpf_bytes)
        n_insns = len(bpf_bytes) // 8
        fprog = struct.pack("HP", n_insns, ctypes.addressof(buf))
        sock.setsockopt(socket.SOL_SOCKET, self.SO_ATTACH_FILTER, fprog)
        return sock

    def _run(self) -> None:
        try:
            self._sock = self._open_socket()
            logger.info("BPF passive LAN sniffer attached on %s.", self.iface)
        except Exception as exc:
            logger.warning("Could not start passive BPF sniffer on %s: %s", self.iface, exc)
            return

        while not self.stop_event.is_set():
            try:
                frame, _addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                if self.stop_event.is_set():
                    break
                time.sleep(1.0)
                continue
            except Exception:
                continue

            try:
                self._process_frame(frame)
            except Exception as exc:
                logger.debug("Sniffer frame error: %s", exc)

    def _process_frame(self, frame: bytes) -> None:
        if len(frame) < 34:
            return
        src_mac = ":".join(f"{b:02x}" for b in frame[6:12])
        if not is_valid_unicast_mac(src_mac) or src_mac == self.router_mac:
            # DHCPv4 packets still contain client chaddr even if relayed; check UDP 67/68 below
            pass

        eth_type = struct.unpack(">H", frame[12:14])[0]
        if eth_type == 0x0800:
            ihl = (frame[14] & 0x0F) * 4
            if ihl < 20 or len(frame) < 14 + ihl + 8:
                return
            proto = frame[23]
            src_ip = socket.inet_ntoa(frame[26:30])
            l4 = frame[14 + ihl :]
            if proto == 17:
                sp, dp = struct.unpack(">HH", l4[:4])
                payload = l4[8:]
                self._handle_udp(src_mac, src_ip, sp, dp, payload)
            elif proto == 6 and len(l4) >= 20:
                sp, dp = struct.unpack(">HH", l4[:4])
                doff = (l4[12] >> 4) * 4
                if dp == 80 and doff >= 20 and len(l4) > doff:
                    ua = parse_http_user_agent(l4[doff:])
                    if ua and is_valid_unicast_mac(src_mac) and src_mac != self.router_mac:
                        if src_ip != "0.0.0.0":
                            self.fingerprints.bind_ip(src_mac, src_ip)
                        self.fingerprints.merge(src_mac, ua)
        elif eth_type == 0x86DD and len(frame) >= 62:
            if frame[20] == 17:
                l4 = frame[54:]
                sp, dp = struct.unpack(">HH", l4[:4])
                payload = l4[8:]
                self._handle_udp(src_mac, "", sp, dp, payload)

    def _handle_udp(self, src_mac: str, src_ip: str, sp: int, dp: int, payload: bytes) -> None:
        if dp in (67, 68) or sp in (67, 68):
            parsed = parse_dhcpv4_options(payload)
            if parsed:
                cmac, info = parsed
                self.fingerprints.merge(cmac, info)
            return

        if not is_valid_unicast_mac(src_mac) or src_mac == self.router_mac:
            return
        if src_ip and src_ip != "0.0.0.0":
            self.fingerprints.bind_ip(src_mac, src_ip)

        if dp == 53:
            qname = parse_dns_packet_qname(payload)
            if qname:
                for suffix, brand, hint, weight in DNS_BRAND_RULES:
                    if qname == suffix or qname.endswith("." + suffix):
                        self.fingerprints.record_dns_clue(src_mac, brand, hint, weight)
                        break
        elif dp == 5353 or sp == 5353:
            mdns = parse_mdns_records(payload)
            if mdns:
                self.fingerprints.merge(src_mac, mdns)
        elif dp == 1900 or sp == 1900:
            text = payload[:1500].decode("utf-8", "replace")
            loc_m = re.search(r"(?im)^LOCATION:\s*(http://[^\r\n]+)", text)
            srv_m = re.search(r"(?im)^SERVER:\s*([^\r\n]+)", text)
            updates: Dict[str, Any] = {}
            if srv_m:
                updates["ssdp_server"] = srv_m.group(1).strip()
            if loc_m and src_ip:
                loc_url = loc_m.group(1).strip()
                xml_info = fetch_ssdp_device_xml(loc_url, expected_ip=src_ip)
                updates.update(xml_info)
            if updates:
                self.fingerprints.merge(src_mac, updates)


def _is_lan_ip(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private and not ip.is_loopback and not ip.is_link_local
    except Exception:
        return False


def fetch_ssdp_device_xml(url: str, expected_ip: str = "") -> Dict[str, str]:
    """Safely fetch UPnP/SSDP device description XML from a local LAN device."""
    try:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme != "http" or not parsed.hostname:
            return {}
        if not _is_lan_ip(parsed.hostname):
            return {}
        if expected_ip and parsed.hostname != expected_ip:
            return {}
        req = urllib.request.Request(url, headers={"User-Agent": "OpenWrt-Monitor/1.0"})
        with urllib.request.urlopen(req, timeout=1.5) as resp:
            raw = resp.read(32768)
        root = ET.fromstring(raw)
        out: Dict[str, str] = {}
        for elem in root.iter():
            tag = elem.tag.split("}")[-1]
            txt = (elem.text or "").strip()
            if not txt:
                continue
            if tag == "friendlyName" and "ssdp_friendly" not in out:
                out["ssdp_friendly"] = txt
            elif tag == "manufacturer" and "ssdp_manufacturer" not in out:
                out["ssdp_manufacturer"] = txt
            elif tag == "modelName" and "ssdp_model" not in out:
                out["ssdp_model"] = txt
            elif tag == "modelNumber" and "ssdp_model_num" not in out:
                out["ssdp_model_num"] = txt
        return out
    except Exception:
        return {}


class ActiveProber:
    """Runs targeted non-intrusive LAN discovery probes on newly connected / unknown devices."""

    def __init__(self, fingerprints: FingerprintStore):
        self.fingerprints = fingerprints
        self.lock = threading.Lock()
        self.in_flight: Set[str] = set()
        self.last_probed: Dict[str, float] = {}

    def probe_async(self, mac: str, ip: str, hostname: str = "", force: bool = False) -> None:
        if not ip or not _is_lan_ip(ip):
            return
        now = time.time()
        with self.lock:
            if mac in self.in_flight:
                return
            if not force and (now - self.last_probed.get(mac, 0.0)) < 90.0:
                return
            self.in_flight.add(mac)
            self.last_probed[mac] = now
        t = threading.Thread(
            target=self._run_probe,
            args=(mac, ip, hostname),
            name=f"probe-{mac[-5:]}",
            daemon=True,
        )
        t.start()

    def is_probed(self, mac: str) -> bool:
        with self.lock:
            return mac in self.last_probed and mac not in self.in_flight

    def _run_probe(self, mac: str, ip: str, hostname: str) -> None:
        try:
            updates: Dict[str, Any] = {"ip": ip}

            # 1. Targeted LAN ports (fast 0.25s check)
            open_ports: List[int] = []
            for port in (62078, 8008, 8009, 5555, 445, 135, 631, 9100, 554, 7000):
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.25)
                try:
                    if s.connect_ex((ip, port)) == 0:
                        open_ports.append(port)
                except Exception:
                    pass
                finally:
                    s.close()
            if open_ports:
                updates["open_ports"] = open_ports

            # 2. Google Cast / Android TV info if port 8008 is open
            if 8008 in open_ports:
                cast_info = self._query_eureka_info(ip)
                updates.update(cast_info)

            # 3. NetBIOS NBSTAT (UDP 137)
            nb_name = self._query_netbios(ip)
            if nb_name:
                updates["netbios_name"] = nb_name

            # 4. mDNS unicast/multicast probe (replies also caught by PassiveSniffer)
            mdns_info = self._query_mdns(ip, hostname)
            updates.update(mdns_info)

            # 5. SSDP unicast M-SEARCH
            ssdp_info = self._query_ssdp(ip)
            updates.update(ssdp_info)

            self.fingerprints.merge(mac, updates)
        finally:
            with self.lock:
                self.in_flight.discard(mac)

    def _query_eureka_info(self, ip: str) -> Dict[str, str]:
        try:
            url = f"http://{ip}:8008/setup/eureka_info?options=detail"
            req = urllib.request.Request(url, headers={"User-Agent": "OpenWrt-Monitor/1.0"})
            with urllib.request.urlopen(req, timeout=1.2) as r:
                obj = json.loads(r.read(16384).decode("utf-8", "replace"))
            name = (obj.get("name") or "").strip()
            detail = obj.get("device_info") or {}
            model = (detail.get("model_name") or "").strip()
            mfr = (detail.get("manufacturer") or "").strip()
            out: Dict[str, str] = {}
            if model and name and model.lower() not in name.lower():
                out["mdns_model"] = f"{name} ({model})"
            elif model or name:
                out["mdns_model"] = model or name
            if mfr:
                out["ssdp_manufacturer"] = mfr
            return out
        except Exception:
            return {}

    def _query_netbios(self, ip: str) -> str:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.6)
        try:
            pkt = (
                b"\x12\x34\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01"
            )
            s.sendto(pkt, (ip, 137))
            data, _ = s.recvfrom(1024)
            if len(data) < 58:
                return ""
            num_names = data[56]
            off = 57
            for _ in range(min(num_names, 16)):
                if off + 18 > len(data):
                    break
                raw_name = data[off : off + 15].decode("latin-1", "replace").strip()
                suffix = data[off + 15]
                flags = struct.unpack(">H", data[off + 16 : off + 18])[0]
                off += 18
                is_group = bool(flags & 0x8000)
                if not is_group and suffix in (0x00, 0x20) and raw_name and not raw_name.startswith("__"):
                    return raw_name
        except Exception:
            pass
        finally:
            s.close()
        return ""

    def _query_mdns(self, ip: str, hostname: str) -> Dict[str, Any]:
        names: List[Tuple[str, int]] = [
            ("_companion-link._tcp.local", 12),
            ("_device-info._tcp.local", 12),
            ("_apple-mobdev2._tcp.local", 12),
            ("_airplay._tcp.local", 12),
            ("_googlecast._tcp.local", 12),
            ("_ipp._tcp.local", 12),
        ]
        rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
        names.append((rev, 12))
        if hostname and re.match(r"^[A-Za-z0-9_-]{1,40}$", hostname):
            names.append((f"{hostname}.local", 1))

        pkt = struct.pack(">HHHHHH", 0, 0, len(names), 0, 0, 0)
        for qname, qtype in names:
            for label in qname.strip(".").split("."):
                b = label.encode("utf-8")
                pkt += bytes([len(b)]) + b
            pkt += b"\x00" + struct.pack(">HH", qtype, 0x8001)  # QU=1

        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.settimeout(0.4)
        merged: Dict[str, Any] = {}
        try:
            s.sendto(pkt, (ip, 5353))
            end = time.time() + 0.9
            while time.time() < end:
                try:
                    data, addr = s.recvfrom(4096)
                    if addr[0] == ip:
                        merged.update(parse_mdns_records(data))
                except socket.timeout:
                    break
        except Exception:
            pass
        finally:
            s.close()
        return merged

    def _query_ssdp(self, ip: str) -> Dict[str, str]:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.4)
        msg = (
            b"M-SEARCH * HTTP/1.1\r\n"
            b"HOST: 239.255.255.250:1900\r\n"
            b'MAN: "ssdp:discover"\r\n'
            b"MX: 1\r\n"
            b"ST: ssdp:all\r\n\r\n"
        )
        try:
            s.sendto(msg, (ip, 1900))
            end = time.time() + 0.9
            while time.time() < end:
                try:
                    data, addr = s.recvfrom(4096)
                    if addr[0] != ip:
                        continue
                    text = data.decode("utf-8", "replace")
                    loc_m = re.search(r"(?im)^LOCATION:\s*(http://[^\r\n]+)", text)
                    if loc_m:
                        info = fetch_ssdp_device_xml(loc_m.group(1).strip(), expected_ip=ip)
                        if info:
                            return info
                except socket.timeout:
                    break
        except Exception:
            pass
        finally:
            s.close()
        return {}


class DeviceIdentifier:
    """Identifies device model/vendor from DHCP leases, static UCI hosts, IEEE OUI DB, and fingerprints."""

    HOSTNAME_BRAND_PATTERNS: List[Tuple[re.Pattern, str]] = [
        (re.compile(r"^iphone", re.I), "Apple"),
        (re.compile(r"^ipad", re.I), "Apple"),
        (re.compile(r"^macbook|^imac|^mac-?mini|^mac-?studio|^mac-?pro", re.I), "Apple"),
        (re.compile(r"apple[\s_-]*watch|^watch$", re.I), "Smartwatch / Apple Watch"),
        (re.compile(r"^redmi|^poco|^xiaomi|^mi[\s_-]|^m\d{4}[a-z]", re.I), "Xiaomi"),
        (re.compile(r"^galaxy|^sm-[a-z]\d{3}|^samsung", re.I), "Samsung"),
        (re.compile(r"^pixel", re.I), "Google"),
        (re.compile(r"^huawei|^honor|^mate|^nova", re.I), "Huawei / Honor"),
        (re.compile(r"^oneplus", re.I), "OnePlus"),
        (re.compile(r"^oppo|^realme|^cph\d{4}|^rmx\d{4}", re.I), "OPPO / Realme"),
        (re.compile(r"^vivo|^iqoo", re.I), "Vivo"),
        (re.compile(r"^nokia", re.I), "Nokia"),
        (re.compile(r"^motorola|^moto[\s_-]", re.I), "Motorola"),
        (re.compile(r"^sony|^xperia|^playstation|^ps[45]", re.I), "Sony"),
        (re.compile(r"^xbox|^surface", re.I), "Microsoft"),
        (re.compile(r"^desktop-|^laptop-", re.I), "Windows PC"),
        (re.compile(r"^android[-_]", re.I), "Android"),
        (re.compile(r"^esp[_-]|^tasmota|^shelly", re.I), "IoT / Smart Device"),
        (re.compile(r"^raspberrypi", re.I), "Raspberry Pi"),
        (re.compile(r"^lg[-_]?tv|^webos", re.I), "LG TV"),
        (re.compile(r"^bravia", re.I), "Sony TV"),
    ]

    GENERIC_HOSTNAMES = {"iphone", "ipad", "android", "localhost", "unknown", "phone", "pc"}

    def __init__(self, oui_paths: List[Path]):
        self.oui_map: Dict[str, str] = {}
        for p in oui_paths:
            if p.exists():
                self._load_oui(p)
                break
        if not self.oui_map:
            logger.info("No OUI database loaded; using hostname + heuristics only.")

    def _load_oui(self, path: Path) -> None:
        count = 0
        try:
            with path.open("r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split("\t", 1)
                    if len(parts) == 2:
                        prefix = parts[0].strip().upper().replace(":", "").replace("-", "")
                        vendor = parts[1].strip()
                        if len(prefix) in (6, 7, 9) and vendor:
                            self.oui_map[prefix] = vendor
                            count += 1
            logger.info("Loaded %d OUI vendor entries from %s", count, path)
        except Exception as exc:
            logger.warning("Failed to load OUI database from %s: %s", path, exc)

    def lookup_oui(self, mac: str) -> Optional[str]:
        if is_randomized_mac(mac):
            return None
        clean = mac.replace(":", "").replace("-", "").upper()
        for length in (9, 7, 6):
            vendor = self.oui_map.get(clean[:length])
            if vendor:
                return vendor
        return None

    def read_dhcp_leases(self) -> Dict[str, Dict[str, str]]:
        leases: Dict[str, Dict[str, str]] = {}
        lease_file = Path("/tmp/dhcp.leases")
        if lease_file.exists():
            try:
                for line in lease_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                    parts = line.split()
                    if len(parts) >= 4:
                        mac = normalize_mac(parts[1])
                        ip = parts[2].strip()
                        host = parts[3].strip()
                        if host == "*":
                            host = ""
                        leases[mac] = {"ip": ip, "hostname": host}
            except Exception as exc:
                logger.debug("Error reading /tmp/dhcp.leases: %s", exc)

        uci_out = run_cmd(["uci", "show", "dhcp"])
        static_hosts: Dict[str, Dict[str, str]] = {}
        for line in uci_out.splitlines():
            m = re.match(r"^dhcp\.(@host\[\d+\]|[^.=]+)\.(mac|name|ip)='([^']*)'$", line)
            if m:
                sec, key, val = m.groups()
                static_hosts.setdefault(sec, {})[key] = val
        for entry in static_hosts.values():
            mac_raw = entry.get("mac", "")
            for mac_token in mac_raw.split():
                mac = normalize_mac(mac_token)
                if not mac:
                    continue
                cur = leases.setdefault(mac, {})
                if entry.get("name") and not cur.get("hostname"):
                    cur["hostname"] = entry["name"]
                if entry.get("ip") and not cur.get("ip"):
                    cur["ip"] = entry["ip"]
        return leases

    def read_arp_ips(self) -> Dict[str, str]:
        ips: Dict[str, str] = {}
        out = run_cmd(["ip", "-4", "neigh", "show", "dev", "br-lan"])
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 4 and "lladdr" in parts:
                ip = parts[0]
                idx = parts.index("lladdr")
                if idx + 1 < len(parts):
                    mac = normalize_mac(parts[idx + 1])
                    ips[mac] = ip
        return ips

    def infer_brand_from_hostname(self, hostname: str) -> Optional[str]:
        if not hostname:
            return None
        for pattern, brand in self.HOSTNAME_BRAND_PATTERNS:
            if pattern.search(hostname):
                return brand
        return None

    def clean_vendor_name(self, vendor: str) -> str:
        v = re.sub(
            r",?\s*\b(Inc\.?|Corp\.?|Corporate|Corporation|Ltd\.?|Co\.?,?\s*Ltd\.?|LLC|GmbH|S\.A\.?|Pte\.?|Limited|Technologies|Technology)\b\.?",
            "",
            vendor,
            flags=re.I,
        ).strip(" ,.-")
        return v or vendor

    def describe_device(
        self,
        mac: str,
        hostname: str = "",
        fp: Optional[Dict[str, Any]] = None,
        cached: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        cached = cached or {}
        fp = fp or {}

        alias = (cached.get("alias") or "").strip()
        randomized = is_randomized_mac(mac)

        # Combine hostnames from DHCP lease, DHCP Option 12, NetBIOS, mDNS, cache
        # Prefer non-generic names (e.g. mDNS/NetBIOS name over generic "iPhone")
        candidates = [
            hostname,
            fp.get("hostname", ""),
            fp.get("netbios_name", ""),
            fp.get("mdns_name", ""),
            cached.get("hostname", ""),
        ]
        host = ""
        for cand in candidates:
            cand = (cand or "").strip()
            if cand and cand.lower() not in self.GENERIC_HOSTNAMES:
                host = cand
                break
        if not host:
            for cand in candidates:
                cand = (cand or "").strip()
                if cand:
                    host = cand
                    break

        raw_vendor = self.lookup_oui(mac) or cached.get("vendor", "")
        vendor = self.clean_vendor_name(raw_vendor) if raw_vendor else ""
        inferred_brand = self.infer_brand_from_hostname(host)

        # Evidence from fingerprints (merged with cached)
        open_ports: List[int] = fp.get("open_ports") or cached.get("open_ports") or []
        os_guess, ua_model = resolve_os_context(
            hostname=host,
            open_ports=open_ports,
            dhcp_vci=fp.get("dhcp_vendor_class") or cached.get("dhcp_vendor_class", ""),
            dhcp_prl=fp.get("dhcp_prl") or cached.get("dhcp_prl", ""),
            dhcp_max_msg=fp.get("dhcp_max_msg"),
            stored_os=fp.get("os_guess") or cached.get("os_guess", ""),
            ua_os=fp.get("ua_os", ""),
            ua_model=fp.get("ua_model") or cached.get("ua_model", ""),
        )
        dns_brand = fp.get("dns_brand") or cached.get("dns_brand", "")
        dns_hint = fp.get("dns_hint") or cached.get("dns_hint", "")
        mdns_model = fp.get("mdns_model") or cached.get("mdns_model", "")
        ssdp_model = fp.get("ssdp_model") or cached.get("ssdp_model", "")
        ssdp_mfr = fp.get("ssdp_manufacturer") or cached.get("ssdp_manufacturer", "")
        ssdp_friendly = fp.get("ssdp_friendly") or cached.get("ssdp_friendly", "")

        # Port-based hints
        port_hint = ""
        is_ios_port = 62078 in open_ports
        if is_ios_port and not os_guess:
            os_guess = "Apple iOS"
        if not port_hint:
            if 631 in open_ports or 9100 in open_ports:
                port_hint = "چاپگر شبکه (Printer)"
            elif 554 in open_ports:
                port_hint = "دوربین / پخش‌کننده (RTSP)"
            elif (445 in open_ports or 135 in open_ports) and not os_guess:
                os_guess = "Windows / SMB"
            elif 5555 in open_ports and not os_guess:
                os_guess = "Android (ADB)"

        # Check if hostname itself is an explicit hardware model code (e.g. SM-A546E)
        host_pretty, host_code_brand = lookup_android_model(host, allow_generic_name=False)
        if host_code_brand and not inferred_brand:
            inferred_brand = host_code_brand

        # Determine effective brand (keep OUI vendor separate from generic OS categories)
        generic_os_brands = {"Windows PC", "Android", "IoT / Smart Device"}
        brand = (
            (inferred_brand if inferred_brand and inferred_brand not in generic_os_brands else "")
            or (ssdp_mfr if ssdp_mfr else "")
            or (dns_brand if dns_brand not in ("Android", "") else "")
            or vendor
            or (inferred_brand or "")
        )
        # Do not let Apple DNS overwrite confirmed Windows/Android, or vice versa
        if (os_guess.startswith("Windows") or inferred_brand == "Windows PC") and dns_brand == "Apple":
            brand = vendor or "Microsoft"
            dns_hint = ""
        elif os_guess.startswith("Apple") and dns_brand in ("Xiaomi", "Samsung", "Huawei / Honor", "OPPO / Realme / OnePlus"):
            brand = "Apple"
            dns_hint = ""

        # Choose best model string and quality rank (0..5)
        model = ""
        id_rank = 0
        sources: List[str] = []

        if mdns_model:
            sources.append("mDNS")
        if ua_model:
            sources.append("HTTP-UA")
        if ssdp_model or ssdp_friendly:
            sources.append("SSDP/UPnP")
        if host:
            sources.append("Hostname")
        if fp.get("dhcp_vendor_class") or fp.get("dhcp_prl"):
            sources.append("DHCP-FP")
        if dns_brand:
            sources.append("DNS")
        if vendor:
            sources.append("OUI")
        if open_ports:
            sources.append("Ports")

        # 1) Specific hardware model (mDNS rpMd/model, UA model, SSDP model, or model-coded hostname)
        if mdns_model:
            extra = []
            if brand and brand.lower() not in mdns_model.lower():
                extra.append(brand)
            if os_guess and os_guess.lower() not in mdns_model.lower() and not mdns_model.startswith("iPhone"):
                extra.append(os_guess)
            model = f"{mdns_model} ({' — '.join(extra)})" if extra else mdns_model
            id_rank = 4
        elif ua_model:
            extra = [os_guess] if os_guess and os_guess.lower() not in ua_model.lower() else []
            if host and host.lower() not in self.GENERIC_HOSTNAMES and host.lower() not in ua_model.lower():
                extra.insert(0, host)
            model = f"{ua_model} ({' — '.join(extra)})" if extra else ua_model
            id_rank = 4
        elif ssdp_model or ssdp_friendly:
            main = ssdp_friendly or ssdp_model
            if ssdp_model and ssdp_model.lower() not in main.lower():
                main = f"{main} — {ssdp_model}"
            if ssdp_mfr and ssdp_mfr.lower() not in main.lower():
                model = f"{main} ({ssdp_mfr})"
            else:
                model = main
            id_rank = 4
        elif host_pretty:
            extra = [os_guess] if os_guess else []
            model = f"{host_pretty} ({' — '.join(extra)})" if extra else host_pretty
            id_rank = 4
        elif host and host.lower() not in self.GENERIC_HOSTNAMES:
            # Descriptive hostname like DESKTOP-NDSAG3U or Redmi-12
            tags: List[str] = []
            if vendor and vendor.lower() not in host.lower():
                tags.append(vendor)
            if inferred_brand == "Windows PC":
                tags.append("Windows PC")
            elif brand and brand.lower() not in host.lower() and brand != vendor:
                tags.append(brand)
            if os_guess and not any(os_guess.lower() in t.lower() or t.lower() in os_guess.lower() for t in tags):
                if os_guess.lower() not in host.lower():
                    tags.append(os_guess)
            model = f"{host} ({' - '.join(tags)})" if tags else host
            id_rank = 4
        elif host:
            # Generic hostname such as "iPhone" or "Android"
            if host.lower() in ("iphone", "ipad"):
                tags = ["Apple"]
                if os_guess and "iOS" in os_guess:
                    tags.append("iOS")
                model = f"{host} ({' — '.join(tags)})"
                id_rank = 3
            else:
                tags = [x for x in (brand, os_guess) if x and x.lower() not in host.lower()]
                model = f"{host} ({' — '.join(tags)})" if tags else host
                id_rank = 3
        elif port_hint:
            model = f"{port_hint}" + (f" ({brand})" if brand else "")
            id_rank = 2
        elif is_ios_port or os_guess == "Apple iOS":
            model = "دستگاه Apple iOS (iPhone / iPad)"
            id_rank = 2
        elif dns_hint and os_guess:
            if dns_hint.lower() in os_guess.lower() or os_guess.lower() in dns_hint.lower():
                model = f"{dns_hint}"
            else:
                model = f"{dns_hint} ({os_guess})"
            id_rank = 2
        elif dns_hint:
            model = dns_hint
            id_rank = 2
        elif os_guess:
            if brand and brand.lower() not in os_guess.lower():
                model = f"دستگاه {brand} ({os_guess})"
                id_rank = 2
            else:
                model = f"دستگاه {os_guess}"
                id_rank = 1
        elif vendor:
            model = f"دستگاه {vendor}"
            id_rank = 1
        elif randomized:
            model = "دستگاه ناشناس (MAC تصادفی)"
            id_rank = 0
        else:
            model = "دستگاه ناشناس"
            id_rank = 0

        if alias:
            if model and model.lower() != alias.lower() and id_rank >= 1:
                display_model = f"{alias} [{model}]"
            else:
                display_model = alias
            id_rank = 5
        else:
            display_model = model

        return {
            "model": display_model,
            "auto_model": model,
            "alias": alias,
            "hostname": host,
            "vendor": vendor,
            "brand": brand,
            "os_guess": os_guess,
            "dns_brand": dns_brand,
            "dns_hint": dns_hint,
            "mdns_model": mdns_model,
            "ua_model": ua_model,
            "ssdp_model": ssdp_model,
            "ssdp_manufacturer": ssdp_mfr,
            "ssdp_friendly": ssdp_friendly,
            "open_ports": open_ports,
            "randomized_mac": randomized,
            "id_rank": id_rank,
            "sources": sources,
        }


# ---------------------------------------------------------------------------
# Telegram Bot Client
# ---------------------------------------------------------------------------

class TelegramClient:
    def __init__(self, token: str):
        self.token = token
        self.base_url = f"https://api.telegram.org/bot{token}"

    def _request(
        self,
        method: str,
        payload: Optional[Dict[str, Any]] = None,
        timeout: int = 15,
        quiet_eof: bool = False,
    ) -> Optional[Dict[str, Any]]:
        url = f"{self.base_url}/{method}"
        data = None
        headers = {}
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return json.loads(raw)
        except urllib.error.HTTPError as exc:
            body = ""
            try:
                body = exc.read().decode("utf-8", errors="replace")
            except Exception:
                pass
            logger.warning("Telegram HTTP error on %s (%s): %s", method, exc.code, body[:200])
            return None
        except Exception as exc:
            msg = str(exc)
            if quiet_eof and "UNEXPECTED_EOF" in msg:
                logger.debug("Telegram transient EOF on %s", method)
            else:
                logger.warning("Telegram request error on %s: %s", method, exc)
            return None

    def get_me(self) -> Optional[Dict[str, Any]]:
        res = self._request("getMe", timeout=10)
        if res and res.get("ok"):
            return res.get("result")
        return None

    def get_updates(self, offset: int = 0, timeout: int = 18) -> Tuple[bool, List[Dict[str, Any]]]:
        params = urllib.parse.urlencode({"offset": offset, "timeout": timeout})
        res = self._request(f"getUpdates?{params}", timeout=timeout + 8, quiet_eof=True)
        if res and res.get("ok"):
            return True, res.get("result", [])
        return False, []

    def send_message(self, chat_id: int, text: str, parse_mode: str = "HTML", retries: int = 3) -> bool:
        if len(text) > 4000:
            text = text[:3980] + "\n..."
        payload = {
            "chat_id": chat_id,
            "text": text,
            "parse_mode": parse_mode,
            "disable_web_page_preview": True,
        }
        for attempt in range(retries):
            res = self._request("sendMessage", payload=payload, timeout=15)
            if res and res.get("ok"):
                return True
            if attempt + 1 < retries:
                time.sleep(2 * (attempt + 1))
        return False

    def set_commands(self, commands: List[Dict[str, str]]) -> bool:
        res = self._request("setMyCommands", payload={"commands": commands}, timeout=10)
        return bool(res and res.get("ok"))


# ---------------------------------------------------------------------------
# Network Device Monitor
# ---------------------------------------------------------------------------

class NetworkDeviceMonitor:
    """Monitors Wi-Fi (hostapd/iw) and wired LAN (br-lan) devices for connect/disconnect events."""

    def __init__(
        self,
        bot: "RouterBotService",
        identifier: DeviceIdentifier,
        fingerprints: FingerprintStore,
        prober: ActiveProber,
        state: StateStore,
        clock: Clock,
        poll_interval: float = 2.0,
        connect_dhcp_wait: float = 4.0,
        wifi_disconnect_grace: float = 6.0,
        wired_disconnect_grace: float = 30.0,
    ):
        self.bot = bot
        self.identifier = identifier
        self.fingerprints = fingerprints
        self.prober = prober
        self.state = state
        self.clock = clock
        self.poll_interval = poll_interval
        self.connect_dhcp_wait = connect_dhcp_wait
        self.wifi_disconnect_grace = wifi_disconnect_grace
        self.wired_disconnect_grace = wired_disconnect_grace

        self.lock = threading.RLock()
        self.active_devices: Dict[str, Dict[str, Any]] = {}
        self.pending_connects: Dict[str, Dict[str, Any]] = {}
        self.pending_disconnects: Dict[str, float] = {}
        self._initialized = False

    def _get_wifi_ssids(self) -> Dict[str, str]:
        ssids: Dict[str, str] = {}
        out = run_cmd(["iw", "dev"])
        cur_if = None
        for line in out.splitlines():
            s = line.strip()
            if s.startswith("Interface "):
                cur_if = s.split(None, 1)[1].strip()
            elif s.startswith("ssid ") and cur_if:
                ssids[cur_if] = s.split(None, 1)[1].strip()
        return ssids

    def _scan_wifi_clients(self) -> Tuple[Dict[str, Dict[str, Any]], Set[str]]:
        clients: Dict[str, Dict[str, Any]] = {}
        wifi_ifaces: Set[str] = set()
        ssids = self._get_wifi_ssids()

        ubus_list = run_cmd(["ubus", "list"])
        hostapd_objs = [line.strip() for line in ubus_list.splitlines() if line.strip().startswith("hostapd.")]

        for obj in hostapd_objs:
            iface = obj.split(".", 1)[1]
            wifi_ifaces.add(iface)
            raw = run_cmd(["ubus", "call", obj, "get_clients"])
            if not raw:
                continue
            try:
                parsed = json.loads(raw)
                freq = parsed.get("freq", 0)
                band = "5GHz" if freq and int(freq) >= 4900 else ("2.4GHz" if freq else "")
                for mac_raw, info in (parsed.get("clients") or {}).items():
                    if not (info.get("authorized") or info.get("assoc")):
                        continue
                    mac = normalize_mac(mac_raw)
                    wifi_gen = ""
                    if info.get("he"):
                        wifi_gen = "Wi-Fi 6"
                    elif info.get("vht"):
                        wifi_gen = "Wi-Fi 5"
                    elif info.get("ht"):
                        wifi_gen = "Wi-Fi 4"
                    clients[mac] = {
                        "mac": mac,
                        "conn_type": "wifi",
                        "iface": iface,
                        "ssid": ssids.get(iface, iface),
                        "band": band,
                        "signal": info.get("signal"),
                        "wifi_gen": wifi_gen,
                    }
            except Exception as exc:
                logger.debug("Error parsing %s get_clients: %s", obj, exc)

        if not hostapd_objs and ssids:
            for iface, ssid in ssids.items():
                wifi_ifaces.add(iface)
                out = run_cmd(["iw", "dev", iface, "station", "dump"])
                cur_mac = None
                for line in out.splitlines():
                    s = line.strip()
                    if s.startswith("Station "):
                        cur_mac = normalize_mac(s.split()[1])
                        clients[cur_mac] = {
                            "mac": cur_mac,
                            "conn_type": "wifi",
                            "iface": iface,
                            "ssid": ssid,
                            "band": "",
                            "signal": None,
                            "wifi_gen": "",
                        }
                    elif cur_mac and s.startswith("signal:"):
                        m = re.search(r"(-?\d+)", s)
                        if m:
                            clients[cur_mac]["signal"] = int(m.group(1))
        return clients, wifi_ifaces

    def _scan_wired_clients(self, wifi_macs: Set[str]) -> Dict[str, Dict[str, Any]]:
        brif_dir = Path("/sys/class/net/br-lan/brif")
        wired_up = False
        if brif_dir.exists():
            for p in brif_dir.iterdir():
                name = p.name
                if name.startswith("phy") or name.startswith("wlan"):
                    continue
                carrier_file = Path(f"/sys/class/net/{name}/carrier")
                try:
                    if carrier_file.exists() and carrier_file.read_text().strip() == "1":
                        wired_up = True
                        break
                except Exception:
                    pass
        if not wired_up:
            return {}

        wired: Dict[str, Dict[str, Any]] = {}
        out = run_cmd(["ip", "-4", "neigh", "show", "dev", "br-lan"])
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 5 or "lladdr" not in parts:
                continue
            state = parts[-1].upper()
            if state not in ("REACHABLE", "DELAY", "PROBE"):
                continue
            ip = parts[0]
            mac = normalize_mac(parts[parts.index("lladdr") + 1])
            if mac in wifi_macs:
                continue
            wired[mac] = {
                "mac": mac,
                "conn_type": "wired",
                "iface": "br-lan",
                "ssid": "",
                "band": "",
                "signal": None,
                "wifi_gen": "",
                "ip": ip,
            }
        return wired

    def scan_current(self) -> Dict[str, Dict[str, Any]]:
        wifi_clients, _ = self._scan_wifi_clients()
        wired_clients = self._scan_wired_clients(set(wifi_clients.keys()))
        current: Dict[str, Dict[str, Any]] = {}
        current.update(wired_clients)
        current.update(wifi_clients)

        leases = self.identifier.read_dhcp_leases()
        arp_ips = self.identifier.read_arp_ips()

        for mac, dev in current.items():
            lease = leases.get(mac, {})
            cached = self.state.get_device(mac)
            fp = self.fingerprints.get(mac)
            ip = lease.get("ip") or dev.get("ip") or arp_ips.get(mac) or cached.get("ip", "")
            if ip:
                self.fingerprints.bind_ip(mac, ip)
            hostname = lease.get("hostname", "")
            desc = self.identifier.describe_device(mac, hostname=hostname, fp=fp, cached=cached)
            dev.update(
                {
                    "ip": ip,
                    "hostname": desc["hostname"],
                    "vendor": desc["vendor"],
                    "brand": desc["brand"],
                    "model": desc["model"],
                    "auto_model": desc["auto_model"],
                    "alias": desc["alias"],
                    "os_guess": desc["os_guess"],
                    "dns_brand": desc["dns_brand"],
                    "dns_hint": desc["dns_hint"],
                    "mdns_model": desc["mdns_model"],
                    "ua_model": desc["ua_model"],
                    "ssdp_model": desc["ssdp_model"],
                    "ssdp_manufacturer": desc["ssdp_manufacturer"],
                    "ssdp_friendly": desc["ssdp_friendly"],
                    "open_ports": desc["open_ports"],
                    "randomized_mac": desc["randomized_mac"],
                    "id_rank": desc["id_rank"],
                    "sources": desc["sources"],
                    "dhcp_vendor_class": fp.get("dhcp_vendor_class") or cached.get("dhcp_vendor_class", ""),
                    "dhcp_prl": fp.get("dhcp_prl") or cached.get("dhcp_prl", ""),
                    "netbios_name": fp.get("netbios_name") or cached.get("netbios_name", ""),
                }
            )
        return current

    def _persist_device(self, mac: str, dev: Dict[str, Any], touch_last_seen: bool = True) -> None:
        payload: Dict[str, Any] = {
            "model": dev.get("model", ""),
            "hostname": dev.get("hostname", ""),
            "vendor": dev.get("vendor", ""),
            "ip": dev.get("ip", ""),
            "conn_type": dev.get("conn_type", ""),
            "os_guess": dev.get("os_guess", ""),
            "dns_brand": dev.get("dns_brand", ""),
            "dns_hint": dev.get("dns_hint", ""),
            "mdns_model": dev.get("mdns_model", ""),
            "ua_model": dev.get("ua_model", ""),
            "ssdp_model": dev.get("ssdp_model", ""),
            "ssdp_manufacturer": dev.get("ssdp_manufacturer", ""),
            "ssdp_friendly": dev.get("ssdp_friendly", ""),
            "open_ports": dev.get("open_ports") or [],
            "wifi_gen": dev.get("wifi_gen", ""),
            "dhcp_vendor_class": dev.get("dhcp_vendor_class", ""),
            "dhcp_prl": dev.get("dhcp_prl", ""),
            "netbios_name": dev.get("netbios_name", ""),
            "id_rank": dev.get("id_rank", 0),
        }
        if touch_last_seen:
            payload["last_seen"] = self.clock.now_str()
        clear_keys = ("ua_model",) if not dev.get("ua_model") else ()
        self.state.update_device(mac, payload, clear_keys=clear_keys)

    def _format_connect_msg(self, dev: Dict[str, Any]) -> str:
        model = html.escape(dev.get("model") or "دستگاه ناشناس")
        ip = html.escape(dev.get("ip") or "در حال دریافت...")
        mac = html.escape(dev.get("mac", ""))
        mac_note = " (MAC تصادفی)" if dev.get("randomized_mac") else ""
        if dev.get("conn_type") == "wifi":
            ssid = html.escape(dev.get("ssid") or "Wi-Fi")
            band = f" {dev['band']}" if dev.get("band") else ""
            wgen = f" · {dev['wifi_gen']}" if dev.get("wifi_gen") else ""
            sig = f" | سیگنال: {dev['signal']} dBm" if dev.get("signal") is not None else ""
            conn_line = f"Wi-Fi ({ssid}{band}{wgen}){sig}"
        else:
            conn_line = "کابل شبکه (LAN)"

        sources = dev.get("sources") or []
        src_line = f"\n🔍 <b>منابع شناسایی:</b> {html.escape(' + '.join(sources))}" if sources else ""

        return (
            f"🟢 <b>اتصال دستگاه به شبکه</b>\n\n"
            f"📱 <b>مدل دستگاه:</b> {model}\n"
            f"🌐 <b>آی‌پی:</b> <code>{ip}</code>\n"
            f"📶 <b>نوع اتصال:</b> {conn_line}\n"
            f"🆔 <b>مک‌آدرس:</b> <code>{mac}</code>{mac_note}"
            f"{src_line}\n"
            f"🕒 <b>زمان:</b> {self.clock.time_str()}"
        )

    def _format_reid_msg(self, dev: Dict[str, Any]) -> str:
        model = html.escape(dev.get("model") or "دستگاه ناشناس")
        ip = html.escape(dev.get("ip") or "نامشخص")
        mac = html.escape(dev.get("mac", ""))
        sources = dev.get("sources") or []
        src_line = f"\n🔍 <b>منابع شناسایی:</b> {html.escape(' + '.join(sources))}" if sources else ""
        return (
            f"🔎 <b>تکمیل شناسایی دستگاه</b>\n\n"
            f"📱 <b>مدل جدید:</b> {model}\n"
            f"🌐 <b>آی‌پی:</b> <code>{ip}</code> | 🆔 <code>{mac}</code>"
            f"{src_line}"
        )

    def _format_disconnect_msg(self, dev: Dict[str, Any], duration_sec: float) -> str:
        model = html.escape(dev.get("model") or "دستگاه ناشناس")
        ip = html.escape(dev.get("ip") or "نامشخص")
        mac = html.escape(dev.get("mac", ""))
        conn_line = (
            f"Wi-Fi ({html.escape(dev.get('ssid') or 'Wi-Fi')})"
            if dev.get("conn_type") == "wifi"
            else "کابل شبکه (LAN)"
        )
        return (
            f"🔴 <b>قطع اتصال دستگاه از شبکه</b>\n\n"
            f"📱 <b>مدل دستگاه:</b> {model}\n"
            f"🌐 <b>آی‌پی:</b> <code>{ip}</code>\n"
            f"📶 <b>نوع اتصال:</b> {conn_line}\n"
            f"⏱ <b>مدت اتصال:</b> {format_duration(duration_sec)}\n"
            f"🆔 <b>مک‌آدرس:</b> <code>{mac}</code>\n"
            f"🕒 <b>زمان:</b> {self.clock.time_str()}"
        )

    def _needs_probe(self, dev: Dict[str, Any]) -> bool:
        return bool(dev.get("ip")) and dev.get("id_rank", 0) < 4

    def poll_once(self) -> None:
        now = time.time()
        current = self.scan_current()
        to_broadcast: List[str] = []

        with self.lock:
            if not self._initialized:
                for mac, dev in current.items():
                    dev["connected_at"] = now
                    dev["announced_rank"] = dev.get("id_rank", 0)
                    dev["reid_notified"] = False
                    self.active_devices[mac] = dev
                    self._persist_device(mac, dev)
                    if self._needs_probe(dev):
                        self.prober.probe_async(mac, dev.get("ip", ""), dev.get("hostname", ""))
                self._initialized = True
                logger.info("Baseline initialized with %d active device(s).", len(self.active_devices))
                return

            for mac, dev in current.items():
                if mac in self.pending_disconnects:
                    del self.pending_disconnects[mac]

                if mac in self.active_devices:
                    existing = self.active_devices[mac]
                    old_model = existing.get("model")
                    old_ip = existing.get("ip")
                    old_rank = int(existing.get("announced_rank", existing.get("id_rank", 0)))
                    reid_notified = bool(existing.get("reid_notified", False))

                    dev["connected_at"] = existing.get("connected_at", now)
                    dev["announced_rank"] = old_rank
                    dev["reid_notified"] = reid_notified

                    if self._needs_probe(dev):
                        self.prober.probe_async(mac, dev.get("ip", ""), dev.get("hostname", ""))

                    if dev.get("model") != old_model or dev.get("ip") != old_ip:
                        self._persist_device(mac, dev)
                        new_rank = int(dev.get("id_rank", 0))
                        # Notify once if identification meaningfully upgraded after connect
                        if (
                            not reid_notified
                            and dev.get("model") != old_model
                            and (
                                (old_rank == 0 and new_rank >= 1)
                                or (old_rank <= 2 and new_rank >= 4)
                                or (old_rank == 3 and new_rank == 4)
                            )
                        ):
                            dev["reid_notified"] = True
                            dev["announced_rank"] = new_rank
                            to_broadcast.append(self._format_reid_msg(dev))

                    self.active_devices[mac] = dev

                elif mac in self.pending_connects:
                    pend = self.pending_connects[mac]
                    first_seen = pend["first_seen"]
                    dev["connected_at"] = first_seen
                    pend["dev"] = dev

                    if dev.get("ip"):
                        self.prober.probe_async(mac, dev["ip"], dev.get("hostname", ""))

                    has_rich_id = bool(dev.get("ip") and dev.get("id_rank", 0) >= 4 and self.prober.is_probed(mac))
                    waited_enough = (now - first_seen) >= self.connect_dhcp_wait
                    if has_rich_id or waited_enough:
                        del self.pending_connects[mac]
                        dev["announced_rank"] = dev.get("id_rank", 0)
                        dev["reid_notified"] = False
                        self.active_devices[mac] = dev
                        self._persist_device(mac, dev)
                        logger.info("CONNECT: %s (%s) IP=%s", dev["model"], mac, dev.get("ip"))
                        to_broadcast.append(self._format_connect_msg(dev))
                else:
                    dev["connected_at"] = now
                    if dev.get("ip"):
                        self.prober.probe_async(mac, dev["ip"], dev.get("hostname", ""), force=True)
                    if self.connect_dhcp_wait <= 0:
                        dev["announced_rank"] = dev.get("id_rank", 0)
                        dev["reid_notified"] = False
                        self.active_devices[mac] = dev
                        self._persist_device(mac, dev)
                        logger.info("CONNECT: %s (%s) IP=%s", dev["model"], mac, dev.get("ip"))
                        to_broadcast.append(self._format_connect_msg(dev))
                    else:
                        self.pending_connects[mac] = {"first_seen": now, "dev": dev}

            for mac in list(self.pending_connects.keys()):
                if mac not in current:
                    del self.pending_connects[mac]

            for mac in list(self.active_devices.keys()):
                if mac in current:
                    continue
                if mac not in self.pending_disconnects:
                    self.pending_disconnects[mac] = now
                    continue
                dev = self.active_devices[mac]
                grace = (
                    self.wifi_disconnect_grace
                    if dev.get("conn_type") == "wifi"
                    else self.wired_disconnect_grace
                )
                if (now - self.pending_disconnects[mac]) >= grace:
                    missing_since = self.pending_disconnects.pop(mac)
                    self.active_devices.pop(mac, None)
                    duration = max(0.0, missing_since - dev.get("connected_at", missing_since))
                    self._persist_device(mac, dev)
                    logger.info("DISCONNECT: %s (%s) duration=%ds", dev["model"], mac, int(duration))
                    to_broadcast.append(self._format_disconnect_msg(dev, duration))

        for msg in to_broadcast:
            self.bot.broadcast(msg)

    def get_active_snapshot(self) -> List[Dict[str, Any]]:
        with self.lock:
            now = time.time()
            items = []
            for dev in self.active_devices.values():
                d = dict(dev)
                d["duration"] = max(0.0, now - d.get("connected_at", now))
                items.append(d)
            items.sort(key=lambda x: x.get("connected_at", 0))
            return items

    def refresh_alias(self, mac: str) -> None:
        with self.lock:
            if mac in self.active_devices:
                cached = self.state.get_device(mac)
                fp = self.fingerprints.get(mac)
                d = self.active_devices[mac]
                desc = self.identifier.describe_device(mac, hostname=d.get("hostname", ""), fp=fp, cached=cached)
                d["model"] = desc["model"]
                d["alias"] = desc["alias"]
                d["id_rank"] = desc["id_rank"]
                self._persist_device(mac, d, touch_last_seen=False)


# ---------------------------------------------------------------------------
# Router Bot Service
# ---------------------------------------------------------------------------

class RouterBotService:
    BOT_COMMANDS = [
        {"command": "start", "description": "فعال‌سازی اعلان‌های شبکه"},
        {"command": "devices", "description": "نمایش دستگاه‌های متصل فعلی"},
        {"command": "history", "description": "تاریخچه دستگاه‌های دیده‌شده"},
        {"command": "info", "description": "جزئیات کامل شناسایی یک دستگاه"},
        {"command": "rename", "description": "نام‌گذاری دلخواه برای یک دستگاه"},
        {"command": "status", "description": "وضعیت روتر و سرویس"},
        {"command": "stop", "description": "توقف دریافت اعلان‌ها"},
        {"command": "help", "description": "راهنمای دستورات"},
    ]

    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.token = config["bot_token"]
        self.allowed_chat_ids: Set[int] = set(int(x) for x in config.get("allowed_chat_ids", []))
        self.stop_event = threading.Event()
        self.started_at = time.time()
        self._commands_registered = False

        self.clock = Clock(int(config.get("timezone_offset_minutes", 210)))
        self.state = StateStore(STATE_PATH)
        self.tg = TelegramClient(self.token)

        oui_candidates = []
        if config.get("oui_path"):
            oui_candidates.append(Path(config["oui_path"]))
        oui_candidates.extend([Path("/usr/share/arp-scan/ieee-oui.txt"), BASE_DIR / "oui.tsv"])
        self.identifier = DeviceIdentifier(oui_candidates)
        cleaned = self.state.cleanup_stale_devices(self.identifier)
        if cleaned:
            logger.info("Cleaned %d stale/conflicting ua_model entries from state.json.", cleaned)
        self.fingerprints = FingerprintStore(self.state)
        self.prober = ActiveProber(self.fingerprints)
        self.sniffer = PassiveSniffer(
            iface=config.get("lan_iface", "br-lan"),
            fingerprints=self.fingerprints,
            router_mac=get_iface_mac(config.get("lan_iface", "br-lan")),
        )

        self.monitor = NetworkDeviceMonitor(
            bot=self,
            identifier=self.identifier,
            fingerprints=self.fingerprints,
            prober=self.prober,
            state=self.state,
            clock=self.clock,
            poll_interval=float(config.get("poll_interval", 2.0)),
            connect_dhcp_wait=float(config.get("connect_dhcp_wait", 4.0)),
            wifi_disconnect_grace=float(config.get("wifi_disconnect_grace", 6.0)),
            wired_disconnect_grace=float(config.get("wired_disconnect_grace", 30.0)),
        )

    def is_chat_allowed(self, chat_id: int) -> bool:
        if not self.allowed_chat_ids:
            return True
        return chat_id in self.allowed_chat_ids

    def broadcast(self, text: str) -> None:
        subs = self.state.get_subscribers()
        if not subs:
            logger.info("No subscribers yet; skipping broadcast.")
            return
        for chat_id in subs:
            if not self.is_chat_allowed(chat_id):
                continue
            self.tg.send_message(chat_id, text)

    def _get_history_items(self) -> List[Tuple[str, Dict[str, Any]]]:
        known = self.state.all_known_devices()
        return sorted(known.items(), key=lambda kv: kv[1].get("last_seen", ""), reverse=True)[:15]

    def _resolve_device_target(self, target: str) -> Optional[str]:
        t = target.strip().lower()
        if not t:
            return None
        if re.match(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", t):
            return t
        if t.startswith("h") and t[1:].isdigit():
            idx = int(t[1:]) - 1
            hist = self._get_history_items()
            if 0 <= idx < len(hist):
                return hist[idx][0]
            return None
        if t.isdigit():
            idx = int(t) - 1
            active = self.monitor.get_active_snapshot()
            if 0 <= idx < len(active):
                return active[idx]["mac"]
            hist = self._get_history_items()
            if 0 <= idx < len(hist):
                return hist[idx][0]
            return None
        # Match by IP or partial MAC
        active = self.monitor.get_active_snapshot()
        for d in active:
            if d.get("ip") == t or d.get("mac", "").endswith(t):
                return d["mac"]
        for mac, info in self.state.all_known_devices().items():
            if info.get("ip") == t or mac.endswith(t):
                return mac
        return None

    def _format_devices_list(self) -> str:
        devices = self.monitor.get_active_snapshot()
        if not devices:
            return "📭 در حال حاضر هیچ دستگاهی به شبکه متصل نیست."
        lines = [f"📡 <b>دستگاه‌های متصل فعلی ({len(devices)}):</b>\n"]
        for i, d in enumerate(devices, 1):
            model = html.escape(d.get("model") or "دستگاه ناشناس")
            ip = html.escape(d.get("ip") or "نامشخص")
            mac = html.escape(d.get("mac", ""))
            sig = f" | {d['signal']} dBm" if d.get("signal") is not None else ""
            wgen = f" {d['wifi_gen']}" if d.get("wifi_gen") else ""
            conn = f"Wi-Fi{wgen}{sig}" if d.get("conn_type") == "wifi" else "LAN"
            dur = format_duration(d.get("duration", 0))
            lines.append(
                f"{i}. <b>{model}</b>\n"
                f"   🌐 <code>{ip}</code> | {conn}\n"
                f"   🆔 <code>{mac}</code> | ⏱ {dur}"
            )
        lines.append("\n💡 برای جزئیات فنی <code>/info 1</code> و برای نام‌گذاری <code>/rename 1 نام</code> را بزنید.")
        return "\n".join(lines)

    def _format_history(self) -> str:
        items = self._get_history_items()
        if not items:
            return "📭 هنوز دستگاهی ثبت نشده است."
        lines = [f"🗂 <b>آخرین دستگاه‌های دیده‌شده ({len(items)}):</b>\n"]
        for i, (mac, d) in enumerate(items, 1):
            # Re-compute display label if alias or stored clues exist
            fp = self.fingerprints.get(mac)
            desc = self.identifier.describe_device(mac, hostname=d.get("hostname", ""), fp=fp, cached=d)
            model = html.escape(desc.get("model") or d.get("model") or "دستگاه ناشناس")
            ip = html.escape(d.get("ip") or "-")
            last_seen = html.escape(d.get("last_seen") or "-")
            lines.append(
                f"{i}. <b>{model}</b>\n"
                f"   🌐 <code>{ip}</code> | 🆔 <code>{mac}</code>\n"
                f"   🕒 آخرین مشاهده: {last_seen}"
            )
        lines.append("\n💡 برای نام‌گذاری از تاریخچه: <code>/rename h1 نام</code>")
        return "\n".join(lines)

    def _format_device_info(self, mac: str) -> str:
        active_map = {d["mac"]: d for d in self.monitor.get_active_snapshot()}
        cached = self.state.get_device(mac)
        fp = self.fingerprints.get(mac)
        if not cached and mac not in active_map:
            return "❌ دستگاهی با این شناسه یافت نشد."

        dev = active_map.get(mac) or {}
        desc = self.identifier.describe_device(mac, hostname=dev.get("hostname") or cached.get("hostname", ""), fp=fp, cached=cached)

        ip = dev.get("ip") or cached.get("ip") or "-"
        status = "🟢 متصل" if mac in active_map else f"⚪️ آفلاین (آخرین مشاهده: {cached.get('last_seen', '-')})"
        mac_type = "تصادفی (Private Wi-Fi MAC)" if desc["randomized_mac"] else "واقعی (Factory MAC)"
        ports = desc.get("open_ports") or []
        ports_str = ", ".join(str(p) for p in ports) if ports else "یافت نشد"
        vci = fp.get("dhcp_vendor_class") or cached.get("dhcp_vendor_class") or "-"
        prl = fp.get("dhcp_prl") or cached.get("dhcp_prl") or "-"
        dns_hint = desc.get("dns_hint") or "-"
        mdns_m = desc.get("mdns_model") or "-"
        ua_m = desc.get("ua_model") or "-"
        ssdp_m = desc.get("ssdp_friendly") or desc.get("ssdp_model") or "-"
        sources = " + ".join(desc.get("sources") or []) or "ندارد"

        lines = [
            f"🔍 <b>جزئیات شناسایی دستگاه</b>\n",
            f"📱 <b>نام نمایشی:</b> {html.escape(desc['model'])}",
            f"📡 <b>وضعیت:</b> {html.escape(status)}",
            f"🌐 <b>آی‌پی:</b> <code>{html.escape(ip)}</code>",
            f"🆔 <b>مک‌آدرس:</b> <code>{html.escape(mac)}</code> ({mac_type})",
            f"🏷 <b>Hostname:</b> <code>{html.escape(desc['hostname'] or '-')}</code>",
            f"🏭 <b>سازنده (OUI):</b> {html.escape(desc['vendor'] or '-')}",
            f"💻 <b>سیستم‌عامل حدسی:</b> {html.escape(desc['os_guess'] or '-')}",
            f"📋 <b>DHCP Class / Opt55:</b> <code>{html.escape(vci)}</code> | <code>{html.escape(prl)}</code>",
            f"🌍 <b>الگوی DNS:</b> {html.escape(dns_hint)}",
            f"📣 <b>mDNS / SSDP / UA:</b> {html.escape(mdns_m)} / {html.escape(ssdp_m)} / {html.escape(ua_m)}",
            f"🔌 <b>پورت‌های باز LAN:</b> <code>{html.escape(ports_str)}</code>",
            f"🧩 <b>منابع شناسایی:</b> {html.escape(sources)}",
        ]
        if desc["randomized_mac"] and (desc["hostname"].lower() in ("iphone", "ipad") or desc["os_guess"] == "Apple iOS") and not desc["mdns_model"]:
            lines.append(
                "\nℹ️ <i>نکته اپل: گوشی‌های آیفون مدل سخت‌افزاری دقیق (مثل iPhone 14 یا 15) را به دلایل امنیتی در شبکه پخش نمی‌کنند مگر اینکه از طریق Bonjour/mDNS ارسال شود یا نام دستگاه را در تنظیمات آیفون یا با /rename تغییر دهید.</i>"
            )
        return "\n".join(lines)

    def _format_status(self) -> str:
        try:
            uptime_sec = float(Path("/proc/uptime").read_text().split()[0])
            uptime_raw = format_duration(uptime_sec)
        except Exception:
            uptime_raw = "نامشخص"

        try:
            mem = {}
            for line in Path("/proc/meminfo").read_text().splitlines():
                k, v = line.split(":", 1)
                mem[k.strip()] = int(v.strip().split()[0])
            total_mb = mem.get("MemTotal", 0) // 1024
            avail_mb = mem.get("MemAvailable", mem.get("MemFree", 0)) // 1024
            used_mb = total_mb - avail_mb
            mem_info = f"{used_mb} / {total_mb} MB (آزاد: {avail_mb} MB)"
        except Exception:
            mem_info = "نامشخص"

        active_count = len(self.monitor.get_active_snapshot())
        sub_count = len(self.state.get_subscribers())
        bot_uptime = format_duration(time.time() - self.started_at)
        return (
            f"🖥 <b>وضعیت روتر OpenWrt</b>\n\n"
            f"⏱ <b>آپ‌تایم روتر:</b> {uptime_raw}\n"
            f"🤖 <b>آپ‌تایم سرویس:</b> {bot_uptime}\n"
            f"💾 <b>رم:</b> {mem_info}\n"
            f"📡 <b>دستگاه‌های متصل:</b> {active_count}\n"
            f"🔔 <b>چت‌های مشترک اعلان:</b> {sub_count}\n"
            f"🕒 <b>زمان:</b> {self.clock.now_str()}"
        )

    def _format_help(self) -> str:
        return (
            "🤖 <b>راهنمای ربات مانیتورینگ روتر</b>\n\n"
            "/start — فعال‌سازی دریافت اعلان اتصال و قطع دستگاه‌ها\n"
            "/stop — غیرفعال‌سازی دریافت اعلان‌ها برای این چت\n"
            "/devices — لیست دستگاه‌های متصل فعلی\n"
            "/history — تاریخچه آخرین دستگاه‌های دیده‌شده\n"
            "/info &lt;شماره یا MAC&gt; — جزئیات کامل اثرانگشت و شناسایی دستگاه\n"
            "/rename &lt;شماره یا MAC&gt; &lt;نام&gt; — نام‌گذاری دلخواه (برای تاریخچه: <code>h1</code>)\n"
            "/status — وضعیت سیستم روتر و سرویس\n"
            "/help — نمایش این راهنما"
        )

    def _handle_update(self, update: Dict[str, Any]) -> None:
        update_id = int(update.get("update_id", 0))
        self.state.set_last_update_id(update_id)

        msg = update.get("message") or update.get("edited_message")
        if not msg:
            return
        chat = msg.get("chat") or {}
        chat_id = chat.get("id")
        if chat_id is None:
            return
        chat_id = int(chat_id)

        if not self.is_chat_allowed(chat_id):
            return

        text = (msg.get("text") or "").strip()
        parts = text.split(None, 2)
        cmd = parts[0].split("@")[0].lower() if parts else ""

        if cmd == "/stop":
            removed = self.state.remove_subscriber(chat_id)
            if removed:
                self.tg.send_message(
                    chat_id,
                    "🔕 ارسال اعلان‌ها برای این چت متوقف شد. برای فعال‌سازی مجدد /start بفرستید.",
                )
            else:
                self.tg.send_message(chat_id, "این چت در حال حاضر مشترک اعلان نیست.")
            return

        newly_added = self.state.add_subscriber(chat_id)

        if cmd == "/start":
            welcome = (
                "✅ <b>اعلان‌های شبکه برای این چت فعال شد.</b>\n"
                "از این پس هر دستگاهی به شبکه وصل یا از آن قطع شود، مدل و مشخصاتش اینجا ارسال می‌شود.\n\n"
                + self._format_devices_list()
            )
            self.tg.send_message(chat_id, welcome)
        elif cmd == "/devices":
            self.tg.send_message(chat_id, self._format_devices_list())
        elif cmd == "/history":
            self.tg.send_message(chat_id, self._format_history())
        elif cmd in ("/info", "/details"):
            if len(parts) < 2:
                self.tg.send_message(chat_id, "مثال: <code>/info 1</code> یا <code>/info h1</code> یا آدرس MAC.")
            else:
                mac = self._resolve_device_target(parts[1])
                if not mac:
                    self.tg.send_message(chat_id, "❌ دستگاه مورد نظر پیدا نشد.")
                else:
                    # Trigger fresh probe if active
                    active = {d["mac"]: d for d in self.monitor.get_active_snapshot()}
                    if mac in active and active[mac].get("ip"):
                        self.prober.probe_async(mac, active[mac]["ip"], active[mac].get("hostname", ""), force=True)
                    self.tg.send_message(chat_id, self._format_device_info(mac))
        elif cmd == "/rename":
            if len(parts) < 3:
                self.tg.send_message(
                    chat_id,
                    "مثال:\n<code>/rename 1 آیفون ۱۴ علی</code>\n<code>/rename h2 گوشی مهمان</code>\nبرای حذف نام: <code>/rename 1 -</code>",
                )
            else:
                mac = self._resolve_device_target(parts[1])
                if not mac:
                    self.tg.send_message(chat_id, "❌ دستگاه مورد نظر پیدا نشد.")
                else:
                    new_name = parts[2].strip()
                    if self.state.set_device_alias(mac, new_name):
                        self.monitor.refresh_alias(mac)
                        if new_name in ("-", "clear", "reset", "حذف"):
                            self.tg.send_message(chat_id, f"✅ نام سفارشی دستگاه <code>{html.escape(mac)}</code> حذف شد.")
                        else:
                            self.tg.send_message(
                                chat_id,
                                f"✅ دستگاه <code>{html.escape(mac)}</code> با نام <b>{html.escape(new_name)}</b> ذخیره شد.",
                            )
                    else:
                        self.tg.send_message(chat_id, "❌ امکان ثبت نام برای این دستگاه وجود ندارد.")
        elif cmd == "/status":
            self.tg.send_message(chat_id, self._format_status())
        elif cmd == "/help":
            self.tg.send_message(chat_id, self._format_help())
        elif newly_added:
            self.tg.send_message(
                chat_id,
                "✅ چت شما برای دریافت اعلان‌های اتصال/قطع دستگاه‌ها ثبت شد.\nبرای دیدن دستورات /help را بزنید.",
            )

    def _telegram_poll_loop(self) -> None:
        backoff = 2
        while not self.stop_event.is_set():
            try:
                if not self._commands_registered:
                    if self.tg.set_commands(self.BOT_COMMANDS):
                        self._commands_registered = True
                offset = self.state.get_last_update_id() + 1 if self.state.get_last_update_id() else 0
                ok, updates = self.tg.get_updates(offset=offset, timeout=18)
                if not ok:
                    self.stop_event.wait(backoff)
                    backoff = min(backoff * 2, 30)
                    continue
                if updates:
                    for upd in updates:
                        self._handle_update(upd)
                backoff = 2
            except Exception as exc:
                logger.warning("Telegram poll error: %s", exc)
                self.stop_event.wait(backoff)
                backoff = min(backoff * 2, 30)

    def _monitor_loop(self) -> None:
        while not self.stop_event.is_set():
            try:
                self.monitor.poll_once()
            except Exception as exc:
                logger.warning("Monitor poll error: %s", exc)
            self.stop_event.wait(self.monitor.poll_interval)

    def start(self) -> None:
        logger.info("Starting tg-router-bot service (enhanced fingerprinting)...")
        self.sniffer.start()

        me = self.tg.get_me()
        if me:
            logger.info("Connected to Telegram bot @%s (id=%s)", me.get("username"), me.get("id"))
            if self.tg.set_commands(self.BOT_COMMANDS):
                self._commands_registered = True
        else:
            logger.warning("Could not reach Telegram getMe at startup; will keep retrying.")

        self.monitor.poll_once()

        initial_offset = self.state.get_last_update_id() + 1 if self.state.get_last_update_id() else 0
        _ok, pending = self.tg.get_updates(offset=initial_offset, timeout=1)
        had_start = False
        for upd in pending:
            msg = upd.get("message") or {}
            if (msg.get("text") or "").strip().lower().startswith("/start"):
                had_start = True
            self._handle_update(upd)

        if self.config.get("notify_on_startup", True) and not had_start and self.state.get_subscribers():
            self.broadcast("🚀 <b>سرویس مانیتورینگ روتر راه‌اندازی شد.</b>\n\n" + self._format_devices_list())

        t_tg = threading.Thread(target=self._telegram_poll_loop, name="tg-poll", daemon=True)
        t_mon = threading.Thread(target=self._monitor_loop, name="net-monitor", daemon=True)
        t_tg.start()
        t_mon.start()

        while not self.stop_event.is_set():
            self.stop_event.wait(1.0)
        logger.info("Stopping tg-router-bot service.")

    def stop(self) -> None:
        self.sniffer.stop()
        self.stop_event.set()


def main() -> None:
    try:
        os.setpriority(os.PRIO_PROCESS, 0, 10)
    except Exception:
        pass
    if not CONFIG_PATH.exists():
        logger.error("Missing config file: %s", CONFIG_PATH)
        sys.exit(1)
    with CONFIG_PATH.open("r", encoding="utf-8") as f:
        config = json.load(f)

    service = RouterBotService(config)

    def _sig_handler(signum, _frame):
        logger.info("Received signal %s, shutting down...", signum)
        service.stop()

    signal.signal(signal.SIGTERM, _sig_handler)
    signal.signal(signal.SIGINT, _sig_handler)
    service.start()


if __name__ == "__main__":
    main()
