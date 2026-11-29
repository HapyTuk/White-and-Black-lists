"""Cloud proxy checker via sing-box SOCKS5 inbounds: Geo, speed (Mbps), 5 services, and Top-5 ranking."""

from __future__ import annotations

import asyncio
import json
import os
import platform
import shutil
import socket
import ssl
import struct
import subprocess
import tarfile
import tempfile
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests

from scraper import ProxyNode, is_dpi_resistant, subnet_24
from whitelist_checker import WhitelistChecker

try:
    import socks as _pysocks  # noqa: F401
    HAS_PYSOCKS = True
except ImportError:
    HAS_PYSOCKS = False

BLOCKED_COUNTRIES: set[str] = {"RU", "BY", "CN", "IR"}
NO_ADS_YT_COUNTRIES: set[str] = {"KZ", "AL", "MD", "AM", "GE", "MN", "AZ", "UZ", "KG"}
RU_NEAR_COUNTRIES: set[str] = {
    "FI", "EE", "LV", "LT", "PL", "SE", "DE", "NL", "KZ", "AM", "GE", "AZ", "MD",
    "CZ", "AT", "CH", "NO", "DK", "SK", "HU", "RO", "BG", "RS", "TR", "AL", "UZ", "KG",
}
EU_MID_COUNTRIES: set[str] = {"FR", "GB", "IE", "BE", "LU", "ES", "IT", "PT", "GR", "CY", "IL", "AE"}
FAR_OVERSEAS_COUNTRIES: set[str] = {"US", "CA", "AU", "NZ", "ZA", "BR", "AR", "CL", "MX"}

COUNTRY_INFO: dict[str, tuple[str, str]] = {
    "KZ": ("🇰🇿", "Казахстан"),
    "AL": ("🇦🇱", "Албания"),
    "MD": ("🇲🇩", "Молдова"),
    "AM": ("🇦🇲", "Армения"),
    "GE": ("🇬🇪", "Грузия"),
    "MN": ("🇲🇳", "Монголия"),
    "AZ": ("🇦🇿", "Азербайджан"),
    "UZ": ("🇺🇿", "Узбекистан"),
    "KG": ("🇰🇬", "Кыргызстан"),
    "DE": ("🇩🇪", "Германия"),
    "NL": ("🇳🇱", "Нидерланды"),
    "US": ("🇺🇸", "США"),
    "GB": ("🇬🇧", "Великобритания"),
    "FR": ("🇫🇷", "Франция"),
    "FI": ("🇫🇮", "Финляндия"),
    "SE": ("🇸🇪", "Швеция"),
    "PL": ("🇵🇱", "Польша"),
    "CZ": ("🇨🇿", "Чехия"),
    "AT": ("🇦🇹", "Австрия"),
    "CH": ("🇨🇭", "Швейцария"),
    "TR": ("🇹🇷", "Турция"),
    "JP": ("🇯🇵", "Япония"),
    "SG": ("🇸🇬", "Сингапур"),
    "HK": ("🇭🇰", "Гонконг"),
    "KR": ("🇰🇷", "Южная Корея"),
    "CA": ("🇨🇦", "Канада"),
    "AU": ("🇦🇺", "Австралия"),
    "LV": ("🇱🇻", "Латвия"),
    "LT": ("🇱🇹", "Литва"),
    "EE": ("🇪🇪", "Эстония"),
    "UA": ("🇺🇦", "Украина"),
    "RO": ("🇷🇴", "Румыния"),
    "BG": ("🇧🇬", "Болгария"),
    "ES": ("🇪🇸", "Испания"),
    "IT": ("🇮🇹", "Италия"),
    "NO": ("🇳🇴", "Норвегия"),
    "DK": ("🇩🇰", "Дания"),
    "IE": ("🇮🇪", "Ирландия"),
    "BR": ("🇧🇷", "Бразилия"),
    "IN": ("🇮🇳", "Индия"),
    "AE": ("🇦🇪", "ОАЭ"),
    "IL": ("🇮🇱", "Израиль"),
    "RS": ("🇷🇸", "Сербия"),
    "HR": ("🇭🇷", "Хорватия"),
    "SK": ("🇸🇰", "Словакия"),
    "HU": ("🇭🇺", "Венгрия"),
    "GR": ("🇬🇷", "Греция"),
    "PT": ("🇵🇹", "Португалия"),
    "BE": ("🇧🇪", "Бельгия"),
    "LU": ("🇱🇺", "Люксембург"),
    "IS": ("🇮🇸", "Исландия"),
    "TW": ("🇹🇼", "Тайвань"),
    "TH": ("🇹🇭", "Таиланд"),
    "VN": ("🇻🇳", "Вьетнам"),
    "MY": ("🇲🇾", "Малайзия"),
    "ID": ("🇮🇩", "Индонезия"),
    "ZA": ("🇿🇦", "ЮАР"),
    "MX": ("🇲🇽", "Мексика"),
    "CL": ("🇨🇱", "Чили"),
    "AR": ("🇦🇷", "Аргентина"),
    "CY": ("🇨🇾", "Кипр"),
    "MT": ("🇲🇹", "Мальта"),
    "SI": ("🇸🇮", "Словения"),
    "NZ": ("🇳🇿", "Новая Зеландия"),
    "PH": ("🇵🇭", "Филиппины"),
    "TR": ("🇹🇷", "Турция"),
}

SINGBOX_SUPPORTED_SS_METHODS: set[str] = {
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "none",
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "rc4-md5",
    "chacha20-ietf",
    "xchacha20",
}

_IP_API_CACHE: dict[str, dict[str, str]] = {}
_IP_API_LOCK = threading.Lock()
_HTTP_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"


@dataclass
class CheckResult:
    """Measured metrics, service availability, WL status, and ranking for a proxy node."""

    node: ProxyNode
    alive: bool = False
    latency_ms: float = 9999.0
    speed_mbps: float = 0.0
    country_code: str = ""
    country_ru: str = ""
    city_ru: str = ""
    flag: str = "🌐"
    exit_ip: str = ""
    isp_org: str = ""
    no_ads_yt: bool = False
    is_50_plus: bool = False
    is_1440p_ready: bool = False
    yt: bool = False
    tg: bool = False
    tt: bool = False
    ig: bool = False
    ai: bool = False
    is_wl: bool = False
    wl_reason: str = ""
    score: float = 0.0
    top5_rank: int | None = None
    yt_rank: int | None = None
    slot_role: str = ""
    display_name: str = ""


def country_flag_and_name(code: str) -> tuple[str, str]:
    """Return (flag_emoji, Russian_country_name) for an ISO-2 country code."""
    cc = (code or "").strip().upper()
    if cc in COUNTRY_INFO:
        return COUNTRY_INFO[cc]
    if len(cc) == 2 and cc.isalpha():
        flag = "".join(chr(0x1F1E6 + ord(ch) - ord("A")) for ch in cc)
        return flag, cc
    return "🌐", "Неизвестно"


def ensure_singbox_binary(bin_dir: Path, dl_timeout: float = 45.0) -> Path:
    """Download and extract sing-box binary for Linux x86_64 or Windows amd64 if missing."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    is_win = platform.system().lower().startswith("win")
    exe_name = "sing-box.exe" if is_win else "sing-box"
    target_path = bin_dir / exe_name

    if target_path.exists() and target_path.stat().st_size > 1_000_000:
        return target_path

    # Check if sing-box is already in system PATH
    sys_bin = shutil.which(exe_name) or shutil.which("sing-box")
    if sys_bin:
        return Path(sys_bin)

    tag = "1.11.4"
    try:
        resp = requests.get(
            "https://api.github.com/repos/SagerNet/sing-box/releases/latest",
            headers={"Accept": "application/vnd.github+json", "User-Agent": "vpn-sub-engine"},
            timeout=min(8.0, dl_timeout),
        )
        if resp.status_code == 200:
            raw_tag = str(resp.json().get("tag_name", "")).lstrip("v")
            if raw_tag:
                tag = raw_tag
    except Exception:
        pass

    arch = "windows-amd64.zip" if is_win else "linux-amd64.tar.gz"
    archive_name = f"sing-box-{tag}-{arch}"
    dl_url = f"https://github.com/SagerNet/sing-box/releases/download/v{tag}/{archive_name}"
    archive_path = bin_dir / archive_name

    r = requests.get(dl_url, stream=True, timeout=dl_timeout, headers={"User-Agent": "vpn-sub-engine"})
    r.raise_for_status()
    with open(archive_path, "wb") as f:
        for chunk in r.iter_content(chunk_size=65536):
            if chunk:
                f.write(chunk)

    try:
        if is_win:
            with zipfile.ZipFile(archive_path, "r") as zf:
                for member in zf.namelist():
                    if member.endswith("/sing-box.exe") or member == "sing-box.exe":
                        with zf.open(member) as src, open(target_path, "wb") as dst:
                            shutil.copyfileobj(src, dst)
                        break
        else:
            with tarfile.open(archive_path, "r:gz") as tf:
                for member in tf.getmembers():
                    if member.isfile() and member.name.endswith("/sing-box"):
                        src = tf.extractfile(member)
                        if src:
                            with src, open(target_path, "wb") as dst:
                                shutil.copyfileobj(src, dst)
                            os.chmod(target_path, 0o755)
                        break
    finally:
        if archive_path.exists():
            archive_path.unlink(missing_ok=True)

    if not target_path.exists():
        raise RuntimeError(f"Failed to extract {exe_name} from {archive_name}")
    return target_path


def ensure_xray_binary(bin_dir: Path, dl_timeout: float = 45.0) -> Path:
    """Download and extract Xray-core binary for Linux x86_64 or Windows amd64 if missing."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    is_win = platform.system().lower().startswith("win")
    exe_name = "xray.exe" if is_win else "xray"
    target_path = bin_dir / exe_name

    if target_path.exists() and target_path.stat().st_size > 1_000_000:
        return target_path

    sys_bin = shutil.which(exe_name) or shutil.which("xray")
    if sys_bin:
        return Path(sys_bin)

    tag = "v25.3.6"
    try:
        resp = requests.get(
            "https://api.github.com/repos/XTLS/Xray-core/releases/latest",
            headers={"Accept": "application/vnd.github+json", "User-Agent": "vpn-sub-engine"},
            timeout=min(8.0, dl_timeout),
        )
        if resp.status_code == 200:
            raw_tag = str(resp.json().get("tag_name", "")).strip()
            if raw_tag:
                tag = raw_tag if raw_tag.startswith("v") else f"v{raw_tag}"
    except Exception:
        pass

    archive_name = "Xray-windows-64.zip" if is_win else "Xray-linux-64.zip"
    dl_url = f"https://github.com/XTLS/Xray-core/releases/download/{tag}/{archive_name}"
    archive_path = bin_dir / archive_name

    r = requests.get(dl_url, stream=True, timeout=dl_timeout, headers={"User-Agent": "vpn-sub-engine"})
    r.raise_for_status()
    with open(archive_path, "wb") as f:
        for chunk in r.iter_content(chunk_size=65536):
            if chunk:
                f.write(chunk)

    try:
        with zipfile.ZipFile(archive_path, "r") as zf:
            for member in zf.namelist():
                if member.lower().endswith(f"/{exe_name}") or member.lower() == exe_name:
                    with zf.open(member) as src, open(target_path, "wb") as dst:
                        shutil.copyfileobj(src, dst)
                    if not is_win:
                        os.chmod(target_path, 0o755)
                    break
    finally:
        if archive_path.exists():
            archive_path.unlink(missing_ok=True)

    if not target_path.exists():
        raise RuntimeError(f"Failed to extract {exe_name} from {archive_name}")
    return target_path


def node_to_xray_outbound(node: ProxyNode, tag: str) -> dict[str, Any] | None:
    """Convert ProxyNode into a valid Xray-core outbound JSON dict (for Happ & real Xray checking)."""
    if not is_dpi_resistant(node):
        return None

    proto = (node.protocol or "").lower()
    sec = (node.security or "").lower()
    net = (node.transport or "tcp").lower() or "tcp"
    if net == "raw":
        net = "tcp"
    elif net == "splithttp":
        net = "xhttp"

    stream: dict[str, Any] = {"network": net}
    fp = node.fp or "chrome"

    if sec == "reality":
        stream["security"] = "reality"
        stream["realitySettings"] = {
            "serverName": node.sni or "",
            "fingerprint": fp,
            "publicKey": node.pbk,
            "shortId": node.sid or "",
            "spiderX": "/",
        }
    elif sec == "tls":
        stream["security"] = "tls"
        tls_cfg: dict[str, Any] = {"fingerprint": fp}
        if node.sni:
            tls_cfg["serverName"] = node.sni
        if node.extra.get("insecure"):
            tls_cfg["allowInsecure"] = True
        if node.alpn:
            tls_cfg["alpn"] = [a.strip() for a in node.alpn.split(",") if a.strip()]
        stream["tlsSettings"] = tls_cfg

    if net == "xhttp":
        xh: dict[str, Any] = {"path": node.path or "/"}
        if node.host:
            xh["host"] = node.host
        if node.extra.get("mode"):
            xh["mode"] = str(node.extra["mode"])
        if isinstance(node.extra.get("xhttp_extra"), dict) and node.extra["xhttp_extra"]:
            xh["extra"] = node.extra["xhttp_extra"]
        stream["xhttpSettings"] = xh
    elif net == "ws":
        ws: dict[str, Any] = {"path": node.path or "/"}
        if node.host:
            ws["headers"] = {"Host": node.host}
        stream["wsSettings"] = ws
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": node.service_name or ""}
    elif net == "httpupgrade":
        hu: dict[str, Any] = {"path": node.path or "/"}
        if node.host:
            hu["host"] = node.host
        stream["httpupgradeSettings"] = hu
    elif net in ("h2", "http"):
        h2: dict[str, Any] = {"path": node.path or "/"}
        if node.host:
            h2["host"] = [node.host]
        stream["network"] = "http"
        stream["httpSettings"] = h2

    if proto == "vless":
        user: dict[str, Any] = {"id": node.credential, "encryption": "none"}
        if node.flow and net == "tcp":
            user["flow"] = node.flow
        return {
            "tag": tag,
            "protocol": "vless",
            "settings": {"vnext": [{"address": node.server, "port": int(node.port), "users": [user]}]},
            "streamSettings": stream,
        }

    if proto == "trojan":
        return {
            "tag": tag,
            "protocol": "trojan",
            "settings": {"servers": [{"address": node.server, "port": int(node.port), "password": node.credential}]},
            "streamSettings": stream,
        }

    if proto == "vmess":
        return {
            "tag": tag,
            "protocol": "vmess",
            "settings": {
                "vnext": [
                    {
                        "address": node.server,
                        "port": int(node.port),
                        "users": [
                            {
                                "id": node.credential,
                                "alterId": int(node.extra.get("aid", 0) or 0),
                                "security": str(node.extra.get("scy", "auto") or "auto"),
                            }
                        ],
                    }
                ]
            },
            "streamSettings": stream,
        }

    return None


def _build_transport(node: ProxyNode, allow_xhttp: bool = True) -> dict[str, Any] | None:
    net = (node.transport or "tcp").lower()
    if net in ("tcp", "raw", ""):
        return None
    if net == "ws":
        t: dict[str, Any] = {"type": "ws"}
        if node.path:
            t["path"] = node.path
        if node.host:
            t["headers"] = {"Host": node.host}
        return t
    if net == "grpc":
        t = {"type": "grpc"}
        if node.service_name:
            t["service_name"] = node.service_name
        return t
    if net == "httpupgrade":
        t = {"type": "httpupgrade"}
        if node.path:
            t["path"] = node.path
        if node.host:
            t["host"] = node.host
        return t
    if net in ("h2", "http"):
        t = {"type": "http"}
        if node.path:
            t["path"] = node.path
        if node.host:
            t["host"] = [node.host]
        return t
    if net in ("xhttp", "splithttp"):
        if not allow_xhttp:
            return None
        t = {"type": "xhttp", "path": node.path or "/"}
        if node.host:
            t["host"] = node.host
        mode = node.extra.get("mode")
        if mode:
            t["mode"] = str(mode)
        xhttp_extra = node.extra.get("xhttp_extra")
        if isinstance(xhttp_extra, dict) and xhttp_extra:
            t["extra"] = xhttp_extra
        return t
    return None


def _build_tls(node: ProxyNode) -> dict[str, Any] | None:
    sec = (node.security or "").lower()
    if sec not in ("tls", "reality") and node.protocol not in ("trojan", "hysteria2", "tuic"):
        return None

    tls: dict[str, Any] = {"enabled": True}
    if node.sni:
        tls["server_name"] = node.sni
    if node.extra.get("insecure"):
        tls["insecure"] = True
    if node.alpn:
        tls["alpn"] = [a.strip() for a in node.alpn.split(",") if a.strip()]
    if node.fp:
        tls["utls"] = {"enabled": True, "fingerprint": node.fp}
    elif sec == "reality":
        tls["utls"] = {"enabled": True, "fingerprint": "chrome"}

    if sec == "reality":
        if not node.pbk:
            return None
        tls["reality"] = {
            "enabled": True,
            "public_key": node.pbk,
            "short_id": node.sid or "",
        }
    return tls


def node_to_singbox_outbound(node: ProxyNode, tag: str, allow_xhttp: bool = True) -> dict[str, Any] | None:
    """Convert ProxyNode into a valid sing-box 1.10-1.12+ outbound dict, or None if unsupported."""
    net = (node.transport or "tcp").lower()
    if net in ("kcp", "quic") or (net in ("xhttp", "splithttp") and not allow_xhttp):
        return None

    if node.protocol == "vless":
        if node.security == "reality" and not node.pbk:
            return None
        ob: dict[str, Any] = {
            "type": "vless",
            "tag": tag,
            "server": node.server,
            "server_port": int(node.port),
            "uuid": node.credential,
        }
        if node.flow:
            ob["flow"] = node.flow
        tls = _build_tls(node)
        if node.security in ("tls", "reality") and tls is None:
            return None
        if tls:
            ob["tls"] = tls
        tr = _build_transport(node, allow_xhttp=allow_xhttp)
        if tr:
            ob["transport"] = tr
        return ob

    if node.protocol == "vmess":
        ob = {
            "type": "vmess",
            "tag": tag,
            "server": node.server,
            "server_port": int(node.port),
            "uuid": node.credential,
            "security": str(node.extra.get("scy", "auto") or "auto"),
            "alter_id": int(node.extra.get("aid", 0) or 0),
        }
        tls = _build_tls(node)
        if tls:
            ob["tls"] = tls
        tr = _build_transport(node, allow_xhttp=allow_xhttp)
        if tr:
            ob["transport"] = tr
        return ob

    if node.protocol == "trojan":
        ob = {
            "type": "trojan",
            "tag": tag,
            "server": node.server,
            "server_port": int(node.port),
            "password": node.credential,
        }
        tls = _build_tls(node)
        if tls:
            ob["tls"] = tls
        tr = _build_transport(node, allow_xhttp=allow_xhttp)
        if tr:
            ob["transport"] = tr
        return ob

    if node.protocol == "ss":
        method = str(node.extra.get("method", "")).lower()
        password = str(node.extra.get("password", ""))
        if method not in SINGBOX_SUPPORTED_SS_METHODS or not password:
            return None
        return {
            "type": "shadowsocks",
            "tag": tag,
            "server": node.server,
            "server_port": int(node.port),
            "method": method,
            "password": password,
        }

    if node.protocol == "hysteria2":
        ob = {
            "type": "hysteria2",
            "tag": tag,
            "server": node.server,
            "server_port": int(node.port),
            "password": node.credential,
        }
        tls = _build_tls(node) or {"enabled": True, "insecure": True}
        ob["tls"] = tls
        if node.extra.get("obfs") == "salamander" and node.extra.get("obfs_password"):
            ob["obfs"] = {"type": "salamander", "password": str(node.extra["obfs_password"])}
        return ob

    if node.protocol == "tuic":
        uuid = str(node.extra.get("uuid", ""))
        pwd = str(node.extra.get("password", ""))
        if not uuid:
            return None
        ob = {
            "type": "tuic",
            "tag": tag,
            "server": node.server,
            "server_port": int(node.port),
            "uuid": uuid,
            "password": pwd,
            "congestion_control": str(node.extra.get("congestion_control", "bbr") or "bbr"),
            "udp_relay_mode": str(node.extra.get("udp_relay_mode", "native") or "native"),
        }
        tls = _build_tls(node) or {"enabled": True, "insecure": True}
        ob["tls"] = tls
        return ob

    return None


def calculate_score(res: CheckResult) -> float:
    """Compute node score according to the exact specification formula."""
    score = 0.0
    if res.yt and res.tg and res.tt:
        score += 6000.0
    if res.speed_mbps >= 50.0:
        score += 2500.0
    elif res.speed_mbps >= 25.0:
        score += 1000.0
    if res.yt:
        score += 1500.0
    if res.tg:
        score += 1200.0
    if res.tt:
        score += 1000.0
    if res.ig:
        score += 500.0
    if res.ai:
        score += 500.0
    if res.is_wl:
        score += 800.0
    if res.wl_reason == "WL-RU-BRIDGE":
        score += 1500.0

    # Geo proximity bonus (prefer CIS/Europe over far overseas from Russia)
    cc = (res.country_code or "").upper()
    if cc in RU_NEAR_COUNTRIES:
        score += 3000.0
    elif cc in EU_MID_COUNTRIES:
        score += 1500.0
    elif cc in FAR_OVERSEAS_COUNTRIES:
        score -= 2500.0

    # DPI-resistant protocol bonus
    proto = (res.node.protocol or "").lower()
    sec = (res.node.security or "").lower()
    if proto == "vless" and sec == "reality":
        score += 2500.0
    elif proto in ("hysteria2", "tuic"):
        score += 1200.0
    elif proto == "trojan" or (proto == "vless" and sec == "tls"):
        score += 800.0

    score += res.speed_mbps * 20.0
    score -= res.latency_ms * 1.5
    return round(score, 2)


def rank_and_select(results: list[CheckResult], top_n: int = 99) -> list[CheckResult]:
    """Filter quality & Xray-compatible nodes, cap /24 farm duplicates, and fill 99 servers:
    First 5: lowest-ping YT no-ads; Remaining up to 94: [WL].
    (Prepended with Item #1 all-server Auto-Select balancer in VPS -> 100 items total.)
    """
    eligible: list[CheckResult] = []
    for r in results:
        if not r.alive or not is_dpi_resistant(r.node):
            continue
        cc = (r.country_code or "").strip().upper()
        if cc in BLOCKED_COUNTRIES:
            continue
        if r.latency_ms > 500.0 or r.speed_mbps < 2.0:
            continue
        if not (r.yt or r.tg or r.speed_mbps >= 5.0):
            continue

        r.country_code = cc
        flag, cname = country_flag_and_name(cc)
        if not r.flag or r.flag == "🌐":
            r.flag = flag
        if not r.country_ru:
            r.country_ru = cname
        r.no_ads_yt = cc in NO_ADS_YT_COUNTRIES
        r.is_50_plus = r.speed_mbps >= 50.0
        r.is_1440p_ready = r.speed_mbps >= 25.0 and r.latency_ms <= 250.0
        r.top5_rank = None
        r.yt_rank = None
        r.slot_role = ""
        r.score = calculate_score(r)
        eligible.append(r)

    if not eligible:
        return []

    selected: list[CheckResult] = []
    used_ids: set[int] = set()
    subnet_counts: dict[str, int] = {}

    def can_take_subnet(res: CheckResult, limit: int = 2) -> bool:
        return subnet_counts.get(subnet_24(res.node.server), 0) < limit

    def mark_taken(res: CheckResult) -> None:
        used_ids.add(id(res))
        sub = subnet_24(res.node.server)
        subnet_counts[sub] = subnet_counts.get(sub, 0) + 1

    # 1. Up to 5 YouTube without ads servers sorted strictly by lowest ping first
    yt_strict = [
        r for r in eligible
        if r.no_ads_yt and r.yt and r.latency_ms <= 350.0 and r.speed_mbps >= 5.0
    ]
    yt_strict.sort(key=lambda x: (x.latency_ms, not x.is_wl, -x.speed_mbps))
    yt_chosen: list[CheckResult] = []
    for r in yt_strict:
        if len(yt_chosen) >= 5:
            break
        if can_take_subnet(r, limit=2):
            yt_chosen.append(r)
            mark_taken(r)

    if len(yt_chosen) < 5:
        yt_relaxed = [
            r for r in eligible
            if id(r) not in used_ids and r.no_ads_yt and r.yt
        ]
        yt_relaxed.sort(key=lambda x: (x.latency_ms, -x.speed_mbps))
        for r in yt_relaxed:
            if len(yt_chosen) >= 5:
                break
            if can_take_subnet(r, limit=3):
                yt_chosen.append(r)
                mark_taken(r)

    for idx, r in enumerate(yt_chosen, start=1):
        r.slot_role = "yt_no_ads"
        r.yt_rank = idx
        r.top5_rank = idx
        selected.append(r)

    # 2. Remaining slots up to top_n: strictly [WL] servers (quality >= 5 Mbps, <= 350ms, max 2 per /24)
    wl_pool = [
        r for r in eligible
        if id(r) not in used_ids and r.is_wl and r.latency_ms <= 350.0 and r.speed_mbps >= 5.0
    ]
    wl_pool.sort(key=lambda x: (-x.score, x.latency_ms))
    for r in wl_pool:
        if len(selected) >= top_n:
            break
        if can_take_subnet(r, limit=2):
            r.slot_role = "wl"
            selected.append(r)
            mark_taken(r)

    # 3. Controlled fallback ONLY if fewer than top_n strict [WL] nodes exist (EU/CIS fast nodes only)
    if len(selected) < top_n:
        fallback_pool = [
            r for r in eligible
            if id(r) not in used_ids
            and r.country_code in (RU_NEAR_COUNTRIES | EU_MID_COUNTRIES)
            and r.latency_ms <= 300.0
            and r.speed_mbps >= 5.0
        ]
        fallback_pool.sort(key=lambda x: (-x.score, x.latency_ms))
        for r in fallback_pool:
            if len(selected) >= top_n:
                break
            if can_take_subnet(r, limit=2):
                r.slot_role = "fallback"
                selected.append(r)
                mark_taken(r)

    return selected[:top_n]


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("Unexpected EOF from SOCKS5 socket")
        buf.extend(chunk)
    return bytes(buf)


def _decode_chunked_http(data: bytes) -> bytes:
    out = bytearray()
    pos = 0
    while pos < len(data):
        crlf = data.find(b"\r\n", pos)
        if crlf == -1:
            break
        size_line = data[pos:crlf].split(b";", 1)[0].strip()
        try:
            chunk_size = int(size_line, 16)
        except ValueError:
            break
        if chunk_size == 0:
            break
        start = crlf + 2
        end = start + chunk_size
        out.extend(data[start:end])
        pos = end + 2
    return bytes(out)


def _socks5_http_get_stdlib(
    socks_port: int, url: str, timeout: float = 5.0, max_bytes: int | None = None
) -> tuple[int, bytes, float]:
    """Pure-stdlib RFC 1928 SOCKS5 (remote DNS) + HTTP/1.1 GET helper."""
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    t0 = time.perf_counter()
    raw_sock = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout)
    raw_sock.settimeout(timeout)
    sock: socket.socket = raw_sock
    try:
        # SOCKS5 greeting (no-auth)
        raw_sock.sendall(b"\x05\x01\x00")
        if _recv_exact(raw_sock, 2) != b"\x05\x00":
            raise ConnectionError("SOCKS5 auth failed")

        # SOCKS5 CONNECT with domain name (ATYP=0x03)
        host_b = host.encode("idna")
        req = b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + struct.pack("!H", port)
        raw_sock.sendall(req)
        hdr = _recv_exact(raw_sock, 4)
        if hdr[1] != 0x00:
            raise ConnectionError(f"SOCKS5 connect error: {hdr[1]}")
        atyp = hdr[3]
        if atyp == 0x01:
            _recv_exact(raw_sock, 4 + 2)
        elif atyp == 0x03:
            alen = _recv_exact(raw_sock, 1)[0]
            _recv_exact(raw_sock, alen + 2)
        elif atyp == 0x04:
            _recv_exact(raw_sock, 16 + 2)

        if scheme == "https":
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(raw_sock, server_hostname=host)
            sock.settimeout(timeout)

        http_req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: {_HTTP_UA}\r\n"
            f"Accept: */*\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        sock.sendall(http_req)

        buf = bytearray()
        header_end = -1
        cap = (max_bytes + 8192) if max_bytes else 512_000
        while len(buf) < cap:
            try:
                chunk = sock.recv(16384)
            except socket.timeout:
                break
            if not chunk:
                break
            buf.extend(chunk)
            if header_end == -1:
                idx = buf.find(b"\r\n\r\n")
                if idx != -1:
                    header_end = idx
            if max_bytes and header_end != -1 and (len(buf) - header_end - 4) >= max_bytes:
                break

        elapsed = max(time.perf_counter() - t0, 0.001)
        if header_end == -1:
            raise ConnectionError("Incomplete HTTP response")

        head_bytes = bytes(buf[:header_end])
        body = bytes(buf[header_end + 4 :])
        head_lines = head_bytes.decode("latin1", errors="ignore").splitlines()
        status_code = int(head_lines[0].split()[1]) if head_lines and len(head_lines[0].split()) >= 2 else 0
        if "transfer-encoding: chunked" in head_bytes.decode("latin1", errors="ignore").lower():
            decoded = _decode_chunked_http(body)
            if decoded:
                body = decoded
        if max_bytes:
            body = body[:max_bytes]
        return status_code, body, elapsed
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _socks5_http_get(
    socks_port: int, url: str, timeout: float = 5.0, max_bytes: int | None = None
) -> tuple[int, bytes, float]:
    """Perform HTTP/HTTPS GET over local sing-box SOCKS5 port."""
    if HAS_PYSOCKS:
        proxies = {
            "http": f"socks5h://127.0.0.1:{socks_port}",
            "https": f"socks5h://127.0.0.1:{socks_port}",
        }
        t0 = time.perf_counter()
        if max_bytes:
            r = requests.get(
                url,
                proxies=proxies,
                timeout=timeout,
                stream=True,
                headers={"User-Agent": _HTTP_UA},
                allow_redirects=False,
            )
            chunks = bytearray()
            try:
                for chunk in r.iter_content(chunk_size=32768):
                    if chunk:
                        chunks.extend(chunk)
                        if len(chunks) >= max_bytes:
                            break
            finally:
                r.close()
            elapsed = max(time.perf_counter() - t0, 0.001)
            return r.status_code, bytes(chunks[:max_bytes]), elapsed

        r = requests.get(
            url,
            proxies=proxies,
            timeout=timeout,
            headers={"User-Agent": _HTTP_UA},
            allow_redirects=False,
        )
        elapsed = max(time.perf_counter() - t0, 0.001)
        return r.status_code, r.content[:262144], elapsed

    return _socks5_http_get_stdlib(socks_port, url, timeout=timeout, max_bytes=max_bytes)


def _lookup_ip_api(ip: str) -> dict[str, str]:
    if not ip:
        return {}
    with _IP_API_LOCK:
        if ip in _IP_API_CACHE:
            return _IP_API_CACHE[ip]
    info: dict[str, str] = {}
    try:
        resp = requests.get(
            f"http://ip-api.com/json/{ip}?fields=status,countryCode,country,regionName,city,isp,org,as&lang=ru",
            timeout=3.0,
        )
        if resp.status_code == 200:
            data = resp.json()
            if data.get("status") == "success":
                info = {
                    "country_code": str(data.get("countryCode", "")).upper(),
                    "country": str(data.get("country", "")),
                    "city": str(data.get("city") or data.get("regionName") or ""),
                    "org": " ".join(
                        str(data.get(k, "")) for k in ("isp", "org", "as") if data.get(k)
                    ).strip(),
                }
    except Exception:
        pass
    with _IP_API_LOCK:
        _IP_API_CACHE[ip] = info
    return info


def _find_free_ports(count: int) -> list[int]:
    ports: list[int] = []
    sockets: list[socket.socket] = []
    try:
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            ports.append(s.getsockname()[1])
            sockets.append(s)
    finally:
        for s in sockets:
            s.close()
    return ports


async def _tcp_precheck(nodes: list[ProxyNode], timeout_sec: float = 2.0, max_wall: float = 8.0) -> list[ProxyNode]:
    """Fast async TCP reachability pre-filter to drop unreachable hosts before sing-box."""
    sem = asyncio.Semaphore(200)
    loop = asyncio.get_running_loop()

    async def probe(n: ProxyNode) -> ProxyNode | None:
        async with sem:
            try:
                fut = asyncio.open_connection(n.server, int(n.port))
                reader, writer = await asyncio.wait_for(fut, timeout=timeout_sec)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                return n
            except Exception:
                return None

    tasks = [asyncio.create_task(probe(n)) for n in nodes]
    reachable: list[ProxyNode] = []
    try:
        done, pending = await asyncio.wait(tasks, timeout=max_wall)
        for t in done:
            res = t.result()
            if res is not None:
                reachable.append(res)
        for t in pending:
            t.cancel()
    except Exception:
        for t in tasks:
            t.cancel()
    return reachable


def _check_single_port(
    node: ProxyNode,
    socks_port: int,
    wl_checker: WhitelistChecker,
    deadline: float,
) -> CheckResult:
    res = CheckResult(node=node)
    if time.monotonic() >= deadline:
        return res

    # 1. Geo + latency via cloudflare.com/cdn-cgi/trace
    try:
        rem = max(1.0, min(4.5, deadline - time.monotonic()))
        t0 = time.perf_counter()
        status, body, _ = _socks5_http_get(socks_port, "https://www.cloudflare.com/cdn-cgi/trace", timeout=rem)
        lat_ms = (time.perf_counter() - t0) * 1000.0
        if status != 200:
            return res
        trace_kv: dict[str, str] = {}
        for line in body.decode("utf-8", errors="ignore").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                trace_kv[k.strip()] = v.strip()
        cc = trace_kv.get("loc", "").upper()
        exit_ip = trace_kv.get("ip", "")
        if not cc or cc in BLOCKED_COUNTRIES:
            return res
        res.alive = True
        res.latency_ms = round(lat_ms, 1)
        res.country_code = cc
        res.exit_ip = exit_ip
        res.flag, res.country_ru = country_flag_and_name(cc)
        res.no_ads_yt = cc in NO_ADS_YT_COUNTRIES
    except Exception:
        return res

    # Enrich city & org via cached ip-api.com
    ip_info = _lookup_ip_api(res.exit_ip)
    if ip_info:
        res.city_ru = ip_info.get("city", "")
        res.isp_org = ip_info.get("org", "")
        if ip_info.get("country") and len(ip_info["country"]) > 1:
            res.country_ru = ip_info["country"]

    # 2. Check 5 services in strict priority: YouTube -> Telegram -> TikTok -> Instagram -> AI
    def ok_http(url: str, bad_codes: tuple[int, ...] = (403, 429, 451), body_reject: str = "") -> bool:
        if time.monotonic() >= deadline:
            return False
        try:
            rem_t = max(1.0, min(4.0, deadline - time.monotonic()))
            code, b, _ = _socks5_http_get(socks_port, url, timeout=rem_t)
            if code in (0,) or code >= 500 or code in bad_codes:
                return False
            if body_reject and body_reject in b.decode("utf-8", errors="ignore"):
                return False
            return code in (200, 204, 301, 302, 303, 307, 308)
        except Exception:
            return False

    # 2.1 YouTube + ytimg CDN + Google real web-load gate
    yt_main = ok_http("https://www.youtube.com/generate_204", bad_codes=(403, 429), body_reject="g-recaptcha")
    google_ok = ok_http("https://www.google.com/generate_204", bad_codes=(403, 429))
    if not (yt_main or google_ok):
        res.alive = False
        return res

    yt_cdn = False
    if yt_main and time.monotonic() < deadline:
        try:
            rem_t = max(1.0, min(4.0, deadline - time.monotonic()))
            code, b, _ = _socks5_http_get(
                socks_port, "https://i.ytimg.com/vi/dQw4w9WgXcQ/mqdefault.jpg", timeout=rem_t
            )
            yt_cdn = code == 200 and len(b) > 1000
        except Exception:
            yt_cdn = False
    res.yt = yt_main and yt_cdn

    # 2.2 Telegram
    res.tg = ok_http("https://telegram.org/", bad_codes=(403, 429))

    # 2.3 TikTok
    res.tt = ok_http("https://www.tiktok.com/", bad_codes=(403, 451))

    # 2.4 Instagram
    res.ig = ok_http("https://www.instagram.com/", bad_codes=(403, 429))

    # 2.5 AI (Gemini API endpoint check for FAILED_PRECONDITION)
    res.ai = ok_http(
        "https://generativelanguage.googleapis.com/$discovery/rest?version=v1beta",
        bad_codes=(403, 429),
        body_reject="FAILED_PRECONDITION",
    )

    # 3. Real download speed test (1.5-2 MB)
    if time.monotonic() < deadline:
        speed_mbps = 0.0
        try:
            rem_t = max(1.5, min(6.0, deadline - time.monotonic()))
            code, data, elapsed = _socks5_http_get(
                socks_port,
                "https://speed.cloudflare.com/__down?bytes=2000000",
                timeout=rem_t,
                max_bytes=2_000_000,
            )
            if code == 200 and len(data) >= 100_000:
                speed_mbps = (len(data) * 8.0) / (elapsed * 1_000_000.0)
        except Exception:
            pass

        if speed_mbps <= 0.0 and time.monotonic() < deadline:
            try:
                total_bytes = 0
                t_start = time.perf_counter()
                for _ in range(8):
                    if total_bytes >= 1_500_000 or time.monotonic() >= deadline:
                        break
                    rem_t = max(1.0, min(4.0, deadline - time.monotonic()))
                    code, data, _ = _socks5_http_get(
                        socks_port,
                        "https://i.ytimg.com/vi/aqz-KE-bpKQ/maxresdefault.jpg",
                        timeout=rem_t,
                        max_bytes=500_000,
                    )
                    if code == 200 and len(data) > 10_000:
                        total_bytes += len(data)
                    else:
                        break
                elapsed = max(time.perf_counter() - t_start, 0.001)
                if total_bytes > 50_000:
                    speed_mbps = (total_bytes * 8.0) / (elapsed * 1_000_000.0)
            except Exception:
                pass

        res.speed_mbps = round(speed_mbps, 2)

    # Reject completely dead/stalled nodes (< 2 Mbps or > 500 ms)
    if res.latency_ms > 500.0 or res.speed_mbps < 2.0:
        res.alive = False
        return res

    res.is_50_plus = res.speed_mbps >= 50.0
    res.is_1440p_ready = res.speed_mbps >= 25.0 and res.latency_ms <= 250.0

    # 4. Multi-factor [WL] verification (incl. entry IP / RU bridge check)
    entry_ip = wl_checker._resolve_host(node.server)
    entry_info = _lookup_ip_api(entry_ip) if entry_ip else {}
    is_wl, wl_reason = wl_checker.check_node(
        node,
        exit_org=res.isp_org,
        server_ip=entry_ip,
        run_handshake=True,
        entry_country=entry_info.get("country_code", ""),
        entry_org=entry_info.get("org", ""),
    )
    res.is_wl = is_wl
    res.wl_reason = wl_reason
    res.score = calculate_score(res)
    return res


def _run_xray_batch(
    xray_bin: Path,
    batch: list[ProxyNode],
    wl_checker: WhitelistChecker,
    deadline: float,
) -> list[CheckResult]:
    """Run one Xray-core SOCKS5 batch; if config test fails on a bad node, split and isolate."""
    if not batch or time.monotonic() >= deadline:
        return []

    inbounds: list[dict[str, Any]] = []
    outbounds: list[dict[str, Any]] = []
    rules: list[dict[str, Any]] = []
    active_pairs: list[tuple[ProxyNode, int]] = []

    ports = _find_free_ports(len(batch))
    for idx, (node, port) in enumerate(zip(batch, ports)):
        ob_tag = f"p_{idx}"
        in_tag = f"in_{idx}"
        ob = node_to_xray_outbound(node, ob_tag)
        if ob is None:
            continue
        inbounds.append(
            {
                "tag": in_tag,
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
            }
        )
        outbounds.append(ob)
        rules.append({"type": "field", "inboundTag": [in_tag], "outboundTag": ob_tag})
        active_pairs.append((node, port))

    if not active_pairs:
        return []

    outbounds.append({"tag": "direct", "protocol": "freedom"})
    cfg = {
        "log": {"loglevel": "none"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }

    tmp_fd, tmp_name = tempfile.mkstemp(prefix="xray_chk_", suffix=".json")
    os.close(tmp_fd)
    Path(tmp_name).write_text(json.dumps(cfg), encoding="utf-8")

    # Validate batch with xray -test before spawning daemon
    try:
        tst = subprocess.run(
            [str(xray_bin), "run", "-test", "-config", tmp_name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        if tst.returncode != 0:
            Path(tmp_name).unlink(missing_ok=True)
            if len(batch) <= 1:
                return []
            mid = len(batch) // 2
            return _run_xray_batch(xray_bin, batch[:mid], wl_checker, deadline) + _run_xray_batch(
                xray_bin, batch[mid:], wl_checker, deadline
            )
    except Exception:
        Path(tmp_name).unlink(missing_ok=True)
        return []

    results: list[CheckResult] = []
    proc: subprocess.Popen[bytes] | None = None
    try:
        proc = subprocess.Popen(
            [str(xray_bin), "run", "-config", tmp_name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        wait_until = min(deadline, time.monotonic() + 3.0)
        first_port = active_pairs[0][1]
        while time.monotonic() < wait_until:
            if proc.poll() is not None:
                break
            try:
                with socket.create_connection(("127.0.0.1", first_port), timeout=0.15):
                    break
            except Exception:
                time.sleep(0.08)

        if proc.poll() is not None:
            return []

        with ThreadPoolExecutor(max_workers=len(active_pairs)) as ex:
            futs = {
                ex.submit(_check_single_port, n, p, wl_checker, deadline): n
                for n, p in active_pairs
            }
            rem_batch = max(1.0, deadline - time.monotonic() + 1.0)
            for fut in as_completed(futs, timeout=rem_batch):
                try:
                    r = fut.result()
                    if r.alive:
                        results.append(r)
                except Exception:
                    pass
    except Exception:
        pass
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except Exception:
                proc.kill()
        Path(tmp_name).unlink(missing_ok=True)

    return results


def check_nodes(
    nodes: list[ProxyNode],
    wl_checker: WhitelistChecker,
    max_keys: int = 4500,
    workers: int = 120,
    timeout_sec: int = 720,
    bin_dir: Path | None = None,
) -> list[CheckResult]:
    """Run real Xray-core multi-threaded checks up to max_keys within hard timeout_sec."""
    if not nodes:
        return []

    deadline = time.monotonic() + max(5, timeout_sec)
    pool = [n for n in nodes[:max_keys] if is_dpi_resistant(n)]
    if not pool:
        return []

    precheck_wall = min(8.0, max(2.0, timeout_sec * 0.25))
    try:
        reachable = asyncio.run(_tcp_precheck(pool, timeout_sec=min(2.0, precheck_wall), max_wall=precheck_wall))
    except Exception:
        reachable = pool

    if not reachable or time.monotonic() >= deadline:
        return []

    rem_dl = max(5.0, min(45.0, deadline - time.monotonic()))
    xray_bin = ensure_xray_binary(bin_dir or Path("bin"), dl_timeout=rem_dl)
    batch_size = max(1, min(workers, 120))
    results: list[CheckResult] = []

    for start in range(0, len(reachable), batch_size):
        if time.monotonic() >= deadline:
            break
        batch = reachable[start : start + batch_size]
        results.extend(_run_xray_batch(xray_bin, batch, wl_checker, deadline))

    return results
