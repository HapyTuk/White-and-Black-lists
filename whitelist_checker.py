"""Whitelist ([WL]) SNI/CDN verifier with live RU allow-list and SNI auto-loading."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import ssl
from typing import Iterable

import aiohttp

from scraper import ProxyNode
from sources_discovery import USER_AGENT, raw_to_jsdelivr

TRUSTED_SNI_DOMAINS: set[str] = {
    "vk.com",
    "eh.vk.com",
    "api.vk.com",
    "max.vk.com",
    "vk.me",
    "vkuser.net",
    "userapi.com",
    "mycdn.me",
    "yandex.ru",
    "ya.ru",
    "yandex.net",
    "yastatic.net",
    "mail.ru",
    "ok.ru",
    "ozon.ru",
    "st.ozone.ru",
    "wildberries.ru",
    "wb.ru",
    "sberbank.ru",
    "sber.ru",
    "tinkoff.ru",
    "tbank.ru",
    "gosuslugi.ru",
    "mos.ru",
    "avito.ru",
    "kinopoisk.ru",
    "rutube.ru",
    "dzen.ru",
    "max.ru",
    "2gis.ru",
    "alfabank.ru",
    "vtb.ru",
    "pochta.ru",
    "rzd.ru",
    "mts.ru",
    "megafon.ru",
    "beeline.ru",
    "tele2.ru",
    "t2.ru",
    "rostelecom.ru",
    "rt.ru",
    "dns-shop.ru",
    "citilink.ru",
    "mvideo.ru",
    "hh.ru",
    "habr.com",
    "rbc.ru",
    "lenta.ru",
    "ria.ru",
    "tass.ru",
    "rambler.ru",
    "gismeteo.ru",
    "nalog.ru",
    "emias.info",
    "2ip.ru",
    "kp.ru",
    "championat.com",
    "banki.ru",
    "cdek.ru",
    "lamoda.ru",
    "magnit.ru",
    "x5.ru",
    "kion.ru",
    "ivi.ru",
    "okko.tv",
    "wink.ru",
    "start.ru",
    "premier.one",
}

RU_BRIDGE_ORG_KEYWORDS: tuple[str, ...] = (
    "yandex",
    "vk ",
    "vkontakte",
    "mail.ru",
    "selectel",
    "mts",
    "megafon",
    "beeline",
    "vimpelcom",
    "rostelecom",
    "timeweb",
    "firstvds",
    "reg.ru",
    "aeza",
    "t2 ",
    "tele2",
)

TRUSTED_CDN_KEYWORDS: tuple[str, ...] = (
    "yandex",
    "vk cloud",
    "vkontakte",
    "mail.ru",
    "selectel",
    "mts",
    "megafon",
    "beeline",
    "vimpelcom",
    "rostelecom",
    "timeweb",
    "firstvds",
    "reg.ru",
    "aeza",
    "g-core",
    "gcore",
    "cloudflare",
)

# Built-in baseline CIDRs for Cloudflare / Yandex / VK / Selectel
BUILTIN_CDN_CIDRS: tuple[str, ...] = (
    # Cloudflare
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "162.158.0.0/15",
    "108.162.192.0/18",
    "141.101.64.0/18",
    "188.114.96.0/20",
    "190.93.240.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "131.0.72.0/22",
    "173.245.48.0/20",
    # Yandex Cloud
    "51.250.0.0/16",
    "84.201.128.0/18",
    "130.193.32.0/19",
    "158.160.0.0/16",
    "178.154.192.0/18",
    # VK Cloud / Mail.ru
    "95.163.248.0/22",
    "185.241.192.0/22",
    "217.16.16.0/20",
    # Selectel
    "188.93.16.0/21",
    "95.213.192.0/18",
    "178.248.232.0/21",
)

REMOTE_WHITELIST_SOURCES: list[str] = [
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile-2.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Cable.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-SNI-RU-all.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-checked.txt",
    "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Russia/inside-raw.lst",
]

_SNI_PARAM_RE = re.compile(r"[?&]sni=([^&#\s]+)", re.IGNORECASE)
_DOMAIN_LINE_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{1,63})+$", re.IGNORECASE)
_CIDR_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b")


class WhitelistChecker:
    """Multi-factor [WL] validator using trusted SNI, TLS/Reality handshake, and CDN/ASN/CIDR."""

    def __init__(self) -> None:
        self.trusted_domains: set[str] = set(TRUSTED_SNI_DOMAINS)
        self.trusted_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for cidr in BUILTIN_CDN_CIDRS:
            self._add_cidr(cidr)
        self._ip_cache: dict[str, str] = {}

    def _add_cidr(self, cidr: str) -> None:
        try:
            net = ipaddress.ip_network(cidr.strip(), strict=False)
            self.trusted_networks.append(net)
        except ValueError:
            pass

    def ingest_remote_text(self, url: str, text: str) -> None:
        """Parse SNI domains, allow-list domains, or CIDRs from downloaded whitelist files."""
        if not text:
            return
        # Extract SNIs from VLESS/Trojan URIs (igareck/vpn-configs-for-russia)
        for sni in _SNI_PARAM_RE.findall(text):
            d = sni.strip().lower()
            if _DOMAIN_LINE_RE.match(d):
                self.trusted_domains.add(d)

        # Extract CIDRs (WHITE-CIDR-RU-checked, etc.)
        if "cidr" in url.lower() or "/" in text[:500]:
            for cidr in _CIDR_RE.findall(text):
                self._add_cidr(cidr)

        # Extract plain domain lines (Re-filter-lists / itdoginfo)
        for line in text.splitlines():
            clean = line.strip().lower()
            if not clean or clean.startswith(("#", "!", "//")):
                continue
            if "://" in clean or " " in clean or "/" in clean:
                continue
            if clean.startswith("domain:"):
                clean = clean.split(":", 1)[1].strip()
            if _DOMAIN_LINE_RE.match(clean):
                self.trusted_domains.add(clean)

    async def load_remote_lists(self, timeout_sec: float = 6.0) -> dict[str, int]:
        """Download fresh whitelist SNIs, domains, and CIDRs concurrently before checking."""
        loaded_files = 0
        connector = aiohttp.TCPConnector(limit=15, ssl=False)

        async def fetch_one(session: aiohttp.ClientSession, url: str) -> tuple[str, str] | None:
            candidates = [url]
            mirror = raw_to_jsdelivr(url)
            if mirror:
                candidates.append(mirror)
            for target in candidates:
                try:
                    async with session.get(
                        target,
                        headers={"User-Agent": USER_AGENT},
                        timeout=aiohttp.ClientTimeout(total=timeout_sec),
                    ) as resp:
                        if resp.status == 200:
                            text = await resp.text(errors="ignore")
                            return url, text
                except Exception:
                    continue
            return None

        async with aiohttp.ClientSession(connector=connector) as session:
            results = await asyncio.gather(*(fetch_one(session, u) for u in REMOTE_WHITELIST_SOURCES))
            for item in results:
                if item is not None:
                    url, text = item
                    self.ingest_remote_text(url, text)
                    loaded_files += 1

        return {
            "loaded_files": loaded_files,
            "trusted_domains": len(self.trusted_domains),
            "trusted_networks": len(self.trusted_networks),
        }

    def is_trusted_sni(self, sni: str) -> bool:
        """Check whether SNI matches an allowed domain or subdomain."""
        clean = (sni or "").strip().lower().rstrip(".")
        if not clean:
            return False
        if clean in self.trusted_domains:
            return True
        parts = clean.split(".")
        for i in range(1, len(parts) - 1):
            parent = ".".join(parts[i:])
            if parent in self.trusted_domains:
                return True
        return False

    def is_trusted_cdn_org(self, org_or_asn: str) -> bool:
        """Check whether ASN/Org belongs to an allowed cloud or CDN provider."""
        text = (org_or_asn or "").lower()
        if not text:
            return False
        return any(kw in text for kw in TRUSTED_CDN_KEYWORDS)

    def is_trusted_ip(self, ip_or_host: str) -> bool:
        """Check if IP (or resolved hostname) lies inside a trusted CDN/whitelist CIDR."""
        ip_str = self._resolve_host(ip_or_host)
        if not ip_str:
            return False
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        return any(ip_obj in net for net in self.trusted_networks)

    def _resolve_host(self, host: str) -> str:
        clean = (host or "").strip().strip("[]")
        if not clean:
            return ""
        try:
            ipaddress.ip_address(clean)
            return clean
        except ValueError:
            pass
        if clean in self._ip_cache:
            return self._ip_cache[clean]
        try:
            resolved = socket.gethostbyname(clean)
            self._ip_cache[clean] = resolved
            return resolved
        except Exception:
            self._ip_cache[clean] = ""
            return ""

    def verify_tls_handshake(self, server: str, port: int, sni: str, timeout: float = 3.0) -> bool:
        """Perform real TCP + TLS/Reality handshake against server:port with server_hostname=sni."""
        if not server or not port or not sni:
            return False
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((server, int(port)), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=sni):
                    return True
        except Exception:
            return False

    def check_node(
        self,
        node: ProxyNode,
        exit_org: str = "",
        server_ip: str = "",
        run_handshake: bool = True,
        entry_country: str = "",
        entry_org: str = "",
    ) -> tuple[bool, str]:
        """Multi-factor [WL] check: RU bridge, trusted SNI + TLS/Reality handshake, or CDN/ASN/CIDR."""
        entry_cc = (entry_country or "").strip().upper()
        entry_org_l = (entry_org or "").lower()
        if entry_cc == "RU" or any(kw in entry_org_l for kw in RU_BRIDGE_ORG_KEYWORDS):
            return True, "WL-RU-BRIDGE"

        uses_tls_or_reality = (
            node.security in ("reality", "tls")
            or node.protocol in ("trojan", "hysteria2", "tuic")
        )
        sni_ok = False
        if uses_tls_or_reality and self.is_trusted_sni(node.sni):
            if run_handshake:
                sni_ok = self.verify_tls_handshake(node.server, node.port, node.sni, timeout=2.5)
            else:
                sni_ok = True

        target_ip = server_ip or node.server
        cdn_ok = self.is_trusted_cdn_org(exit_org) or self.is_trusted_ip(target_ip)

        if sni_ok and cdn_ok:
            return True, "WL-SNI+CDN"
        if sni_ok:
            return True, "WL-SNI"
        if cdn_ok:
            return True, "WL-CDN"
        return False, ""


def format_wl_badge(is_wl: bool, wl_reason: str = "") -> str:
    """Render human-readable [WL-РФ Мост] / [WL-SNI] / [WL-CDN] badge."""
    if not is_wl:
        return ""
    if wl_reason == "WL-RU-BRIDGE":
        return "[WL-РФ Мост]"
    if wl_reason == "WL-SNI+CDN":
        return "[WL-SNI·CDN]"
    if wl_reason == "WL-SNI":
        return "[WL-SNI]"
    if wl_reason == "WL-CDN":
        return "[WL-CDN]"
    return "[WL]"
