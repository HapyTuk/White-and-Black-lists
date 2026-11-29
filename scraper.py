"""Universal subscription scraper, recursive decoder, and normalizer."""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlparse

import aiohttp

try:
    import yaml
except ImportError:
    yaml = None

from sources_discovery import USER_AGENT, raw_to_jsdelivr

SUPPORTED_SCHEMES = ("vless", "vmess", "trojan", "ss", "hy2", "hysteria2", "tuic")
_URI_RE = re.compile(
    r"(?:vless|vmess|trojan|ss|hy2|hysteria2|tuic)://[^\s<>\"'`]+",
    re.IGNORECASE,
)


@dataclass
class ProxyNode:
    """Normalized proxy server representation."""

    raw_uri: str
    protocol: str
    server: str
    port: int
    credential: str
    sni: str = ""
    pbk: str = ""
    sid: str = ""
    fp: str = ""
    flow: str = ""
    security: str = ""
    transport: str = "tcp"
    path: str = ""
    host: str = ""
    service_name: str = ""
    alpn: str = ""
    extra: dict[str, Any] = field(default_factory=dict)
    original_name: str = ""
    from_existing_vps: bool = False

    def dedup_key(self) -> tuple[str, str, int, str, str, str]:
        """Deduplication key: (protocol, server, port, credential, sni, pbk)."""
        return (
            self.protocol.lower(),
            self.server.lower().strip("[]"),
            int(self.port),
            self.credential,
            self.sni.lower(),
            self.pbk,
        )

    def to_uri(self, tag_name: str | None = None) -> str:
        """Render normalized URI with updated display name."""
        label = tag_name if tag_name is not None else (self.original_name or f"{self.server}:{self.port}")
        if self.protocol == "vmess" and self.raw_uri.lower().startswith("vmess://"):
            payload = _decode_vmess_json(self.raw_uri[8:])
            if payload is not None:
                payload["ps"] = label
                encoded = base64.b64encode(
                    json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                ).decode("ascii")
                return f"vmess://{encoded}"

        base = self.raw_uri.split("#", 1)[0]
        return f"{base}#{quote(label, safe='')}"


def _b64_decode_bytes(text: str) -> bytes | None:
    s = re.sub(r"\s+", "", text.strip())
    if len(s) < 8:
        return None
    s = s.replace("-", "+").replace("_", "/")
    pad = (-len(s)) % 4
    s += "=" * pad
    try:
        return base64.b64decode(s, validate=True)
    except Exception:
        try:
            return base64.b64decode(s, validate=False)
        except Exception:
            return None


def _b64_decode_text(text: str) -> str | None:
    raw = _b64_decode_bytes(text)
    if not raw:
        return None
    try:
        decoded = raw.decode("utf-8", errors="ignore")
        if any(ch.isprintable() or ch in "\r\n\t" for ch in decoded):
            return decoded
    except Exception:
        return None
    return None


def _decode_vmess_json(b64_part: str) -> dict[str, Any] | None:
    text = _b64_decode_text(b64_part.split("#", 1)[0])
    if not text:
        return None
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def is_private_or_invalid_host(host: str) -> bool:
    """Reject empty, localhost, .local/.internal, and private/reserved IPs."""
    if not host:
        return True
    h = host.strip().strip("[]").lower()
    if not h or " " in h or len(h) > 253:
        return True
    if h in {"localhost", "localhost.localdomain", "0.0.0.0"} or h.endswith((".local", ".internal", ".lan")):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        # Domain name must contain at least one dot and valid chars
        if "." not in h:
            return True
        return not bool(re.match(r"^[a-z0-9.-]+$", h))


def _clash_proxy_to_uri(p: dict[str, Any]) -> str | None:
    ptype = str(p.get("type", "")).lower()
    server = p.get("server")
    port = p.get("port")
    name = str(p.get("name", ""))
    if not server or not port:
        return None

    if ptype == "vless" and p.get("uuid"):
        params: dict[str, str] = {}
        net = str(p.get("network", "tcp")).lower()
        params["type"] = net
        if p.get("tls"):
            params["security"] = "reality" if p.get("reality-opts") else "tls"
        if p.get("servername"):
            params["sni"] = str(p["servername"])
        if p.get("flow"):
            params["flow"] = str(p["flow"])
        if p.get("client-fingerprint"):
            params["fp"] = str(p["client-fingerprint"])
        ro = p.get("reality-opts") or {}
        if isinstance(ro, dict):
            if ro.get("public-key"):
                params["pbk"] = str(ro["public-key"])
                params["security"] = "reality"
            if ro.get("short-id"):
                params["sid"] = str(ro["short-id"])
        ws = p.get("ws-opts") or {}
        if isinstance(ws, dict):
            if ws.get("path"):
                params["path"] = str(ws["path"])
            hdr = ws.get("headers") or {}
            if isinstance(hdr, dict) and hdr.get("Host"):
                params["host"] = str(hdr["Host"])
        qs = "&".join(f"{k}={quote(v, safe='')}" for k, v in params.items() if v)
        return f"vless://{p['uuid']}@{server}:{port}?{qs}#{quote(name, safe='')}"

    if ptype == "vmess" and p.get("uuid"):
        ws = p.get("ws-opts") or {}
        hdr = ws.get("headers") or {} if isinstance(ws, dict) else {}
        vm_obj = {
            "v": "2",
            "ps": name,
            "add": str(server),
            "port": int(port),
            "id": str(p["uuid"]),
            "aid": int(p.get("alterId", 0)),
            "scy": str(p.get("cipher", "auto")),
            "net": str(p.get("network", "tcp")),
            "type": "none",
            "host": str(hdr.get("Host", p.get("servername", ""))),
            "path": str(ws.get("path", "")) if isinstance(ws, dict) else "",
            "tls": "tls" if p.get("tls") else "",
            "sni": str(p.get("servername", "")),
        }
        b64 = base64.b64encode(json.dumps(vm_obj, ensure_ascii=False).encode("utf-8")).decode("ascii")
        return f"vmess://{b64}"

    if ptype == "trojan" and p.get("password"):
        params = {}
        if p.get("sni"):
            params["sni"] = str(p["sni"])
        if p.get("network"):
            params["type"] = str(p["network"])
        qs = "&".join(f"{k}={quote(v, safe='')}" for k, v in params.items() if v)
        qpart = f"?{qs}" if qs else ""
        return f"trojan://{quote(str(p['password']), safe='')}@{server}:{port}{qpart}#{quote(name, safe='')}"

    if ptype == "ss" and p.get("cipher") and p.get("password"):
        cred = base64.urlsafe_b64encode(f"{p['cipher']}:{p['password']}".encode("utf-8")).decode("ascii").rstrip("=")
        return f"ss://{cred}@{server}:{port}#{quote(name, safe='')}"

    if ptype in ("hysteria2", "hy2") and p.get("password"):
        params = {}
        if p.get("sni"):
            params["sni"] = str(p["sni"])
        if p.get("obfs"):
            params["obfs"] = str(p["obfs"])
        if p.get("obfs-password"):
            params["obfs-password"] = str(p["obfs-password"])
        qs = "&".join(f"{k}={quote(v, safe='')}" for k, v in params.items() if v)
        qpart = f"?{qs}" if qs else ""
        return f"hy2://{quote(str(p['password']), safe='')}@{server}:{port}{qpart}#{quote(name, safe='')}"

    if ptype == "tuic" and p.get("uuid") and p.get("password"):
        params = {}
        if p.get("sni"):
            params["sni"] = str(p["sni"])
        if p.get("congestion-controller"):
            params["congestion_control"] = str(p["congestion-controller"])
        qs = "&".join(f"{k}={quote(v, safe='')}" for k, v in params.items() if v)
        qpart = f"?{qs}" if qs else ""
        return f"tuic://{p['uuid']}:{quote(str(p['password']), safe='')}@{server}:{port}{qpart}#{quote(name, safe='')}"

    return None


def _singbox_outbound_to_uri(ob: dict[str, Any]) -> str | None:
    otype = str(ob.get("type", "")).lower()
    server = ob.get("server")
    port = ob.get("server_port") or ob.get("port")
    tag = str(ob.get("tag", ""))
    if not server or not port:
        return None

    tls = ob.get("tls") or {}
    sni = tls.get("server_name", "") if isinstance(tls, dict) else ""
    reality = tls.get("reality") or {} if isinstance(tls, dict) else {}
    utls = tls.get("utls") or {} if isinstance(tls, dict) else {}
    transport = ob.get("transport") or {}
    net = str(transport.get("type", "tcp")).lower() if isinstance(transport, dict) else "tcp"

    if otype == "vless" and ob.get("uuid"):
        params: dict[str, str] = {"type": net}
        if reality.get("enabled"):
            params["security"] = "reality"
            if reality.get("public_key"):
                params["pbk"] = str(reality["public_key"])
            if reality.get("short_id"):
                params["sid"] = str(reality["short_id"])
        elif tls.get("enabled"):
            params["security"] = "tls"
        if sni:
            params["sni"] = str(sni)
        if utls.get("fingerprint"):
            params["fp"] = str(utls["fingerprint"])
        if ob.get("flow"):
            params["flow"] = str(ob["flow"])
        if isinstance(transport, dict):
            if transport.get("path"):
                params["path"] = str(transport["path"])
            if transport.get("service_name"):
                params["serviceName"] = str(transport["service_name"])
        qs = "&".join(f"{k}={quote(v, safe='')}" for k, v in params.items() if v)
        return f"vless://{ob['uuid']}@{server}:{port}?{qs}#{quote(tag, safe='')}"

    if otype == "vmess" and ob.get("uuid"):
        vm_obj = {
            "v": "2",
            "ps": tag,
            "add": str(server),
            "port": int(port),
            "id": str(ob["uuid"]),
            "aid": int(ob.get("alter_id", 0)),
            "scy": str(ob.get("security", "auto")),
            "net": net,
            "type": "none",
            "path": str(transport.get("path", "")) if isinstance(transport, dict) else "",
            "tls": "tls" if tls.get("enabled") else "",
            "sni": str(sni),
        }
        b64 = base64.b64encode(json.dumps(vm_obj, ensure_ascii=False).encode("utf-8")).decode("ascii")
        return f"vmess://{b64}"

    if otype == "trojan" and ob.get("password"):
        qs = f"?sni={quote(str(sni), safe='')}" if sni else ""
        return f"trojan://{quote(str(ob['password']), safe='')}@{server}:{port}{qs}#{quote(tag, safe='')}"

    if otype == "shadowsocks" and ob.get("method") and ob.get("password"):
        cred = base64.urlsafe_b64encode(f"{ob['method']}:{ob['password']}".encode("utf-8")).decode("ascii").rstrip("=")
        return f"ss://{cred}@{server}:{port}#{quote(tag, safe='')}"

    if otype == "hysteria2" and ob.get("password"):
        qs = f"?sni={quote(str(sni), safe='')}" if sni else ""
        return f"hy2://{quote(str(ob['password']), safe='')}@{server}:{port}{qs}#{quote(tag, safe='')}"

    if otype == "tuic" and ob.get("uuid") and ob.get("password"):
        qs = f"?sni={quote(str(sni), safe='')}" if sni else ""
        return f"tuic://{ob['uuid']}:{quote(str(ob['password']), safe='')}@{server}:{port}{qs}#{quote(tag, safe='')}"

    return None


def _parse_yaml_scalar(val: str) -> Any:
    v = val.strip()
    if (v.startswith('"') and v.endswith('"')) or (v.startswith("'") and v.endswith("'")):
        return v[1:-1]
    low = v.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if re.fullmatch(r"-?\d+", v):
        try:
            return int(v)
        except ValueError:
            return v
    return v


def _parse_flow_dict(inner: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    quote_ch = ""
    for ch in inner:
        if quote_ch:
            cur.append(ch)
            if ch == quote_ch:
                quote_ch = ""
            continue
        if ch in ('"', "'"):
            quote_ch = ch
            cur.append(ch)
        elif ch in "{[":
            depth += 1
            cur.append(ch)
        elif ch in "}]":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())

    for part in parts:
        if ":" not in part:
            continue
        k, v = part.split(":", 1)
        key = str(_parse_yaml_scalar(k))
        v_s = v.strip()
        if v_s.startswith("{") and v_s.endswith("}"):
            out[key] = _parse_flow_dict(v_s[1:-1])
        else:
            out[key] = _parse_yaml_scalar(v_s)
    return out


def _parse_clash_proxies_stdlib(text: str) -> list[dict[str, Any]]:
    """Lightweight stdlib parser for Clash YAML proxies: blocks when PyYAML is absent."""
    proxies: list[dict[str, Any]] = []
    lines = text.splitlines()
    in_proxies = False
    proxies_indent = 0
    current: dict[str, Any] | None = None
    sub_stack: list[tuple[int, dict[str, Any]]] = []

    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if not in_proxies:
            if re.match(r"^proxies\s*:\s*$", stripped):
                in_proxies = True
                proxies_indent = indent
            continue

        if indent <= proxies_indent and not stripped.startswith("-"):
            break

        if stripped.startswith("- "):
            if current:
                proxies.append(current)
                current = None
            sub_stack = []
            rest = stripped[2:].strip()
            if rest.startswith("{") and rest.endswith("}"):
                obj = _parse_flow_dict(rest[1:-1])
                if obj:
                    proxies.append(obj)
                continue
            current = {}
            if ":" in rest:
                k, v = rest.split(":", 1)
                current[str(_parse_yaml_scalar(k))] = _parse_yaml_scalar(v) if v.strip() else {}
                if not v.strip():
                    sub_stack.append((indent + 2, current[str(_parse_yaml_scalar(k))]))
            continue

        if current is not None and ":" in stripped:
            while sub_stack and indent <= sub_stack[-1][0]:
                sub_stack.pop()
            target_dict = sub_stack[-1][1] if sub_stack else current
            k, v = stripped.split(":", 1)
            key = str(_parse_yaml_scalar(k))
            v_s = v.strip()
            if v_s.startswith("{") and v_s.endswith("}"):
                target_dict[key] = _parse_flow_dict(v_s[1:-1])
            elif v_s == "":
                nested: dict[str, Any] = {}
                target_dict[key] = nested
                sub_stack.append((indent, nested))
            else:
                target_dict[key] = _parse_yaml_scalar(v_s)

    if current:
        proxies.append(current)
    return proxies


def _xray_outbound_to_uri(ob: dict[str, Any], fallback_remarks: str = "") -> str | None:
    """Convert an Xray-core outbound JSON dict back into a standard proxy URI."""
    proto = str(ob.get("protocol", "")).lower()
    if proto not in ("vless", "trojan", "vmess"):
        return None
    settings = ob.get("settings") or {}
    stream = ob.get("streamSettings") or {}
    if not isinstance(settings, dict) or not isinstance(stream, dict):
        return None

    tag = str(ob.get("tag") or fallback_remarks or "")
    net = str(stream.get("network", "tcp")).lower() or "tcp"
    sec = str(stream.get("security", "")).lower()
    tls_set = stream.get("tlsSettings") or {}
    rel_set = stream.get("realitySettings") or {}

    if proto == "vless":
        vnext = settings.get("vnext") or []
        if not vnext or not isinstance(vnext[0], dict):
            return None
        v = vnext[0]
        users = v.get("users") or []
        if not users or not isinstance(users[0], dict):
            return None
        u = users[0]
        server, port, uid = v.get("address"), v.get("port"), u.get("id")
        if not server or not port or not uid:
            return None
        params: dict[str, str] = {"encryption": str(u.get("encryption") or "none"), "type": net}
        if sec == "reality" and isinstance(rel_set, dict):
            params["security"] = "reality"
            if rel_set.get("serverName"):
                params["sni"] = str(rel_set["serverName"])
            if rel_set.get("publicKey"):
                params["pbk"] = str(rel_set["publicKey"])
            if rel_set.get("shortId"):
                params["sid"] = str(rel_set["shortId"])
            if rel_set.get("fingerprint"):
                params["fp"] = str(rel_set["fingerprint"])
        elif sec == "tls" and isinstance(tls_set, dict):
            params["security"] = "tls"
            if tls_set.get("serverName"):
                params["sni"] = str(tls_set["serverName"])
            if tls_set.get("fingerprint"):
                params["fp"] = str(tls_set["fingerprint"])
        if u.get("flow") and net in ("tcp", "raw"):
            params["flow"] = str(u["flow"])
        if net in ("xhttp", "splithttp"):
            xh = stream.get("xhttpSettings") or {}
            if isinstance(xh, dict):
                if xh.get("path"):
                    params["path"] = str(xh["path"])
                if xh.get("host"):
                    params["host"] = str(xh["host"])
                if xh.get("mode"):
                    params["mode"] = str(xh["mode"])
                if isinstance(xh.get("extra"), dict):
                    params["extra"] = json.dumps(xh["extra"], separators=(",", ":"))
        elif net == "ws":
            ws = stream.get("wsSettings") or {}
            if isinstance(ws, dict):
                if ws.get("path"):
                    params["path"] = str(ws["path"])
                hdr = ws.get("headers") or {}
                if isinstance(hdr, dict) and hdr.get("Host"):
                    params["host"] = str(hdr["Host"])
        elif net == "grpc":
            gr = stream.get("grpcSettings") or {}
            if isinstance(gr, dict) and gr.get("serviceName"):
                params["serviceName"] = str(gr["serviceName"])
        qs = "&".join(f"{k}={quote(v, safe='')}" for k, v in params.items() if v)
        return f"vless://{uid}@{server}:{port}?{qs}#{quote(tag, safe='')}"

    if proto == "trojan":
        servers = settings.get("servers") or []
        if not servers or not isinstance(servers[0], dict):
            return None
        s = servers[0]
        server, port, pwd = s.get("address"), s.get("port"), s.get("password")
        if not server or not port or not pwd:
            return None
        sni = tls_set.get("serverName", "") if isinstance(tls_set, dict) else ""
        qs = f"?type={net}" + (f"&sni={quote(str(sni), safe='')}" if sni else "")
        return f"trojan://{quote(str(pwd), safe='')}@{server}:{port}{qs}#{quote(tag, safe='')}"

    if proto == "vmess":
        vnext = settings.get("vnext") or []
        if not vnext or not isinstance(vnext[0], dict):
            return None
        v = vnext[0]
        users = v.get("users") or []
        if not users or not isinstance(users[0], dict):
            return None
        u = users[0]
        server, port, uid = v.get("address"), v.get("port"), u.get("id")
        if not server or not port or not uid:
            return None
        ws = stream.get("wsSettings") or {}
        hdr = ws.get("headers") or {} if isinstance(ws, dict) else {}
        vm_obj = {
            "v": "2",
            "ps": tag,
            "add": str(server),
            "port": int(port),
            "id": str(uid),
            "aid": int(u.get("alterId", 0)),
            "scy": str(u.get("security", "auto")),
            "net": net,
            "type": "none",
            "host": str(hdr.get("Host", "")) if isinstance(hdr, dict) else "",
            "path": str(ws.get("path", "")) if isinstance(ws, dict) else "",
            "tls": "tls" if sec == "tls" else "",
            "sni": str(tls_set.get("serverName", "")) if isinstance(tls_set, dict) else "",
        }
        b64 = base64.b64encode(json.dumps(vm_obj, ensure_ascii=False).encode("utf-8")).decode("ascii")
        return f"vmess://{b64}"

    return None


def extract_uris_from_content(content: str, depth: int = 0) -> list[str]:
    """Recursively decode Base64, Clash YAML, sing-box/xray JSON (dict or array), and plain URI lists."""
    if not content or depth > 3:
        return []

    text = content.strip()
    if not text:
        return []

    found: list[str] = []

    # 1. Direct URI regex scan
    direct = _URI_RE.findall(text)
    if direct:
        found.extend(direct)

    # 2. JSON (sing-box / xray outbounds dict OR Xray JSON Array)
    if text.startswith("{") or text.startswith("["):
        try:
            data = json.loads(text)
            items = data if isinstance(data, list) else [data]
            for item in items:
                if not isinstance(item, dict):
                    continue
                remarks = str(item.get("remarks", ""))
                obs = item.get("outbounds")
                if isinstance(obs, list):
                    for ob in obs:
                        if isinstance(ob, dict):
                            uri = _singbox_outbound_to_uri(ob) or _xray_outbound_to_uri(ob, remarks)
                            if uri:
                                found.append(uri)
        except Exception:
            pass

    # 3. Clash YAML (proxies:)
    if "proxies:" in text and not direct:
        try:
            if yaml is not None:
                data = yaml.safe_load(text)
            else:
                data = {"proxies": _parse_clash_proxies_stdlib(text)}
            if isinstance(data, dict) and isinstance(data.get("proxies"), list):
                for p in data["proxies"]:
                    if isinstance(p, dict):
                        uri = _clash_proxy_to_uri(p)
                        if uri:
                            found.append(uri)
        except Exception:
            pass

    # 4. Recursive Base64 / URL-safe Base64 decoding when no direct URIs found
    if not found and "://" not in text[:200]:
        decoded = _b64_decode_text(text)
        if decoded and decoded != text:
            found.extend(extract_uris_from_content(decoded, depth + 1))

    return found


def parse_uri(uri: str) -> ProxyNode | None:
    """Parse and validate a proxy URI into a normalized ProxyNode."""
    if not uri or "://" not in uri:
        return None
    raw = uri.strip()
    scheme = raw.split("://", 1)[0].lower()
    if scheme not in SUPPORTED_SCHEMES:
        return None

    if scheme == "vmess":
        payload = _decode_vmess_json(raw[8:])
        if not payload:
            return None
        server = str(payload.get("add", "")).strip()
        try:
            port = int(payload.get("port", 0))
        except (TypeError, ValueError):
            return None
        uuid = str(payload.get("id", "")).strip()
        if not uuid or not (1 <= port <= 65535) or is_private_or_invalid_host(server):
            return None
        sni = str(payload.get("sni") or payload.get("host") or "").strip()
        return ProxyNode(
            raw_uri=raw,
            protocol="vmess",
            server=server,
            port=port,
            credential=uuid,
            sni=sni,
            fp=str(payload.get("fp", "")),
            security=str(payload.get("tls", "")).lower(),
            transport=str(payload.get("net", "tcp")).lower() or "tcp",
            path=str(payload.get("path", "")),
            host=str(payload.get("host", "")),
            alpn=str(payload.get("alpn", "")),
            extra={
                "aid": int(payload.get("aid", 0) or 0),
                "scy": str(payload.get("scy", "auto") or "auto"),
            },
            original_name=str(payload.get("ps", "")).strip(),
        )

    try:
        parsed = urlparse(raw)
    except Exception:
        return None

    server = (parsed.hostname or "").strip()
    try:
        port = parsed.port or 0
    except ValueError:
        return None

    if not (1 <= port <= 65535) or is_private_or_invalid_host(server):
        return None

    qs = parse_qs(parsed.query, keep_blank_values=True)

    def qget(*keys: str, default: str = "") -> str:
        for k in keys:
            if k in qs and qs[k]:
                return unquote(qs[k][0]).strip()
        return default

    tag = unquote(parsed.fragment).strip() if parsed.fragment else ""
    proto = "hysteria2" if scheme in ("hy2", "hysteria2") else scheme

    if proto == "ss":
        userinfo = unquote(parsed.username or "")
        password = unquote(parsed.password or "")
        if password:
            method, pwd = userinfo, password
        else:
            # Base64 encoded userinfo (method:password) or raw host part
            raw_ui = raw.split("://", 1)[1].split("#", 1)[0].split("?", 1)[0]
            if "@" in raw_ui:
                b64_cred = raw_ui.rsplit("@", 1)[0]
                decoded_cred = _b64_decode_text(b64_cred) or unquote(b64_cred)
                if ":" not in decoded_cred:
                    return None
                method, pwd = decoded_cred.split(":", 1)
            else:
                return None
        if not method or not pwd:
            return None
        return ProxyNode(
            raw_uri=raw,
            protocol="ss",
            server=server,
            port=port,
            credential=f"{method}:{pwd}",
            extra={"method": method, "password": pwd},
            original_name=tag,
        )

    if proto == "tuic":
        uuid = unquote(parsed.username or "").strip()
        pwd = unquote(parsed.password or "").strip()
        if not uuid:
            return None
        return ProxyNode(
            raw_uri=raw,
            protocol="tuic",
            server=server,
            port=port,
            credential=f"{uuid}:{pwd}",
            sni=qget("sni", "peer"),
            alpn=qget("alpn"),
            security="tls",
            extra={
                "uuid": uuid,
                "password": pwd,
                "congestion_control": qget("congestion_control", "congestion-control", default="bbr"),
                "udp_relay_mode": qget("udp_relay_mode", default="native"),
                "insecure": qget("allow_insecure", "insecure", "allowInsecure") in ("1", "true"),
            },
            original_name=tag,
        )

    if proto == "hysteria2":
        pwd = unquote(parsed.username or "").strip()
        if parsed.password:
            pwd = f"{pwd}:{unquote(parsed.password)}"
        if not pwd:
            pwd = qget("auth")
        if not pwd:
            return None
        return ProxyNode(
            raw_uri=raw,
            protocol="hysteria2",
            server=server,
            port=port,
            credential=pwd,
            sni=qget("sni", "peer"),
            alpn=qget("alpn"),
            security="tls",
            extra={
                "obfs": qget("obfs"),
                "obfs_password": qget("obfs-password"),
                "insecure": qget("insecure", "allowInsecure") in ("1", "true"),
            },
            original_name=tag,
        )

    # vless / trojan
    cred = unquote(parsed.username or "").strip()
    if not cred:
        return None

    security = qget("security").lower()
    if proto == "trojan" and not security:
        security = "tls"

    extra_raw = qget("extra")
    xhttp_extra: dict[str, Any] | None = None
    if extra_raw:
        try:
            parsed_extra = json.loads(extra_raw)
            if isinstance(parsed_extra, dict):
                xhttp_extra = parsed_extra
        except Exception:
            pass

    return ProxyNode(
        raw_uri=raw,
        protocol=proto,
        server=server,
        port=port,
        credential=cred,
        sni=qget("sni", "peer", "host"),
        pbk=qget("pbk"),
        sid=qget("sid"),
        fp=qget("fp"),
        flow=qget("flow"),
        security=security,
        transport=qget("type", "net", default="tcp").lower() or "tcp",
        path=qget("path"),
        host=qget("host"),
        service_name=qget("serviceName", "service_name"),
        alpn=qget("alpn"),
        extra={
            "insecure": qget("allowInsecure", "insecure") in ("1", "true"),
            "mode": qget("mode"),
            "encryption": qget("encryption", default="none"),
            "xhttp_extra": xhttp_extra,
            "xhttp_extra_raw": extra_raw,
        },
        original_name=tag,
    )


def load_existing_vps_nodes(vps_path: Path) -> list[ProxyNode]:
    """Load existing live candidate nodes from a plain-URI VPS file so working servers are preserved."""
    if not vps_path.exists():
        return []
    try:
        content = vps_path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return []
    nodes = parse_and_deduplicate([content])
    for n in nodes:
        n.from_existing_vps = True
    return nodes


def subnet_24(server: str) -> str:
    """Return /24 IPv4 subnet prefix (for spam-farm capping) or lowercased hostname."""
    clean = (server or "").strip().strip("[]").lower()
    try:
        ip = ipaddress.ip_address(clean)
        if ip.version == 4:
            parts = clean.split(".")
            return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
        return str(ipaddress.ip_network(f"{clean}/48", strict=False))
    except ValueError:
        return clean


def is_xray_compatible(node: ProxyNode) -> bool:
    """Strict validator for Happ / Xray-core: bans ss, invalid UUIDs, mlkem768, and reality+ws."""
    proto = (node.protocol or "").lower()
    sec = (node.security or "").lower()
    net = (node.transport or "tcp").lower()

    if proto == "vless":
        try:
            uuid.UUID(node.credential)
        except Exception:
            return False
        enc = str(node.extra.get("encryption", "none") or "none").lower()
        if enc not in ("", "none"):
            return False
        if sec == "reality":
            if len(node.pbk or "") < 32:
                return False
            # Xray-core / Happ strictly rejects Reality over WebSocket (ws)
            return net in ("tcp", "raw", "grpc", "xhttp", "splithttp", "h2", "http")
        if sec == "tls":
            return net in ("tcp", "raw", "ws", "grpc", "xhttp", "splithttp", "httpupgrade", "h2", "http")
        return False

    if proto == "trojan":
        return bool(node.credential) and net in ("tcp", "raw", "ws", "grpc", "httpupgrade", "h2", "http")

    if proto == "vmess":
        try:
            uuid.UUID(node.credential)
        except Exception:
            return False
        return sec == "tls" and net in ("tcp", "ws", "grpc", "httpupgrade", "h2", "http")

    return False


def is_dpi_resistant(node: ProxyNode) -> bool:
    """Keep only DPI-resistant protocols compatible with Happ / Xray-core."""
    return is_xray_compatible(node)


def parse_and_deduplicate(raw_texts: list[str]) -> list[ProxyNode]:
    """Extract, parse, validate, and deduplicate ProxyNodes from raw source payloads."""
    seen: set[tuple[str, str, int, str, str, str]] = set()
    nodes: list[ProxyNode] = []
    for content in raw_texts:
        for uri in extract_uris_from_content(content):
            node = parse_uri(uri)
            if node is None:
                continue
            key = node.dedup_key()
            if key in seen:
                continue
            seen.add(key)
            nodes.append(node)
    return nodes


async def _fetch_one(
    session: aiohttp.ClientSession, url: str, sem: asyncio.Semaphore, timeout_sec: float
) -> tuple[str, str | None]:
    candidates = [url]
    mirror = raw_to_jsdelivr(url)
    if mirror:
        candidates.append(mirror)

    async with sem:
        for target in candidates:
            try:
                async with session.get(
                    target,
                    headers={"User-Agent": USER_AGENT},
                    timeout=aiohttp.ClientTimeout(total=timeout_sec),
                ) as resp:
                    if resp.status == 200:
                        text = await resp.text(errors="ignore")
                        if text and len(text.strip()) > 0:
                            return url, text
            except Exception:
                continue
    return url, None


async def fetch_all_sources(
    urls: list[str],
    concurrency: int = 50,
    timeout_sec: float = 8.0,
    max_urls: int | None = None,
) -> tuple[list[ProxyNode], dict[str, int]]:
    """Fetch subscription URLs concurrently (with jsDelivr fallback) and deduplicate."""
    target_urls = list(dict.fromkeys(urls))
    if max_urls is not None:
        target_urls = target_urls[:max_urls]

    sem = asyncio.Semaphore(concurrency)
    connector = aiohttp.TCPConnector(limit=concurrency, ssl=False)
    raw_texts: list[str] = []
    ok_count = 0

    async with aiohttp.ClientSession(connector=connector) as session:
        results = await asyncio.gather(*(_fetch_one(session, u, sem, timeout_sec) for u in target_urls))
        for _, text in results:
            if text:
                ok_count += 1
                raw_texts.append(text)

    nodes = parse_and_deduplicate(raw_texts)
    stats = {
        "sources_requested": len(target_urls),
        "sources_succeeded": ok_count,
        "unique_nodes": len(nodes),
    }
    return nodes, stats
