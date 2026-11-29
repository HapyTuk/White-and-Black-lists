"""Generate VPS, VPS.txt, sub_base64.txt, sub.txt, sub_wl.txt, sub_auto.json, history_db.json, qr/, docs/index.html, and README.md."""

from __future__ import annotations

import base64
import html
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from checker import CheckResult, node_to_singbox_outbound, node_to_xray_outbound
from whitelist_checker import format_wl_badge

try:
    import segno
except ImportError:
    segno = None

DEFAULT_REPO_SLUG = "HapyTuk/White-and-Black-lists"

GROUP_AUTO = "⚡ АВТО-ВЫБОР (Лучший сервер)"
GROUP_YT_NO_ADS = "🏆 YouTube Без Рекламы (1440p+)"
GROUP_SPEED_50 = "🚀 Скоростные 50+ Мбит/с"
GROUP_WL = "🛡️ Белые списки [WL]"
GROUP_YT_TT = "🎬 YouTube + TikTok"
GROUP_TG = "✈️ Telegram"
GROUP_AI_IG = "🤖 AI + Instagram"
GROUP_MANUAL = "🎯 Ручной выбор"

PROFILE_TITLE_MAIN = "❗️Белые и Черные списки❗️"
PROFILE_TITLE_WL = "🛡️ Белые и Черные списки [WL]"

VPS_HEADERS: list[str] = [
    "#profile-update-interval: 1",
    "#profile-title: ❗️Белые и Черные списки❗️",
    "#profile-web-page-url: https://github.com/HapyTuk/White-and-Black-lists",
    "#subscription-autoconnect: 1",
    "#subscription-autoconnect-type: lowestdelay",
    "#ping-type: proxy",
    "#support-url: ",
    "#announce: ⚡ 100 серверов: №1 Авто-выбор (все серверы) · №2-6 YT без рекламы · №7-100 [WL]",
]


def _format_speed(speed_mbps: float) -> str:
    if speed_mbps >= 50.0:
        return f"🚀{round(speed_mbps)} Мбит/с (50+)"
    if speed_mbps >= 10.0:
        return f"{round(speed_mbps)} Мбит/с"
    return f"{speed_mbps:.1f} Мбит/с"


def _format_services(res: CheckResult) -> str:
    parts: list[str] = []
    if res.yt:
        yt_tags: list[str] = []
        if res.no_ads_yt:
            yt_tags.append("🚫Рекламы")
        if res.is_1440p_ready:
            yt_tags.append("1440p+")
        parts.append(f"YouTube({'·'.join(yt_tags)})" if yt_tags else "YouTube")
    if res.tg:
        parts.append("Telegram")
    if res.tt:
        parts.append("TikTok")
    if res.ig:
        parts.append("Instagram")
    if res.ai:
        parts.append("AI")
    return "·".join(parts) if parts else "Proxy"


def format_node_name(res: CheckResult) -> str:
    """Build descriptive server name by slot role (auto / yt_no_ads / wl), geo, ping, speed, apps, and [WL]."""
    geo = f"{res.flag} {res.country_ru} ({res.city_ru})" if res.city_ru else f"{res.flag} {res.country_ru}"
    lat_str = f"{max(1, round(res.latency_ms))}ms"
    speed_str = _format_speed(res.speed_mbps)
    services_str = _format_services(res)
    badge = format_wl_badge(res.is_wl, res.wl_reason)
    wl_suffix = f" {badge}" if badge else ""

    if res.slot_role == "auto":
        return f"⚡ АВТО-ВЫБОР | {geo} | {lat_str} | {speed_str} | {services_str}{wl_suffix}"
    if res.slot_role == "yt_no_ads" or res.top5_rank is not None:
        rank = res.yt_rank or res.top5_rank or 1
        return f"🎬 YT БЕЗ РЕКЛАМЫ №{rank} | {geo} | {lat_str} | {speed_str} | {services_str}{wl_suffix}"
    if res.slot_role == "wl":
        return f"🛡️ {geo} | {lat_str} | {speed_str} | {services_str}{wl_suffix}"
    return f"{geo} | {lat_str} | {speed_str} | {services_str}{wl_suffix}"


def assign_unique_names(results: list[CheckResult]) -> list[CheckResult]:
    """Assign formatted display_name to every CheckResult without tag collisions."""
    used: dict[str, int] = {}
    for res in results:
        base = format_node_name(res)
        count = used.get(base, 0) + 1
        used[base] = count
        res.display_name = base if count == 1 else f"{base} #{count}"
    return results


def _render_plain_vps_text(uris: list[str]) -> str:
    """Render plain line-by-line URI subscription with exact user headers."""
    lines = list(VPS_HEADERS) + uris
    return "\n".join(lines) + "\n"


def _encode_sub_base64(title: str, uris: list[str]) -> str:
    title_b64 = base64.b64encode(title.encode("utf-8")).decode("ascii")
    lines = [
        f"#profile-title: base64:{title_b64}",
        "#profile-update-interval: 1",
        *uris,
    ]
    raw_text = "\n".join(lines) + "\n"
    return base64.b64encode(raw_text.encode("utf-8")).decode("ascii")


def _urltest_group(tag: str, tags: list[str], fallback_tags: list[str]) -> dict[str, Any]:
    members = tags if tags else (fallback_tags if fallback_tags else ["direct"])
    return {
        "type": "urltest",
        "tag": tag,
        "outbounds": members,
        "url": "https://www.gstatic.com/generate_204",
        "interval": "45s",
        "tolerance": 50,
    }


_PRIVATE_CIDRS = [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "::1/128",
    "fc00::/7",
]
_RU_DOMAINS = [
    "domain:ru",
    "domain:su",
    "domain:xn--p1ai",
    "domain:vk.com",
    "domain:yandex.ru",
    "domain:ya.ru",
    "domain:gosuslugi.ru",
    "domain:sberbank.ru",
    "domain:tbank.ru",
    "domain:ozon.ru",
    "domain:wildberries.ru",
    "domain:mail.ru",
]


def build_xray_auto_config(ranked: list[CheckResult]) -> dict[str, Any]:
    """Build Item #1 Xray-core JSON config with burstObservatory + leastPing balancer across ALL servers."""
    proxy_outbounds: list[dict[str, Any]] = []
    for idx, res in enumerate(ranked, start=1):
        ob = node_to_xray_outbound(res.node, f"srv-{idx}")
        if ob is not None:
            proxy_outbounds.append(ob)

    fallback = proxy_outbounds[0]["tag"] if proxy_outbounds else "direct"
    return {
        "remarks": f"⚡ АВТО-ВЫБОР (Все {len(proxy_outbounds)} серверов)",
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "socks-in",
                "port": 10808,
                "listen": "127.0.0.1",
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            }
        ],
        "outbounds": [
            *proxy_outbounds,
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "burstObservatory": {
            "subjectSelector": ["srv-"],
            "pingConfig": {
                "destination": "https://www.gstatic.com/generate_204",
                "interval": "45s",
                "sampling": 2,
                "timeout": "5s",
            },
        },
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "balancers": [
                {
                    "tag": "auto",
                    "selector": ["srv-"],
                    "strategy": {"type": "leastPing"},
                    "fallbackTag": fallback,
                }
            ],
            "rules": [
                {"type": "field", "ip": _PRIVATE_CIDRS, "outboundTag": "direct"},
                {"type": "field", "domain": _RU_DOMAINS, "outboundTag": "direct"},
                {"type": "field", "network": "tcp,udp", "balancerTag": "auto"},
            ],
        },
    }


def build_xray_single_config(res: CheckResult) -> dict[str, Any] | None:
    """Build standalone Xray-core JSON config for one individual server in the VPS JSON Array."""
    ob = node_to_xray_outbound(res.node, "proxy")
    if ob is None:
        return None
    return {
        "remarks": res.display_name or format_node_name(res),
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "socks-in",
                "port": 10808,
                "listen": "127.0.0.1",
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            }
        ],
        "outbounds": [
            ob,
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {"type": "field", "ip": _PRIVATE_CIDRS, "outboundTag": "direct"},
                {"type": "field", "domain": _RU_DOMAINS, "outboundTag": "direct"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "proxy"},
            ],
        },
    }


def build_vps_xray_array(ranked: list[CheckResult]) -> list[dict[str, Any]]:
    """Build the 100-item Xray JSON Array: Item #1 = Auto-Select (all servers), Items 2-100 = up to 99 nodes."""
    if not ranked:
        return []
    singles = [cfg for r in ranked[:99] if (cfg := build_xray_single_config(r)) is not None]
    if not singles:
        return []
    auto_cfg = build_xray_auto_config(ranked[:99])
    return [auto_cfg, *singles]


def build_singbox_profile(ranked: list[CheckResult]) -> dict[str, Any]:
    """Construct sing-box / Hiddify JSON profile with auto-balancing groups, xhttp+extra, and smart routing."""
    proxy_outbounds: list[dict[str, Any]] = []
    valid_results: list[CheckResult] = []

    for res in ranked:
        tag = res.display_name or format_node_name(res)
        ob = node_to_singbox_outbound(res.node, tag, allow_xhttp=True)
        if ob is not None:
            proxy_outbounds.append(ob)
            valid_results.append(res)

    all_tags = [ob["tag"] for ob in proxy_outbounds]
    yt_no_ads_tags = [
        r.display_name for r in valid_results if r.no_ads_yt and r.is_1440p_ready and r.yt
    ] or [r.display_name for r in valid_results if r.no_ads_yt]
    speed50_tags = [r.display_name for r in valid_results if r.speed_mbps >= 50.0]
    wl_tags = [r.display_name for r in valid_results if r.is_wl]
    yt_tt_tags = [r.display_name for r in valid_results if r.yt and r.tt]
    tg_tags = [r.display_name for r in valid_results if r.tg]
    ai_ig_tags = [r.display_name for r in valid_results if r.ai or r.ig]

    auto_groups = [
        _urltest_group(GROUP_AUTO, all_tags, all_tags),
        _urltest_group(GROUP_YT_NO_ADS, yt_no_ads_tags, all_tags),
        _urltest_group(GROUP_SPEED_50, speed50_tags, all_tags),
        _urltest_group(GROUP_WL, wl_tags, all_tags),
        _urltest_group(GROUP_YT_TT, yt_tt_tags, all_tags),
        _urltest_group(GROUP_TG, tg_tags, all_tags),
        _urltest_group(GROUP_AI_IG, ai_ig_tags, all_tags),
    ]

    manual_outbounds = [
        GROUP_AUTO,
        GROUP_YT_NO_ADS,
        GROUP_SPEED_50,
        GROUP_WL,
        GROUP_YT_TT,
        GROUP_TG,
        GROUP_AI_IG,
        *(all_tags if all_tags else ["direct"]),
    ]

    selector_group = {
        "type": "selector",
        "tag": GROUP_MANUAL,
        "outbounds": manual_outbounds,
        "default": GROUP_AUTO,
    }

    outbounds: list[dict[str, Any]] = [
        selector_group,
        *auto_groups,
        *proxy_outbounds,
        {"type": "direct", "tag": "direct"},
    ]

    return {
        "log": {"level": "info", "timestamp": True},
        "dns": {
            "servers": [
                {"tag": "remote", "address": "https://1.1.1.1/dns-query", "detour": GROUP_AUTO},
                {"tag": "local", "address": "223.5.5.5", "detour": "direct"},
            ],
            "final": "remote",
        },
        "inbounds": [
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": 2080,
            }
        ],
        "outbounds": outbounds,
        "route": {
            "rules": [
                {"ip_is_private": True, "outbound": "direct"},
                {
                    "domain_suffix": [
                        ".ru",
                        ".su",
                        ".xn--p1ai",
                        "vk.com",
                        "yandex.ru",
                        "ya.ru",
                        "gosuslugi.ru",
                        "sberbank.ru",
                        "tinkoff.ru",
                        "ozon.ru",
                        "wildberries.ru",
                        "mail.ru",
                    ],
                    "outbound": "direct",
                },
            ],
            "final": GROUP_MANUAL,
            "auto_detect_interface": True,
        },
        "experimental": {
            "clash_api": {
                "external_controller": "127.0.0.1:9090",
            }
        },
    }


def update_history_db(history_path: Path, ranked: list[CheckResult]) -> dict[str, Any]:
    """Track historical node uptime, best speed/latency, and last seen timestamp in history_db.json."""
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    cutoff = now_dt - timedelta(days=14)

    existing_records: dict[str, dict[str, Any]] = {}
    if history_path.exists():
        try:
            loaded = json.loads(history_path.read_text(encoding="utf-8"))
            recs = loaded.get("nodes", {}) if isinstance(loaded, dict) else {}
            if isinstance(recs, dict):
                for k, v in recs.items():
                    if not isinstance(v, dict):
                        continue
                    last_seen = str(v.get("last_seen_utc", ""))
                    try:
                        dt = datetime.strptime(last_seen, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                        if dt >= cutoff:
                            existing_records[k] = v
                    except Exception:
                        existing_records[k] = v
        except Exception:
            pass

    for r in ranked:
        key = "|".join(str(x) for x in r.node.dedup_key())
        prev = existing_records.get(key, {})
        seen_count = int(prev.get("seen_count", 0)) + 1
        best_speed = max(float(prev.get("best_speed_mbps", 0.0)), float(r.speed_mbps))
        prev_lat = float(prev.get("best_latency_ms", 9999.0))
        best_lat = min(prev_lat, float(r.latency_ms)) if prev_lat > 0 else float(r.latency_ms)
        existing_records[key] = {
            "country_code": r.country_code,
            "is_wl": r.is_wl,
            "wl_reason": r.wl_reason,
            "seen_count": seen_count,
            "best_speed_mbps": round(best_speed, 2),
            "best_latency_ms": round(best_lat, 1),
            "last_seen_utc": now_iso,
            "last_uri": r.node.to_uri(r.display_name),
        }

    # Cap at 1000 most recent records
    sorted_items = sorted(
        existing_records.items(),
        key=lambda kv: str(kv[1].get("last_seen_utc", "")),
        reverse=True,
    )[:1000]
    payload = {
        "updated_at_utc": now_iso,
        "total_tracked": len(sorted_items),
        "nodes": dict(sorted_items),
    }
    history_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return payload


def generate_qr_codes(qr_dir: Path, links: dict[str, str]) -> list[Path]:
    """Generate SVG QR codes into qr/ using segno (or clean SVG placeholder fallback locally)."""
    qr_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for name, url in links.items():
        target = qr_dir / f"{name}.svg"
        if segno is not None:
            segno.make(url, error="m").save(str(target), scale=4, border=2)
        else:
            safe_name = html.escape(name)
            safe_url = html.escape(url)
            svg = (
                '<svg xmlns="http://www.w3.org/2000/svg" width="360" height="120" viewBox="0 0 360 120">\n'
                '  <rect width="360" height="120" rx="10" fill="#0f172a"/>\n'
                f'  <text x="16" y="42" fill="#38bdf8" font-family="monospace" font-size="16">QR: {safe_name}</text>\n'
                f'  <text x="16" y="76" fill="#e2e8f0" font-family="monospace" font-size="10">{safe_url[:54]}</text>\n'
                "</svg>\n"
            )
            target.write_text(svg, encoding="utf-8")
        written.append(target)
    return written


def build_docs_html(
    ranked: list[CheckResult],
    source_count: int,
    total_checked: int,
    links: dict[str, str],
) -> str:
    """Render GitHub Pages dashboard at docs/index.html."""
    msk_tz = timezone(timedelta(hours=3))
    now_msk = datetime.now(msk_tz).strftime("%Y-%m-%d %H:%M МСК")
    top5 = [r for r in ranked if r.top5_rank is not None][:5] or [r for r in ranked if r.no_ads_yt][:5]
    top25 = ranked[:25]

    link_cards = "\n".join(
        f'<div class="card"><div class="label">{html.escape(k)}</div>'
        f'<code>{html.escape(v)}</code></div>'
        for k, v in links.items()
    )

    rows_html: list[str] = []
    for idx, r in enumerate(top25, start=1):
        geo = f"{r.flag} {r.country_ru}" + (f" ({r.city_ru})" if r.city_ru else "")
        badge = format_wl_badge(r.is_wl, r.wl_reason) or "—"
        rank_lbl = f"🏆 №{r.top5_rank}" if r.top5_rank else str(idx)
        rows_html.append(
            f"<tr><td>{html.escape(rank_lbl)}</td><td>{html.escape(geo)}</td>"
            f"<td>{round(r.latency_ms)} ms</td><td>{html.escape(_format_speed(r.speed_mbps))}</td>"
            f"<td>{html.escape(_format_services(r))}</td><td>{html.escape(badge)}</td></tr>"
        )
    table_body = "\n".join(rows_html) if rows_html else '<tr><td colspan="6">Ожидается облачный прогон GitHub Actions</td></tr>'

    return f"""<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width,initial-scale=1"/>
  <title>Белые и Черные списки — Автоподписки</title>
  <style>
    body{{font-family:system-ui,-apple-system,sans-serif;background:#0b1120;color:#e2e8f0;margin:0;padding:24px}}
    .wrap{{max-width:1050px;margin:0 auto}}
    h1{{color:#38bdf8;margin-bottom:6px}}
    .meta{{color:#94a3b8;margin-bottom:20px}}
    .grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:12px;margin-bottom:24px}}
    .card{{background:#1e293b;padding:12px 14px;border-radius:10px;border:1px solid #334155}}
    .label{{font-weight:700;color:#f8fafc;margin-bottom:6px}}
    code{{word-break:break-all;font-size:12px;color:#7dd3fc}}
    table{{width:100%;border-collapse:collapse;background:#1e293b;border-radius:10px;overflow:hidden}}
    th,td{{padding:10px 12px;border-bottom:1px solid #334155;text-align:left;font-size:14px}}
    th{{background:#0f172a;color:#38bdf8}}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>❗️Белые и Черные списки❗️</h1>
    <div class="meta">Обновлено: {html.escape(now_msk)} · Источников: {source_count} · Проверено: {total_checked} · Отобрано: {len(ranked)} · Топ-5 без рекламы YT: {len(top5)}</div>
    <div class="grid">{link_cards}</div>
    <table>
      <thead><tr><th>#</th><th>Регион</th><th>Пинг</th><th>Скорость</th><th>Приложения</th><th>WL</th></tr></thead>
      <tbody>{table_body}</tbody>
    </table>
  </div>
</body>
</html>
"""


def build_readme(
    ranked: list[CheckResult],
    source_count: int,
    total_checked: int,
    repo_slug: str = DEFAULT_REPO_SLUG,
) -> str:
    """Render live statistics README.md with MSK time, Top-5 no-ads YT block, and Top-25 table."""
    msk_tz = timezone(timedelta(hours=3))
    now_msk = datetime.now(msk_tz).strftime("%Y-%m-%d %H:%M МСК")

    top5 = [r for r in ranked if r.top5_rank is not None][:5]
    if not top5:
        top5 = [r for r in ranked if r.no_ads_yt][:5]
    top25 = ranked[:25]
    wl_count = sum(1 for r in ranked if r.is_wl)
    speed50_count = sum(1 for r in ranked if r.speed_mbps >= 50.0)

    lines: list[str] = [
        "# ❗️Белые и Черные списки❗️ — Единая подписка (100 серверов)",
        "",
        f"> **Последнее обновление:** `{now_msk}` | "
        f"**Источников:** `{source_count}` | "
        f"**Проверено ключей:** `{total_checked}` | "
        f"**В подписке:** `{len(ranked)} / 100` | "
        f"**[WL] Белые списки:** `{wl_count}` | "
        f"**🚀 50+ Мбит/с:** `{speed50_count}`",
        "",
        "## 🔗 Единственная ссылка на подписку (Happ / Hiddify / v2rayNG / v2rayN)",
        "",
        f"```text\nhttps://raw.githubusercontent.com/{repo_slug}/main/VPS\n```",
        "",
        "**Что внутри 100 серверов:**",
        "- **Строка 1 (`⚡ АВТО-ВЫБОР`):** реальный Xray-балансировщик (`leastPing`) со **всеми 99 серверами** внутри.",
        "- **Строки 2–6 (`🎬 YT БЕЗ РЕКЛАМЫ №1–№5`):** 5 серверов без рекламы YouTube с минимальным пингом (`KZ`, `AM`, `GE`, `AL`, `MD`, `AZ`, `UZ`, `KG`, `MN`).",
        "- **Строки 7–100 (`🛡️ [WL]`):** до 94 проверенных серверов под белые списки (проверены реальным `Xray-core`, без Shadowsocks и несовместимого `reality+ws`).",
        "",
        "## 🏆 Топ-5 серверов без рекламы YouTube (мин. пинг)",
        "",
        "| № | Регион | Пинг | Скорость | Приложения | Белый список |",
        "|:-:|:-------|-----:|---------:|:-----------|:------------:|",
    ]

    if top5:
        for idx, r in enumerate(top5, start=1):
            geo = f"{r.flag} {r.country_ru}" + (f" ({r.city_ru})" if r.city_ru else "")
            badge = format_wl_badge(r.is_wl, r.wl_reason)
            wl_badge = f"`{badge}`" if badge else "—"
            lines.append(
                f"| 🏆 №{idx} | {geo} | {round(r.latency_ms)} ms | {_format_speed(r.speed_mbps)} | {_format_services(r)} | {wl_badge} |"
            )
    else:
        lines.append("| — | Пока нет серверов, удовлетворяющих всем критериям Топ-5 в текущем срезе | — | — | — | — |")

    lines.extend(
        [
            "",
            "## 📊 Топ-25 лучших серверов",
            "",
            "| # | Регион | Пинг | Скорость | Приложения | Статус `[WL]` |",
            "|--:|:-------|-----:|---------:|:-----------|:-------------:|",
        ]
    )

    if top25:
        for idx, r in enumerate(top25, start=1):
            geo = f"{r.flag} {r.country_ru}" + (f" ({r.city_ru})" if r.city_ru else "")
            if r.slot_role == "auto":
                rank_label = "⚡ №1"
            elif r.slot_role == "yt_no_ads" or r.top5_rank:
                rank_label = f"🎬 №{r.yt_rank or r.top5_rank}"
            elif r.slot_role == "wl":
                rank_label = f"🛡️ {idx}"
            else:
                rank_label = str(idx)
            badge = format_wl_badge(r.is_wl, r.wl_reason)
            wl_badge = f"`{badge}`" if badge else "—"
            lines.append(
                f"| {rank_label} | {geo} | {round(r.latency_ms)} ms | {_format_speed(r.speed_mbps)} | {_format_services(r)} | {wl_badge} |"
            )
    else:
        lines.append("| — | Список пуст (ожидается следующий облачный прогон GitHub Actions) | — | — | — | — |")

    lines.append("")
    return "\n".join(lines)


def generate_all(
    ranked: list[CheckResult],
    output_dir: Path,
    source_count: int = 500,
    total_checked: int = 0,
    repo_slug: str = DEFAULT_REPO_SLUG,
) -> dict[str, Path]:
    """Write VPS, VPS.txt, sub_base64.txt, sub.txt, sub_wl.txt, sub_auto.json, history_db.json, qr/, docs/index.html, README.md."""
    output_dir.mkdir(parents=True, exist_ok=True)
    assign_unique_names(ranked)

    all_uris = [r.node.to_uri(r.display_name) for r in ranked]
    wl_uris = [r.node.to_uri(r.display_name) for r in ranked if r.is_wl]

    # 1. Unified 100-item Xray JSON Array in VPS + plain-URI backup in VPS.txt
    xray_array = build_vps_xray_array(ranked)
    vps_path = output_dir / "VPS"
    vps_path.write_text(json.dumps(xray_array, ensure_ascii=False, indent=2), encoding="utf-8")

    vps_text = _render_plain_vps_text(all_uris)
    vps_txt_path = output_dir / "VPS.txt"
    vps_txt_path.write_text(vps_text, encoding="utf-8")

    # 2. Base64 subscriptions (sub_base64.txt + sub.txt alias)
    b64_main = _encode_sub_base64(PROFILE_TITLE_MAIN, all_uris)
    sub_b64_path = output_dir / "sub_base64.txt"
    sub_txt_path = output_dir / "sub.txt"
    sub_b64_path.write_text(b64_main, encoding="utf-8")
    sub_txt_path.write_text(b64_main, encoding="utf-8")

    # 3. [WL]-only Base64 subscription
    sub_wl_path = output_dir / "sub_wl.txt"
    sub_wl_path.write_text(_encode_sub_base64(PROFILE_TITLE_WL, wl_uris), encoding="utf-8")

    # 4. sing-box / Hiddify profile
    sub_auto_path = output_dir / "sub_auto.json"
    sub_auto_path.write_text(
        json.dumps(build_singbox_profile(ranked), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    # 5. History DB
    history_path = output_dir / "history_db.json"
    update_history_db(history_path, ranked)

    # 6. QR codes & docs/index.html (single unified subscription link)
    links = {
        "vps": f"https://raw.githubusercontent.com/{repo_slug}/main/VPS",
    }
    generate_qr_codes(output_dir / "qr", links)

    docs_path = output_dir / "docs" / "index.html"
    docs_path.parent.mkdir(parents=True, exist_ok=True)
    docs_path.write_text(
        build_docs_html(ranked, source_count=source_count, total_checked=total_checked, links=links),
        encoding="utf-8",
    )

    # 7. README.md
    readme_path = output_dir / "README.md"
    readme_path.write_text(
        build_readme(ranked, source_count=source_count, total_checked=total_checked, repo_slug=repo_slug),
        encoding="utf-8",
    )

    return {
        "vps": vps_path,
        "vps_txt": vps_txt_path,
        "sub_auto": sub_auto_path,
        "sub_base64": sub_b64_path,
        "sub_txt": sub_txt_path,
        "sub_wl": sub_wl_path,
        "history_db": history_path,
        "docs_html": docs_path,
        "readme": readme_path,
    }
