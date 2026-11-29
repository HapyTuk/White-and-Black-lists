"""Generate sub_auto.json, sub.txt, sub_wl.txt, and README.md with Top-5 no-ads YT priority."""

from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from checker import CheckResult, node_to_singbox_outbound

GROUP_AUTO = "⚡ АВТО-ВЫБОР (Лучший сервер)"
GROUP_YT_NO_ADS = "🏆 YouTube Без Рекламы (1440p+)"
GROUP_SPEED_50 = "🚀 Скоростные 50+ Мбит/с"
GROUP_WL = "🛡️ Белые списки [WL]"
GROUP_YT_TT = "🎬 YouTube + TikTok"
GROUP_TG = "✈️ Telegram"
GROUP_AI_IG = "🤖 AI + Instagram"
GROUP_MANUAL = "🎯 Ручной выбор"

PROFILE_TITLE_MAIN = "⚡ Auto-Best VPN (🚫Рекламы YT | 50+ Мбит/с)"
PROFILE_TITLE_WL = "🛡️ Auto-Best VPN [WL] (Белые списки)"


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
    """Build descriptive server name including rank, geo, ping, speed, apps, and [WL]."""
    geo = f"{res.flag} {res.country_ru} ({res.city_ru})" if res.city_ru else f"{res.flag} {res.country_ru}"
    lat_str = f"{max(1, round(res.latency_ms))}ms"
    speed_str = _format_speed(res.speed_mbps)
    services_str = _format_services(res)
    wl_suffix = " [WL]" if res.is_wl else ""

    if res.top5_rank is not None:
        return f"🏆 №{res.top5_rank} | {geo} | {lat_str} | {speed_str} | {services_str}{wl_suffix}"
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


def _b64_line_header(title: str) -> list[str]:
    title_b64 = base64.b64encode(title.encode("utf-8")).decode("ascii")
    return [
        f"#profile-title: base64:{title_b64}",
        "#profile-update-interval: 1",
    ]


def _encode_sub_base64(title: str, uris: list[str]) -> str:
    lines = _b64_line_header(title) + uris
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


def build_singbox_profile(ranked: list[CheckResult]) -> dict[str, Any]:
    """Construct complete sing-box / Hiddify JSON profile with auto-balancing groups."""
    proxy_outbounds: list[dict[str, Any]] = []
    valid_results: list[CheckResult] = []

    for res in ranked:
        tag = res.display_name or format_node_name(res)
        ob = node_to_singbox_outbound(res.node, tag)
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


def build_readme(
    ranked: list[CheckResult],
    source_count: int,
    total_checked: int,
    repo_slug: str = "<USERNAME>/vpn-sub-engine",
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
        "# ⚡ VPN Sub Engine — Облачный авто-агрегатор и чекер подписок",
        "",
        f"> **Последнее обновление:** `{now_msk}` | "
        f"**Источников:** `{source_count}` | "
        f"**Проверено ключей:** `{total_checked}` | "
        f"**Отобрано лучших:** `{len(ranked)}` | "
        f"**[WL] Белые списки:** `{wl_count}` | "
        f"**🚀 50+ Мбит/с:** `{speed50_count}`",
        "",
        "## 🔗 Готовые ссылки на подписки",
        "",
        f"- **Единый профиль `sing-box` / Hiddify (Авто-выбор):** `https://raw.githubusercontent.com/{repo_slug}/main/sub_auto.json`",
        f"- **Base64 подписка (v2rayNG / v2rayN / Streisand / Hiddify):** `https://raw.githubusercontent.com/{repo_slug}/main/sub.txt`",
        f"- **Только белые списки `[WL]`:** `https://raw.githubusercontent.com/{repo_slug}/main/sub_wl.txt`",
        "",
        "## 🏆 Топ-5 серверов без рекламы YouTube (1440p+)",
        "",
        "Серверы из стран без монетизации YouTube (`KZ`, `AM`, `AL`, `MD`, `GE`, `MN`, `AZ`, `UZ`, `KG`), "
        "прошедшие проверку YouTube + Telegram + TikTok со скоростью от **25+ Мбит/с** и пингом **≤ 250 мс**. "
        "Жестко закреплены в строках **№1–№5** всех подписок.",
        "",
        "| № | Регион | Пинг | Скорость | Приложения | Белый список |",
        "|:-:|:-------|-----:|---------:|:-----------|:------------:|",
    ]

    if top5:
        for idx, r in enumerate(top5, start=1):
            geo = f"{r.flag} {r.country_ru}" + (f" ({r.city_ru})" if r.city_ru else "")
            wl_badge = f"`[WL]` ({r.wl_reason})" if r.is_wl else "—"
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
            rank_label = f"🏆 №{r.top5_rank}" if r.top5_rank else str(idx)
            wl_badge = "`[WL]`" if r.is_wl else "—"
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
    repo_slug: str = "<USERNAME>/vpn-sub-engine",
) -> dict[str, Path]:
    """Write sub_auto.json, sub.txt, sub_wl.txt, and README.md into output_dir."""
    output_dir.mkdir(parents=True, exist_ok=True)
    assign_unique_names(ranked)

    # 1. sub_auto.json
    sub_auto_path = output_dir / "sub_auto.json"
    profile_json = build_singbox_profile(ranked)
    sub_auto_path.write_text(json.dumps(profile_json, ensure_ascii=False, indent=2), encoding="utf-8")

    # 2. sub.txt
    sub_txt_path = output_dir / "sub.txt"
    all_uris = [r.node.to_uri(r.display_name) for r in ranked]
    sub_txt_path.write_text(_encode_sub_base64(PROFILE_TITLE_MAIN, all_uris), encoding="utf-8")

    # 3. sub_wl.txt
    sub_wl_path = output_dir / "sub_wl.txt"
    wl_uris = [r.node.to_uri(r.display_name) for r in ranked if r.is_wl]
    sub_wl_path.write_text(_encode_sub_base64(PROFILE_TITLE_WL, wl_uris), encoding="utf-8")

    # 4. README.md
    readme_path = output_dir / "README.md"
    readme_path.write_text(
        build_readme(ranked, source_count=source_count, total_checked=total_checked, repo_slug=repo_slug),
        encoding="utf-8",
    )

    return {
        "sub_auto": sub_auto_path,
        "sub_txt": sub_txt_path,
        "sub_wl": sub_wl_path,
        "readme": readme_path,
    }
