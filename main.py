"""Main CLI orchestrator for vpn-sub-engine."""

from __future__ import annotations

import argparse
import asyncio
import os
import subprocess
import sys
from pathlib import Path

from checker import check_nodes, rank_and_select
from generator import DEFAULT_REPO_SLUG, generate_all
from scraper import fetch_all_sources, is_dpi_resistant, load_existing_vps_nodes, subnet_24
from sources_discovery import (
    discover_github_sources,
    load_sources_cache,
    save_sources_cache,
)
from whitelist_checker import WhitelistChecker


def _detect_repo_slug(root: Path) -> str:
    env_repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if env_repo:
        return env_repo
    try:
        out = subprocess.check_output(
            ["git", "config", "--get", "remote.origin.url"],
            cwd=str(root),
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
        if "github.com" in out:
            part = out.split("github.com")[-1].lstrip(":/").removesuffix(".git")
            if "/" in part:
                return part
    except Exception:
        pass
    return DEFAULT_REPO_SLUG


async def _run_pipeline(args: argparse.Namespace) -> int:
    out_dir = Path(args.output_dir).resolve()
    cache_path = out_dir / "sources_cache.json"
    vps_path = out_dir / "VPS"
    bin_dir = out_dir / "bin"

    # 1. Source discovery / cache load
    if args.discover:
        print("[1/5] Discovering 500+ sources via GitHub API & aggregators...")
        sources = await discover_github_sources(
            max_total=args.max_discover,
            days=7,
            cache_path=cache_path,
        )
    else:
        print("[1/5] Loading sources from cache + base mega-repos...")
        sources = load_sources_cache(cache_path)
        if not cache_path.exists():
            save_sources_cache(cache_path, sources, meta={"mode": "base_seed"})

    print(f"      Sources ready: {len(sources)}")

    # 2. Load existing VPS nodes + scrape & deduplicate external sources
    existing_vps_nodes = load_existing_vps_nodes(vps_path)
    print(f"[2/5] Existing VPS nodes loaded: {len(existing_vps_nodes)} | Fetching external sources...")
    scraped_nodes, scrape_stats = await fetch_all_sources(
        sources,
        concurrency=50,
        timeout_sec=min(8.0, float(args.timeout)),
        max_urls=args.max_sources,
    )

    seen_keys = {n.dedup_key() for n in existing_vps_nodes}
    merged_nodes = [n for n in existing_vps_nodes if is_dpi_resistant(n)]
    dropped_dpi = len(existing_vps_nodes) - len(merged_nodes)
    for n in scraped_nodes:
        if not is_dpi_resistant(n):
            dropped_dpi += 1
            continue
        k = n.dedup_key()
        if k not in seen_keys:
            seen_keys.add(k)
            merged_nodes.append(n)

    print(
        f"      Fetched {scrape_stats['sources_succeeded']}/{scrape_stats['sources_requested']} sources -> "
        f"{len(merged_nodes)} DPI-resistant nodes (dropped {dropped_dpi} ss/unencrypted)"
    )

    # 3. Load remote whitelist SNI/CIDR lists BEFORE prioritizing candidates
    print("[3/5] Loading live whitelist [WL] SNI and CIDR databases...")
    wl_checker = WhitelistChecker()
    wl_stats = await wl_checker.load_remote_lists(timeout_sec=min(6.0, float(args.timeout)))
    print(
        f"      Loaded {wl_stats['loaded_files']} WL lists "
        f"({wl_stats['trusted_domains']} domains, {wl_stats['trusted_networks']} CIDRs)"
    )

    _YT_NO_ADS_HINT_WORDS = (
        "kazakhstan", "казахстан", "almaty", "astana", "алматы", "астана",
        "armenia", "армения", "yerevan", "ереван",
        "georgia", "грузия", "tbilisi", "тбилиси",
        "albania", "албания", "tirana", "тирана",
        "moldova", "молдова", "chisinau", "кишинев",
        "azerbaijan", "азербайджан", "baku", "баку",
        "uzbekistan", "узбекистан", "tashkent", "ташкент",
        "kyrgyzstan", "кыргызстан", "bishkek", "бишкек",
        "mongolia", "монголия", "ulaanbaatar",
        "🇰🇿", "🇦🇲", "🇬🇪", "🇦🇱", "🇲🇩", "🇦🇿", "🇺🇿", "🇰🇬", "🇲🇳",
    )
    _WL_HINT_WORDS = ("wl", "white", "бел", "рф", "мост", "rus", "russia", "goida", "bypass")
    _EU_HINT_WORDS = (
        "finland", "финлянд", "helsinki", "germany", "герман", "frankfurt", "netherlands", "нидерланд",
        "amsterdam", "poland", "польш", "sweden", "швец", "estonia", "эстон", "latvia", "латв",
        "lithuania", "литв", "czech", "чех", "austria", "австр", "switzerland", "швейц", "france",
        "франц", "turkey", "турц", "🇫🇮", "🇩🇪", "🇳🇱", "🇵🇱", "🇸🇪", "🇪🇪", "🇱🇻", "🇱🇹", "🇨🇿", "🇦🇹", "🇹🇷",
    )

    def _is_yt_hint(n) -> bool:
        txt = f"{n.original_name} {n.server}".lower()
        return any(w in txt for w in _YT_NO_ADS_HINT_WORDS)

    def _is_wl_hint(n) -> bool:
        if wl_checker.is_trusted_sni(n.sni):
            return True
        txt = (n.original_name or "").lower()
        return any(w in txt for w in _WL_HINT_WORDS)

    def _is_eu_hint(n) -> bool:
        txt = (n.original_name or "").lower()
        return any(w in txt for w in _EU_HINT_WORDS)

    # Pre-check /24 farm cap (max 3 candidates per /24 subnet) + balanced 3-quota pool
    sub_counts: dict[str, int] = {}
    capped_nodes = []
    for n in merged_nodes:
        sub = subnet_24(n.server)
        cnt = sub_counts.get(sub, 0)
        if n.from_existing_vps or cnt < 3:
            capped_nodes.append(n)
            sub_counts[sub] = cnt + 1

    pool_existing = [n for n in capped_nodes if n.from_existing_vps]
    pool_wl = [n for n in capped_nodes if not n.from_existing_vps and _is_wl_hint(n)]
    pool_yt = [n for n in capped_nodes if not n.from_existing_vps and not _is_wl_hint(n) and _is_yt_hint(n)]
    pool_eu = [
        n for n in capped_nodes
        if not n.from_existing_vps and not _is_wl_hint(n) and not _is_yt_hint(n) and _is_eu_hint(n)
    ]
    pool_rest = [
        n for n in capped_nodes
        if not n.from_existing_vps and not _is_wl_hint(n) and not _is_yt_hint(n) and not _is_eu_hint(n)
    ]

    for grp in (pool_wl, pool_yt, pool_eu, pool_rest):
        grp.sort(key=lambda n: (0 if (n.protocol == "vless" and n.security == "reality") else 1, 0 if n.sni else 1))

    limit = max(1, int(args.max_keys))
    selected_pool = []
    seen_sel: set[tuple] = set()

    def _extend_quota(src: list, cap: int) -> None:
        added = 0
        for item in src:
            if len(selected_pool) >= limit or added >= cap:
                break
            k = item.dedup_key()
            if k not in seen_sel:
                seen_sel.add(k)
                selected_pool.append(item)
                added += 1

    _extend_quota(pool_existing, limit)
    _extend_quota(pool_yt, min(1000, limit // 4))
    _extend_quota(pool_wl, min(2200, limit // 2))
    _extend_quota(pool_eu, min(1000, limit))
    _extend_quota(pool_wl + pool_yt + pool_rest, limit)

    # 4. Run real Xray-core checks
    print(
        f"[4/5] Checking {len(selected_pool)} Xray-compatible nodes "
        f"(existing={len(pool_existing)}, yt_quota={len(pool_yt)}, wl_quota={len(pool_wl)}, "
        f"workers={args.workers}, timeout={args.timeout}s)..."
    )
    checked_results = []
    try:
        checked_results = check_nodes(
            selected_pool,
            wl_checker=wl_checker,
            max_keys=args.max_keys,
            workers=args.workers,
            timeout_sec=args.timeout,
            bin_dir=bin_dir,
        )
    except Exception as exc:
        print(f"      [WARN] Live check aborted cleanly: {exc}")

    ranked = rank_and_select(checked_results, top_n=99)
    yt_count = sum(1 for r in ranked if r.slot_role == "yt_no_ads")
    wl_count = sum(1 for r in ranked if r.is_wl)
    print(
        f"      Alive & valid: {len(checked_results)} | Selected: {len(ranked)}/99 | "
        f"YT No-Ads: {yt_count}/5 | [WL]: {wl_count}"
    )

    # 5. Generate output files
    print("[5/5] Generating unified 100-item VPS (Xray JSON Array) & dashboard files...")
    repo_slug = _detect_repo_slug(out_dir)
    files = generate_all(
        ranked,
        output_dir=out_dir,
        source_count=len(sources),
        total_checked=len(selected_pool),
        repo_slug=repo_slug,
    )
    for k, p in files.items():
        print(f"      Wrote {k}: {p}")

    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="VPN Sub Engine — Cloud Meta-Parser & Auto-Sub Generator")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--discover", action="store_true", help="Run GitHub API 500+ source discovery")
    mode.add_argument("--skip-discovery", action="store_true", help="Use cached/base sources only")
    parser.add_argument("--max-discover", type=int, default=600, help="Max sources to keep during discovery")
    parser.add_argument("--max-sources", type=int, default=None, help="Optional cap on sources fetched")
    parser.add_argument("--max-keys", type=int, default=4500, help="Max unique keys to check")
    parser.add_argument("--workers", type=int, default=120, help="Concurrent worker threads")
    parser.add_argument("--timeout", type=int, default=720, help="Hard timeout in seconds for check phase")
    parser.add_argument("--output-dir", type=str, default=".", help="Output repository directory")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)
    return asyncio.run(_run_pipeline(args))


if __name__ == "__main__":
    raise SystemExit(main())
