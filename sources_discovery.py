"""Two-tier source discovery (50+ base mega-repos + GitHub API 500+ URLs) with jsDelivr fallback."""

from __future__ import annotations

import asyncio
import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

import aiohttp

USER_AGENT = "vpn-sub-engine/1.0 (+https://github.com)"

# 100+ direct raw endpoints covering all 29+ base mega-repositories & aggregators
BASE_SOURCES: list[str] = [
    # 1. barry-far/V2ray-Config (Sub1..Sub10 + Splitted-By-Protocol + All)
    *[f"https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub{i}.txt" for i in range(1, 11)],
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vmess.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/trojan.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/ss.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt",
    # 2. yebekhe/TVC
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/mix",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/vless",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/vmess",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/trojan",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/ss",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/reality",
    # 3. MahsaNetConfigTopic/config
    "https://raw.githubusercontent.com/MahsaNetConfigTopic/config/main/config.txt",
    "https://raw.githubusercontent.com/MahsaNetConfigTopic/config/main/xray_final.txt",
    # 4. Epodonios/v2ray-configs (Sub1..Sub20 + Splitted-By-Protocol + All)
    *[f"https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Sub{i}.txt" for i in range(1, 21)],
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vmess.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/trojan.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/ss.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt",
    # 5. peasoft/NoMoreWalls
    "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.txt",
    "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list_raw.txt",
    # 6. soroushmirzaei/telegram-configs-collector
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/vless",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/vmess",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/trojan",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/shadowsocks",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/reality",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/subscribe/protocols/vless",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/subscribe/protocols/vmess",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/subscribe/protocols/trojan",
    # 7. MrPooyaX/VpnsFucking
    "https://raw.githubusercontent.com/MrPooyaX/VpnsFucking/main/Shenzo.txt",
    # 8. LalatinaHub/Mineral
    "https://raw.githubusercontent.com/LalatinaHub/Mineral/master/result/nodes",
    # 9. ebrasha/free-v2ray-public-list
    "https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/main/all_extracted_configs.txt",
    "https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/main/vless_configs.txt",
    "https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/main/vmess_configs.txt",
    "https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/main/trojan_configs.txt",
    "https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/main/ss_configs.txt",
    # 10. Pawdroid/Free-servers
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
    # 11. mfuu/v2ray
    "https://raw.githubusercontent.com/mfuu/v2ray/master/v2ray",
    # 12. aiboboxx/v2rayfree
    "https://raw.githubusercontent.com/aiboboxx/v2rayfree/main/v2",
    # 13. mahdibland/V2RayAggregator
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge_base64.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/Eternity",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vless.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vmess.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/trojan.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/ss.txt",
    # 14. freefq/free
    "https://raw.githubusercontent.com/freefq/free/master/v2",
    # 15. vpei/Free-Node-Merge
    "https://raw.githubusercontent.com/vpei/Free-Node-Merge/main/o/node.txt",
    # 16. Leon406/SubCrawler
    "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/vless",
    "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/v2",
    "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/all",
    "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/tr",
    "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/ss",
    # 17. yaney01/autov2ray
    "https://raw.githubusercontent.com/yaney01/autov2ray/main/v2ray",
    # 18. Jsnzkpg/Jsnzkpg
    "https://raw.githubusercontent.com/Jsnzkpg/Jsnzkpg/Jsnzkpg/Jsnzkpg",
    # 19. w1770946466/Auto_proxy
    "https://raw.githubusercontent.com/w1770946466/Auto_proxy/main/Long_term_subscription_num",
    *[f"https://raw.githubusercontent.com/w1770946466/Auto_proxy/main/Long_term_subscription{i}" for i in range(1, 9)],
    # 20. zyzmjt/free-proxies
    "https://raw.githubusercontent.com/zyzmjt/free-proxies/main/f.txt",
    # 21. ts-sf/fly
    "https://raw.githubusercontent.com/ts-sf/fly/main/v2",
    # 22. Alvin9999/new-pac
    "https://raw.githubusercontent.com/Alvin9999/new-pac/master/v2ray",
    "https://raw.githubusercontent.com/Alvin9999/new-pac/master/ss",
    # 23. LonUp/NodeList
    "https://raw.githubusercontent.com/LonUp/NodeList/main/V2RAY/Latest.txt",
    "https://raw.githubusercontent.com/LonUp/NodeList/main/Clash/Node.yaml",
    # 24. ermaozi/get_subscribe
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
    # 25. RenaLio/Mux2sub
    "https://raw.githubusercontent.com/RenaLio/Mux2sub/main/urllist.txt",
    "https://raw.githubusercontent.com/RenaLio/Mux2sub/main/sub_list",
    # 26. KwinLm/V2ray
    "https://raw.githubusercontent.com/KwinLm/V2ray/main/V2ray",
    # 27. go4sharing/sub
    "https://raw.githubusercontent.com/go4sharing/sub/main/sub.yaml",
    # 28. NiREvil/vless
    "https://raw.githubusercontent.com/NiREvil/vless/main/sub/vless.txt",
    "https://raw.githubusercontent.com/NiREvil/vless/main/sub/SSTime",
    "https://raw.githubusercontent.com/NiREvil/vless/main/sub/Fragment",
    # 29. igareck/vpn-configs-for-russia
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Cable.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-checked.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_SS+All_RUS.txt",
    # Extra high-yield public aggregators
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/all_configs.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/vless.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/hysteria2.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt",
    "https://raw.githubusercontent.com/arshiacomplus/v2rayExtractor/main/mix/sub.html",
    "https://raw.githubusercontent.com/arshiacomplus/v2rayExtractor/main/vless.html",
    "https://raw.githubusercontent.com/AvenCores/goida-vpn-configs/main/githubmirror/1.txt",
    "https://raw.githubusercontent.com/AvenCores/goida-vpn-configs/main/githubmirror/26.txt",
    "https://raw.githubusercontent.com/STR97/STRUGOV/main/STR.BYPASS",
    "https://raw.githubusercontent.com/zieng2/wl/main/vless.txt",
    "https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt",
]

AGGREGATOR_LIST_URLS: list[str] = [
    "https://raw.githubusercontent.com/RenaLio/Mux2sub/main/urllist.txt",
    "https://raw.githubusercontent.com/RenaLio/Mux2sub/main/sub_list",
    "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/list",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/list_raw.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_list.json",
]

GITHUB_SEARCH_QUERIES: list[str] = [
    "vless reality sub",
    "v2ray-configs",
    "free-v2ray",
    "sing-box sub",
    "white-list vless",
    "xray-configs",
]

_RAW_GH_RE = re.compile(
    r"^https?://raw\.githubusercontent\.com/([^/]+)/([^/]+)/(?:refs/heads/)?([^/]+)/(.+)$"
)
_URL_EXTRACT_RE = re.compile(
    r"https?://(?:raw\.githubusercontent\.com|cdn\.jsdelivr\.net/gh|gist\.githubusercontent\.com)/[^\s\"'<>()\[\]]+"
)
_SUB_FILE_RE = re.compile(
    r"(?:^|/)(?:sub\d*|vless|vmess|trojan|ss|hysteria2?|hy2|tuic|reality|mix|all[^/]*|nodes?|config[^/]*|list[^/]*|v2ray|xray|sing[-_]?box|clash|white[-_]?list[^/]*)(?:\.(?:txt|yaml|yml|json|list|conf))?$",
    re.IGNORECASE,
)


def raw_to_jsdelivr(url: str) -> str | None:
    """Convert raw.githubusercontent.com URL to cdn.jsdelivr.net/gh mirror."""
    m = _RAW_GH_RE.match(url.strip())
    if not m:
        return None
    owner, repo, branch, path = m.groups()
    return f"https://cdn.jsdelivr.net/gh/{owner}/{repo}@{branch}/{path}"


def extract_urls_from_text(text: str) -> list[str]:
    """Extract raw GitHub / jsDelivr subscription URLs from arbitrary text or JSON."""
    seen: set[str] = set()
    result: list[str] = []
    for match in _URL_EXTRACT_RE.findall(text or ""):
        cleaned = match.rstrip(".,;:)]}\"'`\\")
        if len(cleaned) < 25 or cleaned in seen:
            continue
        if any(cleaned.lower().endswith(ext) for ext in (".png", ".jpg", ".jpeg", ".gif", ".svg", ".md", ".py", ".sh", ".bat")):
            continue
        seen.add(cleaned)
        result.append(cleaned)
    return result


def load_sources_cache(path: Path) -> list[str]:
    """Load cached subscription URLs from sources_cache.json, merged with BASE_SOURCES."""
    urls: list[str] = list(BASE_SOURCES)
    seen = set(urls)
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            items = data.get("sources", []) if isinstance(data, dict) else data
            if isinstance(items, list):
                for u in items:
                    if isinstance(u, str) and u.startswith("http") and u not in seen:
                        seen.add(u)
                        urls.append(u)
        except Exception:
            pass
    return urls


def save_sources_cache(path: Path, sources: list[str], meta: dict[str, Any] | None = None) -> None:
    """Persist discovered working sources and metadata to sources_cache.json."""
    deduped = list(dict.fromkeys(u for u in sources if isinstance(u, str) and u.startswith("http")))
    payload: dict[str, Any] = {
        "updated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "count": len(deduped),
        "meta": meta or {},
        "sources": deduped,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


async def _gh_get_json(
    session: aiohttp.ClientSession, url: str, headers: dict[str, str], timeout_sec: float = 10.0
) -> Any:
    try:
        async with session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=timeout_sec)) as resp:
            if resp.status == 200:
                return await resp.json()
    except Exception:
        pass
    return None


async def _probe_url_alive(
    session: aiohttp.ClientSession, url: str, sem: asyncio.Semaphore, timeout_sec: float = 6.0
) -> str | None:
    """Verify URL returns 200 and non-empty body, falling back to jsDelivr if needed."""
    candidates = [url]
    mirror = raw_to_jsdelivr(url)
    if mirror:
        candidates.append(mirror)

    async with sem:
        for candidate in candidates:
            try:
                async with session.get(
                    candidate,
                    headers={"User-Agent": USER_AGENT},
                    timeout=aiohttp.ClientTimeout(total=timeout_sec),
                ) as resp:
                    if resp.status == 200:
                        chunk = await resp.content.read(256)
                        if chunk and len(chunk.strip()) > 0:
                            return url
            except Exception:
                continue
    return None


async def discover_github_sources(
    token: str | None = None,
    max_total: int = 600,
    days: int = 7,
    cache_path: Path | None = None,
) -> list[str]:
    """Discover 500+ active subscription URLs via GitHub API, repo trees, and aggregators."""
    gh_token = token or os.environ.get("GITHUB_TOKEN", "").strip()
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": USER_AGENT,
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if gh_token:
        headers["Authorization"] = f"Bearer {gh_token}"

    candidates: list[str] = []
    seen_candidates: set[str] = set()

    def add_candidate(u: str) -> None:
        if u and u.startswith("http") and u not in seen_candidates:
            seen_candidates.add(u)
            candidates.append(u)

    for u in BASE_SOURCES:
        add_candidate(u)
    if cache_path and cache_path.exists():
        for u in load_sources_cache(cache_path):
            add_candidate(u)

    since_date = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d")

    connector = aiohttp.TCPConnector(limit=60, ssl=False)
    async with aiohttp.ClientSession(connector=connector) as session:
        # 1. Harvest URL lists from aggregator lists
        agg_tasks = [
            session.get(u, headers={"User-Agent": USER_AGENT}, timeout=aiohttp.ClientTimeout(total=8))
            for u in AGGREGATOR_LIST_URLS
        ]
        agg_resps = await asyncio.gather(*agg_tasks, return_exceptions=True)
        for resp in agg_resps:
            if isinstance(resp, Exception):
                continue
            try:
                async with resp:
                    if resp.status == 200:
                        text = await resp.text(errors="ignore")
                        for extracted in extract_urls_from_text(text):
                            add_candidate(extracted)
            except Exception:
                pass

        # 2. Search recently updated repositories via GitHub Search API
        discovered_repos: list[tuple[str, str]] = []
        seen_repos: set[str] = set()

        for query in GITHUB_SEARCH_QUERIES:
            q_enc = quote(f"{query} pushed:>{since_date}")
            url = f"https://api.github.com/search/repositories?q={q_enc}&sort=updated&order=desc&per_page=20"
            data = await _gh_get_json(session, url, headers)
            if isinstance(data, dict):
                for item in data.get("items", []):
                    full_name = item.get("full_name")
                    branch = item.get("default_branch") or "main"
                    if full_name and full_name not in seen_repos:
                        seen_repos.add(full_name)
                        discovered_repos.append((full_name, branch))

        # 3. Search code endpoint (requires GITHUB_TOKEN in GitHub Actions)
        if gh_token:
            for query in GITHUB_SEARCH_QUERIES[:4]:
                q_enc = quote(f"{query} raw.githubusercontent.com")
                url = f"https://api.github.com/search/code?q={q_enc}&per_page=25"
                data = await _gh_get_json(session, url, headers)
                if isinstance(data, dict):
                    for item in data.get("items", []):
                        repo = item.get("repository", {})
                        full_name = repo.get("full_name")
                        branch = repo.get("default_branch") or "main"
                        path = item.get("path", "")
                        if full_name and path:
                            add_candidate(f"https://raw.githubusercontent.com/{full_name}/{branch}/{path}")
                        if full_name and full_name not in seen_repos:
                            seen_repos.add(full_name)
                            discovered_repos.append((full_name, branch))

        # 4. Walk git trees of top discovered repositories to extract subscription files
        tree_sem = asyncio.Semaphore(10)

        async def inspect_repo(full_name: str, branch: str) -> None:
            async with tree_sem:
                tree_url = f"https://api.github.com/repos/{full_name}/git/trees/{branch}?recursive=1"
                tree_data = await _gh_get_json(session, tree_url, headers, timeout_sec=8.0)
                if not isinstance(tree_data, dict):
                    return
                added_from_repo = 0
                for entry in tree_data.get("tree", []):
                    if entry.get("type") != "blob":
                        continue
                    path = entry.get("path", "")
                    if not path or len(path) > 160:
                        continue
                    if _SUB_FILE_RE.search(path):
                        add_candidate(f"https://raw.githubusercontent.com/{full_name}/{branch}/{path}")
                        added_from_repo += 1
                        if added_from_repo >= 25:
                            break

        await asyncio.gather(*(inspect_repo(r, b) for r, b in discovered_repos[:45]), return_exceptions=True)

        # 5. Probe candidate URLs and prune dead 404s up to max_total
        probe_pool = candidates[: max_total * 2]
        sem = asyncio.Semaphore(50)
        results = await asyncio.gather(*(_probe_url_alive(session, u, sem) for u in probe_pool))
        working = [u for u in results if u is not None]

    # Ensure all BASE_SOURCES that didn't time out or fallback stay prioritized
    final_list = list(dict.fromkeys(working))[:max_total]
    if len(final_list) < 50:
        for u in BASE_SOURCES:
            if u not in final_list:
                final_list.append(u)

    if cache_path:
        save_sources_cache(
            cache_path,
            final_list,
            meta={
                "candidates_checked": len(probe_pool),
                "repos_inspected": len(discovered_repos),
                "used_github_token": bool(gh_token),
            },
        )
    return final_list
