"""Fast unit tests (< 5s) covering all vpn-sub-engine modules."""

from __future__ import annotations

import base64
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from checker import (
    BLOCKED_COUNTRIES,
    NO_ADS_YT_COUNTRIES,
    CheckResult,
    calculate_score,
    node_to_singbox_outbound,
    rank_and_select,
)
from generator import (
    GROUP_AI_IG,
    GROUP_AUTO,
    GROUP_MANUAL,
    GROUP_SPEED_50,
    GROUP_TG,
    GROUP_WL,
    GROUP_YT_NO_ADS,
    GROUP_YT_TT,
    assign_unique_names,
    format_node_name,
    generate_all,
)
from scraper import ProxyNode, extract_uris_from_content, parse_and_deduplicate, parse_uri
from sources_discovery import (
    BASE_SOURCES,
    extract_urls_from_text,
    load_sources_cache,
    raw_to_jsdelivr,
    save_sources_cache,
)
from whitelist_checker import WhitelistChecker


class TestSourcesDiscovery(unittest.TestCase):
    def test_base_sources_and_repos(self) -> None:
        self.assertGreaterEqual(len(BASE_SOURCES), 50)
        joined = "\n".join(BASE_SOURCES)
        required_repos = [
            "barry-far/V2ray-Config",
            "yebekhe/TVC",
            "MahsaNetConfigTopic/config",
            "Epodonios/v2ray-configs",
            "peasoft/NoMoreWalls",
            "soroushmirzaei/telegram-configs-collector",
            "MrPooyaX/VpnsFucking",
            "LalatinaHub/Mineral",
            "ebrasha/free-v2ray-public-list",
            "Pawdroid/Free-servers",
            "mfuu/v2ray",
            "aiboboxx/v2rayfree",
            "mahdibland/V2RayAggregator",
            "freefq/free",
            "vpei/Free-Node-Merge",
            "Leon406/SubCrawler",
            "yaney01/autov2ray",
            "Jsnzkpg/Jsnzkpg",
            "w1770946466/Auto_proxy",
            "zyzmjt/free-proxies",
            "ts-sf/fly",
            "Alvin9999/new-pac",
            "LonUp/NodeList",
            "ermaozi/get_subscribe",
            "RenaLio/Mux2sub",
            "KwinLm/V2ray",
            "go4sharing/sub",
            "NiREvil/vless",
            "igareck/vpn-configs-for-russia",
        ]
        for repo in required_repos:
            self.assertIn(repo, joined, f"Missing base repo: {repo}")

    def test_jsdelivr_and_url_extract_and_cache(self) -> None:
        raw = "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub1.txt"
        self.assertEqual(
            raw_to_jsdelivr(raw),
            "https://cdn.jsdelivr.net/gh/barry-far/V2ray-Config@main/Sub1.txt",
        )
        extracted = extract_urls_from_text(f"link1: {raw}, link2: https://cdn.jsdelivr.net/gh/a/b@main/sub.txt")
        self.assertEqual(len(extracted), 2)

        with tempfile.TemporaryDirectory() as td:
            cache_file = Path(td) / "sources_cache.json"
            save_sources_cache(cache_file, [raw, "https://example.com/sub.txt"], meta={"ok": True})
            loaded = load_sources_cache(cache_file)
            self.assertIn("https://example.com/sub.txt", loaded)


class TestScraper(unittest.TestCase):
    def test_recursive_b64_and_protocols_and_dedup(self) -> None:
        vmess_payload = base64.b64encode(
            json.dumps(
                {
                    "v": "2",
                    "ps": "orig",
                    "add": "1.2.3.4",
                    "port": 443,
                    "id": "11111111-1111-1111-1111-111111111111",
                    "aid": 0,
                    "net": "ws",
                    "tls": "tls",
                    "sni": "vk.com",
                }
            ).encode("utf-8")
        ).decode("ascii")
        vless = "vless://22222222-2222-2222-2222-222222222222@8.8.8.8:443?security=reality&sni=yandex.ru&pbk=PUBKEY123&fp=chrome#v1"
        vless_dup = "vless://22222222-2222-2222-2222-222222222222@8.8.8.8:443?security=reality&sni=yandex.ru&pbk=PUBKEY123&fp=firefox#v2"
        trojan = "trojan://secretpass@9.9.9.9:443?sni=google.com#t1"
        ss_cred = base64.urlsafe_b64encode(b"aes-256-gcm:pass123").decode("ascii").rstrip("=")
        ss = f"ss://{ss_cred}@4.4.4.4:8388#s1"
        hy2 = "hy2://hypass@5.5.5.5:443?sni=apple.com#h1"
        tuic = "tuic://33333333-3333-3333-3333-333333333333:tuicpass@6.6.6.6:443?sni=microsoft.com#u1"
        private_node = "vless://44444444-4444-4444-4444-444444444444@192.168.1.10:443?security=tls#local"
        localhost_node = "vless://44444444-4444-4444-4444-444444444444@localhost:443?security=tls#local2"

        raw_list = "\n".join([vless, vless_dup, f"vmess://{vmess_payload}", trojan, ss, hy2, tuic, private_node, localhost_node])
        # Double-encode with URL-safe base64
        b64_once = base64.urlsafe_b64encode(raw_list.encode("utf-8")).decode("ascii").rstrip("=")
        b64_twice = base64.b64encode(b64_once.encode("utf-8")).decode("ascii")

        nodes = parse_and_deduplicate([b64_twice])
        self.assertEqual(len(nodes), 6)
        protos = {n.protocol for n in nodes}
        self.assertEqual(protos, {"vless", "vmess", "trojan", "ss", "hysteria2", "tuic"})

        # Check VMess ps update and VLESS tag update
        vm = next(n for n in nodes if n.protocol == "vmess")
        vm_out = parse_uri(vm.to_uri("NewName"))
        self.assertIsNotNone(vm_out)
        self.assertEqual(vm_out.original_name, "NewName")

    def test_clash_yaml_and_singbox_json(self) -> None:
        clash_yaml = """
proxies:
  - name: "ClashNode"
    type: vless
    server: 1.1.1.1
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    servername: vk.com
    reality-opts:
      public-key: TESTPBK
      short-id: abcd
"""
        uris_yaml = extract_uris_from_content(clash_yaml)
        self.assertEqual(len(uris_yaml), 1)
        self.assertIn("pbk=TESTPBK", uris_yaml[0])

        sb_json = json.dumps(
            {
                "outbounds": [
                    {
                        "type": "trojan",
                        "tag": "SBNode",
                        "server": "9.9.9.9",
                        "server_port": 443,
                        "password": "pwd",
                        "tls": {"enabled": True, "server_name": "ya.ru"},
                    }
                ]
            }
        )
        uris_json = extract_uris_from_content(sb_json)
        self.assertEqual(len(uris_json), 1)
        self.assertTrue(uris_json[0].startswith("trojan://"))


class TestWhitelistChecker(unittest.TestCase):
    def test_sni_cdn_cidr(self) -> None:
        wl = WhitelistChecker()
        self.assertTrue(wl.is_trusted_sni("sub.vk.com"))
        self.assertTrue(wl.is_trusted_sni("yandex.ru"))
        self.assertFalse(wl.is_trusted_sni("random-unknown-domain.xyz"))
        self.assertTrue(wl.is_trusted_cdn_org("AS13335 Cloudflare, Inc."))
        self.assertTrue(wl.is_trusted_ip("104.16.12.5"))

        node_sni = ProxyNode(
            raw_uri="vless://id@8.8.8.8:443?security=reality&sni=yandex.ru&pbk=abc",
            protocol="vless",
            server="8.8.8.8",
            port=443,
            credential="id",
            sni="yandex.ru",
            pbk="abc",
            security="reality",
        )
        with patch.object(wl, "verify_tls_handshake", return_value=True):
            ok, reason = wl.check_node(node_sni, exit_org="DigitalOcean", server_ip="8.8.8.8", run_handshake=True)
            self.assertTrue(ok)
            self.assertEqual(reason, "WL-SNI")

        ok_cdn, reason_cdn = wl.check_node(node_sni, exit_org="Yandex.Cloud LLC", server_ip="8.8.8.8", run_handshake=False)
        self.assertTrue(ok_cdn)
        self.assertEqual(reason_cdn, "WL-SNI+CDN")


class TestCheckerAndTop5Rule(unittest.TestCase):
    def _make_node(self, idx: int) -> ProxyNode:
        return ProxyNode(
            raw_uri=f"vless://11111111-1111-1111-1111-1111111111{idx:02d}@1.2.3.{idx}:443?security=reality&sni=vk.com&pbk=PBK{idx}#n{idx}",
            protocol="vless",
            server=f"1.2.3.{idx}",
            port=443,
            credential=f"11111111-1111-1111-1111-1111111111{idx:02d}",
            sni="vk.com",
            pbk=f"PBK{idx}",
            security="reality",
        )

    def test_scoring_and_top5_first_row_rule(self) -> None:
        # 1 blocked RU node (must be dropped)
        ru_node = CheckResult(
            node=self._make_node(1),
            alive=True,
            country_code="RU",
            latency_ms=10,
            speed_mbps=200,
            yt=True,
            tg=True,
            tt=True,
        )
        # 1 ultra-fast Germany node (100 Mbps, higher raw score, NOT no_ads_yt -> must start at #6+)
        de_fast = CheckResult(
            node=self._make_node(2),
            alive=True,
            country_code="DE",
            city_ru="Франкфурт",
            latency_ms=40,
            speed_mbps=120.0,
            yt=True,
            tg=True,
            tt=True,
            ig=True,
            ai=True,
            is_wl=True,
        )
        # 6 eligible no-ads YT servers (KZ, AM, AL, GE, MD, AZ) with >=25 Mbps and <=250ms
        no_ads_codes = ["KZ", "AM", "AL", "GE", "MD", "AZ"]
        no_ads_results = [
            CheckResult(
                node=self._make_node(10 + i),
                alive=True,
                country_code=cc,
                latency_ms=80 + i * 10,
                speed_mbps=60.0 - i * 4,
                yt=True,
                tg=True,
                tt=True,
                ai=(i % 2 == 0),
                is_wl=(i < 3),
            )
            for i, cc in enumerate(no_ads_codes)
        ]

        ranked = rank_and_select([ru_node, de_fast, *no_ads_results], top_n=100)
        # RU dropped -> 7 total
        self.assertEqual(len(ranked), 7)
        self.assertTrue(all(r.country_code not in BLOCKED_COUNTRIES for r in ranked))

        # Top-5 strictly first (indices 0..4), all no_ads_yt + 1440p_ready
        for idx in range(5):
            self.assertEqual(ranked[idx].top5_rank, idx + 1)
            self.assertIn(ranked[idx].country_code, NO_ADS_YT_COUNTRIES)
            self.assertTrue(ranked[idx].is_1440p_ready)

        # Ultra-fast DE server is placed right at index 5 (6th place)
        self.assertEqual(ranked[5].country_code, "DE")
        self.assertIsNone(ranked[5].top5_rank)
        self.assertGreater(calculate_score(de_fast), 0)

    def test_singbox_outbound_conversion(self) -> None:
        node = self._make_node(5)
        ob = node_to_singbox_outbound(node, "tag1")
        self.assertIsNotNone(ob)
        self.assertEqual(ob["type"], "vless")
        self.assertEqual(ob["tls"]["reality"]["public_key"], "PBK5")


class TestGenerator(unittest.TestCase):
    def test_generate_all_outputs(self) -> None:
        results: list[CheckResult] = []
        for idx, (cc, city, spd, lat, wl) in enumerate(
            [
                ("KZ", "Алматы", 64.0, 95.0, True),
                ("AM", "Ереван", 42.0, 110.0, False),
                ("DE", "Франкфурт", 78.0, 145.0, True),
            ],
            start=1,
        ):
            node = ProxyNode(
                raw_uri=f"vless://11111111-1111-1111-1111-1111111111{idx:02d}@5.6.7.{idx}:443?security=reality&sni=vk.com&pbk=PBK{idx}#n{idx}",
                protocol="vless",
                server=f"5.6.7.{idx}",
                port=443,
                credential=f"11111111-1111-1111-1111-1111111111{idx:02d}",
                sni="vk.com",
                pbk=f"PBK{idx}",
                security="reality",
            )
            results.append(
                CheckResult(
                    node=node,
                    alive=True,
                    country_code=cc,
                    city_ru=city,
                    latency_ms=lat,
                    speed_mbps=spd,
                    yt=True,
                    tg=True,
                    tt=True,
                    ig=(idx == 3),
                    ai=True,
                    is_wl=wl,
                    wl_reason="WL-SNI" if wl else "",
                )
            )

        ranked = rank_and_select(results, top_n=100)
        assign_unique_names(ranked)
        self.assertTrue(ranked[0].display_name.startswith("🏆 №1 | 🇰🇿 Казахстан (Алматы)"))
        self.assertIn("YouTube(🚫Рекламы·1440p+)", ranked[0].display_name)
        self.assertIn("🚀64 Мбит/с (50+)", ranked[0].display_name)
        self.assertTrue(ranked[0].display_name.endswith("[WL]"))
        self.assertNotIn("🏆 №", ranked[2].display_name)

        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            paths = generate_all(ranked, out_dir, source_count=512, total_checked=3500, repo_slug="demo/vpn-sub-engine")

            # Check sub_auto.json
            sb = json.loads(paths["sub_auto"].read_text(encoding="utf-8"))
            tags = {ob["tag"]: ob for ob in sb["outbounds"]}
            for required_group in (
                GROUP_AUTO,
                GROUP_YT_NO_ADS,
                GROUP_SPEED_50,
                GROUP_WL,
                GROUP_YT_TT,
                GROUP_TG,
                GROUP_AI_IG,
                GROUP_MANUAL,
            ):
                self.assertIn(required_group, tags)
                self.assertGreater(len(tags[required_group]["outbounds"]), 0)
            self.assertEqual(tags[GROUP_AUTO]["interval"], "45s")
            self.assertEqual(tags[GROUP_AUTO]["tolerance"], 50)

            # Check sub.txt
            sub_decoded = base64.b64decode(paths["sub_txt"].read_text(encoding="utf-8")).decode("utf-8")
            lines = [ln for ln in sub_decoded.splitlines() if ln.strip()]
            self.assertTrue(lines[0].startswith("#profile-title: base64:"))
            self.assertEqual(lines[1], "#profile-update-interval: 1")
            self.assertEqual(len(lines), 5)  # 2 headers + 3 nodes
            self.assertIn("%F0%9F%8F%86%20%E2%84%961", lines[2])  # 🏆 №1 first

            # Check sub_wl.txt
            wl_decoded = base64.b64decode(paths["sub_wl"].read_text(encoding="utf-8")).decode("utf-8")
            wl_lines = [ln for ln in wl_decoded.splitlines() if ln.strip() and not ln.startswith("#")]
            self.assertEqual(len(wl_lines), 2)

            # Check README.md
            readme = paths["readme"].read_text(encoding="utf-8")
            self.assertIn("МСК", readme)
            self.assertIn("512", readme)
            self.assertIn("🏆 Топ-5 серверов без рекламы YouTube (1440p+)", readme)
            self.assertIn("Топ-25 лучших серверов", readme)


if __name__ == "__main__":
    unittest.main()
