"""Fast unit tests (< 3s) covering single 100-server VPS subscription, DPI filtering, and WL rules."""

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
    VPS_HEADERS,
    assign_unique_names,
    generate_all,
)
from scraper import (
    ProxyNode,
    extract_uris_from_content,
    is_dpi_resistant,
    load_existing_vps_nodes,
    parse_and_deduplicate,
    parse_uri,
)
from sources_discovery import (
    BASE_SOURCES,
    extract_urls_from_text,
    load_sources_cache,
    raw_to_jsdelivr,
    save_sources_cache,
)
from whitelist_checker import WhitelistChecker, format_wl_badge


class TestSourcesDiscovery(unittest.TestCase):
    def test_base_sources_prioritize_ru_whitelists(self) -> None:
        self.assertGreaterEqual(len(BASE_SOURCES), 50)
        # RU whitelist repos come first
        self.assertIn("igareck/vpn-configs-for-russia", BASE_SOURCES[0])
        joined = "\n".join(BASE_SOURCES)
        for repo in (
            "igareck/vpn-configs-for-russia",
            "zieng2/wl",
            "AvenCores/goida-vpn-configs",
            "STR97/STRUGOV",
            "barry-far/V2ray-Config",
            "Epodonios/v2ray-configs",
        ):
            self.assertIn(repo, joined)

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
    def test_recursive_b64_and_dpi_filter(self) -> None:
        vless_rel = parse_uri("vless://22222222-2222-2222-2222-222222222222@8.8.8.8:443?security=reality&sni=yandex.ru&pbk=PUBKEY123&fp=chrome#v1")
        vless_plain = parse_uri("vless://22222222-2222-2222-2222-222222222222@8.8.8.8:443?security=none#plain")
        trojan = parse_uri("trojan://secretpass@9.9.9.9:443?sni=google.com#t1")
        ss_cred = base64.urlsafe_b64encode(b"aes-256-gcm:pass123").decode("ascii").rstrip("=")
        ss_node = parse_uri(f"ss://{ss_cred}@4.4.4.4:8388#s1")
        hy2 = parse_uri("hy2://hypass@5.5.5.5:443?sni=apple.com#h1")
        tuic = parse_uri("tuic://33333333-3333-3333-3333-333333333333:tuicpass@6.6.6.6:443?sni=microsoft.com#u1")

        self.assertTrue(is_dpi_resistant(vless_rel))
        self.assertFalse(is_dpi_resistant(vless_plain))
        self.assertTrue(is_dpi_resistant(trojan))
        self.assertFalse(is_dpi_resistant(ss_node))
        self.assertTrue(is_dpi_resistant(hy2))
        self.assertTrue(is_dpi_resistant(tuic))

    def test_vless_xhttp_and_extra_json_and_existing_vps(self) -> None:
        uri = (
            "vless://55555555-5555-5555-5555-555555555555@8.8.4.4:443"
            "?encryption=none&security=reality&sni=vk.com&fp=chrome&pbk=PBK_XHTTP&sid=abcd"
            "&type=xhttp&path=%2Fxhttp&host=cdn.vk.com&mode=packet-up"
            "&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%2C%22noGRPCHeader%22%3Afalse%7D#old_vps_tag"
        )
        node = parse_uri(uri)
        self.assertIsNotNone(node)
        self.assertTrue(is_dpi_resistant(node))
        self.assertEqual(node.transport, "xhttp")
        self.assertEqual(node.extra["mode"], "packet-up")
        self.assertEqual(node.extra["xhttp_extra"]["xPaddingBytes"], "100-1000")

        rebuilt = node.to_uri("⚡ АВТО-ВЫБОР")
        self.assertIn("type=xhttp", rebuilt)
        self.assertIn("mode=packet-up", rebuilt)
        self.assertIn("extra=%7B%22xPaddingBytes%22", rebuilt)

        ob = node_to_singbox_outbound(node, "xhttp-tag", allow_xhttp=True)
        self.assertIsNotNone(ob)
        self.assertEqual(ob["transport"]["type"], "xhttp")

        with tempfile.TemporaryDirectory() as td:
            vps_file = Path(td) / "VPS"
            vps_file.write_text("\n".join(VPS_HEADERS + [uri]), encoding="utf-8")
            loaded = load_existing_vps_nodes(vps_file)
            self.assertEqual(len(loaded), 1)
            self.assertTrue(loaded[0].from_existing_vps)

    def test_clash_yaml_extract(self) -> None:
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


class TestWhitelistChecker(unittest.TestCase):
    def test_ru_bridge_sni_cdn(self) -> None:
        wl = WhitelistChecker()
        self.assertTrue(wl.is_trusted_sni("sub.vk.com"))
        self.assertTrue(wl.is_trusted_sni("tbank.ru"))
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
        ok_bridge, reason_bridge = wl.check_node(
            node_sni, exit_org="Hetzner", entry_country="RU", entry_org="Selectel", run_handshake=False
        )
        self.assertTrue(ok_bridge)
        self.assertEqual(reason_bridge, "WL-RU-BRIDGE")
        self.assertEqual(format_wl_badge(True, "WL-RU-BRIDGE"), "[WL-РФ Мост]")

        with patch.object(wl, "verify_tls_handshake", return_value=True):
            ok, reason = wl.check_node(node_sni, exit_org="DigitalOcean", server_ip="8.8.8.8", run_handshake=True)
            self.assertTrue(ok)
            self.assertEqual(reason, "WL-SNI")
            self.assertEqual(format_wl_badge(True, reason), "[WL-SNI]")


class TestCheckerAnd100Slots(unittest.TestCase):
    def _make_vless(self, idx: int) -> ProxyNode:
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

    def test_quality_gate_and_slot_allocation(self) -> None:
        # Must be rejected: SS, RU, slow zombie (<5 Mbps), high latency (>350ms)
        ss_node = parse_uri(f"ss://{base64.urlsafe_b64encode(b'aes-256-gcm:p').decode().rstrip('=')}@4.4.4.4:8388#ss")
        bad_ss = CheckResult(node=ss_node, alive=True, country_code="DE", latency_ms=40, speed_mbps=90, yt=True, tg=True)
        bad_ru = CheckResult(node=self._make_vless(1), alive=True, country_code="RU", latency_ms=10, speed_mbps=90, yt=True, tg=True)
        bad_slow = CheckResult(node=self._make_vless(2), alive=True, country_code="DE", latency_ms=50, speed_mbps=3.5, yt=True, tg=True)
        bad_lag = CheckResult(node=self._make_vless(3), alive=True, country_code="DE", latency_ms=458, speed_mbps=40, yt=True, tg=True)

        # Auto-select candidate (FI WL bridge, very fast)
        fi_auto = CheckResult(
            node=self._make_vless(4), alive=True, country_code="FI", city_ru="Хельсинки",
            latency_ms=35.0, speed_mbps=95.0, yt=True, tg=True, tt=True, is_wl=True, wl_reason="WL-RU-BRIDGE",
        )
        # 6 no-ads YT nodes with varying pings -> 5 lowest ping must take slots 2-6
        yt_nodes = [
            CheckResult(
                node=self._make_vless(10 + i), alive=True, country_code=cc,
                latency_ms=lat, speed_mbps=30.0, yt=True, tg=True, is_wl=False,
            )
            for i, (cc, lat) in enumerate([("AL", 220), ("KZ", 75), ("AM", 90), ("GE", 110), ("MD", 130), ("AZ", 150)])
        ]
        # Extra WL nodes for slots 7+
        wl_nodes = [
            CheckResult(
                node=self._make_vless(30 + i), alive=True, country_code="DE",
                latency_ms=60 + i, speed_mbps=60.0, yt=True, tg=True, is_wl=True, wl_reason="WL-SNI",
            )
            for i in range(4)
        ]

        ranked = rank_and_select([bad_ss, bad_ru, bad_slow, bad_lag, fi_auto, *yt_nodes, *wl_nodes], top_n=100)
        # 1 auto + 5 yt_no_ads + 4 wl + 1 remaining non-far fallback (AL 220ms) = 11
        self.assertEqual(len(ranked), 11)
        self.assertTrue(all(r.country_code not in BLOCKED_COUNTRIES for r in ranked))
        self.assertTrue(all(is_dpi_resistant(r.node) for r in ranked))

        # Slot 1: Auto-select
        self.assertEqual(ranked[0].slot_role, "auto")
        self.assertEqual(ranked[0].country_code, "FI")

        # Slots 2-6: 5 lowest-ping YT no-ads sorted strictly by ping (75, 90, 110, 130, 150)
        yt_pings = [ranked[i].latency_ms for i in range(1, 6)]
        self.assertEqual(yt_pings, [75, 90, 110, 130, 150])
        for idx in range(1, 6):
            self.assertEqual(ranked[idx].slot_role, "yt_no_ads")
            self.assertEqual(ranked[idx].yt_rank, idx)
            self.assertIn(ranked[idx].country_code, NO_ADS_YT_COUNTRIES)

        # Slots 7-10: strict WL
        for idx in range(6, 10):
            self.assertEqual(ranked[idx].slot_role, "wl")
            self.assertTrue(ranked[idx].is_wl)

        self.assertGreater(calculate_score(fi_auto), 0)


class TestGenerator(unittest.TestCase):
    def test_generate_single_unified_vps(self) -> None:
        n1 = parse_uri("vless://55555555-5555-5555-5555-555555555555@5.6.7.1:443?security=reality&sni=vk.com&pbk=PBK1&type=xhttp&mode=packet-up&extra=%7B%22xPaddingBytes%22%3A%22100-500%22%7D#n1")
        n2 = parse_uri("vless://11111111-1111-1111-1111-111111111102@5.6.7.2:443?security=reality&sni=vk.com&pbk=PBK2#n2")
        n3 = parse_uri("vless://11111111-1111-1111-1111-111111111103@5.6.7.3:443?security=reality&sni=yandex.ru&pbk=PBK3#n3")

        results = [
            CheckResult(node=n1, alive=True, country_code="FI", city_ru="Хельсинки", latency_ms=40.0, speed_mbps=90.0, yt=True, tg=True, tt=True, is_wl=True, wl_reason="WL-RU-BRIDGE"),
            CheckResult(node=n2, alive=True, country_code="KZ", city_ru="Алматы", latency_ms=80.0, speed_mbps=55.0, yt=True, tg=True, tt=True, is_wl=False),
            CheckResult(node=n3, alive=True, country_code="DE", city_ru="Франкфурт", latency_ms=65.0, speed_mbps=75.0, yt=True, tg=True, tt=True, is_wl=True, wl_reason="WL-SNI"),
        ]
        ranked = rank_and_select(results, top_n=100)
        assign_unique_names(ranked)
        self.assertTrue(ranked[0].display_name.startswith("⚡ АВТО-ВЫБОР |"))
        self.assertTrue(ranked[1].display_name.startswith("🎬 YT БЕЗ РЕКЛАМЫ №1 |"))
        self.assertTrue(ranked[2].display_name.startswith("🛡️ "))

        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            paths = generate_all(ranked, out_dir, source_count=512, total_checked=3500)
            vps_lines = paths["vps"].read_text(encoding="utf-8").splitlines()
            self.assertEqual(vps_lines[:5], VPS_HEADERS)
            self.assertEqual(len(vps_lines), 8)  # 5 headers + 3 servers

            readme = paths["readme"].read_text(encoding="utf-8")
            self.assertIn("https://raw.githubusercontent.com/HapyTuk/White-and-Black-lists/main/VPS", readme)
            self.assertNotIn("sub_base64.txt", readme)
            self.assertNotIn("sub_wl.txt", readme)

            sb = json.loads(paths["sub_auto"].read_text(encoding="utf-8"))
            tags = {ob["tag"]: ob for ob in sb["outbounds"]}
            for g in (GROUP_AUTO, GROUP_YT_NO_ADS, GROUP_SPEED_50, GROUP_WL, GROUP_YT_TT, GROUP_TG, GROUP_AI_IG, GROUP_MANUAL):
                self.assertIn(g, tags)


if __name__ == "__main__":
    unittest.main()
