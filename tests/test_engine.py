"""Fast unit tests (< 3s) covering Xray-core compatibility, true RU WL SNIs, 100-item VPS JSON Array, and Auto-Select."""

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
    node_to_xray_outbound,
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
    generate_all,
)
from scraper import (
    ProxyNode,
    extract_uris_from_content,
    is_dpi_resistant,
    is_xray_compatible,
    load_existing_vps_nodes,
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

PBK_SAMPLE = "4wXbhUoSy9s9bGy9PaK18XVTTw3wXkBDjEusiMHaMB4"


class TestSourcesDiscovery(unittest.TestCase):
    def test_base_sources_prioritize_ru_whitelists(self) -> None:
        self.assertGreaterEqual(len(BASE_SOURCES), 50)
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
    def test_xray_compatibility_rejects_reality_ws_invalid_uuid_and_ss(self) -> None:
        vless_rel_tcp = parse_uri(
            f"vless://22222222-2222-2222-2222-222222222222@8.8.8.8:443?security=reality&sni=yandex.ru&pbk={PBK_SAMPLE}&fp=chrome&type=tcp#ok"
        )
        vless_rel_ws = parse_uri(
            f"vless://22222222-2222-2222-2222-222222222222@8.8.8.8:443?security=reality&sni=itunes.apple.com&pbk={PBK_SAMPLE}&type=ws#bad_ws"
        )
        vless_bad_uuid = parse_uri(
            f"vless://Warpi-Free-Vpn-In-GooglePlay@8.8.8.8:443?security=reality&sni=google.com&pbk={PBK_SAMPLE}&type=xhttp#bad_uuid"
        )
        vless_mlkem = parse_uri(
            f"vless://22222222-2222-2222-2222-222222222222@8.8.8.8:443?encryption=mlkem768x25519plus&security=reality&sni=vk.com&pbk={PBK_SAMPLE}&type=xhttp#bad_enc"
        )
        trojan = parse_uri("trojan://secretpass@9.9.9.9:443?sni=vk.com#t1")
        ss_cred = base64.urlsafe_b64encode(b"aes-256-gcm:pass123").decode("ascii").rstrip("=")
        ss_node = parse_uri(f"ss://{ss_cred}@4.4.4.4:8388#s1")

        self.assertTrue(is_xray_compatible(vless_rel_tcp))
        self.assertFalse(is_xray_compatible(vless_rel_ws))
        self.assertFalse(is_xray_compatible(vless_bad_uuid))
        self.assertFalse(is_xray_compatible(vless_mlkem))
        self.assertTrue(is_xray_compatible(trojan))
        self.assertFalse(is_xray_compatible(ss_node))

    def test_vless_xhttp_and_extra_json_to_xray_outbound(self) -> None:
        uri = (
            f"vless://55555555-5555-5555-5555-555555555555@8.8.4.4:443"
            f"?encryption=none&security=reality&sni=vk.com&fp=chrome&pbk={PBK_SAMPLE}&sid=abcd"
            "&type=xhttp&path=%2Fxhttp&host=cdn.vk.com&mode=packet-up&flow=xtls-rprx-vision"
            "&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%2C%22noGRPCHeader%22%3Afalse%7D#old_vps_tag"
        )
        node = parse_uri(uri)
        self.assertIsNotNone(node)
        self.assertTrue(is_xray_compatible(node))

        ob = node_to_xray_outbound(node, "srv-1")
        self.assertIsNotNone(ob)
        self.assertEqual(ob["protocol"], "vless")
        self.assertEqual(ob["streamSettings"]["network"], "xhttp")
        self.assertEqual(ob["streamSettings"]["xhttpSettings"]["mode"], "packet-up")
        self.assertEqual(ob["streamSettings"]["xhttpSettings"]["extra"]["xPaddingBytes"], "100-1000")
        # flow must be stripped for non-tcp transports
        self.assertNotIn("flow", ob["settings"]["vnext"][0]["users"][0])

    def test_clash_yaml_extract(self) -> None:
        clash_yaml = f"""
proxies:
  - name: "ClashNode"
    type: vless
    server: 1.1.1.1
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    servername: vk.com
    reality-opts:
      public-key: {PBK_SAMPLE}
      short-id: abcd
"""
        uris_yaml = extract_uris_from_content(clash_yaml)
        self.assertEqual(len(uris_yaml), 1)
        self.assertIn(f"pbk={PBK_SAMPLE}", uris_yaml[0])


class TestWhitelistChecker(unittest.TestCase):
    def test_ru_whitelist_rejects_us_sni_and_detects_ru_sni_and_bridge(self) -> None:
        wl = WhitelistChecker()
        self.assertTrue(wl.is_trusted_sni("sub.vk.com"))
        self.assertTrue(wl.is_trusted_sni("tbank.ru"))
        self.assertFalse(wl.is_trusted_sni("itunes.apple.com"))
        self.assertFalse(wl.is_trusted_sni("www.cloudflare.com"))

        us_sni_node = ProxyNode(
            raw_uri=f"vless://11111111-1111-1111-1111-111111111111@8.8.8.8:443?security=reality&sni=itunes.apple.com&pbk={PBK_SAMPLE}",
            protocol="vless",
            server="8.8.8.8",
            port=443,
            credential="11111111-1111-1111-1111-111111111111",
            sni="itunes.apple.com",
            pbk=PBK_SAMPLE,
            security="reality",
        )
        ok_us, _ = wl.check_node(us_sni_node, exit_org="Akamai Technologies", server_ip="172.236.238.71", run_handshake=False)
        self.assertFalse(ok_us)

        ru_sni_node = ProxyNode(
            raw_uri=f"vless://11111111-1111-1111-1111-111111111111@8.8.8.8:443?security=reality&sni=yandex.ru&pbk={PBK_SAMPLE}",
            protocol="vless",
            server="8.8.8.8",
            port=443,
            credential="11111111-1111-1111-1111-111111111111",
            sni="yandex.ru",
            pbk=PBK_SAMPLE,
            security="reality",
        )
        ok_bridge, reason_bridge = wl.check_node(
            ru_sni_node, exit_org="Hetzner", entry_country="RU", entry_org="Selectel", run_handshake=False
        )
        self.assertTrue(ok_bridge)
        self.assertEqual(reason_bridge, "WL-RU-BRIDGE")
        self.assertEqual(format_wl_badge(True, "WL-RU-BRIDGE"), "[WL-РФ Мост]")

        with patch.object(wl, "verify_tls_handshake", return_value=True):
            ok, reason = wl.check_node(ru_sni_node, exit_org="DigitalOcean", server_ip="8.8.8.8", run_handshake=True)
            self.assertTrue(ok)
            self.assertEqual(reason, "WL-SNI")


class TestCheckerAnd100Slots(unittest.TestCase):
    def _make_vless(self, idx: int, subnet_third: int = 3) -> ProxyNode:
        return ProxyNode(
            raw_uri=f"vless://11111111-1111-1111-1111-1111111111{idx:02d}@1.2.{subnet_third}.{idx}:443?security=reality&sni=vk.com&pbk={PBK_SAMPLE}#n{idx}",
            protocol="vless",
            server=f"1.2.{subnet_third}.{idx}",
            port=443,
            credential=f"11111111-1111-1111-1111-1111111111{idx:02d}",
            sni="vk.com",
            pbk=PBK_SAMPLE,
            security="reality",
        )

    def test_quality_gate_subnet_cap_and_5_yt_plus_wl(self) -> None:
        bad_ru = CheckResult(node=self._make_vless(1, 1), alive=True, country_code="RU", latency_ms=10, speed_mbps=90, yt=True, tg=True)
        bad_slow = CheckResult(node=self._make_vless(2, 2), alive=True, country_code="DE", latency_ms=50, speed_mbps=1.5, yt=True, tg=True)
        bad_lag = CheckResult(node=self._make_vless(3, 3), alive=True, country_code="DE", latency_ms=550, speed_mbps=40, yt=True, tg=True)

        # 6 no-ads YT nodes on different /24 subnets -> 5 lowest ping take slots 0..4
        yt_nodes = [
            CheckResult(
                node=self._make_vless(10 + i, 10 + i), alive=True, country_code=cc,
                latency_ms=lat, speed_mbps=30.0, yt=True, tg=True, is_wl=False,
            )
            for i, (cc, lat) in enumerate([("AL", 220), ("KZ", 75), ("AM", 90), ("GE", 110), ("MD", 130), ("AZ", 150)])
        ]
        # 4 WL nodes in SAME /24 subnet -> /24 cap allows max 2!
        same_subnet_wl = [
            CheckResult(
                node=self._make_vless(30 + i, 99), alive=True, country_code="FI",
                latency_ms=40 + i, speed_mbps=60.0, yt=True, tg=True, is_wl=True, wl_reason="WL-SNI",
            )
            for i in range(4)
        ]

        ranked = rank_and_select([bad_ru, bad_slow, bad_lag, *yt_nodes, *same_subnet_wl], top_n=99)
        self.assertTrue(all(r.country_code not in BLOCKED_COUNTRIES for r in ranked))
        self.assertTrue(all(is_dpi_resistant(r.node) for r in ranked))

        # First 5: 5 lowest-ping YT no-ads (75, 90, 110, 130, 150)
        self.assertEqual([ranked[i].latency_ms for i in range(5)], [75, 90, 110, 130, 150])
        for idx in range(5):
            self.assertEqual(ranked[idx].slot_role, "yt_no_ads")
            self.assertEqual(ranked[idx].yt_rank, idx + 1)
            self.assertIn(ranked[idx].country_code, NO_ADS_YT_COUNTRIES)

        # Same /24 WL nodes capped at 2
        fi_wl = [r for r in ranked if r.country_code == "FI" and r.slot_role == "wl"]
        self.assertEqual(len(fi_wl), 2)
        self.assertGreater(calculate_score(fi_wl[0]), 0)


class TestGeneratorXrayArray(unittest.TestCase):
    def test_vps_xray_json_array_with_all_server_autoselect_and_roundtrip(self) -> None:
        n1 = parse_uri(f"vless://55555555-5555-5555-5555-555555555555@5.6.7.1:443?security=reality&sni=vk.com&pbk={PBK_SAMPLE}&type=xhttp&mode=packet-up&extra=%7B%22xPaddingBytes%22%3A%22100-500%22%7D#n1")
        n2 = parse_uri(f"vless://11111111-1111-1111-1111-111111111102@5.6.8.2:443?security=reality&sni=vk.com&pbk={PBK_SAMPLE}#n2")
        n3 = parse_uri(f"vless://11111111-1111-1111-1111-111111111103@5.6.9.3:443?security=reality&sni=yandex.ru&pbk={PBK_SAMPLE}#n3")

        results = [
            CheckResult(node=n1, alive=True, country_code="KZ", city_ru="Алматы", latency_ms=80.0, speed_mbps=55.0, yt=True, tg=True, tt=True, is_wl=True, wl_reason="WL-SNI"),
            CheckResult(node=n2, alive=True, country_code="AM", city_ru="Ереван", latency_ms=95.0, speed_mbps=40.0, yt=True, tg=True, tt=True, is_wl=False),
            CheckResult(node=n3, alive=True, country_code="FI", city_ru="Хельсинки", latency_ms=40.0, speed_mbps=90.0, yt=True, tg=True, tt=True, is_wl=True, wl_reason="WL-RU-BRIDGE"),
        ]
        ranked = rank_and_select(results, top_n=99)
        assign_unique_names(ranked)

        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            paths = generate_all(ranked, out_dir, source_count=227, total_checked=4500)

            vps_arr = json.loads(paths["vps"].read_text(encoding="utf-8"))
            self.assertIsInstance(vps_arr, list)
            # Item #1 = Auto-select containing ALL 3 servers, followed by 3 individual configs = 4 items
            self.assertEqual(len(vps_arr), 4)
            auto_item = vps_arr[0]
            self.assertTrue(auto_item["remarks"].startswith("⚡ АВТО-ВЫБОР (Все 3 серверов)"))
            srv_tags = [ob["tag"] for ob in auto_item["outbounds"] if ob["tag"].startswith("srv-")]
            self.assertEqual(srv_tags, ["srv-1", "srv-2", "srv-3"])
            self.assertEqual(auto_item["routing"]["balancers"][0]["strategy"]["type"], "leastPing")
            self.assertEqual(auto_item["burstObservatory"]["subjectSelector"], ["srv-"])
            self.assertTrue(vps_arr[1]["remarks"].startswith("🎬 YT БЕЗ РЕКЛАМЫ №1"))
            self.assertTrue(vps_arr[2]["remarks"].startswith("🎬 YT БЕЗ РЕКЛАМЫ №2"))
            self.assertTrue(vps_arr[3]["remarks"].startswith("🛡️ "))

            # Round-trip recovery from Xray JSON Array VPS
            recovered = load_existing_vps_nodes(paths["vps"])
            self.assertEqual(len(recovered), 3)
            self.assertTrue(all(n.from_existing_vps for n in recovered))

            readme = paths["readme"].read_text(encoding="utf-8")
            self.assertIn("https://raw.githubusercontent.com/HapyTuk/White-and-Black-lists/main/VPS", readme)
            sb = json.loads(paths["sub_auto"].read_text(encoding="utf-8"))
            for g in (GROUP_AUTO, GROUP_YT_NO_ADS, GROUP_SPEED_50, GROUP_WL, GROUP_YT_TT, GROUP_TG, GROUP_AI_IG, GROUP_MANUAL):
                self.assertIn(g, {ob["tag"]: ob for ob in sb["outbounds"]})


if __name__ == "__main__":
    unittest.main()
