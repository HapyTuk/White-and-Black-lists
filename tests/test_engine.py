"""Fast unit tests (< 3s) covering all vpn-sub-engine modules including VPS plain format & xhttp+extra."""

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
from whitelist_checker import WhitelistChecker


class TestSourcesDiscovery(unittest.TestCase):
    def test_base_sources_and_repos(self) -> None:
        self.assertGreaterEqual(len(BASE_SOURCES), 50)
        joined = "\n".join(BASE_SOURCES)
        for repo in (
            "barry-far/V2ray-Config",
            "yebekhe/TVC",
            "Epodonios/v2ray-configs",
            "igareck/vpn-configs-for-russia",
            "mahdibland/V2RayAggregator",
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

        raw_list = "\n".join([vless, vless_dup, f"vmess://{vmess_payload}", trojan, ss, hy2, tuic, private_node])
        b64_once = base64.urlsafe_b64encode(raw_list.encode("utf-8")).decode("ascii").rstrip("=")
        b64_twice = base64.b64encode(b64_once.encode("utf-8")).decode("ascii")

        nodes = parse_and_deduplicate([b64_twice])
        self.assertEqual(len(nodes), 6)
        self.assertEqual({n.protocol for n in nodes}, {"vless", "vmess", "trojan", "ss", "hysteria2", "tuic"})

        vm = next(n for n in nodes if n.protocol == "vmess")
        vm_out = parse_uri(vm.to_uri("NewName"))
        self.assertIsNotNone(vm_out)
        self.assertEqual(vm_out.original_name, "NewName")

    def test_vless_xhttp_and_extra_json_and_existing_vps(self) -> None:
        uri = (
            "vless://55555555-5555-5555-5555-555555555555@8.8.4.4:443"
            "?encryption=none&security=reality&sni=vk.com&fp=chrome&pbk=PBK_XHTTP&sid=abcd"
            "&type=xhttp&path=%2Fxhttp&host=cdn.vk.com&mode=packet-up"
            "&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%2C%22noGRPCHeader%22%3Afalse%7D#old_vps_tag"
        )
        node = parse_uri(uri)
        self.assertIsNotNone(node)
        self.assertEqual(node.transport, "xhttp")
        self.assertEqual(node.extra["mode"], "packet-up")
        self.assertEqual(node.extra["xhttp_extra"]["xPaddingBytes"], "100-1000")
        self.assertFalse(node.extra["xhttp_extra"]["noGRPCHeader"])

        rebuilt = node.to_uri("🏆 №1 | 🇰🇿 Казахстан")
        self.assertIn("type=xhttp", rebuilt)
        self.assertIn("mode=packet-up", rebuilt)
        self.assertIn("extra=%7B%22xPaddingBytes%22", rebuilt)

        ob = node_to_singbox_outbound(node, "xhttp-tag", allow_xhttp=True)
        self.assertIsNotNone(ob)
        self.assertEqual(ob["transport"]["type"], "xhttp")
        self.assertEqual(ob["transport"]["mode"], "packet-up")
        self.assertEqual(ob["transport"]["extra"]["xPaddingBytes"], "100-1000")
        self.assertIsNone(node_to_singbox_outbound(node, "xhttp-tag", allow_xhttp=False))

        with tempfile.TemporaryDirectory() as td:
            vps_file = Path(td) / "VPS"
            vps_file.write_text("\n".join(VPS_HEADERS + [uri]), encoding="utf-8")
            loaded = load_existing_vps_nodes(vps_file)
            self.assertEqual(len(loaded), 1)
            self.assertTrue(loaded[0].from_existing_vps)
            self.assertEqual(loaded[0].transport, "xhttp")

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


class TestWhitelistChecker(unittest.TestCase):
    def test_sni_cdn_cidr(self) -> None:
        wl = WhitelistChecker()
        self.assertTrue(wl.is_trusted_sni("sub.vk.com"))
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
        ru_node = CheckResult(
            node=self._make_node(1), alive=True, country_code="RU", latency_ms=10, speed_mbps=200, yt=True, tg=True, tt=True
        )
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
            wl_reason="WL-CDN",
        )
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
                wl_reason="WL-SNI" if i < 3 else "",
            )
            for i, cc in enumerate(["KZ", "AM", "AL", "GE", "MD", "AZ"])
        ]

        ranked = rank_and_select([ru_node, de_fast, *no_ads_results], top_n=100)
        self.assertEqual(len(ranked), 7)
        self.assertTrue(all(r.country_code not in BLOCKED_COUNTRIES for r in ranked))
        for idx in range(5):
            self.assertEqual(ranked[idx].top5_rank, idx + 1)
            self.assertIn(ranked[idx].country_code, NO_ADS_YT_COUNTRIES)
            self.assertTrue(ranked[idx].is_1440p_ready)
        self.assertEqual(ranked[5].country_code, "DE")
        self.assertGreater(calculate_score(de_fast), 0)


class TestGenerator(unittest.TestCase):
    def test_generate_all_outputs_vps_and_xhttp(self) -> None:
        xhttp_node = parse_uri(
            "vless://55555555-5555-5555-5555-555555555555@5.6.7.1:443"
            "?security=reality&sni=vk.com&pbk=PBK1&type=xhttp&mode=packet-up"
            "&extra=%7B%22xPaddingBytes%22%3A%22100-500%22%7D#n1"
        )
        n2 = parse_uri("vless://11111111-1111-1111-1111-111111111102@5.6.7.2:443?security=reality&sni=vk.com&pbk=PBK2#n2")
        n3 = parse_uri("vless://11111111-1111-1111-1111-111111111103@5.6.7.3:443?security=reality&sni=vk.com&pbk=PBK3#n3")

        results = [
            CheckResult(node=xhttp_node, alive=True, country_code="KZ", city_ru="Алматы", latency_ms=95.0, speed_mbps=64.0, yt=True, tg=True, tt=True, ai=True, is_wl=True, wl_reason="WL-SNI"),
            CheckResult(node=n2, alive=True, country_code="AM", city_ru="Ереван", latency_ms=110.0, speed_mbps=42.0, yt=True, tg=True, tt=True, is_wl=False),
            CheckResult(node=n3, alive=True, country_code="DE", city_ru="Франкфурт", latency_ms=145.0, speed_mbps=78.0, yt=True, tg=True, tt=True, ig=True, ai=True, is_wl=True, wl_reason="WL-CDN"),
        ]

        ranked = rank_and_select(results, top_n=100)
        assign_unique_names(ranked)
        self.assertIn("[WL-РФ Мост]", ranked[0].display_name)
        self.assertIn("[WL-CDN]", ranked[2].display_name)

        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            paths = generate_all(ranked, out_dir, source_count=512, total_checked=3500)

            # Plain-URI VPS & VPS.txt with exact 5 headers
            vps_lines = paths["vps"].read_text(encoding="utf-8").splitlines()
            self.assertEqual(vps_lines[:5], VPS_HEADERS)
            self.assertEqual(len(vps_lines), 8)  # 5 headers + 3 URIs
            self.assertTrue(vps_lines[5].startswith("vless://"))
            self.assertIn("type=xhttp", vps_lines[5])
            self.assertEqual(paths["vps"].read_text(encoding="utf-8"), paths["vps_txt"].read_text(encoding="utf-8"))

            # sub_auto.json includes xhttp transport + smart routing + all groups
            sb = json.loads(paths["sub_auto"].read_text(encoding="utf-8"))
            tags = {ob["tag"]: ob for ob in sb["outbounds"]}
            for g in (GROUP_AUTO, GROUP_YT_NO_ADS, GROUP_SPEED_50, GROUP_WL, GROUP_YT_TT, GROUP_TG, GROUP_AI_IG, GROUP_MANUAL):
                self.assertIn(g, tags)
                self.assertGreater(len(tags[g]["outbounds"]), 0)
            xhttp_ob = next(ob for ob in sb["outbounds"] if ob.get("transport", {}).get("type") == "xhttp")
            self.assertEqual(xhttp_ob["transport"]["mode"], "packet-up")
            self.assertEqual(xhttp_ob["transport"]["extra"]["xPaddingBytes"], "100-500")
            self.assertTrue(any("domain_suffix" in r for r in sb["route"]["rules"]))

            # sub_base64.txt, sub_wl.txt, history_db.json, qr/, docs/index.html, README.md
            sub_decoded = base64.b64decode(paths["sub_base64"].read_text(encoding="utf-8")).decode("utf-8")
            self.assertIn("❗️Белые и Черные списки❗️", base64.b64decode(sub_decoded.splitlines()[0].split("base64:")[1]).decode("utf-8"))

            wl_decoded = base64.b64decode(paths["sub_wl"].read_text(encoding="utf-8")).decode("utf-8")
            wl_uris = [ln for ln in wl_decoded.splitlines() if ln.strip() and not ln.startswith("#")]
            self.assertEqual(len(wl_uris), 2)

            hist = json.loads(paths["history_db"].read_text(encoding="utf-8"))
            self.assertEqual(hist["total_tracked"], 3)
            self.assertTrue((out_dir / "qr" / "vps.svg").exists())
            self.assertIn("HapyTuk/White-and-Black-lists", paths["readme"].read_text(encoding="utf-8"))
            self.assertIn("❗️Белые и Черные списки❗️", paths["docs_html"].read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
