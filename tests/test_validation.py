from __future__ import annotations

import io
import ipaddress
import json
import os
import re
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_upstream
import validate


class ConfigRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = (ROOT / "dist" / "shadowrocket.conf").read_text(encoding="utf-8")

    def assert_rejected(self, text: str) -> None:
        with self.assertRaises(ValueError):
            validate.validate_config(text)

    def test_current_config_and_generated_inventory(self) -> None:
        validate.validate_generated()
        validate.validate_config(self.text)

    def test_encrypted_dns_protocols_and_hosts_are_exact(self) -> None:
        self.assertNotIn("#proxy", self.text)
        self.assertNotIn("direct-dns-server =", self.text)
        self.assertNotIn("use-local-host-item-for-proxy =", self.text)
        self.assertIn(f"dns-server = {validate.PRIMARY_DNS}", self.text)
        self.assertIn(f"fallback-dns-server = {validate.FALLBACK_DNS}", self.text)
        self.assert_rejected(self.text.replace("quic://dns.alidns.com:853", "tls://dns.alidns.com:853"))
        marker = "fallback-dns-server ="
        self.assert_rejected(self.text.replace(marker, f"direct-dns-server = {validate.PRIMARY_DNS}\n{marker}"))
        self.assert_rejected(self.text.replace("ipv6 = true", "use-local-host-item-for-proxy = true\nipv6 = true"))
        self.assertEqual(validate.data_lines(validate.sections(self.text)["Host"]), list(validate.DNS_HOSTS))
        self.assert_rejected(self.text.replace("dns.alidns.com = 223.5.5.5", "dns.alidns.com = 223.6.6.6"))
        self.assert_rejected(self.text.replace("doh.pub = 120.53.53.53", "doh.pub = 1.12.12.12"))
        self.assert_rejected(self.text.replace("dot.pub = 120.53.53.53", "dot.pub = 1.12.12.12"))

    def test_authoritative_service_rule_sets_have_exact_order_and_types(self) -> None:
        ordered = [validate.GENERATED_RULES[name] for name in ("github", "apple", "icloud", "microsoft", "private", "proxy", "direct")]
        positions = [self.text.index(rule) for rule in ordered]
        self.assertEqual(positions, sorted(positions))
        for name in ("github", "apple", "icloud", "microsoft"):
            self.assertTrue(validate.GENERATED_RULES[name].startswith("RULE-SET,"))
        self.assertNotIn("v2ray-rules-dat", self.text)
        self.assert_rejected(self.text.replace(validate.GENERATED_RULES["apple"], "DOMAIN-SET,https://example/apple.list,DIRECT"))

    def test_proxy_node_suffix_is_direct_before_remote_rules(self) -> None:
        rule = "DOMAIN-SUFFIX,kripto.life,DIRECT"
        self.assertIn(rule, self.text)
        self.assertLess(self.text.index(rule), self.text.index(validate.GENERATED_RULES["proxy"]))

    def test_handwritten_service_fallbacks_are_absent_and_rejected(self) -> None:
        for domain in validate.HANDWRITTEN_SERVICE_SUFFIXES:
            self.assertNotIn(f"DOMAIN-SUFFIX,{domain},", self.text)
        marker = validate.GENERATED_RULES["microsoft"]
        self.assert_rejected(self.text.replace(marker, marker + "\nDOMAIN-SUFFIX,office.net,DIRECT"))

    def test_pangolin_stats_is_intercepted_not_direct(self) -> None:
        target = "https://api-access.pangolin-sdk-toutiao1.com/api/ad/union/sdk/stats/batch/?aid=5000546&version_code=5.6.3.2&device_platform=iphone"
        apps = validate.data_lines((ROOT / "rewrites" / "apps.list").read_text(encoding="utf-8").splitlines())
        direct_patterns = [rule.split(",", 2)[1] for rule in apps if rule.startswith("URL-REGEX,") and rule.endswith(",DIRECT")]
        self.assertFalse(any(re.match(pattern, target) for pattern in direct_patterns))
        for suffix in (
            "pangolin-sdk-toutiao-b.com",
            "pangolin-sdk-toutiao.com",
            "pangolin-sdk-toutiao1.com",
            "pangolin-sdk-toutiao2.com",
            "pangolin-sdk-toutiao3.com",
            "pangolin-sdk-toutiao4.com",
            "pangolin-dsp-toutiao.com",
            "pangolin-dsp-toutiao-b.com",
            "pglstatp-toutiao-b.com",
        ):
            rule = f"DOMAIN-SUFFIX,{suffix},REJECT-200"
            self.assertIn(rule, apps)
            self.assertLess(self.text.index(rule), self.text.index(validate.GENERATED_RULES["direct"]))

    def test_bytedance_first_party_ad_hosts_return_empty_dict_before_domain_fallback(self) -> None:
        apps = validate.data_lines((ROOT / "rewrites" / "apps.list").read_text(encoding="utf-8").splitlines())
        dict_rules = [(idx, rule.split(",", 2)[1]) for idx, rule in enumerate(apps) if rule.startswith("URL-REGEX,") and rule.endswith(",REJECT-DICT")]
        self.assertNotIn("*.zijieapi.com", validate.MITM_HOSTS)
        samples = (
            ("ad.zijieapi.com", "https://ad.zijieapi.com/api/ad/v1/banner/"),
            ("ads.zijieapi.com", "https://ads.zijieapi.com/api/ad/v1/aggregate/"),
            ("ads5-normal-hl.zijieapi.com", "https://ads5-normal-hl.zijieapi.com/api/ad/splash/novelapp/v14"),
            ("ads3-normal-lq.zijieapi.com", "https://ads3-normal-lq.zijieapi.com/api/ad/v1/inspire/"),
        )
        for host, url in samples:
            fallback = f"DOMAIN,{host},REJECT-200"
            fallback_idx = apps.index(fallback)
            matched_indices = [idx for idx, pattern in dict_rules if re.match(pattern, url)]
            self.assertTrue(matched_indices, f"missing REJECT-DICT rule for {url}")
            self.assertLess(min(matched_indices), fallback_idx)
            self.assertLess(self.text.index(fallback), self.text.index(validate.GENERATED_RULES["direct"]))
        for host in (
            "p1-ad-sign.byteimg.com",
            "p3-ad-sign.byteimg.com",
            "p6-ad-sign.byteimg.com",
            "p9-ad-sign.byteimg.com",
            "p26-ad-sign.byteimg.com",
        ):
            rule = f"DOMAIN,{host},REJECT-IMG"
            self.assertIn(rule, apps)
            self.assertLess(self.text.index(rule), self.text.index(validate.GENERATED_RULES["direct"]))

    def test_unsafe_full_response_rules_are_absent(self) -> None:
        apps = (ROOT / "rewrites" / "apps.list").read_text(encoding="utf-8")
        for unsafe in ("cupid.iqiyi", "youku.play", "bootpreload", "bootrealtime"):
            self.assertNotIn(unsafe, apps)

    def test_exact_mitm_inventory_rejects_additions_duplicates_and_broadening(self) -> None:
        host_line = f"hostname = {','.join(validate.MITM_HOSTS)}"
        for replacement in (
            host_line + ",extra.example",
            host_line + ",app.bilibili.com",
            host_line.replace("interface.music.163.com,interface3.music.163.com,ipv4.music.163.com", "*.music.163.com"),
            "hostname = *",
        ):
            with self.subTest(replacement=replacement[-40:]):
                self.assert_rejected(self.text.replace(host_line, replacement))
        self.assert_rejected(self.text.replace("enable = true", "enable = false"))
        self.assert_rejected(self.text.replace("enable = true\n", ""))
        self.assert_rejected(self.text.replace("h2 = true", "h2 = false"))

    def test_script_declaration_is_exactly_bound(self) -> None:
        self.assertEqual(validate.data_lines(validate.sections(self.text)["Script"]), [validate.SCRIPT_LINE])
        self.assert_rejected(self.text.replace("feed/index)(?:\\?|$)", "feed/index-old)"))

    def test_mitm_hosts_must_be_required_by_a_rule_and_minimal(self) -> None:
        apps = validate.data_lines((ROOT / "rewrites" / "apps.list").read_text(encoding="utf-8").splitlines())
        url_rewrites = validate.data_lines(validate.sections(self.text)["URL Rewrite"])
        validate.validate_mitm_scope(apps, url_rewrites)
        for broken in (
            validate.MITM_HOSTS + ("unused.example.com",),
            validate.MITM_HOSTS + ("*.snssdk.com",),
            tuple(host for host in validate.MITM_HOSTS if host != "*.pstatp.com"),
        ):
            with self.subTest(hosts=broken[-1]), mock.patch.object(validate, "MITM_HOSTS", broken):
                with self.assertRaises(ValueError):
                    validate.validate_mitm_scope(apps, url_rewrites)

    def test_google_regional_redirect_rules_and_minimal_mitm(self) -> None:
        g_cn_rule = "DOMAIN-SUFFIX,g.cn,PROXY"
        self.assertIn(g_cn_rule, self.text)
        self.assertLess(self.text.index(g_cn_rule), self.text.index(validate.GENERATED_RULES["direct"]))

        url_rewrites = validate.data_lines(validate.sections(self.text)["URL Rewrite"])
        self.assertEqual(url_rewrites, list(validate.URL_REWRITES))

        compiled = []
        for entry in url_rewrites:
            pattern, target, status = entry.split()
            self.assertEqual(status, "302")
            compiled.append((re.compile(pattern), re.sub(r"\$(\d+)", r"\\g<\1>", target)))

        def rewrite(url: str) -> str:
            for regex, replacement in compiled:
                if regex.match(url):
                    return regex.sub(replacement, url)
            return url

        for source, expected in (
            ("http://g.cn", "https://www.google.com/ncr"),
            ("https://www.g.cn/", "https://www.google.com/ncr"),
            ("https://google.cn", "https://www.google.com/ncr"),
            ("https://www.google.cn/", "https://www.google.com/ncr"),
            ("https://google.com.hk", "https://www.google.com/ncr"),
            ("https://www.google.com.hk/", "https://www.google.com/ncr"),
            ("https://www.g.cn/search?q=test", "https://www.google.com/search?q=test"),
            ("https://google.cn/search?q=test&hl=zh-CN", "https://www.google.com/search?q=test&hl=zh-CN"),
            ("https://www.google.com.hk/search?q=test", "https://www.google.com/search?q=test"),
            ("https://www.google.com.hk/?gws_rd=ssl", "https://www.google.com/?gws_rd=ssl"),
            ("https://www.google.com/search?q=test", "https://www.google.com/search?q=test"),
            ("https://www.google.cn.example.com/search?q=test", "https://www.google.cn.example.com/search?q=test"),
        ):
            with self.subTest(source=source):
                self.assertEqual(rewrite(source), expected)

        for host in ("g.cn", "www.g.cn", "google.cn", "www.google.cn", "google.com.hk", "www.google.com.hk"):
            self.assertIn(host, validate.MITM_HOSTS)
        for forbidden in ("www.google.com", "*.g.cn", "*.google.cn", "*.google.com.hk"):
            self.assertNotIn(forbidden, validate.MITM_HOSTS)

        self.assert_rejected(self.text.replace(url_rewrites[0], ""))
        self.assert_rejected(self.text.replace("google.cn,google.com.hk", "*.google.cn,google.com.hk"))

    def test_udp_fallback_is_rejected(self) -> None:
        setting = "udp-policy-not-supported-behaviour = REJECT"
        self.assertIn(setting, self.text)
        self.assert_rejected(self.text.replace(setting, "udp-policy-not-supported-behaviour = DIRECT"))
        self.assert_rejected(self.text.replace(setting + "\n", ""))

    def test_hijack_dns_is_enforced(self) -> None:
        setting = "hijack-dns = *:53"
        self.assertIn(setting, self.text)
        self.assert_rejected(self.text.replace(setting, "hijack-dns = 8.8.8.8:53,8.8.4.4:53"))
        self.assert_rejected(self.text.replace(setting + "\n", ""))

    def test_non_address_dns_passthrough_is_disabled(self) -> None:
        for key in ("allow-dns-all", "allow-dns-svcb"):
            setting = f"{key} = false"
            self.assertIn(setting, self.text)
            self.assert_rejected(self.text.replace(setting, f"{key} = true"))
            self.assert_rejected(self.text.replace(setting + "\n", ""))

    def test_google_location_endpoints_are_rejected_before_proxy(self) -> None:
        proxy_index = self.text.index(validate.GENERATED_RULES["proxy"])
        for rule in (
            "DOMAIN,locationhistory.googleapis.com,REJECT-DROP",
            "DOMAIN-SUFFIX,geolocation.googleapis.com,REJECT-DROP",
        ):
            self.assertIn(rule, self.text)
            self.assertLess(self.text.index(rule), proxy_index)

    def test_httpdns_rules_use_reject_drop_with_no_resolve_and_preserve_dns_resolvers(self) -> None:
        direct_index = self.text.index(validate.GENERATED_RULES["direct"])
        expected_rules = (
            "DOMAIN,httpdns-api.aliyuncs.com,REJECT-DROP",
            "DOMAIN,httpdns-sc.aliyuncs.com,REJECT-DROP",
            "DOMAIN,httpdns.alicdn.com,REJECT-DROP",
            "DOMAIN,httpdns.volcengineapi.com,REJECT-DROP",
            "DOMAIN,httpdns.baidu.com,REJECT-DROP",
            "DOMAIN,httpdns.baidubce.com,REJECT-DROP",
            "DOMAIN,httpsdns.baidu.com,REJECT-DROP",
            "DOMAIN,dns.jd.com,REJECT-DROP",
            "DOMAIN,dns.weibo.cn,REJECT-DROP",
            "DOMAIN,httpdns.meituan.com,REJECT-DROP",
            "DOMAIN,httpdns.music.163.com,REJECT-DROP",
            "DOMAIN,httpdns.n.netease.com,REJECT-DROP",
            "DOMAIN,httpdns.bilivideo.com,REJECT-DROP",
            "DOMAIN,kuaishou.httpdns.pro,REJECT-DROP",
            "IP-CIDR,203.107.1.0/24,REJECT-DROP,no-resolve",
            "IP-CIDR,119.29.29.98/31,REJECT-DROP,no-resolve",
            "IP-CIDR,182.254.116.117/32,REJECT-DROP,no-resolve",
            "IP-CIDR,182.254.118.119/32,REJECT-DROP,no-resolve",
        )
        for rule in expected_rules:
            self.assertIn(rule, self.text)
            self.assertLess(self.text.index(rule), direct_index)

        custom_lines = validate.data_lines((ROOT / "rules" / "custom.list").read_text(encoding="utf-8").splitlines())
        resolvers = [ipaddress.ip_address(addr) for addr in ("223.5.5.5", "119.29.29.29", "120.53.53.53")]
        for line in custom_lines:
            if line.startswith(("IP-CIDR,", "IP-CIDR6,")) and ",REJECT" in line:
                network = ipaddress.ip_network(line.split(",")[1], strict=False)
                for resolver in resolvers:
                    self.assertNotIn(resolver, network)

    def test_apple_intelligence_exceptions_precede_direct_apple_rules(self) -> None:
        cutoff = min(
            self.text.index(validate.GENERATED_RULES["apple"]),
            self.text.index(validate.GENERATED_RULES["icloud"]),
        )
        for rule in (
            "DOMAIN,guzzoni.apple.com,PROXY",
            "DOMAIN,gspe1-ssl.ls.apple.com,PROXY",
            "DOMAIN-SUFFIX,smoot.apple.com,PROXY",
            "DOMAIN-SUFFIX,apple-relay.apple.com,PROXY",
            "DOMAIN-SUFFIX,apple-relay.cloudflare.com,PROXY",
            "DOMAIN-SUFFIX,apple-relay.fastly-edge.com,PROXY",
            "DOMAIN-SUFFIX,apple-relay.mask.apple-dns.net,PROXY",
            "DOMAIN,cp4.cloudflare.com,PROXY",
        ):
            self.assertIn(rule, self.text)
            self.assertLess(self.text.index(rule), cutoff)

    def test_skip_proxy_bank_hosts_and_always_reject_url_rewrite(self) -> None:
        self.assertIn("ipv6 = true", self.text)
        self.assertIn("prefer-ipv6 = false", self.text)
        self.assertIn("always-reject-url-rewrite = true", self.text)
        self.assert_rejected(self.text.replace("always-reject-url-rewrite = true", "always-reject-url-rewrite = false"))
        self.assert_rejected(self.text.replace("always-reject-url-rewrite = true\n", ""))
        self.assertIn(",*.ccb.com,*.abchina.com.cn,*.psbc.com", self.text)
        self.assert_rejected(self.text.replace(",*.ccb.com", ""))

    def test_no_resolving_ip_or_geoip_rules_prevent_unknown_domain_dns_leak(self) -> None:
        self.assertNotIn("GEOIP,CN", self.text)
        private_geoip = "RULE-SET,https://raw.githubusercontent.com/Loyalsoldier/geoip/release/surge/private.txt,DIRECT,no-resolve"
        cn_geoip = "RULE-SET,https://raw.githubusercontent.com/Loyalsoldier/geoip/release/surge/cn.txt,DIRECT,no-resolve"
        self.assertIn(private_geoip, self.text)
        self.assertIn(cn_geoip, self.text)
        self.assertLess(self.text.index(private_geoip), self.text.index(cn_geoip))
        for line in validate.data_lines(validate.sections(self.text)["Rule"]):
            if line.startswith(("IP-CIDR,", "IP-CIDR6,")):
                self.assertTrue(line.endswith(",no-resolve"), f"IP rule must use no-resolve: {line}")
        self.assert_rejected(self.text.replace(private_geoip, private_geoip.removesuffix(",no-resolve")))
        self.assert_rejected(self.text.replace(cn_geoip, cn_geoip.removesuffix(",no-resolve")))

    def test_attribution_notice_must_match_the_manifest(self) -> None:
        notices = ROOT / "THIRD_PARTY_NOTICES.md"
        original = notices.read_text(encoding="utf-8")
        manifest = json.loads((ROOT / "vendor" / "manifest.json").read_text(encoding="utf-8"))
        digest = manifest["derivedSources"][0]["localSha256"]
        self.assertIn(digest, original)
        try:
            notices.write_text(original.replace(digest, "0" * 64), encoding="utf-8", newline="\n")
            with self.assertRaises(ValueError):
                validate.validate_vendor()
        finally:
            notices.write_text(original, encoding="utf-8", newline="\n")


class WorkflowRegressionTests(unittest.TestCase):
    def test_yaml_extension_is_inspected_and_rejected_as_extra(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target = root / ".github" / "workflows"
            shutil.copytree(ROOT / ".github" / "workflows", target)
            (target / "extra.yaml").write_text("name: Extra\n", encoding="utf-8")
            with mock.patch.object(validate, "ROOT", root), self.assertRaises(ValueError):
                validate.validate_workflows()

    def test_current_workflows_are_exact(self) -> None:
        validate.validate_workflows()


class GitHubAuthenticationTests(unittest.TestCase):
    def test_check_upstream_uses_gh_token(self) -> None:
        captured = []

        class Response(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                self.close()

        def open_request(request, timeout):
            captured.append((request, timeout))
            return Response(json.dumps([{"sha": "a" * 40}]).encode())

        with mock.patch.dict(os.environ, {"GH_TOKEN": "secret"}), mock.patch("urllib.request.urlopen", side_effect=open_request):
            self.assertEqual(check_upstream.latest_commit("owner/repo", "path"), "a" * 40)
        self.assertEqual(captured[0][0].get_header("Authorization"), "Bearer secret")


if __name__ == "__main__":
    unittest.main()
