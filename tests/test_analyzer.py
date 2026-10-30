"""Test suite for endpoint.analyzer.

Run from the repository root::

    python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from endpoint.analyzer import ANALYZER_VERSION, analyze, selftest  # noqa: E402

CONTRACT_KEYS = {
    "verdict",
    "risk_score",
    "confidence",
    "categories",
    "explanation",
    "recommended_action",
    "evidence",
    "redirect_chain",
    "ttl_seconds",
    "engines",
}

VERDICTS = {
    "benign",
    "unknown",
    "suspicious",
    "phishing",
    "malware_distribution",
    "scam",
    "adult",
    "blocked_by_policy",
}
ACTIONS = {"allow", "warn", "block", "quarantine"}
SEVERITIES = {"info", "low", "medium", "high", "critical"}
EVIDENCE_KINDS = {
    "domain_age",
    "blocklist_hit",
    "certificate",
    "redirect",
    "content_similarity",
    "homoglyph",
    "reputation",
    "lexical",
    "tld",
    "shortener",
    "brand_impersonation",
    "obfuscation",
    "download",
    "ip_literal",
    "typosquat",
}

# A broad sample reused by the schema/JSON/determinism tests.
SAMPLE_URLS = [
    "https://github.com/x",
    "https://www.wikipedia.org/wiki/Foo",
    "http://paypa1.com/login",
    "http://gooogle.com/",
    "http://micros0ft.com/login",
    "http://accounts.google.com@evil.tld/",
    "http://192.168.1.1/verify",
    "http://45.33.32.156/login",
    "https://bit.ly/3xK9pQr",
    "http://se-cure-paypal-login.top/account/verify",
    "http://malware.test/payload.exe",
    "http://phishing.test/login",
    "http://evil.example/",
    "http://downloads.example.com/setup.exe",
    "http://free-stuff.zip/download",
    "http://example.com/%2525login",
    "http://example.com/%00",
    "http://example.com/\u202eabc",
    "https://example.com/out?url=http://paypa1.com/login",
    "https://example.com/aB3xK9mQ2pL7vN4wR8tY6uI0oP5zC1vB/",
    "http://xn--pple-43d.com/",
    "http://\u0430pple.com/",
    "http://m\u00fcnchen.de/",
    "http://a.b.c.d.example.com/",
    "http://example.com:1337/",
    "https://example.com/",
    "http://example.com/login",
    "https://example.com/porn/video",
    "http://porn.example.com/",
    "",
    "   ",
    "not a url",
    "http://",
    "https://",
    "javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "mailto:someone@example.com",
    "ftp://example.com/file",
    "file:///etc/passwd",
    "2130706433",
    "http://2130706433/login",
    "github.com",
    "paypa1.com",
    "xn--80ak6aa92e.com",
    "http://example.com/" + "x" * 260,
    "http://user:pass@example.com/",
    "http://example.com/path?url=https%3A%2F%2Fevil.tk%2Flogin",
]

BAD_INPUTS = [
    None,
    "",
    "   ",
    "\t\n",
    "not a url",
    "http://",
    "https://",
    "javascript:alert(1)",
    "data:text/html,<script>",
    "http://[::1",
    "http://example.com:99999999/",
    "http://:80/",
    "http://@/",
    "http://?x=1",
    b"\x00\x01\x02\xff\xfe",
    bytearray(b"http://\xff\xfe"),
    12345,
    True,
    object(),
    [],
    {"url": "http://example.com"},
    "http://" + "a" * 5000 + ".com/",
    "http://example.com/" + "%" * 5000,
    "\u202e" * 100,
    "http://example.com/" + "a" * 1_000_000,
]


def kinds(result):
    return {item["kind"] for item in result["evidence"]}


class TestContract(unittest.TestCase):
    def test_module_version(self):
        self.assertEqual(ANALYZER_VERSION, "1.0.0")

    def test_exact_key_set(self):
        for url in SAMPLE_URLS:
            self.assertEqual(set(analyze(url)), CONTRACT_KEYS, "bad key set for %r" % (url,))

    def test_value_domains(self):
        for url in SAMPLE_URLS:
            result = analyze(url)
            self.assertIn(result["verdict"], VERDICTS, url)
            self.assertIn(result["recommended_action"], ACTIONS, url)
            self.assertIsInstance(result["risk_score"], int)
            self.assertIsInstance(result["confidence"], float)
            self.assertGreaterEqual(result["risk_score"], 0)
            self.assertLessEqual(result["risk_score"], 100)
            self.assertGreaterEqual(result["confidence"], 0.0)
            self.assertLessEqual(result["confidence"], 1.0)
            self.assertGreaterEqual(result["ttl_seconds"], 60)
            self.assertLessEqual(result["ttl_seconds"], 604800)
            self.assertIsInstance(result["categories"], list)
            self.assertTrue(result["categories"])
            for category in result["categories"]:
                self.assertEqual(category, category.lower(), category)
                self.assertNotIn(" ", category)
            self.assertIsInstance(result["explanation"], str)
            self.assertTrue(result["explanation"].strip())
            self.assertLessEqual(len(result["explanation"]), 600)
            self.assertIsInstance(result["redirect_chain"], list)
            self.assertEqual(
                result["engines"],
                {"lexical": ANALYZER_VERSION, "heuristics": ANALYZER_VERSION},
            )

    def test_evidence_shape(self):
        for url in SAMPLE_URLS:
            for item in analyze(url)["evidence"]:
                self.assertEqual(set(item), {"kind", "summary", "severity", "detail"}, url)
                self.assertIn(item["kind"], EVIDENCE_KINDS, url)
                self.assertIn(item["severity"], SEVERITIES, url)
                self.assertIsInstance(item["summary"], str)
                self.assertIsInstance(item["detail"], dict)

    def test_no_raw_score_in_explanation(self):
        for url in SAMPLE_URLS:
            result = analyze(url)
            if result["risk_score"] > 0:
                self.assertNotIn(str(result["risk_score"]), result["explanation"], url)

    def test_unknown_ttl_is_short(self):
        for url in SAMPLE_URLS:
            result = analyze(url)
            if result["verdict"] == "unknown":
                self.assertLessEqual(result["ttl_seconds"], 300, url)
            if result["verdict"] == "benign":
                self.assertEqual(result["ttl_seconds"], 86400, url)

    def test_json_serializable(self):
        for url in SAMPLE_URLS + BAD_INPUTS:
            payload = json.dumps(analyze(url))
            self.assertIsInstance(payload, str)

    def test_deterministic(self):
        for url in SAMPLE_URLS:
            self.assertEqual(analyze(url), analyze(url), url)


class TestRobustness(unittest.TestCase):
    def test_never_raises(self):
        for bad in BAD_INPUTS:
            result = analyze(bad)
            self.assertEqual(set(result), CONTRACT_KEYS, repr(bad)[:60])
            self.assertIn(result["verdict"], VERDICTS)
            self.assertIn(result["recommended_action"], ACTIONS)

    def test_empty_and_none_are_allow(self):
        for bad in (None, "", "   ", "\t\n"):
            result = analyze(bad)
            self.assertIn(result["verdict"], {"benign", "unknown"})
            self.assertEqual(result["recommended_action"], "allow")
            self.assertLessEqual(result["risk_score"], 15)

    def test_non_web_schemes(self):
        for bad in ("javascript:alert(1)", "data:text/html,<script>", "ftp://example.com/x", "file:///etc/passwd"):
            result = analyze(bad)
            self.assertIn(result["verdict"], {"benign", "unknown"}, bad)
            self.assertEqual(result["recommended_action"], "allow", bad)
            self.assertLessEqual(result["risk_score"], 15, bad)
            self.assertTrue(
                "not a" in result["explanation"].lower() and "link" in result["explanation"].lower(),
                result["explanation"],
            )

    def test_mailto_is_benign(self):
        result = analyze("mailto:someone@example.com")
        self.assertEqual(result["verdict"], "benign")
        self.assertEqual(result["recommended_action"], "allow")

    def test_large_input_is_fast_and_safe(self):
        result = analyze("http://example.com/" + "a" * 1_000_000)
        self.assertEqual(set(result), CONTRACT_KEYS)
        self.assertLessEqual(result["risk_score"], 100)

    def test_binary_junk(self):
        for bad in (b"\x00\x01\xff\xfe" * 100, bytes(range(256)) * 50):
            self.assertIn(analyze(bad)["verdict"], VERDICTS)

    def test_control_characters_are_stripped_from_display(self):
        result = analyze("http://evil.tk/\x00\x07login")
        for entry in result["redirect_chain"]:
            self.assertNotIn("\x00", entry)
            self.assertNotIn("\x07", entry)

    def test_host_case_and_trailing_dot_insensitive(self):
        for variant in ("https://GITHUB.COM/x", "https://github.com./x", "https://GitHub.CoM./x"):
            result = analyze(variant)
            reference = analyze("https://github.com/x")
            self.assertEqual(result["verdict"], reference["verdict"], variant)
            self.assertEqual(result["risk_score"], reference["risk_score"], variant)
            self.assertEqual(result["categories"], reference["categories"], variant)
        for variant in ("http://PayPa1.CoM/login", "http://paypa1.com./login"):
            result = analyze(variant)
            reference = analyze("http://paypa1.com/login")
            self.assertEqual(result["verdict"], "phishing", variant)
            self.assertEqual(result["risk_score"], reference["risk_score"], variant)

    def test_bare_host_is_analyzed(self):
        self.assertEqual(analyze("paypa1.com")["verdict"], "phishing")
        self.assertEqual(analyze("github.com")["verdict"], "benign")

    def test_context_is_advisory_only(self):
        honest = analyze("https://example.com/")
        lied = analyze("https://example.com/", {"flags": ["mixed_script_host", "punycode_host"], "host": "evil.tk"})
        self.assertEqual(honest["verdict"], "benign")
        self.assertEqual(lied["verdict"], "benign")
        self.assertEqual(lied["risk_score"], honest["risk_score"])

    def test_context_never_raises(self):
        for context in (None, {}, {"flags": "nope"}, {"flags": [1, 2]}, {"host": 5}, 42, "text"):
            self.assertEqual(set(analyze("https://example.com/", context)), CONTRACT_KEYS)

    def test_context_outer_url_extends_chain(self):
        result = analyze("https://example.com/", {"outer_url": "http://tracker.example/click"})
        self.assertIn("http://tracker.example/click", result["redirect_chain"])


class TestScoringInvariants(unittest.TestCase):
    def test_clean_url_is_benign_and_confident(self):
        for url in ("https://example.com/", "https://example.com/blog/2024/notes", "https://my-bank.example.com/"):
            result = analyze(url)
            self.assertEqual(result["verdict"], "benign", url)
            self.assertLessEqual(result["risk_score"], 15, url)
            self.assertGreaterEqual(result["confidence"], 0.8, url)
            self.assertEqual(result["recommended_action"], "allow", url)

    def test_allowlist_is_benign_with_low_score(self):
        for url in (
            "https://github.com/x",
            "https://www.wikipedia.org/",
            "https://pypi.org/project/requests/",
            "https://www.paypal.com/signin",
            "https://www.microsoft.com/en-us/",
            "https://stackoverflow.com/questions/1",
        ):
            result = analyze(url)
            self.assertEqual(result["verdict"], "benign", url)
            self.assertLessEqual(result["risk_score"], 10, url)
            self.assertGreaterEqual(result["confidence"], 0.8, url)
            self.assertEqual(result["recommended_action"], "allow", url)

    def test_critical_alone_reaches_phishing(self):
        criticals = {
            "brand impersonation": "http://paypal-verify-login.tk/",
            "@ obfuscation": "http://accounts.google.com@evil.tld/",
            "homoglyph": "http://\u0430pple.com/",
            "public ip plus credentials": "http://45.33.32.156/login",
        }
        for label, url in criticals.items():
            result = analyze(url)
            self.assertGreaterEqual(result["risk_score"], 75, label)
            self.assertIn(result["verdict"], {"phishing", "blocked_by_policy"}, label)
            self.assertEqual(result["recommended_action"], "block", label)

    def test_two_medium_signals_reach_suspicious(self):
        pairs = [
            "https://secure-verify.tk/",  # suspicious tld + credential keywords
            "https://a8f3k2m9x7q1z5v4b6n0c3d8.com/" + "z" * 210,  # entropy + length
            "https://a.b.c.d.foo.tk/",  # subdomain depth + suspicious tld
            "https://secure-verify-account-update.tk/",  # tld + escalated keywords
            "https://evil.tk/paypal/account",  # tld + content similarity
        ]
        for url in pairs:
            result = analyze(url)
            self.assertGreaterEqual(result["risk_score"], 45, url)
            self.assertIn(
                result["verdict"],
                {"suspicious", "phishing", "scam", "malware_distribution"},
                url,
            )
        for single in (
            "https://foo.tk/",
            "https://bit.ly/3xK9pQr",
            "https://example.com/login",
            "https://a8f3k2m9x7q1z5v4b6n0c3d8.com/",
        ):
            alone = analyze(single)
            self.assertLess(alone["risk_score"], 45, single)
            self.assertIn(alone["verdict"], {"unknown", "benign"}, single)

    def test_medium_signal_arithmetic_is_explainable(self):
        result = analyze("https://evil.tk/paypal/account")
        self.assertGreaterEqual(result["risk_score"], 45)
        self.assertIn("suspicious_tld", result["categories"])
        self.assertTrue({"content_similarity"} & kinds(result))
        self.assertTrue({"tld", "lexical", "content_similarity"} <= kinds(result))

    def test_denylist_blocks(self):
        for url in ("http://malware.test/x", "http://phishing.test/", "http://sub.evil.example/a"):
            result = analyze(url)
            self.assertEqual(result["verdict"], "blocked_by_policy", url)
            self.assertEqual(result["risk_score"], 100, url)
            self.assertEqual(result["recommended_action"], "block", url)

    def test_malware_distribution(self):
        result = analyze("http://secure-billing-update.tk/download/setup.exe")
        self.assertEqual(result["verdict"], "malware_distribution")
        self.assertGreaterEqual(result["risk_score"], 70)
        self.assertIn(result["recommended_action"], {"block", "quarantine"})

    def test_scam_verdict(self):
        result = analyze("https://billing-account-verify.tk/")
        self.assertEqual(result["verdict"], "scam")
        self.assertGreaterEqual(result["risk_score"], 60)
        self.assertEqual(result["recommended_action"], "block")

    def test_unknown_needs_low_confidence(self):
        for url in ("https://foo.tk/", "https://bit.ly/3xK9pQr", "https://example.com/login"):
            result = analyze(url)
            if result["verdict"] == "unknown":
                self.assertLess(result["confidence"], 0.5, url)
                self.assertGreaterEqual(result["risk_score"], 20, url)
                self.assertLessEqual(result["risk_score"], 44, url)

    def test_allowlist_wins_over_weak_signals(self):
        result = analyze("https://github.com/%00login")
        self.assertLessEqual(result["risk_score"], 10)
        self.assertEqual(result["recommended_action"], "allow")


class TestSignals(unittest.TestCase):
    """Each signal: fires on a positive example, silent on a negative control."""

    def assert_fires(self, url, category=None, kind=None, label=""):
        result = analyze(url)
        categories = set(result["categories"])
        if category:
            self.assertIn(category, categories, "%s (%s)" % (label or category, url))
        if kind:
            self.assertIn(kind, kinds(result), "%s (%s)" % (label or kind, url))
        return result

    def assert_clean_of(self, url, category=None, kind=None):
        result = analyze(url)
        if category:
            self.assertNotIn(category, set(result["categories"]), url)
        if kind:
            self.assertNotIn(kind, kinds(result), url)
        return result

    def test_signal_ip_literal(self):
        private = self.assert_fires("http://192.168.1.1/login", "ip_literal", "ip_literal")
        self.assertLess(private["risk_score"], 75)
        public = self.assert_fires("http://45.33.32.156/login", "ip_literal", "ip_literal")
        self.assertGreaterEqual(public["risk_score"], 75)
        self.assert_clean_of("https://example.com/login", "ip_literal")
        self.assert_clean_of("https://example.com/banking", "ip_literal")

    def test_signal_at_obfuscation(self):
        result = self.assert_fires("http://accounts.google.com@evil.tld/", "obfuscation")
        self.assertTrue(any(e["kind"] == "obfuscation" for e in result["evidence"]))
        self.assertGreaterEqual(result["risk_score"], 75)
        self.assert_clean_of("https://accounts.google.com/", "obfuscation")

    def test_signal_subdomain_depth(self):
        self.assert_fires("http://a.b.c.d.example.com/", "subdomain_depth")
        self.assert_fires("https://login.secure.account.verify.example.com/", "subdomain_depth")
        self.assert_clean_of("https://www.example.com/", "subdomain_depth")
        self.assert_clean_of("https://en.wikipedia.org/wiki/X", "subdomain_depth")

    def test_signal_nonstandard_port(self):
        self.assert_fires("http://example.com:1337/", "nonstandard_port")
        self.assert_fires("https://example.com:8443/", "nonstandard_port")
        self.assert_clean_of("https://example.com/", "nonstandard_port")
        self.assert_clean_of("http://example.com:8080/", "nonstandard_port")
        self.assert_clean_of("https://example.com:443/", "nonstandard_port")

    def test_signal_obfuscation(self):
        double = self.assert_fires("http://example.com/%2525login", "obfuscation", "obfuscation")
        self.assertGreaterEqual(double["risk_score"], 45)
        self.assert_fires("http://example.com/%00", "obfuscation", "obfuscation")
        self.assert_fires("http://example.com/\u202eabc", "obfuscation", "obfuscation")
        self.assert_fires("http://example.com/\u202dlogin", "obfuscation", "obfuscation")
        self.assert_clean_of("https://example.com/search?q=hello", "obfuscation")
        self.assert_clean_of("https://example.com/path/a%20b", "obfuscation")

    def test_signal_length_and_entropy(self):
        long_url = "https://example.com/" + "a" * 260
        self.assert_fires(long_url, "long_url")
        self.assert_fires("http://a8f3k2m9x7q1z5v4b6n0c3d8.com/", "high_entropy_host")
        self.assert_clean_of("https://example.com/", "long_url")
        self.assert_clean_of("https://my-very-long-blog-post-title-about-things.example.com/", "high_entropy_host")
        self.assert_clean_of("https://example.com/", "high_entropy_host")

    def test_signal_credential_keywords(self):
        self.assert_fires("https://example.com/account/verify", "credential_harvesting")
        self.assert_fires("https://example.com/billing/invoice/payment", "credential_harvesting")
        self.assert_clean_of("https://example.com/blog/how-to-write", "credential_harvesting")
        one = analyze("https://example.com/login")
        many = analyze("https://example.com/login/verify/account/password")
        self.assertGreater(many["risk_score"], one["risk_score"])

    def test_signal_download(self):
        self.assert_fires("http://example.com/setup.exe", "download", "download")
        self.assert_fires("http://example.com/tool.msi", "download", "download")
        self.assert_fires("http://example.com/app.apk", "download", "download")
        self.assert_clean_of("https://example.com/file.txt", "download")
        self.assert_clean_of("https://example.com/image.png", "download")

    def test_signal_executable_tld(self):
        self.assert_fires("http://free-stuff.zip/download", "download")
        self.assert_fires("http://clip.mov/watch", "download")
        self.assert_clean_of("https://example.com/download", "download")

    def test_signal_suspicious_tld(self):
        self.assert_fires("https://foo.tk/", "suspicious_tld", "tld")
        self.assert_fires("https://foo.xyz/", "suspicious_tld", "tld")
        self.assert_fires("https://foo.click/", "suspicious_tld", "tld")
        self.assert_clean_of("https://example.com/", "suspicious_tld")
        self.assert_clean_of("https://example.org/", "suspicious_tld")

    def test_signal_shortener(self):
        result = self.assert_fires("https://bit.ly/3xK9pQr", "shortener", "shortener")
        self.assertGreaterEqual(len(result["redirect_chain"]), 2)
        self.assertGreaterEqual(result["risk_score"], 20)
        self.assertIn(result["verdict"], {"unknown", "suspicious"})
        self.assert_clean_of("https://example.com/x", "shortener")

    def test_shortener_negative_control(self):
        self.assertNotIn("shortener", kinds(analyze("https://example.com/x")))
        self.assertIn("shortener", kinds(analyze("https://t.co/abc")))

    def test_signal_brand_impersonation(self):
        for url in (
            "http://paypal-secure-login.tk/",
            "http://secure-apple-login.tk/",
            "http://microsoft-office365-verify.click/",
            "http://netflix-account-update.tk/",
            "http://dhl-parcel-tracking.tk/",
            "http://paypal.com.evil.tk/",
        ):
            result = self.assert_fires(url, "brand_impersonation", "brand_impersonation")
            self.assertGreaterEqual(result["risk_score"], 75, url)
            self.assertEqual(result["recommended_action"], "block", url)
        self.assert_clean_of("https://www.paypal.com/signin", "brand_impersonation")
        self.assert_clean_of("https://www.apple.com/", "brand_impersonation")
        self.assert_clean_of("https://ups-guide.example.com/", "brand_impersonation")
        self.assert_clean_of("https://groups.example.com/", "brand_impersonation")

    def test_signal_typosquat(self):
        for domain in ("gooogle.com", "micros0ft.com", "paypa1.com", "amaz0n.com", "cloudfare.com", "g00gle.com"):
            result = self.assert_fires("https://" + domain + "/", None, "typosquat")
            self.assertGreaterEqual(result["risk_score"], 45, domain)
        self.assert_clean_of("https://www.google.com/", None, "typosquat")
        self.assert_clean_of("https://github.com/", None, "typosquat")

    def test_signal_homoglyph(self):
        mixed = self.assert_fires("http://\u0430pple.com/", "homoglyph", "homoglyph")
        self.assertGreaterEqual(mixed["risk_score"], 75)
        self.assertEqual(mixed["verdict"], "phishing")
        punycode_result = self.assert_fires("http://xn--pple-43d.com/", "homoglyph", "homoglyph")
        self.assertGreaterEqual(punycode_result["risk_score"], 45)
        self.assert_fires("http://xn--mnchen-3ya.de/", "homoglyph", "homoglyph")
        self.assert_clean_of("https://example.com/", "homoglyph")
        self.assert_clean_of("https://www.apple.com/", "homoglyph")

    def test_signal_redirect_param(self):
        result = self.assert_fires("https://example.com/out?url=http://paypa1.com/login", "redirect", "redirect")
        self.assertGreaterEqual(len(result["redirect_chain"]), 2)
        self.assertTrue(any("paypa1.com" in entry for entry in result["redirect_chain"]))
        self.assertEqual(result["verdict"], "phishing")
        self.assert_clean_of("https://example.com/page?q=hello", "redirect")

    def test_redirect_is_effective_target_analysis(self):
        benign_wrapper = analyze("https://example.com/out?url=https://github.com/x")
        self.assertLessEqual(benign_wrapper["risk_score"], 25)
        evil_inner = analyze("https://example.com/out?url=http://malware.test/x")
        self.assertEqual(evil_inner["verdict"], "blocked_by_policy")
        self.assertEqual(evil_inner["risk_score"], 100)

    def test_signal_http_with_credentials(self):
        result = self.assert_fires("http://example.com/login", "credential_harvesting")
        self.assertTrue(any(e["kind"] == "lexical" and e["severity"] == "medium" for e in result["evidence"]))
        self.assertGreaterEqual(result["risk_score"], 45)
        self.assert_clean_of("https://example.com/login", "insecure_scheme")
        https_login = analyze("https://example.com/login")
        http_login = analyze("http://example.com/login")
        self.assertGreater(http_login["risk_score"], https_login["risk_score"])

    def test_signal_token_in_path(self):
        self.assert_fires("https://example.com/aB3xK9mQ2pL7vN4wR8tY6uI0oP5zC1vB/", "high_entropy_path")
        self.assert_fires("https://example.com/deadbeefdeadbeefdeadbeefdeadbeef/", "high_entropy_path")
        self.assert_clean_of("https://example.com/blog/how-to-cook-rice/", "high_entropy_path")
        self.assert_clean_of("https://example.com/my-very-long-blog-post-title/", "high_entropy_path")

    def test_signal_allowlist(self):
        result = self.assert_fires("https://github.com/x", "allowlisted", "reputation")
        self.assertLessEqual(result["risk_score"], 10)
        self.assert_clean_of("https://example.com/", "allowlisted")

    def test_signal_adult(self):
        result = self.assert_fires("http://porn.example.com/video", "adult_content")
        self.assertEqual(result["verdict"], "adult")
        self.assertLessEqual(result["risk_score"], 44)
        self.assert_clean_of("https://example.com/video", "adult_content")

    def test_signal_content_similarity(self):
        result = self.assert_fires("https://evil.tk/paypal/login", "brand_impersonation", "content_similarity")
        self.assertGreaterEqual(result["risk_score"], 45)
        self.assert_clean_of("https://evil.tk/blog/post", "brand_impersonation")

    def test_certificate_evidence_for_plain_http(self):
        self.assertIn("certificate", kinds(analyze("http://example.com/")))
        self.assertNotIn("certificate", kinds(analyze("https://example.com/")))


class TestSelftest(unittest.TestCase):
    def test_selftest_shape(self):
        rows = selftest()
        self.assertIsInstance(rows, list)
        self.assertGreaterEqual(len(rows), 8)
        for row in rows:
            self.assertEqual(set(row), {"url", "verdict", "risk_score", "categories"})
            self.assertIn(row["verdict"], VERDICTS)
            self.assertIsInstance(row["risk_score"], int)
            self.assertIsInstance(row["categories"], list)
            self.assertIsInstance(row["url"], str)

    def test_selftest_is_json_serializable_and_stable(self):
        self.assertEqual(selftest(), selftest())
        self.assertIsInstance(json.dumps(selftest()), str)


if __name__ == "__main__":
    unittest.main(verbosity=2)
