import unittest

from safesite_nepal.checks import evaluate

GOOD_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'self'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Set-Cookie": "session=abc; Secure; HttpOnly; SameSite=Lax",
    "Server": "nginx",
}


def statuses(report):
    return {f.check: f.status for f in report.findings}


class TestEvaluate(unittest.TestCase):
    def test_good_site_scores_a(self):
        report = evaluate("https://example.com", "https://example.com/", 200, GOOD_HEADERS)
        self.assertEqual(report.grade, "A")
        self.assertTrue(all(s == "pass" for s in statuses(report).values()))

    def test_plain_http_fails_https(self):
        report = evaluate("http://example.com", "http://example.com/", 200, {})
        self.assertEqual(statuses(report)["https"], "fail")
        self.assertEqual(statuses(report)["csp"], "fail")
        self.assertLess(report.score, 50)

    def test_hsts_max_age_zero_warns(self):
        # max-age=0 switches HSTS off — presence alone must not pass.
        headers = dict(GOOD_HEADERS)
        headers["Strict-Transport-Security"] = "max-age=0"
        report = evaluate("https://x.test", "https://x.test/", 200, headers)
        self.assertEqual(statuses(report)["hsts"], "warn")

    def test_hsts_short_max_age_warns(self):
        headers = dict(GOOD_HEADERS)
        headers["Strict-Transport-Security"] = "max-age=86400; includeSubDomains"
        report = evaluate("https://x.test", "https://x.test/", 200, headers)
        self.assertEqual(statuses(report)["hsts"], "warn")

    def test_hsts_without_max_age_warns(self):
        headers = dict(GOOD_HEADERS)
        headers["Strict-Transport-Security"] = "includeSubDomains"
        report = evaluate("https://x.test", "https://x.test/", 200, headers)
        self.assertEqual(statuses(report)["hsts"], "warn")

    def test_hsts_long_max_age_passes_case_insensitive(self):
        headers = dict(GOOD_HEADERS)
        headers["Strict-Transport-Security"] = "MAX-AGE=15552000"
        report = evaluate("https://x.test", "https://x.test/", 200, headers)
        self.assertEqual(statuses(report)["hsts"], "pass")

    def test_unsafe_inline_csp_warns(self):
        headers = dict(GOOD_HEADERS)
        headers["Content-Security-Policy"] = "default-src 'self' 'unsafe-inline'"
        headers["X-Frame-Options"] = "SAMEORIGIN"
        report = evaluate("https://x.test", "https://x.test/", 200, headers)
        self.assertEqual(statuses(report)["csp"], "warn")

    def _csp_finding(self, headers):
        report = evaluate("https://x.test", "https://x.test/", 200, headers)
        return [f for f in report.findings if f.check == "csp"][0], report

    def test_report_only_csp_warns_not_fails(self):
        # Report-only reports violations but blocks nothing — it is a
        # draft, so warn (not pass, and not "no CSP" fail either).
        headers = dict(GOOD_HEADERS)
        del headers["Content-Security-Policy"]
        headers["content-security-policy-report-only"] = "default-src 'self'"
        headers["X-Frame-Options"] = "SAMEORIGIN"
        finding, _ = self._csp_finding(headers)
        self.assertEqual(finding.status, "warn")
        self.assertIn("Report-Only", finding.detail)
        self.assertIn("do not block", finding.detail)

    def test_report_only_frame_ancestors_does_not_stop_clickjacking(self):
        # Browsers ignore frame-ancestors in a report-only policy.
        headers = dict(GOOD_HEADERS)
        del headers["Content-Security-Policy"]
        headers["Content-Security-Policy-Report-Only"] = (
            "default-src 'self'; frame-ancestors 'none'"
        )
        _, report = self._csp_finding(headers)
        self.assertEqual(statuses(report)["clickjacking"], "warn")

    def test_enforced_csp_with_report_only_draft_passes(self):
        # Testing a stricter draft in report-only next to the enforced
        # policy is good practice and must not be penalised.
        headers = dict(GOOD_HEADERS)
        headers["Content-Security-Policy-Report-Only"] = "default-src 'none'"
        finding, _ = self._csp_finding(headers)
        self.assertEqual(finding.status, "pass")

    def test_report_only_does_not_rescue_unsafe_enforced_csp(self):
        headers = dict(GOOD_HEADERS)
        headers["Content-Security-Policy"] = "default-src 'self' 'unsafe-eval'"
        headers["Content-Security-Policy-Report-Only"] = "default-src 'self'"
        finding, _ = self._csp_finding(headers)
        self.assertEqual(finding.status, "warn")
        self.assertIn("unsafe", finding.detail)

    def test_empty_csp_headers_count_as_missing(self):
        headers = dict(GOOD_HEADERS)
        headers["Content-Security-Policy"] = "  "
        headers["Content-Security-Policy-Report-Only"] = ""
        headers["X-Frame-Options"] = "SAMEORIGIN"
        finding, _ = self._csp_finding(headers)
        self.assertEqual(finding.status, "fail")

    def test_cookie_flags(self):
        headers = dict(GOOD_HEADERS)
        headers["Set-Cookie"] = "session=abc; Path=/"
        report = evaluate("https://x.test", "https://x.test/", 200, headers)
        self.assertEqual(statuses(report)["cookies"], "warn")
        detail = [f.detail for f in report.findings if f.check == "cookies"][0]
        self.assertIn("Secure", detail)
        self.assertIn("HttpOnly", detail)

    def _cookie_finding(self, set_cookie):
        headers = dict(GOOD_HEADERS)
        headers["Set-Cookie"] = set_cookie
        report = evaluate("https://x.test", "https://x.test/", 200, headers)
        return [f for f in report.findings if f.check == "cookies"][0]

    def test_cookie_name_and_value_cannot_fake_flags(self):
        # "secure" in the name and "httponly"/"samesite" in the value are
        # not attributes — a substring search used to pass this cookie.
        finding = self._cookie_finding("secure_token=httponly_samesite; Path=/")
        self.assertEqual(finding.status, "warn")
        self.assertIn("Secure", finding.detail)
        self.assertIn("HttpOnly", finding.detail)
        self.assertIn("SameSite", finding.detail)

    def test_cookie_attribute_names_case_insensitive(self):
        finding = self._cookie_finding(
            "session=abc; SECURE; HttpOnly; samesite=STRICT; Path=/"
        )
        self.assertEqual(finding.status, "pass")

    def test_samesite_none_without_secure_warns(self):
        # Browsers reject SameSite=None cookies that lack Secure.
        finding = self._cookie_finding("session=abc; HttpOnly; SameSite=None")
        self.assertEqual(finding.status, "warn")
        self.assertIn("SameSite=None without Secure", finding.detail)

    def test_samesite_none_with_secure_passes(self):
        finding = self._cookie_finding(
            "session=abc; Secure; HttpOnly; SameSite=None"
        )
        self.assertEqual(finding.status, "pass")

    def test_invalid_samesite_value_warns(self):
        finding = self._cookie_finding(
            "session=abc; Secure; HttpOnly; SameSite=Banana"
        )
        self.assertEqual(finding.status, "warn")
        self.assertIn("invalid SameSite", finding.detail)

    def test_samesite_without_value_warns(self):
        finding = self._cookie_finding("session=abc; Secure; HttpOnly; SameSite")
        self.assertEqual(finding.status, "warn")
        self.assertIn("invalid SameSite", finding.detail)

    def test_one_bad_cookie_among_good_warns(self):
        finding = self._cookie_finding(
            "session=abc; Secure; HttpOnly; SameSite=Lax\n"
            "tracker=xyz; Path=/"
        )
        self.assertEqual(finding.status, "warn")
        self.assertIn("tracker missing", finding.detail)
        self.assertNotIn("session missing", finding.detail)

    def test_version_disclosure(self):
        headers = dict(GOOD_HEADERS)
        headers["Server"] = "Apache/2.4.49 (Ubuntu)"
        headers["X-Powered-By"] = "PHP/7.4.3"
        report = evaluate("https://x.test", "https://x.test/", 200, headers)
        self.assertEqual(statuses(report)["version-disclosure"], "warn")

    def test_header_names_case_insensitive(self):
        headers = {k.lower(): v for k, v in GOOD_HEADERS.items()}
        report = evaluate("https://x.test", "https://x.test/", 200, headers)
        self.assertEqual(report.grade, "A")

    def test_to_dict_shape(self):
        report = evaluate("https://x.test", "https://x.test/", 200, GOOD_HEADERS)
        data = report.to_dict()
        self.assertEqual(data["grade"], "A")
        self.assertTrue(data["findings"])


if __name__ == "__main__":
    unittest.main()
