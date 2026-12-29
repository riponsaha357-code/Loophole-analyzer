"""
Automated Test Suite for Website Security Loophole Analyzer.
Verifies Acceptance Criteria #2, #7, #8, #9 from the Zabingo Softwares criteria:
- URL validation (valid, malformed, unsupported schemes)
- SSRF protections (blocking localhost, private IPs, metadata IP)
- Safe execution & error handling without crashes
- 15 Concurrent security checks (including HTTP redirect, OPTIONS probe, SRI, CORS, JS Injection, URL Masking)
- Database persistence (MySQL with JSON fallback)
"""

from datetime import UTC, datetime, timedelta
import unittest
from unittest.mock import patch
from scanner import (
    URLValidationError,
    validate_url,
    run_scan,
    calculate_security_score,
    check_https_availability,
    check_https,
    check_ssl_certificate,
    check_security_headers,
    check_cookie_security,
    check_server_disclosure,
    check_directory_listing,
    check_sensitive_files,
    check_mixed_content,
    check_js_injection_xss,
    check_xss,
    check_url_masking_shortener,
    check_url_masking,
    check_image_sticker_params,
    check_cors_misconfiguration,
    check_cors,
    check_http_to_https_redirect,
    check_http_methods,
    check_subresource_integrity,
    _detect_brand_spoofing,
    _https_request_succeeded,
)
from database import save_scan_result, get_scan_history


class TestURLValidationAndSSRF(unittest.TestCase):
    """Verifies Acceptance Criteria #2 and #9 (SSRF & validation)."""

    def test_valid_urls(self):
        valid = validate_url("https://example.com")
        self.assertTrue(valid.startswith("https://example.com"))

    def test_auto_prefix_https(self):
        valid = validate_url("example.com")
        self.assertTrue(valid.startswith("https://example.com"))

    def test_unsupported_scheme(self):
        with self.assertRaises(URLValidationError):
            validate_url("ftp://example.com")
        with self.assertRaises(URLValidationError):
            validate_url("file:///etc/passwd")

    def test_reject_localhost(self):
        with self.assertRaises(URLValidationError):
            validate_url("http://localhost")
        with self.assertRaises(URLValidationError):
            validate_url("http://127.0.0.1")

    def test_reject_private_rfc1918(self):
        with self.assertRaises(URLValidationError):
            validate_url("http://192.168.1.1")
        with self.assertRaises(URLValidationError):
            validate_url("http://10.0.0.1")

    def test_reject_cloud_metadata(self):
        with self.assertRaises(URLValidationError):
            validate_url("http://169.254.169.254/latest/meta-data/")

    def test_reject_credentials_in_url(self):
        with self.assertRaises(URLValidationError):
            validate_url("https://admin:password@example.com")


class TestErrorHandlingAndSafety(unittest.TestCase):
    """Verifies Acceptance Criteria #7 (Handling timeouts and invalid sites)."""

    def test_unresolvable_domain(self):
        with self.assertRaises(URLValidationError):
            validate_url("https://this-domain-definitely-does-not-exist-123456789.org")

    def test_run_scan_format(self):
        report = run_scan("https://example.com")
        self.assertIn("url", report)
        self.assertIn("findings", report)
        self.assertIn("summary", report)
        self.assertIn("security_score", report)
        self.assertEqual(len(report["findings"]), 15)
        for f in report["findings"]:
            self.assertIn("check_name", f)
            self.assertIn("status", f)
            self.assertIn("severity", f)
            self.assertIn("evidence", f)
            self.assertIn("remediation", f)


class TestNewSecurityChecksAndFixes(unittest.TestCase):
    """Verifies the enhanced security checks."""

    def test_https_status_logic(self):
        class DummyResp:
            def __init__(self, code):
                self.status_code = code

        # 200-399 should pass
        self.assertTrue(_https_request_succeeded(DummyResp(200)))
        self.assertTrue(_https_request_succeeded(DummyResp(301)))
        self.assertTrue(_https_request_succeeded(DummyResp(302)))
        # 403 (Forbidden WAF) and 405 (Method Not Allowed) should pass
        self.assertTrue(_https_request_succeeded(DummyResp(403)))
        self.assertTrue(_https_request_succeeded(DummyResp(405)))
        # 404, 500, 502 should not pass
        self.assertFalse(_https_request_succeeded(DummyResp(404)))
        self.assertFalse(_https_request_succeeded(DummyResp(500)))

    def test_brand_spoofing_detection(self):
        # Global brands lookalike
        is_spoof, brand, _ = _detect_brand_spoofing("faceb00k-login.com")
        self.assertTrue(is_spoof)
        self.assertEqual(brand, "facebook")

        is_spoof, brand, _ = _detect_brand_spoofing("paypa1-security.com")
        self.assertTrue(is_spoof)
        self.assertEqual(brand, "paypal")

        # Indian brands lookalike
        is_spoof, brand, _ = _detect_brand_spoofing("sbi-verify-online.com")
        self.assertTrue(is_spoof)
        self.assertEqual(brand, "sbi")

        is_spoof, brand, legit_domain = _detect_brand_spoofing("hdfcbank-login.net")
        self.assertTrue(is_spoof)
        self.assertIn(brand, ("hdfcbank", "hdfc"))
        self.assertEqual(legit_domain, "hdfcbank.com")

        # Legitimate domains should not be flagged as spoof
        is_spoof, _, _ = _detect_brand_spoofing("facebook.com")
        self.assertFalse(is_spoof)
        is_spoof, _, _ = _detect_brand_spoofing("onlinesbi.sbi")
        self.assertFalse(is_spoof)

    def test_cors_check_format(self):
        res = check_cors_misconfiguration("https://example.com")
        self.assertEqual(res["check_name"], "CORS Misconfiguration")
        self.assertIn(res["status"], ["Pass", "Fail", "Error"])
        self.assertIn(res["severity"], ["High", "Medium", "Low", "Info"])

    def test_http_methods_check_format(self):
        res = check_http_methods("https://example.com")
        self.assertEqual(res["check_name"], "Dangerous HTTP Methods")
        self.assertIn(res["status"], ["Pass", "Fail", "Error"])

    def test_sri_check_format(self):
        res = check_subresource_integrity("https://example.com")
        self.assertEqual(res["check_name"], "Subresource Integrity (SRI)")
        self.assertIn(res["status"], ["Pass", "Fail", "Error"])

    def test_http_redirect_check_format(self):
        res = check_http_to_https_redirect("https://example.com")
        self.assertEqual(res["check_name"], "HTTP to HTTPS Redirect")
        self.assertIn(res["status"], ["Pass", "Fail", "Error"])

    def test_ssl_certificate_check_format(self):
        res = check_ssl_certificate("https://example.com")
        self.assertEqual(res["check_name"], "SSL Certificate")
        self.assertIn(res["status"], ["Pass", "Warning", "Fail", "Error"])
        self.assertIn(res["severity"], ["High", "Medium", "Low", "Info"])

    def test_ssl_certificate_expiring_soon_warning(self):
        # A valid cert expiring in 15 days should be Warning / Low, not hard Fail
        soon = (datetime.now(UTC) + timedelta(days=15)).strftime("%b %d %H:%M:%S %Y GMT")
        cert = {"notAfter": soon, "subject": ((("commonName", "example.com"),),)}
        with patch("scanner.socket.create_connection"), patch("ssl.SSLContext.wrap_socket") as mock_wrap:
            mock_sock = mock_wrap.return_value.__enter__.return_value
            mock_sock.version.return_value = "TLSv1.3"
            mock_sock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
            mock_sock.getpeercert.return_value = cert
            res = check_ssl_certificate("https://example.com")
            self.assertEqual(res["status"], "Warning")
            self.assertEqual(res["severity"], "Low")
            self.assertIn("approaching expiration", res["evidence"])

    def test_ssl_certificate_expired_fail(self):
        # An expired cert should be Fail / High
        cert = {"notAfter": "Jan 01 12:00:00 2020 GMT", "subject": ((("commonName", "example.com"),),)}
        with patch("scanner.socket.create_connection"), patch("ssl.SSLContext.wrap_socket") as mock_wrap:
            mock_sock = mock_wrap.return_value.__enter__.return_value
            mock_sock.version.return_value = "TLSv1.3"
            mock_sock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
            mock_sock.getpeercert.return_value = cert
            res = check_ssl_certificate("https://example.com")
            self.assertEqual(res["status"], "Fail")
            self.assertEqual(res["severity"], "High")
            self.assertIn("expired", res["evidence"])


class TestSecurityScore(unittest.TestCase):
    """Verifies quantitative 0-100 scoring logic."""

    def test_perfect_score(self):
        summary = {"High": 0, "Medium": 0, "Low": 0, "Info": 5}
        res = calculate_security_score(summary)
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["risk_level"], "Low Risk")

    def test_deduction_score(self):
        # 1 High (-25) + 2 Medium (-20) + 1 Low (-5) = 100 - 50 = 50
        summary = {"High": 1, "Medium": 2, "Low": 1, "Info": 0}
        res = calculate_security_score(summary)
        self.assertEqual(res["score"], 50)
        self.assertEqual(res["risk_level"], "High Risk")


class TestStorageFallback(unittest.TestCase):
    """Verifies data storage with MySQL / JSON fallback."""

    def test_storage_and_retrieval(self):
        test_url = "https://example.com"
        findings = [
            {"check_name": "Test Check", "status": "Pass", "severity": "Info", "evidence": "Test", "remediation": "None"}
        ]
        summary = {"High": 0, "Medium": 0, "Low": 0, "Info": 1}
        doc_id, backend = save_scan_result(test_url, findings, summary, security_score={"score": 100})
        self.assertTrue(bool(doc_id))
        self.assertIn(backend, ["mysql", "json"])

        history = get_scan_history(limit=5)
        self.assertTrue(len(history) > 0)


if __name__ == "__main__":
    unittest.main()

