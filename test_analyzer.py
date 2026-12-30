import unittest
from analyzer import analyze_url


class TestURLAnalyzer(unittest.TestCase):

    def test_https_url(self):
        hostname, findings, score = analyze_url("https://example.com")
        self.assertEqual(hostname, "example.com")
        self.assertEqual(score, 0)
        self.assertEqual(findings, [])

    def test_http_url(self):
        hostname, findings, score = analyze_url("http://example.com")
        self.assertEqual(score, 20)

    def test_ip_address(self):
        hostname, findings, score = analyze_url("http://192.168.1.1")
        self.assertEqual(score, 45)

    def test_long_url(self):
        url = "https://example.com/" + "a" * 110
        hostname, findings, score = analyze_url(url)
        self.assertEqual(score, 10)

    def test_multiple_subdomains(self):
        hostname, findings, score = analyze_url(
            "https://a.b.c.d.example.com"
        )
        self.assertEqual(score, 15)

    def test_embedded_credentials(self):
        hostname, findings, score = analyze_url(
            "https://user:password@example.com"
        )
        self.assertEqual(score, 30)

    def test_unsupported_url(self):
        hostname, findings, score = analyze_url("ftp://example.com")
        self.assertIsNone(hostname)
        self.assertEqual(score, 0)

    def test_missing_hostname(self):
        hostname, findings, score = analyze_url("https://")
        self.assertIsNone(hostname)
        self.assertEqual(score, 0)
        self.assertEqual(findings, ["Missing hostname."])
if __name__ == "__main__":
    unittest.main()