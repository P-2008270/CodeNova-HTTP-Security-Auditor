
import unittest
from unittest.mock import patch, Mock

from main import (
    normalize_url,
    calculate_score,
    check_headers,
    SECURITY_HEADERS
)


class TestHTTPAuditor(unittest.TestCase):

    def test_normalize_url(self):
        self.assertEqual(
            normalize_url("example.com"),
            "https://example.com"
        )

    def test_normalize_http_url(self):
        self.assertEqual(
            normalize_url("http://example.com"),
            "http://example.com"
        )

    def test_invalid_url(self):
        with self.assertRaises(ValueError):
            normalize_url("not a valid url")

    def test_score_all_passed(self):
        headers = {header: True for header in SECURITY_HEADERS}
        self.assertEqual(calculate_score(headers, True), 100)

    def test_score_all_failed(self):
        headers = {header: False for header in SECURITY_HEADERS}
        self.assertEqual(calculate_score(headers, False), 0)

    def test_score_partial(self):
        headers = {header: False for header in SECURITY_HEADERS}
        headers["X-Frame-Options"] = True

        self.assertEqual(calculate_score(headers, True), 29)

    @patch("main.requests.get")
    def test_detect_present_header(self, mock_get):
        response = Mock()
        response.status_code = 200
        response.url = "https://example.com/"
        response.headers = {
            "X-Frame-Options": "SAMEORIGIN"
        }
        mock_get.return_value = response

        results = check_headers("https://example.com")

        self.assertTrue(results["X-Frame-Options"])
        self.assertFalse(results["Content-Security-Policy"])

    @patch("main.requests.get")
    def test_connection_failure(self, mock_get):
        import requests

        mock_get.side_effect = requests.exceptions.ConnectionError(
            "Test connection failure"
        )

        results = check_headers("https://example.com")

        self.assertIsNone(results)


if __name__ == "__main__":
    unittest.main(verbosity=2)
