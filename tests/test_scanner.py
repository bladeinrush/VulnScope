import unittest
from src.utils import normalize_url


class TestUtils(unittest.TestCase):
    def test_normalize_url_adds_https(self):
        url = "example.com"
        self.assertEqual(normalize_url(url), "https://example.com")

    def test_normalize_url_keeps_scheme(self):
        url = "http://example.com"
        self.assertEqual(normalize_url(url), "http://example.com")


if __name__ == "__main__":
    unittest.main()