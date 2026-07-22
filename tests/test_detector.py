import unittest

from app.core.detector import evaluate_url


class DetectorTests(unittest.TestCase):
    def test_legitimate_url_is_not_flagged(self):
        _, score, status, _ = evaluate_url("https://example.com")
        self.assertLess(score, 45)
        self.assertEqual(status, "Legitimate")

    def test_phishing_like_url_is_flagged(self):
        _, score, status, _ = evaluate_url("http://secure-paypal-login.com/account")
        self.assertGreaterEqual(score, 45)
        self.assertIn(status, ["Suspicious", "Highly Suspicious"])

    def test_benign_youtube_url_is_not_flagged(self):
        _, score, status, _ = evaluate_url("https://www.youtube.com/")
        self.assertLess(score, 45)
        self.assertEqual(status, "Legitimate")


if __name__ == "__main__":
    unittest.main()
