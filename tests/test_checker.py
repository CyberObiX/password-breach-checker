"""Tests for the Password Breach Checker."""

import hashlib
import io
import unittest
from unittest.mock import patch

from checker import (
    breach_count,
    estimate_entropy,
    generate_passphrase,
    generate_password,
    sha1_prefix_suffix,
    strength,
)


class FakeResponse:
    """Minimal stand-in for a urllib response (context manager + read)."""

    def __init__(self, body: str):
        self._body = io.BytesIO(body.encode("utf-8"))

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return self._body.read()


def _hibp_body_for(password: str, count: int) -> str:
    """Build a fake HIBP range response containing this password."""
    _, suffix = sha1_prefix_suffix(password)
    return f"{suffix}:{count}\nABCDEF1234567890ABCDEF1234567890ABC:2\n"


class TestKAnonymity(unittest.TestCase):
    def test_prefix_is_five_chars_and_suffix_is_the_rest(self):
        prefix, suffix = sha1_prefix_suffix("password")
        digest = hashlib.sha1(b"password").hexdigest().upper()
        self.assertEqual(prefix, digest[:5])
        self.assertEqual(suffix, digest[5:])
        self.assertEqual(len(prefix), 5)

    def test_breach_found_via_mocked_api(self):
        fake = FakeResponse(_hibp_body_for("password", 12345))
        with patch("checker.urllib.request.urlopen", return_value=fake) as m:
            report = breach_count("password")
            # Only the 5-char prefix is ever sent in the URL.
            sent_url = m.call_args[0][0].full_url
            self.assertTrue(sent_url.endswith("/" + sha1_prefix_suffix("password")[0]))
            self.assertNotIn(hashlib.sha1(b"password").hexdigest().upper(),
                             sent_url)
        self.assertTrue(report.checked)
        self.assertEqual(report.count, 12345)

    def test_breach_not_found_via_mocked_api(self):
        fake = FakeResponse("ABCDEF1234567890ABCDEF1234567890ABC:2\n")
        with patch("checker.urllib.request.urlopen", return_value=fake):
            report = breach_count("some-very-unlikely-password-xyz")
        self.assertTrue(report.checked)
        self.assertEqual(report.count, 0)

    def test_network_failure_is_reported_not_raised(self):
        with patch("checker.urllib.request.urlopen",
                   side_effect=OSError("no network")):
            report = breach_count("password")
        self.assertFalse(report.checked)
        self.assertIsNone(report.count)
        self.assertIn("Could not reach", report.error)


class TestStrength(unittest.TestCase):
    def test_common_password_is_very_weak(self):
        report = strength("password")
        self.assertEqual(report.verdict, "Very weak")
        self.assertLessEqual(report.score, 10)
        self.assertTrue(any("commonly used" in w for w in report.warnings))

    def test_short_password_is_weak(self):
        report = strength("abc123")
        self.assertIn(report.verdict, ("Very weak", "Weak"))

    def test_long_random_password_is_strong(self):
        report = strength("Tr0ub4dor&3xK9!mQz#7")
        self.assertIn(report.verdict, ("Strong", "Very strong"))
        self.assertGreaterEqual(report.entropy_bits, 80)

    def test_repeated_characters_are_penalised(self):
        # Same length band (12-15 chars), same character classes; the
        # only difference is the "nnn" run.
        plain = strength("Mnbvcx1234!Kp")
        repeated = strength("Mnnnvcx1234!Kp")
        self.assertLess(repeated.score, plain.score)

    def test_entropy_grows_with_length_and_variety(self):
        self.assertLess(estimate_entropy("abc"),
                        estimate_entropy("Abc123!@#xyz"))
        self.assertEqual(estimate_entropy(""), 0.0)


class TestGenerator(unittest.TestCase):
    def test_password_length_and_classes(self):
        password = generate_password(length=20)
        self.assertEqual(len(password), 20)
        self.assertTrue(any(c.islower() for c in password))
        self.assertTrue(any(c.isupper() for c in password))
        self.assertTrue(any(c.isdigit() for c in password))
        self.assertTrue(any(not c.isalnum() for c in password))

    def test_passwords_are_not_all_the_same(self):
        self.assertNotEqual(generate_password(), generate_password())

    def test_short_length_is_rejected(self):
        with self.assertRaises(ValueError):
            generate_password(length=4)

    def test_passphrase_has_four_words(self):
        phrase = generate_passphrase(words=4)
        self.assertEqual(len(phrase.split("-")), 4)

    def test_passphrase_too_short_is_rejected(self):
        with self.assertRaises(ValueError):
            generate_passphrase(words=2)


if __name__ == "__main__":
    unittest.main()
