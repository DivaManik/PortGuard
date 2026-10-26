"""Tests for utils.password_policy."""

import unittest

from utils.password_policy import weak_reasons


class TestWeakReasons(unittest.TestCase):

    def test_strong_password_has_no_reasons(self) -> None:
        self.assertEqual(weak_reasons("Kata-Sandi-2026"), [])

    def test_too_short(self) -> None:
        self.assertTrue(any("10" in r for r in weak_reasons("Ab1")))

    def test_needs_lowercase_uppercase_and_digit(self) -> None:
        self.assertIn("harus memuat huruf kecil", weak_reasons("ABCDEFGHIJ1"))
        self.assertIn("harus memuat huruf besar", weak_reasons("abcdefghij1"))
        self.assertIn("harus memuat angka", weak_reasons("Abcdefghijk"))

    def test_common_word_is_rejected_whatever_the_case(self) -> None:
        self.assertIn("mengandung kata yang umum dipakai", weak_reasons("MyPassword2026"))
        self.assertIn("mengandung kata yang umum dipakai", weak_reasons("ADMIN-Server-1"))

    def test_empty_password_is_weak(self) -> None:
        self.assertTrue(weak_reasons(""))


if __name__ == "__main__":
    unittest.main()
