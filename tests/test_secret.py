import base64
import sys
import unittest
from unittest.mock import patch

from dkly_ip import secret


class SecretTests(unittest.TestCase):
    @patch.object(secret, "_crypt", return_value=b"\x00\xffciphertext")
    def test_protect_encodes_utf8_and_base64(self, crypt):
        self.assertEqual(base64.b64decode(secret.protect("样例")), b"\x00\xffciphertext")
        crypt.assert_called_once_with("样例".encode("utf-8"), decrypt=False)

    @patch.object(secret, "_crypt")
    def test_invalid_base64_is_rejected_before_decryption(self, crypt):
        with self.assertRaises(secret.SecretError):
            secret.unprotect("invalid%")
        crypt.assert_not_called()

    @unittest.skipUnless(sys.platform == "win32", "需要 Windows DPAPI")
    def test_native_dpapi_round_trip(self):
        key = "测试用-key"
        token = secret.protect(key)
        self.assertNotEqual(token, key)
        self.assertEqual(secret.unprotect(token), key)

    @unittest.skipUnless(sys.platform == "win32", "需要 Windows DPAPI")
    def test_native_dpapi_rejects_tampered_payload(self):
        data = bytearray(base64.b64decode(secret.protect("fake-key")))
        data[-1] ^= 1
        with self.assertRaises(secret.SecretError):
            secret.unprotect(base64.b64encode(data).decode("ascii"))
