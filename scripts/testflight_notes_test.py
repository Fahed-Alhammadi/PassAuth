"""Tests of testflight-notes.py without App Store Connect: python3 scripts/testflight_notes_test.py (needs openssl)."""
import base64
import http.client
import importlib.util
import io
import json
import os
import pathlib
import subprocess
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stderr
from unittest import mock

spec = importlib.util.spec_from_file_location("notes", pathlib.Path(__file__).with_name("testflight-notes.py"))
notes = importlib.util.module_from_spec(spec)
spec.loader.exec_module(notes)


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def der(raw: bytes) -> bytes:
    """r and s, 32 bytes each, as OpenSSL reads them."""
    out = b""
    for part in (raw[:32], raw[32:]):
        n = int.from_bytes(part, "big")
        b = n.to_bytes(n.bit_length() // 8 + 1, "big")
        out += bytes([2, len(b)]) + b
    return bytes([0x30, len(out)]) + out


class Token(unittest.TestCase):
    def test_signature_checks_out(self):
        with tempfile.TemporaryDirectory() as d:
            key, pub, sig = f"{d}/key.p8", f"{d}/pub.pem", f"{d}/sig"
            subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", key],
                           check=True, capture_output=True)
            subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-out", pub], check=True, capture_output=True)
            with mock.patch.dict(os.environ, ASC_KEY_PATH=key, ASC_KEY_ID="KEY", ASC_ISSUER_ID="ISSUER"):
                # Often enough to meet integers with leading zeros and with a sign byte.
                for _ in range(40):
                    header, claims, signature = notes.token().split(".")
                    raw = unb64(signature)
                    self.assertEqual(len(raw), 64)
                    with open(sig, "wb") as f:
                        f.write(der(raw))
                    subprocess.run(["openssl", "dgst", "-sha256", "-verify", pub, "-signature", sig],
                                   input=f"{header}.{claims}".encode(), check=True, capture_output=True)
            self.assertEqual(json.loads(unb64(header)), {"alg": "ES256", "kid": "KEY", "typ": "JWT"})
            c = json.loads(unb64(claims))
            self.assertEqual((c["iss"], c["aud"], c["exp"] - c["iat"]), ("ISSUER", "appstoreconnect-v1", 900))

    def test_short_integers_are_padded(self):
        self.assertEqual(notes.raw_signature(bytes([0x30, 7, 2, 2, 0, 0x80, 2, 1, 5])), b"\0" * 31 + b"\x80" + b"\0" * 31 + b"\x05")


class Call(unittest.TestCase):
    def ask(self, method, *answers):
        """What call() gives for these answers, and how often it asked."""
        fake = mock.Mock(side_effect=[urllib.error.HTTPError("u", a, "", {}, io.BytesIO(b"busy")) if isinstance(a, int) else a for a in answers])
        with mock.patch.object(notes, "token", return_value="t"), mock.patch.object(notes, "PAUSE", 0), \
                mock.patch("urllib.request.urlopen", fake), redirect_stderr(io.StringIO()):
            try:
                return notes.call(method, "/x"), fake.call_count
            except SystemExit as e:
                return str(e), fake.call_count

    def ok(self):
        r = mock.MagicMock()
        r.__enter__.return_value.read.return_value = b'{"data": 1}'
        return r

    def test_a_short_outage_does_not_end_the_wait(self):
        self.assertEqual(self.ask("GET", 503, TimeoutError("slow"), http.client.IncompleteRead(b""), 429, self.ok()), ({"data": 1}, 5))

    def test_it_gives_up_in_the_end(self):
        answer, asked = self.ask("GET", *[500] * notes.TRIES)
        self.assertIn("HTTP 500", answer)
        self.assertEqual(asked, notes.TRIES)

    def test_a_refusal_and_a_post_are_not_repeated(self):
        for method, code in (("GET", 404), ("PATCH", 409), ("POST", 500)):
            answer, asked = self.ask(method, code)
            self.assertIn(f"HTTP {code}", answer)
            self.assertEqual(asked, 1)


if __name__ == "__main__":
    unittest.main()
