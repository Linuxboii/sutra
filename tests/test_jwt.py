import json
import unittest

from nexus_sutra.jwt import (
    JWTError,
    b64url_decode,
    b64url_encode,
    decode,
    hmac_sign,
    hmac_verify,
)


def make_token(header: dict, payload: dict, key: bytes | None = None) -> str:
    h = b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p = b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{h}.{p}".encode()
    if key is None:
        return f"{h}.{p}."
    sig = hmac_sign(header["alg"], signing_input, key)
    return f"{h}.{p}.{b64url_encode(sig)}"


class TestJWT(unittest.TestCase):
    def test_b64url_roundtrip_padding(self):
        for raw in (b"a", b"ab", b"abc", b"abcd", b""):
            enc = b64url_encode(raw)
            self.assertNotIn("=", enc)
            self.assertEqual(b64url_decode(enc), raw)

    def test_decode_basic(self):
        tok = make_token({"alg": "HS256", "typ": "JWT"}, {"sub": "42"})
        dec = decode(tok)
        self.assertEqual(dec.header["alg"], "HS256")
        self.assertEqual(dec.payload["sub"], "42")

    def test_decode_requires_three_parts(self):
        with self.assertRaises(JWTError):
            decode("only.two")

    def test_decode_rejects_bad_json(self):
        bad = b64url_encode(b"not json") + "." + b64url_encode(b"{}") + ".x"
        with self.assertRaises(JWTError):
            decode(bad)

    def test_hmac_verify_roundtrip(self):
        key = b"supersecret"
        tok = make_token({"alg": "HS256"}, {"sub": "1"}, key)
        dec = decode(tok)
        self.assertTrue(hmac_verify(dec, key))
        self.assertFalse(hmac_verify(dec, b"wrong"))

    def test_hmac_verify_hs512(self):
        key = b"k"
        tok = make_token({"alg": "HS512"}, {"a": 1}, key)
        self.assertTrue(hmac_verify(decode(tok), key))

    def test_verify_non_hmac_raises(self):
        tok = make_token({"alg": "RS256"}, {"a": 1})
        with self.assertRaises(JWTError):
            hmac_verify(decode(tok), b"x")


if __name__ == "__main__":
    unittest.main()
