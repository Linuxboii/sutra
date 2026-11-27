"""Minimal JWT parsing and HMAC signing using only the standard library."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from dataclasses import dataclass

# Map JWT "alg" header values to hashlib digest names for the HMAC family.
HS_ALGS = {"HS256": "sha256", "HS384": "sha384", "HS512": "sha512"}


class JWTError(ValueError):
    """Raised when a token cannot be parsed."""


@dataclass
class DecodedToken:
    header: dict
    payload: dict
    signature: bytes
    signing_input: bytes  # header.payload as ASCII bytes
    parts: tuple[str, str, str]


def b64url_decode(segment: str) -> bytes:
    """Decode a base64url segment, tolerating missing padding."""
    seg = segment.encode("ascii") if isinstance(segment, str) else segment
    pad = -len(seg) % 4
    seg += b"=" * pad
    try:
        return base64.urlsafe_b64decode(seg)
    except (ValueError, base64.binascii.Error) as exc:  # type: ignore[attr-defined]
        raise JWTError(f"invalid base64url segment: {exc}") from exc


def b64url_encode(data: bytes) -> str:
    """Encode bytes as unpadded base64url."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def decode(token: str) -> DecodedToken:
    """Parse a compact JWS/JWT into its header, payload, and signature.

    No signature verification is performed.
    """
    token = token.strip()
    parts = token.split(".")
    if len(parts) != 3:
        raise JWTError(
            f"expected 3 dot-separated segments, found {len(parts)}"
        )
    h_raw, p_raw, s_raw = parts

    try:
        header = json.loads(b64url_decode(h_raw))
        payload = json.loads(b64url_decode(p_raw))
    except json.JSONDecodeError as exc:
        raise JWTError(f"segment is not valid JSON: {exc}") from exc

    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise JWTError("header and payload must be JSON objects")

    signature = b64url_decode(s_raw) if s_raw else b""
    signing_input = f"{h_raw}.{p_raw}".encode("ascii")
    return DecodedToken(
        header=header,
        payload=payload,
        signature=signature,
        signing_input=signing_input,
        parts=(h_raw, p_raw, s_raw),
    )


def hmac_sign(alg: str, signing_input: bytes, key: bytes) -> bytes:
    """Compute the HMAC signature for an HSxxx algorithm."""
    digest = HS_ALGS.get(alg.upper())
    if digest is None:
        raise JWTError(f"unsupported HMAC algorithm: {alg}")
    return hmac.new(key, signing_input, getattr(hashlib, digest)).digest()


def hmac_verify(token: DecodedToken, key: bytes) -> bool:
    """Return True if the token's HMAC signature matches ``key``."""
    alg = str(token.header.get("alg", ""))
    if alg.upper() not in HS_ALGS:
        raise JWTError(f"token alg {alg!r} is not an HMAC algorithm")
    expected = hmac_sign(alg, token.signing_input, key)
    return hmac.compare_digest(expected, token.signature)
