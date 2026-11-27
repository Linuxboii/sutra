"""Security heuristics applied to a decoded JWT."""

from __future__ import annotations

import time
from dataclasses import dataclass

# Severity levels, ordered worst-first for reporting.
LEVELS = ("critical", "high", "medium", "low", "info")

WEAK_ALGS = {"HS256"}  # symmetric; brute-forceable with a weak secret
STRONG_ASYM = {"RS256", "RS384", "RS512", "ES256", "ES384", "ES512",
               "PS256", "PS384", "PS512", "EdDSA"}

# Lifetime beyond which a token is flagged as long-lived (seconds).
LONG_LIFETIME = 24 * 3600


@dataclass(frozen=True)
class Finding:
    level: str
    code: str
    message: str


def _get_time_claim(payload: dict, name: str):
    val = payload.get(name)
    if isinstance(val, bool):  # bool is an int subclass; reject it
        return None
    if isinstance(val, (int, float)):
        return val
    return None


def audit(header: dict, payload: dict, now: int | None = None) -> list[Finding]:
    """Return a severity-ranked list of findings for a decoded token."""
    if now is None:
        now = int(time.time())
    findings: list[Finding] = []

    alg = str(header.get("alg", "")).strip()

    # --- Algorithm checks ---
    if alg.lower() == "none" or alg == "":
        findings.append(Finding(
            "critical", "alg-none",
            "alg is 'none': signature is not verified; token can be forged.",
        ))
    elif alg.upper() in WEAK_ALGS:
        findings.append(Finding(
            "medium", "weak-alg",
            f"alg {alg} is symmetric HMAC; a weak/guessable secret can be "
            "brute-forced offline. Prefer an asymmetric alg or a long random key.",
        ))
    elif alg.upper() in {"HS384", "HS512"}:
        findings.append(Finding(
            "low", "symmetric-alg",
            f"alg {alg} is symmetric; keep the shared secret long and random.",
        ))
    elif alg.upper() not in STRONG_ASYM:
        findings.append(Finding(
            "info", "unknown-alg",
            f"alg {alg!r} is not a commonly recognised JWS algorithm.",
        ))

    # --- kid header injection surface ---
    if "kid" in header:
        kid = header["kid"]
        findings.append(Finding(
            "info", "kid-present",
            f"kid header present ({kid!r}); verify the server treats it as an "
            "opaque key id. If it feeds a file path or SQL query, it may be "
            "vulnerable to path traversal / SQL injection.",
        ))
        if isinstance(kid, str) and any(t in kid for t in ("..", "/", "\\", "'", ";")):
            findings.append(Finding(
                "high", "kid-injection",
                f"kid value {kid!r} contains path/SQL metacharacters; "
                "likely injection attempt or vulnerable design.",
            ))

    # jku/x5u point the verifier at an attacker-controllable key URL.
    for h in ("jku", "x5u"):
        if h in header:
            findings.append(Finding(
                "high", f"{h}-header",
                f"{h} header present ({header[h]!r}); if the verifier fetches "
                "keys from this URL without an allowlist, keys can be spoofed.",
            ))

    # --- Expiry / timing claims ---
    exp = _get_time_claim(payload, "exp")
    if exp is None:
        findings.append(Finding(
            "medium", "no-exp",
            "No 'exp' (expiry) claim: token never expires on its own.",
        ))
    else:
        if exp < now:
            findings.append(Finding(
                "info", "expired",
                f"Token already expired at {_fmt(exp)}.",
            ))
        iat = _get_time_claim(payload, "iat")
        base = iat if iat is not None else now
        lifetime = exp - base
        if lifetime > LONG_LIFETIME:
            findings.append(Finding(
                "medium", "long-lifetime",
                f"Token lifetime is {_fmt_duration(lifetime)} "
                f"(> {_fmt_duration(LONG_LIFETIME)}); long-lived tokens widen "
                "the window of a leaked-token attack.",
            ))

    if _get_time_claim(payload, "nbf") is None:
        findings.append(Finding(
            "low", "no-nbf",
            "No 'nbf' (not-before) claim; acceptable, but consider setting it.",
        ))

    if _get_time_claim(payload, "iat") is None:
        findings.append(Finding(
            "low", "no-iat",
            "No 'iat' (issued-at) claim; makes token age hard to reason about.",
        ))

    if not findings:
        findings.append(Finding("info", "ok", "No issues detected by heuristics."))

    findings.sort(key=lambda f: LEVELS.index(f.level))
    return findings


def _fmt(ts) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(ts))
    except (ValueError, OverflowError, OSError):
        return str(ts)


def _fmt_duration(seconds) -> str:
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m"
    if seconds < 86400:
        return f"{seconds / 3600:.1f}h"
    return f"{seconds / 86400:.1f}d"
