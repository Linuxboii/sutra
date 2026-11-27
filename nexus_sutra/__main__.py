"""Command-line interface for nexus-sutra."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .audit import Finding, audit
from .jwt import HS_ALGS, JWTError, DecodedToken, decode, hmac_verify

_LEVEL_COLOR = {
    "critical": "41;97",
    "high": "31",
    "medium": "33",
    "low": "36",
    "info": "90",
}


def _use_color(no_color: bool) -> bool:
    if no_color or os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def _color(text: str, level: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"\x1b[{_LEVEL_COLOR.get(level, '0')}m{text}\x1b[0m"


def _read_token(args) -> str:
    if args.token and args.token != "-":
        return args.token
    data = sys.stdin.read().strip()
    if not data:
        raise SystemExit("error: no token provided")
    return data


def _findings_json(findings: list[Finding]) -> list[dict]:
    return [{"level": f.level, "code": f.code, "message": f.message} for f in findings]


def cmd_audit(args) -> int:
    token = _read_token(args)
    try:
        dec = decode(token)
    except JWTError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    findings = audit(dec.header, dec.payload)

    if args.json:
        json.dump(
            {
                "header": dec.header,
                "payload": dec.payload,
                "findings": _findings_json(findings),
            },
            sys.stdout,
            indent=2,
            default=str,
        )
        sys.stdout.write("\n")
    else:
        color = _use_color(args.no_color)
        print("\nHeader:")
        print(_indent(json.dumps(dec.header, indent=2, default=str)))
        print("\nPayload:")
        print(_indent(json.dumps(dec.payload, indent=2, default=str)))
        print("\nFindings:")
        for f in findings:
            tag = _color(f"[{f.level.upper()}]", f.level, color)
            print(f"  {tag} ({f.code}) {f.message}")
        print()

    worst = findings[0].level if findings else "info"
    return 3 if worst in ("critical", "high") else 0


def cmd_verify(args) -> int:
    token = _read_token(args)
    try:
        dec = decode(token)
        ok = hmac_verify(dec, args.secret.encode("utf-8"))
    except JWTError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        json.dump({"valid": ok, "alg": dec.header.get("alg")}, sys.stdout)
        sys.stdout.write("\n")
    else:
        print("signature VALID" if ok else "signature INVALID")
    return 0 if ok else 1


def cmd_crack(args) -> int:
    token = _read_token(args)
    try:
        dec = decode(token)
    except JWTError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    alg = str(dec.header.get("alg", "")).upper()
    if alg not in HS_ALGS:
        print(f"error: token alg {alg!r} is not HMAC; nothing to brute-force.",
              file=sys.stderr)
        return 2

    found = _try_wordlist(dec, args.wordlist)
    if found is not None:
        if args.json:
            json.dump({"cracked": True, "secret": found}, sys.stdout)
            sys.stdout.write("\n")
        else:
            print(f"secret found: {found!r}")
        return 0

    if args.json:
        json.dump({"cracked": False, "secret": None}, sys.stdout)
        sys.stdout.write("\n")
    else:
        print("secret not found in wordlist")
    return 1


def _try_wordlist(dec: DecodedToken, path: str):
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            candidate = line.rstrip("\n")
            try:
                if hmac_verify(dec, candidate.encode("utf-8")):
                    return candidate
            except JWTError:
                return None
    return None


def _indent(text: str, prefix: str = "  ") -> str:
    return "\n".join(prefix + ln for ln in text.splitlines())


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="nexus-sutra",
        description="Audit, verify, and secret-test JSON Web Tokens.",
        epilog="Use only on tokens you own or are authorized to assess.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    a = sub.add_parser("audit", help="decode and flag weaknesses (no verification)")
    a.add_argument("token", nargs="?", help="JWT string, or '-' to read stdin")
    a.add_argument("--json", action="store_true", help="emit JSON")
    a.add_argument("--no-color", action="store_true", help="disable ANSI color")
    a.set_defaults(func=cmd_audit)

    v = sub.add_parser("verify", help="verify an HMAC signature with a secret")
    v.add_argument("token", nargs="?", help="JWT string, or '-' to read stdin")
    v.add_argument("-s", "--secret", required=True, help="shared HMAC secret")
    v.add_argument("--json", action="store_true", help="emit JSON")
    v.set_defaults(func=cmd_verify)

    c = sub.add_parser(
        "crack", help="try an HS256/384/512 secret from a wordlist (your own tokens)"
    )
    c.add_argument("token", nargs="?", help="JWT string, or '-' to read stdin")
    c.add_argument("-w", "--wordlist", required=True, help="wordlist file, one per line")
    c.add_argument("--json", action="store_true", help="emit JSON")
    c.set_defaults(func=cmd_crack)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
