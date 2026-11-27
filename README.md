# nexus-sutra

Decode, audit, and secret-test JSON Web Tokens from the command line.

## The name

*nexus* is Latin for "a binding together" or "link". *sūtra* (सूत्र) is Sanskrit
for "thread" or "that which stitches together". A JWT is exactly a thread that
binds a claim to a signature; nexus-sutra inspects the knot.

## Features

- **Decode** header and payload without verifying the signature, pretty-printed
- Flags common weaknesses:
  - `alg: none` (unsigned, forgeable) - **critical**
  - weak/symmetric algorithms (HS256) brute-forceable with a bad secret
  - missing `exp`, overly long token lifetimes
  - missing `nbf` / `iat`
  - `kid` header injection surface (path traversal / SQLi metacharacters)
  - `jku` / `x5u` remote-key headers
- **verify** an HMAC signature against a supplied secret
- **crack** HS256/384/512 tokens against a wordlist (for your own tokens)
- HMAC implemented with the standard-library `hmac` + `hashlib` - no dependencies
- `--json` output, optional ANSI color (`--no-color`, honours `NO_COLOR`)
- Reads a token from an argument or stdin (`-`)

## Install

Requires Python 3.10+.

```sh
git clone https://github.com/Linuxboii/nexus-sutra
cd nexus-sutra
pip install .            # installs the `nexus-sutra` command
```

Or run from source without installing:

```sh
python -m nexus_sutra --help
```

## Usage

### Audit a token

```
$ nexus-sutra audit eyJhbGciOiAiSFMyNTYi...

Header:
  {
    "alg": "HS256",
    "typ": "JWT"
  }

Payload:
  {
    "sub": "1234567890",
    "name": "demo",
    "iat": 1700000000,
    "exp": 1707776000
  }

Findings:
  [MEDIUM] (weak-alg) alg HS256 is symmetric HMAC; a weak/guessable secret can be brute-forced offline. Prefer an asymmetric alg or a long random key.
  [MEDIUM] (long-lifetime) Token lifetime is 90.0d (> 1.0d); long-lived tokens widen the window of a leaked-token attack.
  [LOW] (no-nbf) No 'nbf' (not-before) claim; acceptable, but consider setting it.
  [INFO] (expired) Token already expired at 2024-02-12 22:13:20 UTC.
```

Exit code is `3` when a critical/high finding is present, else `0`.

### Verify an HMAC signature

```
$ nexus-sutra verify "$TOKEN" --secret secret
signature VALID
```

### Recover a weak secret from a wordlist (your own tokens)

```
$ nexus-sutra crack "$TOKEN" --wordlist rockyou.txt
secret found: 'secret'
```

Tokens can also be piped in:

```
$ echo "$TOKEN" | nexus-sutra audit -
```

## How detection works

The decoder splits the compact JWS, base64url-decodes each segment (tolerating
missing padding), and parses the JSON. The auditor applies a fixed set of
heuristics and ranks findings worst-first. Signature checks for the HMAC family
(HS256/384/512) use constant-time comparison; asymmetric algorithms are decoded
and audited but not cryptographically verified.

## Scope

Use only on tokens you own or are explicitly authorized to assess. The `crack`
subcommand is for recovering secrets of your own test tokens; do not run it
against tokens you are not authorized to test.

## Testing

```sh
python -m unittest
```

## License

MIT - see [LICENSE](LICENSE).
