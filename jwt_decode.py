#!/usr/bin/env python3
"""Decode and inspect JWT headers, claims, and expiration times offline."""

import argparse
import base64
import datetime as dt
import json
import sys


def b64url_decode(segment: str) -> bytes:
    pad = (-len(segment)) % 4
    return base64.urlsafe_b64decode(segment + ("=" * pad))


def format_ts(val):
    if isinstance(val, (int, float)):
        return dt.datetime.fromtimestamp(val, tz=dt.timezone.utc).isoformat()
    return val


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Decode JWT header and payload claims offline (does not verify signatures)."
    )
    parser.add_argument("token", nargs="?", default="-", help="JWT string (default: stdin).")
    parser.add_argument("--payload-only", action="store_true", help="Print only the decoded payload JSON.")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    token = (sys.stdin.read() if args.token == "-" else args.token).strip()
    parts = token.split(".")
    if len(parts) < 2:
        print("Error: invalid JWT format (expected header.payload[.signature]).", file=sys.stderr)
        return 1
    try:
        header = json.loads(b64url_decode(parts[0]))
        payload = json.loads(b64url_decode(parts[1]))
    except Exception as exc:
        print(f"Error decoding JWT: {exc}", file=sys.stderr)
        return 1

    if args.payload_only:
        print(json.dumps(payload, indent=2))
        return 0

    output = {"header": header, "payload": payload}
    for claim in ("iat", "nbf", "exp"):
        if claim in payload:
            output.setdefault("timestamps_utc", {})[claim] = format_ts(payload[claim])
    print(json.dumps(output, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
