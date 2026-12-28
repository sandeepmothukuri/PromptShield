#!/usr/bin/env python3
"""Small command-line entry point for PromptShield-Lab smoke tests.

The lab itself is driven by the FastAPI monitor under ``llm-monitor/`` and the
repository scripts. This CLI provides a stable local entry point instead of
requiring users to guess which module or script to invoke directly.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

import httpx


def monitor_url(value: str) -> str:
    try:
        url = httpx.URL(value)
    except httpx.InvalidURL as exc:
        raise argparse.ArgumentTypeError("Invalid monitor URL") from exc
    if (
        url.scheme not in {"http", "https"}
        or not url.host
        or url.userinfo
        or url.query
        or url.fragment
    ):
        raise argparse.ArgumentTypeError(
            "Expected an HTTP(S) monitor URL without credentials, query or fragment"
        )
    return str(url).rstrip("/")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="promptshield", description="PromptShield-Lab CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="send one prompt to the local monitor")
    scan.add_argument("prompt")
    scan.add_argument(
        "--url", type=monitor_url, default=os.getenv("PROMPTSHIELD_URL", "http://localhost:8080")
    )
    scan.add_argument("--user", default="cli")

    health = sub.add_parser("health", help="check the local monitor health endpoint")
    health.add_argument(
        "--url", type=monitor_url, default=os.getenv("PROMPTSHIELD_URL", "http://localhost:8080")
    )

    args = parser.parse_args(argv)

    try:
        if args.command == "health":
            response = httpx.get(f"{args.url}/healthz", timeout=5)
            response.raise_for_status()
            print(response.text)
        else:
            response = httpx.post(
                f"{args.url}/chat",
                json={"prompt": args.prompt, "user": args.user},
                timeout=30,
            )
            response.raise_for_status()
            print(json.dumps(response.json(), indent=2, ensure_ascii=False))
    except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
        print(f"promptshield: request failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
