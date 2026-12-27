"""Command-line interface: `safesite check <url>`."""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request

from . import __version__
from .checks import evaluate

USER_AGENT = f"SafeSite-Nepal/{__version__} (+https://github.com/Aabhushan8/safesite-nepal)"


def fetch(url: str, timeout: float = 10.0):
    """One normal GET request, following redirects like a browser."""
    if not url.lower().startswith(("http://", "https://")):
        url = "https://" + url
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            headers = {}
            for key, value in response.headers.items():
                if key.lower() == "set-cookie" and "set-cookie" in headers:
                    headers["set-cookie"] += "\n" + value
                else:
                    headers[key] = value
            return url, response.geturl(), response.status, headers
    except urllib.error.HTTPError as exc:
        # A 4xx/5xx page still has headers worth grading.
        headers = dict(exc.headers.items()) if exc.headers else {}
        return url, exc.geturl(), exc.code, headers


def render_text(report) -> str:
    icons = {"pass": "PASS", "warn": "WARN", "fail": "FAIL"}
    lines = [
        f"SafeSite Nepal — {report.final_url}",
        f"HTTP {report.status_code} · Score {report.score}/100 · Grade {report.grade}",
        "",
    ]
    for finding in report.findings:
        lines.append(f"[{icons[finding.status]}] {finding.check}: {finding.detail}")
        if finding.fix:
            lines.append(f"       Fix: {finding.fix}")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="safesite",
        description="Passive website security checks for small sites. "
        "Only check sites you own or have permission to test.",
    )
    parser.add_argument("--version", action="version", version=f"safesite-nepal {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="Check one URL")
    check.add_argument("url")
    check.add_argument("--json", action="store_true", help="Output JSON instead of text")
    check.add_argument("--timeout", type=float, default=10.0)
    check.add_argument(
        "--min-score", type=int, default=0,
        help="Exit 1 if the score is below this (useful in CI)",
    )
    args = parser.parse_args(argv)

    try:
        url, final_url, status, headers = fetch(args.url, timeout=args.timeout)
    except Exception as exc:  # DNS, TLS, timeout, refused…
        print(f"Could not reach {args.url}: {exc}", file=sys.stderr)
        return 2

    report = evaluate(url, final_url, status, headers)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(render_text(report))
    return 1 if report.score < args.min_score else 0


if __name__ == "__main__":
    raise SystemExit(main())
