"""Command-line interface for NetGuard Audit."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from .auditor import audit_target


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netguard-audit",
        description="Audit authorized web targets for TLS health, HTTP security headers, and unintended exposures.",
    )
    parser.add_argument("target", help="Authorized URL or domain (e.g., https://example.com)")
    parser.add_argument("--timeout", type=float, default=6.0, help="Socket/HTTP timeout in seconds (default: 6.0)")
    parser.add_argument("--skip-exposures", action="store_true", help="Skip sensitive file probe checks")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON output for CI pipelines")
    parser.add_argument("--min-score", type=int, default=0, help="Exit non-zero if score is below threshold")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        report = audit_target(args.target, timeout=args.timeout, skip_exposures=args.skip_exposures)
    except Exception as exc:
        print(f"Error auditing {args.target}: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"\nNetGuard Audit — {report.target}")
        print(f"HTTP Status : {report.status_code}")
        if report.tls_version:
            print(f"TLS         : {report.tls_version} ({report.cert_days_remaining} days left)")
        print(f"Posture     : {report.score}/100 (Grade {report.grade})\n")
        for f in report.findings:
            mark = "[PASS]" if f.passed else "[FAIL]"
            print(f"  {mark} {f.check:<32} {f.detail}")
        print()

    if report.score < args.min_score:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
