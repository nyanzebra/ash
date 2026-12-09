#!/usr/bin/env python3
"""Runs the ASH end-to-end suite. Standard library only.

    run_tests.py --mode full      # root, in the container from e2e/Dockerfile
    run_tests.py --mode cli       # no privileges, authd and the client only

-k PATTERN picks tests by (part of) their id.
"""

import argparse
import os
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import harness  # noqa: E402


def build_suite(mode: str, pattern: str | None) -> unittest.TestSuite:
    import test_cli
    import test_web

    classes = [test_cli.CliTests, test_web.WebTests]
    if mode == "full":
        import test_hardening
        import test_session

        classes += [
            test_hardening.HardeningTests,
            test_hardening.QuotaTests,
            test_session.SessionTests,
            test_session.NetworkTests,
            test_session.RevocationTests,
            test_session.RemovalTests,
            test_session.AuditTests,
        ]
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for cls in classes:
        for case in loader.loadTestsFromTestCase(cls):
            if pattern is None or pattern in case.id():
                suite.addTest(case)
    return suite


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--mode", choices=["full", "cli"], default="full")
    ap.add_argument("-k", dest="pattern", help="only tests whose id contains this")
    ap.add_argument("--shell", action="store_true", help="start the stack, then wait")
    args = ap.parse_args()

    stack = harness.Stack(args.mode)
    harness.STACK = stack
    try:
        print(f"== starting the stack ({args.mode})", flush=True)
        try:
            stack.start()
        except BaseException:
            print(stack.diagnostics())
            raise
        if args.shell:
            print("stack is up; Ctrl-C stops it", flush=True)
            while True:
                time.sleep(3600)
        result = unittest.TextTestRunner(verbosity=2).run(
            build_suite(args.mode, args.pattern)
        )
        if not result.wasSuccessful():
            print("\n== diagnostics (the suite failed)")
            print(stack.diagnostics())
        return 0 if result.wasSuccessful() else 1
    finally:
        stack.stop()
        if os.environ.get("E2E_KEEP"):
            print(f"kept: {stack.base}")


if __name__ == "__main__":
    sys.exit(main())
