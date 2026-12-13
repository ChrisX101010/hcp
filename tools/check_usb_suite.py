"""Run both CI hosts' USB suite and fail on skips or missing coverage."""
from pathlib import Path
import sys
import unittest


def check(suite):
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful() or result.skipped or result.testsRun < 70:
        raise SystemExit("USB suite failed, skipped tests or lost coverage")


if __name__ == "__main__":
    if sys.platform not in ("linux", "win32"):
        raise SystemExit("Unsupported CI platform")
    tests = unittest.defaultTestLoader.discover(
        str(Path(__file__).resolve().parent), pattern="test_hcp_usb_*.py")
    check(tests)
