"""Keep the Linux and Windows USB test inventory identical."""
from collections import Counter
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parent


def test_ids(suite):
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from test_ids(test)
        else:
            yield test.id()


def require_inventory(expected, observed):
    required, actual = Counter(expected), Counter(observed)
    if not required or any(count != 1 for count in required.values()):
        raise SystemExit("Invalid USB test inventory")
    if required != actual:
        raise SystemExit(f"USB inventory mismatch: missing={required - actual}, extra={actual - required}")


class RunRecord(unittest.TextTestResult):
    def startTest(self, test):
        self.executed.append(test.id())
        super().startTest(test)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.executed = []


def check(suite):
    expected = (ROOT / "usb-tests.txt").read_text(encoding="utf-8").splitlines()
    require_inventory(expected, test_ids(suite))
    result = unittest.TextTestRunner(verbosity=2, resultclass=RunRecord).run(suite)
    require_inventory(expected, result.executed)
    if not result.wasSuccessful() or result.skipped or result.expectedFailures:
        raise SystemExit("USB suite failed or skipped tests")
    print(f"USB_SUITE=PASS platform={sys.platform} tests={result.testsRun} skipped=0")


if __name__ == "__main__":
    if sys.platform not in ("linux", "win32"):
        raise SystemExit("Unsupported CI platform")
    tests = unittest.defaultTestLoader.discover(str(ROOT), pattern="test_hcp_usb_*.py")
    check(tests)
