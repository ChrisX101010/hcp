"""Require the native USB TLS API for candidate CI on both runner images."""
import platform
import ssl
import sys


def windows_library_allowed(version):
    # OpenSSL 3+ packs 0xMNN00PP0. CPython retains the legacy "fix"
    # slot, so 3.5.10 is (3, 5, 0, 10, 0), not (3, 5, 10).
    if len(version) != 5:
        return False
    major, minor, fix, patch, status = version
    if fix != 0 or status != 0:
        return False
    minimum = {(3, 5): 10, (3, 6): 5, (4, 0): 4, (4, 1): 1}.get((major, minor))
    return minimum is not None and patch >= minimum


def main():
    print(f"Python {platform.python_version()} linked to {ssl.OPENSSL_VERSION} "
          f"version_info={ssl.OPENSSL_VERSION_INFO}", flush=True)
    if (sys.implementation.name != "cpython" or sys.version_info[:3] < (3, 15, 3)
            or sys.version_info.releaselevel != "final"):
        raise SystemExit("Candidate CI requires stable CPython >= 3.15.3")
    if not all(callable(getattr(cls, name, None)) for cls, name in (
            (ssl.SSLContext, "set_groups"), (ssl.SSLSocket, "group"), (ssl.SSLObject, "group"))):
        raise SystemExit("Native hybrid TLS group API unavailable")
    if not ssl.HAS_TLSv1_3 or ssl.OPENSSL_VERSION_INFO < (3, 5, 0):
        raise SystemExit("USB TLS prerequisites missing")
    # Windows setup-python bundles OpenSSL. Ubuntu tracks distro security revisions.
    if sys.platform == "win32" and not windows_library_allowed(ssl.OPENSSL_VERSION_INFO):
        raise SystemExit("Review Windows OpenSSL release before qualification")
    ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).set_groups("X25519MLKEM768")


if __name__ == "__main__":
    main()
