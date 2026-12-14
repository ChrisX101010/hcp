#!/usr/bin/env bash
# Use the RustSec release for x86_64 GNU/Linux, pinned independently of the download.
set -euo pipefail
[[ "$(uname -sm)" == 'Linux x86_64' && -f Cargo.lock ]] || {
    echo 'Expected Linux x86_64 and the workspace Cargo.lock' >&2
    exit 1
}
umask 077
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
url='https://github.com/rustsec/rustsec/releases/download/cargo-audit/v0.23.0/cargo-audit-x86_64-unknown-linux-gnu-v0.23.0.tgz'
digest='b77993532b253fcbf550996d7716465ec3d734d4e74e7f87bfb65a19add0fb59'
curl --disable --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --retry 2 --connect-timeout 15 --max-time 120 --output "$tmp/audit.tgz" "$url"
printf '%s  %s\n' "$digest" "$tmp/audit.tgz" | sha256sum --check -
python3 -I -B - "$tmp" <<'PY'
from pathlib import Path, PurePosixPath
import shutil
import sys
import tarfile

root = Path(sys.argv[1])
with tarfile.open(root / "audit.tgz", "r:gz") as archive:
    item, = [m for m in archive if PurePosixPath(m.name).name == "cargo-audit" and m.isfile()]
    target = root / "cargo-audit"
    with archive.extractfile(item) as src, target.open("xb") as out:
        shutil.copyfileobj(src, out)
    target.chmod(0o700)
PY
"$tmp/cargo-audit" --version | grep -Ex 'cargo-audit 0\.23\.0'
"$tmp/cargo-audit" audit --deny warnings
