#!/usr/bin/env bash
# Build and package the versioned Linux x86_64 GitHub Release assets.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
TAG=${1:?Usage: tools/package-release.sh vMAJOR.MINOR.PATCH}

if [[ ! "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "release package: expected vMAJOR.MINOR.PATCH, got: $TAG" >&2
    exit 2
fi

cd "$ROOT"
CARGO_VERSION=$(cargo metadata --no-deps --format-version 1 | python3 -c '
import json
import sys
packages = json.load(sys.stdin)["packages"]
print(next(package["version"] for package in packages if package["name"] == "fast"))
')
TAG_VERSION=${TAG#v}
if [ "$TAG_VERSION" != "$CARGO_VERSION" ]; then
    echo "release package: tag version $TAG_VERSION does not match fast package version $CARGO_VERSION" >&2
    exit 1
fi

if ! command -v cargo-about >/dev/null 2>&1; then
    echo "release package: cargo-about is required (install version 0.9.2)" >&2
    exit 1
fi

TARGET=x86_64-unknown-linux-gnu
REPO_URL=https://github.com/random6-xyz/rand-fast
ASSET_DIR="$ROOT/target/release-assets"
PACKAGE_NAME="rand-fast-${TAG}"
PACKAGE_DIR="$ASSET_DIR/$PACKAGE_NAME"
ARCHIVE_NAME="${PACKAGE_NAME}-linux-x86_64.tar.gz"

cargo build --locked --release --package fast --target "$TARGET"
mkdir -p "$ASSET_DIR"
cargo about generate about.hbs > "$ASSET_DIR/THIRD-PARTY-LICENSES.md"
rm -rf "$PACKAGE_DIR"
mkdir -p "$PACKAGE_DIR"
install -m 0755 "$ROOT/target/$TARGET/release/fast" "$PACKAGE_DIR/fast"
# The systemd unit ships next to the binary so the documented install step
# works from an extracted archive, not only from a checkout.
install -m 0644 "$ROOT/contrib/systemd/rand-fast@.service" "$PACKAGE_DIR/rand-fast@.service"
install -m 0644 "$ROOT/LICENSE-APACHE" "$ROOT/LICENSE-MIT" \
    "$ASSET_DIR/THIRD-PARTY-LICENSES.md" "$PACKAGE_DIR/"
# The guides are not shipped, so a relative documentation link in the packaged
# README would point at a file the archive does not carry. Every relative link
# whose target is not in the package is rewritten to the repository at this
# tag; a link to a file the archive does carry stays relative.
python3 - "$ROOT/README.md" "$PACKAGE_DIR/README.md" "$PACKAGE_DIR" "$REPO_URL" "$TAG" <<'PY'
import os
import re
import sys

source, dest, package_dir, repo_url, tag = sys.argv[1:6]
LINK = re.compile(r'\]\(([^()\s]+)\)')


def rewrite(match):
    target = match.group(1)
    if re.match(r'^[A-Za-z][A-Za-z0-9+.-]*:', target) or target.startswith(('#', '/')):
        return match.group(0)
    path, _, fragment = target.partition('#')
    if not path or os.path.exists(os.path.join(package_dir, path)):
        return match.group(0)
    url = f'{repo_url}/blob/{tag}/{path}'
    if fragment:
        url = f'{url}#{fragment}'
    return f']({url})'


with open(source, encoding='utf-8') as handle:
    text = handle.read()
with open(dest, 'w', encoding='utf-8') as handle:
    handle.write(LINK.sub(rewrite, text))
PY
chmod 0644 "$PACKAGE_DIR/README.md"
"$PACKAGE_DIR/fast" --help >/dev/null

tar -C "$ASSET_DIR" -czf "$ASSET_DIR/$ARCHIVE_NAME" "$PACKAGE_NAME"
(
    cd "$ASSET_DIR"
    sha256sum "$ARCHIVE_NAME" > SHA256SUMS
    sha256sum --check SHA256SUMS
)
tar -tzf "$ASSET_DIR/$ARCHIVE_NAME"
printf 'release package: %s\n' "$ASSET_DIR/$ARCHIVE_NAME"
