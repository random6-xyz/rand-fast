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
install -m 0644 "$ROOT/README.md" "$ROOT/LICENSE-APACHE" "$ROOT/LICENSE-MIT" \
    "$ASSET_DIR/THIRD-PARTY-LICENSES.md" "$PACKAGE_DIR/"
# The archive carries the three guides the README links to, so an operator on an
# offline host can read the documentation without network access. A relative
# link in a packaged document stays relative when its target is in the package
# and is rewritten to the repository at this tag otherwise (a source file, or a
# guide outside the shipped set), so no packaged link is dead.
install -d "$PACKAGE_DIR/docs"
for guide in reference.md operations.md development.md; do
    install -m 0644 "$ROOT/docs/$guide" "$PACKAGE_DIR/docs/$guide"
done
python3 - "$PACKAGE_DIR" "$REPO_URL" "$TAG" <<'PY'
import os
import posixpath
import re
import sys

package_dir, repo_url, tag = sys.argv[1:4]
LINK = re.compile(r'\]\(([^()\s]+)\)')
# Documents the archive carries, as repository-relative paths. The package
# mirrors the repository layout for these files, so a target resolved inside
# the package is also its repository-relative path.
SHIPPED = (
    'README.md',
    'docs/reference.md',
    'docs/operations.md',
    'docs/development.md',
)


def rewrite_target(target, base):
    if re.match(r'^[A-Za-z][A-Za-z0-9+.-]*:', target) or target.startswith(('#', '/')):
        return target
    path, _, fragment = target.partition('#')
    if not path:
        return target
    resolved = posixpath.normpath(posixpath.join(base, path))
    if not resolved.startswith('..') and os.path.exists(os.path.join(package_dir, resolved)):
        return target
    url = f'{repo_url}/blob/{tag}/{resolved}'
    if fragment:
        url = f'{url}#{fragment}'
    return url


for relative in SHIPPED:
    path = os.path.join(package_dir, relative)
    base = posixpath.dirname(relative)
    with open(path, encoding='utf-8') as handle:
        text = handle.read()
    rewritten = LINK.sub(
        lambda match: f']({rewrite_target(match.group(1), base)})', text
    )
    if rewritten != text:
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write(rewritten)
PY
chmod 0644 "$PACKAGE_DIR/README.md" "$PACKAGE_DIR"/docs/*.md
"$PACKAGE_DIR/fast" --help >/dev/null

tar -C "$ASSET_DIR" -czf "$ASSET_DIR/$ARCHIVE_NAME" "$PACKAGE_NAME"
(
    cd "$ASSET_DIR"
    sha256sum "$ARCHIVE_NAME" > SHA256SUMS
    sha256sum --check SHA256SUMS
)
tar -tzf "$ASSET_DIR/$ARCHIVE_NAME"
printf 'release package: %s\n' "$ASSET_DIR/$ARCHIVE_NAME"
