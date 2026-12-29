#!/bin/sh
# Host-side check for the release archive's README and contents.
#
# The packaging script needs cargo, cargo-about and a release build, so the
# gate stubs all three: it assembles the archive from the real README, guides,
# licenses and systemd unit, unpacks it, and then requires that every relative
# link in every packaged document resolves to a file in the archive, and that a
# link whose target the archive does not carry (a source file, or a guide
# outside the shipped set) is a repository URL pinned to the release tag. A
# reader of an extracted archive has to reach the documentation it ships
# without the network, and must never follow a dead link.
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
TAG=v0.0.1
FAILURES=0

fail() {
    echo "test-package-release: FAIL: $*" >&2
    FAILURES=$((FAILURES + 1))
}

WORK=$(mktemp -d) || exit 1
trap 'rm -rf "$WORK"' EXIT HUP INT TERM

# --- a repository that looks like a checkout to the packaging script --------

REPO="$WORK/repo"
mkdir -p "$REPO/tools" "$REPO/contrib/systemd" "$REPO/docs"
cp "$ROOT/tools/package-release.sh" "$REPO/tools/"
cp "$ROOT/README.md" "$ROOT/LICENSE-APACHE" "$ROOT/LICENSE-MIT" "$ROOT/about.hbs" "$REPO/"
cp "$ROOT/contrib/systemd/rand-fast@.service" "$REPO/contrib/systemd/"
# The guides are in the checkout, so a rewrite that looks at the repository
# instead of at the package leaves the links relative and is caught here.
cp "$ROOT"/docs/*.md "$REPO/docs/"

# --- stubbed toolchain ------------------------------------------------------

BIN="$WORK/bin"
mkdir -p "$BIN"

cat > "$BIN/cargo" <<'STUB'
#!/bin/sh
# Stub cargo: workspace metadata, the release build and the license report.
case "$1" in
    metadata)
        printf '{"packages":[{"name":"fast","version":"0.0.1"}]}\n'
        ;;
    build)
        target=
        while [ "$#" -gt 0 ]; do
            if [ "$1" = "--target" ]; then
                target=$2
                shift
            fi
            shift
        done
        [ -n "$target" ] || { echo "stub cargo build: no --target" >&2; exit 1; }
        mkdir -p "target/$target/release"
        printf '#!/bin/sh\necho "fast stub"\n' > "target/$target/release/fast"
        chmod 0755 "target/$target/release/fast"
        ;;
    about)
        printf '# Third-party licenses\n'
        ;;
    *)
        echo "stub cargo: unexpected arguments: $*" >&2
        exit 1
        ;;
esac
STUB
chmod 0755 "$BIN/cargo"

cat > "$BIN/cargo-about" <<'STUB'
#!/bin/sh
exit 0
STUB
chmod 0755 "$BIN/cargo-about"

# --- package the release ----------------------------------------------------

if ! PATH="$BIN:$PATH" "$REPO/tools/package-release.sh" "$TAG" > "$WORK/package.log" 2>&1; then
    sed 's/^/    /' "$WORK/package.log" >&2
    fail "tools/package-release.sh $TAG failed"
fi

PACKAGE="rand-fast-$TAG"
ARCHIVE="$REPO/target/release-assets/$PACKAGE-linux-x86_64.tar.gz"
UNPACKED="$WORK/unpacked"
PKG="$UNPACKED/$PACKAGE"
mkdir -p "$UNPACKED"
if [ -f "$ARCHIVE" ]; then
    tar -xzf "$ARCHIVE" -C "$UNPACKED" || fail "cannot unpack $ARCHIVE"
else
    fail "no archive at $ARCHIVE"
fi

# --- what the archive carries -----------------------------------------------

for entry in fast rand-fast@.service README.md LICENSE-MIT LICENSE-APACHE \
    THIRD-PARTY-LICENSES.md docs/reference.md docs/operations.md \
    docs/development.md; do
    [ -f "$PKG/$entry" ] || fail "the archive does not carry $entry"
done

# The packaged README has to name the unit the archive ships next to the binary.
grep -Fq 'rand-fast@.service' "$PKG/README.md" 2>/dev/null \
    || fail "the packaged README does not name rand-fast@.service"

# --- what the packaged documents link to ------------------------------------

if ! python3 - "$ROOT" "$PKG" "$TAG" <<'PY'
import glob
import os
import posixpath
import re
import sys

root, package_dir, tag = sys.argv[1:4]
repo_url = "https://github.com/random6-xyz/rand-fast"
LINK = re.compile(r"\]\(([^()\s]+)\)")
EXTERNAL = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
# Documents the archive ships, as repository-relative paths.
SHIPPED = [
    "README.md",
    "docs/reference.md",
    "docs/operations.md",
    "docs/development.md",
]

failures = []


def fail(message):
    failures.append(message)
    print(f"test-package-release: FAIL: {message}", file=sys.stderr)


def links(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as handle:
        return LINK.findall(handle.read())


def packaged_documents():
    return ["README.md"] + sorted(
        os.path.relpath(path, package_dir)
        for path in glob.glob(os.path.join(package_dir, "docs", "*.md"))
    )


def resolve(document, target):
    path = target.partition("#")[0]
    return posixpath.normpath(posixpath.join(posixpath.dirname(document), path))


def in_package(relative):
    return not relative.startswith("..") and os.path.exists(
        os.path.join(package_dir, relative)
    )


# Every packaged document has to stand on its own: a relative link resolves
# inside the extracted archive, or it is not a relative link at all.
if not links(os.path.join(package_dir, "README.md")):
    fail("the packaged README links to nothing")

for document in packaged_documents():
    for target in links(os.path.join(package_dir, document)):
        if EXTERNAL.match(target) or target.startswith("#"):
            continue
        if not in_package(resolve(document, target)):
            fail(
                f"the packaged {document} links to {target}, "
                "which the archive does not carry"
            )

# A link whose target the archive carries stays relative, so an offline reader
# follows it; a link to anything else is the repository at this release tag.
for document in SHIPPED:
    packaged = links(os.path.join(package_dir, document))
    for target in links(os.path.join(root, document)):
        if EXTERNAL.match(target) or target.startswith("#"):
            continue
        relative = resolve(document, target)
        if in_package(relative):
            if target not in packaged:
                fail(
                    f"the packaged {document} does not keep {target} relative, "
                    f"although the archive carries {relative}"
                )
            continue
        _, _, fragment = target.partition("#")
        expected = f"{repo_url}/blob/{tag}/{relative}"
        if fragment:
            expected = f"{expected}#{fragment}"
        if expected not in packaged:
            fail(f"the packaged {document} does not link {target} as {expected}")

raise SystemExit(1 if failures else 0)
PY
then
    FAILURES=$((FAILURES + 1))
fi


if [ "$FAILURES" -ne 0 ]; then
    echo "test-package-release: $FAILURES failure(s)" >&2
    exit 1
fi
echo "test-package-release: archive contents and packaged documentation links agree"
