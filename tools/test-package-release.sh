#!/bin/sh
# Host-side check for the release archive's README and contents.
#
# The packaging script needs cargo, cargo-about and a release build, so the
# gate stubs all three: it assembles the archive from the real README, licenses
# and systemd unit, unpacks it, and then requires that every relative link the
# packaged README still carries resolves to a file in the archive. A guide the
# archive does not ship has to be linked as a repository URL pinned to the
# release tag, so a reader of an extracted archive never follows a dead link.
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
    THIRD-PARTY-LICENSES.md; do
    [ -f "$PKG/$entry" ] || fail "the archive does not carry $entry"
done

# The packaged README has to name the unit the archive ships next to the binary.
grep -Fq 'rand-fast@.service' "$PKG/README.md" 2>/dev/null \
    || fail "the packaged README does not name rand-fast@.service"

# --- what the packaged README links to --------------------------------------

if ! python3 - "$ROOT/README.md" "$PKG/README.md" "$PKG" "$TAG" <<'PY'
import os
import re
import sys

source_readme, packaged_readme, package_dir, tag = sys.argv[1:5]
repo_url = "https://github.com/random6-xyz/rand-fast"
LINK = re.compile(r"\]\(([^()\s]+)\)")
EXTERNAL = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")

failures = []


def fail(message):
    failures.append(message)
    print(f"test-package-release: FAIL: {message}", file=sys.stderr)


def links(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as handle:
        return LINK.findall(handle.read())


def shipped(target):
    path = target.partition("#")[0]
    return bool(path) and os.path.exists(os.path.join(package_dir, path))


packaged = links(packaged_readme)
if not packaged:
    fail("the packaged README links to nothing")

for target in packaged:
    if EXTERNAL.match(target) or target.startswith("#"):
        continue
    if not shipped(target):
        fail(f"the packaged README links to {target}, which the archive does not carry")

for target in links(source_readme):
    if EXTERNAL.match(target) or target.startswith("#") or shipped(target):
        continue
    expected = f"{repo_url}/blob/{tag}/{target}"
    if expected not in packaged:
        fail(f"the packaged README does not link {target} as {expected}")

raise SystemExit(1 if failures else 0)
PY
then
    FAILURES=$((FAILURES + 1))
fi

if [ "$FAILURES" -ne 0 ]; then
    echo "test-package-release: $FAILURES failure(s)" >&2
    exit 1
fi
echo "test-package-release: archive contents and packaged README links agree"
