#!/bin/bash
set -Eeuo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
SOURCE="$SCRIPT_DIR/package"
CONTROL="$SOURCE/DEBIAN/control"

PACKAGE=$(awk '/^Package:/ {print $2}' "$CONTROL")
VERSION=$(awk '/^Version:/ {print $2}' "$CONTROL")
ARCH=$(awk '/^Architecture:/ {print $2}' "$CONTROL")

OUTPUT="${BUILD_ROOT:-$SCRIPT_DIR}"
NAME="${PACKAGE}_${VERSION}_${ARCH}.deb"

mkdir -p "$OUTPUT"
OUTPUT=$(cd -- "$OUTPUT" && pwd)

if [[ -e "$OUTPUT/$NAME" || -e "$OUTPUT/$NAME.sha256" ]]; then
    echo "ERROR: Package or checksum already exists."
    exit 1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cp -a "$SOURCE" "$work/package"

echo "Building $PACKAGE $VERSION ($ARCH)"

echo "Validating maintainer scripts..."
for script in postinst postrm prerm; do
    bash -n "$work/package/DEBIAN/$script"
    echo "PASS: $script"
done

echo "Validating Python source..."
python3 - "$work/package" <<'PY'
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
files = list(root.rglob("*.py"))
files.append(root / "usr/bin/cf-api-key")

for path in sorted(files):
    compile(path.read_bytes(), str(path), "exec")
    print(f"PASS: {path.name}")
PY

echo "Generating package manifest..."
(
    cd "$work/package"
    find opt usr -type f -print0 |
        sort -z |
        xargs -0 md5sum > DEBIAN/md5sums
)

echo "Constructing Debian package..."
dpkg-deb --root-owner-group --build \
    "$work/package" "$work/$NAME"

mv "$work/$NAME" "$OUTPUT/$NAME"

(
    cd "$OUTPUT"
    sha256sum "$NAME" > "$NAME.sha256"
    sha256sum -c "$NAME.sha256"
)

echo
echo "Build complete:"
echo "$OUTPUT/$NAME"
echo "$OUTPUT/$NAME.sha256"
