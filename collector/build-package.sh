#!/bin/bash
set -euo pipefail
umask 022

PACKAGE=cloudflare-abuse-monitor
VERSION=${1:-0.1.3}
ARCH=all

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

# Support both repository and legacy versioned build layouts.
if [[ -n "${BUILD_ROOT:-}" ]]; then
    SOURCE="$BUILD_ROOT/$VERSION"
elif [[ -d "$SCRIPT_DIR/application" &&
        -d "$SCRIPT_DIR/packaging" &&
        -d "$SCRIPT_DIR/systemd" &&
        -d "$SCRIPT_DIR/docs" ]]; then
    BUILD_ROOT="$SCRIPT_DIR"
    SOURCE="$SCRIPT_DIR"
else
    BUILD_ROOT=/opt/cloudflare-abuse-monitor-build
    SOURCE="$BUILD_ROOT/$VERSION"
fi

OUTPUT="$BUILD_ROOT/packages"

PLACEHOLDER='# @UPGRADE_COMMON@'


fail()
{
    echo "ERROR: $*" >&2
    exit 1
}


# ------------------------------------------------------------
# Build prerequisites
# ------------------------------------------------------------

[[ $EUID -eq 0 ]] || fail "Run with sudo."

for CMD in \
    dpkg dpkg-deb python3 gzip install mktemp \
    awk sed du sha256sum cmp grep mv rm chmod
do
    command -v "$CMD" >/dev/null ||
        fail "Missing build prerequisite: $CMD"
done

dpkg --validate-version "$VERSION"

NAME="${PACKAGE}_${VERSION}_${ARCH}"
PACKAGING="$SOURCE/packaging"
COMMON="$PACKAGING/upgrade-common.sh"

echo "Building $PACKAGE version $VERSION"
echo ""


# ------------------------------------------------------------
# Validate source structure
# ------------------------------------------------------------

for DIR in application packaging systemd docs; do
    [[ -d "$SOURCE/$DIR" ]] ||
        fail "Missing directory: $SOURCE/$DIR"
done

[[ $(awk '/^Version:/ {print $2}' "$PACKAGING/control") == "$VERSION" ]] ||
    fail "Control file version mismatch."

[[ $(awk '/^Package:/ {print $2}' "$PACKAGING/control") == "$PACKAGE" ]] ||
    fail "Control file package name mismatch."

[[ $(awk '/^Architecture:/ {print $2}' "$PACKAGING/control") == "$ARCH" ]] ||
    fail "Control file architecture mismatch."


# ------------------------------------------------------------
# Determine maintainer script packaging mode
# ------------------------------------------------------------

EMBED_COMMON=0

if [[ -e "$COMMON" || -L "$COMMON" ]]; then

    [[ -f "$COMMON" && ! -L "$COMMON" ]] ||
        fail "Invalid shared upgrade script."

    /bin/sh -n "$COMMON" ||
        fail "Shared upgrade script syntax validation failed."

    EMBED_COMMON=1

    echo "Maintainer script mode: Shared function embedding"

else

    echo "Maintainer script mode: Standalone scripts"

fi

echo ""


# ------------------------------------------------------------
# Prepare output and temporary staging directories
# ------------------------------------------------------------

install -d -m 700 "$OUTPUT"

for FILE in \
    "$NAME.deb" \
    "$NAME.deb.sha256" \
    "INSTALL-$VERSION.md"
do
    [[ ! -e "$OUTPUT/$FILE" && ! -L "$OUTPUT/$FILE" ]] ||
        fail "Output already exists: $OUTPUT/$FILE"
done

STAGING=$(mktemp -d "$BUILD_ROOT/staging.XXXXXXXX")

TEMP=""

trap 'rm -rf -- "$STAGING"; if [[ -n "$TEMP" ]]; then rm -rf -- "$TEMP"; fi' EXIT

TEMP=$(mktemp -d "$OUTPUT/.build.XXXXXXXX")

chmod 755 "$STAGING"

APP="$STAGING/opt/cloudflare-events"
DOC="$STAGING/usr/share/doc/$PACKAGE"
MAN="$STAGING/usr/share/man"
UNIT="$STAGING/usr/lib/systemd/system"
DEBIAN="$STAGING/DEBIAN"

install -d -m 755 \
    "$DEBIAN" \
    "$STAGING/opt" \
    "$DOC" \
    "$MAN/man5" \
    "$MAN/man8" \
    "$UNIT"

install -d -m 700 "$APP"

# ------------------------------------------------------------
# Install application files
# ------------------------------------------------------------

for FILE in \
    getevents.sh \
    lookupabuse.sh \
    initdb.py \
    collector.py \
    classifier.py \
    evaluator.py \
    registry.py \
    providers.py \
    reporter.py
do
    install -m 700 \
        "$SOURCE/application/$FILE" \
        "$APP/$FILE"
done

# Score reporting introduced in version 0.1.2.

if dpkg --compare-versions "$VERSION" ge "0.1.2"; then
    install -m 700 \
        "$SOURCE/application/scores.py" \
        "$APP/scores.py"
fi

if dpkg --compare-versions "$VERSION" ge "0.1.3"; then
    install -m 700 "$SOURCE/application/health.py" "$APP/health.py"
fi

for FILE in \
    classification.json \
    evaluation.json \
    providers.json \
    credentials.example \
    schema.sql
do
    install -m 600 \
        "$SOURCE/application/$FILE" \
        "$APP/$FILE"
done

# ------------------------------------------------------------
# Install systemd units
# ------------------------------------------------------------

for FILE in \
    cloudflare-events.service \
    cloudflare-events.timer
do
    install -m 644 \
        "$SOURCE/systemd/$FILE" \
        "$UNIT/$FILE"
done


# ------------------------------------------------------------
# Install Debian package metadata
# ------------------------------------------------------------

for FILE in control conffiles; do
    install -m 644 \
        "$PACKAGING/$FILE" \
        "$DEBIAN/$FILE"
done


# ------------------------------------------------------------
# Generate self-contained maintainer scripts
# ------------------------------------------------------------

generate_maintainer_script()
{
    local SCRIPT="$1"
    local TEMPLATE="$PACKAGING/$SCRIPT"
    local DESTINATION="$DEBIAN/$SCRIPT"
    local COUNT

    [[ -f "$TEMPLATE" && ! -L "$TEMPLATE" ]] ||
        fail "Missing or invalid maintainer script: $SCRIPT"

    /bin/sh -n "$TEMPLATE" ||
        fail "Maintainer template syntax failed: $SCRIPT"

    COUNT=$(grep -Fxc -- "$PLACEHOLDER" "$TEMPLATE" || true)

    if [[ "$EMBED_COMMON" -eq 1 && "$SCRIPT" != "prerm" ]]; then

        [[ "$COUNT" -eq 1 ]] ||
            fail "$SCRIPT must contain exactly one embedding placeholder."

        python3 - "$TEMPLATE" "$COMMON" "$DESTINATION" <<'PY'
import sys
from pathlib import Path

template = Path(sys.argv[1])
common = Path(sys.argv[2])
destination = Path(sys.argv[3])

placeholder = "# @UPGRADE_COMMON@"

template_text = template.read_text(encoding="utf-8")
common_text = common.read_text(encoding="utf-8")

lines = template_text.splitlines(keepends=True)

matches = [
    i for i, line in enumerate(lines)
    if line.rstrip("\r\n") == placeholder
]

if len(matches) != 1:
    raise SystemExit(
        f"Expected exactly one embedding placeholder in {template.name}"
    )

lines[matches[0]] = common_text.rstrip("\n") + "\n"

result = "".join(lines)

if placeholder in result:
    raise SystemExit(
        f"Unresolved embedding placeholder in {template.name}"
    )

destination.write_text(result, encoding="utf-8")

print(f"Shared upgrade functions embedded: {template.name}")
PY

    else

        [[ "$COUNT" -eq 0 ]] ||
            fail "Unexpected embedding placeholder in $SCRIPT"

        install -m 755 "$TEMPLATE" "$DESTINATION"

    fi

    chmod 755 "$DESTINATION"

    if grep -Fq -- "$PLACEHOLDER" "$DESTINATION"; then
        fail "Unresolved embedding placeholder in $SCRIPT"
    fi

    /bin/sh -n "$DESTINATION" ||
        fail "Generated maintainer script syntax failed: $SCRIPT"

    echo "Maintainer script validation passed: $SCRIPT"
}


if [[ "$EMBED_COMMON" -eq 1 ]]; then

    for FILE in preinst postinst prerm postrm; do
        generate_maintainer_script "$FILE"
    done

else

    # Support older source versions without shared functions.
    if [[ -e "$PACKAGING/preinst" || -L "$PACKAGING/preinst" ]]; then
        generate_maintainer_script preinst
    fi

    for FILE in postinst prerm postrm; do
        generate_maintainer_script "$FILE"
    done

fi

echo ""


# ------------------------------------------------------------
# Install documentation using explicit allowlists
# ------------------------------------------------------------

for FILE in INSTALL.md README.md copyright; do
    install -m 644 \
        "$SOURCE/docs/$FILE" \
        "$DOC/$FILE"
done

gzip -n -9 -c \
    "$SOURCE/docs/CHANGELOG.md" \
    > "$DOC/changelog.gz"

for FILE in \
    cloudflare-abuse-monitor.8 \
    cloudflare-abuse-reporter.8
do
    gzip -n -9 -c \
        "$SOURCE/docs/$FILE" \
        > "$MAN/man8/$FILE.gz"
done

gzip -n -9 -c \
    "$SOURCE/docs/cloudflare-abuse-monitor.conf.5" \
    > "$MAN/man5/cloudflare-abuse-monitor.conf.5.gz"

for FILE in \
    "$DOC/changelog.gz" \
    "$MAN/man5/"*.gz \
    "$MAN/man8/"*.gz
do
    chmod 644 "$FILE"
    gzip -t "$FILE"
done

echo "Documentation validation passed."


# ------------------------------------------------------------
# Validate Python application and credentials template
# ------------------------------------------------------------

python3 - "$APP" <<'PY'
import sys
from pathlib import Path

p = Path(sys.argv[1])

for f in sorted(p.glob("*.py")):
    compile(f.read_bytes(), str(f), "exec")
    print(f"Python validation passed: {f.name}")

# Accept only blank lines, comments and two empty assignments.
lines = [
    s.strip()
    for s in (p / "credentials.example").read_text().splitlines()
]

active = [
    s for s in lines
    if s and not s.startswith("#")
]

if sorted(active) != sorted([
    "CF_API_TOKEN=''",
    "CF_ZONE_ID=''"
]):
    raise SystemExit("Credentials template validation failed")

print("Credentials template assignments validated")
PY


# ------------------------------------------------------------
# Validate JSON and Bash application files
# ------------------------------------------------------------

for FILE in "$APP/"*.json; do
    python3 -m json.tool "$FILE" >/dev/null
    echo "JSON validation passed: ${FILE##*/}"
done

for FILE in "$APP/"*.sh; do
    bash -n "$FILE"
    echo "Bash validation passed: ${FILE##*/}"
done


# ------------------------------------------------------------
# Calculate installed package size
# ------------------------------------------------------------

SIZE=$(du -sk "$STAGING/opt" "$STAGING/usr" |
    awk '{n += $1} END {print n}')

sed -i '/^Installed-Size:/d' "$DEBIAN/control"

sed -i \
    "/^Architecture:/a Installed-Size: $SIZE" \
    "$DEBIAN/control"


# ------------------------------------------------------------
# Build Debian package
# ------------------------------------------------------------

echo ""
echo "Constructing Debian package..."

dpkg-deb --build --root-owner-group \
    "$STAGING" \
    "$TEMP/$NAME.deb"

install -m 644 \
    "$DOC/INSTALL.md" \
    "$TEMP/INSTALL-$VERSION.md"


# ------------------------------------------------------------
# Generate and validate package checksum
# ------------------------------------------------------------

(
    cd "$TEMP"

    sha256sum "$NAME.deb" > "$NAME.deb.sha256"

    sha256sum -c "$NAME.deb.sha256"
)


# ------------------------------------------------------------
# Publish completed build artifacts
# ------------------------------------------------------------

for FILE in \
    "$NAME.deb" \
    "$NAME.deb.sha256" \
    "INSTALL-$VERSION.md"
do
    mv -n -- "$TEMP/$FILE" "$OUTPUT/$FILE"

    [[ ! -e "$TEMP/$FILE" ]] ||
        fail "Output collision: $FILE"
done

printf '\nBuild complete:\n%s\n' \
    "$OUTPUT/$NAME.deb" \
    "$OUTPUT/$NAME.deb.sha256" \
    "$OUTPUT/INSTALL-$VERSION.md"
