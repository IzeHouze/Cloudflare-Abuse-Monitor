#!/bin/bash
set -Eeuo pipefail
umask 077
[[ $EUID == 0 ]] || { echo 'Run with sudo'; exit 1; }
HERE=$(cd -- "$(dirname -- "$0")" && pwd)
cd "$HERE"
sha256sum -c SHA256SUMS
PYTHONDONTWRITEBYTECODE=1 python3 0.1.4/tests/test_regression.py
PKG=cloudflare-abuse-monitor
APP=/opt/cloudflare-events
STATE=$(dpkg-query -W -f='${db:Status-Status} ${Version}' "$PKG" 2>/dev/null || true)
case "$STATE" in
 'installed 0.1.3')
  BACKUP=$(mktemp -d /root/cfam-pre-014.XXXXXXXX)
  python3 - "$APP" "$BACKUP" <<'PY'
import sqlite3,sys,shutil
from pathlib import Path
from contextlib import closing
app,backup=map(Path,sys.argv[1:])
with closing(sqlite3.connect((app/'events.db').as_uri()+'?mode=ro',uri=True)) as src, closing(sqlite3.connect(backup/'events.db')) as dst:
    src.backup(dst)
    if dst.execute('PRAGMA integrity_check').fetchall()!=[('ok',)]:
        raise RuntimeError('Backup integrity failed')
for name in ('credentials','classification.json','evaluation.json','providers.json'):
    shutil.copy2(app/name,backup/name)
print('Backup:',backup)
PY
  ;;
 '') [[ ! -e "$APP" ]] || { echo 'Existing unmanaged application directory; aborting'; exit 1; } ;;
 *) echo "Unsupported package state: $STATE"; exit 1;;
esac
dpkg --force-confold -i packages/cloudflare-abuse-monitor_0.1.4_all.deb
dpkg --audit
dpkg --verify "$PKG"
echo 'Installation complete. Verify health and API before enabling long-term candidates.'
