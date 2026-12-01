#!/bin/bash
set -Eeuo pipefail
umask 077
[[ $EUID == 0 ]] || { echo 'Run with sudo'; exit 1; }
cd -- "$(dirname -- "$0")"
PKG=cloudflare-abuse-monitor-api
DEB="$PWD/cloudflare-abuse-monitor-api_0.3.0_all.deb"
BACKUP=; TESTNAME=; KEY=
cleanup() {
    rc=$?
    if [[ -n $TESTNAME ]]; then cf-api-key revoke --name "$TESTNAME" || { echo "Temporary key cleanup failed: $TESTNAME"; rc=1; }; fi
    if (( rc != 0 )); then echo "FAILED; backup: ${BACKUP:-not created}. See RECOVERY.md; no automatic rollback."; fi
    exit "$rc"
}
trap cleanup EXIT
sha256sum -c SHA256SUMS
[[ $(dpkg-query -W -f='${db:Status-Status} ${Version}' "$PKG") == 'installed 0.2.0' ]]
[[ $(dpkg-query -W -f='${db:Status-Status} ${Version}' cloudflare-abuse-monitor) == 'installed 0.1.4' ]]
# Test the actual installed core, but redirect every mutable path into temporary fixtures.
PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 tests/test_integration.py /opt/cloudflare-events
# Install the verified release package without rebuilding.
apt-get -s install "$DEB"
BACKUP=$(mktemp -d /root/cfam-api-pre-030.XXXXXXXX)
cp -a /etc/cloudflare-events-api /opt/cloudflare-events-api "$BACKUP/"
cp -a /opt/cloudflare-events/evaluation.json "$BACKUP/"
cp -a rollback/cloudflare-abuse-monitor-api_0.2.0_all.deb "$BACKUP/"
sha256sum /etc/cloudflare-events-api/keys.json > "$BACKUP/keys.sha256"
echo "Backup: $BACKUP"
apt-get install -y "$DEB"
sha256sum -c "$BACKUP/keys.sha256"
[[ $(dpkg-query -W -f='${Version}' "$PKG") == 0.3.0 ]]
[[ -z $(dpkg --audit) ]]
[[ -z $(dpkg --verify "$PKG") ]]
systemctl is-active cloudflare-abuse-monitor-api.service cloudflare-abuse-monitor-api-broker.socket cloudflare-events.timer
[[ $(stat -c '%a %U %G' /run/cloudflare-events-api.sock) == '660 root cf-events-api' ]]
[[ $(ss -H -lnt 'sport = :8090' | awk '{print $4}') == '127.0.0.1:8090' ]]
runuser -u cf-events-api -- test -r /etc/cloudflare-events-api/keys.json
! runuser -u cf-events-api -- test -w /etc/cloudflare-events-api/keys.json || exit 1
! runuser -u cf-events-api -- test -r /opt/cloudflare-events/events.db || exit 1
! runuser -u cf-events-api -- test -r /opt/cloudflare-events/credentials || exit 1
TESTNAME="upgrade-030-$(cat /proc/sys/kernel/random/uuid)"
KEY=$(cf-api-key create --name "$TESTNAME" --scope read)
# Wait for startup; send key through stdin, not command arguments.
BASE=http://127.0.0.1:8090/api/v1
for i in {1..15}; do
    if printf 'X-API-KEY: %s\n' "$KEY" | curl -fsS --max-time 5 -H @- "$BASE/health" >/dev/null; then break; fi
    sleep 1
done
for endpoint in health versions health/detail status statistics statistics/classifications scores candidates reports evaluation/detail collections configuration exclusions openapi.json 'scores?window=7d' 'scores?window=30d' 'evaluation/detail?window=all'; do
    printf 'X-API-KEY: %s\n' "$KEY" | curl -fsS --max-time 65 -H @- "$BASE/$endpoint" | /usr/bin/python3 -c 'import json,sys; json.load(sys.stdin)'
    echo "PASS $endpoint"
done
code=$(printf 'X-API-KEY: %s\n' "$KEY" | curl -sS --max-time 15 -H @- -X POST -o /dev/null -w '%{http_code}' "$BASE/evaluation/run")
[[ $code == 403 ]]
cf-api-key revoke --name "$TESTNAME"
TESTNAME=
code=$(printf 'X-API-KEY: %s\n' "$KEY" | curl -sS --max-time 15 -H @- -o /dev/null -w '%{http_code}' "$BASE/health")
[[ $code == 401 ]]
unset KEY
# Key serialization can change whitespace; compare semantic content after cleanup.
/usr/bin/python3 - "$BACKUP" <<'PY'
import json,sys,pathlib
old=pathlib.Path(sys.argv[1])/'cloudflare-events-api/keys.json'
assert json.loads(old.read_text()) == json.loads(pathlib.Path('/etc/cloudflare-events-api/keys.json').read_text()), 'Key store changed'
PY
 echo "PASS: API 0.3.0 installed; isolated tests, package checks, runtime smoke tests and key cleanup complete. Backup: $BACKUP"
