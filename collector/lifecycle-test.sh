#!/bin/bash
set -Eeuo pipefail
# Requires Docker and a local Debian 13 image with dependencies available via apt.
HERE=$(cd -- "$(dirname -- "$0")" && pwd)
OLD=${1:?Pass path to 0.1.3 deb}
CID=$(docker create debian:trixie-slim sleep infinity)
trap 'docker rm -f "$CID" >/dev/null' EXIT
docker start "$CID" >/dev/null
docker cp "$OLD" "$CID:/tmp/old.deb"
docker cp "$HERE/packages/cloudflare-abuse-monitor_0.1.4_all.deb" "$CID:/tmp/new.deb"
docker exec "$CID" sh -ec 'apt-get update; apt-get install -y /tmp/old.deb; cd /opt/cloudflare-events; sha256sum events.db credentials >/tmp/preserved; dpkg -i /tmp/new.deb; sha256sum -c /tmp/preserved; python3 evaluator.py --window all; dpkg -r cloudflare-abuse-monitor; sha256sum -c /tmp/preserved; dpkg -i /tmp/new.deb; sha256sum -c /tmp/preserved; dpkg -P cloudflare-abuse-monitor; sha256sum -c /tmp/preserved; mv /opt/cloudflare-events /opt/retained; dpkg -i /tmp/new.deb; sqlite3 /opt/cloudflare-events/events.db "PRAGMA integrity_check; PRAGMA user_version;"; dpkg --audit; dpkg --verify cloudflare-abuse-monitor'
