#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
sha256sum -c SHA256SUMS
v=$(dpkg-query -W -f='${Version}' cloudflare-abuse-monitor)
dpkg --compare-versions "$v" ge 0.1.3 || { echo 'Core 0.1.3 required'; exit 1; }
./build-package.sh
apt-get -s install "$PWD/cloudflare-abuse-monitor-api_0.2.0_all.deb"
echo 'Staged only. Review simulation, back up keys and configuration, then install explicitly.'
