#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
 dpkg-deb --root-owner-group --build package cloudflare-abuse-monitor-api_0.2.0_all.deb
