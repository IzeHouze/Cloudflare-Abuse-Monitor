#!/bin/bash

set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "Usage: $0 <IP address>" >&2
    exit 1
fi

IP="$1"

# Validate IPv4 or IPv6 address.
python3 -c \
    'import ipaddress, sys; ipaddress.ip_address(sys.argv[1])' \
    "$IP"

curl --silent --show-error --fail --location \
    --connect-timeout 10 \
    --max-time 30 \
    "https://rdap.org/ip/$IP" |
jq '{
    network: .name,
    startAddress: .startAddress,
    endAddress: .endAddress,
    handle: .handle,
    abuseContacts: [
        .. | objects
        | select((.roles // []) | index("abuse"))
        | {
            handle: .handle,
            emails: [
                .vcardArray[1][]?
                | select(.[0] == "email")
                | .[3]
            ],
            remarks: (.remarks // [])
        }
    ]
}'
