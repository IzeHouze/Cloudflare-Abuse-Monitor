#!/bin/bash

set -euo pipefail

source /opt/cloudflare-events/credentials

START=${CF_QUERY_START:-$(date -u -d "${CF_LOOKBACK:-15 minutes ago}" '+%Y-%m-%dT%H:%M:%SZ')}
END=${CF_QUERY_END:-$(date -u '+%Y-%m-%dT%H:%M:%SZ')}

if [[ ${1:-} == --window ]]; then
    printf '%s\n%s\n' "$START" "$END"
    exit 0
fi

QUERY='
query ListFirewallEvents(
  $zoneTag: string,
  $filter: FirewallEventsAdaptiveFilter_InputObject
) {
  viewer {
    zones(filter: {zoneTag: $zoneTag}) {
      firewallEventsAdaptive(
        filter: $filter
        limit: 1000
        orderBy: [datetime_DESC]
      ) {
        datetime
        clientIP
        clientAsn
        clientCountryName
        clientRequestHTTPHost
        clientRequestHTTPMethodName
        clientRequestPath
        action
        source
        ruleId
        rayName
        userAgent
      }
    }
  }
}'

PAYLOAD=$(jq -n \
  --arg query "$QUERY" \
  --arg zone "$CF_ZONE_ID" \
  --arg start "$START" \
  --arg end "$END" \
  '{
    query: $query,
    variables: {
      zoneTag: $zone,
      filter: {
        datetime_geq: $start,
        datetime_leq: $end
      }
    }
  }')

curl --silent --show-error --fail-with-body \
  --max-time 60 \
  https://api.cloudflare.com/client/v4/graphql \
  --header "Authorization: Bearer $CF_API_TOKEN" \
  --header "Content-Type: application/json" \
  --data "$PAYLOAD" |
  jq .
