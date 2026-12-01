# Cloudflare Abuse Monitor

**Version 0.1.4 — development preview**

A lightweight Linux application for collecting Cloudflare security events, identifying suspicious request patterns, and preparing evidence-based abuse reports for manual submission to network providers.

## Features

- Cloudflare GraphQL security event collection with SQLite deduplication.
- Scheduled collection through systemd (every five minutes by default).
- Configurable request classification, threat scores and evaluation thresholds.
- RDAP network registration and abuse contact discovery.
- Provider-specific reporting instructions and duplicate-report suppression.
- Manual report review, approval, evidence export and submission tracking.
- Local data storage and restricted file permissions.

The application does not automatically submit abuse reports, block IP addresses or modify Cloudflare firewall rules. No additional inbound network ports are required.

## Requirements

- Debian Linux with systemd; developed on Debian 13 (ARM64).
- Python 3.11 or later, Bash, curl, jq, SQLite and CA certificates.
- A Cloudflare zone and an API token with Zone Analytics Read permission scoped to that zone.
- Outbound HTTPS access to Cloudflare and RDAP services.
- Administrative privileges for installation and operation.

The Debian package is architecture-independent. Compatibility with other distributions and Debian releases has not been established.

## Quick start

Read `INSTALL.md` before installing, especially if an existing manual installation is present. Do not install over a running manual deployment without a migration plan.

From the directory containing the release files:

```sh
sha256sum -c cloudflare-abuse-monitor_0.1.4_all.deb.sha256
sudo apt install --simulate ./cloudflare-abuse-monitor_0.1.4_all.deb
sudo apt install ./cloudflare-abuse-monitor_0.1.4_all.deb
```

Configure the locally generated credentials file:

```sh
sudo vim /opt/cloudflare-events/credentials
```

Set `CF_API_TOKEN` and `CF_ZONE_ID` to the values for your zone. Keep this file restricted to root (mode 600). Never distribute it with the package.

Test the collector and classifier through the service before enabling the timer:

```sh
sudo systemctl start cloudflare-events.service
sudo journalctl -u cloudflare-events.service -n 30 --no-pager
```

After successful verification, enable scheduled collection:

```sh
sudo systemctl enable --now cloudflare-events.timer
systemctl list-timers --all cloudflare-events.timer
```

An empty event result may be normal. Cloudflare event availability, sampling and retention depend on the account and API capabilities.

## Threat score reporting

Display the top 20 source IP addresses ranked by cumulative
threat score across the entire collection history:

```bash
sudo python3 /opt/cloudflare-events/scores.py
```

Display the top 20 source IP addresses within the rolling
24-hour observation window:

```bash
sudo python3 /opt/cloudflare-events/scores.py --24h
```

Available arguments:

- `--all`: Entire collection history (default).
- `--24h`: Previous 24 hours (UTC).
- `--help`: Display command usage.

Requests are deduplicated by client IP and Ray ID, retaining
the highest threat score for each request.

Score reporting is read-only and does not generate abuse
reports, perform registry lookups or modify the database.
Historical scores do not necessarily indicate current
eligibility for abuse reporting.

## Operational intelligence (0.1.3 and later)

Run `sudo python3 /opt/cloudflare-events/health.py` or add `--json`.
Exit codes: 0 healthy, 1 warning, 2 error. Health checks database integrity,
schema, basic configuration validity, collection status and recorded query gaps.
Gaps are inferred only between successful recorded windows; they do not prove
API completeness. Older collection rows may have no recorded bounds.

Run `sudo python3 /opt/cloudflare-events/evaluator.py --explain` or
`sudo python3 /opt/cloudflare-events/evaluator.py --ip 192.0.2.10`.
Output is JSON; default Candidates format remains compatible with reporter.py.
Thresholds use OR logic. ReportingEligible also accounts for existing report
suppression. No suspicious events yields an empty Results array.

Optional evaluation.json key (merge into existing configuration):

```json
"exclusions": [
    {"cidr": "192.0.2.0/24", "reason": "Example shared infrastructure", "expires_at": null},
    {"cidr": "2001:db8::/32", "reason": "Temporary example", "expires_at": "2027-01-01T00:00:00Z"}
]
```

Use canonical CIDRs and UTC expiration timestamps; null or omitted expiration
means indefinite. Existing IP and ASN exclusions remain supported. An observed
excluded ASN suppresses the entire IP in the evaluation window. Exclusions
prevent new candidates, not collection, scores, or existing report actions.
No ranges are excluded by default. Invalid evaluation configuration fails closed.
The shipped configuration is unchanged to avoid conffile conflicts.

The collector records actual query bounds, marks abandoned Running rows Failed
on the next locked run, and retains the existing result-limit warning. No automatic
backfill, long-term evaluation windows or schema migration are included.

## Reporting workflow

Evaluate collected activity and generate pending reports:

```sh
sudo python3 /opt/cloudflare-events/evaluator.py
sudo python3 /opt/cloudflare-events/reporter.py --generate
sudo python3 /opt/cloudflare-events/reporter.py --list
```

For a selected report, replace `1` with its actual report ID:

```sh
sudo python3 /opt/cloudflare-events/reporter.py --show 1
sudo python3 /opt/cloudflare-events/reporter.py --approve 1
sudo python3 /opt/cloudflare-events/reporter.py --export 1
```

Review the exported evidence and follow the provider's submission instructions. Only after successfully submitting the report manually, record the submission:

```sh
sudo python3 /opt/cloudflare-events/reporter.py --submitted 1
```

Approval and export do not transmit a report. Review evidence for false positives, legitimate scanners and sensitive information before sharing. An observed source IP or suspicious path does not establish the identity or intent of an operator, or prove a successful compromise.

## Configuration and storage

| Path (under `/opt/cloudflare-events/`) | Purpose |
| --- | --- |
| `credentials` | Local Cloudflare API credentials |
| `classification.json` | Classification rules and scores |
| `evaluation.json` | Thresholds, exclusions and reporting settings |
| `providers.json` | Provider-specific reporting policies |
| `events.db` | SQLite events, registry cache and report history |
| `exports/` | Generated report export directories |

Protect database backups and exports as potentially sensitive security evidence. Use SQLite's backup facility for a consistent backup of a live database. See `INSTALL.md` and the administration manual for details.

## Documentation

- `INSTALL.md` — complete installation and verification walkthrough.
- `cloudflare-abuse-monitor.8` — administration manual.
- `cloudflare-abuse-reporter.8` — reporting operations manual.
- `cloudflare-abuse-monitor.conf.5` — configuration reference.

Before documentation is integrated into the package, view the supplied man-page sources locally:

```sh
man -l cloudflare-abuse-monitor.8
man -l cloudflare-abuse-reporter.8
man -l cloudflare-abuse-monitor.conf.5
```

Once installed in the standard man-page directories, these will be available through `man 8 cloudflare-abuse-monitor`, `man 8 cloudflare-abuse-reporter` and `man 5 cloudflare-abuse-monitor.conf`.

## Release status

Development preview. Isolated regression tests and package construction validated; Pi package lifecycle, live systemd and live API tests pending.

This is an independent project, not an official Cloudflare product. Cloudflare is a trademark of its respective owner. Project licensing terms have not yet been selected; no open-source license is asserted by this document.


## Long-term evaluation (0.1.4)

See the release guide for optional 7-day and 30-day evaluation. Existing default candidate behavior remains unchanged unless explicitly enabled.
