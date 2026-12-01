# Cloudflare Abuse Monitor — Installation Guide

**Software version:** 0.1.4  
**Document revision:** 1.0 (draft)  
**Platform:** Debian Linux, architecture independent

> Development preview. Isolated tests passed; target lifecycle and live systemd tests pending. Do not install over unmanaged production.

## 1. Requirements

- Debian 13 recommended (development platform); other releases are not yet validated.
- Root access through `sudo`, a working systemd installation, and internet access.
- Python 3.11 or newer, Bash, curl, jq, sqlite3, ca-certificates and systemd. APT resolves the declared dependencies; Bash is normally part of the Debian base system.
- A Cloudflare account with access to the zone to monitor.
- Outbound HTTPS (TCP 443), working DNS and accurate system time. No additional inbound ports are required.
- Approximately 120 KiB for packaged files, excluding dependencies, database and exports. Allow additional storage for accumulated events; automatic retention is not implemented.

Check the platform:

```sh
cat /etc/os-release
ps -p 1 -o comm=
```

The second command should return `systemd` for scheduled collection to work.

## 2. Prepare Cloudflare credentials

1. Sign in to https://dash.cloudflare.com/ and select the domain to monitor.
2. Locate and copy the Zone ID from the zone overview.
3. Open your profile's API Tokens section and create a custom API token.
4. Assign permission **Zone / Analytics / Read**.
5. Restrict zone resources to the specific zone being monitored.
6. Create the token and save it securely. Do not use the Global API Key.

Dashboard labels may vary. The token and Zone ID are needed in step 5. Cloudflare plan limits, sampling and retention may affect the events returned.

## 3. Verify the package

Place these two release files in the same directory:

- `cloudflare-abuse-monitor_0.1.4_all.deb`
- `cloudflare-abuse-monitor_0.1.4_all.deb.sha256`

From that directory, run:

```sh
sha256sum -c cloudflare-abuse-monitor_0.1.4_all.deb.sha256
```

Expected result:

```text
cloudflare-abuse-monitor_0.1.4_all.deb: OK
```

Stop if verification fails. A checksum verifies integrity against the supplied checksum, not publisher authenticity; obtain both files from a trusted source.

Inspect the package and its dependencies:

```sh
dpkg-deb -I cloudflare-abuse-monitor_0.1.4_all.deb
dpkg-deb -c cloudflare-abuse-monitor_0.1.4_all.deb
```

## 4. Install the package

Check for an existing installation before proceeding:

```sh
sudo ls -ld /opt/cloudflare-events
sudo systemctl cat cloudflare-events.timer cloudflare-events.service
```

On a clean system these paths and units should not exist. If they do, stop and investigate; migration of a manual installation is not covered by this release.

Refresh package indexes and simulate installation:

```sh
sudo apt update
sudo apt install --simulate ./cloudflare-abuse-monitor_0.1.4_all.deb
```

Review the proposed changes. If satisfactory, install:

```sh
sudo apt install ./cloudflare-abuse-monitor_0.1.4_all.deb
```

APT installs missing declared dependencies. The package creates an empty credentials file and initializes a new SQLite database. It does not intentionally enable or start the collection timer on a fresh installation.

Verify:

```sh
dpkg -s cloudflare-abuse-monitor
sudo ls -la /opt/cloudflare-events
systemctl is-enabled cloudflare-events.timer
systemctl is-active cloudflare-events.timer
```

Expected package status: `install ok installed`. On a clean installation, the timer should be `disabled` and `inactive` (these checks may return nonzero exit codes).

## 5. Configure credentials

Edit the locally generated file (use your preferred editor; Vim is shown):

```sh
sudo vim /opt/cloudflare-events/credentials
```

Set the two values, retaining the single quotes:

```sh
CF_API_TOKEN='YOUR_API_TOKEN'
CF_ZONE_ID='YOUR_ZONE_ID'
```

Replace both placeholders. Save the file and verify its permissions without displaying its contents:

```sh
sudo chown root:root /opt/cloudflare-events/credentials
sudo chmod 600 /opt/cloudflare-events/credentials
sudo stat -c '%U:%G %a %n' /opt/cloudflare-events/credentials
```

Expected ownership and mode: `root:root 600`. Never share this file or enable shell tracing when running credential-dependent scripts. The file is sourced by Bash and must contain trusted shell assignments only.

## 6. Review configuration

Default settings can be used for initial testing. Review these root-restricted JSON files before operational use:

| File (under /opt/cloudflare-events) | Purpose |
|---|---|
| classification.json | Request-path patterns, categories, severity and scores |
| evaluation.json | Evaluation window, thresholds, exclusions and reporting settings |
| providers.json | Provider-specific reporting methods and requirements |

Use `sudo vim` to edit if needed. Validate JSON after editing:

```sh
for f in classification evaluation providers; do
    sudo python3 -m json.tool "/opt/cloudflare-events/$f.json" >/dev/null || break
done
```

Keep manual approval enabled and automatic email delivery disabled. Review exclusions and provider contact information before submitting reports. JSON syntax validation does not validate the meaning of settings.

## 7. Verify the database and API

```sh
sudo sqlite3 -readonly /opt/cloudflare-events/events.db \
    'PRAGMA integrity_check; PRAGMA user_version; PRAGMA journal_mode;'
```

Expected for a newly initialized database:

```text
ok
1
wal
```

Test Cloudflare connectivity without inserting events into the database:

```sh
sudo /opt/cloudflare-events/getevents.sh | jq '{errors, zones: (.data.viewer.zones | length)}'
```

Expect no GraphQL errors (`null` or an empty array) and one zone. A successful HTTP response alone does not establish GraphQL success. If errors appear, check the token, zone ID, permissions and connectivity. Do not publish raw event data or credentials when troubleshooting.

## 8. Run the first collection

```sh
sudo systemctl start cloudflare-events.service
sudo journalctl -u cloudflare-events.service -n 50 --no-pager
```

The oneshot service runs the collector and then the classifier. A successful oneshot service may return to `inactive` after completion.

Check the database:

```sh
sudo sqlite3 -readonly -header -column /opt/cloudflare-events/events.db \
    'SELECT COUNT(*) AS Events FROM SecurityEvents;'
sudo sqlite3 -readonly -header -column /opt/cloudflare-events/events.db \
    'SELECT CollectionID, Status, EventsReceived, EventsInserted, EventsDuplicated FROM CollectionHistory ORDER BY CollectionID DESC LIMIT 5;'
```

A successful collection can legitimately return zero events. Investigate failures before enabling the timer.

## 9. Enable scheduled collection

```sh
sudo systemctl enable --now cloudflare-events.timer
systemctl list-timers --all cloudflare-events.timer
systemctl status cloudflare-events.timer --no-pager
```

The timer is configured to run every five minutes. The default query lookback is 15 minutes, with overlapping results deduplicated in SQLite. Overlap does not guarantee recovery after extended outages, and Cloudflare sampling or query limits can omit events.

Follow collection logs:

```sh
sudo journalctl -u cloudflare-events.service -f
```

Press Ctrl+C to exit the log viewer.

## 10. Verify reporting functionality

Verify historical and rolling 24-hour threat score reporting:

```bash
sudo python3 /opt/cloudflare-events/scores.py --all
sudo python3 /opt/cloudflare-events/scores.py --24h
sudo python3 /opt/cloudflare-events/scores.py --help
```

These commands are read-only. An empty report is normal
when no classified security events exist within the
selected observation window.

Evaluate collected events without generating reports:

```sh
sudo python3 /opt/cloudflare-events/evaluator.py
```

Generate pending reports and list them:

```sh
sudo python3 /opt/cloudflare-events/reporter.py --generate
sudo python3 /opt/cloudflare-events/reporter.py --list
```

Generation may perform outbound RDAP lookups. It does not submit reports. If no events meet the thresholds, an empty queue is normal.

For a pending report, substitute its actual numeric ID for `1`:

```sh
sudo python3 /opt/cloudflare-events/reporter.py --show 1
```

Review the evidence, provider and reporting method before approval. Suspicious paths are indicators, not proof of compromise or attribution to the network owner. Submit reports manually only when justified. No automatic report generation or submission is scheduled by the supplied timer.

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

## 11. Troubleshooting

| Symptom | Check |
|---|---|
| APT cannot resolve dependencies | Repository configuration, supported Debian release and `sudo apt update` |
| API returns errors | Token scope, Zone ID, token expiry and outbound HTTPS |
| Timer does not run | `systemctl status cloudflare-events.timer` and systemd availability |
| Collector fails | `sudo journalctl -u cloudflare-events.service -n 100 --no-pager` |
| Database is empty | Collection history, API response, recent security events and plan limits |
| No reports generated | Evaluation window, thresholds, exclusions, existing reports and cooldown |
| Unexpected unit configuration | `systemctl cat cloudflare-events.service cloudflare-events.timer` |

Do not loosen root-only file permissions to work around errors. Avoid posting raw logs containing personal information or security evidence.

## 12. Backup and recovery

Stop scheduled collection before maintenance and avoid running reporting commands during the backup:

```sh
sudo systemctl stop cloudflare-events.timer
sudo systemctl stop cloudflare-events.service
sudo install -d -m 700 /root/cloudflare-monitor-backup
sudo sqlite3 /opt/cloudflare-events/events.db \
    ".backup /root/cloudflare-monitor-backup/events.db"
sudo chmod 600 /root/cloudflare-monitor-backup/events.db
sudo cp -p /opt/cloudflare-events/credentials \
    /opt/cloudflare-events/classification.json \
    /opt/cloudflare-events/evaluation.json \
    /opt/cloudflare-events/providers.json \
    /root/cloudflare-monitor-backup/
```

Preserve any exports separately if required. Store backups securely, preferably encrypted and off-host. SQLite's backup command avoids copying only the main database file while WAL data may exist. Restart the timer if it was previously active:

```sh
sudo systemctl start cloudflare-events.timer
```

Restoration and database migrations have not yet been validated. Do not overwrite a live database.

## 13. Removal and upgrades

The following are intended package behaviors, pending lifecycle testing. Back up first.

Remove the application:

```sh
sudo apt remove cloudflare-abuse-monitor
```

Remove packaged configuration as well:

```sh
sudo apt purge cloudflare-abuse-monitor
```

The maintainer scripts are designed to stop and disable the timer on removal and preserve locally generated credentials, database and exports even on purge. Inspect retained files before deleting anything. Revoke the Cloudflare token if it is no longer needed.

The three JSON files are registered as Debian conffiles. Existing compatible databases, credentials and exported reports are preserved during upgrades. The maintainer scripts are designed to suspend scheduled collection, validate database integrity and schema compatibility, and restore the previous timer state after successful configuration. Incompatible databases prevent successful package configuration. Automatic database schema migration is not supported. Back up the application data before upgrading. In-place upgrade and interrupted upgrade recovery testing remain pending.

## 14. Installation checklist

- [ ] Platform and prerequisites checked.
- [ ] Package checksum verified.
- [ ] APT simulation reviewed and installation successful.
- [ ] Credentials configured with root-only permissions.
- [ ] Database integrity and API access verified.
- [ ] Manual collection completed successfully.
- [ ] Timer enabled and scheduled collection verified.
- [ ] Reporting settings reviewed; manual approval retained.
- [ ] Backup procedure established.

## Files and locations

| Path | Purpose |
|---|---|
| /opt/cloudflare-events/ | Application, local configuration and data |
| /opt/cloudflare-events/credentials | Private Cloudflare credentials |
| /opt/cloudflare-events/credentials.example | Packaged empty template |
| /opt/cloudflare-events/events.db | SQLite event and report database |
| /opt/cloudflare-events/schema.sql | Fresh database schema |
| /opt/cloudflare-events/exports/ | Report exports, when created |
| /usr/lib/systemd/system/cloudflare-events.service | Collection and classification service |
| /usr/lib/systemd/system/cloudflare-events.timer | Collection schedule |

Locally installed units in `/etc/systemd/system/` take precedence over packaged units. This guide assumes a clean installation, not migration from a manual deployment.

---
End of installation guide — version 0.1.4.


## Long-term evaluation (0.1.4)

See the release guide for optional 7-day and 30-day evaluation. Existing default candidate behavior remains unchanged unless explicitly enabled.
