# Changelog

All notable changes to Cloudflare Abuse Monitor will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/).

## Version 0.1.4 — development preview

- Added explicit 24h, 7d and 30d evaluation windows and behavioral metrics.
- Added opt-in long-term candidate generation; existing default behavior preserved.
- Added 7d and 30d score reporting.
- Reformatted schema and classification configuration; schema version remains 1.
- Added legacy schema and long-term evaluation regression tests.
- Retained application Bash helpers pending live network parity validation.

## Version 0.1.3 — 2026-11-29

- Optional CIDR exclusions with reasons and UTC expiry.
- JSON evaluator explanations and per-IP filtering.
- Read-only health diagnostics and collection coverage indicators.
- Recorded query windows and interrupted collection recovery.
- Isolated regression suite; no schema or systemd changes.
- Long-term windows deferred; target lifecycle validation pending.

## Version 0.1.2 — 2026-11-28

### Added

- Read-only threat score reporting through `scores.py`.
- Top 20 source IP addresses ranked by cumulative threat score.
- Entire collection history and rolling 24-hour reporting.
- Request deduplication by client IP and Ray ID.
- Formatted console output supporting IPv4 and IPv6 addresses.
- Command-line help and explicit observation window selection.

### Improved

- Package builder supports version-specific application files
  while retaining compatibility with previous releases.
- Pre-installation checks protect unmanaged copies of
  the new score reporting script.

### Compatibility

- No database schema changes.
- No configuration file changes.
- No systemd unit changes.
- No additional software dependencies.
- Existing collection and reporting functionality unchanged.

### Validation

- Historical score reporting functionally tested.
- Rolling 24-hour score reporting functionally tested.
- Command-line help verified.
- Package lifecycle testing pending.
- Live systemd upgrade recovery testing remains outstanding.

---

## Version 0.1.1 — 2026-11-27

### Added
- Pre-installation checks to prevent overwriting unmanaged installations.
- Database integrity and schema compatibility validation.
- Database schema version tracking.
- Persistent upgrade protection for scheduled collection.
- Preservation and restoration of the timer's runtime state during upgrades.
- Shared upgrade-management functions embedded into Debian maintainer scripts.

### Improved
- Systemd service security hardening.
- Database initialization and error handling.
- Package removal and generated Python bytecode cleanup.
- Package builder validation and maintainer script generation.
- Debian package maintainer metadata.

### Compatibility
- Existing compatible databases and collected security events are preserved.
- Existing credentials and exported reports are retained.
- Locally modified configuration files remain protected by Debian conffile management.
- Existing timer enablement settings are preserved.
- Incompatible database schemas prevent successful package configuration.

### Validation
- Eleven database compatibility and integrity regression tests passed.
- Systemd service and timer definitions passed syntax validation.
- Upgrade guard conditions passed functional condition testing.
- Maintainer script templates and package builder passed shell syntax validation.

## [0.1.0] - 2026-11-27

Initial development preview. This release is not yet validated for general
production deployment.

### Added

#### Event collection and storage

- Cloudflare GraphQL security event collection using a zone-scoped API token.
- Configurable collection lookback, defaulting to 15 minutes.
- Systemd timer for collection every five minutes, with automatic classification.
- SQLite event storage, duplicate suppression and collection history.
- Non-destructive database initializer using a standalone schema file.
- SQLite WAL mode and initial schema version for newly initialized databases.

#### Classification and evaluation

- Configurable regular-expression-based request classification and threat scoring.
- Categories for credential discovery, configuration discovery, vulnerability
  reconnaissance, WordPress reconnaissance and administrative discovery.
- Evaluation of cumulative scores, request counts, distinct sensitive paths
  and short-duration bursts.
- Configurable IP and ASN exclusions, evaluation windows and reporting cooldowns.
- Ray ID deduplication during threat evaluation.

#### Registry and provider resolution

- RDAP network ownership and abuse contact lookup with local caching.
- Contact status assessment based on registry information.
- Provider-specific reporting definitions for Google Cloud and DigitalOcean.
- Manual review fallback for unmatched providers.

#### Abuse reporting

- Manual generation of candidate abuse reports with evidence snapshots.
- Report listing, inspection, refresh, approval, deferral and dismissal.
- Approved-report export, including complaint text, detailed evidence,
  submission instructions and structured JSON evidence.
- Manual submission tracking and optional external reference recording.
- Provider-specific complaint length and attachment requirements.
- Active-report duplicate suppression and post-submission cooldown.

#### Packaging and documentation

- Architecture-independent Debian package with declared software dependencies.
- Debian conffile declarations for JSON configuration files.
- Maintainer scripts intended to preserve locally generated data and credentials.
- Explicit package build allowlist, syntax checks and SHA-256 checksum generation.
- Installation guide, administration manual, reporting manual, configuration
  reference and README prepared as separate documentation files.

### Security

- Root-restricted application directory, scripts and configuration files.
- Empty credential template distributed instead of live API credentials.
- Production databases and report exports excluded from the package.
- Systemd service hardening and restrictive file creation permissions.
- Fresh installation does not intentionally enable scheduled collection.
- Manual report review and submission; no automatic abuse email delivery.
- No additional inbound network ports required.

### Validation status

- Fresh database initialization, integrity checks and reinitialization protection
  tested successfully in an isolated directory.
- Debian package built successfully; metadata, archive contents and SHA-256
  checksum inspected and verified.
- Maintainer script syntax checks passed.
- Collection, classification and initial reporting workflows exercised during
  development on Debian 13.
- Documentation is prepared separately; integration into the package remains
  pending.

### Known limitations

- Clean package installation, dependency resolution, removal, purge and upgrade
  behavior still require lifecycle testing.
- Existing manually installed systemd units may override packaged units.
- Upgrade coordination with active collection and database schema migrations
  are not yet implemented.
- Cloudflare event availability is subject to plan limits, sampling and retention.
  Collection does not guarantee complete request history.
- Collection queries have a 1,000-event limit; automatic pagination and outage
  backfill are not implemented.
- Threat classification indicates suspicious request patterns, not proof of
  compromise or attribution to a network owner.
- Provider reporting requirements and contact details may change.
- Automatic credential and operational preflight validation is not implemented.
- Automated database retention and cleanup are not implemented.
- Copyright: 2026 Izehouze.net License: MIT

## Maintenance conventions

Record new changes under Unreleased using the applicable headings: Added,
Changed, Deprecated, Removed, Fixed and Security. Omit empty headings.
When preparing a release, move the entries into a versioned section with an
ISO-format release date (YYYY-MM-DD). Keep newest releases first. Document
user-visible changes and significant operational or security implications.
