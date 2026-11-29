# Cloudflare Abuse Monitor

A self-hosted security monitoring and abuse reporting platform for Cloudflare-protected infrastructure.

The platform collects, classifies and evaluates Cloudflare security events, identifies suspicious activity, performs network ownership and abuse contact lookups, and assists with generating abuse reports.

## Components

| Component | Version | Platform | Source |
|---|---|---|---|
| Core | 0.1.3 | Debian / Python 3 | [collector](collector/) |
| REST API | 0.2.0 | Debian / Python 3 | [api](api/) |
| Desktop | 0.4.2 | Windows / C# | [desktop](desktop/) |

## Architecture

```text
Cloudflare Security Events
           |
           v
   Core Collection Service
           |
           v
 Classification and Evaluation
           |
           v
     SQLite Database
           |
           v
        REST API
           |
           v
 Windows Desktop Application
```

## Core

- Automated Cloudflare security event collection
- Request classification and threat scoring
- Configurable abuse evaluation thresholds
- RDAP network ownership and abuse contact discovery
- Abuse report generation and tracking
- Manual report approval
- SQLite persistence
- Systemd service and timer integration
- Debian package installation and upgrades

## REST API

- Authenticated access to monitoring data
- Application health and status endpoints
- Security event statistics
- Candidate and report management
- Configuration and exclusion management
- OpenAPI documentation

## Windows Desktop

- Graphical monitoring interface
- Security event statistics and threat scores
- Abuse candidate investigation
- Abuse contact lookup
- Report management
- Application diagnostics

## Security

Production credentials, API keys, databases, generated reports and runtime data must not be committed to this repository.

Abuse reports require manual approval under the default configuration.

## Documentation

- [Core documentation](collector/docs/README.md)
- [Core installation guide](collector/docs/INSTALL.md)
- [Core changelog](collector/docs/CHANGELOG.md)
- [API documentation](api/package/usr/share/doc/cloudflare-abuse-monitor-api/README.md)
- [Desktop documentation](desktop/README.md)

## Versioning

Each component maintains an independent version number and release lifecycle within this repository.

## Project Status

Active development. Private repository.