# Cloudflare Abuse Monitor

A self-hosted security monitoring and abuse reporting platform for Cloudflare-protected infrastructure.

The platform collects, classifies and evaluates Cloudflare security events, identifies suspicious activity, performs network ownership and abuse contact lookups, and assists with generating abuse reports.

## Components

| Component | Version | Platform | Source |
|---|---|---|---|
| Core | 0.1.4 | Debian / Python 3 | [collector](collector/) |
| REST API | 0.3.0 | Debian / Python 3 | [api](api/) |
| Desktop | 0.6.0 | Windows / C# | [desktop](desktop/) |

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
- Short-term and long-term threat evaluation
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
- Historical evaluation windows
- Read-only and read/write API key scopes
- Privilege-separated HTTP frontend and local broker
- Candidate and report management
- Read-only configuration inspection and exclusion management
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

## Development and Testing

The Git repository is the authoritative development source for all
three components. Production installations are maintained separately.

Run the following commands from the repository root.

### Core tests

```bash
PYTHONDONTWRITEBYTECODE=1 python3 collector/test-schema.py 0.1.4
PYTHONDONTWRITEBYTECODE=1 python3 collector/tests/test_regression.py
```

### API tests

```bash
PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 api/tests/test_api.py collector/application/
PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 api/tests/test_integration.py collector/application/
```

API integration tests use disposable databases and independent
configuration fixtures.

### Build the Core Debian package

```bash
BUILD_DIR=$(sudo mktemp -d /opt/cfam-core-build.XXXXXXXX)
sudo env BUILD_ROOT="$BUILD_DIR" bash collector/build-package.sh
```

### Build the API Debian package

```bash
BUILD_DIR=$(mktemp -d /tmp/cfam-api-build.XXXXXXXX)
BUILD_ROOT="$BUILD_DIR" bash api/build-package.sh
```

Package construction does not install or upgrade the running services.

Generated Debian packages and release archives should be distributed
through GitHub Releases rather than committed to the source tree.

Standalone release archive assembly and installer lifecycle validation
are separate from package construction and functional testing.

## Versioning

Each component maintains an independent version number and release lifecycle within this repository.

## Project Status

Active development.
