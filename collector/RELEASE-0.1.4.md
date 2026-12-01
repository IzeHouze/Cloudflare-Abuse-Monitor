# Core 0.1.4 — development preview

This release is built from the archived 0.1.3 source, not a verified Git checkout.
No API or desktop changes. Database schema version remains 1.

## Usage

    sudo python3 /opt/cloudflare-events/evaluator.py --window all --explain
    sudo python3 /opt/cloudflare-events/evaluator.py --window 7d --explain
    sudo python3 /opt/cloudflare-events/evaluator.py --window 30d --ip 192.0.2.1
    sudo python3 /opt/cloudflare-events/scores.py --7d
    sudo python3 /opt/cloudflare-events/scores.py --30d

The 24-hour behavior remains the default (or the existing configured window).
Long-term evaluations use cumulative score OR suspicious request count OR distinct sensitive paths, AND minimum distinct UTC dates. Burst alone qualifies only in the legacy/24h window. A distinct UTC date is not necessarily a full day of activity. Metrics cover deduplicated suspicious requests only. Longer windows may contain incomplete historical data.

Defaults (provisional): 7d score 1500, requests 300, sensitive paths 20, active days 3; 30d score 4000, requests 800, sensitive paths 30, active days 7.

Optional top-level evaluation.json keys:

    "enable_long_term_candidates": false,
    "long_term_thresholds": {
        "7d": {"cumulative_threat_score": 1500, "minimum_suspicious_requests": 300,
               "minimum_distinct_sensitive_paths": 20, "minimum_active_days": 3},
        "30d": {"cumulative_threat_score": 4000, "minimum_suspicious_requests": 800,
                "minimum_distinct_sensitive_paths": 30, "minimum_active_days": 7}
    }

These are fragments to merge into existing JSON, not a replacement file. Defaults work without editing configuration. With enable_long_term_candidates=true, the default candidate list includes qualifying long-term IPs; the shortest qualifying window wins and reasons are prefixed 7d: or 30d: for extended candidates. Top-level WindowStart still describes the primary configured window; inspect LongTermWindows with --explain for extended windows. Existing manual report review and suppression remain in place. Do not enable until tested against real data and reviewed for shared infrastructure. No automatic reporting is added.

## Install

Extract archive and run sudo bash install-0.1.4.sh. The script supports an existing package-managed 0.1.3 installation or fresh installation, verifies checksums, reruns source regression tests, backs up existing database and configuration, then installs the packaged release. It preserves local conffiles with dpkg --force-confold. Pause API write operations and manual reporting during installation. Normal systemd upgrade safeguards are retained. Verify health and API manually afterward. If an upgrade fails, retain backup and inspect dpkg/systemd state before attempting recovery.

## Deferred or unverified

The Bash helpers were reviewed but retained to avoid changing credential parsing, GNU date lookback semantics, curl timeout behavior and RDAP projection without live parity tests. Docker lifecycle harness is supplied but not executed in this environment. Live collection, systemd lifecycle, API/desktop regression and interrupted recovery require target testing. Thresholds are provisional. No commits made.
