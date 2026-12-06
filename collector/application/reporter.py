#!/usr/bin/env python3

import os
import sys
import json
import hashlib
import sqlite3
import argparse
import subprocess

from collections import Counter
from contextlib import closing, contextmanager
from datetime import datetime, timezone, timedelta

from registry import lookup_ip
from providers import resolve_provider

os.umask(0o077)

BASE_PATH = "/opt/cloudflare-events"
DB_PATH = f"{BASE_PATH}/events.db"
CONFIG_PATH = f"{BASE_PATH}/evaluation.json"
EVALUATOR_PATH = f"{BASE_PATH}/evaluator.py"


def utc_now():
    return datetime.now(timezone.utc)


def utc_string():
    return utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")


def load_config():

    with open(CONFIG_PATH, "r") as file:
        return json.load(file)


@contextmanager
def connect():
    with closing(sqlite3.connect(DB_PATH, timeout=30)) as conn, conn:
        conn.row_factory = sqlite3.Row
        yield conn


def get_candidates():

    result = subprocess.run(
        [sys.executable, EVALUATOR_PATH],
        capture_output=True,
        text=True,
        check=True,
        timeout=120
    )

    return json.loads(result.stdout)["Candidates"]


def suppression_reason(conn, candidate, config):

    ip = candidate["ClientIP"]

    active = conn.execute("""
        SELECT ReportID, ReportStatus
        FROM AbuseReports
        WHERE ClientIP = ?
          AND ReportStatus IN (
              'Pending',
              'Approved',
              'Deferred'
          )
        LIMIT 1
    """, (ip,)).fetchone()

    if active:

        return (
            f"Existing {active['ReportStatus']} "
            f"report #{active['ReportID']}"
        )

    cutoff = (
        utc_now() - timedelta(
            days=config["report_cooldown_days"]
        )
    ).strftime("%Y-%m-%dT%H:%M:%SZ")

    recent = conn.execute("""
        SELECT ReportID
        FROM AbuseReports
        WHERE ClientIP = ?
          AND ReportStatus = 'Submitted'
          AND COALESCE(
              SubmittedDateTime,
              SentDateTime
          ) >= ?
        LIMIT 1
    """, (ip, cutoff)).fetchone()

    if recent:
        return "Reporting cooldown active"

    previous = conn.execute("""
        SELECT ReportID
        FROM AbuseReports
        WHERE ClientIP = ?
          AND LastObserved >= ?
        LIMIT 1
    """, (
        ip,
        candidate["LastObserved"]
    )).fetchone()

    if previous:
        return "Activity already evaluated in a report"

    return None


def get_evidence(conn, candidate):

    rows = conn.execute("""
        SELECT
            EventDateTime,
            ClientIP,
            ClientASN,
            ClientCountry,
            RequestHost,
            RequestMethod,
            RequestPath,
            Action,
            Source,
            RuleID,
            RayID,
            UserAgent,
            Classification,
            Severity,
            ThreatScore
        FROM SecurityEvents
        WHERE ClientIP = ?
          AND EventDateTime >= ?
          AND EventDateTime <= ?
        ORDER BY EventDateTime, EventID
    """, (
        candidate["ClientIP"],
        candidate["FirstObserved"],
        candidate["LastObserved"]
    )).fetchall()

    return [dict(row) for row in rows]


def safe_text(value):

    return "".join(
        char if char.isprintable() else " "
        for char in str(value or "")
    )


def build_report(candidate, registry, provider, evidence):

    actions = Counter()
    methods = Counter()
    agents = Counter()

    seen_actions = set()
    seen_requests = set()

    for event in evidence:

        ray = event["RayID"]
        action = event["Action"]

        action_key = (ray, action)

        if action_key not in seen_actions:

            actions[action] += 1
            seen_actions.add(action_key)

        if ray not in seen_requests:

            methods[event["RequestMethod"]] += 1
            agents[event["UserAgent"]] += 1
            seen_requests.add(ray)

    lines = [
        "NETWORK ABUSE REPORT",
        "",
        "Subject: Observed automated vulnerability probing",
        "",
        "Hello Abuse/Security Team,",
        "",
        "Our website security monitoring recorded a series",
        "of unsolicited HTTP requests originating from an",
        "IP address associated with your registered network.",
        "",
        "The observed requests are consistent with automated",
        "suspicious reconnaissance, as detailed below.",
        "We request that your team investigate this activity.",
        "",
        "SOURCE INFORMATION",
        "------------------",
        f"Source IP: {candidate['ClientIP']}",
        f"Observed ASN: {candidate['ClientASN']}",
        f"Provider: {provider['ProviderName'] or 'Unknown'}",
        f"RDAP Network: {registry['NetworkName']}",
        f"Registry Handle: {registry['RegistryHandle']}",
        "",
        "OBSERVED ACTIVITY",
        "-----------------",
        f"First suspicious request: {candidate['FirstObserved']}",
        f"Last suspicious request: {candidate['LastObserved']}",
        f"Target hosts: {', '.join(candidate['Hosts'])}",
        f"Total observed requests in evidence window: {len(seen_requests)}",
        f"Suspicious requests: {candidate['SuspiciousRequests']}",
        f"Distinct suspicious paths: {candidate['DistinctPaths']}",
        f"Sensitive paths: {candidate['SensitivePaths']}",
        "",
        "REQUEST CLASSIFICATIONS",
        "-----------------------"
    ]

    for category, count in sorted(
        candidate["Classifications"].items()
    ):
        lines.append(f"{category}: {count}")

    lines.extend([
        "",
        "OBSERVED HTTP METHODS",
        "---------------------"
    ])

    for method, count in methods.most_common():
        lines.append(f"{safe_text(method)}: {count}")

    lines.extend([
        "",
        "CLOUDFLARE SECURITY ACTIONS",
        "--------------------------"
    ])

    for action, count in actions.most_common():
        lines.append(f"{safe_text(action)}: {count}")

    lines.extend([
        "",
        "Action counts may overlap when multiple security",
        "actions are recorded for the same request."
    ])

    if "link_maze_injected" in actions:
        lines.append(
            "Link maze injection is not a firewall block."
        )

    lines.extend([
        "",
        "OBSERVED USER AGENTS",
        "--------------------"
    ])

    for agent, count in agents.most_common():
        lines.append(f"{safe_text(agent)} ({count})")

    lines.extend([
        "",
        "REPRESENTATIVE SECURITY EVENTS",
        "------------------------------",
        "All timestamps are UTC.",
        ""
    ])

    lines.append(
        "Timestamp | Method | Host | Path | Action | Ray ID"
    )

    ranked = sorted(
        evidence,
        key=lambda event: (
            -(event["ThreatScore"] or 0),
            event["EventDateTime"]
        )
    )

    seen_paths = set()

    for event in ranked:

        if not event["ThreatScore"]:
            continue

        path = event["RequestPath"]

        if path in seen_paths:
            continue

        seen_paths.add(path)

        lines.append(
            f"{event['EventDateTime']} | "
            f"{safe_text(event['RequestMethod'])} | "
            f"{safe_text(event['RequestHost'])} | "
            f"{safe_text(path)} | "
            f"{safe_text(event['Action'])} | "
            f"{safe_text(event['RayID'])}"
        )

        if len(seen_paths) >= 20:
            break

    lines.extend([
        "",
        "EVIDENCE LIMITATIONS",
        "--------------------",
        "These observations are derived from Cloudflare",
        "security event data, which may be sampled.",
        "The reported counts represent observed activity",
        "and may not represent all requests.",
        "",
        "No successful compromise is alleged.",
        "We are not asserting that the registered network",
        "operator directly conducted this activity.",
        "",
        "Please investigate the reported source IP and take",
        "appropriate action under your acceptable use policies.",
        "",
        "Thank you,",
        safe_text(load_config().get("reporting", {}).get("organization", "Security Administration"))
    ])

    contact = load_config().get("reporting", {}).get("contact_email")
    if contact:
        lines.append(f"Contact: {safe_text(contact)}")
    return "\n".join(lines)


def generate_reports():

    config = load_config()
    candidates = get_candidates()

    generated = 0
    suppressed = 0
    failed = 0

    print(f"Evaluation completed: {utc_string()}")
    print(f"Candidates: {len(candidates)}")
    print()

    for candidate in candidates:

        ip = candidate["ClientIP"]

        try:

            with connect() as conn:

                reason = suppression_reason(
                    conn, candidate, config
                )

                if reason:

                    print(f"SKIPPED {ip}: {reason}")
                    suppressed += 1
                    continue

            registry, source = lookup_ip(ip)

            provider = resolve_provider(
                candidate["ClientASN"],
                registry
            )

            with connect() as conn:

                conn.execute("BEGIN IMMEDIATE")

                reason = suppression_reason(
                    conn, candidate, config
                )

                if reason:

                    print(f"SKIPPED {ip}: {reason}")
                    suppressed += 1
                    continue

                evidence = get_evidence(
                    conn, candidate
                )

                if not evidence:
                    raise RuntimeError(
                        "No supporting evidence found"
                    )

                body = build_report(
                    candidate,
                    registry,
                    provider,
                    evidence
                )

                snapshot = {
                    "Evaluation": candidate,
                    "Registry": registry,
                    "Provider": provider,
                    "Events": evidence
                }

                cursor = conn.execute("""
                    INSERT INTO AbuseReports (
                        ClientIP,
                        ClientASN,
                        FirstObserved,
                        LastObserved,
                        EventCount,
                        DistinctPathCount,
                        Classification,
                        Recipient,
                        ProviderName,
                        ReportingMethod,
                        ReportingURL,
                        ThreatScore,
                        EvaluationReasons,
                        EvidenceJSON,
                        ReportStatus,
                        ReportBody,
                        CreatedDateTime
                    )
                    VALUES (
                        ?, ?, ?, ?, ?, ?, ?, ?, ?,
                        ?, ?, ?, ?, ?, ?, ?, ?
                    )
                """, (
                    ip,
                    candidate["ClientASN"],
                    candidate["FirstObserved"],
                    candidate["LastObserved"],
                    candidate["SuspiciousRequests"],
                    candidate["DistinctPaths"],
                    json.dumps(candidate["Classifications"]),
                    provider["ReportingURL"],
                    provider["ProviderName"],
                    provider["ReportingMethod"],
                    provider["ReportingURL"],
                    candidate["TotalScore"],
                    json.dumps(candidate["Reasons"]),
                    json.dumps(snapshot),
                    "Pending",
                    body,
                    utc_string()
                ))

                report_id = cursor.lastrowid

            generated += 1

            print(
                f"CREATED report #{report_id}: "
                f"{ip} "
                f"({provider['ProviderName'] or 'Unknown'})"
            )

        except Exception as error:

            failed += 1

            print(
                f"FAILED {ip}: {error}",
                file=sys.stderr
            )

    print()
    print(f"Reports generated:  {generated}")
    print(f"Reports suppressed: {suppressed}")
    print(f"Failures:           {failed}")

    return 1 if failed else 0


def list_reports():

    with connect() as conn:

        rows = conn.execute("""
            SELECT
                ReportID,
                ClientIP,
                ProviderName,
                ThreatScore,
                EventCount,
                ReportStatus,
                ReportingMethod
            FROM AbuseReports
            ORDER BY ReportID DESC
        """).fetchall()

    if not rows:

        print("No abuse reports found.")
        return

    print(
        f"{'ID':<5} "
        f"{'IP Address':<40} "
        f"{'Provider':<20} "
        f"{'Score':>6} "
        f"{'Events':>7} "
        f"{'Status':<12} "
        f"{'Method'}"
    )

    print("-" * 115)

    for row in rows:

        print(
            f"{row['ReportID']:<5} "
            f"{row['ClientIP']:<40} "
            f"{(row['ProviderName'] or 'Unknown'):<20} "
            f"{(row['ThreatScore'] or 0):>6} "
            f"{row['EventCount']:>7} "
            f"{row['ReportStatus']:<12} "
            f"{row['ReportingMethod'] or 'ManualReview'}"
        )


def show_report(report_id):

    with connect() as conn:

        row = conn.execute("""
            SELECT *
            FROM AbuseReports
            WHERE ReportID = ?
        """, (report_id,)).fetchone()

    if row is None:
        raise RuntimeError("Report not found")

    print(f"Report ID: {row['ReportID']}")
    print(f"Status: {row['ReportStatus']}")
    print(f"Provider: {row['ProviderName']}")
    print(f"Reporting method: {row['ReportingMethod']}")
    print(f"Reporting URL: {row['ReportingURL']}")
    print()
    print("=" * 70)
    print()
    print(row["ReportBody"])


def get_report(conn, report_id):
    row = conn.execute('SELECT * FROM AbuseReports WHERE ReportID = ?', (report_id,)).fetchone()
    if row is None:
        raise RuntimeError('Report not found')
    return row


EMAIL_ATTEMPT_PREFIX = "smtp-pending:"
EMAIL_REFERENCE_PREFIX = "smtp:"


def update_status(report_id, target, reference=None):
    allowed = {'Approved': {'Pending', 'Deferred'},
               'Deferred': {'Pending', 'Approved'},
               'Dismissed': {'Pending', 'Approved', 'Deferred'},
               'Submitted': {'Approved'}}
    with connect() as conn:
        conn.execute('BEGIN IMMEDIATE')
        row = get_report(conn, report_id)
        if (row['ExternalReference'] or '').startswith(EMAIL_ATTEMPT_PREFIX):
            raise RuntimeError('Resolve the pending email attempt before changing report status')
        if reference and reference.startswith((EMAIL_ATTEMPT_PREFIX, EMAIL_REFERENCE_PREFIX)):
            raise RuntimeError('Reference prefix is reserved for email submissions')
        if row['ReportStatus'] not in allowed[target]:
            raise RuntimeError(f"Cannot transition {row['ReportStatus']} to {target}")
        if target == 'Submitted':
            conn.execute('UPDATE AbuseReports SET ReportStatus=?, SubmittedDateTime=?, ExternalReference=? WHERE ReportID=?', (target, utc_string(), reference, report_id))
        else:
            conn.execute('UPDATE AbuseReports SET ReportStatus=?, ApprovedDateTime=? WHERE ReportID=?', (target, utc_string() if target == 'Approved' else None, report_id))
    print(f'Report #{report_id}: {target}')


def record_email_attempt(report_id, action, attempt, body_sha256=None):
    """Record one desktop SMTP attempt using the existing submission fields."""
    pending = EMAIL_ATTEMPT_PREFIX + attempt
    submitted = EMAIL_REFERENCE_PREFIX + attempt
    with connect() as conn:
        conn.execute('BEGIN IMMEDIATE')
        row = get_report(conn, report_id)
        status, reference = row['ReportStatus'], row['ExternalReference']
        if action == 'complete' and status == 'Submitted' and reference == submitted:
            return
        if status != 'Approved':
            raise RuntimeError('Email submission requires an approved report')
        if action == 'reserve':
            body = row['ReportBody'] or ''
            if not body.strip() or hashlib.sha256(body.encode('utf-8')).hexdigest() != body_sha256:
                raise RuntimeError('Report text changed. Open a new email draft')
            if reference == pending:
                return
            if reference:
                raise RuntimeError('A submission reference already exists for this report')
            conn.execute('UPDATE AbuseReports SET ExternalReference=? WHERE ReportID=?',
                         (pending, report_id))
        elif action == 'release' and reference is None:
            return
        elif reference != pending:
            raise RuntimeError('The email attempt does not match this report')
        elif action == 'release':
            conn.execute('UPDATE AbuseReports SET ExternalReference=NULL WHERE ReportID=?',
                         (report_id,))
        else:
            now = utc_string()
            conn.execute(
                """UPDATE AbuseReports
                   SET ReportStatus='Submitted', SentDateTime=?, SubmittedDateTime=?, ExternalReference=?
                   WHERE ReportID=?""",
                (now, now, submitted, report_id),
            )


def refresh_report(report_id):
    with connect() as conn:
        conn.execute('BEGIN IMMEDIATE')
        row = get_report(conn, report_id)
        if row['ReportStatus'] not in ('Pending', 'Deferred'):
            raise RuntimeError('Only pending or deferred reports may be refreshed')
        snapshot = json.loads(row['EvidenceJSON'])
        body = build_report(snapshot['Evaluation'], snapshot['Registry'], snapshot['Provider'], snapshot['Events'])
        conn.execute('UPDATE AbuseReports SET ReportBody=? WHERE ReportID=?', (body, report_id))
    print(f'Report #{report_id} refreshed; evidence unchanged')


def submission_requirements(provider_name):
    with open(f'{BASE_PATH}/providers.json', encoding='utf-8') as file:
        config = json.load(file)
    for provider in config['providers']:
        if provider['name'] == provider_name:
            return provider.get('submission_requirements', {})
    return {}


def build_complaint(snapshot, limit):
    c = snapshot['Evaluation']
    events = snapshot['Events']
    actions = Counter(action for _, action in {(e['RayID'], e['Action']) for e in events})
    parts = [f"Observed suspicious HTTP probing from {c['ClientIP']} between {c['FirstObserved']} and {c['LastObserved']} (UTC).",
             f"{c['SuspiciousRequests']} suspicious requests; {c['DistinctPaths']} distinct suspicious paths; {c['SensitivePaths']} sensitive paths.",
             'Please investigate. No successful compromise is alleged. Detailed evidence attached.']
    optional = [f"Observed ASN: {c['ClientASN']}.",
                'Target hosts: ' + ', '.join(safe_text(h) for h in c['Hosts']) + '.',
                'Classifications: ' + ', '.join(f'{k}: {v}' for k,v in sorted(c['Classifications'].items())) + '.',
                'Security actions (may overlap): ' + ', '.join(f'{safe_text(k)}: {v}' for k,v in actions.most_common()) + '.',
                'Link maze injection is not a firewall block.' if 'link_maze_injected' in actions else '',
                'Cloudflare event data may be sampled.']
    result = ' '.join(parts)
    if len(result) > limit:
        result = f"Suspicious HTTP probing from {c['ClientIP']}. Evidence attached."
    if len(result) > limit:
        raise RuntimeError('Complaint limit too small for a meaningful summary')
    for sentence in optional:
        if sentence and len(result) + len(sentence) + 1 <= limit:
            result += ' ' + sentence
    return result


def export_report(report_id):
    from pathlib import Path
    import tempfile
    import shutil
    with connect() as conn:
        row = get_report(conn, report_id)
        if row['ReportStatus'] != 'Approved':
            raise RuntimeError('Approve the report before exporting')
        snapshot = json.loads(row['EvidenceJSON'])
        requirements = submission_requirements(row['ProviderName'])
        # Google Cloud fallback reflects the observed form limit.
        limit = requirements.get('complaint_max_chars', 1000)
        if type(limit) is not int or limit < 1:
            raise RuntimeError('Invalid complaint_max_chars')
        complaint = build_complaint(snapshot, limit)
        lines = [row['ReportBody'], '', 'FULL OBSERVED EVENT RECORDS (UTC)',
                 'One JSON object per recorded security event; actions may overlap.']
        for event in snapshot['Events']:
            lines.append(json.dumps(event, ensure_ascii=True))
        evidence = '\n'.join(lines) + '\n'
        instructions = (f"Report #{report_id}\nProvider: {row['ProviderName']}\n"
                        f"Method: {row['ReportingMethod']}\nURL: {row['ReportingURL']}\n"
                        f"Complaint length: {len(complaint)}/{limit}\n"
                        'Review provider requirements. Paste complaint.txt and attach evidence.txt if supported.\n'
                        'Do not submit evidence.json; it is for internal use only.\n'
                        'After successful submission, run --submitted with this report ID.\n')
    root = Path(BASE_PATH) / 'exports'
    root.mkdir(mode=0o700, exist_ok=True)
    # Unique directory avoids overwriting a previous export.
    destination = Path(tempfile.mkdtemp(prefix=f'report-{report_id:06d}-', dir=root))
    try:
        for name, content in {'complaint.txt': complaint, 'evidence.txt': evidence,
                              'submission.txt': instructions,
                              'evidence.json': json.dumps(snapshot, indent=2)}.items():
            (destination / name).write_text(content, encoding='utf-8')
    except Exception:
        shutil.rmtree(destination)
        raise
    print(f'Exported report #{report_id} to {destination}')
    print(f'Complaint: {len(complaint)}/{limit} characters')


def main():

    parser = argparse.ArgumentParser(
        description="Cloudflare abuse report management"
    )

    commands = parser.add_mutually_exclusive_group(
        required=True
    )

    commands.add_argument(
        "--generate",
        action="store_true"
    )

    commands.add_argument(
        "--list",
        action="store_true"
    )

    commands.add_argument(
        "--show",
        type=int,
        metavar="REPORT_ID"
    )

    for command in ("refresh", "approve", "defer", "dismiss", "export", "submitted"):
        commands.add_argument(f"--{command}", type=int, metavar="REPORT_ID")
    parser.add_argument("--reference", help="Optional provider reference for --submitted")
    args = parser.parse_args()
    if args.reference is not None and args.submitted is None:
        parser.error("--reference requires --submitted")

    try:

        for command, status in (("approve", "Approved"), ("defer", "Deferred"), ("dismiss", "Dismissed"), ("submitted", "Submitted")):
            report_id = getattr(args, command)
            if report_id is not None:
                update_status(report_id, status, args.reference)
                return 0
        if args.refresh is not None:
            refresh_report(args.refresh)
            return 0
        if args.export is not None:
            export_report(args.export)
            return 0
        if args.generate:
            return generate_reports()

        if args.list:
            list_reports()

        if args.show is not None:
            show_report(args.show)

        return 0

    except Exception as error:

        print(f"Reporter failed: {error}", file=sys.stderr)

        return 1


if __name__ == "__main__":
    sys.exit(main())
