#!/usr/bin/env python3
"""Read-only operational diagnostics; no network calls."""
import argparse
import json
import sqlite3
from pathlib import Path
from contextlib import closing
from datetime import datetime, timezone, timedelta
from evaluator import validate_config
from initdb import check_structure
import re

BASE = Path(__file__).resolve().parent


def inspect(base=BASE):
    now = datetime.now(timezone.utc)
    result = {"Status": "OK", "Warnings": [], "Errors": []}
    for name in ("evaluation", "classification", "providers"):
        try:
            config = json.loads((base / (name + ".json")).read_text())
            if name == "evaluation":
                validate_config(config)
            elif name == "classification":
                for rule in config["rules"]:
                    for pattern in rule["patterns"]:
                        re.compile(pattern)
                    if type(rule["score"]) is not int:
                        raise ValueError("Invalid classification score")
                config["default"]["category"]
            else:
                for provider in config["providers"]:
                    for pattern in provider["rdap_network_patterns"]:
                        re.compile(pattern)
        except (OSError, ValueError, KeyError, TypeError, re.error) as exc:
            result["Errors"].append(f"{name}: {exc}")
    try:
        db = base / "events.db"
        result["DatabaseBytes"] = db.stat().st_size
        with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA query_only=ON")
            result["Integrity"] = [r[0] for r in conn.execute("PRAGMA integrity_check")]
            result["SchemaVersion"] = conn.execute("PRAGMA user_version").fetchone()[0]
            if result["Integrity"] != ["ok"] or result["SchemaVersion"] != 1:
                result["Errors"].append("Database integrity or schema version failure")
            import contextlib
            import io
            with contextlib.redirect_stdout(io.StringIO()):
                conn.row_factory = None
                check_structure(conn, (base / "schema.sql").read_text())
            conn.row_factory = sqlite3.Row
            result["Unclassified"] = conn.execute("SELECT COUNT(*) FROM SecurityEvents WHERE ClassifiedDateTime IS NULL").fetchone()[0]
            result["PendingReports"] = conn.execute("SELECT COUNT(*) FROM AbuseReports WHERE ReportStatus='Pending'").fetchone()[0]
            result["CollectionCounts"] = dict(conn.execute("SELECT Status, COUNT(*) FROM CollectionHistory GROUP BY Status").fetchall())
            result["LastSuccess"] = conn.execute("SELECT MAX(EndDateTime) FROM CollectionHistory WHERE Status='Success'").fetchone()[0]
            result["StaleRunning"] = conn.execute("SELECT COUNT(*) FROM CollectionHistory WHERE Status='Running' AND StartDateTime < ?", ((now-timedelta(minutes=5)).strftime('%Y-%m-%dT%H:%M:%SZ'),)).fetchone()[0]
            result["RecentCollections"] = [dict(r) for r in conn.execute("SELECT CollectionID, StartDateTime, EndDateTime, Status, EventsReceived FROM CollectionHistory ORDER BY CollectionID DESC LIMIT 10")]
            gaps = []
            covered = None
            for start, end in conn.execute("SELECT QueryWindowStart, QueryWindowEnd FROM CollectionHistory WHERE Status='Success' AND QueryWindowStart IS NOT NULL AND QueryWindowEnd IS NOT NULL ORDER BY QueryWindowStart"):
                if covered and start > covered:
                    gaps.append({"Start": covered, "End": start})
                covered = max(covered or end, end)
            result["ObservedCoverageGaps"] = gaps[-20:]
            result["CoverageGapCount"] = len(gaps)
            if not result["LastSuccess"] or datetime.fromisoformat(result["LastSuccess"]) < now-timedelta(minutes=20):
                result["Warnings"].append("No successful collection in the last 20 minutes")
            if result["StaleRunning"] or gaps:
                result["Warnings"].append("Stale collection or recorded query coverage gap")
            if result["RecentCollections"] and result["RecentCollections"][0]["Status"] in ("Failed", "Warning"):
                result["Warnings"].append("Latest collection failed or may be truncated")
    except (OSError, sqlite3.Error, ValueError, TypeError, RuntimeError) as exc:
        result["Errors"].append(f"Database: {exc}")
    result["Status"] = "Error" if result["Errors"] else "Warning" if result["Warnings"] else "OK"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    result = inspect()
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print("Cloudflare Abuse Monitor — Health")
        for key, value in result.items():
            print(f"{key}: {value}")
    return {"OK": 0, "Warning": 1, "Error": 2}[result["Status"]]


if __name__ == "__main__":
    raise SystemExit(main())
