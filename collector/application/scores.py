#!/usr/bin/env python3

import argparse
import sqlite3
import sys

from contextlib import closing
from pathlib import Path


DB_PATH = Path(__file__).resolve().parent / "events.db"


def get_scores(hours=None):
    conditions = ["ClassifiedDateTime IS NOT NULL"]
    parameters = []

    if hours is not None:
        conditions.append(
            "EventDateTime >= "
            "strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?)"
        )
        parameters.append(f"-{hours} hours")

    where_clause = " AND ".join(conditions)

    query = f"""
        WITH Requests AS (
            SELECT ClientIP,
                   RayID,
                   MAX(ThreatScore) AS Score
            FROM SecurityEvents
            WHERE {where_clause}
            GROUP BY ClientIP, RayID
        )
        SELECT ClientIP,
               COUNT(*) AS Requests,
               SUM(CASE WHEN Score > 0
                        THEN 1 ELSE 0 END) AS Suspicious,
               MAX(Score) AS MaxScore,
               SUM(Score) AS TotalScore
        FROM Requests
        GROUP BY ClientIP
        ORDER BY TotalScore DESC, ClientIP ASC
        LIMIT 20;
    """

    with closing(sqlite3.connect(
        DB_PATH.as_uri() + "?mode=ro",
        uri=True
    )) as connection:

        connection.execute("PRAGMA query_only = ON")

        cursor = connection.execute(query, parameters)

        headers = [column[0] for column in cursor.description]
        rows = cursor.fetchall()

    return headers, rows


def print_table(headers, rows):
    if not rows:
        print("No classified requests found.")
        return

    rows = [
        [str(value) if value is not None else "" for value in row]
        for row in rows
    ]

    widths = [
        max(len(header), *(len(row[i]) for row in rows))
        for i, header in enumerate(headers)
    ]

    def format_row(row):
        return "  ".join(
            value.ljust(widths[i]) if i == 0
            else value.rjust(widths[i])
            for i, value in enumerate(row)
        )

    print(format_row(headers))
    print("  ".join("-" * width for width in widths))

    for row in rows:
        print(format_row(row))


def main():
    parser = argparse.ArgumentParser(
        description="Display the top 20 Cloudflare threat scores."
    )

    group = parser.add_mutually_exclusive_group()

    group.add_argument(
        "--all",
        action="store_true",
        help="Display scores across the entire collection history (default)."
    )

    group.add_argument(
        "--24h",
        dest="last24h",
        action="store_true",
        help="Display scores for the previous 24 hours (UTC)."
    )

    group.add_argument("--7d", dest="last7d", action="store_true")
    group.add_argument("--30d", dest="last30d", action="store_true")
    args = parser.parse_args()
    hours = 24 if args.last24h else 168 if args.last7d else 720 if args.last30d else None

    try:
        headers, rows = get_scores(
            hours=hours
        )

        print()
        print("Cloudflare Abuse Monitor - Threat Scores")

        if hours:
            print(f"Observation window: Last {hours} hours (UTC)")
        else:
            print("Observation window: Entire collection history")

        print("Ranking: Top 20 by cumulative threat score")
        print()

        print_table(headers, rows)
        print()

    except sqlite3.Error as error:
        print(f"Database error: {error}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
