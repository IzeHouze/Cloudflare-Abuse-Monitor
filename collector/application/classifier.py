#!/usr/bin/env python3

import sqlite3
import json
import re
import os
import argparse

from datetime import datetime, timezone
from collections import Counter
from urllib.parse import unquote

os.umask(0o077)

BASE_PATH = "/opt/cloudflare-events"
DB_PATH = f"{BASE_PATH}/events.db"
CONFIG_PATH = f"{BASE_PATH}/classification.json"


def utc_now():
    return datetime.now(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def load_rules():

    with open(CONFIG_PATH, "r") as file:
        config = json.load(file)

    for rule in config["rules"]:
        rule["compiled"] = [
            re.compile(pattern, re.IGNORECASE)
            for pattern in rule["patterns"]
        ]

    return config


def classify(path, config):

    path = unquote(path or "")

    for rule in config["rules"]:

        for pattern in rule["compiled"]:

            if pattern.search(path):
                return (
                    rule["category"],
                    rule["severity"],
                    rule["score"]
                )

    default = config["default"]

    return (
        default["category"],
        default["severity"],
        default["score"]
    )


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--reclassify",
        action="store_true",
        help="Reclassify all previously collected events"
    )

    args = parser.parse_args()
    config = load_rules()
    counts = Counter()
    classified = utc_now()

    with sqlite3.connect(DB_PATH, timeout=30) as conn:

        query = """
            SELECT EventID, RequestPath
            FROM SecurityEvents
        """

        if not args.reclassify:
            query += " WHERE ClassifiedDateTime IS NULL"

        events = conn.execute(query).fetchall()

        for event_id, path in events:

            category, severity, score = classify(
                path, config
            )

            conn.execute("""
                UPDATE SecurityEvents
                SET Classification = ?,
                    Severity = ?,
                    ThreatScore = ?,
                    ClassifiedDateTime = ?
                WHERE EventID = ?
            """, (
                category,
                severity,
                score,
                classified,
                event_id
            ))

            counts[category] += 1

    print(f"Classification completed: {utc_now()}")
    print(f"Events classified: {len(events)}")
    print()

    for category, count in counts.most_common():
        print(f"{category:30} {count:6}")


if __name__ == "__main__":
    main()
