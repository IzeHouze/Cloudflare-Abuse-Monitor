#!/usr/bin/env python3

import sqlite3
import subprocess
import json
import os
import sys
import fcntl
from datetime import datetime, timezone

os.umask(0o077)

BASE_PATH = "/opt/cloudflare-events"
DB_PATH = f"{BASE_PATH}/events.db"
GET_EVENTS = f"{BASE_PATH}/getevents.sh"
LOCK_PATH = f"{BASE_PATH}/collector.lock"

MAX_EVENTS = 1000


def utc_now():
    return datetime.now(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def collect():

    started = utc_now()
    received = 0
    inserted = 0
    duplicated = 0

    conn = sqlite3.connect(DB_PATH, timeout=30)

    try:
        conn.execute("""UPDATE CollectionHistory SET Status = 'Failed',
            EndDateTime = ?, ErrorMessage = 'Interrupted collection (recovered under collector lock)'
            WHERE Status = 'Running'""", (started,))
        cursor = conn.execute("""
            INSERT INTO CollectionHistory (
                StartDateTime,
                Status
            )
            VALUES (?, 'Running')
        """, (started,))

        collection_id = cursor.lastrowid
        conn.commit()

        bounds = subprocess.run([GET_EVENTS, "--window"], capture_output=True,
                                text=True, timeout=10, check=True).stdout.splitlines()
        start, end = bounds
        for bound in (start, end):
            datetime.strptime(bound, "%Y-%m-%dT%H:%M:%SZ")
        if start > end:
            raise ValueError("Invalid query window")
        conn.execute("UPDATE CollectionHistory SET QueryWindowStart=?, QueryWindowEnd=? WHERE CollectionID=?",
                     (start, end, collection_id))
        conn.commit()
        result = subprocess.run(
            [GET_EVENTS],
            env={**os.environ, "CF_QUERY_START": start, "CF_QUERY_END": end},
            capture_output=True,
            text=True,
            timeout=90,
            check=True
        )

        payload = json.loads(result.stdout)

        # GraphQL can return errors even with HTTP 200.
        if payload.get("errors"):
            raise RuntimeError(
                json.dumps(payload["errors"])
            )

        zones = payload["data"]["viewer"]["zones"]

        if len(zones) != 1:
            raise RuntimeError(
                "Unexpected number of Cloudflare zones"
            )

        events = zones[0]["firewallEventsAdaptive"]

        if not isinstance(events, list):
            raise RuntimeError("Invalid event response")

        received = len(events)
        collected = utc_now()

        for event in events:

            cursor = conn.execute("""
                INSERT INTO SecurityEvents (
                    RayID,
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
                    UserAgent,
                    CollectedDateTime,
                    RawJSON
                )
                VALUES (
                    ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?, ?
                )
                ON CONFLICT (
                    RayID, Action, Source, RuleID
                ) DO NOTHING
            """, (
                event["rayName"],
                event["datetime"],
                event["clientIP"],
                event.get("clientAsn"),
                event.get("clientCountryName"),
                event.get("clientRequestHTTPHost"),
                event.get("clientRequestHTTPMethodName"),
                event.get("clientRequestPath"),
                event.get("action") or "",
                event.get("source") or "",
                event.get("ruleId") or "",
                event.get("userAgent"),
                collected,
                json.dumps(event, separators=(",", ":"))
            ))

            if cursor.rowcount == 1:
                inserted += 1
            else:
                duplicated += 1

        status = "Success"
        warning = None

        if received >= MAX_EVENTS:
            status = "Warning"
            warning = (
                "API result limit reached. "
                "Additional events may exist."
            )

        conn.execute("""
            UPDATE CollectionHistory
            SET EndDateTime = ?,
                EventsReceived = ?,
                EventsInserted = ?,
                EventsDuplicated = ?,
                Status = ?,
                ErrorMessage = ?
            WHERE CollectionID = ?
        """, (
            utc_now(),
            received,
            inserted,
            duplicated,
            status,
            warning,
            collection_id
        ))

        conn.commit()

        print(f"Collection completed: {utc_now()}")
        print(f"Events received:      {received}")
        print(f"Events inserted:      {inserted}")
        print(f"Events duplicated:    {duplicated}")
        print(f"Status:               {status}")

        if warning:
            print(f"Warning: {warning}")

    except Exception as exc:

        conn.rollback()
        if isinstance(exc, subprocess.CalledProcessError):
            exc = RuntimeError(f"Collection helper exited with status {exc.returncode}")
        elif isinstance(exc, subprocess.TimeoutExpired):
            exc = RuntimeError("Collection helper timed out")

        if "collection_id" in locals():
            conn.execute("""
                UPDATE CollectionHistory
                SET EndDateTime = ?,
                    EventsReceived = ?,
                    EventsInserted = 0,
                    EventsDuplicated = 0,
                    Status = 'Failed',
                    ErrorMessage = ?
                WHERE CollectionID = ?
            """, (
                utc_now(),
                received,
                str(exc),
                collection_id
            ))

            conn.commit()

        print(f"Collection failed: {exc}", file=sys.stderr)
        return 1

    finally:
        conn.close()

    return 0


if __name__ == "__main__":

    with open(LOCK_PATH, "a") as lock:

        try:
            fcntl.flock(
                lock,
                fcntl.LOCK_EX | fcntl.LOCK_NB
            )

        except BlockingIOError:
            print("Another collector is already running.")
            sys.exit(0)

        sys.exit(collect())
