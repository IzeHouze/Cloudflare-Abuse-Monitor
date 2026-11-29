#!/usr/bin/env python3

import os
import sys
import json
import sqlite3
import argparse
import ipaddress
import urllib.request

from datetime import datetime, timezone, timedelta

os.umask(0o077)

BASE_PATH = "/opt/cloudflare-events"
DB_PATH = f"{BASE_PATH}/events.db"
CONFIG_PATH = f"{BASE_PATH}/evaluation.json"

RDAP_URL = "https://rdap.org/ip/"
HTTP_TIMEOUT = 30


def utc_now():
    return datetime.now(timezone.utc)


def utc_string():
    return utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")


def load_config():
    with open(CONFIG_PATH, "r") as file:
        return json.load(file)


def get_cached(conn, ip, cache_hours):

    row = conn.execute("""
        SELECT *
        FROM IPRegistry
        WHERE ClientIP = ?
    """, (ip,)).fetchone()

    if row is None:
        return None

    if row["ContactStatus"] == "LookupFailed":
        return None

    if not row["LastLookupDateTime"]:
        return None

    lookup_time = datetime.fromisoformat(
        row["LastLookupDateTime"]
    )

    age = utc_now() - lookup_time

    if age >= timedelta(hours=cache_hours):
        return None

    return dict(row)


def fetch_rdap(ip):

    request = urllib.request.Request(
        RDAP_URL + ip,
        headers={
            "Accept": "application/rdap+json",
            "User-Agent": "AbuseRegistry/1.0"
        }
    )

    with urllib.request.urlopen(
        request,
        timeout=HTTP_TIMEOUT
    ) as response:

        data = json.load(response)

    if "errorCode" in data:
        raise RuntimeError(
            f"RDAP error: {data['errorCode']}"
        )

    return data


def walk_entities(entities):

    for entity in entities:

        yield entity

        yield from walk_entities(
            entity.get("entities", [])
        )


def extract_contacts(data):

    contacts = []

    for entity in walk_entities(
        data.get("entities", [])
    ):

        if "abuse" not in entity.get("roles", []):
            continue

        emails = []
        vcard = entity.get("vcardArray", [])

        if len(vcard) > 1:

            for field in vcard[1]:

                if len(field) >= 4 and field[0] == "email":
                    emails.append(field[3])

        contacts.append({
            "Handle": entity.get("handle"),
            "Emails": sorted(set(emails)),
            "Remarks": entity.get("remarks", [])
        })

    return contacts


def determine_contact_status(contacts):

    if not any(c["Emails"] for c in contacts):
        return "NoContact"

    remarks = json.dumps([
        contact["Remarks"]
        for contact in contacts
    ]).lower()

    invalid_patterns = (
        "invalid",
        "not valid",
        "no longer valid"
    )

    if any(
        pattern in remarks
        for pattern in invalid_patterns
    ):
        return "Invalid"

    unvalidated_patterns = (
        "unvalidated",
        "unable to validate",
        "not been validated",
        "received no response"
    )

    if any(
        pattern in remarks
        for pattern in unvalidated_patterns
    ):
        return "Unvalidated"

    return "Unverified"


def verify_network_range(ip, data):

    address = ipaddress.ip_address(ip)

    start = ipaddress.ip_address(
        data["startAddress"]
    )

    end = ipaddress.ip_address(
        data["endAddress"]
    )

    if address.version != start.version:
        raise RuntimeError("RDAP address family mismatch")

    if address.version != end.version:
        raise RuntimeError("RDAP address family mismatch")

    if not start <= address <= end:
        raise RuntimeError(
            "IP is outside returned RDAP network range"
        )


def build_record(ip, data):

    verify_network_range(ip, data)

    contacts = extract_contacts(data)
    status = determine_contact_status(contacts)

    reporting_method = "ManualReview"

    if status in ("Invalid", "NoContact"):
        reporting_method = "ManualLookup"

    return {
        "ClientIP": ip,
        "NetworkName": data.get("name"),
        "StartAddress": data.get("startAddress"),
        "EndAddress": data.get("endAddress"),
        "RegistryHandle": data.get("handle"),
        "AbuseContacts": json.dumps(contacts),
        "ContactStatus": status,
        "ReportingMethod": reporting_method,
        "ReportingURL": None,
        "LastLookupDateTime": utc_string(),
        "RawJSON": json.dumps(data)
    }


def save_record(conn, record):

    conn.execute("""
        INSERT INTO IPRegistry (
            ClientIP,
            NetworkName,
            StartAddress,
            EndAddress,
            RegistryHandle,
            AbuseContacts,
            ContactStatus,
            ReportingMethod,
            ReportingURL,
            LastLookupDateTime,
            RawJSON
        )
        VALUES (
            :ClientIP,
            :NetworkName,
            :StartAddress,
            :EndAddress,
            :RegistryHandle,
            :AbuseContacts,
            :ContactStatus,
            :ReportingMethod,
            :ReportingURL,
            :LastLookupDateTime,
            :RawJSON
        )
        ON CONFLICT(ClientIP) DO UPDATE SET
            NetworkName = excluded.NetworkName,
            StartAddress = excluded.StartAddress,
            EndAddress = excluded.EndAddress,
            RegistryHandle = excluded.RegistryHandle,
            AbuseContacts = excluded.AbuseContacts,
            ContactStatus = excluded.ContactStatus,
            ReportingMethod = excluded.ReportingMethod,
            ReportingURL = excluded.ReportingURL,
            LastLookupDateTime = excluded.LastLookupDateTime,
            RawJSON = excluded.RawJSON
    """, record)

    conn.commit()


def lookup_ip(ip, refresh=False):

    ip = str(ipaddress.ip_address(ip))

    config = load_config()
    cache_hours = config["rdap_cache_hours"]

    with sqlite3.connect(DB_PATH, timeout=30) as conn:

        conn.row_factory = sqlite3.Row

        if not refresh:

            cached = get_cached(conn, ip, cache_hours)

            if cached is not None:
                return cached, "Cache"

        data = fetch_rdap(ip)

        record = build_record(ip, data)

        save_record(conn, record)

        return record, "RDAP"


def main():

    parser = argparse.ArgumentParser(
        description="RDAP ownership and abuse contact registry"
    )

    parser.add_argument(
        "ip",
        help="IPv4 or IPv6 address"
    )

    parser.add_argument(
        "--refresh",
        action="store_true",
        help="Ignore cached information and refresh RDAP"
    )

    parser.add_argument(
        "--raw",
        action="store_true",
        help="Include original RDAP response"
    )

    args = parser.parse_args()

    try:

        record, source = lookup_ip(
            args.ip,
            refresh=args.refresh
        )

        record["AbuseContacts"] = json.loads(
            record["AbuseContacts"]
        )

        if args.raw:
            record["RawJSON"] = json.loads(
                record["RawJSON"]
            )
        else:
            record.pop("RawJSON", None)

        record["LookupSource"] = source

        print(json.dumps(record, indent=4))

        return 0

    except Exception as error:

        print(
            f"Registry lookup failed: {error}",
            file=sys.stderr
        )

        return 1


if __name__ == "__main__":
    sys.exit(main())
