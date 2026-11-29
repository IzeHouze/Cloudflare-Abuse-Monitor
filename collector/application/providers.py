#!/usr/bin/env python3

import os
import json
import re
import argparse

from registry import lookup_ip

os.umask(0o077)

BASE_PATH = "/opt/cloudflare-events"
CONFIG_PATH = f"{BASE_PATH}/providers.json"


def load_providers():

    with open(CONFIG_PATH, "r") as file:
        return json.load(file)


def resolve_provider(asn, registry_record):

    config = load_providers()

    network = registry_record.get("NetworkName") or ""

    for provider in config["providers"]:

        asn_match = asn in provider["asns"]

        network_match = any(
            re.search(pattern, network, re.IGNORECASE)
            for pattern in provider["rdap_network_patterns"]
        )

        if asn_match and network_match:

            return {
                "ProviderName": provider["name"],
                "Matched": True,
                "ReportingMethod": provider["reporting_method"],
                "ReportingURL": provider["reporting_url"],
                "AbuseEmail": provider["abuse_email"],
                "AllowAutomaticEmail": False,
                "LastVerified": provider["last_verified"],
                "RDAPContactStatus": registry_record["ContactStatus"],
                "Notes": provider["notes"]
            }

    return {
        "ProviderName": None,
        "Matched": False,
        "ReportingMethod": config["default"]["reporting_method"],
        "ReportingURL": None,
        "AbuseEmail": None,
        "AllowAutomaticEmail": False,
        "RDAPContactStatus": registry_record["ContactStatus"],
        "Notes": "No matching provider override. Manual review required."
    }


def main():

    parser = argparse.ArgumentParser(
        description="Resolve provider abuse reporting destination"
    )

    parser.add_argument(
        "ip",
        help="Client IP address"
    )

    parser.add_argument(
        "asn",
        type=int,
        help="Observed autonomous system number"
    )

    args = parser.parse_args()

    record, source = lookup_ip(args.ip)

    result = resolve_provider(
        args.asn,
        record
    )

    result["ClientIP"] = record["ClientIP"]
    result["ClientASN"] = args.asn
    result["NetworkName"] = record["NetworkName"]
    result["LookupSource"] = source

    print(json.dumps(result, indent=4))


if __name__ == "__main__":
    main()
