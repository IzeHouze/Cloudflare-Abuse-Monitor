#!/usr/bin/env python3

import argparse
import ipaddress
import sys
import os
import json
import sqlite3

from collections import defaultdict, Counter, deque
from datetime import datetime, timezone, timedelta

os.umask(0o077)

BASE_PATH = "/opt/cloudflare-events"
DB_PATH = f"{BASE_PATH}/events.db"
CONFIG_PATH = f"{BASE_PATH}/evaluation.json"


def utc_now():
    return datetime.now(timezone.utc)


def load_config():
    with open(CONFIG_PATH, "r") as file:
        return json.load(file)


def get_requests(conn, cutoff, end=None):

    return conn.execute("""
        WITH RankedEvents AS (
            SELECT
                ClientIP,
                ClientASN,
                RayID,
                EventDateTime,
                UserAgent,
                RequestHost,
                RequestPath,
                Classification,
                ThreatScore,
                ROW_NUMBER() OVER (
                    PARTITION BY ClientIP, RayID
                    ORDER BY ThreatScore DESC, EventID
                ) AS RowNum
            FROM SecurityEvents
            WHERE EventDateTime >= ?
              AND EventDateTime <= ?
              AND ThreatScore > 0
        )
        SELECT *
        FROM RankedEvents
        WHERE RowNum = 1
        ORDER BY ClientIP, EventDateTime
    """, (cutoff, end or utc_now().strftime("%Y-%m-%dT%H:%M:%SZ"))).fetchall()


def calculate_burst(events, window_seconds):

    window = deque()
    paths = Counter()
    maximum = 0

    for event in events:

        timestamp = datetime.fromisoformat(
            event["EventDateTime"]
        )

        path = event["RequestPath"] or ""

        window.append((timestamp, path))
        paths[path] += 1

        while (
            window
            and (timestamp - window[0][0]).total_seconds()
            > window_seconds
        ):
            _, old_path = window.popleft()

            paths[old_path] -= 1

            if paths[old_path] == 0:
                del paths[old_path]

        maximum = max(maximum, len(paths))

    return maximum


def evaluate_ip(ip, events, config):

    thresholds = config["thresholds"]

    total_score = sum(
        event["ThreatScore"] for event in events
    )

    distinct_paths = len({
        event["RequestPath"]
        for event in events
    })

    sensitive_paths = len({
        event["RequestPath"]
        for event in events
        if event["Classification"] in (
            "CredentialDiscovery",
            "ConfigurationDiscovery"
        )
    })

    burst = calculate_burst(
        events,
        thresholds["burst_window_seconds"]
    )

    reasons = []

    if total_score >= thresholds["cumulative_threat_score"]:
        reasons.append("CumulativeThreatScore")

    if len(events) >= thresholds["minimum_suspicious_requests"]:
        reasons.append("SuspiciousRequestVolume")

    if sensitive_paths >= thresholds["minimum_distinct_sensitive_paths"]:
        reasons.append("SensitivePathDiscovery")

    if burst >= thresholds["burst_distinct_suspicious_paths"]:
        reasons.append("RapidReconnaissance")

    return {
        "ClientIP": ip,
        "ClientASN": events[0]["ClientASN"],
        "FirstObserved": events[0]["EventDateTime"],
        "LastObserved": events[-1]["EventDateTime"],
        "SuspiciousRequests": len(events),
        "DistinctPaths": distinct_paths,
        "SensitivePaths": sensitive_paths,
        "TotalScore": total_score,
        "MaxBurstPaths": burst,
        "Hosts": sorted({
            event["RequestHost"]
            for event in events
            if event["RequestHost"]
        }),
        "Classifications": dict(Counter(
            event["Classification"]
            for event in events
        )),
        "Candidate": bool(reasons),
        "Reasons": reasons
    }


def validate_config(config):
    for key in ("evaluation_window_hours", "report_cooldown_days", "rdap_cache_hours"):
        if type(config[key]) is not int or config[key] <= 0:
            raise ValueError(f"Invalid {key}")
    for key in ("cumulative_threat_score", "minimum_suspicious_requests",
                "minimum_distinct_sensitive_paths", "burst_window_seconds",
                "burst_distinct_suspicious_paths"):
        if type(config["thresholds"][key]) is not int or config["thresholds"][key] <= 0:
            raise ValueError(f"Invalid threshold: {key}")
    if not isinstance(config["excluded_ips"], list) or not isinstance(config.get("exclusions", []), list):
        raise ValueError("Exclusions must be arrays")
    for ip in config["excluded_ips"]:
        ipaddress.ip_address(ip)
    if not isinstance(config["excluded_asns"], list) or any(
        type(asn) is not int or asn < 0 for asn in config["excluded_asns"]
    ):
        raise ValueError("Invalid excluded_asns")
    for entry in config.get("exclusions", []):
        ipaddress.ip_network(entry["cidr"], strict=True)
        if not isinstance(entry["reason"], str) or not entry["reason"].strip():
            raise ValueError("Exclusion reason required")
        expiry = entry.get("expires_at")
        if expiry is not None:
            parse_expiry(expiry)
    if type(config.get("enable_long_term_candidates", False)) is not bool:
        raise ValueError("Invalid enable_long_term_candidates")
    overrides = config.get("long_term_thresholds", {})
    if not isinstance(overrides, dict) or set(overrides) - {"7d", "30d"}:
        raise ValueError("Invalid long_term_thresholds")
    for window in overrides:
        if not isinstance(overrides[window], dict):
            raise ValueError("Invalid long-term window settings")
        window_config(config, window)
    if config["reporting"] != {"require_manual_approval": True, "automatic_email_delivery": False}:
        raise ValueError("Only manual reporting is supported")


def parse_expiry(value):
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ValueError("Expiration must be a UTC timestamp ending in Z")
    return datetime.fromisoformat(value)


def exclusion_reasons(ip, events, config, now):
    address = ipaddress.ip_address(ip)
    reasons = []
    if any(address == ipaddress.ip_address(x) for x in config["excluded_ips"]):
        reasons.append("Legacy IP exclusion")
    if any(e["ClientASN"] in config["excluded_asns"] for e in events):
        reasons.append("Legacy ASN exclusion")
    for entry in config.get("exclusions", []):
        expiry = entry.get("expires_at")
        if (expiry is None or now < parse_expiry(expiry)) and address in ipaddress.ip_network(entry["cidr"]):
            reasons.append(entry["reason"])
    return reasons


def explain_result(result, config):
    pairs = {"TotalScore": "cumulative_threat_score",
             "SuspiciousRequests": "minimum_suspicious_requests",
             "SensitivePaths": "minimum_distinct_sensitive_paths",
             "MaxBurstPaths": "burst_distinct_suspicious_paths"}
    return {metric: {"Value": result[metric], "Threshold": config["thresholds"][key],
                     "Remaining": max(0, config["thresholds"][key] - result[metric])}
            for metric, key in pairs.items()}


def run_single(config, conn, now, ip=None, explain=False):
    from reporter import suppression_reason
    validate_config(config)
    cutoff = (now - timedelta(hours=config["evaluation_window_hours"])).strftime("%Y-%m-%dT%H:%M:%SZ")
    end = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    grouped = defaultdict(list)
    for event in get_requests(conn, cutoff, end):
        if ip is None or ipaddress.ip_address(event["ClientIP"]) == ipaddress.ip_address(ip):
            grouped[event["ClientIP"]].append(event)
    results = []
    candidates = []
    for address, events in grouped.items():
        result = evaluate_ip(address, events, config)
        days = len({e["EventDateTime"][:10] for e in events})
        minimum = config.get("minimum_active_days", 1)
        if days < minimum:
            result["Candidate"] = False
            result["Reasons"] = []
        if config.get("long_term_window"):
            result["Reasons"] = [r for r in result["Reasons"] if r != "RapidReconnaissance"]
            result["Candidate"] = bool(result["Reasons"])
        exclusions = exclusion_reasons(address, events, config, now)
        if not exclusions and result["Candidate"]:
            candidates.append(result.copy())
        if explain or ip:
            result["Thresholds"] = explain_result(result, config)
            result["Behavior"] = behavior_metrics(events, now)
            result["Thresholds"]["ActiveDays"] = {"Value": days, "Threshold": minimum, "Remaining": max(0, minimum-days)}
            result["Exclusions"] = exclusions
            result["ReportSuppression"] = suppression_reason(conn, result, config)
            result["ReportingEligible"] = result["Candidate"] and not exclusions and not result["ReportSuppression"]
        results.append(result)
    output = {"EvaluationDateTime": end, "WindowStart": cutoff,
              "IPsEvaluated": len(results), "CandidatesIdentified": len(candidates),
              "Candidates": sorted(candidates, key=lambda x: (-x["TotalScore"], x["ClientIP"]))}
    if explain or ip:
        output["Results"] = results
        if ip and not results:
            output["Message"] = "No suspicious requests in observation window"
    return output


LONG_DEFAULTS = {
    "7d": {"cumulative_threat_score": 1500, "minimum_suspicious_requests": 300,
           "minimum_distinct_sensitive_paths": 20, "minimum_active_days": 3},
    "30d": {"cumulative_threat_score": 4000, "minimum_suspicious_requests": 800,
            "minimum_distinct_sensitive_paths": 30, "minimum_active_days": 7},
}


def behavior_metrics(events, now):
    times = [datetime.fromisoformat(e["EventDateTime"]) for e in events]
    intervals = [(b-a).total_seconds() for a,b in zip(times,times[1:])]
    agents = Counter(e["UserAgent"] for e in events if e["UserAgent"])
    paths = Counter(e["RequestPath"] for e in events if e["Classification"] in
                    ("CredentialDiscovery", "ConfigurationDiscovery"))
    return {"ActiveDays": len({t.date() for t in times}),
            "MinIntervalSeconds": min(intervals, default=None),
            "MaxIntervalSeconds": max(intervals, default=None),
            "MeanIntervalSeconds": sum(intervals)/len(intervals) if intervals else None,
            "SecondsSinceLastRequest": (now-times[-1]).total_seconds(),
            "DailyRequests": dict(Counter(t.date().isoformat() for t in times)),
            "UserAgents": dict(agents),
            "RepeatedSensitivePaths": {p:n for p,n in paths.items() if n>1}}


def window_config(config, window):
    if window == "24h":
        return {**config, "evaluation_window_hours": 24}
    settings = {**LONG_DEFAULTS[window], **config.get("long_term_thresholds", {}).get(window, {})}
    for key, value in settings.items():
        if key not in LONG_DEFAULTS[window] or type(value) is not int or value <= 0:
            raise ValueError(f"Invalid {window} threshold: {key}")
    minimum = settings.pop("minimum_active_days")
    hours = 168 if window == "7d" else 720
    if minimum > hours//24 + 1:
        raise ValueError("Minimum active days exceeds observation window")
    return {**config, "evaluation_window_hours": hours, "minimum_active_days": minimum, "long_term_window": True,
            "thresholds": {**config["thresholds"], **settings}}


def run(config, conn, now, ip=None, explain=False, window=None):
    validate_config(config)
    if window is None:
        base = run_single(config, conn, now, ip, explain)
        if not config.get("enable_long_term_candidates", False):
            return base
        selected = {r["ClientIP"]: r for r in base["Candidates"]}
        for w in ("7d", "30d"):
            extended = run_single(window_config(config, w), conn, now, ip, explain)
            for candidate in extended["Candidates"]:
                if candidate["ClientIP"] not in selected:
                    candidate["Reasons"] = [w + ":" + r for r in candidate["Reasons"]]
                    selected[candidate["ClientIP"]] = candidate
            if explain or ip:
                base.setdefault("LongTermWindows", {})[w] = extended
        base["Candidates"] = sorted(selected.values(), key=lambda r: (-r["TotalScore"], r["ClientIP"]))
        base["CandidatesIdentified"] = len(selected)
        return base
    if window != "all":
        return run_single(window_config(config, window), conn, now, ip, explain)
    windows = {w: run_single(window_config(config,w), conn, now, ip, True)
               for w in ("24h", "7d", "30d")}
    return {"EvaluationDateTime": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "Windows": windows}


def main():
    parser = argparse.ArgumentParser(description="Evaluate suspicious requests (JSON output)")
    parser.add_argument("--ip", type=ipaddress.ip_address)
    parser.add_argument("--explain", action="store_true")
    parser.add_argument("--window", choices=("24h", "7d", "30d", "all"))
    args = parser.parse_args()
    try:
        with sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=30) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA query_only = ON")
            print(json.dumps(run(load_config(), conn, utc_now(), args.ip, args.explain, args.window), indent=4))
    except (ValueError, KeyError, TypeError, OSError, sqlite3.Error) as exc:
        print(f"Evaluation failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
