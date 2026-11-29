
#!/usr/bin/env python3

import hashlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile

from pathlib import Path
from contextlib import closing


BUILD_ROOT = Path("/opt/cloudflare-abuse-monitor-build")

VERSION = sys.argv[1] if len(sys.argv) > 1 else "0.1.3"

SCRIPT_DIR = Path(__file__).resolve().parent

# Support repository and legacy versioned build layouts.
if (SCRIPT_DIR / "application").is_dir():
    SOURCE = SCRIPT_DIR / "application"
else:
    SOURCE = BUILD_ROOT / VERSION / "application"


def checksum(path):

    return hashlib.sha256(path.read_bytes()).hexdigest()


def execute_initializer(directory):

    return subprocess.run(
        [sys.executable, str(directory / "initdb.py")],
        capture_output=True,
        text=True,
        timeout=60
    )


def prepare_directory(directory):

    directory.mkdir(mode=0o700)

    for filename in ("initdb.py", "schema.sql"):

        shutil.copy2(
            SOURCE / filename,
            directory / filename
        )


def modify_database(path, sql):

    with closing(sqlite3.connect(path)) as conn:

        conn.executescript(sql)
        conn.commit()


def run_tests(root):

    baseline = root / "baseline"

    prepare_directory(baseline)

    result = execute_initializer(baseline)

    if result.returncode != 0:

        print("Baseline initialization FAILED")
        print(result.stdout)
        print(result.stderr)

        return 1

    baseline_db = baseline / "events.db"
    baseline_hash = checksum(baseline_db)

    print("Baseline initialization: PASS")
    print()

    tests = [
        (
            "Compatible existing database",
            None,
            0,
            "Database schema validation passed."
        ),
        (
            "Unsupported newer schema version",
            "PRAGMA user_version=99;",
            1,
            "Unsupported database schema version"
        ),
        (
            "Unversioned database",
            "PRAGMA user_version=0;",
            1,
            "Database schema is unversioned"
        ),
        (
            "Missing required table",
            "DROP TABLE IPRegistry;",
            1,
            "Missing required tables"
        ),
        (
            "Missing required column",
            "ALTER TABLE SecurityEvents DROP COLUMN UserAgent;",
            1,
            "Incompatible column structure"
        ),
        (
            "Missing required index",
            "DROP INDEX IX_Events_ClientIP;",
            1,
            "Missing required index"
        ),
        (
            "Altered uniqueness constraint",
            """
            DROP INDEX UX_Reports_ActiveIP;
            CREATE INDEX UX_Reports_ActiveIP
                ON AbuseReports (ClientIP)
                WHERE ReportStatus IN (
                    'Pending', 'Approved', 'Deferred'
                );
            """,
            1,
            "Incompatible index definition"
        ),
        (
            "Altered partial index predicate",
            """
            DROP INDEX UX_Reports_ActiveIP;
            CREATE UNIQUE INDEX UX_Reports_ActiveIP
                ON AbuseReports (ClientIP)
                WHERE ReportStatus = 'Pending';
            """,
            1,
            "Incompatible index definition"
        ),
        (
            "Corrupted database header",
            "CORRUPT",
            1,
            "file is not a database"
        ),
        (
            "Empty database file",
            "EMPTY",
            1,
            "Existing database file is empty"
        ),
        (
            "Symbolic link database",
            "SYMLINK",
            1,
            "Database path is a symbolic link"
        )
    ]

    passed = 0
    failed = 0

    for number, test in enumerate(tests, start=1):

        name, modification, expected_code, expected_text = test

        directory = root / f"test-{number:02d}"

        try:

            prepare_directory(directory)

            database = directory / "events.db"

            if modification == "SYMLINK":

                database.symlink_to(baseline_db)

            else:

                shutil.copy2(baseline_db, database)

                if modification == "CORRUPT":

                    with database.open("r+b") as handle:

                        handle.write(b"INVALID DATABASE")

                elif modification == "EMPTY":

                    database.write_bytes(b"")

                elif modification:

                    modify_database(database, modification)

            before = checksum(database)

            result = execute_initializer(directory)

            after = checksum(database)

            output = result.stdout + result.stderr

            checks = {
                "Exit code": (
                    result.returncode == expected_code
                ),
                "Expected message": (
                    expected_text in output
                ),
                "Database unchanged": (
                    before == after
                ),
                "Baseline unchanged": (
                    checksum(baseline_db) == baseline_hash
                ),
                "Symbolic link preserved": (
                    modification != "SYMLINK"
                    or database.is_symlink()
                )
            }

            if all(checks.values()):

                passed += 1

                print(f"[PASS] {name}")

            else:

                failed += 1

                print(f"[FAIL] {name}")

                for label, status in checks.items():

                    print(f"       {label}: {status}")

                print(f"       Actual exit code: {result.returncode}")
                print(output)

        except Exception as error:

            failed += 1

            print(f"[FAIL] {name}")
            print(f"       Test harness error: {error}")

    print()
    print("=" * 60)
    print(f"Tests executed: {len(tests)}")
    print(f"Tests passed:   {passed}")
    print(f"Tests failed:   {failed}")
    print("=" * 60)

    return 0 if failed == 0 else 1


def main():

    print("Cloudflare Abuse Monitor")
    print("Database Schema Compatibility Tests")
    print(f"Application version: {VERSION}")
    print()

    for filename in ("initdb.py", "schema.sql"):

        if not (SOURCE / filename).is_file():

            print(f"Missing source file: {SOURCE / filename}")
            return 1

    with tempfile.TemporaryDirectory(
        prefix="schema-tests."
    ) as directory:

        return run_tests(Path(directory))


if __name__ == "__main__":

    sys.exit(main())
