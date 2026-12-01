
#!/usr/bin/env python3

import os
import re
import sys
import sqlite3
from pathlib import Path
from contextlib import closing

os.umask(0o077)

BASE_PATH = Path(__file__).resolve().parent
DB_PATH = BASE_PATH / "events.db"
SCHEMA_PATH = BASE_PATH / "schema.sql"

SCHEMA_VERSION = 1


def quote_identifier(value):

    return '"' + value.replace('"', '""') + '"'


def get_tables(conn):

    return {
        row[0]
        for row in conn.execute("""
            SELECT name
            FROM sqlite_schema
            WHERE type = 'table'
              AND name NOT LIKE 'sqlite_%'
        """)
    }


def get_columns(conn, table):

    return conn.execute(
        f"PRAGMA table_xinfo({quote_identifier(table)})"
    ).fetchall()


def sql_tokens(sql):
    if sql is None:
        return None
    # Preserve quoted literals and identifiers exactly; ignore only whitespace.
    return re.findall(r"'(?:''|[^'])*'|\"(?:\"\"|[^\"])*\"|\[[^\]]*\]|`(?:``|[^`])*`|[A-Za-z_0-9]+|[^\s]", sql)


def get_indexes(conn, table):

    indexes = {}

    rows = conn.execute(
        f"PRAGMA index_list({quote_identifier(table)})"
    ).fetchall()

    for row in rows:

        _, name, unique, origin, partial = row

        columns = conn.execute(
            f"PRAGMA index_xinfo({quote_identifier(name)})"
        ).fetchall()

        definition = conn.execute("""
            SELECT sql
            FROM sqlite_schema
            WHERE type = 'index'
              AND name = ?
        """, (name,)).fetchone()

        indexes[name] = {
            "unique": unique,
            "origin": origin,
            "partial": partial,
            "columns": columns,
            "definition": (
                sql_tokens(definition[0]) if definition else None
            )
        }

    return indexes


def check_integrity(conn):

    results = conn.execute(
        "PRAGMA integrity_check"
    ).fetchall()

    if results != [("ok",)]:

        details = "; ".join(
            str(row[0]) for row in results
        )

        raise RuntimeError(
            f"SQLite integrity check failed: {details}"
        )


def check_version(conn):

    version = conn.execute(
        "PRAGMA user_version"
    ).fetchone()[0]

    if version == 0:

        raise RuntimeError(
            "Database schema is unversioned (version 0). "
            "Manual validation and migration are required."
        )

    if version != SCHEMA_VERSION:

        raise RuntimeError(
            f"Unsupported database schema version: {version}. "
            f"Required version: {SCHEMA_VERSION}."
        )

    print(f"Schema version: {version} (supported)")


def check_structure(conn, schema):

    with closing(sqlite3.connect(":memory:")) as reference:

        reference.executescript(schema)

        expected_tables = get_tables(reference)
        actual_tables = get_tables(conn)

        missing_tables = expected_tables - actual_tables

        if missing_tables:

            raise RuntimeError(
                "Missing required tables: "
                + ", ".join(sorted(missing_tables))
            )

        for table in sorted(expected_tables):

            expected_columns = get_columns(
                reference, table
            )

            actual_columns = get_columns(
                conn, table
            )

            if actual_columns != expected_columns:

                raise RuntimeError(
                    f"Incompatible column structure: {table}"
                )

            expected_indexes = get_indexes(
                reference, table
            )

            actual_indexes = get_indexes(
                conn, table
            )

            for name, definition in expected_indexes.items():

                if name not in actual_indexes:

                    raise RuntimeError(
                        f"Missing required index: {name}"
                    )

                if actual_indexes[name] != definition:

                    raise RuntimeError(
                        f"Incompatible index definition: {name}"
                    )

            print(f"Table structure validated: {table}")


def validate_existing_database(schema):

    print(f"Database already exists: {DB_PATH}")
    print("Validating existing database...")

    if DB_PATH.is_symlink():

        raise RuntimeError(
            "Database path is a symbolic link."
        )

    if not DB_PATH.is_file():

        raise RuntimeError(
            "Database path is not a regular file."
        )

    if DB_PATH.stat().st_size == 0:

        raise RuntimeError(
            "Existing database file is empty."
        )

    uri = DB_PATH.as_uri() + "?mode=ro"

    with closing(
        sqlite3.connect(uri, uri=True, timeout=30)
    ) as conn:

        conn.execute("PRAGMA query_only=ON")

        # Use a consistent read transaction.
        conn.execute("BEGIN")

        check_version(conn)
        check_integrity(conn)
        check_structure(conn, schema)

    print("Database integrity check passed.")
    print("Database schema validation passed.")
    print("Existing database left unchanged.")


def initialize_database(schema):

    created = False

    try:

        # Exclusively create the database file.
        # Never overwrite an existing database.
        fd = os.open(
            DB_PATH,
            os.O_CREAT | os.O_EXCL | os.O_WRONLY,
            0o600
        )

        created = True
        os.close(fd)

        with closing(sqlite3.connect(DB_PATH)) as conn:

            mode = conn.execute(
                "PRAGMA journal_mode=WAL"
            ).fetchone()[0]

            if mode.lower() != "wal":

                raise RuntimeError(
                    "Unable to enable WAL journal mode."
                )

            conn.execute("PRAGMA foreign_keys=ON")

            conn.executescript(
                "BEGIN IMMEDIATE;\n"
                + schema
                + f"\nPRAGMA user_version={SCHEMA_VERSION};"
                + "\nCOMMIT;"
            )

            check_version(conn)
            check_integrity(conn)
            check_structure(conn, schema)

        print("Database initialized successfully.")
        print(f"Database: {DB_PATH}")
        print(f"Schema:   {SCHEMA_PATH}")
        print(f"Schema version: {SCHEMA_VERSION}")

    except Exception:

        if created:

            for suffix in ("-wal", "-shm", ""):

                Path(str(DB_PATH) + suffix).unlink(
                    missing_ok=True
                )

        raise


def main():

    try:

        if not SCHEMA_PATH.is_file():

            raise RuntimeError(
                f"Schema file not found: {SCHEMA_PATH}"
            )

        schema = SCHEMA_PATH.read_text(
            encoding="utf-8"
        )

        if DB_PATH.exists() or DB_PATH.is_symlink():

            validate_existing_database(schema)

        else:

            initialize_database(schema)

        return 0

    except Exception as error:

        print(
            f"Database initialization or validation failed: {error}",
            file=sys.stderr
        )

        return 1


if __name__ == "__main__":
    sys.exit(main())
