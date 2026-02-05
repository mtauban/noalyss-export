#!/usr/bin/env python3
"""
noalyss-export
==============

Extract accounting entries and their attachments from a Noalyss PostgreSQL dump
(custom format, produced by: pg_dump -Fc), by restoring into a temporary database,
querying Noalyss tables, exporting attachments, and optionally emitting a FEC-like JSON.

Upgrade: include the "piece number" (Noalyss: public.jrn.jr_pj_number, e.g. ODS1)
in the exported attachment filename and in the JSON output (PieceRef).

Filename format
---------------
YYYYMMDD - JJ - PIECE - <Label>.<ext>
Example:
20210927 - O01 - ODS1 - Capital Appel du capital.pdf

Key features
------------
- CLI:
    noalyss-export dump.bin --out ./pj
- Safe temp DB handling:
    - Creates a temp DB (optionally fixed name for debugging)
    - Can keep the temp DB (--keep-db) or drop it automatically
    - Can force-drop an existing temp DB (--force) before creating
- Attachment export:
    - Exports Large Objects referenced by public.jrn.jr_pj via pg_largeobject SQL
- Dry-run:
    - If --out is omitted or empty, no files are written; it prints what it would do
- JSON export (FEC-like):
    - Writes a JSON array (or NDJSON) containing lines derived from journal entries

Compatibility
------------
- Works with psycopg2 or psycopg3: we export LOs using plain SQL on pg_largeobject.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import string
import subprocess
import sys
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

# ---- DB driver: support psycopg2 or psycopg3 ----
DBLIB = None
try:
    import psycopg2  # type: ignore
    DBLIB = "psycopg2"
except Exception:
    try:
        import psycopg  # type: ignore
        DBLIB = "psycopg3"
    except Exception as e:
        raise SystemExit(
            "No PostgreSQL driver found. Install one of:\n"
            "  pip install psycopg2-binary\n"
            "or\n"
            "  pip install 'psycopg[binary]'\n"
        ) from e


# ----------------------------
# Data models
# ----------------------------

@dataclass
class JournalEntryAttachment:
    jr_id: int
    jr_date: str           # YYYY-MM-DD
    journal_code: str
    piece_number: str      # e.g. ODS1 / ACH1
    label: str
    lo_oid: int
    pj_name: str
    pj_type: str
    output_filename: str   # computed


@dataclass
class FECLine:
    """
    FEC-like JSON line.

    Notes:
    - Official French FEC is a strict CSV format. Here we provide a JSON structure inspired by it.
    - This export is metadata-level unless you extend it to include posting lines (accounts, debit/credit).
    """
    JournalCode: str
    EcritureNum: str
    EcritureDate: str
    EcritureLib: str
    PieceRef: str
    PieceDate: str
    ValidDate: str
    Montant: Optional[float] = None
    Devise: Optional[str] = None
    AttachmentFile: Optional[str] = None


# ----------------------------
# Helpers: filesystem, naming
# ----------------------------

def ensure_pg_dump_custom(path: Path) -> None:
    head = path.read_bytes()[:5]
    if head != b"PGDMP":
        raise ValueError("Not a PostgreSQL custom-format dump (expected header PGDMP).")


def sanitize_filename(s: str, max_len: int = 160) -> str:
    allowed = f"-_.() {string.ascii_letters}{string.digits}"
    s = "".join(ch if ch in allowed else " " for ch in s)
    s = re.sub(r"\s+", " ", s).strip()
    return s[:max_len].strip()


def nospace(s: str) -> str:
    """
    Convert spaces to hyphens and collapse multiple hyphens.
    """
    s = s.replace(" ", "-")
    s = re.sub(r"-{2,}", "-", s)
    return s.strip("-")

def slug(s: str) -> str:
    s = re.sub(r"[^A-Za-z0-9]+", "-", s)
    return s.strip("-")

def guess_ext(pj_name: str, pj_type: str) -> str:
    ext = Path(pj_name).suffix
    if ext:
        return ext

    if pj_type == "application/pdf":
        return ".pdf"
    if pj_type.startswith("image/"):
        return "." + pj_type.split("/", 1)[1]
    if pj_type == "text/plain":
        return ".txt"
    return ".bin"


# ----------------------------
# Helpers: Postgres tooling
# ----------------------------

def resolve_pg_bin(user_pg_bin: Optional[str] = None) -> str:
    """
    Determine Postgres bin directory.

    Priority:
    1) explicit --pg-bin
    2) env PG12_BIN
    3) common Homebrew locations
    4) empty -> rely on PATH
    """
    if user_pg_bin:
        return user_pg_bin

    env_bin = os.getenv("PG12_BIN")
    if env_bin:
        return env_bin

    candidates = [
        "/usr/local/opt/postgresql@12/bin",       # Intel
        "/opt/homebrew/opt/postgresql@12/bin",    # Apple Silicon
    ]
    for c in candidates:
        if Path(c).exists():
            return c
    return ""


def binpath(pg_bin: str, exe: str) -> str:
    if pg_bin:
        candidate = Path(pg_bin) / exe
        if candidate.exists():
            return str(candidate)
    return exe


def run(cmd: Sequence[str], env: Dict[str, str]) -> None:
    print(">>", " ".join(cmd))
    subprocess.run(list(cmd), check=True, env=env)


def make_env(pgpassword: str) -> Dict[str, str]:
    env = os.environ.copy()
    if pgpassword:
        env["PGPASSWORD"] = pgpassword
    return env


def connect(host: str, port: int, user: str, password: str, dbname: str):
    if DBLIB == "psycopg2":
        import psycopg2  # type: ignore
        conn = psycopg2.connect(host=host, port=port, user=user, password=password, dbname=dbname)
        conn.autocommit = False
        return conn
    else:
        import psycopg  # type: ignore
        return psycopg.connect(host=host, port=port, user=user, password=password, dbname=dbname)


def export_large_object_via_sql(conn, lo_oid: int, out_path: Path) -> None:
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT data
            FROM pg_catalog.pg_largeobject
            WHERE loid = %s
            ORDER BY pageno
            """,
            (lo_oid,),
        )
        with open(out_path, "wb") as f:
            for (chunk,) in cur:
                f.write(chunk)


def safe_dropdb(pg_bin: str, env: Dict[str, str], host: str, port: int, user: str, admin_db: str, dbname: str) -> None:
    try:
        run(
            [
                binpath(pg_bin, "psql"),
                "-h", host,
                "-p", str(port),
                "-U", user,
                "-d", admin_db,
                "-c",
                (
                    "SELECT pg_terminate_backend(pid) "
                    "FROM pg_stat_activity "
                    f"WHERE datname = '{dbname}' AND pid <> pg_backend_pid();"
                ),
            ],
            env,
        )
    except Exception:
        pass

    run(
        [binpath(pg_bin, "dropdb"), "-h", host, "-p", str(port), "-U", user, "--if-exists", dbname],
        env,
    )


def safe_createdb(
    pg_bin: str,
    env: Dict[str, str],
    host: str,
    port: int,
    user: str,
    admin_db: str,
    dbname: str,
    force: bool,
) -> None:
    if force:
        safe_dropdb(pg_bin, env, host, port, user, admin_db, dbname)

    run([binpath(pg_bin, "createdb"), "-h", host, "-p", str(port), "-U", user, dbname], env)


# ----------------------------
# Noalyss queries (upgraded: jr_pj_number)
# ----------------------------

def fetch_entries_with_attachments(conn) -> List[Tuple]:
    """
    Rows:
      (jr_id, jr_date, journal_code, piece_number, label, lo_oid, pj_name, pj_type)
    """
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT
                j.jr_id,
                j.jr_date,
                COALESCE(d.jrn_def_code, '') AS journal_code,
                COALESCE(j.jr_pj_number, '') AS piece_number,
                COALESCE(j.jr_comment, '') AS label,
                j.jr_pj,
                COALESCE(j.jr_pj_name, '') AS pj_name,
                COALESCE(j.jr_pj_type, '') AS pj_type
            FROM public.jrn j
            LEFT JOIN public.jrn_def d ON d.jrn_def_id = j.jr_def_id
            WHERE j.jr_pj IS NOT NULL
            ORDER BY j.jr_date, j.jr_id
            """
        )
        return cur.fetchall()


def fetch_entries_for_fec_json(conn) -> List[Tuple]:
    """
    Metadata-level "FEC-like" export.
    Rows:
      (jr_id, jr_date, journal_code, piece_number, label)
    """
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT
                j.jr_id,
                j.jr_date,
                COALESCE(d.jrn_def_code, '') AS journal_code,
                COALESCE(j.jr_pj_number, '') AS piece_number,
                COALESCE(j.jr_comment, '') AS label
            FROM public.jrn j
            LEFT JOIN public.jrn_def d ON d.jrn_def_id = j.jr_def_id
            ORDER BY j.jr_date, j.jr_id
            """
        )
        return cur.fetchall()


# ----------------------------
# CLI / main
# ----------------------------
def build_attachment_plan(rows: List[Tuple]) -> List[JournalEntryAttachment]:
    plan: List[JournalEntryAttachment] = []
    for jr_id, jr_date, jcode, piece_number, label, lo_oid, pj_name, pj_type in rows:
        date_prefix = jr_date.strftime("%Y%m")  # YYYYMM
        safe_label = slug(sanitize_filename(label)) or f"entry_{jr_id}"
        safe_piece = slug(sanitize_filename(piece_number)) or "NOPIECE"
        ext = guess_ext(pj_name, pj_type)

        out_name = f"{date_prefix}-{safe_piece}-{safe_label}{ext}"

        plan.append(
            JournalEntryAttachment(
                jr_id=int(jr_id),
                jr_date=jr_date.strftime("%Y-%m-%d"),
                journal_code=str(jcode or ""),
                piece_number=str(piece_number or ""),
                label=str(label or ""),
                lo_oid=int(lo_oid),
                pj_name=str(pj_name or ""),
                pj_type=str(pj_type or ""),
                output_filename=out_name,
            )
        )
    return plan


def write_fec_json(conn, output_path: Path, ndjson: bool, attachment_lookup: Dict[int, str]) -> None:
    rows = fetch_entries_for_fec_json(conn)

    lines: List[Dict[str, Any]] = []
    for jr_id, jr_date, jcode, piece_number, label in rows:
        jr_id_int = int(jr_id)
        entry_num = str(jr_id_int)

        piece_ref = str(piece_number or "").strip() or entry_num

        fec = FECLine(
            JournalCode=str(jcode or ""),
            EcritureNum=entry_num,
            EcritureDate=jr_date.strftime("%Y-%m-%d"),
            EcritureLib=str(label or ""),
            PieceRef=piece_ref,
            PieceDate=jr_date.strftime("%Y-%m-%d"),
            ValidDate=jr_date.strftime("%Y-%m-%d"),
            Montant=None,
            Devise=None,
            AttachmentFile=attachment_lookup.get(jr_id_int),
        )
        lines.append(asdict(fec))

    output_path.parent.mkdir(parents=True, exist_ok=True)
    if ndjson:
        with open(output_path, "w", encoding="utf-8") as f:
            for obj in lines:
                f.write(json.dumps(obj, ensure_ascii=False) + "\n")
    else:
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(lines, f, ensure_ascii=False, indent=2)


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="noalyss-export",
        description="Extract Noalyss attachments from a PostgreSQL custom dump and optionally emit FEC-like JSON.",
    )
    p.add_argument("dump", type=str, help="Path to pg_dump custom file (PGDMP header).")

    p.add_argument(
        "--out",
        type=str,
        default="",
        help="Output directory for attachments. If omitted or empty => dry-run.",
    )
    p.add_argument("--mkdir", action="store_true", help="Create --out directory if missing (ignored in dry-run).")

    p.add_argument("--keep-db", action="store_true", help="Keep the temporary DB after completion (debug).")
    p.add_argument("--temp-db", type=str, default="", help="Fixed temp DB name (useful with --keep-db).")
    p.add_argument("--force", action="store_true", help="Force-drop existing temp DB before creating it.")

    p.add_argument("--fec-json", type=str, default="", help="Write a FEC-like JSON export to this path.")
    p.add_argument("--ndjson", action="store_true", help="With --fec-json, write NDJSON instead of JSON array.")

    p.add_argument("--host", type=str, default=os.getenv("PGHOST", "localhost"))
    p.add_argument("--port", type=int, default=int(os.getenv("PGPORT", "5432")))
    p.add_argument("--user", type=str, default=os.getenv("PGUSER", os.getenv("USER", "postgres")))
    p.add_argument("--password", type=str, default=os.getenv("PGPASSWORD", ""))
    p.add_argument("--admin-db", type=str, default=os.getenv("PGADMIN_DB", "postgres"))
    p.add_argument("--pg-bin", type=str, default="", help="Directory containing pg_restore/createdb/dropdb/psql.")

    return p.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)

    dump_path = Path(args.dump).expanduser().resolve()
    if not dump_path.exists():
        print(f"ERROR: dump file not found: {dump_path}", file=sys.stderr)
        return 2

    ensure_pg_dump_custom(dump_path)

    out_dir = Path(args.out).expanduser().resolve() if args.out else None
    dry_run = (out_dir is None) or (str(out_dir).strip() == "")

    if not dry_run:
        if out_dir.exists() and not out_dir.is_dir():
            print(f"ERROR: --out exists but is not a directory: {out_dir}", file=sys.stderr)
            return 2
        if not out_dir.exists():
            if args.mkdir:
                out_dir.mkdir(parents=True, exist_ok=True)
            else:
                print(f"ERROR: --out does not exist: {out_dir} (use --mkdir)", file=sys.stderr)
                return 2

    pg_bin = resolve_pg_bin(args.pg_bin)
    env = make_env(args.password)
    temp_db = args.temp_db.strip() or f"tmp_noalyss_{uuid.uuid4().hex[:10]}"

    print(f"DB driver: {DBLIB}")
    print(f"Using PG tools from: {pg_bin or '(from PATH)'}")
    print(f"Mode: {'DRY-RUN' if dry_run else 'EXPORT'}")
    print(f"Temp DB: {temp_db} (force={args.force}, keep={args.keep_db})")

    try:
        safe_createdb(pg_bin, env, args.host, args.port, args.user, args.admin_db, temp_db, args.force)

        run(
            [
                binpath(pg_bin, "pg_restore"),
                "-h", args.host,
                "-p", str(args.port),
                "-U", args.user,
                "--no-owner",
                "--no-privileges",
                "--format=c",
                "-d", temp_db,
                str(dump_path),
            ],
            env,
        )

        conn = connect(args.host, args.port, args.user, args.password, temp_db)
        try:
            attachment_rows = fetch_entries_with_attachments(conn)
            plan = build_attachment_plan(attachment_rows)

            if not plan:
                print("No attachments found in public.jrn (jr_pj IS NOT NULL).")
            else:
                print(f"Attachments found: {len(plan)}")

            attachment_lookup: Dict[int, str] = {}

            for item in plan:
                attachment_lookup[item.jr_id] = item.output_filename

                if dry_run:
                    print(f"[DRY-RUN] Would export OID={item.lo_oid} -> {item.output_filename}")
                    continue

                assert out_dir is not None
                out_path = out_dir / item.output_filename
                export_large_object_via_sql(conn, item.lo_oid, out_path)
                print(f"Exported: {out_path} (oid={item.lo_oid}, piece={item.piece_number})")

            if args.fec_json:
                fec_path = Path(args.fec_json).expanduser().resolve()
                if dry_run:
                    print(f"[DRY-RUN] Would write FEC-like JSON to: {fec_path}")
                else:
                    write_fec_json(conn, fec_path, ndjson=args.ndjson, attachment_lookup=attachment_lookup)
                    print(f"Wrote FEC-like JSON: {fec_path}")

            try:
                conn.commit()
            except Exception:
                pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    finally:
        if args.keep_db:
            print(f"Keeping temp DB: {temp_db}")
        else:
            print(f"Dropping temp DB: {temp_db}")
            try:
                safe_dropdb(pg_bin, env, args.host, args.port, args.user, args.admin_db, temp_db)
                print(f"Temp DB dropped: {temp_db}")
            except Exception as e:
                print(f"WARNING: failed to drop temp DB {temp_db}: {e}", file=sys.stderr)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
