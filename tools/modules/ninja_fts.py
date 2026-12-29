#!/usr/bin/env python3
# --- portable root bootstrap (NINJA_ROOT env or auto-detect) ---
import os as _os, sys as _sys
from pathlib import Path as _Path


def _ninja_root():
    _e = _os.environ.get("NINJA_ROOT")
    if _e:
        return _Path(_e).resolve()
    _p = _Path(__file__).resolve().parent
    while _p != _p.parent:
        if (_p / "common").is_dir() and (_p / "attack").is_dir():
            return _p
        _p = _p.parent
    return _Path(__file__).resolve().parent


ROOT = _ninja_root()
TOOLS_ROOT = str(ROOT)
if str(ROOT / "common") not in _sys.path:
    _sys.path.insert(0, str(ROOT / "common"))
_EG = _os.environ.get("NINJA_EGRESS")
if not _EG:
    _cand = ROOT.parent / "egress"
    _EG = str(_cand) if (_cand / "egress").is_dir() else EGRESS_ROOT + ""
EGRESS_ROOT = _EG
# --- end bootstrap ---
import argparse
import hashlib
import json
import sqlite3
from pathlib import Path

DB_DEFAULT = Path(TOOLS_ROOT + "/ninja_index.db")


def init_db(db_path: Path):
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS feed_items (
            dedup_key TEXT PRIMARY KEY,
            source_file TEXT NOT NULL,
            item_type TEXT NOT NULL,
            host TEXT NOT NULL,
            payload TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE VIRTUAL TABLE IF NOT EXISTS feed_fts USING fts5(
            dedup_key UNINDEXED,
            host,
            item_type,
            payload,
            tokenize='unicode61'
        )
        """
    )
    conn.commit()
    return conn


def index_file(conn, path: Path):
    inserted = 0
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        dedup = obj.get("dedup_key") or hashlib.sha256(line.encode("utf-8")).hexdigest()
        host = str(obj.get("host") or obj.get("target") or "")
        itype = str(obj.get("type") or "record")
        cur = conn.execute(
            "INSERT OR IGNORE INTO feed_items (dedup_key, source_file, item_type, host, payload) VALUES (?, ?, ?, ?, ?)",
            (dedup, str(path), itype, host, line),
        )
        if cur.rowcount:
            conn.execute(
                "INSERT INTO feed_fts (dedup_key, host, item_type, payload) VALUES (?, ?, ?, ?)",
                (dedup, host, itype, line),
            )
            inserted += 1
    conn.commit()
    return inserted


def main():
    ap = argparse.ArgumentParser(description="Ninja SQLite FTS5 feed indexer & search")
    ap.add_argument("--db", default=str(DB_DEFAULT))
    sub = ap.add_subparsers(dest="mode", required=True)

    p_idx = sub.add_parser("index")
    p_idx.add_argument("paths", nargs="+")

    p_q = sub.add_parser("query")
    p_q.add_argument("term")
    p_q.add_argument("--limit", type=int, default=20)

    args = ap.parse_args()
    conn = init_db(Path(args.db))

    if args.mode == "index":
        total = 0
        for p in args.paths:
            pp = Path(p)
            if pp.is_dir():
                for f in pp.rglob("ninja_feed.jsonl"):
                    total += index_file(conn, f)
            elif pp.exists():
                total += index_file(conn, pp)
        print(json.dumps({"status": "ok", "indexed": total, "db": args.db}))
    elif args.mode == "query":
        rows = conn.execute(
            "SELECT host, item_type, substr(payload, 1, 240) FROM feed_fts WHERE feed_fts MATCH ? LIMIT ?",
            (args.term, args.limit),
        ).fetchall()
        for host, itype, snippet in rows:
            print(f"[{itype}] {host}: {snippet}")


if __name__ == "__main__":
    main()
