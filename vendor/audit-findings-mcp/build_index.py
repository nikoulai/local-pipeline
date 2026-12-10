"""Download the audit-findings dataset and build a SQLite FTS5 index (findings.db)."""
import re
import sqlite3
from pathlib import Path

import pandas as pd

SRC = "hf://datasets/Zaevlad/audit-findings-dataset/data/train-00000-of-00001.parquet"
DB = Path(__file__).with_name("findings.db")


def clean_title(t: str) -> str:
    # Drop researcher attribution ("Submitted by X, also found by Y ...")
    return re.sub(r"\s*Submitted by .*$", "", t or "").strip()


def main() -> None:
    df = pd.read_parquet(SRC)
    df["bug_title"] = df["bug_title"].map(clean_title)
    for col in ("bug_desc", "bug_poc", "bug_rec", "bug_full"):
        df[col] = df[col].fillna("")
    df.loc[df["bug_poc"].str.strip().str.lower() == "no poc", "bug_poc"] = ""
    before = len(df)
    df = df[df["bug_desc"].str.len() >= 50]
    df = df.drop_duplicates(subset=["bug_desc"])
    print(f"{before} rows -> {len(df)} after dedupe/filter")

    DB.unlink(missing_ok=True)
    con = sqlite3.connect(DB)
    con.executescript(
        """
        CREATE TABLE findings(
            id INTEGER PRIMARY KEY, title TEXT, severity TEXT, severity_raw TEXT,
            weight REAL, description TEXT, poc TEXT, recommendation TEXT, summary TEXT);
        CREATE VIRTUAL TABLE findings_fts USING fts5(
            title, description, recommendation, summary,
            content='findings', content_rowid='id', tokenize='porter unicode61');
        """
    )
    con.executemany(
        "INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?)",
        (
            (int(r.id), r.bug_title, r.bug_sev, r.bug_sev_raw, float(r.bug_weight or 0),
             r.bug_desc, r.bug_poc, r.bug_rec, r.bug_full)
            for r in df.itertuples()
        ),
    )
    con.execute("INSERT INTO findings_fts(findings_fts) VALUES('rebuild')")
    con.commit()
    con.execute("VACUUM")
    con.close()
    print(f"wrote {DB} ({DB.stat().st_size / 1e6:.0f} MB)")


if __name__ == "__main__":
    main()
