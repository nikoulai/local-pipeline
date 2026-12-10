"""MCP server: full-text search over ~23k smart-contract audit findings."""
import re
import sqlite3
from pathlib import Path

from mcp.server.mcpserver import MCPServer

DB = Path(__file__).with_name("findings.db")
SEVERITIES = {"Critical", "High", "Medium", "Low", "Informational", "Gas Optimization", "Other", "Unknown"}

mcp = MCPServer("audit-findings")


def _con() -> sqlite3.Connection:
    con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    return con


def _fts_query(query: str, match_all: bool) -> str:
    terms = re.findall(r"[A-Za-z0-9_]+", query)
    if not terms:
        raise ValueError("query has no searchable terms")
    return (" AND " if match_all else " OR ").join(f'"{t}"' for t in terms)


@mcp.tool()
def search_findings(
    query: str,
    severities: list[str] | None = None,
    limit: int = 10,
    match_all: bool = False,
) -> list[dict]:
    """Search past smart-contract audit findings (Code4rena/Sherlock/firm reports, ~23k rows).

    Ranked by BM25 over title, description, recommendation and summary. Use concrete
    keywords (function names, mechanisms, token types), e.g. "fee-on-transfer deposit
    balance before after" or "stale reward accumulator rate change".

    Args:
        query: keywords; punctuation is ignored.
        severities: optional filter, e.g. ["Critical", "High", "Medium"].
        limit: max results (1-50).
        match_all: require every keyword (AND) instead of any (OR, ranked).
    """
    limit = max(1, min(limit, 50))
    sql = """
        SELECT f.id, f.title, f.severity,
               snippet(findings_fts, 1, '**', '**', ' … ', 40) AS snippet
        FROM findings_fts JOIN findings f ON f.id = findings_fts.rowid
        WHERE findings_fts MATCH ?"""
    params: list = [_fts_query(query, match_all)]
    if severities:
        sev = [s for s in severities if s in SEVERITIES]
        if sev:
            sql += f" AND f.severity IN ({','.join('?' * len(sev))})"
            params += sev
    sql += " ORDER BY bm25(findings_fts, 5.0, 1.0, 0.5, 1.0) LIMIT ?"
    params.append(limit)
    with _con() as con:
        return [dict(r) for r in con.execute(sql, params)]


@mcp.tool()
def get_finding(id: int, include_poc: bool = False) -> dict:
    """Get one finding in full: description, recommendation, severity (and PoC if requested)."""
    with _con() as con:
        row = con.execute("SELECT * FROM findings WHERE id = ?", (id,)).fetchone()
    if row is None:
        raise ValueError(f"no finding with id {id}")
    out = dict(row)
    out.pop("summary", None)
    if not include_poc:
        out["poc"] = "(omitted; call with include_poc=true)" if out["poc"] else ""
    elif len(out["poc"]) > 12000:
        out["poc"] = out["poc"][:12000] + "\n… (truncated)"
    return out


@mcp.tool()
def severity_stats(query: str) -> dict:
    """Severity distribution of findings matching the keywords (useful for calibrating severity)."""
    sql = """SELECT f.severity, COUNT(*) FROM findings_fts JOIN findings f ON f.id = findings_fts.rowid
             WHERE findings_fts MATCH ? GROUP BY f.severity ORDER BY 2 DESC"""
    with _con() as con:
        return dict(con.execute(sql, (_fts_query(query, True),)).fetchall())


if __name__ == "__main__":
    mcp.run()
