import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path


class Database:
    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.init()

    def connect(self):
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        return connection

    def init(self):
        with self.connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    url TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    scanned_at TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    verdict TEXT NOT NULL,
                    evidence TEXT NOT NULL,
                    model_version TEXT,
                    detection_coverage TEXT NOT NULL,
                    full_report TEXT NOT NULL
                )
            """)
            db.execute("CREATE INDEX IF NOT EXISTS idx_scans_scanned_at ON scans(scanned_at)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_scans_verdict ON scans(verdict)")

    def save_scan(self, report: dict):
        with self.connect() as db:
            db.execute(
                "INSERT INTO scans (id,url,hostname,scanned_at,risk_score,verdict,evidence,model_version,detection_coverage,full_report) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    report["id"], report["url"], report["hostname"], report["scanned_at"], report["risk_score"],
                    report["verdict"], json.dumps(report["evidence"]), report["model"]["model_version"],
                    json.dumps(report["detection_coverage"]), json.dumps(report),
                ),
            )

    def list_scans(self, search: str = "", verdict: str = "", limit: int = 500):
        query = "SELECT * FROM scans WHERE 1=1"
        params = []
        if search:
            escaped_search = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            query += " AND (hostname LIKE ? ESCAPE char(92) OR url LIKE ? ESCAPE char(92))"
            params.extend([f"%{escaped_search}%", f"%{escaped_search}%"])
        if verdict:
            query += " AND verdict = ?"
            params.append(verdict)
        query += " ORDER BY scanned_at DESC LIMIT ?"
        params.append(limit)
        with self.connect() as db:
            rows = db.execute(query, params).fetchall()
        return [json.loads(row["full_report"]) for row in rows]

    def get_scan(self, scan_id: str):
        with self.connect() as db:
            row = db.execute("SELECT full_report FROM scans WHERE id=?", (scan_id,)).fetchone()
        return json.loads(row["full_report"]) if row else None

    def delete_scan(self, scan_id: str):
        with self.connect() as db:
            cursor = db.execute("DELETE FROM scans WHERE id=?", (scan_id,))
        return cursor.rowcount > 0

    def clear(self):
        with self.connect() as db:
            db.execute("DELETE FROM scans")

    def statistics(self):
        with self.connect() as db:
            total = db.execute("SELECT COUNT(*) AS n FROM scans").fetchone()["n"]
            counts = {row["verdict"]: row["n"] for row in db.execute("SELECT verdict, COUNT(*) AS n FROM scans GROUP BY verdict").fetchall()}
            trend = db.execute("SELECT substr(scanned_at,1,10) AS day, verdict, COUNT(*) AS n FROM scans GROUP BY day, verdict ORDER BY day DESC LIMIT 21").fetchall()
        trend_by_day = {}
        for row in trend:
            trend_by_day.setdefault(row["day"], {"day": row["day"][:10], "low": 0, "moderate": 0, "suspicious": 0, "high": 0, "critical": 0})
            trend_by_day[row["day"]][row["verdict"]] = row["n"]
        return {
            "total_scans": total,
            "low_risk": counts.get("low", 0),
            "moderate_risk": counts.get("moderate", 0),
            "suspicious": counts.get("suspicious", 0),
            "high_risk": counts.get("high", 0),
            "critical_risk": counts.get("critical", 0),
            "trend": list(reversed(list(trend_by_day.values())))[:7],
        }
