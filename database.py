"""
Data storage helpers for website security scan reports.
Primary database: MySQL via mysql-connector-python with tables:
- scan_history: id, target_url, scan_time, score, high_count, med_count, low_count, info_count
- scan_findings: id, scan_id, check_name, status, severity, evidence, remediation
Graceful offline fallback: Local JSON storage (scans/ directory).
"""

from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
from typing import Any, cast
import uuid

logger = logging.getLogger(__name__)

try:
    import mysql.connector
    from mysql.connector import Error as MySQLError
except ImportError:
    mysql = None
    MySQLError = Exception

MYSQL_CONFIG = {
    "host": os.getenv("MYSQL_HOST", "localhost"),
    "port": int(os.getenv("MYSQL_PORT", 3306)),
    "user": os.getenv("MYSQL_USER", "root"),
    "password": os.getenv("MYSQL_PASSWORD", ""),
    "database": os.getenv("MYSQL_DATABASE", "security_analyzer"),
    "connection_timeout": 3,
}

JSON_STORAGE_DIR = Path("scans")
_tables_initialized = False


def _ensure_json_dir() -> Path:
    JSON_STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    return JSON_STORAGE_DIR


def get_mysql_connection() -> Any:
    """Create a MySQL connection and ensure the database and required tables exist."""
    global _tables_initialized
    if mysql is None:
        raise RuntimeError("mysql-connector-python is not installed")

    # Connect to MySQL server first (without database) to ensure DB exists
    server_config = {k: v for k, v in MYSQL_CONFIG.items() if k != "database"}
    conn = mysql.connector.connect(**server_config)
    cursor = conn.cursor()
    cursor.execute(f"CREATE DATABASE IF NOT EXISTS `{MYSQL_CONFIG['database']}`")
    cursor.close()
    conn.close()

    # Now connect to the database
    db_conn = mysql.connector.connect(**MYSQL_CONFIG)
    if not _tables_initialized:
        _init_tables(db_conn)
        _tables_initialized = True
    return db_conn


def _init_tables(conn) -> None:
    """Create scan_history and scan_findings tables."""
    cursor = conn.cursor()
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS scan_history (
            id INT AUTO_INCREMENT PRIMARY KEY,
            target_url VARCHAR(2048) NOT NULL,
            scan_time DATETIME NOT NULL,
            score INT NOT NULL,
            high_count INT NOT NULL DEFAULT 0,
            med_count INT NOT NULL DEFAULT 0,
            low_count INT NOT NULL DEFAULT 0,
            info_count INT NOT NULL DEFAULT 0,
            INDEX idx_scan_time (scan_time DESC)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        """
    )
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS scan_findings (
            id INT AUTO_INCREMENT PRIMARY KEY,
            scan_id INT NOT NULL,
            check_name VARCHAR(255) NOT NULL,
            status VARCHAR(64) NOT NULL,
            severity VARCHAR(32) NOT NULL,
            evidence TEXT,
            remediation TEXT,
            FOREIGN KEY (scan_id) REFERENCES scan_history(id) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
        """
    )
    conn.commit()
    cursor.close()


def _save_json(document: dict[str, Any]) -> str:
    """Fallback save to local JSON file when MySQL is unavailable."""
    _ensure_json_dir()
    doc_copy = dict(document)
    if isinstance(doc_copy.get("scanned_at"), datetime):
        doc_copy["scanned_at"] = doc_copy["scanned_at"].isoformat()
    doc_id = str(uuid.uuid4())[:8]
    doc_copy["_id"] = doc_id
    file_path = JSON_STORAGE_DIR / f"scan_{doc_id}.json"
    with open(file_path, "w", encoding="utf-8") as f:
        json.dump(doc_copy, f, indent=2, default=str)
    return doc_id


def save_scan_result(
    url: str,
    findings: list[dict[str, Any]],
    summary: dict[str, int] | None = None,
    security_score: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """
    Persist scan report to MySQL (tables: scan_history & scan_findings).
    Falls back gracefully to local JSON if MySQL is offline.
    Returns (inserted_id, backend_name) where backend_name is 'mysql' or 'json'.
    """
    summary_data = summary or _summarize_findings(findings)
    score_val = (security_score or {}).get("score", _compute_score_from_summary(summary_data))
    now_utc = datetime.now(timezone.utc)

    # 1. Attempt MySQL insertion
    try:
        conn = get_mysql_connection()
        cursor = conn.cursor()
        insert_history_query = """
            INSERT INTO scan_history
            (target_url, scan_time, score, high_count, med_count, low_count, info_count)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
        """
        cursor.execute(
            insert_history_query,
            (
                url,
                now_utc.strftime("%Y-%m-%d %H:%M:%S"),
                score_val,
                int(summary_data.get("High", 0)),
                int(summary_data.get("Medium", 0)),
                int(summary_data.get("Low", 0)),
                int(summary_data.get("Info", 0)),
            ),
        )
        scan_id = cursor.lastrowid

        insert_findings_query = """
            INSERT INTO scan_findings
            (scan_id, check_name, status, severity, evidence, remediation)
            VALUES (%s, %s, %s, %s, %s, %s)
        """
        findings_params = [
            (
                scan_id,
                f.get("check_name", "Check"),
                f.get("status", "Unknown"),
                f.get("severity", "Info"),
                str(f.get("evidence", "")),
                str(f.get("remediation", "")),
            )
            for f in findings
        ]
        cursor.executemany(insert_findings_query, findings_params)
        conn.commit()
        cursor.close()
        conn.close()
        return str(scan_id), "mysql"
    except Exception:
        # 2. Offline fallback to JSON
        doc = {
            "url": url,
            "scanned_at": now_utc,
            "findings": findings,
            "summary": summary_data,
            "security_score": security_score or {"score": score_val},
            "finding_count": len(findings),
        }
        doc_id = _save_json(doc)
        return doc_id, "json"


def _get_json_history(limit: int = 25, url: str | None = None) -> list[dict[str, Any]]:
    """Load scan history from JSON fallback files."""
    if not JSON_STORAGE_DIR.exists():
        return []

    history = []
    for p in sorted(JSON_STORAGE_DIR.glob("scan_*.json"), key=lambda x: x.stat().st_mtime, reverse=True):
        try:
            with open(p, "r", encoding="utf-8") as f:
                data = json.load(f)
            if url and data.get("url") != url:
                continue
            if isinstance(data.get("scanned_at"), str):
                try:
                    data["scanned_at"] = datetime.fromisoformat(data["scanned_at"])
                except Exception:
                    pass
            history.append(data)
            if len(history) >= limit:
                break
        except Exception:
            continue
    return history


def get_scan_history(limit: int = 25, url: str | None = None) -> list[dict[str, Any]]:
    """Retrieve past scan reports from MySQL, falling back to JSON storage."""
    try:
        conn = get_mysql_connection()
        try:
            cursor: Any = conn.cursor(dictionary=True)
        except (TypeError, AttributeError):
            cursor = conn.cursor()

        limit_val = max(1, limit)
        if url:
            cursor.execute(
                "SELECT * FROM scan_history WHERE target_url = %s ORDER BY scan_time DESC LIMIT %s",
                (url, limit_val),
            )
        else:
            cursor.execute(
                "SELECT * FROM scan_history ORDER BY scan_time DESC LIMIT %s",
                (limit_val,),
            )

        raw_rows = cursor.fetchall()
        column_names: list[str] = (
            [col[0] for col in cursor.description] if getattr(cursor, "description", None) else []
        )

        history: list[dict[str, Any]] = []
        for raw_row in raw_rows:
            r: dict[str, Any]
            if isinstance(raw_row, dict):
                r = raw_row
            elif isinstance(raw_row, (tuple, list)) and column_names:
                r = dict(zip(column_names, raw_row))
            else:
                continue

            scan_id_val = r.get("id")
            if scan_id_val is None:
                continue
            scan_id: int = int(scan_id_val)

            cursor.execute(
                "SELECT check_name, status, severity, evidence, remediation FROM scan_findings WHERE scan_id = %s",
                (scan_id,),
            )
            raw_findings = cursor.fetchall()
            findings_cols = (
                [col[0] for col in cursor.description]
                if getattr(cursor, "description", None)
                else ["check_name", "status", "severity", "evidence", "remediation"]
            )
            findings: list[dict[str, Any]] = []
            for f_row in raw_findings:
                if isinstance(f_row, dict):
                    findings.append(f_row)
                elif isinstance(f_row, (tuple, list)):
                    findings.append(dict(zip(findings_cols, f_row)))

            summary = {
                "High": int(r.get("high_count", 0)),
                "Medium": int(r.get("med_count", 0)),
                "Low": int(r.get("low_count", 0)),
                "Info": int(r.get("info_count", 0)),
            }
            history.append({
                "_id": str(r.get("id", scan_id)),
                "url": str(r.get("target_url", "")),
                "scanned_at": r.get("scan_time"),
                "summary": summary,
                "findings": findings,
                "finding_count": len(findings),
                "security_score": {"score": int(r.get("score", 100))},
            })

        cursor.close()
        conn.close()
        if history:
            return history
    except Exception as exc:
        logger.warning(
            "Could not retrieve scan history from MySQL (%s); falling back to local JSON storage",
            exc,
        )

    return _get_json_history(limit=limit, url=url)


def ping() -> bool:
    """Return True if MySQL server is reachable."""
    try:
        conn = get_mysql_connection()
        conn.close()
        return True
    except Exception:
        return False


def _summarize_findings(findings: list[dict[str, Any]]) -> dict[str, int]:
    """Count findings by severity (case-insensitive)."""
    counts = {"High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for item in findings:
        severity = str(item.get("severity", "Info")).title()
        if severity in counts:
            counts[severity] += 1
        else:
            counts["Info"] += 1
    return counts


def _compute_score_from_summary(summary: dict[str, int]) -> int:
    high = int(summary.get("High", 0))
    med = int(summary.get("Medium", 0))
    low = int(summary.get("Low", 0))
    deduction = (high * 25) + (med * 10) + (low * 5)
    return max(0, min(100, 100 - deduction))
