import sqlite3
import json
from datetime import datetime
from security_scanner.config import Config

def get_db_connection():
    conn = sqlite3.connect(Config.DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_url TEXT NOT NULL,
            scan_date TEXT NOT NULL,
            security_score INTEGER NOT NULL,
            scan_status TEXT NOT NULL,
            findings_json TEXT NOT NULL,
            headers_json TEXT,
            ssl_json TEXT,
            cookies_json TEXT,
            basic_json TEXT,
            sensitive_json TEXT,
            secret_json TEXT,
            owasp_json TEXT,
            injection_json TEXT,
            js_findings_count INTEGER DEFAULT 0,
            summary_json TEXT
        )
    ''')
    conn.commit()
    conn.close()

def save_scan(target_url: str, security_score: int, scan_status: str, findings: list,
              headers: dict, ssl_info: dict, cookies: list, basic_info: dict,
              sensitive_data: dict, secret_data: dict, owasp_data: dict,
              injection_data: dict, js_findings_count: int, summary: dict) -> int:
    conn = get_db_connection()
    cursor = conn.cursor()
    scan_date = datetime.utcnow().isoformat()

    cursor.execute('''
        INSERT INTO scans (target_url, scan_date, security_score, scan_status, findings_json,
                          headers_json, ssl_json, cookies_json, basic_json, sensitive_json,
                          secret_json, owasp_json, injection_json, js_findings_count, summary_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        target_url,
        scan_date,
        security_score,
        scan_status,
        json.dumps(findings),
        json.dumps(headers),
        json.dumps(ssl_info),
        json.dumps(cookies),
        json.dumps(basic_info),
        json.dumps(sensitive_data),
        json.dumps(secret_data),
        json.dumps(owasp_data),
        json.dumps(injection_data),
        js_findings_count,
        json.dumps(summary)
    ))
    scan_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return scan_id

def get_scan_by_id(scan_id: int):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM scans WHERE id = ?', (scan_id,))
    row = cursor.fetchone()
    conn.close()
    if not row:
        return None

    scan = dict(row)
    for key in ['findings_json', 'headers_json', 'ssl_json', 'cookies_json',
                'basic_json', 'sensitive_json', 'secret_json', 'owasp_json',
                'injection_json', 'summary_json']:
        if scan.get(key):
            try:
                scan[key.replace('_json', '')] = json.loads(scan[key])
            except Exception:
                scan[key.replace('_json', '')] = {}
        else:
            scan[key.replace('_json', '')] = {}
    return scan

def get_recent_scans(limit: int = 20):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT id, target_url, scan_date, security_score, scan_status, summary_json FROM scans ORDER BY id DESC LIMIT ?', (limit,))
    rows = cursor.fetchall()
    conn.close()

    scans = []
    for row in rows:
        d = dict(row)
        if d.get('summary_json'):
            try:
                d['summary'] = json.loads(d['summary_json'])
            except Exception:
                d['summary'] = {}
        scans.append(d)
    return scans