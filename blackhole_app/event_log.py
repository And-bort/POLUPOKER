# -*- coding: utf-8 -*-
"""
event_log.py — структурированный журнал EventLogger (п. 3.13, табл. 4 приложения):
id, timestamp с часовым поясом, event_type, source, object_type/object_ref, result,
severity, details (JSON), request_id, user_action. Короткие транзакции SQLite;
при отказе основного журнала — резервный файл (аналог журнала ОС, п. 3.16).
Содержимое файлов и полные пакеты не сохраняются (п. 3.13, 3.17).
"""
import json, sqlite3
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS event_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL, source TEXT NOT NULL, object_type TEXT,
    object_ref TEXT, result TEXT, severity TEXT NOT NULL DEFAULT 'info',
    details TEXT, request_id TEXT, user_action TEXT);
"""

class EventLogger:
    def __init__(self, db_path: str):
        self.db_path = db_path; self.fallback_path = db_path + '.fallback.log'
        self.available = False
        try:
            con = sqlite3.connect(db_path); con.executescript(SCHEMA); con.commit(); con.close()
            self.available = True
        except sqlite3.Error: self.available = False

    def log(self, event_type, source, object_type='', object_ref='', result='',
            severity='info', details=None, request_id=None, user_action=None) -> bool:
        ts = datetime.now(timezone.utc).isoformat()
        if self.available:
            try:
                con = sqlite3.connect(self.db_path)
                con.execute("INSERT INTO event_log (timestamp,event_type,source,object_type,"
                            "object_ref,result,severity,details,request_id,user_action) "
                            "VALUES (?,?,?,?,?,?,?,?,?,?)",
                            (ts, event_type, source, object_type, object_ref, result, severity,
                             json.dumps(details or {}, ensure_ascii=False), request_id, user_action))
                con.commit(); con.close(); return True
            except sqlite3.Error: self.available = False
        try:
            with open(self.fallback_path, 'a', encoding='utf-8') as f:
                f.write(json.dumps({'timestamp': ts, 'event_type': event_type, 'source': source,
                                    'object_ref': object_ref, 'result': result,
                                    'severity': severity}, ensure_ascii=False) + '\n')
            return True
        except OSError: return False    # оба журнала недоступны (п. 3.16)

    def query(self, limit: int = 200):
        if not self.available: return []
        try:
            con = sqlite3.connect(self.db_path); con.row_factory = sqlite3.Row
            rows = [dict(r) for r in con.execute(
                "SELECT * FROM event_log ORDER BY id DESC LIMIT ?", (limit,))]
            con.close(); return rows
        except sqlite3.Error: return []
