import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional

from config import AUDIT_EXPORTS_DIR, DATA_DIR, DB_PATH, DEFAULT_POLICIES, EXPORTS_DIR, SHARES_DIR
from utils import ensure_directories, utc_now_iso


class DatabaseManager:
    def __init__(self, db_path: Path = DB_PATH):
        self.db_path = Path(db_path)
        ensure_directories(DATA_DIR, SHARES_DIR, EXPORTS_DIR, AUDIT_EXPORTS_DIR)
        self._initialize()

    @contextmanager
    def connect(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _initialize(self):
        with self.connect() as conn:
            cursor = conn.cursor()
            cursor.executescript(
                '''
                CREATE TABLE IF NOT EXISTS policies (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    rule_type TEXT NOT NULL,
                    pattern TEXT NOT NULL,
                    action TEXT NOT NULL,
                    description TEXT,
                    is_enabled INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    file_path TEXT,
                    recipient TEXT,
                    result TEXT NOT NULL,
                    details TEXT
                );

                CREATE TABLE IF NOT EXISTS shares (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    token TEXT NOT NULL UNIQUE,
                    bundle_dir TEXT NOT NULL,
                    manifest_path TEXT NOT NULL,
                    encrypted_file_path TEXT NOT NULL,
                    recipient TEXT,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    metadata_json TEXT
                );
                '''
            )
            count = cursor.execute('SELECT COUNT(*) AS count FROM policies').fetchone()['count']
            if count == 0:
                now = utc_now_iso()
                for policy in DEFAULT_POLICIES:
                    cursor.execute(
                        '''
                        INSERT INTO policies (name, rule_type, pattern, action, description, is_enabled, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        ''',
                        (
                            policy['name'],
                            policy['rule_type'],
                            policy['pattern'],
                            policy['action'],
                            policy.get('description', ''),
                            int(policy.get('is_enabled', 1)),
                            now,
                        ),
                    )

    def get_policies(self) -> List[Dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute('SELECT * FROM policies ORDER BY id').fetchall()
            return [dict(row) for row in rows]

    def add_policy(self, name: str, rule_type: str, pattern: str, action: str, description: str, is_enabled: bool):
        with self.connect() as conn:
            conn.execute(
                '''
                INSERT INTO policies (name, rule_type, pattern, action, description, is_enabled, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ''',
                (name, rule_type, pattern, action, description, int(is_enabled), utc_now_iso()),
            )

    def update_policy_status(self, policy_id: int, enabled: bool):
        with self.connect() as conn:
            conn.execute('UPDATE policies SET is_enabled = ? WHERE id = ?', (int(enabled), policy_id))

    def delete_policy(self, policy_id: int):
        with self.connect() as conn:
            conn.execute('DELETE FROM policies WHERE id = ?', (policy_id,))

    def add_audit_log(
        self,
        actor: str,
        action: str,
        result: str,
        file_path: Optional[str] = None,
        recipient: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ):
        with self.connect() as conn:
            conn.execute(
                '''
                INSERT INTO audit_logs (timestamp, actor, action, file_path, recipient, result, details)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ''',
                (
                    utc_now_iso(),
                    actor,
                    action,
                    file_path,
                    recipient,
                    result,
                    json.dumps(details or {}, ensure_ascii=False),
                ),
            )

    def get_audit_logs(self, limit: int = 500) -> List[Dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute('SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT ?', (limit,)).fetchall()
            items = []
            for row in rows:
                item = dict(row)
                try:
                    item['details'] = json.loads(item['details']) if item['details'] else {}
                except json.JSONDecodeError:
                    item['details'] = {'raw': item['details']}
                items.append(item)
            return items

    def add_share(self, token: str, bundle_dir: str, manifest_path: str, encrypted_file_path: str, recipient: str, expires_at: str, status: str, metadata: Dict[str, Any]):
        with self.connect() as conn:
            conn.execute(
                '''
                INSERT INTO shares (token, bundle_dir, manifest_path, encrypted_file_path, recipient, created_at, expires_at, status, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''',
                (token, bundle_dir, manifest_path, encrypted_file_path, recipient, utc_now_iso(), expires_at, status, json.dumps(metadata, ensure_ascii=False)),
            )

    def get_shares(self) -> List[Dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute('SELECT * FROM shares ORDER BY created_at DESC').fetchall()
            result = []
            for row in rows:
                item = dict(row)
                try:
                    item['metadata_json'] = json.loads(item['metadata_json']) if item['metadata_json'] else {}
                except json.JSONDecodeError:
                    item['metadata_json'] = {}
                result.append(item)
            return result

    def get_share_by_token(self, token: str) -> Optional[Dict[str, Any]]:
        with self.connect() as conn:
            row = conn.execute('SELECT * FROM shares WHERE token = ?', (token,)).fetchone()
            if not row:
                return None
            item = dict(row)
            try:
                item['metadata_json'] = json.loads(item['metadata_json']) if item['metadata_json'] else {}
            except json.JSONDecodeError:
                item['metadata_json'] = {}
            return item

    def update_share_status(self, token: str, status: str):
        with self.connect() as conn:
            conn.execute('UPDATE shares SET status = ? WHERE token = ?', (status, token))
