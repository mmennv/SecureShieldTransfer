import csv
from pathlib import Path
from typing import Dict, List

from config import AUDIT_EXPORTS_DIR
from database import DatabaseManager

_db = DatabaseManager()


def log_action(action: str, file_path: str = '', result: str = 'success', recipient: str = '', details: Dict = None, actor: str = 'local_user'):
    _db.add_audit_log(actor=actor, action=action, file_path=file_path, recipient=recipient, result=result, details=details or {})


def get_recent_activity(limit: int = 10) -> List[Dict]:
    return _db.get_audit_logs(limit=limit)


def get_stats() -> Dict[str, int]:
    logs = _db.get_audit_logs(limit=5000)
    stats = {
        'encrypt_success': 0,
        'decrypt_success': 0,
        'dlp_block': 0,
        'shares_created': 0,
    }
    for row in logs:
        if row['action'] == 'encrypt_file' and row['result'] == 'success':
            stats['encrypt_success'] += 1
        elif row['action'] in ('decrypt_file', 'access_share') and row['result'] == 'success':
            stats['decrypt_success'] += 1
        elif row['action'] == 'dlp_scan' and row['result'] == 'blocked':
            stats['dlp_block'] += 1
        elif row['action'] == 'create_share' and row['result'] == 'success':
            stats['shares_created'] += 1
    return stats


def export_audit_csv() -> Path:
    path = AUDIT_EXPORTS_DIR / 'audit_export.csv'
    rows = _db.get_audit_logs(limit=5000)
    with path.open('w', newline='', encoding='utf-8') as handle:
        writer = csv.DictWriter(handle, fieldnames=['id', 'timestamp', 'actor', 'action', 'file_path', 'recipient', 'result', 'details'], extrasaction='ignore')
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
    return path
