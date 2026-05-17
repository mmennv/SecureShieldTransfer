import json
import re
import secrets
from datetime import datetime, timedelta
from pathlib import Path
from typing import List


def ensure_directories(*paths: Path):
    for path in paths:
        path.mkdir(parents=True, exist_ok=True)


def parse_recipients(raw: str) -> List[str]:
    if not raw:
        return []
    return [item.strip() for item in re.split(r'[;,]+', raw) if item.strip()]


def recipient_domain(email: str) -> str:
    if '@' not in email:
        return ''
    return email.rsplit('@', 1)[1].lower().strip()


def utc_now() -> datetime:
    return datetime.utcnow()


def utc_now_iso() -> str:
    return utc_now().replace(microsecond=0).isoformat() + 'Z'


def expiration_from_minutes(minutes: int) -> str:
    return (utc_now() + timedelta(minutes=minutes)).replace(microsecond=0).isoformat() + 'Z'


def is_expired(iso_datetime: str) -> bool:
    dt = datetime.fromisoformat(iso_datetime.replace('Z', ''))
    return utc_now() > dt


def generate_token(length: int = 16) -> str:
    return secrets.token_urlsafe(length)


def write_json(path: Path, payload: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding='utf-8')


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding='utf-8'))
