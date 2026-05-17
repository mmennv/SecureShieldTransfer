import shutil
from pathlib import Path
from typing import Dict, Optional, Tuple

from config import SHARES_DIR
from database import DatabaseManager
from utils import expiration_from_minutes, generate_token, is_expired, read_json, utc_now_iso, write_json

_db = DatabaseManager()


class ShareError(Exception):
    pass


def create_share(file_path: str, recipient: str, expires_minutes: int) -> Dict:
    source = Path(file_path)
    if not source.exists():
        raise ShareError('Encrypted file not found.')
    token = generate_token(8)
    bundle_dir = SHARES_DIR / token
    bundle_dir.mkdir(parents=True, exist_ok=True)
    copied_encrypted = bundle_dir / source.name
    shutil.copy2(source, copied_encrypted)

    expires_at = expiration_from_minutes(int(expires_minutes))
    manifest = {
        'token': token,
        'recipient': recipient,
        'created_at': utc_now_iso(),
        'expires_at': expires_at,
        'status': 'active',
        'encrypted_file': copied_encrypted.name,
    }
    manifest_path = bundle_dir / 'manifest.share.json'
    write_json(manifest_path, manifest)

    _db.add_share(
        token=token,
        bundle_dir=str(bundle_dir.resolve()),
        manifest_path=str(manifest_path.resolve()),
        encrypted_file_path=str(copied_encrypted.resolve()),
        recipient=recipient,
        expires_at=expires_at,
        status='active',
        metadata={'encrypted_file': copied_encrypted.name},
    )
    return {
        'share_id': token,
        'bundle_dir': str(bundle_dir.resolve()),
        'manifest_path': str(manifest_path.resolve()),
        'encrypted_file_path': str(copied_encrypted.resolve()),
        'recipient': recipient,
        'expires_at': expires_at,
    }


def validate_manifest(manifest_path: str) -> Dict:
    manifest = read_json(Path(manifest_path))
    if is_expired(manifest['expires_at']):
        manifest['status'] = 'expired'
        _db.update_share_status(manifest['token'], 'expired')
        write_json(Path(manifest_path), manifest)
    return manifest


def resolve_share(token: Optional[str] = None, manifest_path: Optional[str] = None) -> Tuple[Optional[Dict], str]:
    manifest = None
    if manifest_path:
        path = Path(manifest_path)
        if not path.exists():
            return None, 'Manifest file not found.'
        manifest = read_json(path)
        bundle_dir = path.parent
    elif token:
        db_row = _db.get_share_by_token(token)
        if not db_row:
            return None, 'Share not found.'
        manifest = read_json(Path(db_row['manifest_path']))
        bundle_dir = Path(db_row['bundle_dir'])
    else:
        return None, 'No share reference provided.'

    if is_expired(manifest['expires_at']):
        manifest['status'] = 'expired'
        _db.update_share_status(manifest['token'], 'expired')
        if manifest_path:
            write_json(Path(manifest_path), manifest)
        else:
            write_json(bundle_dir / 'manifest.share.json', manifest)
        return None, 'Share expired.'

    if manifest.get('status') == 'used':
        return None, 'Share already used.'

    encrypted_path = bundle_dir / manifest['encrypted_file']
    if not encrypted_path.exists():
        return None, 'Encrypted file in share bundle is missing.'

    return {
        'token': manifest['token'],
        'recipient': manifest.get('recipient', ''),
        'manifest_path': str((bundle_dir / 'manifest.share.json').resolve()),
        'encrypted_file_path': str(encrypted_path.resolve()),
    }, 'OK'


def mark_share_used(token: str, manifest_path: str):
    path = Path(manifest_path)
    manifest = read_json(path)
    manifest['status'] = 'used'
    write_json(path, manifest)
    _db.update_share_status(token, 'used')
