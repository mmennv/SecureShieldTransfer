import base64
import hashlib
import json
from pathlib import Path
from typing import Dict, Optional

from config import MAGIC, PACKAGE_EXTENSION, VERSION

SALT_SIZE = 16
KEY_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16
HEADER_PREFIX_SIZE = 4

try:
    from Crypto.Cipher import AES as _CryptoAES  # type: ignore
    from Crypto.Protocol.KDF import scrypt as _crypto_scrypt  # type: ignore
    _BACKEND = 'pycryptodome'
except Exception:  # pragma: no cover
    _CryptoAES = None
    _crypto_scrypt = None
    _BACKEND = 'cryptography'
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt  # type: ignore
    from cryptography.hazmat.backends import default_backend  # type: ignore


class CryptoError(Exception):
    pass


def check_password_strength(password: str):
    if len(password) < 8:
        return False, 'Password must be at least 8 characters.'
    return True, 'Password looks acceptable.'


def _derive_key(password: str, salt: bytes) -> bytes:
    if _BACKEND == 'pycryptodome':
        return _crypto_scrypt(password.encode('utf-8'), salt, KEY_SIZE, N=2**14, r=8, p=1)
    kdf = Scrypt(salt=salt, length=KEY_SIZE, n=2**14, r=8, p=1, backend=default_backend())
    return kdf.derive(password.encode('utf-8'))


def _encrypt_aes_gcm(key: bytes, nonce: bytes, plaintext: bytes):
    if _BACKEND == 'pycryptodome':
        cipher = _CryptoAES.new(key, _CryptoAES.MODE_GCM, nonce=nonce)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext)
        return ciphertext, tag
    aesgcm = AESGCM(key)
    combined = aesgcm.encrypt(nonce, plaintext, None)
    return combined[:-TAG_SIZE], combined[-TAG_SIZE:]


def _decrypt_aes_gcm(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    if _BACKEND == 'pycryptodome':
        cipher = _CryptoAES.new(key, _CryptoAES.MODE_GCM, nonce=nonce)
        return cipher.decrypt_and_verify(ciphertext, tag)
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext + tag, None)


def encrypt_file(input_file: str, password: str, output_file: Optional[str] = None) -> Dict:
    source = Path(input_file)
    if not source.exists():
        raise CryptoError('Input file not found.')

    import os
    salt = os.urandom(SALT_SIZE)
    key = _derive_key(password, salt)
    nonce = os.urandom(NONCE_SIZE)
    plaintext = source.read_bytes()
    ciphertext, tag = _encrypt_aes_gcm(key, nonce, plaintext)

    header = {
        'version': VERSION,
        'backend': _BACKEND,
        'original_name': source.name,
        'original_suffix': source.suffix,
        'salt': base64.b64encode(salt).decode('utf-8'),
        'nonce': base64.b64encode(nonce).decode('utf-8'),
        'tag': base64.b64encode(tag).decode('utf-8'),
        'sha256': hashlib.sha256(plaintext).hexdigest(),
    }

    header_bytes = json.dumps(header).encode('utf-8')
    package = MAGIC + len(header_bytes).to_bytes(HEADER_PREFIX_SIZE, 'big') + header_bytes + ciphertext

    output_path = Path(output_file) if output_file else source.with_name(source.name + PACKAGE_EXTENSION)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(package)
    return {'output_path': str(output_path), 'header': header}


def inspect_package(input_file: str) -> Dict:
    raw = Path(input_file).read_bytes()
    if raw[:4] != MAGIC:
        raise CryptoError('Invalid encrypted package format.')
    header_len = int.from_bytes(raw[4:8], 'big')
    return json.loads(raw[8:8 + header_len].decode('utf-8'))


def decrypt_file(input_file: str, password: str, output_file: Optional[str] = None) -> Dict:
    source = Path(input_file)
    raw = source.read_bytes()
    if raw[:4] != MAGIC:
        raise CryptoError('Invalid encrypted package format.')

    header_len = int.from_bytes(raw[4:8], 'big')
    header = json.loads(raw[8:8 + header_len].decode('utf-8'))
    ciphertext = raw[8 + header_len:]

    salt = base64.b64decode(header['salt'])
    nonce = base64.b64decode(header['nonce'])
    tag = base64.b64decode(header['tag'])
    key = _derive_key(password, salt)

    try:
        plaintext = _decrypt_aes_gcm(key, nonce, ciphertext, tag)
    except Exception as exc:
        raise CryptoError('Wrong password or tampered encrypted file.') from exc

    if hashlib.sha256(plaintext).hexdigest() != header['sha256']:
        raise CryptoError('Integrity check failed.')

    output_path = Path(output_file) if output_file else source.with_name(header.get('original_name', source.stem))
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(plaintext)
    return {'output_path': str(output_path), 'header': header}
