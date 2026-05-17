from pathlib import Path

APP_NAME = 'SecureShield Transfer'
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / 'data'
DB_PATH = DATA_DIR / 'secureshield.db'
SHARES_DIR = DATA_DIR / 'shares'
EXPORTS_DIR = DATA_DIR / 'exports'
AUDIT_EXPORTS_DIR = DATA_DIR / 'audit_exports'
MAX_SCAN_BYTES = 1024 * 1024
TEXT_EXTENSIONS = {'.txt', '.csv', '.json', '.xml', '.yaml', '.yml', '.md', '.log', '.ini', '.cfg'}
INTERNAL_DOMAINS = {'company.local', 'corp.local', 'internal.local'}
MAGIC = b'SST1'
VERSION = 1
PACKAGE_EXTENSION = '.enc'

DEFAULT_POLICIES = [
    {
        'name': 'Block credential files externally',
        'rule_type': 'file_type',
        'pattern': '.pem,.key,.p12,.pfx,.env,.kdbx,.db,.sql',
        'action': 'block_external',
        'description': 'Sensitive credential or database files cannot be sent to external recipients.',
        'is_enabled': 1,
    },
    {
        'name': 'Warn on business documents externally',
        'rule_type': 'file_type',
        'pattern': '.pdf,.doc,.docx,.xls,.xlsx,.ppt,.pptx',
        'action': 'warn_external',
        'description': 'Office documents sent externally should be reviewed before encryption or sharing.',
        'is_enabled': 1,
    },
    {
        'name': 'Confidential keywords',
        'rule_type': 'keyword',
        'pattern': 'confidential,secret,private,salary,nda,restricted',
        'action': 'block_external',
        'description': 'Blocks sensitive business keywords when external recipients are present.',
        'is_enabled': 1,
    },
    {
        'name': 'Credit card like numbers',
        'rule_type': 'pattern',
        'pattern': r'\b(?:\d[ -]*?){13,16}\b',
        'action': 'block_any',
        'description': 'Potential payment card data.',
        'is_enabled': 1,
    },
    {
        'name': 'National ID like numbers',
        'rule_type': 'pattern',
        'pattern': r'\b\d{14}\b',
        'action': 'warn_any',
        'description': 'Potential national identifier.',
        'is_enabled': 1,
    },
]


AI_SENSITIVITY_WEIGHTS = {
    'confidential': 3,
    'secret': 3,
    'private': 2,
    'salary': 3,
    'passport': 4,
    'bank account': 4,
    'banking': 2,
    'swift': 3,
    'iban': 3,
    'cvv': 4,
    'credit card': 4,
    'customer list': 3,
    'source code': 2,
    'api key': 4,
    'private key': 5,
    'token': 2,
    'credential': 4,
    'password': 3,
    'internal use only': 3,
    'do not share': 3,
    'nda': 2,
    'restricted': 3,
}

AI_HIGH_RISK_EXTENSIONS = {'.env', '.pem', '.key', '.p12', '.pfx', '.kdbx', '.db', '.sql', '.pst', '.bak'}
AI_MEDIUM_RISK_EXTENSIONS = {'.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.csv'}
