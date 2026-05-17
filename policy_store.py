from database import DatabaseManager

_db = DatabaseManager()


def load_policies():
    return _db.get_policies()


def add_policy(policy: dict):
    _db.add_policy(
        name=policy.get('name', 'New Policy'),
        rule_type=policy.get('rule_type', 'pattern'),
        pattern=policy.get('pattern', ''),
        action=policy.get('action', 'warn_any'),
        description=policy.get('description', ''),
        is_enabled=bool(policy.get('is_enabled', True)),
    )


def delete_policy(policy_id: int):
    _db.delete_policy(policy_id)


def update_policy_status(policy_id: int, enabled: bool):
    _db.update_policy_status(policy_id, enabled)
