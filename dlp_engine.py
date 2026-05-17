import re
from pathlib import Path
from typing import Dict, List

from config import (
    AI_HIGH_RISK_EXTENSIONS,
    AI_MEDIUM_RISK_EXTENSIONS,
    AI_SENSITIVITY_WEIGHTS,
    INTERNAL_DOMAINS,
    MAX_SCAN_BYTES,
)
from policy_store import load_policies
from utils import parse_recipients, recipient_domain


class DLPEngine:
    def scan_file(self, file_path: str, recipient_raw: str = '') -> Dict:
        path = Path(file_path)
        recipients = parse_recipients(recipient_raw)
        external_recipients = [r for r in recipients if recipient_domain(r) not in INTERNAL_DOMAINS]
        has_external = len(external_recipients) > 0

        try:
            raw = path.read_bytes()[:MAX_SCAN_BYTES]
            content = raw.decode('utf-8', errors='ignore')
        except Exception:
            content = ''

        lower_content = content.lower()
        matched_rules: List[Dict] = []
        blocked = False
        warned = False

        for policy in load_policies():
            if not int(policy.get('is_enabled', 1)):
                continue
            rule_type = policy.get('rule_type', '')
            pattern = policy.get('pattern', '')
            action = policy.get('action', 'warn_any')
            matched = False
            excerpt = None

            if rule_type == 'file_type':
                extensions = [ext.strip().lower() for ext in pattern.split(',') if ext.strip()]
                matched = path.suffix.lower() in extensions
            elif rule_type == 'keyword':
                for keyword in [k.strip().lower() for k in pattern.split(',') if k.strip()]:
                    if keyword in lower_content:
                        matched = True
                        excerpt = keyword
                        break
            elif rule_type == 'pattern':
                try:
                    regex = re.search(pattern, content)
                    if regex:
                        matched = True
                        excerpt = regex.group(0)[:100]
                except re.error:
                    matched = False

            if not matched:
                continue

            applies = (
                action.endswith('_any') or
                (action.endswith('_external') and has_external)
            )
            if not applies:
                continue

            entry = {
                'policy_id': policy.get('id'),
                'name': policy.get('name', 'Policy'),
                'rule_type': rule_type,
                'action': action,
                'excerpt': excerpt,
                'description': policy.get('description', ''),
            }
            matched_rules.append(entry)
            if action.startswith('block'):
                blocked = True
            elif action.startswith('warn'):
                warned = True

        ai_assessment = self._compute_ai_assessment(
            path=path,
            content=lower_content,
            recipients=recipients,
            external_recipients=external_recipients,
            matched_rules=matched_rules,
        )

        return {
            'allowed': not blocked,
            'warning': warned,
            'external_recipients': external_recipients,
            'recipients': recipients,
            'matched_rules': matched_rules,
            'ai_assessment': ai_assessment,
        }

    def _compute_ai_assessment(
        self,
        path: Path,
        content: str,
        recipients: List[str],
        external_recipients: List[str],
        matched_rules: List[Dict],
    ) -> Dict:
        score = 0
        reasons: List[str] = []
        triggered_signals: List[Dict] = []

        if external_recipients:
            score += 1
            reasons.append(f'External sharing detected ({len(external_recipients)} recipient(s)).')
            triggered_signals.append({'signal': 'external_recipient', 'weight': 1})

        suffix = path.suffix.lower()
        if suffix in AI_HIGH_RISK_EXTENSIONS:
            score += 4
            reasons.append(f'High-risk file extension detected: {suffix}')
            triggered_signals.append({'signal': 'high_risk_extension', 'weight': 4, 'value': suffix})
        elif suffix in AI_MEDIUM_RISK_EXTENSIONS:
            score += 2
            reasons.append(f'Business document extension detected: {suffix}')
            triggered_signals.append({'signal': 'medium_risk_extension', 'weight': 2, 'value': suffix})

        content_hits = []
        for phrase, weight in AI_SENSITIVITY_WEIGHTS.items():
            if phrase in content:
                score += weight
                content_hits.append({'phrase': phrase, 'weight': weight})
        if content_hits:
            content_hits = sorted(content_hits, key=lambda item: item['weight'], reverse=True)
            top_hits = content_hits[:4]
            reasons.append('Sensitive terms detected: ' + ', '.join(f"{item['phrase']} (+{item['weight']})" for item in top_hits))
            triggered_signals.extend({'signal': 'sensitive_term', **item} for item in top_hits)

        if re.search(r'\b(?:\d[ -]*?){13,16}\b', content):
            score += 5
            reasons.append('Number pattern similar to payment card data detected.')
            triggered_signals.append({'signal': 'payment_card_pattern', 'weight': 5})
        if re.search(r'\b\d{14}\b', content):
            score += 2
            reasons.append('14-digit identifier pattern detected.')
            triggered_signals.append({'signal': 'national_id_pattern', 'weight': 2})
        if '-----begin' in content and 'private key' in content:
            score += 6
            reasons.append('Private-key block signature detected.')
            triggered_signals.append({'signal': 'private_key_block', 'weight': 6})

        for rule in matched_rules:
            if str(rule.get('action', '')).startswith('block'):
                score += 4
                triggered_signals.append({'signal': 'blocking_policy_match', 'weight': 4, 'value': rule.get('name', 'Policy')})
            elif str(rule.get('action', '')).startswith('warn'):
                score += 2
                triggered_signals.append({'signal': 'warning_policy_match', 'weight': 2, 'value': rule.get('name', 'Policy')})

        if path.stat().st_size > 25 * 1024 * 1024:
            score += 1
            reasons.append('Large file size may require additional review.')
            triggered_signals.append({'signal': 'large_file', 'weight': 1})

        if score >= 8:
            level = 'High'
            recommendation = 'Block or require manual approval before sharing.'
            color = '#f87171'
        elif score >= 4:
            level = 'Medium'
            recommendation = 'Warn the user and require review before sharing externally.'
            color = '#fbbf24'
        else:
            level = 'Low'
            recommendation = 'Allow with standard controls.'
            color = '#4ade80'

        if not reasons:
            reasons.append('No strong risk indicators were detected in the scanned portion of the file.')

        return {
            'score': score,
            'level': level,
            'recommendation': recommendation,
            'reasons': reasons,
            'color': color,
            'signals': triggered_signals[:8],
            'model': 'Rule-based AI-assisted sensitivity scoring v1',
            'recipients_count': len(recipients),
            'external_count': len(external_recipients),
        }


def scan_file(file_path: str, recipient_raw: str = '') -> Dict:
    return DLPEngine().scan_file(file_path, recipient_raw)
