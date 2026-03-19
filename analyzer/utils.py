"""
Zero Trust Analysis Utilities
Scoring engine, entropy calculation, HaveIBeenPwned integration, and zxcvbn wrapping.
"""

import hashlib
import math
import re
import requests
from zxcvbn import zxcvbn
from django.conf import settings


COMMON_PASSWORDS = [
    'password', '123456', '12345678', 'qwerty', 'abc123', 'password1',
    'iloveyou', 'admin', 'letmein', 'welcome', 'monkey', 'dragon',
    'pass', 'master', '123123', 'login', 'hello', 'shadow', 'sunshine',
    '1234567', '1234567890', 'princess', 'superman', 'football', 'charlie',
]

KEYBOARD_WALKS = [
    'qwerty', 'asdf', 'zxcv', '1234', 'qazwsx', 'qweasdzxc',
    'abcdef', 'abcd1234', '1qaz2wsx', 'zxcvbnm',
]


def calculate_entropy(password: str) -> float:
    """Calculate Shannon entropy of the password."""
    if not password:
        return 0.0
    charset_size = 0
    if re.search(r'[a-z]', password):
        charset_size += 26
    if re.search(r'[A-Z]', password):
        charset_size += 26
    if re.search(r'\d', password):
        charset_size += 10
    if re.search(r'[^a-zA-Z0-9]', password):
        charset_size += 32
    if charset_size == 0:
        charset_size = 1
    return len(password) * math.log2(charset_size)


def check_hibp(password: str) -> tuple[bool, int]:
    """
    Check HaveIBeenPwned using k-Anonymity model.
    Returns (is_breached: bool, count: int)
    """
    try:
        sha1 = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
        prefix = sha1[:5]
        suffix = sha1[5:]
        
        api_url = getattr(settings, 'HIBP_API_URL', 'https://api.pwnedpasswords.com/range/')
        
        response = requests.get(
            f"{api_url}{prefix}",
            timeout=5,
            headers={'Add-Padding': 'true'}
        )
        if response.status_code == 200:
            for line in response.text.splitlines():
                parts = line.split(':')
                if len(parts) == 2 and parts[0].upper() == suffix:
                    count = int(parts[1])
                    return True, count
        return False, 0
    except requests.RequestException:
        return False, -1  # -1 = API unavailable


def detect_character_types(password: str) -> dict:
    """Detect character type composition."""
    has_upper = bool(re.search(r'[A-Z]', password))
    has_lower = bool(re.search(r'[a-z]', password))
    has_digits = bool(re.search(r'\d', password))
    has_symbols = bool(re.search(r'[^a-zA-Z0-9]', password))
    
    return {
        'has_uppercase': has_upper,
        'has_lowercase': has_lower,
        'has_digits': has_digits,
        'has_symbols': has_symbols,
        'char_types': sum([has_upper, has_lower, has_digits, has_symbols])
    }


def check_patterns(password: str) -> list:
    """Detect common weak patterns."""
    issues = []
    pw_lower = password.lower()

    if pw_lower in COMMON_PASSWORDS:
        issues.append('This is a commonly used password')
    if re.search(r'(.)\1{2,}', password):
        issues.append('Contains repeated characters (e.g. "aaa")')
    if re.search(r'(012|123|234|345|456|567|678|789|890|abc|bcd|cde|def)', pw_lower):
        issues.append('Contains sequential characters (e.g. "abc" or "123")')
    for walk in KEYBOARD_WALKS:
        if walk in pw_lower:
            issues.append(f'Contains keyboard walk pattern ("{walk}")')
            break
    if re.search(r'(?:19|20)\d{2}$|(?:19|20)\d{2}(?:0[1-9]|1[0-2])', password):
        issues.append('Contains a year pattern — easily guessable')
    if re.search(r'(password|pass|pwd|secret|admin|login|user)', pw_lower):
        issues.append('Contains obvious password-related keywords')

    return issues


def calculate_zero_trust_score(password: str, zxcvbn_result: dict, entropy: float,
                                 is_breached: bool, char_types: dict) -> tuple[int, str, list]:
    """
    Zero Trust composite scoring:
    - zxcvbn (30%), entropy (25%), breach (30%), length (10%), char diversity (5%)
    Returns (score 0-100, strength_label, suggestions)
    """
    suggestions = []
    warnings = []

    # --- Breach check (30 pts, immediate disqualifier) ---
    breach_score = 0 if is_breached else 30
    if is_breached:
        warnings.append('⚠ This password has been found in data breaches — do NOT use it!')

    # --- zxcvbn score (30 pts: 0→0, 1→7, 2→15, 3→22, 4→30) ---
    zx_map = {0: 0, 1: 7, 2: 15, 3: 22, 4: 30}
    zx_score = zx_map.get(zxcvbn_result.get('score', 0), 0)
    zx_feedback = zxcvbn_result.get('feedback', {})
    if zx_feedback.get('warning'):
        warnings.append(zx_feedback['warning'])
    suggestions.extend(zx_feedback.get('suggestions', []))

    # --- Entropy score (25 pts) ---
    if entropy >= 75:
        entropy_score = 25
    elif entropy >= 60:
        entropy_score = 20
    elif entropy >= 45:
        entropy_score = 14
    elif entropy >= 30:
        entropy_score = 8
    elif entropy >= 15:
        entropy_score = 4
    else:
        entropy_score = 0

    # --- Length bonus (10 pts) ---
    length = len(password)
    if length >= 20:
        length_score = 10
    elif length >= 16:
        length_score = 8
    elif length >= 12:
        length_score = 6
    elif length >= 8:
        length_score = 4
    else:
        length_score = 0
    if length < 12:
        suggestions.append(f'Use at least 12 characters (you have {length})')
    if length < 8:
        warnings.append('Password is too short — minimum 8 characters recommended')

    # --- Character diversity (5 pts) ---
    ct = char_types['char_types']
    diversity_score = [0, 1, 2, 3, 5][min(ct, 4)]
    if not char_types['has_uppercase']:
        suggestions.append('Add uppercase letters (A-Z)')
    if not char_types['has_lowercase']:
        suggestions.append('Add lowercase letters (a-z)')
    if not char_types['has_digits']:
        suggestions.append('Add numbers (0-9)')
    if not char_types['has_symbols']:
        suggestions.append('Add special characters (!@#$%^&*)')

    # Add pattern-based issues as suggestions
    pattern_issues = check_patterns(password)
    if pattern_issues:
        suggestions.extend(pattern_issues)

    total = breach_score + zx_score + entropy_score + length_score + diversity_score
    total = max(0, min(100, total))

    # Strength label
    if is_breached:
        label = 'critical'
    elif total >= 85:
        label = 'excellent'
    elif total >= 70:
        label = 'strong'
    elif total >= 55:
        label = 'good'
    elif total >= 35:
        label = 'fair'
    elif total >= 15:
        label = 'weak'
    else:
        label = 'critical'

    if not suggestions:
        suggestions = ['Great password! Keep it private and unique per site.']

    return total, label, suggestions, warnings


def mask_password(password: str) -> str:
    """Create a masked preview like P***d for display."""
    if not password:
        return ''
    if len(password) <= 2:
        return '*' * len(password)
    return password[0] + '*' * (len(password) - 2) + password[-1]


def analyze_password(password: str, ip_address=None) -> dict:
    """
    Full Zero Trust analysis pipeline.
    Returns dict with all analysis results.
    """
    if not password:
        return {'error': 'Password cannot be empty'}

    # 1. Hashing (SHA256 for storage)
    pw_hash = hashlib.sha256(password.encode('utf-8')).hexdigest()
    pw_preview = mask_password(password)

    # 2. Character type detection
    char_types = detect_character_types(password)

    # 3. Entropy
    entropy = calculate_entropy(password)

    # 4. zxcvbn analysis
    zx_result = zxcvbn(password)
    crack_time = zx_result.get('crack_times_display', {}).get(
        'offline_slow_hashing_1e4_per_second', 'unknown'
    )

    # 5. HaveIBeenPwned breach check
    is_breached, breach_count = check_hibp(password)

    # 6. Zero Trust composite score
    score, label, suggestions, warnings = calculate_zero_trust_score(
        password, zx_result, entropy, is_breached, char_types
    )

    return {
        'password_hash': pw_hash,
        'password_preview': pw_preview,
        'zero_trust_score': score,
        'strength_label': label,
        'entropy_bits': round(entropy, 2),
        'password_length': len(password),
        'breach_count': max(breach_count, 0),
        'is_breached': is_breached,
        'hibp_api_available': breach_count != -1,
        'zxcvbn_score': zx_result.get('score', 0),
        'crack_time_display': crack_time,
        'has_uppercase': char_types['has_uppercase'],
        'has_lowercase': char_types['has_lowercase'],
        'has_digits': char_types['has_digits'],
        'has_symbols': char_types['has_symbols'],
        'char_types_count': char_types['char_types'],
        'suggestions': suggestions,
        'warnings': warnings,
        'ip_address': ip_address,
    }


def save_analysis_result(result: dict):
    """
    Helper to save analysis result to database.
    Imports Model inside function to avoid circular imports.
    """
    from .models import PasswordAnalysis
    
    return PasswordAnalysis.objects.create(
        password_hash=result['password_hash'],
        password_preview=result['password_preview'],
        zero_trust_score=result['zero_trust_score'],
        strength_label=result['strength_label'],
        entropy_bits=result['entropy_bits'],
        password_length=result['password_length'],
        breach_count=result['breach_count'],
        is_breached=result['is_breached'],
        zxcvbn_score=result['zxcvbn_score'],
        crack_time_display=result['crack_time_display'],
        has_uppercase=result['has_uppercase'],
        has_lowercase=result['has_lowercase'],
        has_digits=result['has_digits'],
        has_symbols=result['has_symbols'],
        suggestions=result['suggestions'],
        warnings=result['warnings'],
        ip_address=result.get('ip_address'),
    )
