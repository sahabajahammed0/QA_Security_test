"""
API Key and Secret Exposure Scanner

Scans authorized public application resources for potential exposed secrets.
Uses pattern detection + entropy analysis + context correlation. Redacts sensitive values.
Never displays complete credentials. Never attempts to use discovered credentials.
"""

import re
import math
import logging
from typing import Dict, List, Any, Optional, Tuple, Set
from urllib.parse import urlparse, parse_qs
from dataclasses import dataclass, field

from security_scanner.config import Config

logger = logging.getLogger(__name__)

# ========================================================================
# Severity & Confidence Constants
# ========================================================================
SEVERITY_CRITICAL = "Critical"
SEVERITY_HIGH = "High"
SEVERITY_MEDIUM = "Medium"
SEVERITY_LOW = "Low"
SEVERITY_INFO = "Informational"

CONFIDENCE_HIGH = "High"
CONFIDENCE_MEDIUM = "Medium"
CONFIDENCE_LOW = "Low"

# ========================================================================
# AWS-Specific Patterns
# ========================================================================
# AWS Access Key IDs are 20-character identifiers. Temporary credentials also
# use ASIA; the other prefixes cover common AWS IAM/STS key formats.
AWS_ACCESS_KEY_PATTERN = r'(?<![A-Z0-9])(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}(?![A-Z0-9])'

# AWS Secret Access Keys are exactly 40 characters. They are reported only
# when assigned to an AWS/secret-like variable or corroborated by context.
AWS_SECRET_KEY_PATTERN = r'(?i)(?P<variable>aws[_-]?secret[_-]?access[_-]?key|aws[_-]?secret|secret[_-]?access[_-]?key|secret[_-]?key|secret[_]?access[_]?key|secretAccessKey|secretKey|accessKeySecret)\s*[:=]\s*["\']?(?P<value>[A-Za-z0-9/+=]{40})["\']?' 

AWS_SESSION_TOKEN_PATTERN = r'(?<![A-Za-z0-9])(?:AQo|Fwo|IQo)[A-Za-z0-9/+=_-]{30,}(?![A-Za-z0-9])'

# AWS-related context indicators (supports various naming conventions)
AWS_CONTEXT_KEYWORDS = [
    'aws', 'amazon', 's3', 'ec2', 'lambda', 'dynamodb', 'cloudfront',
    'route53', 'iam', 'sts', 'cognito', 'kinesis', 'sqs', 'sns',
    'access_key', 'secret_key', 'session_token', 'region', 'bucket',
    'accesskeyid', 'secretaccesskey', 'accesskey', 'secretkey',
    'accesskeysecret', 'awsaccesskey', 'awssecretkey', 'aws_session_token',
    'aws_access_key_id', 'aws_secret_access_key'
]

# Generic 40-char base64 pattern (for entropy analysis only, not direct AWS secret)
GENERIC_BASE64_40 = r'(?<![A-Za-z0-9/+=])([A-Za-z0-9/+=]{40})(?![A-Zazl0-9/+=])'

# ========================================================================
# Secret Patterns with Metadata (Non-AWS)
# ========================================================================
SECRET_PATTERNS = [
    # Cloud Provider Keys (Non-AWS)
    ("Google API Key", r'AIza[0-9A-Za-z\-_]{35}', "google_api_key", SEVERITY_CRITICAL),
    ("Google OAuth Client ID", r'\d+-[0-9A-Za-z_]+\.apps\.googleusercontent\.com', "google_oauth_client", SEVERITY_HIGH),
    ("Google Cloud Private Key", r'"private_key"\s*:\s*"-----BEGIN PRIVATE KEY-----[^"]+"', "gcp_private_key", SEVERITY_CRITICAL),

    ("Azure Storage Key", r'(?i)azure[_-]?storage[_-]?key\s*[:=]\s*["\']?[A-Za-z0-9/+=]{88}["\']?', "azure_storage_key", SEVERITY_CRITICAL),
    ("Azure Client Secret", r'(?i)azure[_-]?client[_-]?secret\s*[:=]\s*["\']?[A-Za-z0-9\-\.]{30,}["\']?', "azure_client_secret", SEVERITY_CRITICAL),

    # Payment APIs
    ("Stripe Secret Key", r'sk_live_[0-9a-zA-Z]{24,}', "stripe_secret", SEVERITY_CRITICAL),
    ("Stripe Test Secret Key", r'sk_test_[0-9a-zA-Z]{24,}', "stripe_test_secret", SEVERITY_HIGH),
    ("Stripe Publishable Key", r'pk_live_[0-9a-zA-Z]{24,}', "stripe_publishable", SEVERITY_MEDIUM),
    ("Stripe Test Publishable Key", r'pk_test_[0-9a-zA-Z]{24,}', "stripe_test_publishable", SEVERITY_LOW),

    # GitHub
    ("GitHub Personal Access Token", r'ghp_[0-9a-zA-Z]{36}', "github_pat", SEVERITY_CRITICAL),
    ("GitHub OAuth Token", r'gho_[0-9a-zA-Z]{36}', "github_oauth", SEVERITY_CRITICAL),
    ("GitHub App Token", r'ghs_[0-9a-zA-Z]{36}', "github_app", SEVERITY_CRITICAL),
    ("GitHub Refresh Token", r'ghr_[0-9a-zA-Z]{36}', "github_refresh", SEVERITY_CRITICAL),
    ("GitHub Fine-grained PAT", r'github_pat_[0-9a-zA-Z]{22}_[0-9a-zA-Z]{59}', "github_fine_pat", SEVERITY_CRITICAL),

    # Communication APIs
    ("Slack Bot Token", r'xoxb-[0-9a-zA-Z]{10,48}', "slack_bot", SEVERITY_CRITICAL),
    ("Slack User Token", r'xoxp-[0-9a-zA-Z]{10,48}', "slack_user", SEVERITY_CRITICAL),
    ("Slack App Token", r'xapp-[0-9a-zA-Z\-]{10,48}', "slack_app", SEVERITY_CRITICAL),

    ("Twilio Account SID", r'AC[0-9a-fA-F]{32}', "twilio_sid", SEVERITY_HIGH),
    ("Twilio Auth Token", r'(?i)twilio[_-]?auth[_-]?token\s*[:=]\s*["\']?[0-9a-fA-F]{32}["\']?', "twilio_auth", SEVERITY_CRITICAL),

    ("SendGrid API Key", r'SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}', "sendgrid", SEVERITY_CRITICAL),
    ("Mailgun API Key", r'key-[0-9a-zA-Z]{32}', "mailgun", SEVERITY_CRITICAL),

    # Database
    ("MongoDB URI", r'mongodb(?:\+srv)?://[^/\s]+', "mongodb_uri", SEVERITY_CRITICAL),
    ("PostgreSQL URI", r'postgresql://[^/\s]+', "postgres_uri", SEVERITY_CRITICAL),
    ("MySQL URI", r'mysql://[^/\s]+', "mysql_uri", SEVERITY_CRITICAL),
    ("Redis URI", r'redis://[^/\s]+', "redis_uri", SEVERITY_CRITICAL),

    # Private Keys
    ("RSA Private Key", r'-----BEGIN RSA PRIVATE KEY-----', "rsa_private_key", SEVERITY_CRITICAL),
    ("EC Private Key", r'-----BEGIN EC PRIVATE KEY-----', "ec_private_key", SEVERITY_CRITICAL),
    ("OpenSSH Private Key", r'-----BEGIN OPENSSH PRIVATE KEY-----', "ssh_private_key", SEVERITY_CRITICAL),
    ("Generic Private Key", r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----', "private_key", SEVERITY_CRITICAL),

    # JWT & Tokens
    ("JWT Token", r'eyJ[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+\.?[A-Za-z0-9\-_.+/=]*', "jwt_token", SEVERITY_HIGH),
    ("Bearer Token", r'(?i)bearer\s+[A-Za-z0-9\-_\.=]{20,}', "bearer_token", SEVERITY_HIGH),

    # Generic Patterns
    ("Generic API Key", r'(?i)(api[_-]?key|apikey)\s*[:=]\s*["\']?[A-Za-z0-9\-_]{20,}["\']?', "api_key", SEVERITY_HIGH),
    ("Generic Secret", r'(?i)(secret|secret[_-]?key)\s*[:=]\s*["\']?[A-Za-z0-9\-_]{20,}["\']?', "secret", SEVERITY_HIGH),
    ("Client Secret", r'(?i)client[_-]?secret\s*[:=]\s*["\']?[A-Za-z0-9\-_]{20,}["\']?', "client_secret", SEVERITY_CRITICAL),
    ("Access Token", r'(?i)access[_-]?token\s*[:=]\s*["\']?[A-Za-z0-9\-_\.]{20,}["\']?', "access_token", SEVERITY_HIGH),

    # Firebase
    ("Firebase Config", r'(?i)firebaseConfig\s*[:=]\s*\{[^}]*apiKey[^}]*\}', "firebase_config", SEVERITY_HIGH),

    # Other
    ("Algolia API Key", r'(?i)algolia[_-]?api[_-]?key\s*[:=]\s*["\']?[a-f0-9]{32}["\']?', "algolia_key", SEVERITY_HIGH),
    ("Mapbox Token", r'sk\.[a-z0-9]{60,}', "mapbox_token", SEVERITY_HIGH),
    ("Pusher Key", r'(?i)pusher[_-]?key\s*[:=]\s*["\']?[a-f0-9]{32}["\']?', "pusher_key", SEVERITY_MEDIUM),
]


@dataclass
class SecretMatch:
    """Represents a single secret match with context."""
    secret_type: str
    pattern_name: str
    matched_value: str
    redacted_value: str
    source: str
    context_before: str
    context_after: str
    line_number: int
    column_number: int
    detection_method: str  # "pattern", "entropy", "correlation"
    confidence: str
    severity: str
    matched_variable: Optional[str] = None  # Variable/property name if detectable
    entropy: Optional[float] = None
    is_aws_correlated: bool = False
    review_status: str = "pending"  # pending, confirmed, false_positive
    severity_reason: str = "Potential exposure; confidence and credential type determine severity."

    def to_finding(self) -> Dict[str, Any]:
        """Convert to finding dictionary for reporting."""
        return {
            "secret_type": self.secret_type,
            "pattern_name": self.pattern_name,
            "severity": self.severity,
            "source": self.source,
            "redacted_value": self.redacted_value,
            "context_before": self.context_before[:150] if self.context_before else "",
            "context_after": self.context_after[:150] if self.context_after else "",
            "line_number": self.line_number,
            "column_number": self.column_number,
            "matched_variable": self.matched_variable,
            "detection_method": self.detection_method,
            "confidence": self.confidence,
            "entropy": self.entropy,
            "is_aws_correlated": self.is_aws_correlated,
            "review_status": self.review_status,
            "severity_reason": self.severity_reason,
            "potential_exposure": True,
            "category": "Secret Exposure",
            "title": f"Potential exposed {self.pattern_name}",
            "file": self.source,
            "summary": f"{self.pattern_name} at line {self.line_number}, property '{self.matched_variable or 'unknown'}'; value: {self.redacted_value}",
            "evidence": f"Source: {self.source}; line {self.line_number}; property: {self.matched_variable or 'unknown'}; type: {self.pattern_name}; redacted: {self.redacted_value}",
            "remediation": "Remove the credential from client-side or exposed configuration, rotate it, and store replacements securely in environment variables or a secret manager.",
        }


def calculate_entropy(data: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not data:
        return 0.0

    freq = {}
    for char in data:
        freq[char] = freq.get(char, 0) + 1

    entropy = 0.0
    data_len = len(data)
    for count in freq.values():
        p = count / data_len
        if p > 0:
            entropy -= p * math.log2(p)

    return entropy


def is_high_entropy(value: str, threshold: float = 3.5) -> bool:
    """Check if string has high entropy (potential secret)."""
    if len(value) < 20:
        return False

    # Skip repetitive strings
    if value.count(value[0]) / len(value) > 0.5:
        return False

    # Skip common placeholder words (but not real credential patterns)
    # Reject if any placeholder token is a substantial part of the value.
    common_placeholders = [
        'your_key', 'your_key_here', 'your_api_key', 'your_api_key_here',
        'insert_key', 'insert_key_here', 'your_secret', 'your_secret_here',
        'changeme', 'changeme123', 'placeholder_value', 'placeholder',
        'xxxxxxxx', 'yyyyyyyy', 'zzzzzzzz', '12345678', 'abcdefgh',
        'example_demo', 'sample_key', 'test_secret_key', 'test_key',
        'dummy_key', 'fake_key', 'replace_me',
    ]
    value_lower = value.lower()
    for placeholder in common_placeholders:
        if placeholder in value_lower:
            # If placeholder makes up a significant portion, reject
            if len(placeholder) / len(value) > 0.25:
                return False

    entropy = calculate_entropy(value)
    return entropy >= threshold


def redact_secret(value: str, visible_chars: int = 4) -> str:
    """Redact a secret value, showing only first/last few chars."""
    if not value or len(value) <= visible_chars * 2:
        return "[REDACTED]"
    return f"{value[:visible_chars]}{'*' * (len(value) - visible_chars * 2)}{value[-visible_chars:]}"


def get_line_and_column(text: str, position: int) -> Tuple[int, int]:
    """Get line number and column number for a position in text."""
    lines = text[:position].split('\n')
    line_number = len(lines)
    column_number = len(lines[-1]) + 1 if lines else 1
    return line_number, column_number


def extract_variable_name(text: str, position: int, window: int = 50) -> Optional[str]:
    """Extract variable/property name near a match position."""
    start = max(0, position - window)
    end = min(len(text), position + window)
    context = text[start:end]

    # Look for patterns like: var = "value", "key": "value", key=value, etc.
    patterns = [
        r'(?:var|let|const|export)\s+(\w+)\s*[=:]\s*["\']',
        r'["\'](\w+)["\']\s*:\s*["\']',
        r'(\w+)\s*[=:]\s*["\']',
        r'(\w+)\s*=\s*["\']',
    ]

    for pattern in patterns:
        matches = list(re.finditer(pattern, context, re.IGNORECASE))
        if matches:
            # Return the last match before our position
            for m in reversed(matches):
                if m.end() <= (position - start) + 10:  # Close to our match
                    return m.group(1)

    return None


def has_aws_context(text: str, position: int, window: int = 200) -> bool:
    """Check if there's AWS-related context near the position."""
    start = max(0, position - window)
    end = min(len(text), position + window)
    context = text[start:end].lower()

    return any(keyword in context for keyword in AWS_CONTEXT_KEYWORDS)


def find_aws_access_keys(text: str) -> List[Tuple[int, str]]:
    """Find all AWS Access Key IDs in text. Returns list of (position, key)."""
    matches = []
    for match in re.finditer(AWS_ACCESS_KEY_PATTERN, text):
        matches.append((match.start(), match.group()))
    return matches


def find_aws_secret_candidates(text: str) -> List[Tuple[int, str, str]]:
    """Find 40-character AWS secret candidates with context tier.

    Returns list of (position, value, tier) where tier is one of:
        'explicit'  – matched an AWS secret variable assignment
        'context'   – found near AWS context or a secret-like variable name
        'standalone'– high-entropy 40-char string with no corroborating context
    """
    # Tracks positions already captured so we don't double-count.
    captured_positions: set = set()
    candidates: List[Tuple[int, str, str]] = []

    # --- Tier 1: Explicit AWS/secret variable assignments ---
    for match in re.finditer(AWS_SECRET_KEY_PATTERN, text, re.IGNORECASE):
        value = match.group("value")
        pos = match.start("value")
        if is_high_entropy(value) or has_aws_context(text, pos, window=200):
            candidates.append((pos, value, "explicit"))
            captured_positions.add(pos)

    # --- Tier 2 & 3: Generic 40-character base64-like values ---
    for match in re.finditer(GENERIC_BASE64_40, text):
        pos = match.start(1)
        value = match.group(1)
        if pos in captured_positions:
            continue
        if not is_high_entropy(value):
            continue

        property_name = extract_variable_name(text, pos) or ""
        name = property_name.lower().replace("-", "_")
        secret_like_name = ("secret" in name or "credential" in name or
                            "aws" in name or "access_key" in name)
        if secret_like_name or has_aws_context(text, pos, window=200):
            candidates.append((pos, value, "context"))
            captured_positions.add(pos)
        else:
            # Standalone high-entropy 40-char string – report as Low confidence
            candidates.append((pos, value, "standalone"))
            captured_positions.add(pos)

    # Sort and remove repeated/overlapping occurrences of the same value.
    candidates.sort(key=lambda item: item[0])
    unique: List[Tuple[int, str, str]] = []
    for pos, value, tier in candidates:
        if any(abs(pos - existing_pos) < len(value) for existing_pos, _, _ in unique):
            continue
        unique.append((pos, value, tier))
    return unique


def find_generic_base64_40(text: str) -> List[Tuple[int, str]]:
    """Find high-entropy 40-character Base64-like strings for analysis."""
    return [(m.start(1), m.group(1)) for m in re.finditer(GENERIC_BASE64_40, text)
            if is_high_entropy(m.group(1))]


def correlate_aws_credentials(access_keys: List[Tuple[int, str]],
                               secret_candidates: List[Tuple[int, str, str]],
                               text: str,
                               max_distance: int = 500) -> Set[int]:
    """Return secret positions corroborated by a nearby access-key ID and AWS context."""
    correlated_positions: Set[int] = set()
    for acc_pos, _ in access_keys:
        for sec_pos, _, _tier in secret_candidates:
            if abs(acc_pos - sec_pos) > max_distance:
                continue
            midpoint = (acc_pos + sec_pos) // 2
            if not has_aws_context(text, midpoint, window=max_distance):
                continue

            # Ensure the pair belongs to the same configuration/block when
            # braces or line-oriented configuration are available.
            start, end = sorted((acc_pos, sec_pos))
            block = text[start:end]
            newline_count = block.count("\n")
            if newline_count <= 20:
                correlated_positions.add(sec_pos)
    return correlated_positions


def extract_secrets_from_text(text: str, source: str) -> List[SecretMatch]:
    """Extract secrets from text using patterns, entropy, and correlation."""
    findings = []

    # Pre-scan for AWS access keys for correlation
    aws_access_keys = find_aws_access_keys(text)
    aws_secret_candidates = find_aws_secret_candidates(text)

    # Correlate AWS credentials
    correlated_secret_positions = correlate_aws_credentials(
        aws_access_keys, aws_secret_candidates, text
    )

    # 1. Pattern-based detection (non-AWS)
    for name, pattern, secret_type, base_severity in SECRET_PATTERNS:
        for match in re.finditer(pattern, text, re.IGNORECASE | re.MULTILINE):
            matched_text = match.group()
            # Get the actual secret value (first capture group if exists, else full match)
            secret_value = match.group(1) if match.groups() else matched_text

            line_num, col_num = get_line_and_column(text, match.start())
            var_name = extract_variable_name(text, match.start())

            # Determine context
            context_before = text[max(0, match.start() - 100):match.start()].replace('\n', ' ').strip()
            context_after = text[match.end():min(len(text), match.end() + 100)].replace('\n', ' ').strip()

            # Determine confidence and severity
            confidence = CONFIDENCE_HIGH
            severity = base_severity

            findings.append(SecretMatch(
                secret_type=secret_type,
                pattern_name=name,
                matched_value=secret_value,
                redacted_value=redact_secret(secret_value),
                source=source,
                context_before=context_before,
                context_after=context_after,
                line_number=line_num,
                column_number=col_num,
                detection_method="pattern",
                confidence=confidence,
                severity=severity,
                matched_variable=var_name,
            ))

    # 2. AWS Access Key ID detection
    for pos, access_key in aws_access_keys:
        line_num, col_num = get_line_and_column(text, pos)
        var_name = extract_variable_name(text, pos)
        context_before = text[max(0, pos - 100):pos].replace('\n', ' ').strip()
        context_after = text[pos + len(access_key):min(len(text), pos + len(access_key) + 100)].replace('\n', ' ').strip()

        is_correlated = pos in {acc_pos for acc_pos, _ in aws_access_keys} and any(
            abs(pos - sec_pos) <= 500 and sec_pos in correlated_secret_positions
            for sec_pos, _, _tier in aws_secret_candidates
        )
        confidence = CONFIDENCE_HIGH if is_correlated else CONFIDENCE_MEDIUM
        severity = SEVERITY_HIGH if is_correlated else SEVERITY_MEDIUM
        severity_reason = (
            "High confidence pair in the same AWS configuration context; still not verified as an active credential."
            if is_correlated else
            "Recognizable AWS access-key ID, but no matching secret was confirmed."
        )

        findings.append(SecretMatch(
            secret_type="aws_access_key",
            pattern_name="AWS Access Key ID",
            matched_value=access_key,
            redacted_value=redact_secret(access_key),
            source=source,
            context_before=context_before,
            context_after=context_after,
            line_number=line_num,
            column_number=col_num,
            detection_method="pattern",
            confidence=confidence,
            severity=severity,
            matched_variable=var_name,
            is_aws_correlated=is_correlated,
            severity_reason=severity_reason,
        ))

    # 3. AWS Secret Access Key detection (with correlation)
    for pos, secret_value, tier in aws_secret_candidates:
        line_num, col_num = get_line_and_column(text, pos)
        var_name = extract_variable_name(text, pos)
        context_before = text[max(0, pos - 100):pos].replace('\n', ' ').strip()
        context_after = text[pos + len(secret_value):min(len(text), pos + len(secret_value) + 100)].replace('\n', ' ').strip()

        is_correlated = pos in correlated_secret_positions
        has_context = has_aws_context(text, pos)
        variable_is_secret_like = bool(var_name and (
            "secret" in var_name.lower() or "credential" in var_name.lower() or
            "aws" in var_name.lower()
        ))

        if is_correlated:
            confidence = CONFIDENCE_HIGH
            severity = SEVERITY_HIGH
            severity_reason = "High: matching AWS access-key ID and secret-like value occur in the same configuration context."
        elif has_context or variable_is_secret_like or tier == "explicit":
            confidence = CONFIDENCE_MEDIUM
            severity = SEVERITY_MEDIUM
            severity_reason = "Medium: AWS-related context or recognizable secret variable name is present, but no matching access-key ID is corroborated."
        else:
            # Standalone high-entropy 40-char string – Low confidence
            confidence = CONFIDENCE_LOW
            severity = SEVERITY_LOW
            severity_reason = "Low: secret-like string only; no AWS context or matching access-key ID was found."

        # For standalone tier, label as potential rather than confirmed AWS secret
        pattern_label = "AWS Secret Access Key" if tier != "standalone" else "Potential AWS Secret Access Key"

        findings.append(SecretMatch(
            secret_type="aws_secret_key",
            pattern_name=pattern_label,
            matched_value=secret_value,
            redacted_value=redact_secret(secret_value),
            source=source,
            context_before=context_before,
            context_after=context_after,
            line_number=line_num,
            column_number=col_num,
            detection_method="pattern" if tier != "standalone" else "entropy",
            confidence=confidence,
            severity=severity,
            matched_variable=var_name,
            is_aws_correlated=is_correlated,
            severity_reason=severity_reason,
        ))

    # 4. AWS Session Token
    for match in re.finditer(AWS_SESSION_TOKEN_PATTERN, text):
        matched_text = match.group()
        line_num, col_num = get_line_and_column(text, match.start())
        var_name = extract_variable_name(text, match.start())
        context_before = text[max(0, match.start() - 100):match.start()].replace('\n', ' ').strip()
        context_after = text[match.end():min(len(text), match.end() + 100)].replace('\n', ' ').strip()

        findings.append(SecretMatch(
            secret_type="aws_session_token",
            pattern_name="AWS Session Token",
            matched_value=matched_text,
            redacted_value=redact_secret(matched_text),
            source=source,
            context_before=context_before,
            context_after=context_after,
            line_number=line_num,
            column_number=col_num,
            detection_method="pattern",
            confidence=CONFIDENCE_MEDIUM,
            severity=SEVERITY_MEDIUM,
            matched_variable=var_name,
            severity_reason="Medium: recognizable AWS session-token prefix and shape; exposure requires manual verification.",
        ))

    # 5. Entropy-based detection for generic high-entropy strings
    # Only for non-AWS patterns (AWS handled above)
    entropy_pattern = r'(?i)(?:key|secret|token|password|passwd|auth)\s*[:=]\s*["\']?([A-Za-z0-9+/=_\-]{20,})["\']?'
    for match in re.finditer(entropy_pattern, text):
        value = match.group(1)
        # Skip if already detected as AWS
        if len(value) == 40 and re.match(r'^[A-Za-z0-9/+=]{40}$', value):
            continue  # Already handled by AWS detection

        if is_high_entropy(value):
            line_num, col_num = get_line_and_column(text, match.start(1))
            var_name = extract_variable_name(text, match.start(1))
            context_before = text[max(0, match.start() - 100):match.start()].replace('\n', ' ').strip()
            context_after = text[match.end():min(len(text), match.end() + 100)].replace('\n', ' ').strip()

            findings.append(SecretMatch(
                secret_type="high_entropy_secret",
                pattern_name="High Entropy Secret (Entropy Analysis)",
                matched_value=value,
                redacted_value=redact_secret(value),
                source=source,
                context_before=context_before,
                context_after=context_after,
                line_number=line_num,
                column_number=col_num,
                detection_method="entropy",
                confidence=CONFIDENCE_MEDIUM,
                severity=SEVERITY_MEDIUM,
                matched_variable=var_name,
                entropy=round(calculate_entropy(value), 2),
            ))

    return findings


def scan_url_parameters(url: str, source: str) -> List[SecretMatch]:
    """Scan URL query parameters for secrets."""
    findings = []
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)

    sensitive_param_names = [
        'api_key', 'apikey', 'access_token', 'token', 'secret', 'password', 'passwd',
        'auth', 'authorization', 'bearer', 'jwt', 'session', 'csrf', 'xsrf',
        'private_key', 'privatekey', 'client_secret', 'clientsecret', 'api_secret',
        'signing_key', 'encryption_key', 'decryption_key'
    ]

    for param, values in params.items():
        if param.lower() in sensitive_param_names:
            for value in values:
                if value and len(value) > 5:
                    # Check entropy for confidence
                    entropy = calculate_entropy(value)
                    confidence = CONFIDENCE_HIGH if is_high_entropy(value) else CONFIDENCE_MEDIUM

                    findings.append(SecretMatch(
                        secret_type="url_parameter",
                        pattern_name=f"Sensitive URL Parameter: {param}",
                        matched_value=value,
                        redacted_value=redact_secret(value),
                        source=source,
                        context_before=f"URL parameter '{param}'",
                        context_after=f"in {url[:100]}",
                        line_number=0,
                        column_number=0,
                        detection_method="parameter_name",
                        confidence=confidence,
                        severity=SEVERITY_MEDIUM,
                        matched_variable=param,
                        entropy=round(entropy, 2) if entropy > 0 else None,
                    ))

    return findings


def remove_overlapping_matches(findings: List[SecretMatch]) -> List[SecretMatch]:
    """Remove matches that cover the same credential span; keep the strongest match."""
    if not findings:
        return findings

    conf_order = {CONFIDENCE_HIGH: 3, CONFIDENCE_MEDIUM: 2, CONFIDENCE_LOW: 1}
    sev_order = {SEVERITY_CRITICAL: 5, SEVERITY_HIGH: 4, SEVERITY_MEDIUM: 3,
                 SEVERITY_LOW: 2, SEVERITY_INFO: 1}

    result: List[SecretMatch] = []
    for finding in sorted(findings, key=lambda f: (f.source, f.line_number, f.column_number)):
        finding_span = (finding.column_number,
                        finding.column_number + max(len(finding.matched_value), 1))
        overlaps_existing = False
        for index, existing in enumerate(result):
            if existing.source != finding.source or existing.line_number != finding.line_number:
                continue
            existing_span = (existing.column_number,
                             existing.column_number + max(len(existing.matched_value), 1))
            overlap = (finding_span[0] < existing_span[1] and
                       existing_span[0] < finding_span[1])
            same_location = (finding.matched_variable and existing.matched_variable and
                             finding.matched_variable == existing.matched_variable)
            if overlap or (same_location and finding.secret_type == existing.secret_type):
                existing_score = conf_order.get(existing.confidence, 0) * 10 + sev_order.get(existing.severity, 0)
                finding_score = conf_order.get(finding.confidence, 0) * 10 + sev_order.get(finding.severity, 0)
                if finding_score > existing_score:
                    result[index] = finding
                overlaps_existing = True
                break
        if not overlaps_existing:
            result.append(finding)
    return result


def deduplicate_findings(findings: List[SecretMatch]) -> List[SecretMatch]:
    """Deduplicate by resource, location/property, and secret type."""
    seen = set()
    unique = []
    for f in findings:
        location = f.matched_variable or f.line_number
        key = (f.source, f.line_number, location, f.secret_type)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


def scan_for_secrets(response_text: str, response_headers: Dict, target_url: str,
                     js_contents: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """
    Main entry point for secret scanning.

    Args:
        response_text: Main response body (HTML)
        response_headers: HTTP response headers
        target_url: Target URL
        js_contents: Optional dict of {js_url: js_content} for JS files

    Returns:
        Dict with findings and summary
    """
    all_findings = []
    sources_scanned = []

    # 1. Scan main HTML response
    html_findings = extract_secrets_from_text(response_text, f"Main Response ({target_url})")
    all_findings.extend(html_findings)
    sources_scanned.append("Main HTML Response")

    # 2. Scan URL parameters
    url_findings = scan_url_parameters(target_url, f"URL Parameters ({target_url})")
    all_findings.extend(url_findings)

    # 3. Scan JavaScript files if provided
    js_sources = 0
    if js_contents:
        for js_url, js_content in js_contents.items():
            if js_content:
                js_findings = extract_secrets_from_text(js_content, f"JavaScript ({js_url})")
                all_findings.extend(js_findings)
                js_sources += 1

    sources_scanned.append(f"{js_sources} JavaScript file(s)")

    # 4. Scan response headers
    header_str = str(response_headers)
    header_findings = extract_secrets_from_text(header_str, f"Response Headers ({target_url})")
    all_findings.extend(header_findings)

    # 5. Remove overlapping matches
    all_findings = remove_overlapping_matches(all_findings)

    # 6. Deduplicate
    unique_findings = deduplicate_findings(all_findings)

    # Convert to dict format
    findings_dict = [f.to_finding() for f in unique_findings]

    # Categorize by severity
    severity_counts = {SEVERITY_CRITICAL: 0, SEVERITY_HIGH: 0, SEVERITY_MEDIUM: 0,
                       SEVERITY_LOW: 0, SEVERITY_INFO: 0}
    confidence_counts = {CONFIDENCE_HIGH: 0, CONFIDENCE_MEDIUM: 0, CONFIDENCE_LOW: 0}

    for f in unique_findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
        confidence_counts[f.confidence] = confidence_counts.get(f.confidence, 0) + 1

    # Count by review status
    review_counts = {"pending": 0, "confirmed": 0, "false_positive": 0}
    for f in unique_findings:
        review_counts[f.review_status] = review_counts.get(f.review_status, 0) + 1

    return {
        "findings": findings_dict,
        "summary": {
            "total_unique_findings": len(unique_findings),
            "by_severity": severity_counts,
            "by_confidence": confidence_counts,
            "by_review_status": review_counts,
            "sources_scanned": sources_scanned,
            "js_files_scanned": js_sources,
            "note": "All findings marked as 'potential exposure' - manual verification required."
        },
        "disclaimer": "Secrets are redacted in this report. Rotate any exposed credentials immediately. "
                      "All findings require manual verification. Confidence levels: "
                      "High=correlated/contextual, Medium=context present, Low=pattern only."
    }


# ========================================================================
# Additional helper for scanning additional resources
# ========================================================================
async def fetch_and_scan_js_files(client, base_url: str, html_content: str,
                                   max_files: int = 10) -> Dict[str, str]:
    """Fetch and return JavaScript file contents for scanning."""
    from security_scanner.scanner.sensitive_data_scanner import extract_js_urls
    from urllib.parse import urljoin, urlparse

    js_urls = extract_js_urls(html_content)
    js_contents = {}

    for js_url in js_urls[:max_files]:
        try:
            if js_url.startswith('//'):
                js_url = 'https:' + js_url
            elif js_url.startswith('/'):
                parsed = urlparse(base_url)
                js_url = f"{parsed.scheme}://{parsed.netloc}{js_url}"
            elif not js_url.startswith('http'):
                parsed = urlparse(base_url)
                base_path = parsed.path.rsplit('/', 1)[0] + '/'
                js_url = urljoin(f"{parsed.scheme}://{parsed.netloc}{base_path}", js_url)

            resp = await client.get(js_url, timeout=5)
            if resp.status_code == 200 and 'javascript' in resp.headers.get('Content-Type', ''):
                js_contents[js_url] = resp.text
        except Exception:
            pass

    return js_contents