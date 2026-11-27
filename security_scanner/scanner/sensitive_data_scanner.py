import re
import logging
from typing import List, Dict, Any

logger = logging.getLogger(__name__)

# Regex patterns for common API keys, secrets, and sensitive data
SENSITIVE_PATTERNS = [
    # AWS
    ('AWS Access Key ID', r'(?<![A-Z0-9])(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}(?![A-Z0-9])'),
    ('AWS Session Token', r'(?<![A-Za-z0-9])(?:AQo|Fwo|IQo)[A-Za-z0-9/+=_-]{30,}(?![A-Za-z0-9])'),

    # Google API
    ('Google API Key', r'AIza[0-9A-Za-z-_]{35}'),
    ('Google OAuth Client ID', r'\d+-[0-9A-Za-z_]+\.apps\.googleusercontent\.com'),

    # Stripe
    ('Stripe Publishable Key', r'pk_live_[0-9a-zA-Z]{24,}'),
    ('Stripe Secret Key', r'sk_live_[0-9a-zA-Z]{24,}'),
    ('Stripe Test Publishable Key', r'pk_test_[0-9a-zA-Z]{24,}'),
    ('Stripe Test Secret Key', r'sk_test_[0-9a-zA-Z]{24,}'),

    # GitHub
    ('GitHub Personal Access Token', r'ghp_[0-9a-zA-Z]{36}'),
    ('GitHub OAuth Token', r'gho_[0-9a-zA-Z]{36}'),
    ('GitHub App Token', r'ghs_[0-9a-zA-Z]{36}'),
    ('GitHub Refresh Token', r'ghr_[0-9a-zA-Z]{36}'),

    # Generic API Key patterns
    ('Generic API Key', r'(?i)(api[_-]?key|apikey)\s*[:=]\s*["\']?[0-9a-zA-Z\-_]{20,}["\']?'),
    ('Generic Secret', r'(?i)(secret|secret[_-]?key)\s*[:=]\s*["\']?[0-9a-zA-Z\-_]{20,}["\']?'),
    ('Bearer Token', r'(?i)bearer\s+[0-9a-zA-Z\-_\.]{20,}'),

    # JWT
    ('JWT Token', r'eyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*'),

    # Database connection strings
    ('MongoDB URI', r'mongodb(?:\+srv)?://[^/\s]+'),
    ('PostgreSQL URI', r'postgresql://[^/\s]+'),
    ('MySQL URI', r'mysql://[^/\s]+'),
    ('Redis URI', r'redis://[^/\s]+'),

    # Private keys
    ('Private Key (PEM)', r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----'),
    ('SSH Private Key', r'-----BEGIN OPENSSH PRIVATE KEY-----'),

    # Slack
    ('Slack Token', r'xox[baprs]-[0-9a-zA-Z]{10,48}'),

    # Twilio
    ('Twilio Account SID', r'AC[0-9a-fA-F]{32}'),
    ('Twilio Auth Token', r'(?i)twilio[_-]?auth[_-]?token\s*[:=]\s*["\']?[0-9a-fA-F]{32}["\']?'),

    # SendGrid
    ('SendGrid API Key', r'SG\.[0-9A-Za-z\-_]{22}\.[0-9A-ZazA\-_]{43}'),

    # Mailgun
    ('Mailgun API Key', r'key-[0-9a-zA-Z]{32}'),

    # Azure
    ('Azure Storage Key', r'(?i)azure[_-]?storage[_-]?key\s*[:=]\s*["\']?[0-9a-zA-Z/+=]{88}["\']?'),

    # Firebase
    ('Firebase Config', r'(?i)firebaseConfig\s*[:=]\s*\{[^}]*apiKey[^}]*\}'),
]

# Localhost/internal URL patterns
LOCALHOST_PATTERNS = [
    ('Localhost URL', r'(https?://)?(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(:\d+)?'),
    ('Private IP (RFC1918)', r'(https?://)?(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2[0-9]|3[0-1])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(:\d+)?'),
    ('Link-local', r'(https?://)?(169\.254\.\d{1,3}\.\d{1,3})(:\d+)?'),
    ('Internal hostname', r'(https?://)?([a-zA-Z0-9-]+\.(local|internal|corp|lan|test))(:\d+)?'),
    ('Cloud metadata', r'(https?://)?(169\.254\.169\.254|metadata\.google\.internal|metadata\.azure\.com|169\.254\.170\.2)(:\d+)?'),
]

# Common sensitive parameter names in URLs
SENSITIVE_URL_PARAMS = [
    'api_key', 'apikey', 'access_token', 'token', 'secret', 'password', 'passwd',
    'auth', 'authorization', 'bearer', 'jwt', 'session', 'csrf', 'xsrf',
    'private_key', 'privatekey', 'client_secret', 'clientsecret'
]


def scan_for_sensitive_data(response_text: str, response_headers: Dict, target_url: str) -> Dict[str, Any]:
    """
    Scan response content for sensitive data exposure:
    - API keys, secrets, tokens
    - Localhost/internal URLs
    - Sensitive URL parameters
    """
    findings = []
    content = response_text or ''

    # Also check common JS files referenced in HTML
    # For now, we scan the main response body

    # 1. Check for API keys and secrets
    for pattern_name, pattern in SENSITIVE_PATTERNS:
        matches = list(re.finditer(pattern, content, re.IGNORECASE | re.MULTILINE))
        for match in matches:
            # Get context around match
            start = max(0, match.start() - 50)
            end = min(len(content), match.end() + 50)
            context = content[start:end].replace('\n', ' ').strip()

            # Determine severity
            severity = _get_severity_for_pattern(pattern_name)

            findings.append({
                'category': 'Sensitive Data Exposure',
                'title': f'Exposed {pattern_name}',
                'severity': severity,
                'file': 'HTTP Response Body',
                'summary': f'Found potential {pattern_name.lower()} in response content',
                'failure_scenario': f'Attackers can extract {pattern_name.lower()} from client-side code or network responses',
                'remediation': f'Remove {pattern_name.lower()} from client-side code. Use environment variables and backend proxies for API calls.',
                'evidence': context[:200],
                'pattern_matched': pattern_name
            })

    # 2. Check for localhost/internal URLs
    for pattern_name, pattern in LOCALHOST_PATTERNS:
        matches = list(re.finditer(pattern, content, re.IGNORECASE | re.MULTILINE))
        for match in matches:
            start = max(0, match.start() - 50)
            end = min(len(content), match.end() + 50)
            context = content[start:end].replace('\n', ' ').strip()

            findings.append({
                'category': 'Internal Reference Exposure',
                'title': f'Internal Reference: {pattern_name}',
                'severity': 'Low',
                'file': 'HTTP Response Body',
                'summary': f'Found reference to internal/local address: {match.group()}',
                'failure_scenario': 'Internal infrastructure details exposed to external users',
                'remediation': 'Remove internal URLs from client-side code. Use relative paths or environment-specific configuration.',
                'evidence': context[:200],
                'matched_url': match.group()
            })

    # 3. Check for sensitive URL parameters in links
    url_param_findings = _scan_url_parameters(content)
    findings.extend(url_param_findings)

    # 4. Check for source maps (.map files) that might expose source code
    if '.map' in content:
        findings.append({
            'category': 'Source Map Exposure',
            'title': 'JavaScript Source Map Referenced',
            'severity': 'Low',
            'file': 'HTTP Response Body',
            'summary': 'Source map (.map) file referenced in production code',
            'failure_scenario': 'Attackers can reconstruct original source code from minified files',
            'remediation': 'Remove source map references from production builds or restrict access to .map files',
            'evidence': 'Reference to .map file found in response'
        })

    # 5. Check for debug/test endpoints
    debug_patterns = [
        (r'(?i)(debug|test|staging|dev)\.(js|json|php|asp|aspx|jsp)', 'Debug/Test Endpoint Reference'),
        (r'(?i)(swagger|api-docs|openapi)\.(json|yaml|yml)', 'API Documentation Exposed'),
        (r'(?i)\.git/', 'Git Directory Exposure'),
        (r'(?i)\.env', 'Environment File Exposure'),
    ]

    for pattern, title in debug_patterns:
        if re.search(pattern, content):
            findings.append({
                'category': 'Debug/Internal Exposure',
                'title': title,
                'severity': 'Medium',
                'file': 'HTTP Response Body',
                'summary': f'Reference to {title.lower()} found in client-side code',
                'failure_scenario': 'Internal tooling or debug endpoints accessible or referenced',
                'remediation': f'Remove references to {title.lower()} from production code. Restrict access to internal tooling.',
                'evidence': f'Pattern matched: {pattern}'
            })

    return {
        'findings': findings,
        'total_sensitive_findings': len([f for f in findings if f['category'] == 'Sensitive Data Exposure']),
        'total_internal_refs': len([f for f in findings if f['category'] == 'Internal Reference Exposure']),
        'total_debug_exposure': len([f for f in findings if f['category'] == 'Debug/Internal Exposure'])
    }


def _get_severity_for_pattern(pattern_name: str) -> str:
    """Determine severity based on pattern type."""
    critical_patterns = [
        'GitHub Personal Access Token', 'GitHub OAuth Token',
        'GitHub App Token', 'GitHub Refresh Token',
        'Private Key (PEM)', 'SSH Private Key',
        'Slack Token', 'Twilio Auth Token',
        'SendGrid API Key', 'Mailgun API Key',
        'Azure Storage Key', 'JWT Token'
    ]
    high_patterns = [
        'AWS Access Key ID', 'Google API Key', 'Google OAuth Client ID',
        'Stripe Publishable Key', 'Stripe Test Publishable Key',
        'MongoDB URI', 'PostgreSQL URI', 'MySQL URI', 'Redis URI',
        'Firebase Config'
    ]

    if pattern_name in critical_patterns:
        return 'Critical'
    elif pattern_name in high_patterns:
        return 'High'
    elif 'API Key' in pattern_name or 'Secret' in pattern_name or 'Token' in pattern_name:
        return 'High'
    elif pattern_name == 'AWS Session Token':
        return 'Medium'
    else:
        return 'Medium'


def _scan_url_parameters(content: str) -> List[Dict]:
    """Scan for sensitive parameters in URLs within the content."""
    findings = []

    # Find URLs in content
    url_pattern = r'(https?://[^\s<>"\']+)'
    urls = re.findall(url_pattern, content)

    for url in urls:
        # Check for sensitive query parameters
        for param in SENSITIVE_URL_PARAMS:
            param_pattern = rf'[?&]{param}=([^&"\'\s]+)'
            matches = re.findall(param_pattern, url, re.IGNORECASE)
            if matches:
                findings.append({
                    'category': 'Sensitive Data Exposure',
                    'title': f'Sensitive Parameter in URL: {param}',
                    'severity': 'Medium',
                    'file': 'HTTP Response Body',
                    'summary': f'URL contains sensitive parameter "{param}" in query string',
                    'failure_scenario': 'Sensitive data in URLs can be leaked via referrer headers, browser history, server logs',
                    'remediation': 'Use POST requests with body parameters for sensitive data. Never put secrets in URLs.',
                    'evidence': f'URL: {url[:200]}',
                    'matched_param': param
                })

    return findings


def extract_js_urls(html_content: str) -> List[str]:
    """Extract JavaScript file URLs from HTML for further scanning."""
    js_urls = []

    # Script src attributes
    script_pattern = r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']'
    js_urls.extend(re.findall(script_pattern, html_content, re.IGNORECASE))

    # Module imports
    import_pattern = r'import\s+["\']([^"\']+\.js[^"\']*)["\']'
    js_urls.extend(re.findall(import_pattern, html_content))

    # Dynamic imports
    dynamic_import = r'import\(["\']([^"\']+\.js[^"\']*)["\']\)'
    js_urls.extend(re.findall(dynamic_import, html_content))

    return list(set(js_urls))