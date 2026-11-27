import os

class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY', 'sec-scanner-default-secret-key-change-in-prod')
    DATABASE_PATH = os.path.join(os.path.dirname(__file__), 'scans.db')
    REQUEST_TIMEOUT = 10  # seconds
    MAX_REDIRECTS = 5
    MAX_RESPONSE_SIZE = 5 * 1024 * 1024  # 5 MB
    USER_AGENT = 'SecScannerBot/1.0 (+https://security-scanner.local/bot)'
    RATE_LIMIT_STORAGE_URL = 'memory://'

    # Blocked IP ranges / hosts for SSRF prevention
    BLOCKED_HOSTNAMES = {
        'localhost', 'ip6-localhost', 'ip6-loopback',
        'metadata.google.internal', '169.254.169.254'
    }

    # Advanced scanner settings
    OWASP_SCAN_ENABLED = True
    SECRET_SCAN_ENABLED = True
    INJECTION_SCAN_ENABLED = True

    # Injection scan settings
    INJECTION_MAX_PAYLOADS_PER_PARAM = 5
    INJECTION_TEST_STAGING_ONLY = True  # Only run active tests on staging

    # Secret scan settings
    SECRET_SCAN_JS_FILES = True
    SECRET_MAX_JS_FILES = 10

    # OWASP scan settings
    OWASP_MAX_ADDITIONAL_REQUESTS = 20