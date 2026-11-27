"""
URL Injection Scanner

Safe assessment for injection vulnerabilities:
- SQL Injection indicators
- Reflected XSS indicators
- Open Redirect
- Path Traversal
- CRLF Injection
- URL Parameter Tampering
- URL Encoding/Normalization issues
- SSRF indicators

Uses harmless test inputs. Compares baseline vs test responses.
Avoids destructive payloads. Never exploits confirmed vulnerabilities.
"""

import re
import httpx
import logging
from typing import Dict, List, Any, Optional, Tuple
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from copy import deepcopy

from security_scanner.config import Config

logger = logging.getLogger(__name__)

# ========================================================================
# Severity Constants (must be defined before use)
# ========================================================================
SEVERITY_CRITICAL = "Critical"
SEVERITY_HIGH = "High"
SEVERITY_MEDIUM = "Medium"
SEVERITY_LOW = "Low"
SEVERITY_INFO = "Informational"

# ========================================================================
# Test Payloads (Safe, Non-Destructive)
# ========================================================================

# SQL Injection test payloads - safe, cause detectable differences
SQLI_PAYLOADS = [
    ("basic_quote", "'"),
    ("double_quote", '"'),
    ("comment", "--"),
    ("comment_hash", "#"),
    ("tautology", " OR 1=1"),
    ("tautology_comment", " OR 1=1 --"),
    ("union_null", " UNION SELECT NULL--"),
    ("sleep_mysql", " SLEEP(0)"),  # Zero sleep - safe
    ("sleep_pg", " PG_SLEEP(0)"),
    ("always_true", " AND 1=1"),
    ("always_false", " AND 1=2"),
]

# XSS test payloads - harmless, detectable
XSS_PAYLOADS = [
    ("basic_script", "<script>alert(1)</script>"),
    ("img_onerror", "<img src=x onerror=alert(1)>"),
    ("svg_onload", "<svg onload=alert(1)>"),
    ("event_handler", "\" onmouseover=alert(1) \""),
    ("javascript_uri", "javascript:alert(1)"),
    ("html_entity", "&#60;script&#62;alert(1)&#60;/script&#62;"),
    ("no_script", "test'\"<>"),
]

# Open Redirect payloads
REDIRECT_PAYLOADS = [
    ("external_domain", "https://evil.com"),
    ("external_with_path", "https://evil.com/path"),
    ("protocol_relative", "//evil.com"),
    ("data_uri", "data:text/html,<script>alert(1)</script>"),
    ("javascript_uri", "javascript:alert(1)"),
]

# Path Traversal payloads
TRAVERSAL_PAYLOADS = [
    ("basic_linux", "../../../etc/passwd"),
    ("basic_windows", "..\\..\\..\\windows\\system32\\drivers\\etc\\hosts"),
    ("url_encoded", "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd"),
    ("double_encoded", "%252e%252e%252f%252e%252e%252f%252e%252e%252fetc%252fpasswd"),
    ("unix_root", "/etc/passwd"),
    ("windows_root", "C:\\windows\\system32\\drivers\\etc\\hosts"),
]

# CRLF Injection payloads
CRLF_PAYLOADS = [
    ("basic", "%0d%0a"),
    ("reverse", "%0a%0d"),
    ("header_injection", "%0d%0aSet-Cookie: injected=test"),
    ("location_injection", "%0d%0aLocation: https://evil.com"),
]

# Parameter Tampering payloads
TAMPER_PAYLOADS = [
    ("type_change", "123"),
    ("array_injection", "[]"),
    ("object_injection", "{}"),
    ("null_byte", "%00"),
    ("long_string", "A" * 1000),
    ("negative_number", "-1"),
    ("float_injection", "1.5"),
    ("boolean_true", "true"),
    ("boolean_false", "false"),
]

# SSRF payloads (safe - only check for indicators, not actual SSRF)
SSRF_INDICATORS = [
    "127.0.0.1",
    "localhost",
    "169.254.169.254",
    "metadata.google.internal",
    "0.0.0.0",
    "[::1]",
]

# ========================================================================
# Helper Functions
# ========================================================================

def extract_parameters(response_text: str, response_url: str) -> Dict[str, List[str]]:
    """Extract all parameters from URL and forms in response."""
    params = {}

    # URL query parameters
    parsed = urlparse(response_url)
    url_params = parse_qs(parsed.query, keep_blank_values=True)
    for k, v in url_params.items():
        params.setdefault(k, []).extend(v)

    # Form parameters (basic extraction)
    form_inputs = re.findall(
        r'<input[^>]+name=["\']([^"\']+)["\'][^>]*>',
        response_text, re.IGNORECASE
    )
    for name in form_inputs:
        if name not in params:
            params[name] = [""]

    # Textarea
    textarea_names = re.findall(
        r'<textarea[^>]+name=["\']([^"\']+)["\']',
        response_text, re.IGNORECASE
    )
    for name in textarea_names:
        if name not in params:
            params[name] = [""]

    # Select
    select_names = re.findall(
        r'<select[^>]+name=["\']([^"\']+)["\']',
        response_text, re.IGNORECASE
    )
    for name in select_names:
        if name not in params:
            params[name] = [""]

    return params


def build_test_url(base_url: str, param_name: str, param_value: str,
                   original_params: Dict[str, List[str]]) -> str:
    """Build a test URL with modified parameter."""
    parsed = urlparse(base_url)

    # Build new query
    new_params = deepcopy(original_params)
    new_params[param_name] = [param_value]

    new_query = urlencode(new_params, doseq=True)
    new_parsed = parsed._replace(query=new_query)
    return urlunparse(new_parsed)


def compare_responses(baseline: httpx.Response, test: httpx.Response,
                      test_name: str) -> Dict[str, Any]:
    """Compare baseline and test responses for suspicious differences."""
    result = {
        "test_name": test_name,
        "baseline_status": baseline.status_code,
        "test_status": test.status_code,
        "status_changed": baseline.status_code != test.status_code,
        "length_diff": len(test.text) - len(baseline.text),
        "content_changed": baseline.text != test.text,
        "headers_changed": dict(baseline.headers) != dict(test.headers),
        "suspicious": False,
        "indicators": []
    }

    # Check for suspicious indicators
    if result["status_changed"]:
        if test.status_code >= 500:
            result["indicators"].append("Server error (5xx) - possible injection")
            result["suspicious"] = True
        elif test.status_code in [400, 403, 406, 422]:
            result["indicators"].append(f"Client error ({test.status_code}) - input validation/rejection")

    # Check for error messages in response
    error_indicators = [
        "sql syntax", "mysql", "postgresql", "sqlite", "ora-", "odbc",
        "syntax error", "unclosed quotation", "invalid query",
        "stack trace", "traceback", "exception",
        "warning:", "fatal error", "parse error"
    ]

    test_lower = test.text.lower()
    found_errors = [e for e in error_indicators if e in test_lower]
    if found_errors:
        result["indicators"].extend([f"Error indicator: {e}" for e in found_errors])
        result["suspicious"] = True

    # Check for reflected XSS payload
    xss_indicators = ["<script>", "onerror=", "onload=", "javascript:", "alert("]
    reflected = [x for x in xss_indicators if x in test.text and x not in baseline.text]
    if reflected:
        result["indicators"].extend([f"Reflected XSS indicator: {x}" for x in reflected])
        result["suspicious"] = True

    # Check for path traversal indicators
    traversal_indicators = ["root:", "daemon:", "bin:", "sys:", "adm:",
                           "[boot loader]", "[operating systems]"]
    found_trav = [t for t in traversal_indicators if t.lower() in test_lower]
    if found_trav:
        result["indicators"].extend([f"Path traversal indicator: {t}" for t in found_trav])
        result["suspicious"] = True

    # Check for redirect
    if test.status_code in [301, 302, 303, 307, 308]:
        location = test.headers.get("Location", "")
        if location and ("evil.com" in location or "javascript:" in location or "data:" in location):
            result["indicators"].append(f"Open redirect to: {location}")
            result["suspicious"] = True

    # Check for CRLF injection
    if any(h for h in test.headers if "injected" in str(test.headers[h]).lower()):
        result["indicators"].append("Possible CRLF injection - header manipulation")
        result["suspicious"] = True

    return result


def assess_confidence(indicators: List[str], test_category: str) -> Tuple[str, str]:
    """Assess confidence and severity based on indicators."""
    if not indicators:
        return "Low", SEVERITY_INFO

    # High confidence indicators
    high_conf = [
        "Server error (5xx)",
        "Error indicator: sql syntax",
        "Error indicator: mysql",
        "Error indicator: postgresql",
        "Error indicator: stack trace",
        "Reflected XSS indicator",
        "Path traversal indicator",
        "Open redirect to:",
        "Possible CRLF injection"
    ]

    # Medium confidence
    med_conf = [
        "Client error",
        "Error indicator:",
    ]

    has_high = any(h in str(indicators) for h in high_conf)
    has_med = any(m in str(indicators) for m in med_conf)

    if has_high:
        if test_category in ["SQL Injection", "XSS", "Path Traversal"]:
            return "High", SEVERITY_HIGH
        elif test_category == "Open Redirect":
            return "High", SEVERITY_MEDIUM
        elif test_category == "CRLF Injection":
            return "High", SEVERITY_MEDIUM
        else:
            return "High", SEVERITY_MEDIUM
    elif has_med:
        return "Medium", SEVERITY_LOW
    else:
        return "Low", SEVERITY_INFO


# ========================================================================
# Main Scanner Class
# ========================================================================

class URLInjectionScanner:
    """Safe URL injection vulnerability scanner."""

    def __init__(self, target_url: str, client: httpx.Client):
        self.target_url = target_url
        self.client = client
        self.baseline_response = None
        self.parameters = {}
        self.findings = []

    def scan(self, response_text: str) -> Dict[str, Any]:
        """Run all injection tests."""
        # Extract parameters
        self.parameters = extract_parameters(response_text, self.target_url)

        if not self.parameters:
            return {
                "findings": [],
                "summary": {
                    "total_tests": 0,
                    "parameters_tested": 0,
                    "vulnerabilities_found": 0,
                    "message": "No parameters found to test"
                }
            }

        # Get baseline response
        try:
            self.baseline_response = self.client.get(self.target_url, timeout=Config.REQUEST_TIMEOUT)
        except Exception as e:
            logger.warning(f"Could not get baseline response: {e}")
            return {
                "findings": [],
                "summary": {
                    "total_tests": 0,
                    "parameters_tested": 0,
                    "vulnerabilities_found": 0,
                    "error": f"Baseline request failed: {e}"
                }
            }

        # Run tests for each parameter
        for param_name, param_values in self.parameters.items():
            original_value = param_values[0] if param_values else ""
            self._test_parameter(param_name, original_value)

        # Also test URL path parameters (if any)
        self._test_path_parameters()

        # Summary
        vuln_count = sum(1 for f in self.findings if f.get("suspicious", False))

        return {
            "findings": self.findings,
            "summary": {
                "total_tests": len(self.findings),
                "parameters_tested": len(self.parameters),
                "vulnerabilities_found": vuln_count,
                "by_category": self._categorize_findings()
            }
        }

    def _test_parameter(self, param_name: str, original_value: str):
        """Test a single parameter with all payload categories."""
        original_params = extract_parameters("", self.target_url)

        # Skip if parameter value is too long (likely not injectable)
        if len(original_value) > 500:
            return

        # Test categories
        self._test_sqli(param_name, original_value, original_params)
        self._test_xss(param_name, original_value, original_params)
        self._test_open_redirect(param_name, original_value, original_params)
        self._test_path_traversal(param_name, original_value, original_params)
        self._test_crlf(param_name, original_value, original_params)
        self._test_tampering(param_name, original_value, original_params)

    def _make_request(self, url: str) -> Optional[httpx.Response]:
        """Make a safe request."""
        try:
            return self.client.get(url, timeout=Config.REQUEST_TIMEOUT)
        except Exception as e:
            logger.debug(f"Request failed for {url}: {e}")
            return None

    def _record_finding(self, param_name: str, category: str, test_name: str,
                        test_url: str, comparison: Dict, payload: str):
        """Record a finding from a test."""
        confidence, severity = assess_confidence(comparison["indicators"], category)

        finding = {
            "url": test_url,
            "parameter": param_name,
            "category": category,
            "test_name": test_name,
            "payload": payload,
            "baseline_status": comparison["baseline_status"],
            "test_status": comparison["test_status"],
            "status_changed": comparison["status_changed"],
            "length_diff": comparison["length_diff"],
            "content_changed": comparison["content_changed"],
            "indicators": comparison["indicators"],
            "suspicious": comparison["suspicious"],
            "confidence": confidence,
            "severity": severity,
            "endpoint": self.target_url,
            "remediation": self._get_remediation(category)
        }
        self.findings.append(finding)

    def _test_sqli(self, param_name: str, original_value: str, original_params: Dict):
        """Test for SQL Injection indicators."""
        for test_name, payload in SQLI_PAYLOADS:
            test_value = original_value + payload if original_value else payload
            test_url = build_test_url(self.target_url, param_name, test_value, original_params)

            test_resp = self._make_request(test_url)
            if not test_resp:
                continue

            comparison = compare_responses(self.baseline_response, test_resp, test_name)

            # Additional SQL-specific checks
            sql_indicators = [
                "sql syntax", "mysql_fetch", "ora-", "postgresql",
                "sqlite3", "syntax error", "unclosed quotation",
                "invalid query", "unknown column", "table doesn't exist"
            ]
            for ind in sql_indicators:
                if ind in test_resp.text.lower() and ind not in self.baseline_response.text.lower():
                    comparison["indicators"].append(f"SQL error indicator: {ind}")
                    comparison["suspicious"] = True

            self._record_finding(param_name, "SQL Injection", test_name,
                                test_url, comparison, payload)

    def _test_xss(self, param_name: str, original_value: str, original_params: Dict):
        """Test for Reflected XSS indicators."""
        for test_name, payload in XSS_PAYLOADS:
            test_value = original_value + payload if original_value else payload
            test_url = build_test_url(self.target_url, param_name, test_value, original_params)

            test_resp = self._make_request(test_url)
            if not test_resp:
                continue

            comparison = compare_responses(self.baseline_response, test_resp, test_name)

            # Check for reflection
            if payload in test_resp.text and payload not in self.baseline_response.text:
                comparison["indicators"].append(f"Payload reflected in response: {payload[:50]}")
                comparison["suspicious"] = True

            self._record_finding(param_name, "Reflected XSS", test_name,
                                test_url, comparison, payload)

    def _test_open_redirect(self, param_name: str, original_value: str, original_params: Dict):
        """Test for Open Redirect indicators."""
        # Only test parameters that look like redirect targets
        redirect_params = ["redirect", "url", "next", "return", "return_url",
                          "goto", "target", "dest", "destination", "continue"]
        if not any(rp in param_name.lower() for rp in redirect_params):
            return

        for test_name, payload in REDIRECT_PAYLOADS:
            test_url = build_test_url(self.target_url, param_name, payload, original_params)

            # Don't follow redirects for this test
            try:
                test_resp = self.client.get(test_url, timeout=Config.REQUEST_TIMEOUT, follow_redirects=False)
            except Exception:
                continue

            comparison = compare_responses(self.baseline_response, test_resp, test_name)

            # Check Location header
            location = test_resp.headers.get("Location", "")
            if location and ("evil.com" in location or "javascript:" in location or "data:" in location):
                comparison["indicators"].append(f"Redirects to external: {location}")
                comparison["suspicious"] = True

            self._record_finding(param_name, "Open Redirect", test_name,
                                test_url, comparison, payload)

    def _test_path_traversal(self, param_name: str, original_value: str, original_params: Dict):
        """Test for Path Traversal indicators."""
        # Only test file/path-like parameters
        path_params = ["file", "path", "document", "template", "view", "page",
                      "include", "load", "read", "download", "upload"]
        if not any(pp in param_name.lower() for pp in path_params):
            return

        for test_name, payload in TRAVERSAL_PAYLOADS:
            test_value = original_value + payload if original_value else payload
            test_url = build_test_url(self.target_url, param_name, test_value, original_params)

            test_resp = self._make_request(test_url)
            if not test_resp:
                continue

            comparison = compare_responses(self.baseline_response, test_resp, test_name)

            # Check for file content indicators
            file_indicators = ["root:", "daemon:", "bin:", "sys:", "adm:",
                              "[boot loader]", "[operating systems]",
                              "127.0.0.1", "localhost"]
            for ind in file_indicators:
                if ind in test_resp.text and ind not in self.baseline_response.text:
                    comparison["indicators"].append(f"File content indicator: {ind}")
                    comparison["suspicious"] = True

            self._record_finding(param_name, "Path Traversal", test_name,
                                test_url, comparison, payload)

    def _test_crlf(self, param_name: str, original_value: str, original_params: Dict):
        """Test for CRLF Injection indicators."""
        for test_name, payload in CRLF_PAYLOADS:
            test_value = original_value + payload if original_value else payload
            test_url = build_test_url(self.target_url, param_name, test_value, original_params)

            test_resp = self._make_request(test_url)
            if not test_resp:
                continue

            comparison = compare_responses(self.baseline_response, test_resp, test_name)

            # Check for header injection
            for header_name, header_value in test_resp.headers.items():
                if "injected" in header_value.lower() or "test" in header_value.lower():
                    if "injected" not in str(self.baseline_response.headers).lower():
                        comparison["indicators"].append(f"Header injection: {header_name}={header_value}")
                        comparison["suspicious"] = True

            self._record_finding(param_name, "CRLF Injection", test_name,
                                test_url, comparison, payload)

    def _test_tampering(self, param_name: str, original_value: str, original_params: Dict):
        """Test for Parameter Tampering / Type Confusion."""
        # Only test a subset to avoid too many requests
        for test_name, payload in TAMPER_PAYLOADS[:5]:  # Limit to 5
            test_url = build_test_url(self.target_url, param_name, payload, original_params)

            test_resp = self._make_request(test_url)
            if not test_resp:
                continue

            comparison = compare_responses(self.baseline_response, test_resp, test_name)

            # Check for type confusion errors
            if test_resp.status_code >= 500:
                comparison["indicators"].append(f"Server error with type change: {test_name}")
                comparison["suspicious"] = True

            self._record_finding(param_name, "Parameter Tampering", test_name,
                                test_url, comparison, payload)

    def _test_path_parameters(self):
        """Test for path parameter injection (REST-style URLs)."""
        # Extract path segments that look like IDs
        parsed = urlparse(self.target_url)
        path_parts = parsed.path.strip('/').split('/')

        for i, part in enumerate(path_parts):
            # Test numeric IDs
            if part.isdigit():
                # Try modifying the ID
                for test_name, payload in [("idor_increment", str(int(part) + 1)),
                                            ("idor_decrement", str(max(1, int(part) - 1))),
                                            ("idor_zero", "0"),
                                            ("idor_negative", "-1")]:
                    new_parts = path_parts.copy()
                    new_parts[i] = payload
                    new_path = '/' + '/'.join(new_parts)
                    test_parsed = parsed._replace(path=new_path)
                    test_url = urlunparse(test_parsed)

                    test_resp = self._make_request(test_url)
                    if not test_resp:
                        continue

                    comparison = compare_responses(self.baseline_response, test_resp, test_name)

                    if test_resp.status_code == 200 and test_resp.text != self.baseline_response.text:
                        comparison["indicators"].append("Different content for modified ID (possible IDOR)")
                        comparison["suspicious"] = True

                    self._record_finding(f"path_param_{i}", "IDOR/Path Parameter",
                                        test_name, test_url, comparison, payload)

    def _get_remediation(self, category: str) -> str:
        """Get remediation advice for category."""
        remediations = {
            "SQL Injection": "Use parameterized queries/prepared statements. Never concatenate user input into SQL. Implement input validation.",
            "Reflected XSS": "Implement output encoding. Use Content Security Policy (CSP). Validate and sanitize all user input.",
            "Open Redirect": "Validate redirect URLs against allow-list. Use relative paths. Avoid user-controlled redirect parameters.",
            "Path Traversal": "Validate and sanitize file paths. Use allow-lists. Resolve paths and verify they're within allowed directories.",
            "CRLF Injection": "Validate and sanitize all input. Reject CR/LF characters. Use safe header-setting APIs.",
            "Parameter Tampering": "Implement server-side validation. Use strong typing. Validate all parameters against expected types/ranges.",
            "IDOR/Path Parameter": "Implement proper authorization checks for object references. Use indirect references (UUIDs). Verify user owns resource."
        }
        return remediations.get(category, "Implement proper input validation and output encoding.")

    def _categorize_findings(self) -> Dict[str, int]:
        """Count findings by category."""
        counts = {}
        for f in self.findings:
            cat = f.get("category", "Unknown")
            counts[cat] = counts.get(cat, 0) + 1
        return counts


def scan_url_injection(target_url: str, response_text: str, client: httpx.Client) -> Dict[str, Any]:
    """
    Main entry point for URL injection scanning.

    Args:
        target_url: The target URL to scan
        response_text: The baseline response body
        client: Configured httpx.Client for making requests

    Returns:
        Dict with findings and summary
    """
    scanner = URLInjectionScanner(target_url, client)
    return scanner.scan(response_text)


# ========================================================================
# Staging Environment Check
# ========================================================================

def is_staging_environment(url: str) -> bool:
    """Check if URL appears to be a staging/test environment."""
    staging_indicators = [
        "staging", "stage", "test", "dev", "development",
        "qa", "uat", "sandbox", "preview", "demo"
    ]
    parsed = urlparse(url)
    hostname = parsed.netloc.lower()
    return any(ind in hostname for ind in staging_indicators)


def get_injection_scan_config(target_url: str) -> Dict[str, Any]:
    """Get configuration for injection scanning based on environment."""
    is_staging = is_staging_environment(target_url)

    return {
        "allow_active_tests": is_staging,
        "max_payloads_per_param": 10 if is_staging else 5,
        "test_idor": is_staging,
        "note": "Active injection tests only run against confirmed staging environments. "
                "Production scans use passive analysis only."
    }