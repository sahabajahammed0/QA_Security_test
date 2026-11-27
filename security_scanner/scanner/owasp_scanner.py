"""
OWASP Top 10:2025 Security Assessment Scanner

Implements safe, non-destructive checks for all 10 OWASP categories.
Each check returns PASS, FAIL, WARNING, ERROR, NOT TESTED, or NOT APPLICABLE.
Never claims a complete category has been tested if only partial checks performed.
"""

import re
import httpx
import logging
from typing import Dict, List, Any, Optional
from urllib.parse import urlparse, urljoin, parse_qs

from security_scanner.config import Config

logger = logging.getLogger(__name__)

# Status constants
STATUS_PASS = "PASS"
STATUS_FAIL = "FAIL"
STATUS_WARNING = "WARNING"
STATUS_ERROR = "ERROR"
STATUS_NOT_TESTED = "NOT TESTED"
STATUS_NOT_APPLICABLE = "NOT APPLICABLE"

SEVERITY_CRITICAL = "Critical"
SEVERITY_HIGH = "High"
SEVERITY_MEDIUM = "Medium"
SEVERITY_LOW = "Low"
SEVERITY_INFO = "Informational"


class OWASPScanner:
    """OWASP Top 10:2025 Scanner with safe, non-destructive checks."""

    def __init__(self, target_url: str, client: Optional[httpx.Client] = None):
        self.target_url = target_url
        self.parsed = urlparse(target_url)
        self.base_url = f"{self.parsed.scheme}://{self.parsed.netloc}"
        self.client = client
        self.response_text = ""
        self.response_headers = {}
        self.status_code = 0

    def set_response_data(self, text: str, headers: Dict, status_code: int):
        self.response_text = text or ""
        self.response_headers = headers or {}
        self.status_code = status_code

    def run_all_checks(self) -> Dict[str, Any]:
        """Run all OWASP Top 10 checks and return structured results."""
        results = {
            "A01_broken_access_control": self.check_broken_access_control(),
            "A02_security_misconfiguration": self.check_security_misconfiguration(),
            "A03_software_supply_chain": self.check_software_supply_chain(),
            "A04_cryptographic_failures": self.check_cryptographic_failures(),
            "A05_injection": self.check_injection(),
            "A06_insecure_design": self.check_insecure_design(),
            "A07_authentication_failures": self.check_authentication_failures(),
            "A08_integrity_failures": self.check_integrity_failures(),
            "A09_logging_failures": self.check_logging_failures(),
            "A10_exception_handling": self.check_exception_handling(),
        }

        # Calculate category summary
        summary = self._calculate_summary(results)

        return {
            "categories": results,
            "summary": summary,
            "total_tests": sum(len(cat.get("tests", [])) for cat in results.values()),
            "disclaimer": "These checks are partial and non-exhaustive. A PASS status only indicates the specific test did not find evidence of the issue. Manual review and penetration testing are required for comprehensive coverage."
        }

    def _calculate_summary(self, results: Dict) -> Dict:
        """Calculate summary statistics across all categories."""
        total = 0
        passed = 0
        failed = 0
        warning = 0
        not_tested = 0

        for cat in results.values():
            for test in cat.get("tests", []):
                total += 1
                status = test.get("status", STATUS_NOT_TESTED)
                if status == STATUS_PASS:
                    passed += 1
                elif status == STATUS_FAIL:
                    failed += 1
                elif status == STATUS_WARNING:
                    warning += 1
                else:
                    not_tested += 1

        return {
            "total_tests": total,
            "passed": passed,
            "failed": failed,
            "warning": warning,
            "not_tested": not_tested,
            "coverage_note": f"Only {total} specific tests executed. OWASP categories require extensive manual testing."
        }

    def _make_finding(self, test_id: str, name: str, status: str, severity: str,
                      evidence: str, confidence: str, endpoint: str, remediation: str) -> Dict:
        """Create a standardized finding record."""
        return {
            "test_id": test_id,
            "name": name,
            "status": status,
            "severity": severity,
            "evidence": evidence,
            "confidence": confidence,
            "endpoint": endpoint,
            "remediation": remediation
        }

    # ========================================================================
    # A01: Broken Access Control
    # ========================================================================
    def check_broken_access_control(self) -> Dict:
        """Check for broken access control indicators."""
        tests = []

        # A01-01: Check for sensitive paths that should require auth
        sensitive_paths = [
            "/admin", "/administrator", "/wp-admin", "/phpmyadmin",
            "/api/users", "/api/admin", "/dashboard", "/account",
            "/settings", "/profile", "/api/v1/users", "/api/v2/users"
        ]

        for path in sensitive_paths[:10]:  # Limit checks
            test_url = urljoin(self.base_url, path)
            result = self._safe_get(test_url)

            if result["status_code"] == 200:
                tests.append(self._make_finding(
                    "A01-01", f"Accessible sensitive path: {path}",
                    STATUS_FAIL, SEVERITY_HIGH,
                    f"Path {path} returned 200 OK without authentication",
                    "Medium", test_url,
                    "Implement proper authentication and authorization checks for sensitive endpoints"
                ))
            elif result["status_code"] in [401, 403]:
                tests.append(self._make_finding(
                    "A01-01", f"Protected path: {path}",
                    STATUS_PASS, SEVERITY_INFO,
                    f"Path {path} correctly returns {result['status_code']}",
                    "High", test_url,
                    "Continue enforcing access controls"
                ))
            else:
                tests.append(self._make_finding(
                    "A01-01", f"Path check: {path}",
                    STATUS_NOT_TESTED, SEVERITY_INFO,
                    f"Path {path} returned {result['status_code']}",
                    "Low", test_url,
                    "Review manually if this path should be protected"
                ))

        # A01-02: Check for IDOR indicators in URLs
        idor_patterns = [
            r'/user/\d+', r'/api/user/\d+', r'/account/\d+',
            r'/order/\d+', r'/document/\d+', r'/file/\d+',
            r'id=\d+', r'user_id=\d+', r'account_id=\d+'
        ]

        for pattern in idor_patterns:
            if re.search(pattern, self.response_text, re.IGNORECASE):
                tests.append(self._make_finding(
                    "A01-02", "Potential IDOR pattern in response",
                    STATUS_WARNING, SEVERITY_MEDIUM,
                    f"Found pattern matching {pattern} in response",
                    "Low", self.target_url,
                    "Implement proper authorization checks for object references. Use indirect references."
                ))
                break  # Only report once

        # A01-03: Check for path traversal in parameters
        traversal_params = ['path', 'file', 'document', 'template', 'view', 'page']
        for param in traversal_params:
            if re.search(rf'{param}=', self.response_text, re.IGNORECASE):
                tests.append(self._make_finding(
                    "A01-03", f"Potential path parameter: {param}",
                    STATUS_WARNING, SEVERITY_LOW,
                    f"Found parameter '{param}' which could be used for path traversal",
                    "Low", self.target_url,
                    "Validate and sanitize file/path parameters. Use allow-lists for allowed paths."
                ))

        # A01-04: Check for missing authorization headers on state-changing endpoints
        if self.response_text:
            forms = re.findall(r'<form[^>]*method=["\']?post["\']?[^>]*>', self.response_text, re.IGNORECASE)
            if forms:
                tests.append(self._make_finding(
                    "A01-04", "POST forms detected - verify CSRF/authorization",
                    STATUS_WARNING, SEVERITY_MEDIUM,
                    f"Found {len(forms)} POST form(s) in response",
                    "Medium", self.target_url,
                    "Ensure all state-changing operations require authentication and CSRF tokens"
                ))

        return {"category": "A01: Broken Access Control", "tests": tests}

    # ========================================================================
    # A02: Security Misconfiguration
    # ========================================================================
    def check_security_misconfiguration(self) -> Dict:
        """Check for security misconfiguration indicators."""
        tests = []

        # A02-01: Check for directory listing
        dir_listing_indicators = [
            "Index of /", "Directory listing for", "Parent Directory",
            "<title>Index of", "Name</a></th><th>Last modified",
            "[DIR]", "[FILE]", "Index of /"
        ]

        has_dir_listing = any(indicator.lower() in self.response_text.lower()
                              for indicator in dir_listing_indicators)

        tests.append(self._make_finding(
            "A02-01", "Directory listing check",
            STATUS_FAIL if has_dir_listing else STATUS_PASS,
            SEVERITY_MEDIUM if has_dir_listing else SEVERITY_INFO,
            "Directory listing indicators found" if has_dir_listing else "No directory listing indicators detected",
            "High" if has_dir_listing else "Medium",
            self.target_url,
            "Disable directory listing in web server configuration"
        ))

        # A02-02: Check for debug information exposure
        debug_indicators = [
            "debug", "stack trace", "exception", "traceback",
            "sql syntax", "mysql error", "postgresql error",
            "oracle error", "sqlserver error", "syntax error"
        ]

        has_debug = any(indicator.lower() in self.response_text.lower()
                        for indicator in debug_indicators)

        tests.append(self._make_finding(
            "A02-02", "Debug information exposure",
            STATUS_WARNING if has_debug else STATUS_PASS,
            SEVERITY_MEDIUM if has_debug else SEVERITY_INFO,
            "Potential debug/error information in response" if has_debug else "No obvious debug information exposed",
            "Medium" if has_debug else "Low",
            self.target_url,
            "Disable debug mode in production. Configure custom error pages."
        ))

        # A02-03: Check for verbose error messages
        verbose_errors = [
            "internal server error", "500 internal server error",
            "unhandled exception", "nullpointer", "null reference",
            "undefined variable", "index out of bounds"
        ]

        has_verbose = any(err.lower() in self.response_text.lower()
                          for err in verbose_errors)

        tests.append(self._make_finding(
            "A02-03", "Verbose error messages",
            STATUS_WARNING if has_verbose else STATUS_PASS,
            SEVERITY_LOW if has_verbose else SEVERITY_INFO,
            "Verbose error messages may be exposed" if has_verbose else "No verbose errors detected",
            "Medium" if has_verbose else "Low",
            self.target_url,
            "Implement generic error pages. Log detailed errors server-side only."
        ))

        # A02-04: Check for unsafe HTTP methods (via OPTIONS request)
        if self.client:
            try:
                options_resp = self.client.options(self.target_url, timeout=5)
                allow_header = options_resp.headers.get("Allow", "").upper()
                unsafe_methods = ["PUT", "DELETE", "PATCH", "TRACE", "CONNECT"]
                found_unsafe = [m for m in unsafe_methods if m in allow_header]

                tests.append(self._make_finding(
                    "A02-04", "Unsafe HTTP methods allowed",
                    STATUS_FAIL if found_unsafe else STATUS_PASS,
                    SEVERITY_HIGH if found_unsafe else SEVERITY_INFO,
                    f"Allowed methods: {allow_header}. Unsafe: {found_unsafe}" if found_unsafe
                    else f"Allowed methods: {allow_header}",
                    "High",
                    self.target_url,
                    "Disable unnecessary HTTP methods. Only allow GET, POST, HEAD for most endpoints."
                ))
            except Exception:
                tests.append(self._make_finding(
                    "A02-04", "Unsafe HTTP methods check",
                    STATUS_ERROR, SEVERITY_INFO,
                    "Could not perform OPTIONS request",
                    "Low", self.target_url,
                    "Manually verify allowed HTTP methods"
                ))

        # A02-05: Check for default credentials/pages (basic check)
        default_indicators = [
            "welcome to nginx", "apache2 ubuntu default",
            "iis windows server", "default web site",
            "tomcat", "jetty", "jboss", "weblogic"
        ]

        has_default = any(ind.lower() in self.response_text.lower()
                          for ind in default_indicators)

        tests.append(self._make_finding(
            "A02-05", "Default server pages/configurations",
            STATUS_WARNING if has_default else STATUS_PASS,
            SEVERITY_LOW if has_default else SEVERITY_INFO,
            "Possible default server page detected" if has_default else "No default pages detected",
            "Low",
            self.target_url,
            "Replace default pages with custom content. Remove default applications."
        ))

        return {"category": "A02: Security Misconfiguration", "tests": tests}

    # ========================================================================
    # A03: Software Supply Chain Failures
    # ========================================================================
    def check_software_supply_chain(self) -> Dict:
        """Check for software supply chain failure indicators."""
        tests = []

        # A03-01: Check for exposed dependency manifests
        manifest_files = [
            "package.json", "package-lock.json", "yarn.lock",
            "requirements.txt", "Pipfile", "Pipfile.lock",
            "pom.xml", "build.gradle", "composer.json",
            "Gemfile", "Gemfile.lock", "go.mod", "go.sum",
            "Cargo.toml", "Cargo.lock", "nuget.config"
        ]

        found_manifests = []
        for manifest in manifest_files:
            # Check if manifest is referenced in HTML/JS
            if manifest in self.response_text:
                found_manifests.append(manifest)

        tests.append(self._make_finding(
            "A03-01", "Exposed dependency manifests",
            STATUS_WARNING if found_manifests else STATUS_PASS,
            SEVERITY_LOW if found_manifests else SEVERITY_INFO,
            f"Found references to: {', '.join(found_manifests)}" if found_manifests
            else "No dependency manifests referenced in response",
            "Medium" if found_manifests else "Low",
            self.target_url,
            "Do not expose dependency files. Use build tools to bundle dependencies."
        ))

        # A03-02: Check for source map references
        if ".map" in self.response_text:
            tests.append(self._make_finding(
                "A03-02", "Source map files referenced",
                STATUS_WARNING, SEVERITY_LOW,
                "Source map (.map) files referenced in production",
                "High",
                self.target_url,
                "Remove source map references from production builds or restrict access"
            ))
        else:
            tests.append(self._make_finding(
                "A03-02", "Source map files check",
                STATUS_PASS, SEVERITY_INFO,
                "No source map references found",
                "Medium", self.target_url,
                "Continue excluding source maps from production"
            ))

        # A03-03: Check for build artifact references
        build_artifacts = [".min.js.map", ".min.css.map", "webpack://",
                           "sourceMappingURL", "dist/", "build/"]

        found_artifacts = [a for a in build_artifacts if a in self.response_text]

        tests.append(self._make_finding(
            "A03-03", "Build artifact references",
            STATUS_WARNING if found_artifacts else STATUS_PASS,
            SEVERITY_LOW if found_artifacts else SEVERITY_INFO,
            f"Found build references: {', '.join(found_artifacts)}" if found_artifacts
            else "No obvious build artifact references",
            "Low",
            self.target_url,
            "Review build output references. Ensure only production bundles are served."
        ))

        # A03-04: Check for version information in headers
        version_headers = ["X-Powered-By", "Server", "X-Version", "X-AspNet-Version"]
        exposed_versions = []
        for header in version_headers:
            if header.lower() in [h.lower() for h in self.response_headers]:
                exposed_versions.append(f"{header}: {self.response_headers.get(header)}")

        tests.append(self._make_finding(
            "A03-04", "Version information in headers",
            STATUS_WARNING if exposed_versions else STATUS_PASS,
            SEVERITY_LOW if exposed_versions else SEVERITY_INFO,
            f"Exposed version headers: {', '.join(exposed_versions)}" if exposed_versions
            else "No version headers exposed",
            "High",
            self.target_url,
            "Remove or obfuscate version headers. Use generic server tokens."
        ))

        # A03-05: Note about vulnerability database checking (requires external API)
        tests.append(self._make_finding(
            "A03-05", "Known vulnerability check (CVE/NVD)",
            STATUS_NOT_TESTED, SEVERITY_INFO,
            "Requires integration with vulnerability database (NVD, GitHub Advisory, etc.)",
            "N/A",
            self.target_url,
            "Integrate with vulnerability scanning tools (OWASP Dependency Check, Snyk, etc.)"
        ))

        return {"category": "A03: Software Supply Chain Failures", "tests": tests}

    # ========================================================================
    # A04: Cryptographic Failures
    # ========================================================================
    def check_cryptographic_failures(self) -> Dict:
        """Check for cryptographic failure indicators."""
        tests = []

        # A04-01: Check if HTTPS is enforced
        if self.parsed.scheme == "http":
            tests.append(self._make_finding(
                "A04-01", "HTTPS enforcement",
                STATUS_FAIL, SEVERITY_CRITICAL,
                "Site accessed via HTTP (not HTTPS)",
                "High", self.target_url,
                "Enforce HTTPS for all pages. Implement HSTS."
            ))
        else:
            tests.append(self._make_finding(
                "A04-01", "HTTPS enforcement",
                STATUS_PASS, SEVERITY_INFO,
                "Site accessed via HTTPS",
                "High", self.target_url,
                "Continue enforcing HTTPS"
            ))

        # A04-02: Check for HSTS header
        hsts = self.response_headers.get("Strict-Transport-Security", "")
        if hsts:
            tests.append(self._make_finding(
                "A04-02", "HSTS header present",
                STATUS_PASS, SEVERITY_INFO,
                f"HSTS: {hsts}",
                "High", self.target_url,
                "Ensure max-age is at least 31536000 (1 year) and includeSubDomains"
            ))
        else:
            tests.append(self._make_finding(
                "A04-02", "HSTS header missing",
                STATUS_FAIL, SEVERITY_HIGH,
                "Strict-Transport-Security header not present",
                "High", self.target_url,
                "Add HSTS header with appropriate max-age and includeSubDomains"
            ))

        # A04-03: Check for secure cookies
        cookie_header = self.response_headers.get("Set-Cookie", "")
        if cookie_header:
            has_secure = "secure" in cookie_header.lower()
            has_httponly = "httponly" in cookie_header.lower()
            has_samesite = "samesite" in cookie_header.lower()

            if not has_secure:
                tests.append(self._make_finding(
                    "A04-03", "Cookie missing Secure flag",
                    STATUS_FAIL, SEVERITY_HIGH,
                    "Session cookies transmitted without Secure flag",
                    "High", self.target_url,
                    "Add Secure flag to all cookies on HTTPS sites"
                ))
            else:
                tests.append(self._make_finding(
                    "A04-03", "Cookie Secure flag present",
                    STATUS_PASS, SEVERITY_INFO,
                    "Cookies have Secure flag",
                    "High", self.target_url,
                    "Continue using Secure flag on cookies"
                ))

            if not has_httponly:
                tests.append(self._make_finding(
                    "A04-04", "Cookie missing HttpOnly flag",
                    STATUS_FAIL, SEVERITY_HIGH,
                    "Session cookies accessible to JavaScript",
                    "High", self.target_url,
                    "Add HttpOnly flag to session cookies"
                ))
            else:
                tests.append(self._make_finding(
                    "A04-04", "Cookie HttpOnly flag present",
                    STATUS_PASS, SEVERITY_INFO,
                    "Cookies have HttpOnly flag",
                    "High", self.target_url,
                    "Continue using HttpOnly flag on cookies"
                ))

            if not has_samesite:
                tests.append(self._make_finding(
                    "A04-05", "Cookie missing SameSite attribute",
                    STATUS_WARNING, SEVERITY_MEDIUM,
                    "Cookies lack SameSite attribute (CSRF risk)",
                    "Medium", self.target_url,
                    "Add SameSite=Strict or SameSite=Lax to cookies"
                ))
            else:
                tests.append(self._make_finding(
                    "A04-05", "Cookie SameSite attribute present",
                    STATUS_PASS, SEVERITY_INFO,
                    "Cookies have SameSite attribute",
                    "Medium", self.target_url,
                    "Continue using SameSite attribute"
                ))

        # A04-06: Check for sensitive data in HTTP (if HTTP)
        if self.parsed.scheme == "http":
            sensitive_in_http = any(kw in self.response_text.lower()
                                    for kw in ["password", "secret", "token", "api_key", "credit card", "ssn"])
            if sensitive_in_http:
                tests.append(self._make_finding(
                    "A04-06", "Sensitive data over HTTP",
                    STATUS_FAIL, SEVERITY_CRITICAL,
                    "Potential sensitive data transmitted over unencrypted HTTP",
                    "High", self.target_url,
                    "Migrate entirely to HTTPS. Never transmit sensitive data over HTTP."
                ))

        # A04-07: Check for exposed cryptographic material
        crypto_patterns = [
            (r'-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----', "Private key"),
            (r'-----BEGIN CERTIFICATE-----', "Certificate in response"),
            (r'(?i)private[_-]?key\s*[:=]\s*["\']?[0-9a-zA-Z/+=]{40,}', "Private key in code"),
            (r'(?i)secret[_-]?key\s*[:=]\s*["\']?[0-9a-zA-Z/+=]{32,}', "Secret key in code"),
        ]

        for pattern, desc in crypto_patterns:
            if re.search(pattern, self.response_text):
                tests.append(self._make_finding(
                    "A04-07", f"Exposed cryptographic material: {desc}",
                    STATUS_FAIL, SEVERITY_CRITICAL,
                    f"Found {desc.lower()} in response",
                    "High", self.target_url,
                    "Never expose private keys or secrets in client-side code. Use secure key management."
                ))
                break  # Report once

        return {"category": "A04: Cryptographic Failures", "tests": tests}

    # ========================================================================
    # A05: Injection
    # ========================================================================
    def check_injection(self) -> Dict:
        """Check for injection vulnerability indicators."""
        tests = []

        # A05-01: SQL Injection indicators in error messages
        sql_errors = [
            "sql syntax", "mysql_fetch", "ora-01756", "ora-00933",
            "postgresql error", "pg_query", "sqlite3_prepare",
            "microsoft ole db provider for sql server", "odbc sql server driver",
            "unclosed quotation mark", "syntax error near", "invalid column name",
            "unknown column", "table doesn't exist", "column doesn't exist"
        ]

        found_sql = [e for e in sql_errors if e.lower() in self.response_text.lower()]

        tests.append(self._make_finding(
            "A05-01", "SQL error messages in response",
            STATUS_WARNING if found_sql else STATUS_PASS,
            SEVERITY_HIGH if found_sql else SEVERITY_INFO,
            f"Found SQL error indicators: {', '.join(found_sql)}" if found_sql
            else "No obvious SQL error messages in response",
            "Medium" if found_sql else "Low",
            self.target_url,
            "Implement parameterized queries. Use generic error pages."
        ))

        # A05-02: XSS indicators - check for reflected input
        xss_patterns = [
            r'<script[^>]*>.*?</script>',
            r'on\w+\s*=',
            r'javascript:',
            r'<img[^>]+onerror\s*=',
            r'<svg[^>]+onload\s*=',
            r'alert\s*\(',
            r'prompt\s*\(',
            r'confirm\s*\(',
        ]

        found_xss = []
        for pattern in xss_patterns:
            if re.search(pattern, self.response_text, re.IGNORECASE):
                found_xss.append(pattern)

        tests.append(self._make_finding(
            "A05-02", "Potential XSS patterns in response",
            STATUS_WARNING if found_xss else STATUS_PASS,
            SEVERITY_HIGH if found_xss else SEVERITY_INFO,
            f"Found {len(found_xss)} potential XSS patterns" if found_xss
            else "No obvious XSS patterns in response",
            "Low" if found_xss else "Low",
            self.target_url,
            "Implement output encoding. Use CSP. Validate and sanitize all user input."
        ))

        # A05-03: Check for path traversal patterns
        traversal_patterns = [
            r'\.\./', r'\.\.\\', r'%2e%2e%2f', r'%2e%2e%5c',
            r'etc/passwd', r'c:\\windows', r'boot\.ini',
            r'proc/self/environ', r'/proc/version'
        ]

        found_traversal = [p for p in traversal_patterns if re.search(p, self.response_text, re.IGNORECASE)]

        tests.append(self._make_finding(
            "A05-03", "Path traversal patterns in response",
            STATUS_WARNING if found_traversal else STATUS_PASS,
            SEVERITY_HIGH if found_traversal else SEVERITY_INFO,
            f"Found path traversal indicators: {', '.join(found_traversal)}" if found_traversal
            else "No obvious path traversal patterns",
            "Low" if found_traversal else "Low",
            self.target_url,
            "Validate and sanitize file path inputs. Use allow-lists for allowed paths."
        ))

        # A05-04: Check for command injection indicators
        cmd_patterns = [
            r';ls\s', r';cat\s', r';id\s', r';whoami',
            r'`\s*(ls|cat|id|whoami|pwd|uname)\s*`',
            r'\$\s*\(\s*(ls|cat|id|whoami|pwd|uname)\s*\)',
            r'&&\s*(ls|cat|id|whoami|pwd|uname)',
            r'\|\s*(ls|cat|id|whoami|pwd|uname)'
        ]

        found_cmd = [p for p in cmd_patterns if re.search(p, self.response_text, re.IGNORECASE)]

        tests.append(self._make_finding(
            "A05-04", "Command injection patterns",
            STATUS_WARNING if found_cmd else STATUS_PASS,
            SEVERITY_HIGH if found_cmd else SEVERITY_INFO,
            f"Found command injection indicators: {len(found_cmd)}" if found_cmd
            else "No obvious command injection patterns",
            "Low" if found_cmd else "Low",
            self.target_url,
            "Avoid shell commands. Use parameterized APIs. Validate all input."
        ))

        # A05-05: Check for CRLF injection indicators
        crlf_patterns = [
            r'%0d%0a', r'%0a%0d', r'\r\n', r'\n\r',
            r'set-cookie:', r'location:', r'content-type:'
        ]

        found_crlf = [p for p in crlf_patterns if re.search(p, self.response_text, re.IGNORECASE)]

        tests.append(self._make_finding(
            "A05-05", "CRLF injection indicators",
            STATUS_WARNING if found_crlf else STATUS_PASS,
            SEVERITY_MEDIUM if found_crlf else SEVERITY_INFO,
            f"Found CRLF patterns: {len(found_crlf)}" if found_crlf
            else "No obvious CRLF injection patterns",
            "Low" if found_crlf else "Low",
            self.target_url,
            "Validate and sanitize all headers and user input. Reject CR/LF characters."
        ))

        # A05-06: Check for unsafe input handling patterns
        unsafe_patterns = [
            r'eval\s*\(',
            r'innerHTML\s*=',
            r'document\.write\s*\(',
            r'dangerouslySetInnerHTML',
            r'v-html\s*=',
        ]

        found_unsafe = [p for p in unsafe_patterns if re.search(p, self.response_text, re.IGNORECASE)]

        tests.append(self._make_finding(
            "A05-06", "Unsafe input handling in client code",
            STATUS_WARNING if found_unsafe else STATUS_PASS,
            SEVERITY_MEDIUM if found_unsafe else SEVERITY_INFO,
            f"Found unsafe patterns: {', '.join(found_unsafe)}" if found_unsafe
            else "No obvious unsafe input handling patterns",
            "Low" if found_unsafe else "Low",
            self.target_url,
            "Avoid eval, innerHTML, document.write. Use safe DOM APIs and template escaping."
        ))

        return {"category": "A05: Injection", "tests": tests}

    # ========================================================================
    # A06: Insecure Design
    # ========================================================================
    def check_insecure_design(self) -> Dict:
        """Check for insecure design indicators."""
        tests = []

        # A06-01: Check for missing rate limiting
        # This is a passive check - we look for indicators
        tests.append(self._make_finding(
            "A06-01", "Rate limiting check",
            STATUS_NOT_TESTED, SEVERITY_INFO,
            "Rate limiting cannot be verified passively. Requires active testing.",
            "N/A", self.target_url,
            "Implement rate limiting on authentication, API, and sensitive endpoints. Test with load."
        ))

        # A06-02: Check for CAPTCHA/bot protection on auth forms
        auth_forms = re.findall(r'<form[^>]*>.*?(?:password|login|signin).*?</form>',
                                self.response_text, re.IGNORECASE | re.DOTALL)

        has_captcha = any("captcha" in form.lower() or "recaptcha" in form.lower()
                          or "hcaptcha" in form.lower() for form in auth_forms)

        if auth_forms:
            tests.append(self._make_finding(
                "A06-02", "CAPTCHA/bot protection on auth forms",
                STATUS_PASS if has_captcha else STATUS_WARNING,
                SEVERITY_INFO if has_captcha else SEVERITY_MEDIUM,
                f"Found {len(auth_forms)} auth form(s). CAPTCHA: {'Yes' if has_captcha else 'No'}",
                "Medium",
                self.target_url,
                "Implement CAPTCHA or rate limiting on authentication endpoints"
            ))
        else:
            tests.append(self._make_finding(
                "A06-02", "CAPTCHA/bot protection check",
                STATUS_NOT_APPLICABLE, SEVERITY_INFO,
                "No authentication forms detected in response",
                "Low", self.target_url,
                "Verify authentication pages have bot protection"
            ))

        # A06-03: Check for business logic indicators
        # Look for common business logic patterns
        business_logic_patterns = [
            (r'coupon|promo|discount', "Coupon/discount logic"),
            (r'cart|checkout|order', "Shopping cart/checkout"),
            (r'transfer|payment|billing', "Payment processing"),
            (r'reset.*password|forgot.*password', "Password reset flow"),
            (r'2fa|two.factor|mfa', "Multi-factor authentication"),
        ]

        found_logic = []
        for pattern, desc in business_logic_patterns:
            if re.search(pattern, self.response_text, re.IGNORECASE):
                found_logic.append(desc)

        tests.append(self._make_finding(
            "A06-03", "Business logic patterns detected",
            STATUS_WARNING if found_logic else STATUS_NOT_APPLICABLE,
            SEVERITY_INFO,
            f"Found business logic areas: {', '.join(found_logic)}" if found_logic
            else "No common business logic patterns detected",
            "Low",
            self.target_url,
            "Review business logic flows for bypasses. Test with authorized test cases."
        ))

        # A06-04: Check for missing anti-automation
        if auth_forms:
            tests.append(self._make_finding(
                "A06-04", "Anti-automation on authentication",
                STATUS_WARNING, SEVERITY_MEDIUM,
                "Authentication forms present - verify anti-automation measures",
                "Medium", self.target_url,
                "Implement CAPTCHA, rate limiting, account lockout, device fingerprinting"
            ))
        else:
            tests.append(self._make_finding(
                "A06-04", "Anti-automation check",
                STATUS_NOT_APPLICABLE, SEVERITY_INFO,
                "No authentication endpoints found in current response",
                "Low", self.target_url,
                "Verify anti-automation on all authentication endpoints"
            ))

        return {"category": "A06: Insecure Design", "tests": tests}

    # ========================================================================
    # A07: Authentication Failures
    # ========================================================================
    def check_authentication_failures(self) -> Dict:
        """Check for authentication failure indicators."""
        tests = []

        # A07-01: Check for login endpoints
        login_patterns = [
            r'<form[^>]*action=["\'][^"\']*(?:login|signin|auth)[^"\']*["\']',
            r'(?:login|signin|sign_in|log_in)',
            r'name=["\'](?:username|email|user|login)["\']',
            r'type=["\']password["\']'
        ]

        found_login = any(re.search(p, self.response_text, re.IGNORECASE) for p in login_patterns)

        tests.append(self._make_finding(
            "A07-01", "Login endpoint detection",
            STATUS_WARNING if found_login else STATUS_NOT_APPLICABLE,
            SEVERITY_INFO,
            "Login form detected in response" if found_login else "No login form in current response",
            "Medium" if found_login else "Low",
            self.target_url,
            "Ensure login endpoints have proper security: rate limiting, CAPTCHA, secure cookies"
        ))

        # A07-02: Check authentication-related headers
        auth_headers = {
            "X-Frame-Options": "Clickjacking protection on auth pages",
            "Content-Security-Policy": "CSP on auth pages",
            "Referrer-Policy": "Referrer policy on auth pages"
        }

        missing_auth_headers = []
        for header, desc in auth_headers.items():
            if header.lower() not in [h.lower() for h in self.response_headers]:
                missing_auth_headers.append(f"{header} ({desc})")

        tests.append(self._make_finding(
            "A07-02", "Security headers on auth endpoints",
            STATUS_WARNING if missing_auth_headers else STATUS_PASS,
            SEVERITY_MEDIUM if missing_auth_headers else SEVERITY_INFO,
            f"Missing headers: {', '.join(missing_auth_headers)}" if missing_auth_headers
            else "Security headers present",
            "High",
            self.target_url,
            "Add security headers to all authentication endpoints"
        ))

        # A07-03: Check session cookie security
        cookie_header = self.response_headers.get("Set-Cookie", "")
        if cookie_header:
            session_cookies = re.findall(r'(\w+)=([^;]+);', cookie_header)
            session_names = ['session', 'sessionid', 'sid', 'jsessionid', 'phpsessid', 'asp.net_sessionid']

            found_session = False
            for name, value in session_cookies:
                if any(sn in name.lower() for sn in session_names):
                    found_session = True
                    has_secure = "secure" in cookie_header.lower()
                    has_httponly = "httponly" in cookie_header.lower()
                    has_samesite = "samesite" in cookie_header.lower()

                    if not (has_secure and has_httponly and has_samesite):
                        tests.append(self._make_finding(
                            "A07-03", f"Session cookie security: {name}",
                            STATUS_FAIL, SEVERITY_HIGH,
                            f"Session cookie missing security flags: Secure={has_secure}, HttpOnly={has_httponly}, SameSite={has_samesite}",
                            "High", self.target_url,
                            "Ensure session cookies have Secure, HttpOnly, and SameSite=Strict/Lax"
                        ))
                    else:
                        tests.append(self._make_finding(
                            "A07-03", f"Session cookie security: {name}",
                            STATUS_PASS, SEVERITY_INFO,
                            "Session cookie has all security flags",
                            "High", self.target_url,
                            "Continue enforcing secure session cookies"
                        ))
                    break

            if not found_session:
                tests.append(self._make_finding(
                    "A07-03", "Session cookie detection",
                    STATUS_NOT_TESTED, SEVERITY_INFO,
                    "No standard session cookie names found",
                    "Low", self.target_url,
                    "Verify session management implementation"
                ))
        else:
            tests.append(self._make_finding(
                "A07-03", "Session cookie check",
                STATUS_NOT_TESTED, SEVERITY_INFO,
                "No Set-Cookie header in response",
                "Low", self.target_url,
                "Verify session management implementation"
            ))

        # A07-04: Check for password autocomplete
        if 'autocomplete="off"' in self.response_text.lower() or 'autocomplete="new-password"' in self.response_text.lower():
            tests.append(self._make_finding(
                "A07-04", "Password autocomplete handling",
                STATUS_PASS, SEVERITY_INFO,
                "Autocomplete disabled or set to new-password on password fields",
                "Medium", self.target_url,
                "Continue using autocomplete=new-password for password fields"
            ))
        else:
            tests.append(self._make_finding(
                "A07-04", "Password autocomplete check",
                STATUS_WARNING, SEVERITY_LOW,
                "Password fields may allow autocomplete (credential caching risk)",
                "Low", self.target_url,
                "Set autocomplete=new-password on password fields, autocomplete=off on sensitive fields"
            ))

        return {"category": "A07: Authentication Failures", "tests": tests}

    # ========================================================================
    # A08: Software or Data Integrity Failures
    # ========================================================================
    def check_integrity_failures(self) -> Dict:
        """Check for integrity failure indicators."""
        tests = []

        # A08-01: Check for subresource integrity (SRI)
        sri_pattern = r'integrity\s*=\s*["\']sha(?:256|384|512)-[a-zA-Z0-9+/=]+["\']'
        has_sri = bool(re.search(sri_pattern, self.response_text))
        external_scripts = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', self.response_text, re.IGNORECASE)
        external_count = len([s for s in external_scripts if s.startswith('http')])

        tests.append(self._make_finding(
            "A08-01", "Subresource Integrity (SRI) on external scripts",
            STATUS_PASS if has_sri else (STATUS_WARNING if external_count > 0 else STATUS_NOT_APPLICABLE),
            SEVERITY_INFO if has_sri else (SEVERITY_MEDIUM if external_count > 0 else SEVERITY_INFO),
            f"Found {external_count} external scripts. SRI: {'Yes' if has_sri else 'No'}",
            "High",
            self.target_url,
            "Add integrity attributes to all external script and stylesheet references"
        ))

        # A08-02: Check for unsafe third-party resource loading
        unsafe_third_party = [
            r'src=["\']http://',  # HTTP resources on HTTPS page
            r'href=["\']http://',  # HTTP stylesheets on HTTPS page
        ]

        mixed_content = []
        for pattern in unsafe_third_party:
            if self.parsed.scheme == "https":
                matches = re.findall(pattern, self.response_text, re.IGNORECASE)
                mixed_content.extend(matches)

        tests.append(self._make_finding(
            "A08-02", "Mixed content (HTTP resources on HTTPS)",
            STATUS_FAIL if mixed_content else STATUS_PASS,
            SEVERITY_HIGH if mixed_content else SEVERITY_INFO,
            f"Found {len(mixed_content)} HTTP resources on HTTPS page" if mixed_content
            else "No mixed content detected",
            "High",
            self.target_url,
            "Ensure all resources load over HTTPS. Use CSP upgrade-insecure-requests."
        ))

        # A08-03: Check for exposed build/deployment artifacts
        deploy_artifacts = [
            ".git/", ".github/", ".gitlab/", ".bitbucket/",
            "docker-compose", "Dockerfile", "kubernetes/", "k8s/",
            ".env", ".env.", "config.json", "settings.json",
            "webpack.config", "vite.config", "rollup.config",
            "jenkins", ".circleci/", ".github/workflows/"
        ]

        found_artifacts = [a for a in deploy_artifacts if a in self.response_text]

        tests.append(self._make_finding(
            "A08-03", "Exposed deployment/build artifacts",
            STATUS_WARNING if found_artifacts else STATUS_PASS,
            SEVERITY_MEDIUM if found_artifacts else SEVERITY_INFO,
            f"Found references to: {', '.join(found_artifacts)}" if found_artifacts
            else "No deployment artifacts referenced",
            "Medium" if found_artifacts else "Low",
            self.target_url,
            "Remove build/deployment artifacts from production. Use .gitignore and build filters."
        ))

        # A08-04: Check for unsafe deserialization patterns
        deserialize_patterns = [
            r'pickle\.loads?',
            r'marshal\.loads?',
            r'yaml\.load\s*\(',
            r'ObjectInputStream',
            r'BinaryFormatter',
            r'JSON\.parse\s*\(.*eval',
        ]

        found_deserialize = [p for p in deserialize_patterns if re.search(p, self.response_text, re.IGNORECASE)]

        tests.append(self._make_finding(
            "A08-04", "Unsafe deserialization patterns",
            STATUS_WARNING if found_deserialize else STATUS_PASS,
            SEVERITY_HIGH if found_deserialize else SEVERITY_INFO,
            f"Found unsafe deserialization patterns: {', '.join(found_deserialize)}" if found_deserialize
            else "No obvious unsafe deserialization patterns",
            "Low" if found_deserialize else "Low",
            self.target_url,
            "Avoid deserializing untrusted data. Use safe formats (JSON) with schema validation."
        ))

        return {"category": "A08: Software or Data Integrity Failures", "tests": tests}

    # ========================================================================
    # A09: Security Logging and Alerting Failures
    # ========================================================================
    def check_logging_failures(self) -> Dict:
        """Check for logging failure indicators."""
        tests = []

        # A09-01: Check for exposed log files
        log_patterns = [
            r'\.log["\']', r'\.log>', r'access\.log', r'error\.log',
            r'debug\.log', r'application\.log', r'security\.log',
            r'logs/', r'/var/log/', r'storage/logs/'
        ]

        found_logs = [p for p in log_patterns if re.search(p, self.response_text, re.IGNORECASE)]

        tests.append(self._make_finding(
            "A09-01", "Exposed log files/references",
            STATUS_WARNING if found_logs else STATUS_PASS,
            SEVERITY_MEDIUM if found_logs else SEVERITY_INFO,
            f"Found log references: {', '.join(found_logs)}" if found_logs
            else "No log file references detected",
            "Medium" if found_logs else "Low",
            self.target_url,
            "Restrict access to log files. Do not expose logs publicly."
        ))

        # A09-02: Check for verbose error responses (already partially in A02)
        verbose_indicators = [
            "stack trace", "traceback", "exception in thread",
            "at java.", "at com.", "at org.", "file \".*\", line",
            "in \".*\" on line", "fatal error", "uncaught exception"
        ]

        has_verbose = any(ind.lower() in self.response_text.lower() for ind in verbose_indicators)

        tests.append(self._make_finding(
            "A09-02", "Verbose error responses (information leakage)",
            STATUS_WARNING if has_verbose else STATUS_PASS,
            SEVERITY_MEDIUM if has_verbose else SEVERITY_INFO,
            "Verbose error details exposed in response" if has_verbose
            else "No verbose error responses detected",
            "High" if has_verbose else "Medium",
            self.target_url,
            "Implement generic error pages. Log detailed errors server-side only."
        ))

        # A09-03: Note about logging presence
        tests.append(self._make_finding(
            "A09-03", "Security logging presence",
            STATUS_NOT_TESTED, SEVERITY_INFO,
            "Cannot determine logging implementation from external scan. "
            "Security logging cannot be confirmed absent just because it's not observable.",
            "N/A", self.target_url,
            "Verify application logs security events (auth failures, access violations, input validation failures). "
            "Ensure logs are monitored and alerts configured."
        ))

        # A09-04: Check for security event indicators in response
        security_events = [
            "account locked", "too many attempts", "rate limit",
            "suspicious activity", "blocked", "waf", "firewall"
        ]

        has_security_events = any(ind.lower() in self.response_text.lower() for ind in security_events)

        tests.append(self._make_finding(
            "A09-04", "Security event responses",
            STATUS_PASS if has_security_events else STATUS_NOT_TESTED,
            SEVERITY_INFO,
            "Security event responses detected (rate limiting, blocking)" if has_security_events
            else "No security event responses observed in current scan",
            "Low" if has_security_events else "Low",
            self.target_url,
            "Ensure security events are logged and alerting is configured"
        ))

        return {"category": "A09: Security Logging and Alerting Failures", "tests": tests}

    # ========================================================================
    # A10: Mishandling of Exceptional Conditions
    # ========================================================================
    def check_exception_handling(self) -> Dict:
        """Check for exception handling failures."""
        tests = []

        # A10-01: Check for stack traces
        stack_trace_patterns = [
            r'at\s+\w+\.\w+\s*\(',  # Java stack trace
            r'File\s+".*",\s*line\s+\d+',  # Python traceback
            r'#\d+\s+0x[0-9a-f]+\s+in\s+',  # C/C++ backtrace
            r'stack trace:', r'backtrace:', r'call stack:',
            r'Traceback \(most recent call last\):',
        ]

        found_stack = [p for p in stack_trace_patterns if re.search(p, self.response_text, re.IGNORECASE)]

        tests.append(self._make_finding(
            "A10-01", "Stack traces in response",
            STATUS_FAIL if found_stack else STATUS_PASS,
            SEVERITY_HIGH if found_stack else SEVERITY_INFO,
            f"Found stack trace patterns: {len(found_stack)}" if found_stack
            else "No stack traces detected in response",
            "High" if found_stack else "Medium",
            self.target_url,
            "Implement global exception handlers. Return generic error pages to users."
        ))

        # A10-02: Check for sensitive data in error messages
        sensitive_in_errors = [
            "password", "secret", "token", "api_key", "apikey",
            "connection string", "database", "username", "credential",
            "private key", "certificate", "auth"
        ]

        error_context = self.response_text.lower()
        found_sensitive = [s for s in sensitive_in_errors if s in error_context]

        # Only flag if we also have error indicators
        error_indicators = ["error", "exception", "fail", "invalid"]
        has_error = any(e in error_context for e in error_indicators)

        if has_error and found_sensitive:
            tests.append(self._make_finding(
                "A10-02", "Sensitive data in error messages",
                STATUS_FAIL, SEVERITY_HIGH,
                f"Error response contains sensitive terms: {', '.join(found_sensitive)}",
                "High", self.target_url,
                "Sanitize error messages. Never include sensitive data in error responses."
            ))
        else:
            tests.append(self._make_finding(
                "A10-02", "Sensitive data in errors check",
                STATUS_PASS if not found_sensitive else STATUS_WARNING,
                SEVERITY_INFO,
                "No sensitive data detected in error responses" if not found_sensitive
                else "Potential sensitive terms found (but no clear error context)",
                "Medium",
                self.target_url,
                "Ensure error messages never contain sensitive information"
            ))

        # A10-03: Check for unsafe failure behavior (5xx errors)
        if self.status_code >= 500:
            tests.append(self._make_finding(
                "A10-03", "Server error (5xx) response",
                STATUS_WARNING, SEVERITY_MEDIUM,
                f"Server returned HTTP {self.status_code}",
                "High", self.target_url,
                "Investigate server errors. Ensure errors don't leak information. Implement proper error handling."
            ))
        else:
            tests.append(self._make_finding(
                "A10-03", "Server error check",
                STATUS_PASS, SEVERITY_INFO,
                f"Server returned HTTP {self.status_code} (no 5xx error)",
                "Medium", self.target_url,
                "Continue monitoring for server errors"
            ))

        # A10-04: Check for unexpected error details
        unexpected_details = [
            "sql", "database", "table", "column", "query",
            "file not found", "permission denied", "access denied",
            "null pointer", "null reference", "undefined",
            "segmentation fault", "bus error", "core dumped"
        ]

        if has_error:
            found_unexpected = [d for d in unexpected_details if d in error_context]
            tests.append(self._make_finding(
                "A10-04", "Implementation details in errors",
                STATUS_WARNING if found_unexpected else STATUS_PASS,
                SEVERITY_MEDIUM if found_unexpected else SEVERITY_INFO,
                f"Error exposes implementation details: {', '.join(found_unexpected)}" if found_unexpected
                else "Error responses appear generic",
                "Medium" if found_unexpected else "Low",
                self.target_url,
                "Use generic error messages. Log detailed errors server-side only."
            ))
        else:
            tests.append(self._make_finding(
                "A10-04", "Implementation details in errors",
                STATUS_NOT_TESTED, SEVERITY_INFO,
                "No error responses to analyze in current scan",
                "Low", self.target_url,
                "Test error handling with various invalid inputs"
            ))

        return {"category": "A10: Mishandling of Exceptional Conditions", "tests": tests}

    # ========================================================================
    # Helper Methods
    # ========================================================================
    def _safe_get(self, url: str) -> Dict:
        """Perform a safe GET request with error handling."""
        if not self.client:
            return {"status_code": 0, "error": "No client available"}

        try:
            resp = self.client.get(url, timeout=5, follow_redirects=True)
            return {"status_code": resp.status_code, "headers": dict(resp.headers)}
        except Exception as e:
            return {"status_code": 0, "error": str(e)}


def scan_owasp_top10(target_url: str, response_text: str,
                     response_headers: Dict, status_code: int,
                     client: Optional[httpx.Client] = None) -> Dict:
    """
    Main entry point for OWASP Top 10 scanning.

    Args:
        target_url: The target URL that was scanned
        response_text: The HTML/text response body
        response_headers: HTTP response headers
        status_code: HTTP status code
        client: Optional httpx.Client for additional requests

    Returns:
        Dict with categories, tests, and summary
    """
    scanner = OWASPScanner(target_url, client)
    scanner.set_response_data(response_text, response_headers, status_code)
    return scanner.run_all_checks()