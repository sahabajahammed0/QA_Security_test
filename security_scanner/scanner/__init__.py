import httpx
import logging
import asyncio
from security_scanner.config import Config
from security_scanner.scanner.url_validator import validate_and_normalize_url, URLValidationError
from security_scanner.scanner.header_scanner import scan_headers
from security_scanner.scanner.ssl_scanner import scan_ssl
from security_scanner.scanner.cookie_scanner import scan_cookies
from security_scanner.scanner.cors_scanner import scan_cors
from security_scanner.scanner.redirect_scanner import scan_misconfigurations
from security_scanner.scanner.sensitive_data_scanner import scan_for_sensitive_data, extract_js_urls
from security_scanner.scanner.owasp_scanner import scan_owasp_top10
from security_scanner.scanner.secret_scanner import scan_for_secrets
from security_scanner.scanner.url_injection_scanner import scan_url_injection, get_injection_scan_config
from security_scanner.scanner.security_score import calculate_score
from security_scanner.database import save_scan

logger = logging.getLogger(__name__)


def run_security_scan(raw_url: str) -> dict:
    """
    Orchestrates the entire security scan process against the target URL.
    Includes: Headers, SSL, Cookies, CORS, Basic checks, Sensitive Data,
    OWASP Top 10, Secret Exposure, URL Injection tests.
    """
    try:
        target_url = validate_and_normalize_url(raw_url)
    except URLValidationError as e:
        return {
            'success': False,
            'error': str(e),
            'security_score': 0,
            'scan_status': 'Failed'
        }

    all_findings = []
    scan_metadata = {}

    # 1. Perform main HTTP request
    try:
        headers = {'User-Agent': Config.USER_AGENT}
        with httpx.Client(verify=True, follow_redirects=True,
                          timeout=Config.REQUEST_TIMEOUT, max_redirects=Config.MAX_REDIRECTS) as client:
            response = client.get(target_url, headers=headers)
            response_headers = dict(response.headers)
            client_response = response
            response_text = response.text
            status_code = response.status_code

            # Fetch JS files for secret scanning (if enabled)
            js_contents = {}
            if Config.SECRET_SCAN_ENABLED and Config.SECRET_SCAN_JS_FILES:
                js_urls = extract_js_urls(response_text)
                for js_url in js_urls[:Config.SECRET_MAX_JS_FILES]:
                    try:
                        # Resolve relative URLs
                        if js_url.startswith('//'):
                            js_url = 'https:' + js_url
                        elif js_url.startswith('/'):
                            from urllib.parse import urlparse
                            parsed = urlparse(target_url)
                            js_url = f"{parsed.scheme}://{parsed.netloc}{js_url}"
                        elif not js_url.startswith('http'):
                            from urllib.parse import urlparse
                            parsed = urlparse(target_url)
                            base = f"{parsed.scheme}://{parsed.netloc}{parsed.path.rsplit('/', 1)[0]}/"
                            js_url = base + js_url

                        js_response = client.get(js_url, headers={'User-Agent': Config.USER_AGENT}, timeout=5)
                        if js_response.status_code == 200:
                            js_contents[js_url] = js_response.text
                    except Exception:
                        pass

    except httpx.SSLError as e:
        # If strict verification fails, record SSL error finding and retry without verify for headers/cookies where possible
        all_findings.append({
            'category': 'SSL/TLS',
            'title': 'SSL Certificate Verification Failed',
            'severity': 'Critical',
            'file': 'HTTPS Connection',
            'summary': f'SSL verification error: {str(e)}',
            'failure_scenario': 'Untrusted or invalid certificate prevents secure connection.',
            'remediation': 'Install a valid certificate issued by a trusted CA.'
        })
        try:
            with httpx.Client(verify=False, follow_redirects=True, timeout=Config.REQUEST_TIMEOUT) as client:
                response = client.get(target_url, headers={'User-Agent': Config.USER_AGENT})
                response_headers = dict(response.headers)
                client_response = response
                response_text = response.text
                status_code = response.status_code
                js_contents = {}
        except Exception as inner_e:
            return {
                'success': False,
                'error': f'Failed to connect to target URL: {str(inner_e)}',
                'security_score': 0,
                'scan_status': 'Failed'
            }
    except Exception as e:
        return {
            'success': False,
            'error': f'Connection error: {str(e)}',
            'security_score': 0,
            'scan_status': 'Failed'
        }

    # 2. Run Core Scanners
    # 2a. Headers Scan
    header_res = scan_headers(response_headers)
    all_findings.extend(header_res['findings'])
    scan_metadata['headers'] = header_res['headers']

    # 2b. SSL Scan
    ssl_res = scan_ssl(target_url)
    all_findings.extend(ssl_res['findings'])
    scan_metadata['ssl'] = ssl_res

    # 2c. Cookie Scan
    cookie_res = scan_cookies(response_headers, target_url)
    all_findings.extend(cookie_res['findings'])
    scan_metadata['cookies'] = cookie_res['cookies']

    # 2d. CORS Scan
    cors_res = scan_cors(response_headers)
    all_findings.extend(cors_res['findings'])
    scan_metadata['cors'] = cors_res

    # 2e. Basic Misconfiguration & Redirection Scan
    misc_res = scan_misconfigurations(target_url, response_headers, client_response)
    all_findings.extend(misc_res['findings'])
    scan_metadata['misconfigurations'] = misc_res['misconfigurations']

    # 3. Sensitive Data Exposure Scan (existing)
    sensitive_res = scan_for_sensitive_data(response_text, response_headers, target_url)
    all_findings.extend(sensitive_res['findings'])
    scan_metadata['sensitive_data'] = sensitive_res

    # Scan JS files for sensitive data
    js_findings = []
    for js_url, js_content in js_contents.items():
        try:
            js_sensitive = scan_for_sensitive_data(js_content, {}, js_url)
            for f in js_sensitive['findings']:
                f['source_file'] = js_url
            js_findings.extend(js_sensitive['findings'])
        except Exception:
            pass
    all_findings.extend(js_findings)
    scan_metadata['js_findings_count'] = len(js_findings)

    # 4. Secret Exposure Scan (NEW - Module 2)
    if Config.SECRET_SCAN_ENABLED:
        secret_res = scan_for_secrets(response_text, response_headers, target_url, js_contents)
        all_findings.extend(secret_res['findings'])
        scan_metadata['secret_scan'] = secret_res['summary']

    # 5. OWASP Top 10 Scan (NEW - Module 1)
    if Config.OWASP_SCAN_ENABLED:
        # Reuse the client for additional OWASP requests
        with httpx.Client(verify=True, follow_redirects=True,
                          timeout=Config.REQUEST_TIMEOUT, max_redirects=Config.MAX_REDIRECTS) as client:
            owasp_res = scan_owasp_top10(target_url, response_text, response_headers, status_code, client)
            # Add OWASP findings to all_findings
            for cat_key, cat_data in owasp_res['categories'].items():
                for test in cat_data.get('tests', []):
                    # Convert OWASP test format to finding format
                    finding = {
                        'category': f'OWASP {cat_data["category"]}',
                        'title': f'{test["test_id"]}: {test["name"]}',
                        'severity': test['severity'],
                        'file': test['endpoint'],
                        'summary': test['evidence'],
                        'failure_scenario': f'Test {test["test_id"]} status: {test["status"]}',
                        'remediation': test['remediation'],
                        'owasp_test_id': test['test_id'],
                        'owasp_status': test['status'],
                        'owasp_confidence': test['confidence']
                    }
                    all_findings.append(finding)
            scan_metadata['owasp'] = owasp_res['summary']

    # 6. URL Injection Scan (NEW - Module 3)
    if Config.INJECTION_SCAN_ENABLED:
        injection_config = get_injection_scan_config(target_url)
        scan_metadata['injection_config'] = injection_config

        if injection_config['allow_active_tests']:
            # Run active injection tests on staging environments
            with httpx.Client(verify=True, follow_redirects=True,
                              timeout=Config.REQUEST_TIMEOUT, max_redirects=Config.MAX_REDIRECTS) as client:
                injection_res = scan_url_injection(target_url, response_text, client)
                all_findings.extend(injection_res['findings'])
                scan_metadata['injection_scan'] = injection_res['summary']
        else:
            # Passive analysis only for production
            scan_metadata['injection_scan'] = {
                'total_tests': 0,
                'parameters_tested': 0,
                'vulnerabilities_found': 0,
                'note': 'Active injection tests skipped (production environment). Passive analysis only.'
            }

    # 7. Calculate Security Score
    summary = calculate_score(all_findings)
    security_score = summary['score']

    # 8. Save Scan to Database
    scan_id = save_scan(
        target_url=target_url,
        security_score=security_score,
        scan_status='Completed',
        findings=all_findings,
        headers=header_res['headers'],
        ssl_info=ssl_res,
        cookies=cookie_res['cookies'],
        basic_info=misc_res['misconfigurations'],
        sensitive_data=sensitive_res,
        secret_data=scan_metadata.get('secret_scan', {}),
        owasp_data=scan_metadata.get('owasp', {}),
        injection_data=scan_metadata.get('injection_scan', {}),
        js_findings_count=len(js_findings),
        summary=summary
    )

    return {
        'success': True,
        'scan_id': scan_id,
        'target_url': target_url,
        'security_score': security_score,
        'scan_status': 'Completed',
        'findings': all_findings,
        'metadata': scan_metadata,
        'summary': summary
    }