import pytest
from security_scanner.scanner.url_validator import validate_and_normalize_url, URLValidationError, is_safe_ip
from security_scanner.scanner.header_scanner import scan_headers, REQUIRED_HEADERS
from security_scanner.scanner.cookie_scanner import scan_cookies
from security_scanner.scanner.cors_scanner import scan_cors
from security_scanner.scanner.security_score import calculate_score

class TestURLValidator:
    def test_valid_https_url(self):
        url = validate_and_normalize_url("https://example.com")
        assert url == "https://example.com/"

    def test_valid_http_url(self):
        url = validate_and_normalize_url("http://example.com/path?query=1")
        assert url == "http://example.com/path?query=1"

    def test_adds_https_scheme(self):
        url = validate_and_normalize_url("example.com")
        assert url.startswith("https://")

    def test_normalizes_ports(self):
        url = validate_and_normalize_url("https://example.com:443/")
        assert url == "https://example.com/"

    def test_blocks_localhost(self):
        with pytest.raises(URLValidationError):
            validate_and_normalize_url("http://localhost")

    def test_blocks_private_ip(self):
        with pytest.raises(URLValidationError):
            validate_and_normalize_url("http://192.168.1.1")

    def test_blocks_loopback(self):
        with pytest.raises(URLValidationError):
            validate_and_normalize_url("http://127.0.0.1")

    def test_blocks_cloud_metadata(self):
        with pytest.raises(URLValidationError):
            validate_and_normalize_url("http://169.254.169.254")

    def test_rejects_empty_url(self):
        with pytest.raises(URLValidationError):
            validate_and_normalize_url("")

    def test_is_safe_ip_public(self):
        assert is_safe_ip("8.8.8.8") == True
        assert is_safe_ip("1.1.1.1") == True

    def test_is_safe_ip_private(self):
        assert is_safe_ip("192.168.1.1") == False
        assert is_safe_ip("10.0.0.1") == False
        assert is_safe_ip("172.16.0.1") == False

    def test_is_safe_ip_loopback(self):
        assert is_safe_ip("127.0.0.1") == False

    def test_is_safe_ip_link_local(self):
        assert is_safe_ip("169.254.1.1") == False

class TestHeaderScanner:
    def test_missing_headers_all_flagged(self):
        headers = {}
        result = scan_headers(headers)
        assert len(result['findings']) == len(REQUIRED_HEADERS)
        for finding in result['findings']:
            assert finding['severity'] in ['Critical', 'High', 'Medium', 'Low']

    def test_hsts_present_and_strong(self):
        headers = {'Strict-Transport-Security': 'max-age=31536000; includeSubDomains'}
        result = scan_headers(headers)
        hsts = result['headers']['Strict-Transport-Security']
        assert hsts['exists'] == True
        assert hsts['status'] == 'Secure'

    def test_hsts_weak_max_age(self):
        headers = {'Strict-Transport-Security': 'max-age=3600'}
        result = scan_headers(headers)
        hsts = result['headers']['Strict-Transport-Security']
        assert hsts['status'] == 'Weak'

    def test_csp_unsafe_inline_flagged(self):
        headers = {'Content-Security-Policy': "default-src 'self'; script-src 'unsafe-inline'"}
        result = scan_headers(headers)
        csp = result['headers']['Content-Security-Policy']
        assert csp['status'] == 'Weak'
        # Should generate a finding
        csp_findings = [f for f in result['findings'] if 'CSP' in f['title']]
        assert len(csp_findings) > 0

    def test_x_frame_options_deny(self):
        headers = {'X-Frame-Options': 'DENY'}
        result = scan_headers(headers)
        xfo = result['headers']['X-Frame-Options']
        assert xfo['status'] == 'Secure'

    def test_x_frame_options_invalid(self):
        headers = {'X-Frame-Options': 'ALLOWALL'}
        result = scan_headers(headers)
        xfo = result['headers']['X-Frame-Options']
        assert xfo['status'] == 'Weak'

class TestCookieScanner:
    def test_secure_httponly_sameset(self):
        headers = {'set-cookie': 'session=abc123; Secure; HttpOnly; SameSite=Lax'}
        result = scan_cookies(headers, 'https://example.com')
        assert len(result['cookies']) == 1
        cookie = result['cookies'][0]
        assert cookie['secure'] == True
        assert cookie['httponly'] == True
        assert cookie['samesite'] == 'Lax'
        assert len(result['findings']) == 0

    def test_missing_secure_flag(self):
        headers = {'set-cookie': 'session=abc123; HttpOnly'}
        result = scan_cookies(headers, 'https://example.com')
        assert len(result['findings']) >= 1
        finding = result['findings'][0]
        assert 'Secure' in finding['title']

    def test_missing_httponly_flag(self):
        headers = {'set-cookie': 'session=abc123; Secure'}
        result = scan_cookies(headers, 'https://example.com')
        assert len(result['findings']) >= 1
        finding = result['findings'][0]
        assert 'HttpOnly' in finding['title']

    def test_missing_samesite(self):
        headers = {'set-cookie': 'session=abc123; Secure; HttpOnly'}
        result = scan_cookies(headers, 'https://example.com')
        assert len(result['findings']) >= 1
        finding = result['findings'][0]
        assert 'SameSite' in finding['title']

class TestCORSScanner:
    def test_wildcard_with_credentials_critical(self):
        headers = {
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Credentials': 'true'
        }
        result = scan_cors(headers)
        assert result['cors']['status'] == 'Critical'
        assert len(result['findings']) == 1
        assert result['findings'][0]['severity'] == 'Critical'

    def test_wildcard_without_credentials_low(self):
        headers = {'Access-Control-Allow-Origin': '*'}
        result = scan_cors(headers)
        assert result['cors']['status'] == 'Low'

    def test_specific_origin_secure(self):
        headers = {
            'Access-Control-Allow-Origin': 'https://trusted.example.com',
            'Access-Control-Allow-Credentials': 'true'
        }
        result = scan_cors(headers)
        assert result['cors']['status'] == 'Secure'

class TestSecurityScore:
    def test_no_findings_perfect_score(self):
        result = calculate_score([])
        assert result['score'] == 100
        assert result['grade'] == 'A'

    def test_critical_finding_reduces_score(self):
        findings = [{'severity': 'Critical'}]
        result = calculate_score(findings)
        assert result['score'] == 75  # 100 - 25

    def test_multiple_findings(self):
        findings = [
            {'severity': 'Critical'},
            {'severity': 'High'},
            {'severity': 'Medium'},
            {'severity': 'Low'},
            {'severity': 'Informational'}
        ]
        result = calculate_score(findings)
        expected = 100 - 25 - 15 - 8 - 3 - 0  # 49
        assert result['score'] == expected
        assert result['counts']['Critical'] == 1
        assert result['counts']['High'] == 1

    def test_score_floor_at_zero(self):
        # Many critical findings
        findings = [{'severity': 'Critical'} for _ in range(10)]
        result = calculate_score(findings)
        assert result['score'] == 0
        assert result['grade'] == 'F'

if __name__ == '__main__':
    pytest.main([__file__, '-v'])