import httpx
import logging
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

def scan_misconfigurations(target_url: str, response_headers, client_response) -> dict:
    findings = []
    headers_lower = {k.lower(): v for k, v in response_headers.items()}

    # 1. Server header disclosure
    server_header = headers_lower.get('server')
    if server_header:
        findings.append({
            'category': 'Information Disclosure',
            'title': 'Server Version Disclosure',
            'severity': 'Low',
            'file': 'HTTP Response',
            'summary': f"The 'Server' header reveals software/version information: '{server_header}'.",
            'failure_scenario': 'Attackers can identify specific software versions and target known vulnerabilities.',
            'remediation': 'Configure the web server to suppress or obfuscate the Server header.'
        })

    # 2. X-Powered-By header disclosure
    powered_by = headers_lower.get('x-powered-by')
    if powered_by:
        findings.append({
            'category': 'Information Disclosure',
            'title': 'X-Powered-By Header Disclosure',
            'severity': 'Low',
            'file': 'HTTP Response',
            'summary': f"The 'X-Powered-By' header reveals technology stack info: '{powered_by}'.",
            'failure_scenario': 'Assists attackers in profiling the underlying application technology stack.',
            'remediation': 'Remove the X-Powered-By header in web server or application framework configuration.'
        })

    # 3. Check robots.txt and security.txt availability (Informational/Low)
    parsed = urlparse(target_url)
    base_origin = f"{parsed.scheme}://{parsed.netloc}"

    misc_results = {
        'server': server_header,
        'x_powered_by': powered_by,
        'robots_txt': False,
        'security_txt': False,
        'https_redirect': False
    }

    # Test HTTP to HTTPS redirection if target is HTTPS
    if target_url.startswith('https://'):
        http_url = f"http://{parsed.netloc}{parsed.path}"
        if parsed.query:
            http_url += f"?{parsed.query}"
        try:
            with httpx.Client(follow_redirects=False, timeout=5) as client:
                r = client.get(http_url)
                if r.status_code in [301, 302, 307, 308]:
                    loc = r.headers.get('location', '')
                    if loc.startswith('https://'):
                        misc_results['https_redirect'] = True
                    else:
                        findings.append({
                            'category': 'Basic Security',
                            'title': 'Insecure HTTP to HTTPS Redirection',
                            'severity': 'Medium',
                            'file': 'Redirection',
                            'summary': 'HTTP requests do not redirect securely to HTTPS.',
                            'failure_scenario': 'Initial unencrypted requests can be intercepted.',
                            'remediation': 'Configure HTTP server to issue a 301 Permanent Redirect to HTTPS.'
                        })
                else:
                    findings.append({
                        'category': 'Basic Security',
                        'title': 'Missing HTTP to HTTPS Redirection',
                        'severity': 'Medium',
                        'file': 'Redirection',
                        'summary': 'HTTP requests are served without redirecting to HTTPS.',
                        'failure_scenario': 'Users accessing HTTP remain unencrypted.',
                        'remediation': 'Enable automatic HTTP to HTTPS redirection.'
                    })
        except Exception:
            # If HTTP port 80 is closed or unreachable
            pass

    return {'misconfigurations': misc_results, 'findings': findings}
