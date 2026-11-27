import logging

logger = logging.getLogger(__name__)

def scan_cookies(response_headers, target_url: str) -> dict:
    cookies_list = []
    findings = []
    is_https = target_url.startswith('https://')

    # Extract all Set-Cookie headers
    # Requests/urllib3/httpx might combine or list headers
    set_cookie_headers = []
    for k, v in response_headers.items():
        if k.lower() == 'set-cookie':
            if isinstance(v, list):
                set_cookie_headers.extend(v)
            else:
                set_cookie_headers.append(v)

    for cookie_str in set_cookie_headers:
        parts = [p.strip() for p in cookie_str.split(';')]
        name_val = parts[0]
        if '=' in name_val:
            c_name, c_val = name_val.split('=', 1)
        else:
            c_name, c_val = name_val, ''

        secure = False
        httponly = False
        samesite = 'Not Set'

        for part in parts[1:]:
            p_lower = part.lower()
            if p_lower == 'secure':
                secure = True
            elif p_lower == 'httponly':
                httponly = True
            elif p_lower.startswith('samesite='):
                samesite = part.split('=', 1)[1].strip()

        cookie_info = {
            'name': c_name,
            'secure': secure,
            'httponly': httponly,
            'samesite': samesite,
            'raw': cookie_str
        }
        cookies_list.append(cookie_info)

        # Evaluate security flags
        if not secure and is_https:
            findings.append({
                'category': 'Cookie Security',
                'title': f'Insecure Cookie Flag: Missing Secure ({c_name})',
                'severity': 'Medium',
                'file': 'HTTP Cookie',
                'summary': f"Cookie '{c_name}' is set over HTTPS without the 'Secure' flag.",
                'failure_scenario': 'Cookie can be transmitted in plaintext if the user ever hits an HTTP fallback.',
                'remediation': f"Add the 'Secure' attribute to cookie '{c_name}'."
            })

        if not httponly:
            findings.append({
                'category': 'Cookie Security',
                'title': f'Insecure Cookie Flag: Missing HttpOnly ({c_name})',
                'severity': 'Medium',
                'file': 'HTTP Cookie',
                'summary': f"Cookie '{c_name}' is missing the 'HttpOnly' flag.",
                'failure_scenario': 'Malicious JavaScript executed via XSS can read document.cookie and steal session tokens.',
                'remediation': f"Add the 'HttpOnly' attribute to cookie '{c_name}'."
            })

        if samesite.lower() not in ['lax', 'strict', 'none']:
            findings.append({
                'category': 'Cookie Security',
                'title': f'Missing SameSite Attribute ({c_name})',
                'severity': 'Low',
                'file': 'HTTP Cookie',
                'summary': f"Cookie '{c_name}' lacks a SameSite attribute.",
                'failure_scenario': 'Vulnerable to Cross-Site Request Forgery (CSRF) attacks.',
                'remediation': f"Set SameSite=Lax or SameSite=Strict on cookie '{c_name}'."
            })

    return {'cookies': cookies_list, 'findings': findings}
