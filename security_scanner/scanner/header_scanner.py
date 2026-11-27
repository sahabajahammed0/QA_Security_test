import logging

logger = logging.getLogger(__name__)

REQUIRED_HEADERS = {
    'Strict-Transport-Security': {
        'display_name': 'HSTS (Strict-Transport-Security)',
        'description': 'Forces secure HTTPS connections and prevents SSL stripping attacks.',
        'impact': 'Without HSTS, initial HTTP requests or users typing domain names can be intercepted via man-in-the-middle (MitM) attacks.',
        'remediation': 'Configure header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload',
        'severity_missing': 'High',
        'check_func': '_check_hsts'
    },
    'Content-Security-Policy': {
        'display_name': 'CSP (Content-Security-Policy)',
        'description': 'Restricts resources (JavaScript, CSS, Images) that the browser is allowed to load for a given page.',
        'impact': 'Absence of a robust CSP makes the application highly vulnerable to Cross-Site Scripting (XSS) and data injection attacks.',
        'remediation': "Implement a strict CSP header, e.g., Content-Security-Policy: default-src 'self'; script-src 'self'",
        'severity_missing': 'Critical',
        'check_func': '_check_csp'
    },
    'X-Frame-Options': {
        'display_name': 'X-Frame-Options',
        'description': 'Protects visitors against clickjacking by controlling whether a browser can render a page in a <frame>, <iframe>, <embed> or <object>.',
        'impact': 'Attackers can overlay invisible frames over malicious buttons, tricking users into clicking sensitive actions on your site.',
        'remediation': 'Set header: X-Frame-Options: DENY or SAMEORIGIN',
        'severity_missing': 'Medium',
        'check_func': '_check_x_frame_options'
    },
    'X-Content-Type-Options': {
        'display_name': 'X-Content-Type-Options',
        'description': 'Prevents browsers from MIME-sniffing a response away from the declared content-type.',
        'impact': 'Browsers may interpret uploaded files or user-supplied data as executable HTML/JavaScript, leading to XSS.',
        'remediation': 'Set header: X-Content-Type-Options: nosniff',
        'severity_missing': 'Medium',
        'check_func': '_check_x_content_type_options'
    },
    'Referrer-Policy': {
        'display_name': 'Referrer-Policy',
        'description': 'Controls how much referrer information (via the Referer header) should be included with requests.',
        'impact': 'Sensitive URL paths, query parameters, or internal tokens may leak to third-party analytics or external links.',
        'remediation': 'Set header: Referrer-Policy: strict-origin-when-cross-origin or no-referrer',
        'severity_missing': 'Low',
        'check_func': '_check_referrer_policy'
    },
    'Permissions-Policy': {
        'display_name': 'Permissions-Policy',
        'description': 'Allows sites to control which browser features and APIs (geolocation, camera, microphone) can be used in the browser.',
        'impact': 'Unauthorized third-party embeds or compromised scripts could abuse sensitive device APIs.',
        'remediation': 'Set header: Permissions-Policy: geolocation=(), camera=(), microphone=()',
        'severity_missing': 'Low',
        'check_func': '_check_permissions_policy'
    },
    'Cross-Origin-Opener-Policy': {
        'display_name': 'COOP (Cross-Origin-Opener-Policy)',
        'description': 'Ensures a document is isolated from other cross-origin windows to prevent XS-Leaks and side-channel attacks.',
        'impact': 'Cross-origin windows might retain references to your window object, allowing potential timing attacks or interaction snooping.',
        'remediation': 'Set header: Cross-Origin-Opener-Policy: same-origin',
        'severity_missing': 'Low',
        'check_func': '_check_coop'
    },
    'Cross-Origin-Resource-Policy': {
        'display_name': 'CORP (Cross-Origin-Resource-Policy)',
        'description': 'Protects against information leaks by restricting which origins can load resource responses.',
        'impact': 'Unprotected static assets or data endpoints can be read by arbitrary cross-origin websites.',
        'remediation': 'Set header: Cross-Origin-Resource-Policy: same-origin or same-site',
        'severity_missing': 'Low',
        'check_func': '_check_corp'
    },
    'Cross-Origin-Embedder-Policy': {
        'display_name': 'COEP (Cross-Origin-Embedder-Policy)',
        'description': 'Prevents a document from loading cross-origin resources that do not explicitly grant permission.',
        'impact': 'Vulnerable to cross-origin information leaks and Spectre side-channel attacks when utilizing powerful browser features.',
        'remediation': 'Set header: Cross-Origin-Embedder-Policy: require-corp',
        'severity_missing': 'Low',
        'check_func': '_check_coep'
    },
    'Cache-Control': {
        'display_name': 'Cache-Control',
        'description': 'Directives for caching in browsers and shared caches.',
        'impact': 'Sensitive authenticated pages or API responses cached by intermediary proxies or shared browsers can be exposed to unauthorized users.',
        'remediation': 'Set header: Cache-Control: no-store, no-cache, must-revalidate, private',
        'severity_missing': 'Medium',
        'check_func': '_check_cache_control'
    }
}

def scan_headers(response_headers) -> dict:
    results = {}
    findings = []

    # Case-insensitive header lookup
    headers_lower = {k.lower(): v for k, v in response_headers.items()}

    for header_key, meta in REQUIRED_HEADERS.items():
        header_lower = header_key.lower()
        exists = header_lower in headers_lower
        value = headers_lower.get(header_lower)

        status = "Secure"
        notes = ""
        severity = "Informational"

        if not exists:
            status = "Missing"
            severity = meta['severity_missing']
            notes = meta['impact']
            findings.append({
                'category': 'Security Headers',
                'title': f"Missing Security Header: {meta['display_name']}",
                'severity': severity,
                'file': 'HTTP Response',
                'summary': f"The '{meta['display_name']}' header is missing.",
                'failure_scenario': f"An attacker exploits the absence of {meta['display_name']} leading to security degradation.",
                'remediation': meta['remediation']
            })
        else:
            # Perform configuration quality check
            check_name = meta['check_func']
            check_fn = globals().get(check_name)
            if check_fn:
                cfg_status, cfg_notes, cfg_severity = check_fn(value)
                status = cfg_status
                notes = cfg_notes
                if cfg_severity != "Informational":
                    severity = cfg_severity
                    findings.append({
                        'category': 'Security Headers',
                        'title': f"Insecure Configuration: {meta['display_name']}",
                        'severity': severity,
                        'file': 'HTTP Response',
                        'summary': f"The '{meta['display_name']}' header has a potentially weak configuration: {value}",
                        'failure_scenario': f"Weakly configured {meta['display_name']} allows bypass of security restrictions.",
                        'remediation': meta['remediation']
                    })

        results[header_key] = {
            'display_name': meta['display_name'],
            'exists': exists,
            'value': value if exists else None,
            'status': status,
            'notes': notes,
            'severity': severity,
            'description': meta['description'],
            'remediation': meta['remediation']
        }

    return {'headers': results, 'findings': findings}

def _check_hsts(value: str):
    if not value or 'max-age=' not in value.lower():
        return "Weak", "HSTS max-age is missing or invalid.", "Medium"
    # Check max-age >= 1 year (31536000)
    try:
        parts = [p.strip() for p in value.split(';')]
        max_age = 0
        for p in parts:
            if p.lower().startswith('max-age='):
                max_age = int(p.split('=')[1])
        if max_age < 15768000:  # less than 6 months
            return "Weak", "HSTS max-age is less than 6 months (recommended >= 31536000).", "Low"
    except Exception:
        pass
    return "Secure", "HSTS is properly configured.", "Informational"

def _check_csp(value: str):
    if not value:
        return "Missing", "CSP is empty.", "Critical"
    if "'unsafe-inline'" in value or "'unsafe-eval'" in value:
        return "Weak", "CSP allows 'unsafe-inline' or 'unsafe-eval', weakening XSS protections.", "High"
    return "Secure", "CSP header is present.", "Informational"

def _check_x_frame_options(value: str):
    val_upper = value.upper().strip()
    if val_upper not in ['DENY', 'SAMEORIGIN']:
        return "Weak", f"Unexpected X-Frame-Options value '{value}'. Expected DENY or SAMEORIGIN.", "Low"
    return "Secure", "X-Frame-Options is properly configured.", "Informational"

def _check_x_content_type_options(value: str):
    if value.strip().lower() != 'nosniff':
        return "Weak", f"X-Frame-Options/X-Content-Type-Options should be 'nosniff'. Found: {value}", "Low"
    return "Secure", "X-Content-Type-Options is nosniff.", "Informational"

def _check_referrer_policy(value: str):
    return "Secure", f"Referrer-Policy configured: {value}", "Informational"

def _check_permissions_policy(value: str):
    return "Secure", f"Permissions-Policy configured: {value}", "Informational"

def _check_coop(value: str):
    return "Secure", f"COOP configured: {value}", "Informational"

def _check_corp(value: str):
    return "Secure", f"CORP configured: {value}", "Informational"

def _check_coep(value: str):
    return "Secure", f"COEP configured: {value}", "Informational"

def _check_cache_control(value: str):
    val_lower = value.lower()
    if 'no-store' not in val_lower and 'private' not in val_lower:
        return "Weak", "Cache-Control does not specify 'no-store' or 'private', risking caching of sensitive pages.", "Low"
    return "Secure", "Cache-Control is configured.", "Informational"
