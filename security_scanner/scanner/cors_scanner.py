import logging

logger = logging.getLogger(__name__)

def scan_cors(response_headers) -> dict:
    headers_lower = {k.lower(): v for k, v in response_headers.items()}
    acao = headers_lower.get('access-control-allow-origin')
    acac = headers_lower.get('access-control-allow-credentials', '').lower()

    findings = []
    cors_info = {
        'access_control_allow_origin': acao,
        'access_control_allow_credentials': acac,
        'status': 'Secure'
    }

    if acao:
        if acao == '*':
            if acac == 'true':
                cors_info['status'] = 'Critical'
                findings.append({
                    'category': 'CORS Security',
                    'title': 'Dangerous CORS Configuration (Wildcard with Credentials)',
                    'severity': 'Critical',
                    'file': 'HTTP Response',
                    'summary': "Access-Control-Allow-Origin is set to '*' while Access-Control-Allow-Credentials is 'true'.",
                    'failure_scenario': 'Any arbitrary malicious website can read authenticated API responses from this application on behalf of logged-in users.',
                    'remediation': 'Specify explicit trusted origins in Access-Control-Allow-Origin instead of a wildcard when credentials are allowed.'
                })
            else:
                cors_info['status'] = 'Low'
                findings.append({
                    'category': 'CORS Security',
                    'title': 'Broad CORS Wildcard Origin',
                    'severity': 'Low',
                    'file': 'HTTP Response',
                    'summary': "Access-Control-Allow-Origin is set to wildcard '*'.",
                    'failure_scenario': 'Public resources can be freely accessed by any origin.',
                    'remediation': 'Restrict Access-Control-Allow-Origin to trusted domains if data is confidential.'
                })

    return {'cors': cors_info, 'findings': findings}
