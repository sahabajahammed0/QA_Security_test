import ssl
import socket
import datetime
import urllib.parse
import logging
from cryptography import x509
from cryptography.hazmat.backends import default_backend

logger = logging.getLogger(__name__)

def scan_ssl(target_url: str) -> dict:
    parsed = urllib.parse.urlparse(target_url)
    if parsed.scheme != 'https':
        return {
            'ssl_enabled': False,
            'findings': [{
                'category': 'SSL/TLS',
                'title': 'HTTPS Not Used',
                'severity': 'High',
                'file': 'URL Scheme',
                'summary': 'The target URL uses plain HTTP instead of HTTPS.',
                'failure_scenario': 'All traffic between users and server is sent in plaintext, vulnerable to interception and tampering.',
                'remediation': 'Enforce HTTPS across the entire web application.'
            }],
            'details': {}
        }

    hostname = parsed.hostname
    port = parsed.port or 443

    result = {
        'ssl_enabled': True,
        'hostname': hostname,
        'port': port,
        'valid': False,
        'issuer': None,
        'subject': None,
        'version': None,
        'cipher': None,
        'not_before': None,
        'not_after': None,
        'days_until_expiration': None,
        'san': [],
        'self_signed': False,
        'hostname_match': False,
        'tls_versions': {},
        'findings': []
    }

    findings = []

    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert_bin = ssock.getpeercert(binary_form=True)
                cert_dict = ssock.getpeercert()
                result['version'] = ssock.version()
                result['cipher'] = ssock.cipher()
                result['valid'] = True

                # Parse with cryptography for advanced details
                cert = x509.load_der_x509_certificate(cert_bin, default_backend())

                # Expiration
                not_after = cert.not_after_utc if hasattr(cert, 'not_after_utc') else cert.not_after.replace(tzinfo=datetime.timezone.utc)
                not_before = cert.not_before_utc if hasattr(cert, 'not_before_utc') else cert.not_before.replace(tzinfo=datetime.timezone.utc)

                now = datetime.datetime.now(datetime.timezone.utc)
                days_left = (not_after - now).days
                result['not_before'] = not_before.isoformat()
                result['not_after'] = not_after.isoformat()
                result['days_until_expiration'] = days_left

                if days_left < 0:
                    findings.append({
                        'category': 'SSL/TLS',
                        'title': 'SSL Certificate Expired',
                        'severity': 'Critical',
                        'file': 'SSL Certificate',
                        'summary': f'The SSL certificate expired {abs(days_left)} days ago.',
                        'failure_scenario': 'Browsers will block users from accessing the site with security warnings.',
                        'remediation': 'Renew and deploy a valid SSL/TLS certificate immediately.'
                    })
                elif days_left < 30:
                    findings.append({
                        'category': 'SSL/TLS',
                        'title': 'SSL Certificate Expiring Soon',
                        'severity': 'Medium',
                        'file': 'SSL Certificate',
                        'summary': f'The SSL certificate will expire in {days_left} days.',
                        'failure_scenario': 'Service interruption if certificate expires without renewal.',
                        'remediation': 'Renew the SSL certificate before expiration.'
                    })

                # Issuer
                issuer_names = [attr.value for attr in cert.issuer]
                result['issuer'] = ", ".join(issuer_names)

                # Subject
                subject_names = [attr.value for attr in cert.subject]
                result['subject'] = ", ".join(subject_names)

                # Self-signed check
                if cert.issuer == cert.subject:
                    result['self_signed'] = True
                    findings.append({
                        'category': 'SSL/TLS',
                        'title': 'Self-Signed SSL Certificate',
                        'severity': 'High',
                        'file': 'SSL Certificate',
                        'summary': 'The SSL certificate is self-signed and not issued by a trusted Certificate Authority (CA).',
                        'failure_scenario': 'Users will see untrusted connection warnings, and MitM attacks are easy.',
                        'remediation': 'Obtain a valid certificate from a trusted public or private CA (e.g., Let\'s Encrypt).'
                    })

                # SAN (Subject Alternative Names)
                try:
                    san_extension = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                    result['san'] = san_extension.value.get_values_for_type(x509.DNSName)
                except Exception:
                    result['san'] = []

                # Hostname matching check
                match_found = False
                if hostname.lower() in [s.lower() for s in result['san']]:
                    match_found = True
                else:
                    # check common name / wildcards
                    for subj in cert.subject:
                        if subj.oid._name == 'commonName':
                            cn = subj.value
                            if cn.lower() == hostname.lower() or (cn.startswith('*.') and hostname.endswith(cn[2:])):
                                match_found = True
                result['hostname_match'] = match_found
                if not match_found and not result['self_signed']:
                    findings.append({
                        'category': 'SSL/TLS',
                        'title': 'Hostname Mismatch in SSL Certificate',
                        'severity': 'High',
                        'file': 'SSL Certificate',
                        'summary': f'Hostname {hostname} does not match certificate SAN/CN.',
                        'failure_scenario': 'Browsers display certificate name mismatch warnings.',
                        'remediation': 'Reissue the certificate including the correct hostname in the SAN.'
                    })

    except ssl.SSLError as e:
        result['valid'] = False
        findings.append({
            'category': 'SSL/TLS',
            'title': 'SSL Verification Error',
            'severity': 'High',
            'file': 'SSL Connection',
            'summary': f'SSL handshake failed: {str(e)}',
            'failure_scenario': 'Insecure or broken SSL/TLS configuration prevents secure connection.',
            'remediation': 'Fix SSL configuration, certificate chain, or cipher suites on the server.'
        })
    except socket.timeout:
        findings.append({
            'category': 'SSL/TLS',
            'title': 'SSL Connection Timeout',
            'severity': 'Medium',
            'file': 'Network Connection',
            'summary': 'Connection timed out while establishing SSL/TLS session.',
            'failure_scenario': 'Site availability issues.',
            'remediation': 'Check firewall and server load.'
        })
    except Exception as e:
        findings.append({
            'category': 'SSL/TLS',
            'title': 'SSL Scan Exception',
            'severity': 'Informational',
            'file': 'Scanner',
            'summary': f'Could not complete full SSL inspection: {str(e)}',
            'failure_scenario': 'Unusual server configuration or network filter.',
            'remediation': 'Ensure server is reachable over HTTPS.'
        })

    result['findings'] = findings
    return result
