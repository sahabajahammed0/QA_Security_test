import ipaddress
import socket
from urllib.parse import urlparse
from security_scanner.config import Config

class URLValidationError(ValueError):
    """Raised when a target URL fails safety or validation checks."""
    pass

def is_safe_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        if (ip.is_private or
            ip.is_loopback or
            ip.is_link_local or
            ip.is_multicast or
            ip.is_reserved or
            ip.is_unspecified):
            return False
        # Additional check for cloud metadata / AWS / GCP IP (169.254.169.254)
        if ip_str == "169.254.169.254":
            return False
        return True
    except ValueError:
        return False

def validate_and_normalize_url(raw_url: str) -> str:
    """
    Validates and normalizes the target URL:
    - Ensures scheme is http or https.
    - Resolves hostname and blocks private/loopback IPs (SSRF protection).
    - Checks against blocked hostnames.
    """
    if not raw_url or not isinstance(raw_url, str):
        raise URLValidationError("URL cannot be empty.")

    raw_url = raw_url.strip()
    if not raw_url.startswith(('http://', 'https://')):
        raw_url = 'https://' + raw_url

    parsed = urlparse(raw_url)
    hostname = parsed.hostname

    if not hostname:
        raise URLValidationError("Invalid URL: missing hostname.")

    hostname_lower = hostname.lower()
    if hostname_lower in Config.BLOCKED_HOSTNAMES:
        raise URLValidationError(f"Access to hostname '{hostname}' is forbidden for security reasons.")

    # Resolve IP address to prevent SSRF and DNS rebinding
    try:
        # Getaddrinfo returns list of (family, socktype, proto, canonname, sockaddr)
        # sockaddr is (ip, port) for IPv4 or (ip, port, flowinfo, scope_id) for IPv6
        addr_infos = socket.getaddrinfo(hostname, parsed.port or (443 if parsed.scheme == 'https' else 80), proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise URLValidationError(f"Could not resolve hostname: '{hostname}'.")

    resolved_ips = set()
    for info in addr_infos:
        ip_str = info[4][0]
        resolved_ips.add(ip_str)
        if not is_safe_ip(ip_str):
            raise URLValidationError(f"Target resolves to restricted or private IP address ({ip_str}). Scanning internal networks is prohibited.")

    if not resolved_ips:
        raise URLValidationError(f"No valid IP addresses resolved for hostname: '{hostname}'.")

    # Normalize URL (drop default ports, sanitize)
    port_part = f":{parsed.port}" if parsed.port and not ((parsed.scheme == 'http' and parsed.port == 80) or (parsed.scheme == 'https' and parsed.port == 443)) else ""
    normalized = f"{parsed.scheme}://{hostname_lower}{port_part}{parsed.path or '/'}"
    if parsed.query:
        normalized += f"?{parsed.query}"

    return normalized
