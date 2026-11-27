# Web Application Security Testing Platform

A professional, modular Python-based security scanner for web applications. Performs comprehensive security assessments including HTTP headers, SSL/TLS, cookies, CORS, OWASP Top 10, secret exposure detection, and injection vulnerability testing.

## Features

### Core Security Scanners
- **HTTP Security Headers** — Checks 10 critical headers (HSTS, CSP, X-Frame-Options, etc.)
- **SSL/TLS Analysis** — Certificate validity, expiration, SAN, cipher suites, TLS versions
- **Cookie Security** — Secure, HttpOnly, SameSite flags
- **CORS Configuration** — Wildcard with credentials detection
- **Basic Misconfigurations** — Server/X-Powered-By disclosure, HTTP→HTTPS redirect

### Advanced Modules (NEW)
- **OWASP Top 10:2025 Scanner** — 48 tests across all 10 categories (A01–A10)
- **Secret Exposure Scanner** — 40+ secret types (AWS, GitHub, Stripe, JWT, DB URIs, private keys) with entropy analysis
- **URL Injection Scanner** — SQLi, XSS, Open Redirect, Path Traversal, CRLF, Parameter Tampering, IDOR

### Reporting & History
- **PDF Reports** — Professional reports with severity breakdown, findings, and remediation
- **HTML Dashboard** — Real-time scan progress, interactive results with tabs and charts
- **Scan History** — SQLite database with previous scans, comparison, and re-download

### Safety Features
- SSRF protection (blocks localhost, private IPs, cloud metadata)
- DNS rebinding prevention
- Request timeouts, redirect limits, response size limits
- Staging-only active injection tests
- Credential redaction in reports
- Non-destructive, passive-first scanning

---

## Quick Start

### Prerequisites
- Python 3.10+
- pip

### Installation

```bash
# Clone or navigate to project
cd /home/wadmin/Desktop/security/security_scanner

# Create virtual environment (recommended)
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Initialize database
PYTHONPATH=/home/wadmin/Desktop/security python -c "from security_scanner.database import init_db; init_db(); print('Database initialized')"
```

### Start the Application

```bash
# From the security_scanner directory
PYTHONPATH=/home/wadmin/Desktop/security python app.py
```

The server will start at **http://localhost:5000**

---

## How to Use

### 1. Scan a Website

1. Open **http://localhost:5000** in your browser
2. Enter a target URL in the input field:
   - `https://example.com`
   - `example.com` (auto-adds https://)
   - `http://localhost:3000` (for local development)
3. Click **"Start Scan"**
4. Watch the progress bar (validating → headers → SSL → cookies → OWASP → secrets → injection)
5. Results page opens automatically when complete

### 2. Understand the Results

The results page has **7 tabs**:

| Tab | Description |
|-----|-------------|
| **Headers** | All 10 security headers with presence/config status |
| **SSL/TLS** | Certificate details, validity, cipher, TLS version |
| **Cookies** | Cookie flags (Secure, HttpOnly, SameSite) per cookie |
| **CORS** | Access-Control-Allow-Origin, credentials status |
| **Basic Checks** | Server header, X-Powered-By, HTTPS redirect |
| **Sensitive Data** | API keys, localhost URLs, debug endpoints, source maps |
| **All Findings** | Consolidated view with severity badges |

**Severity Colors:**
- 🔴 **Critical** — Immediate action required
- 🟠 **High** — Significant risk
- 🟡 **Medium** — Moderate risk
- 🔵 **Low** — Low risk / informational
- ⚪ **Info** — Informational only

### 3. Generate Reports

#### PDF Report (Download)
1. On the results page, click **"Download PDF"** button (top right)
2. File downloads as `security_scan_<scan_id>_<timestamp>.pdf`
3. PDF includes:
   - Target URL & scan date
   - Overall security score (0–100) with grade (A–F)
   - Severity breakdown chart
   - Detailed findings table with remediation

#### HTML Report (View)
- Access via API: `GET /api/report/html/<scan_id>`
- Or click "View Details" from history page

### 4. View Scan History

1. Click **"History"** in the navigation bar
2. See all previous scans with:
   - Target URL
   - Scan date/time
   - Security score & grade
   - Status (Completed/Failed)
   - Finding counts by severity
3. Click **👁️** to view results
4. Click **📄** to download PDF report

---

## Project Structure

```
security_scanner/
├── app.py                      # Flask application entry point
├── config.py                   # Configuration settings
├── database.py                 # SQLite database operations
├── pyproject.toml              # Package configuration
├── requirements.txt            # Python dependencies
├── README.md                   # This file
├── scans.db                    # SQLite database (auto-created)
├── reports/                    # Generated PDF reports
├── scanner/
│   ├── __init__.py             # Main scan orchestrator
│   ├── url_validator.py        # SSRF protection & URL validation
│   ├── header_scanner.py       # HTTP security headers
│   ├── ssl_scanner.py          # SSL/TLS certificate analysis
│   ├── cookie_scanner.py       # Cookie security flags
│   ├── cors_scanner.py         # CORS misconfiguration
│   ├── redirect_scanner.py     # Redirects & info disclosure
│   ├── sensitive_data_scanner.py # Sensitive data exposure
│   ├── owasp_scanner.py        # OWASP Top 10:2025 (NEW)
│   ├── secret_scanner.py       # API key/secret exposure (NEW)
│   ├── url_injection_scanner.py # Injection vulnerabilities (NEW)
│   ├── security_score.py       # Scoring algorithm
│   └── report_generator.py     # PDF report generation
├── templates/
│   ├── base.html               # Base template
│   ├── index.html              # Dashboard with scan form
│   ├── scan_result.html        # Results with tabs & charts
│   └── history.html            # Scan history table
└── static/
    ├── css/style.css           # Custom styling
    └── js/main.js              # Client-side utilities
```

---

## Configuration

Edit `config.py` to customize:

```python
class Config:
    REQUEST_TIMEOUT = 10          # Request timeout (seconds)
    MAX_REDIRECTS = 5             # Max redirect hops
    MAX_RESPONSE_SIZE = 5 * 1024 * 1024  # 5 MB limit

    # Scanner toggles
    OWASP_SCAN_ENABLED = True
    SECRET_SCAN_ENABLED = True
    INJECTION_SCAN_ENABLED = True

    # Injection settings
    INJECTION_TEST_STAGING_ONLY = True  # Only active tests on staging
    INJECTION_MAX_PAYLOADS_PER_PARAM = 5

    # Secret scan settings
    SECRET_SCAN_JS_FILES = True
    SECRET_MAX_JS_FILES = 10
```

---

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/` | Dashboard with scan form |
| `POST` | `/scan` | Start new scan (form data: `url`) |
| `GET` | `/result/<scan_id>` | View scan results |
| `GET` | `/history` | Scan history page |
| `GET` | `/report/pdf/<scan_id>` | Download PDF report |
| `GET` | `/api/report/html/<scan_id>` | HTML report preview |

---

## Example Scan Output

### Successful Scan Response
```json
{
  "success": true,
  "scan_id": 42,
  "target_url": "https://example.com",
  "security_score": 75,
  "scan_status": "Completed",
  "findings": [...],
  "metadata": {
    "headers": {...},
    "ssl": {...},
    "owasp": {
      "total_tests": 48,
      "passed": 32,
      "failed": 3,
      "warning": 5,
      "not_tested": 8
    },
    "secret_scan": {
      "total_secrets_found": 0,
      "by_severity": {"Critical": 0, "High": 0, ...}
    },
    "injection_scan": {
      "total_tests": 0,
      "note": "Active injection tests skipped (production environment)"
    }
  },
  "summary": {
    "score": 75,
    "grade": "C",
    "counts": {"Critical": 1, "High": 3, "Medium": 5, "Low": 8, "Informational": 12},
    "total_findings": 29
  }
}
```

---

## Security & Legal

⚠️ **IMPORTANT: Authorization Required**

- Only scan websites you **own** or have **explicit written permission** to test
- Unauthorized scanning may violate laws (CFAA, GDPR, etc.) and terms of service
- This tool is for **authorized security testing only**
- The scanner blocks localhost, private IPs, and cloud metadata endpoints for safety

---

## Troubleshooting

### Database Errors
```bash
# Reinitialize database
rm scans.db
PYTHONPATH=/home/wadmin/Desktop/security python -c "from security_scanner.database import init_db; init_db()"
```

### Import Errors
```bash
# Ensure PYTHONPATH is set
export PYTHONPATH=/home/wadmin/Desktop/security:$PYTHONPATH
```

### Scan Fails
- Check target URL is accessible
- Verify not blocked by WAF/firewall
- Check logs for specific error messages

### PDF Generation Issues
- Ensure `reportlab` is installed: `pip install reportlab`
- Check `reports/` directory is writable

---

## Running Tests

```bash
PYTHONPATH=/home/wadmin/Desktop/security python -m pytest security_scanner/tests/test_scanners.py -v
```

---

## License

For authorized security testing only. See LICENSE file for details.

---

## Contributing

1. Fork the repository
2. Create feature branch
3. Add tests for new functionality
4. Ensure all tests pass
5. Submit pull request

---

## Support

For issues or questions, check the scan logs in the terminal where Flask is running, or review the generated PDF reports for detailed findings and remediation guidance.