import os
import logging
from datetime import datetime
from flask import Flask, render_template, request, jsonify, send_file, flash, redirect, url_for
from security_scanner.config import Config
from security_scanner.database import init_db, get_recent_scans, get_scan_by_id
from security_scanner.scanner import run_security_scan
from security_scanner.scanner.report_generator import generate_pdf_report

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s'
)
logger = logging.getLogger(__name__)

app = Flask(__name__)
app.config.from_object(Config)

# Initialize database on startup
with app.app_context():
    init_db()

def filter_findings_by_category(findings, category):
    """Filter findings by category."""
    if not findings:
        return []
    return [f for f in findings if f.get('category') == category]

@app.route('/')
def index():
    recent_scans = get_recent_scans(limit=10)
    return render_template('index.html', recent_scans=recent_scans)

@app.route('/scan', methods=['POST'])
def scan():
    raw_url = request.form.get('url', '').strip()
    if not raw_url:
        return jsonify({'success': False, 'error': 'URL is required.'}), 400

    logger.info(f"Starting scan for: {raw_url}")
    result = run_security_scan(raw_url)

    if not result.get('success'):
        logger.warning(f"Scan failed for {raw_url}: {result.get('error')}")
        return jsonify(result), 500

    logger.info(f"Scan completed for {raw_url} with score {result.get('security_score')}")
    return jsonify(result)

@app.route('/result/<int:scan_id>')
def result(scan_id):
    scan = get_scan_by_id(scan_id)
    if not scan:
        flash('Scan not found.', 'error')
        return redirect(url_for('index'))

    # Filter findings by category for tabbed display
    all_findings = scan.get('findings', [])

    headers_findings = filter_findings_by_category(all_findings, 'Security Headers')
    ssl_findings = filter_findings_by_category(all_findings, 'SSL/TLS')
    cookie_findings = filter_findings_by_category(all_findings, 'Cookie Security')
    cors_findings = filter_findings_by_category(all_findings, 'CORS Security')
    basic_findings = filter_findings_by_category(all_findings, 'Basic Security')
    basic_findings.extend(filter_findings_by_category(all_findings, 'Information Disclosure'))
    sensitive_findings = [f for f in all_findings if f.get('category') in ['Sensitive Data Exposure', 'Internal Reference Exposure', 'Source Map Exposure', 'Debug/Internal Exposure']]
    secret_findings = [f for f in all_findings if f.get('category') == 'Secret Exposure']

    return render_template('scan_result.html',
                           scan=scan,
                           headers_findings=headers_findings,
                           ssl_findings=ssl_findings,
                           cookie_findings=cookie_findings,
                           cors_findings=cors_findings,
                           basic_findings=basic_findings,
                           sensitive_findings=sensitive_findings,
                           secret_findings=secret_findings)

@app.route('/history')
def history():
    scans = get_recent_scans(limit=50)
    return render_template('history.html', scans=scans)

@app.route('/report/pdf/<int:scan_id>')
def report_pdf(scan_id):
    scan = get_scan_by_id(scan_id)
    if not scan:
        return "Scan not found", 404

    report_dir = os.path.join(os.path.dirname(__file__), 'reports')
    os.makedirs(report_dir, exist_ok=True)
    filename = f"security_scan_{scan_id}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.pdf"
    filepath = os.path.join(report_dir, filename)

    scan['scan_date'] = scan.get('scan_date', datetime.utcnow().isoformat())
    generate_pdf_report(scan, filepath)

    return send_file(filepath, as_attachment=True, download_name=filename)

@app.route('/api/report/html/<int:scan_id>')
def report_html(scan_id):
    scan = get_scan_by_id(scan_id)
    if not scan:
        return jsonify({'error': 'Scan not found'}), 404
    return render_template('report_preview.html', scan=scan)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)