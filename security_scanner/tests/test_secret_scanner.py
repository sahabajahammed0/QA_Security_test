"""
Unit tests for the Secret Exposure Scanner.
Tests AWS credential detection, duplicate removal, false positive handling, and confidence classification.

All credentials used in this file are synthetic EXAMPLE values and must NEVER be treated as real.
"""

import pytest
from security_scanner.scanner.secret_scanner import (
    calculate_entropy,
    is_high_entropy,
    redact_secret,
    extract_variable_name,
    has_aws_context,
    find_aws_access_keys,
    find_aws_secret_candidates,
    find_generic_base64_40,
    correlate_aws_credentials,
    extract_secrets_from_text,
    scan_url_parameters,
    remove_overlapping_matches,
    deduplicate_findings,
    scan_for_secrets,
    SecretMatch,
    SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW, SEVERITY_INFO,
    CONFIDENCE_HIGH, CONFIDENCE_MEDIUM, CONFIDENCE_LOW,
)


# ========================================================================
# Entropy Calculation
# ========================================================================
class TestEntropyCalculation:
    """Test entropy calculation and high entropy detection."""

    def test_high_entropy_aws_secret(self):
        """AWS secret keys should have high entropy."""
        secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        entropy = calculate_entropy(secret)
        assert entropy > 3.5
        assert is_high_entropy(secret) is True

    def test_low_entropy_repetitive(self):
        """Repetitive strings should have low entropy."""
        repetitive = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        entropy = calculate_entropy(repetitive)
        assert entropy < 1.0
        assert is_high_entropy(repetitive) is False

    def test_common_words_rejected(self):
        """Common placeholder words should be rejected."""
        assert is_high_entropy("your_api_key_here_12345678901234") is False
        assert is_high_entropy("test_secret_key_placeholder_value") is False
        assert is_high_entropy("example_demo_sample_changeme123456") is False
        assert is_high_entropy("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx") is False

    def test_short_strings_rejected(self):
        """Strings shorter than 20 chars should be rejected."""
        assert is_high_entropy("short") is False
        assert is_high_entropy("a" * 19) is False

    def test_entropy_empty_string(self):
        """Empty string should return 0 entropy."""
        assert calculate_entropy("") == 0.0

    def test_entropy_single_char(self):
        """Single character should return 0 entropy."""
        assert calculate_entropy("a") == 0.0

    def test_high_entropy_random_string(self):
        """High-entropy random strings above 20 chars should pass."""
        # Synthetic random-looking value
        value = "aB3dE6gH9jK2mN5pQ8sT1"
        assert is_high_entropy(value) is True


# ========================================================================
# Redaction
# ========================================================================
class TestRedaction:
    """Test secret redaction."""

    def test_redact_long_secret(self):
        """Long secrets should show first/last 4 chars with asterisks in between."""
        secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        redacted = redact_secret(secret)
        # visible_chars=4 → first 4 "wJal", last 4 "EKEY"
        assert redacted.startswith("wJal")
        assert redacted.endswith("EKEY")
        assert "*" in redacted
        # Must NOT contain the full secret
        assert secret not in redacted

    def test_redact_short_secret(self):
        """Short secrets should be fully redacted."""
        assert redact_secret("short") == "[REDACTED]"
        assert redact_secret("12345678") == "[REDACTED]"  # 8 chars, visible=4 each side

    def test_redact_empty(self):
        """Empty/None should return [REDACTED]."""
        assert redact_secret("") == "[REDACTED]"

    def test_redact_preserves_length_hint(self):
        """Redacted value length should match original roughly."""
        secret = "sk_live_1234567890abcdefghij1234"
        redacted = redact_secret(secret)
        assert len(redacted) == len(secret)


# ========================================================================
# AWS Context Detection
# ========================================================================
class TestAWSContextDetection:
    """Test AWS context detection."""

    def test_aws_context_present(self):
        text = "const aws_access_key = 'AKIAIOSFODNN7EXAMPLE'; const aws_secret = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY';"
        assert has_aws_context(text, text.index("wJalr")) is True

    def test_aws_context_absent(self):
        text = "const random_base64 = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY';"
        assert has_aws_context(text, text.index("wJalr")) is False

    def test_aws_keywords_detected(self):
        keywords = ['aws', 's3', 'ec2', 'lambda', 'dynamodb', 'iam', 'region', 'bucket']
        for kw in keywords:
            text = f"const {kw}_config = 'value';"
            assert has_aws_context(text, 0) is True, f"Keyword {kw} not detected"

    def test_aws_service_keywords(self):
        """Additional AWS service keywords should be detected."""
        for kw in ['cloudfront', 'route53', 'sts', 'cognito', 'kinesis', 'sqs', 'sns']:
            text = f"service = '{kw}'; key = 'val';"
            assert has_aws_context(text, 0) is True, f"Keyword {kw} not detected"


# ========================================================================
# AWS Access Key ID Detection
# ========================================================================
class TestAWSAccessKeyDetection:
    """Test AWS Access Key ID detection."""

    def test_valid_aws_access_key(self):
        text = "AKIAIOSFODNN7EXAMPLE"
        keys = find_aws_access_keys(text)
        assert len(keys) == 1
        assert keys[0][1] == "AKIAIOSFODNN7EXAMPLE"

    def test_multiple_access_keys(self):
        text = "key1=AKIAIOSFODNN7EXAMPLE key2=AKIAI44QH8DHBEXAMPLE"
        keys = find_aws_access_keys(text)
        assert len(keys) == 2

    def test_invalid_access_key_rejected(self):
        # Too short
        assert len(find_aws_access_keys("AKIA123")) == 0
        # Wrong prefix
        assert len(find_aws_access_keys("AKIB12345678901234")) == 0
        # Lowercase
        assert len(find_aws_access_keys("akiaIOSFODNN7EXAMPLE")) == 0

    def test_temporary_credential_prefix(self):
        """ASIA prefix (temporary credentials) should be detected."""
        text = "ASIAISAEXAMPLEKEYID0"
        keys = find_aws_access_keys(text)
        assert len(keys) == 1

    def test_embedded_access_key(self):
        """Access key embedded in JSON should be detected."""
        text = '{"accessKeyId": "AKIAIOSFODNN7EXAMPLE", "region": "us-east-1"}'
        keys = find_aws_access_keys(text)
        assert len(keys) == 1


# ========================================================================
# AWS Secret Candidate Detection
# ========================================================================
class TestAWSSecretCandidateDetection:
    """Test AWS Secret Access Key candidate detection."""

    def test_explicit_aws_secret_pattern(self):
        text = 'aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"'
        candidates = find_aws_secret_candidates(text)
        assert len(candidates) == 1
        assert candidates[0][1] == "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        assert candidates[0][2] == "explicit"  # tier

    def test_aws_secret_with_variable_name(self):
        text = 'aws_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"'
        candidates = find_aws_secret_candidates(text)
        assert len(candidates) == 1

    def test_standalone_high_entropy_40_char(self):
        """A high-entropy 40-char string with no context should be reported as standalone."""
        text = 'const random_value = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";'
        candidates = find_aws_secret_candidates(text)
        assert len(candidates) >= 1
        # Should be standalone tier (no AWS context)
        standalone = [c for c in candidates if c[2] == "standalone"]
        assert len(standalone) >= 1

    def test_overlapping_candidates_deduped(self):
        """Same value at overlapping positions should be deduplicated."""
        text = 'secret_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"'
        candidates = find_aws_secret_candidates(text)
        # Should have only one candidate, not duplicates from explicit + generic patterns
        values = [c[1] for c in candidates]
        assert values.count("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY") == 1


# ========================================================================
# Credential Correlation
# ========================================================================
class TestCorrelation:
    """Test AWS credential correlation."""

    def test_correlated_credentials(self):
        """Access key and secret near each other with AWS context should correlate."""
        text = """
        const config = {
            aws_access_key_id: "AKIAIOSFODNN7EXAMPLE",
            aws_secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            region: "us-east-1"
        };
        """
        access_keys = find_aws_access_keys(text)
        secret_candidates = find_aws_secret_candidates(text)
        correlated = correlate_aws_credentials(access_keys, secret_candidates, text)

        assert len(correlated) == 1
        assert list(correlated)[0] == secret_candidates[0][0]

    def test_uncorrelated_credentials_far_apart(self):
        """Access key and secret far apart should not correlate."""
        text = "AKIAIOSFODNN7EXAMPLE" + "x" * 1000 + "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        access_keys = find_aws_access_keys(text)
        secret_candidates = find_aws_secret_candidates(text)
        correlated = correlate_aws_credentials(access_keys, secret_candidates, text, max_distance=500)

        assert len(correlated) == 0

    def test_uncorrelated_no_aws_context(self):
        """Access key and secret near each other but no AWS context."""
        text = 'key1 = "AKIAIOSFODNN7EXAMPLE"; key2 = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";'
        access_keys = find_aws_access_keys(text)
        secret_candidates = find_aws_secret_candidates(text)
        correlated = correlate_aws_credentials(access_keys, secret_candidates, text)

        assert len(correlated) == 0


# ========================================================================
# Secret Extraction
# ========================================================================
class TestSecretExtraction:
    """Test secret extraction from text."""

    def test_aws_access_key_found(self):
        text = 'const key = "AKIAIOSFODNN7EXAMPLE";'
        findings = extract_secrets_from_text(text, "test.js")
        aws_findings = [f for f in findings if f.secret_type == "aws_access_key"]
        assert len(aws_findings) == 1
        assert aws_findings[0].matched_value == "AKIAIOSFODNN7EXAMPLE"

    def test_aws_secret_correlated_high_confidence(self):
        text = '''
        const config = {
            accessKeyId: "AKIAIOSFODNN7EXAMPLE",
            secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        };
        '''
        findings = extract_secrets_from_text(text, "test.js")
        secret_findings = [f for f in findings if f.secret_type == "aws_secret_key"]
        assert len(secret_findings) == 1
        assert secret_findings[0].confidence == CONFIDENCE_HIGH
        assert secret_findings[0].severity == SEVERITY_HIGH
        assert secret_findings[0].is_aws_correlated is True

    def test_aws_secret_with_context_medium_confidence(self):
        """AWS secret with AWS-related context but no matching access key → Medium."""
        text = 'const aws_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";'
        findings = extract_secrets_from_text(text, "test.js")
        secret_findings = [f for f in findings if f.secret_type == "aws_secret_key"]
        assert len(secret_findings) == 1
        assert secret_findings[0].confidence == CONFIDENCE_MEDIUM
        assert secret_findings[0].severity == SEVERITY_MEDIUM
        assert secret_findings[0].is_aws_correlated is False

    def test_aws_secret_no_context_low_confidence(self):
        """40-char high-entropy string without AWS context → Low confidence, Low severity."""
        text = 'const random_value = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";'
        findings = extract_secrets_from_text(text, "test.js")
        secret_findings = [f for f in findings if f.secret_type == "aws_secret_key"]
        assert len(secret_findings) == 1
        assert secret_findings[0].confidence == CONFIDENCE_LOW
        assert secret_findings[0].severity == SEVERITY_LOW

    def test_non_aws_secrets_detected(self):
        text = 'stripe_key = "sk_live_123456789012345678901234";'
        findings = extract_secrets_from_text(text, "test.js")
        stripe_findings = [f for f in findings if f.secret_type == "stripe_secret"]
        assert len(stripe_findings) == 1
        assert stripe_findings[0].severity == SEVERITY_CRITICAL

    def test_generic_api_key_detected(self):
        text = 'api_key = "abcdefghijklmnopqrstuvwxyz123456";'
        findings = extract_secrets_from_text(text, "test.js")
        api_findings = [f for f in findings if f.secret_type == "api_key"]
        assert len(api_findings) >= 1

    def test_all_findings_marked_potential_exposure(self):
        """Every finding should be marked as potential exposure."""
        text = 'aws_key = "AKIAIOSFODNN7EXAMPLE"; secret = "sk_live_123456789012345678901234";'
        findings = extract_secrets_from_text(text, "test.js")
        for f in findings:
            d = f.to_finding()
            assert d["potential_exposure"] is True

    def test_severity_reason_always_present(self):
        """Every finding should have a severity_reason explaining the decision."""
        text = '''
        const config = {
            aws_access_key_id: "AKIAIOSFODNN7EXAMPLE",
            aws_secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            region: "us-east-1"
        };
        '''
        findings = extract_secrets_from_text(text, "test.js")
        for f in findings:
            assert f.severity_reason, f"Missing severity_reason for {f.pattern_name}"
            assert len(f.severity_reason) > 10


# ========================================================================
# Duplicate & Overlap Removal
# ========================================================================
class TestDuplicateRemoval:
    """Test duplicate and overlapping match removal."""

    def test_exact_duplicates_removed(self):
        text = 'key = "AKIAIOSFODNN7EXAMPLE"; key = "AKIAIOSFODNN7EXAMPLE";'
        findings = extract_secrets_from_text(text, "test.js")
        unique = deduplicate_findings(findings)
        aws_findings = [f for f in unique if f.secret_type == "aws_access_key"]
        assert len(aws_findings) == 1

    def test_overlapping_matches_removed(self):
        """Test that overlapping matches are resolved, keeping the strongest."""
        findings = [
            SecretMatch("type1", "Pattern 1", "val1", "redacted", "src", "", "", 1, 10, "pattern", CONFIDENCE_HIGH, SEVERITY_HIGH),
            SecretMatch("type1", "Pattern 1", "val1", "redacted", "src", "", "", 1, 12, "pattern", CONFIDENCE_MEDIUM, SEVERITY_MEDIUM),
        ]
        result = remove_overlapping_matches(findings)
        assert len(result) == 1
        # Should keep the higher confidence/severity one
        assert result[0].confidence == CONFIDENCE_HIGH

    def test_different_sources_not_deduplicated(self):
        """Same secret in different sources should both be kept."""
        findings = [
            SecretMatch("type1", "Pattern 1", "val1", "redacted", "src1", "", "", 1, 10, "pattern", CONFIDENCE_HIGH, SEVERITY_HIGH),
            SecretMatch("type1", "Pattern 1", "val1", "redacted", "src2", "", "", 1, 10, "pattern", CONFIDENCE_HIGH, SEVERITY_HIGH),
        ]
        unique = deduplicate_findings(findings)
        assert len(unique) == 2

    def test_fragments_not_reported_separately(self):
        """Overlapping fragments of the same credential should produce a single finding."""
        findings = [
            SecretMatch("aws_secret_key", "AWS Secret Access Key", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                        "redacted", "src", "", "", 5, 10, "pattern", CONFIDENCE_HIGH, SEVERITY_HIGH),
            SecretMatch("aws_secret_key", "AWS Secret Access Key", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                        "redacted", "src", "", "", 5, 12, "pattern", CONFIDENCE_MEDIUM, SEVERITY_MEDIUM),
            SecretMatch("aws_secret_key", "AWS Secret Access Key", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                        "redacted", "src", "", "", 5, 14, "pattern", CONFIDENCE_LOW, SEVERITY_LOW),
        ]
        result = remove_overlapping_matches(findings)
        assert len(result) == 1
        assert result[0].confidence == CONFIDENCE_HIGH

    def test_dedup_by_resource_location_type(self):
        """Deduplication key is (source, line_number, location, secret_type)."""
        findings = [
            SecretMatch("aws_access_key", "AWS Access Key ID", "AKIAIOSFODNN7EXAMPLE",
                        "redacted", "config.js", "", "", 10, 5, "pattern", CONFIDENCE_MEDIUM, SEVERITY_MEDIUM,
                        matched_variable="accessKeyId"),
            SecretMatch("aws_access_key", "AWS Access Key ID", "AKIAIOSFODNN7EXAMPLE",
                        "redacted", "config.js", "", "", 10, 5, "pattern", CONFIDENCE_MEDIUM, SEVERITY_MEDIUM,
                        matched_variable="accessKeyId"),
        ]
        unique = deduplicate_findings(findings)
        assert len(unique) == 1


# ========================================================================
# URL Parameter Scanning
# ========================================================================
class TestURLParameterScanning:
    """Test URL parameter secret detection."""

    def test_sensitive_param_detected(self):
        url = "https://example.com/api?api_key=secret12345678901234567890&other=value"
        findings = scan_url_parameters(url, "test")
        assert len(findings) == 1
        assert findings[0].matched_variable == "api_key"
        assert findings[0].secret_type == "url_parameter"

    def test_multiple_sensitive_params(self):
        url = "https://example.com/?token=abc123&secret=def456&password=ghi789"
        findings = scan_url_parameters(url, "test")
        assert len(findings) == 3

    def test_non_sensitive_params_ignored(self):
        url = "https://example.com/?page=1&limit=10&sort=name"
        findings = scan_url_parameters(url, "test")
        assert len(findings) == 0


# ========================================================================
# Full Scan Integration
# ========================================================================
class TestFullScanIntegration:
    """Test full scan_for_secrets function."""

    def test_scan_returns_structured_results(self):
        text = 'aws_key = "AKIAIOSFODNN7EXAMPLE"; aws_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";'
        result = scan_for_secrets(text, {}, "https://example.com")

        assert "findings" in result
        assert "summary" in result
        assert "total_unique_findings" in result["summary"]
        assert "by_severity" in result["summary"]
        assert "by_confidence" in result["summary"]
        assert "by_review_status" in result["summary"]

    def test_summary_counts_correct(self):
        text = 'key1 = "AKIAIOSFODNN7EXAMPLE"; key2 = "sk_live_123456789012345678901234";'
        result = scan_for_secrets(text, {}, "https://example.com")

        summary = result["summary"]
        assert summary["total_unique_findings"] >= 2
        assert summary["by_severity"][SEVERITY_CRITICAL] >= 1

    def test_all_findings_pending_review(self):
        text = 'key = "AKIAIOSFODNN7EXAMPLE";'
        result = scan_for_secrets(text, {}, "https://example.com")

        for finding in result["findings"]:
            assert finding["review_status"] == "pending"

    def test_js_files_scanned(self):
        text = '<script src="/app.js"></script>'
        js_contents = {"https://example.com/app.js": 'api_key = "abcdefghijklmnopqrstuvwxyz123456";'}
        result = scan_for_secrets(text, {}, "https://example.com", js_contents)

        assert result["summary"]["js_files_scanned"] == 1
        assert any(f["source"].startswith("JavaScript") for f in result["findings"])

    def test_total_unique_findings_not_raw_matches(self):
        """Summary should report unique findings, not raw pattern matches.
        The same key assigned to the same variable at the same line should dedup."""
        text = 'key1 = "AKIAIOSFODNN7EXAMPLE"; key1 = "AKIAIOSFODNN7EXAMPLE";'
        result = scan_for_secrets(text, {}, "https://example.com")
        # Identical variable + line + type should be collapsed
        assert result["summary"]["total_unique_findings"] == 1


# ========================================================================
# False Positives
# ========================================================================
class TestFalsePositives:
    """Test false positive handling."""

    def test_base64_string_not_aws_secret(self):
        """Regular base64 strings should not be flagged as AWS secrets."""
        # This is a typical base64 encoded image/data, not an AWS secret
        text = 'data = "SGVsbG8gV29ybGQhSGVsbG8gV29ybGQhSGVsbG8gV29ybGQhSGVsbG8gV29ybGQh";'
        findings = extract_secrets_from_text(text, "test.js")
        aws_secrets = [f for f in findings if f.secret_type == "aws_secret_key"]
        # If any are found, they should be low-confidence at most
        for s in aws_secrets:
            assert s.confidence == CONFIDENCE_LOW
            assert s.severity == SEVERITY_LOW

    def test_placeholder_values_rejected(self):
        """Placeholder values should be rejected by entropy filter."""
        text = 'key = "your_api_key_here_placeholder_value";'
        findings = extract_secrets_from_text(text, "test.js")
        entropy_findings = [f for f in findings if f.detection_method == "entropy"]
        assert len(entropy_findings) == 0

    def test_short_strings_rejected(self):
        """Short strings should not trigger entropy detection."""
        text = 'key = "short";'
        findings = extract_secrets_from_text(text, "test.js")
        entropy_findings = [f for f in findings if f.detection_method == "entropy"]
        assert len(entropy_findings) == 0

    def test_ordinary_base64_data_not_critical(self):
        """An ordinary base64 data string should NOT be classified as Critical."""
        # Typical base64-encoded data (40 chars)
        text = 'const payload = "dGhpcyBpcyBhIHRlc3QgcGF5bG9hZCBmb3IgYmFz";'
        findings = extract_secrets_from_text(text, "test.js")
        for f in findings:
            if f.secret_type == "aws_secret_key":
                assert f.severity != SEVERITY_CRITICAL, \
                    "Ordinary base64 should not be Critical"

    def test_css_hash_not_aws_secret(self):
        """CSS content hashes and similar tokens should not be flagged as AWS secrets."""
        text = 'integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8w"'
        findings = extract_secrets_from_text(text, "test.html")
        aws_secrets = [f for f in findings if f.secret_type == "aws_secret_key"]
        # Should either not be detected or be low-confidence
        for s in aws_secrets:
            assert s.severity != SEVERITY_CRITICAL

    def test_no_critical_for_bare_40char_string(self):
        """A bare 40-char Base64-compatible string must NOT auto-assign Critical."""
        text = 'const data = "aB3dE6gH9jK2mN5pQ8sT1uV4wX7yZ0bC3fH6jK9";'
        findings = extract_secrets_from_text(text, "test.js")
        for f in findings:
            if f.secret_type == "aws_secret_key":
                assert f.severity != SEVERITY_CRITICAL

    def test_review_status_field_present(self):
        """Every finding dict should include a review_status field."""
        text = 'api_key = "sk_live_abcdefghijklmnopqrstuvwx";'
        findings = extract_secrets_from_text(text, "test.js")
        for f in findings:
            d = f.to_finding()
            assert "review_status" in d
            assert d["review_status"] in ("pending", "confirmed", "false_positive")


# ========================================================================
# Duplicate & Overlapping Match Tests
# ========================================================================
class TestOverlappingMatches:
    """Test that overlapping and duplicate matches are properly handled."""

    def test_overlapping_spans_keep_strongest(self):
        """When two findings overlap on the same line, keep the higher-confidence one."""
        findings = [
            SecretMatch("aws_secret_key", "AWS Secret Access Key",
                        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "redacted",
                        "config.js", "", "", 3, 20, "pattern",
                        CONFIDENCE_LOW, SEVERITY_LOW),
            SecretMatch("aws_secret_key", "AWS Secret Access Key",
                        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "redacted",
                        "config.js", "", "", 3, 22, "pattern",
                        CONFIDENCE_HIGH, SEVERITY_HIGH),
        ]
        result = remove_overlapping_matches(findings)
        assert len(result) == 1
        assert result[0].confidence == CONFIDENCE_HIGH

    def test_non_overlapping_different_lines_kept(self):
        """Findings on different lines should both be kept."""
        findings = [
            SecretMatch("aws_access_key", "AWS Access Key ID",
                        "AKIAIOSFODNN7EXAMPLE", "redacted",
                        "config.js", "", "", 1, 5, "pattern",
                        CONFIDENCE_MEDIUM, SEVERITY_MEDIUM),
            SecretMatch("stripe_secret", "Stripe Secret Key",
                        "sk_live_123456789012345678901234", "redacted",
                        "config.js", "", "", 5, 10, "pattern",
                        CONFIDENCE_HIGH, SEVERITY_CRITICAL),
        ]
        result = remove_overlapping_matches(findings)
        assert len(result) == 2


# ========================================================================
# Line & Column Extraction
# ========================================================================
class TestLineColumnExtraction:
    """Test line and column number extraction."""

    def test_line_column_calculation(self):
        from security_scanner.scanner.secret_scanner import get_line_and_column
        text = "line1\nline2\nline3"
        # Position at start of line3
        pos = len("line1\nline2\n")
        line, col = get_line_and_column(text, pos)
        assert line == 3
        assert col == 1

    def test_variable_name_extraction(self):
        text = 'const myApiKey = "AKIAIOSFODNN7EXAMPLE";'
        pos = text.index("AKIAIOSFODNN7EXAMPLE")
        var = extract_variable_name(text, pos)
        assert var == "myApiKey"

    def test_json_property_extraction(self):
        text = '{"accessKeyId": "AKIAIOSFODNN7EXAMPLE"}'
        pos = text.index("AKIAIOSFODNN7EXAMPLE")
        var = extract_variable_name(text, pos)
        assert var == "accessKeyId"


# ========================================================================
# Evidence & Reporting Format
# ========================================================================
class TestEvidenceFormat:
    """Test that evidence in findings is properly structured."""

    def test_finding_dict_has_required_fields(self):
        """to_finding() should contain all required evidence fields."""
        text = 'aws_access_key_id = "AKIAIOSFODNN7EXAMPLE"'
        findings = extract_secrets_from_text(text, "https://example.com/config.js")
        for f in findings:
            d = f.to_finding()
            # Required evidence fields
            assert "source" in d or "file" in d
            assert "line_number" in d
            assert "secret_type" in d or "pattern_name" in d
            assert "redacted_value" in d
            assert "severity" in d
            assert "confidence" in d
            assert "review_status" in d
            assert "severity_reason" in d
            assert "potential_exposure" in d
            # Must never contain the full credential
            assert "AKIAIOSFODNN7EXAMPLE" not in d["redacted_value"]

    def test_evidence_shows_source_line_type(self):
        """Evidence string should mention source, line, and type."""
        text = 'aws_access_key_id = "AKIAIOSFODNN7EXAMPLE"'
        findings = extract_secrets_from_text(text, "config.js")
        aws_findings = [f for f in findings if f.secret_type == "aws_access_key"]
        assert len(aws_findings) >= 1
        d = aws_findings[0].to_finding()
        evidence = d.get("evidence", "")
        assert "config.js" in evidence or d.get("source") == "config.js"
        assert "line" in evidence.lower() or d["line_number"] > 0

    def test_redacted_value_never_complete(self):
        """Redacted value should never equal the full credential."""
        text = 'secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"'
        findings = extract_secrets_from_text(text, "test.js")
        for f in findings:
            assert f.redacted_value != f.matched_value


# ========================================================================
# Confidence Classification Summary
# ========================================================================
class TestConfidenceClassification:
    """Test the three-tier confidence classification."""

    def test_low_confidence_secret_only(self):
        """Secret-like string only → Low confidence."""
        text = 'const data = "aB3dE6gH9jK2mN5pQ8sT1uV4wX7yZ0bC3fH6jK9";'
        findings = extract_secrets_from_text(text, "test.js")
        secret_findings = [f for f in findings if f.secret_type == "aws_secret_key"]
        if secret_findings:
            assert secret_findings[0].confidence == CONFIDENCE_LOW

    def test_medium_confidence_aws_context(self):
        """AWS-related context or recognizable access key ID → Medium confidence."""
        text = 'const aws_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";'
        findings = extract_secrets_from_text(text, "test.js")
        secret_findings = [f for f in findings if f.secret_type == "aws_secret_key"]
        assert len(secret_findings) == 1
        assert secret_findings[0].confidence == CONFIDENCE_MEDIUM

    def test_high_confidence_correlated(self):
        """Matching AWS access key ID and secret in same config → High confidence."""
        text = '''
        const config = {
            aws_access_key_id: "AKIAIOSFODNN7EXAMPLE",
            aws_secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            region: "us-east-1"
        };
        '''
        findings = extract_secrets_from_text(text, "test.js")
        secret_findings = [f for f in findings if f.secret_type == "aws_secret_key"]
        assert len(secret_findings) == 1
        assert secret_findings[0].confidence == CONFIDENCE_HIGH
        assert secret_findings[0].severity == SEVERITY_HIGH


# ========================================================================
# Severity Decision Tests
# ========================================================================
class TestSeverityDecisions:
    """Test that severity is not auto-assigned as Critical for every match."""

    def test_no_auto_critical_for_40char_base64(self):
        """A 40-char Base64 string should NOT be auto-Critical."""
        text = 'const hash = "aB3dE6gH9jK2mN5pQ8sT1uV4wX7yZ0bC3fH6jK9";'
        findings = extract_secrets_from_text(text, "test.js")
        for f in findings:
            if f.secret_type == "aws_secret_key":
                assert f.severity != SEVERITY_CRITICAL

    def test_critical_reserved_for_known_patterns(self):
        """Critical should be reserved for known high-risk patterns like Stripe live keys."""
        text = 'const key = "sk_live_abcdefghijklmnopqrstuvwx";'
        findings = extract_secrets_from_text(text, "test.js")
        stripe_findings = [f for f in findings if f.secret_type == "stripe_secret"]
        assert len(stripe_findings) == 1
        assert stripe_findings[0].severity == SEVERITY_CRITICAL

    def test_aws_access_key_alone_is_medium(self):
        """An AWS access key ID without a correlated secret should be Medium severity."""
        text = 'const key = "AKIAIOSFODNN7EXAMPLE";'
        findings = extract_secrets_from_text(text, "test.js")
        aws_findings = [f for f in findings if f.secret_type == "aws_access_key"]
        assert len(aws_findings) == 1
        assert aws_findings[0].severity == SEVERITY_MEDIUM


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
