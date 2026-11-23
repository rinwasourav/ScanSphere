import csv
import json
import stat

from webscanner.report import (
    generate_csv_report,
    generate_html_report,
    generate_json_report,
    generate_sarif_report,
)

SAMPLE_FINDINGS = [
    {
        "title": "Reflected Cross-Site Scripting (XSS)",
        "severity": "HIGH",
        "url": "http://example.com/search?q=<script>alert(1)</script>",
        "method": "GET",
        "parameter": "q",
        "payload": "<script>alert(1)</script>",
        "description": "Test description with <angle> & ampersand.",
        "remediation": "Escape output.",
        "cvss_score": 6.1,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    },
    {
        "title": "SQL Injection (SQLi)",
        "severity": "CRITICAL",
        "url": "http://example.com/login",
        "method": "POST",
        "parameter": "username",
        "payload": "' OR '1'='1",
        "description": "SQL error triggered.",
        "remediation": "Use parameterized queries.",
        "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    },
]


def test_html_report_escapes_attacker_controlled_content(tmp_path):
    """Regression test: the original report builder used raw f-string
    interpolation, so a payload containing HTML metacharacters would
    corrupt the report layout or self-inject. Every occurrence of the
    raw payload must come back escaped.
    """
    output = tmp_path / "report.html"
    generate_html_report(SAMPLE_FINDINGS, "http://example.com", 3, str(output))
    content = output.read_text()

    assert "<script>alert(1)</script>" not in content
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in content
    assert "<angle>" not in content
    assert "&lt;angle&gt;" in content


def test_html_report_sorts_by_severity(tmp_path):
    output = tmp_path / "report.html"
    generate_html_report(SAMPLE_FINDINGS, "http://example.com", 1, str(output))
    content = output.read_text()
    # CRITICAL (SQLi) should appear before HIGH (XSS) in the rendered order
    assert content.index("SQL Injection") < content.index(
        "Reflected Cross-Site Scripting"
    )


def test_html_report_shows_no_vulns_message_when_empty(tmp_path):
    output = tmp_path / "report.html"
    generate_html_report([], "http://example.com", 1, str(output))
    content = output.read_text()
    assert "No injection vulnerabilities" in content


def test_json_report_structure_and_counts(tmp_path):
    output = tmp_path / "report.json"
    generate_json_report(SAMPLE_FINDINGS, "http://example.com", 2, str(output))
    data = json.loads(output.read_text())

    assert data["target"] == "http://example.com"
    assert data["pages_crawled"] == 2
    assert data["counts"]["critical"] == 1
    assert data["counts"]["high"] == 1
    assert len(data["findings"]) == 2
    # sorted severity-first: CRITICAL should be findings[0]
    assert data["findings"][0]["severity"] == "CRITICAL"


def test_csv_report_structure(tmp_path):
    output = tmp_path / "report.csv"
    generate_csv_report(SAMPLE_FINDINGS, "http://example.com", 2, str(output))

    with open(output, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    assert len(rows) == 2
    assert rows[0]["severity"] == "CRITICAL"  # sorted first
    assert rows[0]["cvss_score"] == "9.8"
    assert "title" in rows[0] and "remediation" in rows[0]


def test_reports_redact_credentials_and_session_tokens(tmp_path):
    finding = dict(
        SAMPLE_FINDINGS[0],
        curl_poc="curl -H 'Cookie: sessionid=abc123' -H 'Authorization: Bearer xyz'",
    )
    output = tmp_path / "report.json"
    generate_json_report(
        [finding], "http://example.com", 1, str(output), scan_status="partial"
    )
    content = output.read_text()
    assert "abc123" not in content
    assert "xyz" not in content
    assert "[REDACTED]" in content
    assert json.loads(content)["scan_status"] == "partial"


def test_sarif_report_has_standard_version_and_cwe_rule(tmp_path):
    output = tmp_path / "report.sarif.json"
    generate_sarif_report(SAMPLE_FINDINGS, "https://example.com", 2, str(output))
    data = json.loads(output.read_text())
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["results"][0]["ruleId"] == "CWE-89"


def test_csv_report_prevents_formula_injection(tmp_path):
    output = tmp_path / "report.csv"
    finding = dict(SAMPLE_FINDINGS[0], title='=HYPERLINK("https://bad.test")')
    generate_csv_report([finding], "https://example.com", 1, str(output))
    with open(output, newline="", encoding="utf-8") as report:
        rows = list(csv.DictReader(report))
    assert rows[0]["title"].startswith("'=")


def test_report_file_is_owner_only(tmp_path):
    output = tmp_path / "private.json"
    generate_json_report([], "https://example.com", 1, str(output))
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
