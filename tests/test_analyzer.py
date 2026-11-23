from webscanner.analyzer import VulnerabilityAnalyzer


def test_sqli_detected_on_vulnerable_endpoint(live_server, session):
    analyzer = VulnerabilityAnalyzer(session)
    found = analyzer.scan_for_sqli(live_server + "/search", "get", {"q": "test"}, "q")
    assert found is True
    assert any(f["title"] == "SQL Injection (SQLi)" for f in analyzer.findings)
    assert analyzer.findings[0]["cvss_score"] == 9.8


def test_sqli_no_false_positive_on_clean_field(live_server, session):
    analyzer = VulnerabilityAnalyzer(session, allow_timing=True)
    # /login's username field doesn't reach a SQL query in the fixture app
    found = analyzer.scan_for_sqli(
        live_server + "/login",
        "post",
        {"username": "test", "password": "test"},
        "username",
    )
    assert found is False
    assert analyzer.findings == []


def test_xss_detected_on_reflected_endpoint(live_server, session):
    analyzer = VulnerabilityAnalyzer(session)
    found = analyzer.scan_for_xss(live_server + "/search", "get", {"q": "test"}, "q")
    assert found is True
    assert analyzer.findings[0]["title"] == "Reflected Cross-Site Scripting (XSS)"
    assert analyzer.findings[0]["severity"] == "HIGH"


def test_command_injection_detected_on_vulnerable_endpoint(live_server, session):
    analyzer = VulnerabilityAnalyzer(session, allow_timing=True)
    found = analyzer.scan_for_command_injection(
        live_server + "/vulnerabilities/exec.php", "get", {"ip": "127.0.0.1"}, "ip"
    )
    assert found is True
    assert analyzer.findings[0]["title"] == "OS Command Injection (Blind, time-based)"
    assert analyzer.findings[0]["severity"] == "CRITICAL"
    assert analyzer.findings[0]["confidence"] == "HIGH"


def test_command_injection_no_false_positive_on_clean_field(live_server, session):
    analyzer = VulnerabilityAnalyzer(session, allow_timing=True)
    found = analyzer.scan_for_command_injection(
        live_server + "/search", "get", {"q": "test"}, "q"
    )
    assert found is False
    assert analyzer.findings == []


def test_open_redirect_detected(live_server, session):
    analyzer = VulnerabilityAnalyzer(session)
    found = analyzer.scan_for_open_redirect(
        live_server + "/vulnerabilities/redirect.php", "get", {"target": "/"}, "target"
    )
    assert found is True
    assert analyzer.findings[0]["title"] == "Open Redirect"


def test_open_redirect_no_false_positive_on_safe_endpoint(live_server, session):
    analyzer = VulnerabilityAnalyzer(session)
    found = analyzer.scan_for_open_redirect(
        live_server + "/search", "get", {"q": "test"}, "q"
    )
    assert found is False


def test_lfi_detected_on_vulnerable_endpoint(live_server, session):
    analyzer = VulnerabilityAnalyzer(session)
    found = analyzer.scan_for_lfi(
        live_server + "/vulnerabilities/fileview.php",
        "get",
        {"file": "welcome.txt"},
        "file",
    )
    assert found is True
    assert analyzer.findings[0]["title"] == "Local File Inclusion / Path Traversal"


def test_lfi_no_false_positive_on_clean_endpoint(live_server, session):
    analyzer = VulnerabilityAnalyzer(session)
    found = analyzer.scan_for_lfi(live_server + "/search", "get", {"q": "test"}, "q")
    assert found is False


def test_cookie_missing_httponly_and_secure_detected(live_server, session):
    analyzer = VulnerabilityAnalyzer(session)
    analyzer.scan_page(live_server + "/")
    titles = {f["title"] for f in analyzer.findings}
    assert "Missing HttpOnly Cookie Flag" in titles
    assert "Missing Secure Cookie Flag" in titles


def test_cookie_findings_deduped_across_multiple_pages(live_server, session):
    """Regression test: the same cookie issue shouldn't be reported once
    per crawled page."""
    analyzer = VulnerabilityAnalyzer(session)
    analyzer.scan_page(live_server + "/")
    analyzer.scan_page(live_server + "/")
    analyzer.scan_page(live_server + "/")
    httponly_findings = [
        f for f in analyzer.findings if f["title"] == "Missing HttpOnly Cookie Flag"
    ]
    assert len(httponly_findings) == 1


def test_missing_security_headers_detected_once_per_scan(live_server, session):
    analyzer = VulnerabilityAnalyzer(session)
    analyzer.scan_page(live_server + "/search")
    analyzer.scan_page(live_server + "/login")
    csp_findings = [
        f for f in analyzer.findings if "Content-Security-Policy" in f["title"]
    ]
    assert len(csp_findings) == 1  # deduped across the two pages, not one per page


def test_all_findings_carry_a_cvss_score(live_server, session):
    analyzer = VulnerabilityAnalyzer(session)
    analyzer.scan_for_sqli(live_server + "/search", "get", {"q": "test"}, "q")
    analyzer.scan_page(live_server + "/")
    assert all("cvss_score" in f and "cvss_vector" in f for f in analyzer.findings)
