from webscanner.analyzer import VulnerabilityAnalyzer


def test_sqli_detected_on_vulnerable_endpoint(live_server, session, local_scope_policy):
    analyzer = VulnerabilityAnalyzer(session, scope_policy=local_scope_policy)
    found = analyzer.scan_for_sqli(live_server + "/search", "get", {"q": "test"}, "q")
    assert found is True
    assert any(f["title"] == "SQL Injection (SQLi)" for f in analyzer.findings)
    assert analyzer.findings[0]["cvss_score"] == 9.8
    assert analyzer.findings[0]["cvss_source"] == "representative"
    assert analyzer.findings[0]["confidence"] == "medium"
    assert analyzer.findings[0]["verification_status"] == "needs_verification"
    assert "fingerprint" in analyzer.findings[0]
    assert "evidence" in analyzer.findings[0]


def test_sqli_no_false_positive_on_clean_field(live_server, session, local_scope_policy):
    analyzer = VulnerabilityAnalyzer(session, scope_policy=local_scope_policy)
    found = analyzer.scan_for_sqli(
        live_server + "/login",
        "post",
        {"username": "test", "password": "test"},
        "username",
    )
    assert found is False
    assert analyzer.findings == []


def test_xss_detected_on_reflected_endpoint(live_server, session, local_scope_policy):
    analyzer = VulnerabilityAnalyzer(session, scope_policy=local_scope_policy)
    found = analyzer.scan_for_xss(live_server + "/search", "get", {"q": "test"}, "q")
    assert found is True
    assert analyzer.findings[0]["title"] == "Reflected Cross-Site Scripting (XSS)"
    assert analyzer.findings[0]["severity"] == "HIGH"


def test_command_injection_detected_on_vulnerable_endpoint(
    live_server, session, local_scope_policy
):
    analyzer = VulnerabilityAnalyzer(session, scope_policy=local_scope_policy)
    found = analyzer.scan_for_command_injection(
        live_server + "/vulnerabilities/exec.php", "get", {"ip": "127.0.0.1"}, "ip"
    )
    assert found is True
    assert analyzer.findings[0]["title"] == "OS Command Injection (Blind, time-based)"
    assert analyzer.findings[0]["severity"] == "CRITICAL"
    assert analyzer.findings[0]["confidence"] == "high"
    assert analyzer.findings[0]["verification_status"] == "confirmed"


def test_command_injection_no_false_positive_on_clean_field(
    live_server, session, local_scope_policy
):
    analyzer = VulnerabilityAnalyzer(session, scope_policy=local_scope_policy)
    found = analyzer.scan_for_command_injection(
        live_server + "/search", "get", {"q": "test"}, "q"
    )
    assert found is False
    assert analyzer.findings == []


def test_open_redirect_detected(live_server, session, local_scope_policy):
    analyzer = VulnerabilityAnalyzer(session, scope_policy=local_scope_policy)
    found = analyzer.scan_for_open_redirect(
        live_server + "/vulnerabilities/redirect.php", "get", {"target": "/"}, "target"
    )
    assert found is True
    assert analyzer.findings[0]["title"] == "Open Redirect"
    assert analyzer.findings[0]["confidence"] == "high"
    assert analyzer.findings[0]["verification_status"] == "confirmed"


def test_open_redirect_no_false_positive_on_safe_endpoint(
    live_server, session, local_scope_policy
):
    analyzer = VulnerabilityAnalyzer(session, scope_policy=local_scope_policy)
    found = analyzer.scan_for_open_redirect(
        live_server + "/search", "get", {"q": "test"}, "q"
    )
    assert found is False


def test_lfi_detected_on_vulnerable_endpoint(live_server, session, local_scope_policy):
    analyzer = VulnerabilityAnalyzer(session, scope_policy=local_scope_policy)
    found = analyzer.scan_for_lfi(
        live_server + "/vulnerabilities/fileview.php",
        "get",
        {"file": "welcome.txt"},
        "file",
    )
    assert found is True
    assert analyzer.findings[0]["title"] == "Local File Inclusion / Path Traversal"
    assert analyzer.findings[0]["confidence"] == "high"
    assert analyzer.findings[0]["verification_status"] == "confirmed"


def test_lfi_no_false_positive_on_clean_endpoint(
    live_server, session, local_scope_policy
):
    analyzer = VulnerabilityAnalyzer(session, scope_policy=local_scope_policy)
    found = analyzer.scan_for_lfi(live_server + "/search", "get", {"q": "test"}, "q")
    assert found is False


def test_cookie_missing_httponly_and_secure_detected(
    live_server, session, local_scope_policy
):
    analyzer = VulnerabilityAnalyzer(session, scope_policy=local_scope_policy)
    analyzer.scan_page(live_server + "/")
    titles = {f["title"] for f in analyzer.findings}
    assert "Missing HttpOnly Cookie Flag" in titles
    assert "Missing Secure Cookie Flag" in titles


def test_cookie_findings_deduped_across_multiple_pages(
    live_server, session, local_scope_policy
):
    analyzer = VulnerabilityAnalyzer(session, scope_policy=local_scope_policy)
    analyzer.scan_page(live_server + "/")
    analyzer.scan_page(live_server + "/")
    analyzer.scan_page(live_server + "/")
    httponly_findings = [
        f for f in analyzer.findings if f["title"] == "Missing HttpOnly Cookie Flag"
    ]
    assert len(httponly_findings) == 1


def test_missing_security_headers_detected_once_per_scan(
    live_server, session, local_scope_policy
):
    analyzer = VulnerabilityAnalyzer(session, scope_policy=local_scope_policy)
    analyzer.scan_page(live_server + "/search")
    analyzer.scan_page(live_server + "/login")
    csp_findings = [
        f for f in analyzer.findings if "Content-Security-Policy" in f["title"]
    ]
    assert len(csp_findings) == 1


def test_all_findings_carry_a_cvss_score(live_server, session, local_scope_policy):
    analyzer = VulnerabilityAnalyzer(session, scope_policy=local_scope_policy)
    analyzer.scan_for_sqli(live_server + "/search", "get", {"q": "test"}, "q")
    analyzer.scan_page(live_server + "/")
    assert all(
        "cvss_score" in f
        and "cvss_vector" in f
        and "confidence" in f
        and "verification_status" in f
        and "fingerprint" in f
        for f in analyzer.findings
    )


def test_passive_profile_skips_active_checks(live_server, session, local_scope_policy):
    analyzer = VulnerabilityAnalyzer(
        session, scope_policy=local_scope_policy, scan_profile="passive"
    )
    assert analyzer.scan_for_sqli(live_server + "/search", "get", {"q": "test"}, "q") is False
    assert analyzer.scan_for_xss(live_server + "/search", "get", {"q": "test"}, "q") is False
    assert analyzer.scan_for_lfi(live_server + "/vulnerabilities/fileview.php", "get", {"file": "a"}, "file") is False
    assert analyzer.findings == []
    analyzer.scan_page(live_server + "/")
    assert len(analyzer.findings) > 0
