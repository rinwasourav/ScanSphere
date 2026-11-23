"""Report generation: HTML (human-readable), JSON and CSV (machine-readable)."""

import csv
import html
import json
import logging
import os
from datetime import datetime, timezone

from .security.redaction import redact_url, redact_value

log = logging.getLogger("scanner")

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
CWE_BY_TITLE = {
    "SQL Injection (SQLi)": "CWE-89",
    "SQL Injection (Blind, time-based)": "CWE-89",
    "OS Command Injection (Blind, time-based)": "CWE-78",
    "Local File Inclusion / Path Traversal": "CWE-22",
    "Reflected Cross-Site Scripting (XSS)": "CWE-79",
    "Open Redirect": "CWE-601",
}


def _report_findings(findings):
    safe_findings = redact_value(findings)
    for finding in safe_findings:
        if finding.get("title") in CWE_BY_TITLE:
            finding.setdefault("cwe", CWE_BY_TITLE[finding["title"]])
    return _sorted_findings(safe_findings)


def _open_report(path, *, newline=None):
    """Open a report with owner-only permissions and refuse symlink targets."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    descriptor = os.open(path, flags, 0o600)
    if hasattr(os, "fchmod"):
        os.fchmod(descriptor, 0o600)
    return os.fdopen(descriptor, "w", encoding="utf-8", newline=newline)


def _sorted_findings(findings):
    return sorted(findings, key=lambda f: SEVERITY_ORDER.get(f["severity"], 99))


def build_summary(findings, target_url, total_pages, scan_status="completed"):
    findings = _report_findings(findings)
    return {
        "target": redact_url(target_url),
        "scan_completed_utc": datetime.now(timezone.utc).isoformat(),
        "scan_status": scan_status,
        "executive_summary": (
            f"Scanned {total_pages} page(s) and reported {len(findings)} finding(s). "
            "Automated findings should be manually validated before remediation decisions."
        ),
        "limitations": [
            "Coverage is limited to pages and form fields discovered during this scan.",
            "Automated detection can produce false positives and false negatives.",
        ],
        "pages_crawled": total_pages,
        "counts": {
            "critical": sum(1 for f in findings if f["severity"] == "CRITICAL"),
            "high": sum(1 for f in findings if f["severity"] == "HIGH"),
            "medium": sum(1 for f in findings if f["severity"] == "MEDIUM"),
            "low": sum(1 for f in findings if f["severity"] == "LOW"),
        },
        "findings": findings,
    }


def generate_json_report(
    findings, target_url, total_pages, output_file, scan_status="completed"
):
    """Machine-readable report intended for CI pipelines or further tooling."""
    summary = build_summary(findings, target_url, total_pages, scan_status)
    with _open_report(output_file) as f:
        json.dump(summary, f, indent=2)
    log.info(f"[+] JSON report written to '{output_file}'.")


def generate_csv_report(
    findings, target_url, total_pages, output_file, scan_status="completed"
):
    """Flat CSV — one row per finding, convenient for spreadsheets/triage."""
    findings = _sorted_findings(redact_value(findings))
    fieldnames = [
        "title",
        "severity",
        "cvss_score",
        "cvss_vector",
        "url",
        "method",
        "parameter",
        "payload",
        "description",
        "remediation",
        "curl_poc",
        "confidence",
        "evidence",
        "methodology",
        "cwe",
        "scan_status",
    ]
    with _open_report(output_file, newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for finding in findings:
            row = {k: finding.get(k, "") for k in fieldnames}
            row["scan_status"] = scan_status
            # Prevent spreadsheet formula execution when a scanned value starts with a formula marker.
            row = {
                k: ("'" + v if isinstance(v, str) and v[:1] in "=+-@\t\r" else v)
                for k, v in row.items()
            }
            writer.writerow(row)
    log.info(f"[+] CSV report written to '{output_file}' ({len(findings)} row(s)).")


def generate_html_report(
    findings,
    target_url,
    total_pages,
    output_file="scan_report.html",
    scan_status="completed",
):
    """Compiles findings and statistics into a clean, modern HTML layout."""
    findings = _report_findings(findings)
    target_url = redact_url(target_url)
    critical_count = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high_count = sum(1 for f in findings if f["severity"] == "HIGH")
    medium_count = sum(1 for f in findings if f["severity"] == "MEDIUM")
    scan_time = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    esc = html.escape  # every piece of scanned/attacker-influenced data must be escaped

    html_template = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Application Security Assessment Report</title>
    <style>
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif; background-color: #f8fafc; color: #334155; line-height: 1.5; padding: 40px 20px; }}
        .report-container {{ max-width: 1000px; margin: 0 auto; background: #ffffff; border-radius: 12px; border: 1px solid #e2e8f0; box-shadow: 0 4px 6px rgba(0,0,0,0.05); overflow: hidden; }}
        .header {{ background: #0f172a; color: #ffffff; padding: 30px; }}
        .header h1 {{ font-size: 24px; font-weight: 700; margin-bottom: 8px; letter-spacing: -0.5px; }}
        .header p {{ color: #94a3b8; font-size: 14px; margin-top: 4px; }}
        .summary-dashboard {{ display: flex; width: 100%; background: #ffffff; border-bottom: 1px solid #e2e8f0; }}
        .metric-card {{ flex: 1; text-align: center; padding: 20px; border-right: 1px solid #e2e8f0; }}
        .metric-card:last-child {{ border-right: none; }}
        .metric-val {{ font-size: 28px; font-weight: 700; color: #1e293b; margin-bottom: 4px; }}
        .metric-label {{ font-size: 12px; text-transform: uppercase; letter-spacing: 0.5px; font-weight: 600; color: #64748b; }}
        .content {{ padding: 40px; }}
        .section-title {{ font-size: 18px; font-weight: 600; margin-bottom: 20px; color: #1e293b; padding-bottom: 8px; border-bottom: 2px solid #f1f5f9; }}
        .vuln-card {{ border: 1px solid #e2e8f0; border-radius: 8px; margin-bottom: 20px; overflow: hidden; background: #ffffff; }}
        .CRITICAL {{ border-left: 5px solid #ef4444; }}
        .HIGH {{ border-left: 5px solid #f97316; }}
        .MEDIUM {{ border-left: 5px solid #eab308; }}
        .vuln-header {{ padding: 15px 20px; background: #fafafa; font-weight: bold; border-bottom: 1px solid #e2e8f0; display: flex; justify-content: space-between; align-items: center; }}
        .badge {{ display: inline-block; padding: 4px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; text-transform: uppercase; }}
        .badge-CRITICAL {{ background-color: #fee2e2; color: #991b1b; border: 1px solid #fca5a5; }}
        .badge-HIGH {{ background-color: #ffedd5; color: #9a3412; border: 1px solid #fdbb2d; }}
        .badge-MEDIUM {{ background-color: #fef9c3; color: #854d0e; border: 1px solid #fde047; }}
        .cvss-tag {{ font-size: 11px; color: #64748b; margin-left: 8px; }}
        .vuln-body {{ padding: 20px; font-size: 14px; }}
        .meta-line {{ margin-bottom: 8px; }}
        code {{ font-family: monospace; background: #e2e8f0; padding: 2px 6px; border-radius: 4px; font-size: 13px; color: #0f172a; word-break: break-all; }}
        .detail-block {{ margin-top: 12px; padding-top: 12px; border-top: 1px dashed #e2e8f0; }}
        .detail-block h4 {{ font-size: 13px; font-weight: 600; color: #475569; margin-bottom: 4px; text-transform: uppercase; }}
        .no-vulns {{ text-align: center; padding: 40px; color: #64748b; font-size: 15px; }}
    </style>
</head>
<body>
    <div class="report-container">
        <div class="header">
            <h1>Application Security Assessment Report</h1>
            <p>Target: <strong>{esc(target_url)}</strong></p>
            <p>Scan completed: {esc(scan_time)}</p>
            <p>Scan status: <strong>{esc(scan_status.upper())}</strong></p>
            {"<p><strong>Warning:</strong> Coverage may be incomplete because a sensitive path was skipped, a request failed, or authentication was unverified.</p>" if scan_status != "completed" else ""}
        </div>

        <div class="summary-dashboard">
            <div class="metric-card"><div class="metric-val" style="color: #ef4444;">{critical_count}</div><div class="metric-label">Critical</div></div>
            <div class="metric-card"><div class="metric-val" style="color: #f97316;">{high_count}</div><div class="metric-label">High Risk</div></div>
            <div class="metric-card"><div class="metric-val" style="color: #eab308;">{medium_count}</div><div class="metric-label">Medium Risk</div></div>
            <div class="metric-card"><div class="metric-val">{total_pages}</div><div class="metric-label">Pages Crawled</div></div>
        </div>

        <div class="content">
            <h2 class="section-title">Identified Vulnerability Profiles ({len(findings)})</h2>
            {"<div class='no-vulns'>No injection vulnerabilities or misconfigurations surfaced across checked scope parameters.</div>" if not findings else ""}
    """

    for vuln in findings:
        cvss_score = vuln.get("cvss_score", "N/A")
        html_template += f"""
            <div class="vuln-card {esc(vuln["severity"])}">
                <div class="vuln-header">
                    <span>{esc(vuln["title"])}</span>
                    <span><span class="badge badge-{esc(vuln["severity"])}">{esc(vuln["severity"])}</span><span class="cvss-tag">CVSS {esc(str(cvss_score))}</span></span>
                </div>
                <div class="vuln-body">
                    <p class="meta-line"><b>Affected Endpoint:</b> <code>{esc(vuln["url"])}</code></p>
                    <p class="meta-line"><b>HTTP Method:</b> <code>{esc(vuln["method"])}</code> | <b>Parameter:</b> <code>{esc(vuln["parameter"])}</code></p>
                    <p class="meta-line"><b>Verification Payload:</b> <code>{esc(vuln["payload"])}</code></p>
                    <p class="meta-line"><b>Confidence:</b> <code>{esc(vuln.get("confidence", "MEDIUM"))}</code></p>

                    <div class="detail-block">
                        <h4>Reproduction (cURL)</h4>
                        <code>{esc(vuln.get("curl_poc", "N/A"))}</code>
                    </div>

                    <div class="detail-block">
                        <h4>Description</h4>
                        <p>{esc(vuln["description"])}</p>
                    </div>

                    <div class="detail-block">
                        <h4>Remediation Guidance</h4>
                        <p style="color: #1e3a8a;">{esc(vuln["remediation"])}</p>
                    </div>
                </div>
            </div>
        """

    html_template += """
        </div>
    </div>
</body>
</html>
"""
    with _open_report(output_file) as f:
        f.write(html_template)
    log.info(
        f"[+] HTML report written to '{output_file}' ({len(findings)} finding(s))."
    )


def generate_sarif_report(
    findings, target_url, total_pages, output_file, scan_status="completed"
):
    """Write findings in SARIF 2.1.0 format for code-scanning ingestion."""
    findings = _report_findings(findings)
    rules = {}
    results = []
    for finding in findings:
        title = finding.get("title", "Security finding")
        rule_id = CWE_BY_TITLE.get(title, "SCANNER-GENERAL")
        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "name": title,
                "shortDescription": {"text": title},
                "help": {
                    "text": finding.get(
                        "remediation", "Review and remediate the finding."
                    )
                },
            },
        )
        results.append(
            {
                "ruleId": rule_id,
                "level": SARIF_LEVEL.get(finding.get("severity", "LOW"), "note"),
                "message": {"text": finding.get("description", title)},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.get("url", target_url)}
                        }
                    }
                ],
                "properties": {
                    "severity": finding.get("severity", "LOW"),
                    "confidence": finding.get("confidence", "MEDIUM"),
                    "evidence": finding.get("evidence", ""),
                    "methodology": finding.get("methodology", ""),
                    "parameter": finding.get("parameter", ""),
                },
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {"name": "ScanSphere", "rules": list(rules.values())}
                },
                "results": results,
                "properties": {
                    "target": redact_url(target_url),
                    "pagesCrawled": total_pages,
                    "status": scan_status,
                },
            }
        ],
    }
    with _open_report(output_file) as report_file:
        json.dump(sarif, report_file, indent=2)
    log.info("[+] SARIF report written to '%s'.", output_file)
