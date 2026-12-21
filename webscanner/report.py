"""Report generation: HTML (human-readable), JSON and CSV (machine-readable)."""

from __future__ import annotations

import csv
import html
import json
import logging
from datetime import UTC, datetime

log = logging.getLogger("scanner")

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
ALLOWED_SEVERITIES = frozenset(SEVERITY_ORDER.keys())
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _sorted_findings(findings):
    return sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.get("severity", ""), 99))


def _safe_severity(value: str) -> str:
    upper = str(value or "INFO").upper()
    return upper if upper in ALLOWED_SEVERITIES else "INFO"


def sanitize_csv_cell(value):
    """Neutralizes spreadsheet formula injection (CWE-1236) on untrusted strings.

    Numeric types are preserved directly so spreadsheet sorting/charts still work.
    """
    if isinstance(value, (int, float)):
        return value
    if value is None:
        return ""
    text = str(value)
    if text and (text.startswith(_FORMULA_PREFIXES) or text.lstrip().startswith(_FORMULA_PREFIXES)):
        return "'" + text
    return text


def build_summary(findings, target_url, total_pages):
    findings = _sorted_findings(findings)
    return {
        "scanner": "ScanSphere",
        "target": target_url,
        "scan_completed_utc": datetime.now(UTC).isoformat(),
        "pages_crawled": total_pages,
        "counts": {
            "critical": sum(1 for f in findings if f["severity"] == "CRITICAL"),
            "high": sum(1 for f in findings if f["severity"] == "HIGH"),
            "medium": sum(1 for f in findings if f["severity"] == "MEDIUM"),
            "low": sum(1 for f in findings if f["severity"] == "LOW"),
        },
        "findings": findings,
    }


def generate_json_report(findings, target_url, total_pages, output_file):
    """Machine-readable report intended for CI pipelines or further tooling."""
    summary = build_summary(findings, target_url, total_pages)
    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    log.info("[+] JSON report written to '%s'.", output_file)


def generate_csv_report(findings, target_url, total_pages, output_file):
    """Flat CSV with spreadsheet formula-injection neutralization."""
    findings = _sorted_findings(findings)
    fieldnames = [
        "fingerprint",
        "title",
        "severity",
        "confidence",
        "verification_status",
        "cvss_score",
        "cvss_vector",
        "url",
        "method",
        "parameter",
        "payload",
        "description",
        "remediation",
        "curl_poc",
    ]
    with open(output_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for finding in findings:
            writer.writerow({k: sanitize_csv_cell(finding.get(k, "")) for k in fieldnames})
    log.info("[+] CSV report written to '%s' (%d row(s)).", output_file, len(findings))


def generate_html_report(
    findings, target_url, total_pages, output_file="scan_report.html"
):
    """Compiles findings and statistics into a clean, escaped HTML report."""
    findings = _sorted_findings(findings)
    critical_count = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high_count = sum(1 for f in findings if f["severity"] == "HIGH")
    medium_count = sum(1 for f in findings if f["severity"] == "MEDIUM")
    scan_time = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")

    esc = html.escape  # every piece of scanned/attacker-influenced data must be escaped

    html_template = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>ScanSphere — Security Assessment Report</title>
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
        .LOW {{ border-left: 5px solid #3b82f6; }}
        .INFO {{ border-left: 5px solid #64748b; }}
        .vuln-header {{ padding: 15px 20px; background: #fafafa; font-weight: bold; border-bottom: 1px solid #e2e8f0; display: flex; justify-content: space-between; align-items: center; gap: 12px; }}
        .badge {{ display: inline-block; padding: 4px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; text-transform: uppercase; }}
        .badge-CRITICAL {{ background-color: #fee2e2; color: #991b1b; border: 1px solid #fca5a5; }}
        .badge-HIGH {{ background-color: #ffedd5; color: #9a3412; border: 1px solid #fdbb2d; }}
        .badge-MEDIUM {{ background-color: #fef9c3; color: #854d0e; border: 1px solid #fde047; }}
        .badge-LOW {{ background-color: #dbeafe; color: #1e40af; border: 1px solid #93c5fd; }}
        .badge-INFO {{ background-color: #f1f5f9; color: #475569; border: 1px solid #cbd5e1; }}
        .cvss-tag {{ font-size: 11px; color: #64748b; margin-left: 8px; }}
        .vuln-body {{ padding: 20px; font-size: 14px; }}
        .meta-line {{ margin-bottom: 8px; }}
        code {{ font-family: monospace; background: #e2e8f0; padding: 2px 6px; border-radius: 4px; font-size: 13px; color: #0f172a; word-break: break-all; }}
        .detail-block {{ margin-top: 12px; padding-top: 12px; border-top: 1px dashed #e2e8f0; }}
        .detail-block h4 {{ font-size: 13px; font-weight: 600; color: #475569; margin-bottom: 4px; text-transform: uppercase; }}
        .no-vulns {{ text-align: center; padding: 40px; color: #64748b; font-size: 15px; }}
        .disclaimer {{ margin-top: 24px; padding: 14px 18px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; font-size: 12px; color: #64748b; }}
    </style>
</head>
<body>
    <div class="report-container">
        <div class="header">
            <h1>ScanSphere Security Assessment Report</h1>
            <p>Target: <strong>{esc(target_url)}</strong></p>
            <p>Scan completed: {esc(scan_time)}</p>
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
        sev = _safe_severity(vuln.get("severity", "INFO"))
        cvss_score = vuln.get("cvss_score", "N/A")
        confidence = vuln.get("confidence", "N/A")
        verification_status = vuln.get("verification_status", "N/A")
        html_template += f"""
            <div class="vuln-card {sev}">
                <div class="vuln-header">
                    <span>{esc(str(vuln.get("title", "")))}</span>
                    <span>
                        <span class="badge badge-{sev}">{sev}</span>
                        <span class="cvss-tag">CVSS {esc(str(cvss_score))}</span>
                        <span class="cvss-tag">Confidence: {esc(str(confidence))}</span>
                    </span>
                </div>
                <div class="vuln-body">
                    <p class="meta-line"><b>Verification Status:</b> <code>{esc(str(verification_status))}</code></p>
                    <p class="meta-line"><b>Affected Endpoint:</b> <code>{esc(str(vuln.get("url", "")))}</code></p>
                    <p class="meta-line"><b>HTTP Method:</b> <code>{esc(str(vuln.get("method", "")))}</code> | <b>Parameter:</b> <code>{esc(str(vuln.get("parameter", "")))}</code></p>
                    <p class="meta-line"><b>Verification Payload:</b> <code>{esc(str(vuln.get("payload", "")))}</code></p>

                    <div class="detail-block">
                        <h4>Reproduction (Sanitized cURL)</h4>
                        <code>{esc(str(vuln.get("curl_poc", "N/A")))}</code>
                    </div>

                    <div class="detail-block">
                        <h4>Description</h4>
                        <p>{esc(str(vuln.get("description", "")))}</p>
                    </div>

                    <div class="detail-block">
                        <h4>Remediation Guidance</h4>
                        <p style="color: #1e3a8a;">{esc(str(vuln.get("remediation", "")))}</p>
                    </div>
                </div>
            </div>
        """

    html_template += """
            <div class="disclaimer">
                CVSS scores shown are representative category-level values, not contextual per-target calculations.
                Confidence indicates strength of automated technical evidence and is reported separately from severity.
            </div>
        </div>
    </div>
</body>
</html>
"""
    with open(output_file, "w", encoding="utf-8") as f:
        f.write(html_template)
    log.info("[+] HTML report written to '%s' (%d finding(s)).", output_file, len(findings))
