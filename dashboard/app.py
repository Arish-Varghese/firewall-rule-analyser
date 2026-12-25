"""
dashboard/app.py — Firewall Security Audit Tool.

Provides an interactive web interface for:
  - Uploading firewall configuration files (OPNsense XML, Cisco ASA, FortiGate, SonicWall)
  - One-click loading of hand-crafted sample configs for viva/demonstration
  - Executive hygiene scorecard & Plotly interactive visualisations
  - Normalised rule-base inspection table
  - Pairwise anomaly findings (Al-Shaer & Hamed taxonomy)
  - Security vulnerability & misconfiguration findings
  - Optimisation recommendations for administrative review
  - JSON audit report and original rules with findings in CSV
"""

import csv
from collections import defaultdict
from dataclasses import asdict
import io
import json
import os
import tempfile
import uuid
from typing import Dict, Optional

from flask import (
    abort,
    Flask,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    Response,
    session,
    url_for,
)
import plotly
import plotly.graph_objects as go

from schema.rule import FortiGateRule, Rule
from parsers.detector import detect
from parsers import opnsense, cisco, fortigate, sonicwall
from engine.anomaly_detector import detect_anomalies
from engine.vuln_scanner import scan
from engine.recommender import ANOMALY_WEIGHTS, VULN_WEIGHTS, recommend, compute_hygiene_score

# ---------------------------------------------------------------------------
# Flask App Setup
# ---------------------------------------------------------------------------
app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "firewall-analyser-dev-secret-key-2026")
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB max upload

# In-memory storage for analysis sessions (session_id -> analysis_data)
# Used to avoid storing massive rule sets inside encrypted client cookies
ANALYSIS_CACHE: Dict[str, dict] = {}

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SAMPLE_DIR = os.path.join(BASE_DIR, "sample_configs")

PARSER_MAP = {
    "opnsense": opnsense.parse,
    "sonicwall": sonicwall.parse,
}

SAMPLE_FILES = {
    "cisco_asa": os.path.join(SAMPLE_DIR, "cisco", "sample.txt"),
    "fortigate": os.path.join(SAMPLE_DIR, "fortigate", "sample.txt"),
}


# ---------------------------------------------------------------------------
# Core Analysis Pipeline Helper
# --run_pipeline-------------------------------------------------------------------------

def run_pipeline(file_path: str, filename: str) -> dict:
    """Execute the complete end-to-end audit pipeline on a config file."""
    try:
        vendor = detect(file_path)
    except ValueError as exc:
        raise ValueError("Unrecognised firewall configuration. Upload a FortiGate configuration export.") from exc
    if vendor == "fortigate":
        domains = fortigate.parse_domains(file_path)
        if not domains:
            raise ValueError(f"No FortiGate policy lists found in {filename}")
        hostname = next(iter(domains.values())).hostname
        reports = {}
        for name, domain in domains.items():
            report = {"filename": filename, "vendor": vendor, "vdom": name, "hostname": hostname,
                      "policy_count": domain.policy_count, "implicit_deny_logging": domain.implicit_deny_logging,
                      "errors": domain.errors}
            if not domain.errors:
                report.update(_audit_rules(domain.rules, filename, vendor, name))
                report["limited_policy_ids"] = [r.policy_id for r in domain.rules if r.match_limits]
            reports[name] = report
        if len(reports) == 1:
            return next(iter(reports.values()))
        missing = [name for name, report in reports.items()
                   if any(c["id"] == "VULN_MISSING_DEFAULT_DENY" for c in report.get("policy_checks", []))]
        return {"filename": filename, "vendor": vendor, "hostname": hostname,
                "vdoms": reports, "vdoms_missing_final_deny": missing,
                "policy_count": sum(d.policy_count for d in domains.values())}
    hostname = None
    if vendor == "cisco_asa":
        rules, hostname = cisco.parse_with_hostname(file_path)
    elif vendor in PARSER_MAP:
        rules = PARSER_MAP[vendor](file_path)
    else:
        raise ValueError(f"No parser available for detected vendor '{vendor}'")
    if not rules:
        raise ValueError(f"No firewall rules could be extracted from {filename}")
    return {**_audit_rules(rules, filename, vendor), "hostname": hostname}


def _rule_record(rule):
    if isinstance(rule, FortiGateRule):
        record = vars(rule).copy()
        record["services"] = [asdict(term) for term in rule.services]
        record["service_summary"] = ", ".join(term.label() for term in rule.services) or "Internet Service Database"
        return record
    return vars(rule)


def _audit_rules(rules, filename, vendor, vdom=None):
    anomalies = detect_anomalies(rules)
    findings = scan(rules, fortigate_vdom=vdom)
    recommendations = recommend(rules, anomalies, findings, fortigate_vdom=vdom)
    policy_checks = [f for f in findings if f.get("category") == "project_policy"]
    vulnerabilities = [f for f in findings if f.get("category") != "project_policy"]

    # Generate Plotly charts for the dashboard
    scorecard = recommendations["original_scorecard"]
    chart_json = _generate_charts(scorecard)

    return {
        "filename": filename,
        "vendor": vendor,
        "rules": [_rule_record(r) for r in rules],
        "policy_checks": [{k: v for k, v in check.items() if k != "rule"} for check in policy_checks],
        "anomalies": [
            {
                "type": a["type"],
                "rule_i": _rule_record(a["rule_i"]),
                "rule_j": _rule_record(a["rule_j"]),
                "explanation": a["explanation"],
            }
            for a in anomalies
        ],
        "vulnerabilities": [
            {
                "id": v["id"],
                "severity": v["severity"],
                "rule_position": v["rule_position"],
                "check": v["check"],
                "explanation": v["explanation"],
                "remediation": v["remediation"],
            }
            for v in vulnerabilities
        ],
        "recommendations": {
            "original_scorecard": recommendations["original_scorecard"],
            "proposed_scorecard": recommendations["proposed_scorecard"],
            "actions": recommendations["actions"],
            "proposed_rules": [_rule_record(r) for r in recommendations["proposed_rules"]],
            "diff": [
                {
                    "change_type": d["change_type"],
                    "original_position": d["original_position"],
                    "proposed_position": d["proposed_position"],
                    "rule": _rule_record(d["rule"]) if d["rule"] else None,
                    "rationale": d["rationale"],
                }
                for d in recommendations["diff"]
            ],
            "verification": {
                "original_anomalies_count": recommendations["verification"]["original_anomalies_count"],
                "proposed_anomalies_count": recommendations["verification"]["proposed_anomalies_count"],
                "anomalies_resolved": recommendations["verification"]["anomalies_resolved"],
            },
        },
        "chart_json": chart_json,
    }



def _generate_charts(scorecard: dict) -> dict:
    """Generate transparent Plotly charts for the liquid glass dashboard."""
    # 1. Anomaly Breakdown Donut
    anom_counts = scorecard.get("anomaly_counts", {})
    anom_labels = [k.replace("_", " ").title() for k, v in anom_counts.items() if v > 0]
    anom_values = [v for k, v in anom_counts.items() if v > 0]

    if not anom_values:
        anom_labels = ["No Anomalies"]
        anom_values = [1]
        anom_colors = ["#115E59"]
    else:
        color_palette = {
            "Shadowing": "#881337",
            "Correlation": "#7C2D12",
            "Redundancy": "#713F12",
            "Exact Duplicate": "#1E3A8A",
            "Generalisation": "#4C1D95",
        }
        anom_colors = [color_palette.get(l, "#92949A") for l in anom_labels]

    fig_anom = go.Figure(data=[go.Pie(
        labels=anom_labels,
        values=anom_values,
        hole=0.68,
        marker=dict(colors=anom_colors, line=dict(color="#0B0F1A", width=3)),
        textinfo="label+value" if any(anom_counts.values()) else "none",
        textposition="inside",
        insidetextorientation="horizontal",
        hoverinfo="label+value+percent",
        textfont=dict(family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif", size=14, color="#FFFFFF"),
        insidetextfont=dict(color="#FFFFFF", size=14, shadow="auto"),
    )])
    fig_anom.update_layout(
        showlegend=False,
        margin=dict(t=10, b=10, l=10, r=10),
        height=220,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif", color="#FFFFFF", size=13),
        annotations=[dict(text=("<b>0</b><br><span style='font-size:10px'>CLEAR</span>" if sum(anom_values) == 1 and not any(anom_counts.values()) else f"<b>{sum(anom_values)}</b><br><span style='font-size:10px'>FINDINGS</span>"), x=.5, y=.5, showarrow=False, align="center", font=dict(family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif", size=23, color="#F8FAFC"))],
    )

    # 2. Vulnerability Severity Donut
    vuln_counts = scorecard.get("vuln_counts", {})
    vuln_labels = [k for k, v in vuln_counts.items() if v > 0]
    vuln_values = [v for k, v in vuln_counts.items() if v > 0]

    if not vuln_values:
        vuln_labels = ["No Vulnerabilities"]
        vuln_values = [1]
        vuln_colors = ["#115E59"]
    else:
        sev_palette = {
            "Critical": "#881337",
            "High": "#7C2D12",
            "Medium": "#1E3A8A",
            "Low": "#334155",
        }
        vuln_colors = [sev_palette.get(l, "#73737B") for l in vuln_labels]

    fig_vuln = go.Figure(data=[go.Pie(
        labels=vuln_labels,
        values=vuln_values,
        hole=0.68,
        marker=dict(colors=vuln_colors, line=dict(color="#0B0F1A", width=3)),
        textinfo="label+value",
        hoverinfo="label+value+percent",
        textfont=dict(family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif", size=14, color="#FFFFFF"),
        insidetextfont=dict(color="#FFFFFF", size=14, shadow="auto"),
    )])
    fig_vuln.update_layout(
        showlegend=False,
        margin=dict(t=10, b=10, l=10, r=10),
        height=220,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif", color="#FFFFFF", size=13),
        annotations=[dict(text=("<b>0</b><br><span style='font-size:10px'>CLEAR</span>" if sum(vuln_values) == 1 and not any(vuln_counts.values()) else f"<b>{sum(vuln_values)}</b><br><span style='font-size:10px'>FINDINGS</span>"), x=.5, y=.5, showarrow=False, align="center", font=dict(family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif", size=23, color="#F8FAFC"))],
    )

    return {
        "anomaly_chart": json.dumps(fig_anom, cls=plotly.utils.PlotlyJSONEncoder),
        "vuln_chart": json.dumps(fig_vuln, cls=plotly.utils.PlotlyJSONEncoder),
    }


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.errorhandler(404)
def page_not_found(error):
    """Show recovery links for browser pages, preserving export and asset errors."""
    if request.endpoint not in (None, "results"):
        return error
    return render_template(
        "404.html",
        unknown_vdom=request.endpoint == "results",
        can_resume=session.get("current_analysis_id") in ANALYSIS_CACHE,
    ), 404


@app.route("/")
def index():
    """Landing and file upload page."""
    return render_template("index.html")


@app.route("/upload", methods=["POST"])
def upload():
    """Handle custom file upload or one-click sample loading."""
    # Check if a sample configuration was requested
    sample_vendor = request.form.get("sample_vendor")
    if sample_vendor and sample_vendor in SAMPLE_FILES:
        sample_path = SAMPLE_FILES[sample_vendor]
        if not os.path.exists(sample_path):
            flash(f"Sample configuration for {sample_vendor} not found on disk.", "danger")
            return redirect(url_for("index"))
        try:
            analysis = run_pipeline(sample_path, os.path.basename(sample_path))
            session_id = str(uuid.uuid4())
            ANALYSIS_CACHE[session_id] = analysis
            session["current_analysis_id"] = session_id
            return redirect(url_for("results"))
        except Exception as exc:
            flash(f"Error processing sample config: {exc}", "danger")
            return redirect(url_for("index"))

    # Process file upload
    if "config_file" not in request.files:
        flash("No file was uploaded.", "warning")
        return redirect(url_for("index"))

    uploaded_file = request.files["config_file"]
    # print("here", uploaded_file.filename)
    if not uploaded_file or uploaded_file.filename == "":
        flash("Please select a valid configuration file to upload.", "warning")
        return redirect(url_for("index"))

    filename = uploaded_file.filename
    temp_dir = tempfile.gettempdir()
    # print("temp_dir: ",temp_dir)
    temp_path = os.path.join(temp_dir, f"upload_{uuid.uuid4().hex}_{filename}")
    # print("\ntemp_path: ",temp_path)

    try:
        uploaded_file.save(temp_path)
        analysis = run_pipeline(temp_path, filename)
        session_id = str(uuid.uuid4())
        ANALYSIS_CACHE[session_id] = analysis
        session["current_analysis_id"] = session_id
        return redirect(url_for("results"))
    except ValueError as exc:
        flash(f"Analysis Error: {exc}", "danger")
        return redirect(url_for("index"))
    except Exception as exc:
        flash(f"Unexpected parsing or engine failure: {exc}", "danger")
        return redirect(url_for("index"))
    finally:
        if os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except OSError:
                pass


def _selected_report(analysis):
    requested = request.args.get("vdom")
    domains = analysis.get("vdoms")
    if domains:
        if requested is None:
            requested = next((n for n, d in domains.items() if not d["errors"]), next(iter(domains)))
        if requested not in domains:
            abort(404, "Unknown VDOM")
        return domains[requested]
    if requested is not None and requested != analysis.get("vdom"):
        abort(404, "Unknown VDOM")
    return analysis


@app.route("/results")
def results():
    """Interactive results dashboard with tabs."""
    session_id = session.get("current_analysis_id")
    if not session_id or session_id not in ANALYSIS_CACHE:
        flash("No active audit report found. Please upload or select a configuration file.", "info")
        return redirect(url_for("index"))

    analysis = ANALYSIS_CACHE[session_id]
    data = _selected_report(analysis)
    return render_template("results.html", data=data, domains=analysis.get("vdoms", {}),
                           anomaly_weights=ANOMALY_WEIGHTS, security_weights=VULN_WEIGHTS,
                           policy_count=analysis.get("policy_count"), selected_vdom=data.get("vdom"))


@app.route("/export/json")
def export_json():
    """Download the complete audit report as a JSON file."""
    session_id = session.get("current_analysis_id")
    if not session_id or session_id not in ANALYSIS_CACHE:
        return jsonify({"error": "No active session"}), 404

    data = ANALYSIS_CACHE[session_id]
    if "vdom" in request.args:
        data = _selected_report(data)
    json_bytes = json.dumps(data, indent=2).encode("utf-8")
    return Response(
        json_bytes,
        mimetype="application/json",
        headers={"Content-Disposition": f"attachment;filename=audit_report_{data['vendor']}.json"},
    )


def _rule_findings(report):
    """Index original findings within one policy list, including both ends of each pair."""
    vulnerabilities = defaultdict(list)
    anomalies = defaultdict(list)
    for finding in report["vulnerabilities"]:
        if finding["rule_position"] is not None:
            vulnerabilities[finding["rule_position"]].append(finding["check"])
    relations = {
        "shadowing": ("Rule {i} shadows Rule {j}", "Rule {j} is shadowed by Rule {i}"),
        "redundancy": ("Rule {i} already covers Rule {j} (redundancy)", "Rule {j} is redundant because Rule {i} covers it"),
        "exact_duplicate": ("Rule {i} has an exact duplicate in Rule {j}", "Rule {j} is an exact duplicate of Rule {i}"),
        "correlation": ("Rule {i} has a correlation with Rule {j}", "Rule {j} has a correlation with Rule {i}"),
        "generalisation": ("Rule {i} is an exception to the generalisation in Rule {j}", "Rule {j} is a generalisation of Rule {i}"),
    }
    for pair in report["anomalies"]:
        earlier = pair["rule_i"]["position"]
        later = pair["rule_j"]["position"]
        forward, reverse = relations[pair["type"]]
        anomalies[earlier].append(forward.format(i=earlier, j=later))
        anomalies[later].append(reverse.format(i=earlier, j=later))
    return vulnerabilities, anomalies


@app.route("/export/rules")
def export_rules():
    """Download original rules and their findings, with all active rules first."""
    session_id = session.get("current_analysis_id")
    if not session_id or session_id not in ANALYSIS_CACHE:
        return jsonify({"error": "No active session"}), 404

    analysis = ANALYSIS_CACHE[session_id]
    if "vdoms" in analysis and "vdom" not in request.args:
        reports = analysis["vdoms"].values()
    else:
        reports = [_selected_report(analysis)]
    for data in reports:
        if data.get("errors"):
            return jsonify({"vdom": data["vdom"], "errors": data["errors"]}), 422

    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    header = ["Original_Position", "Status", "Interface", "Protocol", "Source", "Src_Port", "Destination", "Dst_Port",
              "Action", "Logging", "Description"]
    if analysis["vendor"] == "fortigate":
        header.extend(["VDOM", "Original_Policy_ID", "Policy_Name", "Services", "Service_Matches",
                       "Schedule", "Logging_Mode", "Match_Limits"])
    writer.writerow([*header, "Vulnerabilities", "Anomalies"])
    rows_by_status = {True: [], False: []}
    for data in reports:
        vulnerabilities, anomalies = _rule_findings(data)
        for index, r in enumerate(data["rules"], 1):
            rule_number = r["position"]
            position = index if data.get("vdom") is not None else rule_number
            row = [position, "Active" if r["enabled"] else "Disabled", r["interface"], r["protocol"], r["source"],
                   r["src_port"], r["destination"], r["dst_port"], r["action"], r["log"], r["description"]]
            if data.get("vdom") is not None:
                row.extend([data["vdom"], r["policy_id"], r["policy_name"], ", ".join(r["service_names"]),
                            r["service_summary"], r["schedule"], r["log_mode"], ", ".join(r["match_limits"])])
            row.extend(["\n".join(vulnerabilities[rule_number]), "\n".join(anomalies[rule_number])])
            rows_by_status[r["enabled"]].append(row)
    writer.writerows(rows_by_status[True])
    writer.writerows(rows_by_status[False])
    csv_data = buffer.getvalue().encode("utf-8")
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment;filename=original_rules_with_findings_{analysis['vendor']}.csv"},
    )


@app.route("/health")
def health():
    """API health check."""
    return jsonify({"status": "healthy", "service": "Firewall Security Audit Tool", "version": "1.0.0"})


if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
