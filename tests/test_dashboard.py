# ── Unit tests for dashboard/app.py ──────────────────────────────────────────
"""
Tests for the Flask web dashboard.

Validates:
  1. Landing page rendering (GET /).
  2. Health check endpoint (GET /health).
  3. One-click sample loading for Cisco ASA and FortiGate.
  4. Custom file upload handling and error redirects.
  5. Interactive results dashboard rendering with all 5 tabs and Plotly chart JSON.
  6. Audit report JSON and original rules CSV export endpoints.
"""

import csv
import io
import json
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from dashboard.app import app, ANALYSIS_CACHE


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client


class TestDashboardRoutes:
    def test_health_check(self, client):
        resp = client.get("/health")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["status"] == "healthy"

    def test_index_page(self, client):
        resp = client.get("/")
        assert resp.status_code == 200
        html = resp.get_data(as_text=True)
        assert "<title>Firewall Security Audit Tool</title>" in html
        assert 'type="file"' in html
        assert "OPNsense" not in html and "SonicWall" not in html
        assert 'name="sample_vendor" value="fortigate"' in html
        assert html.count('name="sample_vendor"') == 1 and "1 sample" in html
        assert "cisco" not in html.lower()
        assert "6D MATCH ANALYSIS" not in html and "Rule path" in html and "Needs review" in html

    def test_missing_page_without_audit(self, client):
        resp = client.get("/missing-page")
        assert resp.status_code == 404
        assert b"Page not found" in resp.data and b"Back to home" in resp.data
        assert b"Return to results" not in resp.data
        for path in ("/export/json", "/export/rules"):
            error = client.get(path)
            assert error.status_code == 404
            assert error.get_json() == {"error": "No active session"}

    def test_missing_page_with_active_audit(self, client):
        client.post("/upload", data={"sample_vendor": "fortigate"})
        resp = client.get("/missing-page")
        assert resp.status_code == 404
        assert b"Return to results" in resp.data and b'href="/results"' in resp.data
        missing = client.get("/results?vdom=missing")
        assert missing.status_code == 404 and b"Unknown VDOM" in missing.data
        assert client.get("/results").status_code == 200
        for path in ("/export/json", "/export/rules"):
            error = client.get(path + "?vdom=missing")
            assert error.status_code == 404 and b"Unknown VDOM" in error.data
            assert b"Back to home" not in error.data

    def test_legacy_opnsense_manual_upload(self, client):
        path = os.path.join(os.path.dirname(__file__), "..", "sample_configs", "opnsense", "sample_config.xml")
        with open(path, "rb") as fh:
            resp = client.post("/upload", data={"config_file": (fh, "sample_config.xml")}, follow_redirects=True)
        assert resp.status_code == 200
        html = resp.get_data(as_text=True)
        assert "sample_config.xml" in html
        assert "opnsense" in html.lower()
        assert "Hygiene Score" in html
        assert "Executive Overview" in html
        assert "Canonical Rules" in html
        assert "anomalyChartDiv" in html

    def test_one_click_sample_cisco(self, client):
        resp = client.post("/upload", data={"sample_vendor": "cisco_asa"}, follow_redirects=True)
        assert resp.status_code == 200
        html = resp.get_data(as_text=True)
        assert "Cisco ASA" in html
        assert "Firewall hostname <strong>ASA-LAB-FW</strong>" in html
        assert "Recommended actions" in html and "Shadowed" in html
        assert ">Remove</span>" in html and "Consider removing Rule" in html
        assert "Recommendation" in html and "Optimised Diff" not in html
        assert "Resolved Anomalies" not in html and 'id="anomalies-tab"' in html
        assert "Auto-Safe" not in html and "Approval Required" not in html and "Orig #" not in html

    def test_one_click_sample_fortigate(self, client):
        resp = client.post("/upload", data={"sample_vendor": "fortigate"}, follow_redirects=True)
        assert resp.status_code == 200
        html = resp.get_data(as_text=True)
        assert "fortigate" in html.lower()
        assert "Narrow port range" in html and "Cisco ASA" not in html
        assert "Redundancy / Exact duplicate" in html and "5 each" not in html

    def test_cisco_inactive_and_active_rows(self, client):
        source = b"""! hostname NOT-THE-FIREWALL
access-list WAN extended permit tcp any any eq 80 inactive
access-list WAN extended permit tcp any any eq 443 time-range inactive
access-group WAN in interface outside
"""
        resp = client.post("/upload", data={"config_file": (io.BytesIO(source), "backup.txt")}, follow_redirects=True)
        html = resp.get_data(as_text=True)
        assert "Firewall hostname <strong>Not provided</strong>" in html
        assert "Active (1)" in html and "Disabled (1)" in html and "Review disabled rule" in html
        rows = list(csv.DictReader(io.StringIO(client.get("/export/rules").get_data(as_text=True))))
        assert [(r["Original_Position"], r["Status"]) for r in rows] == [("2", "Active"), ("1", "Disabled")]
        assert rows[1]["Vulnerabilities"] == "Disabled rule retained in configuration"

    def test_custom_file_upload(self, client):
        sample_path = os.path.join(os.path.dirname(__file__), "..", "sample_configs", "cisco", "sample.txt")
        with open(sample_path, "rb") as fh:
            file_bytes = fh.read()

        data = {
            "config_file": (io.BytesIO(file_bytes), "test_cisco.txt"),
        }
        resp = client.post("/upload", data=data, content_type="multipart/form-data", follow_redirects=True)
        assert resp.status_code == 200
        html = resp.get_data(as_text=True)
        assert "test_cisco.txt" in html
        assert "Cisco ASA" in html

    def test_empty_upload_redirects(self, client):
        resp = client.post("/upload", data={}, follow_redirects=True)
        assert resp.status_code == 200
        html = resp.get_data(as_text=True)
        assert "No file was uploaded" in html

    def test_results_without_session_redirects(self, client):
        resp = client.get("/results", follow_redirects=True)
        assert resp.status_code == 200
        html = resp.get_data(as_text=True)
        assert "No active audit report found" in html

    def test_export_json_and_csv(self, client):
        # First load a sample to populate session
        client.post("/upload", data={"sample_vendor": "cisco_asa"}, follow_redirects=True)

        # Test JSON export
        resp_json = client.get("/export/json")
        assert resp_json.status_code == 200
        assert resp_json.content_type == "application/json"
        data = json.loads(resp_json.get_data(as_text=True))
        assert data["vendor"] == "cisco_asa"

        # Test CSV export
        resp_csv = client.get("/export/rules")
        assert resp_csv.status_code == 200
        assert "text/csv" in resp_csv.content_type
        reader = csv.DictReader(io.StringIO(resp_csv.get_data(as_text=True)))
        rows = list(reader)
        assert reader.fieldnames[-2:] == ["Vulnerabilities", "Anomalies"]
        assert "severity" not in {field.lower() for field in reader.fieldnames}
        assert len(rows) == len(data["rules"])
        assert "Rule 1 shadows Rule 4" in rows[0]["Anomalies"].splitlines()
        assert "Rule 4 is shadowed by Rule 1" in rows[3]["Anomalies"].splitlines()
        assert len(rows[0]["Anomalies"].splitlines()) > 1
        for row in rows:
            expected = [v["check"] for v in data["vulnerabilities"] if v["rule_position"] == int(row["Original_Position"])]
            assert row["Vulnerabilities"].splitlines() == expected
