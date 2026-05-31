"""
Tests for the Quantum EDR Flask API backend.
Uses Flask test client — no live Elasticsearch or ML models required.
"""

import sys
import os
import json
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@pytest.fixture
def client():
    """Flask test client. Heavy components default to None (set at module load)."""
    import backend.app as api_module

    api_module.app.config["TESTING"] = True
    # Ensure ES is None (ML may be overridden per-test via inject_mock_ensemble)
    api_module._es_client = None
    with api_module.app.test_client() as c:
        yield c


# ── /api/health ───────────────────────────────────────────────────────────────

class TestHealth:
    def test_returns_200(self, client):
        resp = client.get("/api/health")
        assert resp.status_code == 200

    def test_status_field(self, client):
        data = resp_json(client.get("/api/health"))
        assert data["status"] == "running"

    def test_components_present(self, client):
        data = resp_json(client.get("/api/health"))
        assert "components" in data
        comps = data["components"]
        assert "elasticsearch" in comps
        assert "ml_engine" in comps
        assert "quantum_mode" in comps
        assert "response_engine" in comps

    def test_components_false_when_unavailable(self, client):
        data = resp_json(client.get("/api/health"))
        assert data["components"]["elasticsearch"] is False
        assert data["components"]["ml_engine"] is False
        assert data["components"]["quantum_mode"] is False
        assert data["components"]["response_engine"] is True

    def test_timestamp_present(self, client):
        data = resp_json(client.get("/api/health"))
        assert "timestamp" in data
        assert "T" in data["timestamp"]


# ── /api/alerts ───────────────────────────────────────────────────────────────

class TestAlerts:
    def test_returns_503_when_es_unavailable(self, client):
        resp = client.get("/api/alerts")
        assert resp.status_code == 503

    def test_503_body_has_error(self, client):
        data = resp_json(client.get("/api/alerts"))
        assert "error" in data


# ── /api/stats ────────────────────────────────────────────────────────────────

class TestStats:
    def test_returns_200_from_sqlite(self, client):
        """Stats now come from SQLite — available even without Elasticsearch."""
        resp = client.get("/api/stats")
        assert resp.status_code == 200

    def test_has_required_count_fields(self, client):
        data = resp_json(client.get("/api/stats"))
        assert "total_events" in data
        assert "high_alerts" in data
        assert "medium_alerts" in data
        assert "low_alerts" in data

    def test_has_metadata_fields(self, client):
        data = resp_json(client.get("/api/stats"))
        assert "quantum_active" in data
        assert "last_updated" in data

    def test_counts_are_non_negative_integers(self, client):
        data = resp_json(client.get("/api/stats"))
        for key in ("total_events", "high_alerts", "medium_alerts", "low_alerts"):
            assert isinstance(data[key], int)
            assert data[key] >= 0


# ── /api/analyze ──────────────────────────────────────────────────────────────

class TestAnalyze:
    def test_returns_400_without_body(self, client):
        resp = client.post("/api/analyze",
                           data="", content_type="application/json")
        assert resp.status_code == 400

    def test_returns_503_when_ml_unavailable(self, client):
        resp = client.post("/api/analyze",
                           data=json.dumps({"process_image": "powershell.exe"}),
                           content_type="application/json")
        assert resp.status_code == 503

    def test_503_has_error_key(self, client):
        data = resp_json(client.post(
            "/api/analyze",
            data=json.dumps({"process_image": "cmd.exe"}),
            content_type="application/json",
        ))
        assert "error" in data


# ── /api/analyze with mock ML ─────────────────────────────────────────────────

class TestAnalyzeWithMockML:
    @pytest.fixture(autouse=True)
    def inject_mock_ensemble(self, client):
        """Set up mock ML ensemble for this test class; tears down after each test."""
        import backend.app as api_module
        from unittest.mock import MagicMock

        mock_result = MagicMock()
        mock_result.final_score = 0.75
        mock_result.severity = "MEDIUM"
        mock_result.rf_score = 0.70
        mock_result.qsvm_score = 0.80
        mock_result.quantum_used = True
        mock_result.confidence = 0.50

        mock_ensemble = MagicMock()
        mock_ensemble.predict_single.return_value = mock_result
        mock_ensemble._qsvm_available = True

        api_module._ensemble = mock_ensemble
        yield
        api_module._ensemble = None

    def test_returns_200(self, client):
        resp = client.post(
            "/api/analyze",
            data=json.dumps({"process_image": "powershell.exe",
                              "command_line": "powershell -enc abc"}),
            content_type="application/json",
        )
        assert resp.status_code == 200

    def test_response_has_expected_fields(self, client):
        data = resp_json(client.post(
            "/api/analyze",
            data=json.dumps({"process_image": "mshta.exe"}),
            content_type="application/json",
        ))
        assert "final_score" in data
        assert "severity" in data
        assert "rf_score" in data
        assert "qsvm_score" in data
        assert "quantum_used" in data
        assert "confidence" in data

    def test_severity_is_medium(self, client):
        data = resp_json(client.post(
            "/api/analyze",
            data=json.dumps({"process_image": "wscript.exe"}),
            content_type="application/json",
        ))
        assert data["severity"] == "MEDIUM"

    def test_scores_are_rounded(self, client):
        data = resp_json(client.post(
            "/api/analyze",
            data=json.dumps({"process_image": "certutil.exe"}),
            content_type="application/json",
        ))
        assert isinstance(data["final_score"], float)
        assert isinstance(data["rf_score"], float)
        assert isinstance(data["qsvm_score"], float)


# ── /api/response/kill ────────────────────────────────────────────────────────

class TestKillEndpoint:
    def test_returns_400_without_pid(self, client):
        resp = client.post("/api/response/kill",
                           data=json.dumps({}),
                           content_type="application/json")
        assert resp.status_code == 400

    def test_400_has_error_key(self, client):
        data = resp_json(client.post("/api/response/kill",
                                     data=json.dumps({}),
                                     content_type="application/json"))
        assert "error" in data

    def test_accepts_pid(self, client):
        # PID is passed through to ProcessManager; result depends on OS.
        # We just verify the endpoint doesn't blow up and returns JSON.
        resp = client.post("/api/response/kill",
                           data=json.dumps({"pid": 99999}),
                           content_type="application/json")
        assert resp.content_type == "application/json"
        data = resp_json(resp)
        assert "action" in data


# ── /api/response/quarantine ──────────────────────────────────────────────────

class TestQuarantineEndpoint:
    def test_returns_400_without_path(self, client):
        resp = client.post("/api/response/quarantine",
                           data=json.dumps({}),
                           content_type="application/json")
        assert resp.status_code == 400

    def test_accepts_nonexistent_path(self, client):
        resp = client.post(
            "/api/response/quarantine",
            data=json.dumps({"path": "/nonexistent/malware.exe"}),
            content_type="application/json",
        )
        assert resp.content_type == "application/json"
        data = resp_json(resp)
        # File doesn't exist — action record should still be returned with error
        assert "action" in data


# ── /api/response/block ───────────────────────────────────────────────────────

class TestBlockEndpoint:
    def test_returns_400_without_ip(self, client):
        resp = client.post("/api/response/block",
                           data=json.dumps({}),
                           content_type="application/json")
        assert resp.status_code == 400

    def test_accepts_ip(self, client):
        resp = client.post("/api/response/block",
                           data=json.dumps({"ip": "10.0.0.1"}),
                           content_type="application/json")
        assert resp.content_type == "application/json"
        data = resp_json(resp)
        assert "action" in data
        assert data["action"] == "block_ip"


# ── /api/quarantine (GET) ─────────────────────────────────────────────────────

class TestQuarantineList:
    def test_returns_200(self, client):
        resp = client.get("/api/quarantine")
        assert resp.status_code == 200

    def test_has_entries_key(self, client):
        data = resp_json(client.get("/api/quarantine"))
        assert "entries" in data
        assert isinstance(data["entries"], list)


# ── /api/quarantine/restore ───────────────────────────────────────────────────

class TestQuarantineRestore:
    def test_returns_400_without_path(self, client):
        resp = client.post("/api/quarantine/restore",
                           data=json.dumps({}),
                           content_type="application/json")
        assert resp.status_code == 400

    def test_returns_result_for_unknown_path(self, client):
        resp = client.post(
            "/api/quarantine/restore",
            data=json.dumps({"quarantine_path": "/nonexistent.quarantined"}),
            content_type="application/json",
        )
        assert resp.content_type == "application/json"
        data = resp_json(resp)
        # Should return a result dict (success=False since path not in manifest)
        assert "success" in data


# ── helpers ───────────────────────────────────────────────────────────────────

def resp_json(resp):
    return json.loads(resp.data.decode())
