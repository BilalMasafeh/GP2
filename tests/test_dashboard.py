"""
Tests for dashboard data structures and demo mode data generator.
Tests are headless (no display needed) — tests data logic, not Qt rendering.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import numpy as np
import pytest


class TestDemoDataGenerator:
    def test_generates_alerts(self):
        from desktop_app.demo_data import DemoDataGenerator
        gen = DemoDataGenerator()
        alerts = gen.generate_batch(5)
        assert len(alerts) == 5

    def test_alert_fields(self):
        from desktop_app.demo_data import DemoDataGenerator
        gen = DemoDataGenerator()
        alert = gen.generate_alert()
        required_fields = ["alert_id", "timestamp", "severity", "title",
                           "score", "rf_score", "qsvm_score", "process_info"]
        for field in required_fields:
            assert field in alert, f"Missing field: {field}"

    def test_severity_distribution(self):
        from desktop_app.demo_data import DemoDataGenerator
        gen = DemoDataGenerator()
        alerts = gen.generate_batch(100)
        severities = [a["severity"] for a in alerts]
        assert "HIGH" in severities or "MEDIUM" in severities
        assert all(s in ("HIGH", "MEDIUM", "LOW") for s in severities)

    def test_scores_in_range(self):
        from desktop_app.demo_data import DemoDataGenerator
        gen = DemoDataGenerator()
        alerts = gen.generate_batch(50)
        for a in alerts:
            assert 0.0 <= a["score"] <= 1.0
            assert 0.0 <= a["rf_score"] <= 1.0
            assert 0.0 <= a["qsvm_score"] <= 1.0

    def test_score_severity_consistency(self):
        from desktop_app.demo_data import DemoDataGenerator
        gen = DemoDataGenerator()
        alerts = gen.generate_batch(50)
        for a in alerts:
            if a["severity"] == "HIGH":
                assert a["score"] >= 0.75, f"HIGH alert has low score: {a['score']}"
            elif a["severity"] == "LOW":
                assert a["score"] < 0.60, f"LOW alert has high score: {a['score']}"

    def test_unique_ids(self):
        from desktop_app.demo_data import DemoDataGenerator
        gen = DemoDataGenerator()
        alerts = gen.generate_batch(20)
        ids = [a["alert_id"] for a in alerts]
        assert len(set(ids)) == len(ids), "Duplicate alert IDs generated"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
