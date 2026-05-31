"""
Quantum EDR — Backend API Server

Flask REST API connecting:
  Elasticsearch (telemetry) → ML Engine (detection) → Response Module (action)

Endpoints:
  GET  /api/alerts          — Fetch recent alerts with ML classifications
  GET  /api/alerts/<id>     — Get detailed alert info
  POST /api/analyze         — Submit events for ML analysis
  GET  /api/stats           — Dashboard statistics
  POST /api/response/kill   — Kill a process
  POST /api/response/quarantine — Quarantine a file
  POST /api/response/block  — Block a network connection
  GET  /api/quarantine      — List quarantined files
  POST /api/quarantine/restore — Restore a quarantined file
  GET  /api/health          — Health check (ES, ML, quantum status)
"""

import sys
import os
import logging
from datetime import datetime
from flask import Flask, jsonify, request
from flask_cors import CORS

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pipeline.feature_extractor import extract_features
from response.process_manager import ProcessManager
from response.file_quarantine import FileQuarantine
from response.network_isolator import NetworkIsolator

app = Flask(__name__)
CORS(app)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("quantum-edr-api")

# Singletons initialised once at startup
_es_client = None       # raw elasticsearch.Elasticsearch instance
_ensemble = None        # AdaptiveEnsemble
_process_mgr = ProcessManager()
_quarantine = FileQuarantine()
_network = NetworkIsolator()


def init_components():
    global _es_client, _ensemble

    try:
        from elasticsearch import Elasticsearch
        _es_client = Elasticsearch(
            hosts=["http://localhost:9200"],
            request_timeout=5,
            retry_on_timeout=True,
            max_retries=2,
        )
        _es_client.info()
        logger.info("Elasticsearch connected")
    except Exception as e:
        logger.warning(f"Elasticsearch unavailable: {e}")
        _es_client = None

    try:
        from ml_engine.ensemble.fallback_handler import load_best_available_ensemble
        _ensemble = load_best_available_ensemble()
        logger.info("ML ensemble loaded (quantum=%s)", getattr(_ensemble, "_qsvm_available", False))
    except Exception as e:
        logger.warning(f"ML engine unavailable: {e}")
        _ensemble = None


# ── Health ────────────────────────────────────────────────────────────────────

@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "status": "running",
        "timestamp": datetime.utcnow().isoformat(),
        "components": {
            "elasticsearch": _es_client is not None,
            "ml_engine": _ensemble is not None,
            "quantum_mode": bool(getattr(_ensemble, "_qsvm_available", False)),
            "response_engine": True,
        }
    })


# ── Alerts ────────────────────────────────────────────────────────────────────

@app.route("/api/alerts", methods=["GET"])
def get_alerts():
    """
    Fetch recent Sysmon events from Elasticsearch, run ML classification,
    return enriched alerts.

    Query params:
      ?limit=100       max events to return (default 100)
      ?severity=HIGH   filter by severity
      ?since=60        events from last N minutes (default 60)
    """
    limit = request.args.get("limit", 100, type=int)
    severity_filter = request.args.get("severity", None)
    since_minutes = request.args.get("since", 60, type=int)

    if not _es_client:
        return jsonify({"error": "Elasticsearch unavailable"}), 503

    try:
        resp = _es_client.search(
            index="sysmon-edr-*",
            body={
                "query": {
                    "bool": {
                        "filter": [
                            {"range": {"@timestamp": {"gte": f"now-{since_minutes}m"}}}
                        ]
                    }
                },
                "size": limit,
                "sort": [{"@timestamp": {"order": "desc"}}],
            },
        )
    except Exception as e:
        return jsonify({"error": f"ES query failed: {str(e)}"}), 500

    quantum_active = bool(getattr(_ensemble, "_qsvm_available", False))
    alerts = []

    for hit in resp.get("hits", {}).get("hits", []):
        src = hit["_source"]

        event = {
            "id": hit["_id"],
            "timestamp": src.get("@timestamp"),
            "event_type": src.get("event_type", "Unknown"),
            "event_id": src.get("sysmon_event_id", "?"),
            "process_name": src.get("process_name", "Unknown"),
            "process_image": src.get("process_image", ""),
            "command_line": src.get("command_line", ""),
            "parent_image": src.get("parent_image", ""),
            "dest_ip": src.get("dest_ip"),
            "dest_port": src.get("dest_port"),
            "target_filename": src.get("target_filename"),
            "target_object": src.get("target_object"),
            "rule_name": src.get("rule_name", "-"),
            "user": src.get("user", ""),
            "tags": src.get("tags", []),
        }

        if _ensemble:
            try:
                features = extract_features(event)
                result = _ensemble.predict_single(features)
                event["ml_analysis"] = {
                    "final_score": round(result.final_score, 4),
                    "severity": result.severity,
                    "rf_score": round(result.rf_score, 4),
                    "qsvm_score": round(result.qsvm_score, 4),
                    "model_used": "RF+QSVM" if result.quantum_used else "RF_ONLY",
                }
            except Exception as e:
                event["ml_analysis"] = {"severity": "UNKNOWN", "error": str(e)}
        else:
            tags = event.get("tags", [])
            if "suspicious_command" in tags:
                event["ml_analysis"] = {"severity": "HIGH", "final_score": 0.85,
                                        "note": "Rule-based (ML unavailable)"}
            elif "suspicious_process" in tags:
                event["ml_analysis"] = {"severity": "MEDIUM", "final_score": 0.60,
                                        "note": "Rule-based (ML unavailable)"}
            else:
                event["ml_analysis"] = {"severity": "LOW", "final_score": 0.10,
                                        "note": "Rule-based (ML unavailable)"}

        if severity_filter and event["ml_analysis"]["severity"] != severity_filter.upper():
            continue

        alerts.append(event)

    return jsonify({
        "count": len(alerts),
        "alerts": alerts,
        "ml_status": "active" if _ensemble else "rule-based-fallback",
        "quantum_status": "active" if quantum_active else "classical-only",
    })


@app.route("/api/alerts/<alert_id>", methods=["GET"])
def get_alert(alert_id):
    if not _es_client:
        return jsonify({"error": "Elasticsearch unavailable"}), 503
    try:
        resp = _es_client.search(
            index="sysmon-edr-*",
            body={"query": {"ids": {"values": [alert_id]}}},
        )
        hits = resp.get("hits", {}).get("hits", [])
        if not hits:
            return jsonify({"error": "Alert not found"}), 404
        hit = hits[0]
        return jsonify({"id": hit["_id"], **hit["_source"]})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── Stats ─────────────────────────────────────────────────────────────────────

@app.route("/api/stats", methods=["GET"])
def get_stats():
    """Dashboard statistics backed by SQLite — always available, no ES required."""
    try:
        from pipeline.database import get_db
        stats = get_db().get_dashboard_stats()
    except Exception as e:
        logger.warning(f"DB stats query failed: {e}")
        stats = {"total_events": 0, "high_alerts": 0,
                 "medium_alerts": 0, "low_alerts": 0, "avg_recent_score": 0.0}
    return jsonify({
        **stats,
        "quantum_active": bool(getattr(_ensemble, "_qsvm_available", False)),
        "last_updated": datetime.utcnow().isoformat(),
    })


# ── Analyze (on-demand ML) ────────────────────────────────────────────────────

@app.route("/api/analyze", methods=["POST"])
def analyze():
    """Submit a raw Sysmon event dict for ML analysis."""
    event = request.json
    if not event:
        return jsonify({"error": "JSON body required"}), 400
    if not _ensemble:
        return jsonify({"error": "ML engine unavailable"}), 503
    try:
        features = extract_features(event)
        result = _ensemble.predict_single(features)
        return jsonify({
            "final_score": round(result.final_score, 4),
            "severity": result.severity,
            "rf_score": round(result.rf_score, 4),
            "qsvm_score": round(result.qsvm_score, 4),
            "quantum_used": result.quantum_used,
            "confidence": round(result.confidence, 4),
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── Response actions ──────────────────────────────────────────────────────────

@app.route("/api/response/kill", methods=["POST"])
def kill_process():
    data = request.json or {}
    pid = data.get("pid")
    if not pid:
        return jsonify({"error": "PID required"}), 400
    result = _process_mgr.kill_process(int(pid), reason="Quantum EDR API")
    return jsonify(result)


@app.route("/api/response/quarantine", methods=["POST"])
def quarantine_file():
    data = request.json or {}
    path = data.get("path")
    if not path:
        return jsonify({"error": "File path required"}), 400
    result = _quarantine.quarantine(path, reason="Quantum EDR API")
    return jsonify(result)


@app.route("/api/response/block", methods=["POST"])
def block_network():
    data = request.json or {}
    ip = data.get("ip")
    if not ip:
        return jsonify({"error": "IP address required"}), 400
    result = _network.block_ip(ip, direction="both")
    return jsonify(result)


# ── Quarantine management ─────────────────────────────────────────────────────

@app.route("/api/quarantine", methods=["GET"])
def list_quarantine():
    return jsonify({"entries": _quarantine.list_quarantined()})


@app.route("/api/quarantine/restore", methods=["POST"])
def restore_file():
    data = request.json or {}
    quarantine_path = data.get("quarantine_path")
    if not quarantine_path:
        return jsonify({"error": "quarantine_path required"}), 400
    result = _quarantine.restore(quarantine_path, admin_user="api")
    return jsonify(result)


if __name__ == "__main__":
    init_components()
    app.run(host="0.0.0.0", port=5000, debug=True)
