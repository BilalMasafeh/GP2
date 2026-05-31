"""
Endpoint Agent — main loop running on the monitored endpoint.
Orchestrates: collect → extract features → score → respond.
Target cycle time: < 2 seconds end-to-end.
"""

from __future__ import annotations

import logging
import signal
import sys
import time
from pathlib import Path
from typing import Optional

import yaml

sys.path.insert(0, str(Path(__file__).parent.parent))

log = logging.getLogger(__name__)

CONFIG_PATH = Path(__file__).parent.parent / "config" / "edr-settings.yaml"
ARTIFACTS_DIR = Path(__file__).parent.parent / "artifacts"


def load_config() -> dict:
    try:
        with open(CONFIG_PATH) as f:
            return yaml.safe_load(f) or {}
    except Exception:
        return {}


class EndpointAgent:
    """
    Main EDR agent loop. Designed to run as a system service.
    CPU target: < 15%, RAM: < 300 MB.
    """

    def __init__(self, config: Optional[dict] = None, synthetic: bool = False):
        self._config = config or load_config()
        self._synthetic = synthetic
        self._running = False
        self._cycle_times: list = []

        self._setup_logging()
        self._init_components()

    def _setup_logging(self):
        log_cfg = self._config.get("logging", {})
        level = getattr(logging, log_cfg.get("level", "INFO"), logging.INFO)
        raw_log = log_cfg.get("file", "/opt/quantum-edr/logs/edr.log")
        log_path = Path(raw_log)
        try:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            log_file = str(log_path)
        except PermissionError:
            fallback = Path.home() / ".quantum-edr" / "logs" / "edr.log"
            fallback.parent.mkdir(parents=True, exist_ok=True)
            log_file = str(fallback)

        logging.basicConfig(
            level=level,
            format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
            handlers=[
                logging.StreamHandler(sys.stdout),
                logging.FileHandler(log_file, encoding="utf-8"),
            ],
        )

    def _init_components(self):
        from agent.telemetry_collector import SysmonCollector
        from pipeline.feature_extractor import extract_batch, align_to_preprocessor
        from pipeline.data_preprocessor import EDRPreprocessor
        from response.response_engine import ResponseEngine
        from response.alert_notifier import AlertNotifier
        from ml_engine.ensemble.fallback_handler import load_best_available_ensemble

        det_cfg = self._config.get("detection", {})
        resp_cfg = self._config.get("response", {})

        # Collector
        self._collector = SysmonCollector(poll_interval=1.0)

        # ML ensemble
        try:
            self._ensemble = load_best_available_ensemble(ARTIFACTS_DIR)
            log.info("ML ensemble loaded successfully")
        except Exception as e:
            log.warning(f"ML ensemble not available ({e}) — run training first")
            self._ensemble = None

        # Preprocessor
        pre_path = ARTIFACTS_DIR / "preprocessor.joblib"
        try:
            self._preprocessor = EDRPreprocessor.load(pre_path)
            log.info("Preprocessor loaded")
        except Exception as e:
            log.warning(f"Preprocessor not available ({e})")
            self._preprocessor = None

        # Response engine
        self._response = ResponseEngine(
            high_threshold=det_cfg.get("high_threshold", 0.80),
            medium_threshold=det_cfg.get("medium_threshold", 0.50),
            auto_kill_high=resp_cfg.get("auto_kill_high", True),
            auto_quarantine_high=resp_cfg.get("auto_quarantine_high", True),
            auto_block_network=resp_cfg.get("auto_block_network", True),
            require_admin_medium=resp_cfg.get("require_admin_medium", True),
            desktop_notifications=self._config.get("notifications", {}).get("desktop_notifications", True),
        )

        # Feature extractor functions
        self._extract_batch = extract_batch
        self._align = align_to_preprocessor

        log.info("EndpointAgent initialized")

    def run(self):
        """Main detection loop."""
        log.info("Starting Quantum EDR endpoint agent …")

        # Register shutdown handlers
        signal.signal(signal.SIGINT, self._shutdown)
        signal.signal(signal.SIGTERM, self._shutdown)

        self._collector.start()
        self._running = True

        poll_interval = self._config.get("detection", {}).get("poll_interval_seconds", 1)
        max_events = self._config.get("detection", {}).get("max_events_per_poll", 100)

        while self._running:
            cycle_start = time.perf_counter()

            events = self._collector.get_events(max_events=max_events)
            if events:
                self._process_events(events)

            cycle_ms = (time.perf_counter() - cycle_start) * 1000
            self._cycle_times.append(cycle_ms)

            if len(self._cycle_times) % 60 == 0:
                avg = sum(self._cycle_times[-60:]) / 60
                log.info(f"Avg cycle time (last 60): {avg:.1f}ms | Events processed: {len(events)}")

            # Sleep remainder of poll interval
            elapsed = time.perf_counter() - cycle_start
            sleep_time = max(0.0, poll_interval - elapsed)
            if sleep_time > 0:
                time.sleep(sleep_time)

    def _process_events(self, events: list):
        """Score events and trigger response for each."""
        if self._ensemble is None:
            log.debug(f"Skipping {len(events)} events — no ML model loaded")
            return

        # Extract features
        raw_features = self._extract_batch(events)

        if self._preprocessor is not None:
            try:
                import pandas as pd
                from pipeline.feature_extractor import FEATURE_NAMES
                df = pd.DataFrame(raw_features, columns=FEATURE_NAMES)
                X = self._preprocessor.transform(df)
            except Exception as e:
                log.warning(f"Feature alignment failed ({e}) — using raw features")
                X = raw_features
        else:
            X = raw_features

        # Score batch
        try:
            final_scores, rf_scores, qsvm_scores = self._ensemble.predict_batch(X)
        except Exception as e:
            log.error(f"Ensemble scoring failed: {e}")
            return

        # Process each event
        for i, event in enumerate(events):
            score = float(final_scores[i])
            rf_score = float(rf_scores[i])
            qsvm_score = float(qsvm_scores[i])

            severity = self._ensemble._classify_severity(score)

            detection = {
                "final_score": score,
                "severity": severity,
                "rf_score": rf_score,
                "qsvm_score": qsvm_score,
                "quantum_used": self._ensemble._qsvm_available,
            }

            # Only respond to events above LOW
            if severity in ("HIGH", "MEDIUM"):
                try:
                    self._response.respond(detection, event)
                except Exception as e:
                    log.error(f"Response failed for event: {e}")
            else:
                log.debug(f"LOW severity event (score={score:.3f}) — logged only")

    def _shutdown(self, signum, frame):
        log.info(f"Received signal {signum} — shutting down …")
        self._running = False
        self._collector.stop()
        log.info("Quantum EDR agent stopped.")

    def health_check(self) -> dict:
        """Return agent health status."""
        recent_cycles = self._cycle_times[-10:] if self._cycle_times else [0]
        return {
            "running": self._running,
            "ml_loaded": self._ensemble is not None,
            "preprocessor_loaded": self._preprocessor is not None,
            "avg_cycle_ms": sum(recent_cycles) / len(recent_cycles),
            "max_cycle_ms": max(recent_cycles),
            "quantum_mode": getattr(self._ensemble, "_qsvm_available", False),
        }


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Quantum EDR Endpoint Agent")
    parser.add_argument("--synthetic", action="store_true",
                        help="Run with synthetic events (for testing without Sysmon)")
    parser.add_argument("--dry-run", action="store_true",
                        help="Score events but do not execute responses")
    args = parser.parse_args()

    agent = EndpointAgent(synthetic=args.synthetic)

    if args.dry_run:
        log.info("DRY RUN mode — responses will be logged but not executed")
        agent._response.auto_kill_high = False
        agent._response.auto_quarantine_high = False
        agent._response.auto_block_network = False

    agent.run()


if __name__ == "__main__":
    main()
