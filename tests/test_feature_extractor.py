"""Tests for feature extraction from Sysmon-style events."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import numpy as np
import pytest


SAMPLE_PROCESS_EVENT = {
    "event_id": 1,
    "event_type": "ProcessCreate",
    "process_image": "C:\\Windows\\System32\\cmd.exe",
    "process_command_line": "cmd.exe /c whoami",
    "process_id": 1234,
    "parent_process_id": 5678,
    "parent_image": "C:\\Windows\\explorer.exe",
    "user": "DOMAIN\\user",
    "hashes": "MD5=abc123,SHA256=def456",
    "timestamp": "2024-01-01T12:00:00",
    "host_name": "DESKTOP-001",
}

SAMPLE_NETWORK_EVENT = {
    "event_id": 3,
    "event_type": "NetworkConnect",
    "process_image": "C:\\Windows\\System32\\powershell.exe",
    "process_id": 2345,
    "dest_ip": "192.168.1.100",
    "dest_port": 443,
    "src_ip": "10.0.0.5",
    "src_port": 52341,
    "protocol": "tcp",
    "timestamp": "2024-01-01T12:01:00",
    "host_name": "DESKTOP-001",
}


class TestFeatureExtractor:
    def test_extract_process_event(self):
        from pipeline.feature_extractor import extract_features
        features = extract_features(SAMPLE_PROCESS_EVENT)
        # extract_features returns a numpy array of shape (n_features,)
        assert isinstance(features, np.ndarray)
        assert len(features) > 0

    def test_extract_network_event(self):
        from pipeline.feature_extractor import extract_features
        features = extract_features(SAMPLE_NETWORK_EVENT)
        assert isinstance(features, np.ndarray)
        assert len(features) > 0

    def test_features_are_numeric(self):
        from pipeline.feature_extractor import extract_features
        features = extract_features(SAMPLE_PROCESS_EVENT)
        # All values in the returned array must be numeric (float32)
        assert features.dtype in (np.float32, np.float64), \
            f"Feature array dtype is not numeric: {features.dtype}"

    def test_extract_batch(self):
        from pipeline.feature_extractor import extract_batch
        events = [SAMPLE_PROCESS_EVENT, SAMPLE_NETWORK_EVENT]
        batch = extract_batch(events)
        # extract_batch returns a matrix (n_events, n_features)
        assert isinstance(batch, np.ndarray)
        assert batch.shape[0] == 2
        assert batch.ndim == 2

    def test_feature_names_match_vector_length(self):
        from pipeline.feature_extractor import extract_features, FEATURE_NAMES
        features = extract_features(SAMPLE_PROCESS_EVENT)
        assert len(features) == len(FEATURE_NAMES), \
            f"Feature vector length {len(features)} != FEATURE_NAMES length {len(FEATURE_NAMES)}"

    def test_no_nan_in_output(self):
        from pipeline.feature_extractor import extract_features
        features = extract_features(SAMPLE_PROCESS_EVENT)
        assert not np.any(np.isnan(features)), "NaN values found in feature vector"

    def test_event_type_flags(self):
        """ProcessCreate event should set the ProcessCreate flag to 1."""
        from pipeline.feature_extractor import extract_features, FEATURE_NAMES
        features = extract_features(SAMPLE_PROCESS_EVENT)
        feature_dict = dict(zip(FEATURE_NAMES, features))
        assert feature_dict["event_ProcessCreate"] == 1.0
        assert feature_dict["event_NetworkConnect"] == 0.0

    def test_network_event_type_flag(self):
        """NetworkConnect event should set the NetworkConnect flag to 1."""
        from pipeline.feature_extractor import extract_features, FEATURE_NAMES
        features = extract_features(SAMPLE_NETWORK_EVENT)
        feature_dict = dict(zip(FEATURE_NAMES, features))
        assert feature_dict["event_NetworkConnect"] == 1.0
        assert feature_dict["event_ProcessCreate"] == 0.0

    def test_is_cmd_detection(self):
        """cmd.exe process image should trigger is_cmd feature."""
        from pipeline.feature_extractor import extract_features, FEATURE_NAMES
        features = extract_features(SAMPLE_PROCESS_EVENT)
        feature_dict = dict(zip(FEATURE_NAMES, features))
        assert feature_dict["is_cmd"] == 1.0

    def test_is_powershell_detection(self):
        """powershell.exe process image should trigger is_powershell feature."""
        from pipeline.feature_extractor import extract_features, FEATURE_NAMES
        features = extract_features(SAMPLE_NETWORK_EVENT)
        feature_dict = dict(zip(FEATURE_NAMES, features))
        assert feature_dict["is_powershell"] == 1.0

    def test_https_port_detection(self):
        """Port 443 in network event should trigger is_https_port."""
        from pipeline.feature_extractor import extract_features, FEATURE_NAMES
        features = extract_features(SAMPLE_NETWORK_EVENT)
        feature_dict = dict(zip(FEATURE_NAMES, features))
        assert feature_dict["is_https_port"] == 1.0

    def test_batch_consistent_with_single(self):
        """Batch extraction must be consistent with single-event extraction."""
        from pipeline.feature_extractor import extract_features, extract_batch
        events = [SAMPLE_PROCESS_EVENT, SAMPLE_NETWORK_EVENT]
        batch = extract_batch(events)
        f0 = extract_features(SAMPLE_PROCESS_EVENT)
        f1 = extract_features(SAMPLE_NETWORK_EVENT)
        np.testing.assert_array_equal(batch[0], f0)
        np.testing.assert_array_equal(batch[1], f1)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
