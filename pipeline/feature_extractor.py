"""
Feature extractor: converts raw Sysmon event documents (from Elasticsearch)
into ML-ready feature vectors that match the training feature space.
"""

from __future__ import annotations

import hashlib
import logging
import numpy as np
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

# The feature set below mirrors the UNSW-NB15 feature schema used during training.
# Order must match the preprocessor's selected_features list.

PROCESS_FEATURE_MAP = {
    # Derived numerical features from Sysmon events
    "command_line_length":     lambda e: len(e.get("command_line", "") or ""),
    "has_encoded_command":     lambda e: int("encodedcommand" in (e.get("command_line") or "").lower()),
    "has_iex":                 lambda e: int("iex" in (e.get("command_line") or "").lower() or
                                             "invoke-expression" in (e.get("command_line") or "").lower()),
    "has_download":            lambda e: int("downloadstring" in (e.get("command_line") or "").lower() or
                                             "webclient" in (e.get("command_line") or "").lower()),
    "has_bypass":              lambda e: int("bypass" in (e.get("command_line") or "").lower()),
    "is_powershell":           lambda e: int("powershell" in (e.get("process_image") or "").lower()),
    "is_cmd":                  lambda e: int("\\cmd.exe" in (e.get("process_image") or "").lower()),
    "is_wscript":              lambda e: int("wscript" in (e.get("process_image") or "").lower()),
    "is_mshta":                lambda e: int("mshta" in (e.get("process_image") or "").lower()),
    "is_certutil":             lambda e: int("certutil" in (e.get("process_image") or "").lower()),
    "runs_from_temp":          lambda e: int("\\temp\\" in (e.get("process_image") or "").lower() or
                                             "\\tmp\\" in (e.get("process_image") or "").lower()),
    "runs_from_appdata":       lambda e: int("\\appdata\\" in (e.get("process_image") or "").lower()),
    "integrity_system":        lambda e: int((e.get("integrity_level") or "").lower() == "system"),
    "integrity_high":          lambda e: int((e.get("integrity_level") or "").lower() == "high"),
    "parent_is_office":        lambda e: int(any(x in (e.get("parent_image") or "").lower()
                                                 for x in ["winword", "excel", "powerpnt", "outlook"])),
    "parent_is_browser":       lambda e: int(any(x in (e.get("parent_image") or "").lower()
                                                 for x in ["chrome", "firefox", "msedge", "iexplore"])),
    "has_suspicious_indicator":lambda e: int(bool(e.get("threat_indicator"))),
}

NETWORK_FEATURE_MAP = {
    "dest_port":               lambda e: int(e.get("dest_port") or 0),
    "src_port":                lambda e: int(e.get("src_port") or 0),
    "is_http_port":            lambda e: int(e.get("dest_port") in [80, 8080, 8000]),
    "is_https_port":           lambda e: int(e.get("dest_port") in [443, 8443]),
    "is_suspicious_port":      lambda e: int(e.get("dest_port") in [4444, 1234, 31337, 4899, 5900]),
    "is_smtp_port":            lambda e: int(e.get("dest_port") in [25, 465, 587]),
    "is_dns_port":             lambda e: int(e.get("dest_port") == 53),
    "dest_is_private":         lambda e: _is_private_ip(e.get("dest_ip") or ""),
    "protocol_tcp":            lambda e: int((e.get("network_protocol") or "").lower() == "tcp"),
    "protocol_udp":            lambda e: int((e.get("network_protocol") or "").lower() == "udp"),
}

REGISTRY_FEATURE_MAP = {
    "is_run_key":              lambda e: int("\\run" in (e.get("registry_key") or "").lower()),
    "is_winlogon_key":         lambda e: int("winlogon" in (e.get("registry_key") or "").lower()),
    "is_appinit_key":          lambda e: int("appinit" in (e.get("registry_key") or "").lower()),
    "is_service_key":          lambda e: int("services" in (e.get("registry_key") or "").lower()),
}

FILE_FEATURE_MAP = {
    "file_is_exe":             lambda e: int((e.get("target_filename") or "").lower().endswith(".exe")),
    "file_is_dll":             lambda e: int((e.get("target_filename") or "").lower().endswith(".dll")),
    "file_is_script":          lambda e: int(any((e.get("target_filename") or "").lower().endswith(x)
                                                  for x in [".ps1", ".bat", ".vbs", ".js", ".hta"])),
    "file_in_temp":            lambda e: int("\\temp\\" in (e.get("target_filename") or "").lower()),
    "is_signed":               lambda e: int((e.get("is_signed") or "false").lower() == "true"),
    "signature_valid":         lambda e: int((e.get("signature_status") or "").lower() == "valid"),
}

EVENT_TYPE_MAP = {
    "event_ProcessCreate":     lambda e: int(e.get("event_type") == "ProcessCreate"),
    "event_NetworkConnect":    lambda e: int(e.get("event_type") == "NetworkConnect"),
    "event_FileCreate":        lambda e: int(e.get("event_type") == "FileCreate"),
    "event_RegistryEvent":     lambda e: int(e.get("event_type") in
                                             ["RegistryObjectAddOrDelete", "RegistryValueSet"]),
    "event_ProcessAccess":     lambda e: int(e.get("event_type") == "ProcessAccess"),
    "event_ImageLoad":         lambda e: int(e.get("event_type") == "ImageLoad"),
    "event_CreateRemoteThread":lambda e: int(e.get("event_type") == "CreateRemoteThread"),
}

ALL_FEATURES = {
    **PROCESS_FEATURE_MAP,
    **NETWORK_FEATURE_MAP,
    **REGISTRY_FEATURE_MAP,
    **FILE_FEATURE_MAP,
    **EVENT_TYPE_MAP,
}

FEATURE_NAMES = list(ALL_FEATURES.keys())


def _is_private_ip(ip: str) -> int:
    """Check if IP is RFC1918 private."""
    try:
        import ipaddress
        return int(ipaddress.ip_address(ip).is_private)
    except Exception:
        return 0


def extract_features(event: Dict) -> np.ndarray:
    """
    Convert a single Sysmon event dict to a feature vector.
    Returns shape (n_features,) float32 array.
    """
    vec = []
    for name, extractor in ALL_FEATURES.items():
        try:
            val = extractor(event)
        except Exception:
            val = 0
        vec.append(float(val))
    return np.array(vec, dtype=np.float32)


def extract_batch(events: List[Dict]) -> np.ndarray:
    """Convert a list of events to a feature matrix. Shape: (n_events, n_features)."""
    if not events:
        return np.zeros((0, len(FEATURE_NAMES)), dtype=np.float32)
    return np.vstack([extract_features(e) for e in events])


def align_to_preprocessor(
    raw_features: np.ndarray,
    preprocessor,
) -> np.ndarray:
    """
    Apply the trained preprocessor's scaler to live event features.
    raw_features must have the same column order as FEATURE_NAMES.
    """
    import pandas as pd
    df = pd.DataFrame(raw_features, columns=FEATURE_NAMES)

    # Add any missing columns the preprocessor expects
    for col in preprocessor.feature_names:
        if col not in df.columns:
            df[col] = 0.0

    return preprocessor.transform(df)
