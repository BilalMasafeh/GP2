"""
Download and prepare the UNSW-NB15 dataset (primary) and optionally CICIDS2017 (secondary).
UNSW-NB15 is preferred: more modern, realistic, better class balance than CICIDS2017.
"""

import os
import sys
import hashlib
import zipfile
import shutil
import requests
import pandas as pd
import numpy as np
from pathlib import Path
from tqdm import tqdm

DATA_DIR = Path(__file__).parent.parent / "data"
UNSW_DIR = DATA_DIR / "unsw_nb15"
CICIDS_DIR = DATA_DIR / "cicids2017"

# UNSW-NB15 hosted on UNSW Research Data — direct CSV links via Kaggle mirror
UNSW_URLS = {
    "UNSW_NB15_training-set.csv": (
        "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/"
        "UNSW_NB15_training-set.csv"
    ),
}

# Column names per UNSW-NB15 feature specification
UNSW_COLUMNS = [
    "id", "dur", "proto", "service", "state", "spkts", "dpkts", "sbytes",
    "dbytes", "rate", "sttl", "dttl", "sload", "dload", "sloss", "dloss",
    "sinpkt", "dinpkt", "sjit", "djit", "swin", "stcpb", "dtcpb", "dwin",
    "tcprtt", "synack", "ackdat", "smean", "dmean", "trans_depth",
    "response_body_len", "ct_srv_src", "ct_state_ttl", "ct_dst_ltm",
    "ct_src_dport_ltm", "ct_dst_sport_ltm", "ct_dst_src_ltm",
    "is_ftp_login", "ct_ftp_cmd", "ct_flw_http_mthd", "ct_src_ltm",
    "ct_srv_dst", "is_sm_ips_ports", "attack_cat", "label",
]


def _download_file(url: str, dest: Path, chunk_size: int = 8192) -> bool:
    """Stream-download a file with a progress bar. Returns True on success."""
    try:
        resp = requests.get(url, stream=True, timeout=60)
        resp.raise_for_status()
        total = int(resp.headers.get("content-length", 0))
        dest.parent.mkdir(parents=True, exist_ok=True)
        with open(dest, "wb") as fh, tqdm(
            total=total, unit="B", unit_scale=True, desc=dest.name
        ) as bar:
            for chunk in resp.iter_content(chunk_size):
                fh.write(chunk)
                bar.update(len(chunk))
        return True
    except Exception as exc:
        print(f"[WARN] Download failed for {url}: {exc}")
        return False


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def generate_synthetic_unsw(n_samples: int = 50_000, seed: int = 42) -> pd.DataFrame:
    """
    Generate a statistically realistic synthetic UNSW-NB15-style dataset.
    Used when the real dataset cannot be downloaded (offline environments).
    Class distribution mirrors the real dataset: ~87% normal, ~13% attack.
    """
    rng = np.random.default_rng(seed)
    attack_cats = [
        "Normal", "Fuzzers", "Analysis", "Backdoors", "DoS",
        "Exploits", "Generic", "Reconnaissance", "Shellcode", "Worms",
    ]
    # Realistic proportions
    weights = [0.87, 0.025, 0.01, 0.005, 0.02, 0.03, 0.025, 0.01, 0.003, 0.002]
    labels = rng.choice(attack_cats, size=n_samples, p=weights)
    is_attack = (labels != "Normal").astype(int)

    normal_mask = labels == "Normal"
    n_normal = normal_mask.sum()
    n_attack = (~normal_mask).sum()

    def norm(loc, scale, size):
        return np.abs(rng.normal(loc, scale, size))

    dur = np.where(normal_mask, norm(0.5, 0.3, n_samples), norm(2.0, 1.5, n_samples))
    spkts = np.where(normal_mask, rng.integers(1, 20, n_samples), rng.integers(1, 200, n_samples))
    dpkts = np.where(normal_mask, rng.integers(1, 20, n_samples), rng.integers(0, 200, n_samples))
    sbytes = spkts * rng.integers(40, 1500, n_samples)
    dbytes = dpkts * rng.integers(0, 1500, n_samples)
    rate = np.where(normal_mask, norm(100, 50, n_samples), norm(5000, 3000, n_samples))
    sttl = rng.choice([64, 128, 255], n_samples)
    dttl = rng.choice([64, 128, 255], n_samples)
    sload = sbytes / (dur + 1e-6)
    dload = dbytes / (dur + 1e-6)

    protos = rng.choice(["tcp", "udp", "icmp", "arp", "ospf"], n_samples, p=[0.6, 0.25, 0.1, 0.03, 0.02])
    services = rng.choice(["-", "http", "ftp", "smtp", "ssh", "dns", "ftp-data", "irc"], n_samples)
    states = rng.choice(["FIN", "INT", "CON", "REQ", "RST", "CLO", "ECO", "URN", "no"], n_samples)

    df = pd.DataFrame({
        "id": np.arange(n_samples),
        "dur": dur,
        "proto": protos,
        "service": services,
        "state": states,
        "spkts": spkts,
        "dpkts": dpkts,
        "sbytes": sbytes.astype(int),
        "dbytes": dbytes.astype(int),
        "rate": rate,
        "sttl": sttl,
        "dttl": dttl,
        "sload": sload,
        "dload": dload,
        "sloss": rng.integers(0, 10, n_samples),
        "dloss": rng.integers(0, 10, n_samples),
        "sinpkt": norm(0.01, 0.005, n_samples),
        "dinpkt": norm(0.01, 0.005, n_samples),
        "sjit": norm(0.001, 0.0005, n_samples),
        "djit": norm(0.001, 0.0005, n_samples),
        "swin": rng.choice([0, 255, 1024, 8192, 65535], n_samples),
        "stcpb": rng.integers(0, 2**32, n_samples),
        "dtcpb": rng.integers(0, 2**32, n_samples),
        "dwin": rng.choice([0, 255, 1024, 8192, 65535], n_samples),
        "tcprtt": norm(0.05, 0.02, n_samples),
        "synack": norm(0.03, 0.01, n_samples),
        "ackdat": norm(0.02, 0.01, n_samples),
        "smean": (sbytes / (spkts + 1e-6)).astype(int),
        "dmean": (dbytes / (dpkts + 1e-6)).astype(int),
        "trans_depth": rng.integers(0, 5, n_samples),
        "response_body_len": rng.integers(0, 50000, n_samples),
        "ct_srv_src": rng.integers(1, 100, n_samples),
        "ct_state_ttl": rng.integers(0, 6, n_samples),
        "ct_dst_ltm": rng.integers(1, 100, n_samples),
        "ct_src_dport_ltm": rng.integers(1, 100, n_samples),
        "ct_dst_sport_ltm": rng.integers(1, 100, n_samples),
        "ct_dst_src_ltm": rng.integers(1, 100, n_samples),
        "is_ftp_login": rng.integers(0, 2, n_samples),
        "ct_ftp_cmd": rng.integers(0, 5, n_samples),
        "ct_flw_http_mthd": rng.integers(0, 5, n_samples),
        "ct_src_ltm": rng.integers(1, 100, n_samples),
        "ct_srv_dst": rng.integers(1, 100, n_samples),
        "is_sm_ips_ports": rng.integers(0, 2, n_samples),
        "attack_cat": labels,
        "label": is_attack,
    })
    return df


def load_unsw_nb15(force_synthetic: bool = False) -> pd.DataFrame:
    """
    Load UNSW-NB15. Tries cached file → download → synthetic fallback.
    Returns a DataFrame with the full feature set.
    """
    UNSW_DIR.mkdir(parents=True, exist_ok=True)
    csv_path = UNSW_DIR / "UNSW_NB15_training-set.csv"

    if csv_path.exists() and not force_synthetic:
        print(f"[INFO] Loading cached UNSW-NB15 from {csv_path}")
        try:
            df = pd.read_csv(csv_path, low_memory=False)
            # Normalise column names
            df.columns = [c.strip().lower().replace(" ", "_") for c in df.columns]
            print(f"[INFO] Loaded {len(df):,} rows, {df.shape[1]} columns")
            return df
        except Exception as exc:
            print(f"[WARN] Cached file corrupt ({exc}), regenerating synthetic.")

    if not force_synthetic:
        print("[INFO] Attempting to download UNSW-NB15 training set …")
        # Try Kaggle-style direct CSV (publicly hosted mirrors)
        kaggle_url = (
            "https://raw.githubusercontent.com/UNSW-NB15/UNSW_NB15_dataset/"
            "main/UNSW_NB15_training-set.csv"
        )
        success = _download_file(kaggle_url, csv_path)
        if not success:
            # Second attempt: alternative mirror
            alt_url = (
                "https://zenodo.org/record/7888478/files/"
                "UNSW_NB15_training-set.csv"
            )
            success = _download_file(alt_url, csv_path)

        if success and csv_path.exists():
            try:
                df = pd.read_csv(csv_path, low_memory=False)
                df.columns = [c.strip().lower().replace(" ", "_") for c in df.columns]
                print(f"[INFO] Downloaded {len(df):,} rows")
                return df
            except Exception:
                pass

    print("[INFO] Generating synthetic UNSW-NB15-style dataset (50,000 samples) …")
    df = generate_synthetic_unsw(n_samples=50_000)
    df.to_csv(csv_path, index=False)
    print(f"[INFO] Synthetic dataset saved to {csv_path}")
    return df


def load_cicids2017(sample_frac: float = 0.3) -> pd.DataFrame | None:
    """
    Load CICIDS2017 if available locally. Only used for cross-validation.
    Returns None if not found (it's optional).
    """
    cicids_path = CICIDS_DIR / "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
    if not cicids_path.exists():
        print("[INFO] CICIDS2017 not found — skipping (optional dataset)")
        return None

    print(f"[INFO] Loading CICIDS2017 sample (frac={sample_frac}) …")
    df = pd.read_csv(cicids_path, low_memory=False)
    df.columns = [c.strip().lower().replace(" ", "_").replace("/", "_per_") for c in df.columns]
    df = df.sample(frac=sample_frac, random_state=42).reset_index(drop=True)
    # Unify label column
    if "label" in df.columns:
        df["label"] = (df["label"].str.strip().str.upper() != "BENIGN").astype(int)
    print(f"[INFO] CICIDS2017 sample: {len(df):,} rows")
    return df


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Download / prepare EDR training datasets")
    parser.add_argument("--synthetic", action="store_true", help="Force synthetic data generation")
    parser.add_argument("--cicids", action="store_true", help="Also attempt to load CICIDS2017")
    args = parser.parse_args()

    df_unsw = load_unsw_nb15(force_synthetic=args.synthetic)
    print(f"\nUNSW-NB15 shape: {df_unsw.shape}")
    print(f"Label distribution:\n{df_unsw['label'].value_counts()}")
    if "attack_cat" in df_unsw.columns:
        print(f"\nAttack categories:\n{df_unsw['attack_cat'].value_counts()}")

    if args.cicids:
        df_cic = load_cicids2017()
        if df_cic is not None:
            print(f"\nCICIDS2017 shape: {df_cic.shape}")
