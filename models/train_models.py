"""
CyberIDS — Combined CICIDS2017 + CSE-CIC-IDS2018 Training Pipeline
===================================================================
Trains on ALL data from BOTH datasets for maximum accuracy.
Uses chunked reading to manage memory on any machine.

Features: 20 flow features matching network_analyzer.py
Classes:  5 (DoS/DDoS=0, PortScan=1, BruteForce=2, Malware=3, Normal=4)

Datasets:
  - archive/     → CICIDS2017 (8 CSV files, ~884 MB)
  - archive 1/   → CSE-CIC-IDS2018 (10 CSV files, ~6.9 GB)
"""

import sys, io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
import xgboost as xgb
import joblib
import os, gc, glob, warnings, time
warnings.filterwarnings('ignore')

# ============================================================
# 20 Flow Features — MUST match network_analyzer.py
# ============================================================
# FIX #5 — Replaced random src_port with 3 engineered behavioural ratio features.
# These ratios capture TCP handshake anomalies (SYN floods, RST scans, ACK floods)
# and are stable across training and live capture — no distribution mismatch.
FLOW_FEATURES = [
    'bidirectional_duration_ms',
    'bidirectional_packets',
    'bidirectional_bytes',
    'src2dst_bytes',
    'dst2src_bytes',
    'bidirectional_mean_ps',
    'bidirectional_stddev_ps',
    'bidirectional_max_ps',
    'bidirectional_min_ps',
    'bidirectional_mean_piat_ms',
    'bidirectional_stddev_piat_ms',
    'bidirectional_syn_packets',
    'bidirectional_rst_packets',
    'bidirectional_fin_packets',
    'bidirectional_psh_packets',
    'bidirectional_ack_packets',
    'syn_ratio',       # FIX #5: replaces src_port (was random noise)
    'dst_port',
    'protocol',
    'bytes_ratio',
]

ATTACK_NAMES = ['DoS/DDoS', 'Port Scan', 'Brute Force', 'Malware', 'Normal']

# ============================================================
# Label Mapping — CICIDS2017 + CSE-CIC-IDS2018 Combined
# ============================================================
CICIDS_LABEL_MAP = {
    # ===== CICIDS2017 Labels =====
    'BENIGN': 4,
    'DoS Hulk': 0, 'DoS GoldenEye': 0, 'DoS slowloris': 0,
    'DoS Slowhttptest': 0, 'DDoS': 0,
    'PortScan': 1,
    'FTP-Patator': 2, 'SSH-Patator': 2,
    'Web Attack \u2013 Brute Force': 2, 'Web Attack – Brute Force': 2,
    'Bot': 3, 'Infiltration': 3, 'Heartbleed': 3,
    'Web Attack \u2013 XSS': 3, 'Web Attack – XSS': 3,
    'Web Attack \u2013 Sql Injection': 3, 'Web Attack – Sql Injection': 3,

    # ===== CSE-CIC-IDS2018 Labels =====
    'Benign': 4,
    # DoS/DDoS (class 0)
    'DoS attacks-Hulk': 0, 'DoS attacks-GoldenEye': 0,
    'DoS attacks-Slowloris': 0, 'DoS attacks-SlowHTTPTest': 0,
    'DDoS attacks-LOIC-HTTP': 0, 'DDoS-LOIC-HTTP': 0,
    'DDoS attacks-LOIC-UDP': 0, 'DDoS-LOIC-UDP': 0, 'DDOS-LOIC-UDP': 0,
    'DDoS-HOIC': 0, 'DDOS-HOIC': 0, 'DDoS attacks-HOIC': 0,
    # Brute Force (class 2)
    'FTP-BruteForce': 2, 'SSH-Bruteforce': 2, 'SSH-BruteForce': 2,
    'Brute Force -Web': 2, 'Brute Force-Web': 2,
    # Malware/Advanced (class 3)
    'Brute Force -XSS': 3, 'Brute Force-XSS': 3,
    'SQL Injection': 3, 'Sql Injection': 3,
    'Infilteration': 3,   # Note: IDS2018 has typo "Infilteration"
}

# ============================================================
# Column Name Aliases — Map IDS2018 names → IDS2017 names
# ============================================================
COLUMN_ALIASES = {
    'Dst Port': 'Destination Port',
    'Tot Fwd Pkts': 'Total Fwd Packets',
    'Tot Bwd Pkts': 'Total Backward Packets',
    'TotLen Fwd Pkts': 'Total Length of Fwd Packets',
    'TotLen Bwd Pkts': 'Total Length of Bwd Packets',
    'Pkt Len Mean': 'Packet Length Mean',
    'Pkt Len Std': 'Packet Length Std',
    'Pkt Len Max': 'Max Packet Length',
    'Pkt Len Min': 'Min Packet Length',
    'Pkt Size Avg': 'Average Packet Size',
    'SYN Flag Cnt': 'SYN Flag Count',
    'RST Flag Cnt': 'RST Flag Count',
    'FIN Flag Cnt': 'FIN Flag Count',
    'PSH Flag Cnt': 'PSH Flag Count',
    'ACK Flag Cnt': 'ACK Flag Count',
}

# Columns to read from CSV (both naming conventions)
NEEDED_COLUMNS = {
    # CICIDS2017 names
    'Destination Port', 'Flow Duration',
    'Total Fwd Packets', 'Total Backward Packets',
    'Total Length of Fwd Packets', 'Total Length of Bwd Packets',
    'Packet Length Mean', 'Packet Length Std',
    'Max Packet Length', 'Min Packet Length',
    'Average Packet Size',
    'Flow IAT Mean', 'Flow IAT Std',
    'SYN Flag Count', 'RST Flag Count', 'FIN Flag Count',
    'PSH Flag Count', 'ACK Flag Count',
    'Protocol', 'Label',
    # CSE-CIC-IDS2018 additional names
    'Dst Port', 'Tot Fwd Pkts', 'Tot Bwd Pkts',
    'TotLen Fwd Pkts', 'TotLen Bwd Pkts',
    'Pkt Len Mean', 'Pkt Len Std',
    'Pkt Len Max', 'Pkt Len Min',
    'Pkt Size Avg',
    'SYN Flag Cnt', 'RST Flag Cnt', 'FIN Flag Cnt',
    'PSH Flag Cnt', 'ACK Flag Cnt',
}


# ============================================================
# Map one DataFrame chunk → 20 flow features
# ============================================================
def map_chunk(df):
    """Map raw CICIDS2017 or IDS2018 chunk to 20 flow features + label."""
    df.columns = df.columns.str.strip()

    # Normalize IDS2018 column names to IDS2017 equivalents
    df.rename(columns=COLUMN_ALIASES, inplace=True)

    if 'Destination Port' in df.columns:
        df['Destination Port'] = pd.to_numeric(df['Destination Port'], errors='coerce').fillna(0)

    if 'Protocol' in df.columns:
        df['Protocol'] = pd.to_numeric(df['Protocol'], errors='coerce').fillna(6)

    # Remove invalid rows
    numeric_cols = df.select_dtypes(include=[np.number]).columns
    df = df.replace([np.inf, -np.inf], np.nan).dropna(subset=numeric_cols)
    if len(df) == 0:
        return None

    m = pd.DataFrame(index=df.index)

    fwd_b = pd.to_numeric(df.get('Total Length of Fwd Packets', pd.Series(0, index=df.index)), errors='coerce').fillna(0)
    bwd_b = pd.to_numeric(df.get('Total Length of Bwd Packets', pd.Series(0, index=df.index)), errors='coerce').fillna(0)
    fwd_p = pd.to_numeric(df.get('Total Fwd Packets', pd.Series(1, index=df.index)), errors='coerce').fillna(1)
    bwd_p = pd.to_numeric(df.get('Total Backward Packets', pd.Series(0, index=df.index)), errors='coerce').fillna(0)

    m['bidirectional_duration_ms'] = (pd.to_numeric(df.get('Flow Duration', pd.Series(0, index=df.index)), errors='coerce').fillna(0) / 1000.0).clip(0, 600000).astype(np.float32)
    m['bidirectional_packets'] = (fwd_p + bwd_p).clip(1, 100000).astype(np.int32)
    m['bidirectional_bytes'] = (fwd_b + bwd_b).clip(0, 50000000).astype(np.float32)
    m['src2dst_bytes'] = fwd_b.clip(0, 50000000).astype(np.float32)
    m['dst2src_bytes'] = bwd_b.clip(0, 50000000).astype(np.float32)

    if 'Packet Length Mean' in df.columns:
        m['bidirectional_mean_ps'] = pd.to_numeric(df['Packet Length Mean'], errors='coerce').fillna(0).clip(0, 65535).astype(np.float32)
    elif 'Average Packet Size' in df.columns:
        m['bidirectional_mean_ps'] = pd.to_numeric(df['Average Packet Size'], errors='coerce').fillna(0).clip(0, 65535).astype(np.float32)
    else:
        m['bidirectional_mean_ps'] = (m['bidirectional_bytes'] / m['bidirectional_packets']).fillna(0).astype(np.float32)

    m['bidirectional_stddev_ps'] = pd.to_numeric(df.get('Packet Length Std', pd.Series(0, index=df.index)), errors='coerce').fillna(0).clip(0, 65535).astype(np.float32)
    m['bidirectional_max_ps'] = pd.to_numeric(df.get('Max Packet Length', pd.Series(0, index=df.index)), errors='coerce').fillna(0).clip(0, 65535).astype(np.float32)
    m['bidirectional_min_ps'] = pd.to_numeric(df.get('Min Packet Length', pd.Series(0, index=df.index)), errors='coerce').fillna(0).clip(0, 65535).astype(np.float32)

    m['bidirectional_mean_piat_ms'] = (pd.to_numeric(df.get('Flow IAT Mean', pd.Series(0, index=df.index)), errors='coerce').fillna(0) / 1000.0).clip(0, 600000).astype(np.float32)
    m['bidirectional_stddev_piat_ms'] = (pd.to_numeric(df.get('Flow IAT Std', pd.Series(0, index=df.index)), errors='coerce').fillna(0) / 1000.0).clip(0, 600000).astype(np.float32)

    for flag_col, feat in [('SYN Flag Count', 'bidirectional_syn_packets'),
                           ('RST Flag Count', 'bidirectional_rst_packets'),
                           ('FIN Flag Count', 'bidirectional_fin_packets'),
                           ('PSH Flag Count', 'bidirectional_psh_packets'),
                           ('ACK Flag Count', 'bidirectional_ack_packets')]:
        m[feat] = pd.to_numeric(df.get(flag_col, pd.Series(0, index=df.index)), errors='coerce').fillna(0).clip(0, 10000).astype(np.int16)

    # FIX #5 — syn_ratio replaces the random src_port that was adding noise.
    # syn_ratio = SYN packets / total packets (0.0 to 1.0)
    # High syn_ratio  → SYN flood / port scan indicator
    # Near-zero ratio → normal established connections
    safe_pkts = m['bidirectional_packets'].clip(lower=1)
    m['syn_ratio'] = (m['bidirectional_syn_packets'] / safe_pkts).clip(0, 1).astype(np.float32)

    m['dst_port'] = pd.to_numeric(df.get('Destination Port', pd.Series(0, index=df.index)), errors='coerce').fillna(0).clip(0, 65535).astype(np.int32)
    m['protocol'] = pd.to_numeric(df.get('Protocol', pd.Series(6, index=df.index)), errors='coerce').fillna(6).astype(np.int8)
    m['bytes_ratio'] = (m['src2dst_bytes'] / m['dst2src_bytes'].clip(lower=1)).clip(0, 9999).astype(np.float32)

    if 'Label' in df.columns:
        m['label'] = df['Label'].str.strip().map(CICIDS_LABEL_MAP)
        m = m.dropna(subset=['label'])
        m['label'] = m['label'].astype(np.int8)

    return m.dropna().reset_index(drop=True)


# ============================================================
# Load ALL data from multiple directories (chunked)
# ============================================================
def load_all_data(data_dirs):
    """Load ALL data from CICIDS2017 + IDS2018 using chunked reading."""
    print("\n" + "=" * 60)
    print("  Loading FULL Combined Dataset")
    print("  CICIDS2017 + CSE-CIC-IDS2018")
    print("=" * 60)

    csv_files = []
    for d in data_dirs:
        if os.path.exists(d):
            found = sorted(glob.glob(os.path.join(d, '*.csv')))
            csv_files.extend(found)
            print(f"  [{os.path.basename(d)}] Found {len(found)} CSV files")
        else:
            print(f"  [{os.path.basename(d)}] Directory not found, skipping")

    if not csv_files:
        print(f"  [ERROR] No CSV files found!")
        sys.exit(1)

    print(f"\n  Total CSV files to process: {len(csv_files)}\n")

    all_normals = []
    all_attacks = []
    total_raw = 0
    start_time = time.time()

    for file_idx, f in enumerate(csv_files):
        fname = os.path.basename(f).replace('.pcap_ISCX.csv', '').replace('.csv', '')
        dataset = os.path.basename(os.path.dirname(f))
        try:
            chunks = pd.read_csv(
                f, encoding='utf-8', low_memory=True,
                usecols=lambda c: c.strip() in NEEDED_COLUMNS,
                chunksize=30000,
            )
            file_attacks = 0
            file_normals = 0
            file_raw = 0
            file_labels = {}

            for chunk in chunks:
                file_raw += len(chunk)
                mapped = map_chunk(chunk)
                del chunk

                if mapped is None or len(mapped) == 0:
                    continue

                atk = mapped[mapped['label'] != 4]
                nrm = mapped[mapped['label'] == 4]

                if len(atk) > 0:
                    all_attacks.append(atk)
                    file_attacks += len(atk)
                    # Track per-label counts
                    for lbl in atk['label'].unique():
                        name = ATTACK_NAMES[int(lbl)]
                        file_labels[name] = file_labels.get(name, 0) + int((atk['label'] == lbl).sum())
                if len(nrm) > 0:
                    all_normals.append(nrm)
                    file_normals += len(nrm)

                del mapped, atk, nrm
                gc.collect()

            total_raw += file_raw
            elapsed = time.time() - start_time
            label_str = ', '.join([f"{k}:{v:,}" for k, v in file_labels.items()]) if file_labels else 'none'
            print(f"  [{file_idx+1}/{len(csv_files)}] [{dataset}] {fname}")
            print(f"        {file_raw:,} rows -> attacks:{file_attacks:,} normal:{file_normals:,} ({elapsed:.0f}s)")
            if file_labels:
                print(f"        Types: {label_str}")

        except Exception as e:
            print(f"  [!!] [{dataset}] {fname}: {e}")
            gc.collect()

    # Concatenate
    print(f"\n  Total raw rows processed: {total_raw:,}")
    print("  Concatenating attacks...")
    attacks_df = pd.concat(all_attacks, ignore_index=True) if all_attacks else pd.DataFrame()
    del all_attacks
    gc.collect()

    print("  Concatenating normals...")
    normals_df = pd.concat(all_normals, ignore_index=True) if all_normals else pd.DataFrame()
    del all_normals
    gc.collect()

    print(f"\n  Total attacks: {len(attacks_df):,}")
    print(f"  Total normals: {len(normals_df):,}")
    print(f"  Total usable:  {len(attacks_df) + len(normals_df):,}")

    # Show attack breakdown
    if len(attacks_df) > 0:
        print("\n  Attack breakdown by class:")
        print("  " + "-" * 40)
        for label_id in sorted(attacks_df['label'].unique()):
            count = (attacks_df['label'] == label_id).sum()
            name = ATTACK_NAMES[int(label_id)]
            print(f"    [{label_id}] {name:20s}: {count:>10,}")

    total_elapsed = time.time() - start_time
    print(f"\n  Data loading completed in {total_elapsed/60:.1f} minutes")

    return normals_df, attacks_df


# ============================================================
# Balance classes for training
# ============================================================
def balance_and_combine(normals_df, attacks_df, max_normal=200000, max_per_attack=100000, min_per_attack=3000):
    """
    Balance the combined dataset:
    - Normal: sample down to max_normal
    - Attacks: keep all up to max_per_attack, oversample rare classes to min_per_attack
    Phase-2 Fix D — Per-class minimum overrides. Malware is rare in CICIDS (~3K rows)
    but has high real-world impact. Raising it to 50K with augmentation boosts recall.
    """
    # Per-class minimum overrides (higher priority than global min_per_attack)
    # label_id: minimum samples needed
    PER_CLASS_MIN = {
        3: 50000,   # Malware: rare but critical — force 50K samples
        2: 20000,   # Brute Force: ensure adequate representation
    }
    print("\n" + "=" * 60)
    print("  Balancing Classes for Training")
    print("=" * 60)

    parts = []

    # Normal class
    n_orig = len(normals_df)
    if n_orig > max_normal:
        normals_df = normals_df.sample(n=max_normal, random_state=42)
        print(f"  [v] Normal              : {n_orig:>10,} -> {max_normal:,} (sampled)")
    else:
        print(f"  [=] Normal              : {n_orig:>10,}")
    normals_df = normals_df.copy()
    normals_df['label'] = np.int8(4)
    parts.append(normals_df)
    del normals_df
    gc.collect()

    # Attack classes
    for label_id in sorted(attacks_df['label'].unique()):
        cls = attacks_df[attacks_df['label'] == label_id].copy()
        name = ATTACK_NAMES[int(label_id)]
        orig = len(cls)

        # Phase-2: Use per-class minimum if defined, else global min_per_attack
        effective_min = PER_CLASS_MIN.get(int(label_id), min_per_attack)

        if orig > max_per_attack:
            cls = cls.sample(n=max_per_attack, random_state=42)
            print(f"  [v] {name:20s}: {orig:>10,} -> {max_per_attack:,}")
        elif orig < effective_min:
            reps = (effective_min // orig) + 1
            cls = pd.concat([cls] * reps, ignore_index=True).head(effective_min)
            for col in FLOW_FEATURES:
                if col not in ('src_port', 'dst_port', 'protocol') and col in cls.columns:
                    std = cls[col].std()
                    if std > 0:
                        cls[col] = cls[col] + np.random.normal(0, std * 0.02, len(cls)).astype(np.float32)
            print(f"  [^] {name:20s}: {orig:>10,} -> {len(cls):,} (min={effective_min:,})")
        else:
            print(f"  [=] {name:20s}: {orig:>10,}")

        parts.append(cls)

    del attacks_df
    gc.collect()

    combined = pd.concat(parts, ignore_index=True).sample(frac=1, random_state=42).reset_index(drop=True)
    del parts
    gc.collect()

    print(f"\n  Total training samples: {len(combined):,}")
    return combined


# ============================================================
# Training: Isolation Forest
# ============================================================
def train_isolation_forest(normal_data, max_train=100000):
    """Train Isolation Forest on BENIGN traffic."""
    print("\n" + "=" * 60)
    print("  Training Isolation Forest (Anomaly Detector)")
    print("=" * 60)

    if len(normal_data) > max_train:
        X_data = normal_data.sample(n=max_train, random_state=42)
    else:
        X_data = normal_data

    X = X_data[FLOW_FEATURES].values.astype(np.float32)
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    model = IsolationForest(
        n_estimators=500,
        contamination=0.001,
        max_samples=min(20000, len(X)),
        max_features=0.8,
        random_state=42,
        n_jobs=-1,
    )

    print(f"  Training on {len(X):,} normal samples...")
    print(f"  contamination=0.001 (expect <0.1% false positive)")
    model.fit(X_scaled)

    acc = (model.predict(X_scaled) == 1).mean() * 100
    print(f"  Normal acceptance rate: {acc:.1f}%")
    return model, scaler


# ============================================================
# Training: XGBoost
# ============================================================
def train_xgboost(data):
    """Train XGBoost 5-class classifier."""
    print("\n" + "=" * 60)
    print("  Training XGBoost (5-class)")
    print("=" * 60)

    X = data[FLOW_FEATURES].values.astype(np.float32)
    y = data['label'].values.astype(np.int32)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    print(f"  Train: {len(X_train):,} | Test: {len(X_test):,}")

    # Class weights
    unique_labels, counts = np.unique(y_train, return_counts=True)
    sample_weights = np.ones(len(y_train), dtype=np.float32)
    for lbl, cnt in zip(unique_labels, counts):
        sample_weights[y_train == lbl] = len(y_train) / (len(unique_labels) * cnt)

    model = xgb.XGBClassifier(
        n_estimators=500,
        max_depth=10,
        learning_rate=0.05,
        subsample=0.8,
        colsample_bytree=0.8,
        min_child_weight=3,
        gamma=0.1,
        reg_alpha=0.1,
        reg_lambda=1.0,
        random_state=42,
        use_label_encoder=False,
        eval_metric='mlogloss',
        n_jobs=-1,
        verbosity=0,
    )

    print("  Training...")
    model.fit(X_train, y_train, sample_weight=sample_weights,
              eval_set=[(X_test, y_test)], verbose=False)

    accuracy = model.score(X_test, y_test) * 100
    print(f"\n  *** Overall accuracy: {accuracy:.2f}% ***")

    y_pred = model.predict(X_test)
    print("\n  Per-class:")
    print("  " + "-" * 55)
    for i, name in enumerate(ATTACK_NAMES):
        mask = y_test == i
        if mask.sum() > 0:
            acc = (y_pred[mask] == y_test[mask]).mean() * 100
            sym = "[OK]" if acc >= 95 else "[!!]" if acc >= 85 else "[XX]"
            print(f"  {sym} {name:20s}: {acc:6.1f}%  ({mask.sum():,} samples)")

    present = sorted(np.unique(np.concatenate([y_test, y_pred])))
    names = [ATTACK_NAMES[i] for i in present]
    report = classification_report(y_test, y_pred, labels=present, target_names=names, digits=3)
    print(f"\n  Classification Report:")
    for line in report.split('\n'):
        print(f"  {line}")

    importances = sorted(zip(FLOW_FEATURES, model.feature_importances_), key=lambda x: -x[1])
    print(f"\n  Feature Importance (Top 10):")
    for feat, imp in importances[:10]:
        bar = "#" * int(imp * 50)
        print(f"     {feat:35s}: {imp:.3f} {bar}")

    return model


# ============================================================
# Main
# ============================================================
def main():
    print("\n" + "=" * 60)
    print("  CyberIDS - COMBINED DATASET Training")
    print("  CICIDS2017 + CSE-CIC-IDS2018")
    print("  20 Features | 5 Classes | Full Data")
    print("=" * 60)

    models_dir = os.path.dirname(os.path.abspath(__file__))
    project_dir = os.path.dirname(models_dir)

    # Both dataset directories
    data_dirs = [
        os.path.join(project_dir, 'archive'),       # CICIDS2017   (~884 MB,  8 CSV files)
        os.path.join(project_dir, 'archive (1)'),   # CSE-CIC-IDS2018 (~6.9 GB, 10 CSV files)
    ]

    found_any = False
    for d in data_dirs:
        if os.path.exists(d):
            found_any = True
        else:
            print(f"  [WARN] Directory not found: {d}")

    if not found_any:
        print(f"\n  [ERROR] No dataset directories found!")
        sys.exit(1)

    # Delete old models to avoid interference
    print("\n  Deleting old models...")
    for old_model in ['isolation_forest.pkl', 'xgboost_model.pkl', 'scaler.pkl']:
        old_path = os.path.join(models_dir, old_model)
        if os.path.exists(old_path):
            os.remove(old_path)
            print(f"    [DELETED] {old_model}")

    # Step 1: Load ALL data from both datasets
    normals_df, attacks_df = load_all_data(data_dirs)

    # Step 2: Balance with increased limits for combined dataset
    # FIX #6 — Raised min_per_attack to 3000 for better rare-class coverage
    combined = balance_and_combine(normals_df, attacks_df,
                                    max_normal=200000,
                                    max_per_attack=100000,
                                    min_per_attack=3000)

    # Step 3: Train Isolation Forest on normal data
    normal_for_if = combined[combined['label'] == 4].copy()
    print(f"\n  Normal samples for IF: {len(normal_for_if):,}")
    iso_model, scaler = train_isolation_forest(normal_for_if, max_train=100000)
    del normal_for_if
    gc.collect()

    # Step 4: Train XGBoost on all balanced data
    xgb_model = train_xgboost(combined)
    del combined
    gc.collect()

    # Step 5: Save new models
    print("\n" + "=" * 60)
    print("  Saving NEW models...")
    iso_path = os.path.join(models_dir, 'isolation_forest.pkl')
    xgb_path = os.path.join(models_dir, 'xgboost_model.pkl')
    scaler_path = os.path.join(models_dir, 'scaler.pkl')

    joblib.dump(iso_model, iso_path)
    joblib.dump(xgb_model, xgb_path)
    joblib.dump(scaler, scaler_path)

    print(f"  [OK] isolation_forest.pkl  ({os.path.getsize(iso_path)/1024:.0f} KB)")
    print(f"  [OK] xgboost_model.pkl     ({os.path.getsize(xgb_path)/1024:.0f} KB)")
    print(f"  [OK] scaler.pkl            ({os.path.getsize(scaler_path)/1024:.0f} KB)")

    print("\n" + "=" * 60)
    print("  DONE! Models trained on CICIDS2017 + CSE-CIC-IDS2018")
    print("  Restart Flask to use new models.")
    print("=" * 60 + "\n")


if __name__ == '__main__':
    main()
