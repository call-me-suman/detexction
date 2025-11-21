import pandas as pd
import numpy as np
import re

# -----------------------------
# Load dataset
# -----------------------------
FILE = "labeled_dataset.csv"  # CHANGE THIS
df = pd.read_csv(FILE)

print("\n===== BASIC INFO =====")
print(df.info())
print(df.head())

# -----------------------------
# CHECK 1: Required Columns
# -----------------------------
required_cols = [
    "Flow ID","Src IP","Src Port","Dst IP","Dst Port","Protocol","Timestamp",
    "Flow Duration","Tot Fwd Pkts","Tot Bwd Pkts","TotLen Fwd Pkts","TotLen Bwd Pkts",
    "Fwd Pkt Len Max","Fwd Pkt Len Min","Fwd Pkt Len Mean","Fwd Pkt Len Std",
    "Bwd Pkt Len Max","Bwd Pkt Len Min","Bwd Pkt Len Mean","Bwd Pkt Len Std",
    "Flow Byts/s","Flow Pkts/s","Flow IAT Mean","Flow IAT Std","Flow IAT Max",
    "Flow IAT Min","Fwd IAT Tot","Fwd IAT Mean","Fwd IAT Std","Fwd IAT Max",
    "Fwd IAT Min","Bwd IAT Tot","Bwd IAT Mean","Bwd IAT Std","Bwd IAT Max",
    "Bwd IAT Min","Fwd PSH Flags","Bwd PSH Flags","Fwd URG Flags","Bwd URG Flags",
    "Fwd Header Len","Bwd Header Len","Fwd Pkts/s","Bwd Pkts/s","Pkt Len Min",
    "Pkt Len Max","Pkt Len Mean","Pkt Len Std","Pkt Len Var","FIN Flag Cnt",
    "SYN Flag Cnt","RST Flag Cnt","PSH Flag Cnt","ACK Flag Cnt","URG Flag Cnt",
    "CWE Flag Count","ECE Flag Cnt","Down/Up Ratio","Pkt Size Avg","Fwd Seg Size Avg",
    "Bwd Seg Size Avg","Fwd Byts/b Avg","Fwd Pkts/b Avg","Fwd Blk Rate Avg",
    "Bwd Byts/b Avg","Bwd Pkts/b Avg","Bwd Blk Rate Avg","Subflow Fwd Pkts",
    "Subflow Fwd Byts","Subflow Bwd Pkts","Subflow Bwd Byts","Init Fwd Win Byts",
    "Init Bwd Win Byts","Fwd Act Data Pkts","Fwd Seg Size Min","Active Mean",
    "Active Std","Active Max","Active Min","Idle Mean","Idle Std","Idle Max",
    "Idle Min","Label"
]

metadata_cols = [
    "_row_id","src_ip","dst_ip","method","host","uri","user_agent","full_url"
]

print("\n===== CHECK 1: Missing Required Columns =====")
missing = [c for c in required_cols if c not in df.columns]
extra = [c for c in df.columns if c not in required_cols + metadata_cols]

print("Missing required columns:", missing)
print("Extra/unexpected columns:", extra)

# -----------------------------
# CHECK 2: Missing values
# -----------------------------
print("\n===== CHECK 2: Missing Values =====")
print(df.isna().sum())

# -----------------------------
# CHECK 3: Duplicate rows
# -----------------------------
print("\n===== CHECK 3: Duplicates =====")
print("Duplicate rows:", df.duplicated().sum())

# -----------------------------
# CHECK 4: Label integrity
# -----------------------------
print("\n===== CHECK 4: Label Check =====")
if "Label" not in df.columns:
    print("❌ ERROR: Label column missing")
else:
    print(df["Label"].value_counts())

    invalid_labels = df[~df["Label"].isin([0,1])]
    print("Invalid label rows:", len(invalid_labels))

# -----------------------------
# CHECK 5: IP validation
# -----------------------------
def valid_ip(ip):
    try:
        return bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", str(ip)))
    except:
        return False

print("\n===== CHECK 5: IP validation =====")
bad_src = df[~df["Src IP"].apply(valid_ip)]
bad_dst = df[~df["Dst IP"].apply(valid_ip)]

print("Invalid Src IPs:", len(bad_src))
print("Invalid Dst IPs:", len(bad_dst))

# -----------------------------
# CHECK 6: Method / URI / URL
# -----------------------------
print("\n===== CHECK 6: URL Components =====")

if "method" in df.columns:
    print("HTTP methods:", df["method"].value_counts())

if "uri" in df.columns:
    empty_uri = df[df["uri"].isna()]
    print("Empty URI rows:", len(empty_uri))

if "full_url" in df.columns:
    empty_fullurl = df[df["full_url"].isna()]
    print("Empty full_url rows:", len(empty_fullurl))

# -----------------------------
# CHECK 7: Numeric sanity checks
# -----------------------------
numeric_issues = df[(df.select_dtypes(include=[np.number]) < 0).any(axis=1)]
print("\n===== CHECK 7: Negative Numeric Values =====")
print("Rows with negative numeric values:", len(numeric_issues))

# -----------------------------
# DONE
# -----------------------------
print("\n=== DATASET CHECK COMPLETE ===")
