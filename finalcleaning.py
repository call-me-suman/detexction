import pandas as pd
import numpy as np

# ===========================
# CONFIG
# ===========================
INPUT_FILE = "mondayMergedOutput.csv"       # <-- CHANGE THIS
OUTPUT_MASTER = "clean_master.csv"
OUTPUT_FLOW = "flow_features_clean.csv"
OUTPUT_PAYLOAD = "payload_features_clean.csv"

# ===========================
# LOAD DATA
# ===========================
df = pd.read_csv(INPUT_FILE)
print("Loaded:", df.shape)

# ===========================
# 1. FIX LABEL COLUMN
# ===========================
if "Label" not in df.columns:
    raise ValueError("❌ Label column missing!")

df["Label"] = df["Label"].astype(int)
df = df[df["Label"].isin([0,1])]  # keep only valid labels

print("Label counts:")
print(df["Label"].value_counts())


# ===========================
# 2. FIX NEGATIVE VALUES
# ===========================
numeric_cols = df.select_dtypes(include=[np.number]).columns.tolist()

# Clip negatives to zero
df[numeric_cols] = df[numeric_cols].clip(lower=0)
print(" Negative values clipped to zero")


# ===========================
# 3. FIX NaN IN METADATA COLUMNS
# ===========================
metadata_cols = ["src_ip","dst_ip","method","host","uri","user_agent","full_url"]

for col in metadata_cols:
    if col in df.columns:
        df[col] = df[col].fillna("")


# ===========================
# 4. CONVERT TIMESTAMP
# ===========================
if "Timestamp" in df.columns:
    df["Timestamp"] = pd.to_datetime(df["Timestamp"], errors="coerce")
    df = df.dropna(subset=["Timestamp"])


# ===========================
# 5. OPTIONAL: Filter only HTTP flows
# (because CICFlowMeter also captures DNS, ARP, random internet packets)
# ===========================
# Keep flows that have payload metadata OR port 80/443
df = df[
    (df["method"] != "") |
    (df["Dst Port"].isin([80,443])) |
    (df["Src Port"].isin([80,443]))
]

print("After filtering HTTP-like flows:", df.shape)


# ===========================
# 6. SAVE CLEAN MASTER DATASET
# ===========================
df.to_csv(OUTPUT_MASTER, index=False)
print(" Saved:", OUTPUT_MASTER)


# ===========================
# 7. FLOW FEATURES ONLY (for Autoencoder)
# ===========================
flow_features = df.drop(columns=[
    "_row_id","src_ip","dst_ip","method","host","uri","user_agent","full_url"
], errors="ignore")

flow_features.to_csv(OUTPUT_FLOW, index=False)
print(" Saved:", OUTPUT_FLOW)


# ===========================
# 8. PAYLOAD FEATURES ONLY (for Bi-LSTM)
# ===========================
payload_df = df[["full_url","uri","host","method","Label"]].copy()
payload_df.to_csv(OUTPUT_PAYLOAD, index=False)
print(" Saved:", OUTPUT_PAYLOAD)

print("\n CLEANING COMPLETE!")
