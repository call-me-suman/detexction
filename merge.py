# "merge and label both "
import pandas as pd
import numpy as np
from datetime import datetime

# Configuration
DATASET_DAY = 'thursday'  # Change to 'monday' or 'thursday'

if DATASET_DAY == 'thursday':
    FLOW_FILE = 'Thursday-WorkingHours.pcap_Flow.csv'
    PAYLOADS_FILE = 'thursdaypayloads.csv'
    OUTPUT_FILE = 'thursdayMergedOutput.csv'
    IS_BENIGN_ONLY = False  # Thursday contains attacks
elif DATASET_DAY == 'monday':
    FLOW_FILE = 'Monday-WorkingHours.pcap_Flow.csv'
    PAYLOADS_FILE = 'mondaypayloads.csv'
    OUTPUT_FILE = 'mondayMergedOutput.csv'
    IS_BENIGN_ONLY = True  # Monday is all benign

TIME_TOLERANCE_SECONDS = 60

print("=" * 80)
print(f"FLOW-PAYLOAD MERGE SCRIPT FOR CICIDS2017 - {DATASET_DAY.upper()}")
print("=" * 80)

# Read CSV files
print("\n[1/7] Loading data...")
flow_df = pd.read_csv(FLOW_FILE)
payloads_df = pd.read_csv(PAYLOADS_FILE)

print(f"  Flow records: {len(flow_df):,}")
print(f"  Payload records: {len(payloads_df):,}")

# Check if Label column exists in flow data
if 'Label' not in flow_df.columns:
    print("\n  ⚠ WARNING: No 'Label' column found in flow data!")
    print("  Column names:", flow_df.columns.tolist())
else:
    print(f"\n  Original label distribution in flow data:")
    print(flow_df['Label'].value_counts())

# Convert timestamps
print("\n[2/7] Processing timestamps...")
flow_df['Timestamp'] = pd.to_datetime(flow_df['Timestamp'], format='%d/%m/%Y %I:%M:%S %p')
flow_df['Timestamp_UTC'] = flow_df['Timestamp'] - pd.Timedelta(hours=5, minutes=30)

payloads_df['Timestamp_UTC'] = pd.to_datetime(payloads_df['timestamp'], unit='s')

print(f"  Flow time range: {flow_df['Timestamp_UTC'].min()} to {flow_df['Timestamp_UTC'].max()}")
print(f"  Duration: {(flow_df['Timestamp_UTC'].max() - flow_df['Timestamp_UTC'].min())}")
print(f"  Payload time range: {payloads_df['Timestamp_UTC'].min()} to {payloads_df['Timestamp_UTC'].max()}")
print(f"  Duration: {(payloads_df['Timestamp_UTC'].max() - payloads_df['Timestamp_UTC'].min())}")

# Check for timestamp overlap
overlap_start = max(flow_df['Timestamp_UTC'].min(), payloads_df['Timestamp_UTC'].min())
overlap_end = min(flow_df['Timestamp_UTC'].max(), payloads_df['Timestamp_UTC'].max())

if overlap_start > overlap_end:
    print("\n  ⚠ WARNING: No timestamp overlap between flows and payloads!")
else:
    print(f"\n  ✓ Overlap window: {overlap_start} to {overlap_end}")
    print(f"  Overlap duration: {overlap_end - overlap_start}")

# Remove duplicates from flow data
print("\n[3/7] Handling duplicates...")
duplicates_before = flow_df.duplicated(subset=['Flow ID'], keep='first').sum()
print(f"  Duplicate Flow IDs found: {duplicates_before:,}")

# Keep first occurrence of each Flow ID
flow_df_dedup = flow_df.drop_duplicates(subset=['Flow ID'], keep='first').copy()
print(f"  After deduplication: {len(flow_df_dedup):,} flows")

# Sort by timestamp
flow_df_dedup = flow_df_dedup.sort_values('Timestamp_UTC').reset_index(drop=True)
payloads_df = payloads_df.sort_values('Timestamp_UTC').reset_index(drop=True)

print("\n[4/7] Analyzing IP pair patterns...")
flow_pairs = flow_df_dedup.groupby(['Src IP', 'Dst IP']).size()
payload_pairs = payloads_df.groupby(['src_ip', 'dst_ip']).size()

print(f"  Unique IP pairs in flows: {len(flow_pairs)}")
print(f"  Unique IP pairs in payloads: {len(payload_pairs)}")

# Find common IP pairs
flow_pair_set = set(flow_pairs.index)
payload_pair_set = set(zip(payloads_df['src_ip'], payloads_df['dst_ip']))
common_pairs = flow_pair_set & payload_pair_set
print(f"  Common IP pairs: {len(common_pairs)}")
print(f"  Match potential: {len(common_pairs)/len(flow_pair_set)*100:.1f}% of flows have matching IPs")

print("\n[5/7] Executing multi-stage merge...")
print("  Stage 1: IP pair + Timestamp (±60 sec)")
print("  Stage 2: IP pair only (closest timestamp)")
print("  Stage 3: Preserve unmatched flows")

merged_rows = []
used_payload_indices = set()
stage1_matches = 0
stage2_matches = 0

# STAGE 1: Match on IP pair + Timestamp
for idx, flow in flow_df_dedup.iterrows():
    if idx % 5000 == 0:
        print(f"    Processing flow {idx:,}/{len(flow_df_dedup):,}...", end='\r')
    
    flow_src = flow['Src IP']
    flow_dst = flow['Dst IP']
    flow_time = flow['Timestamp_UTC']
    
    # Find matching payloads by IP
    matching_payloads = payloads_df[
        (payloads_df['src_ip'] == flow_src) & 
        (payloads_df['dst_ip'] == flow_dst) &
        (~payloads_df.index.isin(used_payload_indices))
    ]
    
    matched = False
    
    if len(matching_payloads) > 0:
        # Calculate time differences
        time_diffs = np.abs((matching_payloads['Timestamp_UTC'] - flow_time).dt.total_seconds())
        
        # Check for match within time window
        if time_diffs.min() <= TIME_TOLERANCE_SECONDS:
            nearest_idx = time_diffs.idxmin()
            payload = payloads_df.loc[nearest_idx]
            
            # Mark as used
            used_payload_indices.add(nearest_idx)
            
            # Merge
            merged_row = flow.to_dict()
            for col in payload.index:
                if col not in ['timestamp', 'src_ip', 'dst_ip', 'Timestamp_UTC']:
                    merged_row[col] = payload[col]
            
            merged_row['match_stage'] = 1
            merged_row['time_diff_seconds'] = time_diffs[nearest_idx]
            merged_rows.append(merged_row)
            stage1_matches += 1
            matched = True
    
    if not matched:
        # Mark for stage 2
        flow_dict = flow.to_dict()
        flow_dict['match_stage'] = 0
        merged_rows.append(flow_dict)

print(f"\n  Stage 1 complete: {stage1_matches:,}/{len(flow_df_dedup):,} flows matched ({stage1_matches/len(flow_df_dedup)*100:.1f}%)")

# STAGE 2: For unmatched flows, find ANY payload with matching IPs
print("\n  Executing Stage 2: Matching by IP pair only...")

stage2_rows = []
for merged_row in merged_rows:
    if merged_row['match_stage'] == 0:  # Unmatched in stage 1
        flow_src = merged_row['Src IP']
        flow_dst = merged_row['Dst IP']
        flow_time = merged_row['Timestamp_UTC']
        
        # Find any unused payload with matching IPs
        matching_payloads = payloads_df[
            (payloads_df['src_ip'] == flow_src) & 
            (payloads_df['dst_ip'] == flow_dst) &
            (~payloads_df.index.isin(used_payload_indices))
        ]
        
        if len(matching_payloads) > 0:
            # Use closest by timestamp
            time_diffs = np.abs((matching_payloads['Timestamp_UTC'] - flow_time).dt.total_seconds())
            nearest_idx = time_diffs.idxmin()
            payload = payloads_df.loc[nearest_idx]
            
            used_payload_indices.add(nearest_idx)
            
            # Merge
            for col in payload.index:
                if col not in ['timestamp', 'src_ip', 'dst_ip', 'Timestamp_UTC']:
                    merged_row[col] = payload[col]
            
            merged_row['match_stage'] = 2
            merged_row['time_diff_seconds'] = time_diffs[nearest_idx]
            stage2_matches += 1
    
    stage2_rows.append(merged_row)

print(f"  Stage 2 complete: {stage2_matches:,} additional flows matched")

# Create final DataFrame
print("\n[6/7] Creating final dataset...")
merged_df = pd.DataFrame(stage2_rows)

# Clean up columns
cols_to_drop = ['timestamp', 'src_ip', 'dst_ip']
for col in cols_to_drop:
    if col in merged_df.columns:
        merged_df = merged_df.drop(col, axis=1)

# Remove duplicate columns
merged_df = merged_df.loc[:, ~merged_df.columns.duplicated()]

# Reorder columns
priority_cols = ['Timestamp', 'Timestamp_UTC', 'Flow ID', 'Src IP', 'Dst IP', 
                 'Src Port', 'Dst Port', 'Protocol', 'Label', 'match_stage']
other_cols = [col for col in merged_df.columns if col not in priority_cols]
final_cols = [col for col in priority_cols if col in merged_df.columns] + other_cols
merged_df = merged_df[final_cols]

print("\n[7/7] Processing labels...")

# Label handling based on dataset
if IS_BENIGN_ONLY:
    print(f"  Dataset: {DATASET_DAY.upper()} - ALL BENIGN traffic")
    # Override all labels to benign
    merged_df['Label'] = 'BENIGN'
    merged_df['Label_Binary'] = 0
else:
    print(f"  Dataset: {DATASET_DAY.upper()} - Contains ATTACKS")
    # Keep original labels from flow data
    if 'Label' in merged_df.columns:
        # Create binary label: 0 for BENIGN, 1 for any attack
        merged_df['Label_Binary'] = merged_df['Label'].apply(
            lambda x: 0 if str(x).upper() == 'BENIGN' else 1
        )
        print(f"\n  ✓ Preserved original attack labels from flow data")
    else:
        print(f"\n  ⚠ WARNING: No Label column found! Setting all to UNKNOWN")
        merged_df['Label'] = 'UNKNOWN'
        merged_df['Label_Binary'] = -1

# Save
merged_df.to_csv(OUTPUT_FILE, index=False)
labeled_output = OUTPUT_FILE.replace('.csv', '_labeled.csv')
merged_df.to_csv(labeled_output, index=False)

print("\n" + "=" * 80)
print("FINAL STATISTICS")
print("=" * 80)
print(f"Total merged records: {len(merged_df):,}")
print(f"  Stage 1 matches (IP + Time): {stage1_matches:,} ({stage1_matches/len(merged_df)*100:.1f}%)")
print(f"  Stage 2 matches (IP only): {stage2_matches:,} ({stage2_matches/len(merged_df)*100:.1f}%)")
print(f"  Unmatched (no payload): {len(merged_df) - stage1_matches - stage2_matches:,}")

if 'method' in merged_df.columns:
    has_payload = merged_df['method'].notna().sum()
    print(f"\nPayload data present: {has_payload:,} ({has_payload/len(merged_df)*100:.1f}%)")
    
    if has_payload > 0:
        print(f"\nHTTP Methods found:")
        method_counts = merged_df['method'].value_counts()
        for method, count in method_counts.items():
            print(f"  {method}: {count:,}")

# Show label distribution
if 'Label' in merged_df.columns:
    print(f"\n" + "=" * 80)
    print("LABEL DISTRIBUTION")
    print("=" * 80)
    label_counts = merged_df['Label'].value_counts()
    for label, count in label_counts.items():
        print(f"  {label}: {count:,} ({count/len(merged_df)*100:.1f}%)")
    
    if 'Label_Binary' in merged_df.columns:
        print(f"\nBinary Classification:")
        binary_counts = merged_df['Label_Binary'].value_counts()
        for label, count in binary_counts.items():
            label_name = "BENIGN" if label == 0 else "ATTACK"
            print(f"  {label_name} ({label}): {count:,} ({count/len(merged_df)*100:.1f}%)")

print(f"\nOutput files:")
print(f"  ✓ {OUTPUT_FILE}")
print(f"  ✓ {labeled_output}")

# Show sample
print("\n" + "=" * 80)
print("SAMPLE MERGED DATA")
print("=" * 80)
sample_cols = ['Timestamp_UTC', 'Src IP', 'Dst IP', 'Label', 'Label_Binary', 'match_stage', 'method', 'uri']
available_cols = [col for col in sample_cols if col in merged_df.columns]
print(merged_df[available_cols].head(10).to_string(index=False, max_colwidth=40))

# Show matching statistics
if 'time_diff_seconds' in merged_df.columns:
    matched = merged_df[merged_df['match_stage'] > 0]
    if len(matched) > 0:
        print(f"\n" + "=" * 80)
        print("TIME MATCHING QUALITY")
        print("=" * 80)
        print(f"Average time difference: {matched['time_diff_seconds'].mean():.1f} seconds")
        print(f"Median time difference: {matched['time_diff_seconds'].median():.1f} seconds")
        print(f"Max time difference: {matched['time_diff_seconds'].max():.1f} seconds")

print("\n" + "=" * 80)
print("DATASET INFORMATION")
print("=" * 80)

if IS_BENIGN_ONLY:
    print(f"""
Dataset: {DATASET_DAY.upper()} (BENIGN ONLY)
- Contains only normal/benign traffic
- Use for: baseline, autoencoder training, normal behavior profiling
- All records labeled as BENIGN (Label_Binary = 0)
""")
else:
    print(f"""
Dataset: {DATASET_DAY.upper()} (CONTAINS ATTACKS)
- Contains both benign and attack traffic
- Original labels preserved from CICFlowMeter output
- Use for: supervised learning, attack detection, classification
- Attack types may include: Web Attack, Infiltration, DoS, etc.
""")

print("\n✓ Merge and labeling complete!")