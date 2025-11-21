import pandas as pd
import numpy as np
from datetime import datetime

# Read the CSV files
flow_df = pd.read_csv('flow.csv')
payloads_df = pd.read_csv('payloads.csv')

# Create unique row IDs to preserve all rows
flow_df['_row_id'] = range(len(flow_df))

print("=== INITIAL DATA ===")
print(f"Flow rows: {len(flow_df)}, Unique Flow IDs: {flow_df['Flow ID'].nunique()}")
print(f"Payload rows: {len(payloads_df)}")

# Convert timestamps
flow_df['Timestamp'] = pd.to_datetime(flow_df['Timestamp'], format='%d/%m/%Y %I:%M:%S %p')
flow_df['Timestamp'] = flow_df['Timestamp'] - pd.Timedelta(hours=5, minutes=30)  # IST to UTC

payloads_df['Timestamp'] = pd.to_datetime(payloads_df['timestamp'], unit='s')

print(f"\nFlow time range: {flow_df['Timestamp'].min()} to {flow_df['Timestamp'].max()}")
print(f"Payload time range: {payloads_df['Timestamp'].min()} to {payloads_df['Timestamp'].max()}")

# Sort by timestamp for merge_asof
flow_df_sorted = flow_df.sort_values('Timestamp').reset_index(drop=True)
payloads_df_sorted = payloads_df.sort_values('Timestamp').reset_index(drop=True)

print("\n=== STRATEGY ===")
print("1. First attempt: Match on Src IP, Dst IP, AND Timestamp (within 60s tolerance)")
print("2. For unmatched flows: Match on Src IP and Dst IP only")
print("3. Preserve all flow records\n")

merged_rows = []
matched_payload_indices = set()

# STEP 1: Try matching on both IPs + timestamp (nearest within 60 seconds)
print("=== STEP 1: Matching on IP + Timestamp ===")

for flow_idx, flow_row in flow_df_sorted.iterrows():
    flow_src = flow_row['Src IP']
    flow_dst = flow_row['Dst IP']
    flow_time = flow_row['Timestamp']
    
    # Find payloads with matching source AND destination IPs
    matching_payloads = payloads_df_sorted[
        (payloads_df_sorted['src_ip'] == flow_src) & 
        (payloads_df_sorted['dst_ip'] == flow_dst)
    ]
    
    matched = False
    
    if len(matching_payloads) > 0:
        # Find nearest by timestamp (within 60 seconds)
        time_diffs = np.abs((matching_payloads['Timestamp'] - flow_time).dt.total_seconds())
        nearest_idx = time_diffs.idxmin()
        
        if time_diffs.iloc[0] if len(time_diffs) > 0 else float('inf') <= 60:
            payload_row = payloads_df_sorted.loc[nearest_idx].to_dict()
            matched_payload_indices.add(nearest_idx)
            
            # Merge flow and payload
            merged_row = {**flow_row.to_dict(), **payload_row}
            merged_rows.append(merged_row)
            matched = True
    
    # If no timestamp match found, store flow for step 2
    if not matched:
        merged_row = flow_row.to_dict()
        merged_row['_no_timestamp_match'] = True
        merged_rows.append(merged_row)

step1_matches = len([r for r in merged_rows if '_no_timestamp_match' not in r])
print(f"Matched in Step 1 (IP + Timestamp): {step1_matches}/{len(flow_df)}")

# STEP 2: For unmatched flows, try matching on both IPs only
print("\n=== STEP 2: Matching unmatched flows on IP pair only ===")

step2_matches = 0
final_rows = []

for merged_row in merged_rows:
    if merged_row.get('_no_timestamp_match'):
        # This flow didn't match in step 1
        flow_src = merged_row['Src IP']
        flow_dst = merged_row['Dst IP']
        
        # Find payloads with matching both IPs (that haven't been used yet)
        available_payloads = payloads_df_sorted[
            (payloads_df_sorted['src_ip'] == flow_src) & 
            (payloads_df_sorted['dst_ip'] == flow_dst)
        ]
        
        if len(available_payloads) > 0:
            # Use first matching payload
            payload_row = available_payloads.iloc[0].to_dict()
            matched_payload_indices.add(available_payloads.index[0])
            
            # Merge flow and payload
            full_merged = {**merged_row, **payload_row}
            full_merged.pop('_no_timestamp_match', None)
            final_rows.append(full_merged)
            step2_matches += 1
        else:
            # No matching payload at all
            merged_row.pop('_no_timestamp_match', None)
            final_rows.append(merged_row)
    else:
        # Already matched in step 1
        final_rows.append(merged_row)

print(f"Matched in Step 2 (IP pair only): {step2_matches}/{len([r for r in merged_rows if r.get('_no_timestamp_match')])}")

merged_df = pd.DataFrame(final_rows)

# Clean up columns
merged_df = merged_df.drop('_row_id', axis=1, errors='ignore')
merged_df = merged_df.drop('timestamp', axis=1, errors='ignore')

# Remove duplicate columns
merged_df = merged_df.loc[:, ~merged_df.columns.duplicated()]

merged_df.to_csv('merged_output.csv', index=False)

print(f"\n=== FINAL RESULTS ===")
print(f"Original flow records: {len(flow_df)}")
print(f"Original payload records: {len(payloads_df)}")
print(f"Total merged records: {len(merged_df)}")
print(f"  Matched on IP + Timestamp: {step1_matches}")
print(f"   Matched on IP pair only: {step2_matches}")
print(f"   Unmatched (flow only): {len(merged_df) - step1_matches - step2_matches}")

if 'method' in merged_df.columns:
    print(f"\nPayload data present: {merged_df['method'].notna().sum()} records")
    print(f"Payload data missing: {merged_df['method'].isna().sum()} records")

print(f"\nOutput saved to: merged_output.csv")
print("\nSample of merged data:")
print(merged_df[['Timestamp', 'Src IP', 'Dst IP', 'src_ip', 'dst_ip', 'method']].head(10))