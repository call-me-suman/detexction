#!/usr/bin/env python3
"""
Enhanced Payload Extractor for DVWA/Custom Traffic
Captures HTTP requests, responses, POST bodies, and matches with ground truth labels
"""

import pyshark
import pandas as pd
import csv
from datetime import datetime
from urllib.parse import unquote
import re

# === CONFIG ===
PCAP_FILE = "C:/Users/suman/Desktop/pcap/dvwa_traffic.pcap"
LABELS_FILE = "traffic_labels.jsonl"
OUTPUT_CSV = "payloads.csv"

print("=" * 80)
print("ENHANCED DVWA PAYLOAD EXTRACTOR WITH GROUND TRUTH LABELS")
print("=" * 80)

print("\n[1/4] Loading ground truth labels...")
labels_df = pd.read_json(LABELS_FILE, lines=True)
labels_df['timestamp'] = pd.to_datetime(labels_df['timestamp'], unit='s')
print(f"    ✓ Loaded {len(labels_df)} labeled requests")
print(f"    Benign: {(labels_df['label']==0).sum()}, Attack: {(labels_df['label']==1).sum()}")

if 'attack_type' in labels_df.columns:
    print(f"\n    Attack types in labels:")
    attack_counts = labels_df[labels_df['label']==1]['attack_type'].value_counts()
    for attack, count in attack_counts.head(10).items():
        print(f"      - {attack}: {count}")

print("\n[2/4] Loading PCAP and extracting payloads...")
print("    Using enhanced filter to capture more traffic types...")

# ENHANCED FILTER: Capture HTTP requests AND responses
cap = pyshark.FileCapture(
    PCAP_FILE,
    display_filter="http || tcp.port == 80 || tcp.port == 8080",
    use_json=True,
    include_raw=True
)

# Enhanced fields
fields = [
    "timestamp",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "method",
    "host",
    "uri",
    "user_agent",
    "referer",
    "content_type",
    "content_length",
    "post_data",           # POST body content
    "http_request_line",   # Full request line
    "http_response_code",  # Response status
    "full_url",
    "cookies",             # Session cookies
    "authorization",       # Auth headers
    "has_file_upload",     # Detects multipart form data
    "label",               # Ground truth from JSON
    "attack_type",
    "subtype",
    "severity"
]

def safe_get(obj, attr, default=""):
    """Safely get attribute from pyshark object"""
    try:
        return getattr(obj, attr, default)
    except:
        return default

def extract_post_data(pkt):
    """Extract POST body data more aggressively"""
    post_data = ""
    
    # Try multiple fields where POST data might be
    if hasattr(pkt.http, 'file_data'):
        post_data = safe_get(pkt.http, 'file_data')
    elif hasattr(pkt.http, 'request_body'):
        post_data = safe_get(pkt.http, 'request_body')
    elif hasattr(pkt.http, 'data'):
        post_data = safe_get(pkt.http, 'data')
    
    # Check for form-urlencoded data
    if hasattr(pkt, 'urlencoded_form'):
        form_data = []
        for field in dir(pkt.urlencoded_form):
            if not field.startswith('_'):
                try:
                    value = getattr(pkt.urlencoded_form, field)
                    form_data.append(f"{field}={value}")
                except:
                    pass
        if form_data:
            post_data = "&".join(form_data)
    
    return post_data

extracted_rows = []
packet_count = 0
http_count = 0

for pkt in cap:
    packet_count += 1
    if packet_count % 5000 == 0:
        print(f"    Processed {packet_count:,} packets, extracted {http_count:,} HTTP records...", end='\r')
    
    try:
        # Skip if no HTTP layer
        if not hasattr(pkt, 'http'):
            continue
        
        http_count += 1
        
        ts = float(pkt.sniff_timestamp)
        src = safe_get(pkt.ip, 'src')
        dst = safe_get(pkt.ip, 'dst')
        src_port = safe_get(pkt.tcp, 'srcport') if hasattr(pkt, 'tcp') else ""
        dst_port = safe_get(pkt.tcp, 'dstport') if hasattr(pkt, 'tcp') else ""
        
        # HTTP request fields
        method = safe_get(pkt.http, 'request_method')
        host = safe_get(pkt.http, 'host')
        uri = safe_get(pkt.http, 'request_uri')
        user_agent = safe_get(pkt.http, 'user_agent')
        referer = safe_get(pkt.http, 'referer')
        content_type = safe_get(pkt.http, 'content_type')
        content_length = safe_get(pkt.http, 'content_length')
        cookies = safe_get(pkt.http, 'cookie')
        authorization = safe_get(pkt.http, 'authorization')
        
        # HTTP response fields
        response_code = safe_get(pkt.http, 'response_code')
        
        # Request line
        request_line = safe_get(pkt.http, 'request_line')
        
        # Extract POST data
        post_data = extract_post_data(pkt)
        
        # Detect file uploads
        has_file_upload = 1 if 'multipart/form-data' in content_type.lower() else 0
        
        # Build full URL
        full_url = ""
        if host and uri:
            protocol = "https" if dst_port == "443" else "http"
            full_url = f"{protocol}://{host}{uri}"
        
        extracted_rows.append({
            'timestamp': ts,
            'src_ip': src,
            'dst_ip': dst,
            'src_port': src_port,
            'dst_port': dst_port,
            'method': method,
            'host': host,
            'uri': uri,
            'user_agent': user_agent,
            'referer': referer,
            'content_type': content_type,
            'content_length': content_length,
            'post_data': post_data[:1000] if post_data else "",  # Limit to 1000 chars
            'http_request_line': request_line,
            'http_response_code': response_code,
            'full_url': full_url,
            'cookies': cookies,
            'authorization': authorization,
            'has_file_upload': has_file_upload
        })
        
    except Exception as e:
        continue

cap.close()

print(f"\n    ✓ Extracted {len(extracted_rows)} HTTP records from {packet_count:,} packets")

# === MATCH WITH GROUND TRUTH LABELS ===
print("\n[3/4] Matching payloads with ground truth labels...")

payloads_df = pd.DataFrame(extracted_rows)
payloads_df['timestamp'] = pd.to_datetime(payloads_df['timestamp'], unit='s')

# Sort both by timestamp
payloads_df = payloads_df.sort_values('timestamp').reset_index(drop=True)
labels_df = labels_df.sort_values('timestamp').reset_index(drop=True)

print(f"    Time range in PCAP:   {payloads_df['timestamp'].min()} to {payloads_df['timestamp'].max()}")
print(f"    Time range in labels: {labels_df['timestamp'].min()} to {labels_df['timestamp'].max()}")

# Check for time overlap
overlap_start = max(payloads_df['timestamp'].min(), labels_df['timestamp'].min())
overlap_end = min(payloads_df['timestamp'].max(), labels_df['timestamp'].max())

if overlap_start > overlap_end:
    print("\n    ⚠ WARNING: No timestamp overlap between PCAP and labels!")
    print("    Check if PCAP and labels were captured at different times.")
else:
    print(f"    ✓ Overlap period: {overlap_start} to {overlap_end}")

# Merge using nearest timestamp within 2 seconds
merged = pd.merge_asof(
    payloads_df,
    labels_df[['timestamp', 'label', 'attack_type', 'subtype', 'severity', 'url']],
    on='timestamp',
    direction='nearest',
    tolerance=pd.Timedelta('2s')
)

# Fill unmatched labels with -1 (unknown)
merged['label'] = merged['label'].fillna(-1).astype(int)

# === VERIFICATION ===
print("\n[4/4] Verification and statistics...")

matched = (merged['label'] != -1).sum()
total = len(merged)
match_rate = (matched / total) * 100

print("\n" + "=" * 80)
print("LABEL MATCHING RESULTS")
print("=" * 80)
print(f"Total payloads extracted:   {total:,}")
print(f"Successfully matched:       {matched:,} ({match_rate:.1f}%)")
print(f"Unmatched (label=-1):       {total - matched:,} ({100-match_rate:.1f}%)")

if matched > 0:
    benign_count = (merged['label']==0).sum()
    attack_count = (merged['label']==1).sum()
    
    print(f"\n{'-'*80}")
    print("LABEL DISTRIBUTION")
    print(f"{'-'*80}")
    print(f"Benign (0):  {benign_count:,} ({benign_count/matched*100:.1f}%)")
    print(f"Attack (1):  {attack_count:,} ({attack_count/matched*100:.1f}%)")
    print(f"Unknown (-1): {total-matched:,}")
    
    if attack_count > 0 and 'attack_type' in merged.columns:
        print(f"\n{'-'*80}")
        print("ATTACK TYPE BREAKDOWN")
        print(f"{'-'*80}")
        attack_types = merged[merged['label']==1]['attack_type'].value_counts()
        for attack_type, count in attack_types.items():
            print(f"  {attack_type:20s}: {count:,} ({count/attack_count*100:.1f}%)")
    
    # Check for POST data coverage
    has_post = merged['post_data'].notna() & (merged['post_data'] != "")
    print(f"\n{'-'*80}")
    print("POST DATA COVERAGE")
    print(f"{'-'*80}")
    print(f"Records with POST data: {has_post.sum():,} ({has_post.sum()/total*100:.1f}%)")
    
    if attack_count > 0:
        attack_with_post = merged[(merged['label']==1) & has_post]
        print(f"Attacks with POST data: {len(attack_with_post):,} ({len(attack_with_post)/attack_count*100:.1f}%)")

# === SAVE WITH LABELS ===
merged.to_csv(OUTPUT_CSV, index=False)

print(f"\n{'-'*80}")
print(f"✓ Output saved to: {OUTPUT_CSV}")
print(f"{'-'*80}")

# === WARNINGS ===
if match_rate < 90:
    print("\n⚠ WARNING: Match rate < 90%")
    print("Possible issues:")
    print("  1. Timestamp mismatch (check timezone)")
    print("  2. Missing entries in traffic_labels.jsonl")
    print("  3. PCAP capture started before/after traffic generation")
    print("  4. Different tolerance needed (currently 2 seconds)")

if attack_count > 0 and has_post.sum() == 0:
    print("\n⚠ WARNING: No POST data captured but attacks detected!")
    print("Consider:")
    print("  1. Checking if attacks are in POST bodies")
    print("  2. Verifying tcpdump captured full packets (-s 0 flag)")
    print("  3. Checking if traffic is HTTP or HTTPS")

print("\n" + "=" * 80)
print("EXTRACTION COMPLETE")
print("=" * 80)