#!/usr/bin/env python3
"""
Enhanced Payload Extractor for CIC-IDS2017
Captures HTTP requests, responses, POST bodies, and attack payloads
"""

import pyshark
import csv
from urllib.parse import unquote
import re

# Configuration
PCAP_FILE = "C:/Users/suman/Desktop/pcap/Thursday-WorkingHours.pcap"
OUTPUT_CSV = "thursdaypayloads.csv"

# PCAP_FILE = "C:/Users/suman/Desktop/pcap/Monday-WorkingHours.pcap"
# OUTPUT_CSV = "mondaypayloads.csv"

print("=" * 80)
print("ENHANCED PAYLOAD EXTRACTOR FOR CIC-IDS2017")
print("=" * 80)
print(f"\nInput:  {PCAP_FILE}")
print(f"Output: {OUTPUT_CSV}")
print("\n[+] Loading PCAP... This may take time depending on file size.\n")

# Capture HTTP and HTTPS (with more permissive filter)
cap = pyshark.FileCapture(
    PCAP_FILE,
    display_filter="http || tcp.port == 80 || tcp.port == 443 || tcp.port == 8080",
    use_json=True,
    include_raw=True
)

# Enhanced fields to capture attack indicators
fields = [
    "timestamp",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "method",
    "host",
    "uri",
    "full_url",
    "user_agent",
    "referer",
    "content_type",
    "content_length",
    "post_data",           # NEW: Capture POST body
    "http_request_line",   # NEW: Full request line
    "http_response_code",  # NEW: Response codes
    "has_sql_keywords",    # NEW: SQL injection indicators
    "has_xss_keywords",    # NEW: XSS indicators
    "has_suspicious_chars" # NEW: Encoding/obfuscation
]

# Attack pattern detection
SQL_PATTERNS = [
    r"(\bunion\b.*\bselect\b)",
    r"(\bselect\b.*\bfrom\b)",
    r"('|\")(\s*or\s*'?1'?\s*=\s*'?1)",
    r"(\bexec\b|\bexecute\b).*\(",
    r"(\bdrop\b|\bdelete\b|\binsert\b|\bupdate\b)",
    r"(--|\#|\/\*)"
]

XSS_PATTERNS = [
    r"<script[^>]*>",
    r"javascript:",
    r"onerror\s*=",
    r"onload\s*=",
    r"<iframe",
    r"alert\(",
    r"document\.cookie"
]

SUSPICIOUS_CHARS = [
    r"%27", r"%22",  # SQL quotes
    r"%3C", r"%3E",  # < >
    r"%3D",          # =
    r"\.\.\/",       # Path traversal
    r"%00"           # Null byte
]

def detect_attack_patterns(text):
    """Detect SQL injection and XSS patterns"""
    if not text:
        return False, False, False
    
    text_lower = text.lower()
    decoded = unquote(text)
    
    has_sql = any(re.search(pattern, text_lower, re.IGNORECASE) for pattern in SQL_PATTERNS)
    has_xss = any(re.search(pattern, text_lower, re.IGNORECASE) for pattern in XSS_PATTERNS)
    has_suspicious = any(pattern in text for pattern in SUSPICIOUS_CHARS)
    
    return has_sql, has_xss, has_suspicious

def safe_get(obj, attr, default=""):
    """Safely get attribute from pyshark object"""
    try:
        return getattr(obj, attr, default)
    except:
        return default

packet_count = 0
http_count = 0
attack_indicators = 0

with open(OUTPUT_CSV, "w", newline="", encoding="utf-8") as f:
    writer = csv.writer(f)
    writer.writerow(fields)

    for pkt in cap:
        packet_count += 1
        if packet_count % 10000 == 0:
            print(f"  Processed {packet_count:,} packets, extracted {http_count:,} HTTP records...", end='\r')
        
        try:
            # Skip if no HTTP layer
            if not hasattr(pkt, 'http'):
                continue
            
            http_count += 1
            
            # Basic packet info
            ts = pkt.sniff_timestamp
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
            
            # HTTP response fields
            response_code = safe_get(pkt.http, 'response_code')
            
            # Request line (GET /path HTTP/1.1)
            request_line = safe_get(pkt.http, 'request_line')
            
            # POST data / request body
            post_data = ""
            if hasattr(pkt.http, 'file_data'):
                post_data = safe_get(pkt.http, 'file_data')
            elif hasattr(pkt.http, 'request_body'):
                post_data = safe_get(pkt.http, 'request_body')
            
            # Build full URL
            full_url = ""
            if host and uri:
                protocol = "https" if dst_port == "443" else "http"
                full_url = f"{protocol}://{host}{uri}"
            
            # Detect attack patterns in URI, POST data, and request line
            combined_text = f"{uri} {post_data} {request_line}".lower()
            has_sql, has_xss, has_suspicious = detect_attack_patterns(combined_text)
            
            if has_sql or has_xss or has_suspicious:
                attack_indicators += 1
            
            # Write row
            writer.writerow([
                ts,
                src,
                dst,
                src_port,
                dst_port,
                "HTTP",
                method,
                host,
                uri,
                full_url,
                user_agent,
                referer,
                content_type,
                content_length,
                post_data[:500] if post_data else "",  # Limit POST data length
                request_line,
                response_code,
                1 if has_sql else 0,
                1 if has_xss else 0,
                1 if has_suspicious else 0
            ])

        except Exception as e:
            continue

cap.close()

print("\n\n" + "=" * 80)
print("EXTRACTION COMPLETE")
print("=" * 80)
print(f"Total packets processed: {packet_count:,}")
print(f"HTTP records extracted:  {http_count:,}")
print(f"Records with attack indicators: {attack_indicators:,} ({attack_indicators/http_count*100 if http_count > 0 else 0:.1f}%)")
print(f"\nOutput saved to: {OUTPUT_CSV}")
print("\nAttack pattern detection:")
print(f"  - SQL injection keywords")
print(f"  - XSS/JavaScript patterns")
print(f"  - URL encoding indicators")
print(f"  - Path traversal attempts")
print("=" * 80)