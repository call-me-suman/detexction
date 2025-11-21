import pyshark
import csv

# PCAP_FILE = "/mnt/c/Users/suman/Documents/dvwa_full_traffic.pcapng"
PCAP_FILE = "C:/Users/suman/Desktop/pcap/dvwa_traffic.pcap"
OUTPUT_CSV = "payloads.csv"

print("[+] Loading PCAP... This may take time depending on file size.")

cap = pyshark.FileCapture(
    PCAP_FILE,
    display_filter="http.request"
)

fields = [
    "timestamp",
    "src_ip",
    "dst_ip",
    "method",
    "host",
    "uri",
    "user_agent",
    "full_url"
]

with open(OUTPUT_CSV, "w", newline="", encoding="utf-8") as f:
    writer = csv.writer(f)
    writer.writerow(fields)

    for pkt in cap:
        try:
            ts = pkt.sniff_timestamp
            src = pkt.ip.src
            dst = pkt.ip.dst

            method = pkt.http.get_field("request_method")
            host = pkt.http.host if hasattr(pkt.http, "host") else ""
            uri  = pkt.http.request_uri if hasattr(pkt.http, "request_uri") else ""

            ua = pkt.http.user_agent if hasattr(pkt.http, "user_agent") else ""

            full_url = f"http://{host}{uri}"

            writer.writerow([ts, src, dst, method, host, uri, ua, full_url])

        except Exception as e:
            continue

print(f"[+] Done! Saved extracted URLs to {OUTPUT_CSV}")
