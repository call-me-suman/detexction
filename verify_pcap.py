import pyshark

PCAP_FILE = "C:/Users/suman/Desktop/pcap/Monday-WorkingHours.pcap"

print("[+] Checking PCAP contents...\n")

# Check total packets
print("=== TOTAL PACKETS ===")
cap_all = pyshark.FileCapture(PCAP_FILE)
total_count = 0
for pkt in cap_all:
    total_count += 1
    if total_count >= 10:  # Sample first 100
        break
print(f"Sample size: {total_count} packets\n")
cap_all.close()

# Check HTTP packets
print("=== HTTP PACKETS ===")
cap_http = pyshark.FileCapture(PCAP_FILE, display_filter="http")
http_count = 0
dvwa_http_count = 0

for pkt in cap_http:
    http_count += 1
    try:
        if hasattr(pkt, 'ip'):
            dst = pkt.ip.dst
            src = pkt.ip.src
            if dst == "192.168.1.7" or src == "192.168.1.7":
                dvwa_http_count += 1
                if dvwa_http_count <= 5:  # Show first 5
                    print(f"{src} -> {dst}")
                    if hasattr(pkt, 'http'):
                        if hasattr(pkt.http, 'request_uri'):
                            print(f"  URI: {pkt.http.request_uri}")
    except:
        pass
    if http_count >= 1000:  # Check first 1000
        break

print(f"\nTotal HTTP packets found: {http_count}")
print(f"HTTP packets involving 192.168.1.7: {dvwa_http_count}")
cap_http.close()

# Check TCP to DVWA on port 80
print("\n=== TCP TO DVWA:80 ===")
cap_tcp = pyshark.FileCapture(
    PCAP_FILE, 
    display_filter="tcp.port == 80 and ip.dst == 192.168.1.7"
)
tcp_count = 0
for pkt in cap_tcp:
    tcp_count += 1
    if tcp_count >= 10:
        break
print(f"TCP packets to 192.168.1.7:80: {tcp_count}")
cap_tcp.close()

# Check if HTTPS is being used
print("\n=== HTTPS/TLS PACKETS ===")
cap_tls = pyshark.FileCapture(
    PCAP_FILE,
    display_filter="tcp.port == 443 and ip.dst == 192.168.1.7"
)
tls_count = 0
for pkt in cap_tls:
    tls_count += 1
    if tls_count >= 10:
        break
print(f"TCP packets to 192.168.1.7:443 (HTTPS): {tls_count}")
cap_tls.close()

print("\n=== DIAGNOSIS ===")
if dvwa_http_count > 0:
    print("[+] HTTP traffic to DVWA found! Your script should work.")
elif tls_count > 0:
    print("[!] Only HTTPS traffic found to DVWA - payloads are encrypted!")
    print("    Solution: Configure DVWA to use HTTP only")
elif tcp_count > 0:
    print("[?] TCP traffic found but no HTTP - checking capture...")
else:
    print("[!] NO traffic to 192.168.1.7 found in PCAP!")
    print("    Possible issues:")
    print("    - Wrong network interface captured")
    print("    - DVWA not running during capture")
    print("    - Network routing issue")