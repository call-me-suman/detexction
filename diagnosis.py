import pandas as pd

# Read the merged CSV
df = pd.read_csv('mondayMergedOutput.csv', low_memory=True)

print("=== CHECKING FOR DVWA TRAFFIC ===\n")

# Get rows with payload data
df_with_payloads = df[df['uri'].notna()].copy()

print(f"Total rows with URIs: {len(df_with_payloads)}")

# Check for DVWA traffic (destination IP 192.168.1.7)
dvwa_traffic = df_with_payloads[df_with_payloads['dst_ip'] == '192.168.1.7']
print(f"\nTraffic TO DVWA server (192.168.1.7): {len(dvwa_traffic)} rows")

if len(dvwa_traffic) > 0:
    print("\n=== DVWA ATTACK TRAFFIC FOUND! ===\n")
    for idx, row in dvwa_traffic.head(20).iterrows():
        uri = str(row['uri'])
        method = str(row['method'])
        host = str(row['host'])
        print(f"{method} {host}{uri}")
        print()
else:
    print("\n[!] NO TRAFFIC TO DVWA (192.168.1.7) FOUND IN PAYLOADS!\n")
    print("Your payloads.csv file does NOT contain the attack traffic.")
    print("\nAll captured traffic is going to:")
    print(df_with_payloads['dst_ip'].value_counts().head(10))
    
print("\n=== CHECKING DST IPs IN FLOW DATA ===")
flow_df = pd.read_csv('flow.csv')
dvwa_flows = flow_df[flow_df['Dst IP'] == '192.168.1.7']
print(f"Flows TO DVWA in flow.csv: {len(dvwa_flows)}")
print(f"Flows FROM DVWA in flow.csv: {len(flow_df[flow_df['Src IP'] == '192.168.1.7'])}")

if len(dvwa_flows) > 0:
    print("\nSample DVWA destination flows:")
    print(dvwa_flows[['Timestamp', 'Src IP', 'Dst IP', 'Dst Port']].head())


# Check for specific patterns
print("\n=== PATTERN SEARCH ===\n")

patterns_to_check = {
    "SQLi (OR 1=1)": df_with_payloads['uri'].str.contains('OR 1=1', case=False, na=False).sum(),
    "SQLi (or%201=1)": df_with_payloads['uri'].str.contains('or%201=1', case=False, na=False).sum(),
    "SQLi (UNION)": df_with_payloads['uri'].str.contains('UNION', case=False, na=False).sum(),
    "SQLi (union%20)": df_with_payloads['uri'].str.contains('union%20', case=False, na=False).sum(),
    "XSS (<script>)": df_with_payloads['uri'].str.contains('<script>', case=False, na=False).sum(),
    "XSS (%3Cscript%3E)": df_with_payloads['uri'].str.contains('%3Cscript%3E', case=False, na=False).sum(),
    "Command Injection (;ls)": df_with_payloads['uri'].str.contains(';ls', case=False, na=False).sum(),
    "Command Injection (%3Bls)": df_with_payloads['uri'].str.contains('%3Bls', case=False, na=False).sum(),
    "File Inclusion (../)": df_with_payloads['uri'].str.contains('../', case=False, na=False).sum(),
    "File Inclusion (%2E%2E/)": df_with_payloads['uri'].str.contains('%2E%2E', case=False, na=False).sum(),
    "sqli page": df_with_payloads['uri'].str.contains('sqli', case=False, na=False).sum(),
    "xss page": df_with_payloads['uri'].str.contains('xss', case=False, na=False).sum(),
    "exec page": df_with_payloads['uri'].str.contains('exec', case=False, na=False).sum(),
    "fi page": df_with_payloads['uri'].str.contains('/fi/', case=False, na=False).sum(),
}

for pattern_name, count in patterns_to_check.items():
    if count > 0:
        print(f"[+] Found {count} instances of: {pattern_name}")
    else:
        print(f"[-] Found 0 instances of: {pattern_name}")

print("\n=== UNIQUE HOSTS ===")
print(df_with_payloads['host'].value_counts().head(10))

print("\n=== SUGGESTION ===")
print("Based on the URI patterns above, I'll update the labeling script to match your actual data.")
