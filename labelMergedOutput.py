import pandas as pd
import re

# Read the merged CSV
df = pd.read_csv('merged_output.csv')

print("=== LABELING NETWORK TRAFFIC ===\n")
print(f"Total rows: {len(df)}")
print(f"Rows with payload data: {df['uri'].notna().sum()}")
print(f"Rows without payload data: {df['uri'].isna().sum()}")

def label_traffic(row):
    """
    Label traffic as:
    1 = Malicious
    0 = Benign
    """
    # If no URI/payload data, assume benign (encrypted/background traffic)
    if pd.isna(row['uri']) or pd.isna(row['method']):
        return 0  # Benign (encrypted or non-HTTP traffic)
    
    uri = str(row['uri']).lower()
    host = str(row['host']).lower() if pd.notna(row['host']) else ''
    
    # ========== MALICIOUS PATTERNS ==========
    
    # SQL Injection patterns (URL-encoded and non-encoded)
    sqli_patterns = [
        r"or\s+1\s*=\s*1",           # OR 1=1
        r"or%201\s*=\s*1",           # or%201=1 (URL encoded)
        r"or%201%3D1",               # or%201%3D1 (fully encoded)
        r"or\s+'\s*1\s*'\s*=\s*'1",  # OR '1'='1'
        r"union\s+select",           # UNION SELECT
        r"union%20select",           # union%20select (URL encoded)
        r"union\s+all\s+select",     # UNION ALL SELECT
        r"--\s*$",                   # SQL comment
        r"#\s*$",                    # SQL comment
        r";.*drop\s+table",          # DROP TABLE
        r";.*insert\s+into",         # INSERT INTO
        r"'.*or.*'.*=.*'",          # Various OR patterns
        r"/vulnerabilities/sqli",    # SQLi page
    ]
    
    for pattern in sqli_patterns:
        if re.search(pattern, uri, re.IGNORECASE):
            return 1  # SQLi Attack
    
    # XSS patterns (URL-encoded and non-encoded)
    xss_patterns = [
        r"<script>",
        r"%3Cscript%3E",             # URL encoded <script>
        r"</script>",
        r"alert\(",
        r"onerror\s*=",
        r"onload\s*=",
        r"javascript:",
        r"<img.*src.*onerror",
        r"/vulnerabilities/xss",     # XSS page
    ]
    
    for pattern in xss_patterns:
        if re.search(pattern, uri, re.IGNORECASE):
            return 1  # XSS Attack
    
    # Command Injection patterns (URL-encoded and non-encoded)
    cmd_injection_patterns = [
        r";\s*ls",
        r";ls",                      # ;ls (no space)
        r";\s*cat",
        r";\s*whoami",
        r";\s*pwd",
        r";\s*id",
        r";\s*uname",
        r"\|\s*ls",
        r"\|\s*cat",
        r"&&\s*",
        r"/vulnerabilities/exec",    # Command injection page
    ]
    
    for pattern in cmd_injection_patterns:
        if re.search(pattern, uri, re.IGNORECASE):
            return 1  # Command Injection
    
    # File Inclusion / Path Traversal patterns
    file_inclusion_patterns = [
        r"\.\./\.\./",               # ../../../
        r"etc/passwd",
        r"etc/shadow",
        r"windows/system32",
        r"c:/windows",
        r"boot\.ini",
        r"/vulnerabilities/fi",      # File inclusion page
    ]
    
    for pattern in file_inclusion_patterns:
        if re.search(pattern, uri, re.IGNORECASE):
            return 1  # File Inclusion / Path Traversal
    
    # ========== BENIGN PATTERNS ==========
    
    # Known benign pages from your DVWA script
    benign_pages = [
        'instructions.php',
        'login.php',
        'index.php',
        '/vulnerabilities/',  # Just browsing, no attack
        'setup.php',
        'security.php',
    ]
    
    for page in benign_pages:
        if page in uri:
            return 0  # Benign
    
    # If it's going to DVWA but no attack pattern detected
    if '192.168.1.7' in host or 'dvwa' in host:
        # Check if it's just a simple query without attack patterns
        if '?' in uri and not any(re.search(p, uri, re.IGNORECASE) for p in 
                                  sqli_patterns + xss_patterns + cmd_injection_patterns + file_inclusion_patterns):
            return 0  # Benign query
    
    # Default: if we have a payload but no attack pattern, consider benign
    return 0

# Apply labeling
print("\n[*] Labeling traffic...")
df['Label'] = df.apply(label_traffic, axis=1)

# Statistics
malicious_count = (df['Label'] == 1).sum()
benign_count = (df['Label'] == 0).sum()
malicious_with_payload = df[(df['Label'] == 1) & (df['uri'].notna())].shape[0]
benign_with_payload = df[(df['Label'] == 0) & (df['uri'].notna())].shape[0]
benign_no_payload = df[(df['Label'] == 0) & (df['uri'].isna())].shape[0]

print("\n=== LABELING RESULTS ===")
print(f"Total Malicious (1): {malicious_count}")
print(f"   With payload data: {malicious_with_payload}")
print(f"\nTotal Benign (0): {benign_count}")
print(f"   With payload data: {benign_with_payload}")
print(f"   Without payload (encrypted/background): {benign_no_payload}")

print(f"\nMalicious percentage: {malicious_count/len(df)*100:.2f}%")
print(f"Benign percentage: {benign_count/len(df)*100:.2f}%")

# Show sample of malicious traffic
print("\n=== SAMPLE MALICIOUS TRAFFIC ===")
malicious_samples = df[df['Label'] == 1][['Src IP', 'Dst IP', 'method', 'uri', 'Label']].head(5)
if not malicious_samples.empty:
    for idx, row in malicious_samples.iterrows():
        print(f"\n{row['method']} {row['uri'][:100]}...")
else:
    print("No malicious traffic detected!")

# Save labeled dataset
output_file = 'labeled_dataset.csv'
df.to_csv(output_file, index=False)
print(f"\n Labeled dataset saved to: {output_file}")

# Optional: Create a dataset with ONLY rows that have payloads (for HTTP-based ML)
df_with_payloads = df[df['uri'].notna()].copy()
output_file_payloads = 'labeled_dataset_payloads_only.csv'
df_with_payloads.to_csv(output_file_payloads, index=False)
print(f" Payload-only dataset saved to: {output_file_payloads}")
print(f"   (Contains {len(df_with_payloads)} rows with HTTP payload data)")

print("\n=== DONE ===")
print("You now have two files:")
print("1. labeled_dataset.csv - ALL traffic (8,733 rows)")
print("2. labeled_dataset_payloads_only.csv - Only HTTP traffic with payloads (~290 rows)")