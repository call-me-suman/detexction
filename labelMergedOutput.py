# labelMerged.py
import pandas as pd
import numpy as np
import re
from sklearn.utils.class_weight import compute_class_weight

# Read the merged CSV
df = pd.read_csv('mondayMergedOutput.csv')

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
    if pd.isna(row['uri']) or pd.isna(row['method']):
        return 0
    
    uri = str(row['uri']).lower()
    host = str(row['host']).lower() if pd.notna(row['host']) else ''
    
    # ========== MALICIOUS PATTERNS ==========
    
    sqli_patterns = [
        r"or\s+1\s*=\s*1",
        r"or%201\s*=\s*1",
        r"or%201%3D1",
        r"or\s+'\s*1\s*'\s*=\s*'1",
        r"union\s+select",
        r"union%20select",
        r"union\s+all\s+select",
        r"--\s*$",
        r"#\s*$",
        r";.*drop\s+table",
        r";.*insert\s+into",
        r"'.*or.*'.*=.*'",
        r"/vulnerabilities/sqli",
    ]
    
    for pattern in sqli_patterns:
        if re.search(pattern, uri, re.IGNORECASE):
            return 1
    
    xss_patterns = [
        r"<script>",
        r"%3Cscript%3E",
        r"</script>",
        r"alert\(",
        r"onerror\s*=",
        r"onload\s*=",
        r"javascript:",
        r"<img.*src.*onerror",
        r"/vulnerabilities/xss",
    ]
    
    for pattern in xss_patterns:
        if re.search(pattern, uri, re.IGNORECASE):
            return 1
    
    cmd_injection_patterns = [
        r";\s*ls",
        r";ls",
        r";\s*cat",
        r";\s*whoami",
        r";\s*pwd",
        r";\s*id",
        r";\s*uname",
        r"\|\s*ls",
        r"\|\s*cat",
        r"&&\s*",
        r"/vulnerabilities/exec",
    ]
    
    for pattern in cmd_injection_patterns:
        if re.search(pattern, uri, re.IGNORECASE):
            return 1
    
    file_inclusion_patterns = [
        r"\.\./\.\./",
        r"etc/passwd",
        r"etc/shadow",
        r"windows/system32",
        r"c:/windows",
        r"boot\.ini",
        r"/vulnerabilities/fi",
    ]
    
    for pattern in file_inclusion_patterns:
        if re.search(pattern, uri, re.IGNORECASE):
            return 1
    
    # ========== BENIGN PATTERNS ==========
    
    benign_pages = [
        'instructions.php',
        'login.php',
        'index.php',
        '/vulnerabilities/',
        'setup.php',
        'security.php',
    ]
    
    for page in benign_pages:
        if page in uri:
            return 0
    
    if '192.168.1.7' in host or 'dvwa' in host:
        if '?' in uri and not any(re.search(p, uri, re.IGNORECASE) for p in 
                                  sqli_patterns + xss_patterns + cmd_injection_patterns + file_inclusion_patterns):
            return 0
    
    return 0

# Apply labeling
print("\n[*] Labeling traffic...")
df['Label'] = df.apply(label_traffic, axis=1)

# ===== STATISTICS =====
malicious_count = (df['Label'] == 1).sum()
benign_count = (df['Label'] == 0).sum()

print("\n=== CLASS DISTRIBUTION ===")
print(f"Malicious (1): {malicious_count} ({malicious_count/len(df)*100:.2f}%)")
print(f"Benign (0):    {benign_count} ({benign_count/len(df)*100:.2f}%)")
print(f"Class ratio (Benign:Malicious): {benign_count/malicious_count:.1f}:1")

# ===== COMPUTE CLASS WEIGHTS FOR LSTM =====
print("\n=== CLASS WEIGHTS (for imbalanced training) ===")
class_weights = compute_class_weight('balanced', classes=np.unique(df['Label']), y=df['Label'])
weight_dict = {0: class_weights[0], 1: class_weights[1]}
print(f"Benign class weight:    {weight_dict[0]:.4f}")
print(f"Malicious class weight: {weight_dict[1]:.4f}")
print(f"\nUse in Keras: class_weight={weight_dict}")

# ===== CREATE SEQUENCES FOR LSTM =====
print("\n=== CREATING SEQUENCES FOR LSTM ===")
print("Grouping flows by source IP for temporal sequences...")

# Sort by timestamp
df = df.sort_values('Timestamp').reset_index(drop=True)

# Create sequences per source IP
sequences_data = []
for src_ip, group in df.groupby('Src IP'):
    if len(group) >= 3:  # Minimum sequence length
        sequences_data.append({
            'src_ip': src_ip,
            'sequence_length': len(group),
            'has_malicious': (group['Label'] == 1).any(),
            'sequence_label': 1 if (group['Label'] == 1).any() else 0,
            'num_records': len(group)
        })

sequences_df = pd.DataFrame(sequences_data)
print(f"Created {len(sequences_df)} sequences")
print(f"Sequences with malicious traffic: {(sequences_df['sequence_label'] == 1).sum()}")
print(f"Average sequence length: {sequences_df['sequence_length'].mean():.1f}")

# ===== PREPARE THREE DATASETS =====

# Dataset 1: All traffic (for Autoencoder anomaly detection)
output_file1 = 'labeled_dataset.csv'
df.to_csv(output_file1, index=False)
print(f"\n saved: {output_file1} ({len(df)} rows)")

# Dataset 2: Only HTTP traffic (for supervised learning)
df_with_payloads = df[df['uri'].notna()].copy()
output_file2 = 'labeled_dataset_payloads_only.csv'
df_with_payloads.to_csv(output_file2, index=False)
print(f" saved: {output_file2} ({len(df_with_payloads)} rows)")

# Dataset 3: Sequences for LSTM
sequences_df.to_csv('sequences_for_lstm.csv', index=False)
print(f" saved: sequences_for_lstm.csv ({len(sequences_df)} sequences)")

# ===== SAVE CLASS WEIGHTS =====
with open('class_weights.txt', 'w') as f:
    f.write(f"For Keras model.fit():\n")
    f.write(f"class_weight = {weight_dict}\n\n")
    f.write(f"Example usage:\n")
    f.write(f"model.fit(X_train, y_train, class_weight=class_weight, epochs=50, batch_size=32)\n")
print(f" saved: class_weights.txt")

print("\n=== RECOMMENDATION FOR YOUR USE CASE ===")
print("\n1. LSTM for Intrusion Detection:")
print(f"   - Use sequences_for_lstm.csv")
print(f"   - Sequence-based classification (per IP)")
print(f"   - Set class_weight={weight_dict}")
print(f"   - Use metrics: F1, Precision, Recall (not just accuracy)")

print("\n2. Autoencoder for Anomaly Detection:")
print(f"   - Train on benign traffic only ({benign_count} samples)")
print(f"   - Encode features: [uri_length, method_type, host, payload_size, etc]")
print(f"   - High reconstruction error = potential malicious")
print(f"   - No class imbalance needed")

print("\n3. Hybrid Approach (Recommended):")
print(f"   - Autoencoder: Filter obvious anomalies")
print(f"   - LSTM: Fine-grained classification with weighted loss")

print("\n=== DONE ===")