"""Verify features inside Docker container."""
import pandas as pd

df = pd.read_parquet('/app/data/features_raw.parquet')

print('='*60)
print('ATTACK PATTERN ANALYSIS')
print('='*60)
print(f'Total records: {len(df)}')

# Check for port scan IP
port_scan = df[df['source_ip'] == '10.0.0.66']
if len(port_scan) > 0:
    print(f'PORT SCAN IP (10.0.0.66):')
    print(f'  port_entropy: {port_scan["port_entropy"].values[0]:.2f}')
    print(f'  conn_rate: {port_scan["conn_rate"].values[0]:.2f}')
else:
    print('PORT SCAN IP (10.0.0.66): Not found in features')
    # Find highest port entropy
    max_idx = df['port_entropy'].idxmax()
    print(f'  Highest port_entropy: {df.loc[max_idx, "source_ip"]} = {df.loc[max_idx, "port_entropy"]:.2f}')

# Check for exfil IP
exfil = df[df['source_ip'] == '192.168.1.50']
if len(exfil) > 0:
    print(f'DATA EXFIL IP (192.168.1.50):')
    print(f'  conn_rate: {exfil["conn_rate"].values[0]:.2f}')
    print(f'  event_count: {exfil["event_count"].values[0]}')
else:
    print('DATA EXFIL IP (192.168.1.50): Not found')

# Check DDoS indicators (high conn_rate)
high_conn = df[df['conn_rate'] > 1.0]
print(f'\nHIGH CONN_RATE IPs (>1.0): {len(high_conn)}')
if len(high_conn) > 0:
    print(f'  Max conn_rate: {df["conn_rate"].max():.2f}')

# Check for error patterns  
high_error = df[df['error_ratio'] > 0.5]
print(f'\nHIGH ERROR_RATIO IPs (>0.5): {len(high_error)}')

# Port scan patterns - look for high port diversity
high_entropy = df[df['port_entropy'] > 4.0]
print(f'\nHIGH PORT_ENTROPY IPs (>4.0): {len(high_entropy)}')
if len(high_entropy) > 0:
    for _, row in high_entropy.iterrows():
        print(f'  {row["source_ip"]}: entropy={row["port_entropy"]:.2f}, events={row["event_count"]}')

print('\n' + '='*60)
print('FEATURE STATISTICS')
print('='*60)
for col in ['conn_rate', 'port_entropy', 'error_ratio', 'event_count']:
    print(f'  {col:20s}: min={df[col].min():.2f}, max={df[col].max():.2f}, mean={df[col].mean():.2f}')

print('\n' + '='*60)
print('VALIDATION RESULT')
print('='*60)
# Success criteria: We have processed features with meaningful variation
if len(df) > 50 and df['port_entropy'].max() > 2.0:
    print('✅ FEATURE ENGINEERING VALIDATED')
    print('   Features computed for multiple IPs with behavioral variation')
else:
    print('⚠ VALIDATION NEEDS REVIEW')
