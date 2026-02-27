# MITRE ATT&CK: T1048 - Exfiltration Over Alternative Protocol

## Technique Information
- **ID**: T1048
- **Name**: Exfiltration Over Alternative Protocol
- **Tactic**: Exfiltration
- **Platform**: Windows, Linux, macOS
- **Sub-techniques**:
  - T1048.001: Exfiltration Over Symmetric Encrypted Non-C2 Protocol
  - T1048.002: Exfiltration Over Asymmetric Encrypted Non-C2 Protocol
  - T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol
- **Data Sources**: Network Traffic, Netflow, Command Execution

## Description
Adversaries may steal data by exfiltrating it over a different protocol than that of the existing command and control channel. The data may also be sent to an alternate network location from the main command and control server.

### Common Exfiltration Channels
1. **DNS Tunneling**: Encode data in DNS queries/responses
2. **ICMP Tunneling**: Hide data in ICMP packets
3. **HTTP/HTTPS**: POST data to external servers
4. **Cloud Storage**: Upload to Dropbox, Google Drive, AWS S3
5. **Email**: Send data via SMTP to external addresses
6. **FTP/SFTP**: Direct file transfer to external servers

## Detection Indicators
### Network-Based Detection
- **Unusual Outbound Volume**: Large data transfers to external IPs (>100MB in short period)
- **Protocol Anomalies**: High DNS query volume with long subdomain names
- **Timing Patterns**: Regular beaconing intervals with data bursts
- **Destination Analysis**: Traffic to rare/new external IPs or domains

### Feature Patterns (Anomaly Detection)
- `bytes_out` significantly > `bytes_in` (data leaving)
- `outbound_bytes_ratio` > 0.8 (mostly outbound traffic)
- `dns_query_length` > 50 characters (DNS tunneling)
- `packet_size_variance` unusual (data encoding in packets)
- `dest_ip_reputation` low (traffic to suspicious destinations)
- `flow_duration` long with `bytes_out` > 10MB

### Protocol-Specific Indicators
- DNS: TXT record queries, high query volume, long domain names
- ICMP: Large payload sizes, high ICMP traffic volume
- HTTP: Large POST bodies, connections to non-standard ports

## Mitigations
1. **Data Loss Prevention**: Deploy DLP solutions to detect sensitive data leaving network
2. **Network Segmentation**: Limit outbound access from sensitive systems
3. **Egress Filtering**: Restrict allowed protocols and destinations
4. **DNS Security**: Monitor DNS for tunneling (query lengths, entropy, volume)
5. **Traffic Analysis**: Baseline and alert on unusual outbound traffic patterns
6. **Endpoint Controls**: Restrict USB and cloud storage on sensitive endpoints

## Response Playbook
1. **Immediate**: Block suspected exfiltration destination IPs/domains
2. **Traffic Capture**: Begin packet capture for forensic analysis
3. **Source Identification**: Identify internal host initiating transfer
4. **Data Assessment**: Determine what data may have been exfiltrated
5. **Endpoint Forensics**: Investigate source host for malware/compromise
6. **Contain**: Isolate affected systems from network
7. **Notification**: Assess breach notification requirements (PII, PHI, etc.)

## Impact Assessment
- **Confidentiality**: Direct breach of data confidentiality
- **Compliance**: Potential regulatory violations (GDPR, HIPAA, PCI)
- **Financial**: Breach costs, fines, legal liability
- **Reputation**: Customer trust impact, public disclosure

## Volumetric Thresholds
| Metric | Normal Baseline | Alert Threshold |
|--------|-----------------|-----------------|
| Outbound MB/hour | <50 MB | >200 MB |
| DNS queries/min | <100 | >500 |
| New external IPs/day | <20 | >100 |
| Avg outbound packet size | <500 bytes | >1400 bytes |

## Related Techniques
- T1041: Exfiltration Over C2 Channel
- T1567: Exfiltration Over Web Service
- T1071: Application Layer Protocol (C2)
- T1572: Protocol Tunneling

## References
- MITRE ATT&CK: https://attack.mitre.org/techniques/T1048/
- SANS: Detecting Data Exfiltration
- NIST SP 800-61: Incident Handling - Data Breach Response
