# MITRE ATT&CK: T1071 - Application Layer Protocol

## Technique Information
- **ID**: T1071
- **Name**: Application Layer Protocol
- **Tactic**: Command and Control
- **Platform**: Windows, Linux, macOS
- **Sub-techniques**:
  - T1071.001: Web Protocols (HTTP/HTTPS)
  - T1071.002: File Transfer Protocols
  - T1071.003: Mail Protocols
  - T1071.004: DNS
- **Data Sources**: Network Traffic, Packet Capture, Network Protocol Analysis

## Description
Adversaries may communicate using OSI application layer protocols to avoid detection and blend in with existing traffic. Commands and data may be embedded within the protocol traffic between the client and server.

### Common C2 Protocols
1. **HTTP/HTTPS (T1071.001)**: Most common, blends with web traffic
2. **DNS (T1071.004)**: Uses DNS queries for covert communication
3. **SMTP/IMAP**: Uses email protocols for C2
4. **FTP**: File transfer for staging and exfiltration

## Detection Indicators
### Network-Based Detection
- **Beaconing Patterns**: Regular intervals between connections (e.g., every 60 seconds)
- **Domain Characteristics**: DGA-like domains, recently registered domains
- **User-Agent Anomalies**: Non-browser user-agents making HTTP requests
- **Header Analysis**: Missing or unusual HTTP headers

### Feature Patterns (Anomaly Detection)
- `conn_interval_regularity` high (consistent timing = beaconing)
- `dest_domain_age` < 30 days (new domains)
- `tls_fingerprint` mismatch (non-standard TLS implementations)
- `http_method_ratio` unusual (e.g., only POST requests)
- `response_size_variance` low (automated responses)
- `connection_count` to single external IP high over 24h

### DNS-Specific Indicators
- High volume of TXT record queries
- Long subdomain strings (>30 chars)
- High NXDomain response rate
- Queries to recently registered domains

## Mitigations
1. **TLS Inspection**: Decrypt and inspect HTTPS traffic at proxy
2. **DNS Filtering**: Block known malicious domains, monitor for DGA
3. **Network Segmentation**: Limit outbound access from sensitive systems
4. **Behavioral Analysis**: Detect beaconing patterns in network traffic
5. **Proxy Authentication**: Require authentication for outbound web access
6. **JA3 Fingerprinting**: Detect malicious TLS client fingerprints

## Response Playbook
1. **Traffic Analysis**: Capture and analyze suspected C2 traffic
2. **IOC Extraction**: Extract IPs, domains, URLs from traffic
3. **Endpoint Investigation**: Examine host for malware/RAT
4. **Blocking**: Add IOCs to firewall/proxy block lists
5. **Threat Intel Sharing**: Submit IOCs to threat intel platforms
6. **Kill Chain Analysis**: Determine attack stage and scope

## Beaconing Detection
### Statistical Methods
- **Jitter Analysis**: Measure variance in connection intervals
- **Periodicity Detection**: FFT analysis for regular patterns
- **Connection Graph**: Map communication patterns over time

### Thresholds
| Pattern | Normal | Suspicious |
|---------|--------|------------|
| Connection interval StdDev | >30% | <10% |
| Connections to same IP/day | <50 | >200 |
| Unique domains/hour | >20 | <5 (same target) |

## Related Techniques
- T1573: Encrypted Channel
- T1572: Protocol Tunneling
- T1090: Proxy
- T1568: Dynamic Resolution

## References
- MITRE ATT&CK: https://attack.mitre.org/techniques/T1071/
- SANS: Detecting Beaconing in Network Traffic
- NIST: Network-Based Intrusion Detection
