# MITRE ATT&CK: T1046 - Network Service Discovery

## Technique Information
- **ID**: T1046
- **Name**: Network Service Discovery
- **Tactic**: Discovery
- **Platform**: Windows, Linux, macOS, Network
- **Data Sources**: Network Traffic, Process Monitoring, Command Execution

## Description
Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods include port scans and vulnerability scans using tools like Nmap, Masscan, or custom scripts.

Network service discovery is often used during reconnaissance to identify:
- Open ports and services
- Service versions for vulnerability matching
- Network topology and accessible hosts
- Potential entry points for lateral movement

## Detection Indicators
### Network-Based Detection
- **High Port Entropy**: Connections to many different ports (>100 unique ports in short timeframe)
- **Sequential Port Access**: Connections to sequential port numbers (port sweep pattern)
- **SYN-only Packets**: TCP SYN packets without completing handshake (SYN scan)
- **Multiple Destination IPs**: Single source connecting to many destinations rapidly

### Feature Patterns (Anomaly Detection)
- `port_entropy` > 5.0 (high diversity of destination ports)
- `unique_dest_ports` > 50 in 60-second window
- `conn_rate` elevated with `flow_duration` very short (scan probes)
- `syn_flag_count` high relative to `ack_flag_count`

## Mitigations
1. **Network Segmentation**: Limit lateral movement by segmenting networks and restricting traffic between segments
2. **Firewall Rules**: Block unauthorized scanning activity at network perimeter and internal chokepoints
3. **Rate Limiting**: Implement connection rate limits to slow down scanning activity
4. **Intrusion Detection**: Deploy IDS/IPS signatures for common scanning tools (Nmap, Masscan)
5. **Disable Unnecessary Services**: Reduce attack surface by disabling unused network services
6. **Port Knocking**: Implement port knocking for sensitive services

## Response Playbook
1. **Immediate**: Block source IP at firewall for 24 hours
2. **Investigation**: Review source IP reputation, check for compromised internal host
3. **Scope Assessment**: Identify all ports/hosts targeted by scan
4. **Containment**: If internal host, isolate and investigate for malware
5. **Documentation**: Log incident details for threat intelligence correlation

## Related Techniques
- T1018: Remote System Discovery
- T1049: System Network Connections Discovery
- T1590: Gather Victim Network Information

## References
- MITRE ATT&CK: https://attack.mitre.org/techniques/T1046/
- NIST SP 800-115: Technical Guide to Information Security Testing
