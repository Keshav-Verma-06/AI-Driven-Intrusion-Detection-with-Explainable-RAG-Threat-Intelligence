# MITRE ATT&CK: T1498 - Network Denial of Service

## Technique Information
- **ID**: T1498
- **Name**: Network Denial of Service
- **Tactic**: Impact
- **Platform**: Windows, Linux, macOS, Network, Cloud
- **Sub-techniques**: T1498.001 (Direct Network Flood), T1498.002 (Reflection Amplification)
- **Data Sources**: Network Traffic, Sensor Health, Network Device Logs

## Description
Adversaries may perform Network Denial of Service (DoS) attacks to degrade or block the availability of targeted resources to users. Network DoS can be performed by exhausting the network bandwidth. DoS attacks can overwhelm network resources through volumetric attacks, protocol attacks, or application layer attacks.

### Attack Types
1. **Volumetric Attacks**: Overwhelm bandwidth (UDP floods, ICMP floods, amplification attacks)
2. **Protocol Attacks**: Exploit protocol weaknesses (SYN floods, Ping of Death, Smurf)
3. **Application Layer Attacks**: Target specific services (HTTP floods, Slowloris, DNS query floods)

## Detection Indicators
### Network-Based Detection
- **High Connection Rate**: Massive spike in connections per second (>1000 conn/sec)
- **Traffic Volume Spike**: Sudden increase in bytes/packets (>10x baseline)
- **Single Source Concentration**: High traffic from single IP or small IP range
- **Protocol Anomalies**: Unusual protocol distribution (99% UDP, SYN floods)

### Feature Patterns (Anomaly Detection)
- `conn_rate` > 100 connections/second (sustained)
- `bytes_in` or `packets_in` spike > 5x normal baseline
- `unique_dest_ips` low (targeting specific hosts)
- `flow_duration` extremely short with `packet_count` high
- `syn_flag_ratio` > 0.9 (SYN flood indicator)

### DDoS Indicators
- Multiple source IPs with synchronized timing
- Traffic from known botnet IP ranges
- Amplification protocols (DNS, NTP, SSDP, Memcached)

## Mitigations
1. **DDoS Protection Services**: Use cloud-based DDoS mitigation (Cloudflare, AWS Shield, Akamai)
2. **Rate Limiting**: Implement aggressive rate limiting at edge
3. **Traffic Filtering**: Block traffic from known bad IP ranges and geofence if appropriate
4. **Anycast Distribution**: Distribute services across multiple geographic locations
5. **Overprovisioning**: Maintain bandwidth headroom for attack absorption
6. **Protocol Validation**: Drop malformed packets and incomplete handshakes
7. **SYN Cookies**: Enable SYN cookies to mitigate SYN floods

## Response Playbook
1. **Immediate**: Activate DDoS mitigation service or scrubbing center
2. **Traffic Analysis**: Identify attack vectors and source characteristics
3. **Upstream Filtering**: Request ISP-level null routing or filtering for attack traffic
4. **Service Scaling**: Auto-scale if cloud-based, redirect traffic if possible
5. **Communication**: Notify stakeholders of service degradation
6. **Documentation**: Capture packet samples for forensic analysis

## Impact Assessment
- **Availability**: Direct impact on service availability (potential 100% downtime)
- **Financial**: Revenue loss during outage, mitigation service costs
- **Reputation**: Customer trust erosion, SLA violations
- **Operational**: Staff overtime for incident response

## Related Techniques
- T1499: Endpoint Denial of Service
- T1498.001: Direct Network Flood
- T1498.002: Reflection Amplification

## References
- MITRE ATT&CK: https://attack.mitre.org/techniques/T1498/
- NIST SP 800-61: Computer Security Incident Handling Guide
- US-CERT: Understanding Denial-of-Service Attacks
