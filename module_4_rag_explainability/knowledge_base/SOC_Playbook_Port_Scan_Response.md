# SOC Playbook: Port Scan Detection and Response

## Playbook Metadata
- **Title**: Port Scan Detection and Response
- **Version**: 1.0
- **Last Updated**: 2024
- **MITRE Technique**: T1046 - Network Service Discovery
- **Severity**: Medium-High
- **Estimated Time**: 30-60 minutes

## Trigger Conditions
This playbook is activated when:
- IDS/IPS alerts for port scanning activity
- SIEM correlation rule triggers for multiple connection attempts
- Anomaly detection flags high `port_entropy` or `unique_dest_ports`
- Network baseline deviation for connection rate to multiple ports

## Triage Checklist

### Step 1: Initial Assessment (5 minutes)
- [ ] Identify source IP address
- [ ] Determine if source is internal or external
- [ ] Check IP reputation (threat intel feeds)
- [ ] Review scan scope (ports targeted, hosts targeted)
- [ ] Assess current system impact

### Step 2: Classification
| Scenario | Classification | Priority |
|----------|---------------|----------|
| External IP → Perimeter | Reconnaissance | Medium |
| External IP → Internal | Active Intrusion | High |
| Internal IP → Internal | Lateral Movement | Critical |
| Internal IP → External | Reverse Scan | Medium |

## Response Procedures

### Scenario A: External Reconnaissance
**Context**: External IP scanning perimeter systems

1. **Block**: Add source IP to firewall block list (24-hour minimum)
2. **Monitor**: Set up enhanced monitoring for source IP
3. **Review**: Check what ports/services are exposed
4. **Document**: Log incident details

### Scenario B: Internal Lateral Movement
**Context**: Internal host scanning other internal systems

1. **Isolate**: Remove host from network immediately
2. **Preserve**: Capture memory and disk image if possible
3. **Investigate**: Check for malware, unauthorized access
4. **Scope**: Determine if other hosts are compromised
5. **Remediate**: Clean/rebuild affected system

## Technical Response Actions

### Firewall Block (Palo Alto Example)
```
set cli config-output-format set
configure
set address-group Blocked_IPs static [attacker_ip]
commit
```

### Windows Firewall Block
```powershell
New-NetFirewallRule -DisplayName "Block Scanner" -Direction Inbound -Action Block -RemoteAddress [attacker_ip]
```

### Linux iptables Block
```bash
iptables -A INPUT -s [attacker_ip] -j DROP
iptables-save > /etc/iptables/rules.v4
```

## Investigation Queries

### Splunk Query
```spl
index=firewall (action=blocked OR action=denied) src_ip=[attacker_ip]
| stats count by dest_port
| sort -count
```

### Elastic Query
```json
{
  "query": {
    "bool": {
      "must": [
        {"match": {"source.ip": "[attacker_ip]"}},
        {"range": {"@timestamp": {"gte": "now-24h"}}}
      ]
    }
  }
}
```

## Escalation Criteria
Escalate to Tier 2/Incident Commander if:
- Scan originates from internal system
- More than 1000 hosts/ports targeted
- Scan targeting critical infrastructure
- Evidence of successful connection during scan
- Attribution to known threat actor

## Post-Incident Actions
1. Update firewall rules if exposure identified
2. Review and harden exposed services
3. Add source IP to long-term block list
4. Update threat intel with IOCs
5. Document lessons learned

## References
- MITRE ATT&CK T1046
- NIST SP 800-61 Section 3.2.7
- Company Security Policy §4.3
