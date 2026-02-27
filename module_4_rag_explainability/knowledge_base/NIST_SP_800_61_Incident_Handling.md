# NIST SP 800-61: Computer Security Incident Handling Guide

## Overview
NIST Special Publication 800-61 provides guidelines for establishing computer security incident response capabilities and handling incidents efficiently and effectively. This document summarizes key sections relevant to network security incidents.

## Incident Response Lifecycle

### Phase 1: Preparation
**Objective**: Establish and maintain an incident response capability.

#### Key Activities
- Develop incident response policy and procedures
- Establish incident response team (CSIRT/SOC)
- Acquire tools and resources (SIEM, forensics tools, documentation)
- Implement preventive controls to limit incidents
- Practice incident response through tabletop exercises

#### Essential Tools
- Network monitoring and SIEM systems
- Forensic workstations and tools
- Evidence collection and preservation materials
- Communication systems (out-of-band)
- Documentation templates

### Phase 2: Detection and Analysis
**Objective**: Determine whether an incident has occurred and analyze its impact.

#### Detection Sources
- **Automated**: IDS/IPS alerts, SIEM correlation, antivirus
- **Manual**: User reports, administrator observations
- **External**: Third-party notifications, customer reports

#### Analysis Activities
1. **Triage**: Prioritize alerts by severity and potential impact
2. **Validation**: Confirm if alert represents true incident
3. **Categorization**: Classify incident type (malware, intrusion, DoS, etc.)
4. **Correlation**: Link related events across systems
5. **Documentation**: Record findings in incident tracking system

#### Severity Levels
| Level | Name | Definition | Response Time |
|-------|------|------------|---------------|
| 1 | Critical | Widespread impact, critical systems affected | Immediate |
| 2 | High | Significant impact, sensitive data at risk | <4 hours |
| 3 | Medium | Limited impact, contained to single system | <24 hours |
| 4 | Low | Minimal impact, no sensitive data | <72 hours |

### Phase 3: Containment, Eradication, and Recovery
**Objective**: Limit incident impact and restore normal operations.

#### Containment Strategies
- **Short-term**: Stop the bleeding immediately
  - Disconnect affected systems from network
  - Block malicious IP addresses at firewall
  - Disable compromised user accounts
  
- **Long-term**: Prepare for sustained operations
  - Implement temporary workarounds
  - Apply patches to unaffected systems
  - Enhanced monitoring on related systems

#### Eradication
- Remove malware from affected systems
- Identify and close vulnerabilities exploited
- Reset compromised credentials
- Update security controls

#### Recovery
- Restore systems from clean backups
- Rebuild compromised systems
- Verify system integrity before returning to production
- Monitor recovered systems for signs of persistence

### Phase 4: Post-Incident Activity
**Objective**: Learn from incident and improve defenses.

#### Lessons Learned
- What happened and when?
- How well did staff and management perform?
- Were documented procedures adequate?
- What information was needed sooner?
- What would be done differently?
- What corrective actions can prevent similar incidents?

#### Retention
- Incident documentation: Minimum 3 years
- Evidence: As required by policy/legal
- Logs: 90 days minimum, 1 year recommended

## Network-Specific Guidance

### Common Network Attack Categories
1. **Denial of Service**: Resource exhaustion attacks
2. **Intrusion**: Unauthorized system access
3. **Reconnaissance**: Information gathering activities
4. **Web Attacks**: Application-layer exploits
5. **Data Breach**: Unauthorized data access/exfiltration

### Network Incident Indicators
- Unexpected outbound connections
- Large data transfers at unusual times
- Login attempts from unusual locations
- Configuration changes without change tickets
- New accounts or elevated privileges

### Evidence Collection for Network Incidents
1. Capture network traffic (packet capture)
2. Preserve firewall and router logs
3. Export SIEM/IDS alerts
4. Document IP addresses and timestamps
5. Capture DNS query logs

## References
- NIST SP 800-61 Rev. 2: https://csrc.nist.gov/publications/detail/sp/800-61/rev-2/final
- NIST Cybersecurity Framework
- ISO/IEC 27035: Information Security Incident Management
