# SOC Playbook: DDoS Attack Detection and Mitigation

## Playbook Metadata
- **Title**: DDoS Attack Detection and Mitigation
- **Version**: 1.0
- **Last Updated**: 2024
- **MITRE Technique**: T1498 - Network Denial of Service
- **Severity**: Critical
- **Estimated Time**: Ongoing until mitigated

## Trigger Conditions
This playbook is activated when:
- Network/application monitoring shows availability degradation
- Sudden spike in traffic volume (>5x baseline)
- Anomaly detection flags high `conn_rate` or `bytes_in`
- CDN/WAF alerts for attack traffic
- User reports of service unavailability

## DDoS Attack Classification

### By Vector
| Type | Characteristics | Detection |
|------|-----------------|-----------|
| Volumetric | High bandwidth consumption | Traffic volume spike |
| Protocol | Exploit protocol weaknesses | SYN floods, ICMP |
| Application | Target application layer | HTTP floods, Slowloris |

### By Source
| Type | Characteristics |
|------|-----------------|
| Single Source (DoS) | One attack origin |
| Distributed (DDoS) | Multiple attack sources (botnet) |
| Reflected/Amplified | Uses third-party reflectors |

## Severity Assessment

### Impact Matrix
| Metric | Low | Medium | High | Critical |
|--------|-----|--------|------|----------|
| Availability | >95% | 80-95% | 50-80% | <50% |
| Users Affected | <100 | 100-1000 | 1000-10000 | >10000 |
| Revenue Impact | <$1K | $1K-$10K | $10K-$100K | >$100K |

## Response Procedures

### Phase 1: Immediate Response (0-15 minutes)

1. **Confirm Attack**
   - [ ] Verify service degradation is not due to legitimate traffic
   - [ ] Check multiple monitoring sources
   - [ ] Rule out internal issues (hardware, configuration)

2. **Activate DDoS Protection**
   - [ ] Enable CDN/WAF attack mode (Cloudflare, Akamai, AWS Shield)
   - [ ] Set rate limiting to aggressive levels
   - [ ] Enable geographic blocking if appropriate

3. **Notify Stakeholders**
   - [ ] Alert SOC management
   - [ ] Notify NOC for coordination
   - [ ] Prepare customer communication

### Phase 2: Analysis (15-60 minutes)

1. **Traffic Analysis**
   - Identify attack vector (SYN flood, UDP flood, HTTP flood, etc.)
   - Determine source characteristics (IPs, ASNs, geography)
   - Measure attack bandwidth/request rate

2. **Attack Signature Development**
   - Identify patterns unique to attack traffic
   - Create filtering rules based on signatures
   - Test rules to minimize false positives

### Phase 3: Mitigation

#### CDN-Level Controls (Cloudflare Example)
```
# Under Attack Mode
1. Dashboard → Security → Settings → I'm Under Attack Mode: ON

# Rate Limiting Rule
When rate > 100 requests/min from same IP
Then Block for 1 hour

# Firewall Rule
(ip.geoip.country in {"CN" "RU" "KP"}) and not cf.threat_score < 10
→ Challenge
```

#### Network-Level Controls
```bash
# Linux SYN flood protection
sysctl -w net.ipv4.tcp_syncookies=1
sysctl -w net.ipv4.tcp_max_syn_backlog=2048

# iptables rate limiting
iptables -A INPUT -p tcp --syn -m limit --limit 1/s --limit-burst 3 -j ACCEPT
iptables -A INPUT -p tcp --syn -j DROP
```

#### ISP/Upstream Coordination
- Contact ISP for upstream filtering
- Request null routing of attack traffic
- Coordinate BGP blackholing if needed

### Phase 4: Recovery

1. **Gradual Restoration**
   - [ ] Slowly reduce mitigation measures
   - [ ] Monitor for attack resumption
   - [ ] Verify service functionality

2. **Capacity Verification**
   - [ ] Check all services are responding
   - [ ] Verify database connections
   - [ ] Test critical user flows

## Escalation Matrix

| Duration | Traffic Multiple | Action |
|----------|-----------------|--------|
| >10 min | 5x | Activate DDoS service |
| >30 min | 10x | Engage ISP support |
| >1 hour | Any | Executive notification |
| >4 hours | Any | Disaster recovery consideration |

## Post-Incident Actions

1. **Documentation**
   - Record attack timeline
   - Document all mitigation actions
   - Capture attack traffic samples

2. **Analysis**
   - Determine attack attribution if possible
   - Calculate business impact
   - Identify gaps in defenses

3. **Improvements**
   - Update mitigation playbook
   - Increase capacity if needed
   - Review DDoS protection contracts

## Communication Templates

### Internal Notification
```
SUBJECT: [ACTIVE] DDoS Attack - [Service Name]
STATUS: Under attack since [time]
IMPACT: [Availability %], [Users affected]
MITIGATION: [Current actions]
NEXT UPDATE: [Time]
```

### Customer Communication
```
We are currently experiencing a service disruption due to a 
distributed denial of service attack. Our team is actively 
working to mitigate the attack and restore normal service. 
We apologize for any inconvenience and will provide updates 
as the situation develops.
```

## References
- MITRE ATT&CK T1498
- NIST SP 800-61 Section 3.2.3
- Cloudflare DDoS Mitigation Guide
- AWS Shield Best Practices
