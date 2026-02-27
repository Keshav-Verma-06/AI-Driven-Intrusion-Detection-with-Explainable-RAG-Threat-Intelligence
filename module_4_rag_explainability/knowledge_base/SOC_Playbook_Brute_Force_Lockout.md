# SOC Playbook: Brute Force Attack Detection and Lockout

## Playbook Metadata
- **Title**: Brute Force Attack Detection and Lockout
- **Version**: 1.0
- **Last Updated**: 2024
- **MITRE Technique**: T1110 - Brute Force
- **Severity**: High
- **Estimated Time**: 30-45 minutes

## Trigger Conditions
This playbook is activated when:
- SIEM alerts for multiple failed authentication attempts
- Anomaly detection flags high `failed_auth_count` or `auth_failure_ratio`
- Account lockout thresholds exceeded
- Authentication rate exceeds baseline
- User reports of account lockout

## Attack Pattern Recognition

### Authentication Attack Types
| Type | Pattern | MITRE Sub-technique |
|------|---------|---------------------|
| Password Guessing | Many attempts, same user | T1110.001 |
| Password Spraying | Few attempts, many users | T1110.003 |
| Credential Stuffing | Known creds, many users | T1110.004 |
| Dictionary Attack | Wordlist-based attempts | T1110.001 |

### Detection Thresholds
| Metric | Normal | Alert | Critical |
|--------|--------|-------|----------|
| Failed logins/user/5min | <3 | >5 | >20 |
| Failed logins/IP/5min | <10 | >25 | >100 |
| Unique users failed/IP/5min | <5 | >15 | >50 |
| Success after failures | Expected | Investigate | Confirm compromise |

## Triage Checklist

### Step 1: Initial Assessment (5 minutes)
- [ ] Identify source IP address(es)
- [ ] Determine targeted accounts
- [ ] Check geographic origin
- [ ] Review authentication service (SSH, RDP, Web, VPN)
- [ ] Check if any attempts succeeded

### Step 2: Classification
| Scenario | Priority | Action |
|----------|----------|--------|
| External → Multiple accounts | High | Block IP, monitor accounts |
| External → Single account | Medium | Lockout, contact user |
| Internal → Multiple accounts | Critical | Isolate source, investigate |
| Post-success attack | Critical | Immediate containment |

## Response Procedures

### Phase 1: Immediate Containment

#### Block Attack Source
```powershell
# Windows Firewall
New-NetFirewallRule -DisplayName "Block Brute Force Attacker" `
    -Direction Inbound -Action Block -RemoteAddress $attackerIP
```

```bash
# Linux iptables
iptables -A INPUT -s $ATTACKER_IP -j DROP
```

#### Temporary Account Lockout
```powershell
# Active Directory
Set-ADUser -Identity $username -Enabled $false
# Enable after investigation
Set-ADUser -Identity $username -Enabled $true -ChangePasswordAtLogon $true
```

```bash
# Linux
passwd -l $username
# Unlock after investigation
passwd -u $username
```

### Phase 2: Investigation

#### Identify Compromised Accounts
```spl
# Splunk - Find successful logins from attacker IP
index=auth action=success src_ip=$ATTACKER_IP$
| stats values(user) by src_ip
```

```spl
# Splunk - Find accounts with success after many failures
index=auth 
| transaction user maxspan=1h
| where eventcount>10 AND match(action, "success")
```

#### Review Attack Scope
- [ ] How many accounts were targeted?
- [ ] Which accounts received most attempts?
- [ ] Are targeted accounts related (same department, privilege level)?
- [ ] Did any attempts succeed?

### Phase 3: Remediation

#### If No Compromise Detected
1. Block attacker IP for 30 days minimum
2. Reset failed login counter for affected accounts
3. Review lockout policies (may need adjustment)
4. Document incident

#### If Compromise Detected
1. Disable compromised account immediately
2. Terminate all active sessions for user
3. Force password reset for compromised account
4. Review account activity since compromise time
5. Check for privilege escalation attempts
6. Check for lateral movement
7. Enable or verify MFA

### Password Reset Procedure
```powershell
# Active Directory force reset
Set-ADUser -Identity $username -ChangePasswordAtLogon $true
Set-ADAccountPassword -Identity $username -Reset -NewPassword (Read-Host -AsSecureString "New Password")
```

## Automated Response Rules

### Fail2Ban Configuration (Linux)
```ini
[DEFAULT]
bantime = 3600
findtime = 600
maxretry = 5

[sshd]
enabled = true
port = ssh
filter = sshd
logpath = /var/log/auth.log
maxretry = 3
```

### Windows Account Lockout Policy
```
Account lockout threshold: 5 invalid attempts
Account lockout duration: 15 minutes
Reset account lockout counter after: 15 minutes
```

## Escalation Criteria
Escalate to Incident Commander if:
- Attack succeeded and session established
- Highly privileged account targeted
- Attack originates from internal system
- Large-scale password spraying (>100 accounts)
- Pattern matches known threat actor TTPs

## Investigation Queries

### Splunk - Attack Timeline
```spl
index=auth src_ip=$ATTACKER_IP$
| timechart span=1m count by action
```

### Splunk - Password Spray Detection
```spl
index=auth action=failure
| stats dc(user) as unique_users count by src_ip
| where unique_users > 10 AND count/unique_users < 5
```

## Post-Incident Actions

1. **Strengthen Controls**
   - Enable MFA if not already
   - Review password policy
   - Implement CAPTCHA after failures

2. **Update Defenses**
   - Add attacker IP to permanent blocklist
   - Tune detection rules based on findings
   - Update threat intel

3. **User Communication**
   - Notify targeted users
   - Remind of password best practices
   - Alert to phishing risk post-attack

## References
- MITRE ATT&CK T1110
- NIST SP 800-63B Digital Identity Guidelines
- CIS Controls v8 - Control 5: Account Management
