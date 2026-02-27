# MITRE ATT&CK: T1110 - Brute Force

## Technique Information
- **ID**: T1110
- **Name**: Brute Force
- **Tactic**: Credential Access
- **Platform**: Windows, Linux, macOS, Azure AD, Office 365, SaaS, Network
- **Sub-techniques**: 
  - T1110.001: Password Guessing
  - T1110.002: Password Cracking
  - T1110.003: Password Spraying
  - T1110.004: Credential Stuffing
- **Data Sources**: Authentication Logs, Network Traffic, User Account Activity

## Description
Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Brute forcing involves systematically attempting all possible passwords or using wordlists to discover valid credentials.

### Attack Variants
1. **Password Guessing (T1110.001)**: Try common passwords against known usernames
2. **Password Cracking (T1110.002)**: Offline cracking of password hashes
3. **Password Spraying (T1110.003)**: Few common passwords against many accounts
4. **Credential Stuffing (T1110.004)**: Use leaked credentials from other breaches

## Detection Indicators
### Log-Based Detection
- **High Failed Auth Rate**: Many failed login attempts in short time (>10 failures/minute)
- **Multiple Account Targets**: Failed logins across many usernames from single source
- **Geographic Anomalies**: Logins from unexpected locations or rapid location changes
- **Off-Hours Activity**: Authentication attempts during unusual hours

### Feature Patterns (Anomaly Detection)
- `failed_auth_count` > 5 in 5-minute window
- `auth_failure_ratio` > 0.8 (most attempts failing)
- `unique_usernames_targeted` > 10 from single source
- `conn_rate` to auth services elevated
- `time_between_attempts` < 1 second (automated attack)

### Network Patterns
- High connection rate to SSH (22), RDP (3389), SMB (445)
- Connections to multiple authentication endpoints
- POST requests to login forms with high frequency

## Mitigations
1. **Account Lockout Policies**: Lock accounts after N failed attempts (e.g., 5 failures = 15 min lockout)
2. **Multi-Factor Authentication**: Require MFA for all remote access and sensitive accounts
3. **Password Policies**: Enforce strong passwords, check against breach databases
4. **Rate Limiting**: Limit login attempts per IP and per account
5. **CAPTCHA**: Implement CAPTCHA after failed attempts
6. **Monitoring**: Alert on authentication anomalies
7. **Credential Hygiene**: Regular password rotation, no password reuse

## Response Playbook
1. **Immediate**: Block attacking IP at firewall, enable temporary lockout
2. **Account Review**: Check if any accounts were compromised during attack window
3. **Password Reset**: Force password reset for targeted accounts
4. **Source Analysis**: Identify if attack is from known bad IPs, review geolocation
5. **Log Correlation**: Check for successful auth from suspicious IPs
6. **User Notification**: Alert users whose accounts were targeted
7. **MFA Enforcement**: Enable MFA for high-value targets if not already enabled

## Indicators of Compromise
- Failed login counts exceeding baseline by >3 standard deviations
- Login attempts using default/common passwords (admin, password123, etc.)
- Authentication from TOR exit nodes or known proxy services
- Rapid sequential attempts (sub-second intervals)

## Related Techniques
- T1078: Valid Accounts (post-compromise)
- T1021: Remote Services
- T1133: External Remote Services

## References
- MITRE ATT&CK: https://attack.mitre.org/techniques/T1110/
- NIST SP 800-63B: Digital Identity Guidelines - Authentication
- OWASP: Testing for Brute Force
