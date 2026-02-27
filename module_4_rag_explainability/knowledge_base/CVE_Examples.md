# High-Profile CVE Examples for Network Security

## CVE Database Reference

This document contains examples of significant CVEs related to network attacks,
providing context for threat intelligence enrichment.

---

## CVE-2024-3400: Palo Alto PAN-OS Command Injection

### Overview
- **CVE ID**: CVE-2024-3400
- **Severity**: Critical (CVSS 10.0)
- **Affected Product**: Palo Alto Networks PAN-OS GlobalProtect
- **Attack Vector**: Network

### Description
A command injection vulnerability in the GlobalProtect feature of Palo Alto
Networks PAN-OS software enables an unauthenticated attacker to execute
arbitrary code with root privileges on the firewall.

### Detection Indicators
- Unusual requests to `/global-protect/portal/css/` endpoints
- Web server anomalies in GlobalProtect logs
- Unexpected process execution on firewall
- Network traffic to unusual external IPs from firewall

### Related MITRE Techniques
- T1190: Exploit Public-Facing Application
- T1059: Command and Script Interpreter

### Mitigation
- Apply vendor patch immediately
- Enable Threat Prevention signatures
- Monitor for IOCs in network traffic
- Disable GlobalProtect if not critical

---

## CVE-2023-44487: HTTP/2 Rapid Reset DDoS

### Overview
- **CVE ID**: CVE-2023-44487
- **Severity**: High (CVSS 7.5)
- **Affected Product**: HTTP/2 protocol implementations
- **Attack Vector**: Network

### Description
The HTTP/2 protocol allows a denial of service attack because request
cancellation can reset many streams quickly. Attackers send a rapid series
of requests and immediately reset them, causing server resource exhaustion.

### Detection Indicators
- Extremely high HTTP/2 stream creation rate
- High ratio of RST_STREAM frames
- Server resource exhaustion (CPU, memory)
- Connection rate spike with low actual data transfer

### Related MITRE Techniques
- T1498: Network Denial of Service
- T1499: Endpoint Denial of Service

### Mitigation
- Update web servers and load balancers
- Implement rate limiting on stream creation
- Configure maximum concurrent streams
- Enable DDoS protection services

---

## CVE-2023-27997: Fortinet FortiOS Heap Buffer Overflow

### Overview
- **CVE ID**: CVE-2023-27997
- **Severity**: Critical (CVSS 9.8)
- **Affected Product**: Fortinet FortiOS SSL-VPN
- **Attack Vector**: Network

### Description
A heap-based buffer overflow vulnerability in FortiOS and FortiProxy SSL-VPN
may allow a remote attacker to execute arbitrary code or commands via
specifically crafted requests.

### Detection Indicators
- Malformed SSL-VPN requests
- Unusual process behavior on FortiGate devices
- Network traffic to suspicious IPs from firewall
- VPN authentication anomalies

### Related MITRE Techniques
- T1190: Exploit Public-Facing Application
- T1133: External Remote Services

### Mitigation
- Upgrade FortiOS to patched version
- Disable SSL-VPN if not required
- Implement network segmentation
- Monitor for exploitation attempts

---

## CVE-2021-44228: Apache Log4j RCE (Log4Shell)

### Overview
- **CVE ID**: CVE-2021-44228
- **Severity**: Critical (CVSS 10.0)
- **Affected Product**: Apache Log4j 2.x
- **Attack Vector**: Network

### Description
Apache Log4j2 <=2.14.1 JNDI features do not protect against attacker-controlled
LDAP and other JNDI related endpoints. An attacker who can control log messages
or log message parameters can execute arbitrary code loaded from LDAP servers.

### Detection Indicators
- Strings containing `${jndi:ldap://` in logs or traffic
- Outbound LDAP/RMI connections from application servers
- Requests with JNDI strings in headers (User-Agent, X-Forwarded-For)
- Unusual Java class loading behavior

### Related MITRE Techniques
- T1190: Exploit Public-Facing Application
- T1059.007: JavaScript/JScript
- T1105: Ingress Tool Transfer

### Mitigation
- Update Log4j to 2.17.0 or later
- Set `log4j2.formatMsgNoLookups=true`
- Remove JndiLookup class from classpath
- Block outbound LDAP/RMI at firewall

---

## CVE-2021-26855: Microsoft Exchange ProxyLogon

### Overview
- **CVE ID**: CVE-2021-26855
- **Severity**: Critical (CVSS 9.8)
- **Affected Product**: Microsoft Exchange Server
- **Attack Vector**: Network

### Description
A server-side request forgery (SSRF) vulnerability in Exchange Server allows
remote attackers to send arbitrary HTTP requests and authenticate as the
Exchange server. Often chained with CVE-2021-27065 for RCE.

### Detection Indicators
- Requests to `/ecp/` with unusual X-BEResource cookie
- Web shells in Exchange directories
- Unexpected SYSTEM process spawning cmd.exe
- Authentication as SYSTEM on Exchange server

### Related MITRE Techniques
- T1190: Exploit Public-Facing Application
- T1505.003: Web Shell
- T1068: Exploitation for Privilege Escalation

### Mitigation
- Apply Microsoft security patches
- Implement WAF rules for known exploit patterns
- Monitor for web shell indicators
- Review Exchange server authentication logs

---

## CVE-2020-1472: Zerologon

### Overview
- **CVE ID**: CVE-2020-1472
- **Severity**: Critical (CVSS 10.0)
- **Affected Product**: Microsoft Netlogon Remote Protocol
- **Attack Vector**: Network

### Description
An elevation of privilege vulnerability exists when an attacker establishes
a vulnerable Netlogon secure channel connection to a domain controller using
the Netlogon Remote Protocol (MS-NRPC). The vulnerability allows authentication
bypass and domain controller compromise.

### Detection Indicators
- Netlogon authentication with all-zero client credentials
- High volume of Netlogon authentication attempts
- Machine account password changes from non-DC
- Unusual domain replication traffic

### Related MITRE Techniques
- T1068: Exploitation for Privilege Escalation
- T1110: Brute Force
- T1003: OS Credential Dumping

### Mitigation
- Apply Windows security patches (August 2020)
- Enable secure RPC for Netlogon
- Monitor for Netlogon exploitation attempts
- Implement network segmentation around DCs

---

## CVE-2019-11510: Pulse Secure VPN File Read

### Overview
- **CVE ID**: CVE-2019-11510
- **Severity**: Critical (CVSS 10.0)
- **Affected Product**: Pulse Secure Pulse Connect Secure
- **Attack Vector**: Network

### Description
An arbitrary file read vulnerability in Pulse Secure Pulse Connect Secure
allows unauthenticated remote attackers to read files from vulnerable devices,
including cached plaintext credentials.

### Detection Indicators
- Requests containing `/../../../` path traversal
- Access to `/data/runtime/mtmp/lmdb/dataa/` paths
- Large file downloads from VPN gateway
- Failed authentication followed by successful auth (credential theft)

### Related MITRE Techniques
- T1190: Exploit Public-Facing Application
- T1552: Unsecured Credentials
- T1133: External Remote Services

### Mitigation
- Upgrade to patched Pulse Secure version
- Reset all VPN user credentials
- Enable MFA for VPN access
- Monitor for IOCs in VPN logs

---

## References
- NIST National Vulnerability Database: https://nvd.nist.gov/
- MITRE CVE List: https://cve.mitre.org/
- CISA Known Exploited Vulnerabilities: https://www.cisa.gov/known-exploited-vulnerabilities
