# Penetration test report: Harbor Diagnostics Lab (fictional)

| Engagement | PW-DEMO-2026-001 |
|---|---|
| Client | Harbor Diagnostics Lab (fictional) |
| Tester | Kassim Galeb Mahamound |
| Authorised by | Lab owner (synthetic engagement) |
| Testing window | 2026-12-01 to 2027-03-31 |
| Scope file SHA-256 | `f40864f10948912801e132e4a5e2cba086223e6d788a605031f0644b44ba633e` |
| Report generated | 2026-12-19 23:04 UTC by Pathwarden 0.1.0 |

## 1. Executive summary

We assessed 5 in-scope hosts exposing 13 network services and recorded 22 findings, the most serious rated **Critical**.

| Severity | Critical | High | Medium | Low | Info |
|---|---|---|---|---|---|
| Findings | 4 | 3 | 8 | 5 | 2 |

**2 of 2 crown-jewel assets can be reached by chaining the findings below.** The most likely route to each:

- **Patient results database** (likelihood 81%): reach files01.harbor.example:21 ftp, then exploit PW-003 (vsftpd 2.3.4 backdoored release (CVE-2011-2523)) to gain code execution on files01.harbor.example (p=0.90), then pivot to db01.harbor.example:6379 redis, then exploit PW-004 (Redis accepts commands without authentication) to gain data on db01.harbor.example (Patient results database) (p=0.90).
- **Lab manager workstation** (likelihood 20%): reach files01.harbor.example:21 ftp, then exploit PW-003 (vsftpd 2.3.4 backdoored release (CVE-2011-2523)) to gain code execution on files01.harbor.example (p=0.90), then pivot to ws01.harbor.example:445 microsoft-ds, then exploit PW-014 (SMB message signing not required) to gain code execution on ws01.harbor.example (p=0.23), then read data on ws01.harbor.example (Lab manager workstation).

Fixing **2 findings** cuts every attack path we found to the crown jewels: PW-004 (Redis accepts commands without authentication), PW-014 (SMB message signing not required). Section 3 explains the order.

Scanner output contained data on 2 hosts outside the authorised scope (3 record(s) across all sources). That data was discarded on import and is listed in Appendix B.

## 2. Attack paths to crown jewels

Thick arrows are findings an attacker exploits, labelled with the finding and its estimated success probability. Thin arrows are network reachability. Red nodes are crown-jewel assets.

```mermaid
flowchart LR
    n_attacker(["Tester start position"])
    n_svc_192_0_2_11_21["files01.harbor.example:21 ftp"]
    n_foothold_192_0_2_11{{"Code execution on files01.harbor.example"}}
    n_svc_192_0_2_20_6379["db01.harbor.example:6379 redis"]
    n_data_192_0_2_20[("Data on db01.harbor.example (Patient results database)")]
    n_attacker -->|reachable| n_svc_192_0_2_11_21
    n_svc_192_0_2_11_21 ==>|PW-003 p=0.90| n_foothold_192_0_2_11
    n_foothold_192_0_2_11 -->|pivot| n_svc_192_0_2_20_6379
    n_svc_192_0_2_20_6379 ==>|PW-004 p=0.90| n_data_192_0_2_20
    n_svc_192_0_2_10_443["web01.harbor.example:443 http"]
    n_foothold_192_0_2_10{{"Code execution on web01.harbor.example"}}
    n_attacker -->|reachable| n_svc_192_0_2_10_443
    n_svc_192_0_2_10_443 ==>|PW-002 p=0.54| n_foothold_192_0_2_10
    n_foothold_192_0_2_10 -->|pivot| n_svc_192_0_2_20_6379
    n_svc_192_0_2_10_80["web01.harbor.example:80 http"]
    n_attacker -->|reachable| n_svc_192_0_2_10_80
    n_svc_192_0_2_10_80 ==>|PW-001 p=0.54| n_foothold_192_0_2_10
    n_svc_192_0_2_30_445["ws01.harbor.example:445 microsoft-ds"]
    n_foothold_192_0_2_30{{"Code execution on ws01.harbor.example"}}
    n_data_192_0_2_30[("Data on ws01.harbor.example (Lab manager workstation)")]
    n_foothold_192_0_2_11 -->|pivot| n_svc_192_0_2_30_445
    n_svc_192_0_2_30_445 ==>|PW-014 p=0.23| n_foothold_192_0_2_30
    n_foothold_192_0_2_30 -->|owns the host's data| n_data_192_0_2_30
    n_foothold_192_0_2_10 -->|pivot| n_svc_192_0_2_30_445
    style n_data_192_0_2_30 fill:#fde2e1,stroke:#c0392b,stroke-width:2px
    style n_data_192_0_2_20 fill:#fde2e1,stroke:#c0392b,stroke-width:2px
```

### Patient results database

| # | Likelihood | Chain |
|---|---|---|
| 1 | 81% | reach files01.harbor.example:21 ftp → exploit PW-003 (vsftpd 2.3.4 backdoored release (CVE-2011-2523)) to gain code execution on files01.harbor.example (p=0.90) → pivot to db01.harbor.example:6379 redis → exploit PW-004 (Redis accepts commands without authentication) to gain data on db01.harbor.example (Patient results database) (p=0.90) |
| 2 | 49% | reach web01.harbor.example:443 http → exploit PW-002 (Apache HTTP Server 2.4.49/2.4.50 path traversal leading to remote code execution (CVE-2021-42013)) to gain code execution on web01.harbor.example (p=0.54) → pivot to db01.harbor.example:6379 redis → exploit PW-004 (Redis accepts commands without authentication) to gain data on db01.harbor.example (Patient results database) (p=0.90) |
| 3 | 49% | reach web01.harbor.example:80 http → exploit PW-001 (Apache HTTP Server 2.4.49/2.4.50 path traversal leading to remote code execution (CVE-2021-42013)) to gain code execution on web01.harbor.example (p=0.54) → pivot to db01.harbor.example:6379 redis → exploit PW-004 (Redis accepts commands without authentication) to gain data on db01.harbor.example (Patient results database) (p=0.90) |
| 4 | 20% | reach files01.harbor.example:445 microsoft-ds → exploit PW-013 (SMB message signing not required) to gain code execution on files01.harbor.example (p=0.23) → pivot to db01.harbor.example:6379 redis → exploit PW-004 (Redis accepts commands without authentication) to gain data on db01.harbor.example (Patient results database) (p=0.90) |
| 5 | 15% | reach web01.harbor.example:22 ssh → exploit PW-005 (OpenSSH signal handler race condition (regreSSHion) (CVE-2024-6387)) to gain code execution on web01.harbor.example (p=0.17) → pivot to db01.harbor.example:6379 redis → exploit PW-004 (Redis accepts commands without authentication) to gain data on db01.harbor.example (Patient results database) (p=0.90) |

### Lab manager workstation

| # | Likelihood | Chain |
|---|---|---|
| 1 | 20% | reach files01.harbor.example:21 ftp → exploit PW-003 (vsftpd 2.3.4 backdoored release (CVE-2011-2523)) to gain code execution on files01.harbor.example (p=0.90) → pivot to ws01.harbor.example:445 microsoft-ds → exploit PW-014 (SMB message signing not required) to gain code execution on ws01.harbor.example (p=0.23) → read data on ws01.harbor.example (Lab manager workstation) |
| 2 | 12% | reach web01.harbor.example:443 http → exploit PW-002 (Apache HTTP Server 2.4.49/2.4.50 path traversal leading to remote code execution (CVE-2021-42013)) to gain code execution on web01.harbor.example (p=0.54) → pivot to ws01.harbor.example:445 microsoft-ds → exploit PW-014 (SMB message signing not required) to gain code execution on ws01.harbor.example (p=0.23) → read data on ws01.harbor.example (Lab manager workstation) |
| 3 | 12% | reach web01.harbor.example:80 http → exploit PW-001 (Apache HTTP Server 2.4.49/2.4.50 path traversal leading to remote code execution (CVE-2021-42013)) to gain code execution on web01.harbor.example (p=0.54) → pivot to ws01.harbor.example:445 microsoft-ds → exploit PW-014 (SMB message signing not required) to gain code execution on ws01.harbor.example (p=0.23) → read data on ws01.harbor.example (Lab manager workstation) |
| 4 | 5% | reach files01.harbor.example:445 microsoft-ds → exploit PW-013 (SMB message signing not required) to gain code execution on files01.harbor.example (p=0.23) → pivot to ws01.harbor.example:445 microsoft-ds → exploit PW-014 (SMB message signing not required) to gain code execution on ws01.harbor.example (p=0.23) → read data on ws01.harbor.example (Lab manager workstation) |
| 5 | 4% | reach web01.harbor.example:22 ssh → exploit PW-005 (OpenSSH signal handler race condition (regreSSHion) (CVE-2024-6387)) to gain code execution on web01.harbor.example (p=0.17) → pivot to ws01.harbor.example:445 microsoft-ds → exploit PW-014 (SMB message signing not required) to gain code execution on ws01.harbor.example (p=0.23) → read data on ws01.harbor.example (Lab manager workstation) |

Likelihoods come from each finding's CVSS exploitability metrics, scaled for known preconditions and detection confidence, and multiplied along the chain. They rank paths against each other; they are not absolute predictions.

## 3. Fix-first plan

Each row shows what fixing one finding on its own does to the attack paths above.

| Finding | Title | Crown jewels cut off | Risk reduction |
|---|---|---|---|
| PW-004 | Redis accepts commands without authentication | Patient results database | 0.81 |
| PW-014 | SMB message signing not required | Lab manager workstation | 0.20 |
| PW-003 | vsftpd 2.3.4 backdoored release (CVE-2011-2523) | none alone | 0.41 |

Recommended order to close every path (greedy minimal fix set):

1. **PW-004** Redis accepts commands without authentication: afterwards 1 of 2 crown jewels still reachable.
2. **PW-014** SMB message signing not required: afterwards no crown jewel is reachable any more.

After the path-breaking fixes, work through the remaining findings by severity (section 4).

## 4. Findings

| ID | Severity | CVSS | Title | Location | Confidence |
|---|---|---|---|---|---|
| [PW-001](#pw-001) | Critical | 9.8 | Apache HTTP Server 2.4.49/2.4.50 path traversal leading to remote code execution (CVE-2021-42013) | 192.0.2.10:80 | firm |
| [PW-002](#pw-002) | Critical | 9.8 | Apache HTTP Server 2.4.49/2.4.50 path traversal leading to remote code execution (CVE-2021-42013) | 192.0.2.10:443 | firm |
| [PW-003](#pw-003) | Critical | 9.8 | vsftpd 2.3.4 backdoored release (CVE-2011-2523) | 192.0.2.11:21 | firm |
| [PW-004](#pw-004) | Critical | 9.8 | Redis accepts commands without authentication | 192.0.2.20:6379 | firm |
| [PW-005](#pw-005) | High | 8.1 | OpenSSH signal handler race condition (regreSSHion) (CVE-2024-6387) | 192.0.2.10:22 | tentative |
| [PW-006](#pw-006) | High | 7.5 | Apache HTTP Server 2.4.49 path traversal and file disclosure (CVE-2021-41773) | 192.0.2.10:80 | confirmed |
| [PW-007](#pw-007) | High | 7.5 | Apache HTTP Server 2.4.49 path traversal and file disclosure (CVE-2021-41773) | 192.0.2.10:443 | firm |
| [PW-008](#pw-008) | Medium | 6.8 | Telnet exposes credentials in cleartext | 192.0.2.40:23 | firm |
| [PW-009](#pw-009) | Medium | 6.5 | TLS certificate is not trusted | 192.0.2.10:443 | firm |
| [PW-010](#pw-010) | Medium | 6.5 | Anonymous FTP access with a writable directory | 192.0.2.11:21 | firm |
| [PW-011](#pw-011) | Medium | 5.6 | SMBv1 protocol enabled | 192.0.2.11:445 | firm |
| [PW-012](#pw-012) | Medium | 5.3 | FTP transfers credentials and files in cleartext | 192.0.2.11:21 | firm |
| [PW-013](#pw-013) | Medium | 5.3 | SMB message signing not required | 192.0.2.11:445 | firm |
| [PW-014](#pw-014) | Medium | 5.3 | SMB message signing not required | 192.0.2.30:445 | firm |
| [PW-015](#pw-015) | Medium | 4.8 | Deprecated TLS/SSL protocol versions accepted | 192.0.2.10:443 | firm |
| [PW-016](#pw-016) | Low | 3.7 | RDP remote administration exposed | 192.0.2.30:3389 | firm |
| [PW-017](#pw-017) | Low | 3.1 | HTTP security headers missing | 192.0.2.10:80 | firm |
| [PW-018](#pw-018) | Low | 3.1 | HTTP security headers missing | 192.0.2.10:443 | firm |
| [PW-019](#pw-019) | Low | 3.1 | Database service reachable from the tester's network (mysql) | 192.0.2.20:3306 | firm |
| [PW-020](#pw-020) | Low | 3.1 | Database service reachable from the tester's network (redis) | 192.0.2.20:6379 | firm |
| [PW-021](#pw-021) | Info | 0.0 | Web server discloses its software version | 192.0.2.10:80 | firm |
| [PW-022](#pw-022) | Info | 0.0 | Web server discloses its software version | 192.0.2.10:443 | firm |

### PW-001

**Apache HTTP Server 2.4.49/2.4.50 path traversal leading to remote code execution (CVE-2021-42013)**

| Severity | Critical (9.8) |
|---|---|
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| Affected | 192.0.2.10:80 (web01.harbor.example) |
| CVE | CVE-2021-42013 |
| CWE | [CWE-22](https://cwe.mitre.org/data/definitions/22.html) |
| MITRE ATT&CK | [T1190](https://attack.mitre.org/techniques/T1190/) |
| Confidence | firm |
| Detected by | nmap, nuclei |
| Evidence | E-0001, E-0003 |

The service on port 80 identifies itself as Apache httpd 2.4.49 (Unix), a version affected by CVE-2021-42013. Code execution needs mod_cgi (or mod_cgid) enabled; without it the impact is file disclosure.

Observation:

```text
version string: Apache httpd 2.4.49 (Unix)
```

**Remediation.** Upgrade Apache HTTP Server to 2.4.51 or later. Disable mod_cgi where it is not needed.

References: https://nvd.nist.gov/vuln/detail/CVE-2021-42013, https://httpd.apache.org/security/vulnerabilities_24.html

### PW-002

**Apache HTTP Server 2.4.49/2.4.50 path traversal leading to remote code execution (CVE-2021-42013)**

| Severity | Critical (9.8) |
|---|---|
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| Affected | 192.0.2.10:443 (web01.harbor.example) |
| CVE | CVE-2021-42013 |
| CWE | [CWE-22](https://cwe.mitre.org/data/definitions/22.html) |
| MITRE ATT&CK | [T1190](https://attack.mitre.org/techniques/T1190/) |
| Confidence | firm |
| Detected by | nmap, nessus |
| Evidence | E-0001, E-0002 |

The service on port 443 identifies itself as Apache httpd 2.4.49 (Unix), a version affected by CVE-2021-42013. Code execution needs mod_cgi (or mod_cgid) enabled; without it the impact is file disclosure.

Observation:

```text
version string: Apache httpd 2.4.49 (Unix)
```

**Remediation.** Upgrade Apache HTTP Server to 2.4.51 or later. Disable mod_cgi where it is not needed.

References: https://nvd.nist.gov/vuln/detail/CVE-2021-42013, https://httpd.apache.org/security/vulnerabilities_24.html

### PW-003

**vsftpd 2.3.4 backdoored release (CVE-2011-2523)**

| Severity | Critical (9.8) |
|---|---|
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| Affected | 192.0.2.11:21 (files01.harbor.example) |
| CVE | CVE-2011-2523 |
| CWE | [CWE-506](https://cwe.mitre.org/data/definitions/506.html) |
| MITRE ATT&CK | [T1190](https://attack.mitre.org/techniques/T1190/), [T1195.002](https://attack.mitre.org/techniques/T1195/002/) |
| Confidence | firm |
| Detected by | nmap |
| Evidence | E-0001 |

The service on port 21 identifies itself as vsftpd 2.3.4, a version affected by CVE-2011-2523.

Observation:

```text
version string: vsftpd 2.3.4
```

**Remediation.** Remove this build immediately, rebuild the host from a trusted image and install vsftpd from a verified source. Treat the host as possibly compromised.

References: https://nvd.nist.gov/vuln/detail/CVE-2011-2523

### PW-004

**Redis accepts commands without authentication**

| Severity | Critical (9.8) |
|---|---|
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| Affected | 192.0.2.20:6379 (db01.harbor.example) |
| CWE | [CWE-306](https://cwe.mitre.org/data/definitions/306.html) |
| MITRE ATT&CK | [T1190](https://attack.mitre.org/techniques/T1190/), [T1005](https://attack.mitre.org/techniques/T1005/) |
| Confidence | firm |
| Detected by | nmap |
| Evidence | E-0001 |

The Redis server answered an INFO request without credentials. Anyone who can reach it can read and change every key, and Redis features such as CONFIG SET are a well-known route to code execution on the host.

Observation:

```text
Version: 7.0.15
  Operating System: Linux 5.15.0-91-generic x86_64
  Architecture: 64 bits
  Process ID: 811
  Used CPU (sys): 2.31
  Connected clients: 3
  Role: master
```

**Remediation.** Enable authentication (requirepass or ACL users), bind Redis to localhost or the application network only, and rename or disable dangerous commands such as CONFIG.

### PW-005

**OpenSSH signal handler race condition (regreSSHion) (CVE-2024-6387)**

| Severity | High (8.1) |
|---|---|
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| Affected | 192.0.2.10:22 (web01.harbor.example) |
| CVE | CVE-2024-6387 |
| CWE | [CWE-364](https://cwe.mitre.org/data/definitions/364.html) |
| MITRE ATT&CK | [T1190](https://attack.mitre.org/techniques/T1190/), [T1210](https://attack.mitre.org/techniques/T1210/) |
| Confidence | tentative |
| Detected by | nmap |
| Evidence | E-0001 |

The service on port 22 identifies itself as OpenSSH 8.9p1 Ubuntu 3ubuntu0.1 Ubuntu Linux; protocol 2.0, a version affected by CVE-2024-6387. Exploitation depends on winning a timing race and is slow and unreliable in practice. The build string names a distribution package, and distributions often backport fixes without changing the upstream version, so confirm the installed package version with an authenticated check before treating this as confirmed.

Observation:

```text
version string: OpenSSH 8.9p1 Ubuntu 3ubuntu0.1 Ubuntu Linux; protocol 2.0
```

**Remediation.** Upgrade OpenSSH to 9.8p1 or later (or the distribution's patched package). Until then, LoginGraceTime 0 in sshd_config removes the race at the cost of easier connection exhaustion.

References: https://nvd.nist.gov/vuln/detail/CVE-2024-6387, https://www.openssh.com/txt/release-9.8

### PW-006

**Apache HTTP Server 2.4.49 path traversal and file disclosure (CVE-2021-41773)**

| Severity | High (7.5) |
|---|---|
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` |
| Affected | 192.0.2.10:80 (web01.harbor.example) |
| CVE | CVE-2021-41773 |
| CWE | [CWE-22](https://cwe.mitre.org/data/definitions/22.html) |
| MITRE ATT&CK | [T1190](https://attack.mitre.org/techniques/T1190/), [T1083](https://attack.mitre.org/techniques/T1083/) |
| Confidence | confirmed |
| Detected by | nmap, nuclei |
| Evidence | E-0001, E-0003 |

The service on port 80 identifies itself as Apache httpd 2.4.49 (Unix), a version affected by CVE-2021-41773.

Observation:

```text
version string: Apache httpd 2.4.49 (Unix)
matched at http://192.0.2.10/icons/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/hosts
extracted: 127.0.0.1 localhost
```

**Remediation.** Upgrade Apache HTTP Server to 2.4.51 or later and keep `Require all denied` on the filesystem root.

References: https://nvd.nist.gov/vuln/detail/CVE-2021-41773, https://httpd.apache.org/security/vulnerabilities_24.html

### PW-007

**Apache HTTP Server 2.4.49 path traversal and file disclosure (CVE-2021-41773)**

| Severity | High (7.5) |
|---|---|
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` |
| Affected | 192.0.2.10:443 (web01.harbor.example) |
| CVE | CVE-2021-41773 |
| CWE | [CWE-22](https://cwe.mitre.org/data/definitions/22.html) |
| MITRE ATT&CK | [T1190](https://attack.mitre.org/techniques/T1190/), [T1083](https://attack.mitre.org/techniques/T1083/) |
| Confidence | firm |
| Detected by | nmap, nessus |
| Evidence | E-0001, E-0002 |

The service on port 443 identifies itself as Apache httpd 2.4.49 (Unix), a version affected by CVE-2021-41773.

Observation:

```text
version string: Apache httpd 2.4.49 (Unix)
```

**Remediation.** Upgrade Apache HTTP Server to 2.4.51 or later and keep `Require all denied` on the filesystem root.

References: https://nvd.nist.gov/vuln/detail/CVE-2021-41773, https://httpd.apache.org/security/vulnerabilities_24.html

### PW-008

**Telnet exposes credentials in cleartext**

| Severity | Medium (6.8) |
|---|---|
| CVSS v3.1 | `CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N` |
| Affected | 192.0.2.40:23 (legacy-ctl.harbor.example) |
| CWE | [CWE-319](https://cwe.mitre.org/data/definitions/319.html) |
| MITRE ATT&CK | [T1040](https://attack.mitre.org/techniques/T1040/), [T1021](https://attack.mitre.org/techniques/T1021/) |
| Confidence | firm |
| Detected by | nmap |
| Evidence | E-0001 |

Telnet sends usernames, passwords and the whole session unencrypted. Anyone on the network path can capture administrator credentials.

Observation:

```text
open service: 23/tcp telnet (BusyBox telnetd)
```

**Remediation.** Disable Telnet and use SSH with key-based authentication.

### PW-009

**TLS certificate is not trusted**

| Severity | Medium (6.5) |
|---|---|
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N` |
| Affected | 192.0.2.10:443 (web01.harbor.example) |
| CWE | [CWE-295](https://cwe.mitre.org/data/definitions/295.html) |
| MITRE ATT&CK | [T1557](https://attack.mitre.org/techniques/T1557/) |
| Confidence | firm |
| Detected by | nmap, nessus |
| Evidence | E-0001, E-0002 |

The certificate presented on port 443 does not validate (self-signed certificate (subject equals issuer)). Users learn to click through warnings, which makes interception attacks practical.

Observation:

```text
self-signed certificate (subject equals issuer)
The certificate chain ends in an unrecognized self-signed certificate.
```

**Remediation.** Issue a certificate from a trusted (public or internal enterprise) CA and deploy that CA to clients.

### PW-010

**Anonymous FTP access with a writable directory**

| Severity | Medium (6.5) |
|---|---|
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N` |
| Affected | 192.0.2.11:21 (files01.harbor.example) |
| CWE | [CWE-284](https://cwe.mitre.org/data/definitions/284.html) |
| MITRE ATT&CK | [T1083](https://attack.mitre.org/techniques/T1083/), [T1078](https://attack.mitre.org/techniques/T1078/) |
| Confidence | firm |
| Detected by | nmap |
| Evidence | E-0001 |

The FTP server accepts the anonymous account. Anyone who can reach it can list and download files and upload new ones.

Observation:

```text
Anonymous FTP login allowed (FTP code 230)
drwxrwxrwx    2 0        0            4096 Dec 01 09:00 incoming [NSE: writeable]
-rw-r--r--    1 0        0           18233 Nov 30 17:44 results-export-template.csv
```

**Remediation.** Disable anonymous login (anonymous_enable=NO for vsftpd) unless a public download area is required, and never allow anonymous writes.

### PW-011

**SMBv1 protocol enabled**

| Severity | Medium (5.6) |
|---|---|
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L` |
| Affected | 192.0.2.11:445 (files01.harbor.example) |
| CWE | [CWE-693](https://cwe.mitre.org/data/definitions/693.html) |
| MITRE ATT&CK | [T1210](https://attack.mitre.org/techniques/T1210/) |
| Confidence | firm |
| Detected by | nmap |
| Evidence | E-0001 |

The host still negotiates SMBv1, the protocol version abused by EternalBlue-era worms. It offers no protection that later versions lack and Microsoft has deprecated it.

Observation:

```text
dialects: 
    NT LM 0.12 (SMBv1) [dangerous, but default]
    2:0:2
    2:1:0
    3:0:0
    3:1:1
```

**Remediation.** Disable SMBv1 (Set-SmbServerConfiguration -EnableSMB1Protocol $false) after checking no legacy client needs it.

### PW-012

**FTP transfers credentials and files in cleartext**

| Severity | Medium (5.3) |
|---|---|
| CVSS v3.1 | `CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N` |
| Affected | 192.0.2.11:21 (files01.harbor.example) |
| CWE | [CWE-319](https://cwe.mitre.org/data/definitions/319.html) |
| MITRE ATT&CK | [T1040](https://attack.mitre.org/techniques/T1040/) |
| Confidence | firm |
| Detected by | nmap |
| Evidence | E-0001 |

FTP authenticates and transfers data without encryption, so credentials and files can be read on the network path.

Observation:

```text
open service: 21/tcp ftp (vsftpd 2.3.4)
```

**Remediation.** Replace FTP with SFTP, or require explicit FTPS (AUTH TLS) for every session.

### PW-013

**SMB message signing not required**

| Severity | Medium (5.3) |
|---|---|
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N` |
| Affected | 192.0.2.11:445 (files01.harbor.example) |
| CWE | [CWE-347](https://cwe.mitre.org/data/definitions/347.html) |
| MITRE ATT&CK | [T1557.001](https://attack.mitre.org/techniques/T1557/001/) |
| Confidence | firm |
| Detected by | nmap |
| Evidence | E-0001 |

The SMB server does not require signing, so an attacker who can capture an authentication attempt (for example through name-resolution poisoning) can relay it to this host and act as that user.

Observation:

```text
3:1:1: 
    Message signing enabled but not required
```

**Remediation.** Require SMB signing on servers and clients (Group Policy: 'Microsoft network server: Digitally sign communications (always)').

### PW-014

**SMB message signing not required**

| Severity | Medium (5.3) |
|---|---|
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N` |
| Affected | 192.0.2.30:445 (ws01.harbor.example) |
| CWE | [CWE-347](https://cwe.mitre.org/data/definitions/347.html) |
| MITRE ATT&CK | [T1557.001](https://attack.mitre.org/techniques/T1557/001/) |
| Confidence | firm |
| Detected by | nmap, nessus |
| Evidence | E-0001, E-0002 |

The SMB server does not require signing, so an attacker who can capture an authentication attempt (for example through name-resolution poisoning) can relay it to this host and act as that user.

Observation:

```text
3:1:1: 
    Message signing enabled but not required
```

**Remediation.** Require SMB signing on servers and clients (Group Policy: 'Microsoft network server: Digitally sign communications (always)').

### PW-015

**Deprecated TLS/SSL protocol versions accepted**

| Severity | Medium (4.8) |
|---|---|
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N` |
| Affected | 192.0.2.10:443 (web01.harbor.example) |
| CWE | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) |
| MITRE ATT&CK | [T1557](https://attack.mitre.org/techniques/T1557/) |
| Confidence | firm |
| Detected by | nmap, nessus |
| Evidence | E-0001, E-0002 |

The service accepts TLSv1.0, which RFC 8996 deprecated.

Observation:

```text
accepted: TLSv1.0
```

**Remediation.** Allow only TLS 1.2 and TLS 1.3.

### PW-016

**RDP remote administration exposed**

| Severity | Low (3.7) |
|---|---|
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| Affected | 192.0.2.30:3389 (ws01.harbor.example) |
| CWE | [CWE-284](https://cwe.mitre.org/data/definitions/284.html) |
| MITRE ATT&CK | [T1021.001](https://attack.mitre.org/techniques/T1021/001/), [T1110.003](https://attack.mitre.org/techniques/T1110/003/) |
| Confidence | firm |
| Detected by | nmap |
| Evidence | E-0001 |

RDP is reachable from the tester's network, which invites password spraying and exposes the host to any future pre-authentication vulnerability.

Observation:

```text
open service: 3389/tcp ms-wbt-server (Microsoft Terminal Services)
```

**Remediation.** Put RDP behind a VPN or a jump host with multi-factor authentication, and enable Network Level Authentication for RDP.

### PW-017

**HTTP security headers missing**

| Severity | Low (3.1) |
|---|---|
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N` |
| Affected | 192.0.2.10:80 (web01.harbor.example) |
| CWE | [CWE-693](https://cwe.mitre.org/data/definitions/693.html) |
| MITRE ATT&CK | [T1189](https://attack.mitre.org/techniques/T1189/) |
| Confidence | firm |
| Detected by | nmap, nuclei |
| Evidence | E-0001, E-0003 |

The web server does not send Content-Security-Policy, X-Content-Type-Options, X-Frame-Options. These headers are cheap defence in depth against cross-site scripting, clickjacking, MIME sniffing and protocol downgrade.

Observation:

```text
missing: Content-Security-Policy, X-Content-Type-Options, X-Frame-Options
```

**Remediation.** Add the missing headers at the web server or reverse proxy, starting with a report-only CSP.

### PW-018

**HTTP security headers missing**

| Severity | Low (3.1) |
|---|---|
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N` |
| Affected | 192.0.2.10:443 (web01.harbor.example) |
| CWE | [CWE-693](https://cwe.mitre.org/data/definitions/693.html) |
| MITRE ATT&CK | [T1189](https://attack.mitre.org/techniques/T1189/) |
| Confidence | firm |
| Detected by | nmap, nessus |
| Evidence | E-0001, E-0002 |

The web server does not send Content-Security-Policy, X-Content-Type-Options, X-Frame-Options, Strict-Transport-Security. These headers are cheap defence in depth against cross-site scripting, clickjacking, MIME sniffing and protocol downgrade.

Observation:

```text
missing: Content-Security-Policy, X-Content-Type-Options, X-Frame-Options, Strict-Transport-Security
```

**Remediation.** Add the missing headers at the web server or reverse proxy, starting with a report-only CSP.

### PW-019

**Database service reachable from the tester's network (mysql)**

| Severity | Low (3.1) |
|---|---|
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N` |
| Affected | 192.0.2.20:3306 (db01.harbor.example) |
| CWE | [CWE-284](https://cwe.mitre.org/data/definitions/284.html) |
| MITRE ATT&CK | [T1046](https://attack.mitre.org/techniques/T1046/) |
| Confidence | firm |
| Detected by | nmap |
| Evidence | E-0001 |

A database listener is reachable from the tester's position. Databases should only accept connections from the application tier that needs them.

Observation:

```text
open service: 3306/tcp mysql (MySQL 5.7.44)
```

**Remediation.** Restrict the listener with host firewall rules or network segmentation to the application servers only.

### PW-020

**Database service reachable from the tester's network (redis)**

| Severity | Low (3.1) |
|---|---|
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N` |
| Affected | 192.0.2.20:6379 (db01.harbor.example) |
| CWE | [CWE-284](https://cwe.mitre.org/data/definitions/284.html) |
| MITRE ATT&CK | [T1046](https://attack.mitre.org/techniques/T1046/) |
| Confidence | firm |
| Detected by | nmap |
| Evidence | E-0001 |

A database listener is reachable from the tester's position. Databases should only accept connections from the application tier that needs them.

Observation:

```text
open service: 6379/tcp redis (Redis key-value store 7.0.15)
```

**Remediation.** Restrict the listener with host firewall rules or network segmentation to the application servers only.

### PW-021

**Web server discloses its software version**

| Severity | Info (0.0) |
|---|---|
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N` |
| Affected | 192.0.2.10:80 (web01.harbor.example) |
| CWE | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) |
| MITRE ATT&CK | [T1592.002](https://attack.mitre.org/techniques/T1592/002/) |
| Confidence | firm |
| Detected by | nmap, nuclei |
| Evidence | E-0001, E-0003 |

The Server header reads 'Apache/2.4.49 (Unix)', which tells an attacker exactly which advisories to try.

Observation:

```text
Server: Apache/2.4.49 (Unix)
```

**Remediation.** Hide the version (ServerTokens Prod for Apache, server_tokens off for nginx).

### PW-022

**Web server discloses its software version**

| Severity | Info (0.0) |
|---|---|
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N` |
| Affected | 192.0.2.10:443 (web01.harbor.example) |
| CWE | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) |
| MITRE ATT&CK | [T1592.002](https://attack.mitre.org/techniques/T1592/002/) |
| Confidence | firm |
| Detected by | nmap, nessus |
| Evidence | E-0001, E-0002 |

The Server header reads 'Apache/2.4.49 (Unix)', which tells an attacker exactly which advisories to try.

Observation:

```text
Server: Apache/2.4.49 (Unix)
```

**Remediation.** Hide the version (ServerTokens Prod for Apache, server_tokens off for nginx).

## 5. Scope and method

In scope: 192.0.2.0/24, *.harbor.example.

Excluded: 192.0.2.254/32.

Authorised activities: analysis, discovery, http-checks, import, service-detection. Rate limit 20 connections per second, at most 32 at once.

Every target was checked against the signed scope file before any packet was sent or any imported data was accepted, and every decision is recorded in the hash-chained audit log (Appendix C).

| Data source | Tool | Evidence | Hosts kept | Hosts dropped | Collected |
|---|---|---|---|---|---|
| lab-nmap.xml | nmap | E-0001 | 5 | 1 | 2026-12-10T08:00:00+00:00 |
| lab-nessus.nessus | nessus | E-0002 | 2 | 1 | 2026-12-10T09:12:01+00:00 |
| lab-nuclei.jsonl | nuclei | E-0003 | 1 | 1 | 2026-12-10T10:04:09.001000+00:00 |

## Appendix A. Host inventory

| Host | Name | OS | Open services |
|---|---|---|---|
| 192.0.2.10 | web01.harbor.example | Linux 5.15 | 22/ssh OpenSSH 8.9p1 Ubuntu 3ubuntu0.1, 80/http Apache httpd 2.4.49, 443/http Apache httpd 2.4.49 |
| 192.0.2.11 | files01.harbor.example | Linux 4.15 | 21/ftp vsftpd 2.3.4, 139/netbios-ssn Samba smbd 4.6.2, 445/microsoft-ds Samba smbd 4.6.2 |
| 192.0.2.20 | db01.harbor.example | Linux 5.15 | 22/ssh OpenSSH 9.8p1, 3306/mysql MySQL 5.7.44, 6379/redis Redis key-value store 7.0.15 |
| 192.0.2.30 | ws01.harbor.example | Microsoft Windows 10 22H2 | 135/msrpc Microsoft Windows RPC, 445/microsoft-ds, 3389/ms-wbt-server Microsoft Terminal Services |
| 192.0.2.40 | legacy-ctl.harbor.example | Linux 2.6.32 | 23/telnet BusyBox telnetd |

## Appendix B. Out-of-scope data discarded

| Host | Source evidence | Reason |
|---|---|---|
| 203.0.113.50 | E-0001 | 203.0.113.50 is not inside any included network |
| 198.51.100.7 | E-0002 | 198.51.100.7 is not inside any included network |
| 203.0.113.50 | E-0003 | 203.0.113.50 is not inside any included network |

## Appendix C. Evidence and audit integrity

| Evidence | File | SHA-256 | Stored |
|---|---|---|---|
| E-0001 | lab-nmap.xml | `23a0c4edc4e8ac24…` | 2026-12-19T23:04:41+00:00 |
| E-0002 | lab-nessus.nessus | `48b69f212c825b17…` | 2026-12-19T23:04:41+00:00 |
| E-0003 | lab-nuclei.jsonl | `64f0141ea2178a4a…` | 2026-12-19T23:04:41+00:00 |

- Evidence re-hashed at report time: all match.
- Audit log: verified, 19 records verified, head fe380066a44b0d74.
- Scope signature: HMAC-SHA256 by Lab owner (synthetic engagement) at 2026-11-30T12:00:00+00:00.

