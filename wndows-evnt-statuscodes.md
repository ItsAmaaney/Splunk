## 🪟 Critical Windows Event Codes for SOC Analysts

---

### 🔐 Authentication & Logon Events

| EventCode | Event Name | Why it matters |
|-----------|-----------|----------------|
| `4624` | Successful logon | Baseline normal activity — look for anomalies |
| `4625` | Failed logon | Brute force, password spraying detection |
| `4634` | Logoff | Session tracking |
| `4647` | User initiated logoff | Normal user activity |
| `4648` | Logon with explicit credentials | Lateral movement, pass-the-hash attacks |
| `4740` | Account locked out | Result of brute force attack |
| `4767` | Account unlocked | Admin activity after lockout |

---

### 👤 Account Management Events

| EventCode | Event Name | Why it matters |
|-----------|-----------|----------------|
| `4720` | User account created | Attacker creating backdoor accounts |
| `4722` | User account enabled | Reactivating dormant accounts |
| `4723` | Password change attempt | Credential manipulation |
| `4724` | Password reset attempt | Admin or attacker resetting passwords |
| `4725` | User account disabled | Insider threat, covering tracks |
| `4726` | User account deleted | Attacker removing evidence |
| `4728` | User added to security group | Privilege escalation |
| `4732` | User added to local group | Privilege escalation |
| `4756` | User added to universal group | Privilege escalation |

---

### 🔑 Privilege & Access Events

| EventCode | Event Name | Why it matters |
|-----------|-----------|----------------|
| `4672` | Special privileges assigned | Admin/SYSTEM level access granted |
| `4673` | Privileged service called | Sensitive operation performed |
| `4674` | Privileged object operation | Access to sensitive objects |
| `4768` | Kerberos ticket requested (TGT) | Normal AD auth — anomalies = attacks |
| `4769` | Kerberos service ticket requested | Kerberoasting attack detection |
| `4771` | Kerberos pre-auth failed | Brute force against AD accounts |
| `4776` | NTLM authentication attempt | Pass-the-hash detection |

---

### 🖥️ Process & Execution Events (Sysmon)

| EventCode | Event Name | Why it matters |
|-----------|-----------|----------------|
| `1` | Process created | Malware execution, suspicious processes |
| `3` | Network connection | C2 beaconing, lateral movement |
| `7` | Image loaded | DLL injection detection |
| `8` | Remote thread created | Process injection attacks |
| `11` | File created | Malware dropping files |
| `12/13` | Registry modified | Persistence mechanisms |
| `15` | File stream created | Alternate data stream hiding |
| `22` | DNS query | C2 domain detection |

---

### 📁 Object Access & Audit Events

| EventCode | Event Name | Why it matters |
|-----------|-----------|----------------|
| `4663` | Object access attempted | Sensitive file access |
| `4656` | Handle to object requested | File/registry access attempts |
| `4698` | Scheduled task created | Persistence mechanism |
| `4702` | Scheduled task modified | Attacker modifying existing tasks |
| `4699` | Scheduled task deleted | Covering tracks |

---

### 🌐 Network & Firewall Events

| EventCode | Event Name | Why it matters |
|-----------|-----------|----------------|
| `5140` | Network share accessed | Lateral movement via SMB |
| `5145` | Network share object checked | Reconnaissance on shares |
| `5156` | Network connection allowed | Outbound connection tracking |
| `5157` | Network connection blocked | Firewall blocks — attack attempts |

---

### 🚨 Top 10 Must-Know for Tier 1 SOC

| Priority | EventCode | Attack it detects |
|----------|-----------|------------------|
| 1 | `4625` | Brute force / password spraying |
| 2 | `4740` | Account lockout from brute force |
| 3 | `4624` | Successful login after failed attempts |
| 4 | `4672` | Privilege escalation |
| 5 | `4728/4732` | User added to admin group |
| 6 | `4720` | Backdoor account created |
| 7 | `4769` | Kerberoasting |
| 8 | `1` (Sysmon) | Malicious process execution |
| 9 | `3` (Sysmon) | C2 beaconing |
| 10 | `4698` | Persistence via scheduled task |

---

### 🔑 Logon Types for EventCode 4624 / 4625

| Logon Type | Meaning | SOC Relevance |
|------------|---------|---------------|
| `2` | Interactive — local keyboard | Normal desktop login |
| `3` | Network — remote resource | SMB, lateral movement |
| `4` | Batch — scheduled task | Automation |
| `5` | Service — service startup | Normal services |
| `7` | Unlock — screen unlock | Normal |
| `10` | RemoteInteractive — RDP | RDP brute force detection |
| `network` | Pass the hash | Lateral movement |

7045-a System log entry recorded by the Service Control Manager whenever a new service is 
installed on a Windows system

4688-records when a new process is created
#### Common Causes of a 4688 Spike

- **Malicious activity** — rapid command execution, malware spawning child processes (e.g., Office → `cmd.exe`/`powershell.exe`), automated discovery scripts
- **Misconfigured software** — a stuck app/service/scheduled task crashing and restarting in a loop
- **Normal high-volume systems** — domain controllers, web servers, dev machines naturally generate lots of 4688s from routine automated tasks

4826- logs when the system starts up and loads the current Boot Configuration Data (BCD) settings

20001/20003 = Plug and Play driver install events, fire when a new USB device is plugged in

6416 = specifically "a new external device was recognized by the system" (Windows 8+/Server 2012+)

## 🔍 Key Windows Event IDs for SOC Monitoring (malware detctns).

- **4688 (New Process):** Detects **programs launching**. Used to catch malware executing scripts or opening hidden apps.

- **7045 (New Service):** Detects **background software installs**. Used to catch malware setting itself up to survive reboots.

- **4698 (Scheduled Task):** Detects **automated timers**. Used to catch malware scheduling itself to run later or repeatedly.

- **1102 / 104 (Log Cleared):** Detects **wiped evidence**. Used to catch attackers deleting logs to hide their tracks.
