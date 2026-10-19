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

# Windows Logon Types Quick Reference

| Logon Type | Meaning | SOC / Detection Relevance |
| :---: | :--- | :--- |
| **2** | Interactive — Local keyboard & monitor login | Normal physical desktop logon |
| **3** | Network — Accessing remote resources (SMB, IIS, RPC) | File shares, printer connections, and **Pass-the-Hash** lateral movement |
| **4** | Batch — Scheduled task context | Automation scripts or malicious persistence via Scheduled Tasks |
| **5** | Service — System service startup | Background applications and standard services launching |
| **7** | Unlock — Workstation screen unlock | A user returning to a previously locked desktop session |
| **9** | NewCredentials — Clones session locally with new network credentials | Staging credentials locally for lateral movement (e.g., `runas /netonly` or Mimikatz PtH) |
| **10** | RemoteInteractive — RDP or Terminal Services | Remote GUI access, RDP brute-force detection, or RDP tunneling |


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
## Quick Detection Wins (Spotting the Anomalies)

* **Service Accounts using a Desktop GUI (Type 2 or 10)**
  * *The Issue:* Background service accounts (like database or backup accounts) should never log into a computer's desktop screen. 
  * *SOC Meaning:* If they do, an attacker is likely using a compromised service account password to browse the system.

* **Admins RDPing into regular laptops (Type 10)**
  * *The Issue:* Network administrators rarely use Remote Desktop (RDP) to log into a standard employee's computer. 
  * *SOC Meaning:* This usually indicates an attacker is actively moving sideways (lateral movement) through your network.

* **Sudden spikes in login failures (Type 10 or 3)**
  * *The Issue:* Dozens of failed RDP (Type 10) or network (Type 3) login attempts occurring in just a few minutes.
  * *SOC Meaning:* Someone is running an automated script to actively guess passwords (brute force or password spray).

* **The "Two Places at Once" anomaly (Type 3)**
  * *The Issue:* An employee is sitting at their desk typing locally (Type 2), but their account suddenly connects to a server from a completely different or unknown IP address (Type 3) at the exact same time.
  * *SOC Meaning:* The employee's password has likely been stolen and is being used remotely by an attacker.
 
   # Ports, Meaning, and Suspicion Level

> **Suspicion level** is a default triage priority. A port alone never decides severity. Check the process, source, destination, user, and timing before concluding.

| Port | Service | Meaning | Default level | Raise it when |
|------|---------|---------|:-------------:|---------------|
| 53 | DNS | Translates domain names to IP addresses | 🟢 Low | Long or random subdomains, many queries to one domain, or a host using an external DNS server |
| 80 | HTTP | Unencrypted web traffic | 🟢 Low | A non-browser process, or a rare destination |
| 443 | HTTPS | Encrypted web traffic | 🟢 Low | Rare destination, first-time contact, or a process that shouldn't use the web |
| 137 | NetBIOS Name Service | Windows name lookup on the local network | 🟢 Low | Bursts of replies from one unexpected host (possible poisoning) |
| 1900 | SSDP / UPnP | Devices announcing themselves on the local network | 🟢 Low | Traffic from or to outside the local network |
| 2055 | NetFlow | Routers and switches send traffic statistics to a collector (common default) | 🟢 Low | A host that isn't network gear is sending it |
| 5353 | mDNS | Local name resolution without a DNS server | 🟢 Low | Traffic crossing network segments |
| 5355 | LLMNR | Windows local name resolution fallback | 🟡 Medium | Responses from a host that isn't a normal resolver (possible credential capture) |
| 22 | SSH | Encrypted remote command-line access | 🟡 Medium | A Windows workstation connecting out, an external source, or an unusual account |
| 445 | SMB | Windows file sharing and remote service access | 🟠 High | Workstation-to-workstation traffic, external source, or a new account |
| 5985 | WinRM (HTTP) | Windows remote management and remote PowerShell | 🟠 High | Unexpected source, a non-admin host, or an odd account |
| 3389 | RDP | Remote Desktop access to Windows machines | 🟠 High | External source, odd hours, or repeated failed logons before a success |

## Legend

- 🟢 **Low:** background noise on most networks. Check only if something else looks off.
- 🟡 **Medium:** common but abusable. Verify source and destination.
- 🟠 **High:** used for remote access and lateral movement. Even a few events deserve a look.
