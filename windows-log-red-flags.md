# Windows Log Red Flags — SOC Analyst Cheat Sheet

A quick-reference list of what to actually look for when hunting through Windows Event Logs, Sysmon, and network logs. Built while working through BOTSv1 in Splunk.

**Core rule:** Baseline first. Anything rare, unexplained, disguised, or that fails the "why would a normal employee do this" test is signal. Everything else is noise.

---

## Process Creation (EventCode 4688 / Sysmon EventID 1)

### LOLBins (Living-off-the-Land Binaries) — legit tools abused by attackers

- `powershell.exe` with `-enc`, `-EncodedCommand`, `-nop`, `-w hidden`, `-exec bypass`
- `certutil.exe` with `-urlcache`, `-decode` — downloads/decodes payloads
- `wmic.exe` — remote execution, process spawning
- `psexec.exe` — lateral movement
- `mshta.exe` — executes malicious HTA/script payloads
- `regsvr32.exe` — "Squiblydoo" technique, bypasses application whitelisting
- `rundll32.exe` — runs arbitrary DLL exports
- `bitsadmin.exe` — stealth background downloads
- `attrib.exe` with `+H +S` flags — hides/disguises dropped files as system files

### Suspicious file paths

- `C:\Users\Public\`
- `\AppData\Roaming\`
- `\Temp\` / `\AppData\Local\Temp\`
- Non-native binaries running directly out of `System32`

### Suspicious naming patterns

- GUID-style filenames: `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}.exe/.bat`
- Random alphanumeric strings
- Typosquats of legit processes: `scvhost.exe`, `svch0st.exe`, `explorer32.exe`

### Suspicious parent → child relationships

- `winword.exe` / `excel.exe` / `outlook.exe` spawning `powershell.exe` or `cmd.exe` → macro/phishing payload
- Browser process spawning `cmd.exe` / `powershell.exe`
- Any Office app spawning `mshta.exe`, `regsvr32.exe`, or `rundll32.exe`

---

## Authentication Logs (4624 / 4625 / 4648 / 4672)

- **4625** repeated rapidly, same account, multiple source IPs → brute force attempt
- **4624** Logon Type 3 (network) at odd hours from an unusual host
- **4624** Logon Type 10 (RDP) from an external or unexpected IP
- **4648** (explicit credentials used) → user authenticating as someone else — lateral movement signal
- **4672** (special/admin privileges assigned) right after a normal logon → privilege escalation
- A successful logon immediately following a burst of failures → brute force that succeeded

---

## Account & Privilege Changes (4720 / 4732 / 4728 / 4738)

- **4720** — new user account created, especially outside normal change-management windows
- **4732 / 4728** — user added to **Administrators** or **Domain Admins** group
- **4738** — account modified (password reset, UAC change) on a privileged account unexpectedly

---

## Scheduled Tasks & Services (4698 / 7045)

- **4698** — new scheduled task created, especially pointing to scripts in `Temp`/`AppData`
- **7045** — new service installed with an unusual binary path or randomized name (classic persistence technique)

---

## PowerShell Logs (4103 / 4104 — Script Block Logging)

- Base64-encoded command blocks — always decode and inspect
- `IEX`, `Invoke-Expression`, `DownloadString`, `Net.WebClient` → fileless malware / remote payload fetch
- `-WindowStyle Hidden`

---

## Firewall / Network Logs

- Outbound traffic to rare or never-before-seen external IPs, especially on unusual ports
- Beaconing pattern — same destination, regular time interval (C2 callback signature)
- One internal host suddenly talking to many other internal hosts over SMB/RDP → lateral movement / internal scan
- DNS queries to freshly registered or algorithmically-generated-looking domains (DGA)

---

## Web Server Logs (IIS / Apache)

- Repeated 404s across many different paths in seconds → directory brute-forcing/scanning
- SQLi patterns in URL/query string: `' OR 1=1`, `UNION SELECT`, `--`
- Unusual User-Agent strings — empty, `curl`, `python-requests`, known scanner tools
- POST to an unexpected file-upload endpoint followed by a GET to a `.php`/`.aspx` in the same upload dir → webshell drop

---

## Case Study — BOTSv1 (bob.smith)

Real example pulled from BOTSv1 dataset, EventCode 4688, account `bob.smith`:

```
attrib  +R +H +S +A *.cui
```

- `+R` Read-only, `+H` Hidden, `+S` System flag, `+A` Archive
- Translation: hide, lock, and disguise `.cui` files as protected Windows system files
- No legit reason for an employee to do this manually → concealment behavior

```
cmd.exe /c "C:\Windows\system32\{A6D608F0-0BDE-491A-97AE-5C4B05D86E01}.bat"
```

- GUID-style filename in `System32` — not human-readable, not something a real admin names a script
- Classic malware technique: randomize filename per infection to dodge signature-based AV detection

**Together:** payload dropped via GUID-named `.bat` → immediately hidden/disguised via `attrib`. Two-step infection + concealment pattern.