# Incident Note: BOTSv1 - USB Persistence & Ejection Block Analysis

## Overview
* **Host:** `we8105desk`
* **Victim Account:** `bob.smith.WAYNECORPINC`
* **Timestamp of Ejection Block:** `2016-08-24 22:32:36`
* **Threat Type:** Removable Media Vector / Masquerading Binary / Persistence Mechanism
* **Status:** Analyzed

---

## Technical Analysis

### 1. Initial USB Interaction & Ejection Veto
Windows System logs recorded a failed USB ejection request for device `USB\VID_058F&PID_6387\7D961196`. The operating system vetoed the ejection (`veto type 6`) because an active process held an open file handle to the drive.

### 2. Malicious Binary Identification
The process blocking the ejection was identified as Process ID **3588**:
* **Process Path:** `\Device\HarddiskVolume4\Users\bob.smith.WAYNECORPINC\AppData\Roaming\{35ACA89F-933F-6A5D-2776-A3589FB99832}\osk.exe`
* **Analysis:** The executable dropped itself into `AppData\Roaming\` using a random GUID subfolder while masquerading as `osk.exe` (Windows On-Screen Keyboard). Legitimate `osk.exe` resides strictly in `C:\Windows\System32\`.

### 3. Anti-Forensics / Cleanup
Sysmon Event ID 1 logs revealed the malware attempted self-deletion via `cmd.exe`:
```cmd
/d /c taskkill /t /f /im "osk.exe" > NUL & ping -n 1 127.0.0.1 > NUL & del
# Applied Splunk Queries (SPL)
```

## SPL Query 1: Detect USB System Veto & Identify Process ID
```splunk
index=botsv1 host=we8105desk sourcetype="WinEventLog:System" "USB" 
| table _time Message
```
### i used various spl to find about these usb related logs and found the culprit. there was 2 events.
