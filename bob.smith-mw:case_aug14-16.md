# SOC Training Notes — Aug 14, 2026

## Topic: Windows Event Code 4688 (Process Creation) — BOTSv1

### Concepthttps://github.com/ItsAmaaney/Splunk/edit/main/bob.smith-mw%3Acase_aug14-16.md
- **EventCode 4688** = "a new process has been created"
- Key fields: `New_Process_Name`, `Process_Command_Line`, `ParentProcessName`, `Account_Name`
- Command line + parent process = the two fields that actually catch attackers (not just the process name)

### commonly if we see anything abnormal (unexpected parent process, suspicious command line, LOLBins: `powershell.exe`, `certutil.exe`, `wmic.exe`, `psexec.exe`, `mshta.exe`, `regsvr32.exe`, `rundll32.exe`, or execution from `\Temp\`, `\AppData\Roaming\`, `\Users\Public\`)
 ```
  we should take necessary steps and look into that logs more carefully
```

### SPL Learned Today

**1. Base process creation search**
```spl
index=botsv1 sourcetype=WinEventLog:Security EventCode=4688
| stats count by New_Process_Name, Account_Name
| sort -count
```

**2. Distinct processes per account (finding abnormal users)**
```spl
index=botsv1 sourcetype=WinEventLog:Security EventCode=4688
| stats dc(New_Process_Name) as distinct_procs by Account_Name
| sort -distinct_procs
```
- Mistake made: had `by` field backwards on first attempt (grouped by process, counted distinct users — wrong direction). Corrected to group by `Account_Name`, count distinct `New_Process_Name`.

**3. Pivot into a specific user's process list**
```spl
index=botsv1 sourcetype=WinEventLog:Security EventCode=4688 Account_Name=bob.smith
| table _time, New_Process_Name, Process_Command_Line, ParentProcessName
| sort _time
```

### Results from BOTSv1 data
| Account | Distinct Processes | Type |
|---|---|---|
| WE8105DESK$ | 95 | Machine account |
| - (null) | 82 | **Unattributed — flagged for follow-up** |
| bob.smith | 57 | Human user — high, worth investigating |
| WE9041SRV$ | 21 | Server machine account |
| WE1149SRV$ | 15 | Server machine account |

### Key Lesson (correction made)
- Don't anchor on the highest raw count — **classify account type first** (machine `$` account vs. human vs. null) before deciding what's suspicious.
- `$` machine accounts naturally generate high process-creation noise (services, scheduled tasks, updates) — high count ≠ automatically suspicious.
- A **null/blank account** value on a high count is itself an anomaly worth chasing.
- A human account with 50+ distinct processes is unusually high vs. normal baseline (~10–15/day) — worth pivoting into.

### In Progress / Next Step
- Pulled `bob.smith`'s full process list via query #3 — reviewing for anything abnormal (unexpected parent process, suspicious command line, LOLBins: `powershell.exe`, `certutil.exe`, `wmic.exe`, `psexec.exe`, `mshta.exe`, `regsvr32.exe`, `rundll32.exe`, or execution from `\Temp\`, `\AppData\Roaming\`, `\Users\Public\`)
- **Action item:** identify specific suspicious process(es) in bob.smith's list and justify why.

### Commands reinforced today
`stats`, `dc()`, `sort`, `table` — used in a real hunting workflow instead of isolation.

## — bob.smith Investigation (as of Aug 16)
 
### Investigation flow (what we actually did, in order)
 
1. **Found the abnormal account** — ran `stats dc(New_Process_Name) by Account_Name` on EventCode 4688 across the whole environment. `bob.smith` stood out as a human account with 57 distinct processes (way above normal for one user).
2. **Pivoted into bob.smith specifically** — pulled his full process creation timeline:
```spl
index=botsv1 sourcetype=WinEventLog:Security EventCode=4688 Account_Name=bob.smith
| table _time, New_Process_Name, Process_Command_Line, ParentProcessName
| sort _time
```
 
3. **Identified the malicious pair** in his timeline, both at the same timestamp cluster (`2016-08-11 03:24:31`):
```
cmd.exe /c "C:\Windows\system32\{A6D608F0-0BDE-491A-97AE-5C4B05D86E01}.bat"
attrib  +R +H +S +A *.cui
```
   - `cmd.exe` executed a `.bat` file with a **GUID-style filename** sitting in `System32` — not human-named, classic malware disguise to blend in + dodge AV signature detection.
   - `attrib.exe` then **hid, locked, and disguised** `.cui` files as protected system files (`+R +H +S +A`) — no legit reason for an employee to do this; this is malware concealing its dropped files.
4. **Learned to separate signal from noise** — `RuntimeBroker.exe`, `igfxTray.exe`, `igfxHK.exe`, `igfxEM.exe`, `conhost.exe`, `taskhostw.exe`, `sihost.exe` all fired in the same timestamp cluster. These are **normal Windows/Intel-driver boot processes**, not threats — they cluster together because they all spawn at logon/boot. Rule: if it's common fleet-wide and expected at that moment (boot/logon), it's noise.
5. **Noted the timing insight**: because the malicious `.bat`/`attrib` activity fired in the SAME timestamp cluster as normal boot/logon processes, the working theory is this could be a **startup/logon-triggered persistence mechanism** rather than something bob.smith clicked mid-day. Not yet confirmed — needs checking against scheduled tasks (4698) or Registry Run keys.
## bob.smith Case — Progress From Scope Check Onward
 
### 4. Scope check — confirmed single host
```spl
index=botsv1 sourcetype=WinEventLog:Security EventCode=4688 New_Process_Name="*attrib.exe*"
| table _time, Account_Name, host, New_Process_Name, Process_Command_Line
```
- **Result: only ran on WE8105DESK (bob.smith's machine).**
- Confirmed **contained — no lateral movement, no spread to other hosts.**
- Response posture: single-host forensics + cleanup, not environment-wide incident.
### 5. Checked persistence mechanisms (4698 / 7045)
```spl
index=botsv1 (EventCode=4698 OR EventCode=7045) (Computer="WE8105DESK*" OR host="WE8105DESK*")
| table _time, EventCode, Account_Name, Task_Name, Service_File_Name
```
- Found: `%SystemRoot%\tenable_mw_scan_142a90001fb65e0beb1751cc8c63edd0.exe`
- **Initially misread as possible malware — corrected:** `tenable` = Tenable/Nessus, a legitimate vulnerability scanner. The `mw_scan` = "malware scan," the hex string = scan session ID, not obfuscation.
- **Lesson:** don't merge unrelated events into one story just because they're on the same host. The scanner and the `attrib`/`.bat` malicious pair are two separate, unrelated events — WE8105DESK had ~95 distinct processes total, most of them unrelated noise (legit IT tooling, drivers, backup software, etc). Correctly ruled out as a false lead.
### 6. Attempted to trace parent process (how the `.bat` got triggered)
```spl
index=botsv1 sourcetype=WinEventLog:Security EventCode=4688 Account_Name=bob.smith Process_Command_Line="*.bat*"
| table _time, New_Process_Name, Process_Command_Line, ParentProcessName
| sort _time
```
- Found the exact row: `2016-08-11 03:24:31` — `cmd.exe /c "C:\Windows\system32\{A6D608F0-0BDE-491A-97AE-5C4B05D86E01}.bat"`
- **`ParentProcessName` field was BLANK.**
- Two possible reasons for this (not yet resolved):
  1. Logging gap — WinEventLog:Security doesn't always reliably populate parent process fields, especially on 2016-era/basic audit configs.
  2. Could indicate evasion — parent process spoofing/hollowing (parent terminated or hid itself before child logged its lineage).
## 7. Pivoted to Sysmon for Parent-Tracking — RESOLVED

### The problem I hit first

Started with this, expecting it to just work:

```spl
index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 CommandLine="*A6D608F0*"
```

Zero results. Spent time thinking Sysmon just wasn't logging on this host — wrong assumption. Verified Sysmon data *did* exist (192k+ events in that sourcetype), so the issue wasn't missing data, it was **field extraction**.

Turns out `EventCode` and `CommandLine` aren't real searchable fields for this sourcetype in this dataset. Sysmon logs land in Splunk as one giant XML blob under `_raw`, and nobody set up extraction rules to break that XML into clean fields like `Image`, `ParentImage`, `CommandLine`. Checked the field sidebar to confirm — only `host`, `source`, `sourcetype`, `index` showed up as real fields. Everything else was just text sitting inside the raw event, invisible to field-based filtering.

**Lesson that actually matters here:** when a filter on a field returns zero and you *know* the data should be there, don't assume the data's missing. Check if the field even exists first. This will happen constantly with XML/JSON log sources outside of clean, pre-parsed sourcetypes — cloud logs, EDR exports, custom app logs all do this.

### The fix — stop trusting fields, search the raw text

```spl
index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" "A6D608F0"
```

No field name, just the literal GUID string. Splunk always indexes and searches raw text regardless of whether fields are extracted — so this worked immediately and surfaced the actual events.

### What I found — the attrib.exe event

Timestamp: `2016-08-10 21:54:31 UTC` (which is `2016-08-11 03:24:31` local — same event I'd already found in the regular Security logs, now confirmed in Sysmon too).

| Field | Value |
|---|---|
| Image | `C:\Windows\System32\attrib.exe` |
| CommandLine | `attrib +R +H +S +A *.cui` |
| User | `WAYNECORPINC\bob.smith` |
| ProcessGuid | `{C1B8F7DD-A297-57AB-0000-001014960400}` |
| ParentProcessGuid | `{C1B8F7DD-A297-57AB-0000-0010257A0400}` |
| ParentImage | `C:\Windows\System32\cmd.exe` |
| ParentCommandLine | `cmd.exe /c "C:\Windows\system32\{A6D608F0-0BDE-491A-97AE-5C4B05D86E01}.bat"` |

This confirms what I suspected from the Security log alone, but now with a proper parent-child link via `ProcessGuid`/`ParentProcessGuid` — Sysmon assigns every process a unique GUID, and every child event carries its parent's GUID. That's a much more reliable trail than the `ParentProcessName` field in WinEventLog:Security, which came back blank earlier.

### Went one level up — who launched cmd.exe?

Took the `ParentProcessGuid` from the row above (`cmd.exe`'s own identity: `{C1B8F7DD-A297-57AB-0000-0010257A0400}`) and searched for it directly — this time looking for the event where it shows up as the process's OWN `ProcessGuid`, not as someone else's parent:

```spl
index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" "C1B8F7DD-A297-57AB-0000-0010257A0400"
```

Found it — the actual creation event for `cmd.exe` itself:

| Field | Value |
|---|---|
| Image | `C:\Windows\System32\cmd.exe` |
| ProcessGuid | `{C1B8F7DD-A297-57AB-0000-0010257A0400}` |
| CommandLine | `cmd.exe /c "C:\Windows\system32\{A6D608F0-0BDE-491A-97AE-5C4B05D86E01}.bat"` |
| ParentProcessGuid | `{C1B8F7DD-A28D-57AB-0000-0010412B0100}` |
| ParentImage | `C:\Windows\System32\igfxCUIService.exe` |
| ParentCommandLine | `C:\Windows\system32\igfxCUIService.exe` |

Wasn't expecting this. `igfxCUIService.exe` is the Intel Graphics Control Panel service — normal, boring, legit background service that runs on basically every machine with Intel integrated graphics.

### Why this is the actual finding, not just another data point

A graphics driver service has zero legitimate reason to open a command shell. `igfxCUIService.exe` manages graphics settings — brightness, resolution, display profiles. It doesn't need `cmd.exe`, ever, under any normal circumstance.

Checked the file path first before jumping to conclusions — it's sitting in the correct native location (`C:\Windows\System32`), not some fake copy dropped in `Temp` or `AppData` pretending to be the real thing. That rules out the simple version of this trick (dropping a fake file with a legit-sounding name in the wrong folder).

What's left is the more serious explanation: **process injection**. Something injected malicious code into the legitimate, already-running `igfxCUIService.exe` process, so when that process spawns `cmd.exe`, it looks — to anyone watching parent-process names — like a trusted Windows service did it. Security tools that whitelist based on parent-process name would wave this straight through. That's the whole point of the technique: borrow the reputation of a real, signed binary to smuggle a malicious child process past detection.

This tracks with what BOTSv1 is known for — a coin-miner infection at the fictional brewery, Frothly — and coin miners commonly lean on exactly this kind of stealth/evasion play to keep running undetected long-term (mining needs sustained CPU time, so staying hidden matters more than a smash-and-grab attack would).

### Full chain, start to finish

```
igfxCUIService.exe   (legit Intel service, correct path — but shouldn't be spawning shells)
    ↓
cmd.exe /c "{A6D608F0-0BDE-491A-97AE-5C4B05D86E01}.bat"   (GUID-named batch file, System32)
    ↓
attrib.exe +R +H +S +A *.cui   (hides the malware's dropped files, disguises them as protected system files)
```

### Where this stands and what's still open

- Traced the full visible execution chain back to `igfxCUIService.exe`. That's as far as pure event-log analysis can take it.
- Can't fully prove `igfxCUIService.exe` was injected vs. something else entirely without pulling the actual binary and hash-comparing it against Intel's legitimate signed version — that's a different discipline (malware/forensic analysis), not log hunting.
- Confirmed earlier that this activity is isolated to one host — `WE8105DESK`, account `bob.smith`. No lateral spread found.
- Still don't know the true initial access vector — how the machine got infected in the first place (phishing, drive-by, something else). `igfxCUIService.exe` getting hijacked is a midpoint in the chain, not the beginning.
## Case Closure — bob.smith / WE8105DESK

### Confirmed findings

**Execution chain (fully traced via Sysmon, GUID-linked parent/child):**
```
igfxCUIService.exe (legit Intel Graphics service, correct native path)
    ↓ spawned
cmd.exe /c "C:\Windows\system32\{A6D608F0-0BDE-491A-97AE-5C4B05D86E01}.bat"
    ↓ spawned
attrib.exe +R +H +S +A *.cui   (defense evasion — hides dropped files as protected system files)
```

- Timestamp: `2016-08-11 03:24:31` (local) / `2016-08-10 21:54:31 UTC`
- Host: `WE8105DESK`
- Account: `bob.smith` (WAYNECORPINC domain)
- MITRE ATT&CK mapping: **T1564 (Hide Artifacts)**, **T1036 (Masquerading)** — likely process injection into a trusted, signed system service to disguise the malicious child processes
- **Scope confirmed contained** — pattern found only on this single host, no lateral movement detected elsewhere in the environment

### Investigative gaps — checked and ruled out or unresolved

| Vector checked | Method | Result |
|---|---|---|
| Sysmon FileCreate (EventID 11) for the `.bat` artifact | Raw text search on GUID string across Sysmon logs | **Not found** — only EventID 1 (process execution) events exist for this artifact; no file-creation event captured |
| USB / removable media insertion | `EventCode=6416` (new external device recognized) | **Zero results** |
| Persistence via scheduled task / new service | `EventCode=4698` / `7045` on host | Found unrelated legitimate Tenable vulnerability scanner artifact — ruled out as a false lead |
| Parent process of `cmd.exe` (initial trigger) | Sysmon ProcessGuid pivot | **Resolved** — traced to `igfxCUIService.exe` |
| True initial access vector (email, drive-by, exploit, etc.) | Broad host activity review, day-before timeline | **Inconclusive** — no direct evidence in available logs |

### Conclusion

Investigation confirmed execution of a malicious payload via the process chain `igfxCUIService.exe → cmd.exe → attrib.exe` on host `WE8105DESK`, account `bob.smith`, consistent with defense evasion techniques (MITRE T1564, T1036). Activity is confirmed contained to a single host, with no evidence of lateral movement.

**The true initial access vector could not be conclusively determined from available log sources.** Sysmon FileCreate events (EventID 11) were not present for the identified artifact, and no direct email, web-delivery, or removable-media evidence was found in the logs covering the period preceding the infection.

### Recommendation (how a real report would phrase this)

Recommend enhanced logging coverage going forward — specifically Sysmon FileCreate (EventID 11), email gateway/attachment logs, and browser download logging — to close this visibility gap for future incident response on this host and similar endpoints.

### Case status: **CLOSED — Execution chain confirmed. Initial access vector undetermined (logging gap).**

### The actual skill this built

Going from "I don't understand a thing" in these logs to reconstructing a process-injection chain through raw unparsed XML is the real job. Not knowing every SPL command — knowing how to keep pulling the thread when a query returns nothing, questioning assumptions instead of panicking, and reading raw log data by hand when Splunk's fields let you down. That's the muscle that actually matters day to day.
