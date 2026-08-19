# SOC Training Notes — Aug 14, 2026

## Topic: Windows Event Code 4688 (Process Creation) — BOTSv1

### Concept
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
6. **Checked scope — is it just bob.smith, or did it spread?**
```spl
index=botsv1 sourcetype=WinEventLog:Security EventCode=4688 New_Process_Name="*attrib.exe*"
| table _time, Account_Name, host, New_Process_Name, Process_Command_Line
```
   - **Result: only ran on bob.smith's computer.** Confirmed **contained to a single host** — not lateral movement, not spread across the environment.
   - This changes the response posture: this is single-host forensics + cleanup, not an environment-wide lateral movement incident.
### Current confirmed facts
- Attack type so far: file concealment behavior (defense evasion stage) tied to a GUID-named `.bat` execution.
- Scope: **one host only** — bob.smith's machine.
- Status: **bob.smith is very likely the victim/patient zero**, not confirmed yet as the true origin point (could still be a secondary infection from something/someone else — not fully ruled out).
- Broader BOTSv1 storyline context: known to involve a **coin miner malware infection** at Frothly (the brewery company in the dataset).
### What's still unconfirmed / next steps
- **How did it actually get onto bob.smith's machine?** (phishing email, drive-by download, USB, etc. — not yet investigated)
- **Is this persistence-based (logon-triggered)?** — need to check EventCode 4698 (scheduled tasks) and/or Registry Run key events tied to bob.smith's host.
- Confirm actual hostname value pulled from the scope-check query (needed to correctly filter follow-up queries — filtering by `Computer`/`host` should use the real hostname, not the username).
- Trace forward from the GUID `.bat` execution: what did it do next (network connections, additional file drops, outbound C2 beaconing)?
### Core lessons reinforced through this investigation
- Don't anchor on the highest raw count — classify account type first (machine `$` vs. human vs. null) before deciding what's suspicious.
- File-hiding/disguising commands (`attrib +H +S`) with no business reason = high-confidence red flag.
- GUID-style filenames = auto-generated, used by malware to evade signature-based detection — not something a human names a script.
- Timestamp clustering matters — helps distinguish "boot/logon noise" from "actual malicious activity riding along with normal noise."
- Scope-check (single host vs. spread) is a critical early step — it determines whether this is contained forensics or an active lateral-movement incident.
 
