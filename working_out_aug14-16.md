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