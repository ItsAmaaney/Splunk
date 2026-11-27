
# PowerShell for SOC Analysts

## 1. Introduction to PowerShell

PowerShell is a command-line shell and scripting language developed by Microsoft.

SOC analysts encounter PowerShell frequently because administrators and attackers both use it to interact with Windows systems.

**Why is PowerShell important in cybersecurity?**

- System administration
- User and service enumeration
- File and directory operations
- Network information gathering
- Script execution
- Security reconnaissance
- Malware execution and persistence

---

## 2. Essential PowerShell Commands

These are the commands every SOC analyst should recognise.

| Command | Meaning |
|---|---|
| `Get-Process` | Lists running processes |
| `Get-Service` | Lists Windows services |
| `Get-Content` | Reads a file |
| `Out-File` | Writes output into a file |
| `Set-Content` | Creates or overwrites file content |
| `Add-Content` | Appends content to a file |
| `Remove-Item` | Deletes files or folders |
| `Copy-Item` | Copies files |
| `Move-Item` | Moves files |
| `Get-ChildItem` | Lists files and folders |
| `New-Item` | Creates a file or folder |
| `Get-Location` | Shows the current directory |
| `Set-Location` | Changes the current directory |

### Examples

**1. List running processes**

```powershell
Get-Process
```

**2. Read a file**

```powershell
Get-Content C:\Logs\health.txt
```

**3. Save service information into a file**

```powershell
Get-Service | Out-File C:\Logs\health.txt
```

**4. List files in a directory**

```powershell
Get-ChildItem C:\Users
```

**5. Delete a file**

```powershell
Remove-Item C:\Logs\health.txt
```

---

## 3. PowerShell Commands Important for SOC Investigations

These commands are especially important because attackers frequently use them during reconnaissance and post-compromise activity.

| Command | What it reveals |
|---|---|
| `whoami` | Current user identity |
| `hostname` | Computer name |
| `ipconfig` | Network configuration |
| `Get-LocalUser` | Local user accounts |
| `Get-LocalGroup` | Local groups |
| `Get-LocalGroupMember` | Members of a local group |
| `Get-NetTCPConnection` | TCP network connections |
| `Get-NetIPAddress` | IP addresses |
| `Get-NetFirewallProfile` | Firewall profile settings |
| `Get-ScheduledTask` | Scheduled tasks |
| `Get-HotFix` | Installed Windows updates |

### Examples

**1. Identify the current user**

```powershell
whoami
```

**2. Identify the computer**

```powershell
hostname
```

**3. List local user accounts**

```powershell
Get-LocalUser
```

**4. View active TCP connections**

```powershell
Get-NetTCPConnection
```

**5. View scheduled tasks**

```powershell
Get-ScheduledTask
```

**6. View Windows Firewall profiles**

```powershell
Get-NetFirewallProfile
```

**SOC Note:** Attackers may use these commands to gather information about a compromised machine. However, administrators also use them for legitimate purposes. A command alone does not prove malicious activity.

---

## 4. PowerShell Parameters and Commands to Recognise

These are particularly important when analysing Windows Sysmon Event ID 1 (Process Creation).

| Command / Parameter | Meaning |
|---|---|
| `-EncodedCommand` / `-enc` | Executes an encoded PowerShell command |
| `-ExecutionPolicy Bypass` | Bypasses normal execution policy enforcement for that session |
| `-WindowStyle Hidden` | Runs with a hidden window |
| `-NoProfile` | Does not load the user's PowerShell profile |
| `-NonInteractive` | Runs without interactive prompts |
| `-File` | Executes a PowerShell script file |
| `-Command` | Executes a supplied command |
| `Invoke-Expression` / `IEX` | Executes a string as PowerShell code |
| `Invoke-WebRequest` | Makes web requests |
| `Invoke-RestMethod` | Makes web requests and processes responses |
| `Start-Process` | Starts another process |
| `Start-BitsTransfer` | Transfers files using BITS |
| `ConvertTo-SecureString` | Converts text into a SecureString |
| `Get-MpComputerStatus` | Retrieves Microsoft Defender status |

### Suspicious-looking examples

**1. Encoded PowerShell**

```powershell
powershell.exe -enc <Base64_string>
```

**2. Execution policy bypass**

```powershell
powershell.exe -ExecutionPolicy Bypass
```

**3. Hidden PowerShell**

```powershell
powershell.exe -WindowStyle Hidden
```

**4. Downloading and executing remote content**

```powershell
IEX (New-Object Net.WebClient).DownloadString(...)
```

**Important:** These parameters and commands are not automatically malicious. Investigate the user, parent process, command line, network activity and surrounding events.

---

## 5. PowerShell Detection Using Splunk SPL

Sysmon Event ID 1 records process creation information.

It can provide:

- Process image
- Command line
- Parent process
- User account
- Hostname
- Process ID

### Search 1: Find PowerShell executions

```spl
index=* EventCode=1
| search Image="*powershell.exe"
| table _time host User ParentImage Image CommandLine
| sort 0 -_time
```

### Search 2: Find encoded PowerShell

```spl
index=* EventCode=1
| search CommandLine="*-enc*"
    OR CommandLine="*-EncodedCommand*"
| table _time host User ParentImage CommandLine
```

### Search 3: Find hidden PowerShell

```spl
index=* EventCode=1
| search CommandLine="*-WindowStyle Hidden*"
    OR CommandLine="*-w hidden*"
| table _time host User ParentImage CommandLine
```

### Search 4: Find PowerShell downloading files

```spl
index=* EventCode=1
| search CommandLine="*DownloadString*"
    OR CommandLine="*Invoke-WebRequest*"
    OR CommandLine="*DownloadFile*"
| table _time host User ParentImage CommandLine
```

**Note:** These SPL searches are starting points. Field names and event formats depend on your Sysmon configuration and data ingestion.

---

## 6. PowerShell Logging: Important Windows Event IDs

| Event ID | Meaning |
|---|---|
| 4103 | Module Logging |
| 4104 | Script Block Logging |

**4103 - Module Logging**

Records details about PowerShell pipeline execution and module activity when configured.

**4104 - Script Block Logging**

Records the contents of PowerShell script blocks when configured.

These logs can help analysts investigate suspicious PowerShell activity.

---

## 7. Important SOC Investigation Concepts

When you discover PowerShell execution, investigate:

1. **User:** Which account executed PowerShell?
2. **Parent Process:** Which process launched PowerShell?
3. **Command Line:** What exact command was executed?
4. **Hostname:** Which machine executed it?
5. **Execution Time:** Was it executed once or repeatedly?
6. **Network Activity:** Did PowerShell communicate with external IP addresses?
7. **File Activity:** Did it create, modify or delete files?
8. **Persistence:** Was a scheduled task or another persistence mechanism involved?

**Remember:** Never classify PowerShell as malicious simply because it uses encoded commands, hidden windows or execution policy bypasses. Investigate the complete context.

---

## 8. Recommended Learning Order

Follow this order to build practical PowerShell knowledge for SOC analysis.

1. Basic commands (`Get`, `Set`, `New`, `Remove`)
2. System reconnaissance commands
3. File and directory operations
4. PowerShell execution parameters
5. Downloading and executing scripts
6. PowerShell logging (Event IDs 4103 and 4104)
7. Detecting suspicious PowerShell activity using Splunk
8. Investigating parent-child process relationships

**Target:** Become comfortable reading PowerShell command lines in Sysmon Event ID 1 without needing to search Google for every command.

---

## 9. Quick Revision

| Command | Remember |
|---|---|
| `Get-Service` | Retrieves Windows services |
| `Get-Process` | Retrieves running processes |
| `Get-Content` | Reads file contents |
| `Out-File` | Writes output into a file |
| `Get-ChildItem` | Lists files and folders |
| `Get-LocalUser` | Lists local users |
| `Get-NetTCPConnection` | Retrieves TCP connections |
| `Get-ScheduledTask` | Lists scheduled tasks |
| `Remove-Item` | Deletes files or folders |
| `-EncodedCommand` | Executes encoded PowerShell |
| `IEX` | Executes a string as PowerShell code |
| `Invoke-WebRequest` | Makes web requests |

**SOC Analyst Mindset:**

Understand what the command does, why it was executed, who executed it, which process launched it and what happened afterwards.
