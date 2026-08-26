# Suricata Investigation — Cerber Ransomware Confirmed (bob.smith / WE8105DESK)

## What Suricata actually is

Unlike raw `stream:dns` or Sysmon logs (where you have to manually judge if something's suspicious), **Suricata is an IDS/IPS** — it actively inspects network traffic against known attack signatures and generates an **alert** when something matches a known threat. It does part of the judgment for you, via the `alert.signature` field.

## Investigation flow

### 1. Checked for Suricata alerts tied to bob.smith's machine
```spl
index=botsv1 sourcetype=suricata src_ip="192.168.250.100"
| table _time, alert.signature, dest_ip, dest_port
```
Initial results showed traffic but no populated `alert.signature` — needed a more targeted query.

### 2. Found an overwhelming outlier in destination-port volume
```spl
index=botsv1 sourcetype=suricata src_ip="192.168.250.100"
| stats count by dest_port
| sort -count
```
Port `6892` had **46,879 events** — dwarfing every other port (DNS at 2,701, HTTP at 1,182). A non-standard port with that volume, compared against a real baseline of normal ports, was the actual red flag — not just "a big number," but a big number **relative to everything else on the list.**

### 3. Confirmed the traffic pattern
```spl
index=botsv1 sourcetype=suricata dest_port=6892
| table _time, src_ip, dest_ip, alert.signature
```
- `src_ip` = `192.168.250.100` on every row — confirmed this is bob.smith's machine making the connections
- Same exact timestamp (down to the millisecond) across dozens of different destination IPs, all in the `85.93.x.x` range — a burst of near-simultaneous connections to many hosts in one subnet, on one unusual port

### 4. Filtered specifically for populated alert signatures
```spl
index=botsv1 sourcetype=suricata src_ip="192.168.250.100" alert.signature=*
| table _time, dest_ip, dest_port, alert.signature
```
This is the key move — filtering for events where `alert.signature` actually has a value, instead of scrolling through blank rows. Returned three confirmed alerts:

| Timestamp | Destination | Port | Alert Signature |
|---|---|---|---|
| 2016-08-24 22:45:12 | 192.168.250.20 | 53 | ETPRO TROJAN Ransomware/Cerber Onion Domain Lookup |
| 2016-08-24 22:20:25 | 54.148.194.58 | 80 | ET POLICY Possible External IP Lookup ipinfo.io |
| 2016-08-24 22:19:24 | 85.93.0.0 | 6892 | ETPRO TROJAN Ransomware/Cerber Checkin 2 |

## Confirmed: Cerber Ransomware

**All the circumstantial evidence (port 6892 volume, subnet spread, timing burst) is now backed by direct signature confirmation — this is Cerber ransomware, named explicitly by Suricata, not a guess.**

### What each alert tells us
- **Cerber Checkin 2** — the C2 check-in traffic itself, on port 6892 — matches the huge volume anomaly found earlier
- **Cerber Onion Domain Lookup** — the malware attempting to resolve a `.onion` (Tor) domain — Cerber is known for using Tor to hide its real C2 infrastructure location
- **External IP Lookup (ipinfo.io)** — common recon step malware performs early on, checking its own public-facing IP before reaching out further

### About Cerber (background context)
- Prominent Ransomware-as-a-Service (RaaS) family active around 2016 — timeline matches this dataset exactly
- Typically encrypts files (historically appending a `.cerber` extension) and drops a ransom note demanding Bitcoin
- Known for Tor-based C2 infrastructure
- Historically delivered via phishing emails with malicious attachments or exploit kits — a genuinely useful clue for the still-unresolved "how did this get onto bob.smith's machine" question from earlier in the investigation

## Checked for ransomware impact (shadow copy deletion)
```spl
index=botsv1 host="WE8105DESK*" (New_Process_Name="*vssadmin*" OR Process_Command_Line="*shadowcopy*" OR Process_Command_Line="*shadow*")
| table _time, New_Process_Name, Process_Command_Line, Account_Name
| sort _time
```
**Result: found two events** — confirming the ransomware reached the stage of deleting Volume Shadow Copies (backup snapshots), the classic "point of no return" step ransomware takes to block easy file recovery before/during encryption.

## Process critique — a real lesson on investigation order

This shadow-copy check should have happened **much earlier** in the investigation, not after finally identifying the malware family. The reasoning at the time: early on we only had defense-evasion behavior (file hiding) with no known malware identity, so there was no specific trigger to check for ransomware-specific impact yet.

**The actual lesson:** checks like shadow-copy deletion, persistence, and lateral movement should be run as a **standard early checklist** the moment ANY malware execution is confirmed — not held back until the malware's name/family is known. Waiting for identification before checking impact risks missing time-sensitive findings.

**Action item:** add "check for `vssadmin`/shadow copy deletion" to the standing red-flags checklist, to run immediately alongside persistence/lateral-movement checks on any future confirmed-malware case — regardless of what the malware is assumed to be at that point.

## Updated Case Status

- **Threat identified:** Cerber Ransomware (confirmed via Suricata signatures, not assumption)
- **C2 infrastructure:** Port 6892, IP range 85.93.x.x, with Tor/.onion domain usage
- **Impact confirmed:** Shadow copy deletion executed (2 events) — ransomware reached an active-impact stage, not just execution/evasion
- **Still open:** Exact initial access vector (though Cerber's typical delivery methods — phishing/macro, exploit kit — narrow the realistic possibilities)