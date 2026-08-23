# DNS Hunting Session — bob.smith's Machine (192.168.250.100)

## New commands learned today

**`bin` — group timestamps into buckets**
```spl
| bin _time span=1d
```
Rounds every event's timestamp down to a chosen interval (day, hour, 5 min, etc.) so you can aggregate counts per bucket instead of per exact second. Common spans: `1d`, `1h`, `5m`, `1w`.

## Investigation flow

### 1. Found DNS sourcetype and baselined traffic by source IP
```spl
index=botsv1 sourcetype=stream:dns
| stats count by src_ip
| sort -count
```
Result: `192.168.250.100` was the single busiest DNS source in the environment (3,418 queries) — far ahead of every other machine.

### 2. Confirmed which machine that IP actually belongs to
Found via a **reverse DNS (PTR) lookup** event — a query type that resolves an IP back to a hostname (opposite of normal DNS):
```
hostname: we8105desk.waynecorpinc.local
IP (reverse-encoded): 100.250.168.192.in-addr.arpa → 192.168.250.100
```
**Confirmed: `192.168.250.100` = bob.smith's machine (WE8105DESK)** — the same host already confirmed infected in the earlier process-injection case (`igfxCUIService.exe → cmd.exe → attrib.exe`).

**Lesson:** normal `stream:dns` (forward) queries only carry IP addresses, not hostnames — they don't mention "WE8105DESK" as text at all. Only the reverse-lookup event happened to contain the hostname string. Relying on one lucky matching event isn't reliable long-term — in a real job, you'd cross-reference an asset inventory / DHCP table to map IP↔hostname authoritatively, not hope for a PTR record to show up.

### 3. Pulled every domain that machine queried
```spl
index=botsv1 sourcetype=stream:dns src_ip="192.168.250.100"
| stats count by query
| sort -count
```
Top result: `FHFAEBEECACACACACACACACACACACAAA` — 456 queries, far more than any legitimate domain in the list (Windows Update, Microsoft telemetry, login domains, etc.).

### 4. Investigated the weird-looking top query
Initial read: repeating `CACACACACACA` pattern looked like encoded/tunneled data — a real DNS tunneling red flag pattern.

**Checked the destination before concluding anything:**
```spl
index=botsv1 sourcetype=stream:dns src_ip="192.168.250.100" query="FHFAEBEECACACACACACACACACACACAAA"
| table _time, query, dest_ip
| sort _time
```
`dest_ip` = `192.168.250.255` — a **broadcast address** (the `.255` at the end of a local subnet), not an external attacker server.

### 5. Correction — this was a false positive, and that's a valid finding
This traffic is **NBNS (NetBIOS Name Service)** broadcast chatter — an old Windows local-network name-resolution fallback. NetBIOS names get encoded using "First Level Encoding," where blank/padding characters convert into repeated `CA` — which is exactly why the string looked like gibberish. It's legitimate (if outdated) Windows networking noise, not malware.

## Core lessons from today

- **A weird-looking string is not proof of malicious activity on its own.** Always check the destination/context before concluding anything — the same rule as checking `ParentImage` before assuming a process is malicious.
- **High volume ≠ suspicious by default.** 500+ queries a day from one machine is not abnormal — browsing alone generates hundreds of DNS lookups. Always compare against a real baseline (other machines, other days) before calling something "not normal."
- **Broadcast addresses (`x.x.x.255`) mean local-network-wide, not external.** A query going to `.255` stays inside your own network — it's not reaching out to the internet or an attacker.
- **Ruling out a false positive is real, valuable analyst work** — not a wasted investigation. Confirming something ISN'T malicious is just as important as finding something that is.
- **One coincidental log match (the PTR record) isn't a reliable IP-to-hostname mapping method long-term** — real environments need an authoritative source (DHCP logs, asset inventory) for this.

## Still open

- Haven't yet found the actual outbound C2/mining-pool traffic tied to bob.smith's confirmed infection — the domain list had mostly legitimate Microsoft/Windows Update traffic and this one (ruled-out) NBNS false positive.
- Next step: check other unusual-looking entries in the query list for external (non-local, non-broadcast) destination IPs — that's where a genuine C2 connection would actually surface.
# Confirming the False Positive — NIMLOC / NBNS Traffic

## The remaining question

After tracing the suspicious-looking domain `FHFAEBEECACACACACACACACACACACAAA` to a broadcast destination (`192.168.250.255`), one thing was still unconfirmed: **what TYPE of DNS record was actually being requested?** `TXT` records are the classic red flag for tunneling — needed to check this before fully closing the lead.

## The problem hit along the way

```spl
index=botsv1 sourcetype=stream:dns src_ip="192.168.250.100" query!="*microsoft*" ...
| stats count by query, query_type
```

Kept returning **no results**, even though the data clearly existed.

**Root cause:** `query{}` and `query_type{}` are **multivalue fields** in this sourcetype — the curly braces in the field name aren't decoration, they're part of how Splunk identifies them. Filtering or grouping on these fields requires referencing them **with the curly braces included**:

```spl
query{}="FHFAEBEECACACACACACACACACACACAAA"
```

not just `query=`. Using the plain field name silently fails to match on a multivalue field — no error, just zero results, which makes it a sneaky one to debug.

## The working query

```spl
index=botsv1 sourcetype=stream:dns src_ip="192.168.250.100" query{}="FHFAEBEECACACACACACACACACACACAAA"
| table _time, query{}, query_type{}
```

## Result

```
query_type = NIMLOC
```

`NIMLOC` is a **NetBIOS Name Service (NBNS) record type** — not `TXT`, not anything associated with DNS tunneling. This is a legacy Windows local-network name-resolution mechanism, unrelated to malicious activity.

## Case closed on this lead — three independent confirmations

| Check | Result | Verdict |
|---|---|---|
| Destination IP | `192.168.250.255` (broadcast address) | Local network only, not external |
| Encoding pattern | `CACACACA` repetition | Matches known NetBIOS "First Level Encoding" scheme |
| Query type | `NIMLOC` | Confirmed NBNS record, not `TXT`/tunneling-associated |

**Conclusion:** The high-volume, gibberish-looking domain is confirmed legitimate NetBIOS broadcast traffic — a properly verified false positive, not a guess. All three signals independently point the same direction.

## Dataset limitation discovered

`stream:dns` in this dataset has **no `answer` field** — only `query{}`, `query_type{}`, and `message_type{}` are populated. This means resolution/response data (what IP a domain actually points to) isn't available through this sourcetype here. Any real C2/mining-pool traffic tied to bob.smith's confirmed infection likely won't surface through DNS query analysis alone in this dataset.

## Next step

Pivot to a different log source better suited for spotting actual malicious outbound connections:
- **`suricata`** — IDS/IPS logs, often auto-flags known-bad domains/IPs/signatures directly, faster path to real findings than manual DNS pattern-hunting
- **`fgt_traffic` / `fgt_utm`** — Fortigate firewall logs, show actual external connections (source, destination, port) which could reveal the real mining-pool/C2 traffic