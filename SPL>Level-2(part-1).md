 Splunk `bin` & `rex`

## `bin`

Groups events into fixed time buckets.

```spl
| bin _time span=5m
| stats count by _time
```

**Meaning:** Count how many events occurred in each 5-minute window.

**Useful for:**
- Finding activity spikes
- Grouping events by time
- Investigating host/user/IP activity

**Example:**

```spl
| bin _time span=5m
| stats count by _time host
```

> `bin` → **WHEN** did the activity happen?

---

## `rex`

Extracts fields from raw logs using regex.

**EventID**

```spl
| rex "<EventID>(?<EventID>\d+)</EventID>"
```

- `(?<EventID>...)` → creates the `EventID` field
- `\d+` → one or more digits

**Sysmon Fields**

```spl
| rex "<Data Name='Image'>(?<Image>[^<]*)</Data>"
| rex "<Data Name='CommandLine'>(?<CommandLine>[^<]*)</Data>"
| rex "<Data Name='ParentImage'>(?<ParentImage>[^<]*)</Data>"
| rex "<Data Name='ParentCommandLine'>(?<ParentCommandLine>[^<]*)</Data>"
```

- `[^<]*` → captures characters until the next `<` tag

> `rex` → **WHAT** happened inside the event?

---
# Splunk `transaction` Command — Notes

## What It Does
Groups multiple raw events into a single result based on a shared field value within a time window. Used for correlating a sequence of events into one "session" or "story" — not just counting/aggregating.

## Syntax
```spl
transaction <field> maxspan=<time> maxpause=<time>
```
- `maxspan` — max total time allowed between first and last event in the group
- `maxpause` — max gap allowed between any two consecutive events in the group

## Auto-Generated Fields
Every transaction result comes with two free fields:
- `eventcount` — number of raw events bundled into that group
- `duration` — time between first and last event in the group

## When NOT to Use It
- `transaction` is expensive on large datasets — doesn't scale well
- If you only need counts/aggregation (not the actual event sequence), use `stats` instead — it's faster and covers 90% of real use cases
