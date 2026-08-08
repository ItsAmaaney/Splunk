## ➕ addtotals Command

Adds up values across rows or columns in your results.

### Row-wise total (default)
Adds all column values across each row and creates a new column.

```spl
sourcetype=access_* clientip=87.194.216.51
| timechart span=1d count by status
| addtotals fieldname=total_requests
```

### Column-wise total
Adds all values down each column and creates a grand total row at the bottom.

```spl
sourcetype=access_* clientip=87.194.216.51
| timechart span=1d count by status
| addtotals row=f col=t label="Grand Total"
```

### Key parameters

| Parameter | Meaning |
|-----------|---------|
| `fieldname=` | Name the new total column (row-wise only) |
| `row=f` | Don't add across rows |
| `col=t` | Add down columns instead |
| `label=` | Name the grand total row (col-wise only) |

### `fieldname` vs `label`
- `fieldname` — used when adding **rows** (default)
- `label` — used when adding **columns** (`col=t`)

## 🕵️ Investigation Exercises — Carding Attack Detection

### Exercise 14 — Find active IPs during midnight hours
```spl
sourcetype=access_* earliest="06/06/2026:00:00:00" latest="06/13/2026:06:00:00"
| stats count by clientip
| sort -count
| head 10
```
**Finding:** `87.194.216.51` dominated midnight hours — bot behavior confirmed.

---

### Exercise 15 — Check HTTP methods used by suspicious IP
```spl
sourcetype=access_* clientip=87.194.216.51
| stats count by method
| sort -count
```
**Finding:** 1500+ GET (scraping) + 700+ POST (automated purchases) = confirmed bot.

---

### Exercise 16 — Isolate POST requests and see target URIs
```spl
sourcetype=access_* clientip=87.194.216.51 method=POST
| stats count by uri
| sort -count
```
**Finding:** Bot hitting `/cart.do?action=purchase` and `/cart/success.do` with different JSESSIONID each time = different stolen card per session.

---

### Exercise 17 — Find ALL carding bots across entire dataset
```spl
sourcetype=access_* method=POST uri="/cart/success.do*"
| stats dc(uri) as unique_sessions count as total_hits by clientip
| where unique_sessions > 10
| sort -unique_sessions
```
**Finding:** 48 IPs running the same carding attack simultaneously = P1 incident.

---

### Key concepts from these exercises

| Concept | Meaning |
|---------|---------|
| `method=POST` | Filter only form submissions/purchases |
| `uri="value*"` | Wildcard match — anything starting with that URI |
| `dc(uri)` | Count unique URIs = count unique stolen cards used |
| `unique_sessions > 10` | Bot filter — no legitimate user has 10+ different sessions |

---

### 🚨 Carding Attack — IOCs (Indicators of Compromise)

| Signal | What it means |
|--------|--------------|
| High POST count from single IP | Automated purchasing bot |
| Multiple unique JSESSIONIDs | Different stolen card per session |
| `/cart/success.do` repeated hits | Successful fraudulent purchases |
| Midnight activity spikes | Bot running off-peak to avoid detection |
| 48 IPs same pattern | Coordinated carding operation |

**SOC Action:** Block all flagged IPs, escalate to fraud team as P1 incident.

---

### Incident Priority Levels

| Priority | Severity | Response Time |
|----------|---------|---------------|
| P1 | Critical | Immediate — within 15 mins |
| P2 | High | Within 1 hour |
| P3 | Medium | Within 4 hours |
| P4 | Low | Within 24 hours |

A carding operation with 48 IPs and active financial loss = **P1**.

## 🔍 Deep Dive — Exercise 17 SPL Breakdown

```spl
sourcetype=access_* method=POST uri="/cart/success.do*"
| stats dc(uri) as unique_sessions count as total_hits by clientip
| where unique_sessions > 10
| sort -unique_sessions
```

---

### `stats dc(uri) as unique_sessions count as total_hits by clientip`

This single line does **two calculations simultaneously** per IP.

---

**Calculation 1 — `dc(uri) as unique_sessions`**

| Part | Meaning |
|------|---------|
| `dc(uri)` | Count how many **distinct/unique** URIs that IP hit |
| `as unique_sessions` | Name that result `unique_sessions` |

Why does this matter?
- Each unique URI = one unique JSESSIONID
- Each unique JSESSIONID = one stolen card identity
- So `unique_sessions` = **number of stolen cards that IP used**

---

**Calculation 2 — `count as total_hits`**

| Part | Meaning |
|------|---------|
| `count` | Total number of requests that IP made |
| `as total_hits` | Name that result `total_hits` |

This is the raw total including duplicate URIs — how many checkout attempts were made in total.

---

**`by clientip`**

Groups both calculations separately per IP. Every IP gets its own row with its own `unique_sessions` and `total_hits` values.

---

### `where unique_sessions > 10`

After the stats calculation, filter out any IP with 10 or fewer unique sessions.

- Real human = 1 or 2 purchases max
- Bot = 10, 20, 30, 45+ different sessions
- Anything above 10 = **confirmed bot**

---

### `sort -unique_sessions`

Sort by `unique_sessions` descending — IP with the most stolen cards used appears first.

---

### 📊 Reading the actual results

| clientip | unique_sessions | total_hits | What it means |
|----------|----------------|------------|---------------|
| 87.194.216.51 | 45 | 110 | Used 45 stolen cards, made 110 attempts |
| 128.241.220.82 | 30 | 80 | Used 30 stolen cards, made 80 attempts |
| 211.166.11.101 | 30 | 74 | Used 30 stolen cards, made 74 attempts |

**`unique_sessions` vs `total_hits` gap explained:**
- `87.194.216.51` made 110 attempts but only 45 unique sessions succeeded
- The other 65 attempts = stolen cards that were declined or invalid
- Bot keeps trying until it finds working cards

---

### 💡 Key Takeaway

> One IP. 45 stolen cards. 110 checkout attempts. All automated.
> That is a carding bot caught red handed using SPL.

# Counting Events vs Counting Hosts

## 1. Count Total Events

**Question:** How many events are in the dataset?

```spl
index=botsv1
| stats count
```

- `count` counts **all events (log entries)**.

---

## 2. Count Events Generated by Each Host

**Question:** How many events did each host generate?

```spl
index=botsv1
| stats count by host
```

- `by host` groups events by each host.
- `count` counts the number of events for every host.

Example:

| host | count |
|------|------:|
| PC-01 | 150000 |
| PC-02 | 90000 |

---

## 3. Count Unique Hosts

**Question:** How many different hosts are in the dataset?

```spl
index=botsv1
| stats dc(host)
```

- `dc()` = **Distinct Count**
- Counts only **unique host values**.

Example:

```
PC-01
PC-01
PC-02
PC-03
```

Result:

```
3
```

---

## Difference

| Query | Counts |
|--------|--------|
| `stats count` | Total events |
| `stats count by host` | Events generated by each host |
| `stats dc(host)` | Number of unique hosts |

# Splunk Notes - Day 3 (Aug 8)

# Investigation Mindset

Don't start with commands.

Start with questions.

```
Alert
 ↓
Who?
 ↓
Which IP?
 ↓
Which Host?
 ↓
Which URI?
 ↓
When?
 ↓
Conclusion
```

---

# Example Investigation (HTTP 404)

## Step 1 - Find the Top Client IP

```spl
index=botsv1 status=404
| stats count by c_ip
| sort -count
```

Purpose:
- Find which client IP generated the most 404 responses.

---

## Step 2 - Find the Most Requested URI

```spl
index=botsv1 status=404 c_ip=40.80.148.42
| stats count by uri
| sort -count
```

Purpose:
- Identify what the suspicious IP is trying to access.

---

## Step 3 - Investigate a Specific URI

```spl
index=botsv1 status=404 c_ip=40.80.148.42 uri="/joomla/index.php"
```

Purpose:
- View all events related to that URI.

---

## Step 4 - Count Unique Client IPs Accessing a URI

```spl
index=botsv1 uri="/joomla/index.php"
| stats dc(c_ip) as unique_ips by uri
```

Purpose:
- Count how many different client IPs accessed the URI.

---

## Step 5 - List the Client IPs

```spl
index=botsv1 uri="/joomla/index.php"
| stats values(c_ip) as client_ips by uri
```

Purpose:
- Display the actual client IPs instead of just counting them.

---

# Important `stats` Rule

After `stats`, only these fields remain:

- Fields in the `by` clause.
- Aggregated fields (`count`, `dc()`, `values()`, etc.).

All other original fields are removed.

---

# Common Mistake

❌ Incorrect

```spl
| stats dc(c_ip) by uri
| stats count by uri
```

Reason:
- The second `stats` removes the `dc(c_ip)` result and creates a new table.

---

# Investigation Thinking

Don't stop after finding a suspicious IP.

Keep asking:

- What URI?
- Which host?
- How many requests?
- When?
- Any successful responses?
- Normal or suspicious?

---

# Key Takeaways

- `dc(field)` → Count unique values.
- `values(field)` → Show the actual unique values.
- `stats` creates a new table; original fields are no longer available unless included.
- Follow the evidence. Every answer should lead to the next investigation question.