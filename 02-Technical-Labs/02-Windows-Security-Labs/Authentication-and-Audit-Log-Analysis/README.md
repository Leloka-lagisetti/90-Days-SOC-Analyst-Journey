# Windows Authentication and Audit Log Investigation

**Investigation date:** 2026-12-03  
**Environment:** Personal Windows endpoint; Windows PowerShell ISE 5.1  
**Scope:** Security log health, process-creation events, successful logons, failed logons and audit-log-clearing events  
**Status:** Practical queries and screenshot evidence upload completed; Splunk exercise pending.

## 1. Objectives

- Verify that the Windows Security event log is enabled and contains records.
- Review Event ID 4688 process-creation records and the Process Creation audit policy.
- Analyse a sample of Event ID 4624 successful logons by logon type.
- Inspect Event ID 4625 failed-logon records.
- Search for Event ID 1102 Security audit log-cleared records.
- Record the limits of each query and avoid treating an empty result as proof that an event never happened.

## 2. Security log health

The Security log health query was captured twice during the exercise. The initial check returned 32,828 records; the later Screenshot 01 recapture showed 32,094 records. The reason for the difference was not determined, so both are retained as point-in-time observations.

The later screenshot also showed:

| Property | Observed value |
|---|---:|
| Log name | Security |
| Enabled | True |
| Record count (initial check) | 32,828 |
| Record count (Screenshot 01 recapture) | 32,094 |
| Maximum size | 20,971,520 bytes |

This verified that the Security log was enabled and contained records at the time of collection.

## 3. Event ID 4688: Process creation

The five most recent records returned by the three-day query were timestamped **2026-12-03 10:41:26–10:41:27 AM**.

| New process | Creator process | Interpretation |
|---|---|---|
| `lsass.exe` | `wininit.exe` | Consistent with Windows startup activity |
| `LsaIso.exe` | `wininit.exe` | Consistent with Windows startup activity |
| `services.exe` | `wininit.exe` | Consistent with Windows startup activity |
| `winlogon.exe` | `smss.exe` | Consistent with Windows startup activity |
| `csrss.exe` | `smss.exe` | Consistent with Windows startup activity |

The current Process Creation audit subcategory query showed **No Auditing**. Existing Event ID 4688 records remained available in the Security log. The reason these specific records were present while the current subcategory setting showed No Auditing was not established in this exercise; do not infer that the current setting generated them.

The process names and parent relationships in these five records are consistent with Windows startup. This small sample does not establish that all process activity on the endpoint is benign.

## 4. Event ID 4624: Successful logons

The latest 100 Event ID 4624 records were parsed from their XML event data and grouped by Logon Type.

| Logon Type | Count in sample | Meaning |
|---:|---:|---|
| 5 | 96 | Service logon |
| 7 | 2 | Workstation unlock |
| 11 | 2 | Cached interactive logon |
| **Total** | **100** | Latest 100 records returned |

The targeted review of Type 7 and Type 11 records returned four entries:

- Two Type 7 records at approximately **10:41:42 AM**. The process field showed `lsass.exe`.
- Two Type 11 records at approximately **10:41:41 AM**. The process field showed `svchost.exe`.
- The Type 11 records showed loopback (`127.0.0.1`) as the source address.
- The Type 7 records had no source IP value in the displayed event data.
- The records were associated with a Microsoft account; the account identifier, device name and other personal identifiers are intentionally omitted from this public report.

**Interpretation:** The logon types describe service, unlock and cached interactive activity. The observed fields alone do not prove malicious activity. Duplicate-looking entries should be correlated by event record ID, timestamp, logon ID and other event fields before deduplication or incident conclusions.

The query for Logon Types 2, 3 and 10 returned no rows within the latest 100 successful logons. This means those types were not present in that particular sample, not that they never occur on the endpoint.

## 5. Event ID 4625: Failed logons

The Logon/Logoff audit subcategory was observed as **Success and Failure**.

Two searches were performed:
- Event ID 4625 over the most recent 24 hours.
- Event ID 4625 over the most recent seven days.

Both searches returned **zero matching records**.

**Interpretation:** No matching Event ID 4625 records were found in the inspected periods. This is not proof that no failed authentication attempt ever occurred. It is also not proof that the endpoint is free from account attacks. The result is bounded by the available log data, retention and the query parameters.

## 6. Event ID 1102: Security audit log cleared

Two searches were performed:
- Event ID 1102 over the most recent 24 hours.
- Event ID 1102 across the retained Security log, limited to the most recent 10 results.

Both searches returned **zero matching records**.

**Interpretation:** No Event ID 1102 record was returned by the queries. This does not prove that the Security log has never been cleared; the conclusion is limited to the retained records available at the time of collection.

## 7. Commands practised

### Check Security log health

```powershell
Get-WinEvent -ListLog Security |
Format-List LogName, IsEnabled, RecordCount, MaximumSizeInBytes
```

### Check Process Creation audit policy

```powershell
auditpol /get /subcategory:"Process Creation"
```

### Retrieve Event ID 4688 records

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4688
    StartTime = (Get-Date).AddDays(-3)
} -MaxEvents 5
```

### Check Logon auditing

```powershell
auditpol /get /subcategory:"Logon"
```

### Retrieve successful logons

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4624
} -MaxEvents 100
```

### Search failed logons and audit-log clearing

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4625
    StartTime = (Get-Date).AddDays(-7)
} -MaxEvents 20 -ErrorAction SilentlyContinue

Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 1102
} -MaxEvents 10 -ErrorAction SilentlyContinue
```

## 8. SOC assessment

1. The Security log was enabled and contained 32,828 records at the time of the check.
2. The five reviewed Event ID 4688 records described Windows startup processes and parent processes.
3. The latest 100 Event ID 4624 records were predominantly Type 5 service logons, with two Type 7 unlock records and two Type 11 cached interactive records.
4. No matching Event ID 4625 records were returned for the seven-day search.
5. No matching Event ID 1102 records were returned by the inspected queries.
6. The Logon audit policy showed Success and Failure. The Process Creation subcategory showed No Auditing at the time it was queried.

**Overall conclusion:** The reviewed records do not establish an active security incident. The absence of matching 4625 or 1102 records must be reported as a scoped query result, not proof that failed logons or log clearing have never occurred. No endpoint-wide clean bill of health is claimed.

## 9. Limitations and privacy

- Results are limited to the available Security log records and query windows.
- A sample of the latest 100 successful logons is not a complete timeline.
- Event availability depends on audit policy, log retention and event generation.
- The exact reason for the presence of the reviewed 4688 records while Process Creation showed No Auditing was not determined.
- Public reporting omits the account email, device name, machine/domain identifiers and other personal identifiers.
- The findings are point-in-time observations, not a full forensic examination.

## 10. Evidence

Six reviewed screenshots were uploaded to the [evidence folder](evidence/):

- [01 – Security Log Health](evidence/01-Security-Log-Health.png)
- [02 – Event ID 4688 Process Creation](evidence/02-Event-4688-Process-Creation.png)
- [03 – Event ID 4624 Successful Logons](evidence/03-Event-4624-Successful-Logons.webp)
- [04 – Event ID 4625 Failed Logons](evidence/04-Event-4625-Failed-Logons.png)
- [05 – Event ID 1102 Security Log Cleared](evidence/05-Event-1102-Security-Log-Cleared.png)
- [06 – Windows Audit Policy](evidence/06-Windows-Audit-Policy.png)

Personal account and device identifiers were kept out of the public evidence set. The Event ID 4624 screenshot is stored in WebP format; the remaining screenshots are PNGs.
