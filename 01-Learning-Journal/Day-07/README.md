# Day 07: Windows Authentication and Session Investigation with Splunk

**Date:** 2026-12-08  
**Challenge:** 90-Day SOC Analyst Journey  
**Focus:** Windows Security Events 4624, 4672, 4634 and 4647; Logon ID and SID correlation; SPL query construction  
**Status:** Core investigation and query-building exercises completed. Public evidence screenshots still require privacy review and upload.

## 1. Learning Objectives

- Analyse successful logons and distinguish interactive, cached-interactive, unlock and service logons.
- Interpret special-privilege assignment events.
- Understand the difference between session termination and user-initiated logoff.
- Correlate Windows Security events using Logon ID.
- Use account SID as an additional identity-correlation attribute.
- Build SPL queries with `rex`, `search`, `eval`, `case()`, `coalesce()`, `stats`, `table` and `sort`.
- Separate confirmed observations from assumptions and missing telemetry.

## 2. Event ID 4624: Successful Logons

A search of the selected last-24-hour window returned **423 Event ID 4624 records**. The observed Logon Type distribution was:

| Logon Type | Meaning | Count observed |
|---:|---|---:|
| 5 | Service | 389 |
| 11 | Cached interactive | 14 |
| 7 | Unlock | 10 |
| 2 | Interactive | 8 |
| 0 | System | 2 |
| **Total** | | **423** |

The distribution shows why successful logon event counts must not be interpreted as unique human sign-ins. Service and system activity can generate many 4624 records.

A narrower search for Logon Types 2, 7, 10 and 11 returned 32 matching events in the displayed search. The visible rows included Windows desktop components such as DWM and UMFD, as well as workstation unlock and cached-interactive activity. These records require context; their presence alone is not an alert.

### SPL used: Logon Type distribution

```spl
index=main sourcetype="XmlWinEventLog:Security"
| rex field=_raw "<EventID>(?<EventCode>\\d+)</EventID>"
| search EventCode="4624"
| rex field=_raw "Data Name='LogonType'>(?<LogonType>[^<]*)"
| stats count by LogonType
| sort - count
```

## 3. Event ID 4672: Special Privileges Assigned

The Event ID 4672 search extracted:
- `SubjectUserName`
- `SubjectDomainName`
- `SubjectLogonId`
- `PrivilegeList`

The visible records showed the built-in SYSTEM context (`SYSTEM` / `NT AUTHORITY`) and Logon ID `0x3e7`. The displayed privilege list included powerful Windows privileges such as `SeDebugPrivilege`, `SeBackupPrivilege`, `SeRestorePrivilege`, `SeSecurityPrivilege`, `SeLoadDriverPrivilege`, and `SeImpersonatePrivilege`.

These privileges are sensitive, but SYSTEM commonly operates with extensive privileges. Their presence in this SYSTEM context is not, by itself, evidence of malicious activity.

### SPL used: 4672 privilege review

```spl
index=main sourcetype="XmlWinEventLog:Security"
| rex field=_raw "<EventID>(?<EventCode>\\d+)</EventID>"
| search EventCode="4672"
| rex field=_raw "Data Name='SubjectUserName'>(?<SubjectUserName>[^<]*)"
| rex field=_raw "Data Name='SubjectDomainName'>(?<SubjectDomainName>[^<]*)"
| rex field=_raw "Data Name='SubjectLogonId'>(?<SubjectLogonId>[^<]*)"
| rex field=_raw "Data Name='PrivilegeList'>(?<PrivilegeList>[^<]*)"
| table _time SubjectUserName SubjectDomainName SubjectLogonId PrivilegeList
| sort - _time
| head 20
```

A separate 4624 lookup using target Logon ID `0x3e7` returned 340 records in the selected search. The visible rows showed SYSTEM / NT AUTHORITY with Logon Type 5. This is consistent with SYSTEM service-logon activity. The well-known SYSTEM Logon ID can recur across many SYSTEM events, so the result should be interpreted as a system context rather than as one unique human session.

## 4. Event ID 4634: Session Termination

The Event ID 4634 search returned 25 records in the selected last-24-hour window. The aggregation showed:

| Logon Type | Account category / displayed account | Count observed |
|---:|---|---:|
| 2 | Interactive account (redacted) | 10 |
| 7 | Interactive account (redacted) | 10 |
| 5 | OVRLibraryService | 3 |
| 5 | SplunkForwarder | 2 |
| **Total** | | **25** |

The counts are event counts, not unique users or necessarily unique completed sessions. Type 5 entries are service-session activity; Type 2 and Type 7 entries belong to interactive/unlock-related logon contexts.

### SPL used: 4634 summary

```spl
index=main sourcetype="XmlWinEventLog:Security"
| rex field=_raw "<EventID>(?<EventCode>\\d+)</EventID>"
| search EventCode="4634"
| rex field=_raw "Data Name='LogonType'>(?<LogonType>[^<]*)"
| rex field=_raw "Data Name='TargetUserName'>(?<TargetUserName>[^<]*)"
| stats count by LogonType TargetUserName
| sort - count
| head 20
```

## 5. Correlating 4624 and 4634 with Logon ID

The investigation correlated successful-logon records with session-termination records using the Logon ID. A specific SplunkForwarder example was inspected at the raw-event level:

| Event ID | Event | Timestamp |
|---:|---|---|
| 4624 | Logon | 2026-12-07 23:12:26.884 |
| 4634 | Logoff / session termination | 2026-12-07 23:19:20.238 |

Both records had Logon ID `0xe28d7fc`, account `SplunkForwarder`, and Logon Type 5.

The difference between the event timestamps was **413.354 seconds (6 minutes, 53.354 seconds)**. This verifies one matching service logon-to-session-termination pair in the available records.

A separate aggregate session-duration search was used to group events by Logon ID. Its output was useful for triage, but the raw pair was inspected before treating the service example as confirmed. Aggregated `min()` / `max()` values can combine multiple events, so they should not replace event-level validation.

## 6. Event ID 4647: User-Initiated Logoff

A combined search for Event IDs 4634 and 4647 returned **26 events** in the selected last-24-hour window:
- 25 Event ID 4634 records.
- One Event ID 4647 record.

Event 4647 was observed at **2026-12-07 17:54:41.904**. It was associated with a Logon ID later investigated as `0x73e2b`. The account name and SID are intentionally omitted from this public journal.

Event 4634 means the logon session ended. Event 4647 indicates that a user initiated the logoff procedure. A typical user-initiated logoff can produce both events, but the available evidence did not include a matching 4634 for this specific Logon ID.

### SPL used: 4634 and 4647 search

```spl
index=main sourcetype="XmlWinEventLog:Security"
| rex field=_raw "<EventID>(?<EventCode>\\d+)</EventID>"
| search EventCode IN ("4634","4647")
| rex field=_raw "Data Name='TargetUserName'>(?<Username>[^<]*)"
| rex field=_raw "Data Name='TargetLogonId'>(?<LogonID>[^<]*)"
| rex field=_raw "Data Name='TargetDomainName'>(?<Domain>[^<]*)"
| eval EventType=case(EventCode="4634","Session terminated",EventCode="4647","User initiated logoff")
| table _time EventCode EventType Username Domain LogonID
| sort - _time
| head 30
```

## 7. Specific Session Investigation: Logon ID 0x73e2b

The initial 24-hour search found the 4647 record, but not the earlier successful logon. Changing the time range to **All time** revealed the matching Event ID 4624 record.

| Attribute | Event ID 4624 | Event ID 4647 |
|---|---|---|
| Event meaning | Successful logon | User-initiated logoff |
| Timestamp | 2026-12-07 14:09:05.154 | 2026-12-07 17:54:41.904 |
| Logon Type | 11 (cached interactive) | Not applicable in the displayed result |
| Logon ID | `0x73e2b` | `0x73e2b` |
| Account identity | Redacted | Redacted |

The displayed username formats differed between the two records. A follow-up search extracted `TargetUserSid`; both events showed the same SID. The actual email address and SID are intentionally excluded from this public report.

### Final interpretation

- The matching Logon ID supports correlation of the 4624 and 4647 events.
- The matching Target User SID provides additional evidence that the two records refer to the same Windows security principal.
- The elapsed time between successful logon and logoff initiation was **3 hours, 45 minutes and 36.750 seconds**.
- No matching Event ID 4672 or 4634 was found for this Logon ID in the available search.
- Therefore, the records confirm successful cached-interactive logon and user-initiated logoff, but do **not** independently confirm the final session-termination event or exact completed session duration.

### SPL used: Normalize and correlate four event types

The query below extracts both Target and Subject field variants, then normalizes them into common fields. This is needed because event schemas use different account field names.

```spl
index=main sourcetype="XmlWinEventLog:Security"
| rex field=_raw "<EventID>(?<EventCode>\\d+)</EventID>"
| search EventCode IN ("4624","4672","4634","4647")
| rex field=_raw "Data Name='TargetLogonId'>(?<TargetLogonId>[^<]*)"
| rex field=_raw "Data Name='SubjectLogonId'>(?<SubjectLogonId>[^<]*)"
| eval LogonID=coalesce(TargetLogonId,SubjectLogonId)
| where lower(LogonID)="0x73e2b"
| rex field=_raw "Data Name='TargetUserName'>(?<TargetUserName>[^<]*)"
| rex field=_raw "Data Name='SubjectUserName'>(?<SubjectUserName>[^<]*)"
| eval Username=coalesce(TargetUserName,SubjectUserName)
| rex field=_raw "Data Name='LogonType'>(?<LogonType>[^<]*)"
| eval EventDescription=case(
    EventCode="4624","Successful Logon",
    EventCode="4672","Special Privileges Assigned",
    EventCode="4647","User Initiated Logoff",
    EventCode="4634","Session Terminated"
)
| table _time EventCode EventDescription Username LogonType LogonID
| sort 0 _time
```

The final result for Logon ID `0x73e2b` contained two records: 4624 and 4647. No 4672 or 4634 record was returned for that Logon ID.

## 8. SPL Construction Skills Practised

- `rex`: extract Event ID and XML Data fields from `_raw`.
- `search`: filter event IDs and specific Logon IDs.
- `eval`: create normalized fields and event descriptions.
- `coalesce()`: use the first non-null value from Target/Subject field variants.
- `case()`: map numeric Event IDs to readable descriptions.
- `stats`: count events and summarize by logon type or account.
- `table`: display relevant investigation fields.
- `sort 0 _time`: sort the full result set chronologically.
- Time picker: expand from Last 24 hours to All time when an earlier session-start event may be outside the initial window.

## 9. SOC Assessment

The reviewed telemetry shows ordinary Windows service activity, interactive/cached-interactive authentication and a user-initiated logoff record. The correlation of Logon ID and SID provides a defensible link between one 4624 event and one 4647 event.

No evidence in this exercise establishes compromise or malicious activity. A missing 4634 record is a telemetry gap for this specific correlation, not proof that the session remained active. Findings are limited to the indexed data, selected time ranges and fields extracted during the lab.

## 10. Privacy and Evidence

This report intentionally omits:
- The full account email / UPN.
- The full Windows account SID.
- Personal workstation identifiers.

Screenshots from this Day 7 session contain account identifiers and must be redacted before being uploaded to a public repository. No Day 7 screenshots are marked as uploaded in this report.

## 11. Completion Checklist

- [x] Count and interpret Event ID 4624 logon types.
- [x] Review Event ID 4672 special-privilege records.
- [x] Summarize Event ID 4634 session-termination events.
- [x] Identify and investigate Event ID 4647 user-initiated logoff.
- [x] Correlate 4624 and 4634 for a service session using Logon ID.
- [x] Correlate 4624 and 4647 using Logon ID and matching SID.
- [x] Build a multi-event SPL query using `rex`, `coalesce()`, `case()` and `sort`.
- [ ] Redact and upload Day 7 screenshots to a dedicated evidence folder.
- [ ] Complete the written Day 7 learning journal review and commit.

**Related lab:** [Splunk Windows Security Log Forwarding and Failed-Logon Detection](../README.md)  
**Learning journal:** [Day 7](../../../../01-Learning-Journal/Day-07/README.md)
