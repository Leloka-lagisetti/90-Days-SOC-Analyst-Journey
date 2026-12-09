# Day 7 Splunk Authentication Investigation

**Date:** 2026-12-08  
**Platform:** Splunk Enterprise 10.6.2.5  
**Data:** Windows Security channel, index `main`, sourcetype `XmlWinEventLog:Security`  
**Status:** Core investigation completed. Eight screenshots recovered from existing uploads, privacy-reviewed, redacted and packaged; binary upload remains pending.

## 1. Objective

Investigate Windows authentication and session activity by analysing Event IDs 4624, 4672, 4634 and 4647. Practise Logon ID correlation, account SID validation and multi-event SPL construction.

## 2. Event ID 4624: Successful Logon Distribution

The selected 24-hour search returned **423 Event ID 4624 events**.

| Logon Type | Meaning | Count |
|---:|---|---:|
| 5 | Service | 389 |
| 11 | Cached interactive | 14 |
| 7 | Unlock | 10 |
| 2 | Interactive | 8 |
| 0 | System | 2 |
| **Total** | | **423** |

### SPL

```spl
index=main sourcetype="XmlWinEventLog:Security"
| rex field=_raw "<EventID>(?<EventCode>\\d+)</EventID>"
| search EventCode="4624"
| rex field=_raw "Data Name='LogonType'>(?<LogonType>[^<]*)"
| stats count by LogonType
| sort - count
```

**Assessment:** The majority were Type 5 service logons. Event counts are not unique human users. The narrower search for Logon Types 2, 7, 10 and 11 returned 32 matching events; visible results included unlock/cached-interactive activity and Windows desktop components DWM and UMFD. Their presence alone is not suspicious.

## 3. Event ID 4672: Special Privileges Assigned

The query extracted `SubjectUserName`, `SubjectDomainName`, `SubjectLogonId` and `PrivilegeList`.

Visible entries showed:
- Account context: `SYSTEM`
- Domain: `NT AUTHORITY`
- Subject Logon ID: `0x3e7`
- Example privileges: `SeDebugPrivilege`, `SeBackupPrivilege`, `SeRestorePrivilege`, `SeSecurityPrivilege`, `SeLoadDriverPrivilege` and `SeImpersonatePrivilege`.

### SPL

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

A 4624 lookup for Logon ID `0x3e7` returned 340 records in the selected search; visible records showed SYSTEM / NT AUTHORITY with Type 5. This is consistent with SYSTEM service-logon activity. SYSTEM commonly has extensive privileges; the presence of 4672 alone does not establish malicious activity.

## 4. Event ID 4634: Session Termination

The selected 24-hour search returned **25 Event ID 4634 records**. The aggregation showed:

| Logon Type | Account grouping | Count |
|---:|---|---:|
| 2 | Interactive account (redacted) | 10 |
| 7 | Interactive account (redacted) | 10 |
| 5 | OVRLibraryService | 3 |
| 5 | SplunkForwarder | 2 |
| **Total** | | **25** |

### SPL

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

These are event counts, not unique users or necessarily unique complete sessions.

## 5. Event ID 4647: User-Initiated Logoff

The combined search returned **26 records** in the selected last-24-hour window:
- 25 Event ID 4634 records.
- One Event ID 4647 record.

The 4647 record was observed at **2026-12-07 17:54:41.904**.

### SPL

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

**Interpretation:** 4647 records initiation of the logoff procedure; 4634 records that a logon session ended. They represent different stages of the logoff lifecycle.

## 6. Correlation Example: 4624 to 4634

One SplunkForwarder service session was verified at raw-event level:

| Event ID | Event | Timestamp | Logon ID | Logon Type |
|---:|---|---|---|---:|
| 4624 | Logon | 2026-12-07 23:12:26.884 | `0xe28d7fc` | 5 |
| 4634 | Session termination | 2026-12-07 23:19:20.238 | `0xe28d7fc` | 5 |

Both events had the same Logon ID and service account. The elapsed time was **413.354 seconds (6 minutes, 53.354 seconds)**. This verifies one matching service logon-to-termination pair in the available telemetry.

An aggregate `min()` / `max()` session-duration query was useful for triage, but the individual events were inspected before confirming the pair. Aggregation can combine multiple events and should not replace raw-event validation.

## 7. Specific User Session: Logon ID 0x73e2b

The initial Last 24 hours search returned the 4647 record but not the earlier successful logon. Changing the time picker to **All time** revealed the matching 4624.

| Attribute | Event 4624 | Event 4647 |
|---|---|---|
| Meaning | Successful logon | User-initiated logoff |
| Timestamp | 2026-12-07 14:09:05.154 | 2026-12-07 17:54:41.904 |
| Logon Type | 11 (cached interactive) | Not shown in the extracted result |
| Logon ID | `0x73e2b` | `0x73e2b` |
| Username | Redacted | Redacted |

The displayed username formats differed. A follow-up extraction showed that both events had the same Target User SID. The actual account identifier and SID are excluded from this public report.

**Findings:**
- Matching Logon ID supports correlation of the two records.
- Matching SID adds evidence that both events refer to the same Windows security principal.
- The elapsed time between successful logon and logoff initiation was **3 hours, 45 minutes and 36.750 seconds**.
- No matching Event ID 4672 or 4634 was found for this Logon ID in the available search.

**Conclusion:** Successful cached-interactive logon and user-initiated logoff are confirmed. A matching 4634 session-termination event was not found, so the exact completed session duration is not independently confirmed.

## 8. Multi-Event SPL: Field Normalization and Correlation

The following query was built to extract both Target and Subject field variants, normalize them, and display four event types for the investigated Logon ID.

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

The final filtered result contained two records for Logon ID `0x73e2b`: Event IDs 4624 and 4647. No 4672 or 4634 record was returned for this Logon ID.

## 9. SPL Skills Demonstrated

| SPL construct | Use in this investigation |
|---|---|
| `rex` | Extract Event ID and XML Data fields from `_raw` |
| `search` | Filter event IDs and Logon IDs |
| `eval` | Create normalized fields |
| `coalesce()` | Use the first available Target/Subject field value |
| `case()` | Convert Event IDs into readable descriptions |
| `stats` | Count and group event records |
| `table` | Show relevant investigation fields |
| `sort 0 _time` | Sort the complete result chronologically |

## 10. SOC Assessment and Limitations

The reviewed telemetry shows Windows SYSTEM/service activity, interactive and cached-interactive authentication, and a user-initiated logoff. Logon ID and SID correlation support a link between one 4624 and one 4647 event.

No evidence in this exercise establishes compromise or malicious activity. The missing 4634 event is a limitation of the available indexed telemetry, not proof that the session remained active. Findings are limited to the data, time ranges and fields reviewed.

Public reporting omits the full account email/UPN, Windows SID and personal workstation identifiers.

## 11. Evidence and Next Steps

Eight Day 7 screenshots were recovered from previously supplied uploads. Account email/UPN, workstation/domain identifiers, SIDs and per-session Logon IDs were redacted where present. The screenshots were converted to grayscale, resized for a compact public portfolio, and saved without EXIF metadata.

See the [Day 7 evidence index](evidence/README.md) for the eight filenames and what each screenshot demonstrates. A ZIP package named `Day-07-Splunk-Evidence-Redacted.zip` contains the redacted JPEGs and an upload index.

- [x] Locate eight relevant screenshots from existing uploads.
- [x] Redact personal account, workstation/domain, SID and per-session identifiers.
- [ ] Upload the eight redacted JPEGs into the [Day 7 evidence folder](evidence/).
- [x] Complete the core authentication investigation and SPL correlation exercise.

**Related work:** [Day 7 Learning Journal](../../../../01-Learning-Journal/Day-07/README.md) and [Splunk SIEM Lab Overview](../README.md).
