# Day 07: Windows Authentication and Session Investigation

**Date:** 2026-12-08  
**Tools:** Splunk Enterprise 10.6.2.5, Windows Security Event Logs, Splunk SPL  
**Status:** Core practical, scenario practice and eight-screenshot evidence publication completed. All eight redacted screenshots are present in the GitHub evidence folder.

## Learning Goals

- Interpret successful logon events and Logon Types.
- Review special-privilege assignment events.
- Distinguish session termination from user-initiated logoff.
- Correlate Windows Security events using Logon ID and account SID.
- Construct SPL queries using field extraction, normalization, conditional mapping, aggregation and chronological sorting.

## Practical Work Completed

### Event ID 4624: Successful logons

The selected 24-hour search returned **423 successful-logon events**:

| Logon Type | Meaning | Count |
|---:|---|---:|
| 5 | Service | 389 |
| 11 | Cached interactive | 14 |
| 7 | Unlock | 10 |
| 2 | Interactive | 8 |
| 0 | System | 2 |

A narrower search for Logon Types 2, 7, 10 and 11 returned 32 matching events. The results included workstation unlock and cached-interactive activity, plus Windows desktop components such as DWM and UMFD. These require context; their presence alone is not an alert.

### Event ID 4672: Special privileges assigned

Reviewed subject account, domain, Subject Logon ID and privilege list. The visible records included the SYSTEM / NT AUTHORITY context and Logon ID `0x3e7`, with privileges such as `SeDebugPrivilege`, `SeBackupPrivilege`, `SeRestorePrivilege`, `SeSecurityPrivilege`, `SeLoadDriverPrivilege` and `SeImpersonatePrivilege`.

A corresponding 4624 search for Logon ID `0x3e7` returned 340 records in the selected search; visible entries showed SYSTEM service logons (Type 5). SYSTEM's sensitive privileges are not, by themselves, evidence of compromise.

### Event ID 4634: Session termination

The selected 24-hour search returned 25 events. The aggregation showed:
- 10 Type 2 events for an interactive account (redacted).
- 10 Type 7 events for the same redacted account.
- Three Type 5 events for OVRLibraryService.
- Two Type 5 events for SplunkForwarder.

These are event counts, not unique users or necessarily unique completed sessions.

### Event ID 4647: User-initiated logoff

A combined search for Event IDs 4634 and 4647 returned 26 records: 25 Event ID 4634 and one Event ID 4647. The 4647 event was observed at 2026-12-07 17:54:41.904.

### Logon ID correlation: 4624 and 4634

One SplunkForwarder service session was verified at the raw-event level:

| Event ID | Timestamp | Logon ID | Logon Type |
|---:|---|---|---:|
| 4624 | 2026-12-07 23:12:26.884 | `0xe28d7fc` | 5 |
| 4634 | 2026-12-07 23:19:20.238 | `0xe28d7fc` | 5 |

The elapsed time was **413.354 seconds (6 minutes, 53.354 seconds)**.

### Logon ID and SID correlation: 4624 and 4647

The initial 24-hour search found the 4647 record but not the earlier 4624. Changing the time picker to **All time** revealed the matching successful logon.

For the investigated session:
- Event 4624: 2026-12-07 14:09:05.154, Logon Type 11 (cached interactive).
- Event 4647: 2026-12-07 17:54:41.904, user-initiated logoff.
- Both events shared Logon ID `0x73e2b`.
- A follow-up extraction showed the same Target User SID in both records, although the displayed username formats differed.
- No matching 4672 or 4634 was found for this Logon ID in the available search.

The elapsed time between logon and logoff initiation was **3 hours, 45 minutes and 36.750 seconds**. It is not a confirmed completed session duration because a matching 4634 was not found.

Account email, SID and workstation identifiers are deliberately omitted from this public journal.

## SPL Skills Practised

- `rex`: extract Event IDs and XML Data fields.
- `search`: filter Event IDs and Logon IDs.
- `eval` and `case()`: create normalized fields and readable event descriptions.
- `coalesce()`: normalize Target/Subject field variants into common fields.
- `stats`: count and summarize events.
- `table`: display investigation fields.
- `sort 0 _time`: sort the full result set chronologically.
- Time picker: expand Last 24 hours to All time to find an earlier logon.

## Investigation Conclusion

The reviewed telemetry showed Windows SYSTEM/service activity, interactive and cached-interactive authentication, and a user-initiated logoff. Matching Logon ID and SID support correlation of one 4624 record with one 4647 record.

No evidence in this exercise establishes malicious activity. A missing 4634 is a limitation of the available telemetry, not proof that the session remained active.

## SOC L1 Interview Scenario Practice

**Practice date:** 2026-12-08  
**Format:** Verbal scenario-based exercises; these were simulations, not real incident investigations.

Two scenarios were completed:

1. **Repeated administrator failures followed by RDP success:** Assessed a sequence of failed Event ID 4625 logons, a successful RDP Event ID 4624 (Logon Type 10), Event ID 4672 special-privilege assignment and subsequent Event ID 4688 PowerShell process creation. The classification was high-priority suspected compromise, requiring evidence preservation and prompt SOC L2 escalation, but not yet confirmed compromise.
2. **Office-spawned PowerShell and outbound connection:** Assessed an unfamiliar RDP login followed by `WINWORD.EXE` launching PowerShell with an encoded command and a connection to an unfamiliar external IP. Identified the need to inspect the command, parent/child process relationship, account context, session and network telemetry, and PowerShell logging.

**Latest scenario assessment:** 8.5/10.

### Improvement points recorded

- Correlate failed and successful logons using account, source IP, destination host and timestamps; do not rely on a failed Event ID 4625 having the same usable Logon ID as the successful session.
- Use the successful Event ID 4624 Logon ID to investigate related session activity such as Event ID 4672.
- Distinguish Event ID 4688 (process creation) from Event ID 4663 (object access attempt).
- Separate the RDP source IP from the destination IP contacted by PowerShell.
- Validate the PowerShell command line, parent process, script-block logging (4104), module logging (4103), and relevant RDP session events before drawing conclusions.

The scenario outcomes are learning assessments only. No real compromise was established or reported.

## Completion Tracker

- [x] Analyse Event ID 4624 and Logon Type distribution.
- [x] Review Event ID 4672 special privileges.
- [x] Analyse Event ID 4634 session-termination records.
- [x] Identify Event ID 4647 user-initiated logoff.
- [x] Correlate a 4624 and 4634 service session using Logon ID.
- [x] Correlate 4624 and 4647 using Logon ID and matching SID.
- [x] Construct a multi-event SPL query using `rex`, `coalesce()`, `case()` and `sort`.
- [x] Locate and privacy-review eight existing Day 7 screenshots.
- [x] Redact account, workstation/domain, SID and per-session identifiers.
- [x] Upload all eight redacted screenshots to the [Day 7 evidence folder](../../02-Technical-Labs/05-SIEM-Labs/Splunk/Day-07-Authentication-Investigation/evidence/).

## Detailed Report

See [Day 7 Splunk Authentication Investigation](../../02-Technical-Labs/05-SIEM-Labs/Splunk/Day-07-Authentication-Investigation/README.md) for the full investigation, SPL searches, findings and limitations. The [Day 7 evidence index](../../02-Technical-Labs/05-SIEM-Labs/Splunk/Day-07-Authentication-Investigation/evidence/README.md) lists the eight redacted screenshots prepared for upload.
