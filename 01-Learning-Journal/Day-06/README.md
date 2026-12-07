# Day 06: Windows Event Log Analysis and Splunk SIEM

**Challenge:** 90-Day SOC Analyst Journey  
**Topics:** Windows Security Event Investigation, Splunk Enterprise, Universal Forwarder and SPL  
**Status:** Core Windows and Splunk practical exercises completed; seven privacy-reviewed Splunk screenshots prepared locally, binary upload pending; persistent alert configuration remains pending.

## 1. Learning Objectives

- Verify Windows Security log availability and record count.
- Interpret process-creation events and successful logon types.
- Search for failed logons and Security audit-log-clearing events.
- Forward Windows Security events from a Windows 11 host to Splunk Enterprise on an Ubuntu VM.
- Understand Splunk indexes, sourcetypes, receiver connections and XML event data.
- Build and validate a threshold-based failed-logon search.
- Distinguish direct observations from interpretation and document investigation limitations.

## 2. Windows Event Log Practical (2026-12-03)

The initial Windows-native exercise covered Security log health, Event IDs 4688, 4624, 4625 and 1102, and audit policy.

| Event ID | Description | Result in the original Windows-native exercise |
|---:|---|---|
| 4624 | Successful logon | Reviewed latest 100 records and grouped by logon type |
| 4625 | Failed logon | No matching records returned in the 24-hour and seven-day searches at that time |
| 4688 | Process creation | Reviewed five records and creator-process relationships |
| 1102 | Security audit log cleared | No matching records returned by the inspected searches |

### Key findings from the original exercise

- Security log was enabled. Record count was 32,828 in the initial check and 32,094 in a later screenshot recapture; the reason for the difference was not established.
- The latest 100 successful logons contained 96 Type 5 service logons, two Type 7 workstation unlocks and two Type 11 cached interactive logons.
- Five reviewed 4688 records showed Windows startup processes and expected creator processes. The Process Creation audit subcategory showed No Auditing when checked; the reason the retained events were present was not established.
- The 4625 and 1102 searches returned no matches within their respective scopes at the time of that earlier exercise.

See the [Windows Authentication and Audit Log Investigation](../../02-Technical-Labs/02-Windows-Security-Labs/Authentication-and-Audit-Log-Analysis/README.md) for the detailed original report and six uploaded screenshots.

## 3. Splunk SIEM Follow-on (2026-12-07)

A Windows-to-Splunk lab was built using a Windows 11 host and an Ubuntu VMware NAT guest.

### Environment and data flow

- Splunk Enterprise: 10.6.2.5 on Ubuntu.
- Windows Universal Forwarder service: `SplunkForwarder`, running as `NT SERVICE\SplunkForwarder`.
- Ubuntu receiver: `192.168.35.140:9997`.
- Splunk Web: `http://192.168.35.140:8000` on the private lab network.
- Windows host-side VMnet8 address observed by the receiver: `192.168.35.1`.
- The forwarder service account was added to the Windows **Event Log Readers** group for read access to event logs.

The forwarder was configured with:

**`outputs.conf`**
```ini
[tcpout]
defaultGroup = splunk_lab

[tcpout:splunk_lab]
server = 192.168.35.140:9997
```

**`inputs.conf`**
```ini
[WinEventLog://Security]
disabled = 0
index = main
renderXml = 1
```

### Ingestion verification

- Windows-to-Ubuntu TCP connectivity on port 9997 succeeded.
- Splunk receiver search showed Windows-originated `cooked` connections to destination port 9997.
- The indexed Windows Security sourcetype was `XmlWinEventLog:Security`, with source `WinEventLog:Security` and index `main`.
- The event inventory search returned 1,551 records for the Windows Security source in the displayed statistics row.
- The Event ID distribution search matched 15,513 events in its displayed search window. Counts for the highest-volume IDs included 5379 (12,466), 4798 (1,196), 5382 (511), 4624 (385), 4672 (369), 4799 (340) and 4688 (26). These are point-in-time search results, not fixed totals.

### Failed-logon investigation

The Splunk follow-on on December 7 returned one Event ID 4625 record, unlike the earlier December 3 native query. These are observations from different collection times.

Observed fields included:
- General status: `0xC000006D`.
- Substatus: `0xC0000380`, documented by Microsoft as `STATUS_SMARTCARD_WRONG_PIN` (incorrect PIN presented to a smart card).
- Logon Type: `2` (interactive).
- Logon process: `User32`.
- Authentication package: `Negotiate`.
- Process: `svchost.exe`.
- Source address: `127.0.0.1`.
- Target username field: `-`.

The subject account value is intentionally omitted from this public journal. The event indicates a local interactive authentication failure with a smart-card wrong-PIN substatus; one event does not establish brute force or malicious activity.

A process-correlation attempt using the event's process ID did not find a matching Event ID 4688 record in the selected 24-hour data. The relationship therefore remains inconclusive.

## 4. Failed-Logon Detection Prototype

The following SPL query groups Event ID 4625 records into fixed 10-minute time buckets by source IP and target username:

```spl
index=main sourcetype="XmlWinEventLog:Security"
| rex field=_raw "<EventID>(?<EventCode>\\d+)</EventID>"
| search EventCode="4625"
| rex field=_raw "Data Name='IpAddress'>(?<SourceIP>[^<]*)"
| rex field=_raw "Data Name='TargetUserName'>(?<TargetUserName>[^<]*)"
| bin _time span=10m
| stats count as FailedLogons by _time SourceIP TargetUserName
| where FailedLogons >= 5
| sort - FailedLogons
```

- Production test threshold was restored to five failures per source/target grouping in a fixed 10-minute bucket.
- A validation run with the threshold temporarily changed to one returned the single observed event.
- With the threshold restored to five, the search returned zero results, as expected from the observed data.
- This query is a search/detection prototype. It has **not** been saved as a scheduled Splunk alert.
- Because `bin _time span=10m` creates fixed time buckets, this is not a continuously sliding 10-minute window.

## 5. Key SOC Learning

- A successful TCP connection to the Splunk receiver confirms transport connectivity, but event searches are still required to verify indexing.
- The XML sourcetype allowed Event IDs and event data to be extracted with SPL `rex`.
- Event 4625 should be interpreted using status, substatus, logon type, process, source address and account context.
- `0xC0000380` maps to `STATUS_SMARTCARD_WRONG_PIN`; see [Microsoft's MS-ERREF NTSTATUS reference](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55).
- A single failed logon is not evidence of brute force. Detection thresholds must be tested and results interpreted in context.
- No matching process-creation record was located for the process ID used in the correlation attempt; do not claim a parent/child relationship without evidence.
- Empty search results are scoped to the index, time range, event retention and SPL used.

## 6. Evidence and Remaining Work

- [x] Complete the original Windows Security event-log practical and upload its six screenshots.
- [x] Install Splunk Enterprise and configure the Windows Universal Forwarder.
- [x] Verify receiver connectivity and Windows Security event ingestion.
- [x] Inventory Windows Security Event IDs in Splunk.
- [x] Investigate one Event ID 4625 and document the failure substatus.
- [x] Validate a failed-logon threshold search and restore the production test threshold.
- [ ] Upload the new Splunk screenshots to the repository after reviewing them for identifiers.
- [ ] Save the SPL search and configure/test a persistent scheduled alert.
- [ ] Revisit process correlation with additional telemetry if available.

**Detailed Splunk lab:** [Windows Security Log Forwarding and Failed-Logon Detection](../../02-Technical-Labs/05-SIEM-Labs/Splunk/README.md)
