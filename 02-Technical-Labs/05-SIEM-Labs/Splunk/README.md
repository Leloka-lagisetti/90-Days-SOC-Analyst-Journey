# Splunk SIEM Lab: Windows Security Log Forwarding and Failed-Logon Detection

**Exercise date:** 2026-12-07  
**Platform:** Splunk Enterprise 10.6.2.5  
**Environment:** Ubuntu VMware NAT guest receiving Windows 11 host telemetry  
**Status:** Day 6 Windows Security ingestion and failed-logon search practical completed. Day 7 authentication/session investigation completed and documented. All seven Day 6 screenshot files are uploaded in the evidence folder; eight Day 7 screenshots have been privacy-reviewed, redacted and uploaded in the Day 7 authentication investigation evidence folder. Persistent alert setup remains pending.

## Additional Authentication Investigation

The follow-on Day 7 exercise analysed Event IDs 4624, 4672, 4634 and 4647, correlated authentication activity using Logon ID and account SID, and practised multi-event SPL field normalization. See the [Day 7 Authentication Investigation report](Day-07-Authentication-Investigation/README.md) and [Day 7 Learning Journal](../../../01-Learning-Journal/Day-07/README.md). The eight privacy-reviewed Day 7 screenshots are published in the Day 7 evidence folder.

## Day 8: PowerShell Script-Block Triage

The Day 8 follow-on analysed PowerShell Operational Event ID 4104 records, extracted `ScriptBlockText`, and validated marker-based classification in Splunk. The selected 24-hour search returned 90 records: 86 `Other`, 2 `Benign documentation`, and 2 `Known lab simulation`. The `Other` category means only that the records did not match the two controlled test markers; it is not a maliciousness verdict. See the [Day 8 PowerShell Script-Block Triage report](Day-08-PowerShell-Script-Block-Triage/README.md). The Day 8 report and privacy-reviewed screenshot are published in the Day 8 evidence folder.

## 1. Objectives

- Install and run Splunk Enterprise on an Ubuntu lab VM.
- Configure a receiving port for a Windows Universal Forwarder.
- Configure least-privilege read access to Windows Event Logs.
- Forward the Windows Security channel to Splunk.
- Verify receiver connectivity and indexed events.
- Extract Event IDs from XML event data with SPL.
- Investigate a failed logon and test a basic threshold-based detection.
- Record evidence, conclusions and limitations without overstating what the telemetry proves.

## 2. Lab Architecture

| Component | Observed configuration |
|---|---|
| SIEM | Splunk Enterprise 10.6.2.5 |
| SIEM host | Ubuntu VM in VMware Workstation |
| SIEM private VM address | `192.168.35.140` |
| Splunk Web | TCP 8000 |
| Splunk receiving port | TCP 9997 |
| Endpoint | Windows 11 host |
| Forwarder service | `SplunkForwarder` |
| Forwarder service identity | `NT SERVICE\SplunkForwarder` |
| Windows host VMnet8 address observed by receiver | `192.168.35.1` |
| Index | `main` |
| Sourcetype | `XmlWinEventLog:Security` |
| Source | `WinEventLog:Security` |

**Data path:** Windows Security Event Log → Splunk Universal Forwarder → TCP 9997 → Splunk Enterprise receiver → `main` index.

The Windows and Ubuntu systems communicated across the private VMware NAT network. The receiver was verified as listening on TCP 9997, and the Windows TCP connectivity test succeeded.

## 3. Forwarder Permissions

The Universal Forwarder service was running as the virtual service account:

```text
NT SERVICE\SplunkForwarder
```

The account was added to the local **Event Log Readers** group and the service was restarted. The membership check showed the service identity in the group.

This approach was used to provide event-log read access without granting the broader Security log-management privilege.

## 4. Forwarder Configuration

The following local configuration files were created under:

```text
C:\Program Files\SplunkUniversalForwarder\etc\system\local\
```

### outputs.conf

```ini
[tcpout]
defaultGroup = splunk_lab

[tcpout:splunk_lab]
server = 192.168.35.140:9997
```

### inputs.conf

```ini
[WinEventLog://Security]
disabled = 0
index = main
renderXml = 1
```

The `SplunkForwarder` Windows service was restarted after configuration. Its final service state was **Running**, with startup type **Automatic**.

## 5. Receiver and Ingestion Verification

### Receiver connection

The Splunk internal connection search was:

```spl
index=_internal group=tcpin_connections
| table _time hostname sourceIp destPort connectionType
```

The displayed result contained 27 receiver connection events from the Windows-side VMnet8 address `192.168.35.1` to destination port `9997`. The connection type shown was `cooked`.

This verified forwarder-to-receiver connectivity. Event indexing was then checked separately.

### Indexed source inventory

```spl
index=main
| stats count by host sourcetype source
```

The statistics row identified:
- Sourcetype: `XmlWinEventLog:Security`
- Source: `WinEventLog:Security`
- Count displayed: 1,551

The event inventory confirmed that Windows Security data was being indexed in `main`.

### Event ID distribution

To extract Event IDs and summarize their frequency:

```spl
index=main sourcetype="XmlWinEventLog:Security"
| rex field=_raw "<EventID>(?<EventCode>\\d+)</EventID>"
| stats count by EventCode
| sort - count
```

The search matched 15,513 events in the displayed search window and returned 30 Event ID groups. Highest-volume counts visible in the results included:

| Event ID | Count observed |
|---:|---:|
| 5379 | 12,466 |
| 4798 | 1,196 |
| 5382 | 511 |
| 4624 | 385 |
| 4672 | 369 |
| 4799 | 340 |
| 5058 | 46 |
| 5061 | 42 |
| 5059 | 41 |
| 4688 | 26 |
| 4648 | 19 |
| 4634 | 18 |

These are point-in-time results from the selected search window. Counts can change as new Windows events arrive or the time range changes.

## 6. Failed Logon Investigation: Event ID 4625

### Search and extraction

The Event ID was first extracted from the XML payload, then the failed-logon event was selected:

```spl
index=main sourcetype="XmlWinEventLog:Security"
| rex field=_raw "<EventID>(?<EventCode>\\d+)</EventID>"
| search EventCode="4625"
| rex field=_raw "Data Name='TargetUserName'>(?<TargetUserName>[^<]*)"
| rex field=_raw "Data Name='Status'>(?<Status>[^<]*)"
| rex field=_raw "Data Name='SubStatus'>(?<SubStatus>[^<]*)"
| rex field=_raw "Data Name='LogonType'>(?<LogonType>[^<]*)"
| rex field=_raw "Data Name='ProcessName'>(?<ProcessName>[^<]*)"
| rex field=_raw "Data Name='IpAddress'>(?<IpAddress>[^<]*)"
| table _time TargetUserName Status SubStatus LogonType ProcessName IpAddress
```

### Observed result

One Event ID 4625 record was returned in the selected 24-hour window.

| Field | Observed value |
|---|---|
| Event ID | 4625 |
| General status | `0xC000006D` |
| Substatus | `0xC0000380` |
| Logon type | `2` (interactive) |
| Logon process | `User32` |
| Authentication package | `Negotiate` |
| Process name | `C:\Windows\System32\svchost.exe` |
| Source IP | `127.0.0.1` |
| Target username field | `-` |
| Caller process ID in the failed-logon event | `0xb54` |
| Workstation name | `-` |

The subject account value from the event is intentionally omitted from this public report.

Microsoft's [MS-ERREF NTSTATUS reference](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55) defines `0xC0000380` as `STATUS_SMARTCARD_WRONG_PIN`: an incorrect PIN was presented to a smart card.

**Assessment:** The event records a local interactive authentication failure with a smart-card wrong-PIN substatus. The target username field is `-`, so the failed target account is not identified in the displayed fields. A single failed logon does not establish brute force or malicious activity.

The original Windows-native check on 2026-12-03 had returned no Event ID 4625 matches in its then-current 24-hour and seven-day searches. The Splunk result above was observed in a later follow-on exercise on 2026-12-07; these results are from different collection times and are not contradictory.

## 7. Process-Correlation Attempt: Event ID 4688

The selected 24-hour Splunk data contained 26 Event ID 4688 process-creation records.

A correlation attempt used caller PID `0xb54` from the failed-logon event and searched the Event ID 4688 `ProcessId` field. No matching process-creation record was returned in the selected data.

**Assessment:** The parent/creator process relationship could not be established from the records reviewed. The absence of a match in this search does not prove that the process did not exist; process lifetime, event coverage, retention and the selected search window limit correlation.

The unfiltered Event ID 4688 sample included Windows components such as `smss.exe`, `lsass.exe` and `LsaIso.exe`. Their presence in the captured records was not treated as suspicious by itself.

## 8. Failed-Logon Detection Prototype

### Production-threshold search

The following search aggregates Event ID 4625 records by source IP and target username into **fixed 10-minute time buckets**:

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

### Validation

- With the test threshold temporarily set to `FailedLogons >= 1`, the search returned one row.
- The row showed one failed logon in the `2026-12-07 20:20:00` time bucket, source `127.0.0.1`, and target username field `-`.
- The threshold was then restored to `FailedLogons >= 5`.
- With the production threshold restored, the search returned zero rows, as expected from the one observed event.

**Important implementation note:** `bin _time span=10m` creates fixed, aligned buckets. It is not a continuously sliding 10-minute window, and attempts close to a bucket boundary may be split between buckets. This query is a detection prototype, not a fully tuned production rule.

**Alert status:** The SPL search was executed and validated. It has not yet been saved as a persistent scheduled Splunk alert, and no alert schedule or notification action has been configured.

## 9. Key Findings

1. The Windows Universal Forwarder successfully connected to the Ubuntu Splunk receiver on TCP 9997.
2. Windows Security events were indexed in `main` as `XmlWinEventLog:Security`.
3. The observed event inventory included 385 Event ID 4624 records and 26 Event ID 4688 records in the selected search.
4. One Event ID 4625 record was found in the December 7 Splunk follow-on.
5. The failed-logon substatus `0xC0000380` maps to `STATUS_SMARTCARD_WRONG_PIN`.
6. PID-based process correlation did not produce a matching 4688 record; the correlation remains inconclusive.
7. A fixed-bucket failed-logon threshold search was validated at a test threshold of one and returned to a threshold of five.
8. The detection search has not yet been saved as a scheduled alert.

## 10. Limitations and Privacy

- Results represent the selected time range and the events available in the index at the time of the exercise.
- Event counts are point-in-time values and will change as new events arrive.
- One failed logon is insufficient to infer brute force or malicious intent.
- No matching 4688 process record was found for the caller PID in the selected search; no unsupported process relationship is claimed.
- The tested threshold uses fixed 10-minute buckets, not a sliding time window.
- No persistent alert has been created or tested.
- Public screenshots have hostname and subject-account values redacted where visible.

## 11. Evidence and Next Steps

Seven privacy-reviewed screenshots are uploaded as grayscale JPEGs in the [evidence folder](evidence/README.md):

1. `01-Forwarder-Receiver-Connections.jpg`
2. `02-Windows-Security-Indexed-Source.jpg`
3. `03-Windows-Security-Event-ID-Distribution.jpg`
4. `04-Event-4625-Failed-Logon-Details.jpg`
5. `05-Event-4625-Authentication-Context.jpg`
6. `06-Failed-Logon-Detection-Validation.jpg`
7. `07-Failed-Logon-Detection-Production-Threshold.jpg`

Remaining work:
- [x] Upload the seven privacy-reviewed JPG files to this lab's `evidence/` folder.
- [ ] Save the SPL search and configure/test a persistent scheduled alert.
- [ ] Revisit the detection with a sliding-window approach and controlled test data.

Related exercise: [Windows Authentication and Audit Log Investigation](../../02-Windows-Security-Labs/Authentication-and-Audit-Log-Analysis/README.md).
