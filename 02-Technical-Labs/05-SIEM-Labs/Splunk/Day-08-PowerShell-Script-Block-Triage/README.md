# Day 8 Splunk PowerShell Script-Block Triage

**Exercise date:** 2026-12-09  
**Platform:** Splunk Enterprise 10.6.2.5  
**Data source:** PowerShell Operational channel, index `main`, sourcetype `XmlWinEventLog:Microsoft-Windows-PowerShell/Operational`  
**Windows Event ID:** 4104 (PowerShell Script Block Logging)  
**Status:** Practical triage, marker-based classification and two SOC L1 interview questions completed. Final evidence screenshot upload remains.

## 1. Objective

Use Splunk to locate PowerShell Script Block Logging events (Event ID 4104), extract the `ScriptBlockText` field, and classify records containing two known lab markers.

The purpose of this exercise was to practise event extraction, SPL field handling, basic triage logic and cautious interpretation of results.

## 2. Search Scope

The search used the last 24 hours at the time of execution. The dataset returned **90 Event ID 4104 records** in the selected time range.

## 3. SPL: Extract and Classify Script Blocks

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-PowerShell/Operational" earliest=-24h
| rex field=_raw "<EventID>(?<EventCode>\\d+)</EventID>"
| search EventCode="4104"
| rex field=_raw "(?s)<Data Name='ScriptBlockText'>(?<ScriptBlockText>.*?)</Data>"
| eval Triage=case(
    match(ScriptBlockText,"(?i)LAB SIMULATION ONLY"),"Known lab simulation",
    match(ScriptBlockText,"(?i)BENIGN documentation test completed"),"Benign documentation",
    true(),"Other"
)
| stats count as EventRecords by Triage
| sort - EventRecords
```

## 4. Observed Results

| Triage classification | Event records | Interpretation |
|---|---:|---|
| Other | 86 | Did not match either of the two configured lab markers |
| Benign documentation | 2 | Matched the benign documentation test marker |
| Known lab simulation | 2 | Matched the controlled lab simulation marker |
| **Total** | **90** | |

Both controlled test markers were classified as expected.

## 5. SOC Interpretation

- **Known lab simulation (2):** These records matched the explicit `LAB SIMULATION ONLY` marker used in the controlled exercise.
- **Benign documentation (2):** These records matched the explicit `BENIGN documentation test completed` marker.
- **Other (86):** These records did not match either marker. This is a classification bucket, not a verdict that the records are malicious or benign.

The 86 `Other` records must not automatically be escalated as suspicious. They would require contextual review of the script-block content, user, host, process context, execution time, and any related endpoint or network telemetry before assigning a security disposition.

**Conclusion:** The SPL extraction and marker-based triage logic correctly separated the two controlled test categories from the remaining events. The results validate the lab classification logic; they do not establish that any of the 90 events represent malicious PowerShell activity.

## 6. Detection Logic and Limitations

This is a small, controlled lab classification exercise. The two marker strings are test indicators chosen for this lab, not general-purpose indicators of compromise.

Limitations:
- A record classified as `Other` may be routine, unusual, or potentially suspicious; the marker query alone cannot decide which.
- A marker match confirms the presence of the lab text, not the safety of every action in the associated script block.
- The selected last-24-hour time range is only the search scope used for this exercise.
- The query performs marker-based classification. It is not a production-ready malicious PowerShell detection rule.

Recommended analyst follow-up for an `Other` record is to inspect the extracted script-block content and correlate it with account, host, process, and surrounding event telemetry before deciding whether escalation is warranted.

## 7. Evidence

The Splunk results screenshot for this exercise should be stored in an `evidence/` subfolder after checking that it contains no personal account names, hostnames, private IP details, tokens, or other identifying information.

Suggested filename:

`01-Event-4104-ScriptBlock-Triage-Summary.webp`

**Evidence status:** The screenshot has been cropped to the Splunk search/results area, with the private browser URL excluded. It is saved locally as `01-Event-4104-ScriptBlock-Triage-Summary.webp`. The binary file still needs to be added to this repository folder.

## 8. Skills Practised

- Searching PowerShell Operational events in Splunk.
- Filtering Windows Event ID 4104.
- Extracting XML content with `rex`.
- Handling multiline script-block text with the regex dot-all flag.
- Building conditional triage labels with `eval` and `case()`.
- Aggregating event counts with `stats`.
- Distinguishing an unclassified record from a confirmed security alert.
- Writing evidence-based findings without overstating the result.



## SOC L1 Interview Practice

**Practice date:** 2026-12-10  
**Format:** Two verbal scenario questions based on the Day 8 PowerShell triage and a suspicious Office-to-PowerShell execution chain.

### Question 1: Why not escalate all 86 `Other` events?

**Assessment: 6/10**

The answer correctly identified the need to inspect Event ID 4104 script-block content and look for encoded commands, Base64 strings and suspicious embedded content. It also recognized that the 86 records had not shown confirmed compromise in the initial marker-based review.

**Improvement points:**
- `Other` means the events did not match the two configured lab markers. It does not establish that all 86 are harmless.
- Inspect the actual ScriptBlockText, including obfuscation and command behaviour. Encoding alone is not proof of maliciousness.
- Correlate with Event ID 4688 process creation, Event ID 4103 module logging, user and host context, and available DNS, proxy, firewall or Sysmon telemetry.
- State conclusions in evidence-based terms and document what remains unverified.

### Question 2: WINWORD launches encoded PowerShell followed by outbound HTTPS

**Assessment: 7/10**

The answer identified parent-child process investigation, network information, Event ID 4688, PowerShell script-block and module logging, downloaded files, user context, Security/Sysmon logs and evidence collection.

**Improvement points:**
- Prioritize Event ID 4688 for process creation, 4104 for script-block content and 4103 for module activity. Use 4624/4625 as authentication context when relevant, not as the primary process evidence.
- Decode and inspect the encoded command in a safe analysis environment. Determine the command's actual behaviour; do not treat Base64 alone as proof of malware.
- Collect destination IP and port, domain, DNS records, timestamps, proxy/firewall evidence, process ID and process tree, executable path, file hash, signature and any downloaded file.
- This process chain is sufficiently suspicious for prompt SOC L2 escalation under the incident-response playbook even before malware is conclusively confirmed. Preserve evidence and follow authorized containment procedures.

### Interview result

| Question | Score |
|---|---:|
| PowerShell Event ID 4104 triage | 6/10 |
| Office-to-PowerShell and outbound HTTPS | 7/10 |
| **Average** | **6.5/10** |

**Practice status:** Both questions completed. The next improvement target is a structured, prioritized investigation narrative and clear escalation thresholds.


## 10. Completion Checklist

- [x] Locate Event ID 4104 records in the PowerShell Operational sourcetype.
- [x] Extract the `ScriptBlockText` field.
- [x] Classify the two controlled lab markers.
- [x] Verify the aggregate result: 86 Other, 2 Benign documentation, 2 Known lab simulation.
- [ ] Upload the privacy-reviewed WebP screenshot to the evidence folder.
- [x] Complete the two SOC L1 interview questions (scores: 6/10 and 7/10; average 6.5/10).

**Related work:** [Splunk SIEM Lab Overview](../README.md) and [Day 8 Learning Journal](../../../../01-Learning-Journal/Day-08/README.md).
