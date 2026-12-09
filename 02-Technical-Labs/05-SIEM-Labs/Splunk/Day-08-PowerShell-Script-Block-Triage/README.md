# Day 8 Splunk PowerShell Script-Block Triage

**Exercise date:** 2026-12-09  
**Platform:** Splunk Enterprise 10.6.2.5  
**Data source:** PowerShell Operational channel, index `main`, sourcetype `XmlWinEventLog:Microsoft-Windows-PowerShell/Operational`  
**Windows Event ID:** 4104 (PowerShell Script Block Logging)  
**Status:** Practical triage and marker-based classification completed. Final evidence screenshot upload and two SOC L1 interview questions remain.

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

`01-Event-4104-ScriptBlock-Triage-Summary.png`

**Evidence upload status:** Pending. The classification results were reviewed in Splunk; the screenshot still needs to be added to this repository folder.

## 8. Skills Practised

- Searching PowerShell Operational events in Splunk.
- Filtering Windows Event ID 4104.
- Extracting XML content with `rex`.
- Handling multiline script-block text with the regex dot-all flag.
- Building conditional triage labels with `eval` and `case()`.
- Aggregating event counts with `stats`.
- Distinguishing an unclassified record from a confirmed security alert.
- Writing evidence-based findings without overstating the result.

## 9. Completion Checklist

- [x] Locate Event ID 4104 records in the PowerShell Operational sourcetype.
- [x] Extract the `ScriptBlockText` field.
- [x] Classify the two controlled lab markers.
- [x] Verify the aggregate result: 86 Other, 2 Benign documentation, 2 Known lab simulation.
- [ ] Upload the privacy-reviewed Splunk screenshot to the evidence folder.
- [ ] Complete the two SOC L1 interview questions.

**Related work:** [Splunk SIEM Lab Overview](../README.md) and [Day 8 Learning Journal](../../../../01-Learning-Journal/Day-08/README.md) (to be added).
