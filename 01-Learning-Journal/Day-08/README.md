# Day 08: PowerShell Script-Block Triage

**Date:** 2026-12-09  
**Tools:** Splunk Enterprise 10.6.2.5, Windows PowerShell Operational logs, Splunk SPL  
**Status:** Core Event ID 4104 triage practical completed and documented. Final evidence screenshot upload and two SOC L1 interview questions remain.

## Learning Goals

- Search PowerShell Operational events in Splunk.
- Filter Windows Event ID 4104.
- Extract the PowerShell script-block content from XML event data.
- Build conditional triage labels using SPL.
- Distinguish an unclassified result from a confirmed security alert.
- Record findings and limitations accurately.

## Practical Work Completed

### Event ID 4104: PowerShell Script Block Logging

The search used the PowerShell Operational sourcetype:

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

The selected last-24-hour search returned **90 Event ID 4104 records**.

| Triage classification | Event records | Interpretation |
|---|---:|---|
| Other | 86 | Did not match either of the two configured lab markers |
| Benign documentation | 2 | Matched the benign documentation test marker |
| Known lab simulation | 2 | Matched the controlled lab simulation marker |
| **Total** | **90** | |

Both controlled test markers were classified as expected.

## SOC Interpretation

- The two `Known lab simulation` records matched the explicit `LAB SIMULATION ONLY` marker.
- The two `Benign documentation` records matched the explicit `BENIGN documentation test completed` marker.
- The 86 `Other` records did not match either marker.

**Important:** `Other` is an unclassified bucket, not a verdict that events are malicious or benign. Those records would require contextual review of the script-block content and correlation with user, host, process and surrounding telemetry before making a security decision.

The lab validates the marker-based triage logic. It does not establish that any of the 90 events represent malicious PowerShell activity.

## SPL Skills Practised

- `rex`: extract Event ID and the XML ScriptBlockText field.
- `(?s)`: allow the regular expression to match multiline script-block content.
- `search`: filter for Event ID 4104.
- `eval` and `case()`: assign a triage label based on marker matches.
- `match()`: perform case-insensitive marker matching.
- `stats`: aggregate event counts by triage category.
- `sort`: rank the classifications by record count.

## Scope Note

This completed checkpoint covers Event ID 4104 extraction and marker-based classification. It does **not** claim completion of broader PowerShell threat analysis involving Event IDs 4103 and 4688, encoded-command review, parent-child process analysis or outbound connection correlation. Those activities require separate evidence and should not be marked complete based on this result alone.

## Completion Tracker

- [x] Search PowerShell Operational logs for Event ID 4104.
- [x] Extract ScriptBlockText.
- [x] Classify the two controlled lab markers.
- [x] Validate the aggregate result: 86 Other, 2 Benign documentation, 2 Known lab simulation.
- [x] Document the findings and interpretation.
- [ ] Upload the privacy-reviewed Splunk results screenshot to the [Day 8 evidence folder](../../02-Technical-Labs/05-SIEM-Labs/Splunk/Day-08-PowerShell-Script-Block-Triage/evidence/).
- [ ] Complete two SOC L1 interview questions.

## Detailed Report

See the [Day 8 PowerShell Script-Block Triage report](../../02-Technical-Labs/05-SIEM-Labs/Splunk/Day-08-PowerShell-Script-Block-Triage/README.md) for the complete SPL query, results, SOC interpretation, limitations and evidence requirements.

**Next learning activity:** Continue with contextual PowerShell review and process/network correlation as a separate exercise, using harmless controlled test activity only.
