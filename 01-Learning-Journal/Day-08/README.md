# Day 08: PowerShell Script-Block Triage

**Date:** 2026-12-09  
**Tools:** Splunk Enterprise 10.6.2.5, Windows PowerShell Operational logs, Splunk SPL  
**Status:** Core Event ID 4104 triage practical and two SOC L1 interview questions completed and documented. Final evidence screenshot upload remains.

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
- [x] Complete two SOC L1 interview questions (scores: 6/10 and 7/10; average 6.5/10).

## Detailed Report

See the [Day 8 PowerShell Script-Block Triage report](../../02-Technical-Labs/05-SIEM-Labs/Splunk/Day-08-PowerShell-Script-Block-Triage/README.md) for the complete SPL query, results, SOC interpretation, limitations and evidence requirements.

**Next learning activity:** Continue with contextual PowerShell review and process/network correlation as a separate exercise, using harmless controlled test activity only.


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
