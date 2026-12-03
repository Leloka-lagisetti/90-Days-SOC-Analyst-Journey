# Day 06: Windows Event Log Analysis

**Challenge:** 90-Day SOC Analyst Journey  
**Topic:** Windows Security Event Investigation  
**Status:** Practical queries and six screenshot uploads completed; Splunk exercise pending.

## 1. Learning Objectives

- Verify Windows Security log availability and record count.
- Interpret process-creation events.
- Analyse successful logons and logon types.
- Search for failed logons and Security audit-log clearing.
- Distinguish a zero-result query from proof that an event never occurred.
- Document findings with appropriate scope and limitations.

## 2. Event IDs Practised

| Event ID | Description | Practical result |
|---:|---|---|
| 4624 | Successful logon | Analysed latest 100 records and grouped by logon type |
| 4625 | Failed logon | No matching records returned in 24-hour and seven-day searches |
| 4688 | Process creation | Reviewed five records and creator-process relationships |
| 1102 | Security audit log cleared | No matching records returned by inspected queries |

## 3. Practical Findings

### Security log health

- Security log enabled.
- Initial record count: 32,828.
- Later Screenshot 01 recapture: 32,094 records.
- The reason for the difference between captures was not determined.
- Maximum size observed: 20,971,520 bytes.

### Event ID 4688

Five recent process-creation records were reviewed. The observed processes were `lsass.exe`, `LsaIso.exe`, `services.exe`, `winlogon.exe` and `csrss.exe`, with creator processes `wininit.exe` or `smss.exe`. These relationships were consistent with Windows startup activity.

The Process Creation audit subcategory showed No Auditing at the time of the check. The reason the reviewed 4688 records were present was not established.

### Event ID 4624

The latest 100 successful logon records were grouped as follows:

- Logon Type 5 (service): 96
- Logon Type 7 (unlock): 2
- Logon Type 11 (cached interactive): 2

Four Type 7 and Type 11 records were inspected further. Personal account and device identifiers are omitted from this public learning journal.

### Event ID 4625

No matching failed-logon records were returned for the last 24 hours or last seven days. The Logon audit subcategory showed Success and Failure.

### Event ID 1102

No matching Security audit-log-cleared event was returned by the inspected searches. This does not prove that the log has never been cleared.

## 4. SOC Learning

- A service logon (Type 5) is different from an interactive sign-in.
- Type 7 represents workstation unlock; Type 11 represents cached interactive logon.
- Event IDs must be interpreted with account, timestamp, process, logon type and source details.
- A query returning zero results means no matching records were found within its search scope.
- Current audit policy and retained historical events are different facts.
- Avoid claiming a host is clean based on a limited event sample.

## 5. Detailed Technical Report

See [Authentication and Audit Log Investigation](../../02-Technical-Labs/02-Windows-Security-Labs/Authentication-and-Audit-Log-Analysis/README.md) for commands, observed results, assessment and limitations.

## 6. Evidence and Next Steps

- [x] Capture and upload six reviewed screenshots for the Day 6 queries.
- [x] Review the public evidence for account and host identifiers.
- [ ] Complete a basic Splunk search exercise.
- [ ] Practise summarising authentication evidence as an L1 SOC analyst.
