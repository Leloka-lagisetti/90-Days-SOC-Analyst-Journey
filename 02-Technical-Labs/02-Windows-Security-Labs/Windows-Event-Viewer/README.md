
# Windows Event Viewer Investigation Lab

## 1. Objective

Learn how to investigate Windows Security events using Event Viewer and understand how SOC analysts correlate authentication, privilege assignment and network share activity.

## 2. Windows Security Event IDs

| Event ID | Description | SOC Investigation |
|---|---|---|
| 4624 | Successful logon | Identify successful authentication |
| 4625 | Failed logon | Investigate failed authentication |
| 4672 | Special privileges assigned | Investigate privileged sessions |
| 4688 | Process creation | Identify suspicious processes |
| 5140 | Network share accessed | Investigate shared resource access |
| 5145 | Detailed network share access check | Identify requested file/share access |

## 3. Investigation Scenario

An Administrator account successfully logs into a Windows file server.

Following authentication:
- Event ID 4624 records successful logon.
- Event ID 4672 records special privileges assigned.
- Event ID 5140 records network share access.

### Investigation Objective

Determine whether the activity is legitimate administrative access or potentially unauthorized activity.

## 4. Event Investigation

### Event ID 4624: Successful Logon

Investigate:
- Account name.
- Logon type.
- Source IP address, when available.
- Timestamp.
- Authentication details.

### Event ID 4672: Special Privileges

Investigate:
- Account associated with the logon.
- Privileges assigned.
- Whether privileged access is expected.
- Whether the activity matches normal administrative behaviour.

### Event ID 5140: Network Share Access

Investigate:
- Account accessing the share.
- Share name.
- Source address.
- Timestamp.
- Whether the resource is authorized for that account.

### Event ID 5145: Detailed Share Access

Investigate:
- Accessed share and relative target name.
- Requested access permissions.
- Account identity.
- Whether the requested operation was appropriate.

## 5. PowerShell Investigation Commands

### Retrieve successful logon events

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4624
} -MaxEvents 20
```

### Retrieve privileged logon events

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4672
} -MaxEvents 20
```

### Retrieve network share events

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 5140,5145
} -MaxEvents 20
```

## 6. Event Correlation

Example investigation sequence:

1. Identify a successful Administrator logon using Event ID 4624.
2. Correlate the logon with Event ID 4672.
3. Investigate subsequent network share activity using Event ID 5140.
4. Examine detailed share access using Event ID 5145.
5. Review timestamps, account identity and source IP.
6. Investigate suspicious file activity and possible lateral movement.

## 7. SOC Investigation Findings

A successful privileged logon followed by network share access may be legitimate or suspicious.

The SOC analyst must verify account authorization, source device, accessed resources and expected administrative activity.

Event ID 4672 does not independently establish malicious privilege escalation. Event ID 5140 does not independently establish data exfiltration.

## 8. SOC L1 Response

- Review and preserve relevant Windows Security logs.
- Correlate authentication and share access events.
- Identify affected accounts and systems.
- Investigate unusual access patterns.
- Escalate suspected unauthorized activity to SOC L2.
- Follow approved incident response procedures.

## 9. Learning Outcomes

- Navigate Windows Event Viewer.
- Understand important Windows Security Event IDs.
- Investigate privileged logon activity.
- Analyse network share access.
- Correlate Windows authentication events.
- Document findings for SOC escalation.

## 10. Lab Status

**Documentation:** Created from scenario-based SOC investigation exercises.

**Practical validation:** Pending collection and analysis of actual Windows Security events.

Event availability depends on the applicable Windows auditing policies and configuration.
