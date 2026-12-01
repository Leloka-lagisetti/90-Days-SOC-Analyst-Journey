
# Failed Login Analysis | Windows Security

## 1. Objective

Learn how to investigate failed and successful Windows authentication events and identify potential brute-force attacks from a SOC Analyst L1 perspective.

## 2. Windows Security Event IDs

| Event ID | Description |
|---|---|
| 4624 | Successful logon |
| 4625 | Failed logon |

## 3. Windows Logon Types

| Logon Type | Description | Example |
|---|---|---|
| 2 | Interactive | Local user sign-in |
| 3 | Network | Accessing a shared folder |
| 5 | Service | Windows service logon |
| 10 | RemoteInteractive | Remote Desktop connection |

## 4. Investigation Scenario

An Administrator account generates:

- 45 failed login attempts within 2 minutes.
- Logon Type: 3.
- Source IP: 192.168.1.50.
- Followed by a successful login.

### Initial Assessment

This pattern may indicate a brute-force attack followed by successful authentication.

The successful login must be investigated to determine whether the account was compromised.

## 5. Investigation Procedure

1. Identify Event ID 4625 occurrences.
2. Review Event ID 4624 for successful authentication.
3. Compare timestamps and source IP addresses.
4. Identify the targeted account.
5. Check whether the source device is authorized.
6. Investigate privileged account activity.
7. Escalate suspected compromise to SOC L2.

## 6. PowerShell Investigation Commands

### Review failed logon events

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4625
} -MaxEvents 20
```

### Review successful logon events

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4624
} -MaxEvents 20
```

### Review both event types

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4624,4625
} -MaxEvents 50
```

## 7. Indicators of Suspicious Activity

- Multiple failed logins within a short period.
- Repeated attempts against Administrator accounts.
- Successful login following repeated failures.
- Authentication from an unfamiliar source IP.
- Logins at unusual times.
- Unexpected network logon activity.

## 8. SOC L1 Response

- Preserve relevant Windows Security logs.
- Identify source IP and affected account.
- Correlate failed and successful authentication.
- Check for suspicious activity after successful login.
- Escalate potential account compromise to SOC L2.
- Follow approved incident response procedures.

## 9. Learning Outcomes

- Understand Windows Event IDs 4624 and 4625.
- Identify Windows logon types.
- Recognise possible brute-force activity.
- Correlate failed and successful authentication events.
- Investigate suspicious Administrator account logons.
- Understand SOC L1 escalation procedures.

## 10. Lab Status

**Documentation:** Created from scenario-based investigation exercises.

**Practical validation:** Pending Windows Event Viewer log collection and analysis.

No real brute-force attack or account compromise has been established in this exercise.
