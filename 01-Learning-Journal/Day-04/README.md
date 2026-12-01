# Day 04: Outbound TCP Connection Investigation

**Challenge:** 90-Day SOC Analyst Journey  
**Topic:** Windows Outbound TCP Connection Investigation  
**Status:** Investigation documented; some additional validation pending.

## 1. Learning Objectives

- Understand outbound TCP connections.
- Investigate repeated outbound HTTPS activity.
- Identify processes associated with network connections.
- Verify executable digital signatures.
- Calculate SHA-256 file hashes.
- Document investigation findings.

## 2. Investigation Scenario

A Windows endpoint generates repeated outbound TCP connections.

The objective is to determine whether the activity could be legitimate application communication or potentially suspicious network behaviour.

Repeated HTTPS connections are not automatically malicious. They require investigation and correlation with endpoint and network evidence.

## 3. Investigation Commands

### Review Established TCP Connections

```powershell
Get-NetTCPConnection -State Established
```

This command was used to inspect established TCP connections.

### Identify Running Processes

```powershell
Get-Process
```

This helps identify processes running on the endpoint. Further correlation between process IDs and network connections is needed.

### Verify Digital Signature

```powershell
Get-AuthenticodeSignature "C:\Program Files (x86)\Microsoft\Copilot\Application\copilotapp.exe" | Format-List Status,StatusMessage,SignerCertificate
```

### Calculate SHA-256 Hash

```powershell
Get-FileHash "C:\Program Files (x86)\Microsoft\Copilot\Application\copilotapp.exe" -Algorithm SHA256
```

## 4. Investigation Findings

### Digital Signature Verification

| Field | Result |
|---|---|
| File | copilotapp.exe |
| Signature Status | Valid |
| Publisher | Microsoft Corporation |
| Issuer | Microsoft Code Signing PCA 2024 |
| Verification | Signature verified |

**Assessment:** The executable's digital signature was successfully verified. This supports its publisher authenticity but does not independently establish that all application behaviour is safe.

### SHA-256 Verification

**Calculated hash:**

```text
54E9165B18D4B54F94B45F3B9D0C48B119610A71EAF08FF9C6DAF738BFC9DF15
```

**Assessment:** The SHA-256 hash was successfully collected. Independent reputation checking remains pending.

## 5. Security Considerations

Potential legitimate explanations for repeated outbound HTTPS connections include:

- Application updates
- Cloud synchronization
- Browser activity
- Security software communication
- Application telemetry

Potentially suspicious explanations include:

- Command-and-control communication
- Unauthorized data transfer
- Unexpected scripts or processes
- Malware beaconing

## 6. Investigation Limitations

The following evidence still requires further validation:

- Destination IP and domain reputation
- Process ancestry and command line
- DNS activity correlation
- Historical connection frequency
- Independent hash reputation analysis

A valid digital signature or a calculated hash alone cannot establish that network activity is benign.

## 7. Conclusion

The investigation documented outbound TCP investigation techniques, executable signature verification, and SHA-256 hash collection.

The Microsoft Copilot executable returned a valid digital signature. No malicious activity was confirmed from the available evidence.

Further endpoint and network correlation is required before reaching a final security verdict.

## 8. Evidence

Refer to the evidence stored in:

- `04-Incident-Reports/IR-001-Outbound-TCP-Investigation/`

## 9. Key Takeaways

- Repeated HTTPS connections require contextual investigation.
- Process identification helps establish the source of network activity.
- Digital signature verification helps assess publisher authenticity.
- SHA-256 hashes support file identification and reputation checks.
- SOC conclusions must be based on correlated evidence, not assumptions.

# Learning Journal: Windows Authentication and PowerShell Investigation

## Topics Covered
- Windows Event IDs 4624, 4625, 4672 and 5140.
- Windows logon types.
- Brute-force attack investigation.
- Privileged account monitoring.
- Network share access investigation.
- Suspicious outbound HTTPS connections.
- PowerShell EncodedCommand analysis.
- Base64 decoding.
- Suspicious executable download investigation.

## Practical Skills
- PowerShell process identification.
- Process ID and parent process investigation.
- SHA256 hash calculation.
- Digital signature verification.
- Network connection investigation.
- Incident escalation.

## Key Takeaway

I learned how to correlate Windows authentication events, privileged access, PowerShell execution and outbound network activity to investigate potential security incidents.

## Next Learning Objectives
- Perform practical PowerShell investigation.
- Analyse Windows Event Viewer and Sysmon logs.
- Build detection queries in Splunk.
- Investigate similar alerts using Microsoft Sentinel and KQL.
