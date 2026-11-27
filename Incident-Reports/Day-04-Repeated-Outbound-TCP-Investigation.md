# Day 04: Repeated Outbound TCP Connections Investigation

## 1. Objective

Investigate repeated outbound TCP connections to an unfamiliar external IP address over port 443 from a Windows endpoint.

## 2. Alert Details

| Field | Value |
|---|---|
| Source IP | 192.168.1.105 (Example) |
| Destination IP | Unknown external IP |
| Destination Port | 443 |
| Protocol | TCP |
| Direction | Outbound |
| Activity | Repeated connections |

*Note: These are illustrative investigation details, not observations from a real endpoint.*

## 3. Possible Legitimate Explanations

- Windows updates
- Antivirus updates
- Browser connections
- Cloud synchronization
- Software update services
- CDN communication

## 4. Potential Security Risks

- Command and Control (C2) communication
- Malware beaconing
- Data exfiltration
- Remote access trojans
- Credential theft

## 5. Windows Investigation Commands

### Identify TCP connections

```powershell
Get-NetTCPConnection -RemotePort 443
```

### Identify process

```powershell
Get-Process -Id 1234
```

### Check network connections

```cmd
netstat -ano
```

### Investigate DNS

```cmd
ipconfig /displaydns
```

### Check executable hash

```powershell
Get-FileHash "C:\Path\app.exe" -Algorithm SHA256
```

### Check digital signature

```powershell
Get-AuthenticodeSignature "C:\Path\app.exe"
```

## 6. Logs and Evidence

- Windows Security logs
- Sysmon Event ID 1: Process creation
- Sysmon Event ID 3: Network connection
- Sysmon Event ID 22: DNS query
- Windows Firewall logs
- EDR alerts
- Process details and SHA256 hashes

## 7. Investigation Methodology

1. Identify the affected endpoint.
2. Identify the remote IP address.
3. Determine the initiating process.
4. Investigate the executable path and signature.
5. Review DNS and network logs.
6. Check threat intelligence.
7. Correlate findings and assess risk.

## 8. Escalation Criteria

Escalate when there is supporting evidence of:

- Known malicious infrastructure.
- Suspicious executable behavior.
- Malware detection.
- Possible data exfiltration.
- Confirmed C2 communication.

## 9. L1 Analyst Conclusion

An unfamiliar external IP address does not automatically indicate malicious activity.

The analyst must correlate network, process, DNS and endpoint evidence before classifying the incident.

**Investigation status:** Learning exercise completed.

**Tools:** Windows PowerShell, CMD, Sysmon and Windows Event Viewer.
