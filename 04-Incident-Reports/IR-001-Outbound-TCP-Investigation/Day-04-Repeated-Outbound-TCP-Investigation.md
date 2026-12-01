
# Day 04: Repeated Outbound TCP Connections Investigation

**Category:** SOC L1 Investigation  
**Investigation Type:** Network Security Monitoring  
**Protocol:** TCP  
**Destination Port:** 443  
**Status:** Completed as a learning exercise

---

## 1. Alert Description

A SIEM alert identifies repeated outbound TCP connections from an internal Windows endpoint to an unfamiliar external IP address over port 443.

### Sample Alert Details

| Field | Value |
|---|---|
| Source IP | 192.168.1.105 |
| Destination IP | 185.XX.XX.XX |
| Destination Port | 443 |
| Protocol | TCP |
| Direction | Outbound |
| Frequency | Every 30 seconds |
| Endpoint | Windows workstation |

*Note: These are hypothetical alert details used for learning. They are not verified observations from a live environment.*

## 2. Investigation Methodology

The following investigation steps were considered:

1. Identify the affected endpoint.
2. Identify the initiating process.
3. Investigate the executable path.
4. Examine the destination IP and associated domain.
5. Review DNS and firewall logs.
6. Check digital signatures and file hashes.
7. Correlate endpoint and network evidence.
8. Determine whether escalation is required.

## 3. Windows PowerShell Commands

### Identify outbound TCP connections

```powershell
Get-NetTCPConnection -RemotePort 443 |
Select-Object LocalAddress, LocalPort, RemoteAddress,
RemotePort, State, OwningProcess
```

### Identify the process

```powershell
Get-Process -Id 1234
```

### Retrieve process details

```powershell
Get-CimInstance Win32_Process -Filter "ProcessId = 1234" |
Select-Object ProcessId, ParentProcessId, Name,
ExecutablePath, CommandLine
```

### View network connections

```cmd
netstat -ano
```

### Check DNS cache

```cmd
ipconfig /displaydns
```

### Calculate SHA256 hash

```powershell
Get-FileHash "C:\Path\app.exe" -Algorithm SHA256
```

### Check executable signature

```powershell
Get-AuthenticodeSignature "C:\Path\app.exe"
```

## 4. Sysmon Event IDs

| Event ID | Description |
|---|---|
| 1 | Process creation |
| 3 | Network connection |
| 5 | Process termination |
| 11 | File creation |
| 22 | DNS query |

Event ID 3 and Event ID 22 require appropriate Sysmon configuration.

### Important investigation correlation

- Event ID 1: Identify the executable and parent process.
- Event ID 3: Identify network connections.
- Event ID 22: Identify DNS queries.

Correlate these events using timestamps and process identifiers.

## 5. Evidence Collection

Evidence to collect:

- Source IP address
- Destination IP address
- Destination port
- Connection timestamps
- Process name and PID
- Executable path
- Parent process
- SHA256 hash
- Digital signature
- DNS query records
- Windows Firewall logs
- EDR alerts
- SIEM alert details

## 6. Risk Assessment

### Possible legitimate explanations

- Windows Update
- Antivirus updates
- Browser connections
- Cloud synchronization
- Software update services
- CDN communication

### Potential security risks

- Command and Control communication
- Malware beaconing
- Data exfiltration
- Remote access trojans
- Credential theft

Repeated connections alone do not establish malicious activity.

Additional evidence is required to determine whether the communication is legitimate or suspicious.

## 7. L1 Escalation Decision

### Escalate when:

- The destination is confirmed malicious.
- A suspicious executable initiates connections.
- EDR detects malware.
- Evidence suggests data exfiltration.
- Multiple endpoints show similar suspicious activity.

### L1 Analyst Actions

- Collect relevant logs.
- Document investigation findings.
- Preserve evidence.
- Assign an appropriate provisional severity.
- Escalate to L2 or Incident Response when justified.

Do not independently block IPs, terminate processes or isolate endpoints without authorization.

## 8. Investigation Conclusion

Repeated outbound TCP connections over port 443 may represent legitimate application activity or potentially suspicious communication.

An unfamiliar external IP address is not sufficient evidence of compromise.

A SOC analyst should correlate process information, DNS records, network telemetry, endpoint alerts and threat intelligence before reaching a conclusion.

**Final status:** Learning exercise completed. No real endpoint compromise was established.

---

## Skills Practiced

- Windows PowerShell
- TCP/IP investigation
- Sysmon event analysis
- Process investigation
- DNS analysis
- Evidence collection
- SOC incident documentation
- L1 escalation decisions
