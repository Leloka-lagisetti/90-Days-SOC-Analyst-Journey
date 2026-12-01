
# Network Traffic Analysis and Windows SMB Investigation

## 1. Objective

Investigate active TCP connections, identify owning processes, inspect listening ports, and assess Windows SMB services and inbound firewall configuration using PowerShell.

The objective was to practise network visibility, process attribution, service investigation, and defensive firewall analysis from an SOC Analyst perspective.

## 2. Environment

- Operating System: Windows
- Primary network adapter: Killer Wi-Fi 6 AX1650w
- Local IPv4 address: `192.168.68.104`
- Default gateway: `192.168.68.1`
- Network profile: Public
- Tools: PowerShell, Windows Defender Firewall, Windows SMB cmdlets

## 3. TCP Connection Investigation

Command:

```powershell
Get-NetTCPConnection |
Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State |
Format-Table -AutoSize
```

Observations:

- Multiple established HTTPS connections using TCP port 443.
- Connections to local network address `192.168.68.105` on ports 8008 and 8009.
- Localhost connections using `127.0.0.1`.
- TCP states including ESTABLISHED, TIME_WAIT and CLOSE_WAIT.
- TCP listeners on ports 139 and 6881.

These observations demonstrate why SOC analysts should investigate connection state, process ownership, and destination context rather than treating every connection as suspicious.

## 4. Process Attribution

Mapped established TCP connections to their owning processes.

Command:

```powershell
Get-NetTCPConnection |
Where-Object {$_.State -eq "Established"} |
ForEach-Object {
    $process = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue

    [PSCustomObject]@{
        ProcessName   = $process.ProcessName
        PID           = $_.OwningProcess
        LocalAddress  = $_.LocalAddress
        LocalPort     = $_.LocalPort
        RemoteAddress = $_.RemoteAddress
        RemotePort    = $_.RemotePort
        State         = $_.State
    }
} | Format-Table -AutoSize
```

Processes observed included:

- msedge
- msedgewebview2
- OneDrive
- EpicGamesLauncher
- OVRServer_x64
- copilotapp
- comet
- utweb
- vpn-unlimited-daemon

Process names provide an initial attribution, not proof that a process or connection is legitimate. Executable paths, signatures, hashes and behaviour should be checked when investigating suspicious activity.

## 5. Listening Port Investigation

Identified TCP listeners on ports 139 and 445.

### TCP 139

Observed listening on:

- `192.168.68.104` (Wi-Fi)
- `192.168.234.1`
- `192.168.128.1`
- `192.168.73.1`
- `192.168.72.1`
- `192.168.35.1`
- `192.168.8.1`

Owning process: System (PID 4).

### TCP 445

Observed:

- Local address: `::`
- Local port: `445`
- Owning process: PID 4 (System)

No listener was found on TCP 2869 during the check.

A listening socket does not establish that another device can successfully connect to it.

## 6. VMware Network Interfaces

Several VMware virtual network adapters were present.

Observed IPv4 addresses included:

- `192.168.8.1`
- `192.168.72.1`
- `192.168.128.1`
- `192.168.234.1`
- `192.168.73.1`
- `192.168.35.1`

These addresses explain why the same listening service appeared on multiple local interfaces.

## 7. Windows Firewall Investigation

The active firewall configuration showed:

- Domain profile: Enabled
- Private profile: Enabled
- Public profile: Enabled
- Default inbound action: Block
- Default outbound action: Allow

No enabled inbound Allow rules explicitly specifying TCP ports 139 or 445 were returned by the targeted port-filter query.

The File and Printer Sharing inbound rules were also inspected.

Observed rules included:

- File and Printer Sharing (SMB-In)
- File and Printer Sharing (Restrictive) (SMB-In)
- File and Printer Sharing (NB-Session-In)
- File and Printer Sharing (NB-Datagram-In)
- File and Printer Sharing (NB-Name-In)

All listed rules were disabled across the profiles shown.

### UPnP rule observation

The rule `Network Discovery for Teredo (UPnP-In)` was enabled for the Public profile.

Its description referenced TCP 2869, but its inspected port filter returned `LocalPort: Any`, and its primary status was Inactive.

This rule was not treated as proof of SMB exposure.

## 8. Windows SMB Configuration

Services:

| Service | Status | Startup |
|---|---|---|
| LanmanServer | Running | Automatic |
| LanmanWorkstation | Running | Automatic |

SMB configuration:

| Setting | Value |
|---|---|
| SMB1 | Disabled |
| SMB2 | Enabled |
| RequireSecuritySignature | False |
| EncryptData | False |

SMB1 being disabled is a positive security configuration. SMB signing and encryption settings should be reviewed against the system's security requirements.

## 9. SMB Share Investigation

Command:

```powershell
Get-SmbShare |
Select-Object Name, Path, Description, Special
```

Three administrative shares were observed:

| Share | Path | Description |
|---|---|---|
| ADMIN$ | C:\WINDOWS | Remote Admin |
| C$ | C:\ | Default share |
| IPC$ | N/A | Remote IPC |

No user-created shares were observed in this output.

### Share permissions

The inspected permissions showed:

- BUILTIN\Administrators: Full
- BUILTIN\Backup Operators: Full
- NT AUTHORITY\INTERACTIVE: Full

The INTERACTIVE group permission deserves further review. Share permissions alone do not establish effective remote access. Authentication, NTFS permissions and firewall controls also affect access.

## 10. SOC Findings

### Confirmed observations

1. Multiple established outbound TCP connections were observed.
2. Connections were attributed to running processes.
3. TCP 139 listeners were found on Wi-Fi and VMware IPv4 interfaces.
4. TCP 445 was listening on the IPv6 unspecified address.
5. Windows SMB server and workstation services were running.
6. SMB1 was disabled and SMB2 was enabled.
7. Three built-in administrative SMB shares were present.
8. The inspected File and Printer Sharing inbound rules were disabled.
9. The active firewall's default inbound action was Block.

### Security considerations

- Review whether Windows file sharing is required on networks classified as Public.
- Review the INTERACTIVE group's Full share permissions.
- Consider requiring SMB signing where appropriate.
- Review SMB encryption requirements.
- Verify actual network reachability before classifying the listeners as exposed.

## 11. Final SOC Assessment

**Assessment:** SMB services are active and listening locally. The inspected inbound File and Printer Sharing rules were disabled, and the active firewall default inbound action was Block.

The investigation did not establish successful remote access, unauthorized access, or internet exposure.

The broad share permissions and active SMB services are configuration review points rather than confirmed security incidents.

**Severity:** No confirmed security incident based on the collected evidence. Configuration review recommended.

## 12. Limitations

- No successful remote connection test from a separate device was documented.
- No packet capture was collected to confirm SMB traffic.
- Effective NTFS access permissions were not inspected.
- External internet reachability was not tested.
- No unauthorized access or compromise was established.

## 13. Skills Demonstrated

- TCP connection investigation
- Process-to-network attribution
- Windows listening port analysis
- IPv4 and IPv6 interface interpretation
- VMware network interface analysis
- Windows Firewall rule inspection
- SMB service and share investigation
- Defensive security assessment
- Evidence-based SOC reporting

## 14. Lab Status

**Practical investigation completed.**

Findings and limitations documented from the collected PowerShell output. Evidence screenshots should be added to the existing lab folder.
