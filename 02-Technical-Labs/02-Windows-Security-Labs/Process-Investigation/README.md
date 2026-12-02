# Windows Process Investigation Lab

## 1. Objective

Practise identifying Windows processes, examining parent-child relationships, reviewing command lines and exporting process inventory for SOC investigation.

## 2. Investigation Scope

The practical exercise used PowerShell and Windows Management Instrumentation (WMI/CIM) to inspect running processes on a personal Windows endpoint.

Key process attributes:

| Attribute | Meaning |
|---|---|
| Process Name | Name of the running executable |
| PID | Unique process identifier |
| PPID | Identifier of the parent process |
| Executable Path | Location of the executable, when available |
| Command Line | Launch command and arguments |
| User Context | Account associated with the process, where collected |

## 3. Process Inventory

Command:

```powershell
Get-Process |
Select-Object ProcessName, Id, CPU |
Sort-Object ProcessName |
Format-Table -AutoSize
```

This produces an initial inventory of running processes. Process names alone do not prove whether software is benign or malicious.

## 4. PowerShell Process Review

Identify PowerShell processes:

```powershell
Get-Process powershell,pwsh -ErrorAction SilentlyContinue |
Select-Object ProcessName, Id, StartTime
```

Collect process IDs, parent process IDs, executable paths and command lines:

```powershell
Get-CimInstance Win32_Process |
Where-Object {$_.Name -match "powershell|pwsh"} |
Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine |
Format-List
```

## 5. Parent-Child Process Investigation

A process should be reviewed in context. Investigate:
- Parent process and its path.
- Child process and its command line.
- User account and execution time.
- Whether the parent-child relationship is expected for the application.
- Related network connections and file activity.

Example query for a process and its parent:

```powershell
$targetPid = 6052
$proc = Get-CimInstance Win32_Process -Filter "ProcessId = $targetPid"
$parent = Get-CimInstance Win32_Process -Filter "ProcessId = $($proc.ParentProcessId)"

$proc | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine
$parent | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine
```

The PID above is an example from the lab exercise, not a universal value. PIDs change between sessions.

## 6. Command-Line Investigation

Review command-line arguments for indicators requiring context, such as:
- Encoded commands.
- Execution policy options.
- Unexpected script paths.
- Downloads or execution from temporary directories.
- Unusual parent-child relationships.

Example:

```text
powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand <BASE64>
```

These switches may warrant investigation but do not independently prove malicious activity. Base64 is encoding, not encryption. Decode suspicious content for inspection without executing unknown commands.

## 7. Process Inventory Export

The process inventory was exported to the user's Desktop using the actual OneDrive-backed Desktop path:

```powershell
$desktop = [Environment]::GetFolderPath("Desktop")

Get-CimInstance Win32_Process |
Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine |
Export-Csv "$desktop\Process-Investigation.csv" -NoTypeInformation

Test-Path "$desktop\Process-Investigation.csv"
```

The export was verified with `Test-Path`, which returned `True`.

The CSV is a local working artifact. The screenshot documents successful export and verification; it does not mean the CSV itself has been committed to this repository.

## 8. Suspicious Executable Investigation Concepts

For an executable requiring further review:
- Record its path and SHA256 hash.
- Inspect its Authenticode signature.
- Review publisher and certificate status.
- Correlate process creation with network connections and DNS activity.
- Check approved threat intelligence sources.
- Preserve evidence and escalate when justified.

Commands:

```powershell
Get-FileHash "C:\Path\sample.exe" -Algorithm SHA256
Get-AuthenticodeSignature "C:\Path\sample.exe"
```

Do not execute unknown files on a production endpoint. Use an isolated analysis environment where appropriate.

## 9. Relevant Telemetry

| Event ID | Source | Use |
|---|---|---|
| 4688 | Windows Security | Process creation, when auditing is enabled |
| 4104 | PowerShell Operational | Script block logging, when enabled |
| 1 | Sysmon | Process creation |
| 3 | Sysmon | Network connection |
| 22 | Sysmon | DNS query |

Event availability depends on audit policy, PowerShell logging and Sysmon configuration.

## 10. Additional Event ID 4688 Investigation (2026-12-02)

A follow-up controlled investigation inspected Windows Security process-creation events, correlated a Notepad launch to the PowerShell ISE session, reviewed token elevation, verified Authenticode signatures and SHA-256 hashes, and restored the Process Creation audit subcategory to its original `No Auditing` setting. The detailed findings, exact observed process IDs, limitations and assessment are documented in [Process-Creation-Event-4688-Investigation.md](./Process-Creation-Event-4688-Investigation.md).

**Updated practical status:** Process inventory, process attribution, signature/hash checks and the controlled Event ID 4688 test have been completed. The earlier Explorer parent PID remains unresolved. The new 2026-12-02 screenshots were reviewed in the session but have not yet been committed to the repository.

## 10. Evidence

The existing evidence folder contains:

- `01-Windows-Running-Processes.png`
- `02-Process-Parent-Child-Analysis.png`
- `03-PowerShell-Command-Line-Investigation.png`
- `04-Process-Investigation-CSV-Export-Verification.png`

## 11. SOC Analyst Workflow

1. Identify the process and its PID.
2. Record path, command line and user context.
3. Examine the parent process and child activity.
4. Assess whether the execution pattern is expected.
5. Correlate process activity with Windows, PowerShell and Sysmon events.
6. Investigate associated files, DNS and network connections.
7. Preserve relevant evidence.
8. Document findings and escalate suspected malicious activity through the approved process.

## 12. Lab Status and Limitations

**Status:** Practical process inventory, process relationship review, command-line inspection and CSV export evidence have been collected. Final investigation interpretation and additional telemetry correlation remain in progress.

No malware execution or endpoint compromise is claimed by this lab. Example command lines are educational indicators, not evidence of an actual incident.

## 13. Skills Practised

- Windows process enumeration
- PID and PPID analysis
- Parent-child process investigation
- PowerShell command-line review
- CSV evidence export
- File hash and digital signature verification concepts
- Endpoint investigation documentation
