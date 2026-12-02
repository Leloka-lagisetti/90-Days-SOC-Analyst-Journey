# Process Creation Investigation: Windows Event ID 4688

**Investigation date:** 2026-12-02  
**Environment:** Personal Windows endpoint; Windows PowerShell ISE 5.1  
**Activity type:** Controlled process-creation lab, not a suspected-compromise incident  
**Result:** Controlled Notepad process creation was captured and correlated. The original audit setting was restored after testing.

## 1. Objective

Use Windows Security Event ID 4688 to inspect process-creation telemetry, correlate a new process with its creator, review token elevation, validate executable signatures and hashes, and restore the audit policy to its original state.

## 2. Initial process inventory and attribution

The process inventory was collected with CIM:

```powershell
Get-CimInstance Win32_Process |
Select-Object ProcessId, ParentProcessId, Name |
Sort-Object Name |
Format-Table -AutoSize
```

The active PowerShell ISE session was identified:

| Field | Observed value |
|---|---|
| Process name | `powershell_ise.exe` |
| PID | `18280` |
| Parent PID | `10888` |
| Executable | `C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell_ISE.exe` |
| Parent process | `explorer.exe` |
| Parent executable | `C:\Windows\Explorer.EXE` |

The next parent PID reported by Explorer was `10748`. A live-process lookup did not return a process for that PID. The available Event ID 4688 search did not recover a matching creation event for Explorer PID `0x2a88`. Therefore, the earlier parent of Explorer was **not established** in this exercise.

## 3. Executable signature and hash checks

Authenticode checks returned `Valid` for both PowerShell ISE and Explorer, with Microsoft as the publisher.

PowerShell ISE SHA-256:

```text
1D77A88CB779F73A8388CF8DFD55C6480EC9E164371897666E22EF3C880458CE
```

The hash is a point-in-time fingerprint of the file inspected. A valid signature and expected system path are useful trust indicators, but neither independently proves that the endpoint is free from compromise.

## 4. Review of existing Event ID 4688 records

Five existing Security log records were inspected. All were timestamped **2026-12-02 10:35:41** in the displayed event output.

| New process | New PID (hex) | Creator process | Creator PID (hex) |
|---|---:|---|---:|
| `lsass.exe` | `0x630` | `wininit.exe` | `0x584` |
| `LsaIso.exe` | `0x628` | `wininit.exe` | `0x584` |
| `services.exe` | `0x5fc` | `wininit.exe` | `0x584` |
| `winlogon.exe` | `0x5e4` | `smss.exe` | `0x57c` |
| `csrss.exe` | `0x58c` | `smss.exe` | `0x57c` |

These parent-child relationships are consistent with Windows startup activity. The records did not identify Explorer PID `0x2a88`, so they did not resolve the earlier parent-chain question.

## 5. Controlled Notepad process-creation test

A controlled test was performed by launching Notepad from the current PowerShell ISE session:

```powershell
Start-Process notepad.exe
```

A subsequent Event ID 4688 search returned two related records at **2026-12-02 13:36:20** in the displayed event output.

| New process PID (hex) | New process | Creator PID (hex) | Creator process |
|---|---|---|---|
| `0x2c54` | `Notepad.exe` | `0x4768` | `powershell_ise.exe` |
| `0x6098` | `Notepad.exe` | `0x2c54` | `Notepad.exe` |

PID correlation:
- `0x4768` = decimal `18280`, matching the PowerShell ISE PID identified earlier.
- `0x2c54` = decimal `11348`.
- `0x6098` = decimal `24728`.

The first event directly records PowerShell ISE as the creator of the first Notepad process. The second records the first Notepad process as the creator of another Notepad process. The second event is recorded as observed; this lab did not investigate the internal packaged-app activation mechanism.

Both records showed:
- Token elevation type: `TokenElevationTypeFull (2)`.
- Mandatory label: `S-1-16-12288` (High Integrity).
- Process command line: blank.

The elevated token is consistent with the PowerShell ISE session being run elevated. The blank command-line field means command-line arguments were not available in these event records; it is not evidence that no arguments existed.

The Notepad executable was inspected at:

```text
C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2609.11.0_x64__8wekyb3d8bbwe\Notepad\Notepad.exe
```

Authenticode status was `Valid`, with Microsoft Corporation as the signer.

Notepad SHA-256:

```text
9E72114B5CC0A587CEA8A8336F15B17FE321BD026FB96A12AA6AC4AB6F52065C
```

The account name and machine/domain details in the event output are intentionally omitted from this public report.

## 6. Audit policy and cleanup

Before the controlled test, the Process Creation audit subcategory was observed as:

```text
Process Creation    No Auditing
```

The lab generated Event ID 4688 process-creation records during the controlled test. After the test, the original setting was restored:

```powershell
auditpol /set /subcategory:"Process Creation" /success:disable
auditpol /get /subcategory:"Process Creation"
```

The command reported successful execution, and the final verification again showed:

```text
Process Creation    No Auditing
```

The original setting was therefore restored. Do not assume that process creation auditing remains enabled on this endpoint.

## 7. SOC assessment

**Assessment:** The controlled Notepad activity was successfully captured in Event ID 4688 and correlated to the PowerShell ISE session using the creator PID. The inspected PowerShell ISE, Explorer and Notepad files had valid Microsoft Authenticode signatures. Their observed paths were consistent with the applications examined.

No evidence of malicious activity was identified in the specific process records and files reviewed. This is a narrow lab conclusion, not a statement that the whole endpoint is clean.

## 8. Limitations

- The earlier parent PID `10748` of Explorer was not recovered.
- Event ID 4688 records were limited to the available Security log and query window.
- The Notepad event command-line fields were blank.
- PID values are transient and can be reused; correlate them with event timestamps and process paths.
- Signature validity and file hashes are supporting evidence, not standalone malware verdicts.
- No Sysmon process-creation telemetry or external threat-intelligence verdict was collected in this exercise.
- The public report omits the local account name, SID and machine/domain identifiers.

## 9. Commands practised

- `Get-CimInstance Win32_Process` for process inventory and attribution.
- `Get-AuthenticodeSignature` for executable signature validation.
- `Get-FileHash -Algorithm SHA256` for file fingerprinting.
- `Get-WinEvent` with Event ID 4688 for process-creation review.
- `auditpol` to inspect, change for a controlled test, and restore process-creation auditing.

## 10. Evidence

The original Process Investigation evidence folder contains the four earlier process inventory, parent-child, command-line and CSV-export screenshots. Additional screenshots for this 2026-12-02 Event ID 4688 exercise were reviewed during the session; they still need to be uploaded to the repository's Evidence folder to be part of the public GitHub evidence set.
