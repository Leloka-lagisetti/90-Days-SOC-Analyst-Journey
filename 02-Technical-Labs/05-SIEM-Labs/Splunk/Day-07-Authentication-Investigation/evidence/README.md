# Day 7 Splunk Evidence

**Exercise date:** 2026-12-08  
**Status:** All eight screenshots are privacy-reviewed, redacted and uploaded in this GitHub folder.

## Evidence index

| File | Evidence captured |
|---|---|
| `01-4624-Logon-Type-Distribution.jpg` | Event ID 4624 logon-type distribution: 423 events in the selected 24-hour window. |
| `02-4672-Special-Privileges.jpg` | Event ID 4672 privilege-list review for the built-in SYSTEM context. |
| `03-4634-Session-Termination-Summary.jpg` | Event ID 4634 session-termination summary by logon type; personal account alias redacted. |
| `04-4624-4634-Service-Session-Correlation.jpg` | SplunkForwarder Event ID 4624 and 4634 service-session pair; per-session Logon ID redacted. |
| `05-4634-4647-Logoff-Event-Review.jpg` | Review differentiating Event ID 4634 session termination from Event ID 4647 user-initiated logoff; account, domain/workstation and Logon IDs redacted. |
| `06-4624-4647-User-Session-Correlation.jpg` | Matching Event ID 4624 and 4647 user-session records; account and Logon ID redacted. |
| `07-Target-SID-Correlation-Redacted.jpg` | Matching TargetUserSid and Logon ID across the two events; identifying values redacted and the match annotated. |
| `08-4624-4672-SYSTEM-Correlation.jpg` | Correlation of SYSTEM successful-logon and special-privilege events. |

## Privacy review

The screenshots were recovered from previously uploaded images. Personal account identifiers, workstation/domain identifiers, unique SIDs and per-session Logon IDs have been masked where present. Images were converted to grayscale, resized for a compact portfolio, and saved without EXIF metadata.

These screenshots support the Day 7 investigation report. The separate interview scenarios are simulations, not real-world incident claims.

**Upload verification:** All eight JPEG files listed in this index are present in this GitHub folder. The ZIP package was used to transfer the redacted evidence.
