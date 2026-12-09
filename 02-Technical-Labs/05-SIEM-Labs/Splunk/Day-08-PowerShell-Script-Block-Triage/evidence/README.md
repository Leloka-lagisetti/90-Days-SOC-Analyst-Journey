# Day 8 PowerShell Triage Evidence

**Exercise date:** 2026-12-09  
**Status:** Evidence index created. The Splunk screenshot still needs to be uploaded.

## Required screenshot

| Suggested filename | What it should show |
|---|---|
| `01-Event-4104-ScriptBlock-Triage-Summary.png` | Splunk query filtering Event ID 4104 and aggregate classification counts: 86 Other, 2 Benign documentation, 2 Known lab simulation. |

## Privacy review before upload

Check the screenshot for and redact, where present:
- Personal account names or email addresses.
- Hostnames and workstation identifiers.
- Private IP addresses if they expose the lab environment.
- Tokens, secrets or other unrelated sensitive information.

Keep the SPL query and the aggregate counts readable. Do not alter the result values.

## Interpretation reminder

The 86 `Other` records are events that did not match either lab marker. They must not be described as confirmed malicious or confirmed benign based on this query alone.
