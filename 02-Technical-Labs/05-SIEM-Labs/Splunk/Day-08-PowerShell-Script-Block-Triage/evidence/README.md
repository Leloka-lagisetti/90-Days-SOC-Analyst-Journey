# Day 8 PowerShell Triage Evidence

**Exercise date:** 2026-12-09  
**Status:** Screenshot uploaded and verified in this GitHub folder.

## Evidence

| Filename | Evidence captured | Publication status |
|---|---|---|
| [`01-Event-4104-ScriptBlock-Triage-Summary.webp`](01-Event-4104-ScriptBlock-Triage-Summary.webp) | Splunk query filtering Event ID 4104 and aggregate classification counts: 86 Other, 2 Benign documentation, 2 Known lab simulation (90 total). | Uploaded |

## Privacy review

The screenshot was cropped to the Splunk search/results area, excluding the browser address bar and private lab URL/IP. It was converted to grayscale and resized for a compact portfolio image. The SPL query and aggregate counts remain visible.

## Interpretation reminder

The 86 `Other` records are events that did not match either lab marker. They must not be described as confirmed malicious or confirmed benign based on this query alone.
