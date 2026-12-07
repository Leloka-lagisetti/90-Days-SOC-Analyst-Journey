# Splunk Day 6 Evidence

**Exercise date:** 2026-12-07

Seven Splunk screenshots were captured and reviewed for public sharing. The endpoint hostname and the Windows subject account value have been redacted where visible. Files are prepared locally as grayscale JPEGs to keep the package compact.

## Evidence files prepared for upload

| File | Evidence |
|---|---|
| `01-Forwarder-Receiver-Connections.jpg` | Splunk receiver connection records on TCP 9997; endpoint hostname redacted |
| `02-Windows-Security-Indexed-Source.jpg` | Windows Security sourcetype and source indexed in `main`; endpoint hostname redacted |
| `03-Windows-Security-Event-ID-Distribution.jpg` | Windows Security Event ID distribution |
| `04-Event-4625-Failed-Logon-Details.jpg` | Parsed failed-logon status, substatus, logon type, process and loopback address |
| `05-Event-4625-Authentication-Context.jpg` | Logon process, authentication package and caller PID; subject account redacted |
| `06-Failed-Logon-Detection-Validation.jpg` | Temporary threshold of one returning the single observed failed logon |
| `07-Failed-Logon-Detection-Production-Threshold.jpg` | Production threshold restored to five; no result expected with one observed failure |

**Upload status:** The screenshot files are prepared in a local evidence package but the image binaries have not yet been added to this GitHub folder. Upload the seven JPG files here to complete the evidence publication.

The corresponding exercise report is [../README.md](../README.md).
