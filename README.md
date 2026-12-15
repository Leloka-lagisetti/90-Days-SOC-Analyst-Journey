# 90-Day SOC Analyst Journey

**Aspiring SOC Analyst L1 | Network Security | Windows Security | SIEM | Incident Response**

This repository documents a structured, hands-on learning journey toward an entry-level Security Operations Center role. It contains practical labs, investigation reports, learning notes, scripts and responsible AI-in-SOC experiments.

## About

I have a BTech in Computer Science and postgraduate certificates in Information Security Management and Network and Security Architecture from Fanshawe College, Canada. I also have approximately two years of Python development experience.

My current focus is building practical SOC capabilities through endpoint and network investigations, security event analysis, SIEM practice, incident documentation and automation.

## Portfolio

| Area | What it contains |
|---|---|
| [About Me](./00-About%20Me/) | Profile, resume and technical skills |
| [Learning Journal](./01-Learning-Journal/) | Daily study notes and challenge progress |
| [Technical Labs](./02-Technical-Labs/) | Networking, Windows, Linux, security tools and SIEM exercises |
| [SOC Projects](./03-SOC-Projects/) | Scenario-based security investigation projects |
| [Incident Reports](./04-Incident-Reports/) | Structured incident investigations and evidence |
| [Scripts and Automation](./05-Scripts-and-Automation/) | Python and PowerShell security utilities |
| [AI in SOC](./06-AI-in-SOC/) | Responsible AI-assisted alert analysis and SOC workflows |
| [Certifications](./07-Certifications/) | Certification records and credentials |
| [Job-focused 90-day roadmap](./90-Day-SOC-Analyst-Job-Search-Roadmap.md) | Six-day study schedule, hiring priorities, application targets and projected finish date |

## Practical Work

### Completed and documented labs

- **IP Address Analysis:** Windows network configuration, IPv4 private ranges and subnet calculations.
- **Network Traffic Analysis:** TCP connection inventory, process attribution, SMB listener and share review, and Windows Firewall rule inspection.
- **Windows Security exercises:** Event Viewer, authentication and process investigation, including successful logons, special-privilege events, session termination and user-initiated logoff correlation using Logon ID and account SID.
- **Splunk SIEM lab:** Configured a Windows Universal Forwarder to send Windows Security events to Splunk Enterprise on an Ubuntu VM; verified receiver connectivity, indexed XML event data, investigated Event ID 4625, and validated a threshold-based SPL search. Day 6 evidence screenshots are uploaded. The Day 7 follow-on investigated Event IDs 4624, 4672, 4634 and 4647, including session correlation using Logon ID and account SID. Eight Day 7 screenshots have been privacy-reviewed, redacted and uploaded to the Day 7 evidence folder. Persistent scheduled-alert setup remains pending. See the [Splunk lab report](./02-Technical-Labs/05-SIEM-Labs/Splunk/) and [Day 7 authentication investigation](./02-Technical-Labs/05-SIEM-Labs/Splunk/Day-07-Authentication-Investigation/).
- **PowerShell Script Block Triage:** Used Splunk to extract PowerShell Operational Event ID 4104 script-block text and classify two controlled lab markers. The selected 24-hour result contained 90 events: 86 Other, 2 Benign documentation and 2 Known lab simulation. The 86 Other events are unclassified by the marker logic and are not automatically suspicious. The report and privacy-reviewed screenshot are published. See the [Day 8 PowerShell triage report](./02-Technical-Labs/05-SIEM-Labs/Splunk/Day-08-PowerShell-Script-Block-Triage/).

### Investigation project

- **Suspicious PowerShell and HTTPS Investigation:** Investigation methodology for suspicious PowerShell execution, process relationships, DNS/network telemetry and potential data transfer. Practical validation is tracked separately from scenario-based documentation.

### Incident report

- **IR-001 Outbound TCP Investigation:** Process and network investigation notes, digital signature verification and SHA256 collection. Hash reputation and additional behavioural validation remain outstanding.

## Technical Skills Under Development

- **Networking:** IPv4, subnetting, TCP/IP, DNS, HTTP/HTTPS and firewall fundamentals.
- **Windows Security:** Security Event Logs, authentication events, process investigation, PowerShell and SMB.
- **SIEM:** Splunk (SPL) and Microsoft Sentinel (KQL).
- **Endpoint and network telemetry:** Sysmon, Windows Defender and Wireshark.
- **Automation:** Python and PowerShell.
- **Security operations:** Alert triage, evidence collection, incident documentation and escalation.
- **AI in SOC:** Responsible assistance for alert triage, log interpretation and scripting, with human validation.

## Learning and Evidence Standards

- A lab is marked complete only when practical work and its results are documented.
- Scenario-based exercises are labelled as scenarios, not as confirmed real-world incidents.
- Findings distinguish direct observations from assumptions and unverified hypotheses.
- Screenshots are stored alongside the relevant lab or incident report.
- Sensitive information is removed from public evidence.
- AI-generated suggestions are checked before being used in a security conclusion.

## Job-Search Execution Plan

The revised job-focused schedule uses 3–4 study hours per day, six days per week, and begins targeted applications before the 90-day challenge ends. See the [90-Day SOC Analyst Job-Search Execution Roadmap](./90-Day-SOC-Analyst-Job-Search-Roadmap.md) for the phase dates, weekly application targets and projected Day 90 finish of March 20, 2027 (assuming a December 16, 2026 restart and Sundays off).

## Career Objective

Build the practical foundation for a SOC Analyst L1 role, then progress toward threat hunting, detection engineering and incident response.

**GitHub:** [Leloka-lagisetti](https://github.com/Leloka-lagisetti)
