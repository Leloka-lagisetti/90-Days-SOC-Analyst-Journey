# 90-Day SOC Analyst Job-Search Execution Roadmap

**Updated:** 2026-12-15  
**Target role:** SOC Analyst L1 / Junior SOC Analyst / Security Operations Analyst  
**Study availability:** 3–4 hours per study day, 6 days per week  
**Weekly study capacity:** Approximately 18–24 hours  
**Rest day assumption:** Sunday  
**Current checkpoint:** Day 8 completed; Day 9 is in progress  
**Projected Day 90 completion:** 2027-03-20, assuming the next study session is 2026-12-16 and one rest day each Sunday.

> The projected date is for completing the learning challenge, not a guarantee of receiving a job offer. Job applications start immediately and continue throughout the plan.

## 1. Career-first operating rules

1. Do not wait until Day 90 to apply. Start applying to suitable openings during the first week of this revised plan.
2. Prioritize practical evidence and the ability to explain investigations over collecting many shallow tool badges.
3. Keep all project claims evidence-based. Mark scenario content separately from telemetry actually collected in the lab.
4. Tailor each application to the vacancy and represent previous employment, education and practical experience accurately.
5. If an interview arrives, temporarily prioritize interview preparation and the relevant portfolio gap over optional labs.

## 2. Current verified position

### Completed and published

- Days 1–8 have learning-journal entries.
- Networking work includes IP Address Analysis, Network Traffic Analysis, and Firewall/VPN/Proxy/NAT.
- Windows security work includes authentication/audit-log analysis and process investigation material.
- Splunk work includes Windows Security ingestion, failed-logon search validation, Day 7 authentication/session correlation, and Day 8 Event ID 4104 marker-based triage.
- Day 8's 90-record result was 86 `Other`, 2 `Benign documentation`, and 2 `Known lab simulation`. `Other` means only that the records did not match the two lab markers.
- The Day 8 report, learning-journal entry and redacted screenshot are published in the repository.
- IR-001 includes process inspection, Authenticode signature verification and SHA256 collection; hash-reputation and behavioural validation remain outstanding.

### Active Day 9 checkpoint

- An all-time search found **2,313 Event ID 4688 records** on the reporting host.
- The PowerShell-specific 4688 query returned **zero matches**.
- This does not prove that PowerShell did not run. The raw event XML and field format have not yet been inspected to establish whether the extraction, filtering, audit configuration, or available telemetry explains the zero-result query.
- **Next action:** inspect five raw 4688 events, confirm the XML field names and structure, then adjust the extraction only after seeing the source data.

## 3. Daily study structure (3–4 hours)

| Block | Time | Purpose |
|---|---:|---|
| Practical lab / project | 1 hr 45 min–2 hr 15 min | Execute, troubleshoot, collect evidence and document |
| Interview preparation | 45 min | Windows events, SPL/KQL, investigation scenarios and verbal answers |
| Job search and applications | 30–60 min | Review suitable vacancies, tailor CV and apply, follow up and record outcomes |

On a 3-hour day, use the lower end of each block. On a 4-hour day, use the additional time for the most immediate interview or project requirement.

### Weekly career targets

- Submit approximately **4–6 well-matched applications per week**, adjusting for vacancy quality and interview workload.
- Practise at least **two SOC L1 scenarios per week** and explain the findings aloud.
- Review the application tracker once per week: role, employer, posting date, link, resume version, application date, status and next action.
- Apply for SOC Analyst L1, Junior SOC Analyst, Security Operations Analyst, SIEM/SOC trainee, security monitoring and suitable cybersecurity internship roles. Do not restrict applications to jobs requiring every tool in the roadmap.

## 4. Execution schedule

The calendar assumes study resumes on **Wednesday, 2026-12-16**, with Sundays as rest days. Each six study sessions advances the challenge by six days.

| Phase | Challenge days | Target dates | Technical focus | Career output |
|---|---|---|---|---|
| 1 | Days 9–20 | Dec 16–29, 2026 | Resolve 4688 raw XML and PowerShell filtering; inspect process-creation fields; correlate process IDs; validate available 4103/4104 data; check Sysmon availability | Refresh SOC L1 resume and LinkedIn; begin applications in the first week; prepare a concise project walkthrough |
| 2 | Days 21–32 | Dec 30, 2026–Jan 12, 2027 | Finish the practical PowerShell/process/network investigation; finalize IR-001 behavioural and reputation checks where evidence is available; save and test a Splunk failed-logon alert | Build two polished investigation stories; run two mock interviews per week; maintain applications |
| 3 | Days 33–44 | Jan 13–26, 2027 | Sysmon practical: process creation, network connection and DNS events; basic Wireshark capture and filtering; improve endpoint/network correlation | Practise process-tree, DNS, TCP and incident-escalation questions; continue targeted applications |
| 4 | Days 45–56 | Jan 27–Feb 9, 2027 | Linux authentication/log review; Microsoft Sentinel workspace/data onboarding if feasible; KQL filtering, aggregation and time-window basics | Add a Sentinel/KQL example if completed; prepare SIEM comparison answers; continue applications |
| 5 | Days 57–68 | Feb 10–23, 2027 | Python log parsing or IOC-enrichment utility; responsible AI-assisted alert summary with analyst verification | Publish one useful script with sample input/output; practise explaining automation and AI limitations |
| 6 | Days 69–80 | Feb 24–Mar 9, 2027 | End-to-end SOC investigations: authentication, suspicious process, PowerShell and network evidence; incident timeline and escalation | Mock interviews, portfolio walkthroughs, follow-ups and applications |
| 7 | Days 81–90 | Mar 10–20, 2027 | Review gaps, validate evidence, clean repository, finish final assessment and document learning outcomes | Final resume/GitHub review, interview rehearsal and next 30-day job-search plan |

## 5. Job-readiness priorities

### Must-have before calling the portfolio application-ready

- A practical PowerShell/process/network investigation with clearly separated observations, hypotheses and conclusion.
- A documented Splunk detection with its threshold, time window, test result and alert status accurately described.
- A completed or clearly scoped outbound TCP incident report.
- A concise SOC-focused resume and LinkedIn profile that match the evidence.
- Ability to explain Windows Event IDs 4624, 4625, 4688, 4103 and 4104; SPL searches; process ancestry; DNS/network correlation; evidence handling and escalation.

### Useful, but should not delay applications

- Basic Sentinel/KQL experience.
- A small Python log parser or IOC helper.
- Basic Linux authentication-log review.
- Wireshark filtering and traffic interpretation.
- A small responsible AI-in-SOC exercise.

### Stretch work

- Nessus vulnerability assessment.
- Advanced alerting and more complex automation.
- Additional certifications. Do not delay applications while waiting for a certification voucher or exam.

## 6. First seven study sessions

| Session | Planned action |
|---|---|
| Day 9 | Inspect five raw Event ID 4688 XML records and confirm the real field format |
| Day 10 | Correct extraction and identify PowerShell process events only if the source data supports it |
| Day 11 | Correlate creator/parent PID to process creation records; document missing telemetry honestly |
| Day 12 | Review Event ID 4104 script-block data and available 4103 module events |
| Day 13 | Inspect available network/DNS telemetry; determine whether Sysmon or other network logging is configured |
| Day 14 | Write the Day 9 investigation note, capture privacy-reviewed evidence, and do a short SOC L1 mock interview |

Adjust the session sequence if the raw data shows a different logging configuration. Do not manufacture events or execute suspicious payloads just to produce a screenshot.

## 7. Finish-date calculation

- Days 1–8 are recorded as complete.
- Days 9–90 inclusive = **82 challenge study days remaining**.
- At 6 study days per week, 82 sessions require 13 full six-day weeks plus 4 additional study days.
- Starting Day 9 on **2026-12-16** and resting each Sunday gives a projected final study day of **Saturday, 2027-03-20**.
- If study starts on **2026-12-15** instead, the equivalent projected finish is **Friday, 2027-03-19**.
- Missed study days move the projected date by the number of missed sessions, allowing for the Sunday rest day.

## 8. Progress tracking

Update this document and the learning journal at each weekly review. Record completed work only after practical execution and evidence review. Track two separate outcomes:

1. **Challenge completion:** learning days and documented practical deliverables completed.
2. **Job-search progress:** applications, recruiter responses, screening calls, interviews, feedback and offers.

A job offer may arrive before Day 90. If it does, prioritize the role's onboarding and close only the most relevant remaining learning tasks.
