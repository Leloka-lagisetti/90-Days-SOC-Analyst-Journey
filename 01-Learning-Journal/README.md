
# 90-Day SOC Analyst Learning Journal

This journal documents my daily progress as I work towards becoming a SOC Analyst L1.

It records the cybersecurity concepts I study, practical exercises I complete, technical skills I develop, and evidence added to my portfolio.

## Learning Progress

| Day | Learning Topic | Status | Journal |
|---|---|---|---|
| Day 01 | Networking Fundamentals | Completed | [View](Day-01/) |
| Day 02 | IP Addressing and Subnetting | Completed | [View](Day-02/) |
| Day 03 | TCP/IP and Network Protocols | Completed | [View](Day-03/) |
| Day 04 | Outbound TCP Connection Investigation | Completed | [View](Day-04/) |
| Day 05 | Firewalls, VPNs, Proxies and NAT | Completed | [View](Day-05/) |
| Day 06 | Windows Event Logs and Splunk SIEM | Core practical completed; seven Splunk screenshots uploaded; persistent alert pending | [View](Day-06/) |
| Day 07 | Windows Authentication, Session Correlation and SOC Interview Scenarios | Practical, scenario practice and eight redacted evidence screenshots completed | [View](Day-07/) |
| Day 08 | PowerShell Script-Block Triage (Event ID 4104) | Core practical, report, two SOC L1 interview questions and evidence screenshot completed | [View](Day-08/README.md) |
| Day 09 | PowerShell Process and Threat Hunting | In progress: 2,313 Event ID 4688 records found; PowerShell-specific filter returned 0; raw XML inspection is next | [Execution plan](../90-Day-SOC-Analyst-Job-Search-Roadmap.md) |
| Day 10–90 | Remaining SOC labs, investigations and job-readiness work | Scheduled through 2027-03-20 at six study days per week | [Execution plan](../90-Day-SOC-Analyst-Job-Search-Roadmap.md) |


## Current Follow-ups

- **Day 6:** The seven Splunk evidence screenshots are uploaded. Save, schedule and validate the persistent failed-logon alert; later improve the detection with a sliding-window approach.
- **Day 7:** Core authentication/session investigation and two verbal SOC L1 scenario exercises are complete. Latest scenario assessment: **8.5/10**. Eight Day 7 screenshots have been privacy-reviewed, redacted and uploaded to the Day 7 evidence folder.
- **Day 8:** Completed Event ID 4104 extraction and marker-based triage in Splunk. The 90-event result was 86 Other, 2 Benign documentation and 2 Known lab simulation. The 86 Other records are unclassified by the two lab markers, not automatically suspicious. Day 8 evidence screenshot is uploaded and linked in the report.
- **Day 9:** In progress. An all-time search found 2,313 Event ID 4688 records on one host; the PowerShell-specific filter returned zero. Next: inspect five raw 4688 XML records before changing extraction logic. Do not infer that no PowerShell execution occurred.
- **Job-search priority:** Study 3–4 hours per day, six days per week. Start targeted SOC L1 applications immediately and maintain weekly applications and interview practice alongside technical work. See the [job-focused 90-day roadmap](../90-Day-SOC-Analyst-Job-Search-Roadmap.md).

## Daily Learning Record

Each daily entry will document:

- Learning objectives
- Topics covered
- Key concepts and notes
- Practical exercises
- Commands and tools used
- Challenges and troubleshooting
- Key takeaways
- Evidence and GitHub project links

## Progress Status

- **Completed:** Learning and practical work documented.
- **Core practical completed:** Main exercise performed; evidence, reporting or alert finalization may remain.
- **In Progress:** Currently studying or practising.
- **Upcoming:** Not yet started.
- **Review:** Requires revision or improvement.

## Overall Goal

Build practical cybersecurity knowledge and an evidence-based portfolio covering networking, endpoint security, security monitoring, threat detection, incident investigation, scripting, and responsible AI-assisted SOC operations.

**Target role:** SOC Analyst L1  
**Challenge duration:** 90 Days  
**Portfolio:** [90-Days-SOC-Analyst-Journey](https://github.com/Leloka-lagisetti/90-Days-SOC-Analyst-Journey)
