Here are 10 realistic SC-200 exam scenario questions aligned to the October 21, 2026 exam blueprint across Microsoft Defender XDR, Microsoft Sentinel, and KQL, complete with detailed explanations.   
Azure Mastery

Question 1 — Real-Time Containment vs. Post-Incident Automation
Scenario: During a simulated ransomware intrusion, a compromised endpoint begins encrypting files and attempting lateral movement within seconds of initial execution. You want a built-in capability to automatically contain the active attack in real time based on high-confidence Defender XDR signals before an analyst intervenes. What should you rely on?

A. A Microsoft Sentinel automation rule triggered on incident creation

B. Automatic attack disruption in Microsoft Defender XDR   
MSCertQuiz

C. A scheduled analytics rule running every 5 minutes   
MSCertQuiz

D. A manual Live Response session started by a Tier-2 analyst

Correct Answer: B   
MSCertQuiz

Explanation: Automatic attack disruption in Microsoft Defender XDR uses high-confidence cross-signal telemetry to automatically contain fast-moving attacks (such as disabling compromised accounts or isolating/containing endpoints) without waiting for manual triage or a scheduled query interval. Sentinel automation rules act on incidents after creation, scheduled rules run on intervals, and Live Response is interactive/manual.   
MSCertQuiz
+ 1

Question 2 — ASR Policy Rollout Without Breaking Business Workflows
Scenario: You need to prevent Office applications from creating child processes across Windows endpoints, but a legacy finance macro legitimately spawns a child script on accounting workstations. How should you roll out this control safely?

A. Deploy a custom detection rule in Advanced Hunting with a 1-hour lookback

B. Deploy an Attack Surface Reduction (ASR) rule in Audit mode first, review impact, and then enforce Block mode with a scoped exclusion for the known-good workflow   
MSCertQuiz

C. Configure a Microsoft Sentinel playbook to terminate Office processes after an alert fires   
MSCertQuiz

D. Set the Intune device compliance policy risk threshold to High

Correct Answer: B   
MSCertQuiz

Explanation: ASR rules are preventative endpoint attack-surface controls. Testing in Audit mode first lets you observe potential impact without blocking legitimate finance activity before enabling Block mode with targeted exclusions. Custom detections and playbooks are reactive rather than preventative.   
MSCertQuiz
+ 2

Question 3 — Single-Event Sub-Minute Detection Requirement
Scenario: Security operations requires an alert to trigger within roughly a minute whenever a specific high-severity event lands in your Microsoft Sentinel workspace, evaluating each incoming event directly without time-window aggregation. Which analytics rule type should you configure?

A. Scheduled analytics rule

B. Near-Real-Time (NRT) analytics rule   
MSCertQuiz

C. Microsoft Sentinel workbook

D. Saved hunting query

Correct Answer: B   
MSCertQuiz

Explanation: Near-Real-Time (NRT) analytics rules evaluate every minute for rapid single-event/near-real-time detection without sliding time-window aggregations. Scheduled rules run on configured intervals (minimum 5 minutes), workbooks visualize data, and hunting queries are for proactive investigation.   
Medium

Question 4 — Choosing the Right Sentinel Ingestion Path for Windows & Linux Logs
Scenario: You are configuring Microsoft Sentinel to collect Windows Security events from domain-joined servers and Syslog/CEF events from Linux security appliances using the modern Azure Monitor ingestion architecture. Which approach should you use?

A. Legacy Log Analytics VM agents only

B. Windows Security Events via AMA, Syslog via AMA, and CEF via AMA connectors backed by Data Collection Rules (DCRs)

C. Microsoft Purview eDiscovery content search

D. Manual CSV upload into SecurityEvent

Correct Answer: B

Explanation: AMA-based connectors (Windows Security Events via AMA, Syslog via AMA, and CEF via AMA) use Data Collection Rules (DCRs) to control log collection and filtering into tables such as SecurityEvent/WindowsEvent, Syslog, and CommonSecurityLog.

Question 5 — KQL Filtering Order & Failure Threshold
Scenario: You need a KQL query against SigninLogs in Microsoft Sentinel that finds users with more than 10 failed sign-ins over the last 24 hours. Which query is valid and follows KQL execution order?

A. SigninLogs | where TimeGenerated >= ago(24h) | where ResultType != "0" | summarize Failures = count() by UserPrincipalName | where Failures > 10

B. SigninLogs | where Failures > 10 | summarize Failures = count() by UserPrincipalName | where TimeGenerated >= ago(24h)

C. SigninLogs | where Timestamp >= ago(24h) | summarize Failures = count() by UserPrincipalName

D. SigninLogs | summarize Failures = count() | where ResultType != "0"

Correct Answer: A

Explanation: Query A filters early on TimeGenerated >= ago(24h) and ResultType != "0", aggregates Failures = count() by UserPrincipalName, and then filters Failures > 10 after summarize creates the Failures column. Query B references Failures before summarize defines it, and SigninLogs uses TimeGenerated rather than Timestamp.   
Medium

Question 6 — KQL Token Matching vs. Substring Search
Scenario: You are writing a Defender XDR Advanced Hunting query over DeviceProcessEvents to look for whole-word command-line tokens such as -enc or EncodedCommand while keeping query execution fast and clean. Which operator is generally preferred over contains for whole-term/token matching?

A. ==

B. has_any (or has)

C. !in~

D. bin()

Correct Answer: B

Explanation: has and has_any match whole terms/tokens (case-insensitively) and are preferred over contains when matching words or tokens rather than arbitrary partial substrings inside words.

Question 7 — Investigating Phishing Attachments in Defender XDR
Scenario: An incident suggests a phishing campaign delivered malicious attachments to user mailboxes. Using Microsoft Defender XDR Advanced Hunting, which tables should you query and correlate to inspect email delivery details and attachment metadata?

A. DeviceProcessEvents and DeviceRegistryEvents

B. EmailEvents and EmailAttachmentInfo (correlated on NetworkMessageId)   
Medium

C. IdentityDirectoryEvents and AzureActivity

D. CloudAppEvents and DeviceInfo

Correct Answer: B   
Medium

Explanation: EmailEvents captures email delivery, sender/recipient details, and threat verdicts, while EmailAttachmentInfo holds attachment filenames, types, and hashes—commonly joined or correlated on NetworkMessageId.

Question 8 — Collecting Forensic Artifacts & Investigating an Endpoint
Scenario: During an active endpoint investigation in Microsoft Defender for Endpoint, you need to remotely collect a forensic investigation package from a suspect Windows device and inspect live system state without physically accessing the machine. Which capability provides remote investigation package collection and interactive command execution?

A. Live Response and Collect investigation package in Defender for Endpoint   
Medium

B. A Microsoft Sentinel workbook

C. A Data lake KQL job

D. Microsoft Purview Content search

Correct Answer: A   
Medium

Explanation: Collect investigation package gathers forensic artifacts from the device, and Live Response provides a remote shell session to inspect processes, network connections, scheduled tasks, and other live endpoint state.

Question 9 — Investigating M365 Activity & Graph API Calls
Scenario: A compromised service principal or user account is suspected of querying Microsoft 365 data through Microsoft Graph APIs and performing mailbox/site actions. Where should you look to investigate Graph API calls in Sentinel and M365 audit/content activity in Purview?

A. MicrosoftGraphActivityLogs in Microsoft Sentinel, plus Microsoft Purview Audit and Content search in eDiscovery

B. DeviceNetworkEvents only

C. ThreatIntelligenceIndicator only

D. AlertInfo only

Correct Answer: A

Explanation: MicrosoftGraphActivityLogs records Microsoft Graph API activity ingested into Sentinel, while Microsoft Purview Audit and Content search in eDiscovery support auditing and searching Microsoft 365/compliance activity.

Question 10 — Hunting Rare Process Chains & Blast Radius
Scenario: During a proactive threat hunt across a 14-day lookback, you want to uncover rare parent-to-child process execution chains (InitiatingProcessFileName to FileName) and visualize how connected entities or potential blast radius relate across your environment. Which combination of tools and KQL techniques fits best?

A. Advanced Hunting with summarize count() / dcount() and join, paired with Hunting graphs / Sentinel Graph

B. Changing table retention on SecurityEvent from 30 days to 7 days

C. Creating an ASR rule in Audit mode for all sign-in events

D. Disabling Automatic attack disruption

Correct Answer: A

Explanation: Proactive hunting over a multi-day window uses KQL aggregation (count(), dcount()) and join (inner or leftouter) in Advanced Hunting/Sentinel to surface rare process relationships, while Hunting graphs (including blast radius) and Sentinel Graph help map connected entities and relationships.

Want me to generate a KQL drill checklist organized by Defender XDR and Sentinel tables?

Yes
