# SC-200 Exam Scenario Questions (20 Questions)
---
## Set 1: Defender XDR, Microsoft Sentinel & KQL (Questions 1–10)
---
**1. Real-Time Containment vs. Post-Incident Automation**

**During a simulated ransomware intrusion, a compromised endpoint begins encrypting files and attempting lateral movement within seconds of initial execution. You want a built-in capability to automatically contain the active attack in real time based on high-confidence Defender XDR signals before an analyst intervenes. What should you rely on?**

- A. A Microsoft Sentinel automation rule triggered on incident creation
- B. Automatic attack disruption in Microsoft Defender XDR
- C. A scheduled analytics rule running every 5 minutes
- D. A manual Live Response session started by a Tier-2 analyst

**Answer: B**

**Explanation:** Automatic attack disruption in Microsoft Defender XDR uses high-confidence cross-signal telemetry to automatically contain fast-moving attacks without waiting for manual triage or a scheduled query interval. Sentinel automation rules act on incidents after creation, scheduled rules run on intervals, and Live Response is interactive/manual.

**2. ASR Policy Rollout Without Breaking Business Workflows**

**You need to prevent Office applications from creating child processes across Windows endpoints, but a legacy finance macro legitimately spawns a child script on accounting workstations. How should you roll out this control safely?**

- A. Deploy a custom detection rule in Advanced Hunting with a 1-hour lookback
- B. Deploy an Attack Surface Reduction (ASR) rule in Audit mode first, review impact, and then enforce Block mode with a scoped exclusion for the known-good workflow
- C. Configure a Microsoft Sentinel playbook to terminate Office processes after an alert fires
- D. Set the Intune device compliance policy risk threshold to High

**Answer: B**

**Explanation:** ASR rules are preventative endpoint attack-surface controls. Testing in Audit mode first lets you observe potential impact without blocking legitimate finance activity before enabling Block mode with targeted exclusions. Custom detections and playbooks are reactive rather than preventative.

**3. Single-Event Sub-Minute Detection Requirement**

**Security operations requires an alert to trigger within roughly a minute whenever a specific high-severity event lands in your Microsoft Sentinel workspace, evaluating each incoming event directly without time-window aggregation. Which analytics rule type should you configure?**

- A. Scheduled analytics rule
- B. Near-Real-Time (NRT) analytics rule
- C. Microsoft Sentinel workbook
- D. Saved hunting query

**Answer: B**

**Explanation:** Near-Real-Time (NRT) analytics rules evaluate every minute for rapid single-event/near-real-time detection without sliding time-window aggregations. Scheduled rules run on configured intervals (minimum 5 minutes), workbooks visualize data, and hunting queries are for proactive investigation.

**4. Choosing the Right Sentinel Ingestion Path for Windows & Linux Logs**

**You are configuring Microsoft Sentinel to collect Windows Security events from domain-joined servers and Syslog/CEF events from Linux security appliances using the modern Azure Monitor ingestion architecture. Which approach should you use?**

- A. Legacy Log Analytics VM agents only
- B. Windows Security Events via AMA, Syslog via AMA, and CEF via AMA connectors backed by Data Collection Rules (DCRs)
- C. Microsoft Purview eDiscovery content search
- D. Manual CSV upload into SecurityEvent

**Answer: B**

**Explanation:** AMA-based connectors (Windows Security Events via AMA, Syslog via AMA, and CEF via AMA) use Data Collection Rules (DCRs) to control log collection and filtering into tables such as SecurityEvent/WindowsEvent, Syslog, and CommonSecurityLog.

**5. KQL Filtering Order & Failure Threshold**

**You need a KQL query against SigninLogs in Microsoft Sentinel that finds users with more than 10 failed sign-ins over the last 24 hours. Which query is valid and follows KQL execution order?**

- A. SigninLogs | where TimeGenerated >= ago(24h) | where ResultType != "0" | summarize Failures = count() by UserPrincipalName | where Failures > 10
- B. SigninLogs | where Failures > 10 | summarize Failures = count() by UserPrincipalName | where TimeGenerated >= ago(24h)
- C. SigninLogs | where Timestamp >= ago(24h) | summarize Failures = count() by UserPrincipalName
- D. SigninLogs | summarize Failures = count() | where ResultType != "0"

**Answer: A**

**Explanation:** Query A filters early on TimeGenerated >= ago(24h) and ResultType != "0", aggregates Failures = count() by UserPrincipalName, and then filters Failures > 10 after summarize creates the Failures column. Query B references Failures before summarize defines it, and SigninLogs uses TimeGenerated rather than Timestamp.

**6. KQL Token Matching vs. Substring Search**

**You are writing a Defender XDR Advanced Hunting query over DeviceProcessEvents to look for whole-word command-line tokens such as -enc or EncodedCommand while keeping query execution fast and clean. Which operator is generally preferred over contains for whole-term/token matching?**

- A. ==
- B. has_any (or has)
- C. !in~
- D. bin()

**Answer: B**

**Explanation:** has and has_any match whole terms/tokens (case-insensitively) and are preferred over contains when matching words or tokens rather than arbitrary partial substrings inside words.

**7. Investigating Phishing Attachments in Defender XDR**

**An incident suggests a phishing campaign delivered malicious attachments to user mailboxes. Using Microsoft Defender XDR Advanced Hunting, which tables should you query and correlate to inspect email delivery details and attachment metadata?**

- A. DeviceProcessEvents and DeviceRegistryEvents
- B. EmailEvents and EmailAttachmentInfo (correlated on NetworkMessageId)
- C. IdentityDirectoryEvents and AzureActivity
- D. CloudAppEvents and DeviceInfo

**Answer: B**

**Explanation:** EmailEvents captures email delivery, sender/recipient details, and threat verdicts, while EmailAttachmentInfo holds attachment filenames, types, and hashes—commonly joined or correlated on NetworkMessageId.

**8. Collecting Forensic Artifacts & Investigating an Endpoint**

**During an active endpoint investigation in Microsoft Defender for Endpoint, you need to remotely collect a forensic investigation package from a suspect Windows device and inspect live system state without physically accessing the machine. Which capability provides remote investigation package collection and interactive command execution?**

- A. Live Response and Collect investigation package in Defender for Endpoint
- B. A Microsoft Sentinel workbook
- C. A Data lake KQL job
- D. Microsoft Purview Content search

**Answer: A**

**Explanation:** Collect investigation package gathers forensic artifacts from the device, and Live Response provides a remote shell session to inspect processes, network connections, scheduled tasks, and other live endpoint state.

**9. Investigating M365 Activity & Graph API Calls**

**A compromised service principal or user account is suspected of querying Microsoft 365 data through Microsoft Graph APIs and performing mailbox/site actions. Where should you look to investigate Graph API calls in Sentinel and M365 audit/content activity in Purview?**

- A. MicrosoftGraphActivityLogs in Microsoft Sentinel, plus Microsoft Purview Audit and Content search in eDiscovery
- B. DeviceNetworkEvents only
- C. ThreatIntelligenceIndicator only
- D. AlertInfo only

**Answer: A**

**Explanation:** MicrosoftGraphActivityLogs records Microsoft Graph API activity ingested into Sentinel, while Microsoft Purview Audit and Content search in eDiscovery support auditing and searching Microsoft 365/compliance activity.

**10. Hunting Rare Process Chains & Blast Radius**

**During a proactive threat hunt across a 14-day lookback, you want to uncover rare parent-to-child process execution chains (InitiatingProcessFileName to FileName) and visualize how connected entities or potential blast radius relate across your environment. Which combination of tools and KQL techniques fits best?**

- A. Advanced Hunting with summarize count() / dcount() and join, paired with Hunting graphs / Sentinel Graph
- B. Changing table retention on SecurityEvent from 30 days to 7 days
- C. Creating an ASR rule in Audit mode for all sign-in events
- D. Disabling Automatic attack disruption

**Answer: A**

**Explanation:** Proactive hunting over a multi-day window uses KQL aggregation (count(), dcount()) and join (inner or leftouter) in Advanced Hunting/Sentinel to surface rare process relationships, while Hunting graphs (including blast radius) and Sentinel Graph help map connected entities and relationships.

## Set 2: KQL Joins, mv-expand, Time Windows & Entity Mapping (Questions 11–20)
---
**11. Default Join Behavior (innerunique) vs. kind=inner**

**You join a small table of suspicious script launches (SuspiciousScripts, ~25 rows) with DeviceNetworkEvents on DeviceId using the default join syntax without specifying a kind. You notice that only the first matching network event per DeviceId appears instead of every outbound connection made by that device. Why?**

- A. join defaults to kind=innerunique, which deduplicates rows on the left side of the join before matching
- B. join defaults to kind=leftanti, which drops matching rows
- C. join requires summarize before matching on DeviceId
- D. DeviceNetworkEvents cannot be used on the right side of a join

**Answer: A**

**Explanation:** In KQL, an unqualified join defaults to kind=innerunique, which deduplicates the left table on the join key (DeviceId) so each left key appears at most once in the output. Specifying kind=inner preserves all matching combinations when both sides contain multiple relevant rows.

**12. Enriching Events Without Dropping Unmatched Rows (kind=leftouter)**

**You query DeviceProcessEvents for PowerShell executions and want to attach matching threat-intel or context data from a secondary table when available, while keeping every PowerShell event even when no match exists in the secondary table. Which join flavor should you use?**

- A. join kind=inner
- B. join kind=leftouter
- C. join kind=leftsemi
- D. join kind=leftanti

**Answer: B**

**Explanation:** kind=leftouter keeps all rows from the left table (DeviceProcessEvents) and populates right-side columns with nulls when there is no match. inner and leftsemi filter out non-matching left rows, while leftanti returns only non-matching left rows.

**13. Filtering Rows Against a Threat Intel List Without Extra Columns (kind=leftsemi)**

**You want to filter CommonSecurityLog over the last 24 hours so only firewall traffic whose DestinationIP matches an active IP in ThreatIntelligenceIndicator is returned, keeping only the CommonSecurityLog columns. Which join flavor is best suited for this?**

- A. join kind=leftsemi
- B. join kind=rightouter
- C. join kind=fullouter
- D. join kind=leftanti

**Answer: A**

**Explanation:** kind=leftsemi returns rows from the left table (CommonSecurityLog) that have a matching key in the right table (ThreatIntelligenceIndicator), while projecting only the left table's columns.

**14. Finding Unmatched Entries (kind=leftanti)**

**You have a list of AdminUsers in a let statement and want to find which of those accounts had zero sign-in events in SigninLogs during the last 7 days. Which join flavor should you use?**

- A. join kind=inner
- B. join kind=leftanti
- C. join kind=leftsemi
- D. join kind=innerunique

**Answer: B**

**Explanation:** kind=leftanti returns rows from the left table (AdminUsers) that do not match any row on the right table (SigninLogs), making it ideal for spotting missing/unmatched accounts or hosts.

**15. Unpacking a Dynamic Array into Individual Rows (mv-expand)**

**A column named AttackTechniques contains a JSON array string such as ["T1059.001","T1078"] on each row. You want one row per MITRE technique so you can count how often each technique appears across alerts. Which KQL sequence achieves this?**

- A. | extend TechArray = parse_json(AttackTechniques) | mv-expand Technique = TechArray to typeof(string) | summarize Count = count() by Technique
- B. | extend TechArray = parse_json(AttackTechniques) | summarize Count = count() by TechArray
- C. | where AttackTechniques has_all ("T1059.001", "T1078") | summarize count()
- D. | project-away AttackTechniques | summarize count() by Timestamp

**Answer: A**

**Explanation:** parse_json(AttackTechniques) converts the JSON array string into a dynamic array, mv-expand Technique = TechArray to typeof(string) expands each element into its own row with a typed string value, and summarize count() by Technique aggregates per technique.

**16. Time-Window Filtering & Bounding Post-Process Activity**

**You are correlating DeviceProcessEvents (ProcTime = Timestamp) with DeviceNetworkEvents (NetTime = Timestamp) on the same DeviceId and want to keep only network events that occur at or after process start and within 15 minutes of ProcTime. Which filter is accurate?**

- A. | where NetTime between (ProcTime .. (ProcTime + 15m))
- B. | where TimeGenerated >= ago(15m)
- C. | where Timestamp == ago(15d)
- D. | where bin(Timestamp, 15m) == 0

**Answer: A**

**Explanation:** | where NetTime between (ProcTime .. (ProcTime + 15m)) bounds NetTime between the process timestamp (ProcTime) and 15 minutes later (ProcTime + 15m). Also note that Defender XDR hunting tables use Timestamp rather than TimeGenerated.

**17. Sentinel vs. Defender XDR Timestamp Columns & ago() Placement**

**You write a Microsoft Sentinel scheduled analytics rule against SigninLogs for the last 24 hours, and your query fails with an unknown column error on Timestamp. Why?**

- A. Sentinel workspace tables such as SigninLogs use TimeGenerated as their ingestion/event timestamp column, whereas Defender XDR Advanced Hunting tables use Timestamp
- B. ago(24h) cannot be used inside SigninLogs queries
- C. SigninLogs only supports between() and not >=
- D. TimeGenerated is only available in SecurityEvent

**Answer: A**

**Explanation:** Microsoft Sentinel tables use TimeGenerated (and sometimes an additional source-specific timestamp such as CreatedDateTime), whereas Defender XDR Advanced Hunting tables use Timestamp.

**18. Bucketed Trend Analysis with bin()**

**You want to detect a sudden burst of failed sign-ins per user in 10-minute intervals over the last 6 hours in SigninLogs. Which function groups TimeGenerated into 10-minute buckets?**

- A. bin(TimeGenerated, 10m)
- B. mv-expand TimeGenerated
- C. datetime_diff("minute", TimeGenerated, ago(6h))
- D. bag_unpack(TimeGenerated)

**Answer: A**

**Explanation:** bin(TimeGenerated, 10m) rounds TimeGenerated down to 10-minute intervals (10m), allowing you to group counts per time bucket with summarize FailedCount = count() by bin(TimeGenerated, 10m), UserPrincipalName.

**19. Entity Mapping in a Microsoft Sentinel Analytics Rule**

**You create a scheduled analytics rule in Microsoft Sentinel that outputs columns named SrcIp, TargetAccount, and EndpointHost. You want analysts and automation playbooks to interact with these values as first-class Sentinel entities. What must you do in the analytics rule wizard?**

- A. Configure Entity mapping to map SrcIp to the IP entity (Address), TargetAccount to the Account entity (such as Name / UPN / AadUserId), and EndpointHost to the Host entity (HostName)
- B. Rename the columns to Timestamp and ReportId inside the KQL query
- C. Convert the rule into a Data lake KQL job
- D. Disable incident creation on the analytics rule

**Answer: A**

**Explanation:** In a Microsoft Sentinel analytics rule, Entity mapping links query output columns to Sentinel entity types (Account, Host, IP, URL, FileHash, etc.) so incidents display structured entities, enable entity investigation, and pass entity data cleanly to automation rules and playbooks.

**20. Custom Detection Rule Columns in Defender XDR**

**You save a KQL query in Advanced hunting to create a Custom detection rule in Microsoft Defender XDR that generates alerts on suspicious endpoint activity. Which set of output requirements is essential for a Defender XDR custom detection rule?**

- A. The query must project Timestamp and an entity identifier column (such as DeviceId, AccountObjectId, AccountSid, or ReportId) so Defender XDR can anchor alerts to time and affected assets/users
- B. The query must use TimeGenerated instead of Timestamp and omit DeviceId
- C. The query must end with mv-expand on DeviceName
- D. Custom detection rules cannot use where or extend

**Answer: A**

**Explanation:** Microsoft Defender XDR custom detection rules require Timestamp along with at least one supported entity/event identifier column (such as DeviceId, AccountObjectId, AccountSid, EmailClusterId, NetworkMessageId, or ReportId) so alerts can be generated and correlated to impacted entities.
