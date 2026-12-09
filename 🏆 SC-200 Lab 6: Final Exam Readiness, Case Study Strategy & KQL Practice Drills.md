<div style="background: linear-gradient(135deg, #0F172A 0%, #1E3A8A 60%, #0D9488 100%); padding: 28px 32px; border-radius: 12px; color: #FFFFFF; margin-bottom: 24px; border-left: 6px solid #38BDF8;">
  <h1 style="margin: 0 0 8px 0; font-size: 26px; color: #FFFFFF;">🏆 SC-200 Lab 6: Final Exam Readiness, Case Study Strategy & KQL Practice Drills</h1>
  <p style="margin: 0; font-size: 15px; color: #E2E8F0;"><strong>Domain Alignment:</strong> All Exam Domains (Domain 1: 40–45% • Domain 2: 35–40% • Domain 3: 20–25%)</p>
  <p style="margin: 4px 0 0 0; font-size: 14px; color: #BAE6FD;"><strong>Target Portals:</strong> Microsoft Learn Practice Assessment &amp; Microsoft Defender Unified Portal (<code>https://security.microsoft.com</code>) &nbsp;|&nbsp; <strong>Duration:</strong> 120–150 Minutes</p>
</div>

---

## 1. Executive Summary

Passing **Microsoft Exam SC-200 (Microsoft Security Operations Analyst)** requires more than memorizing menu locations—it tests your ability to read complex enterprise **Case Studies**, select the single most cost-effective and least-privileged architectural choice, trace multi-domain attack chains, and interpret or complete **Kusto Query Language (KQL)** statements under timed exam pressure (**100 minutes**, passing score **700/1000**).

In this capstone Week 6 guide, you will execute a **10-Scenario Hands-On KQL Practice Drill** covering every high-yield Defender XDR and Sentinel table (`AlertEvidence`, `SigninLogs`, `EmailEvents`, `DeviceFileEvents`, `DeviceProcessEvents`, `IdentityLogonEvents`, `MicrosoftGraphActivityLogs`, and `ThreatIntelligenceIndicator`), master a **Case Study Decision Matrix** for tricky exam distractors, run a full **Timed Mock Assessment & Weak-Domain Remediation Loop**, and execute final environment decommissioning.

> 💡 **SC-200 Exam Day Strategy:** Expect **1–2 multi-tab Case Studies** (where you cannot return once submitted), **Yes/No scenario series** (where the same stem repeats with three different proposed solutions—evaluate each independently!), and **KQL fill-in-the-blank dropdowns** testing table schemas and join types.

---

## 2. Final Exam Readiness & Triage Workflow Diagram

The diagram below maps your Week 6 certification readiness sprint from timed assessment simulation through weak-domain remediation and exam-day execution.

```mermaid
flowchart TB
    subgraph Prep["1. Schema & Decision Matrix Mastery"]
        SCHEMA["Core Table Schema Recall<br/>AlertEvidence, SigninLogs, EmailEvents,<br/>DeviceFileEvents, DeviceProcessEvents"]
        MATRIX["Exam Distractor Elimination<br/>RBAC, Table Tiers, AMA vs Legacy,<br/>Isolation & M365 Tool Selection"]
    end

    subgraph Drills["2. 10-Scenario KQL Practice Drills"]
        D1["Drills 1–4: Sentinel & Identity<br/>SigninLogs, ThreatIntel, Graph API"]
        D2["Drills 5–8: Defender XDR & Endpoint<br/>DeviceProcessEvents, DeviceFileEvents, EmailEvents"]
        D3["Drills 9–10: Cross-Domain Correlation<br/>AlertEvidence & Multi-Table Joins"]
    end

    subgraph MockExam["3. Timed Practice Exam & Remediation"]
        TIMED["100-Minute Timed Assessment<br/>(Microsoft Learn & Practice Tests)"]
        SCORE{"Score >= 80% Across<br/>All 3 Domains?"}
        REMED["Re-Run Target Lab<br/>(Labs 1–5) for Any Domain < 75%"]
    end

    subgraph ExamDay["4. Exam Day Execution"]
        READY["Pass SC-200 Certification<br/>(Score >= 700 / 1000)"]
    end

    SCHEMA --> D1
    MATRIX --> D1
    D1 --> D2 --> D3 --> TIMED --> SCORE
    SCORE -- "No (Weak Area Detected)" --> REMED --> TIMED
    SCORE -- "Yes (Exam Ready)" --> READY

    classDef prepNode fill:#0F172A,stroke:#38BDF8,stroke-width:2px,color:#F8FAFC;
    classDef drillNode fill:#1E3A8A,stroke:#60A5FA,stroke-width:2px,color:#FFFFFF;
    classDef mockNode fill:#4C1D95,stroke:#C084FC,stroke-width:2px,color:#FAF5FF;
    classDef passNode fill:#065F46,stroke:#34D399,stroke-width:2px,color:#ECFDF5;

    class SCHEMA,MATRIX prepNode;
    class D1,D2,D3 drillNode;
    class TIMED,SCORE,REMED mockNode;
    class READY passNode;
```

---

## 3. High-Yield SC-200 Table Schema Reference Sheet

Memorize the exact table names, portal locations, and key columns below—SC-200 KQL dropdown questions frequently test whether you know which table holds a specific column.

| Table Name | Platform / Portal | Primary Telemetry Stored | High-Yield Exam Columns |
| :--- | :--- | :--- | :--- |
| **`AlertEvidence`** | Defender XDR | Entities linked to alerts/incidents | `AlertId`, `Title`, `EntityType`, `DeviceId`, `AccountUpn`, `RemoteIP`, `SHA256`, `EvidenceRole` |
| **`DeviceProcessEvents`** | Defender for Endpoint | Process creation & command lines | `DeviceId`, `DeviceName`, `FileName`, `FolderPath`, `ProcessCommandLine`, `InitiatingProcessFileName`, `AccountName` |
| **`DeviceNetworkEvents`** | Defender for Endpoint | Outbound/inbound TCP/UDP connections | `DeviceId`, `RemoteIP`, `RemotePort`, `RemoteUrl`, `LocalPort`, `ActionType`, `InitiatingProcessId` |
| **`DeviceFileEvents`** | Defender for Endpoint | File creation, modification, deletion | `DeviceId`, `FileName`, `FolderPath`, `SHA256`, `ActionType`, `InitiatingProcessFileName` |
| **`IdentityLogonEvents`** | Defender for Identity / XDR | On-prem AD & cloud authentication | `AccountUpn`, `DeviceName`, `IPAddress`, `Protocol`, `LogonType`, `ActionType`, `FailureReason` |
| **`EmailEvents`** | Defender for Office 365 | Inbound/outbound email metadata | `NetworkMessageId`, `SenderFromAddress`, `RecipientEmailAddress`, `Subject`, `ThreatTypes`, `DeliveryAction` |
| **`SigninLogs`** | Entra ID / Sentinel | Interactive Entra ID sign-ins | `UserPrincipalName`, `IPAddress`, `AppDisplayName`, `ResultType`, `ConditionalAccessStatus`, `RiskLevelDuringSignIn` |
| **`MicrosoftGraphActivityLogs`** | Entra ID / Sentinel | HTTP/REST calls to Microsoft Graph | `UserId`, `AppId`, `IPAddress`, `RequestMethod`, `RequestUri`, `ResponseStatusCode`, `UserAgent` |
| **`CommonSecurityLog`** | Sentinel (AMA CEF) | Firewalls, proxies, network appliances | `DeviceVendor`, `DeviceProduct`, `Activity`, `SourceIP`, `DestinationIP`, `DestinationPort`, `DeviceAction` |
| **`SecurityEvent`** | Sentinel (AMA Windows) | Windows Security Event Log | `Computer`, `EventID` (`4624`, `4625`, `4728`, `1102`), `TargetUserName`, `SubjectUserName`, `IpAddress`, `LogonType` |

---

## 4. Step-by-Step Lab & KQL Practice Drills

### Task 1: Execute the 10-Scenario Hands-On KQL Practice Drills

Open **Microsoft Defender Portal (`https://security.microsoft.com`) > Hunting > Advanced hunting** (or **Sentinel > Logs**) and complete each drill below. Try writing the query yourself before inspecting the solution!

#### Drill 1: Correlate Alerts to Impacted Devices & Users (`AlertEvidence`)
* **Scenario:** An incident has fired, and you need to extract all compromised `Device` and `User` entities across `High` severity alerts over the past 7 days, deduplicated by entity.
```kql
AlertEvidence
| where Timestamp > ago(7d)
| where Severity == "High"
| where EntityType in ("Machine", "User")
| summarize
    AlertTitles = make_set(Title, 10),
    AlertCount = dcount(AlertId),
    LastSeen = arg_max(Timestamp, EvidenceRole)
    by EntityType, DeviceName, AccountUpn
| order by AlertCount desc
```

#### Drill 2: Detect Adversary-in-the-Middle (AiTM) Token Replay (`SigninLogs`)
* **Scenario:** Hunt for users who successfully signed in (`ResultType == "0"`) from two different countries or ASNs within a 30-minute window.
```kql
SigninLogs
| where TimeGenerated > ago(7d)
| where ResultType == "0"
| extend Country = tostring(LocationDetails.countryOrRegion)
| summarize
    CountryCount = dcount(Country),
    Countries = make_set(Country, 5),
    IPs = make_set(IPAddress, 5),
    Apps = make_set(AppDisplayName, 5)
    by UserPrincipalName, bin(TimeGenerated, 30m)
| where CountryCount >= 2
```

#### Drill 3: Hunt Phishing Delivery Followed by Malicious File Drop (`EmailEvents` + `DeviceFileEvents`)
* **Scenario:** A user received a phishing email (`ThreatTypes has "Phish"`) that was delivered (`DeliveryAction == "Delivered"`). Correlate the recipient to executable or archive files created on their endpoint within 15 minutes of email delivery.
```kql
let PhishEmails = EmailEvents
| where Timestamp > ago(7d)
| where ThreatTypes has "Phish" and DeliveryAction == "Delivered"
| project EmailTime = Timestamp, RecipientEmailAddress, SenderFromAddress, Subject;
DeviceFileEvents
| where Timestamp > ago(7d)
| where ActionType == "FileCreated"
| where FileName endswith ".exe" or FileName endswith ".iso" or FileName endswith ".zip"
| join kind=inner (
    IdentityInfo
    | summarize arg_max(Timestamp, *) by AccountUpn
) on $left.InitiatingProcessAccountName == $right.AccountName
| join kind=inner (PhishEmails) on $left.AccountUpn == $right.RecipientEmailAddress
| where Timestamp between (EmailTime .. (EmailTime + 15m))
| project EmailTime, FileTime = Timestamp, AccountUpn, DeviceName, SenderFromAddress, Subject, FileName, FolderPath, SHA256
```

#### Drill 4: Detect Suspicious LSASS Credential Dumping Access (`DeviceProcessEvents`)
* **Scenario:** Identify non-system processes accessing `lsass.exe` or invoking `rundll32.exe` with `comsvcs.dll` (`MiniDump`).
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName =~ "rundll32.exe"
| where ProcessCommandLine has_all ("comsvcs.dll", "MiniDump")
    or ProcessCommandLine has "lsass"
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine, SHA256
```

#### Drill 5: Hunt Rare/First-Time Scheduled Tasks Created via Command Line (`leftanti`)
* **Scenario:** Baseline all `schtasks.exe /create` command lines from days 2–14, and surface brand-new scheduled task creations in the last 24 hours.
```kql
let BaselineTasks = DeviceProcessEvents
| where Timestamp between (ago(14d) .. ago(1d))
| where FileName =~ "schtasks.exe" and ProcessCommandLine has "/create"
| distinct ProcessCommandLine;
DeviceProcessEvents
| where Timestamp > ago(1d)
| where FileName =~ "schtasks.exe" and ProcessCommandLine has "/create"
| join kind=leftanti (BaselineTasks) on ProcessCommandLine
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
```

#### Drill 6: Extract & Parse Encoded or URL-Bearing PowerShell Commands (`parse` & `extract`)
* **Scenario:** Extract outbound URLs and IP addresses embedded inside `DeviceProcessEvents` command lines using `extract`.
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("powershell.exe", "pwsh.exe", "curl.exe", "certutil.exe")
| extend ExtractedUrl = extract(@"(https?://[^\s'""]+)", 1, ProcessCommandLine)
| extend ExtractedIP = extract(@"(\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b)", 1, ProcessCommandLine)
| where isnotempty(ExtractedUrl) or isnotempty(ExtractedIP)
| project Timestamp, DeviceName, AccountName, FileName, ExtractedUrl, ExtractedIP, ProcessCommandLine
```

#### Drill 7: Detect Kerberoasting / Brute-Force Anomalies in Active Directory (`IdentityLogonEvents`)
* **Scenario:** Identify accounts experiencing more than 10 failed logons (`LogonFailed`) followed by a successful logon (`LogonSuccess`) within 10 minutes.
```kql
let Failures = IdentityLogonEvents
| where Timestamp > ago(24h)
| where ActionType == "LogonFailed"
| summarize FailCount = count(), LastFail = max(Timestamp) by AccountUpn, IPAddress
| where FailCount > 10;
IdentityLogonEvents
| where Timestamp > ago(24h)
| where ActionType == "LogonSuccess"
| join kind=inner (Failures) on AccountUpn, IPAddress
| where Timestamp > LastFail and Timestamp <= (LastFail + 10m)
| project SuccessTime = Timestamp, AccountUpn, IPAddress, DeviceName, Protocol, FailCount
```

#### Drill 8: Detect Windows Security Audit Log Clearing (`SecurityEvent` — NRT Candidate)
* **Scenario:** Write a single-table NRT-compatible query detecting `EventID 1102` (Security Audit Log cleared) or `EventID 4719` (System audit policy changed).
```kql
SecurityEvent
| where EventID in (1102, 4719)
| project TimeGenerated, Computer, EventID, Activity, SubjectUserName, SubjectDomainName
```

#### Drill 9: Hunt Rogue OAuth App Exfiltration via Microsoft Graph (`MicrosoftGraphActivityLogs`)
* **Scenario:** Detect service principals or apps (`AppId`) generating `HTTP 200` responses across more than 50 distinct `/messages` or `/drive` URIs within 1 hour.
```kql
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(24h)
| where ResponseStatusCode == 200
| where RequestUri has_any ("/messages", "/drive/root")
| summarize
    ApiCallCount = count(),
    DistinctEndpoints = dcount(RequestUri),
    ClientIPs = make_set(IPAddress, 5)
    by AppId, UserId, bin(TimeGenerated, 1h)
| where DistinctEndpoints > 50
| order by ApiCallCount desc
```

#### Drill 10: Correlate Active Threat Intelligence Indicators Against DNS/Network Traffic
* **Scenario:** Match active domain indicators in `ThreatIntelligenceIndicator` against outbound URLs in `DeviceNetworkEvents`.
```kql
ThreatIntelligenceIndicator
| where TimeGenerated > ago(7d) and Active == true
| where isnotempty(DomainName)
| summarize arg_max(TimeGenerated, ThreatType, ConfidenceScore) by DomainName
| join kind=inner (
    DeviceNetworkEvents
    | where Timestamp > ago(24h)
    | where isnotempty(RemoteUrl)
) on $left.DomainName == $right.RemoteUrl
| project Timestamp, DeviceName, InitiatingProcessFileName, DomainName, ThreatType, ConfidenceScore, RemoteIP
```

> 📸 **[SCREENSHOT PLACEHOLDER 1.1]**
> *Capture your **Advanced hunting** results for Drill 1 (`AlertEvidence`) and Drill 5 (`leftanti` scheduled task hunt) showing clean tabular output.*

---

### Task 2: Master the SC-200 Case Study Decision Matrix

Use the decision matrix below during your mock exam and real exam to eliminate distractors in seconds:

```mermaid
flowchart LR
    Q{"Exam Question<br/>Requirement"} --> R1["Least-Privilege Sentinel<br/>Incident Triage + Playbook Run"]
    Q --> R2["Allow Sentinel Automation Rule<br/>to Trigger Logic App"]
    Q --> R3["Low-Cost 7-Year Compliance<br/>Log Retention + Periodic Hunts"]
    Q --> R4["Single-Table 1-Minute<br/>Critical Alerting"]
    Q --> R5["Contain Compromised VIP Laptop<br/>While Keeping Teams/Outlook"]
    Q --> R6["Find & Delete Phish Across<br/>All Exchange Mailboxes"]

    R1 --> A1["Microsoft Sentinel Responder<br/>(on Sentinel Workspace)"]
    R2 --> A2["Microsoft Sentinel Automation Contributor<br/>(on Logic App Resource Group)"]
    R3 --> A3["Data Lake Table Tier +<br/>Data Lake KQL Jobs / Summary Rules"]
    R4 --> A4["Near-Real-Time (NRT)<br/>Analytics Rule"]
    R5 --> A5["MDE Selective Isolation"]
    R6 --> A6["Purview eDiscovery Content Search /<br/>Threat Explorer Purge"]

    classDef qNode fill:#312E81,stroke:#818CF8,color:#FFFFFF;
    classDef rNode fill:#0F172A,stroke:#38BDF8,color:#F8FAFC;
    classDef aNode fill:#065F46,stroke:#34D399,color:#ECFDF5;

    class Q qNode;
    class R1,R2,R3,R4,R5,R6 rNode;
    class A1,A2,A3,A4,A5,A6 aNode;
```

#### Top 10 SC-200 Exam Trap & Distractor Checklist
1. **MMA/OMS vs. AMA:** Always choose **Azure Monitor Agent (AMA)** + **Data Collection Rules (DCRs)** for Windows Security Events, Syslog, and CEF. Never choose the retired Log Analytics agent (MMA).
2. **Logic App Permissions:** Triggering a playbook via an Automation Rule requires **Microsoft Sentinel Automation Contributor** on the *playbook's resource group*; updating an incident inside the playbook requires the playbook's **Managed Identity** to have **Microsoft Sentinel Responder** on the *Sentinel workspace*.
3. **NRT Rule Restrictions:** NRT rules run every **1 minute** but **cannot** use `join`, `union`, `arg_max()`, or cross-workspace queries. If a question requires joining two tables, choose a **Scheduled** analytics rule.
4. **Device Isolation Order of Operations:** Always **Isolate device** -> **Collect investigation package / Live Response** -> **Reimage/Reboot**. Never reboot first.
5. **MDE Device Group Precedence:** Devices match the **first** group by **Rank** (`1` = highest priority). If a server matches both Rank 1 (*Semi* remediation) and Rank 2 (*Full* remediation), Rank 1 wins.
6. **Automatic Attack Disruption Recovery:** Before re-enabling a user disabled by Automatic Attack Disruption, always **reset password**, **require MFA**, and **revoke active Entra ID sessions**.
7. **Purview Audit vs. eDiscovery vs. Graph Logs:** Audit = *who performed an action*; eDiscovery Content Search = *search/export/purge actual email/file contents*; `MicrosoftGraphActivityLogs` = *REST API calls made by tokens/apps*.
8. **UEBA Anomalies:** Sentinel **Anomalies** rules generate low-fidelity records in the `Anomalies` table to enrich hunts and scheduled rules—they do **not** create standalone incidents by default.
9. **Sentinel Workspace Architecture:** Always prefer a **single Log Analytics workspace** unless data residency/sovereignty laws or tenant boundaries mandate multiple workspaces.
10. **Summary Rules vs. Data Lake KQL Jobs:** Use **Summary Rules** for recurring scheduled aggregations into an Analytics-tier table; use **Data Lake KQL Jobs** for asynchronous ad-hoc/scheduled historical hunts over Data Lake storage.

---

### Task 3: Execute Timed Practice Exam & Weak-Domain Remediation Loop

#### Step 3.1: Take the Official Free Microsoft Learn SC-200 Practice Assessment
1. Navigate to the official **Microsoft Learn SC-200 Certification Page**: `https://learn.microsoft.com/en-us/credentials/certifications/exams/sc-200/`.
2. Click **Take a free practice assessment** and complete all 50 questions under self-timed **100-minute** conditions (aiming for **<= 1.5 minutes per question** to reserve 25 minutes for Case Studies).
3. Record your score breakdown across all three blueprint domains:

| Exam Domain | Weight | Target Score | Your Assessment Score | Remediation Lab if `< 75%` |
| :--- | :--- | :--- | :--- | :--- |
| **1. Manage a security operations environment** | **40–45%** | `>= 80%` | `____ %` | Re-run **Lab 1** (AMA/DCR, Tiers, RBAC) & **Lab 2** (Analytics Rules, Device Groups, Logic Apps) |
| **2. Respond to security incidents** | **35–40%** | `>= 80%` | `____ %` | Re-run **Lab 3** (MDE Isolation, Timeline, Live Response) & **Lab 4** (Purview, Graph Logs, Copilot) |
| **3. Perform threat hunting** | **20–25%** | `>= 80%` | `____ %` | Re-run **Lab 5** (KQL Joins, Hunting/Sentinel Graph, Data Lake Jobs, Summary Rules) |

#### Step 3.2: Execute Your Targeted Remediation Sprint
1. For every question missed on the practice assessment, do **not** simply memorize the answer letter—open the **Microsoft Defender portal** or **Azure Portal** and reproduce the exact configuration blade or KQL operator in your lab environment.
2. Re-take the practice assessment 48 hours later and verify you score **85%+** consistently before sitting for the proctored exam.

> 📸 **[SCREENSHOT PLACEHOLDER 3.1]**
> *Capture your **Microsoft Learn SC-200 Practice Assessment** score report showing domain-level mastery across all three SC-200 skill areas.*

---

## 5. Exam-Day Pacing & Question-Solving Best Practices

* **Budget Your 100 Minutes Intentionally:** Most SC-200 exams contain **45–60 questions**, including 1–2 Case Studies (4–6 questions each). Target **60 minutes** for standalone multiple-choice and Yes/No series questions, leaving **30–35 minutes** for Case Studies and **5–10 minutes** for reviewing flagged items.
* **Read the Case Study Questions *Before* Reading the Full Case Text:** Open the Case Study **Question 1** first so you know whether it asks about *Sentinel RBAC*, *AMA Syslog ingestion*, or *MDE Device Groups*, then scan only the relevant tabs (*Current Environment*, *Requirements*, *Planned Changes*) to extract exact constraints.
* **Watch for "Minimize Cost" vs. "Minimize Administrative Effort" Modifiers:**
  * *"Minimize administrative effort"* -> Prefer built-in connectors, Azure Policy remediation tasks, built-in automation rules, and Automatic Attack Disruption.
  * *"Minimize cost"* -> Prefer **Data Lake** table tier for verbose logs, **DCR XPath filtering** to drop noisy Windows events, and **Single Workspace** consolidation.
* **Never Leave a Question Blank:** There is no penalty for guessing on Microsoft certification exams. If you are stuck between two options after 90 seconds, eliminate the clearly wrong distractor, select your best answer, flag for review, and keep moving.

---

## 6. Full 6-Week Lab Environment Teardown Checklist

Once you pass your SC-200 exam (or pause your Azure sandbox), complete this teardown checklist to eliminate all ongoing Azure consumption costs:

1. **Delete Lab Resource Groups:**
   * In the Azure Portal (`https://portal.azure.com`), delete **`rg-sc200-secops-lab`** (removes Log Analytics workspace `law-sc200-sentinel-prod`, Sentinel, VMs, DCRs, and DCEs).
   * Delete **`rg-sc200-soar-playbooks`** (removes Logic App `pb-sc200-enrich-and-assign`).
   * Delete any **Azure Machine Learning** resource group created for Week 5 Sentinel Notebooks.
2. **Remove Subscription-Level Azure Policy Assignments:**
   * Navigate to **Azure Policy > Assignments** and delete the `Configure Azure Activity logs to stream to specified Log Analytics workspace` assignment created in Lab 1.
3. **Clean Up Entra ID Diagnostic Settings & Test Users:**
   * In **Microsoft Entra ID > Monitoring & health > Diagnostic settings**, delete `diag-entra-graph-to-sentinel`.
   * Remove any temporary test users (`soc.tier1@...`) or test Enterprise App registrations created during your labs.
4. **Verify Billing & Cost Management:**
   * Open **Cost Management + Billing > Cost analysis** 24 hours after teardown to confirm daily spend has returned to `$0.00`.

---

## 7. Further Study & Official Certification Resources

* **Official SC-200 Exam Page & Free Practice Assessment:** [Exam SC-200: Microsoft Security Operations Analyst](https://learn.microsoft.com/en-us/credentials/certifications/exams/sc-200/)
* **Official SC-200 Study Guide (Updated Blueprint):** [Study guide for Exam SC-200](https://learn.microsoft.com/en-us/credentials/certifications/resources/study-guides/sc-200)
* **Microsoft Learn SC-200 Training Learning Paths:** [SC-200 Courseware on Microsoft Learn](https://learn.microsoft.com/en-us/training/courses/sc-200t00)
* **Interactive Exam Sandbox Experience:** [Microsoft Certification Exam Sandbox Demo](https://aka.ms/examdemo) *(practice drag-and-drop, dropdown KQL, and Case Study navigation before exam day)*
* **Microsoft Defender XDR & Sentinel Interactive Guides:** [Microsoft Defender XDR Interactive Guides](https://mslearn.cloudguides.com/en-us/guides) & [Kusto Query Language (KQL) Overview](https://learn.microsoft.com/en-us/kusto/query/)
