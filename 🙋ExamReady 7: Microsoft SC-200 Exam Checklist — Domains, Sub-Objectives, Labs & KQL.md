# Microsoft SC-200 Exam Checklist — Domains, Sub-Objectives, Labs & KQL
`[SC-200 | Microsoft Security Operations Analyst | Complete Skills Mapping & Readiness Checklist]`

> A GitHub `README.md` checklist mapping every **Exam SC-200** domain and sub-objective (aligned to the **October 21, 2026** study guide) to hands-on lab workflows, primary telemetry tables, and KQL practice topics.

---

## Exam Domains at a Glance

| Domain | Exam Weight | Core Focus Areas | Primary Labs & KQL Focus |
|---|---|---|---|
| **1. Manage a security operations environment** | **40–45%** | Defender XDR & Sentinel automation, Sentinel platform/retention/SOC optimization, AMA/WEF/Syslog/CEF/Azure ingestion, custom tables & TI, custom detections, analytics rules, MITRE ATT&CK & anomalies | Lab 1 & Week 2 Ingestion/Detections Lab (`DeviceEvents`, `SigninLogs`, `SecurityEvent`, `WindowsEvent`, `Syslog`, `CommonSecurityLog`, `AzureActivity`, `ThreatIntelligenceIndicator`, `*_CL`) |
| **2. Respond to security incidents** | **35–40%** | Sentinel & Defender XDR incident triage/correlation, Security Copilot / agentic AI investigation, case management, device timelines, Live Response, attack disruption, Purview Audit & eDiscovery, Graph activity logs | Lab 2 (`DeviceProcessEvents`, `DeviceNetworkEvents`, `IdentityLogonEvents`, `EmailEvents`, `EmailAttachmentInfo`, `MicrosoftGraphActivityLogs`) |
| **3. Perform threat hunting** | **20–25%** | Advanced Hunting queries, Threat analytics, hunting graphs & blast radius, Sentinel Graph, Sentinel hunting queries & bookmarks, Data lake KQL jobs, Summary rule tables, Notebooks & Sentinel MCP Server | Lab 3 (`DeviceProcessEvents`, `DeviceNetworkEvents`, summary/data-lake tables; `join`, `mv-expand`, baseline/rare hunts) |

---

## Domain 1: Manage a Security Operations Environment (40–45%)

### 1.1 Configure Automation for Microsoft Defender XDR and Microsoft Sentinel
- [ ] **Defender XDR email notifications:** Configure rules for incidents, automated investigation actions, and threat analytics — *Lab 1 (Step 1)*.
- [ ] **Defender XDR alert notifications:** Configure tuning, suppression, and correlation behavior — *Lab 1 (Step 1)*.
- [ ] **Defender for Endpoint advanced features:** Toggle and validate advanced capabilities (e.g., AIR, Live Response, custom indicators) — *Lab 1 (Step 2)*.
- [ ] **Defender for Endpoint rules settings:** Configure indicators (file hash, IP, URL/domain) and rule actions — *Lab 1 (Step 2)*.
- [ ] **Custom data collection:** Scope targeted telemetry collection using dynamic asset tags — *Lab 1 (Step 3)*.
- [ ] **Endpoint security policies & ASR rules:** Deploy Attack Surface Reduction policies starting in **Audit** mode before moving to **Block** — *Lab 1 (Step 4)* | **KQL:** `DeviceEvents` (`ActionType startswith "Asr"`, `iff()`, `summarize`).
- [ ] **AIR & Automatic attack disruption:** Manage Automated Investigation and Response and verify automatic attack disruption containment — *Lab 1 (Step 5)*.
- [ ] **Device groups, permissions & automation levels:** Configure device groups, role/group permissions, and automation levels — *Lab 1 (Step 5)*.
- [ ] **Sentinel automation rules & playbooks:** Build Logic App playbooks (with RBAC permissions) and trigger them via Sentinel automation rules — *Lab 1 (Step 6)*.

### 1.2 Configure the Microsoft Sentinel SIEM and Platform
- [ ] **Microsoft Sentinel roles:** Assign Reader, Responder, and Contributor roles and verify access scope — *Lab 1 (Step 7)*.
- [ ] **Data retention tiers:** Manage retention across **Analytics**, **Data lake**, and **XDR** tiers — *Lab 1 (Step 7)*.
- [ ] **Microsoft Sentinel workbooks:** Clone, customize, and save workbooks with KQL visualizations — *Lab 1 (Step 7)*.
- [ ] **SOC optimization:** Review and apply SOC optimization recommendations across data value, threat coverage, and cost — *Lab 1 (Step 8)*.

### 1.3 Ingest Data into the Microsoft Sentinel SIEM and Platform
- [ ] **Data connector selection:** Select connectors matching data source requirements, including Windows logs and security events — *Week 2 Lab (Step 1)*.
- [ ] **Windows Security events via AMA & WEF:** Configure DCRs for Windows Security events via AMA and plan/configure Windows Event Forwarding (`ForwardedEvents`) — *Week 2 Lab (Step 1)* | **KQL:** `SecurityEvent`, `WindowsEvent`.
- [ ] **Syslog via AMA & CEF via AMA:** Configure AMA collection for Linux/appliance Syslog and Common Event Format (CEF) logs — *Week 2 Lab (Step 2)* | **KQL:** `Syslog`, `CommonSecurityLog`.
- [ ] **Azure activity logs:** Configure collection via Azure Policy and resource diagnostic settings — *Week 2 Lab (Step 3)* | **KQL:** `AzureActivity`.
- [ ] **Threat indicators & custom log tables:** Ingest threat indicators and create custom log tables (`*_CL`) in the workspace — *Week 2 Lab (Step 4)* | **KQL:** `ThreatIntelligenceIndicator`, `*_CL`.

### 1.4 Configure Detections
- [ ] **Custom detection rules in Defender XDR:** Create and manage KQL-based custom detection rules from Advanced Hunting — *Week 2 Lab (Step 5)* | **KQL:** `Timestamp` + entity IDs (`DeviceId`, `AccountUpn`, `ReportId`).
- [ ] **Sentinel analytics rules:** Configure **Scheduled**, **Near-Real-Time (NRT)**, **Threat intelligence**, and **Machine learning** rules with entity mapping — *Week 2 Lab (Step 5)*.
- [ ] **MITRE ATT&CK matrix & Anomalies:** Analyze attack vector coverage via the MITRE ATT&CK matrix and configure Sentinel anomalies — *Week 2 Lab (Step 6)*.

---

## Domain 2: Respond to Security Incidents (35–40%)

### 2.1 Investigate and Remediate Alerts and Incidents (Sentinel & Defender XDR)
- [ ] **Multi-stage, multi-domain & lateral movement incidents:** Triage, correlate, and investigate complex incidents across identity, endpoint, cloud, and email — *Lab 2 (Step 1)*.
- [ ] **Agentic AI & Security Copilot:** Use embedded **Microsoft Security Copilot** / agentic AI workflows to summarize and investigate incidents — *Lab 2 (Step 1)*.
- [ ] **Case management:** Manage incident assignment, status, classification, comments, and remediation workflows — *Lab 2 (Step 1)*.

### 2.2 Respond to Alerts and Incidents in Microsoft Defender for Endpoint
- [ ] **Device timelines:** Trace events chronologically on target endpoints — *Lab 2 (Step 2)*.
- [ ] **Device actions & Live Response:** Run Live Response commands, collect investigation packages, and contain hosts — *Lab 2 (Step 2)*.
- [ ] **Evidence, entity investigation & attack disruption:** Pivot across files, users, IPs, and processes, and review automatic attack disruption incidents — *Lab 2 (Step 2)*.

### 2.3 Investigate Microsoft 365 Activities to Identify Threats
- [ ] **Microsoft Purview Audit:** Search and analyze M365/Entra audit activity — *Lab 2 (Step 3)*.
- [ ] **Content search in Microsoft Purview eDiscovery:** Scope and execute eDiscovery content searches across M365 locations — *Lab 2 (Step 3)*.
- [ ] **Microsoft Graph activity logs:** Query and correlate Graph API calls for suspicious access or automation — *Lab 2 (Step 4)* | **KQL:** `MicrosoftGraphActivityLogs`, `DeviceProcessEvents`, `DeviceNetworkEvents`, `IdentityLogonEvents`, `EmailEvents`, `EmailAttachmentInfo`.

---

## Domain 3: Perform Threat Hunting (20–25%)

### 3.1 Detect Threats by Using Microsoft Defender XDR
- [ ] **Table selection & KQL hunting:** Pick the right XDR/Sentinel table and write KQL using `where`, `project`, `extend`, `summarize`, `join`, `mv-expand`, `ago()`, `between()`, and `has` vs. `contains` — *Lab 3 (Step 1 & Step 6)*.
- [ ] **Advanced Hunting queries & Threat analytics:** Build proactive hunting queries and interpret Defender XDR Threat analytics reports — *Lab 3 (Step 1 & Step 2)*.
- [ ] **Hunting graphs & Sentinel Graph:** Build hunting graphs (including blast radius) and explore entity relationships in Sentinel Graph — *Lab 3 (Step 3)*.

### 3.2 Detect Threats by Using the Microsoft Sentinel Platform
- [ ] **Hunting queries & bookmarks:** Create/monitor Sentinel hunting queries and save investigation bookmarks — *Lab 3 (Step 1)*.
- [ ] **Data lake KQL jobs & Summary rule tables:** Configure KQL jobs in Data lake and create/manage Summary rule tables for querying — *Lab 3 (Step 4)*.
- [ ] **Notebooks & Sentinel MCP Server:** Hunt using Notebooks connected to the **Sentinel MCP Server** — *Lab 3 (Step 5)*.

---

## KQL Skill Matrix Checklist

- [ ] **Filtering & Time:** `where`, `ago()`, `between()`, `bin()`, `datetime_diff()` (`Timestamp` in Defender XDR vs. `TimeGenerated` in Sentinel).
- [ ] **String Matching:** `has`, `has_any`, `startswith`, `endswith`, `in~`, and when to avoid slow substring `contains`.
- [ ] **Shaping & Aggregation:** `project`, `extend`, `summarize`, `count()`, `dcount()`, `make_set()`, `make_list()`, `arg_max()`.
- [ ] **Joins & Arrays:** `join kind=inner`, `leftouter`, `leftanti`, `leftsemi`; `parse_json()`, `mv-expand`, `bag_unpack`.
