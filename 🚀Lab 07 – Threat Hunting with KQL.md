# 🚀 Lab 07 – Threat Hunting with KQL
## 🎯 Proactively Discovering Hidden Threats Before They Become Incidents

> *"Detection rules identify what we already know. Threat hunting discovers what we don't know yet."*

---

# 📋 Executive Summary

This lab focuses on proactive Threat Hunting within Microsoft Sentinel using Kusto Query Language (KQL).

Unlike traditional alert-driven investigations, Threat Hunting enables analysts to actively search for hidden attacker activity, anomalous behaviors, suspicious users, compromised devices, and indicators of compromise that may not have triggered an alert.

### 🎯 Business Outcomes

✅ Proactive Threat Discovery

✅ Reduced Attacker Dwell Time

✅ Improved Detection Coverage

✅ Enhanced Security Visibility

✅ Advanced Threat Detection

✅ Strengthened SOC Maturity

---

# 🎨 Microsoft Sentinel Threat Hunting Theme

| Element | Color | Purpose |
|----------|----------|----------|
| 🔵 Microsoft Blue | #0078D4 | Microsoft Security Platform |
| 🟣 Hunting Purple | #5C2D91 | Threat Hunting Operations |
| 🟢 Success Green | #107C10 | Threat Discovery |
| 🟠 Investigation Orange | #FFB900 | Hunt Activities |
| 🔴 Threat Red | #D13438 | Active Threat Analysis |
| 🌊 KQL Cyan | #06B6D4 | Query & Analytics |
| ⚫ Dark SOC Background | #0F172A | SOC Theme |
| 🌌 Hunting Workspace | #1E293B | Threat Hunting Environment |

---

```text
╔════════════════════════════════════════════════════════════════════╗
║              MICROSOFT SENTINEL THREAT HUNTING                   ║
║                                                                    ║
║        Hypothesize → Hunt → Investigate → Validate               ║
║                                                                    ║
║         Discovering Threats Before Alerts Exist                  ║
╚════════════════════════════════════════════════════════════════════╝
```

---

# 🌟 Welcome to Threat Hunting

Traditional Security Operations react to alerts.

Typical flow:

```text
Threat
↓
Alert
↓
Incident
↓
Investigation
```

However, sophisticated attackers often:

✅ Use Valid Accounts

✅ Use Built-In Tools

✅ Avoid Malware

✅ Blend Into Normal Activity

✅ Bypass Traditional Detections

This means:

```text
No Alert
No Incident
No Investigation
```

Threat Hunting fills this gap.

Think of Threat Hunting as:

```text
Security Investigation
Before Detection Exists
```

---

# 🌍 Real World Business Scenario

An attacker compromises a user account using stolen credentials.

Activities include:

✅ Successful Login

✅ Access To Sensitive Data

✅ Administrative Actions

✅ PowerShell Execution

✅ Network Reconnaissance

No alert is initially generated.

A Threat Hunter asks:

```text
Are there users performing suspicious activities
that have not generated alerts?
```

Threat Hunting allows the analyst to uncover these activities before they become a breach.

---

# 🏗 Threat Hunting Architecture

```mermaid
%%{init: {'theme':'dark','themeVariables':{
'primaryColor':'#5C2D91',
'primaryTextColor':'#FFFFFF',
'primaryBorderColor':'#06B6D4',
'lineColor':'#FFB900'
}}}%%

flowchart LR

A["📥 Security Data"]

--> B["💻 KQL Queries"]

--> C["🎯 Hunting Hypothesis"]

--> D["🔍 Investigation"]

--> E["📌 Findings"]

--> F["🚨 Threat Discovery"]

--> G["🛡 Response"]
```

---

# 📖 Understanding The Architecture

---

## 📥 Security Data

Threat Hunting relies upon:

✅ Sign-In Logs

✅ Audit Logs

✅ Endpoint Activity

✅ Azure Logs

✅ Defender Alerts

✅ Network Data

Purpose:

Provide evidence for threat analysis.

---

## 💻 KQL Queries

Kusto Query Language (KQL) allows analysts to:

✅ Search Logs

✅ Correlate Events

✅ Identify Anomalies

✅ Investigate Threats

Purpose:

Retrieve meaningful security insights.

---

## 🎯 Hunting Hypothesis

Every hunt should begin with a question.

Examples:

```text
Are privileged users logging in from unusual locations?

Are devices executing suspicious PowerShell commands?

Are administrators creating abnormal role assignments?
```

Purpose:

Provide hunting direction.

---

## 🔍 Investigation

Analysts investigate:

✅ Users

✅ Devices

✅ IP Addresses

✅ Applications

✅ Authentication Activity

Purpose:

Validate suspicious behavior.

---

## 📌 Findings

Interesting observations are documented as:

✅ Bookmarks

✅ Investigations

✅ Reports

✅ Detections

Purpose:

Preserve discovered intelligence.

---

## 🚨 Threat Discovery

Successful hunts may uncover:

✅ Compromised Accounts

✅ Insider Threats

✅ Lateral Movement

✅ Credential Abuse

✅ Suspicious Administrative Activity

Purpose:

Enable rapid containment.

---

## 🛡 Response

Threats identified during hunting can trigger:

✅ Incidents

✅ New Analytics Rules

✅ Playbooks

✅ Response Actions

Purpose:

Reduce attacker dwell time.

---

# 🎨 Threat Hunting Lifecycle

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart TD

A["🎯 Define Hypothesis"]

--> B["💻 Create KQL Query"]

--> C["🔍 Analyze Results"]

--> D["📌 Bookmark Findings"]

--> E["🚨 Confirm Threat"]

--> F["📂 Create Incident"]

--> G["🛡 Respond"]
```

---

# 🎯 Lab Name

Threat Hunting with KQL

---

# 🚀 Objective

This lab demonstrates how to perform proactive threat hunting using Microsoft Sentinel and KQL.

After completing this lab, you will be able to:

✅ Understand Threat Hunting Methodology

✅ Execute Built-In Hunting Queries

✅ Develop Custom KQL Queries

✅ Create Hunting Bookmarks

✅ Investigate Suspicious Activity

✅ Identify Indicators of Compromise

✅ Convert Findings Into Incidents

✅ Improve Detection Engineering

---

# 💼 Business Requirement

Organizations require:

✅ Proactive Threat Discovery

✅ Insider Threat Detection

✅ Threat Validation

✅ Enhanced Visibility

✅ Improved Security Posture

✅ Detection Engineering Enhancement

Threat Hunting directly supports these objectives.

---

# 🔧 Prerequisites

## Azure Requirements

- Azure Subscription

## Microsoft Sentinel Requirements

- Lab 01 Completed
- Lab 02 Completed
- Lab 03 Completed
- Lab 04 Completed
- Lab 05 Completed
- Lab 06 Completed

---

## Data Requirements

At Least One Active Data Source

✅ Entra ID

✅ Defender XDR

✅ Azure Activity

✅ Microsoft 365

---

## Required Permissions

- Security Reader
- Security Operator
- Sentinel Contributor

---

# 🚀 Implementation Steps

---

# Step 1 – Open Threat Hunting Workspace

Navigate:

```text
Microsoft Sentinel
↓
Threat Management
↓
Hunting
```

Expected Result:

Threat Hunting Dashboard Opens.

---

# Step 2 – Review Built-In Hunting Queries

Review:

✅ Credential Access

✅ Persistence

✅ Discovery

✅ Lateral Movement

✅ Defense Evasion

Expected Result:

Built-In Hunting Queries Available.

---

# Step 3 – Execute Hunting Query

Select:

```text
Failed Sign-In Investigation
```

Click:

```text
Run Query
```

Expected Result:

Results Returned.

---

# Step 4 – Analyze Query Results

Review:

✅ Users

✅ Devices

✅ IP Addresses

✅ Authentication Attempts

Expected Result:

Suspicious Activity Visible.

---

# Step 5 – Create Custom KQL Query

Example:

```kql
SigninLogs
| where ResultType != 0
| summarize FailedAttempts=count()
by UserPrincipalName
| where FailedAttempts > 10
```

Expected Result:

Custom Hunt Executed.

---

# Step 6 – Hunt For Administrative Activity

Query:

```kql
AuditLogs
| where OperationName contains "role"
```

Expected Result:

Administrative Actions Displayed.

---

# Step 7 – Investigate PowerShell Activity

Query:

```kql
DeviceProcessEvents
| where ProcessCommandLine contains "powershell"
```

Expected Result:

PowerShell Execution Activity Visible.

---

# Step 8 – Create Bookmark

Select Interesting Result.

Click:

```text
Bookmark
```

Expected Result:

Bookmark Saved.

---

# Step 9 – Investigate Finding

Review:

✅ Related User

✅ Related Device

✅ Timeline

✅ Associated Activity

Expected Result:

Finding Validated.

---

# Step 10 – Create Incident

Select:

```text
Create Incident
```

Expected Result:

Incident Created.

---

# Step 11 – Document Findings

Record:

✅ Evidence

✅ Analysis

✅ Impact

✅ Recommendations

Expected Result:

Investigation Documented.

---

# 🎨 Threat Hunter Workflow

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart LR

A["🎯 Hunting Hypothesis"]

--> B["💻 KQL Query"]

--> C["🔍 Results"]

--> D["📌 Bookmark"]

--> E["🚨 Finding"]

--> F["📂 Incident"]

--> G["🛡 Response"]
```

---

# 🎨 Threat Hunter Journey

```mermaid
%%{init: {'theme':'dark'}}%%

journey

title Threat Hunting Lifecycle

section Planning

Define Hypothesis : 5: Hunter

section Hunting

Execute Queries : 5: Hunter

Review Results : 5: Hunter

section Validation

Investigate Findings : 5: Hunter

Create Bookmark : 5: Hunter

section Escalation

Create Incident : 5: Hunter

Notify SOC : 5: Analyst

section Response

Contain Threat : 5: SOC
```

---

# ✅ Validation

---

## Validation 1

Built-In Query Executed

Expected:

```text
PASS
```

---

## Validation 2

Custom Query Executed

Expected:

```text
PASS
```

---

## Validation 3

Results Returned

Expected:

```text
PASS
```

---

## Validation 4

Bookmark Created

Expected:

```text
PASS
```

---

## Validation 5

Incident Created

Expected:

```text
PASS
```

---

# 📊 Useful Hunting Queries

## Failed Logins

```kql
SigninLogs
| where ResultType != 0
```

---

## Administrative Changes

```kql
AuditLogs
| where OperationName contains "role"
```

---

## Successful Sign-Ins

```kql
SigninLogs
| where ResultType == 0
```

---

## PowerShell Activity

```kql
DeviceProcessEvents
| where ProcessCommandLine contains "powershell"
```

---

# 🛠 Troubleshooting

---

## Issue

No Results Returned

**Possible Cause**

Insufficient Data

**Resolution**

Expand Time Range

---

## Issue

Hunting Queries Missing

**Possible Cause**

Insufficient Permissions

**Resolution**

Review Sentinel Access

---

## Issue

Bookmark Not Created

**Possible Cause**

Workspace Configuration Issue

**Resolution**

Verify Hunting Permissions

---

## Issue

Missing Tables

**Possible Cause**

Connector Not Configured

**Resolution**

Review Data Connectors

---

# 📸 Screenshots

```text
Lab07-01-HuntingWorkspace.png
Lab07-02-HuntingQueries.png
Lab07-03-BuiltInQuery.png
Lab07-04-CustomKQL.png
Lab07-05-Bookmark.png
Lab07-06-IncidentCreated.png
```

Store Under:

```text
06-Microsoft-Sentinel
└── Screenshots
```

---

# 🏆 Lessons Learned

✅ Threat Hunting complements analytics-based detections

✅ KQL is essential for advanced investigations

✅ Hypothesis-driven hunts improve effectiveness

✅ Bookmarks preserve investigative findings

✅ New detections often originate from hunting activity

✅ Threat Hunters reduce attacker dwell time

✅ Proactive defense improves organizational security posture

---

# 📚 Microsoft Learn References

Microsoft Sentinel provides hunting capabilities that allow analysts to proactively search telemetry using KQL, investigate suspicious activity, create bookmarks, and promote findings into incidents as part of advanced security operations. Microsoft includes hunting as a core operational capability within Sentinel skill-up training and SC-200 learning paths. 【1-5c5dbc】【2-c8490d】

- https://learn.microsoft.com/azure/sentinel/hunting
- https://learn.microsoft.com/azure/data-explorer/kusto/query/
- https://learn.microsoft.com/training/paths/sc-200-create-detections-perform-investigations-azure-sentinel/
- https://learn.microsoft.com/azure/sentinel/

---

# ✅ Lab Completion Checklist

- [ ] Hunting Workspace Opened
- [ ] Built-In Queries Reviewed
- [ ] KQL Query Executed
- [ ] Custom Hunt Created
- [ ] Results Validated
- [ ] Bookmark Created
- [ ] Incident Created
- [ ] Findings Documented
- [ ] Screenshots Captured
- [ ] Lessons Learned Recorded

---

# 🚀 Next Lab

## Lab 08 – Threat Intelligence Integration & IOC Correlation

Topics:

✅ Threat Intelligence Fundamentals

✅ IOC Management

✅ Intelligence Feeds

✅ Threat Indicator Correlation

✅ Microsoft Defender Threat Intelligence

✅ Threat Enrichment

✅ Threat Attribution

✅ Intelligence-Driven Detection
