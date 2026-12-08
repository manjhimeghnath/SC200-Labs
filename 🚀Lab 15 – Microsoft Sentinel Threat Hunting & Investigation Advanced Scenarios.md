# 🚀 Lab 15 – Microsoft Sentinel Threat Hunting & Investigation Advanced Scenarios
## 🎯 Discovering Sophisticated Threats Through Advanced Hunting and Deep Investigation

> *"The most dangerous threats are often the ones that never trigger an alert. Advanced threat hunting helps security teams find what attackers are trying to hide."*

---

# 📋 Executive Summary

This lab focuses on advanced Threat Hunting and Investigation techniques using Microsoft Sentinel.

You will learn how to build hypothesis-driven hunts, perform cross-table correlation, investigate threat actor activity, pivot across entities, correlate threat intelligence with security telemetry, and uncover multi-stage attacks that traditional detections may overlook.

### 🎯 Business Outcomes

✅ Advanced Threat Discovery

✅ Reduced Attacker Dwell Time

✅ Improved Investigation Quality

✅ Enhanced Threat Intelligence Utilization

✅ Better Detection Engineering

✅ Mature Threat Hunting Capabilities

---

# 🎨 Microsoft Sentinel Advanced Threat Hunting Theme

| Element | Color | Purpose |
|----------|----------|----------|
| 🔵 Microsoft Blue | #0078D4 | Microsoft Security Platform |
| 🟣 Hunting Purple | #5C2D91 | Threat Hunting Operations |
| 🟢 Discovery Green | #107C10 | Threat Discovery |
| 🟠 Investigation Orange | #FFB900 | Forensic Analysis |
| 🔴 Active Threat Red | #D13438 | Threat Indicators |
| 🌊 Correlation Cyan | #06B6D4 | Data Correlation |
| ⚫ Dark SOC Background | #0F172A | SOC Theme |
| 🌌 Hunting Workspace | #1E293B | Investigation Platform |

---

```text
╔════════════════════════════════════════════════════════════════════╗
║         MICROSOFT SENTINEL ADVANCED THREAT HUNTING              ║
║                                                                    ║
║      Hypothesize → Hunt → Investigate → Correlate → Respond      ║
║                                                                    ║
║        Discovering Adversaries Beyond Traditional Alerts         ║
╚════════════════════════════════════════════════════════════════════╝
```

---

# 🌟 Welcome to Advanced Threat Hunting

Traditional security monitoring focuses on:

✅ Known Threats

✅ Known Signatures

✅ Known Indicators

Advanced adversaries frequently avoid these controls.

They often use:

✅ Stolen Credentials

✅ Legitimate Tools

✅ Native Operating System Features

✅ Cloud Resources

✅ Living-Off-The-Land Techniques

As a result:

```text
No Malware

No Signature

No Immediate Alert
```

Threat Hunting enables analysts to proactively search for hidden attacker activity.

Think of Advanced Hunting as:

```text
Cybersecurity Intelligence Work
Performed Proactively
```

---

# 🌍 Real World Business Scenario

An attacker obtains access to a user account.

The attacker:

✅ Authenticates Successfully

✅ Escalates Privileges

✅ Accesses Sensitive Resources

✅ Moves Laterally

✅ Begins Data Collection

Each activity appears legitimate.

Combined together:

```text
Potential Advanced Compromise
```

Threat Hunters must uncover the complete attack chain before significant damage occurs.

---

# 🏗 Advanced Hunting Architecture

```mermaid
%%{init: {'theme':'dark','themeVariables':{
'primaryColor':'#5C2D91',
'primaryTextColor':'#FFFFFF',
'primaryBorderColor':'#06B6D4',
'lineColor':'#FFB900'
}}}%%

flowchart LR

A["📥 Security Telemetry"]

--> B["💻 Hunting Queries"]

--> C["🧠 Threat Correlation"]

--> D["🔍 Investigation"]

--> E["📌 Findings"]

--> F["🚨 Threat Discovery"]

--> G["🛡 Response"]
```

---

# 📖 Understanding The Architecture

---

## 📥 Security Telemetry

Threat hunting requires multiple telemetry sources.

Examples:

✅ Entra ID Logs

✅ Defender XDR

✅ Azure Activity

✅ Network Logs

✅ Endpoint Activity

✅ Threat Intelligence

Purpose:

Provide hunting evidence.

---

## 💻 Hunting Queries

KQL enables analysts to:

✅ Search Events

✅ Correlate Activities

✅ Analyze Patterns

✅ Detect Anomalies

Purpose:

Discover malicious behavior.

---

## 🧠 Threat Correlation

Analysts correlate:

✅ Users

✅ Devices

✅ IP Addresses

✅ Applications

✅ Threat Indicators

Purpose:

Reveal attack chains.

---

## 🔍 Investigation

Investigation answers:

✅ Who Performed The Activity?

✅ What Happened?

✅ When Did It Occur?

✅ Where Did It Originate?

✅ Why Is It Suspicious?

Purpose:

Validate threats.

---

## 📌 Findings

Interesting observations become:

✅ Bookmarks

✅ Investigations

✅ Reports

✅ Detections

Purpose:

Preserve security intelligence.

---

## 🚨 Threat Discovery

Threat Hunters may discover:

✅ Compromised Accounts

✅ Insider Threats

✅ Persistence Mechanisms

✅ Privilege Escalation

✅ Lateral Movement

Purpose:

Identify hidden attacks.

---

## 🛡 Response

Discovered threats may trigger:

✅ Incident Creation

✅ Playbooks

✅ Device Isolation

✅ User Suspension

Purpose:

Contain risk rapidly.

---

# 🎨 Advanced Hunting Lifecycle

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart TD

A["🎯 Hunting Hypothesis"]

--> B["💻 KQL Query"]

--> C["📊 Result Analysis"]

--> D["🔍 Investigation"]

--> E["📌 Findings"]

--> F["🚨 Threat Discovery"]

--> G["🛡 Response"]
```

---

# 🎯 Lab Name

Microsoft Sentinel Threat Hunting & Investigation Advanced Scenarios

---

# 🚀 Objective

This lab demonstrates advanced threat hunting methodologies using Microsoft Sentinel.

After completing this lab, you will be able to:

✅ Build Hunting Hypotheses

✅ Execute Advanced KQL Queries

✅ Perform Cross-Table Correlation

✅ Investigate Threat Actors

✅ Correlate IOC Data

✅ Create Threat Hunting Bookmarks

✅ Perform Entity Pivoting

✅ Discover Hidden Threat Activity

---

# 💼 Business Requirement

Organizations require:

✅ Advanced Threat Visibility

✅ Proactive Threat Detection

✅ Threat Actor Discovery

✅ Investigation Capabilities

✅ Threat Intelligence Correlation

✅ Continuous Threat Hunting

Advanced Hunting enables these capabilities.

---

# 🔧 Prerequisites

## Azure Requirements

- Azure Subscription

## Microsoft Sentinel Requirements

- Lab 01 through Lab 14 Completed

---

## Data Requirements

At Least One Active Data Source

✅ Entra ID

✅ Defender XDR

✅ Azure Activity

✅ Microsoft 365

✅ Threat Intelligence

✅ UEBA

---

## Required Permissions

- Sentinel Contributor

- Security Reader

- Threat Hunter

---

# 🚀 Implementation Steps

---

# Step 1 – Open Hunting Workspace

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

# Step 2 – Develop Hunting Hypothesis

Example:

```text
Have privileged accounts
logged in from unusual locations?
```

Expected Result:

Hunt Scope Defined.

---

# Step 3 – Review Built-In Hunting Queries

Review:

✅ Credential Access

✅ Persistence

✅ Lateral Movement

✅ Discovery

✅ Exfiltration

Expected Result:

Queries Available.

---

# Step 4 – Execute Cross-Table Correlation Query

Example:

```kql
SigninLogs
| join AuditLogs
on CorrelationId
```

Expected Result:

Related Activities Correlated.

---

# Step 5 – Hunt For Risky Sign-Ins

Query:

```kql
SigninLogs
| where RiskLevelAggregated != "none"
```

Expected Result:

Risk Events Displayed.

---

# Step 6 – Hunt Administrative Activities

Query:

```kql
AuditLogs
| where OperationName contains "role"
```

Expected Result:

Privilege Changes Identified.

---

# Step 7 – Correlate Threat Intelligence

Query:

```kql
ThreatIntelligenceIndicator
| where Active == true
```

Expected Result:

Indicators Available For Investigation.

---

# Step 8 – Pivot Across Entities

Review:

✅ User

✅ Device

✅ IP Address

✅ Incident

✅ Alert

Expected Result:

Expanded Investigation Context.

---

# Step 9 – Create Bookmark

Select:

```text
Bookmark
```

Expected Result:

Finding Preserved.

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

✅ Attack Timeline

✅ Affected Entities

✅ Threat Assessment

Expected Result:

Investigation Complete.

---

# 🧪 Hands-On Exercise – Advanced Account Compromise Hunt

## Objective

Detect a potential account compromise using multiple data sources.

---

### Exercise Scenario

Activities:

✅ Failed Logins

✅ Successful Login

✅ Risky Sign-In

✅ Role Assignment

✅ New Device Access

Tasks:

✅ Execute Hunting Queries

✅ Correlate Results

✅ Investigate User

✅ Review Timeline

✅ Create Bookmark

✅ Generate Incident

Expected Result:

Compromised Account Successfully Identified.

---

# 🎨 Advanced Threat Hunting Architecture

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart LR

A["🔐 Authentication"]

--> B["⚡ Administrative Activity"]

--> C["🌐 Network Activity"]

--> D["🧠 Correlation"]

--> E["🔍 Investigation"]

--> F["🚨 Threat Discovery"]
```

---

# 🎨 Threat Hunter Investigation Journey

```mermaid
%%{init: {'theme':'dark'}}%%

journey

title Advanced Threat Hunting Lifecycle

section Planning

Create Hypothesis : 5: Hunter

Define Scope : 5: Hunter

section Investigation

Execute Queries : 5: Hunter

Correlate Data : 5: Hunter

Analyze Entities : 5: Hunter

section Discovery

Threat Identified : 5: Hunter

Create Bookmark : 5: Hunter

section Escalation

Generate Incident : 5: Hunter

Notify SOC : 5: Analyst

section Response

Contain Threat : 5: SOC
```

---

# ✅ Validation

---

## Validation 1

Hunting Query Executed

Expected:

```text
PASS
```

---

## Validation 2

Cross-Table Correlation Worked

Expected:

```text
PASS
```

---

## Validation 3

Threat Intelligence Correlated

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

Incident Generated

Expected:

```text
PASS
```

---

# 📊 Useful Threat Hunting Queries

## Risky Sign-Ins

```kql
SigninLogs
| where RiskLevelAggregated != "none"
```

---

## Administrative Changes

```kql
AuditLogs
| where OperationName contains "role"
```

---

## IOC Investigation

```kql
ThreatIntelligenceIndicator
| where Active == true
```

---

## High-Risk Entities

```kql
BehaviorAnalytics
| top 50 by InvestigationPriority desc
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

Cross-Table Join Fails

**Possible Cause**

No Matching Fields

**Resolution**

Verify Join Logic

---

## Issue

Missing IOC Data

**Possible Cause**

Threat Intelligence Not Enabled

**Resolution**

Review IOC Configuration

---

## Issue

Bookmark Cannot Be Created

**Possible Cause**

Permission Issue

**Resolution**

Review Sentinel Access

---

# 📸 Screenshots

```text
Lab15-01-HuntingWorkspace.png
Lab15-02-BuiltInQueries.png
Lab15-03-AdvancedKQL.png
Lab15-04-CorrelationResults.png
Lab15-05-Bookmark.png
Lab15-06-IncidentCreated.png
```

Store Under:

```text
06-Microsoft-Sentinel
└── Screenshots
```

---

# 🏆 Lessons Learned

✅ Advanced hunting identifies threats beyond signatures

✅ KQL enables powerful threat investigations

✅ Cross-table correlation reveals hidden attack chains

✅ Threat Intelligence enhances investigations

✅ Entity pivoting expands visibility

✅ Hunting improves detection engineering

✅ Proactive discovery reduces attacker dwell time

---

# 📚 Microsoft Learn References

- https://learn.microsoft.com/azure/sentinel/hunting
- https://learn.microsoft.com/azure/data-explorer/kusto/query/
- https://learn.microsoft.com/azure/sentinel/investigate-incidents
- https://learn.microsoft.com/azure/sentinel/threat-intelligence
- https://learn.microsoft.com/azure/sentinel/

---

# ✅ Lab Completion Checklist

- [ ] Hunting Workspace Opened
- [ ] Advanced Query Executed
- [ ] Cross-Table Correlation Performed
- [ ] Threat Intelligence Reviewed
- [ ] Investigation Completed
- [ ] Bookmark Created
- [ ] Incident Generated
- [ ] Hands-On Exercise Completed
- [ ] Screenshots Captured
- [ ] Documentation Updated

---

# 🚀 Next Lab

## Lab 16 – Microsoft Sentinel Threat Intelligence & Detection Engineering Advanced Scenarios

Topics:

✅ Advanced IOC Correlation

✅ Threat Actor Attribution

✅ Intelligence-Led Detection Engineering

✅ Custom Intelligence Rules

✅ Threat Campaign Analysis

✅ Fusion Analytics

✅ Intelligence Enrichment

✅ Detection Optimization
