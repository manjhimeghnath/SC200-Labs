# 🚀 Lab 13 – Threat Detection with Microsoft Sentinel Analytics Rules Advanced Scenarios
## 🎯 Engineering Advanced Detection Logic for Sophisticated Threats

> *"Modern detection engineering is not about generating more alerts. It is about generating the right alerts with the right context at the right time."*

---

# 📋 Executive Summary

This lab focuses on advanced threat detection techniques using Microsoft Sentinel Analytics Rules.

You will build sophisticated detection scenarios using KQL, Scheduled Analytics Rules, Near Real-Time (NRT) Rules, Fusion Analytics, Entity Mapping, Alert Enrichment, and MITRE ATT&CK alignment. The objective is to strengthen detection engineering skills while reducing false positives and improving incident quality.

### 🎯 Business Outcomes

✅ Advanced Threat Detection

✅ Improved Detection Fidelity

✅ Reduced False Positives

✅ Enhanced Incident Quality

✅ MITRE ATT&CK Alignment

✅ Mature Detection Engineering Practices

---

# 🎨 Microsoft Sentinel Advanced Detection Theme

| Element | Color | Purpose |
|----------|----------|----------|
| 🔵 Microsoft Blue | #0078D4 | Microsoft Security Platform |
| 🟣 Detection Purple | #5C2D91 | Analytics Rules |
| 🟢 Success Green | #107C10 | Validated Detections |
| 🟠 Detection Orange | #FFB900 | Threat Analytics |
| 🔴 High Severity Red | #D13438 | Active Threats |
| 🌊 Correlation Cyan | #06B6D4 | KQL & Correlation |
| ⚫ Dark SOC Background | #0F172A | SOC Theme |
| 🌌 Detection Workspace | #1E293B | Detection Engineering |

---

```text
╔════════════════════════════════════════════════════════════════════╗
║         MICROSOFT SENTINEL ADVANCED DETECTION ENGINEERING        ║
║                                                                    ║
║      Collect → Analyze → Correlate → Detect → Respond            ║
║                                                                    ║
║          Building Enterprise Threat Detection Logic              ║
╚════════════════════════════════════════════════════════════════════╝
```

---

# 🌟 Welcome to Advanced Detection Engineering

Basic detections identify common attacks.

Advanced detections identify:

✅ Sophisticated Threat Actors

✅ Insider Threats

✅ Lateral Movement

✅ Credential Abuse

✅ Privilege Escalation

✅ Persistence Techniques

✅ Multi-Stage Attacks

Successful SOC operations depend on:

```text
High Fidelity Detections
Not
High Alert Volumes
```

Think of Detection Engineering as:

```text
Building Digital Security Sensors
For Every Stage Of The Attack Lifecycle
```

---

# 🌍 Real World Business Scenario

An attacker:

✅ Performs Password Spray

✅ Gains Account Access

✅ Disables Security Controls

✅ Creates Administrative Accounts

✅ Moves Laterally

✅ Exfiltrates Data

No single event appears highly suspicious.

However, correlated activities indicate:

```text
Advanced Account Compromise
```

Analytics Rules correlate these signals and create actionable detections.

---

# 🏗 Advanced Detection Architecture

```mermaid
%%{init: {'theme':'dark','themeVariables':{
'primaryColor':'#5C2D91',
'primaryTextColor':'#FFFFFF',
'primaryBorderColor':'#06B6D4',
'lineColor':'#FFB900'
}}}%%

flowchart LR

A["📥 Security Telemetry"]

--> B["💻 KQL Analytics"]

--> C["⚖ Detection Logic"]

--> D["🧠 Correlation Engine"]

--> E["🚨 Security Alert"]

--> F["📂 Security Incident"]

--> G["🛡 Response Actions"]
```

---

# 📖 Understanding The Architecture

---

## 📥 Security Telemetry

Detection requires data from:

✅ Microsoft Entra ID

✅ Defender XDR

✅ Azure Activity

✅ Microsoft 365

✅ Endpoints

✅ Firewalls

Purpose:

Provide attack visibility.

---

## 💻 KQL Analytics

KQL enables:

✅ Threat Detection

✅ Correlation

✅ Hunting

✅ Risk Analysis

Purpose:

Create detection logic.

---

## ⚖ Detection Logic

Analytics evaluate:

✅ Login Patterns

✅ Endpoint Activity

✅ Administrative Changes

✅ Network Activity

Purpose:

Identify suspicious behavior.

---

## 🧠 Correlation Engine

Correlates:

✅ Users

✅ Devices

✅ Alerts

✅ IP Addresses

✅ Threat Intelligence

Purpose:

Reduce false positives.

---

## 🚨 Security Alert

Alerts identify:

✅ Suspicious Activity

✅ Policy Violations

✅ Threat Indicators

✅ Attack Techniques

Purpose:

Notify security teams.

---

## 📂 Security Incident

Multiple alerts become a single incident.

Benefits:

✅ Better Visibility

✅ Improved Context

✅ Faster Investigations

✅ Reduced Alert Fatigue

---

## 🛡 Response Actions

Response may include:

✅ User Disablement

✅ Device Isolation

✅ Password Reset

✅ Playbook Execution

Purpose:

Contain threats rapidly.

---

# 🎨 Detection Engineering Lifecycle

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart TD

A["📥 Security Data"]

--> B["💻 KQL Detection"]

--> C["⚖ Analytics Rule"]

--> D["🚨 Alert"]

--> E["📂 Incident"]

--> F["🔍 Investigation"]

--> G["🛡 Response"]
```

---

# 🎯 Lab Name

Threat Detection with Microsoft Sentinel Analytics Rules Advanced Scenarios

---

# 🚀 Objective

This lab demonstrates advanced Microsoft Sentinel detection engineering techniques.

After completing this lab, you will be able to:

✅ Design Advanced Analytics Rules

✅ Create Correlation-Based Detections

✅ Configure NRT Rules

✅ Configure Scheduled Rules

✅ Implement Entity Mapping

✅ Apply MITRE ATT&CK Mapping

✅ Tune Detections

✅ Reduce False Positives

---

# 💼 Business Requirement

Organizations require:

✅ Advanced Threat Detection

✅ Multi-Stage Attack Detection

✅ Reduced Noise

✅ Accurate Incident Generation

✅ Threat Correlation

✅ Security Automation

Advanced Analytics Rules support these goals.

---

# 🔧 Prerequisites

## Azure Requirements

- Azure Subscription

## Microsoft Sentinel Requirements

- Lab 01 through Lab 12 Completed

---

## Data Requirements

At Least One Active Data Source

✅ Entra ID

✅ Defender XDR

✅ Azure Activity

✅ Microsoft 365

✅ UEBA Enabled

---

## Required Permissions

- Sentinel Contributor

- Security Administrator

- Detection Engineer

---

# 🚀 Implementation Steps

---

# Step 1 – Open Analytics Workspace

Navigate:

```text
Microsoft Sentinel
↓
Configuration
↓
Analytics
```

Expected Result:

Analytics Workspace Opens.

---

# Step 2 – Review Existing Rules

Review:

✅ Scheduled Rules

✅ Near Real-Time Rules

✅ Fusion Rules

✅ Microsoft Templates

Expected Result:

Analytics Inventory Available.

---

# Step 3 – Create Password Spray Detection

Query:

```kql
SigninLogs
| where ResultType != 0
| summarize Failures=count()
by IPAddress, UserPrincipalName
| where Failures > 15
```

Expected Result:

Detection Logic Created.

---

# Step 4 – Create Privilege Escalation Detection

Query:

```kql
AuditLogs
| where OperationName contains "Add member to role"
```

Expected Result:

Privilege Escalation Detection Created.

---

# Step 5 – Configure Entity Mapping

Map:

✅ User

✅ IP Address

✅ Device

Expected Result:

Enhanced Investigations.

---

# Step 6 – Configure Alert Details

Set:

✅ Severity

✅ Tactics

✅ Techniques

✅ Alert Naming

Expected Result:

Alert Metadata Enriched.

---

# Step 7 – Configure Incident Settings

Enable:

```text
Create Incidents Automatically
```

Expected Result:

Incident Creation Enabled.

---

# Step 8 – Create NRT Rule

Example:

```text
High Risk Sign-In
```

Execution:

```text
Near Real-Time
```

Expected Result:

Immediate Detections Enabled.

---

# Step 9 – Tune Rule Logic

Exclude:

✅ Service Accounts

✅ Approved IPs

✅ Known Exceptions

Expected Result:

False Positives Reduced.

---

# Step 10 – Generate Test Activity

Perform:

✅ Failed Logins

✅ Risky Sign-Ins

✅ Administrative Role Assignments

Expected Result:

Rules Triggered.

---

# Step 11 – Review Alerts

Navigate:

```text
Threat Management
↓
Alerts
```

Expected Result:

Alerts Visible.

---

# Step 12 – Review Incidents

Navigate:

```text
Threat Management
↓
Incidents
```

Expected Result:

Incidents Generated.

---

# 🧪 Hands-On Exercise – Multi-Stage Attack Detection

## Objective

Detect a simulated account compromise scenario.

---

### Exercise Scenario

User Activities:

✅ Multiple Failed Logins

✅ Successful Login

✅ Role Assignment

✅ Administrative Action

Tasks:

✅ Create Detection Query

✅ Enable Entity Mapping

✅ Generate Activity

✅ Review Alert

✅ Review Incident

Expected Result:

Multi-Stage Attack Identified.

---

# 🎨 Advanced Correlation Architecture

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart LR

A["🔐 Failed Login"]

--> B["✅ Successful Login"]

--> C["⚡ Privilege Escalation"]

--> D["🧠 Correlation"]

--> E["🚨 Alert"]

--> F["📂 Incident"]
```

---

# 🎨 Detection Engineering Journey

```mermaid
%%{init: {'theme':'dark'}}%%

journey

title Advanced Detection Lifecycle

section Design

Create Detection Logic : 5: Engineer

Map Entities : 5: Engineer

section Deployment

Deploy Rule : 5: Sentinel

Generate Alerts : 5: Sentinel

section Investigation

Review Incident : 5: Analyst

Validate Threat : 5: Analyst

section Response

Contain Attack : 5: SOC

Close Incident : 5: SOC
```

---

# ✅ Validation

---

## Validation 1

Analytics Rule Created

Expected:

```text
PASS
```

---

## Validation 2

Entity Mapping Enabled

Expected:

```text
PASS
```

---

## Validation 3

Alert Generated

Expected:

```text
PASS
```

---

## Validation 4

Incident Created

Expected:

```text
PASS
```

---

## Validation 5

Detection Logic Validated

Expected:

```text
PASS
```

---

# 📊 Useful Detection Queries

## Password Spray Detection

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

## Azure Resource Deletion

```kql
AzureActivity
| where OperationNameValue contains "Delete"
```

---

## Security Alerts

```kql
SecurityAlert
| limit 100
```

---

# 🛠 Troubleshooting

---

## Issue

Rule Not Triggering

**Possible Cause**

No Matching Activity

**Resolution**

Generate Matching Events

---

## Issue

No Incident Created

**Possible Cause**

Incident Creation Disabled

**Resolution**

Enable Incident Generation

---

## Issue

Entity Mapping Missing

**Possible Cause**

Field Configuration Error

**Resolution**

Review Entity Mapping

---

## Issue

High False Positives

**Possible Cause**

Overly Broad Logic

**Resolution**

Apply Filtering Conditions

---

# 📸 Screenshots

```text
Lab13-01-AnalyticsDashboard.png
Lab13-02-RuleCreation.png
Lab13-03-EntityMapping.png
Lab13-04-NRTRule.png
Lab13-05-AlertGenerated.png
Lab13-06-IncidentCreated.png
```

Store Under:

```text
06-Microsoft-Sentinel
└── Screenshots
```

---

# 🏆 Lessons Learned

✅ Detection Engineering improves SOC maturity

✅ Correlation improves alert quality

✅ Entity Mapping enhances investigations

✅ NRT Rules enable rapid detection

✅ Tuning reduces false positives

✅ MITRE mapping improves visibility

✅ High-fidelity detections improve response effectiveness

---

# 📚 Microsoft Learn References

- https://learn.microsoft.com/azure/sentinel/detect-threats-built-in
- https://learn.microsoft.com/azure/sentinel/scheduled-rules-overview
- https://learn.microsoft.com/azure/sentinel/near-real-time-rules
- https://learn.microsoft.com/azure/sentinel/map-data-fields-to-entities
- https://learn.microsoft.com/azure/sentinel/

---

# ✅ Lab Completion Checklist

- [ ] Analytics Workspace Reviewed
- [ ] Advanced Rule Created
- [ ] Entity Mapping Configured
- [ ] NRT Rule Created
- [ ] Alert Generated
- [ ] Incident Created
- [ ] Hands-On Exercise Completed
- [ ] Validation Completed
- [ ] Screenshots Captured
- [ ] Documentation Updated

---

# 🚀 Next Lab

## Lab 14 – Microsoft Sentinel Automation & Response Engineering Advanced Scenarios

Topics:

✅ Advanced Playbooks

✅ Conditional Automation

✅ Incident Enrichment

✅ Automated Investigations

✅ Advanced Logic Apps

✅ Dynamic Response

✅ SOAR Design Patterns

✅ Security Orchestration Best Practices
