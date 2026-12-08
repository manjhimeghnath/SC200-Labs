# 🚀 Lab 03 – Analytics Rules & Threat Detection Engineering
## 🚨 Transforming Security Telemetry into Actionable Threat Detections

> *"Logs by themselves have little value. Analytics transforms raw telemetry into security intelligence, detections, alerts, and incidents."*

---

# 📋 Executive Summary

This lab focuses on the heart of Microsoft Sentinel: Analytics Rules.

You will configure detection logic, create analytics rules, understand alert generation, implement incident creation, map entities, enrich security alerts, and transform log data into actionable threat detections.

### 🎯 Business Outcomes

✅ Automated Threat Detection

✅ Reduced Attacker Dwell Time

✅ Faster Security Response

✅ Improved Detection Coverage

✅ Alert Enrichment

✅ Security Operations Scalability

---

# 🎨 Microsoft Sentinel Detection Engineering Theme

| Element | Color | Purpose |
|----------|----------|----------|
| 🔵 Microsoft Blue | #0078D4 | Microsoft Security Platform |
| 🟣 Sentinel Purple | #5C2D91 | Analytics Engine |
| 🟢 Detection Success Green | #107C10 | Successful Detection |
| 🟠 Investigation Orange | #FFB900 | Alert Triage |
| 🔴 Threat Detection Red | #D13438 | Security Threats |
| 🌊 Analytics Cyan | #06B6D4 | KQL & Correlation |
| ⚫ Dark SOC Background | #0F172A | SOC Theme |
| 🌌 Detection Workspace | #1E293B | Analytics Operations |

---

```text
╔════════════════════════════════════════════════════════════════════╗
║          MICROSOFT SENTINEL DETECTION ENGINEERING                ║
║                                                                    ║
║       Collect → Analyze → Detect → Alert → Respond                ║
║                                                                    ║
║        Transforming Logs Into Security Intelligence               ║
╚════════════════════════════════════════════════════════════════════╝
```

---

# 🌟 Welcome to Detection Engineering

Organizations collect millions of events every day.

Examples:

✅ User Sign-Ins

✅ Endpoint Activity

✅ Network Traffic

✅ Application Logs

✅ Administrative Actions

Millions of records cannot be manually reviewed.

Detection Engineering solves this challenge.

Microsoft Sentinel Analytics Rules continuously analyze incoming telemetry and identify:

✅ Threats

✅ Suspicious Behavior

✅ Attacks

✅ Anomalies

✅ Insider Risks

Think of Analytics Rules as:

```text
Security Intelligence Logic
Running 24x7
Watching Your Environment
```

---

# 🌍 Real World Business Scenario

A user account generates:

- 25 Failed Logins
- Successful Authentication
- MFA Modification
- Privileged Role Assignment

Individually these events seem normal.

Together they indicate:

```text
Potential Account Compromise
```

Microsoft Sentinel Analytics Rules correlate these events and generate a security incident automatically.

---

# 🏗 Analytics & Detection Architecture

```mermaid
%%{init: {'theme':'dark','themeVariables':{
'primaryColor':'#5C2D91',
'primaryTextColor':'#FFFFFF',
'primaryBorderColor':'#06B6D4',
'lineColor':'#FFB900'
}}}%%

flowchart LR

A["📥 Security Logs"]

--> B["💻 KQL Analytics Rules"]

--> C["⚖ Detection Logic"]

--> D["🚨 Security Alert"]

--> E["📂 Security Incident"]

--> F["👨‍💻 Analyst Investigation"]

--> G["🛡 Security Response"]
```

---

# 📖 Understanding The Architecture

---

## 📥 Security Logs

Logs are collected from:

✅ Microsoft Entra ID

✅ Defender XDR

✅ Azure Activity

✅ Microsoft 365

✅ Third-Party Sources

Purpose:

Provide security telemetry.

---

## 💻 KQL Analytics Rules

Analytics Rules use:

```text
Kusto Query Language (KQL)
```

To evaluate:

- Authentication Events
- Endpoint Activity
- Administrative Actions
- Network Traffic

Purpose:

Identify suspicious behavior.

---

## ⚖ Detection Logic

The detection engine continuously asks:

```text
Did suspicious behavior occur?

Did an attack pattern emerge?

Did indicators match known threats?
```

If YES:

```text
Generate Alert
```

---

## 🚨 Security Alert

An alert represents a detection.

Examples:

✅ Multiple Failed Logins

✅ Impossible Travel

✅ Privilege Escalation

✅ Malware Activity

---

## 📂 Security Incident

Sentinel correlates alerts into incidents.

Benefits:

✅ Context

✅ Reduced Alert Fatigue

✅ Better Visibility

✅ Faster Investigation

---

## 👨‍💻 Analyst Investigation

Analysts investigate:

✅ Users

✅ Devices

✅ IP Addresses

✅ Timeline Events

✅ Related Alerts

---

## 🛡 Security Response

Actions may include:

✅ User Disablement

✅ Device Isolation

✅ Password Reset

✅ Playbook Execution

---

# 🎨 Detection Lifecycle

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart TD

A["📡 Data Ingestion"]

--> B["💻 KQL Query"]

--> C["⚖ Analytics Rule"]

--> D["🚨 Alert"]

--> E["📂 Incident"]

--> F["🔍 Investigation"]

--> G["🛡 Response"]
```

---

# 🎯 Lab Name

Analytics Rules & Threat Detection Engineering

---

# 🚀 Objective

This lab demonstrates how to create and manage Analytics Rules in Microsoft Sentinel.

After completing this lab, you will be able to:

✅ Understand Detection Engineering

✅ Create Analytics Rules

✅ Configure Scheduled Rules

✅ Configure Near Real-Time Rules

✅ Enable Incident Creation

✅ Configure Entity Mapping

✅ Configure Alert Enrichment

✅ Test and Validate Detections

---

# 💼 Business Requirement

Organizations need:

✅ Automated Detection

✅ Scalable Monitoring

✅ Threat Visibility

✅ Alert Prioritization

✅ Attack Detection

✅ Reduced Manual Analysis

Analytics Rules provide these capabilities.

---

# 🔧 Prerequisites

## Azure Requirements

- Azure Subscription

## Microsoft Sentinel Requirements

- Lab 01 Completed
- Lab 02 Completed

## Data Requirements

At Least One Connected Data Source:

✅ Entra ID

✅ Defender XDR

✅ Azure Activity

---

## Required Permissions

- Security Administrator
- Sentinel Contributor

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

Analytics Dashboard Opens.

---

# Step 2 – Review Analytics Templates

Select:

```text
Rule Templates
```

Review built-in templates.

Examples:

✅ Password Spray

✅ Impossible Travel

✅ Privilege Escalation

✅ MFA Manipulation

Expected Result:

Template Library Visible.

---

# Step 3 – Create New Analytics Rule

Select:

```text
Create Rule
```

Choose:

```text
Scheduled Rule
```

Expected Result:

Rule Wizard Opens.

---

# Step 4 – Configure General Settings

Example:

```text
Rule Name:
Multiple Failed Sign-ins

Severity:
Medium

Description:
Detect excessive login failures.
```

Expected Result:

Rule Details Defined.

---

# Step 5 – Configure KQL Query

Example:

```kql
SigninLogs
| where ResultType != 0
| summarize FailedAttempts=count()
    by UserPrincipalName, IPAddress
| where FailedAttempts > 10
```

Expected Result:

Detection Logic Defined.

---

# Step 6 – Configure Query Scheduling

Example:

```text
Run Every:
5 Minutes

Lookup Period:
5 Minutes
```

Expected Result:

Rule Scheduling Configured.

---

# Step 7 – Configure Entity Mapping

Map:

```text
UserPrincipalName → Account

IPAddress → IP Address
```

Expected Result:

Investigation Context Enhanced.

---

# Step 8 – Configure Incident Creation

Enable:

```text
Create Incidents From Alerts
```

Expected Result:

Alert-to-Incident Conversion Enabled.

---

# Step 9 – Configure Alert Details

Define:

✅ Alert Name

✅ Severity

✅ Tactics

✅ Techniques

Expected Result:

Alert Enrichment Complete.

---

# Step 10 – Save Analytics Rule

Click:

```text
Create
```

Expected Result:

Rule Activated.

---

# Step 11 – Generate Test Events

Perform:

✅ Failed Logins

✅ Role Assignments

✅ Administrative Activities

Expected Result:

Detection Triggered.

---

# Step 12 – Review Generated Alerts

Navigate:

```text
Threat Management
↓
Alerts
```

Expected Result:

Alert Appears.

---

# Step 13 – Review Generated Incident

Navigate:

```text
Threat Management
↓
Incidents
```

Expected Result:

Incident Created.

---

# 🎨 Analytics Rule Architecture

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart LR

A["📡 Sign-In Logs"]

--> B["💻 Analytics Rule"]

--> C["⚖ Correlation Logic"]

--> D["🚨 Alert"]

--> E["📂 Incident"]

--> F["🔍 Investigation"]
```

---

# 🎨 Threat Detection Journey

```mermaid
%%{init: {'theme':'dark'}}%%

journey

title Security Detection Lifecycle

section Data

Logs Collected : 5: Sentinel

section Analytics

KQL Query Runs : 5: Engine

Activity Evaluated : 5: Engine

section Detection

Alert Generated : 5: Sentinel

Incident Created : 5: Sentinel

section Investigation

Analyst Reviews : 5: Analyst

Threat Confirmed : 4: Analyst

section Response

Containment : 5: SOC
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

KQL Query Valid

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

Entities Properly Mapped

Expected:

```text
PASS
```

---

# 📊 Useful Detection Queries

## Failed Login Detection

```kql
SigninLogs
| where ResultType != 0
```

---

## Role Assignment Detection

```kql
AuditLogs
| where OperationName contains "Add member to role"
```

---

## Azure Resource Deletion Detection

```kql
AzureActivity
| where OperationNameValue contains "Delete"
```

---

## Security Alerts

```kql
SecurityAlert
| limit 50
```

---

# 🛠 Troubleshooting

---

## Issue

No Alerts Generated

**Possible Cause**

No Matching Activity

**Resolution**

Generate Data Matching Rule Logic

---

## Issue

Incident Not Created

**Possible Cause**

Incident Creation Disabled

**Resolution**

Enable Incident Creation

---

## Issue

Entity Mapping Missing

**Possible Cause**

Entity Fields Not Mapped

**Resolution**

Review Entity Configuration

---

## Issue

Rule Validation Fails

**Possible Cause**

KQL Syntax Error

**Resolution**

Validate Query Syntax

---

# 📸 Screenshots

```text
Lab03-01-AnalyticsDashboard.png
Lab03-02-RuleTemplates.png
Lab03-03-RuleWizard.png
Lab03-04-KQLQuery.png
Lab03-05-AlertGenerated.png
Lab03-06-IncidentCreated.png
```

Store Under:

```text
06-Microsoft-Sentinel
└── Screenshots
```

---

# 🏆 Lessons Learned

✅ Detection Engineering is the core of Sentinel

✅ Analytics Rules transform logs into detections

✅ KQL powers threat identification

✅ Entity Mapping improves investigations

✅ Alert enrichment improves triage efficiency

✅ Incident generation streamlines SOC operations

✅ Detection quality directly impacts security outcomes

---

# 📚 Microsoft Learn References

Microsoft Sentinel Analytics uses KQL-based rules and templates to identify suspicious activity, generate alerts, create incidents, and support security operations workflows.

- https://learn.microsoft.com/azure/sentinel/detect-threats-built-in
- https://learn.microsoft.com/azure/sentinel/scheduled-rules-overview
- https://learn.microsoft.com/azure/sentinel/near-real-time-rules
- https://learn.microsoft.com/azure/sentinel/map-data-fields-to-entities
- https://learn.microsoft.com/azure/sentinel/

---

# ✅ Lab Completion Checklist

- [ ] Analytics Workspace Opened
- [ ] Rule Template Reviewed
- [ ] Analytics Rule Created
- [ ] KQL Query Tested
- [ ] Entity Mapping Configured
- [ ] Alert Generated
- [ ] Incident Created
- [ ] Validation Completed
- [ ] Screenshots Captured
- [ ] Lessons Learned Recorded

---

# 🚀 Next Lab

## Lab 04 – Security Incident Investigation & Incident Management

Topics:

✅ Incident Queue

✅ Incident Triage

✅ Entity Analysis

✅ Investigation Graph

✅ Evidence Correlation

✅ MITRE ATT&CK Mapping

✅ Threat Analysis

✅ Incident Response Workflow
