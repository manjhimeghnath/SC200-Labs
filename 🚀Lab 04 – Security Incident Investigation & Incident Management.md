# 🚀 Lab 04 – Security Incident Investigation & Incident Management
## 🔍 Transforming Security Alerts Into Actionable Incident Response

> *"Detection identifies the threat. Investigation reveals the story. Incident Management orchestrates the response."*

---

# 📋 Executive Summary

This lab focuses on the operational core of every Security Operations Center (SOC): Incident Investigation and Incident Management.

You will learn how Microsoft Sentinel converts alerts into incidents, correlate evidence, analyze attack timelines, investigate entities, leverage investigation graphs, apply MITRE ATT&CK mappings, document findings, and drive security response actions.

### 🎯 Business Outcomes

✅ Faster Threat Investigation

✅ Reduced Mean Time To Respond (MTTR)

✅ Improved Security Visibility

✅ Enhanced Incident Correlation

✅ Better Analyst Productivity

✅ Structured Security Operations

---

# 🎨 Microsoft Sentinel Incident Management Theme

| Element | Color | Purpose |
|----------|----------|----------|
| 🔵 Microsoft Blue | #0078D4 | Microsoft Security Platform |
| 🟣 Investigation Purple | #5C2D91 | Incident Management |
| 🟢 Response Green | #107C10 | Successful Resolution |
| 🟠 Investigation Orange | #FFB900 | Analyst Activities |
| 🔴 High Severity Red | #D13438 | Active Threats |
| 🌊 Intelligence Cyan | #06B6D4 | Correlation & Analysis |
| ⚫ Dark SOC Background | #0F172A | SOC Theme |
| 🌌 Investigation Workspace | #1E293B | Investigation Platform |

---

```text
╔════════════════════════════════════════════════════════════════════╗
║         MICROSOFT SENTINEL INCIDENT MANAGEMENT & SOC             ║
║                                                                    ║
║      Detect → Investigate → Correlate → Respond → Recover         ║
║                                                                    ║
║       Turning Security Events Into Actionable Intelligence        ║
╚════════════════════════════════════════════════════════════════════╝
```

---

# 🌟 Welcome to Security Incident Investigation

Security Operations Centers receive thousands of alerts daily.

Examples:

✅ Failed Logins

✅ Malware Detections

✅ Risky Sign-Ins

✅ Privileged Access Events

✅ Suspicious Network Activity

Most alerts alone do not tell a complete story.

Incident Investigation connects:

```text
People
Devices
Applications
IP Addresses
Alerts
Threat Intelligence
```

into a unified security narrative.

Think of Incident Investigation as:

```text
Digital Forensics
For Modern Security Operations
```

---

# 🌍 Real World Business Scenario

An employee account experiences:

✅ Multiple Failed Logins

✅ Successful Login

✅ MFA Changes

✅ Privileged Role Assignment

✅ Abnormal Resource Access

Individually these events might appear legitimate.

Combined they indicate:

```text
Potential Account Compromise
```

Microsoft Sentinel automatically correlates these alerts into a unified incident for investigation.

---

# 🏗 Security Incident Investigation Architecture

```mermaid
%%{init: {'theme':'dark','themeVariables':{
'primaryColor':'#5C2D91',
'primaryTextColor':'#FFFFFF',
'primaryBorderColor':'#06B6D4',
'lineColor':'#FFB900'
}}}%%

flowchart LR

A["📥 Security Events"]

--> B["🚨 Security Alerts"]

--> C["📂 Security Incident"]

--> D["🔍 Investigation Graph"]

--> E["🧠 Evidence Correlation"]

--> F["👨‍💻 Analyst Investigation"]

--> G["🛡 Response Actions"]
```

---

# 📖 Understanding The Architecture

---

## 📥 Security Events

Events originate from:

✅ Microsoft Entra ID

✅ Microsoft Defender

✅ Microsoft 365

✅ Azure Resources

✅ Endpoints

✅ Network Devices

Purpose:

Generate security telemetry.

---

## 🚨 Security Alerts

Alerts represent detections.

Examples:

✅ Impossible Travel

✅ Malware Detection

✅ Password Spray

✅ Privilege Escalation

Purpose:

Notify analysts of suspicious behavior.

---

## 📂 Security Incident

Multiple alerts are grouped into incidents.

Benefits:

✅ Reduce Alert Fatigue

✅ Improve Context

✅ Enable Correlation

✅ Streamline Investigations

---

## 🔍 Investigation Graph

Investigation Graph provides visual relationships between:

✅ Users

✅ Devices

✅ IP Addresses

✅ Applications

✅ Alerts

Purpose:

Accelerate threat analysis.

---

## 🧠 Evidence Correlation

Sentinel automatically correlates:

- Authentication Events
- Endpoint Activity
- Threat Intelligence
- Network Activity

Purpose:

Identify the full attack chain.

---

## 👨‍💻 Analyst Investigation

Security analysts review:

✅ Entities

✅ Timeline

✅ Alert Context

✅ Related Evidence

✅ MITRE ATT&CK Mapping

---

## 🛡 Response Actions

Response actions may include:

✅ Isolate Device

✅ Disable User

✅ Revoke Sessions

✅ Password Reset

✅ Trigger Playbooks

---

# 🎨 Security Investigation Lifecycle

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart TD

A["🚨 Alert"]

--> B["📂 Incident"]

--> C["🔍 Investigation"]

--> D["🧠 Correlation"]

--> E["🎯 Threat Confirmation"]

--> F["🛡 Response"]

--> G["✅ Resolution"]
```

---

# 🎯 Lab Name

Security Incident Investigation & Incident Management

---

# 🚀 Objective

This lab demonstrates how to investigate and manage security incidents using Microsoft Sentinel.

After completing this lab, you will be able to:

✅ Investigate Incidents

✅ Analyze Entities

✅ Use Investigation Graphs

✅ Correlate Evidence

✅ Review MITRE ATT&CK Mapping

✅ Apply Incident Classification

✅ Document Findings

✅ Execute Incident Response Actions

---

# 💼 Business Requirement

Organizations require:

✅ Centralized Incident Handling

✅ Faster Threat Investigations

✅ Reduced Response Times

✅ Security Evidence Correlation

✅ Repeatable Response Processes

✅ Compliance Reporting

Incident Management provides structured security operations.

---

# 🔧 Prerequisites

## Azure Requirements

- Azure Subscription

## Microsoft Sentinel Requirements

- Lab 01 Completed
- Lab 02 Completed
- Lab 03 Completed

## Data Requirements

At Least One Active Data Source

✅ Entra ID

✅ Defender XDR

✅ Azure Activity

---

## Required Permissions

- Security Operator
- Security Administrator
- Sentinel Contributor

---

# 🚀 Implementation Steps

---

# Step 1 – Open Incident Queue

Navigate:

```text
Microsoft Sentinel
↓
Threat Management
↓
Incidents
```

Expected Result:

Incident Queue Opens.

---

# Step 2 – Review Active Incidents

Observe:

✅ Severity

✅ Status

✅ Owner

✅ Alerts

✅ Created Time

Expected Result:

Incident Listing Visible.

---

# Step 3 – Open Incident Details

Select:

```text
High Severity Incident
```

Review:

✅ Summary

✅ Entities

✅ Alerts

✅ Timeline

Expected Result:

Incident Overview Opens.

---

# Step 4 – Review Related Alerts

Navigate:

```text
Incident
↓
Alerts
```

Review:

✅ Alert Name

✅ Detection Rule

✅ Severity

✅ Source

Expected Result:

Associated Alerts Visible.

---

# Step 5 – Review Entities

Navigate:

```text
Incident
↓
Entities
```

Review:

✅ Users

✅ Devices

✅ IP Addresses

✅ Applications

Expected Result:

Entities Identified.

---

# Step 6 – Open Investigation Graph

Click:

```text
Investigate
```

Expected Result:

Investigation Graph Displays Relationships.

---

# Step 7 – Analyze Relationships

Review Connections Between:

✅ User

✅ Device

✅ IP

✅ Alerts

✅ Applications

Expected Result:

Attack Path Becomes Visible.

---

# Step 8 – Review Timeline

Navigate:

```text
Timeline
```

Review:

✅ Sign-In Activity

✅ Endpoint Activity

✅ Privileged Actions

✅ Administrative Events

Expected Result:

Chronological Attack Sequence Visible.

---

# Step 9 – Review MITRE ATT&CK Mapping

Review:

✅ Initial Access

✅ Persistence

✅ Credential Access

✅ Lateral Movement

✅ Exfiltration

Expected Result:

Mapped Attack Techniques Visible.

---

# Step 10 – Classify Incident

Options:

```text
True Positive

False Positive

Benign Positive

Informational
```

Expected Result:

Incident Classification Assigned.

---

# Step 11 – Document Findings

Add Notes:

✅ Observations

✅ Investigation Results

✅ Recommended Actions

Expected Result:

Investigation Notes Saved.

---

# Step 12 – Execute Response Actions

Examples:

✅ Disable User

✅ Isolate Endpoint

✅ Revoke Sessions

✅ Trigger Playbook

Expected Result:

Response Actions Completed.

---

# Step 13 – Close Incident

Update:

```text
Status:
Closed
```

Select:

```text
Classification
```

Expected Result:

Incident Closed Successfully.

---

# 🎨 Incident Investigation Architecture

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart LR

A["🚨 Security Alert"]

--> B["📂 Security Incident"]

--> C["🔍 Investigation Graph"]

--> D["👤 User"]

--> E["💻 Device"]

--> F["🌐 IP Address"]

--> G["🧠 Analysis"]
```

---

# 🎨 Security Analyst Investigation Journey

```mermaid
%%{init: {'theme':'dark'}}%%

journey

title Security Incident Investigation Lifecycle

section Detection

Alert Generated : 5: Sentinel

Incident Created : 5: Sentinel

section Investigation

Review Evidence : 5: Analyst

Analyze Entities : 5: Analyst

Review Timeline : 5: Analyst

section Validation

Confirm Threat : 5: Analyst

Classify Incident : 4: Analyst

section Response

Contain Threat : 5: SOC

Close Incident : 5: SOC
```

---

# ✅ Validation

---

## Validation 1

Incident Opens Successfully

Expected:

```text
PASS
```

---

## Validation 2

Related Alerts Visible

Expected:

```text
PASS
```

---

## Validation 3

Investigation Graph Available

Expected:

```text
PASS
```

---

## Validation 4

Entities Correlated

Expected:

```text
PASS
```

---

## Validation 5

Incident Closed Successfully

Expected:

```text
PASS
```

---

# 📊 Useful Investigation Queries

## Review Sign-In Activity

```kql
SigninLogs
| sort by TimeGenerated desc
```

---

## Review User Activity

```kql
AuditLogs
| limit 100
```

---

## Review Security Alerts

```kql
SecurityAlert
| limit 100
```

---

## Review User Risk Events

```kql
RiskyUsers
```

---

# 🛠 Troubleshooting

---

## Issue

No Investigation Graph Visible

**Possible Cause**

Missing Entity Mapping

**Resolution**

Review Analytics Rule Entity Configuration

---

## Issue

No Related Alerts

**Possible Cause**

Alert Correlation Not Triggered

**Resolution**

Review Incident Logic

---

## Issue

Missing Timeline Data

**Possible Cause**

Insufficient Log Collection

**Resolution**

Review Data Connectors

---

## Issue

Entities Not Displayed

**Possible Cause**

Data Source Limitations

**Resolution**

Review Underlying Detection Configuration

---

# 📸 Screenshots

```text
Lab04-01-IncidentQueue.png
Lab04-02-IncidentDetails.png
Lab04-03-RelatedAlerts.png
Lab04-04-Entities.png
Lab04-05-InvestigationGraph.png
Lab04-06-IncidentClosure.png
```

Store Under:

```text
06-Microsoft-Sentinel
└── Screenshots
```

---

# 🏆 Lessons Learned

✅ Incidents provide centralized investigation workflows

✅ Investigation Graphs accelerate threat analysis

✅ Evidence correlation improves security visibility

✅ Incident timelines reveal attack progression

✅ Entity mapping improves investigations

✅ MITRE ATT&CK provides attacker context

✅ Structured incident handling improves SOC efficiency

---

# 📚 Microsoft Learn References

Microsoft Sentinel provides incident management, investigation experiences, entity correlation, and investigation graphs to accelerate security operations and response workflows.

- https://learn.microsoft.com/azure/sentinel/investigate-incidents
- https://learn.microsoft.com/azure/sentinel/investigate-cases
- https://learn.microsoft.com/azure/sentinel/entities-reference
- https://learn.microsoft.com/azure/sentinel/
- https://learn.microsoft.com/training/paths/sc-200-create-detections-perform-investigations-azure-sentinel/

---

# ✅ Lab Completion Checklist

- [ ] Incident Queue Reviewed
- [ ] Incident Opened
- [ ] Alerts Reviewed
- [ ] Entities Analyzed
- [ ] Investigation Graph Used
- [ ] Timeline Reviewed
- [ ] MITRE ATT&CK Mapping Reviewed
- [ ] Incident Classified
- [ ] Incident Closed
- [ ] Screenshots Captured

---

# 🚀 Next Lab

## Lab 05 – Automation Rules & SOC Workflow Optimization

Topics:

✅ Automation Rules

✅ Incident Assignment

✅ Auto Classification

✅ Incident Tagging

✅ Escalation Logic

✅ Alert Suppression

✅ Operational Efficiency

✅ Automated Security Workflows
