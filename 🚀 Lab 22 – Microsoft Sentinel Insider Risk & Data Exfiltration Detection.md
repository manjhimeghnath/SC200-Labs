# 🚀 Lab 22 – Microsoft Sentinel Insider Risk & Data Exfiltration Detection
## 📤 Detecting Insider Threats, Sensitive Data Theft, and Unauthorized Information Movement

> *"Not every threat comes from the outside. Some of the most damaging incidents involve trusted identities, legitimate access, and sensitive data leaving the organization unnoticed."*

---

# 📋 Executive Summary

This lab focuses on Insider Risk Detection and Data Exfiltration Monitoring using Microsoft Sentinel, Microsoft Defender XDR, UEBA, Microsoft 365 Audit Logs, SharePoint, OneDrive, and Identity Analytics.

You will learn how to detect mass downloads, abnormal file access patterns, SharePoint abuse, OneDrive misuse, USB activity, unusual data transfers, insider threat behavior, and data exfiltration activities through correlation, behavioral analytics, and advanced investigation techniques.

### 🎯 Business Outcomes

✅ Insider Threat Visibility

✅ Data Exfiltration Detection

✅ Sensitive Data Monitoring

✅ Faster Incident Investigation

✅ Improved Risk Management

✅ Enhanced Data Protection Operations

---

# 🎨 Microsoft Sentinel Insider Risk Theme

| Element | Color | Purpose |
|----------|----------|----------|
| 🔵 Microsoft Blue | #0078D4 | Microsoft Security Platform |
| 🟣 Insider Risk Purple | #5C2D91 | Insider Threat Operations |
| 🟢 Trust Green | #107C10 | Authorized User Activity |
| 🟠 Behavioral Risk Orange | #FFB900 | Suspicious User Behavior |
| 🔴 Data Theft Red | #D13438 | Data Exfiltration Activity |
| 🌊 UEBA Cyan | #06B6D4 | Behavioral Correlation |
| ⚫ Dark SOC Background | #0F172A | SOC Theme |
| 🌌 Insider Investigation Workspace | #1E293B | Insider Risk Operations |

---

```text
╔════════════════════════════════════════════════════════════════════╗
║      MICROSOFT SENTINEL INSIDER RISK OPERATIONS                 ║
║                                                                    ║
║      Access → Collect → Transfer → Detect → Investigate          ║
║                                                                    ║
║      Protecting Sensitive Information From Insider Threats       ║
╚════════════════════════════════════════════════════════════════════╝
```

---

# 🌟 Welcome to Insider Risk Detection

Most security controls focus on:

✅ External Threats

✅ Malware

✅ Ransomware

✅ Known Attackers

However, many organizations face risks from:

✅ Trusted Employees

✅ Contractors

✅ Third-Party Users

✅ Privileged Administrators

✅ Compromised Insider Accounts

These users often possess:

```text
Legitimate Access

Legitimate Permissions

Legitimate Credentials
```

Making detection significantly more challenging.

Think of Insider Risk Detection as:

```text
Identifying Malicious Intent
Inside Legitimate Activity
```

---

# 🌍 Real World Business Scenario

A departing employee:

✅ Accesses Sensitive Documents

✅ Downloads Thousands Of Files

✅ Copies Data To External Media

✅ Exports SharePoint Content

✅ Uploads Files To Personal Storage

✅ Deletes Evidence

The activity uses valid credentials.

Traditional security controls may not identify the threat.

Microsoft Sentinel helps identify:

✅ Data Collection

✅ Data Staging

✅ Data Transfers

✅ Behavioral Anomalies

✅ Insider Risk Indicators

---

# 🏗 Insider Risk Detection Architecture

```mermaid
%%{init: {'theme':'dark','themeVariables':{
'primaryColor':'#5C2D91',
'primaryTextColor':'#FFFFFF',
'primaryBorderColor':'#06B6D4',
'lineColor':'#FFB900'
}}}%%

flowchart LR

A["👤 User Activity"]

--> B["📂 File Access"]

--> C["📥 Data Collection"]

--> D["📤 Data Transfer"]

--> E["🧠 UEBA Analytics"]

--> F["🚨 Risk Detection"]

--> G["📂 Investigation"]
```

---

# 📖 Understanding The Architecture

---

## 👤 User Activity

User activities include:

✅ File Downloads

✅ SharePoint Access

✅ OneDrive Activity

✅ Administrative Actions

✅ Device Events

Purpose:

Generate audit telemetry.

---

## 📂 File Access

Sensitive file access events include:

✅ Open

✅ Read

✅ Download

✅ Copy

✅ Delete

Purpose:

Track content interaction.

---

## 📥 Data Collection

Collection activities include:

✅ Mass Downloads

✅ Bulk File Access

✅ Data Aggregation

✅ File Enumeration

Purpose:

Identify staging behavior.

---

## 📤 Data Transfer

Transfers may include:

✅ Cloud Uploads

✅ External Sharing

✅ Email Transfers

✅ USB Transfers

Purpose:

Identify exfiltration attempts.

---

## 🧠 UEBA Analytics

UEBA monitors:

✅ User Behavior

✅ Access Patterns

✅ Device Usage

✅ Risk Changes

Purpose:

Identify anomalies.

---

## 🚨 Risk Detection

Detections identify:

✅ Data Theft

✅ Insider Abuse

✅ Unusual Downloads

✅ Sensitive File Exposure

Purpose:

Generate incidents.

---

## 📂 Investigation

Analysts investigate:

✅ User Timeline

✅ Download Activity

✅ Transfer Activity

✅ Business Context

Purpose:

Determine intent and impact.

---

# 🎨 Insider Threat Lifecycle

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart TD

A["👤 User"]

--> B["📂 Access Sensitive Data"]

--> C["📥 Collection"]

--> D["📤 Transfer"]

--> E["🧠 UEBA Analysis"]

--> F["🚨 Alert"]

--> G["📂 Investigation"]

--> H["🛡 Response"]
```

---

# 🎯 ATT&CK Coverage

This lab focuses on:

✅ Collection

✅ Exfiltration

✅ Impact

---

# 🎯 Lab Name

Microsoft Sentinel Insider Risk & Data Exfiltration Detection

---

# 🚀 Objective

This lab demonstrates advanced insider threat detection and data exfiltration monitoring using Microsoft Sentinel.

After completing this lab, you will be able to:

✅ Detect Mass File Downloads

✅ Detect SharePoint Abuse

✅ Detect OneDrive Abuse

✅ Investigate USB Activity

✅ Detect Data Transfer Anomalies

✅ Utilize UEBA Correlation

✅ Investigate Insider Threats

✅ Build Data Exfiltration Investigations

---

# 💼 Business Requirement

Organizations require:

✅ Data Protection

✅ Insider Threat Detection

✅ Intellectual Property Protection

✅ Regulatory Compliance

✅ Data Monitoring

✅ Security Investigations

Microsoft Sentinel provides these capabilities.

---

# 🔧 Prerequisites

## Azure Requirements

- Azure Subscription

## Microsoft Sentinel Requirements

- Lab 01 through Lab 21 Completed

---

## Data Requirements

✅ Microsoft 365 Audit Logs

✅ SharePoint Logs

✅ OneDrive Logs

✅ Microsoft Defender XDR

✅ UEBA

✅ Microsoft Sentinel

---

## Required Permissions

- Security Administrator

- Sentinel Contributor

- Compliance Administrator

- Security Reader

---

# 🚀 Implementation Steps

---

# Step 1 – Review Microsoft 365 Activity

Navigate:

```text
Microsoft Sentinel
↓
Logs
```

Expected Result:

Microsoft 365 Audit Activity Available.

---

# Step 2 – Review SharePoint Activities

Analyze:

✅ File Access

✅ Downloads

✅ Sharing Actions

✅ Deletions

Expected Result:

SharePoint Operations Visible.

---

# Step 3 – Review OneDrive Activities

Analyze:

✅ Uploads

✅ Downloads

✅ External Sharing

✅ Synchronization Events

Expected Result:

OneDrive Activity Visible.

---

# Step 4 – Detect Mass File Access

Query:

```kql
OfficeActivity
| summarize AccessCount=count()
by UserId
| where AccessCount > 100
```

Expected Result:

High Volume Access Identified.

---

# Step 5 – Detect Large Download Activity

Review:

✅ User

✅ Volume

✅ Time Window

✅ Source Device

Expected Result:

Abnormal Downloads Visible.

---

# Step 6 – Review UEBA Findings

Navigate:

```text
Entity Behavior
```

Review:

✅ Risky Users

✅ Behavioral Changes

✅ Investigation Priority

Expected Result:

Risk Signals Available.

---

# Step 7 – Investigate Data Transfer Activity

Review:

✅ Download Patterns

✅ Sharing Actions

✅ Transfer Destinations

Expected Result:

Transfer Visibility Established.

---

# Step 8 – Review USB Device Activity

Analyze:

✅ Device Usage

✅ Mount Events

✅ File Copy Activity

Expected Result:

USB Activity Identified.

---

# Step 9 – Build User Timeline

Review:

✅ Login Activity

✅ File Access

✅ Downloads

✅ Transfers

✅ Device Usage

Expected Result:

Timeline Completed.

---

# Step 10 – Create Investigation Case

Document:

✅ User

✅ Assets

✅ Data Accessed

✅ Risk Assessment

Expected Result:

Investigation Created.

---

# 🧪 Hands-On Exercise – Insider Data Theft Investigation

## Objective

Investigate a simulated insider data theft scenario.

---

### Exercise Scenario

Activities:

✅ Login To Sensitive Application

✅ Large File Downloads

✅ OneDrive Synchronization

✅ USB Usage

✅ External Sharing Activity

Tasks:

✅ Review User Timeline

✅ Identify Downloads

✅ Analyze Transfers

✅ Correlate UEBA Risk

✅ Create Incident

✅ Perform Containment

Expected Result:

Insider Threat Successfully Investigated.

---

# 🎨 Data Exfiltration Architecture

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart LR

A["📂 Sensitive Files"]

--> B["📥 Collection"]

--> C["📦 Data Staging"]

--> D["📤 Transfer"]

--> E["🧠 UEBA Analysis"]

--> F["🚨 Alert"]

--> G["📂 Investigation"]
```

---

# 🎨 Insider Risk Investigation Journey

```mermaid
%%{init: {'theme':'dark'}}%%

journey

title Insider Risk Investigation Lifecycle

section Access

User Activity : 5: Employee

Sensitive Data Access : 5: Employee

section Collection

Mass Downloads : 5: Sentinel

Transfer Activity : 5: Sentinel

section Analytics

UEBA Correlation : 5: Sentinel

Risk Scoring : 5: Sentinel

section Investigation

Analyze Timeline : 5: Analyst

Review Evidence : 5: Analyst

section Response

Contain Risk : 5: SOC

Close Investigation : 5: SOC
```

---

# ✅ Validation

---

## Validation 1

SharePoint Activity Visible

Expected:

```text
PASS
```

---

## Validation 2

OneDrive Activity Collected

Expected:

```text
PASS
```

---

## Validation 3

Mass Download Detected

Expected:

```text
PASS
```

---

## Validation 4

UEBA Risk Correlated

Expected:

```text
PASS
```

---

## Validation 5

Insider Investigation Completed

Expected:

```text
PASS
```

---

# 📊 Useful Investigation Queries

## File Access Activity

```kql
OfficeActivity
| where Operation contains "File"
```

---

## Mass Downloads

```kql
OfficeActivity
| summarize count() by UserId
```

---

## SharePoint Activities

```kql
OfficeActivity
| where OfficeWorkload == "SharePoint"
```

---

## OneDrive Activities

```kql
OfficeActivity
| where OfficeWorkload == "OneDrive"
```

---

# 🛠 Troubleshooting

---

## Issue

No File Activity Visible

**Possible Cause**

Audit Logging Disabled

**Resolution**

Review Microsoft 365 Audit Configuration

---

## Issue

USB Events Missing

**Possible Cause**

Endpoint Telemetry Not Available

**Resolution**

Review Defender Configuration

---

## Issue

UEBA Findings Missing

**Possible Cause**

Behavioral Analytics Not Enabled

**Resolution**

Review UEBA Configuration

---

## Issue

Download Activity Incomplete

**Possible Cause**

Limited Audit Scope

**Resolution**

Validate Data Source Coverage

---

# 📸 Screenshots

```text
Lab22-01-OfficeActivity.png
Lab22-02-SharePointActivity.png
Lab22-03-OneDriveInvestigation.png
Lab22-04-UEBARiskAnalysis.png
Lab22-05-UserTimeline.png
Lab22-06-InsiderInvestigation.png
```

Store Under:

```text
06-Microsoft-Sentinel
└── Screenshots
```

---

# 🏆 Lessons Learned

✅ Insider threats often use legitimate access

✅ Data collection precedes exfiltration

✅ SharePoint and OneDrive provide valuable evidence

✅ UEBA improves insider threat detection

✅ Timeline analysis accelerates investigations

✅ Data transfer monitoring improves visibility

✅ Early detection reduces data loss impact

---

# 📚 Microsoft Learn References

- https://learn.microsoft.com/azure/sentinel/
- https://learn.microsoft.com/azure/sentinel/identify-threats-with-entity-behavior-analytics
- https://learn.microsoft.com/microsoft-365/compliance/insider-risk-management
- https://learn.microsoft.com/microsoft-365/compliance/audit-solutions-overview
- https://learn.microsoft.com/defender-xdr/

---

# ✅ Lab Completion Checklist

- [ ] Microsoft 365 Activity Reviewed
- [ ] SharePoint Activity Investigated
- [ ] OneDrive Activity Investigated
- [ ] Mass Download Detection Completed
- [ ] USB Activity Reviewed
- [ ] UEBA Correlation Performed
- [ ] Hands-On Exercise Completed
- [ ] Validation Completed
- [ ] Screenshots Captured
- [ ] Documentation Updated

---

# 🚀 Next Lab

## Lab 23 – Microsoft Sentinel Advanced Threat Simulation & Purple Team Validation

Topics:

✅ ATT&CK Technique Simulation

✅ Detection Validation

✅ Threat Emulation

✅ Purple Team Operations

✅ Attack Replay Analysis

✅ Coverage Verification

✅ Detection Gap Analysis

✅ Continuous Improvement Program
