# 🚀 Lab 11 – User & Entity Behavior Analytics (UEBA)
## 🧠 Detecting Insider Threats and Advanced Attacks Through Behavioral Analytics

> *"Modern attackers often use legitimate credentials. UEBA identifies threats not by what users do, but by how their behavior differs from what is normal."*

---

# 📋 Executive Summary

This lab focuses on Microsoft Sentinel User & Entity Behavior Analytics (UEBA), a powerful capability that uses behavioral modeling, machine learning, risk scoring, and entity correlation to identify suspicious activities that traditional detections may miss.

You will learn how UEBA builds behavioral baselines, identifies anomalies, calculates risk scores, correlates entity relationships, and enhances incident investigations through contextual intelligence.

### 🎯 Business Outcomes

✅ Insider Threat Detection

✅ Risk-Based Investigations

✅ Reduced False Positives

✅ Improved Threat Visibility

✅ Enhanced Incident Prioritization

✅ Advanced Security Analytics

---

# 🎨 Microsoft Sentinel UEBA Theme

| Element | Color | Purpose |
|----------|----------|----------|
| 🔵 Microsoft Blue | #0078D4 | Microsoft Security Platform |
| 🟣 UEBA Purple | #5C2D91 | Behavioral Analytics |
| 🟢 Trust Green | #107C10 | Normal Behavioral Baselines |
| 🟠 Risk Orange | #FFB900 | Anomalous Activities |
| 🔴 High-Risk Red | #D13438 | Threat Indicators |
| 🌊 Analytics Cyan | #06B6D4 | Risk Correlation |
| ⚫ Dark SOC Background | #0F172A | SOC Theme |
| 🌌 Behavioral Workspace | #1E293B | UEBA Investigations |

---

```text
╔════════════════════════════════════════════════════════════════════╗
║         MICROSOFT SENTINEL USER & ENTITY BEHAVIOR ANALYTICS      ║
║                                                                    ║
║       Observe → Baseline → Detect → Correlate → Respond          ║
║                                                                    ║
║         Identifying Threats Hidden Behind Legitimate Use         ║
╚════════════════════════════════════════════════════════════════════╝
```

---

# 🌟 Welcome to UEBA

Traditional detection systems focus on:

✅ Known Threats

✅ Known Indicators

✅ Known Patterns

However, sophisticated attackers often:

✅ Use Stolen Credentials

✅ Use Legitimate Accounts

✅ Avoid Malware

✅ Blend Into Normal Operations

As a result:

```text
No Signature
No Indicator
No Traditional Detection
```

UEBA solves this challenge by understanding:

```text
What Is Normal

And

What Is Abnormal
```

Think of UEBA as:

```text
Behavioral Intelligence
For Modern Security Operations
```

---

# 🌍 Real World Business Scenario

A user typically:

✅ Logs In From Bengaluru

✅ Works During Business Hours

✅ Accesses Finance Applications

✅ Downloads Small Volumes Of Data

Suddenly the same user:

✅ Logs In From Multiple Countries

✅ Accesses Sensitive Repositories

✅ Downloads Large Volumes Of Data

✅ Performs Administrative Actions

No malware exists.

No IOC exists.

Yet UEBA identifies:

```text
Anomalous User Behavior
```

---

# 🏗 UEBA Architecture

```mermaid
%%{init: {'theme':'dark','themeVariables':{
'primaryColor':'#5C2D91',
'primaryTextColor':'#FFFFFF',
'primaryBorderColor':'#06B6D4',
'lineColor':'#FFB900'
}}}%%

flowchart LR

A["📥 Security Telemetry"]

--> B["👤 User Baselines"]

--> C["🧠 Behavioral Analytics"]

--> D["⚖ Risk Scoring"]

--> E["🚨 Anomaly Detection"]

--> F["📂 Investigations"]

--> G["🛡 Security Response"]
```

---

# 📖 Understanding The Architecture

---

## 📥 Security Telemetry

UEBA consumes data from:

✅ Microsoft Entra ID

✅ Microsoft Defender

✅ Azure Activity

✅ Microsoft 365

✅ Endpoint Activity

✅ Security Incidents

Purpose:

Provide behavioral telemetry.

---

## 👤 User Baselines

Microsoft Sentinel analyzes:

✅ Login Frequency

✅ Login Locations

✅ Device Usage

✅ Application Access

✅ Administrative Activities

Purpose:

Establish normal behavior.

---

## 🧠 Behavioral Analytics

Machine learning continuously evaluates:

✅ User Patterns

✅ Device Activities

✅ Entity Relationships

✅ Historical Trends

Purpose:

Identify abnormal behavior.

---

## ⚖ Risk Scoring

Sentinel assigns risk scores based on:

✅ Severity

✅ Context

✅ Behavioral Deviations

✅ Existing Incidents

Purpose:

Prioritize investigations.

---

## 🚨 Anomaly Detection

Detects activities such as:

✅ Impossible Travel

✅ Unusual Resource Access

✅ Abnormal Data Downloads

✅ Administrative Anomalies

Purpose:

Identify hidden threats.

---

## 📂 Investigation

Security analysts investigate:

✅ Risky Users

✅ Risky Devices

✅ Entity Relationships

✅ Historical Activities

Purpose:

Validate threats.

---

## 🛡 Security Response

Response actions may include:

✅ User Suspension

✅ Password Resets

✅ Device Isolation

✅ Additional Monitoring

Purpose:

Contain risk.

---

# 🎨 UEBA Lifecycle

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart TD

A["📥 Collect Telemetry"]

--> B["👤 Build Baseline"]

--> C["🧠 Behavior Analysis"]

--> D["⚖ Risk Scoring"]

--> E["🚨 Detect Anomaly"]

--> F["📂 Investigation"]

--> G["🛡 Response"]
```

---

# 🎯 Lab Name

User & Entity Behavior Analytics (UEBA)

---

# 🚀 Objective

This lab demonstrates how to use Microsoft Sentinel UEBA to identify anomalous user and entity behavior.

After completing this lab, you will be able to:

✅ Understand UEBA Concepts

✅ Investigate Risky Users

✅ Investigate Risky Entities

✅ Review User Behavior Profiles

✅ Analyze Risk Scores

✅ Detect Anomalies

✅ Prioritize Incidents

✅ Perform Risk-Based Investigations

---

# 💼 Business Requirement

Organizations require:

✅ Insider Threat Detection

✅ Account Compromise Detection

✅ User Risk Visibility

✅ Entity Correlation

✅ Improved Investigations

✅ Advanced Threat Analytics

UEBA provides these capabilities.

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
- Lab 07 Completed
- Lab 08 Completed
- Lab 09 Completed
- Lab 10 Completed

---

## Data Requirements

At Least One Active Data Source

✅ Microsoft Entra ID

✅ Microsoft Defender XDR

✅ Azure Activity

✅ Microsoft 365

---

## Required Permissions

- Sentinel Contributor
- Security Reader
- Security Administrator

---

# 🚀 Implementation Steps

---

# Step 1 – Open Entity Behavior Workspace

Navigate:

```text
Microsoft Sentinel
↓
Threat Management
↓
Entity Behavior
```

Expected Result:

Entity Behavior Dashboard Opens.

---

# Step 2 – Review Risky Users

Review:

✅ User Risk Scores

✅ Behavioral Anomalies

✅ Sign-In Risks

✅ Activity Trends

Expected Result:

Risk Entities Visible.

---

# Step 3 – Investigate User Profile

Select:

```text
High Risk User
```

Review:

✅ Historical Behavior

✅ Geographic Activity

✅ Associated Alerts

✅ Risk Events

Expected Result:

User Behavior Profile Available.

---

# Step 4 – Analyze Baseline Behavior

Review:

✅ Typical Login Location

✅ Normal Working Hours

✅ Device Usage

✅ Resource Access

Expected Result:

Normal Behavior Established.

---

# Step 5 – Review Anomalies

Examples:

✅ Impossible Travel

✅ New Device Usage

✅ Privileged Access Changes

✅ Unusual Data Access

Expected Result:

Behavior Deviations Identified.

---

# Step 6 – Review Entity Timeline

Analyze:

✅ Authentication Events

✅ Administrative Actions

✅ Application Access

✅ Security Alerts

Expected Result:

Behavior Timeline Available.

---

# Step 7 – Review Risk Score

Analyze:

✅ Score

✅ Contributing Factors

✅ Severity

✅ Related Incidents

Expected Result:

Risk Context Available.

---

# Step 8 – Correlate User And Device

Review:

✅ User

✅ Device

✅ IP Address

✅ Application Access

Expected Result:

Entity Relationships Visible.

---

# Step 9 – Investigate High Risk Entity

Review:

✅ Alert Context

✅ Behavior Changes

✅ Historical Activity

✅ Risk Exposure

Expected Result:

Threat Assessment Complete.

---

# 🧪 Hands-On Exercise – Investigate A Risky User

## Objective

Perform a risk-based investigation using UEBA.

---

### Exercise Scenario

A user account shows:

✅ Multiple Locations

✅ Risky Sign-Ins

✅ New Device Activity

✅ Administrative Actions

Tasks:

✅ Open User Profile

✅ Review Risk Score

✅ Review Timeline

✅ Analyze Behavioral Deviations

✅ Document Findings

Expected Result:

Risk-Based Investigation Completed.

---

# 🎨 UEBA Risk Analysis Architecture

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart LR

A["👤 User"]

--> B["📊 Behavioral Baseline"]

--> C["🧠 UEBA Analytics"]

--> D["⚖ Risk Score"]

--> E["🚨 Risk Alert"]

--> F["📂 Investigation"]
```

---

# 🎨 Behavioral Investigation Journey

```mermaid
%%{init: {'theme':'dark'}}%%

journey

title UEBA Investigation Lifecycle

section Baseline

Build User Profile : 5: Sentinel

Track Activity : 5: Sentinel

section Analytics

Analyze Behavior : 5: UEBA

Calculate Risk Score : 5: UEBA

section Investigation

Review Risk Factors : 5: Analyst

Analyze Timeline : 5: Analyst

section Response

Prioritize Incident : 5: SOC

Contain Threat : 5: SOC
```

---

# ✅ Validation

---

## Validation 1

UEBA Dashboard Available

Expected:

```text
PASS
```

---

## Validation 2

Risk Users Visible

Expected:

```text
PASS
```

---

## Validation 3

Behavior Profile Accessible

Expected:

```text
PASS
```

---

## Validation 4

Risk Scores Calculated

Expected:

```text
PASS
```

---

## Validation 5

Risk Investigation Completed

Expected:

```text
PASS
```

---

# 📊 Useful UEBA Queries

## Risky Users

```kql
BehaviorAnalytics
| where ActivityType contains "Risk"
```

---

## User Activities

```kql
BehaviorAnalytics
| summarize count() by UserPrincipalName
```

---

## Suspicious Logins

```kql
SigninLogs
| where RiskLevelAggregated != "none"
```

---

## High Risk Activities

```kql
BehaviorAnalytics
| top 25 by InvestigationPriority desc
```

---

# 🛠 Troubleshooting

---

## Issue

No Risky Users Visible

**Possible Cause**

Insufficient Data

**Resolution**

Allow More Activity Collection

---

## Issue

Risk Scores Missing

**Possible Cause**

UEBA Not Enabled

**Resolution**

Verify UEBA Configuration

---

## Issue

Behavior Profiles Incomplete

**Possible Cause**

Insufficient Historical Data

**Resolution**

Wait For Baseline Creation

---

## Issue

No Behavioral Analytics Records

**Possible Cause**

Data Connector Issues

**Resolution**

Review Connected Data Sources

---

# 📸 Screenshots

```text
Lab11-01-EntityBehaviorDashboard.png
Lab11-02-RiskyUsers.png
Lab11-03-UserProfile.png
Lab11-04-RiskTimeline.png
Lab11-05-RiskScore.png
Lab11-06-BehaviorAnalytics.png
```

Store Under:

```text
06-Microsoft-Sentinel
└── Screenshots
```

---

# 🏆 Lessons Learned

✅ UEBA identifies threats beyond traditional detections

✅ Behavioral baselines provide context

✅ Risk scores improve prioritization

✅ Entity analytics improve investigations

✅ Insider threats become easier to detect

✅ Account compromise detection improves significantly

✅ UEBA enhances security operations maturity

---

# 📚 Microsoft Learn References

- https://learn.microsoft.com/azure/sentinel/identify-threats-with-entity-behavior-analytics
- https://learn.microsoft.com/azure/sentinel/ueba-reference
- https://learn.microsoft.com/azure/sentinel/
- https://learn.microsoft.com/training/paths/sc-200-create-detections-perform-investigations-azure-sentinel/

---

# ✅ Lab Completion Checklist

- [ ] UEBA Dashboard Opened
- [ ] Risky Users Reviewed
- [ ] Entity Investigated
- [ ] Risk Score Analyzed
- [ ] Timeline Reviewed
- [ ] Hands-On Exercise Completed
- [ ] Validation Completed
- [ ] Screenshots Captured
- [ ] Lessons Learned Recorded
- [ ] Documentation Updated

---

# 🚀 Next Lab

## Lab 12 – Microsoft Sentinel Data Connectors Deep Dive

Topics:

✅ CEF Connector

✅ Syslog Connector

✅ Windows Security Events

✅ Microsoft Defender Integration

✅ Third-Party Integrations

✅ Log Ingestion Architecture

✅ Data Collection Optimization

✅ Advanced Connector Configuration
