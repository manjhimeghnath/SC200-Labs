# 🚀 Lab 21 – Microsoft Sentinel Cloud Security & Multi-Cloud Detection
## ☁️ Detecting Cloud-Native Threats Across Azure, AWS, and Google Cloud Platforms

> *"Attackers no longer target only endpoints and servers. Modern adversaries target cloud identities, subscriptions, storage accounts, APIs, permissions, and cloud management planes."*

---

# 📋 Executive Summary

This lab focuses on cloud security monitoring and multi-cloud threat detection using Microsoft Sentinel, Microsoft Defender for Cloud, Microsoft Entra ID, AWS logging integrations, and Google Cloud telemetry.

You will learn how to detect cloud-native attacks, monitor Azure Activity, onboard AWS and GCP logs, investigate subscription compromise, identify privilege escalation attempts, detect resource enumeration, monitor cloud persistence mechanisms, and investigate cloud security incidents using Microsoft Sentinel.

### 🎯 Business Outcomes

✅ Cloud Attack Visibility

✅ Multi-Cloud Threat Detection

✅ Azure Security Monitoring

✅ AWS & GCP Visibility

✅ Cloud Identity Protection

✅ Improved Cloud Security Posture

---

# 🎨 Microsoft Sentinel Cloud Security Theme

| Element | Color | Purpose |
|----------|----------|----------|
| 🔵 Microsoft Blue | #0078D4 | Microsoft Security Platform |
| 🟣 Cloud Security Purple | #5C2D91 | Multi-Cloud Operations |
| 🟢 Visibility Green | #107C10 | Cloud Monitoring |
| 🟠 Cloud Risk Orange | #FFB900 | Cloud Threat Analysis |
| 🔴 Cloud Threat Red | #D13438 | Active Cloud Attacks |
| 🌊 Cloud Analytics Cyan | #06B6D4 | Cloud Correlation |
| ⚫ Dark SOC Background | #0F172A | SOC Theme |
| 🌌 Multi-Cloud Workspace | #1E293B | Cloud Security Operations |

---

```text
╔════════════════════════════════════════════════════════════════════╗
║      MICROSOFT SENTINEL CLOUD SECURITY OPERATIONS               ║
║                                                                    ║
║      Discover → Monitor → Detect → Investigate → Defend          ║
║                                                                    ║
║       Securing Modern Multi-Cloud Environments                   ║
╚════════════════════════════════════════════════════════════════════╝
```

---

# 🌟 Welcome to Cloud Security Operations

Modern enterprises operate across:

✅ Microsoft Azure

✅ Amazon Web Services (AWS)

✅ Google Cloud Platform (GCP)

Attackers increasingly target:

✅ Cloud Identities

✅ Cloud APIs

✅ Storage Systems

✅ Key Vaults

✅ IAM Roles

✅ Cloud Permissions

✅ Management Plane Activities

The cloud attack surface has become one of the most valuable targets.

Think of Cloud Security Operations as:

```text
Protecting Cloud Infrastructure
From Identity To Workload
```

---

# 🌍 Real World Business Scenario

An attacker compromises a cloud administrator account.

The attacker performs:

✅ Azure Resource Enumeration

✅ AWS IAM Enumeration

✅ GCP Permission Discovery

✅ Subscription Access Review

✅ Storage Account Discovery

✅ Privilege Escalation

✅ Persistence Mechanisms

Before launching a large-scale attack.

Microsoft Sentinel must identify these actions before impact occurs.

---

# 🏗 Multi-Cloud Detection Architecture

```mermaid
%%{init: {'theme':'dark','themeVariables':{
'primaryColor':'#5C2D91',
'primaryTextColor':'#FFFFFF',
'primaryBorderColor':'#06B6D4',
'lineColor':'#FFB900'
}}}%%

flowchart LR

A["☁️ Azure"]

--> D["📡 Data Connectors"]

B["☁️ AWS"]

--> D

C["☁️ GCP"]

--> D

D

--> E["📊 Log Analytics"]

--> F["🛡 Microsoft Sentinel"]

--> G["🚨 Cloud Detections"]

--> H["📂 Investigations"]
```

---

# 📖 Understanding The Architecture

---

## ☁️ Microsoft Azure

Azure telemetry includes:

✅ Azure Activity Logs

✅ Resource Manager Events

✅ Subscription Changes

✅ Identity Activity

✅ Defender for Cloud Findings

Purpose:

Provide cloud visibility.

---

## ☁️ Amazon Web Services (AWS)

AWS telemetry includes:

✅ CloudTrail

✅ GuardDuty

✅ IAM Activity

✅ S3 Activity

✅ API Calls

Purpose:

Monitor AWS security posture.

---

## ☁️ Google Cloud Platform (GCP)

GCP telemetry includes:

✅ Audit Logs

✅ IAM Activity

✅ Resource Access

✅ Administrative Events

Purpose:

Provide cloud attack visibility.

---

## 📡 Data Connectors

Connectors provide:

✅ Azure Integration

✅ AWS Ingestion

✅ GCP Monitoring

✅ Security Correlation

Purpose:

Centralize cloud telemetry.

---

## 📊 Log Analytics Workspace

Stores:

✅ Activity Logs

✅ Cloud Security Findings

✅ Administrative Actions

✅ Audit Trails

Purpose:

Enable Security Analytics.

---

## 🛡 Microsoft Sentinel

Provides:

✅ Threat Detection

✅ Threat Hunting

✅ Incident Correlation

✅ Response Automation

Purpose:

Operate Cloud SOC Activities.

---

## 🚨 Cloud Detections

Common detections include:

✅ Resource Deletion

✅ IAM Misconfiguration

✅ Subscription Takeover

✅ API Abuse

✅ Persistence Techniques

Purpose:

Identify cloud attacks.

---

# 🎨 Cloud Attack Lifecycle

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart TD

A["🔐 Compromised Cloud Identity"]

--> B["🔍 Resource Enumeration"]

--> C["⚡ Privilege Escalation"]

--> D["📌 Persistence"]

--> E["📦 Resource Access"]

--> F["🚨 Detection"]

--> G["🛡 Response"]
```

---

# 🎯 ATT&CK Coverage

This lab focuses on:

✅ Cloud ATT&CK

✅ Discovery

✅ Persistence

✅ Privilege Escalation

✅ Defense Evasion

---

# 🎯 Lab Name

Microsoft Sentinel Cloud Security & Multi-Cloud Detection

---

# 🚀 Objective

This lab demonstrates cloud-native attack detection and multi-cloud monitoring using Microsoft Sentinel.

After completing this lab, you will be able to:

✅ Monitor Azure Attacks

✅ Review AWS Logs

✅ Review GCP Logs

✅ Investigate Azure Activity

✅ Integrate Defender for Cloud

✅ Detect Resource Deletion

✅ Detect Subscription Takeover

✅ Investigate Resource Enumeration

✅ Detect Privilege Escalation

✅ Investigate Cloud Persistence

---

# 💼 Business Requirement

Organizations require:

✅ Cloud Visibility

✅ Multi-Cloud Monitoring

✅ Cloud Governance

✅ Threat Detection

✅ Subscription Security

✅ Workload Protection

Microsoft Sentinel provides centralized cloud security operations.

---

# 🔧 Prerequisites

## Azure Requirements

- Azure Subscription

## Microsoft Sentinel Requirements

- Lab 01 through Lab 20 Completed

---

## Cloud Requirements

✅ Microsoft Azure

✅ AWS Account (Optional)

✅ GCP Account (Optional)

✅ Defender for Cloud

---

## Required Permissions

- Security Administrator

- Sentinel Contributor

- Cloud Administrator

- Security Reader

---

# 🚀 Implementation Steps

---

# Step 1 – Connect Azure Activity Logs

Navigate:

```text
Microsoft Sentinel
↓
Data Connectors
↓
Azure Activity
```

Expected Result:

Azure Activity Connected.

---

# Step 2 – Connect Defender for Cloud

Enable:

```text
Microsoft Defender For Cloud
```

Expected Result:

Cloud Security Findings Available.

---

# Step 3 – Review Azure Activity Logs

Query:

```kql
AzureActivity
| take 100
```

Expected Result:

Azure Administrative Events Visible.

---

# Step 4 – Connect AWS Logs

Configure:

✅ CloudTrail

✅ GuardDuty

✅ IAM Events

Expected Result:

AWS Security Telemetry Available.

---

# Step 5 – Connect GCP Logs

Configure:

✅ Audit Logs

✅ IAM Logs

✅ Administrative Events

Expected Result:

GCP Monitoring Available.

---

# Step 6 – Review Resource Enumeration Activity

Review:

✅ Resource Discovery

✅ Subscription Listing

✅ Resource Group Access

Expected Result:

Enumeration Activities Visible.

---

# Step 7 – Investigate Privilege Escalation

Review:

✅ Role Assignments

✅ Permission Changes

✅ IAM Modifications

Expected Result:

Privilege Escalation Visibility Available.

---

# Step 8 – Review Persistence Activities

Analyze:

✅ New Service Principals

✅ Identity Creation

✅ Access Key Creation

Expected Result:

Persistence Mechanisms Identified.

---

# Step 9 – Investigate Resource Deletion

Query:

```kql
AzureActivity
| where OperationNameValue contains "Delete"
```

Expected Result:

Deletion Activities Visible.

---

# Step 10 – Review Subscription Takeover Risks

Analyze:

✅ Owner Changes

✅ Privileged Assignments

✅ Tenant Activity

Expected Result:

Subscription Risk Evaluated.

---

# Step 11 – Review Defender For Cloud Findings

Review:

✅ Recommendations

✅ Security Alerts

✅ Exposure Findings

Expected Result:

Cloud Security Visibility Established.

---

# 🧪 Hands-On Exercise – Cloud Administration Account Compromise

## Objective

Investigate a compromised cloud administrator scenario.

---

### Exercise Scenario

Activities:

✅ Resource Enumeration

✅ IAM Changes

✅ Privileged Role Assignment

✅ Persistence Creation

✅ Resource Access

Tasks:

✅ Review Logs

✅ Investigate Privilege Changes

✅ Analyze Activity Timeline

✅ Validate Alerts

✅ Execute Response

Expected Result:

Cloud Attack Successfully Investigated.

---

# 🎨 Multi-Cloud Security Architecture

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart LR

A["☁️ Azure"]

--> D["🛡 Sentinel"]

B["☁️ AWS"]

--> D

C["☁️ GCP"]

--> D

D

--> E["🚨 Detection"]

--> F["📂 Incident"]

--> G["🛡 Response"]
```

---

# 🎨 Cloud Security Investigation Journey

```mermaid
%%{init: {'theme':'dark'}}%%

journey

title Multi-Cloud Threat Investigation Lifecycle

section Collection

Connect Logs : 5: Engineer

Ingest Telemetry : 5: Sentinel

section Detection

Identify Threat : 5: Sentinel

Generate Alert : 5: Sentinel

section Investigation

Analyze Activity : 5: Analyst

Review Permissions : 5: Analyst

section Response

Contain Risk : 5: SOC

Close Incident : 5: SOC
```

---

# ✅ Validation

---

## Validation 1

Azure Activity Logs Available

Expected:

```text
PASS
```

---

## Validation 2

Defender For Cloud Integrated

Expected:

```text
PASS
```

---

## Validation 3

Cloud Security Events Visible

Expected:

```text
PASS
```

---

## Validation 4

Detection Triggered

Expected:

```text
PASS
```

---

## Validation 5

Investigation Completed

Expected:

```text
PASS
```

---

# 📊 Useful Cloud Security Queries

## Azure Activity

```kql
AzureActivity
| take 100
```

---

## Resource Deletions

```kql
AzureActivity
| where OperationNameValue contains "Delete"
```

---

## Role Assignments

```kql
AzureActivity
| where OperationNameValue contains "role"
```

---

## Security Recommendations

```kql
SecurityRecommendation
| take 50
```

---

# 🛠 Troubleshooting

---

## Issue

Azure Activity Missing

**Possible Cause**

Connector Not Enabled

**Resolution**

Review Azure Activity Connector

---

## Issue

AWS Logs Not Visible

**Possible Cause**

CloudTrail Configuration Issue

**Resolution**

Validate AWS Connector

---

## Issue

Defender Findings Missing

**Possible Cause**

Defender For Cloud Not Enabled

**Resolution**

Review Defender Configuration

---

## Issue

Privilege Changes Not Visible

**Possible Cause**

Insufficient Audit Collection

**Resolution**

Validate Logging Configuration

---

# 📸 Screenshots

```text
Lab21-01-AzureActivity.png
Lab21-02-DefenderForCloud.png
Lab21-03-AWSConnector.png
Lab21-04-GCPConnector.png
Lab21-05-PrivilegeEscalation.png
Lab21-06-CloudInvestigation.png
```

Store Under:

```text
06-Microsoft-Sentinel
└── Screenshots
```

---

# 🏆 Lessons Learned

✅ Cloud attacks often target identities before workloads

✅ Azure Activity provides critical visibility

✅ AWS and GCP integration expands monitoring coverage

✅ Privilege escalation remains a common cloud attack technique

✅ Cloud persistence mechanisms must be monitored continuously

✅ Defender for Cloud enriches investigations

✅ Multi-cloud visibility improves overall security posture

---

# 📚 Microsoft Learn References

- https://learn.microsoft.com/azure/sentinel/
- https://learn.microsoft.com/azure/sentinel/connect-aws
- https://learn.microsoft.com/azure/sentinel/connect-google-cloud-platform
- https://learn.microsoft.com/azure/defender-for-cloud/
- https://learn.microsoft.com/azure/sentinel/connect-azure-activity

---

# ✅ Lab Completion Checklist

- [ ] Azure Activity Connected
- [ ] Defender For Cloud Integrated
- [ ] AWS Logs Connected
- [ ] GCP Logs Connected
- [ ] Resource Enumeration Reviewed
- [ ] Privilege Escalation Investigated
- [ ] Hands-On Exercise Completed
- [ ] Screenshots Captured
- [ ] Validation Completed
- [ ] Documentation Updated

---

# 🚀 Next Lab

## Lab 22 – Microsoft Sentinel Insider Risk & Data Exfiltration Detection

Topics:

✅ Insider Threat Detection

✅ Data Exfiltration Monitoring

✅ SharePoint Abuse

✅ OneDrive Activities

✅ Mass Download Detection

✅ USB Activity Monitoring

✅ UEBA Correlation

✅ Insider Risk Investigations
