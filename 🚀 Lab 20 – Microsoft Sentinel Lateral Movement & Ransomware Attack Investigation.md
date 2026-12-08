# 🚀 Lab 20 – Microsoft Sentinel Lateral Movement & Ransomware Attack Investigation
## 🦠 Detecting Adversary Movement Across The Enterprise and Investigating Modern Ransomware Campaigns

> *"Ransomware does not begin with encryption. It begins with reconnaissance, privilege escalation, lateral movement, and attacker persistence inside the environment."*

---

# 📋 Executive Summary

This lab focuses on detecting lateral movement techniques and investigating modern ransomware attack chains using Microsoft Sentinel, Microsoft Defender XDR, UEBA, Threat Intelligence, and Advanced Hunting.

You will learn how to detect Remote Service Abuse, Administrative Tool Misuse, PsExec Activity, RDP Attacks, SMB-Based Movement, ransomware attack progression, attack path analysis, and complete attacker timelines using Microsoft Sentinel.

### 🎯 Business Outcomes

✅ Ransomware Attack Visibility

✅ Lateral Movement Detection

✅ Faster Threat Containment

✅ Improved Attack Reconstruction

✅ Better Incident Investigation

✅ Reduced Business Impact

---

# 🎨 Microsoft Sentinel Ransomware Investigation Theme

| Element | Color | Purpose |
|----------|----------|----------|
| 🔵 Microsoft Blue | #0078D4 | Microsoft Security Platform |
| 🟣 Investigation Purple | #5C2D91 | Attack Investigation |
| 🟢 Response Green | #107C10 | Threat Containment |
| 🟠 Lateral Movement Orange | #FFB900 | Attack Progression |
| 🔴 Ransomware Red | #D13438 | Active Threat Activity |
| 🌊 Correlation Cyan | #06B6D4 | Attack Path Analysis |
| ⚫ Dark SOC Background | #0F172A | SOC Theme |
| 🌌 Investigation Workspace | #1E293B | Attack Investigation Platform |

---

```text
╔════════════════════════════════════════════════════════════════════╗
║      MICROSOFT SENTINEL RANSOMWARE INVESTIGATION OPERATIONS      ║
║                                                                    ║
║      Discover → Move → Escalate → Encrypt → Impact               ║
║                                                                    ║
║       Detecting And Stopping Adversaries Before Impact           ║
╚════════════════════════════════════════════════════════════════════╝
```

---

# 🌟 Welcome to Ransomware Investigation Operations

Modern ransomware attacks rarely begin with encryption.

Attackers typically perform:

✅ Discovery

✅ Credential Theft

✅ Privilege Escalation

✅ Lateral Movement

✅ Data Collection

✅ Exfiltration

✅ Impact

By the time encryption begins:

```text
The Attacker Has Already Won
```

The objective of Security Operations is to:

✅ Detect Earlier

✅ Investigate Faster

✅ Respond Quicker

✅ Prevent Business Impact

Think of ransomware investigations as:

```text
Reconstructing The Entire Kill Chain
Before The Final Attack Stage
```

---

# 🌍 Real World Business Scenario

An attacker compromises a workstation.

The attacker then:

✅ Enumerates Network Shares

✅ Uses PsExec

✅ Accesses Remote Systems

✅ Creates Administrative Sessions

✅ Performs SMB Activity

✅ Collects Sensitive Data

✅ Deploys Ransomware Payload

The SOC must:

✅ Detect Movement

✅ Reconstruct Timeline

✅ Identify Affected Systems

✅ Stop Further Spread

---

# 🏗 Lateral Movement & Ransomware Architecture

```mermaid
%%{init: {'theme':'dark','themeVariables':{
'primaryColor':'#5C2D91',
'primaryTextColor':'#FFFFFF',
'primaryBorderColor':'#06B6D4',
'lineColor':'#FFB900'
}}}%%

flowchart LR

A["🖥 Initial Compromise"]

--> B["🔍 Discovery"]

--> C["⚡ Lateral Movement"]

--> D["👑 Privilege Escalation"]

--> E["📦 Data Collection"]

--> F["🦠 Ransomware Deployment"]

--> G["💥 Business Impact"]
```

---

# 📖 Understanding The Architecture

---

## 🖥 Initial Compromise

Common entry points include:

✅ Phishing

✅ Credential Theft

✅ VPN Abuse

✅ Exposed Services

Purpose:

Gain initial access.

---

## 🔍 Discovery

Attackers identify:

✅ Devices

✅ Users

✅ Shares

✅ Administrative Systems

Purpose:

Map the environment.

---

## ⚡ Lateral Movement

Attackers attempt movement using:

✅ RDP

✅ SMB

✅ PsExec

✅ WMI

✅ PowerShell

Purpose:

Expand access.

---

## 👑 Privilege Escalation

Examples:

✅ Admin Group Membership

✅ Service Abuse

✅ Token Abuse

Purpose:

Increase privileges.

---

## 📦 Data Collection

Attackers gather:

✅ Sensitive Documents

✅ Customer Data

✅ Intellectual Property

Purpose:

Prepare exfiltration.

---

## 🦠 Ransomware Deployment

Examples:

✅ Executable Deployment

✅ Script Execution

✅ Mass Encryption

Purpose:

Cause impact.

---

## 💥 Business Impact

Outcomes include:

✅ Service Disruption

✅ Data Encryption

✅ Operational Downtime

✅ Financial Impact

Purpose:

Force payment and disruption.

---

# 🎨 Ransomware Attack Lifecycle

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart TD

A["🎣 Initial Access"]

--> B["🔍 Discovery"]

--> C["⚡ Lateral Movement"]

--> D["👑 Escalation"]

--> E["📦 Collection"]

--> F["📤 Exfiltration"]

--> G["🦠 Encryption"]

--> H["💥 Impact"]
```

---

# 🎯 ATT&CK Coverage

This lab focuses on:

✅ Lateral Movement

✅ Execution

✅ Discovery

✅ Collection

✅ Impact

---

# 🎯 Lab Name

Microsoft Sentinel Lateral Movement & Ransomware Attack Investigation

---

# 🚀 Objective

This lab demonstrates advanced ransomware investigation and lateral movement detection techniques using Microsoft Sentinel.

After completing this lab, you will be able to:

✅ Detect Remote Service Abuse

✅ Investigate Administrative Tool Usage

✅ Detect PsExec Activity

✅ Detect RDP-Based Movement

✅ Investigate SMB Activity

✅ Analyze Attack Paths

✅ Reconstruct Ransomware Timelines

✅ Perform End-to-End Investigations

---

# 💼 Business Requirement

Organizations require:

✅ Ransomware Detection

✅ Lateral Movement Visibility

✅ Threat Containment

✅ Investigation Efficiency

✅ Attack Reconstruction

✅ Operational Resilience

Microsoft Sentinel supports these requirements.

---

# 🔧 Prerequisites

## Azure Requirements

- Azure Subscription

## Microsoft Sentinel Requirements

- Lab 01 through Lab 19 Completed

---

## Data Requirements

✅ Defender XDR

✅ Windows Security Events

✅ Sysmon

✅ Microsoft Sentinel

✅ UEBA

✅ Threat Intelligence

---

## Required Permissions

- Security Administrator

- Sentinel Contributor

- Incident Responder

- Threat Hunter

---

# 🚀 Implementation Steps

---

# Step 1 – Review Security Incident

Navigate:

```text
Microsoft Sentinel
↓
Incidents
```

Expected Result:

Incident Queue Visible.

---

# Step 2 – Review Endpoint Timeline

Open:

```text
Microsoft Defender XDR
```

Review:

✅ Process Creation

✅ Lateral Movement Events

✅ Authentication Activity

Expected Result:

Attack Timeline Available.

---

# Step 3 – Detect RDP Activity

Query:

```kql
SecurityEvent
| where EventID == 4624
| where LogonType == 10
```

Expected Result:

Remote Desktop Sessions Visible.

---

# Step 4 – Detect PsExec Activity

Query:

```kql
DeviceProcessEvents
| where FileName contains "psexec"
```

Expected Result:

PsExec Usage Identified.

---

# Step 5 – Review SMB Activity

Analyze:

✅ SMB Connections

✅ Administrative Shares

✅ File Transfers

Expected Result:

Lateral Movement Indicators Found.

---

# Step 6 – Review Administrative Tool Usage

Examples:

✅ PowerShell

✅ WMIC

✅ PsExec

✅ Remote Services

Expected Result:

Administrative Tool Abuse Visible.

---

# Step 7 – Perform Attack Path Analysis

Review:

✅ Source System

✅ Destination Systems

✅ User Accounts

✅ Administrative Relationships

Expected Result:

Attack Path Identified.

---

# Step 8 – Review Defender Investigation

Open:

```text
Microsoft Defender XDR
↓
Investigation
```

Review:

✅ Process Tree

✅ Devices

✅ Alerts

✅ User Activity

Expected Result:

Defender Context Available.

---

# Step 9 – Build Ransomware Timeline

Document:

✅ Discovery

✅ Movement

✅ Escalation

✅ Collection

✅ Payload Execution

Expected Result:

Complete Timeline Created.

---

# Step 10 – Initiate Response

Actions:

✅ Isolation

✅ User Disablement

✅ IOC Blocking

Expected Result:

Threat Contained.

---

# 🧪 Hands-On Exercise – Simulated Ransomware Campaign Investigation

## Objective

Investigate a multi-stage ransomware attack.

---

### Exercise Scenario

Activities:

✅ Discovery Commands

✅ SMB Activity

✅ PsExec Execution

✅ Administrative Access

✅ Ransomware Execution

Tasks:

✅ Build Attack Timeline

✅ Identify Affected Devices

✅ Review User Activity

✅ Correlate Events

✅ Trigger Incident Response

Expected Result:

Complete Attack Chain Reconstructed.

---

# 🎨 Attack Path Analysis Architecture

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart LR

A["🖥 Compromised Device"]

--> B["🔍 Discovery"]

--> C["⚡ SMB Movement"]

--> D["💻 PsExec"]

--> E["👑 Privilege Escalation"]

--> F["🦠 Ransomware"]

--> G["💥 Impact"]
```

---

# 🎨 Ransomware Investigation Journey

```mermaid
%%{init: {'theme':'dark'}}%%

journey

title Ransomware Investigation Lifecycle

section Discovery

Review Events : 5: Analyst

Identify Compromise : 5: Analyst

section Movement

Analyze RDP : 5: Analyst

Review SMB Activity : 5: Analyst

Review PsExec : 5: Analyst

section Investigation

Map Attack Path : 5: Analyst

Build Timeline : 5: Analyst

section Response

Contain Systems : 5: SOC

Close Incident : 5: SOC
```

---

# ✅ Validation

---

## Validation 1

RDP Activity Identified

Expected:

```text
PASS
```

---

## Validation 2

PsExec Activity Detected

Expected:

```text
PASS
```

---

## Validation 3

SMB Activity Reviewed

Expected:

```text
PASS
```

---

## Validation 4

Attack Timeline Completed

Expected:

```text
PASS
```

---

## Validation 5

Response Actions Executed

Expected:

```text
PASS
```

---

# 📊 Useful Investigation Queries

## RDP Logins

```kql
SecurityEvent
| where EventID == 4624
| where LogonType == 10
```

---

## PsExec Activity

```kql
DeviceProcessEvents
| where FileName contains "psexec"
```

---

## SMB Activity

```kql
DeviceNetworkEvents
| where RemotePort == 445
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

No RDP Events Visible

**Possible Cause**

Auditing Disabled

**Resolution**

Review Windows Event Collection

---

## Issue

PsExec Not Detected

**Possible Cause**

Limited Endpoint Telemetry

**Resolution**

Review Defender Configuration

---

## Issue

Missing SMB Evidence

**Possible Cause**

Network Logging Incomplete

**Resolution**

Validate Connector Coverage

---

## Issue

Timeline Incomplete

**Possible Cause**

Missing Data Sources

**Resolution**

Review Data Collection Scope

---

# 📸 Screenshots

```text
Lab20-01-IncidentOverview.png
Lab20-02-RDPActivity.png
Lab20-03-PsExecInvestigation.png
Lab20-04-SMBAnalysis.png
Lab20-05-AttackTimeline.png
Lab20-06-ContainmentActions.png
```

Store Under:

```text
06-Microsoft-Sentinel
└── Screenshots
```

---

# 🏆 Lessons Learned

✅ Ransomware attacks begin long before encryption

✅ Lateral movement is a critical attack phase

✅ PsExec remains a common adversary tool

✅ SMB activity often reveals movement paths

✅ Attack path reconstruction accelerates response

✅ Defender and Sentinel provide complementary visibility

✅ Early detection reduces ransomware impact

---

# 📚 Microsoft Learn References

- https://learn.microsoft.com/azure/sentinel/
- https://learn.microsoft.com/azure/sentinel/investigate-incidents
- https://learn.microsoft.com/defender-xdr/
- https://learn.microsoft.com/azure/sentinel/hunting
- https://learn.microsoft.com/azure/sentinel/ueba-reference

---

# ✅ Lab Completion Checklist

- [ ] Incident Reviewed
- [ ] RDP Activity Analyzed
- [ ] PsExec Activity Investigated
- [ ] SMB Movement Reviewed
- [ ] Defender Investigation Completed
- [ ] Attack Path Mapped
- [ ] Ransomware Timeline Created
- [ ] Hands-On Exercise Completed
- [ ] Screenshots Captured
- [ ] Documentation Updated

---

# 🚀 Next Lab

## Lab 21 – Microsoft Sentinel Cloud Security & Multi-Cloud Detection

Topics:

✅ Azure Attack Detection

✅ AWS Security Monitoring

✅ GCP Security Visibility

✅ Defender for Cloud Integration

✅ Cloud Privilege Escalation

✅ Cloud Persistence

✅ Cloud Discovery

✅ Multi-Cloud Threat Detection
