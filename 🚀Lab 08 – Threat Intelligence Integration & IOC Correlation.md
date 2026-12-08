# 🚀 Lab 08 – Threat Intelligence Integration & IOC Correlation
## 🌍 Transforming Global Threat Intelligence Into Actionable Security Detection

> *"The best defenders don't wait for attacks to happen. They learn from global threat intelligence and identify adversaries before damage occurs."*

---

# 📋 Executive Summary

This lab focuses on integrating Cyber Threat Intelligence (CTI) into Microsoft Sentinel and using Indicators of Compromise (IOCs) to detect malicious activity across the organization's environment.

You will learn how to onboard threat intelligence, create and manage indicators, correlate IOC matches against telemetry, enrich investigations with threat context, and convert intelligence into actionable detections and incidents.

### 🎯 Business Outcomes

✅ Intelligence-Driven Detection

✅ Faster Threat Identification

✅ Improved Threat Hunting

✅ Enhanced Incident Investigation

✅ IOC Correlation & Automation

✅ Reduced Attacker Dwell Time

---

# 🎨 Microsoft Sentinel Threat Intelligence Theme

| Element | Color | Purpose |
|----------|----------|----------|
| 🔵 Microsoft Blue | #0078D4 | Microsoft Security Platform |
| 🟣 Intelligence Purple | #5C2D91 | Threat Intelligence |
| 🟢 Trust Green | #107C10 | Validated Intelligence |
| 🟠 Threat Feed Orange | #FFB900 | External Intelligence Sources |
| 🔴 Threat Red | #D13438 | Active Threat Indicators |
| 🌊 Correlation Cyan | #06B6D4 | IOC Matching |
| ⚫ Dark SOC Background | #0F172A | SOC Theme |
| 🌌 Intelligence Workspace | #1E293B | Threat Intelligence Operations |

---

```text
╔════════════════════════════════════════════════════════════════════╗
║          MICROSOFT SENTINEL THREAT INTELLIGENCE PLATFORM         ║
║                                                                    ║
║       Collect → Correlate → Detect → Investigate → Respond        ║
║                                                                    ║
║      Converting Global Threat Intelligence Into Protection        ║
╚════════════════════════════════════════════════════════════════════╝
```

---

# 🌟 Welcome to Threat Intelligence

Modern cyber attacks are rarely isolated events.

Malicious actors continuously use:

✅ Command & Control Infrastructure

✅ Malware Distribution Domains

✅ Malicious URLs

✅ Ransomware Infrastructure

✅ Known Threat Actor Toolkits

Security teams require visibility into these threats before they impact the organization.

Threat Intelligence provides this visibility.

Think of Threat Intelligence as:

```text
The Global Memory
Of Cybersecurity Operations
```

---

# 🌍 Real World Business Scenario

Security researchers identify:

```text
Malicious IP:
185.220.101.45

Malicious Domain:
evil-admin-login.com

Threat Type:
Command & Control
```

The SOC team must determine:

✅ Has this IP communicated with our environment?

✅ Have users accessed this domain?

✅ Has the indicator appeared in historical logs?

Microsoft Sentinel can automatically answer these questions through IOC Correlation.

---

# 🏗 Threat Intelligence Architecture

```mermaid
%%{init: {'theme':'dark','themeVariables':{
'primaryColor':'#5C2D91',
'primaryTextColor':'#FFFFFF',
'primaryBorderColor':'#06B6D4',
'lineColor':'#FFB900'
}}}%%

flowchart LR

A["🌍 Threat Intelligence Feeds"]

--> B["🧠 Threat Intelligence Platform"]

--> C["📥 Indicators of Compromise"]

--> D["🛡 Microsoft Sentinel"]

--> E["⚖ IOC Correlation Engine"]

--> F["🚨 Security Alert"]

--> G["📂 Security Incident"]

--> H["🛡 Response Actions"]
```

---

# 📖 Understanding The Architecture

---

## 🌍 Threat Intelligence Feeds

Threat feeds provide externally sourced intelligence.

Examples:

✅ Microsoft Defender Threat Intelligence

✅ Commercial Threat Feeds

✅ Open Source Threat Intelligence (OSINT)

✅ ISAC Feeds

✅ Threat Research Communities

Purpose:

Provide awareness of known malicious infrastructure.

---

## 🧠 Threat Intelligence Platform

The intelligence repository stores:

✅ Malicious IP Addresses

✅ Malicious Domains

✅ Malicious URLs

✅ File Hashes

✅ Email Indicators

✅ Threat Actor Information

Purpose:

Centralize intelligence management.

---

## 📥 Indicators of Compromise (IOC)

IOCs represent evidence of malicious activity.

Examples:

✅ IP Address

✅ Domain

✅ URL

✅ File Hash

✅ Email Address

Purpose:

Support threat detection.

---

## 🛡 Microsoft Sentinel

Sentinel continuously evaluates:

✅ Authentication Activity

✅ Endpoint Activity

✅ Network Activity

✅ Cloud Activity

Against threat indicators.

Purpose:

Identify malicious interactions.

---

## ⚖ IOC Correlation Engine

The IOC Correlation Engine compares:

```text
Threat Indicators
VS
Operational Telemetry
```

Purpose:

Identify indicator matches.

---

## 🚨 Security Alert

When Sentinel identifies a matching IOC:

✅ Alert Created

✅ Threat Context Enriched

✅ Investigation Initiated

Purpose:

Notify security operations.

---

## 📂 Security Incident

Related alerts are grouped into incidents.

Benefits:

✅ Better Visibility

✅ Enhanced Context

✅ Faster Investigation

✅ Improved Correlation

---

## 🛡 Response Actions

Security teams may:

✅ Block IPs

✅ Disable Accounts

✅ Isolate Devices

✅ Trigger Playbooks

Purpose:

Contain risk rapidly.

---

# 🎨 Threat Intelligence Lifecycle

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart TD

A["🌍 Threat Feed"]

--> B["📥 IOC Import"]

--> C["🧠 Intelligence Repository"]

--> D["⚖ Indicator Correlation"]

--> E["🚨 Threat Match"]

--> F["📂 Security Incident"]

--> G["🔍 Investigation"]

--> H["🛡 Response"]
```

---

# 🎯 Lab Name

Threat Intelligence Integration & IOC Correlation

---

# 🚀 Objective

This lab demonstrates how to onboard, manage, correlate, and operationalize Threat Intelligence within Microsoft Sentinel.

After completing this lab, you will be able to:

✅ Understand Threat Intelligence Fundamentals

✅ Configure Threat Indicators

✅ Import Intelligence Feeds

✅ Correlate IOCs Against Telemetry

✅ Investigate Threat Matches

✅ Create Intelligence Enriched Investigations

✅ Perform Intelligence-Driven Hunting

✅ Improve Threat Detection

---

# 💼 Business Requirement

Organizations require:

✅ Threat Actor Visibility

✅ Proactive Threat Detection

✅ Faster Incident Investigation

✅ External Threat Awareness

✅ Intelligence Correlation

✅ Better Risk Management

Threat Intelligence provides these capabilities.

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

---

## Data Requirements

At Least One Active Data Source

✅ Entra ID

✅ Defender XDR

✅ Azure Activity

✅ Microsoft 365

---

## Required Permissions

- Sentinel Contributor
- Security Administrator
- Security Reader

---

# 🚀 Implementation Steps

---

# Step 1 – Open Threat Intelligence Workspace

Navigate:

```text
Microsoft Sentinel
↓
Threat Management
↓
Threat Intelligence
```

Expected Result:

Threat Intelligence Dashboard Opens.

---

# Step 2 – Review Existing Indicators

Review:

✅ Indicator Type

✅ Confidence Score

✅ Expiration Date

✅ Source

✅ Threat Type

Expected Result:

Threat Intelligence Repository Visible.

---

# Step 3 – Create New Indicator

Select:

```text
New Indicator
```

Example:

```text
Type:
IP Address

Value:
185.220.101.45

Threat Type:
Command & Control

Confidence Score:
90
```

Expected Result:

Indicator Stored Successfully.

---

# Step 4 – Connect Threat Intelligence Feed

Examples:

✅ Microsoft Defender Threat Intelligence

✅ TAXII Feed

✅ Third-Party Feed

Expected Result:

Threat Intelligence Feed Connected.

---

# Step 5 – Enable Analytics Rules

Navigate:

```text
Analytics
↓
Rule Templates
```

Enable:

✅ TI Map IP Entity

✅ TI Map Domain Entity

✅ TI Map URL Entity

Expected Result:

IOC Correlation Enabled.

---

# Step 6 – Generate Activity

Generate:

✅ Sign-In Activity

✅ Endpoint Events

✅ Network Traffic

Expected Result:

Telemetry Available For Correlation.

---

# Step 7 – Review Threat Matches

Navigate:

```text
Incidents
```

Review:

✅ Threat Indicator

✅ User

✅ Device

✅ Timeline

Expected Result:

IOC Correlation Incident Visible.

---

# Step 8 – Investigate Threat Context

Review:

✅ Threat Type

✅ Reputation

✅ Confidence

✅ Associated Campaign

✅ Related Infrastructure

Expected Result:

Enriched Investigation Context Available.

---

# 🧪 Hands-On Exercise – IOC Correlation

## Objective

Create a Threat Indicator and validate IOC matching.

---

### Exercise Scenario

Create:

```text
IP Indicator:
185.220.101.45

Threat Type:
Command & Control
```

Tasks:

✅ Create Indicator

✅ Enable TI Analytics

✅ Generate Matching Activity

✅ Review Alert

✅ Review Incident

✅ Investigate Context

Expected Result:

End-to-End Threat Correlation Workflow Executed.

---

# 🎨 IOC Correlation Architecture

```mermaid
%%{init: {'theme':'dark'}}%%

flowchart LR

A["🌍 Threat Indicator"]

--> B["⚖ Correlation Rule"]

--> C["📡 Security Telemetry"]

--> D["🚨 Alert"]

--> E["📂 Incident"]

--> F["🔍 Investigation"]
```

---

# 🎨 Threat Intelligence Investigation Journey

```mermaid
%%{init: {'theme':'dark'}}%%

journey

title Threat Intelligence Lifecycle

section Intelligence

IOC Created : 5: Analyst

Threat Feed Imported : 5: Sentinel

section Correlation

Indicator Match : 5: Sentinel

Alert Generated : 5: Sentinel

section Investigation

Review Entities : 5: Analyst

Analyze Context : 5: Analyst

section Response

Contain Threat : 5: SOC

Close Incident : 5: SOC
```

---

# ✅ Validation

---

## Validation 1

Threat Indicator Created

Expected:

```text
PASS
```

---

## Validation 2

Feed Connected

Expected:

```text
PASS
```

---

## Validation 3

Analytics Rules Enabled

Expected:

```text
PASS
```

---

## Validation 4

Threat Match Generated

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

# 📊 Useful Threat Intelligence Queries

## Active Indicators

```kql
ThreatIntelligenceIndicator
| where Active == true
```

---

## High Confidence Indicators

```kql
ThreatIntelligenceIndicator
| where ConfidenceScore > 80
```

---

## IOC Categories

```kql
ThreatIntelligenceIndicator
| summarize count() by IndicatorType
```

---

## Threat Alerts

```kql
SecurityAlert
| where AlertName contains "Threat"
```

---

# 🛠 Troubleshooting

---

## Issue

IOC Not Matching

**Possible Cause**

No Matching Activity

**Resolution**

Generate Matching Events

---

## Issue

Feed Not Updating

**Possible Cause**

Connector Failure

**Resolution**

Reconnect Threat Feed

---

## Issue

Analytics Rule Not Triggering

**Possible Cause**

Rule Disabled

**Resolution**

Enable TI Rules

---

## Issue

Threat Context Missing

**Possible Cause**

Enrichment Failure

**Resolution**

Review Intelligence Source

---

# 📸 Screenshots

```text
Lab08-01-ThreatIntelligenceWorkspace.png
Lab08-02-NewIndicator.png
Lab08-03-ThreatFeedConnection.png
Lab08-04-TIAnalyticsRule.png
Lab08-05-IOCMatch.png
Lab08-06-IncidentInvestigation.png
```

Store Under:

```text
06-Microsoft-Sentinel
└── Screenshots
```

---

# 🏆 Lessons Learned

✅ Threat Intelligence provides external attacker visibility

✅ IOC correlation improves detection efficiency

✅ External intelligence enriches investigations

✅ Threat indicators accelerate response

✅ Intelligence-driven hunting improves visibility

✅ Sentinel automates threat matching

✅ Threat context improves SOC decision making

---

# 📚 Microsoft Learn References

Microsoft Sentinel supports threat intelligence ingestion, IOC management, correlation, analytics rule integration, and investigation enrichment through Threat Intelligence capabilities. Microsoft Learn includes Threat Intelligence as a core Sentinel operational capability. 

- https://learn.microsoft.com/azure/sentinel/threat-intelligence
- https://learn.microsoft.com/azure/sentinel/work-with-threat-indicators
- https://learn.microsoft.com/azure/sentinel/connect-threat-intelligence
- https://learn.microsoft.com/defender/threat-intelligence/
- https://learn.microsoft.com/azure/sentinel/

---

# ✅ Lab Completion Checklist

- [ ] Threat Intelligence Workspace Reviewed
- [ ] Indicator Created
- [ ] Threat Feed Connected
- [ ] Analytics Enabled
- [ ] IOC Correlation Verified
- [ ] Incident Investigated
- [ ] Hands-On Exercise Completed
- [ ] Screenshots Captured
- [ ] Validation Completed
- [ ] Lessons Learned Recorded

---

# 🚀 Next Lab

## Lab 09 – Watchlists & Context Enrichment

Topics:

✅ Watchlist Fundamentals

✅ VIP User Lists

✅ IOC Watchlists

✅ Asset Watchlists

✅ KQL Integration

✅ Threat Enrichment

✅ Detection Enhancement

✅ Investigation Context
